// The setup window's model (ruling B7 and R4). Every SetupRefusal has one
// plain message, a refusal and its finished state are one row per refusal in
// the table test, a paste that lands is told apart from a keystroke by the
// text it added, and closing the window finishes with the cancelled refusal.

import ApproverCore
import CryptoKit
import Foundation
import XCTest

@testable import ApproverUI

private let setupUIPlanID = "0123456789ab"
private let setupUITailnetID = "T1234CNTRL"
private let setupUIClientID = "k1234567890abcdef"
private let setupUIPasteSecret = "not-a-real-client-secret"

/// The key the success path proves with: createKeys returns its public point
/// and the signer signs with it, so the session's CryptoKit check passes.
private let setupUIProofKey = P256.Signing.PrivateKey()

private enum SetupUIFailure: Error {
    case refused
}

/// Where the fake session refuses. Every SetupRefusal the session can throw
/// is reached through one of these switches.
private enum SetupUIFault {
    case none
    case ownerRefuses
    case probeFails
    case grantFails
    case probeOverScoped
    case probeScopeMissing
    case probeWrongScope
    case storeFails
    case keysFail
    case testDenied
    case badSignature
    case saveFails
}

private struct SetupUIOwner: OwnerAuthenticator {
    let fault: SetupUIFault

    func authenticateOwner(reason: String) async throws {
        if case .ownerRefuses = fault {
            throw SetupUIFailure.refused
        }
    }
}

private struct SetupUIAuthenticator: Authenticator {
    var touchIDAvailable: Bool { false }
    var biometryUsable: Bool { false }

    /// The test-approval sheet gate: when set, the approve await parks there
    /// and honours cancellation like the real sheet does (review 4, D-I1).
    let sheet: CancellableSheetGate?

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        if let sheet {
            try await sheet.hold()
        }
        if case .testDenied = setupFault {
            throw SetupUIFailure.refused
        }
        return .passcode
    }

    let setupFault: SetupUIFault

    init(setupFault: SetupUIFault, sheet: CancellableSheetGate? = nil) {
        self.setupFault = setupFault
        self.sheet = sheet
    }
}

private struct SetupUISigner: Signer {
    let fault: SetupUIFault

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        if case .badSignature = fault {
            return [0x30, 0x01]
        }
        let signature = try setupUIProofKey.signature(for: Data(message))
        return Array(signature.derRepresentation)
    }
}

/// The key maker counts the deletions an undo asks for, so the tests can see
/// whether the keys a cancelled or refused setup created were removed. It is
/// a class with a lock, not an actor, because KeyMaker's methods are
/// synchronous.
private final class SetupUIKeyMaker: KeyMaker, @unchecked Sendable {
    private let lock = NSLock()
    private var deleteCount = 0
    let fault: SetupUIFault

    init(fault: SetupUIFault) {
        self.fault = fault
    }

    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        if case .keysFail = fault {
            throw SetupUIFailure.refused
        }
        return [(KeyClass.passcode, Array(setupUIProofKey.publicKey.x963Representation))]
    }

    func deleteKeys() throws {
        lock.lock()
        defer { lock.unlock() }
        deleteCount += 1
    }

    var deletions: Int {
        lock.lock()
        defer { lock.unlock() }
        return deleteCount
    }
}

private actor SetupUIWriter: SecretWriter {
    let fault: SetupUIFault
    private(set) var storedCount = 0
    private(set) var removed: [String] = []

    init(fault: SetupUIFault) {
        self.fault = fault
    }

    func store(tailnetID: String, clientID: String, secret: String) async throws {
        if case .storeFails = fault {
            throw SetupUIFailure.refused
        }
        storedCount += 1
    }

    func remove(tailnetID: String) async throws {
        removed.append(tailnetID)
    }
}

private actor SetupUIState: StateStore {
    let fault: SetupUIFault
    var configured: Bool

    init(fault: SetupUIFault, configured: Bool) {
        self.fault = fault
        self.configured = configured
    }

    func load() async throws -> HelperState {
        var helper = HelperState()
        helper.configured = configured
        return helper
    }

    func save(_ state: HelperState) async throws {
        if case .saveFails = fault {
            throw SetupUIFailure.refused
        }
        configured = state.configured
    }
}

private actor SetupUIGate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var released = false

    func hold() async {
        if released {
            return
        }
        await withCheckedContinuation { hold in
            continuation = hold
        }
    }

    func release() {
        released = true
        continuation?.resume()
        continuation = nil
    }
}

/// CancellableSheetGate holds the test-approval sheet and honours
/// cancellation: a holder cancelled while parked resumes throwing
/// CancellationError, the way the real system sheet behaves after the fix
/// round (review 4, D-I5).
private actor CancellableSheetGate {
    private var continuation: CheckedContinuation<Void, Error>?
    private var cancelled = false
    private(set) var holdCount = 0

    func hold() async throws {
        holdCount += 1
        if cancelled { throw CancellationError() }
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (held: CheckedContinuation<Void, Error>) in
                continuation = held
            }
        } onCancel: { [weak self] in
            Task { await self?.cancelHeld() }
        }
    }

    private func cancelHeld() {
        cancelled = true
        continuation?.resume(throwing: CancellationError())
        continuation = nil
    }

    func release() {
        continuation?.resume()
        continuation = nil
    }
}

/// The token endpoint fake: the first request is the scope probe, the second
/// the narrowed grant. The gate holds the probe while a test starts a second
/// run, so the second run meets the in-progress refusal.
private actor SetupUIHTTP: Transport {
    private let fault: SetupUIFault
    private let gate: SetupUIGate?
    private var calls = 0

    init(fault: SetupUIFault, gate: SetupUIGate? = nil) {
        self.fault = fault
        self.gate = gate
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        calls += 1
        if calls == 1 {
            await gate?.hold()
            if case .probeFails = fault {
                throw SetupUIFailure.refused
            }
            if case .probeOverScoped = fault {
                return Self.tokenResponse(scope: "devices:core devices:routes")
            }
            if case .probeScopeMissing = fault {
                return Self.tokenResponse(scope: nil)
            }
            if case .probeWrongScope = fault {
                return Self.tokenResponse(scope: "devices:core:read")
            }
            return Self.tokenResponse(scope: TailscaleClient.writeScope)
        }
        if case .grantFails = fault {
            throw SetupUIFailure.refused
        }
        return Self.tokenResponse(scope: TailscaleClient.writeScope)
    }

    /// Whether the first token request arrived: a test that needs the first
    /// run inside the session waits for this before it starts a second run.
    func sawProbe() -> Bool {
        calls >= 1
    }

    private static func tokenResponse(scope: String?) -> HTTPResponse {
        var text = "{\"access_token\":\"fake-session-token\""
        if let scope {
            text += ",\"scope\":\"" + scope + "\""
        }
        text += "}"
        return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
    }
}

@MainActor
private final class RecordingPasteboard: PasteboardClearing {
    private(set) var clears = 0

    func clearContents() {
        clears += 1
    }
}

/// SetupCloseFlag records whether the awaited window close came back, so a
/// bounded wait that timed out can stop the test before it hangs on the same
/// close again (review 5, S1).
@MainActor
private final class SetupCloseFlag {
    private(set) var returned = false

    func markReturned() {
        returned = true
    }

    func didReturn() -> Bool {
        returned
    }
}

@MainActor
private func makeSetupModel(
    fault: SetupUIFault = .none,
    body: SetupBody,
    pasteboard: RecordingPasteboard,
    configured: Bool = false,
    gate: SetupUIGate? = nil,
    sheet: CancellableSheetGate? = nil
) -> SetupModel {
    let session = SetupSession(
        owner: SetupUIOwner(fault: fault),
        auth: SetupUIAuthenticator(setupFault: fault, sheet: sheet),
        signer: SetupUISigner(fault: fault),
        keys: SetupUIKeyMaker(fault: fault),
        secrets: SetupUIWriter(fault: fault),
        state: SetupUIState(fault: fault, configured: configured),
        tailscale: TailscaleClient(transport: SetupUIHTTP(fault: fault, gate: gate))
    )
    return SetupModel(
        session: session,
        body: body,
        pasteboard: pasteboard
    )
}

@MainActor
private func makeDefaultModel(pasteboard: RecordingPasteboard) -> SetupModel {
    makeSetupModel(
        fault: .none,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
        pasteboard: pasteboard
    )
}

/// The transport that refuses exactly one run's grant: the first call (run
/// one's probe) succeeds, the second (run one's grant) fails, and every call
/// after that succeeds — so the first run refuses tokenFailed and the retry
/// succeeds.
private actor SetupUIRetryHTTP: Transport {
    private var calls = 0

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        calls += 1
        if calls == 2 {
            throw TailscaleError.badBody
        }
        let text = "{\"access_token\":\"fake-retry-token\",\"scope\":\"" + TailscaleClient.writeScope + "\"}"
        return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
    }
}

@MainActor
private func makeRetryModel(pasteboard: RecordingPasteboard) -> SetupModel {
    let session = SetupSession(
        owner: SetupUIOwner(fault: .none),
        auth: SetupUIAuthenticator(setupFault: .none),
        signer: SetupUISigner(fault: .none),
        keys: SetupUIKeyMaker(fault: .none),
        secrets: SetupUIWriter(fault: .none),
        state: SetupUIState(fault: .none, configured: false),
        tailscale: TailscaleClient(transport: SetupUIRetryHTTP())
    )
    return SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
        pasteboard: pasteboard
    )
}

final class SetupModelTests: XCTestCase {
    func testEveryRefusalHasAMessage() {
        var seen: Set<String> = []
        for refusal in SetupMessage.allRefusals {
            let text = SetupMessage.text(for: refusal)
            XCTAssertFalse(text.isEmpty, "\(refusal) has an empty message")
            seen.insert(text)
        }
        XCTAssertEqual(seen.count, SetupMessage.allRefusals.count, "two setup refusals share one message")
    }

    /// API-001: each scope refusal says what happened, in its own sentence,
    /// and all three stay recoverable so the person can paste another client.
    @MainActor
    func testScopeRefusalsHaveTheirOwnMessagesAndStayRecoverable() {
        XCTAssertEqual(
            SetupMessage.text(for: .overScoped),
            "This OAuth client can do more than tailkeeper allows. Create a client with only Devices: Core write."
        )
        XCTAssertEqual(
            SetupMessage.text(for: .scopeMissing),
            "Tailscale's answer did not say what this OAuth client may do. Nothing was stored."
        )
        XCTAssertEqual(
            SetupMessage.text(for: .wrongScope),
            "This OAuth client's scope is not exactly Devices: Core write. Create a client with only that scope."
        )
        for refusal in [SetupRefusal.overScoped, .scopeMissing, .wrongScope] {
            XCTAssertTrue(SetupModel.isRecoverable(refusal), "\(refusal) ends the run instead of keeping the window up")
            XCTAssertTrue(SetupMessage.allRefusals.contains(refusal), "\(refusal) is not in the message table")
        }
    }

    /// The message the window shows is the refusal's own: a probe that names
    /// no scope never reads "can do more than tailkeeper allows".
    @MainActor
    func testScopeRefusalsReachTheWindowMessage() async {
        let pasteboard = RecordingPasteboard()
        let rows: [(fault: SetupUIFault, refusal: SetupRefusal)] = [
            (.probeOverScoped, .overScoped),
            (.probeScopeMissing, .scopeMissing),
            (.probeWrongScope, .wrongScope),
        ]
        for row in rows {
            let model = makeSetupModel(
                fault: row.fault,
                body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
                pasteboard: pasteboard
            )
            model.clientID = setupUIClientID
            model.secret = setupUIPasteSecret

            await model.setUp()

            XCTAssertEqual(model.refusal, row.refusal)
            XCTAssertEqual(model.message, SetupMessage.text(for: row.refusal), "\(row.refusal): the window showed another message")
            XCTAssertFalse(model.finished, "\(row.refusal): the window closed instead of staying up for a retry")
        }
    }

    /// One row per refusal: the model records the refusal and the finished
    /// state the window runner waits on. A recoverable refusal keeps the
    /// window up (finished stays false) so the person can fix the paste, the
    /// tags or the client and try again; every other refusal, and the window
    /// close, finishes the run (review 2, I4 window side).
    @MainActor
    func testSetupRefusalTableSetsRefusalAndFinishedState() async {
        let pasteboard = RecordingPasteboard()
        let rows: [(fault: SetupUIFault, refusal: SetupRefusal, finished: Bool, configured: Bool)] = [
            (fault: .none, refusal: .badPaste, finished: false, configured: false),
            (fault: .ownerRefuses, refusal: .notAuthenticated, finished: false, configured: false),
            (fault: .probeFails, refusal: .tokenFailed, finished: false, configured: false),
            (fault: .probeOverScoped, refusal: .overScoped, finished: false, configured: false),
            (fault: .probeScopeMissing, refusal: .scopeMissing, finished: false, configured: false),
            (fault: .probeWrongScope, refusal: .wrongScope, finished: false, configured: false),
            (fault: .storeFails, refusal: .storeFailed, finished: true, configured: false),
            (fault: .keysFail, refusal: .keysFailed, finished: true, configured: false),
            (fault: .testDenied, refusal: .testDenied, finished: false, configured: false),
            (fault: .badSignature, refusal: .proofFailed, finished: false, configured: false),
            (fault: .saveFails, refusal: .stateUnsaved, finished: true, configured: false),
            (fault: .none, refusal: .epochTooOld, finished: true, configured: false),
            (fault: .none, refusal: .alreadyConfigured, finished: true, configured: true),
        ]
        for row in rows {
            let body = row.refusal == .epochTooOld
                ? SetupBody(epoch: securityEpoch - 1, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID)
                : SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID)
            let model = makeSetupModel(
                fault: row.fault,
                body: body,
                pasteboard: pasteboard,
                configured: row.configured
            )
            model.clientID = row.refusal == .badPaste ? "" : setupUIClientID
            model.secret = row.refusal == .badPaste ? "" : setupUIPasteSecret

            await model.setUp()

            XCTAssertEqual(model.refusal, row.refusal, "\(row.refusal): the model did not record the refusal")
            XCTAssertEqual(
                model.finished,
                row.finished,
                "\(row.refusal): the finished state is wrong for this refusal"
            )
        }
    }

    /// A second setUp while the first is still inside the session meets the
    /// in-progress refusal, and it finishes the second run (review 2, M2).
    /// The first run is parked in the transport's gate before the second one
    /// starts, so the in-progress flag is already set.
    @MainActor
    func testConcurrentSetUpRefusesInProgressAndFinishes() async {
        let pasteboard = RecordingPasteboard()
        let gate = SetupUIGate()
        let http = SetupUIHTTP(fault: .none, gate: gate)
        let session = SetupSession(
            owner: SetupUIOwner(fault: .none),
            auth: SetupUIAuthenticator(setupFault: .none),
            signer: SetupUISigner(fault: .none),
            keys: SetupUIKeyMaker(fault: .none),
            secrets: SetupUIWriter(fault: .none),
            state: SetupUIState(fault: .none, configured: false),
            tailscale: TailscaleClient(transport: http)
        )
        let model = SetupModel(
            session: session,
            body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
            pasteboard: pasteboard
        )
        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret

        let first = Task { await model.setUp() }
        while !(await http.sawProbe()) {
            await Task.yield()
        }
        await model.setUp()

        XCTAssertEqual(model.refusal, .inProgress, "the second run refuses while the first is inside the session")
        XCTAssertTrue(model.finished, "the in-progress refusal finishes the second run")

        await gate.release()
        await first.value
        XCTAssertFalse(model.publicKeys.isEmpty, "the first run still succeeds and returns its keys")
        XCTAssertEqual(model.message, SetupModel.successMessage, "the first run reports success")
        XCTAssertTrue(model.finished)
    }

    @MainActor
    func testSuccessfulSetUpFinishesWithKeysAndNoRefusal() async {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)
        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret

        await model.setUp()

        XCTAssertNil(model.refusal)
        XCTAssertTrue(model.finished, "a successful setup finishes the run")
        XCTAssertFalse(model.publicKeys.isEmpty, "the public keys travel back to the host loop")
        XCTAssertEqual(model.message, SetupModel.successMessage)
    }

    /// Review 2, I4: closing the window finishes the run with the cancelled
    /// refusal, so the runner stops waiting. (Edited in the fix round: the
    /// close now cancels the owned run and waits for its undo, so it is
    /// awaited — review 4, D-I1.)
    @MainActor
    func testWindowCloseFinishesWithCancelledRefusal() async {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)

        await model.windowClosed()

        XCTAssertEqual(model.refusal, .cancelled)
        XCTAssertTrue(model.finished)
    }

    @MainActor
    func testPasteClearsPasteboard() async throws {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)

        // Edited in the fix round: didPaste now takes the text the edit
        // inserts — the field editor's replacement string — so a paste is
        // anything that inserts more than one character (review 4, D-I2).
        model.didPaste(.clientID, inserted: setupUIClientID)
        model.didPaste(.secret, inserted: setupUIPasteSecret)

        XCTAssertEqual(pasteboard.clears, 2, "a paste landing in either field clears the pasteboard at once")
    }

    /// Review 2, M3: a single keystroke must not clear the pasteboard.
    /// (Edited in the fix round: the model's hook takes the inserted text.)
    @MainActor
    func testKeystrokeDoesNotClearPasteboard() {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)

        model.didPaste(.clientID, inserted: "k")
        model.didPaste(.clientID, inserted: "1")
        model.didPaste(.secret, inserted: "s")

        XCTAssertEqual(pasteboard.clears, 0, "typing one character at a time never clears the pasteboard")
    }

    func testTokenFailedTextTellsThePersonToCheckTheTags() {
        XCTAssertEqual(
            SetupMessage.text(for: .tokenFailed),
            "Tailscale did not give a token for these tags. Check the client's tags."
        )
    }

    func testAlreadyConfiguredTextPointsAtSettings() {
        XCTAssertEqual(
            SetupMessage.text(for: .alreadyConfigured),
            "Changes are already set up on this Mac. Remove them in settings first."
        )
    }

    /// Final review F1, M5: a failed undo names the way out — Remove in the
    /// settings window — and ends the run instead of waiting for a retry.
    @MainActor
    func testUndoIncompleteTextNamesRemoveAndEndsTheRun() {
        XCTAssertEqual(
            SetupMessage.text(for: .undoIncomplete),
            "Setup did not finish and could not remove what it stored. Open settings and use Remove."
        )
        XCTAssertFalse(SetupModel.isRecoverable(.undoIncomplete), "undoIncomplete kept the window up for a retry")
    }

    /// Review 4, D-I1: closing the window during the test-approval sheet
    /// cancels the run the model owns, undoes the stored secret and the keys,
    /// and answering the sheet afterwards changes nothing.
    @MainActor
    func testWindowCloseDuringSetupUndoesSecretAndKeys() async throws {
        let pasteboard = RecordingPasteboard()
        let sheet = CancellableSheetGate()
        let writer = SetupUIWriter(fault: .none)
        let keyMaker = SetupUIKeyMaker(fault: .none)
        let state = SetupUIState(fault: .none, configured: false)
        let session = SetupSession(
            owner: SetupUIOwner(fault: .none),
            auth: SetupUIAuthenticator(setupFault: .none, sheet: sheet),
            signer: SetupUISigner(fault: .none),
            keys: keyMaker,
            secrets: writer,
            state: state,
            tailscale: TailscaleClient(transport: SetupUIHTTP(fault: .none))
        )
        let model = SetupModel(
            session: session,
            body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
            pasteboard: pasteboard
        )
        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret

        let run = Task { await model.setUp() }
        let deadline = Date().addingTimeInterval(5)
        while await sheet.holdCount < 1, Date() < deadline {
            await Task.yield()
        }
        let storedBefore = await writer.storedCount
        XCTAssertEqual(storedBefore, 1, "the secret was not stored before the test-approval sheet")

        // Edited in fix round 3 (review 5, S1): the close is awaited under a
        // bounded wait — XCTest's async fulfillment, the 10 s bound the
        // XCTWaiter form would give but is unavailable from async contexts —
        // so a regression that parks the close forever fails this test in 10 s
        // instead of hanging the whole run.
        let closeFlag = SetupCloseFlag()
        let closeReturned = expectation(description: "windowClosed returned")
        let close = Task {
            await model.windowClosed()
            closeFlag.markReturned()
            closeReturned.fulfill()
        }
        await fulfillment(of: [closeReturned], timeout: 10)
        guard await closeFlag.didReturn() else {
            XCTFail("the window close hung instead of finishing the run")
            return
        }
        await close.value

        XCTAssertEqual(model.refusal, .cancelled, "the close did not finish the run as cancelled")
        XCTAssertTrue(model.finished, "the close did not finish the run")
        let removed = await writer.removed
        XCTAssertEqual(removed, [setupUITailnetID], "the close left the stored secret behind")
        let deletes = keyMaker.deletions
        XCTAssertEqual(deletes, 1, "the close left the created keys behind")
        let configured = await state.configured
        XCTAssertFalse(configured, "the close left the helper configured")

        await sheet.release()
        let removedAfter = await writer.removed
        XCTAssertEqual(removedAfter, [setupUITailnetID], "answering the sheet after the close changed the undo")
        let deletesAfter = keyMaker.deletions
        XCTAssertEqual(deletesAfter, 1, "answering the sheet after the close deleted the keys again")
        let configuredAfter = await state.configured
        XCTAssertFalse(configuredAfter, "answering the sheet after the close configured the helper")
        XCTAssertEqual(model.refusal, .cancelled, "a late answer changed the refusal the close reported")
        await run.value
    }

    /// Review 4, D-I1: a run that reports after the close is ignored — the
    /// model keeps the cancelled refusal and its finished state.
    @MainActor
    func testLateResultAfterCloseIsIgnored() async {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)

        await model.windowClosed()

        XCTAssertEqual(model.refusal, .cancelled, "the close did not report the cancelled refusal")
        XCTAssertTrue(model.finished, "the close did not finish the run")

        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret
        await model.setUp()

        XCTAssertEqual(model.refusal, .cancelled, "a result after the close overwrote the cancelled refusal")
        XCTAssertTrue(model.finished, "a result after the close changed the finished state")
        XCTAssertTrue(model.publicKeys.isEmpty, "a result after the close delivered its keys")
        XCTAssertNotEqual(model.message, SetupModel.successMessage, "a result after the close reported success")
    }

    /// Review 4, D-I2: a paste that replaces the whole field — select all,
    /// then paste the same or a shorter length — is still a paste, so the
    /// pasteboard must clear again. The model sees the inserted text, not the
    /// field's length, so the same-length replace is detected.
    @MainActor
    func testReplacePasteClearsPasteboard() {
        let pasteboard = RecordingPasteboard()
        let model = makeDefaultModel(pasteboard: pasteboard)

        model.didPaste(.clientID, inserted: "abcd")
        model.didPaste(.clientID, inserted: "wxyz")
        model.didPaste(.secret, inserted: "not-a-real-client-secret")

        XCTAssertEqual(pasteboard.clears, 3, "a replace-paste of the same length did not clear the pasteboard")
    }

    /// Final F2, M-4 survivor M6: a successful retry clears the earlier
    /// refusal — a window that retried after a recoverable refusal must not
    /// keep answering refused. And VIGIL SEC-001: the pasted credentials
    /// survive a recoverable refusal (the retry needs them) and are gone
    /// once the run is over.
    @MainActor
    func testASuccessfulRetryClearsTheEarlierRefusal() async {
        let pasteboard = RecordingPasteboard()
        let model = makeRetryModel(pasteboard: pasteboard)
        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret

        await model.setUp()
        XCTAssertEqual(model.refusal, .tokenFailed, "the first run did not refuse tokenFailed")
        XCTAssertTrue(model.clientID == setupUIClientID, "a recoverable refusal cleared the client ID the retry needs")
        XCTAssertTrue(model.secret == setupUIPasteSecret, "a recoverable refusal cleared the secret the retry needs")

        await model.setUp()
        XCTAssertNil(model.refusal, "a successful retry kept the earlier refusal")
        XCTAssertEqual(model.message, SetupModel.successMessage, "the retry did not report success")
        XCTAssertEqual(model.clientID, "", "the pasted client ID outlived the finished setup")
        XCTAssertEqual(model.secret, "", "the pasted secret outlived the finished setup")
    }

    /// VIGIL SEC-001: a non-recoverable refusal ends the run, so the pasted
    /// credentials are cleared with it.
    @MainActor
    func testANonRecoverableRefusalClearsTheCredentials() async {
        let pasteboard = RecordingPasteboard()
        let model = makeSetupModel(
            fault: .storeFails,
            body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: setupUITailnetID),
            pasteboard: pasteboard
        )
        model.clientID = setupUIClientID
        model.secret = setupUIPasteSecret

        await model.setUp()
        XCTAssertEqual(model.refusal, .storeFailed, "the run did not refuse storeFailed")
        XCTAssertTrue(model.finished, "storeFailed is not recoverable; the run must finish")
        XCTAssertEqual(model.clientID, "", "the pasted client ID outlived the failed run")
        XCTAssertEqual(model.secret, "", "the pasted secret outlived the failed run")
    }
}
