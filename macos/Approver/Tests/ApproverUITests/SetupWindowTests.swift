// The setup window through its real controller (review 2, I4 window side and
// M3, review 3, I8): the secret field is a secure text field, a paste clears
// the pasteboard while a keystroke does not, and closing the window finishes
// the run with the cancelled refusal. Each test skips with a reason when no
// window server session is available.

import AppKit
import ApproverCore
import CryptoKit
import Foundation
import XCTest

@testable import ApproverUI

private let setupWindowFakeClientID = "k1234567890abcdef"
private let setupWindowFakePasteSecret = "not-a-real-client-secret"

/// The key the success path proves with: createKeys returns its public point
/// and the signer signs with it, so the session's CryptoKit check passes
/// (the same shape SetupModelTests uses).
private let setupWindowProofKey = P256.Signing.PrivateKey()

private struct SetupWindowGoodSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        Array(try setupWindowProofKey.signature(for: Data(message)).derRepresentation)
    }
}

private struct SetupWindowGoodKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, Array(setupWindowProofKey.publicKey.x963Representation))]
    }

    func deleteKeys() {}
}

private actor SetupWindowGoodHTTP: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        let text = "{\"access_token\":\"fake-window-token\",\"scope\":\"" + TailscaleClient.writeScope + "\"}"
        return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
    }
}

@MainActor
private final class SetupWindowPasteboard: PasteboardClearing {
    private(set) var clears = 0

    func clearContents() {
        clears += 1
    }
}

private struct SetupWindowOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct SetupWindowAuthenticator: Authenticator {
    var touchIDAvailable: Bool { false }
    var biometryUsable: Bool { false }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        .passcode
    }
}

private struct SetupWindowSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        [0x30, 0x01]
    }
}

private struct SetupWindowKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, [UInt8](repeating: 0x04, count: 65))]
    }

    func deleteKeys() throws {}
}

private actor SetupWindowWriter: SecretWriter {
    func store(tailnetID: String, clientID: String, secret: String) async throws {}
    func remove(tailnetID: String) async throws {}
}

private actor SetupWindowState: StateStore {
    func load() async throws -> HelperState {
        var helper = HelperState()
        helper.configured = false
        return helper
    }

    func save(_ state: HelperState) async throws {}
}

private struct SetupWindowTransport: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        throw TailscaleError.badBody
    }
}

private actor SetupWindowGatedHTTP: Transport {
    private(set) var requestCount = 0
    private var released = false
    private var waiting: [CheckedContinuation<HTTPResponse, Error>] = []

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requestCount += 1
        if released {
            throw TailscaleError.badBody
        }
        return try await withCheckedThrowingContinuation { continuation in
            waiting.append(continuation)
        }
    }

    func releaseWithFailure() {
        released = true
        let pending = waiting
        waiting.removeAll()
        for continuation in pending {
            continuation.resume(throwing: TailscaleError.badBody)
        }
    }
}

@MainActor
private final class RecordingActivator: AppActivating {
    private(set) var activateCount = 0

    func activate() {
        activateCount += 1
    }
}

@MainActor
private func makeSetupController(
    activator: any AppActivating = SystemActivator()
) -> (SetupWindowController, SetupWindowPasteboard) {
    let pasteboard = SetupWindowPasteboard()
    let session = SetupSession(
        owner: SetupWindowOwner(),
        auth: SetupWindowAuthenticator(),
        signer: SetupWindowSigner(),
        keys: SetupWindowKeyMaker(),
        secrets: SetupWindowWriter(),
        state: SetupWindowState(),
        tailscale: TailscaleClient(transport: SetupWindowTransport())
    )
    let model = SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
    return (SetupWindowController(model: model, activator: activator), pasteboard)
}

/// A controller whose session succeeds end to end: the transport answers a
/// well-scoped token, the signer signs with the key createKeys returned, and
/// the state store saves. The window-side tests for a finished run use it.
@MainActor
private func makeSucceedingController(
    activator: any AppActivating = SystemActivator()
) -> (SetupWindowController, SetupWindowPasteboard) {
    let pasteboard = SetupWindowPasteboard()
    let session = SetupSession(
        owner: SetupWindowOwner(),
        auth: SetupWindowAuthenticator(),
        signer: SetupWindowGoodSigner(),
        keys: SetupWindowGoodKeyMaker(),
        secrets: SetupWindowWriter(),
        state: SetupWindowState(),
        tailscale: TailscaleClient(transport: SetupWindowGoodHTTP())
    )
    let model = SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
    return (SetupWindowController(model: model, activator: activator), pasteboard)
}

@MainActor
private func makeGatedController(
    transport: SetupWindowGatedHTTP,
    activator: any AppActivating = SystemActivator()
) -> SetupWindowController {
    let pasteboard = SetupWindowPasteboard()
    let session = SetupSession(
        owner: SetupWindowOwner(),
        auth: SetupWindowAuthenticator(),
        signer: SetupWindowSigner(),
        keys: SetupWindowKeyMaker(),
        secrets: SetupWindowWriter(),
        state: SetupWindowState(),
        tailscale: TailscaleClient(transport: transport)
    )
    let model = SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
    return SetupWindowController(model: model, activator: activator)
}

final class SetupWindowTests: XCTestCase {
    /// Final F2, I-3: without a display the window tests cannot say anything,
    /// so CI must not read a skip as a pass. When the environment asks for a
    /// window session, a missing one is a failure, not a skip.
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            if ProcessInfo.processInfo.environment["APPROVER_REQUIRE_WINDOW"] == "1" {
                XCTFail("APPROVER_REQUIRE_WINDOW=1, but no window server session is available")
            }
            throw XCTSkip("no window server session is available, so no window can be created")
        }
    }

    /// R4: the secret field never shows or echoes what was pasted into it.
    @MainActor
    func testSecretFieldIsSecureTextEntry() throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()

        XCTAssertTrue(type(of: controller.secretField) == NSSecureTextField.self, "the secret field is a secure text field")
        XCTAssertTrue(controller.secretField.cell is NSSecureTextFieldCell, "secure event input is on")
    }

    // Review 5, E-C1: the old tests called `controller.textView(_:shouldChange
    // TextIn:replacementString:)` and `controlTextDidBeginEditing` directly,
    // which neither drives real AppKit editing nor reaches the secure field's
    // own field editor — the very thing the delegate swap broke. These five
    // tests replace that test and edit through the real window:
    // makeFirstResponder installs the field editor, insertText with a
    // replacement range performs the edit. (Edited in the final round: the
    // one-argument insertText(_:), deprecated for years, is replaced with the
    // current insertText(_:replacementRange:) — the gate forbids compiler
    // warnings, and both forms drive the same editing path.)

    /// Review 5, E-C1: the first edit of the real secret field must not raise.
    /// The delegate-swap controller claimed the secure field editor's delegate
    /// in controlTextDidBeginEditing, and AppKit raised
    /// NSInternalInconsistencyException ("NSSecureTextFieldCell is not secure
    /// because the secure field editor's delegate must be an
    /// NSSecureTextField") the moment editing began, so this test failed by
    /// crashing before the fix.
    @MainActor
    func testRealSecretFieldEditDoesNotRaise() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        editor.insertText(setupWindowFakePasteSecret, replacementRange: editor.selectedRange())

        XCTAssertEqual(controller.secretField.stringValue, setupWindowFakePasteSecret, "the edit landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a paste into the secret field cleared the pasteboard")
    }

    /// Review 2, M3 through the real window: typing one character at a time
    /// into the client field and into the secret field never clears the
    /// pasteboard (review 5, E-C1 — the controller sees the change through
    /// controlTextDidChange and diffs it against the field's previous text,
    /// and a keystroke inserts one character). Both fields are edited so the
    /// test reaches the secure field editor the delegate swap broke.
    @MainActor
    func testTypingDoesNotClearPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.clientField)
        let clientEditor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        for character in setupWindowFakeClientID {
            clientEditor.insertText(String(character), replacementRange: clientEditor.selectedRange())
        }

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        for character in "not-a-secret" {
            secretEditor.insertText(String(character), replacementRange: secretEditor.selectedRange())
        }

        XCTAssertEqual(controller.clientField.stringValue, setupWindowFakeClientID, "the keystrokes landed in the client field")
        XCTAssertEqual(controller.secretField.stringValue, "not-a-secret", "the keystrokes landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 0, "typing one character at a time never clears the pasteboard")
    }

    /// Review 4, R4 through the real window: a paste into either field clears
    /// the pasteboard at once (review 5, E-C1).
    @MainActor
    func testPasteClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.clientField)
        let clientEditor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        clientEditor.insertText(setupWindowFakeClientID, replacementRange: clientEditor.selectedRange())
        XCTAssertEqual(pasteboard.clears, 1, "a paste into the client field cleared the pasteboard at once")

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        secretEditor.insertText(setupWindowFakePasteSecret, replacementRange: secretEditor.selectedRange())
        XCTAssertEqual(pasteboard.clears, 2, "a paste into the secret field cleared the pasteboard too")
    }

    /// Review 5, D2: a paste that inserts exactly two characters — the
    /// smallest paste the old two-character-difference check missed — clears
    /// the pasteboard (review 5, E-C1). It lands in the secret field, so the
    /// test reaches the secure field editor the delegate swap broke.
    @MainActor
    func testTwoCharacterPasteClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        editor.insertText("ab", replacementRange: editor.selectedRange())

        XCTAssertEqual(controller.secretField.stringValue, "ab", "the paste landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a two-character paste cleared the pasteboard")
    }

    /// Review 4, D-I2 through the real window: select all, then paste the
    /// same length — the field's length never grows, so only the inserted
    /// text can tell a paste from a keystroke; the prefix and suffix diff
    /// yields the whole replacement and clears the pasteboard (review 5,
    /// E-C1). It runs on the secret field, so the test reaches the secure
    /// field editor the delegate swap broke.
    @MainActor
    func testReplacePasteOfSameLengthClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        for character in "abcd" {
            editor.insertText(String(character), replacementRange: editor.selectedRange())
        }
        XCTAssertEqual(pasteboard.clears, 0, "typing the field's first content never clears the pasteboard")

        editor.selectAll(nil)
        editor.insertText("wxyz", replacementRange: editor.selectedRange())

        XCTAssertEqual(controller.secretField.stringValue, "wxyz", "the replace landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a select-all replace-paste of the same length cleared the pasteboard")
    }

    /// Review 2, I4: closing the setup window finishes the run with the
    /// cancelled refusal, so the runner never waits on a closed window. The
    /// close is awaited because it waits for the owned run's undo (review 4,
    /// D-I1).
    @MainActor
    func testClosingTheSetupWindowFinishesWithCancelledRefusal() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        _ = controller.window

        controller.window?.performClose(nil)
        for _ in 0..<100 where !controller.model.finished {
            await Task.yield()
        }

        XCTAssertEqual(controller.model.refusal, .cancelled, "the close is the cancelled refusal")
        XCTAssertTrue(controller.model.finished, "the close finishes the run")
    }

    /// Review 4, D-I5: the setup window activates the app when it is shown,
    /// through the injected activator.
    @MainActor
    func testShowingTheSetupWindowActivatesTheApp() throws {
        try Self.requireWindowSession()
        let recorder = RecordingActivator()
        let (controller, _) = makeSetupController(activator: recorder)
        _ = controller.window

        controller.showWindow(nil)

        XCTAssertEqual(recorder.activateCount, 1, "the setup window did not activate the app when shown")
    }

    /// Final F2, M-4 survivor U5: the status label shows the model's message
    /// — the refusal's plain text, not nothing.
    @MainActor
    func testTheStatusLabelShowsTheModelsMessage() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        var shown = false
        for _ in 0..<300 {
            if !controller.statusLabel.stringValue.isEmpty {
                shown = true
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(shown, "the status label stayed empty after the run refused")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupMessage.text(for: .tokenFailed))
    }

    /// Final F2, M-5 and VIGIL SEC-001: once the run is finished, Set up
    /// stays disabled and both fields are cleared — the pasted client ID and
    /// the secret live nowhere once setup ended.
    @MainActor
    func testAFinishedRunClearsBothFieldsAndDisablesSetUp() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSucceedingController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret
        XCTAssertTrue(controller.setUpButton.isEnabled, "Set up starts enabled")

        controller.setUpButton.performClick(nil)
        var finished = false
        for _ in 0..<300 {
            if controller.model.finished {
                finished = true
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(finished, "the succeeding run never finished")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up was re-enabled after the run finished")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client ID stayed in the field after setup ended")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret stayed in the field after setup ended")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupModel.successMessage)
    }

    /// Final F2, I-1: ⌘Q with the setup window open routes to the model's own
    /// close path — the owned run is cancelled and the run finishes with the
    /// cancelled refusal — and the launch would not terminate.
    /// (Edited in the fix round, final re-check G, item 3: the old shape
    /// posted a real ⌘Q — whose menu action is NSApplication.terminate — and
    /// ended with app.terminate(nil), so a terminate-now regression killed
    /// the whole test process mid-bundle with a green run instead of failing
    /// an assertion. The Quit is now driven through the router directly:
    /// applicationShouldTerminate must come back cancelled and the routed
    /// close must finish the run with the cancelled refusal, under an
    /// XCTWaiter with a ten-second timeout. The now-unused installQuitMenu
    /// and postCommandQ helpers are removed.)
    @MainActor
    func testCommandQRoutesSetupToTheCancelledRefusalWithoutTerminating() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousDelegate = app.delegate
        defer { app.delegate = previousDelegate }
        let router = TerminationRouter()
        app.delegate = router

        let (controller, _) = makeSetupController()
        let model = controller.model
        router.route { Task { await model.windowClosed() } }
        controller.showWindow(nil)

        XCTAssertEqual(
            router.applicationShouldTerminate(app), .terminateCancel,
            "the Quit route did not cancel the termination"
        )
        let finished = XCTestExpectation(description: "the routed close finished the setup run")
        let watcher = Task {
            while !model.finished {
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            finished.fulfill()
        }
        let result = await XCTWaiter().fulfillment(of: [finished], timeout: 10)
        XCTAssertEqual(result, .completed, "the routed close never finished the setup run within ten seconds")
        XCTAssertTrue(model.finished, "the routed close did not finish the setup run")
        XCTAssertEqual(model.refusal, .cancelled, "the routed close did not answer the cancelled refusal")
        watcher.cancel()
    }

    /// Regression for the @MainActor task-hop race: polling `model.finished`
    /// with tight `Task.yield()` calls must immediately observe cleared fields,
    /// the disabled button, and the success message.
    @MainActor
    func testFinishedRunClearsFieldsSynchronouslyBeforeMainActorHops() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSucceedingController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while !controller.model.finished, Date() < deadline {
            await Task.yield()
        }

        XCTAssertTrue(controller.model.finished, "the succeeding run never finished")
        XCTAssertEqual(controller.model.clientID, "", "the client ID stayed in the model after setup ended")
        XCTAssertEqual(controller.model.secret, "", "the secret stayed in the model after setup ended")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up was re-enabled after the run finished")
        XCTAssertFalse(controller.clientField.isEnabled, "client field stayed enabled after setup ended")
        XCTAssertFalse(controller.secretField.isEnabled, "secret field stayed enabled after setup ended")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client ID stayed in the field after setup ended")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret stayed in the field after setup ended")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupModel.successMessage)
    }

    /// A recoverable refusal syncs the status text, keeps both fields for the
    /// retry, and re-enables Set up and the fields synchronously on @MainActor.
    /// The trailing replace-paste checks end-to-end paste clearing after the
    /// retry re-enables the field (controlTextDidBeginEditing also snapshots
    /// previousText when editing resumes).
    @MainActor
    func testRecoverableRefusalReEnablesSetUpAndKeepsFields() async throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while controller.model.refusal == nil, Date() < deadline {
            await Task.yield()
        }

        XCTAssertEqual(controller.model.refusal, .tokenFailed)
        XCTAssertFalse(controller.model.finished, "a recoverable refusal must not finish the run")
        XCTAssertTrue(controller.setUpButton.isEnabled, "Set up stayed disabled after a recoverable refusal")
        XCTAssertTrue(controller.clientField.isEnabled, "client field stayed disabled after a recoverable refusal")
        XCTAssertTrue(controller.secretField.isEnabled, "secret field stayed disabled after a recoverable refusal")
        XCTAssertEqual(controller.clientField.stringValue, setupWindowFakeClientID)
        XCTAssertEqual(controller.secretField.stringValue, setupWindowFakePasteSecret)
        XCTAssertEqual(controller.statusLabel.stringValue, SetupMessage.text(for: .tokenFailed))

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        editor.selectAll(nil)
        editor.insertText("different-secret-of-same", replacementRange: editor.selectedRange())
        XCTAssertEqual(controller.secretField.stringValue, "different-secret-of-same")
        XCTAssertEqual(pasteboard.clears, 1, "a replace-paste after a recoverable refusal did not clear the pasteboard")
    }

    /// Cancelling after a recoverable refusal clears credentials from both the
    /// model and the fields, disables controls, and shows the cancelled text.
    @MainActor
    func testCancelAfterRecoverableRefusalClearsModelAndWindowCredentials() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while controller.model.refusal == nil, Date() < deadline {
            await Task.yield()
        }
        XCTAssertEqual(controller.model.refusal, .tokenFailed)
        XCTAssertEqual(controller.model.clientID, setupWindowFakeClientID)
        XCTAssertEqual(controller.model.secret, setupWindowFakePasteSecret)

        await controller.model.cancelRunning()

        XCTAssertTrue(controller.model.finished, "cancelRunning must finish the run")
        XCTAssertEqual(controller.model.refusal, .cancelled)
        XCTAssertEqual(controller.model.clientID, "", "the client ID stayed in the model after cancel")
        XCTAssertEqual(controller.model.secret, "", "the secret stayed in the model after cancel")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up stayed enabled after cancellation")
        XCTAssertFalse(controller.clientField.isEnabled, "client field stayed enabled after cancel")
        XCTAssertFalse(controller.secretField.isEnabled, "secret field stayed enabled after cancel")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client ID stayed in the field after cancel")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret stayed in the field after cancel")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupMessage.text(for: .cancelled))
    }

    /// Cancelling an in-flight run blocks restarting while closing, clears
    /// model and window credentials, disables controls, and shows cancelled.
    @MainActor
    func testCancellingInFlightRunClearsCredentialsAndBlocksRestart() async throws {
        try Self.requireWindowSession()
        let transport = SetupWindowGatedHTTP()
        let controller = makeGatedController(transport: transport)
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while await transport.requestCount < 1, Date() < deadline {
            await Task.yield()
        }
        let sentBeforeCancel = await transport.requestCount
        XCTAssertEqual(sentBeforeCancel, 1, "the setup run never reached the transport")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up stayed enabled while running")
        XCTAssertFalse(controller.clientField.isEnabled, "client field stayed enabled while running")
        XCTAssertFalse(controller.secretField.isEnabled, "secret field stayed enabled while running")

        let cancel = Task { await controller.model.cancelRunning() }
        let closeDeadline = Date().addingTimeInterval(5)
        while controller.model.canStart, Date() < closeDeadline {
            await Task.yield()
        }
        XCTAssertFalse(controller.model.canStart, "canStart stayed true after cancelRunning began")
        XCTAssertEqual(controller.model.clientID, "", "the model kept the client ID while closing")
        XCTAssertEqual(controller.model.secret, "", "the model kept the secret while closing")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client field kept text while closing")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret field kept text while closing")
        let restart = Task { await controller.model.setUp() }
        await Task.yield()
        await transport.releaseWithFailure()
        await restart.value
        await cancel.value

        let totalRequests = await transport.requestCount
        XCTAssertEqual(totalRequests, 1, "expected only the original in-flight request to reach the transport")
        XCTAssertTrue(controller.model.finished, "cancelRunning must finish the run")
        XCTAssertEqual(controller.model.refusal, .cancelled)
        XCTAssertEqual(controller.model.clientID, "", "the client ID stayed in the model after cancel")
        XCTAssertEqual(controller.model.secret, "", "the secret stayed in the model after cancel")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up stayed enabled after cancellation")
        XCTAssertFalse(controller.clientField.isEnabled, "client field stayed enabled after cancel")
        XCTAssertFalse(controller.secretField.isEnabled, "secret field stayed enabled after cancel")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client ID stayed in the field after cancel")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret stayed in the field after cancel")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupMessage.text(for: .cancelled))
    }

    /// windowWillClose begins closing synchronously on @MainActor: before any
    /// Task hop, canStart is false, any active field editor is ended, controls
    /// are disabled, and credentials are cleared in both model and window.
    @MainActor
    func testWindowWillCloseBeginsClosingAndClearsCredentialsSynchronously() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        let window = try XCTUnwrap(controller.window)
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret
        controller.model.clientID = setupWindowFakeClientID
        controller.model.secret = setupWindowFakePasteSecret
        window.makeFirstResponder(controller.secretField)

        controller.windowWillClose(Notification(name: NSWindow.willCloseNotification))

        XCTAssertFalse(controller.model.canStart, "windowWillClose did not block starts synchronously")
        XCTAssertEqual(controller.model.clientID, "", "model clientID stayed set on windowWillClose")
        XCTAssertEqual(controller.model.secret, "", "model secret stayed set on windowWillClose")
        XCTAssertEqual(controller.clientField.stringValue, "", "client field stayed set on windowWillClose")
        XCTAssertEqual(controller.secretField.stringValue, "", "secret field stayed set on windowWillClose")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up stayed enabled on windowWillClose")
        XCTAssertFalse(controller.clientField.isEnabled, "client field stayed enabled on windowWillClose")
        XCTAssertFalse(controller.secretField.isEnabled, "secret field stayed enabled on windowWillClose")
        XCTAssertNil(controller.secretField.currentEditor(), "secret field editor stayed active on windowWillClose")

        let deadline = Date().addingTimeInterval(5)
        while !controller.model.finished, Date() < deadline {
            await Task.yield()
        }
        XCTAssertTrue(controller.model.finished, "windowWillClose never finished the run")
        XCTAssertEqual(controller.model.refusal, .cancelled)
    }

    @MainActor
    func testSetupWindowUsesNormalLevelAndMovesToActiveSpace() throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController(activator: RecordingActivator())
        let window = try XCTUnwrap(controller.window)

        XCTAssertEqual(window.level, .normal, "the setup window stays at normal level for browser switching")
        XCTAssertTrue(
            window.collectionBehavior.contains(.moveToActiveSpace),
            "the setup window must move to the active Space"
        )
    }

    @MainActor
    func testReClickingSetUpWhileInFlightIsIgnored() async throws {
        try Self.requireWindowSession()
        let transport = SetupWindowGatedHTTP()
        let controller = makeGatedController(transport: transport)
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while await transport.requestCount < 1, Date() < deadline {
            await Task.yield()
        }
        let startedCount = await transport.requestCount
        guard startedCount >= 1 else {
            XCTFail("first setup click never reached the transport")
            await transport.releaseWithFailure()
            return
        }
        controller.setUpButton.performClick(nil)
        await Task.yield()
        let countWhileRunning = await transport.requestCount
        XCTAssertEqual(countWhileRunning, 1, "re-clicking Set up while running started a second request")
        XCTAssertFalse(controller.model.finished, "re-clicking finished the owning model early")
        XCTAssertNil(controller.model.refusal, "re-clicking recorded a refusal while in flight")
        XCTAssertEqual(controller.model.clientID, setupWindowFakeClientID)
        XCTAssertEqual(controller.model.secret, setupWindowFakePasteSecret)

        await transport.releaseWithFailure()
        let finishDeadline = Date().addingTimeInterval(5)
        while controller.model.refusal == nil, Date() < finishDeadline {
            await Task.yield()
        }
        XCTAssertEqual(controller.model.refusal, .tokenFailed)
        XCTAssertFalse(controller.model.finished)
        XCTAssertTrue(controller.setUpButton.isEnabled)
        XCTAssertTrue(controller.clientField.isEnabled)
        XCTAssertTrue(controller.secretField.isEnabled)
        let finalCount = await transport.requestCount
        XCTAssertEqual(finalCount, 1)
    }

    @MainActor
    func testWindowWillCloseClearsClientFieldEditorAndPreviousTextSynchronously() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        let window = try XCTUnwrap(controller.window)
        controller.secretField.stringValue = setupWindowFakePasteSecret
        controller.model.clientID = setupWindowFakeClientID
        controller.model.secret = setupWindowFakePasteSecret
        window.makeFirstResponder(controller.clientField)
        let editor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        editor.insertText(setupWindowFakeClientID, replacementRange: editor.selectedRange())
        XCTAssertFalse(controller.previousText.isEmpty, "editing did not populate previousText")

        controller.windowWillClose(Notification(name: NSWindow.willCloseNotification))

        XCTAssertNil(controller.clientField.currentEditor(), "client field editor stayed active on windowWillClose")
        XCTAssertTrue(controller.previousText.isEmpty, "previousText was not cleared on windowWillClose")
        let deadline = Date().addingTimeInterval(5)
        while !controller.model.finished, Date() < deadline {
            await Task.yield()
        }
        XCTAssertTrue(controller.model.finished)
    }

    @MainActor
    func testFinishedRunClearsPreviousText() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSucceedingController()
        let window = try XCTUnwrap(controller.window)
        controller.secretField.stringValue = setupWindowFakePasteSecret
        window.makeFirstResponder(controller.clientField)
        let editor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        editor.insertText(setupWindowFakeClientID, replacementRange: editor.selectedRange())
        XCTAssertFalse(controller.previousText.isEmpty)

        controller.setUpButton.performClick(nil)
        let deadline = Date().addingTimeInterval(5)
        while !controller.model.finished, Date() < deadline {
            await Task.yield()
        }
        XCTAssertTrue(controller.model.finished)
        XCTAssertTrue(controller.previousText.isEmpty, "previousText stayed populated after setup finished")
    }
}
