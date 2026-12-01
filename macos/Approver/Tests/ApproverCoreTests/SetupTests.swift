import Foundation
import XCTest

@testable import ApproverCore

private let setupTailnetID = "T1234CNTRL"
private let setupClientID = "kTestClient01"
private let setupSecret = "EXAMPLE-not-a-real-credential"
private let setupToken = "EXAMPLE-issued-token"
private let setupPasscodePoint = [UInt8](repeating: 0x04, count: 65)
private let setupBiometricPoint = [UInt8](repeating: 0x05, count: 65)

private enum SetupTestError: Error {
    case transportFailed
    case storeFailed
    case keysFailed
    case signFailed
}

/// SetupEventLog records the order of the setup's side effects. It is a class
/// with a lock, not an actor, so the synchronous key maker can write to it in
/// the order the session calls it.
private final class SetupEventLog: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []

    func append(_ event: String) {
        lock.lock()
        defer { lock.unlock() }
        events.append(event)
    }

    func recorded() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }
}

private final class SetupFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set(_ flag: Bool) {
        lock.lock()
        defer { lock.unlock() }
        value = flag
    }

    func get() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private struct SetupOwner: OwnerAuthenticator {
    let log: SetupEventLog?
    let denies: Bool

    init(log: SetupEventLog? = nil, denies: Bool = false) {
        self.log = log
        self.denies = denies
    }

    func authenticateOwner(reason: String) async throws {
        log?.append("owner")
        if denies { throw Denied() }
    }
}

private actor SetupAuthenticator: Authenticator {
    nonisolated let touchIDAvailable: Bool

    private let answer: KeyClass
    private let denies: Bool
    private let log: SetupEventLog?
    private let onApprove: (@Sendable () async -> Void)?
    private var reasons: [String] = []
    private var requirements: [Requirement] = []

    init(
        touchIDAvailable: Bool,
        answer: KeyClass = .passcode,
        denies: Bool = false,
        log: SetupEventLog? = nil,
        onApprove: (@Sendable () async -> Void)? = nil
    ) {
        self.touchIDAvailable = touchIDAvailable
        self.answer = answer
        self.denies = denies
        self.log = log
        self.onApprove = onApprove
    }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        reasons.append(reason)
        requirements.append(requirement)
        log?.append("approve")
        if let onApprove { await onApprove() }
        if denies { throw Denied() }
        return answer
    }

    func recordedReasons() -> [String] {
        reasons
    }

    func recordedRequirements() -> [Requirement] {
        requirements
    }
}

private actor SetupSigner: Signer {
    private let fails: Bool
    private let log: SetupEventLog?
    private var messages: [[UInt8]] = []
    private var classes: [KeyClass] = []

    init(fails: Bool = false, log: SetupEventLog? = nil) {
        self.fails = fails
        self.log = log
    }

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        messages.append(message)
        classes.append(keyClass)
        log?.append("sign")
        if fails { throw SetupTestError.signFailed }
        return [0x30, 0x01]
    }

    func recordedMessages() -> [[UInt8]] {
        messages
    }

    func recordedKeyClasses() -> [KeyClass] {
        classes
    }
}

/// The key maker the session drives: it records the biometric flag, returns
/// key P always and key B only when the flag is set, and counts the deletions
/// an undo asks for.
private final class SetupKeyMaker: KeyMaker, @unchecked Sendable {
    private let lock = NSLock()
    private let fails: Bool
    private let log: SetupEventLog?
    private var biometricFlags: [Bool] = []
    private var deletes = 0

    init(fails: Bool = false, log: SetupEventLog? = nil) {
        self.fails = fails
        self.log = log
    }

    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        lock.lock()
        biometricFlags.append(biometric)
        lock.unlock()
        log?.append("keys")
        if fails { throw SetupTestError.keysFailed }
        var keys: [(KeyClass, [UInt8])] = [(.passcode, setupPasscodePoint)]
        if biometric {
            keys.append((.biometric, setupBiometricPoint))
        }
        return keys
    }

    func deleteKeys() {
        lock.lock()
        defer { lock.unlock() }
        deletes += 1
    }

    func recordedBiometricFlags() -> [Bool] {
        lock.lock()
        defer { lock.unlock() }
        return biometricFlags
    }

    func deleteCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return deletes
    }
}

private actor SetupSecrets: SecretWriter {
    private let fails: Bool
    private let log: SetupEventLog?
    private var stored: [(tailnetID: String, clientID: String, secret: String)] = []
    private var removed: [String] = []

    init(fails: Bool = false, log: SetupEventLog? = nil) {
        self.fails = fails
        self.log = log
    }

    func store(tailnetID: String, clientID: String, secret: String) async throws {
        log?.append("store")
        if fails { throw SetupTestError.storeFailed }
        stored.append((tailnetID: tailnetID, clientID: clientID, secret: secret))
    }

    func remove(tailnetID: String) async throws {
        removed.append(tailnetID)
    }

    func storedCredentials() -> [(tailnetID: String, clientID: String, secret: String)] {
        stored
    }

    func removedTailnets() -> [String] {
        removed
    }
}

private actor SetupStateStore: StateStore {
    private var stored: HelperState
    private let failingSave: Bool
    private let log: SetupEventLog?

    init(_ state: HelperState, failingSave: Bool = false, log: SetupEventLog? = nil) {
        stored = state
        self.failingSave = failingSave
        self.log = log
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        if failingSave { throw SetupTestError.storeFailed }
        stored = state
        log?.append("configure")
    }

    func snapshot() -> HelperState {
        stored
    }
}

private actor SetupTransport: Transport {
    private var responses: [HTTPResponse]
    private let log: SetupEventLog?
    private var requests: [HTTPRequest] = []

    init(_ responses: [HTTPResponse], log: SetupEventLog? = nil) {
        self.responses = responses
        self.log = log
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        log?.append("token")
        guard !responses.isEmpty else { throw SetupTestError.transportFailed }
        return responses.removeFirst()
    }

    func recorded() -> [HTTPRequest] {
        requests
    }
}

private func unconfiguredState() -> HelperState {
    var state = HelperState()
    state.configured = false
    return state
}

private func setupTokenResponse(scope: String?) -> HTTPResponse {
    var text = "{\"access_token\":\"" + setupToken + "\""
    if let scope {
        text += ",\"scope\":\"" + scope + "\""
    }
    text += "}"
    return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
}

private func setupBody(epoch: Int = 1) -> SetupBody {
    SetupBody(epoch: epoch, tags: ["tag:ci"], tailnetID: setupTailnetID)
}

private func makeSetupSession(
    transport: SetupTransport,
    owner: SetupOwner = SetupOwner(),
    auth: SetupAuthenticator = SetupAuthenticator(touchIDAvailable: true),
    signer: SetupSigner = SetupSigner(),
    keys: SetupKeyMaker = SetupKeyMaker(),
    secrets: SetupSecrets = SetupSecrets(),
    state: SetupStateStore = SetupStateStore(unconfiguredState())
) -> SetupSession {
    SetupSession(
        owner: owner,
        auth: auth,
        signer: signer,
        keys: keys,
        secrets: secrets,
        state: state,
        tailscale: TailscaleClient(transport: transport)
    )
}

private func runSetup(
    _ session: SetupSession,
    body: SetupBody = setupBody(),
    clientID: String = setupClientID,
    secret: String = setupSecret
) async -> SetupRefusal? {
    do {
        _ = try await session.run(body: body, clientID: clientID, secret: secret)
        return nil
    } catch {
        return error
    }
}

final class SetupTests: XCTestCase {
    func testPasteTrimmedAndValidated() async throws {
        let secrets = SetupSecrets()
        let transport = SetupTransport([setupTokenResponse(scope: "devices:core")])
        let session = makeSetupSession(transport: transport, secrets: secrets)
        let refusal = await runSetup(
            session,
            clientID: "  " + setupClientID + "  ",
            secret: "  " + setupSecret + "  "
        )
        XCTAssertNil(refusal, "surrounding whitespace was not trimmed")
        let stored = await secrets.storedCredentials()
        XCTAssertEqual(stored.count, 1)
        XCTAssertEqual(stored.first?.clientID, setupClientID)
        XCTAssertEqual(stored.first?.secret, setupSecret)

        let innerSpace = await runSetup(
            makeSetupSession(transport: SetupTransport([setupTokenResponse(scope: "devices:core")])),
            clientID: "kTest Client01"
        )
        XCTAssertEqual(innerSpace, .badPaste, "a client ID with an inner space was accepted")

        let longSecret = await runSetup(
            makeSetupSession(transport: SetupTransport([setupTokenResponse(scope: "devices:core")])),
            secret: String(repeating: "a", count: 257)
        )
        XCTAssertEqual(longSecret, .badPaste, "a 257-character secret was accepted")

        let empty = await runSetup(
            makeSetupSession(transport: SetupTransport([setupTokenResponse(scope: "devices:core")])),
            clientID: "   "
        )
        XCTAssertEqual(empty, .badPaste, "a blank client ID was accepted")
    }

    func testOwnerAskedBeforeAnyRequest() async throws {
        let log = SetupEventLog()
        let transport = SetupTransport([setupTokenResponse(scope: "devices:core")], log: log)
        let secrets = SetupSecrets(log: log)
        let keys = SetupKeyMaker(log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log, denies: true),
            keys: keys,
            secrets: secrets,
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .notAuthenticated)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a request reached Tailscale before the owner answered")
        let stored = await secrets.storedCredentials()
        XCTAssertTrue(stored.isEmpty)
        XCTAssertEqual(keys.recordedBiometricFlags().count, 0)
        XCTAssertEqual(log.recorded(), ["owner"])
    }

    func testOverScopedRefusesAndStoresNothing() async throws {
        for scope in ["devices:core devices:routes", nil, "devices:core:read"] {
            let secrets = SetupSecrets()
            let keys = SetupKeyMaker()
            let session = makeSetupSession(
                transport: SetupTransport([setupTokenResponse(scope: scope)]),
                keys: keys,
                secrets: secrets
            )
            let refusal = await runSetup(session)
            XCTAssertEqual(refusal, .overScoped, "scope \(String(describing: scope)) was accepted")
            let stored = await secrets.storedCredentials()
            XCTAssertTrue(stored.isEmpty, "the secret was stored before the scope was checked")
            XCTAssertEqual(keys.recordedBiometricFlags().count, 0, "a key was created before the scope was checked")
        }
    }

    func testExactScopeStoresSecretThenKeys() async throws {
        let log = SetupEventLog()
        let transport = SetupTransport([setupTokenResponse(scope: "devices:core")], log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log),
            auth: SetupAuthenticator(touchIDAvailable: true, log: log),
            signer: SetupSigner(log: log),
            keys: SetupKeyMaker(log: log),
            secrets: SetupSecrets(log: log),
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session)
        XCTAssertNil(refusal)
        XCTAssertEqual(
            log.recorded(),
            ["owner", "token", "store", "keys", "approve", "sign", "configure"],
            "the setup ran its steps out of order"
        )
    }

    func testBiometricKeyOnlyWithBiometry() async throws {
        let withoutKeys = SetupKeyMaker()
        let without = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: SetupAuthenticator(touchIDAvailable: false),
            keys: withoutKeys
        )
        do {
            let created = try await without.run(body: setupBody(), clientID: setupClientID, secret: setupSecret)
            XCTAssertEqual(created.map { $0.0 }, [.passcode], "key B was created on a Mac without biometry")
        } catch {
            XCTFail("setup without biometry failed with \(error)")
        }
        XCTAssertEqual(withoutKeys.recordedBiometricFlags(), [false])

        let withKeys = SetupKeyMaker()
        let with = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: SetupAuthenticator(touchIDAvailable: true),
            keys: withKeys
        )
        do {
            let created = try await with.run(body: setupBody(), clientID: setupClientID, secret: setupSecret)
            XCTAssertEqual(created.map { $0.0 }, [.passcode, .biometric])
        } catch {
            XCTFail("setup with biometry failed with \(error)")
        }
        XCTAssertEqual(withKeys.recordedBiometricFlags(), [true])
    }

    func testTestApprovalSignsSetupMessage() async throws {
        let signer = SetupSigner()
        let auth = SetupAuthenticator(touchIDAvailable: true, answer: .passcode)
        let session = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: auth,
            signer: signer
        )
        let refusal = await runSetup(session)
        XCTAssertNil(refusal)
        let expected = Array(("tailkeeper-setup-v1\n" + setupTailnetID).utf8)
        let messages = await signer.recordedMessages()
        XCTAssertEqual(messages, [expected])
        let classes = await signer.recordedKeyClasses()
        XCTAssertEqual(classes, [.passcode])
        XCTAssertEqual(String(decoding: SetupSession.testMessage(tailnetID: setupTailnetID), as: UTF8.self),
                       "tailkeeper-setup-v1\n" + setupTailnetID)
        let reasons = await auth.recordedReasons()
        XCTAssertEqual(reasons, [SetupSession.setupReason])
        let requirements = await auth.recordedRequirements()
        XCTAssertEqual(requirements, [.either])
    }

    func testDeniedTestRemovesSecretAndKeys() async throws {
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker()
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: SetupAuthenticator(touchIDAvailable: true, denies: true),
            keys: keys,
            secrets: secrets,
            state: state
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .testDenied)
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID])
        XCTAssertEqual(keys.deleteCount(), 1)
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a denied test approval left the helper configured")
    }

    func testKeysFailureRemovesSecret() async throws {
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(fails: true)
        let auth = SetupAuthenticator(touchIDAvailable: true)
        let session = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: auth,
            keys: keys,
            secrets: secrets
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .keysFailed)
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID])
        XCTAssertEqual(keys.deleteCount(), 1)
        let reasons = await auth.recordedReasons()
        XCTAssertTrue(reasons.isEmpty, "the test approval ran after the keys failed")
    }

    func testConfiguredOnlyAtTheEnd() async throws {
        let state = SetupStateStore(unconfiguredState())
        let saw = SetupFlag()
        let auth = SetupAuthenticator(touchIDAvailable: true, onApprove: {
            let configured = await state.snapshot().configured
            saw.set(configured)
        })
        let session = makeSetupSession(
            transport: SetupTransport([setupTokenResponse(scope: "devices:core")]),
            auth: auth,
            state: state
        )
        let before = await state.snapshot().configured
        XCTAssertFalse(before)
        let refusal = await runSetup(session)
        XCTAssertNil(refusal)
        XCTAssertFalse(saw.get(), "the helper was configured before the test approval")
        let after = await state.snapshot().configured
        XCTAssertTrue(after, "a successful setup left the helper unconfigured")
    }

    func testEpochBelowStateRefuses() async throws {
        var stored = unconfiguredState()
        stored.highestEpoch = 2
        let log = SetupEventLog()
        let transport = SetupTransport([setupTokenResponse(scope: "devices:core")], log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log),
            state: SetupStateStore(stored, log: log)
        )
        let refusal = await runSetup(session, body: setupBody(epoch: 1))
        XCTAssertEqual(refusal, .epochTooOld)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "an old epoch reached Tailscale")
        XCTAssertEqual(log.recorded(), [], "an old epoch asked the owner or changed the state")
    }
}
