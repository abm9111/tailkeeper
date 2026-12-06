import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let setupTailnetID = "T1234CNTRL"
private let setupClientID = "kTestClient01"
private let setupSecret = "EXAMPLE-not-a-real-credential"
private let setupToken = "EXAMPLE-issued-token"
private let setupSecretWithDEL = "EXAMPLE-not-a-real-credential\u{7F}"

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
    /// When set, the owner parks in this gate after it records the answer, so
    /// a test can cancel the run between the owner's answer and the session's
    /// next step. The gate resumes normally: the cancellation must surface at
    /// the session's own check after the owner returned.
    let parksIn: SetupGate?

    init(log: SetupEventLog? = nil, denies: Bool = false, parksIn: SetupGate? = nil) {
        self.log = log
        self.denies = denies
        self.parksIn = parksIn
    }

    func authenticateOwner(reason: String) async throws {
        log?.append("owner")
        if denies { throw Denied() }
        await parksIn?.hold()
    }
}

private actor SetupAuthenticator: Authenticator {
    nonisolated let touchIDAvailable: Bool

    /// The fake's biometry answer is the same flag unless a test says
    /// otherwise: biometryUsable is what setup creates key B on, while
    /// touchIDAvailable also asks whether key B exists.
    nonisolated var biometryUsable: Bool {
        touchIDAvailable
    }

    private let answer: KeyClass
    /// When false, the answer follows the requirement: biometricOnly is
    /// answered by key B, every other requirement by key P. When true, the
    /// fixed answer is returned whatever the requirement asked for.
    private let fixedAnswer: Bool
    private let denies: Bool
    private let log: SetupEventLog?
    private let onApprove: (@Sendable () async -> Void)?
    /// When set, the approve await parks in this gate like the real system
    /// sheet does. A cancel while parked resumes it throwing
    /// CancellationError, so the cancellation surfaces inside the sheet's
    /// catch the way a real cancelled sheet reports (review 5, S11).
    private let sheetGate: SetupCancelGate?
    private var reasons: [String] = []
    private var requirements: [Requirement] = []

    init(
        touchIDAvailable: Bool,
        answer: KeyClass = .passcode,
        fixedAnswer: Bool = false,
        denies: Bool = false,
        log: SetupEventLog? = nil,
        onApprove: (@Sendable () async -> Void)? = nil,
        sheetGate: SetupCancelGate? = nil
    ) {
        self.touchIDAvailable = touchIDAvailable
        self.answer = answer
        self.fixedAnswer = fixedAnswer
        self.denies = denies
        self.log = log
        self.onApprove = onApprove
        self.sheetGate = sheetGate
    }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        reasons.append(reason)
        requirements.append(requirement)
        log?.append("approve")
        if let onApprove { await onApprove() }
        if let sheetGate { try await sheetGate.hold() }
        if denies { throw Denied() }
        return fixedAnswer ? answer : (requirement == .biometricOnly ? .biometric : .passcode)
    }

    func recordedReasons() -> [String] {
        reasons
    }

    func recordedRequirements() -> [Requirement] {
        requirements
    }
}

/// SetupProofKeys holds one pair of real in-memory P-256 keys the key maker and
/// the signer share, so every signature a test produces verifies against the
/// public points createKeys returned (review 2, M1).
private final class SetupProofKeys: @unchecked Sendable {
    let passcode = P256.Signing.PrivateKey()
    let biometric = P256.Signing.PrivateKey()

    func publicKeys(biometricAvailable: Bool) -> [(KeyClass, [UInt8])] {
        var keys: [(KeyClass, [UInt8])] = [(.passcode, Array(passcode.publicKey.x963Representation))]
        if biometricAvailable {
            keys.append((.biometric, Array(biometric.publicKey.x963Representation)))
        }
        return keys
    }

    func signer(fails: Bool = false, garbage: Bool = false, log: SetupEventLog? = nil) -> SetupSigner {
        let shared: [KeyClass: P256.Signing.PrivateKey] = [.passcode: passcode, .biometric: biometric]
        return SetupSigner(
            keys: shared,
            fails: fails,
            garbage: garbage,
            log: log
        )
    }
}

private actor SetupSigner: Signer {
    private let keys: [KeyClass: P256.Signing.PrivateKey]
    private let fails: Bool
    private let garbage: Bool
    private let log: SetupEventLog?
    private var messages: [[UInt8]] = []
    private var classes: [KeyClass] = []

    init(
        keys: [KeyClass: P256.Signing.PrivateKey],
        fails: Bool = false,
        garbage: Bool = false,
        log: SetupEventLog? = nil
    ) {
        self.keys = keys
        self.fails = fails
        self.garbage = garbage
        self.log = log
    }

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        messages.append(message)
        classes.append(keyClass)
        log?.append("sign")
        if fails { throw SetupTestError.signFailed }
        if garbage { return [0x30, 0x01] }
        guard let key = keys[keyClass] else { throw SetupTestError.signFailed }
        return Array(try key.signature(for: Data(message)).derRepresentation)
    }

    func recordedMessages() -> [[UInt8]] {
        messages
    }

    func recordedKeyClasses() -> [KeyClass] {
        classes
    }
}

/// The key maker the session drives: it records the biometric flag, returns the
/// real public key P always and key B only when the flag is set, and counts the
/// deletions an undo asks for.
private final class SetupKeyMaker: KeyMaker, @unchecked Sendable {
    private let lock = NSLock()
    private let proof: SetupProofKeys
    private let fails: Bool
    private let failsDelete: Bool
    private let log: SetupEventLog?
    private var biometricFlags: [Bool] = []
    private var deletes = 0

    init(proof: SetupProofKeys, fails: Bool = false, failsDelete: Bool = false, log: SetupEventLog? = nil) {
        self.proof = proof
        self.fails = fails
        self.failsDelete = failsDelete
        self.log = log
    }

    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        lock.lock()
        biometricFlags.append(biometric)
        lock.unlock()
        log?.append("keys")
        if fails { throw SetupTestError.keysFailed }
        return proof.publicKeys(biometricAvailable: biometric)
    }

    func deleteKeys() throws {
        lock.lock()
        defer { lock.unlock() }
        deletes += 1
        if failsDelete { throw SetupTestError.keysFailed }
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
    private let failsRemove: Bool
    private let log: SetupEventLog?
    /// Two ways for the store to park after it records the secret, so a test
    /// can cancel the run while the store is in flight. The cancel gate
    /// resumes throwing CancellationError the way a real cancelled store
    /// fails; the plain gate resumes normally whatever happened, so the
    /// cancellation surfaces at the session's own check after the store
    /// returned.
    private let holdAfterStore: SetupCancelGate?
    private let parkAfterStore: SetupGate?
    private var stored: [(tailnetID: String, clientID: String, secret: String)] = []
    private var removed: [String] = []

    init(
        fails: Bool = false,
        failsRemove: Bool = false,
        log: SetupEventLog? = nil,
        holdAfterStore: SetupCancelGate? = nil,
        parkAfterStore: SetupGate? = nil
    ) {
        self.fails = fails
        self.failsRemove = failsRemove
        self.log = log
        self.holdAfterStore = holdAfterStore
        self.parkAfterStore = parkAfterStore
    }

    func store(tailnetID: String, clientID: String, secret: String) async throws {
        log?.append("store")
        if fails { throw SetupTestError.storeFailed }
        stored.append((tailnetID: tailnetID, clientID: clientID, secret: secret))
        try await holdAfterStore?.hold()
        await parkAfterStore?.hold()
    }

    func remove(tailnetID: String) async throws {
        removed.append(tailnetID)
        if failsRemove { throw SetupTestError.storeFailed }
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

/// SetupGate holds the first request's answer until a test releases it, so a
/// run can be observed mid-flight.
private actor SetupGate {
    private var continuation: CheckedContinuation<Void, Never>?
    private var released = false
    /// How many times hold was entered, so a test can wait for a run to be
    /// parked before it cancels or releases it.
    private(set) var holdCount = 0

    func hold() async {
        holdCount += 1
        if released { return }
        await withCheckedContinuation { continuation = $0 }
    }

    func release() {
        released = true
        continuation?.resume()
        continuation = nil
    }
}

/// SetupCancelGate holds an await until a test releases it and honours
/// cancellation: a holder cancelled while parked resumes throwing
/// CancellationError, the way the real policy evaluator behaves after the
/// fix round (review 4, D-I5's live probe is the acceptance-only twin).
private actor SetupCancelGate {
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

private actor SetupTransport: Transport {
    private var responses: [HTTPResponse]
    private let log: SetupEventLog?
    private let gate: SetupGate?
    private let cancelGate: SetupCancelGate?
    private var requests: [HTTPRequest] = []

    init(
        _ responses: [HTTPResponse],
        log: SetupEventLog? = nil,
        gate: SetupGate? = nil,
        cancelGate: SetupCancelGate? = nil
    ) {
        self.responses = responses
        self.log = log
        self.gate = gate
        self.cancelGate = cancelGate
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        log?.append("token")
        if requests.count == 1, let cancelGate {
            try await cancelGate.hold()
        }
        if requests.count == 1, let gate {
            await gate.hold()
        }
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

private func configuredState() -> HelperState {
    var state = unconfiguredState()
    state.configured = true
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

private func probeThenGrantResponses() -> [HTTPResponse] {
    [
        setupTokenResponse(scope: TailscaleClient.writeScope),
        setupTokenResponse(scope: TailscaleClient.writeScope),
    ]
}

private func setupBody(epoch: Int = 1) -> SetupBody {
    SetupBody(epoch: epoch, tags: ["tag:ci"], tailnetID: setupTailnetID)
}

private func makeSetupSession(
    transport: SetupTransport,
    owner: SetupOwner = SetupOwner(),
    auth: SetupAuthenticator = SetupAuthenticator(touchIDAvailable: true),
    signer: (SetupSigner)? = nil,
    keys: (SetupKeyMaker)? = nil,
    secrets: SetupSecrets = SetupSecrets(),
    state: SetupStateStore = SetupStateStore(unconfiguredState()),
    proof: SetupProofKeys = SetupProofKeys()
) -> SetupSession {
    SetupSession(
        owner: owner,
        auth: auth,
        signer: signer ?? proof.signer(),
        keys: keys ?? SetupKeyMaker(proof: proof),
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

/// bodyText is the request body as text, for substring checks on the two token
/// requests the flow sends.
private func bodyText(_ request: HTTPRequest) -> String {
    String(decoding: request.body, as: UTF8.self)
}

final class SetupTests: XCTestCase {
    func testPasteTrimmedAndValidated() async throws {
        let secrets = SetupSecrets()
        let transport = SetupTransport(probeThenGrantResponses())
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
            makeSetupSession(transport: SetupTransport(probeThenGrantResponses())),
            clientID: "kTest Client01"
        )
        XCTAssertEqual(innerSpace, .badPaste, "a client ID with an inner space was accepted")

        let longSecret = await runSetup(
            makeSetupSession(transport: SetupTransport(probeThenGrantResponses())),
            secret: String(repeating: "a", count: 257)
        )
        XCTAssertEqual(longSecret, .badPaste, "a 257-character secret was accepted")

        let empty = await runSetup(
            makeSetupSession(transport: SetupTransport(probeThenGrantResponses())),
            clientID: "   "
        )
        XCTAssertEqual(empty, .badPaste, "a blank client ID was accepted")
    }

    func testClientIDOf129Refused() async throws {
        let longID = String(repeating: "k", count: 129)
        let log = SetupEventLog()
        let session = makeSetupSession(
            transport: SetupTransport([]),
            owner: SetupOwner(log: log),
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session, clientID: longID)
        XCTAssertEqual(refusal, .badPaste, "a 129-character client ID was accepted")
        XCTAssertEqual(log.recorded(), [], "a bad paste still asked the owner or reached Tailscale")

        // Paste bounds are checked before the configured gate: the same paste
        // on a configured helper is still a paste refusal, and a valid paste on
        // that helper is refused as configured, not as a paste problem.
        let onConfigured = makeSetupSession(transport: SetupTransport([]), state: SetupStateStore(configuredState()))
        let configuredRefusal = await runSetup(onConfigured, clientID: longID)
        XCTAssertEqual(configuredRefusal, .badPaste, "a configured helper answered a bad paste with something else")
        let validOnConfigured = await runSetup(onConfigured)
        XCTAssertEqual(validOnConfigured, .alreadyConfigured, "a configured helper answered a valid paste with something else")
    }

    func testDELRefused() async throws {
        let log = SetupEventLog()
        let session = makeSetupSession(
            transport: SetupTransport([]),
            owner: SetupOwner(log: log),
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session, secret: setupSecretWithDEL)
        XCTAssertEqual(refusal, .badPaste, "a secret containing DEL was accepted")
        XCTAssertEqual(log.recorded(), [], "a bad paste still asked the owner or reached Tailscale")

        let onConfigured = makeSetupSession(transport: SetupTransport([]), state: SetupStateStore(configuredState()))
        let configuredRefusal = await runSetup(onConfigured, secret: setupSecretWithDEL)
        XCTAssertEqual(configuredRefusal, .badPaste, "a configured helper answered a bad paste with something else")
        let validOnConfigured = await runSetup(onConfigured)
        XCTAssertEqual(validOnConfigured, .alreadyConfigured, "a configured helper answered a valid paste with something else")
    }

    func testOwnerAskedBeforeAnyRequest() async throws {
        let log = SetupEventLog()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let secrets = SetupSecrets(log: log)
        let keys = SetupKeyMaker(proof: SetupProofKeys(), log: log)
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

    /// API-001: a scope answer that is not exactly devices:core is refused by
    /// what it was. A scope that holds devices:core beside another item is
    /// overScoped; an answer that names no scope (absent, empty, only
    /// whitespace) is scopeMissing; every other mismatch, a narrower scope, an
    /// unrelated one, or devices:core with stray whitespace and nothing more,
    /// is wrongScope. Each is refused at the probe and at the narrowed grant,
    /// and nothing is stored or created either way.
    func testScopeRefusalsNameWhatHappenedAndStoreNothing() async throws {
        let rows: [(scope: String?, expected: SetupRefusal)] = [
            ("devices:core devices:routes", .overScoped),
            ("devices:routes devices:core", .overScoped),
            // A JSON escape: the answer carries a real tab between the two items.
            ("devices:core\\tdevices:routes", .overScoped),
            ("devices:core devices:core:read", .overScoped),
            (nil, .scopeMissing),
            ("", .scopeMissing),
            ("  ", .scopeMissing),
            ("devices:core:read", .wrongScope),
            ("devices:routes", .wrongScope),
            ("all", .wrongScope),
            (" devices:core", .wrongScope),
            ("devices:core ", .wrongScope),
            ("devices:core devices:core", .wrongScope),
            ("devices:corex devices:routes", .wrongScope),
            ("Devices:Core", .wrongScope),
        ]
        for row in rows {
            let label = row.scope.map { "scope \"\($0)\"" } ?? "no scope member"
            for atProbe in [true, false] {
                let secrets = SetupSecrets()
                let keys = SetupKeyMaker(proof: SetupProofKeys())
                let responses = atProbe
                    ? [setupTokenResponse(scope: row.scope)]
                    : [setupTokenResponse(scope: TailscaleClient.writeScope), setupTokenResponse(scope: row.scope)]
                let transport = SetupTransport(responses)
                let session = makeSetupSession(transport: transport, keys: keys, secrets: secrets)
                let refusal = await runSetup(session)
                let place = atProbe ? "at the probe" : "at the narrowed grant"
                XCTAssertEqual(refusal, row.expected, "\(label) \(place) was refused as the wrong kind")
                let sent = await transport.recorded()
                XCTAssertEqual(sent.count, atProbe ? 1 : 2, "\(label) \(place): setup sent the wrong number of requests")
                let stored = await secrets.storedCredentials()
                XCTAssertTrue(stored.isEmpty, "\(label) \(place): the secret was stored before the scope was checked")
                XCTAssertEqual(keys.recordedBiometricFlags().count, 0, "\(label) \(place): a key was created")
            }
        }
    }

    /// The probe goes out first with no scope and no tags, and only a client
    /// whose own grant is exactly devices:core reaches the narrowed request
    /// that carries the setup tags (review 2, I3).
    func testSetupRequestsProbeBeforeNarrowed() async throws {
        let secrets = SetupSecrets()
        let log = SetupEventLog()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let session = makeSetupSession(transport: transport, secrets: secrets)
        let refusal = await runSetup(session)
        XCTAssertNil(refusal)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 2, "setup did not send a probe and a narrowed request")
        let probe = bodyText(requests[0])
        XCTAssertFalse(probe.contains("scope="), "the probe asked for a scope: \(probe)")
        XCTAssertFalse(probe.contains("tags="), "the probe carried tags: \(probe)")
        XCTAssertTrue(probe.contains("client_secret=EXAMPLE-not-a-real-credential"), probe)
        let narrowed = bodyText(requests[1])
        XCTAssertTrue(narrowed.contains("scope=devices%3Acore"), narrowed)
        XCTAssertTrue(narrowed.contains("tags=tag%3Aci"), narrowed)
        XCTAssertEqual(log.recorded()[1], "token", "the narrowed request did not go out second")

        // A probe whose own grant is missing or wider refuses before the
        // narrowed request is built.
        let probeRows: [(scope: String?, expected: SetupRefusal)] = [
            (nil, .scopeMissing),
            ("devices:core devices:routes", .overScoped),
        ]
        for (probeScope, expected) in probeRows {
            let refused = SetupTransport([setupTokenResponse(scope: probeScope)])
            let refusedSession = makeSetupSession(transport: refused, secrets: SetupSecrets())
            let refusedRefusal = await runSetup(refusedSession)
            XCTAssertEqual(refusedRefusal, expected)
            let refusedRequests = await refused.recorded()
            XCTAssertEqual(refusedRequests.count, 1, "a refused probe still sent the narrowed request")
        }
    }

    func testExactScopeStoresSecretThenKeys() async throws {
        let log = SetupEventLog()
        let proof = SetupProofKeys()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log),
            auth: SetupAuthenticator(touchIDAvailable: true, log: log),
            signer: proof.signer(log: log),
            keys: SetupKeyMaker(proof: proof, log: log),
            secrets: SetupSecrets(log: log),
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session)
        XCTAssertNil(refusal)
        XCTAssertEqual(
            log.recorded(),
            ["owner", "token", "token", "store", "keys", "approve", "sign", "approve", "sign", "configure"],
            "the setup ran its steps out of order"
        )
    }

    func testBiometricKeyOnlyWithBiometry() async throws {
        let proofWithout = SetupProofKeys()
        let withoutKeys = SetupKeyMaker(proof: proofWithout)
        let without = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: false),
            signer: proofWithout.signer(),
            keys: withoutKeys
        )
        do {
            let created = try await without.run(body: setupBody(), clientID: setupClientID, secret: setupSecret)
            XCTAssertEqual(created.map { $0.0 }, [.passcode], "key B was created on a Mac without biometry")
        } catch {
            XCTFail("setup without biometry failed with \(error)")
        }
        XCTAssertEqual(withoutKeys.recordedBiometricFlags(), [false])

        let proofWith = SetupProofKeys()
        let withKeys = SetupKeyMaker(proof: proofWith)
        let with = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: true),
            signer: proofWith.signer(),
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

    /// The test approval signs the setup message once per created key class,
    /// each behind its own sheet, and the signature verifies (review 2, M1).
    func testTestApprovalSignsSetupMessage() async throws {
        let proof = SetupProofKeys()
        let signer = proof.signer()
        let auth = SetupAuthenticator(touchIDAvailable: false)
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: auth,
            signer: signer,
            proof: proof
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
        XCTAssertEqual(requirements, [.passcodeOnly])
    }

    func testProofSignsEachCreatedKeyClassAndVerifies() async throws {
        let log = SetupEventLog()
        let proof = SetupProofKeys()
        let signer = proof.signer(log: log)
        let auth = SetupAuthenticator(touchIDAvailable: true, log: log)
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log),
            auth: auth,
            signer: signer,
            keys: SetupKeyMaker(proof: proof, log: log),
            secrets: SetupSecrets(log: log),
            state: SetupStateStore(unconfiguredState(), log: log)
        )
        let refusal = await runSetup(session)
        XCTAssertNil(refusal, "real P-256 signatures did not verify: \(String(describing: refusal))")
        let expected = Array(("tailkeeper-setup-v1\n" + setupTailnetID).utf8)
        let messages = await signer.recordedMessages()
        XCTAssertEqual(messages, [expected, expected], "the proof did not sign the setup message once per key")
        let classes = await signer.recordedKeyClasses()
        XCTAssertEqual(classes, [.passcode, .biometric])
        let requirements = await auth.recordedRequirements()
        XCTAssertEqual(requirements, [.passcodeOnly, .biometricOnly], "the proofs did not use each key's own sheet")
        let reasons = await auth.recordedReasons()
        XCTAssertEqual(reasons, [SetupSession.setupReason, SetupSession.setupReason])
        XCTAssertEqual(
            log.recorded(),
            ["owner", "token", "token", "store", "keys", "approve", "sign", "approve", "sign", "configure"]
        )
    }

    func testBadProofSignatureRefusesAndUndoes() async throws {
        let proof = SetupProofKeys()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: proof)
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: proof.signer(garbage: true),
            keys: keys,
            secrets: secrets,
            state: state
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .proofFailed, "a signature that does not verify was accepted")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a bad proof left the secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a bad proof left the keys behind")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a bad proof left the helper configured")
    }

    /// Final review F1, M5: a failed undo is reported as undoIncomplete
    /// instead of the original refusal, so the owner is told to run Remove in
    /// settings instead of being told the stored credential is gone.
    func testUndoFailureReportsUndoIncomplete() async throws {
        let secrets = SetupSecrets(failsRemove: true)
        let keys = SetupKeyMaker(proof: SetupProofKeys(), failsDelete: true)
        let proof = SetupProofKeys()
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: proof.signer(garbage: true),
            keys: keys,
            secrets: secrets
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .undoIncomplete, "a failed undo reported the original refusal instead")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "the undo did not try the secret removal")
        XCTAssertEqual(keys.deleteCount(), 0, "the undo kept going after the secret removal failed")
    }

    /// Final review F1, M5: a key deletion that fails on its own — the secret
    /// came off fine — is still reported, because the keys left behind can
    /// still approve.
    func testFailedKeyDeletionAloneReportsUndoIncomplete() async throws {
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: SetupProofKeys(), failsDelete: true)
        let proof = SetupProofKeys()
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: proof.signer(garbage: true),
            keys: keys,
            secrets: secrets
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .undoIncomplete, "a failed key deletion alone did not report undoIncomplete")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "the undo did not try the secret removal")
        XCTAssertEqual(keys.deleteCount(), 1, "the undo did not try the key deletion")
    }

    func testAnsweredClassMustMatchTheRequestedKey() async throws {
        let proof = SetupProofKeys()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: proof)
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: true, answer: .biometric, fixedAnswer: true),
            signer: proof.signer(),
            keys: keys,
            secrets: secrets,
            state: state
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .proofFailed, "a passcode-only proof answered by key B was accepted")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID])
        XCTAssertEqual(keys.deleteCount(), 1)
    }

    func testDeniedTestRemovesSecretAndKeys() async throws {
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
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
        let keys = SetupKeyMaker(proof: SetupProofKeys(), fails: true)
        let auth = SetupAuthenticator(touchIDAvailable: true)
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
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
            transport: SetupTransport(probeThenGrantResponses()),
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

    // Decision D1: setup stores the keys it created in the same save that marks
    // the helper configured, so approve can hand them to Go. One save holds
    // both, and a Mac without biometry stores key P alone.
    func testConfiguredStateHoldsTheCreatedPublicKeys() async throws {
        let log = SetupEventLog()
        let proof = SetupProofKeys()
        let state = SetupStateStore(unconfiguredState(), log: log)
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: true),
            signer: proof.signer(),
            keys: SetupKeyMaker(proof: proof),
            state: state
        )
        let created: [(KeyClass, [UInt8])]
        do {
            created = try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret)
        } catch {
            XCTFail("setup failed with \(error)")
            return
        }
        let saved = await state.snapshot()
        XCTAssertTrue(saved.configured)
        XCTAssertEqual(saved.publicKeys.map(\.keyClass), [.passcode, .biometric])
        XCTAssertEqual(saved.publicKeys.map(\.keyClass), created.map { $0.0 })
        XCTAssertEqual(saved.publicKeys.map(\.x963), created.map { $0.1 })
        XCTAssertEqual(
            log.recorded().filter { $0 == "configure" }.count,
            1,
            "the keys and the configured flag were not saved by one update"
        )

        let proofWithout = SetupProofKeys()
        let stateWithout = SetupStateStore(unconfiguredState())
        let without = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: false),
            signer: proofWithout.signer(),
            keys: SetupKeyMaker(proof: proofWithout),
            state: stateWithout
        )
        let refusal = await runSetup(without)
        XCTAssertNil(refusal)
        let savedWithout = await stateWithout.snapshot()
        XCTAssertEqual(savedWithout.publicKeys.map(\.keyClass), [.passcode], "a Mac without biometry stored key B")
    }

    // Decision D1: no failure leaves keys in the state. The keys are saved
    // only by the update that configures the helper, after every proof.
    func testNoKeysAreStoredWhenSetupFails() async throws {
        let deniedState = SetupStateStore(unconfiguredState())
        let denied = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: true, denies: true),
            state: deniedState
        )
        let deniedRefusal = await runSetup(denied)
        XCTAssertEqual(deniedRefusal, .testDenied)
        await assertNoKeysStored(deniedState, "a denied test approval")

        let proof = SetupProofKeys()
        let proofState = SetupStateStore(unconfiguredState())
        let badProof = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: proof.signer(garbage: true),
            keys: SetupKeyMaker(proof: proof),
            state: proofState
        )
        let proofRefusal = await runSetup(badProof)
        XCTAssertEqual(proofRefusal, .proofFailed)
        await assertNoKeysStored(proofState, "a signature that did not verify")

        let keysState = SetupStateStore(unconfiguredState())
        let noKeys = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            keys: SetupKeyMaker(proof: SetupProofKeys(), fails: true),
            state: keysState
        )
        let keysRefusal = await runSetup(noKeys)
        XCTAssertEqual(keysRefusal, .keysFailed)
        await assertNoKeysStored(keysState, "a key maker that failed")

        let saveProof = SetupProofKeys()
        let saveState = SetupStateStore(unconfiguredState(), failingSave: true)
        let unsaved = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: saveProof.signer(),
            keys: SetupKeyMaker(proof: saveProof),
            state: saveState
        )
        let saveRefusal = await runSetup(unsaved)
        XCTAssertEqual(saveRefusal, .stateUnsaved)
        await assertNoKeysStored(saveState, "a state that could not be saved")
    }

    private func assertNoKeysStored(_ state: SetupStateStore, _ cause: String) async {
        let saved = await state.snapshot()
        XCTAssertEqual(saved.publicKeys, [], "\(cause) left public keys in the state")
        XCTAssertFalse(saved.configured, "\(cause) left the helper configured")
    }

    func testEpochBelowStateRefuses() async throws {
        var stored = unconfiguredState()
        stored.highestEpoch = 2
        let log = SetupEventLog()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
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

    func testSetupRefusedWhileConfigured() async throws {
        let log = SetupEventLog()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses(), log: log),
            owner: SetupOwner(log: log),
            keys: keys,
            secrets: secrets,
            state: SetupStateStore(configuredState(), log: log)
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .alreadyConfigured, "a configured helper accepted a second setup")
        XCTAssertEqual(log.recorded(), [], "a configured helper asked the owner or reached Tailscale")
        let stored = await secrets.storedCredentials()
        XCTAssertTrue(stored.isEmpty, "a second setup stored over the working one")
        XCTAssertEqual(keys.recordedBiometricFlags().count, 0, "a second setup created keys")
    }

    func testSecondSetupRunWhileOneIsRunningRefuses() async throws {
        let gate = SetupGate()
        let transport = SetupTransport(probeThenGrantResponses(), gate: gate)
        let session = makeSetupSession(transport: transport)
        let first = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await transport.recorded().isEmpty, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        let second = await runSetup(session)
        XCTAssertEqual(second, .inProgress, "a second setup ran while the first was still running")
        await gate.release()
        var firstFailure: SetupRefusal?
        do {
            _ = try await first.value
        } catch {
            firstFailure = error as? SetupRefusal
        }
        XCTAssertNil(firstFailure, "the first setup failed while a second refused")
    }

    func testStateSaveFailureUndoes() async throws {
        let secrets = SetupSecrets()
        let proof = SetupProofKeys()
        let keys = SetupKeyMaker(proof: proof)
        let log = SetupEventLog()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let state = SetupStateStore(unconfiguredState(), failingSave: true, log: log)
        let session = makeSetupSession(
            transport: transport,
            signer: proof.signer(),
            keys: keys,
            secrets: secrets,
            state: state
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .stateUnsaved, "a state save that failed did not refuse")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a failed state save left the secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a failed state save left the keys behind")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a failed state save left the helper configured")
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 2, "the save failed before both token requests ran")
    }

    func testHighestEpochRecorded() async throws {
        let state = SetupStateStore(unconfiguredState())
        let transport = SetupTransport(probeThenGrantResponses())
        let session = makeSetupSession(transport: transport, state: state)
        let refusal = await runSetup(session, body: setupBody(epoch: securityEpoch))
        XCTAssertNil(refusal)
        let helper = await state.snapshot()
        XCTAssertEqual(helper.highestEpoch, securityEpoch, "setup did not record the epoch it ran")
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 2, "setup did not probe the client's own scope first")
    }

    func testSecretStoredUnderBodyTailnetID() async throws {
        let secrets = SetupSecrets()
        let proof = SetupProofKeys()
        let keys = SetupKeyMaker(proof: proof)
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            signer: proof.signer(garbage: true),
            keys: keys,
            secrets: secrets
        )
        let refusal = await runSetup(session)
        XCTAssertEqual(refusal, .proofFailed, "the bad proof did not refuse")
        let stored = await secrets.storedCredentials()
        XCTAssertEqual(stored.count, 1)
        XCTAssertEqual(stored.first?.tailnetID, setupTailnetID, "the secret was not stored under the body's tailnet ID")
        XCTAssertEqual(stored.first?.clientID, setupClientID)
        XCTAssertEqual(stored.first?.secret, setupSecret)
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "the undo removed another tailnet's secret")
    }

    /// Review 4, D-I1, session side: a cancelled run answers the cancelled
    /// refusal at the await it is parked in — before the secret is stored,
    /// nothing is stored and no key is created.
    func testCancellationDuringTheProbeRefusesCancelledAndStoresNothing() async throws {
        let cancelGate = SetupCancelGate()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let transport = SetupTransport(probeThenGrantResponses(), cancelGate: cancelGate)
        let session = makeSetupSession(transport: transport, keys: keys, secrets: secrets, state: state)

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await cancelGate.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancelled setup did not answer the cancelled refusal")
        let stored = await secrets.storedCredentials()
        XCTAssertTrue(stored.isEmpty, "a cancelled setup stored the secret anyway")
        XCTAssertEqual(keys.deleteCount(), 0, "a cancelled setup deleted keys it never created")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancelled setup configured the helper")
    }

    /// assertCancelAfterTheStoreUndoes is the task's own case, on a fresh
    /// session: a cancellation that surfaces once the store has returned
    /// removes the stored secret and runs the undo. The three tests below
    /// call it, so each of them fails on code that keeps the store or its
    /// cancellation check outside the undo scope (review 5, E-I1) instead of
    /// only passing against the planted defects they guard.
    private func assertCancelAfterTheStoreUndoes() async throws {
        let park = SetupGate()
        let secrets = SetupSecrets(parkAfterStore: park)
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            keys: keys,
            secrets: secrets,
            state: state
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await park.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()
        await park.release()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel after the store did not answer the cancelled refusal")
        let stored = await secrets.storedCredentials()
        XCTAssertEqual(stored.count, 1, "the store did not record the secret before the cancel surfaced")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a cancel after the store left the stored secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a cancel after the store did not run the undo")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancel after the store configured the helper")
    }

    /// Review 5, E-I1: a cancellation that surfaces while the store runs — the
    /// store records the secret and then fails with CancellationError, the way
    /// a real cancelled Keychain write does — must undo what it stored, the
    /// way any failure after the store does.
    func testCancelDuringStoreUndoes() async throws {
        let park = SetupCancelGate()
        let secrets = SetupSecrets(holdAfterStore: park)
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            keys: keys,
            secrets: secrets,
            state: state
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await park.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel during the store did not answer the cancelled refusal")
        let stored = await secrets.storedCredentials()
        XCTAssertEqual(stored.count, 1, "the store did not record the secret before the cancel surfaced")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a cancel during the store left the stored secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a cancel during the store did not run the undo")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancel during the store configured the helper")
    }

    /// Review 5, E-I1: the cancellation check right after the store sits
    /// inside the undo scope, so a cancellation that surfaces once the store
    /// has returned still removes the secret and the keys before
    /// markConfigured can run.
    func testCancelBeforeMarkConfiguredUndoes() async throws {
        let park = SetupGate()
        let secrets = SetupSecrets(parkAfterStore: park)
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            keys: keys,
            secrets: secrets,
            state: state
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await park.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()
        await park.release()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel after the store did not answer the cancelled refusal")
        let stored = await secrets.storedCredentials()
        XCTAssertEqual(stored.count, 1, "the store did not record the secret before the cancel surfaced")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a cancel after the store left the stored secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a cancel after the store did not run the undo")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancel after the store configured the helper")
    }

    /// Review 5, S8: the cancellation check after the owner's answer stops the
    /// run before anything else happens — no token request reaches Tailscale,
    /// nothing is stored, no key is created. The store-undo assertion keeps
    /// the test honest against the code before the fix as well.
    func testCancelAfterOwnerAuthenticationStoresNothing() async throws {
        let park = SetupGate()
        let log = SetupEventLog()
        let transport = SetupTransport(probeThenGrantResponses(), log: log)
        let secrets = SetupSecrets(log: log)
        let keys = SetupKeyMaker(proof: SetupProofKeys(), log: log)
        let session = makeSetupSession(
            transport: transport,
            owner: SetupOwner(log: log, parksIn: park),
            keys: keys,
            secrets: secrets,
            state: SetupStateStore(unconfiguredState(), log: log)
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await park.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()
        await park.release()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel after the owner's answer did not answer cancelled")
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a run cancelled after the owner's answer still reached Tailscale")
        XCTAssertEqual(log.recorded(), ["owner"], "the run did not stop right after the owner's answer")
        let stored = await secrets.storedCredentials()
        XCTAssertTrue(stored.isEmpty, "a run cancelled after the owner's answer stored the secret")
        XCTAssertEqual(keys.recordedBiometricFlags().count, 0, "a run cancelled after the owner's answer created keys")
        try await assertCancelAfterTheStoreUndoes()
    }

    /// Review 5, S9: a cancellation that surfaces while the test-approval
    /// sheet is up, with the sheet answering anyway, stops the run at the
    /// check after the sheet — the proof never signs, and the stored secret
    /// and created keys are undone. The store-undo assertion keeps the test
    /// honest against the code before the fix as well.
    func testCancelAfterProofSheetUndoes() async throws {
        let park = SetupGate()
        let proof = SetupProofKeys()
        let signer = proof.signer()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: proof)
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: false, onApprove: { await park.hold() }),
            signer: signer,
            keys: keys,
            secrets: secrets,
            state: state
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await park.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()
        await park.release()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel during the sheet did not answer the cancelled refusal")
        let classes = await signer.recordedKeyClasses()
        XCTAssertTrue(classes.isEmpty, "the proof signed after the sheet answered a cancelled run")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a cancel during the sheet left the stored secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a cancel during the sheet did not run the undo")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancel during the sheet configured the helper")
        try await assertCancelAfterTheStoreUndoes()
    }

    /// Review 5, S11: a cancellation that surfaces inside the test-approval
    /// sheet's catch — the sheet itself fails with CancellationError — is the
    /// cancelled refusal, not testDenied: a cancelling agent must not be
    /// treated as an owner who said no. The store-undo assertion keeps the
    /// test honest against the code before the fix as well.
    func testCancelInsideSheetIsCancelledNotDenied() async throws {
        let sheet = SetupCancelGate()
        let secrets = SetupSecrets()
        let keys = SetupKeyMaker(proof: SetupProofKeys())
        let state = SetupStateStore(unconfiguredState())
        let session = makeSetupSession(
            transport: SetupTransport(probeThenGrantResponses()),
            auth: SetupAuthenticator(touchIDAvailable: false, sheetGate: sheet),
            keys: keys,
            secrets: secrets,
            state: state
        )

        let run = Task { try await session.run(body: setupBody(), clientID: setupClientID, secret: setupSecret) }
        let deadline = Date().addingTimeInterval(5)
        while await sheet.holdCount < 1, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        run.cancel()

        var refusal: SetupRefusal?
        do {
            _ = try await run.value
        } catch {
            refusal = error as? SetupRefusal
        }
        XCTAssertEqual(refusal, .cancelled, "a cancel inside the sheet was answered as \(String(describing: refusal)), not cancelled")
        let removed = await secrets.removedTailnets()
        XCTAssertEqual(removed, [setupTailnetID], "a cancel inside the sheet left the stored secret behind")
        XCTAssertEqual(keys.deleteCount(), 1, "a cancel inside the sheet did not run the undo")
        let configured = await state.snapshot().configured
        XCTAssertFalse(configured, "a cancel inside the sheet configured the helper")
        try await assertCancelAfterTheStoreUndoes()
    }
}
