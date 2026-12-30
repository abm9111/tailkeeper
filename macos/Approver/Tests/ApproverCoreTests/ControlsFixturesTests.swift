// Shared fixtures for the round 7 controls (DataControlsTests, ApiControlsTests
// and PerfControlsTests). Every name carries the Ctl prefix so nothing here can
// collide with the file-private helpers the older suites keep. The fixtures
// are fakes only: no network, no Keychain, no Secure Enclave and no
// LocalAuthentication. This file holds no test case.

import CryptoKit
import Foundation

@testable import ApproverCore

let ctlDeviceID = "nAAAA11CNTRL"
let ctlTailnetID = "T1234CNTRL"
let ctlReadAccess = "EXAMPLE-not-a-real-read-access"
let ctlWriteAccess = "EXAMPLE-not-a-real-write-access"
let ctlClientID = "kTestClient01"
let ctlClientCredential = "EXAMPLE-not-a-real-credential"
let ctlCreated = "2026-11-30T00:00:00Z"
let ctlExpires = "2026-11-30T00:10:00Z"
/// Five seconds after ctlCreated.
let ctlNow = Date(timeIntervalSince1970: 1_795_996_805)

func ctlHex(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

/// The plan id is twelve lowercase hex digits; index selects one of many.
func ctlPlanID(_ index: Int) -> String {
    let digits = String(index, radix: 16)
    return String(repeating: "0", count: 12 - digits.count) + digits
}

/// ctlSealedPlan builds one sealed plan the real parser accepts: a reversible
/// one-step tag change on ctlDeviceID. A refusal that the parser would raise
/// on a malformed plan must never be what a control observes, so the control
/// tests also assert the outcome they expect, not only that something refused.
func ctlSealedPlan(
    id: String,
    before: [String],
    after: [String],
    created: String = ctlCreated,
    expires: String = ctlExpires
) -> [UInt8] {
    func tagArray(_ tags: [String]) -> JSONValue {
        .array(tags.map { .string($0) })
    }

    func plan(digest: String) -> JSONValue {
        .object([
            (key: "context", value: .string("test")),
            (key: "created", value: .string(created)),
            (key: "digest", value: .string(digest)),
            (key: "effective_tier", value: .string("reversible")),
            (key: "expires", value: .string(expires)),
            (key: "flags", value: .array([])),
            (key: "id", value: .string(id)),
            (key: "requester", value: .object([
                (key: "client", value: .string("claude-desktop")),
                (key: "kind", value: .string("mcp")),
                (key: "session", value: .string("session-1")),
                (key: "verified", value: .bool(true)),
            ])),
            (key: "requires_signature", value: .bool(true)),
            (key: "steps", value: .array([
                .object([
                    (key: "args", value: .object([
                        (key: "device", value: .string(ctlDeviceID)),
                        (key: "tags", value: tagArray(after)),
                    ])),
                    (key: "credential", value: .string("helper")),
                    (key: "effects", value: .array([])),
                    (key: "operations", value: .array([
                        .string("POST /api/v2/device/" + ctlDeviceID + "/tags"),
                    ])),
                    (key: "pre_image", value: tagArray(before)),
                    (key: "precondition", value: .object([
                        (key: "kind", value: .string("projection")),
                        (key: "value", value: .string(PlanParser.projection(before))),
                    ])),
                    (key: "scopes", value: .array([.string("devices:core")])),
                    (key: "summary", value: .string("Set tags on the build box")),
                    (key: "tier", value: .string("reversible")),
                    (key: "tool", value: .string("device_set_tags")),
                    (key: "undo", value: .string("restore_pre_image")),
                ]),
            ])),
            (key: "tailnet_id", value: .string(ctlTailnetID)),
            (key: "version", value: .number("2")),
        ])
    }

    let body = StrictJSON.canonical(plan(digest: ""))
    let digest = "sha256:" + ctlHex(Array(SHA256.hash(data: Data(body))))
    return StrictJSON.canonical(plan(digest: digest))
}

enum CtlError: Error {
    case noResponse
    case unreadable
}

// MARK: HTTP responses

/// ctlTokenResponse answers one token request with exactly the scope the
/// caller names; a nil scope leaves the scope member out of the answer.
func ctlTokenResponse(_ access: String, scope: String?) -> HTTPResponse {
    var text = "{\"access_token\":\"" + access + "\",\"token_type\":\"bearer\""
    if let scope {
        text += ",\"scope\":\"" + scope + "\""
    }
    text += "}"
    return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
}

/// ctlTokenResponse without a scope answers as the endpoint is assumed to:
/// the scope member names the scope that was asked for, the read scope for the
/// read token and the write scope for the write token (round 9: the session
/// refuses any other scope).
func ctlTokenResponse(_ access: String) -> HTTPResponse {
    ctlTokenResponse(access, scope: access == ctlReadAccess ? TailscaleClient.readScope : TailscaleClient.writeScope)
}

func ctlDeviceResponse(tags: [String]) -> HTTPResponse {
    let list = tags.map { "\"" + $0 + "\"" }.joined(separator: ",")
    let body = "{\"name\":\"build-box\",\"nodeId\":\"" + ctlDeviceID
        + "\",\"tags\":[" + list + "],\"user\":\"tagged-devices\"}"
    return HTTPResponse(status: 200, headers: [:], body: Array(body.utf8))
}

func ctlWriteResponse(_ status: Int) -> HTTPResponse {
    HTTPResponse(status: status, headers: [:], body: [])
}

/// The six answers one applied approval consumes, in order: read token, the
/// start read, the facts re-read before the write, write token, the write, and
/// the read-back that proves the tags landed.
func ctlApplyResponses(before: [String] = ["tag:ci"], after: [String] = []) -> [HTTPResponse] {
    [
        ctlTokenResponse(ctlReadAccess),
        ctlDeviceResponse(tags: before),
        ctlDeviceResponse(tags: before),
        ctlTokenResponse(ctlWriteAccess),
        ctlWriteResponse(200),
        ctlDeviceResponse(tags: after),
    ]
}

/// The two answers a run that is denied at the sheet consumes.
func ctlDenyResponses(before: [String] = ["tag:ci"]) -> [HTTPResponse] {
    [ctlTokenResponse(ctlReadAccess), ctlDeviceResponse(tags: before)]
}

// MARK: fakes

/// A transport that answers a script and records every request. It never
/// touches a network: a request past the end of the script throws.
actor CtlTransport: Transport {
    private var responses: [HTTPResponse]
    private var requests: [HTTPRequest] = []

    init(_ responses: [HTTPResponse]) {
        self.responses = responses
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        guard !responses.isEmpty else { throw CtlError.noResponse }
        return responses.removeFirst()
    }

    func recorded() -> [HTTPRequest] {
        requests
    }

    func append(_ more: [HTTPResponse]) {
        responses.append(contentsOf: more)
    }
}

/// The system sheet: answers the class it was told to and counts the prompts.
actor CtlAuthenticator: Authenticator {
    nonisolated let touchIDAvailable: Bool
    nonisolated var biometryUsable: Bool { touchIDAvailable }

    private let result: KeyClass
    private var prompts = 0

    init(touchIDAvailable: Bool = true, result: KeyClass = .passcode) {
        self.touchIDAvailable = touchIDAvailable
        self.result = result
    }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        prompts += 1
        return result
    }

    func promptCount() -> Int {
        prompts
    }
}

/// The helper's own popup: answers what the test chose and counts the sheets.
actor CtlReviewer: ChangeReviewer {
    private let answer: ReviewAnswer
    private var shown = 0

    init(answer: ReviewAnswer = .approve) {
        self.answer = answer
    }

    func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
        shown += 1
        return answer
    }

    func sheetCount() -> Int {
        shown
    }
}

actor CtlSigner: Signer {
    private var signs = 0

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        signs += 1
        return [0x30, 0x01, 0x02]
    }

    func signCount() -> Int {
        signs
    }
}

struct CtlSecrets: SecretStore {
    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String) {
        (clientID: ctlClientID, secret: ctlClientCredential)
    }
}

/// A clock a test moves: the limits and the ledger take every time from it.
final class CtlClock: ApproverCore.Clock, @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date

    init(_ date: Date = ctlNow) {
        current = date
    }

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        return current
    }

    func set(_ date: Date) {
        lock.lock()
        defer { lock.unlock() }
        current = date
    }
}

/// The state store every DATA control drives. update is atomic (the actor runs
/// the whole load, transform and store with no suspension point) and is the
/// only way a caller may write: save is counted as a direct save, because the
/// only legitimate caller of save is an update that does not exist in this
/// store. onLoad runs after load took its snapshot and before it returns, and
/// the actor is reentrant at that await, so a hook that calls update there is
/// a writer that lands between a caller's load and its next save: a caller
/// that loads, edits and saves a stale copy loses what the hook wrote.
actor CtlSpyStateStore: StateStore {
    private var stored: HelperState
    private let loadError: Error?
    private var onLoad: (@Sendable (Int) async -> Void)?
    private var directSaveCount = 0
    private var updateCount = 0
    private var loadCount = 0

    init(
        _ state: HelperState = HelperState(),
        loadError: Error? = nil,
        onLoad: (@Sendable (Int) async -> Void)? = nil
    ) {
        stored = state
        self.loadError = loadError
        self.onLoad = onLoad
    }

    func load() async throws -> HelperState {
        loadCount += 1
        if let loadError { throw loadError }
        let snapshot = stored
        if let onLoad { await onLoad(loadCount) }
        return snapshot
    }

    func save(_ state: HelperState) async throws {
        directSaveCount += 1
        stored = state
    }

    func update<T: Sendable>(_ transform: @Sendable (inout HelperState) throws -> T) async throws -> T {
        updateCount += 1
        var copy = stored
        let value = try transform(&copy)
        stored = copy
        return value
    }

    func setOnLoad(_ hook: (@Sendable (Int) async -> Void)?) {
        onLoad = hook
    }

    func snapshot() -> HelperState {
        stored
    }

    func directSaves() -> Int {
        directSaveCount
    }

    func updates() -> Int {
        updateCount
    }

    func loads() -> Int {
        loadCount
    }
}

/// A ledger entry that makes its plan spent, for seeding and for a writer that
/// lands between a caller's load and save.
func ctlLedgerEntry(
    plan index: Int,
    outcome: String = "applied",
    at seconds: TimeInterval = ctlNow.timeIntervalSince1970
) -> LedgerEntry {
    LedgerEntry(
        planID: ctlPlanID(index),
        sealedSHA256Hex: String(repeating: "ab", count: 32),
        at: Date(timeIntervalSince1970: seconds + Double(index % 1000)),
        keyClass: .passcode,
        outcome: outcome
    )
}

func ctlMakeSession(
    transport: CtlTransport,
    authenticator: CtlAuthenticator = CtlAuthenticator(),
    reviewer: CtlReviewer = CtlReviewer(),
    signer: CtlSigner = CtlSigner(),
    state: StateStore,
    clock: ApproverCore.Clock = CtlClock()
) -> ApprovalSession {
    ApprovalSession(
        auth: authenticator,
        reviewer: reviewer,
        signer: signer,
        secrets: CtlSecrets(),
        state: state,
        tailscale: TailscaleClient(transport: transport),
        clock: clock
    )
}

/// ctlStateWithLimits builds a saved state whose popup limits are already
/// spent. The private limit fields are reached through the Codable shape the
/// Keychain blob uses, exactly as a stored item would carry them.
func ctlStateWithLimits(popups: [Date]) throws -> HelperState {
    let object: [String: Any] = [
        "ledger": [],
        "limits": ["popups": popups.map { $0.timeIntervalSinceReferenceDate }],
        "highestEpoch": 0,
        "killSwitch": false,
        "configured": true,
        "passwordAsPresence": false,
    ]
    let data = try JSONSerialization.data(withJSONObject: object)
    return try JSONDecoder().decode(HelperState.self, from: data)
}

func ctlUnconfiguredState() -> HelperState {
    var state = HelperState()
    state.configured = false
    return state
}

// MARK: setup rig

/// The owner's sheet at setup: counts how often it was asked.
actor CtlSetupOwner: OwnerAuthenticator {
    private var asks = 0

    func authenticateOwner(reason: String) async throws {
        asks += 1
    }

    func askCount() -> Int {
        asks
    }
}

/// Where setup stores the credential: records what it stored and removed.
actor CtlSecretWriter: SecretWriter {
    private var storedTailnets: [String] = []
    private var removedTailnets: [String] = []

    func store(tailnetID: String, clientID: String, secret: String) async throws {
        storedTailnets.append(tailnetID)
    }

    func remove(tailnetID: String) async throws {
        removedTailnets.append(tailnetID)
    }

    func stored() -> [String] {
        storedTailnets
    }

    func removed() -> [String] {
        removedTailnets
    }
}

/// One in-memory P-256 key the key maker and the signer share, so the proof
/// signature the session verifies is a real one. Only key P is created:
/// the authenticator answers with no usable biometry.
final class CtlSetupKeys: KeyMaker, Signer, @unchecked Sendable {
    private let lock = NSLock()
    private let key = P256.Signing.PrivateKey()
    private var created = 0
    private var deleted = 0

    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        lock.lock()
        defer { lock.unlock() }
        created += 1
        return [(.passcode, Array(key.publicKey.x963Representation))]
    }

    func deleteKeys() throws {
        lock.lock()
        defer { lock.unlock() }
        deleted += 1
    }

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        Array(try key.signature(for: Data(message)).derRepresentation)
    }

    func createCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return created
    }

    func deleteCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return deleted
    }
}

/// Everything one setup run touches, so a control reads each side effect.
struct CtlSetupRig {
    let owner = CtlSetupOwner()
    let secrets = CtlSecretWriter()
    let keys = CtlSetupKeys()
    let transport: CtlTransport
    let session: SetupSession

    init(responses: [HTTPResponse], state: StateStore) {
        let transport = CtlTransport(responses)
        self.transport = transport
        session = SetupSession(
            owner: owner,
            auth: CtlAuthenticator(touchIDAvailable: false, result: .passcode),
            signer: keys,
            keys: keys,
            secrets: secrets,
            state: state,
            tailscale: TailscaleClient(transport: transport)
        )
    }

    /// run is nil when setup finished and the refusal when it did not.
    func run() async -> SetupRefusal? {
        do {
            _ = try await session.run(
                body: SetupBody(epoch: 1, tags: ["tag:ci"], tailnetID: ctlTailnetID),
                clientID: ctlClientID,
                secret: ctlClientCredential
            )
            return nil
        } catch {
            return error
        }
    }
}
