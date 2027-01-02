import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let testPlanID = "0123456789ab"
private let testDeviceID = "nAAAA11CNTRL"
private let testTailnetID = "T1234CNTRL"
private let fakeReadAccess = "EXAMPLE-not-a-real-read-access"
private let fakeWriteAccess = "EXAMPLE-not-a-real-write-access"
private let testClientID = "kTestClient01"
private let testClientCredential = "EXAMPLE-not-a-real-credential"

private let sessionCreated = "2026-11-30T00:00:00Z"
private let sessionExpires = "2026-11-30T00:10:00Z"
private let sessionNow = Date(timeIntervalSince1970: 1_795_996_805)
private let sessionExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func hexString(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

private func sealedPlanBytes(
    before: [String],
    after: [String],
    tier: String = "reversible",
    created: String = sessionCreated,
    expires: String = sessionExpires,
    id: String = testPlanID
) -> [UInt8] {
    func tagArray(_ tags: [String]) -> JSONValue {
        .array(tags.map { .string($0) })
    }

    func plan(digest: String) -> JSONValue {
        .object([
            (key: "context", value: .string("test")),
            (key: "created", value: .string(created)),
            (key: "digest", value: .string(digest)),
            (key: "effective_tier", value: .string(tier)),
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
                        (key: "device", value: .string(testDeviceID)),
                        (key: "tags", value: tagArray(after)),
                    ])),
                    (key: "credential", value: .string("helper")),
                    (key: "effects", value: .array([])),
                    (key: "operations", value: .array([
                        .string("POST /api/v2/device/" + testDeviceID + "/tags"),
                    ])),
                    (key: "pre_image", value: tagArray(before)),
                    (key: "precondition", value: .object([
                        (key: "kind", value: .string("projection")),
                        (key: "value", value: .string(PlanParser.projection(before))),
                    ])),
                    (key: "scopes", value: .array([.string("devices:core")])),
                    (key: "summary", value: .string("Set tags on the build box")),
                    (key: "tier", value: .string(tier)),
                    (key: "tool", value: .string("device_set_tags")),
                    (key: "undo", value: .string("restore_pre_image")),
                ]),
            ])),
            (key: "tailnet_id", value: .string(testTailnetID)),
            (key: "version", value: .number("2")),
        ])
    }

    let body = StrictJSON.canonical(plan(digest: ""))
    let digest = "sha256:" + hexString(Array(SHA256.hash(data: Data(body))))
    return StrictJSON.canonical(plan(digest: digest))
}

private enum SessionTestError: Error {
    case noResponse
    case postFailed
    case saveFailed
}

private func hexValue(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 0x30...0x39:
        return byte - 0x30
    case 0x41...0x46:
        return byte - 0x41 + 10
    case 0x61...0x66:
        return byte - 0x61 + 10
    default:
        return nil
    }
}

private func formFields(_ body: [UInt8]) -> [String: String] {
    func decode(_ bytes: ArraySlice<UInt8>) -> String {
        var out: [UInt8] = []
        var index = bytes.startIndex
        while index < bytes.endIndex {
            if bytes[index] == 0x2B {
                out.append(0x20)
                index += 1
                continue
            }
            if bytes[index] == 0x25, index + 2 < bytes.endIndex,
               let high = hexValue(bytes[index + 1]), let low = hexValue(bytes[index + 2]) {
                out.append(high << 4 | low)
                index += 3
                continue
            }
            out.append(bytes[index])
            index += 1
        }
        return String(decoding: out, as: UTF8.self)
    }

    var fields: [String: String] = [:]
    for pair in body.split(separator: 0x26, omittingEmptySubsequences: true) {
        guard let equals = pair.firstIndex(of: 0x3D) else { continue }
        fields[decode(pair[..<equals])] = decode(pair[pair.index(after: equals)...])
    }
    return fields
}

private func tokenScope(_ request: HTTPRequest) -> String? {
    formFields(request.body)["scope"]
}

private actor SessionEventLog {
    private var events: [String] = []

    func append(_ event: String) {
        events.append(event)
    }

    func recorded() -> [String] {
        events
    }
}

private actor PromptGate {
    private var prompted = false
    private var released = false
    private var promptWaiters: [CheckedContinuation<Void, Never>] = []
    private var releaseWaiters: [CheckedContinuation<Void, Never>] = []

    func markPrompted() {
        prompted = true
        let waiters = promptWaiters
        promptWaiters.removeAll()
        for waiter in waiters { waiter.resume() }
    }

    func wasPrompted() -> Bool {
        prompted
    }

    func waitUntilPrompted() async {
        if prompted { return }
        await withCheckedContinuation { promptWaiters.append($0) }
    }

    func waitUntilReleased() async {
        if released { return }
        await withCheckedContinuation { releaseWaiters.append($0) }
    }

    func release() {
        released = true
        let waiters = releaseWaiters
        releaseWaiters.removeAll()
        for waiter in waiters { waiter.resume() }
    }
}

private actor SessionTransport: Transport {
    private var responses: [HTTPResponse]
    private let thrownOnPost: Error?
    private let log: SessionEventLog?
    private let onWriteToken: (@Sendable () async -> Void)?
    /// Fires when the write stage's device re-read arrives (the second device
    /// GET): a point after the post-sheet settings check and before the write
    /// token request, so a test can change state exactly between them.
    private let onWriteDeviceRead: (@Sendable () async -> Void)?
    private var deviceReads = 0
    private var requests: [HTTPRequest] = []

    init(
        _ responses: [HTTPResponse],
        thrownOnPost: Error? = nil,
        log: SessionEventLog? = nil,
        onWriteToken: (@Sendable () async -> Void)? = nil,
        onWriteDeviceRead: (@Sendable () async -> Void)? = nil
    ) {
        self.responses = responses
        self.thrownOnPost = thrownOnPost
        self.log = log
        self.onWriteToken = onWriteToken
        self.onWriteDeviceRead = onWriteDeviceRead
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        if request.method == "GET", request.url.path.hasPrefix("/api/v2/device/"), let onWriteDeviceRead {
            deviceReads += 1
            if deviceReads == 2 {
                await onWriteDeviceRead()
            }
        }
        if let log {
            if request.url.path == "/api/v2/oauth/token", let scope = tokenScope(request) {
                await log.append("token:" + scope)
            } else if request.method == "GET" {
                await log.append("device")
            } else if request.method == "POST", request.url.path.hasSuffix("/tags") {
                await log.append("post")
            }
        }
        if request.url.path == "/api/v2/oauth/token", tokenScope(request) == "devices:core",
           let onWriteToken {
            await onWriteToken()
        }
        if request.method == "POST", request.url.path.hasSuffix("/tags"), let thrownOnPost {
            throw thrownOnPost
        }
        guard !responses.isEmpty else { throw SessionTestError.noResponse }
        return responses.removeFirst()
    }

    func recorded() -> [HTTPRequest] {
        requests
    }
}

private actor SessionSigner: Signer {
    private let signature: [UInt8]
    private var messages: [[UInt8]] = []
    private var classes: [KeyClass] = []

    init(signature: [UInt8]) {
        self.signature = signature
    }

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        messages.append(message)
        classes.append(keyClass)
        return signature
    }

    func recordedMessages() -> [[UInt8]] {
        messages
    }

    func recordedKeyClasses() -> [KeyClass] {
        classes
    }
}

private actor SessionAuthenticator: Authenticator {
    nonisolated let touchIDAvailable: Bool

    /// The fake's biometry answer is the same flag: the approval session
    /// decides on touchIDAvailable, so these tests never need them to differ.
    nonisolated var biometryUsable: Bool {
        touchIDAvailable
    }

    private let result: KeyClass
    private let denies: Bool
    private let log: SessionEventLog?
    private let gate: PromptGate?
    private var reasons: [String] = []
    private var requirements: [Requirement] = []

    init(
        touchIDAvailable: Bool,
        result: KeyClass = .biometric,
        denies: Bool = false,
        log: SessionEventLog? = nil,
        gate: PromptGate? = nil
    ) {
        self.touchIDAvailable = touchIDAvailable
        self.result = result
        self.denies = denies
        self.log = log
        self.gate = gate
    }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        reasons.append(reason)
        requirements.append(requirement)
        if let log { await log.append("prompt") }
        if let gate {
            await gate.markPrompted()
            await gate.waitUntilReleased()
        }
        if denies { throw Denied() }
        return result
    }

    func promptCount() -> Int {
        reasons.count
    }

    func recordedReasons() -> [String] {
        reasons
    }

    func recordedRequirements() -> [Requirement] {
        requirements
    }
}

/// SessionReviewer is the helper's own popup in the tests: it records the sheet
/// it was shown and answers what the test chose.
private actor SessionReviewer: ChangeReviewer {
    private let answer: ReviewAnswer
    private let log: SessionEventLog?
    private var sheets: [ReviewSheet] = []

    init(answer: ReviewAnswer = .approve, log: SessionEventLog? = nil) {
        self.answer = answer
        self.log = log
    }

    func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
        sheets.append(sheet)
        if let log { await log.append("review") }
        return answer
    }

    func reviewCount() -> Int {
        sheets.count
    }

    func recordedSheets() -> [ReviewSheet] {
        sheets
    }
}

/// ReviewWaiter holds the reviewer's answer until the test releases it, so the
/// test can cancel the session's task while the popup is up.
private actor ReviewWaiter {
    private var reviewing = false
    private var answered = false
    private var reviewingWaiters: [CheckedContinuation<Void, Never>] = []
    private var answerWaiters: [CheckedContinuation<Void, Never>] = []

    func markReviewing() {
        reviewing = true
        let waiters = reviewingWaiters
        reviewingWaiters.removeAll()
        for waiter in waiters { waiter.resume() }
    }

    func waitUntilReviewing() async {
        if reviewing { return }
        await withCheckedContinuation { reviewingWaiters.append($0) }
    }

    func waitUntilAnswered() async {
        if answered { return }
        await withCheckedContinuation { answerWaiters.append($0) }
    }

    func answer() {
        answered = true
        let waiters = answerWaiters
        answerWaiters.removeAll()
        for waiter in waiters { waiter.resume() }
    }
}

/// BlockingReviewer answers only when the test says so.
private actor BlockingReviewer: ChangeReviewer {
    private let waiter: ReviewWaiter
    private let answer: ReviewAnswer

    init(waiter: ReviewWaiter, answer: ReviewAnswer) {
        self.waiter = waiter
        self.answer = answer
    }

    func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
        await waiter.markReviewing()
        await waiter.waitUntilAnswered()
        return answer
    }
}

private actor SessionStateStore: StateStore {
    private var stored: HelperState
    private let failSaveAt: Int?
    private var saves = 0
    private var snapshots: [HelperState] = []

    init(_ state: HelperState = HelperState(), failSaveAt: Int? = nil) {
        stored = state
        self.failSaveAt = failSaveAt
    }

    func load() async throws -> HelperState {
        // The Keychain saves bytes, not a struct: a fresh session decodes what
        // was actually persisted, so an in-memory-only field cannot survive a
        // crash or a later launch.
        let data = try JSONEncoder().encode(stored)
        return try JSONDecoder().decode(HelperState.self, from: data)
    }

    func save(_ state: HelperState) async throws {
        saves += 1
        if let failSaveAt, saves == failSaveAt { throw SessionTestError.saveFailed }
        stored = state
        snapshots.append(state)
    }

    func snapshot() -> HelperState {
        stored
    }

    func savedSnapshots() -> [HelperState] {
        snapshots
    }
}

private struct SessionSecrets: SecretStore {
    let clientID: String
    let clientCredential: String

    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String) {
        (clientID: clientID, secret: clientCredential)
    }
}

private struct SessionClock: ApproverCore.Clock {
    let date: Date

    func now() -> Date {
        date
    }
}

private final class SteppingClock: ApproverCore.Clock, @unchecked Sendable {
    private let lock = NSLock()
    private var dates: [Date]
    private var last: Date

    init(_ dates: [Date]) {
        self.dates = dates
        self.last = dates.last ?? Date(timeIntervalSince1970: 0)
    }

    func now() -> Date {
        lock.lock()
        defer { lock.unlock() }
        guard !dates.isEmpty else { return last }
        last = dates.removeFirst()
        return last
    }
}

/// tokenResponse answers one token request exactly as the endpoint is
/// assumed to: the scope member names the scope that was asked for, the read
/// scope for the read token and the write scope for the write token (round 9:
/// the session refuses any other scope). A nil scope leaves the member out.
private func tokenResponse(_ access: String, scope: String?) -> HTTPResponse {
    var body = "{\"access_token\":\"" + access + "\",\"expires_in\":3600,\"token_type\":\"bearer\""
    if let scope {
        body += ",\"scope\":\"" + scope + "\""
    }
    body += "}"
    return HTTPResponse(status: 200, headers: [:], body: Array(body.utf8))
}

private func tokenResponse(_ access: String) -> HTTPResponse {
    tokenResponse(access, scope: access == fakeReadAccess ? TailscaleClient.readScope : TailscaleClient.writeScope)
}

private func deviceResponse(
    tags: [String],
    name: String = "build-box",
    user: String = "tagged-devices",
    nodeID: String = testDeviceID
) -> HTTPResponse {
    let list = tags.map { "\"" + $0 + "\"" }.joined(separator: ",")
    let body = "{\"name\":\"" + name + "\",\"nodeId\":\"" + nodeID
        + "\",\"tags\":[" + list + "],\"user\":\"" + user + "\"}"
    return HTTPResponse(status: 200, headers: [:], body: Array(body.utf8))
}

private func writeResponse(_ status: Int) -> HTTPResponse {
    HTTPResponse(status: status, headers: [:], body: [])
}

private func happyResponses() -> [HTTPResponse] {
    [
        tokenResponse(fakeReadAccess),
        deviceResponse(tags: ["tag:ci"]),
        deviceResponse(tags: ["tag:ci"]),
        tokenResponse(fakeWriteAccess),
        writeResponse(200),
        deviceResponse(tags: []),
    ]
}

private func makeSession(
    transport: SessionTransport,
    authenticator: SessionAuthenticator,
    signer: SessionSigner,
    stateStore: SessionStateStore,
    clock: ApproverCore.Clock = SessionClock(date: sessionNow),
    reviewer: ChangeReviewer = SessionReviewer()
) -> ApprovalSession {
    ApprovalSession(
        auth: authenticator,
        reviewer: reviewer,
        signer: signer,
        secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
        state: stateStore,
        tailscale: TailscaleClient(transport: transport),
        clock: clock
    )
}

private func tagWriteRequests(_ requests: [HTTPRequest]) -> [HTTPRequest] {
    requests.filter { $0.method == "POST" && $0.url.path == "/api/v2/device/" + testDeviceID + "/tags" }
}

private func writeTokenRequests(_ requests: [HTTPRequest]) -> [HTTPRequest] {
    requests.filter { $0.url.path == "/api/v2/oauth/token" && tokenScope($0) == "devices:core" }
}

/// assertResultRoundTrips encodes one session result the way the helper writes
/// it and decodes it the way Go does, then compares every field: a result the
/// session can return but its own decoder refuses is a protocol hole.
private func assertResultRoundTrips(
    _ result: ApprovalResult,
    now: Date = sessionNow,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    let frame = Messages.result(result, now: now)
    do {
        let decoded = try Messages.decodeResult(frame)
        XCTAssertEqual(decoded.outcome, Messages.outcomeName(result.outcome), "outcome", file: file, line: line)
        XCTAssertEqual(decoded.keyClass, result.keyClass, "key class", file: file, line: line)
        XCTAssertEqual(decoded.signature, result.signature, "signature", file: file, line: line)
        XCTAssertEqual(
            decoded.passwordAsPresence,
            result.passwordAsPresence,
            "the password-as-presence flag",
            file: file,
            line: line
        )
        if case let .refused(refusal) = result.outcome {
            XCTAssertEqual(decoded.refusal, Messages.refusalName(refusal), "refusal", file: file, line: line)
        } else {
            XCTAssertEqual(decoded.refusal, "", "a non-refused result carried a refusal name", file: file, line: line)
        }
    } catch {
        XCTFail("the session's \(result.outcome) result does not decode: \(error)", file: file, line: line)
    }
}

/// stateWithLimits builds a saved state whose popup limits are already spent.
/// The private fields are reached through the Codable shape the Keychain blob
/// uses, exactly as a real stored item would carry them.
private func stateWithLimits(popups: [Date], suppressedUntil: Date? = nil) throws -> HelperState {
    var limits: [String: Any] = [
        "popups": popups.map { $0.timeIntervalSinceReferenceDate },
    ]
    if let suppressedUntil {
        limits["suppressedUntil"] = suppressedUntil.timeIntervalSinceReferenceDate
    }
    let object: [String: Any] = [
        "ledger": [],
        "limits": limits,
        "highestEpoch": 0,
        "killSwitch": false,
        "configured": true,
        "passwordAsPresence": false,
    ]
    let data = try JSONSerialization.data(withJSONObject: object)
    return try JSONDecoder().decode(HelperState.self, from: data)
}

private func runSession(
    sealed: [UInt8]? = nil,
    responses: [HTTPResponse],
    authenticator: SessionAuthenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode),
    signer: SessionSigner = SessionSigner(signature: [0x30]),
    stateStore: SessionStateStore = SessionStateStore(),
    minAssurance: Assurance = .session,
    peerEpoch: Int = 1,
    clock: ApproverCore.Clock = SessionClock(date: sessionNow)
) async -> ApprovalResult {
    let session = makeSession(
        transport: SessionTransport(responses),
        authenticator: authenticator,
        signer: signer,
        stateStore: stateStore,
        clock: clock
    )
    return await session.run(
        sealed: sealed ?? sealedPlanBytes(before: ["tag:ci"], after: []),
        explainerModelled: true,
        minAssurance: minAssurance,
        peerEpoch: peerEpoch
    )
}

/// assertRefusedRoundTrips checks the refusal and its wire form: a refusal the
/// session returns but its own decoder refuses is a protocol hole (review 5,
/// M-2).
private func assertRefusedRoundTrips(
    _ result: ApprovalResult,
    _ refusal: Refusal,
    now: Date = sessionNow,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertEqual(result.outcome, .refused(refusal), file: file, line: line)
    assertResultRoundTrips(result, now: now, file: file, line: line)
}

/// runWithPromptChange runs one session to the popup and applies a settings
/// change while it is open: the post-prompt re-checks (kill switch, tombstone,
/// opt-in) all have this shape (review 5, M-2).
private func runWithPromptChange(
    _ change: @escaping @Sendable (inout HelperState) -> Void,
    touchIDAvailable: Bool = true,
    minAssurance: Assurance = .session,
    initial: HelperState = HelperState()
) async -> ApprovalResult {
    let gate = PromptGate()
    let stateStore = SessionStateStore(initial)
    let session = makeSession(
        transport: SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ]),
        authenticator: SessionAuthenticator(
            touchIDAvailable: touchIDAvailable,
            result: .passcode,
            gate: gate
        ),
        signer: SessionSigner(signature: [0x30]),
        stateStore: stateStore
    )
    async let running = session.run(
        sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
        explainerModelled: true,
        minAssurance: minAssurance,
        peerEpoch: 1
    )
    await gate.waitUntilPrompted()
    _ = try? await stateStore.update { fresh in change(&fresh) }
    await gate.release()
    return await running
}

/// runWithWriteTokenChange applies a settings change while the write token is
/// requested: that instant is after the post-prompt re-check and before the
/// in-flight update, the window review 5 (n-1, M-2, M-3) names.
private func runWithWriteTokenChange(
    _ change: @escaping @Sendable (inout HelperState) -> Void,
    touchIDAvailable: Bool = true,
    minAssurance: Assurance = .session,
    initial: HelperState = HelperState()
) async -> ApprovalResult {
    let stateStore = SessionStateStore(initial)
    let transport = SessionTransport(happyResponses(), onWriteToken: {
        _ = try? await stateStore.update { fresh in change(&fresh) }
    })
    let session = makeSession(
        transport: transport,
        authenticator: SessionAuthenticator(touchIDAvailable: touchIDAvailable, result: .passcode),
        signer: SessionSigner(signature: [0x30]),
        stateStore: stateStore
    )
    return await session.run(
        sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
        explainerModelled: true,
        minAssurance: minAssurance,
        peerEpoch: 1
    )
}

final class SessionTests: XCTestCase {
    func testHappyPathPostsOnceAndRecordsLedger() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30, 0x01, 0x02])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .passcode)
        XCTAssertEqual(result.signature, [0x30, 0x01, 0x02])
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.count, 1, "the in-flight entry is settled, not duplicated")
        XCTAssertEqual(ledger.first?.planID, testPlanID)
        XCTAssertEqual(ledger.first?.outcome, "applied")
        XCTAssertEqual(ledger.first?.keyClass, .passcode)
        XCTAssertEqual(ledger.first?.sealedSHA256Hex, hexString(Array(SHA256.hash(data: Data(sealed)))))
        let messages = await signer.recordedMessages()
        let expected = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed))),
            passwordAsPresence: false
        )
        XCTAssertEqual(messages, [expected])
        let classes = await signer.recordedKeyClasses()
        XCTAssertEqual(classes, [.passcode])
    }

    func testDenyMakesNoPostAndSuppresses() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, denies: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .denied)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 2)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a deny requests no write token")
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["denied"])
        let firstPromptCount = await authenticator.promptCount()
        XCTAssertEqual(firstPromptCount, 1)

        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(
            second.outcome,
            .refused(.suppressedAfterDeny(until: sessionNow.addingTimeInterval(Limits.suppression)))
        )
        let secondPromptCount = await authenticator.promptCount()
        XCTAssertEqual(secondPromptCount, 1)
        let requestsAfter = await transport.recorded()
        XCTAssertEqual(requestsAfter.count, 2)
    }

    func testDriftAfterApprovalAbortsWithoutPost() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci", "tag:web"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .preconditionFailed)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 3)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["precondition_failed"])
    }

    func testReadBackMismatchIsOutcomeUnknown() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
            writeResponse(200),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .outcomeUnknown)
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["outcome_unknown"])
    }

    func testUsedPlanRefusedWithoutPrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        var state = HelperState()
        try? state.record(LedgerEntry(
            planID: testPlanID,
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: sessionNow,
            keyClass: .biometric,
            outcome: "applied"
        ))
        let transport = SessionTransport([])
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.alreadyUsed))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testKillSwitchRefusesWithoutPrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        var state = HelperState()
        state.killSwitch = true
        let transport = SessionTransport([])
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.killSwitchOn))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testWideningWithTouchIDDemandsBiometric() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci", "tag:web"])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
            writeResponse(200),
            deviceResponse(tags: ["tag:ci", "tag:web"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .biometric)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .biometric)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.biometricOnly])
        let reasons = await authenticator.recordedReasons()
        XCTAssertTrue(reasons.first?.contains("build-box") == true)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.first?.keyClass, .biometric)
    }

    func testTokenNeverInResultOrState() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(result.outcome, .applied)

        let snapshot = await stateStore.snapshot()
        let encoded = try JSONEncoder().encode(snapshot)
        let stateText = String(decoding: encoded, as: UTF8.self)
        let resultText = String(describing: result)
        let messages = await signer.recordedMessages()
        let joined = messages.flatMap { $0 }
        let messageText = String(decoding: joined, as: UTF8.self)
        for access in [fakeReadAccess, fakeWriteAccess] {
            XCTAssertFalse(stateText.contains(access), "the token reached the saved state")
            XCTAssertFalse(resultText.contains(access), "the token reached the result")
            XCTAssertFalse(messageText.contains(access), "the token reached the signed message")
        }
    }

    func testOldPeerEpochRefused() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        var state = HelperState()
        state.highestEpoch = 5
        let transport = SessionTransport([])
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 4)

        XCTAssertEqual(result.outcome, .refused(.epochTooOld))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testPasscodeAnswerToBiometricRequirementIsRefused() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci", "tag:web"])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.wrongKeyClass))
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a refused key class requests no write token")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a refused key class signs nothing")
    }

    func testWriteTokenOnlyAfterApproval() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let log = SessionEventLog()
        let transport = SessionTransport(happyResponses(), log: log)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, log: log)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(result.outcome, .applied)

        let events = await log.recorded()
        let readIndex = events.firstIndex(of: "token:devices:core:read")
        let promptIndex = events.firstIndex(of: "prompt")
        let writeIndex = events.lastIndex(of: "token:devices:core")
        let postIndex = events.firstIndex(of: "post")
        XCTAssertNotNil(readIndex)
        XCTAssertNotNil(promptIndex)
        XCTAssertNotNil(writeIndex)
        XCTAssertNotNil(postIndex)
        if let readIndex, let promptIndex, let writeIndex, let postIndex {
            XCTAssertLessThan(readIndex, promptIndex, "the read token is fetched before the prompt")
            XCTAssertLessThan(promptIndex, writeIndex, "the write token is fetched only after the approval")
            XCTAssertLessThan(writeIndex, postIndex)
        }
    }

    func testConcurrentRunsPostOnce() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let first = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        for _ in 0..<200 {
            if await authenticator.promptCount() > 0 { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(second.outcome, .refused(.busy))
        await gate.release()
        let firstResult = await first

        XCTAssertEqual(firstResult.outcome, .applied)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    func testSaveFailureBeforePostMakesNoPost() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        // With the pre-token settings re-read (final review F1, M3) the third
        // save is the fresh read before the write token, so this failure now
        // stops the token itself: no token, no POST.
        let stateStore = SessionStateStore(failSaveAt: 3)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.stateUnsaved))
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a save that fails before the token still minted one")
    }

    func testSaveFailureAfterPostIsOutcomeUnknown() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        // The pre-token settings re-read (final review F1, M3) inserts one
        // save between the post-sheet check and the in-flight update, so the
        // save that fails after the POST is now the fifth.
        let stateStore = SessionStateStore(failSaveAt: 5)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .outcomeUnknown)
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    func testInFlightEntryBlocksReplay() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(
            [
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
                deviceResponse(tags: ["tag:ci"]),
                tokenResponse(fakeWriteAccess),
            ],
            thrownOnPost: SessionTestError.postFailed
        )
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let first = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(first.outcome, .outcomeUnknown)
        let snapshots = await stateStore.savedSnapshots()
        XCTAssertTrue(
            snapshots.contains { snapshot in snapshot.ledger.contains { $0.outcome == "in_flight" } },
            "the in-flight entry is written before the POST"
        )

        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(second.outcome, .refused(.alreadyUsed))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1, "the replay never reaches a prompt")
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    func testPlanExpiringDuringPromptIsNotApplied() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let clock = SteppingClock([sessionNow, sessionExpiry])
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            clock: clock
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.expired))
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a plan that expired during the prompt is not signed")
    }

    func testDenySuppressionCountsFromTheDeny() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, denies: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let deniedAt = sessionNow.addingTimeInterval(300)
        let clock = SteppingClock([sessionNow, deniedAt, deniedAt.addingTimeInterval(1)])
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            clock: clock
        )

        let first = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(first.outcome, .denied)

        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(
            second.outcome,
            .refused(.suppressedAfterDeny(until: deniedAt.addingTimeInterval(600))),
            "the ten minutes start when the person denies, not when the popup opened"
        )
    }

    func testTransportErrorOnPostIsOutcomeUnknown() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(
            [
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
                deviceResponse(tags: ["tag:ci"]),
                tokenResponse(fakeWriteAccess),
            ],
            thrownOnPost: SessionTestError.postFailed
        )
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .outcomeUnknown)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["outcome_unknown"])
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    func testRefusalBeforePromptSpendsNoSlot() async throws {
        let longLived = sealedPlanBytes(
            before: ["tag:ci"],
            after: [],
            created: sessionCreated,
            expires: "2026-12-01T01:00:00Z"
        )
        let valid = sealedPlanBytes(before: ["tag:ci"], after: [])
        var responses: [HTTPResponse] = []
        for _ in 0..<3 {
            responses.append(tokenResponse(fakeReadAccess))
            responses.append(deviceResponse(tags: ["tag:ci"]))
        }
        responses.append(contentsOf: happyResponses())
        let transport = SessionTransport(responses)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        for _ in 0..<3 {
            let refused = await session.run(sealed: longLived, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
            XCTAssertEqual(refused.outcome, .refused(.lifetimeTooLong))
        }
        let promptCountBefore = await authenticator.promptCount()
        XCTAssertEqual(promptCountBefore, 0)

        let applied = await session.run(sealed: valid, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(applied.outcome, .applied, "the refusals spent no popup slot")
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
    }

    func testNotConfiguredRefusesWithoutPrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        var state = HelperState()
        state.tombstone()
        let transport = SessionTransport([])
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.notConfigured))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testFailedSaveDoesNotLockOut() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let firstResponses: [HTTPResponse] = [
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
        ]
        let transport = SessionTransport(firstResponses + happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        // The pre-token settings re-read (final review F1, M3) inserts one
        // save between the post-sheet check and the in-flight update, so the
        // first run's failing save — the one before the write — is now the
        // fourth.
        let stateStore = SessionStateStore(failSaveAt: 4)
        let first = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let firstResult = await first.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(firstResult.outcome, .refused(.stateUnsaved))
        let requestsAfterFirst = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requestsAfterFirst).isEmpty, "the failed save is before the write")

        let fresh = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )
        let secondResult = await fresh.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertNotEqual(
            secondResult.outcome,
            .refused(.busy),
            "a failed save left the in-flight mark in the saved state"
        )
        XCTAssertEqual(secondResult.outcome, .applied)
    }

    func testSimultaneousRunsSecondRefusedBusy() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let first = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        async let second = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        for _ in 0..<200 {
            if await authenticator.promptCount() > 0 { break }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        await gate.release()
        let firstResult = await first
        let secondResult = await second
        let outcomes = [firstResult.outcome, secondResult.outcome]

        XCTAssertEqual(
            outcomes.filter { $0 == .refused(.busy) }.count,
            1,
            "one of two runs started together is refused as busy"
        )
        XCTAssertEqual(outcomes.filter { $0 == .applied }.count, 1)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    func testFailedFirstSaveRefusesBeforePrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(failSaveAt: 1)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.stateUnsaved))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "the popup slot was saved before the prompt was shown")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
    }

    func testNoChangePlanRefusedBeforePrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci"])
        let transport = SessionTransport([])
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.unsupportedTool))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a no-change plan is refused before any token request")
    }

    func testWriteTokenFailureLeavesPlanReusable() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let firstResponses: [HTTPResponse] = [
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            writeResponse(500),
        ]
        let transport = SessionTransport(firstResponses + happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let first = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(first.outcome, .notRun, "the plan was approved but not run")
        let afterFirst = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(afterFirst).isEmpty, "no write is sent when the write token fails")
        let ledgerAfterFirst = await stateStore.snapshot().ledger
        XCTAssertEqual(ledgerAfterFirst.map(\.outcome), ["not_run"])

        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(second.outcome, .applied, "a plan that did not run can be approved again")
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 2, "the retry opens a fresh popup")
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
    }

    // Round 9: the read token must come back with exactly devices:core:read.
    // A grant that reports a wider scope, another one, or none is refused at
    // the token, before any device read is made with it, so nothing reaches the
    // popup, the signer or the ledger, and the plan stays usable. The answers
    // behind the token are the ones a normal run would get: a run that used
    // the grant anyway would read the device and finish.
    func testReadTokenWithAnotherScopeIsRefusedBeforeAnyDeviceRead() async throws {
        let scopes: [String?] = ["devices:core", "devices:core:read devices:routes", "all", "", nil]
        for scope in scopes {
            let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
            let transport = SessionTransport(
                [tokenResponse(fakeReadAccess, scope: scope)] + Array(happyResponses().dropFirst())
            )
            let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
            let signer = SessionSigner(signature: [0x30])
            let stateStore = SessionStateStore()
            let session = makeSession(
                transport: transport,
                authenticator: authenticator,
                signer: signer,
                stateStore: stateStore
            )

            let result = await session.run(
                sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: 1
            )

            XCTAssertEqual(result.outcome, .failed(0), "\(label): the read token was used")
            XCTAssertNil(result.keyClass, "\(label): a key class came back")
            XCTAssertNil(result.signature, "\(label): a signature came back")
            assertResultRoundTrips(result)
            let requests = await transport.recorded()
            XCTAssertEqual(requests.count, 1, "\(label): a request followed the refused read token")
            XCTAssertTrue(requests.allSatisfy { $0.method == "POST" }, "\(label): a device was read with the refused token")
            let prompts = await authenticator.promptCount()
            XCTAssertEqual(prompts, 0, "\(label): the popup opened")
            let messages = await signer.recordedMessages()
            XCTAssertTrue(messages.isEmpty, "\(label): something was signed")
            let state = await stateStore.snapshot()
            XCTAssertTrue(state.ledger.isEmpty, "\(label): the ledger was written")
            XCTAssertEqual(state.highestEpoch, 1, "\(label): the admission was not persisted")
        }
    }

    // Round 9: the same check at the write token. The approval was given, so
    // the run ends not_run and the ledger says so, but the write request is
    // never built: no tag POST, no read-back, and no request of any kind after
    // the refused token.
    func testWriteTokenWithAnotherScopeIsNotRunAndSendsNoWrite() async throws {
        let scopes: [String?] = ["devices:core devices:routes", "devices:core:read", "all", "", nil]
        for scope in scopes {
            let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
            let transport = SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
                deviceResponse(tags: ["tag:ci"]),
                tokenResponse(fakeWriteAccess, scope: scope),
                writeResponse(200),
                deviceResponse(tags: []),
            ])
            let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
            let signer = SessionSigner(signature: [0x30])
            let stateStore = SessionStateStore()
            let session = makeSession(
                transport: transport,
                authenticator: authenticator,
                signer: signer,
                stateStore: stateStore
            )

            let result = await session.run(
                sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: 1
            )

            XCTAssertEqual(result.outcome, .notRun, "\(label): the write token was used")
            assertResultRoundTrips(result)
            let requests = await transport.recorded()
            XCTAssertEqual(writeTokenRequests(requests).count, 1, "\(label): the write token was not requested exactly once")
            XCTAssertTrue(tagWriteRequests(requests).isEmpty, "\(label): a tag write was sent")
            XCTAssertEqual(requests.count, 4, "\(label): a request followed the refused write token")
            let prompts = await authenticator.promptCount()
            XCTAssertEqual(prompts, 1, "\(label): the popup did not open exactly once before the write token")
            let messages = await signer.recordedMessages()
            XCTAssertEqual(messages.count, 1, "\(label): something was signed after the refused token")
            let ledger = await stateStore.snapshot().ledger
            XCTAssertEqual(ledger.map(\.outcome), ["not_run"], "\(label): the ledger does not say not_run")
        }
    }

    func testServerErrorOnPostIsOutcomeUnknown() async throws {
        for status in [502, 503, 504] {
            let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
            let transport = SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
                deviceResponse(tags: ["tag:ci"]),
                tokenResponse(fakeWriteAccess),
                writeResponse(status),
            ])
            let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
            let signer = SessionSigner(signature: [0x30])
            let stateStore = SessionStateStore()
            let session = makeSession(
                transport: transport,
                authenticator: authenticator,
                signer: signer,
                stateStore: stateStore
            )

            let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

            XCTAssertEqual(result.outcome, .outcomeUnknown, "HTTP \(status) on the write may have landed")
            let ledger = await stateStore.snapshot().ledger
            XCTAssertEqual(ledger.map(\.outcome), ["outcome_unknown"], "HTTP \(status)")
            let requests = await transport.recorded()
            XCTAssertEqual(tagWriteRequests(requests).count, 1)
        }

        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
            writeResponse(403),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )
        let refused = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(refused.outcome, .failed(403), "a refused write stays failed")
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["failed"])
    }

    func testPresenceTierWithoutBiometryRefusedBeforePrompt() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: false)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.presenceUnavailable))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "the refusal comes before any write token")
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a refusal before the prompt records nothing")
        var limits = snapshot.limits
        XCTAssertNoThrow(try limits.check(now: sessionNow), "no popup slot was spent")
    }

    func testPresenceTierWithOptInSignsFlaggedMessage() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        var state = HelperState()
        state.passwordAsPresence = true
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .passcode)
        XCTAssertTrue(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.passcodeOnly])
        let messages = await signer.recordedMessages()
        let expected = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed))),
            passwordAsPresence: true
        )
        XCTAssertEqual(messages, [expected])
        XCTAssertTrue(
            String(decoding: messages.first ?? [], as: UTF8.self).hasSuffix("\npassword-as-presence")
        )
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.passwordAsPresence), [true])
    }

    func testPasscodeAnswerToPresenceTierWithTouchIDIsWrongKeyClass() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.wrongKeyClass))
        XCTAssertEqual(result.keyClass, .passcode)
        XCTAssertFalse(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.biometricOnly])
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a refused key class signs nothing")
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
    }

    func testSessionTierUnflaggedEvenWithOptIn() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        var state = HelperState()
        state.passwordAsPresence = true
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertFalse(result.passwordAsPresence)
        let messages = await signer.recordedMessages()
        let expected = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed))),
            passwordAsPresence: false
        )
        XCTAssertEqual(messages, [expected])
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.passwordAsPresence), [false])
    }

    // Review 1, I-1 / PROBE1: the owner presses "Turn off changes" while the
    // popup is open. The run must stop before the write token, and the kill
    // switch must still be on afterwards.
    func testKillSwitchDuringPromptStopsTheWrite() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.killSwitch = true
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .refused(.killSwitchOn))
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.killSwitch, "the approval released the owner's kill switch")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "the kill switch is checked before the write token")
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
    }

    // Review 1, I-1 / PROBE2, and review 4, n-2 / VIGIL SEC-001: the owner
    // turns the opt-in off while the popup is open. The decision used the
    // opt-in, so the approval must be refused, and it must not put the old
    // opt-in back.
    func testOptInOffDuringPromptStaysOff() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        var initial = HelperState()
        initial.passwordAsPresence = true
        let stateStore = SessionStateStore(initial)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.passwordAsPresence = false
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .refused(.presenceUnavailable))
        XCTAssertNil(result.signature)
        let snapshot = await stateStore.snapshot()
        XCTAssertFalse(snapshot.passwordAsPresence, "the approval wrote back the old opt-in")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a revoked opt-in requested a write token")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a revoked opt-in signed a message")
    }

    // Review 1, I-1 / PROBE3: a settings save while the popup is open must not
    // drop the ledger entry the approval writes, and the approval must not drop
    // the settings change.
    func testSettingsWriteDuringPromptKeepsBothChanges() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            try? fresh.record(LedgerEntry(
                planID: "fedcba987654",
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: sessionNow,
                keyClass: .biometric,
                outcome: "applied"
            ))
            fresh.passwordAsPresence = true
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .applied)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.passwordAsPresence, "the approval overwrote the settings change")
        XCTAssertEqual(snapshot.highestEpoch, 1, "the approval overwrote the recorded epoch")
        XCTAssertTrue(
            snapshot.ledger.contains { $0.planID == "fedcba987654" },
            "the approval overwrote a ledger entry written while the popup was open"
        )
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == testPlanID && $0.outcome == "applied" })
    }

    // Review 1, I-7 / plant E6: the in-flight entry is what survives a crash
    // after the POST, so it must carry the weaker-approval flag.
    func testInFlightEntryCarriesTheFlag() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        var initial = HelperState()
        initial.passwordAsPresence = true
        let stateStore = SessionStateStore(initial)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )
        XCTAssertEqual(result.outcome, .applied)

        let snapshots = await stateStore.savedSnapshots()
        let inFlight = snapshots.flatMap(\.ledger).filter { $0.outcome == "in_flight" }
        XCTAssertFalse(inFlight.isEmpty, "no snapshot carried the in-flight entry")
        for entry in inFlight {
            XCTAssertTrue(entry.passwordAsPresence, "the in-flight entry lost the password-as-presence flag")
        }
    }

    // Review 1, I-7 / plant E7: a denied prompt on the opt-in path is a weaker
    // attempt too, and the ledger must say so.
    func testDeniedEntryCarriesTheFlag() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: false, denies: true)
        let signer = SessionSigner(signature: [0x30])
        var initial = HelperState()
        initial.passwordAsPresence = true
        let stateStore = SessionStateStore(initial)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )
        XCTAssertEqual(result.outcome, .denied)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["denied"])
        XCTAssertEqual(ledger.map(\.passwordAsPresence), [true], "the denied entry lost the flag")
    }

    // Review 1, I-7 / plant E5: a biometric answer to a passcode-only
    // requirement is not the approval that was asked for.
    func testBiometricAnswerToPasscodeOnlyIsWrongKeyClass() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .biometric)
        let signer = SessionSigner(signature: [0x30])
        var initial = HelperState()
        initial.passwordAsPresence = true
        let stateStore = SessionStateStore(initial)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.wrongKeyClass))
        XCTAssertEqual(result.keyClass, .biometric)
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a wrong key class signs nothing")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
    }

    // Review 4, N-2: every result the session can return must decode on the
    // helper's own side, or Go receives a frame the helper could not read back.
    // The in-flight save failure used to carry a key class and a signature with
    // a refused outcome, which both decoders refuse.
    func testEverySessionResultRoundTripsThroughTheWire() async throws {
        let plan = sealedPlanBytes(before: ["tag:ci"], after: [])
        let longLived = sealedPlanBytes(
            before: ["tag:ci"],
            after: [],
            created: sessionCreated,
            expires: "2026-12-01T01:00:00Z"
        )
        let noChange = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci"])

        assertResultRoundTrips(await runSession(responses: happyResponses()), now: sessionNow)
        assertResultRoundTrips(
            await runSession(sealed: Array("not a plan".utf8), responses: []),
            now: sessionNow
        )
        assertResultRoundTrips(await runSession(responses: [writeResponse(500)]), now: sessionNow)
        assertResultRoundTrips(
            await runSession(
                sealed: longLived,
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])],
                clock: SteppingClock([sessionNow, sessionExpiry])
            ),
            now: sessionExpiry
        )
        assertResultRoundTrips(
            await runSession(
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci", "tag:web"])]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])],
                authenticator: SessionAuthenticator(touchIDAvailable: false, result: .passcode),
                minAssurance: .presence
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])],
                authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
                minAssurance: .presence
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])],
                authenticator: SessionAuthenticator(touchIDAvailable: true, denies: true)
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [
                    tokenResponse(fakeReadAccess),
                    deviceResponse(tags: ["tag:ci"]),
                    deviceResponse(tags: ["tag:ci"]),
                    writeResponse(500),
                ]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [
                    tokenResponse(fakeReadAccess),
                    deviceResponse(tags: ["tag:ci"]),
                    deviceResponse(tags: ["tag:ci", "tag:web"]),
                ]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [
                    tokenResponse(fakeReadAccess),
                    deviceResponse(tags: ["tag:ci"]),
                    deviceResponse(tags: ["tag:ci"]),
                    tokenResponse(fakeWriteAccess),
                    writeResponse(200),
                    deviceResponse(tags: ["tag:ci"]),
                ]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(
                responses: [
                    tokenResponse(fakeReadAccess),
                    deviceResponse(tags: ["tag:ci"]),
                    deviceResponse(tags: ["tag:ci"]),
                    tokenResponse(fakeWriteAccess),
                    writeResponse(403),
                ]
            ),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(sealed: noChange, responses: []),
            now: sessionNow
        )
        assertResultRoundTrips(
            await runSession(responses: happyResponses(), stateStore: SessionStateStore(failSaveAt: 3)),
            now: sessionNow
        )

        var used = HelperState()
        try? used.record(LedgerEntry(
            planID: testPlanID,
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: sessionNow,
            keyClass: .biometric,
            outcome: "applied"
        ))
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(used)),
            now: sessionNow
        )

        var killed = HelperState()
        killed.killSwitch = true
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(killed)),
            now: sessionNow
        )

        var tombstoned = HelperState()
        tombstoned.tombstone()
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(tombstoned)),
            now: sessionNow
        )

        var oldPeer = HelperState()
        oldPeer.highestEpoch = 5
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(oldPeer), peerEpoch: 4),
            now: sessionNow
        )

        let recent = [sessionNow.addingTimeInterval(-1), sessionNow.addingTimeInterval(-2),
                      sessionNow.addingTimeInterval(-3)]
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(try stateWithLimits(popups: recent))),
            now: sessionNow
        )
        let suppressed = try stateWithLimits(
            popups: [],
            suppressedUntil: sessionNow.addingTimeInterval(300)
        )
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(suppressed)),
            now: sessionNow
        )
        let dayFull = try stateWithLimits(
            popups: (0..<Limits.dailyCap).map { sessionNow.addingTimeInterval(-700 - Double($0) * 1000) }
        )
        assertResultRoundTrips(
            await runSession(responses: [], stateStore: SessionStateStore(dayFull)),
            now: sessionNow
        )

        var optedIn = HelperState()
        optedIn.passwordAsPresence = true
        assertResultRoundTrips(
            await runSession(
                responses: happyResponses(),
                authenticator: SessionAuthenticator(touchIDAvailable: false, result: .passcode),
                stateStore: SessionStateStore(optedIn),
                minAssurance: .presence
            ),
            now: sessionNow
        )

        // Review 5, M-2: every refusal path, including the ones only a change
        // during the popup or the write-token request can reach, must decode on
        // the helper's own side.
        assertRefusedRoundTrips(
            await runSession(responses: happyResponses(), stateStore: SessionStateStore(failSaveAt: 1)),
            .stateUnsaved,
            now: sessionNow
        )
        assertRefusedRoundTrips(
            await runWithPromptChange { $0.killSwitch = true },
            .killSwitchOn,
            now: sessionNow
        )
        assertRefusedRoundTrips(
            await runWithPromptChange { $0.tombstone() },
            .notConfigured,
            now: sessionNow
        )
        let optedInCopy = optedIn
        assertRefusedRoundTrips(
            await runWithPromptChange(
                { $0.passwordAsPresence = false },
                touchIDAvailable: false,
                minAssurance: .presence,
                initial: optedInCopy
            ),
            .presenceUnavailable,
            now: sessionNow
        )
        assertRefusedRoundTrips(
            await runWithWriteTokenChange { $0.killSwitch = true },
            .killSwitchOn,
            now: sessionNow
        )
        assertRefusedRoundTrips(
            await runWithWriteTokenChange { $0.tombstone() },
            .notConfigured,
            now: sessionNow
        )
        assertRefusedRoundTrips(
            await runWithWriteTokenChange(
                { $0.passwordAsPresence = false },
                touchIDAvailable: false,
                minAssurance: .presence,
                initial: optedInCopy
            ),
            .presenceUnavailable,
            now: sessionNow
        )

        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore
        )
        async let running = session.run(sealed: plan, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.waitUntilPrompted()
        let busy = await session.run(sealed: plan, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.release()
        _ = await running
        XCTAssertEqual(busy.outcome, .refused(.busy))
        assertResultRoundTrips(busy, now: sessionNow)
    }

    // Review 4, n-1, final review F1 M3: the settings are re-read fresh
    // immediately before the write token is minted, so a switch flipped after
    // the post-sheet check stops the token request itself and no write token
    // ever exists. The flip lands at the write stage's device re-read, which
    // is exactly between the post-sheet check and the token request (the
    // edited assertion is new: before the fix the token was already minted
    // when the in-flight update refused).
    func testKillSwitchAfterThePostPromptCheckStopsTheWrite() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let stateStore = SessionStateStore()
        let transport = SessionTransport(happyResponses(), onWriteDeviceRead: {
            _ = try? await stateStore.update { fresh in
                fresh.killSwitch = true
            }
        })
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.killSwitchOn))
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "the write ran with the kill switch on")
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "the write token was minted with the kill switch on")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.killSwitch, "the approval released the owner's kill switch")
    }

    // Final review F1, M1: a reason that would cut a tag at the tag limit or
    // hide one behind "and N more" cannot be shown faithfully, so the session
    // refuses before the popup: no slot spent, the reviewer never called. A tag
    // name over 64 characters, the cut case this test held with 90, no longer
    // reaches the reason: the plan parser refuses it first (ruling C10), so that
    // run fails before any state is read. The elided case now uses the longest
    // names the parser accepts.
    func testReasonThatWouldCutOrElideATagRefusesBeforeThePopup() async throws {
        let cutTag = "tag:" + String(repeating: "a", count: 90)
        let elidedTags = (0..<20).map { "tag:" + String(repeating: "a", count: 61) + String(format: "%03d", $0) }.sorted()
        let rows: [([String], Outcome)] = [
            ([cutTag], .failed(0)),
            (elidedTags, .refused(.unsupportedTool)),
        ]
        for (after, expected) in rows {
            let sealed = sealedPlanBytes(before: ["tag:ci"], after: after)
            let stateStore = SessionStateStore()
            let transport = SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
            ])
            let reviewer = SessionReviewer(answer: .approve)
            let session = makeSession(
                transport: transport,
                authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
                signer: SessionSigner(signature: [0x30]),
                stateStore: stateStore,
                reviewer: reviewer
            )

            let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

            XCTAssertEqual(result.outcome, expected, "a reason that cannot show every tag was accepted")
            let reviews = await reviewer.reviewCount()
            XCTAssertEqual(reviews, 0, "the popup was shown a change the reason cannot show")
            let snapshot = await stateStore.snapshot()
            XCTAssertTrue(snapshot.ledger.isEmpty, "a refused reason wrote a ledger entry")
        }
    }

    // Plan review R2-2: the test above no longer holds the single-tag cut case,
    // because a tag name over 64 characters now fails in the plan parser
    // (ruling C10), and a device tag the plan removes must sit in its pre_image
    // and so passes the same cap. These rows pass the parser and still cannot be
    // shown whole: four tags at the 64-character cap, added or removed, overflow
    // the reason, so the sheet would have to cut or hide tags. Each refuses
    // before the popup with the refusal the pre-S3a cut test expected.
    func testReasonThatWouldCutTagsRefusesBeforeThePopup() async throws {
        let cappedTags = (0..<4).map { "tag:" + String(repeating: "a", count: 63) + "\($0)" }.sorted()
        let rows: [(before: [String], after: [String])] = [
            (before: ["tag:ci"], after: (["tag:ci"] + cappedTags).sorted()),
            (before: (["tag:ci"] + cappedTags).sorted(), after: ["tag:ci"]),
        ]
        for row in rows {
            let sealed = sealedPlanBytes(before: row.before, after: row.after)
            let stateStore = SessionStateStore()
            let transport = SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: row.before),
            ])
            let reviewer = SessionReviewer(answer: .approve)
            let session = makeSession(
                transport: transport,
                authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
                signer: SessionSigner(signature: [0x30]),
                stateStore: stateStore,
                reviewer: reviewer
            )

            let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

            XCTAssertEqual(result.outcome, .refused(.unsupportedTool), "a reason that would cut a tag was accepted")
            let reviews = await reviewer.reviewCount()
            XCTAssertEqual(reviews, 0, "the popup was shown a change the reason cannot show")
            let requests = await transport.recorded()
            XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a refused reason reached the write")
            let snapshot = await stateStore.snapshot()
            XCTAssertTrue(snapshot.ledger.isEmpty, "a refused reason wrote a ledger entry")
        }
    }

    // Live probe (2026-12-26): the approval-time write token must ask for the
    // write scope without a tags parameter. Passing target tags replaces the
    // OAuth client's own owner tag (tag:tailkeeper), which makes Tailscale
    // reject POST /device/{id}/tags with HTTP 400.
    func testWriteTokenRequestCarriesWriteScopeAndNoTags() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci", "tag:deploy"])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
            writeResponse(200),
            deviceResponse(tags: ["tag:ci", "tag:deploy"]),
        ])
        let session = makeSession(
            transport: transport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .biometric),
            signer: SessionSigner(signature: [0x30]),
            stateStore: SessionStateStore()
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .applied)
        let requests = await transport.recorded()
        let writeTokens = writeTokenRequests(requests)
        XCTAssertEqual(writeTokens.count, 1, "the happy path sent exactly one write-token request")
        let fields = formFields(writeTokens[0].body)
        XCTAssertEqual(fields["scope"], "devices:core", "the write token did not ask for the write scope")
        XCTAssertNil(
            fields["tags"],
            "the write token carried target tags instead of keeping the client's own owner tag"
        )
    }

    // Review 4, n-3: the race tests covered the apply path only. A deny during
    // the prompt must not write back a stale kill switch or a stale ledger.
    func testSettingsWriteDuringDeniedPromptKeepsTheSettings() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, denies: true, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.killSwitch = true
            fresh.passwordAsPresence = true
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .denied)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.killSwitch, "the deny wrote back the old kill switch")
        XCTAssertTrue(snapshot.passwordAsPresence, "the deny wrote back the old opt-in")
        XCTAssertEqual(snapshot.ledger.map(\.outcome), ["denied"])
    }

    // Review 4, n-3: a not_run approval must not overwrite a settings change
    // made while the popup was open.
    func testSettingsWriteDuringNotRunKeepsTheSettings() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            writeResponse(500),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.passwordAsPresence = true
            try? fresh.record(LedgerEntry(
                planID: "fedcba987654",
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: sessionNow,
                keyClass: .biometric,
                outcome: "applied"
            ))
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .notRun)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.passwordAsPresence, "the not_run ledger write dropped the settings change")
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == "fedcba987654" })
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == testPlanID && $0.outcome == "not_run" })
    }

    // Review 4, n-3: a precondition_failed approval must not overwrite a
    // settings change made while the popup was open.
    func testSettingsWriteDuringPreconditionFailureKeepsTheSettings() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci", "tag:web"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.passwordAsPresence = true
            try? fresh.record(LedgerEntry(
                planID: "fedcba987654",
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: sessionNow,
                keyClass: .biometric,
                outcome: "applied"
            ))
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .preconditionFailed)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.passwordAsPresence, "the precondition failure dropped the settings change")
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == "fedcba987654" })
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == testPlanID && $0.outcome == "precondition_failed" })
    }

    // Review 4, n-3: a tombstone taken during the prompt is a fresh-state
    // refusal, not something the approval may sign through.
    func testTombstoneDuringPromptRefusesNotConfigured() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.tombstone()
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .refused(.notConfigured))
        let snapshot = await stateStore.snapshot()
        XCTAssertFalse(snapshot.configured, "the approval wrote back the removed configuration")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a removed helper requested a write token")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a removed helper signed a message")
    }

    // Review 5, n-1 and M-3: the in-flight update is the last gate before the
    // write. A tombstone that lands between the post-prompt re-read and that
    // update must stop the write, and so must the opt-in being turned off after
    // the decision used it (plants S5 and S14).
    func testInFlightUpdateReChecksConfiguredAndTheOptIn() async throws {
        let tombstoneStore = SessionStateStore()
        let tombstoneTransport = SessionTransport(happyResponses(), onWriteToken: {
            _ = try? await tombstoneStore.update { fresh in fresh.tombstone() }
        })
        let tombstoneSession = makeSession(
            transport: tombstoneTransport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: SessionSigner(signature: [0x30]),
            stateStore: tombstoneStore
        )
        let tombstoned = await tombstoneSession.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        XCTAssertEqual(tombstoned.outcome, .refused(.notConfigured))
        XCTAssertNil(tombstoned.signature, "a refused in-flight check carried a signature")
        let tombstoneRequests = await tombstoneTransport.recorded()
        XCTAssertTrue(
            tagWriteRequests(tombstoneRequests).isEmpty,
            "a removed helper wrote after the in-flight check"
        )

        var optedIn = HelperState()
        optedIn.passwordAsPresence = true
        let optedOut = await runWithWriteTokenChange(
            { $0.passwordAsPresence = false },
            touchIDAvailable: false,
            minAssurance: .presence,
            initial: optedIn
        )
        XCTAssertEqual(optedOut.outcome, .refused(.presenceUnavailable))
        XCTAssertNil(optedOut.signature, "a refused in-flight opt-in check carried a signature")
    }

    // Ruling B1: the helper's own sheet comes first, and the system sheet is
    // still the only path to a signature. The call order is recorded by fakes.
    func testReviewerSeesSheetBeforeSystemSheet() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let log = SessionEventLog()
        let transport = SessionTransport(happyResponses())
        let reviewer = SessionReviewer(log: log)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode, log: log)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .applied)
        let events = await log.recorded()
        let reviewIndex = events.firstIndex(of: "review")
        let promptIndex = events.firstIndex(of: "prompt")
        XCTAssertNotNil(reviewIndex, "the helper's own sheet was never shown")
        XCTAssertNotNil(promptIndex)
        if let reviewIndex, let promptIndex {
            XCTAssertLessThan(reviewIndex, promptIndex, "the system sheet came before the helper's own sheet")
        }
        let sheets = await reviewer.recordedSheets()
        XCTAssertEqual(sheets.count, 1)
        XCTAssertEqual(sheets.first?.deviceName, "build-box")
        XCTAssertEqual(sheets.first?.removed, ["tag:ci"])
        XCTAssertEqual(sheets.first?.added, [])
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
    }

    // Ruling B2: a deny on the helper's own sheet records "denied" and starts
    // the ten-minute silence without asking for the system sheet.
    func testReviewerDenyRecordsDeniedAndSilences() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer(answer: .deny)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .denied)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        XCTAssertFalse(result.passwordAsPresence)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["denied"])
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "a deny on the helper's sheet still opened the system sheet")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)

        let second = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(
            second.outcome,
            .refused(.suppressedAfterDeny(until: sessionNow.addingTimeInterval(Limits.suppression)))
        )
        let reviewCount = await reviewer.reviewCount()
        XCTAssertEqual(reviewCount, 1, "a suppressed run showed the helper's own sheet")
    }

    // Ruling B2: a cancel is not a deny: the run ends notRun with nothing in
    // the ledger and no silence, and the popup slot stays spent.
    func testReviewerCancelledIsNotRunAndRecordsNothing() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer(answer: .cancelled)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let spent = try stateWithLimits(popups: [
            sessionNow.addingTimeInterval(-2),
            sessionNow.addingTimeInterval(-1),
        ])
        let stateStore = SessionStateStore(spent)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .notRun)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        XCTAssertFalse(result.passwordAsPresence)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a cancel recorded a ledger entry")
        // The in-flight mark is per process and is never saved, so the limits a
        // later launch reads are the ones a JSON round trip produces.
        let reloaded = try JSONDecoder().decode(
            HelperState.self,
            from: JSONEncoder().encode(snapshot)
        )
        var limits = reloaded.limits
        XCTAssertThrowsError(try limits.check(now: sessionNow)) { error in
            XCTAssertEqual(
                error as? Refusal,
                .rateLimited(until: sessionNow.addingTimeInterval(598)),
                "the slot was refunded"
            )
        }
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
        assertResultRoundTrips(result, now: sessionNow)
    }

    // Ruling B2: an approve that lands after the caller cancelled is not an
    // approval, and the system sheet is never opened for it.
    func testCancelAfterApproveIsNotRun() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let waiter = ReviewWaiter()
        let reviewer = BlockingReviewer(waiter: waiter, answer: .approve)
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let task = Task {
            await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        }
        await waiter.waitUntilReviewing()
        task.cancel()
        await waiter.answer()
        let result = await task.value

        XCTAssertEqual(result.outcome, .notRun)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        XCTAssertFalse(result.passwordAsPresence)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "a cancelled task opened the system sheet")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a cancelled task recorded a ledger entry")
    }

    // A refusal before the popup spends no slot and never shows the helper's
    // own sheet either.
    func testRefusalsBeforeSlotNeverShowReviewer() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        var state = HelperState()
        try? state.record(LedgerEntry(
            planID: testPlanID,
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: sessionNow,
            keyClass: .biometric,
            outcome: "applied"
        ))
        let transport = SessionTransport([])
        let reviewer = SessionReviewer()
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(state)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.alreadyUsed))
        let reviewCount = await reviewer.reviewCount()
        XCTAssertEqual(reviewCount, 0)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
    }

    // Review 1 I-1 and review 2 I1: a cancel while the system sheet is up
    // runs nothing. The fake authenticator holds the sheet at its gate, the
    // task is cancelled there, and the sheet is released approving.
    func testCancelDuringSystemSheetIsNotRunAndWritesNothing() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(
            touchIDAvailable: true,
            result: .passcode,
            gate: gate
        )
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let task = Task {
            await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        }
        await gate.waitUntilPrompted()
        task.cancel()
        await gate.release()
        let result = await task.value

        XCTAssertEqual(result.outcome, .notRun, "an approve released after the cancel counted as an approval")
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        XCTAssertFalse(result.passwordAsPresence)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a cancelled run requested the write token")
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a cancelled run posted the write")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a cancelled run recorded a ledger entry")
        assertResultRoundTrips(result, now: sessionNow)
    }

    // Review 1 I-1 and review 2 I1: a deny released after the caller
    // cancelled is not a deny: nothing is recorded and the ten-minute silence
    // never starts.
    func testCancelDuringSystemSheetThenDenyRecordsNothing() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let gate = PromptGate()
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let authenticator = SessionAuthenticator(
            touchIDAvailable: true,
            result: .passcode,
            denies: true,
            gate: gate
        )
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let task = Task {
            await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        }
        await gate.waitUntilPrompted()
        task.cancel()
        await gate.release()
        let result = await task.value

        XCTAssertEqual(result.outcome, .notRun, "a deny released after the cancel was recorded as one")
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a cancelled run recorded a deny in the ledger")
        let reloaded = try JSONDecoder().decode(HelperState.self, from: JSONEncoder().encode(snapshot))
        var limits = reloaded.limits
        XCTAssertNoThrow(try limits.check(now: sessionNow), "a cancelled run started the ten-minute silence")
    }

    // Review 1 M-9: a task already cancelled before the popup shows nothing
    // and spends no slot.
    func testCancelledBeforePopupShowsNothingAndSpendsNoSlot() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer()
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let signer = SessionSigner(signature: [0x30])
        let spent = try stateWithLimits(popups: [
            sessionNow.addingTimeInterval(-2),
            sessionNow.addingTimeInterval(-1),
        ])
        let stateStore = SessionStateStore(spent)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore,
            reviewer: reviewer
        )

        let task = Task {
            await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        }
        task.cancel()
        let result = await task.value

        XCTAssertEqual(result.outcome, .notRun)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        XCTAssertFalse(result.passwordAsPresence)
        let reviewCount = await reviewer.reviewCount()
        XCTAssertEqual(reviewCount, 0, "a cancelled run showed the helper's own sheet")
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "a cancelled run opened the system sheet")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty)
        let reloaded = try JSONDecoder().decode(HelperState.self, from: JSONEncoder().encode(snapshot))
        var limits = reloaded.limits
        XCTAssertNoThrow(try limits.check(now: sessionNow), "a cancelled run spent the popup slot")
    }

    // Review 1 I-4: the session's own sheet inputs, read back from the sheet
    // the reviewer was shown. No Touch ID, the opt-in on and a presence tier:
    // the sheet carries the opt-in warning.
    func testSessionSheetCarriesOptInWarning() async throws {
        var optIn = HelperState()
        optIn.passwordAsPresence = true
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer(answer: .deny)
        let authenticator = SessionAuthenticator(touchIDAvailable: false)
        let stateStore = SessionStateStore(optIn)
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .denied)
        let sheets = await reviewer.recordedSheets()
        XCTAssertEqual(sheets.count, 1)
        XCTAssertEqual(
            sheets.first?.passwordAsPresenceWarning,
            Settings.passwordAsPresenceWarning,
            "the session's sheet does not carry the opt-in warning"
        )
    }

    // Review 1 I-4: a change the explainer did not model marks the sheet's
    // alarm, whatever the run was told on the wire.
    func testSessionSheetMarksUnmodelled() async throws {
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer(answer: .deny)
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: false,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .denied)
        let sheets = await reviewer.recordedSheets()
        XCTAssertEqual(sheets.count, 1)
        XCTAssertTrue(sheets.first?.unmodelled ?? false, "the session's sheet does not mark an unmodelled change")
    }

    // Review 1 I-4: a presence tier on a Touch ID Mac names the Touch ID
    // sheet.
    func testSessionSheetNamesTouchIDForPresenceTier() async throws {
        let transport = SessionTransport([
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
        ])
        let reviewer = SessionReviewer(answer: .deny)
        let authenticator = SessionAuthenticator(touchIDAvailable: true)
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            reviewer: reviewer
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .presence,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .denied)
        let sheets = await reviewer.recordedSheets()
        XCTAssertEqual(sheets.count, 1)
        XCTAssertEqual(
            sheets.first?.sheet,
            "Touch ID",
            "the session's sheet does not name Touch ID for a presence tier"
        )
    }
}

/// The helper-side tier floor in the approval session (round 7). Every test
/// sends the caller's minimum as the caller would; the floor lives in the
/// helper's own state and is the only thing that can raise it.
final class SessionFloorTests: XCTestCase {
    private func floorState(_ floor: TierFloor?, optIn: Bool = false) -> HelperState {
        var state = HelperState()
        state.tierFloor = floor
        state.passwordAsPresence = optIn
        return state
    }

    /// Control for (a): with no floor, the same session-tier reversible plan
    /// on a Touch ID Mac is decided as "either", so the floor is what changes
    /// the requirement below, not the plan.
    func testWithoutAFloorASessionReversiblePlanAcceptsEither() async throws {
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let stateStore = SessionStateStore(floorState(nil))
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.either])
    }

    // (a) A caller that sends the session minimum for a reversible plan still
    // gets biometric only when the floor covers every change.
    func testFloorReversibleMakesASessionCallerBiometricOnly() async throws {
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .biometric)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(.reversible))
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .biometric)
        XCTAssertFalse(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.biometricOnly], "the floor did not override the caller's session minimum")
        let snapshot = await stateStore.snapshot()
        XCTAssertEqual(snapshot.tierFloor, .reversible, "the approval changed the floor")
    }

    // (b) The floor holds an escalation plan to presence; with no Touch ID and
    // the opt-in off nothing can satisfy it, so it refuses before the prompt.
    func testFloorEscalationRefusesAnEscalationPlanWithoutTouchID() async throws {
        let transport = SessionTransport(happyResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(.escalation))
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: [], tier: "escalation"),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        assertRefusedRoundTrips(result, .presenceUnavailable)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "a refusal comes before the prompt")
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "nothing is written")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a refusal before the prompt records nothing")
    }

    // (c) The same plan with the owner's opt-in on: the Mac password counts,
    // and the decision carries the flag the signed message carries.
    func testFloorEscalationWithOptInCarriesThePasswordFlag() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [], tier: "escalation")
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(.escalation, optIn: true))
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertTrue(result.passwordAsPresence, "the decision does not carry passwordAsPresence")
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.passcodeOnly])
        let messages = await signer.recordedMessages()
        XCTAssertEqual(messages, [SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed))),
            passwordAsPresence: true
        )])
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.passwordAsPresence), [true])
    }

    // A floor above the plan's tier changes nothing: a reversible plan under an
    // irreversible floor keeps the caller's session minimum, so a Mac without
    // Touch ID still approves it with the password and no flag.
    func testFloorAboveThePlanTierChangesNothing() async throws {
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: SessionStateStore(floorState(.irreversible))
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertFalse(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.passcodeOnly])
    }

    // (d) The owner raises the floor while the helper's sheet is up. The
    // decision was made under the session minimum, so no write follows: no
    // signature, no write token, no POST, no ledger entry, and the approval
    // does not write the old floor back.
    func testFloorRaisedDuringTheSheetRefusesBeforeAnyWrite() async throws {
        let gate = PromptGate()
        let transport = SessionTransport(happyResponses())
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(nil))
        let session = makeSession(
            transport: transport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate),
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.tierFloor = .reversible
        }
        await gate.release()
        let result = await running

        assertRefusedRoundTrips(result, .tierFloorRaised)
        XCTAssertNil(result.signature, "a raised floor still signed")
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a raised floor requested a write token")
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a raised floor wrote")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a raised floor signed a message")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "the ledger changed")
        XCTAssertEqual(snapshot.tierFloor, .reversible, "the approval wrote the old floor back")
    }

    // The window after the post-sheet check and before the in-flight update:
    // the floor raised while the write token is requested stops the write too.
    func testFloorRaisedWhileTheWriteTokenIsRequestedRefusesTheWrite() async throws {
        let stateStore = SessionStateStore(floorState(nil))
        let transport = SessionTransport(happyResponses(), onWriteToken: {
            _ = try? await stateStore.update { fresh in fresh.tierFloor = .reversible }
        })
        let signer = SessionSigner(signature: [0x30])
        let session = makeSession(
            transport: transport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        assertRefusedRoundTrips(result, .tierFloorRaised)
        XCTAssertNil(result.signature, "a refused in-flight floor check carried a signature")
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a floor raised before the in-flight update wrote")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a refused in-flight floor check recorded an entry")
    }

    // A floor that does not reach the plan's tier, set during the sheet, does
    // not change the minimum, so the approval still goes through.
    func testFloorAboveThePlanTierSetDuringTheSheetStillApplies() async throws {
        let gate = PromptGate()
        let stateStore = SessionStateStore(floorState(nil))
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: gate),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.tierFloor = .irreversible
        }
        await gate.release()
        let result = await running

        XCTAssertEqual(result.outcome, .applied)
    }

    // Round 8: the floor ranks a plan by its label or by the helper's own
    // fetch, whichever is stricter. The plan digest is an unkeyed hash, so a
    // same-user caller writes the labels. This plan adds tag:new to a device
    // that carries tag:ci, and the caller labels it reversible on both the plan
    // and the step.
    private func forgedAddPlan() -> [UInt8] {
        sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci", "tag:new"], tier: "reversible")
    }

    private func addResponses() -> [HTTPResponse] {
        [
            tokenResponse(fakeReadAccess),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            tokenResponse(fakeWriteAccess),
            writeResponse(200),
            deviceResponse(tags: ["tag:ci", "tag:new"]),
        ]
    }

    func testFloorEscalationRefusesAForgedReversibleLabelThatAddsATag() async throws {
        let transport = SessionTransport(addResponses())
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(.escalation))
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(
            sealed: forgedAddPlan(),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        assertRefusedRoundTrips(result, .presenceUnavailable)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0, "a refusal comes before the prompt")
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a write token was requested")
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a forged label wrote a tag past the floor")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "a refusal before the prompt records nothing")
    }

    // The same plan on a Mac with usable Touch ID: biometric only.
    func testFloorEscalationForgedLabelThatAddsATagIsBiometricOnlyWithTouchID() async throws {
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .biometric)
        let session = makeSession(
            transport: SessionTransport(addResponses()),
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: SessionStateStore(floorState(.escalation))
        )

        let result = await session.run(
            sealed: forgedAddPlan(),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .biometric)
        XCTAssertFalse(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.biometricOnly])
    }

    // A reversible-labelled plan that only removes tags adds nothing, so the
    // facts raise no rank: under an escalation floor the caller's minimum
    // stands and a Mac without Touch ID still approves it with the password.
    func testFloorEscalationLeavesAReversiblePlanThatOnlyRemovesTagsToTheCaller() async throws {
        let authenticator = SessionAuthenticator(touchIDAvailable: false, result: .passcode)
        let session = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: authenticator,
            signer: SessionSigner(signature: [0x30]),
            stateStore: SessionStateStore(floorState(.escalation))
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: [], tier: "reversible"),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertFalse(result.passwordAsPresence)
        let requirements = await authenticator.recordedRequirements()
        XCTAssertEqual(requirements, [.passcodeOnly])
    }

    // The recheck ranks the same plan by the same facts. With no floor the
    // forged-label plan is decided under the session minimum; the owner raises
    // the floor to escalation while the sheet is up. By its label alone the
    // plan would still rank reversible and pass, but the facts show the added
    // tag, so the fresh minimum is presence and the approval refuses.
    func testFloorRaisedDuringTheSheetRefusesAForgedLabelPlanThatAddsATag() async throws {
        let gate = PromptGate()
        let transport = SessionTransport(addResponses())
        let signer = SessionSigner(signature: [0x30])
        let stateStore = SessionStateStore(floorState(nil))
        let sealed = forgedAddPlan()
        let session = makeSession(
            transport: transport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .biometric, gate: gate),
            signer: signer,
            stateStore: stateStore
        )

        async let running = session.run(
            sealed: sealed,
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        await gate.waitUntilPrompted()
        _ = try await stateStore.update { fresh in
            fresh.tierFloor = .escalation
        }
        await gate.release()
        let result = await running

        assertRefusedRoundTrips(result, .tierFloorRaised)
        XCTAssertNil(result.signature, "a raised floor still signed")
        let requests = await transport.recorded()
        XCTAssertTrue(writeTokenRequests(requests).isEmpty, "a raised floor requested a write token")
        XCTAssertTrue(tagWriteRequests(requests).isEmpty, "a raised floor wrote")
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty, "a raised floor signed a message")
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.ledger.isEmpty, "the ledger changed")
        XCTAssertEqual(snapshot.tierFloor, .escalation, "the approval wrote the old floor back")
    }

    // The new refusal reaches Go under an existing wire name.
    func testTierFloorRaisedUsesAnExistingWireName() {
        XCTAssertEqual(Messages.refusalName(.tierFloorRaised), "presence_unavailable")
        XCTAssertTrue(Messages.refusals.contains(Messages.refusalName(.tierFloorRaised)))
    }

    // When protected entries saturate ledgerMaxEntries after takeSlot while
    // the sheet is open, recordDenial must stay within ledgerMaxEntries while
    // still persisting the ten-minute deny suppression.
    func testDenyAtCapAfterClockRollbackKeepsCapAndSuppression() async throws {
        let protectedAt = sessionNow.addingTimeInterval(-5 * 24 * 3600)
        var seeded = HelperState()
        for index in 0..<(HelperState.ledgerMaxEntries - 1) {
            seeded.ledger.append(LedgerEntry(
                planID: String(format: "00000000%04x", index),
                sealedSHA256Hex: String(repeating: "aa", count: 32),
                at: protectedAt,
                keyClass: .passcode,
                outcome: "in_flight"
            ))
        }
        seeded.ledger.append(LedgerEntry(
            planID: "000000000fff",
            sealedSHA256Hex: String(repeating: "bb", count: 32),
            at: sessionNow.addingTimeInterval(-HelperState.ledgerReplayFloor),
            keyClass: .passcode,
            outcome: "applied"
        ))
        let stateStore = SessionStateStore(seeded)
        let gate = PromptGate()
        let deniedAt = sessionNow.addingTimeInterval(-1)
        let clock = SteppingClock([sessionNow, deniedAt, sessionNow])
        let session = makeSession(
            transport: SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
            ]),
            authenticator: SessionAuthenticator(touchIDAvailable: true, denies: true, gate: gate),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: clock
        )

        async let firstRun = session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        let promptDeadline = Date().addingTimeInterval(5)
        while !(await gate.wasPrompted()), Date() < promptDeadline {
            await Task.yield()
        }
        guard await gate.wasPrompted() else {
            XCTFail("first run never reached the prompt")
            await gate.release()
            return
        }
        do {
            _ = try await stateStore.update { fresh in
                try fresh.record(LedgerEntry(
                    planID: "000000000ffe",
                    sealedSHA256Hex: String(repeating: "cc", count: 32),
                    at: protectedAt,
                    keyClass: .passcode,
                    outcome: "in_flight"
                ))
            }
            await gate.release()
        } catch {
            await gate.release()
            throw error
        }
        let first = await firstRun
        XCTAssertEqual(first.outcome, .denied)
        let snapshot = await stateStore.snapshot()
        XCTAssertEqual(snapshot.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertFalse(snapshot.ledger.contains { $0.planID == testPlanID && $0.outcome == "denied" })

        let second = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        XCTAssertEqual(
            second.outcome,
            .refused(.suppressedAfterDeny(until: deniedAt.addingTimeInterval(Limits.suppression)))
        )
    }

    // Same post-takeSlot saturation on recordLedger: precondition_failed returns
    // .refused(.stateUnsaved) without exceeding the cap or leaking a signature,
    // while not_run returns .notRun without exceeding the cap.
    func testPreconditionFailedAndNotRunAtCapAfterClockRollbackStayBounded() async throws {
        func seededAtBoundary() -> SessionStateStore {
            let protectedAt = sessionNow.addingTimeInterval(-5 * 24 * 3600)
            var seeded = HelperState()
            for index in 0..<(HelperState.ledgerMaxEntries - 1) {
                seeded.ledger.append(LedgerEntry(
                    planID: String(format: "00000000%04x", index),
                    sealedSHA256Hex: String(repeating: "aa", count: 32),
                    at: protectedAt,
                    keyClass: .passcode,
                    outcome: "in_flight"
                ))
            }
            seeded.ledger.append(LedgerEntry(
                planID: "000000000fff",
                sealedSHA256Hex: String(repeating: "bb", count: 32),
                at: sessionNow.addingTimeInterval(-HelperState.ledgerReplayFloor),
                keyClass: .passcode,
                outcome: "applied"
            ))
            return SessionStateStore(seeded)
        }

        let protectedAt = sessionNow.addingTimeInterval(-5 * 24 * 3600)
        let driftedStore = seededAtBoundary()
        let driftedGate = PromptGate()
        let driftedSession = makeSession(
            transport: SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
                deviceResponse(tags: ["tag:other"]),
            ]),
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: driftedGate),
            signer: SessionSigner(signature: [0x30]),
            stateStore: driftedStore,
            clock: SteppingClock([sessionNow, sessionNow, sessionNow.addingTimeInterval(-1)])
        )
        async let driftedRun = driftedSession.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        let driftedDeadline = Date().addingTimeInterval(5)
        while !(await driftedGate.wasPrompted()), Date() < driftedDeadline {
            await Task.yield()
        }
        guard await driftedGate.wasPrompted() else {
            XCTFail("drifted run never reached the prompt")
            await driftedGate.release()
            return
        }
        do {
            _ = try await driftedStore.update { fresh in
                try fresh.record(LedgerEntry(
                    planID: "000000000ffe",
                    sealedSHA256Hex: String(repeating: "cc", count: 32),
                    at: protectedAt,
                    keyClass: .passcode,
                    outcome: "in_flight"
                ))
            }
            await driftedGate.release()
        } catch {
            await driftedGate.release()
            throw error
        }
        let drifted = await driftedRun
        XCTAssertEqual(drifted.outcome, .refused(.stateUnsaved))
        XCTAssertNil(drifted.signature)
        let driftedSnapshot = await driftedStore.snapshot()
        XCTAssertEqual(driftedSnapshot.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertFalse(driftedSnapshot.used(planID: testPlanID))

        let notRunStore = seededAtBoundary()
        let notRunGate = PromptGate()
        let notRunSession = ApprovalSession(
            auth: SessionAuthenticator(touchIDAvailable: true, result: .passcode, gate: notRunGate),
            reviewer: SessionReviewer(),
            signer: ThrowingSessionSigner(),
            secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
            state: notRunStore,
            tailscale: TailscaleClient(transport: SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
            ])),
            clock: SteppingClock([sessionNow, sessionNow, sessionNow.addingTimeInterval(-1)])
        )
        async let notRunTask = notRunSession.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        let notRunDeadline = Date().addingTimeInterval(5)
        while !(await notRunGate.wasPrompted()), Date() < notRunDeadline {
            await Task.yield()
        }
        guard await notRunGate.wasPrompted() else {
            XCTFail("notRun run never reached the prompt")
            await notRunGate.release()
            return
        }
        do {
            _ = try await notRunStore.update { fresh in
                try fresh.record(LedgerEntry(
                    planID: "000000000ffe",
                    sealedSHA256Hex: String(repeating: "cc", count: 32),
                    at: protectedAt,
                    keyClass: .passcode,
                    outcome: "in_flight"
                ))
            }
            await notRunGate.release()
        } catch {
            await notRunGate.release()
            throw error
        }
        let notRun = await notRunTask
        XCTAssertEqual(notRun.outcome, .notRun)
        let notRunSnapshot = await notRunStore.snapshot()
        XCTAssertEqual(notRunSnapshot.ledger.count, HelperState.ledgerMaxEntries)
    }

    // A +35 d forward clock jump before postWrite must refuse .expired before
    // touching state or Tailscale, preserving existing live replay markers.
    func testPostWriteRefusesExpiredAndPreservesLivePlanAcrossForwardClockJump() async throws {
        var seeded = HelperState()
        let livePlanA = "aaaa11112222"
        seeded.ledger.append(LedgerEntry(
            planID: livePlanA,
            sealedSHA256Hex: String(repeating: "dd", count: 32),
            at: sessionNow.addingTimeInterval(-300),
            keyClass: .passcode,
            outcome: "applied"
        ))
        let stateStore = SessionStateStore(seeded)
        let transport = SessionTransport(happyResponses())
        let jumped = sessionNow.addingTimeInterval(35 * 24 * 3600)
        let session = makeSession(
            transport: transport,
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: SteppingClock([sessionNow, sessionNow.addingTimeInterval(1), jumped])
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.expired))
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        var snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.used(planID: livePlanA))
        snapshot.pruneLedger(now: sessionNow.addingTimeInterval(600))
        XCTAssertTrue(snapshot.used(planID: livePlanA))
    }

    // Within 24 h, postWrite keeps the in_flight marker at now; if settle then
    // sees a +35 d clock jump, pruning is skipped and live markers survive.
    func testSettlePreservesLivePlanAcrossForwardClockJump() async throws {
        var seeded = HelperState()
        let livePlanA = "aaaa11112222"
        seeded.ledger.append(LedgerEntry(
            planID: livePlanA,
            sealedSHA256Hex: String(repeating: "dd", count: 32),
            at: sessionNow.addingTimeInterval(-300),
            keyClass: .passcode,
            outcome: "applied"
        ))
        let stateStore = SessionStateStore(seeded)
        let recorder = PostLedgerObserver(stateStore: stateStore)
        let transport = PostObservingTransport(responses: happyResponses(), observer: recorder)
        let inFlightAt = sessionNow.addingTimeInterval(120)
        let jumped = sessionNow.addingTimeInterval(35 * 24 * 3600)
        let session = ApprovalSession(
            auth: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            reviewer: SessionReviewer(),
            signer: SessionSigner(signature: [0x30]),
            secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
            state: stateStore,
            tailscale: TailscaleClient(transport: transport),
            clock: SteppingClock([sessionNow, sessionNow.addingTimeInterval(1), inFlightAt, inFlightAt, jumped])
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        let observedDuringPost = await recorder.entries

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(observedDuringPost.count, 2)
        XCTAssertTrue(observedDuringPost.contains { $0.planID == livePlanA && $0.outcome == "applied" })
        XCTAssertTrue(observedDuringPost.contains { $0.planID == testPlanID && $0.outcome == "in_flight" && $0.at == inFlightAt })
        var snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.used(planID: livePlanA))
        XCTAssertTrue(snapshot.ledger.contains { $0.planID == testPlanID && $0.outcome == "applied" && $0.at == inFlightAt })
        snapshot.pruneLedger(now: sessionNow.addingTimeInterval(600))
        XCTAssertTrue(snapshot.used(planID: livePlanA))
        XCTAssertTrue(snapshot.used(planID: testPlanID))
    }

    // Cross-session forward jump + restore: pruning Plan A under a jumped clock
    // advances prunedSpendingThrough so Session 3 (clock restored) refuses Plan A
    // as .expired even after tombstone + re-setup, while a fresh Plan C past the
    // 24 h watermark succeeds.
    func testCrossSessionForwardClockJumpAndRestoreBlocksReplay() async throws {
        let formatter = ISO8601DateFormatter()
        let stateStore = SessionStateStore()
        let planA = sealedPlanBytes(before: ["tag:ci"], after: [])

        let session1 = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: SessionClock(date: sessionNow)
        )
        let r1 = await session1.run(sealed: planA, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(r1.outcome, .applied)

        let jumped = sessionNow.addingTimeInterval(35 * 24 * 3600)
        let planB = sealedPlanBytes(
            before: ["tag:ci"],
            after: [],
            created: formatter.string(from: jumped.addingTimeInterval(-5)),
            expires: formatter.string(from: jumped.addingTimeInterval(600)),
            id: "fedcba987654"
        )
        let session2 = ApprovalSession(
            auth: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            reviewer: SessionReviewer(),
            signer: ThrowingSessionSigner(),
            secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
            state: stateStore,
            tailscale: TailscaleClient(transport: SessionTransport([tokenResponse(fakeReadAccess), deviceResponse(tags: ["tag:ci"])])),
            clock: SessionClock(date: jumped)
        )
        let r2 = await session2.run(sealed: planB, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(r2.outcome, .notRun)
        let afterPrune = await stateStore.snapshot()
        XCTAssertFalse(afterPrune.used(planID: testPlanID))
        XCTAssertEqual(afterPrune.prunedSpendingThrough, sessionNow)

        let restoredAuth = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let restoredTransport = SessionTransport(happyResponses())
        let session3 = makeSession(
            transport: restoredTransport,
            authenticator: restoredAuth,
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: SessionClock(date: sessionNow.addingTimeInterval(60))
        )
        let r3 = await session3.run(sealed: planA, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(r3.outcome, .refused(.expired))
        let prompts = await restoredAuth.promptCount()
        let requests = await restoredTransport.recorded()
        XCTAssertEqual(prompts, 0)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)

        _ = try await stateStore.update { fresh in
            fresh.tombstone()
            fresh.configured = true
        }
        let r3b = await session3.run(sealed: planA, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(r3b.outcome, .refused(.expired))

        let later = sessionNow.addingTimeInterval(25 * 3600)
        let planC = sealedPlanBytes(
            before: ["tag:ci"],
            after: [],
            created: formatter.string(from: later.addingTimeInterval(-5)),
            expires: formatter.string(from: later.addingTimeInterval(600)),
            id: "112233445566"
        )
        let session4 = makeSession(
            transport: SessionTransport(happyResponses()),
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: SessionClock(date: later)
        )
        let r4 = await session4.run(sealed: planC, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(r4.outcome, .applied)
    }

    // If the plan expires while postWrite's async state.update waits for the
    // lock/Keychain, the post-update expiry check refuses without issuing POST
    // and settles the in_flight entry to not_run.
    func testPlanExpiringDuringInFlightStateUpdateRefusesWithoutPost() async throws {
        let clock = MutableClock(sessionNow)
        let inner = SessionStateStore()
        let store = AdvancingStateStore(
            inner: inner,
            clock: clock,
            advanceSequence: [sessionExpiry, sessionExpiry.addingTimeInterval(60)]
        )
        let transport = SessionTransport(happyResponses())
        let session = ApprovalSession(
            auth: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            reviewer: SessionReviewer(),
            signer: SessionSigner(signature: [0x30]),
            secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
            state: store,
            tailscale: TailscaleClient(transport: transport),
            clock: clock
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.expired))
        XCTAssertNil(result.signature)
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let snapshot = await inner.snapshot()
        XCTAssertEqual(snapshot.ledger.map(\.outcome), ["not_run"])
        XCTAssertEqual(snapshot.ledger.first?.at, sessionExpiry, "expiry cleanup must reuse postCheck without a second clock read")
    }

    // If the post-expiry cleanup settle itself fails to save, surface
    // .stateUnsaved rather than silently returning an ordinary .expired refusal.
    func testPlanExpiringDuringInFlightStateUpdateSurfacesStateUnsavedWhenCleanupFails() async throws {
        let clock = MutableClock(sessionNow)
        let inner = SessionStateStore()
        let store = AdvancingStateStore(
            inner: inner,
            clock: clock,
            advanceTo: sessionExpiry,
            failNextUpdateAfterAdvance: true
        )
        let transport = SessionTransport(happyResponses())
        let session = ApprovalSession(
            auth: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            reviewer: SessionReviewer(),
            signer: SessionSigner(signature: [0x30]),
            secrets: SessionSecrets(clientID: testClientID, clientCredential: testClientCredential),
            state: store,
            tailscale: TailscaleClient(transport: transport),
            clock: clock
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.stateUnsaved))
        XCTAssertNil(result.signature)
        let requests = await transport.recorded()
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let snapshot = await inner.snapshot()
        XCTAssertEqual(snapshot.ledger.map(\.outcome), ["in_flight"])
    }

    // Forward clock jump during a deny skips destructive pruning while still
    // anchoring ten-minute deny suppression at the actual representable clock.
    func testDenyAcrossForwardClockJumpStillSuppressesAtCurrentClock() async throws {
        var seeded = HelperState()
        let livePlanA = "aaaa11112222"
        seeded.ledger.append(LedgerEntry(
            planID: livePlanA,
            sealedSHA256Hex: String(repeating: "dd", count: 32),
            at: sessionNow.addingTimeInterval(-300),
            keyClass: .passcode,
            outcome: "applied"
        ))
        let stateStore = SessionStateStore(seeded)
        let jumped = sessionNow.addingTimeInterval(35 * 24 * 3600)
        let session = makeSession(
            transport: SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
            ]),
            authenticator: SessionAuthenticator(touchIDAvailable: true, denies: true),
            signer: SessionSigner(signature: [0x30]),
            stateStore: stateStore,
            clock: SteppingClock([sessionNow, jumped, jumped.addingTimeInterval(1)])
        )

        let first = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        XCTAssertEqual(first.outcome, .denied)
        let snapshot = await stateStore.snapshot()
        XCTAssertTrue(snapshot.used(planID: livePlanA))

        let second = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        XCTAssertEqual(
            second.outcome,
            .refused(.suppressedAfterDeny(until: jumped.addingTimeInterval(Limits.suppression)))
        )
    }

    // Valid admission followed by an unrepresentable post-sheet clock reading
    // refuses .expired without trapping or signing.
    func testPostSheetExtremeClockRefusesExpiredWithoutTrapping() async throws {
        let signer = SessionSigner(signature: [0x30])
        let session = makeSession(
            transport: SessionTransport([
                tokenResponse(fakeReadAccess),
                deviceResponse(tags: ["tag:ci"]),
            ]),
            authenticator: SessionAuthenticator(touchIDAvailable: true, result: .passcode),
            signer: signer,
            stateStore: SessionStateStore(),
            clock: SteppingClock([sessionNow, Date(timeIntervalSince1970: 10_000_000_000)])
        )

        let result = await session.run(
            sealed: sealedPlanBytes(before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )

        XCTAssertEqual(result.outcome, .refused(.expired))
        let messages = await signer.recordedMessages()
        XCTAssertTrue(messages.isEmpty)
    }
}

private struct ThrowingSessionSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        throw SessionTestError.postFailed
    }
}

private final class MutableClock: ApproverCore.Clock, @unchecked Sendable {
    private let lock = NSLock()
    private var current: Date
    private var sequence: [Date] = []

    init(_ date: Date) {
        current = date
    }

    func now() -> Date {
        lock.withLock {
            if !sequence.isEmpty {
                let next = sequence.removeFirst()
                current = next
                return next
            }
            return current
        }
    }

    func set(_ date: Date) {
        lock.withLock {
            sequence = []
            current = date
        }
    }

    func setSequence(_ dates: [Date]) {
        lock.withLock {
            sequence = dates
            if let first = dates.first { current = first }
        }
    }
}

private actor AdvancingStateStore: StateStore {
    private let inner: SessionStateStore
    private let clock: MutableClock
    private let advanceSequence: [Date]
    private let failNextUpdateAfterAdvance: Bool
    private var didAdvance = false
    private var shouldFailNext = false

    init(
        inner: SessionStateStore,
        clock: MutableClock,
        advanceTo: Date,
        failNextUpdateAfterAdvance: Bool = false
    ) {
        self.inner = inner
        self.clock = clock
        self.advanceSequence = [advanceTo]
        self.failNextUpdateAfterAdvance = failNextUpdateAfterAdvance
    }

    init(
        inner: SessionStateStore,
        clock: MutableClock,
        advanceSequence: [Date],
        failNextUpdateAfterAdvance: Bool = false
    ) {
        self.inner = inner
        self.clock = clock
        self.advanceSequence = advanceSequence
        self.failNextUpdateAfterAdvance = failNextUpdateAfterAdvance
    }

    func load() async throws -> HelperState {
        try await inner.load()
    }

    func save(_ state: HelperState) async throws {
        try await inner.save(state)
    }

    func update<T: Sendable>(_ transform: @Sendable (inout HelperState) throws -> T) async throws -> T {
        if shouldFailNext {
            shouldFailNext = false
            throw SessionTestError.saveFailed
        }
        let value = try await inner.update(transform)
        if !didAdvance, (await inner.snapshot()).ledger.contains(where: { $0.outcome == "in_flight" }) {
            didAdvance = true
            clock.setSequence(advanceSequence)
            shouldFailNext = failNextUpdateAfterAdvance
        }
        return value
    }
}

private actor PostLedgerObserver {
    private let stateStore: SessionStateStore
    private(set) var entries: [LedgerEntry] = []

    init(stateStore: SessionStateStore) {
        self.stateStore = stateStore
    }

    func capture() async {
        entries = await stateStore.snapshot().ledger
    }
}

private actor PostObservingTransport: Transport {
    private var responses: [HTTPResponse]
    private let observer: PostLedgerObserver

    init(responses: [HTTPResponse], observer: PostLedgerObserver) {
        self.responses = responses
        self.observer = observer
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        if request.method == "POST", request.url.path.hasSuffix("/tags") {
            await observer.capture()
        }
        guard !responses.isEmpty else { throw SessionTestError.noResponse }
        return responses.removeFirst()
    }
}
