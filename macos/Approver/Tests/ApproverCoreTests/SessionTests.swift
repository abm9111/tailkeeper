import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let testPlanID = "0123456789ab"
private let testDeviceID = "nAAAA11CNTRL"
private let testTailnetID = "T1234CNTRL"
private let fakeAccess = "fake-access"
private let testClientID = "kTestClient01"
private let testClientCredential = "EXAMPLE-not-a-real-credential"

private let sessionCreated = "2026-11-30T00:00:00Z"
private let sessionExpires = "2026-11-30T00:10:00Z"
private let sessionNow = Date(timeIntervalSince1970: 1_795_996_805)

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
    expires: String = sessionExpires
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
            (key: "id", value: .string(testPlanID)),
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
}

private actor SessionTransport: Transport {
    private var responses: [HTTPResponse]
    private var requests: [HTTPRequest] = []

    init(_ responses: [HTTPResponse]) {
        self.responses = responses
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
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

    private let result: KeyClass
    private let denies: Bool
    private var reasons: [String] = []
    private var requirements: [Requirement] = []

    init(touchIDAvailable: Bool, result: KeyClass = .biometric, denies: Bool = false) {
        self.touchIDAvailable = touchIDAvailable
        self.result = result
        self.denies = denies
    }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        reasons.append(reason)
        requirements.append(requirement)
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

private actor SessionStateStore: StateStore {
    private var stored: HelperState

    init(_ state: HelperState = HelperState()) {
        stored = state
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        stored = state
    }

    func snapshot() -> HelperState {
        stored
    }
}

private struct SessionSecrets: SecretStore {
    let clientID: String
    let secret: String

    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String) {
        (clientID: clientID, secret: secret)
    }
}

private struct SessionClock: ApproverCore.Clock {
    let date: Date

    func now() -> Date {
        date
    }
}

private func tokenResponse() -> HTTPResponse {
    let body = "{\"access_token\":\"" + fakeAccess + "\",\"expires_in\":3600,\"token_type\":\"bearer\"}"
    return HTTPResponse(status: 200, headers: [:], body: Array(body.utf8))
}

private func deviceResponse(tags: [String], name: String = "build-box") -> HTTPResponse {
    let list = tags.map { "\"" + $0 + "\"" }.joined(separator: ",")
    let body = "{\"id\":\"" + testDeviceID + "\",\"name\":\"" + name + "\",\"tags\":[" + list + "]}"
    return HTTPResponse(status: 200, headers: [:], body: Array(body.utf8))
}

private func writeResponse(_ status: Int) -> HTTPResponse {
    HTTPResponse(status: status, headers: [:], body: [])
}

private func makeSession(
    transport: SessionTransport,
    authenticator: SessionAuthenticator,
    signer: SessionSigner,
    stateStore: SessionStateStore,
    clock: SessionClock = SessionClock(date: sessionNow)
) -> ApprovalSession {
    ApprovalSession(
        auth: authenticator,
        signer: signer,
        secrets: SessionSecrets(clientID: testClientID, secret: testClientCredential),
        state: stateStore,
        tailscale: TailscaleClient(transport: transport),
        clock: clock
    )
}

private func tagWriteRequests(_ requests: [HTTPRequest]) -> [HTTPRequest] {
    requests.filter { $0.method == "POST" && $0.url.path == "/api/v2/device/" + testDeviceID + "/tags" }
}

final class SessionTests: XCTestCase {
    func testHappyPathPostsOnceAndRecordsLedger() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
            writeResponse(200),
            deviceResponse(tags: []),
        ])
        let authenticator = SessionAuthenticator(touchIDAvailable: true, result: .passcode)
        let signer = SessionSigner(signature: [0x30, 0x01, 0x02])
        let stateStore = SessionStateStore()
        let session = makeSession(
            transport: transport,
            authenticator: authenticator,
            signer: signer,
            stateStore: stateStore
        )

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .applied)
        XCTAssertEqual(result.keyClass, .passcode)
        XCTAssertEqual(result.signature, [0x30, 0x01, 0x02])
        let requests = await transport.recorded()
        XCTAssertEqual(tagWriteRequests(requests).count, 1)
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 1)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.count, 1)
        XCTAssertEqual(ledger.first?.planID, testPlanID)
        XCTAssertEqual(ledger.first?.outcome, "applied")
        XCTAssertEqual(ledger.first?.keyClass, .passcode)
        XCTAssertEqual(ledger.first?.sealedSHA256Hex, hexString(Array(SHA256.hash(data: Data(sealed)))))
        let messages = await signer.recordedMessages()
        let expected = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed)))
        )
        XCTAssertEqual(messages, [expected])
        let classes = await signer.recordedKeyClasses()
        XCTAssertEqual(classes, [.passcode])
    }

    func testDenyMakesNoPostAndSuppresses() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: [])
        let transport = SessionTransport([
            tokenResponse(),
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .denied)
        XCTAssertNil(result.keyClass)
        XCTAssertNil(result.signature)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 2)
        XCTAssertTrue(tagWriteRequests(requests).isEmpty)
        let ledger = await stateStore.snapshot().ledger
        XCTAssertEqual(ledger.map(\.outcome), ["denied"])
        let firstPromptCount = await authenticator.promptCount()
        XCTAssertEqual(firstPromptCount, 1)

        let second = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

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
            tokenResponse(),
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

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
            tokenResponse(),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

        XCTAssertEqual(result.outcome, .refused(.killSwitchOn))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }

    func testWideningWithTouchIDDemandsBiometric() async throws {
        let sealed = sealedPlanBytes(before: ["tag:ci"], after: ["tag:ci", "tag:web"])
        let transport = SessionTransport([
            tokenResponse(),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)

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
        let transport = SessionTransport([
            tokenResponse(),
            deviceResponse(tags: ["tag:ci"]),
            deviceResponse(tags: ["tag:ci"]),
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 1)
        XCTAssertEqual(result.outcome, .applied)

        let snapshot = await stateStore.snapshot()
        let encoded = try JSONEncoder().encode(snapshot)
        let stateText = String(decoding: encoded, as: UTF8.self)
        let resultText = String(describing: result)
        let messages = await signer.recordedMessages()
        let joined = messages.flatMap { $0 }
        let messageText = String(decoding: joined, as: UTF8.self)
        XCTAssertFalse(stateText.contains(fakeAccess), "the token reached the saved state")
        XCTAssertFalse(resultText.contains(fakeAccess), "the token reached the result")
        XCTAssertFalse(messageText.contains(fakeAccess), "the token reached the signed message")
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

        let result = await session.run(sealed: sealed, explainerModelled: true, peerEpoch: 4)

        XCTAssertEqual(result.outcome, .refused(.epochTooOld))
        let promptCount = await authenticator.promptCount()
        XCTAssertEqual(promptCount, 0)
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty)
    }
}
