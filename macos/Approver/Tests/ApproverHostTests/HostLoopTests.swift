import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore
@testable import ApproverHost

private enum HostTestError: Error {
    case peer
}

private func hostPair() throws -> (FrameChannel, FrameChannel) {
    var descriptors: [Int32] = [0, 0]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
        throw HostTestError.peer
    }
    return (FrameChannel(fd: descriptors[0]), FrameChannel(fd: descriptors[1]))
}

private func approveBody(epoch: Int = 1) -> ApproveBody {
    ApproveBody(epoch: epoch, explainerModelled: true, minAssurance: .session, sealed: [0x01, 0x02])
}

private func setupBody(epoch: Int = 1) -> SetupBody {
    SetupBody(epoch: epoch, tags: ["tag:ci"], tailnetID: "T1234CNTRL")
}

private struct StaticRunner: ApprovalRunner {
    let result: ApprovalResult

    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        _ = sealed
        _ = explainerModelled
        _ = minAssurance
        _ = peerEpoch
        return result
    }
}

/// StaticKeys stands in for the helper's saved keys: the provider hands back
/// exactly what the test gives it.
private struct StaticKeys: PublicKeysProvider {
    let keys: [(KeyClass, [UInt8])]

    func publicKeys() async -> [(KeyClass, [UInt8])] {
        keys
    }
}

/// staticKeys is the minimum an approve launch holds: one passcode key whose
/// point is on the curve, so the peer can decode the frame it is sent.
private func staticKeys() -> StaticKeys {
    StaticKeys(keys: [(.passcode, Array(P256.Signing.PrivateKey().publicKey.x963Representation))])
}

/// RecordingRunner counts the sessions the host started, so a test can prove
/// that none ran.
private actor RecordingRunner: ApprovalRunner {
    private var runs = 0

    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        _ = sealed
        _ = explainerModelled
        _ = minAssurance
        _ = peerEpoch
        runs += 1
        return ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
    }

    func runCount() -> Int {
        runs
    }
}

/// BlockingRunner stands in for the approval session: it stays suspended until
/// the host cancels its task, then reports notRun the way the reviewer's
/// .cancelled answer does.
private actor BlockingRunner: ApprovalRunner {
    private var started = false
    private var sawCancellation = false

    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        _ = sealed
        _ = explainerModelled
        _ = minAssurance
        _ = peerEpoch
        started = true
        let deadline = Date().addingTimeInterval(5)
        while !Task.isCancelled, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        sawCancellation = Task.isCancelled
        return ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
    }

    func hasStarted() -> Bool {
        started
    }

    func cancelled() -> Bool {
        sawCancellation
    }
}

private struct StaticSetupRunner: SetupRunner {
    let keys: [(KeyClass, [UInt8])]

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        _ = body
        return keys
    }
}

private struct RefusingSetupRunner: SetupRunner {
    let refusal: SetupRefusal

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        _ = body
        throw refusal
    }
}

/// DelayedSetupRunner stands in for a finished setup whose public_keys write
/// is still ahead of it: the delay lets the test close the peer first, so the
/// write lands on a dead channel.
private struct DelayedSetupRunner: SetupRunner {
    let keys: [(KeyClass, [UInt8])]

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        _ = body
        try? await Task.sleep(nanoseconds: 100_000_000)
        return keys
    }
}

/// BlockingSetupRunner stands in for the window-driven setup: it stays
/// suspended until the host cancels its task, then answers the cancelled
/// refusal the way the runner does.
private actor BlockingSetupRunner: SetupRunner {
    private var started = false
    private var sawCancellation = false

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        _ = body
        started = true
        let deadline = Date().addingTimeInterval(5)
        while !Task.isCancelled, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        sawCancellation = Task.isCancelled
        throw SetupRefusal.cancelled
    }

    func hasStarted() -> Bool {
        started
    }

    func cancelled() -> Bool {
        sawCancellation
    }
}

/// FinishingOnCancelSetupRunner stands in for a setup whose markConfigured
/// finished while the host's cancel or bound arrived: it waits until
/// cancelled, then returns keys instead of throwing cancelled.
private actor FinishingOnCancelSetupRunner: SetupRunner {
    private let keys: [(KeyClass, [UInt8])]
    private var started = false

    init(keys: [(KeyClass, [UInt8])]) {
        self.keys = keys
    }

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        _ = body
        started = true
        let deadline = Date().addingTimeInterval(5)
        while !Task.isCancelled, Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        return keys
    }

    func hasStarted() -> Bool {
        started
    }
}

private actor SetupUndoRecorder {
    private(set) var undone: [String] = []

    func record(_ tailnetID: String) {
        undone.append(tailnetID)
    }
}

private func waitUntilStarted(_ runner: BlockingRunner) async {
    let deadline = Date().addingTimeInterval(5)
    while !(await runner.hasStarted()), Date() < deadline {
        try? await Task.sleep(nanoseconds: 5_000_000)
    }
}

private func waitUntilCancelled(_ runner: BlockingRunner) async -> Bool {
    let deadline = Date().addingTimeInterval(5)
    while !(await runner.cancelled()), Date() < deadline {
        try? await Task.sleep(nanoseconds: 5_000_000)
    }
    return await runner.cancelled()
}

private func waitUntilSetupStarted(_ runner: BlockingSetupRunner) async {
    let deadline = Date().addingTimeInterval(5)
    while !(await runner.hasStarted()), Date() < deadline {
        try? await Task.sleep(nanoseconds: 5_000_000)
    }
}

private func waitUntilSetupCancelled(_ runner: BlockingSetupRunner) async -> Bool {
    let deadline = Date().addingTimeInterval(5)
    while !(await runner.cancelled()), Date() < deadline {
        try? await Task.sleep(nanoseconds: 5_000_000)
    }
    return await runner.cancelled()
}

private func handshake(_ peer: FrameChannel, epoch: Int = 1) throws {
    try peer.write(Messages.hello(epoch: epoch), timeout: 1)
    let answer = try peer.read(timeout: 1)
    XCTAssertEqual(answer, Messages.hello(epoch: epoch))
}

/// approveHandshake is an approve launch's opening: hello both ways, then the
/// public_keys frame the helper writes before it reads the plan (decision D1).
@discardableResult
private func approveHandshake(_ peer: FrameChannel, epoch: Int = 1) throws -> [(KeyClass, [UInt8])] {
    try handshake(peer, epoch: epoch)
    return try Messages.decodePublicKeys(try peer.read(timeout: 1))
}

final class HostLoopTests: XCTestCase {
    func testHelloThenApproveWritesOneResult() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let result = ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
        async let code = loop.approve(with: StaticRunner(result: result), keys: staticKeys())

        try approveHandshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)
        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "not_run")
        XCTAssertNil(decoded.keyClass)
        XCTAssertNil(decoded.signature)
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)

        do {
            _ = try peer.read(timeout: 0.2)
            XCTFail("the host wrote a second frame")
        } catch {
            XCTAssertEqual(error, .timeout, "the host sent more than one result")
        }
    }

    func testOldEpochHelloRefusedAndNeverAnswered() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 2, timeout: 1)
        async let code = loop.approve(with: StaticRunner(
            result: ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
        ), keys: staticKeys())
        try peer.write(Messages.hello(epoch: 1), timeout: 1)
        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
        do {
            let reply = try peer.read(timeout: 0.2)
            XCTFail("the host answered an old peer's hello: \(reply)")
        } catch {
            XCTAssertTrue(
                error == .closed || error == .timeout,
                "an old peer's hello was answered with something other than silence: \(error)"
            )
        }
    }

    func testCancelCancelsRunnerAndReportsNotRun() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = BlockingRunner()
        async let code = loop.approve(with: runner, keys: staticKeys())

        try approveHandshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)
        await waitUntilStarted(runner)
        try peer.write(Messages.cancel(), timeout: 1)
        let reply = try peer.read(timeout: 3)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "not_run")
        XCTAssertNil(decoded.signature)
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let cancelled = await runner.cancelled()
        XCTAssertTrue(cancelled, "a cancel frame did not cancel the session")
    }

    func testEOFCancelsRunner() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = BlockingRunner()
        async let code = loop.approve(with: runner, keys: staticKeys())

        try approveHandshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)
        await waitUntilStarted(runner)
        peer.close()

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
        let cancelled = await waitUntilCancelled(runner)
        XCTAssertTrue(cancelled, "EOF did not cancel the session")
    }

    func testSecondApproveIsWireError() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = BlockingRunner()
        async let code = loop.approve(with: runner, keys: staticKeys())

        try approveHandshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)
        await waitUntilStarted(runner)
        try peer.write(Messages.approve(approveBody()), timeout: 1)

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
        let cancelled = await waitUntilCancelled(runner)
        XCTAssertTrue(cancelled, "a second approve frame did not cancel the session")
    }

    func testHelloTimeout() async throws {
        let (host, _) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 0.15)
        let code = await loop.approve(with: StaticRunner(
            result: ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
        ), keys: staticKeys())
        XCTAssertEqual(code, HostLoop.wireErrorExitCode)
    }

    /// Decision D1 and ruling C3: after its hello answer the helper writes
    /// public_keys, and only then reads the approve frame. The peer writes no
    /// plan until it has read the keys, so a host that waited for the plan
    /// first would never send them and the read below would time out.
    func testApproveSendsPublicKeysBetweenHelloAndTheApproveFrame() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let passcodePoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let biometricPoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let keys = StaticKeys(keys: [(.passcode, passcodePoint), (.biometric, biometricPoint)])
        let runner = RecordingRunner()
        async let code = loop.approve(with: runner, keys: keys)

        try handshake(peer)
        let sent = try Messages.decodePublicKeys(try peer.read(timeout: 1))
        XCTAssertEqual(sent.map { $0.0 }, [.passcode, .biometric])
        XCTAssertEqual(sent.map { $0.1 }, [passcodePoint, biometricPoint])
        let before = await runner.runCount()
        XCTAssertEqual(before, 0, "a session ran before the plan was sent")

        try peer.write(Messages.approve(approveBody()), timeout: 1)
        let decoded = try Messages.decodeResult(try peer.read(timeout: 1))
        XCTAssertEqual(decoded.outcome, "not_run")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let runs = await runner.runCount()
        XCTAssertEqual(runs, 1, "the approve frame did not start the session")
    }

    /// Decision D1: a helper that holds no keys answers one refused
    /// not_configured result and reads no approve frame. The peer writes no
    /// plan, so a host that went on to read one would end by its own timeout
    /// with the wire-error code, not 0.
    func testApproveWithNoKeysAnswersNotConfiguredAndReadsNoApprove() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = RecordingRunner()
        async let code = loop.approve(with: runner, keys: StaticKeys(keys: []))

        try handshake(peer)
        let decoded = try Messages.decodeResult(try peer.read(timeout: 1))
        XCTAssertEqual(decoded.outcome, "refused")
        XCTAssertEqual(decoded.refusal, "not_configured")
        XCTAssertNil(decoded.keyClass)
        XCTAssertNil(decoded.signature)
        let exitCode = await code
        XCTAssertEqual(exitCode, 0, "the host waited for an approve frame it was not going to run")
        let runs = await runner.runCount()
        XCTAssertEqual(runs, 0, "a helper with no keys started a session")

        do {
            _ = try peer.read(timeout: 0.2)
            XCTFail("the host wrote a second frame")
        } catch {
            XCTAssertEqual(error, .timeout, "the host sent more than one frame")
        }
    }

    /// Decision D1: a public_keys frame that cannot be written is a wire
    /// error, and the plan the peer already wrote is never run. The frame
    /// outgrows the socket buffer of a peer that never reads, so the write
    /// fails by its deadline. A failed write leaves the peer mid-frame, so the
    /// channel closes itself: the host reads no approve frame and starts no
    /// session whatever it does with the error.
    func testPublicKeysWriteFailureIsAWireError() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = RecordingRunner()
        let point = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let keys = StaticKeys(keys: (0..<200).map { _ in (KeyClass.passcode, point) })
        async let code = loop.approve(with: runner, keys: keys)

        try handshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode, "a failed public_keys write was not a wire error")
        let runs = await runner.runCount()
        XCTAssertEqual(runs, 0, "the plan ran after the public_keys write failed")
    }

    func testSetupRepliesPublicKeys() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let passcodePoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let biometricPoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let keys: [(KeyClass, [UInt8])] = [(.passcode, passcodePoint), (.biometric, biometricPoint)]
        async let code = loop.setup(with: StaticSetupRunner(keys: keys))

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodePublicKeys(reply)
        XCTAssertEqual(decoded.map { $0.0 }, [.passcode, .biometric])
        XCTAssertEqual(decoded.map { $0.1 }, [passcodePoint, biometricPoint])
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
    }

    func testSetupRefusalRepliesRefusedResult() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        async let code = loop.setup(with: RefusingSetupRunner(refusal: .epochTooOld))

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused")
        XCTAssertEqual(decoded.refusal, "epoch_too_old")
        XCTAssertNil(decoded.signature)
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
    }

    /// The refusals the fix round added (review 2, I3 and I5, M2) each travel
    /// under their own name (ruling C9), not folded into not_configured.
    func testNewSetupRefusalsTravelUnderTheirOwnNames() async throws {
        let rows: [(SetupRefusal, String)] = [
            (.alreadyConfigured, "already_configured"),
            (.proofFailed, "proof_failed"),
            (.inProgress, "in_progress"),
        ]
        for (refusal, name) in rows {
            let decoded = try await setupReply(for: refusal)
            XCTAssertEqual(decoded.outcome, "refused", "\(refusal) did not travel as a refusal")
            XCTAssertEqual(decoded.refusal, name, "\(refusal) did not travel as \(name)")
        }
    }

    /// API-001: the three scope refusals that split off overScoped each travel
    /// under their own name since ruling C9, so Go can say what the client's
    /// scope was.
    func testScopeRefusalsMapToTheNameOverScopedUses() async throws {
        let rows: [(SetupRefusal, String)] = [
            (.overScoped, "over_scoped"),
            (.scopeMissing, "scope_missing"),
            (.wrongScope, "wrong_scope"),
        ]
        for (refusal, name) in rows {
            let decoded = try await setupReply(for: refusal)
            XCTAssertEqual(decoded.outcome, "refused", "\(refusal) did not travel as a refusal")
            XCTAssertEqual(decoded.refusal, name, "\(refusal) did not travel as \(name)")
        }
    }

    /// The state failures keep two names (ruling C9): a store failure is
    /// store_failed and an unsaved state is state_unsaved.
    func testStoreFailedAndStateUnsavedTravelUnderTheirOwnNames() async throws {
        let rows: [(SetupRefusal, String)] = [
            (.storeFailed, "store_failed"),
            (.stateUnsaved, "state_unsaved"),
        ]
        for (refusal, name) in rows {
            let decoded = try await setupReply(for: refusal)
            XCTAssertEqual(decoded.outcome, "refused", "\(refusal) did not travel as a refusal")
            XCTAssertEqual(decoded.refusal, name, "\(refusal) did not travel as \(name)")
        }
    }

    /// Every SetupRefusal travels under the name Messages.setupRefusalName
    /// gives it, as a result frame Messages.decodeResult reads (ruling C9), and
    /// no two cases share a name. A case that fell back to a shared name would
    /// tell Go nothing about which step refused.
    func testEverySetupRefusalTravelsUnderItsOwnName() async throws {
        let rows: [(SetupRefusal, String)] = [
            (.badPaste, "bad_paste"), (.notAuthenticated, "not_authenticated"),
            (.overScoped, "over_scoped"), (.scopeMissing, "scope_missing"),
            (.wrongScope, "wrong_scope"), (.tokenFailed, "token_failed"),
            (.storeFailed, "store_failed"), (.keysFailed, "keys_failed"),
            (.testDenied, "test_denied"), (.proofFailed, "proof_failed"),
            (.stateUnsaved, "state_unsaved"), (.epochTooOld, "epoch_too_old"),
            (.alreadyConfigured, "already_configured"), (.inProgress, "in_progress"),
            (.cancelled, "cancelled"), (.undoIncomplete, "undo_incomplete"),
        ]
        XCTAssertEqual(rows.count, 16, "a SetupRefusal case has no row in this table")
        var seen = Set<String>()
        for (refusal, name) in rows {
            let decoded = try await setupReply(for: refusal)
            XCTAssertEqual(decoded.outcome, "refused", "\(refusal) did not travel as a refusal")
            XCTAssertEqual(decoded.refusal, name, "\(refusal) did not travel as \(name)")
            XCTAssertNil(decoded.signature)
            XCTAssertTrue(seen.insert(decoded.refusal).inserted, "\(decoded.refusal) names two setup refusals")
        }
    }

    /// setupReply runs one setup that the runner refuses and returns the result
    /// the peer reads, after the launch exits 0.
    private func setupReply(for refusal: SetupRefusal) async throws -> ResultBody {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        async let code = loop.setup(with: RefusingSetupRunner(refusal: refusal))

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodeResult(reply)
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        return decoded
    }

    func testWireErrorExitCodeIsPinnedTo65() {
        XCTAssertEqual(HostLoop.wireErrorExitCode, 65, "the wire error exit code moved")
    }

    /// Setup follows Go's cancel the way approve does (review 2, I4 host
    /// side): the cancel frame cancels the runner's task and the one refused
    /// result travels back.
    func testSetupCancelCancelsTheRunnerAndWritesOneRefusedResult() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = BlockingSetupRunner()
        async let code = loop.setup(with: runner)

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        await waitUntilSetupStarted(runner)
        try peer.write(Messages.cancel(), timeout: 1)

        let reply = try peer.read(timeout: 3)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "a cancelled setup did not travel as a refusal")
        XCTAssertEqual(decoded.refusal, "cancelled", "the cancelled refusal did not travel as cancelled")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let cancelled = await waitUntilSetupCancelled(runner)
        XCTAssertTrue(cancelled, "a cancel frame did not cancel the setup runner")
    }

    /// Go going away cancels the window's runner too; the channel is gone, so
    /// no result is written and the launch ends with the wire error code.
    func testSetupEOFCancelsTheRunner() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let runner = BlockingSetupRunner()
        async let code = loop.setup(with: runner)

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        await waitUntilSetupStarted(runner)
        peer.close()

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
        let cancelled = await waitUntilSetupCancelled(runner)
        XCTAssertTrue(cancelled, "EOF did not cancel the setup runner")
    }

    /// The window cannot stay open forever (review 2, I4 host side): the
    /// bound cancels the runner and answers the one refused result.
    func testTheSetupBoundCancelsAnOpenWindow() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1, setupBound: 0.1)
        let runner = BlockingSetupRunner()
        async let code = loop.setup(with: runner)

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)

        let reply = try peer.read(timeout: 5)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "the setup bound did not answer refused")
        XCTAssertEqual(decoded.refusal, "cancelled", "the bound refusal did not travel as cancelled")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let cancelled = await waitUntilSetupCancelled(runner)
        XCTAssertTrue(cancelled, "the setup bound did not cancel the runner")
    }

    /// A setup whose public_keys never reached Go (review 2, M8) is undone:
    /// the secret and the keys go and the helper is not configured.
    func testAPublicKeysWriteFailureUndoesTheSetup() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let undo = SetupUndoRecorder()
        let passcodePoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        async let code = loop.setup(
            with: DelayedSetupRunner(keys: [(.passcode, passcodePoint)]),
            undo: { tailnetID in await undo.record(tailnetID) }
        )

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        peer.close()

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
        let undone = await undo.undone
        XCTAssertEqual(undone, ["T1234CNTRL"], "the finished setup was not undone for its tailnet")
    }

    /// Final F2, M-4 survivor H7: a failed public_keys write runs the undo,
    /// and the launch ends only after the undo finished — a slow undo is
    /// awaited before the exit code comes back, so Go can never see a
    /// finished launch whose undo is still running.
    func testAFailedPublicKeysWriteUndoesBeforeTheLaunchEnds() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let undo = SetupUndoRecorder()
        let passcodePoint = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        async let code = loop.setup(
            with: DelayedSetupRunner(keys: [(.passcode, passcodePoint)]),
            undo: { tailnetID in
                try? await Task.sleep(nanoseconds: 200_000_000)
                await undo.record(tailnetID)
            }
        )

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        peer.close()

        let exitCode = await code
        let undone = await undo.undone
        XCTAssertEqual(undone, ["T1234CNTRL"], "the failed public_keys write did not run the undo")
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode)
    }

    /// Final re-check G, item 1: a failed public_keys write runs the undo in
    /// finishSetup's own catch, not only in the loop's EOF branch. The peer
    /// here never reads and never closes: the helper's write never drains, so
    /// it fails by its own deadline, and the cancel watcher has seen no EOF —
    /// the loop reaches finishSetup's `.keys` catch with a live but
    /// unreadable peer, which is exactly the branch task 29 emptied. (The
    /// brief's shutdown(SHUT_RD) shape was measured first: on this Mac the
    /// kernel silently discards what the helper writes after it, the write
    /// succeeds and no catch ever runs, so the deaf peer is the shape that
    /// fails the write without an EOF.)
    func testAPublicKeysWriteFailureOnAHalfClosedPeerUndoes() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let undo = SetupUndoRecorder()
        // The public_keys frame must outgrow the socket buffer a never-reading
        // peer offers, so the write blocks and fails by its deadline instead
        // of landing.
        let point = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let keys = (0..<200).map { _ in (KeyClass.passcode, point) }
        async let code = loop.setup(
            with: DelayedSetupRunner(keys: keys),
            undo: { tailnetID in await undo.record(tailnetID) }
        )

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        // The peer stays open and deaf: no read, no shutdown, no close, so no
        // EOF travels while the write fails.

        let exitCode = await code
        XCTAssertEqual(exitCode, HostLoop.wireErrorExitCode, "a failed public_keys write was not a wire error")
        let undone = await undo.undone
        XCTAssertEqual(undone, ["T1234CNTRL"], "the finished setup was not undone when its public_keys write failed")
    }

    /// Task 29: approve has a helper-side bound like setup's. The bound
    /// cancels the session task, whose reviewer answers notRun, and the one
    /// result travels.
    func testTheApproveBoundCancelsAnOpenPopup() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1, approveBound: 0.1)
        let runner = BlockingRunner()
        async let code = loop.approve(with: runner, keys: staticKeys())

        try approveHandshake(peer)
        try peer.write(Messages.approve(approveBody()), timeout: 1)

        let reply = try peer.read(timeout: 5)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "not_run", "the approve bound did not answer notRun")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let cancelled = await waitUntilCancelled(runner)
        XCTAssertTrue(cancelled, "the approve bound did not cancel the session task")
    }

    /// Agy review I-1: when Go sends cancel while markConfigured is finishing
    /// and the runner returns keys, HostLoop.setup must undo and report
    /// refused (cancelled) rather than writing public_keys or leaving
    /// configured = true behind a refusal.
    func testSetupCancelDuringMarkConfiguredUndoesAndReportsRefused() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1)
        let undo = SetupUndoRecorder()
        let point = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let runner = FinishingOnCancelSetupRunner(keys: [(.passcode, point)])
        async let code = loop.setup(
            with: runner,
            undo: { tailnetID in await undo.record(tailnetID) }
        )

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)
        let deadline = Date().addingTimeInterval(2)
        while !(await runner.hasStarted()), Date() < deadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        try peer.write(Messages.cancel(), timeout: 1)

        let reply = try peer.read(timeout: 5)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "cancel during markConfigured did not report refused")
        XCTAssertEqual(decoded.refusal, "cancelled", "cancel during markConfigured did not report cancelled")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let undone = await undo.undone
        XCTAssertEqual(undone, ["T1234CNTRL"], "cancel during markConfigured did not undo the configured helper")
    }

    /// Agy review I-1: when the setup bound expires while markConfigured is
    /// finishing and the runner returns keys, HostLoop.setup must undo and
    /// report refused (cancelled).
    func testSetupBoundDuringMarkConfiguredUndoesAndReportsRefused() async throws {
        let (host, peer) = try hostPair()
        let loop = HostLoop(channel: host, epoch: 1, timeout: 1, setupBound: 0.1)
        let undo = SetupUndoRecorder()
        let point = Array(P256.Signing.PrivateKey().publicKey.x963Representation)
        let runner = FinishingOnCancelSetupRunner(keys: [(.passcode, point)])
        async let code = loop.setup(
            with: runner,
            undo: { tailnetID in await undo.record(tailnetID) }
        )

        try handshake(peer)
        try peer.write(Messages.setup(setupBody()), timeout: 1)

        let reply = try peer.read(timeout: 5)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "bound during markConfigured did not report refused")
        XCTAssertEqual(decoded.refusal, "cancelled", "bound during markConfigured did not report cancelled")
        let exitCode = await code
        XCTAssertEqual(exitCode, 0)
        let undone = await undo.undone
        XCTAssertEqual(undone, ["T1234CNTRL"], "bound during markConfigured did not undo the configured helper")
    }
}
