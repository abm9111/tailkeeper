// One session per Mac (review 2, I2): the session lock is an exclusive,
// non-blocking flock held for the whole approve or setup launch, and a held
// lock answers one refused busy result with exit 0. The tests run two lock
// users over one temporary directory; no test touches the real container.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverApp

private enum LockTestError: Error {
    case peer
}

final class SessionLockTests: XCTestCase {
    private func lockDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("session-lock-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        return directory
    }

    func testSecondLockUserIsRefusedWhileTheFirstHolds() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let first = SessionLock(path: path)
        let second = SessionLock(path: path)
        XCTAssertTrue(first.acquire(), "the first launch could not take the lock")
        XCTAssertFalse(second.acquire(), "a second launch was admitted while the first is still running")
        first.release()
        XCTAssertTrue(second.acquire(), "a released lock is not free again")
        second.release()
    }

    func testReleaseIsIdempotent() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(lock.acquire())
        lock.release()
        lock.release()
        let next = SessionLock(path: path)
        XCTAssertTrue(next.acquire(), "a double release broke the lock")
        next.release()
    }

    func testTheLockFileIsCreated0600() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(lock.acquire())
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.int16Value ?? 0
        XCTAssertEqual(permissions, 0o600, "session.lock is not created 0600")
        lock.release()
    }

    /// The busy gate: a helper whose session lock is already held answers one
    /// refused busy result on the channel and nothing else.
    func testABusyGateAnswersOneRefusedBusyResult() async throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let holder = SessionLock(path: path)
        XCTAssertTrue(holder.acquire())
        defer { holder.release() }

        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw LockTestError.peer
        }
        let channel = FrameChannel(fd: descriptors[0])
        let peer = FrameChannel(fd: descriptors[1])
        defer { peer.close() }

        let lock = await SessionGate.admit(channel: channel, lockPath: path)
        XCTAssertNil(lock, "a busy gate admitted a second session")

        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "a busy helper did not answer refused")
        XCTAssertEqual(decoded.refusal, "busy", "a busy helper did not answer busy")

        do {
            let second = try peer.read(timeout: 0.2)
            XCTFail("a busy helper wrote a second frame: \(second)")
        } catch let error as ChannelError {
            // The gate closes the channel after its one answer, so the peer
            // sees either that close or a quiet timeout — never a frame.
            XCTAssertTrue(
                error == .closed || error == .timeout,
                "a busy helper sent more than one frame: \(error)"
            )
        }
    }

    func testAFreeGateHandsTheLockOver() async throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw LockTestError.peer
        }
        let channel = FrameChannel(fd: descriptors[0])
        let peer = FrameChannel(fd: descriptors[1])
        defer { peer.close() }

        let lock = await SessionGate.admit(channel: channel, lockPath: path)
        XCTAssertNotNil(lock, "a free gate refused the launch")
        lock?.release()
    }
}
