// One session per Mac (review 2, I2): the session lock is an exclusive,
// non-blocking flock held for the whole approve or setup launch, and a held
// lock answers one refused busy result with exit 0. The tests run two lock
// users over one temporary directory; no test touches the real container.

import ApproverCore
import ApproverHost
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
        XCTAssertTrue(try first.acquire(), "the first launch could not take the lock")
        XCTAssertFalse(try second.acquire(), "a second launch was admitted while the first is still running")
        first.release()
        XCTAssertTrue(try second.acquire(), "a released lock is not free again")
        second.release()
    }

    func testReleaseIsIdempotent() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(try lock.acquire())
        lock.release()
        lock.release()
        let next = SessionLock(path: path)
        XCTAssertTrue(try next.acquire(), "a double release broke the lock")
        next.release()
    }

    func testTheLockFileIsCreated0600() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(try lock.acquire())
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
        XCTAssertTrue(try holder.acquire())
        defer { holder.release() }

        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw LockTestError.peer
        }
        let channel = FrameChannel(fd: descriptors[0])
        let peer = FrameChannel(fd: descriptors[1])
        defer { peer.close() }

        let outcome = await SessionGate.admit(channel: channel, lockPath: path)
        guard case .busy = outcome else {
            XCTFail("a busy gate returned \(outcome), not busy")
            return
        }

        let reply = try peer.read(timeout: 1)
        let decoded = try Messages.decodeResult(reply)
        XCTAssertEqual(decoded.outcome, "refused", "a busy helper did not answer refused")
        XCTAssertEqual(decoded.refusal, "busy", "a busy helper did not answer busy")

        do {
            let second = try peer.read(timeout: 0.2)
            XCTFail("a busy helper wrote a second frame: \(second)")
        } catch {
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

        let outcome = await SessionGate.admit(channel: channel, lockPath: path)
        guard case .admitted(let lock) = outcome else {
            XCTFail("a free gate refused the launch: \(outcome)")
            return
        }
        lock.release()
    }
    /// The lock file's directory is created 0700 when it is missing —
    /// nothing else makes Application Support (review 4, N-2).
    func testLockCreatesMissingDirectory() throws {
        let parent = FileManager.default.temporaryDirectory
            .appendingPathComponent("session-lock-missing-\(UUID().uuidString)")
        let nested = parent.appendingPathComponent("deeper")
        let path = nested.appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(try lock.acquire(), "the lock could not be taken in a missing directory")
        var isDirectory: ObjCBool = false
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: nested.path, isDirectory: &isDirectory)
                && isDirectory.boolValue,
            "the missing directory was not created"
        )
        let attributes = try FileManager.default.attributesOfItem(atPath: nested.path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.int16Value ?? 0
        XCTAssertEqual(permissions, 0o700, "the created directory is not 0700")
        lock.release()
    }

    /// An open failure is not busy (review 4, N-2) and never silent (task
    /// 25): busy means another session holds the lock, an open failure means
    /// this Mac could not provide one — the gate answers no refused busy
    /// result, prints the one line, and reports lockFailed so the launch
    /// ends 70, never 0.
    func testAnOpenFailureReportsLockFailedAndAnswersNothing() async throws {
        let directory = try lockDirectory()
        let path = directory.appendingPathComponent("held-by-a-directory").path
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)

        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw LockTestError.peer
        }
        let channel = FrameChannel(fd: descriptors[0])
        let peer = FrameChannel(fd: descriptors[1])
        defer { peer.close() }

        var notes: [String] = []
        let outcome = await SessionGate.admit(channel: channel, lockPath: path, note: { notes.append($0) })
        guard case .lockFailed = outcome else {
            XCTFail("a failed open returned \(outcome), not lockFailed")
            return
        }
        XCTAssertEqual(
            notes, [LockFiles.openFailedLine],
            "the open failure did not print exactly the one line on standard error"
        )
        do {
            let reply = try peer.read(timeout: 0.5)
            XCTFail("a failed open answered a frame instead of staying quiet: \(reply)")
        } catch {
            XCTAssertTrue(
                error == .closed || error == .timeout,
                "the peer saw \(error); a failed open must answer nothing"
            )
        }
    }

    /// The launch probe (task 25): a lock file the helper can open passes,
    /// and the probe creates the file 0600 when it is missing, the way every
    /// lock opens it.
    func testCanOpenCreatesAMissingLockFile0600AndPasses() throws {
        let path = try lockDirectory().appendingPathComponent("state.lock").path
        XCTAssertTrue(LockFiles.canOpen(path), "a lock file in a fresh directory did not open")
        let attributes = try FileManager.default.attributesOfItem(atPath: path)
        let permissions = (attributes[.posixPermissions] as? NSNumber)?.int16Value ?? 0
        XCTAssertEqual(permissions, 0o600, "the probe's lock file is not 0600")
    }

    /// A lock file that cannot be opened — a directory is in its place —
    /// fails the probe, so the launch can end 70 with its line instead of 0.
    func testCanOpenRefusesAPathADirectoryBlocks() throws {
        let path = try lockDirectory().appendingPathComponent("blocked.lock").path
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        XCTAssertFalse(LockFiles.canOpen(path), "a directory in the lock file's place opened anyway")
    }

    /// The session lock descriptor is close-on-exec (review 4, N-4): a
    /// helper can never hand the lock to a child.
    func testSessionLockIsCloseOnExec() throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let lock = SessionLock(path: path)
        XCTAssertTrue(try lock.acquire())
        let flags = fcntl(lock.descriptor, F_GETFD)
        XCTAssertNotEqual(flags, -1, "the lock descriptor could not be read")
        XCTAssertNotEqual(flags & FD_CLOEXEC, 0, "the session lock descriptor is not close-on-exec")
        lock.release()
    }

    /// Final F2, M-2: settings takes no session lock — only approve and
    /// setup must find both lock files openable, and a launch whose argv
    /// names no mode is refused by the launch order and needs no lock it
    /// would never take.
    func testSettingsNeedsOnlyTheStateLock() {
        XCTAssertEqual(LockFiles.requiredLocks(for: .settings), [.state], "settings must not need the session lock")
        XCTAssertEqual(LockFiles.requiredLocks(for: .approve), [.state, .session])
        XCTAssertEqual(LockFiles.requiredLocks(for: .setup), [.state, .session])
        XCTAssertEqual(LockFiles.requiredLocks(for: nil), [.state], "an unknown argv needs no session lock")
    }

    /// Final F2 (task 29): the busy result write is checked. A gate that
    /// cannot write its busy result is not busy — it is a launch this Mac
    /// cannot provide, and it answers lockFailed (exit 70) after the one
    /// line, never a silent exit 0.
    func testAFailedBusyResultWriteReportsLockFailed() async throws {
        let path = try lockDirectory().appendingPathComponent("session.lock").path
        let holder = SessionLock(path: path)
        XCTAssertTrue(try holder.acquire())
        defer { holder.release() }

        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw LockTestError.peer
        }
        let channel = FrameChannel(fd: descriptors[0])
        let peer = FrameChannel(fd: descriptors[1])
        peer.close()
        channel.close()

        var notes: [String] = []
        let outcome = await SessionGate.admit(channel: channel, lockPath: path, note: { notes.append($0) })
        if case .busy = outcome {
            XCTFail("a gate whose busy result could not be written answered busy")
        }
        guard case .lockFailed = outcome else {
            XCTFail("the failed busy write reported \(outcome), not lockFailed")
            return
        }
        XCTAssertEqual(notes, [LockFiles.openFailedLine], "the failed busy write printed no line")
    }
}
