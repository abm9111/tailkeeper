// One session per Mac (review 2, I2): the approval limits are per process,
// so two helper processes could otherwise both run a popup. The lock is an
// exclusive, non-blocking flock on Application Support/session.lock, held
// for the whole approve or setup launch. A held lock answers one refused
// busy result — approve and setup are both refused, and the launch still
// exits 0. A settings launch never takes the lock. The lock file's
// directory is created 0700 when it is missing, because nothing else makes
// it (review 4, N-2), and an open that still fails is an open failure —
// never busy: busy means another session holds the lock, an open failure
// means this Mac could not provide one.

import ApproverCore
import ApproverHost
import Foundation

/// Why the session lock could not be taken for a reason no peer caused. The
/// errno is the open's own and names no secret (review 4, N-2).
public enum SessionLockError: Error, Equatable {
    case openFailed(Int32)
}

/// The lock itself. The descriptor is created close-on-exec and 0600, like
/// the state lock, and release is idempotent.
public final class SessionLock: @unchecked Sendable {
    private let path: String
    /// The descriptor the acquire holds; internal so the close-on-exec test
    /// can read the flag (review 4, N-4).
    var descriptor: Int32 = -1

    public init(path: String) {
        self.path = path
    }

    /// acquire tries one non-blocking exclusive flock. Another session holds
    /// it: false, and the caller answers the refused busy result. Acquiring
    /// twice in one process is true: the same launch already holds it. The
    /// parent directory is created 0700 when missing, and an open that still
    /// fails throws openFailed(errno) — never busy (review 4, N-2).
    @discardableResult
    public func acquire() throws -> Bool {
        guard descriptor < 0 else { return true }
        Self.createParentDirectory(of: path)
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else {
            throw SessionLockError.openFailed(errno)
        }
        guard flock(fd, LOCK_EX | LOCK_NB) == 0 else {
            _ = Darwin.close(fd)
            return false
        }
        descriptor = fd
        return true
    }

    /// release unlocks and closes the descriptor once.
    public func release() {
        guard descriptor >= 0 else { return }
        _ = flock(descriptor, LOCK_UN)
        _ = Darwin.close(descriptor)
        descriptor = -1
    }

    /// createParentDirectory makes the lock file's parent directory 0700
    /// when it is missing. A failure here surfaces as the open failure,
    /// which is the honest report (review 4, N-2).
    static func createParentDirectory(of path: String) {
        let directory = (path as NSString).deletingLastPathComponent
        var isDirectory: ObjCBool = false
        if FileManager.default.fileExists(atPath: directory, isDirectory: &isDirectory),
           isDirectory.boolValue {
            return
        }
        try? FileManager.default.createDirectory(
            atPath: directory,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    }
}

/// The launch-time check on the helper's two lock files (task 25, review 5's
/// N-2 residue): creating the folder is not enough. A lock file that cannot
/// be opened — a directory in its place, a read-only container — must end
/// the launch with 70 and one line on standard error, never 0, or the peer
/// cannot tell the failure from a finished session. The session gate makes
/// the same report if a lock stops being openable after the probe.
public enum LockFiles {
    /// The one line each open failure prints on standard error.
    public static let openFailedLine = "approver: could not open its lock file\n"
    /// The exit code a launch whose locks cannot open ends with.
    public static let openFailedExitCode: Int32 = 70

    /// canOpen reports whether the lock file at the path can be opened the
    /// way every lock opens it — close-on-exec, 0600, readable and writable —
    /// creating it when missing, and closes it at once.
    public static func canOpen(_ path: String) -> Bool {
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
        _ = Darwin.close(fd)
        return true
    }
}

/// One of the helper's two lock files.
public enum LockFile: String, Equatable, Sendable {
    case state
    case session
}

extension LockFiles {
    /// requiredLocks names the lock files a launch must find openable before
    /// it starts (final F2, M-2): approve and setup serialise on both locks;
    /// a settings launch takes no session lock and needs only the state
    /// lock; a launch whose argv names no mode is refused by the launch
    /// order before any session, so it needs no lock it would never take.
    public static func requiredLocks(for mode: Mode?) -> [LockFile] {
        switch mode {
        case .approve, .setup:
            return [.state, .session]
        case .settings, nil:
            return [.state]
        }
    }

    /// canOpen reports whether every required lock file opens, creating the
    /// missing ones the way every lock opens them.
    public static func canOpen(_ locks: [LockFile], in paths: LockPaths) -> Bool {
        locks.allSatisfy { lock in
            canOpen(lock == .state ? paths.state : paths.session)
        }
    }
}

/// What the session gate decided (task 25): the lock, a held lock (busy), or
/// a lock this Mac could not provide at all — an open failure is never busy.
public enum SessionGateOutcome: Sendable {
    case admitted(SessionLock)
    case busy
    case lockFailed
}

/// The launch gate approve and setup pass (review 2, I2): take the session
/// lock, and when another session holds it answer the one refused busy
/// result on the channel and admit nothing. An open failure is not busy
/// (review 4, N-2): it answers nothing at all, prints the one line (task
/// 25), and reports lockFailed, which ends the launch with 70 — never 0.
@MainActor
public enum SessionGate {
    /// The one line an open failure prints on standard error.
    public static let openFailedLine = LockFiles.openFailedLine
    /// The exit code a launch whose lock cannot open ends with.
    public static let openFailedExitCode = LockFiles.openFailedExitCode

    /// admit returns the gate's outcome: the lock for this launch, busy when
    /// another session holds the lock (one refused busy result, and the
    /// launch ends 0), or lockFailed when the lock cannot be opened at all
    /// (nothing on the channel, the one line on standard error, and the
    /// launch ends 70 — task 25, review 5's N-2 residue).
    public static func admit(
        channel: FrameChannel,
        lockPath: String,
        note: (String) -> Void = { FileHandle.standardError.write(Data($0.utf8)) }
    ) async -> SessionGateOutcome {
        let lock = SessionLock(path: lockPath)
        do {
            guard try lock.acquire() else {
                let busy = ApprovalResult(outcome: .refused(.busy), keyClass: nil, signature: nil)
                do {
                    // The busy result write is checked (final F2, M-3): a
                    // gate that cannot write it is not busy — the peer
                    // cannot tell a refusal from a finished session, so the
                    // launch ends 70 with the one line, never 0.
                    try channel.write(Messages.result(busy, now: Date()), timeout: 2)
                } catch {
                    note(openFailedLine)
                    channel.close()
                    return .lockFailed
                }
                channel.close()
                return .busy
            }
        } catch {
            note(openFailedLine)
            channel.close()
            return .lockFailed
        }
        return .admitted(lock)
    }
}
