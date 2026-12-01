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

/// The launch gate approve and setup pass (review 2, I2): take the session
/// lock, and when another session holds it answer the one refused busy
/// result on the channel and admit nothing. An open failure is not busy
/// (review 4, N-2): it answers nothing at all, and the launch ends.
@MainActor
public enum SessionGate {
    /// admit returns the lock for this launch, or nil when the launch must
    /// answer busy (a held lock) or answer nothing (an open failure) and end.
    public static func admit(channel: FrameChannel, lockPath: String) async -> SessionLock? {
        let lock = SessionLock(path: lockPath)
        do {
            guard try lock.acquire() else {
                let busy = ApprovalResult(outcome: .refused(.busy), keyClass: nil, signature: nil)
                try? channel.write(Messages.result(busy, now: Date()), timeout: 2)
                channel.close()
                return nil
            }
        } catch {
            channel.close()
            return nil
        }
        return lock
    }
}
