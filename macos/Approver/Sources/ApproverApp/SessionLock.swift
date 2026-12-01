// One session per Mac (review 2, I2): the approval limits are per process,
// so two helper processes could otherwise both run a popup. The lock is an
// exclusive, non-blocking flock on Application Support/session.lock, held
// for the whole approve or setup launch. A held lock answers one refused
// busy result — approve and setup are both refused, and the launch still
// exits 0. A settings launch never takes the lock.

import ApproverCore
import Foundation

/// The lock itself. The descriptor is created close-on-exec and 0600, like
/// the state lock, and release is idempotent.
public final class SessionLock: @unchecked Sendable {
    private let path: String
    private var descriptor: Int32 = -1

    public init(path: String) {
        self.path = path
    }

    /// acquire tries one non-blocking exclusive flock. Another session holds
    /// it: false, and the caller answers the refused busy result. Acquiring
    /// twice in one process is true: the same launch already holds it.
    @discardableResult
    public func acquire() -> Bool {
        guard descriptor < 0 else { return true }
        let fd = open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        guard fd >= 0 else { return false }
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
}

/// The launch gate approve and setup pass (review 2, I2): take the session
/// lock, and when another session holds it answer the one refused busy
/// result on the channel and admit nothing.
@MainActor
public enum SessionGate {
    /// admit returns the lock for this launch, or nil when the launch must
    /// answer busy and end with exit 0.
    public static func admit(channel: FrameChannel, lockPath: String) async -> SessionLock? {
        let lock = SessionLock(path: lockPath)
        guard lock.acquire() else {
            let busy = ApprovalResult(outcome: .refused(.busy), keyClass: nil, signature: nil)
            try? channel.write(Messages.result(busy, now: Date()), timeout: 2)
            channel.close()
            return nil
        }
        return lock
    }
}
