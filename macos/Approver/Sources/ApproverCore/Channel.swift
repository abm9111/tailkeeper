// Frames over the one socket the helper inherits (rulings R8 and R11). The
// helper never listens: the descriptor arrives at exec, every frame is
// length-prefixed, and the declared length is checked against Wire.maxPayload
// before a body buffer exists. A lock makes one channel safe to hand between
// owners, never to read from two places at once.

import Foundation

/// Why a frame could not be read or written.
public enum ChannelError: Error, Equatable {
    case closed
    case timeout
    case tooLarge
    case io(Int32)
    case wire(WireError)
}

/// Frames on an inherited stream socket. One owner at a time: a lock guards the
/// descriptor, and close is idempotent. The channel never accepts, listens or
/// binds; it only reads and writes the descriptor it was given.
public final class FrameChannel: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32
    private var isClosed = false

    public init(fd: Int32) {
        self.fd = fd
        if fd >= 0 {
            var off: Int32 = 1
            // A peer that has gone must not kill the helper with SIGPIPE; the
            // caller can pass a pipe in tests, where this fails harmlessly.
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &off, socklen_t(MemoryLayout<Int32>.size))
        }
    }

    deinit {
        close()
    }

    /// read returns the next frame, waiting no longer than timeout in total.
    /// The length is refused before the body is allocated, so a peer cannot
    /// make the helper reserve memory by announcing a huge frame.
    public func read(timeout: TimeInterval) throws(ChannelError) -> Frame {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, fd >= 0 else { throw .closed }
        let deadline = Self.monotonic() + timeout
        var header = [UInt8](repeating: 0, count: 4)
        try Self.readFully(fd: fd, into: &header, deadline: deadline)
        let length = Int(header[0]) << 24
            | Int(header[1]) << 16
            | Int(header[2]) << 8
            | Int(header[3])
        guard length <= Wire.maxPayload else { throw .tooLarge }
        var payload = [UInt8](repeating: 0, count: length)
        try Self.readFully(fd: fd, into: &payload, deadline: deadline)
        do {
            return try Wire.decode(header + payload)
        } catch {
            throw .wire(error)
        }
    }

    /// write sends one whole frame. A peer that has closed is .closed, never a
    /// partial frame: the length prefix is only written with the exact body.
    public func write(_ frame: Frame) throws(ChannelError) {
        lock.lock()
        defer { lock.unlock() }
        guard !isClosed, fd >= 0 else { throw .closed }
        let bytes: [UInt8]
        do {
            bytes = try Wire.encode(frame)
        } catch {
            throw .wire(error)
        }
        try Self.writeFully(fd: fd, bytes: bytes)
    }

    /// close closes the descriptor once. A later read or write is .closed.
    public func close() {
        lock.lock()
        defer { lock.unlock() }
        isClosed = true
        guard fd >= 0 else { return }
        _ = Darwin.close(fd)
        fd = -1
    }

    private static func readFully(
        fd: Int32,
        into buffer: inout [UInt8],
        deadline: Double
    ) throws(ChannelError) {
        var offset = 0
        let count = buffer.count
        while offset < count {
            try waitReadable(fd: fd, deadline: deadline)
            let received = buffer.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base.advanced(by: offset), count - offset)
            }
            if received == 0 { throw .closed }
            if received < 0 {
                if errno == EINTR { continue }
                throw .io(errno)
            }
            offset += received
        }
    }

    private static func writeFully(fd: Int32, bytes: [UInt8]) throws(ChannelError) {
        var offset = 0
        while offset < bytes.count {
            let wrote = bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            }
            if wrote >= 0 {
                offset += wrote
                continue
            }
            if errno == EINTR { continue }
            if errno == EPIPE { throw .closed }
            throw .io(errno)
        }
    }

    /// waitReadable polls with whatever is left of the deadline; a signal that
    /// interrupts poll is retried with the recalculated remainder.
    private static func waitReadable(fd: Int32, deadline: Double) throws(ChannelError) {
        while true {
            let remaining = deadline - monotonic()
            guard remaining > 0 else { throw .timeout }
            var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let milliseconds = Int32(min(remaining * 1000.0, Double(Int32.max - 1)).rounded(.up))
            let ready = Darwin.poll(&item, 1, max(milliseconds, 1))
            if ready > 0 { return }
            if ready == 0 { throw .timeout }
            if errno == EINTR { continue }
            throw .io(errno)
        }
    }

    private static func monotonic() -> Double {
        var now = timespec()
        clock_gettime(CLOCK_MONOTONIC, &now)
        return Double(now.tv_sec) + Double(now.tv_nsec) / 1_000_000_000
    }
}

/// Descriptor helpers for the helper's launch (ruling R4): the inherited
/// socket stays open across exec, and every other descriptor above it does not.
public enum Descriptors {
    /// Marks every open descriptor above keep close-on-exec; returns how many
    /// it changed. A descriptor that is already marked is left alone.
    public static func markCloseOnExec(above keep: Int32) -> Int {
        let limit = getdtablesize()
        guard limit > 0 else { return 0 }
        var changed = 0
        var fd = keep + 1
        while fd < limit {
            let flags = fcntl(fd, F_GETFD)
            if flags >= 0 && (flags & FD_CLOEXEC) == 0 {
                if fcntl(fd, F_SETFD, flags | FD_CLOEXEC) == 0 {
                    changed += 1
                }
            }
            fd += 1
        }
        return changed
    }

    /// isStreamSocket says whether the descriptor is a stream socket; a pipe or
    /// a closed descriptor is not.
    public static func isStreamSocket(_ fd: Int32) -> Bool {
        var type: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0 else { return false }
        return type == SOCK_STREAM
    }
}
