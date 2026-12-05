// Frames over the one socket the helper inherits (rulings R8 and R11). The
// helper never listens: the descriptor arrives at exec, every frame is
// length-prefixed, and the declared length is checked against Wire.maxPayload
// before a body buffer exists. Read and write never share a lock, and no lock is
// held across poll, so close can wake a blocked reader and a writer is not
// stuck behind it.
//
// A timeout loses nothing: the bytes already read are kept and the next read
// resumes the same frame. Any other error means the stream's framing can no
// longer be trusted (an oversize length leaves an unread body, an I/O error
// leaves the position unknown), so the channel is closed and every later read
// and write is .closed. A .wire error is the one exception: the frame was
// consumed in full and only its body was refused (review 1, I-2 and I-3).

import Foundation

/// Why a frame could not be read or written.
public enum ChannelError: Error, Equatable {
    case closed
    case timeout
    case tooLarge
    case io(Int32)
    case wire(WireError)
}

/// Frames on an inherited stream socket. One reader and one writer may be in
/// flight at once; close wakes both and is idempotent. The channel never
/// accepts, listens or binds; it only reads and writes the descriptor it was
/// given.
///
/// The descriptor number outlives every user of it (review 4, N-1): close shuts
/// the socket down and marks it closed, but the number is freed only after the
/// in-flight reader and writer have left, and in deinit. A write's flag restore
/// therefore can never land on a descriptor a later open was handed.
public final class FrameChannel: @unchecked Sendable {
    private let stateLock = NSLock()
    private let readLock = NSLock()
    private let writeLock = NSLock()
    private var fd: Int32
    /// closed is the channel's own state, never the peer's.
    private var closed = false
    /// inFlight counts the reader and the writer inside a call, so the
    /// descriptor is closed only when nobody holds its number.
    private var inFlight = 0
    /// pendingClose is the descriptor close deferred because a call still held
    /// it. endUse and deinit free it.
    private var pendingClose: Int32 = -1
    /// The part of a frame already read. Only the reader touches these, under
    /// readLock, so a timeout can leave them in place for the next call.
    private var partialHeader: [UInt8] = []
    private var partialPayload: [UInt8] = []
    /// scratch is the one read buffer fill reuses: a frame delivered in many
    /// small reads must not allocate a fresh array for every chunk (review 4,
    /// n-8).
    private var scratch: [UInt8] = []

    /// isClosed reports the channel's own closed state, never the peer's: after
    /// an EOF or an I/O error the channel closes itself, and a reader must be
    /// able to tell that apart from a peer that merely went away. A test asserts
    /// it after the call that found the EOF has returned, so no descriptor is
    /// read here (review 5, C9).
    var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    public init(fd: Int32) {
        self.fd = fd
        if fd >= 0 {
            var off: Int32 = 1
            // A peer that has gone must not kill the helper with SIGPIPE; the
            // caller can pass a pipe in tests, where this fails harmlessly.
            _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &off, socklen_t(MemoryLayout<Int32>.size))
            // A descriptor inherited with O_NONBLOCK would turn a partial write
            // into EAGAIN after the length prefix is already on the wire; this
            // channel blocks and polls its own deadlines instead.
            let flags = fcntl(fd, F_GETFL)
            if flags >= 0 {
                _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)
            }
        }
    }

    deinit {
        markDead()
        stateLock.lock()
        let descriptor = pendingClose
        pendingClose = -1
        stateLock.unlock()
        guard descriptor >= 0 else { return }
        _ = Darwin.close(descriptor)
    }

    /// read returns the next frame, waiting no longer than timeout in total.
    /// The length is refused before the body is allocated, so a peer cannot
    /// make the helper reserve memory by announcing a huge frame. A timeout
    /// keeps the partial frame; the next call continues it.
    public func read(timeout: TimeInterval) throws(ChannelError) -> Frame {
        readLock.lock()
        defer { readLock.unlock() }
        let descriptor = try beginUse()
        defer { endUse() }
        let deadline = Self.monotonic() + timeout
        do {
            try fill(&partialHeader, to: 4, fd: descriptor, deadline: deadline)
            let length = Int(partialHeader[0]) << 24
                | Int(partialHeader[1]) << 16
                | Int(partialHeader[2]) << 8
                | Int(partialHeader[3])
            guard length <= Wire.maxPayload else { throw ChannelError.tooLarge }
            try fill(&partialPayload, to: length, fd: descriptor, deadline: deadline)
            let bytes = partialHeader + partialPayload
            partialHeader.removeAll(keepingCapacity: true)
            partialPayload.removeAll(keepingCapacity: true)
            do {
                return try Wire.decode(bytes)
            } catch {
                throw ChannelError.wire(error)
            }
        } catch let error as ChannelError {
            if case .timeout = error {
                throw error
            }
            partialHeader.removeAll(keepingCapacity: true)
            partialPayload.removeAll(keepingCapacity: true)
            if case .wire = error {
                throw error
            }
            markDead()
            throw error
        } catch {
            markDead()
            throw .io(0)
        }
    }

    /// write sends one whole frame within timeout. A peer that has closed is
    /// .closed, never a partial frame. A write that times out or fails after
    /// some bytes leaves the peer mid-frame, so the channel closes: nothing can
    /// be framed safely after it.
    public func write(_ frame: Frame, timeout: TimeInterval = 5) throws(ChannelError) {
        writeLock.lock()
        defer { writeLock.unlock() }
        let descriptor = try beginUse()
        defer { endUse() }
        let bytes: [UInt8]
        do {
            bytes = try Wire.encode(frame)
        } catch {
            throw ChannelError.wire(error)
        }
        let deadline = Self.monotonic() + timeout
        do {
            try writeFully(fd: descriptor, bytes: bytes, deadline: deadline)
        } catch {
            markDead()
            throw error
        }
    }

    /// close closes the descriptor once and wakes a blocked reader: shutdown
    /// makes a pending poll or read return, and a later read or write is
    /// .closed.
    public func close() {
        markDead()
    }

    /// beginUse claims the descriptor for one call and counts the call as in
    /// flight, so close cannot free the number while a thread still uses it.
    private func beginUse() throws(ChannelError) -> Int32 {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard !closed, fd >= 0 else { throw .closed }
        inFlight += 1
        return fd
    }

    /// endUse leaves the call and closes the descriptor once the last user is
    /// gone, if close deferred it.
    private func endUse() {
        stateLock.lock()
        if inFlight > 0 { inFlight -= 1 }
        var descriptor: Int32 = -1
        if closed, inFlight == 0, pendingClose >= 0 {
            descriptor = pendingClose
            pendingClose = -1
        }
        stateLock.unlock()
        guard descriptor >= 0 else { return }
        _ = Darwin.close(descriptor)
    }

    /// markDead is close and the failure teardown. shutdown runs while the state
    /// lock is held, before the descriptor is published for a deferred close and
    /// before it is closed: once the number is free an open can hand it to
    /// something else, and this shutdown must never land on that (review 5,
    /// M-1). The close itself still waits until no call holds the number
    /// (review 4, N-1).
    private func markDead() {
        stateLock.lock()
        let descriptor = fd
        let already = closed
        closed = true
        fd = -1
        let idle = inFlight == 0
        if !already, descriptor >= 0 {
            _ = Darwin.shutdown(descriptor, SHUT_RDWR)
        }
        if !already, !idle, descriptor >= 0 {
            pendingClose = descriptor
        }
        let closeNow = !already && idle && descriptor >= 0
        stateLock.unlock()
        guard closeNow else { return }
        _ = Darwin.close(descriptor)
    }

    /// fill reads until buffer holds count bytes. On a timeout the bytes it did
    /// read stay in buffer; every other error leaves the caller to close the
    /// channel.
    private func fill(
        _ buffer: inout [UInt8],
        to count: Int,
        fd: Int32,
        deadline: Double
    ) throws(ChannelError) {
        while buffer.count < count {
            try waitReadable(fd: fd, deadline: deadline)
            let want = count - buffer.count
            if scratch.count < want {
                scratch = [UInt8](repeating: 0, count: want)
            }
            let received = scratch.withUnsafeMutableBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.read(fd, base, want)
            }
            if received == 0 { throw .closed }
            if received < 0 {
                // errno is captured before any other call can overwrite it.
                let code = errno
                if code == EINTR || code == EAGAIN || code == EWOULDBLOCK { continue }
                throw .io(code)
            }
            buffer.append(contentsOf: scratch[0..<received])
        }
    }

    /// writeFully drives the write side non-blocking for the length of the
    /// frame: a blocking write can wait past the deadline for a buffer that
    /// never drains, while a per-call EAGAIN is exactly what the poll loop
    /// wants. The descriptor's own flags are put back afterwards.
    private func writeFully(
        fd: Int32,
        bytes: [UInt8],
        deadline: Double
    ) throws(ChannelError) {
        let original = fcntl(fd, F_GETFL)
        if original >= 0 {
            _ = fcntl(fd, F_SETFL, original | O_NONBLOCK)
        }
        defer {
            // Once the channel is closed the descriptor's flags no longer
            // belong to this call: restoring them could touch a number already
            // reclaimed (review 4, N-1).
            if original >= 0, !isClosed {
                _ = fcntl(fd, F_SETFL, original)
            }
        }
        var offset = 0
        while offset < bytes.count {
            try waitWritable(fd: fd, deadline: deadline)
            let wrote = bytes.withUnsafeBytes { raw -> Int in
                guard let base = raw.baseAddress else { return -1 }
                return Darwin.write(fd, base.advanced(by: offset), bytes.count - offset)
            }
            if wrote > 0 {
                offset += wrote
                continue
            }
            if wrote == 0 { throw .closed }
            if errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK { continue }
            if errno == EPIPE { throw .closed }
            throw .io(errno)
        }
    }

    private func checkOpen() throws(ChannelError) {
        if isClosed { throw .closed }
    }

    /// waitFor polls in short slices until the descriptor is ready or the
    /// deadline passes. Checking the closed flag between slices bounds how long
    /// close() waits for a blocked reader to notice to one slice, whatever the
    /// kernel does with a closed descriptor. A deadline already spent still gets
    /// one zero-time poll, so read(timeout: 0) returns a frame that is already
    /// waiting (review 1, M-1); a signal that interrupts poll is retried with
    /// the recalculated remainder.
    private func waitFor(fd: Int32, events: Int16, deadline: Double) throws(ChannelError) {
        let slice = 0.05
        while true {
            try checkOpen()
            let remaining = deadline - Self.monotonic()
            var item = pollfd(fd: fd, events: events, revents: 0)
            let ready: Int32
            if remaining > 0 {
                let milliseconds = Int32(min(min(remaining, slice) * 1000.0, Double(Int32.max - 1)).rounded(.up))
                ready = Darwin.poll(&item, 1, max(milliseconds, 1))
            } else {
                ready = Darwin.poll(&item, 1, 0)
            }
            if ready > 0 {
                try checkOpen()
                return
            }
            if ready < 0 {
                // errno is captured before any other call can overwrite it.
                let code = errno
                try checkOpen()
                if code == EINTR { continue }
                throw .io(code)
            }
            try checkOpen()
            if remaining <= 0 { throw .timeout }
        }
    }

    private func waitReadable(fd: Int32, deadline: Double) throws(ChannelError) {
        try waitFor(fd: fd, events: Int16(POLLIN), deadline: deadline)
    }

    private func waitWritable(fd: Int32, deadline: Double) throws(ChannelError) {
        try waitFor(fd: fd, events: Int16(POLLOUT), deadline: deadline)
    }

    private static func monotonic() -> Double {
        var now = timespec()
        clock_gettime(CLOCK_MONOTONIC, &now)
        return Double(now.tv_sec) + Double(now.tv_nsec) / 1_000_000_000
    }
}

/// Descriptor helpers for the helper's launch (ruling R4): the inherited
/// socket stays open across exec, and every other descriptor does not.
public enum Descriptors {
    /// Marks every open descriptor not named in `keep` close-on-exec; returns
    /// how many it changed. Naming the descriptors to keep states the intent
    /// directly and covers a stray descriptor numbered below the socket, which
    /// an "above" boundary would leave inheritable (review 1, M-4).
    public static func markCloseOnExec(except keep: Set<Int32>) -> Int {
        let limit = getdtablesize()
        guard limit > 0 else { return 0 }
        var changed = 0
        var descriptor: Int32 = 0
        while descriptor < limit {
            if !keep.contains(descriptor) {
                let flags = fcntl(descriptor, F_GETFD)
                if flags >= 0, (flags & FD_CLOEXEC) == 0 {
                    if fcntl(descriptor, F_SETFD, flags | FD_CLOEXEC) == 0 {
                        changed += 1
                    }
                }
            }
            if descriptor == Int32.max { break }
            descriptor += 1
        }
        return changed
    }

    /// isStreamSocket says whether the descriptor is an accepting-free AF_UNIX
    /// stream socket. A pipe, a closed descriptor, a datagram socket, a socket
    /// from another family and a listening socket are all false: the helper
    /// never accepts (R8, review 1, M-3).
    public static func isStreamSocket(_ fd: Int32) -> Bool {
        var type: Int32 = 0
        var size = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size) == 0 else { return false }
        guard type == SOCK_STREAM else { return false }
        var address = sockaddr()
        var addressLength = socklen_t(MemoryLayout<sockaddr>.size)
        guard getsockname(fd, &address, &addressLength) == 0 else { return false }
        guard address.sa_family == sa_family_t(AF_UNIX) else { return false }
        // A listening socket has no peer. On macOS SO_ACCEPTCONN is not
        // supported for AF_UNIX (ENOPROTOOPT), so the peer check is the one
        // that refuses listen(); the option is still honoured where it exists.
        var peer = sockaddr()
        var peerLength = socklen_t(MemoryLayout<sockaddr>.size)
        guard getpeername(fd, &peer, &peerLength) == 0 else { return false }
        var accepting: Int32 = 0
        size = socklen_t(MemoryLayout<Int32>.size)
        if getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &accepting, &size) == 0, accepting != 0 {
            return false
        }
        return true
    }

    /// closeAbove closes every open descriptor above `floor` and reports how
    /// many it closed. A close-on-exec mark only helps across exec, and this
    /// helper never execs again, so a socket launch closes what it inherited
    /// instead of carrying a stray peer copy for its whole life (review 2,
    /// M6). Descriptors up to and including `floor` are left alone.
    public static func closeAbove(_ floor: Int32) -> Int {
        let limit = getdtablesize()
        guard limit > 0 else { return 0 }
        var closed = 0
        var descriptor: Int32 = 0
        if floor < Int32.max {
            descriptor = floor + 1
        }
        while descriptor < limit {
            if fcntl(descriptor, F_GETFD) >= 0 {
                if Darwin.close(descriptor) == 0 {
                    closed += 1
                }
            }
            if descriptor == Int32.max { break }
            descriptor += 1
        }
        return closed
    }
}
