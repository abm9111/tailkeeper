import Foundation
import XCTest

@testable import ApproverCore

private enum ChannelTestError: Error {
    case socketpair(Int32)
    case pipe(Int32)
}

/// setNoSigPipe makes a test's own socket return EPIPE instead of killing the
/// test process with SIGPIPE: a channel whose SO_NOSIGPIPE was removed must
/// fail an assertion, not crash the suite (review 5, M-6 / plant C10).
private func setNoSigPipe(_ fd: Int32) {
    var off: Int32 = 1
    _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &off, socklen_t(MemoryLayout<Int32>.size))
}

private func makeSocketPair() throws -> (Int32, Int32) {
    var fds: [Int32] = [0, 0]
    let result = socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
    guard result == 0 else { throw ChannelTestError.socketpair(result) }
    setNoSigPipe(fds[0])
    setNoSigPipe(fds[1])
    return (fds[0], fds[1])
}

private func closePair(_ pair: (Int32, Int32)) {
    _ = Darwin.close(pair.0)
    _ = Darwin.close(pair.1)
}

private func rawWrite(_ fd: Int32, _ bytes: [UInt8]) {
    var offset = 0
    while offset < bytes.count {
        let wrote = bytes.withUnsafeBytes { buffer -> Int in
            Darwin.write(fd, buffer.baseAddress!.advanced(by: offset), bytes.count - offset)
        }
        if wrote <= 0 { return }
        offset += wrote
    }
}

private func prefixed(_ payload: [UInt8]) -> [UInt8] {
    let count = payload.count
    return [
        UInt8((count >> 24) & 0xFF),
        UInt8((count >> 16) & 0xFF),
        UInt8((count >> 8) & 0xFF),
        UInt8(count & 0xFF),
    ] + payload
}

private func sampleBody() -> JSONValue {
    .object([
        ("device", .string("nAAAA11CNTRL")),
        ("tags", .array([.string("tag:ci")])),
    ])
}

/// A frame the peer can send in pieces, large enough that a slow trickle
/// crosses a read deadline.
private func trickleFrame() -> Frame {
    Frame(kind: .hello, body: .string(String(repeating: "a", count: 200)))
}

/// TrickleWriter is a background writer a test can stop and join, so a test
/// that ends early cannot keep writing into a descriptor number a later test
/// has reused.
private final class TrickleWriter: @unchecked Sendable {
    private let lock = NSLock()
    private let done = DispatchSemaphore(value: 0)
    private var stopped = false

    var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
    }

    func finish() {
        done.signal()
    }

    func wait() {
        _ = done.wait(timeout: .now() + 2)
    }
}

private final class ChannelWriteBox: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Void, ChannelError>?

    func store(_ value: Result<Void, ChannelError>) {
        lock.lock()
        result = value
        lock.unlock()
    }

    func take() -> Result<Void, ChannelError>? {
        lock.lock()
        defer { lock.unlock() }
        return result
    }
}

/// startWrite runs one write off the test thread, so a test can close the
/// channel while the writer is parked in poll.
private func startWrite(
    _ channel: FrameChannel,
    _ frame: Frame,
    timeout: TimeInterval
) -> (DispatchSemaphore, ChannelWriteBox) {
    let semaphore = DispatchSemaphore(value: 0)
    let box = ChannelWriteBox()
    DispatchQueue.global().async {
        do {
            try channel.write(frame, timeout: timeout)
            box.store(.success(()))
        } catch let error as ChannelError {
            box.store(.failure(error))
        } catch {
            box.store(.failure(.io(0)))
        }
        semaphore.signal()
    }
    return (semaphore, box)
}

private final class ChannelReadBox: @unchecked Sendable {
    private let lock = NSLock()
    private var result: Result<Frame, ChannelError>?

    func store(_ value: Result<Frame, ChannelError>) {
        lock.lock()
        result = value
        lock.unlock()
    }

    func take() -> Result<Frame, ChannelError>? {
        lock.lock()
        defer { lock.unlock() }
        return result
    }
}

/// startRead runs one blocking read off the test thread.
private func startRead(
    _ channel: FrameChannel,
    timeout: TimeInterval
) -> (DispatchSemaphore, ChannelReadBox) {
    let semaphore = DispatchSemaphore(value: 0)
    let box = ChannelReadBox()
    DispatchQueue.global().async {
        do {
            box.store(.success(try channel.read(timeout: timeout)))
        } catch let error as ChannelError {
            box.store(.failure(error))
        } catch {
            box.store(.failure(.io(0)))
        }
        semaphore.signal()
    }
    return (semaphore, box)
}

/// physicalFootprint is the memory the process actually has dirty pages for:
/// the measurement a huge allocation before the length check would move.
private func physicalFootprint() -> UInt64 {
    var info = task_vm_info_data_t()
    var count = mach_msg_type_number_t(
        MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size
    )
    let result = withUnsafeMutablePointer(to: &info) { pointer in
        pointer.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { rebound in
            task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), rebound, &count)
        }
    }
    return result == KERN_SUCCESS ? info.phys_footprint : 0
}

private func channelTestSignalHandler(_ signal: Int32) {}

private final class ThreadBox: @unchecked Sendable {
    let thread: pthread_t

    init(_ thread: pthread_t) {
        self.thread = thread
    }
}

final class ChannelTests: XCTestCase {
    func testRoundTrip() throws {
        let pair = try makeSocketPair()
        let writer = FrameChannel(fd: pair.0)
        let reader = FrameChannel(fd: pair.1)
        defer {
            writer.close()
            reader.close()
        }
        let frame = Frame(kind: .hello, body: sampleBody())
        try writer.write(frame)
        XCTAssertEqual(try reader.read(timeout: 2), frame)
    }

    func testReadTimesOut() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let started = Date()
        do {
            _ = try channel.read(timeout: 0.1)
            XCTFail("an empty socket produced a frame")
        } catch {
            XCTAssertEqual(error, .timeout)
        }
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            0.4,
            "a 0.1 s timeout must not be rounded up to a whole second"
        )
    }

    func testOversizeLengthRefusedBeforeBody() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let oversize = Wire.maxPayload + 1
        rawWrite(pair.1, [
            UInt8((oversize >> 24) & 0xFF),
            UInt8((oversize >> 16) & 0xFF),
            UInt8((oversize >> 8) & 0xFF),
            UInt8(oversize & 0xFF),
        ])
        let started = Date()
        do {
            _ = try channel.read(timeout: 5)
            XCTFail("an oversize length produced a frame")
        } catch {
            XCTAssertEqual(error, .tooLarge, "the length must be refused before any body arrives")
        }
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            2.0,
            "refusing an oversize length must not wait for the body"
        )
    }

    func testOversizeAnnouncementAllocatesNothing() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let before = physicalFootprint()
        let gigabyte = 1_073_741_824
        rawWrite(pair.1, [
            UInt8((gigabyte >> 24) & 0xFF),
            UInt8((gigabyte >> 16) & 0xFF),
            UInt8((gigabyte >> 8) & 0xFF),
            UInt8(gigabyte & 0xFF),
        ])
        do {
            _ = try channel.read(timeout: 0.2)
            XCTFail("a one-gigabyte announced length produced a frame")
        } catch {
            XCTAssertEqual(error, .tooLarge)
        }
        let growth = physicalFootprint() >= before ? physicalFootprint() - before : 0
        XCTAssertLessThan(growth, 64 * 1024 * 1024, "the announced length was allocated before it was checked")
    }

    func testEOFMidFrameIsClosed() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer { channel.close() }
        rawWrite(pair.1, [0, 0, 0, 10, 0x7B, 0x7D, 0x2C])
        _ = Darwin.close(pair.1)
        do {
            _ = try channel.read(timeout: 2)
            XCTFail("a frame cut by EOF was accepted")
        } catch {
            XCTAssertEqual(error, .closed)
        }
    }

    func testSplitWritesReassemble() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let frame = Frame(kind: .approve, body: sampleBody())
        let bytes = try Wire.encode(frame)
        let peer = pair.1
        let writer = TrickleWriter()
        DispatchQueue.global().async {
            for byte in bytes {
                if writer.isStopped { break }
                var single = byte
                _ = Darwin.write(peer, &single, 1)
                _ = usleep(1000)
            }
            writer.finish()
        }
        XCTAssertEqual(try channel.read(timeout: 5), frame)
        writer.stop()
        writer.wait()
    }

    func testUnknownKindIsWireError() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        rawWrite(pair.1, prefixed(Array(#"{"body":{},"kind":"bogus"}"#.utf8)))
        do {
            _ = try channel.read(timeout: 2)
            XCTFail("an unknown kind was accepted")
        } catch {
            XCTAssertEqual(error, .wire(.unknownKind("bogus")))
        }
    }

    func testTimeoutMidFrameThenRestCompletesTheFrame() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let first = Frame(kind: .hello, body: sampleBody())
        let second = Frame(kind: .cancel, body: .null)
        let firstBytes = try Wire.encode(first)
        rawWrite(pair.1, Array(firstBytes.prefix(6)))
        do {
            _ = try channel.read(timeout: 0.2)
            XCTFail("the incomplete frame was returned")
        } catch {
            XCTAssertEqual(error, .timeout, "the missing bytes must read as a timeout")
        }
        let secondBytes = try Wire.encode(second)
        rawWrite(pair.1, Array(firstBytes.dropFirst(6)) + secondBytes)
        XCTAssertEqual(try channel.read(timeout: 2), first, "the read must resume the partial frame")
        XCTAssertEqual(try channel.read(timeout: 2), second)
    }

    func testTimeoutBoundsTotalWait() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let bytes = try Wire.encode(trickleFrame())
        rawWrite(pair.1, Array(bytes.prefix(2)))
        let peer = pair.1
        let writer = TrickleWriter()
        DispatchQueue.global().async {
            var index = 2
            let stop = min(bytes.count, 14)
            while index < stop, !writer.isStopped {
                var byte = bytes[index]
                _ = Darwin.write(peer, &byte, 1)
                index += 1
                _ = usleep(200_000)
            }
            writer.finish()
        }
        let started = Date()
        do {
            _ = try channel.read(timeout: 0.4)
            XCTFail("a trickle that never completes the frame returned one")
        } catch {
            XCTAssertEqual(error, .timeout)
        }
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            0.55,
            "the deadline must cover the whole read, not restart at every chunk"
        )
        writer.stop()
        writer.wait()
    }

    func testCloseReturnsWhileReadIsBlocked() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer { _ = Darwin.close(pair.1) }
        let (semaphore, box) = startRead(channel, timeout: 5)
        usleep(100_000)
        let started = Date()
        channel.close()
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            1.0,
            "close waited for a read that was blocked in poll"
        )
        XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success)
        guard case let .failure(error)? = box.take() else {
            return XCTFail("the blocked read returned a frame")
        }
        XCTAssertEqual(error, .closed, "a close must wake the blocked read as closed")
    }

    func testWriteReturnsWhileReadIsBlocked() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let (semaphore, _) = startRead(channel, timeout: 2)
        usleep(100_000)
        let started = Date()
        try channel.write(Frame(kind: .hello, body: sampleBody()))
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            1.0,
            "the write waited behind a read holding the same lock"
        )
        XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success)
    }

    func testWriteTimesOutInsteadOfFailingWithEAGAIN() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        // An inherited non-blocking descriptor must not turn a full socket into
        // an immediate EAGAIN that leaves the peer mid-frame.
        _ = fcntl(pair.0, F_SETFL, fcntl(pair.0, F_GETFL) | O_NONBLOCK)
        var buffer: Int32 = 4096
        _ = setsockopt(pair.0, SOL_SOCKET, SO_SNDBUF, &buffer, socklen_t(MemoryLayout<Int32>.size))
        let channel = FrameChannel(fd: pair.0)
        defer { channel.close() }
        let frame = Frame(kind: .hello, body: .string(String(repeating: "a", count: 60_000)))
        let started = Date()
        do {
            try channel.write(frame, timeout: 0.2)
            XCTFail("a write to a full socket with no reader completed")
        } catch {
            XCTAssertEqual(error, .timeout, "a full socket must poll to its deadline, not report EAGAIN")
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 1.0)
    }

    func testWriteToClosedPeerIsClosed() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer { channel.close() }
        _ = Darwin.close(pair.1)
        do {
            try channel.write(Frame(kind: .hello, body: sampleBody()))
            XCTFail("a write to a closed peer succeeded")
        } catch {
            XCTAssertEqual(error, .closed, "EPIPE must map to closed, not to an I/O error")
        }
    }

    func testDoubleCloseDoesNotTouchARecycledDescriptor() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer { _ = Darwin.close(pair.1) }
        channel.close()
        var replacement: [Int32] = [0, 0]
        guard pipe(&replacement) == 0 else { throw ChannelTestError.pipe(errno) }
        defer { closePair((replacement[0], replacement[1])) }
        XCTAssertTrue(
            replacement.contains(pair.0),
            "the test needs the closed descriptor number to be reused"
        )
        channel.close()
        XCTAssertGreaterThanOrEqual(fcntl(replacement[0], F_GETFD), 0, "a second close closed a recycled descriptor")
        XCTAssertGreaterThanOrEqual(fcntl(replacement[1], F_GETFD), 0, "a second close closed a recycled descriptor")
    }

    func testZeroTimeoutReadsAWaitingFrame() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let frame = Frame(kind: .hello, body: sampleBody())
        rawWrite(pair.1, try Wire.encode(frame))
        XCTAssertEqual(
            try channel.read(timeout: 0),
            frame,
            "a frame already waiting must be read before a zero timeout is honoured"
        )
    }

    func testMaxSizeFrameIsAccepted() throws {
        let pair = try makeSocketPair()
        let writer = FrameChannel(fd: pair.0)
        let reader = FrameChannel(fd: pair.1)
        defer {
            writer.close()
            reader.close()
        }
        // The canonical body is {"body":"…","kind":"hello"}: 26 bytes besides
        // the string, so this body makes the payload exactly Wire.maxPayload.
        let frame = Frame(kind: .hello, body: .string(String(repeating: "a", count: Wire.maxPayload - 26)))
        XCTAssertEqual(try Wire.encode(frame).count, 4 + Wire.maxPayload)
        let (semaphore, box) = startRead(reader, timeout: 5)
        try writer.write(frame, timeout: 5)
        XCTAssertEqual(semaphore.wait(timeout: .now() + 5), .success)
        XCTAssertEqual(try box.take()?.get(), frame)
    }

    func testSignalDuringReadIsRetried() throws {
        var action = sigaction()
        action.__sigaction_u.__sa_handler = channelTestSignalHandler
        action.sa_flags = 0
        sigemptyset(&action.sa_mask)
        var previous = sigaction()
        XCTAssertEqual(sigaction(SIGUSR1, &action, &previous), 0)
        defer { sigaction(SIGUSR1, &previous, nil) }

        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let frame = Frame(kind: .hello, body: sampleBody())
        let bytes = try Wire.encode(frame)
        rawWrite(pair.1, Array(bytes.prefix(2)))
        let target = ThreadBox(pthread_self())
        let peer = pair.1
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
            _ = pthread_kill(target.thread, SIGUSR1)
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.12) {
            _ = pthread_kill(target.thread, SIGUSR1)
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 0.20) {
            rawWrite(peer, Array(bytes.dropFirst(2)))
        }
        XCTAssertEqual(
            try channel.read(timeout: 2),
            frame,
            "a signal that interrupts poll or read must be retried, not failed"
        )
    }

    func testMarkCloseOnExecSetsFlag() throws {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw ChannelTestError.pipe(errno) }
        defer { closePair((fds[0], fds[1])) }
        let changed = Descriptors.markCloseOnExec(except: [])
        XCTAssertGreaterThanOrEqual(changed, 2, "the open pipe descriptors were not marked close-on-exec")
        let low = fcntl(min(fds[0], fds[1]), F_GETFD)
        let high = fcntl(max(fds[0], fds[1]), F_GETFD)
        XCTAssertGreaterThanOrEqual(low, 0)
        XCTAssertGreaterThanOrEqual(high, 0)
        XCTAssertEqual(low & FD_CLOEXEC, FD_CLOEXEC)
        XCTAssertEqual(high & FD_CLOEXEC, FD_CLOEXEC)
    }

    func testMarkCloseOnExecKeepsNamedDescriptors() throws {
        var first: [Int32] = [0, 0]
        var second: [Int32] = [0, 0]
        guard pipe(&first) == 0 else { throw ChannelTestError.pipe(errno) }
        guard pipe(&second) == 0 else {
            closePair((first[0], first[1]))
            throw ChannelTestError.pipe(errno)
        }
        defer {
            closePair((first[0], first[1]))
            closePair((second[0], second[1]))
        }
        let kept = max(first[0], first[1])
        let marked = max(second[0], second[1])
        _ = Descriptors.markCloseOnExec(except: [kept])
        let keptFlags = fcntl(kept, F_GETFD)
        let markedFlags = fcntl(marked, F_GETFD)
        XCTAssertGreaterThanOrEqual(keptFlags, 0)
        XCTAssertGreaterThanOrEqual(markedFlags, 0)
        XCTAssertEqual(keptFlags & FD_CLOEXEC, 0, "the descriptor named in except was marked")
        XCTAssertEqual(markedFlags & FD_CLOEXEC, FD_CLOEXEC, "a descriptor outside the set was not marked")
    }

    func testIsStreamSocket() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        XCTAssertTrue(Descriptors.isStreamSocket(pair.0), "a socketpair end is a stream socket")
        XCTAssertTrue(Descriptors.isStreamSocket(pair.1), "a socketpair end is a stream socket")

        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw ChannelTestError.pipe(errno) }
        defer { closePair((fds[0], fds[1])) }
        XCTAssertFalse(Descriptors.isStreamSocket(fds[0]), "a pipe is not a socket")
        XCTAssertFalse(Descriptors.isStreamSocket(fds[1]), "a pipe is not a socket")
    }

    // Review 4, N-1: close wakes a blocked writer without freeing the number
    // under it. A deferred flag restore must land on the writer's own
    // descriptor, never on the pipe a fresh open was handed.
    func testCloseDuringBlockedWriteLeavesAFreshDescriptorAlone() throws {
        for round in 0..<50 {
            let pair = try makeSocketPair()
            var buffer: Int32 = 4096
            _ = setsockopt(pair.0, SOL_SOCKET, SO_SNDBUF, &buffer, socklen_t(MemoryLayout<Int32>.size))
            let channel = FrameChannel(fd: pair.0)
            let frame = Frame(kind: .hello, body: .string(String(repeating: "a", count: 60_000)))
            let (semaphore, box) = startWrite(channel, frame, timeout: 5)
            usleep(20_000)
            channel.close()
            var fresh: [Int32] = [0, 0]
            guard pipe(&fresh) == 0 else {
                _ = Darwin.close(pair.1)
                throw ChannelTestError.pipe(errno)
            }
            for descriptor in fresh {
                _ = fcntl(descriptor, F_SETFL, fcntl(descriptor, F_GETFL) | O_NONBLOCK)
            }
            XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success, "round \(round): the blocked write never returned")
            XCTAssertThrowsError(try box.take()?.get(), "round \(round): a write to a full socket with no reader completed")
            usleep(5_000)
            for descriptor in fresh {
                XCTAssertGreaterThanOrEqual(
                    fcntl(descriptor, F_GETFD),
                    0,
                    "round \(round): a fresh descriptor was closed"
                )
                let flags = fcntl(descriptor, F_GETFL)
                XCTAssertEqual(
                    flags & O_NONBLOCK,
                    O_NONBLOCK,
                    "round \(round): the writer's restore cleared a fresh descriptor's flags"
                )
            }
            closePair((fresh[0], fresh[1]))
            _ = Darwin.close(pair.1)
        }
    }

    func testTooLargeLengthLeavesTheChannelDead() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        let oversize = Wire.maxPayload + 1
        rawWrite(pair.1, [
            UInt8((oversize >> 24) & 0xFF),
            UInt8((oversize >> 16) & 0xFF),
            UInt8((oversize >> 8) & 0xFF),
            UInt8(oversize & 0xFF),
        ])
        XCTAssertThrowsError(try channel.read(timeout: 2)) { error in
            XCTAssertEqual(error as? ChannelError, .tooLarge)
        }
        XCTAssertThrowsError(try channel.read(timeout: 0.1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed, "an oversize frame left the channel readable")
        }
        XCTAssertThrowsError(try channel.write(Frame(kind: .hello, body: .null), timeout: 0.1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed, "an oversize frame left the channel writable")
        }
    }

    func testIOErrorLeavesTheChannelDead() throws {
        let path = FileManager.default.temporaryDirectory
            .appendingPathComponent("tailkeeper-channel-\(UUID().uuidString)")
        let writeOnly = open(path.path, O_CREAT | O_WRONLY, 0o600)
        XCTAssertGreaterThanOrEqual(writeOnly, 0)
        defer { try? FileManager.default.removeItem(at: path) }
        let channel = FrameChannel(fd: writeOnly)
        defer { channel.close() }
        XCTAssertThrowsError(try channel.read(timeout: 1)) { error in
            guard case .io = (error as? ChannelError) else {
                return XCTFail("want an I/O error reading a write-only descriptor, got \(error)")
            }
        }
        XCTAssertThrowsError(try channel.read(timeout: 0.1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed, "an I/O error left the channel readable")
        }
        XCTAssertThrowsError(try channel.write(Frame(kind: .hello, body: .null), timeout: 0.1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed, "an I/O error left the channel writable")
        }
    }

    func testEOFLeavesTheChannelDead() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        _ = Darwin.close(pair.1)
        XCTAssertThrowsError(try channel.read(timeout: 1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed)
        }
        // Review 5, C9: the channel's own state must say dead, not only the
        // socket. A write to a closed peer fails with EPIPE either way, so the
        // state is the assertion that tells the two apart.
        XCTAssertTrue(channel.isClosed, "an EOF left the channel's own state open")
        XCTAssertThrowsError(try channel.write(Frame(kind: .hello, body: .null), timeout: 0.1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed, "an EOF left the channel writable")
        }
    }

    func testWireErrorLeavesTheChannelOpen() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        rawWrite(pair.1, prefixed(Array(#"{"body":{},"kind":"bogus"}"#.utf8)))
        XCTAssertThrowsError(try channel.read(timeout: 2)) { error in
            XCTAssertEqual(error as? ChannelError, .wire(.unknownKind("bogus")))
        }
        let frame = Frame(kind: .hello, body: sampleBody())
        rawWrite(pair.1, try Wire.encode(frame))
        XCTAssertEqual(try channel.read(timeout: 2), frame, "a wire error closed a channel whose framing was intact")
    }

    func testMarkCloseOnExecMarksAStrayDescriptorBelowTheKeptOne() throws {
        var stray: [Int32] = [0, 0]
        var keptPipe: [Int32] = [0, 0]
        guard pipe(&stray) == 0 else { throw ChannelTestError.pipe(errno) }
        guard pipe(&keptPipe) == 0 else {
            closePair((stray[0], stray[1]))
            throw ChannelTestError.pipe(errno)
        }
        defer {
            closePair((stray[0], stray[1]))
            closePair((keptPipe[0], keptPipe[1]))
        }
        for descriptor in stray {
            _ = fcntl(descriptor, F_SETFD, fcntl(descriptor, F_GETFD) & ~FD_CLOEXEC)
        }
        let kept = max(keptPipe[0], keptPipe[1])
        _ = Descriptors.markCloseOnExec(except: [kept])
        for descriptor in stray {
            XCTAssertLessThan(descriptor, kept, "the test needs the stray descriptor numbered below the kept one")
            XCTAssertEqual(
                fcntl(descriptor, F_GETFD) & FD_CLOEXEC,
                FD_CLOEXEC,
                "a stray descriptor below the kept one stayed inheritable"
            )
        }
    }

    func testNonAFUnixStreamSocketIsRefused() throws {
        let inet = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(inet, 0)
        defer { _ = Darwin.close(inet) }
        XCTAssertFalse(
            Descriptors.isStreamSocket(inet),
            "an AF_INET stream socket passed for the helper's AF_UNIX channel"
        )
    }

    func testListeningAndDatagramSocketsAreNotStreamSockets() throws {
        let listening = socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(listening, 0)
        defer { _ = Darwin.close(listening) }
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let path = "/tmp/tailkeeper-channel-\(UUID().uuidString.prefix(8)).sock"
        path.withCString { source in
            withUnsafeMutablePointer(to: &address.sun_path) { destination in
                destination.withMemoryRebound(to: CChar.self, capacity: 104) { target in
                    for index in 0..<104 {
                        target[index] = source[index]
                        if source[index] == 0 { break }
                    }
                }
            }
        }
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listening, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bound == 0 else { throw ChannelTestError.pipe(errno) }
        defer { _ = unlink(path) }
        XCTAssertEqual(listen(listening, 1), 0)
        XCTAssertFalse(Descriptors.isStreamSocket(listening), "a listening socket must not pass for a connected one")

        var fds: [Int32] = [0, 0]
        let datagram = socketpair(AF_UNIX, SOCK_DGRAM, 0, &fds)
        guard datagram == 0 else { throw ChannelTestError.socketpair(datagram) }
        defer { closePair((fds[0], fds[1])) }
        XCTAssertFalse(Descriptors.isStreamSocket(fds[0]), "a datagram socket is not a stream socket")
    }

    // Review 5, I-1: a close during a blocked read leaves the descriptor for the
    // call to free, and the number must be closed once the call has returned. A
    // channel that forgets it leaks one descriptor per approval (plants C4-C6).
    func testCloseDuringBlockedReadFreesTheDescriptorAfterTheCall() throws {
        let pair = try makeSocketPair()
        var channel: FrameChannel? = FrameChannel(fd: pair.0)
        defer { _ = Darwin.close(pair.1) }
        let (semaphore, box) = startRead(channel!, timeout: 5)
        usleep(100_000)
        channel!.close()
        XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success, "the blocked read never returned")
        guard case let .failure(error)? = box.take() else {
            return XCTFail("the blocked read returned a frame")
        }
        XCTAssertEqual(error, .closed)
        XCTAssertEqual(
            fcntl(pair.0, F_GETFD),
            -1,
            "the close during a blocked read leaked the descriptor"
        )
        channel = nil
    }

    // Review 5, I-1: the same bookkeeping for the writer. Its deferred flag
    // restore returns before the call does, so the descriptor must be gone by
    // the time the write reports failure.
    func testCloseDuringBlockedWriteFreesTheDescriptorAfterTheCall() throws {
        let pair = try makeSocketPair()
        var buffer: Int32 = 4096
        _ = setsockopt(pair.0, SOL_SOCKET, SO_SNDBUF, &buffer, socklen_t(MemoryLayout<Int32>.size))
        var channel: FrameChannel? = FrameChannel(fd: pair.0)
        defer { _ = Darwin.close(pair.1) }
        let frame = Frame(kind: .hello, body: .string(String(repeating: "a", count: 60_000)))
        let (semaphore, box) = startWrite(channel!, frame, timeout: 5)
        usleep(20_000)
        channel!.close()
        XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success, "the blocked write never returned")
        XCTAssertThrowsError(try box.take()?.get(), "a write to a full socket with no reader completed")
        XCTAssertEqual(
            fcntl(pair.0, F_GETFD),
            -1,
            "the close during a blocked write leaked the descriptor"
        )
        channel = nil
    }

    // Review 5, I-1: a deinit after a deferred close must free the number once.
    // The blocked read's endUse has already closed it, a fresh pipe takes the
    // number, and a deinit that closed it again would land on that pipe (plants
    // C13 and C14).
    func testDeinitAfterADeferredCloseDoesNotCloseAReusedDescriptor() throws {
        let pair = try makeSocketPair()
        var channel: FrameChannel? = FrameChannel(fd: pair.0)
        defer { _ = Darwin.close(pair.1) }
        let (semaphore, box) = startRead(channel!, timeout: 5)
        usleep(100_000)
        channel!.close()
        XCTAssertEqual(semaphore.wait(timeout: .now() + 2), .success, "the blocked read never returned")
        guard case .failure? = box.take() else {
            return XCTFail("the blocked read returned a frame")
        }
        XCTAssertEqual(fcntl(pair.0, F_GETFD), -1, "the deferred close leaked the descriptor")
        var replacement: [Int32] = [0, 0]
        guard pipe(&replacement) == 0 else { throw ChannelTestError.pipe(errno) }
        defer { closePair((replacement[0], replacement[1])) }
        XCTAssertTrue(
            replacement.contains(pair.0),
            "the test needs the freed descriptor number to be reused"
        )
        channel = nil
        usleep(5_000)
        for descriptor in replacement {
            XCTAssertGreaterThanOrEqual(
                fcntl(descriptor, F_GETFD),
                0,
                "a deinit after a deferred close closed a reused descriptor"
            )
        }
    }

    // Review 5, C9: a dead channel is not a peer that has gone. The peer
    // half-closes its write side but keeps reading, so only the channel's own
    // state can refuse the write that follows the EOF.
    func testEOFAfterAHalfCloseMarksTheChannelItselfClosed() throws {
        let pair = try makeSocketPair()
        let channel = FrameChannel(fd: pair.0)
        defer {
            channel.close()
            _ = Darwin.close(pair.1)
        }
        XCTAssertFalse(channel.isClosed, "a fresh channel reports itself closed")
        XCTAssertEqual(Darwin.shutdown(pair.1, SHUT_WR), 0)
        XCTAssertThrowsError(try channel.read(timeout: 1)) { error in
            XCTAssertEqual(error as? ChannelError, .closed)
        }
        XCTAssertTrue(channel.isClosed, "an EOF left the channel's own state open")
        XCTAssertThrowsError(try channel.write(Frame(kind: .hello, body: sampleBody()), timeout: 0.5)) { error in
            XCTAssertEqual(
                error as? ChannelError,
                .closed,
                "a write after EOF reached a peer whose read side was still open"
            )
        }
    }

    // Review 5, I-3: the earlier AF_INET case was an unconnected socket, which
    // getpeername already refuses. A connected loopback pair is a stream socket
    // with a peer, so only the address family check refuses it (127.0.0.1 only).
    func testConnectedLoopbackAFINETStreamSocketIsRefused() throws {
        let listener = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(listener, 0)
        defer { _ = Darwin.close(listener) }
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = 0
        // 127.0.0.1 in network byte order.
        address.sin_addr = in_addr(s_addr: 0x0100_007F)
        let bound = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(listener, 1), 0)
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(listener, $0, &length)
            }
        }
        XCTAssertEqual(named, 0)
        let client = socket(AF_INET, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(client, 0)
        defer { _ = Darwin.close(client) }
        let connected = withUnsafePointer(to: &address) { pointer in
            pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(client, $0, length)
            }
        }
        XCTAssertEqual(connected, 0)
        let server = accept(listener, nil, nil)
        XCTAssertGreaterThanOrEqual(server, 0)
        defer { _ = Darwin.close(server) }
        XCTAssertFalse(
            Descriptors.isStreamSocket(client),
            "a connected AF_INET stream socket passed for the helper's AF_UNIX channel"
        )
        XCTAssertFalse(
            Descriptors.isStreamSocket(server),
            "an accepted AF_INET stream socket passed for the helper's AF_UNIX channel"
        )
    }
}
