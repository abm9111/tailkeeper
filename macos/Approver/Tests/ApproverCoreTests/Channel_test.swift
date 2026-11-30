import Foundation
import XCTest

@testable import ApproverCore

private enum ChannelTestError: Error {
    case socketpair(Int32)
    case pipe(Int32)
}

private func makeSocketPair() throws -> (Int32, Int32) {
    var fds: [Int32] = [0, 0]
    let result = socketpair(AF_UNIX, SOCK_STREAM, 0, &fds)
    guard result == 0 else { throw ChannelTestError.socketpair(result) }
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

final class ChannelTests: XCTestCase {
    func testRoundTrip() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        let writer = FrameChannel(fd: pair.0)
        let reader = FrameChannel(fd: pair.1)
        let frame = Frame(kind: .hello, body: sampleBody())
        try writer.write(frame)
        XCTAssertEqual(try reader.read(timeout: 2), frame)
        writer.close()
        reader.close()
    }

    func testReadTimesOut() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        let channel = FrameChannel(fd: pair.0)
        let started = Date()
        do {
            _ = try channel.read(timeout: 0.1)
            XCTFail("an empty socket produced a frame")
        } catch {
            XCTAssertEqual(error, .timeout)
        }
        XCTAssertLessThan(Date().timeIntervalSince(started), 2.0, "the read waited past its deadline")
    }

    func testOversizeLengthRefusedBeforeBody() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        let channel = FrameChannel(fd: pair.0)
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

    func testEOFMidFrameIsClosed() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        let channel = FrameChannel(fd: pair.0)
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
        defer { closePair(pair) }
        let channel = FrameChannel(fd: pair.0)
        let frame = Frame(kind: .approve, body: sampleBody())
        let bytes = try Wire.encode(frame)
        let peer = pair.1
        DispatchQueue.global().async {
            for byte in bytes {
                var single = byte
                _ = Darwin.write(peer, &single, 1)
                _ = usleep(1000)
            }
        }
        XCTAssertEqual(try channel.read(timeout: 5), frame)
    }

    func testUnknownKindIsWireError() throws {
        let pair = try makeSocketPair()
        defer { closePair(pair) }
        let channel = FrameChannel(fd: pair.0)
        rawWrite(pair.1, prefixed(Array(#"{"body":{},"kind":"bogus"}"#.utf8)))
        do {
            _ = try channel.read(timeout: 2)
            XCTFail("an unknown kind was accepted")
        } catch {
            XCTAssertEqual(error, .wire(.unknownKind("bogus")))
        }
    }

    func testMarkCloseOnExecSetsFlag() throws {
        var fds: [Int32] = [0, 0]
        guard pipe(&fds) == 0 else { throw ChannelTestError.pipe(errno) }
        defer { closePair((fds[0], fds[1])) }
        let low = min(fds[0], fds[1])
        let high = max(fds[0], fds[1])
        let changed = Descriptors.markCloseOnExec(above: low)
        XCTAssertGreaterThanOrEqual(changed, 1, "no descriptor was marked close-on-exec")
        let flags = fcntl(high, F_GETFD)
        XCTAssertGreaterThanOrEqual(flags, 0)
        XCTAssertEqual(
            flags & FD_CLOEXEC,
            FD_CLOEXEC,
            "an open descriptor above keep was not marked close-on-exec"
        )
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
}
