import Foundation
import XCTest

@testable import ApproverHost

private enum LaunchTestError: Error {
    case peer
}

private func streamPair() throws -> (Int32, Int32) {
    var descriptors: [Int32] = [0, 0]
    guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
        throw LaunchTestError.peer
    }
    return (descriptors[0], descriptors[1])
}

/// loopbackPair makes a connected AF_INET stream socket pair over the loopback
/// interface: the family the helper must refuse, since it is never its channel.
private func loopbackPair() throws -> (Int32, Int32) {
    let listener = socket(AF_INET, SOCK_STREAM, 0)
    guard listener >= 0 else { throw LaunchTestError.peer }
    defer { _ = Darwin.close(listener) }

    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = 0
    address.sin_addr = in_addr(s_addr: inet_addr("127.0.0.1"))
    let bound = withUnsafePointer(to: &address) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.bind(listener, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    guard bound == 0, Darwin.listen(listener, 1) == 0 else { throw LaunchTestError.peer }

    var local = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.size)
    let named = withUnsafeMutablePointer(to: &local) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            getsockname(listener, $0, &length)
        }
    }
    guard named == 0 else { throw LaunchTestError.peer }

    let client = socket(AF_INET, SOCK_STREAM, 0)
    guard client >= 0 else { throw LaunchTestError.peer }
    let connected = withUnsafePointer(to: &local) { pointer in
        pointer.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            Darwin.connect(client, $0, length)
        }
    }
    guard connected == 0 else {
        _ = Darwin.close(client)
        throw LaunchTestError.peer
    }
    let server = Darwin.accept(listener, nil, nil)
    guard server >= 0 else {
        _ = Darwin.close(client)
        throw LaunchTestError.peer
    }
    return (client, server)
}

/// withDescriptor3 installs descriptor as file descriptor 3 for the duration of
/// the body and puts back whatever the process had there.
private func withDescriptor3(_ descriptor: Int32, _ body: () throws -> Void) throws {
    let hadThree = fcntl(3, F_GETFD) >= 0
    let saved = hadThree ? dup(3) : -1
    let installed = descriptor != 3
    if installed { _ = dup2(descriptor, 3) }
    defer {
        _ = Darwin.close(3)
        if saved >= 0 {
            _ = dup2(saved, 3)
            _ = Darwin.close(saved)
        }
        if installed { _ = Darwin.close(descriptor) }
    }
    try body()
}

/// withClosedDescriptor3 runs the body with descriptor 3 closed and restores
/// what the process had there.
private func withClosedDescriptor3(_ body: () throws -> Void) throws {
    let saved = fcntl(3, F_GETFD) >= 0 ? dup(3) : -1
    _ = Darwin.close(3)
    defer {
        if saved >= 0 {
            _ = dup2(saved, 3)
            _ = Darwin.close(saved)
        }
    }
    try body()
}

final class LaunchTests: XCTestCase {
    func testModes() throws {
        XCTAssertEqual(try Launch.mode([]), .settings, "opened from Finder")
        XCTAssertEqual(try Launch.mode(["settings"]), .settings)
        XCTAssertEqual(try Launch.mode(["approve"]), .approve)
        XCTAssertEqual(try Launch.mode(["setup"]), .setup)
        XCTAssertEqual(Launch.channelDescriptor, 3)
        XCTAssertEqual(Launch.exitCode(.usage), 64)
        XCTAssertEqual(Launch.exitCode(.noChannel), 64)
    }

    func testUnknownArgvIsUsage() {
        for argv in [
            ["approver"], ["settings", "extra"], ["approve", "now"],
            ["APPROVE"], ["--help"], [""],
        ] {
            XCTAssertThrowsError(try Launch.mode(argv)) { error in
                XCTAssertEqual(error as? LaunchError, .usage, "argv \(argv) was accepted")
            }
        }
    }

    func testApproveWithoutDescriptor3IsNoChannel() throws {
        try withClosedDescriptor3 {
            XCTAssertThrowsError(try Launch.prepare(.approve)) { error in
                XCTAssertEqual(error as? LaunchError, .noChannel, "a closed descriptor 3 was accepted")
            }
        }

        var pipeDescriptors: [Int32] = [0, 0]
        XCTAssertEqual(pipe(&pipeDescriptors), 0)
        try withDescriptor3(pipeDescriptors[0]) {
            XCTAssertThrowsError(try Launch.prepare(.approve)) { error in
                XCTAssertEqual(error as? LaunchError, .noChannel, "a pipe was accepted")
            }
        }
        _ = Darwin.close(pipeDescriptors[1])

        let (client, server) = try loopbackPair()
        try withDescriptor3(client) {
            XCTAssertThrowsError(try Launch.prepare(.setup)) { error in
                XCTAssertEqual(error as? LaunchError, .noChannel, "an AF_INET socket was accepted")
            }
        }
        _ = Darwin.close(server)

        let (left, right) = try streamPair()
        try withDescriptor3(left) {
            do {
                let channel = try Launch.prepare(.approve)
                XCTAssertNotNil(channel, "a connected AF_UNIX stream socket was refused")
                channel?.close()
            } catch {
                XCTFail("a connected AF_UNIX stream socket was refused: \(error)")
            }
        }
        _ = Darwin.close(right)

        let (settingsLeft, settingsRight) = try streamPair()
        try withDescriptor3(settingsLeft) {
            do {
                XCTAssertNil(try Launch.prepare(.settings), "a settings launch needs no channel")
            } catch {
                XCTFail("a settings launch refused: \(error)")
            }
        }
        _ = Darwin.close(settingsRight)
    }

    func testMarksOtherDescriptorsCloseOnExec() throws {
        let (left, right) = try streamPair()
        defer { _ = Darwin.close(right) }
        let aboveThree = fcntl(left, F_DUPFD, 10)
        guard aboveThree >= 10 else { throw LaunchTestError.peer }
        defer { _ = Darwin.close(aboveThree) }
        _ = fcntl(aboveThree, F_SETFD, 0)

        XCTAssertNil(try Launch.prepare(.settings))

        let flags = fcntl(aboveThree, F_GETFD)
        XCTAssertEqual(flags & FD_CLOEXEC, FD_CLOEXEC, "a descriptor above 2 stayed inheritable across exec")
    }
}
