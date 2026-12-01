import ApproverCore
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
            let settingsChannel = try Launch.prepare(.settings)
            XCTAssertNil(settingsChannel, "a settings launch needs no channel")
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

    func testRefusalExitCodeIsPinnedTo64() {
        XCTAssertEqual(Launch.refusalExitCode, 64, "the refusal exit code moved")
    }

    /// LaunchServices appends `-Apple…`/`-NS…` key-value pairs when an app is
    /// opened again while it is already running; the no-argument mode still
    /// opens settings (review 3, M10).
    func testFinderOpenArgumentsOpenSettings() throws {
        XCTAssertEqual(try Launch.mode(["-ApplePersistenceIgnoreState", "YES"]), .settings)
        XCTAssertEqual(try Launch.mode(["-NSDocumentRevisionsDebugMode", "YES"]), .settings)
    }

    func testAnythingElseAmongTheFinderArgumentsIsUsage() {
        for argv in [
            ["-ApplePersistenceIgnoreState"], ["-verbose"], ["-verbose", "YES"],
            ["settings", "-ApplePersistenceIgnoreState", "YES"], ["-NSDebug", "YES", "extra"],
        ] {
            XCTAssertThrowsError(try Launch.mode(argv)) { error in
                XCTAssertEqual(error as? LaunchError, .usage, "argv \(argv) was accepted")
            }
        }
    }

    /// fork is annotated unavailable in Swift, but the descriptor probe needs
    /// a real child: it closes descriptors, and closing this process's own
    /// would kill the test runner. The call is resolved at run time, the
    /// child creates nothing between the fork and its _exit, and it ends
    /// without running any exit handler.
    private static func forkChild() throws -> pid_t {
        typealias ForkFn = @convention(c) () -> pid_t
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "fork") else {
            throw LaunchTestError.peer
        }
        return unsafeBitCast(symbol, to: ForkFn.self)()
    }

    /// closeAbove closes every descriptor above 3 in a child process, because
    /// closing this test process's own descriptors would kill the runner. The
    /// parent creates the channel half and six markers above 3 before the
    /// fork; the child installs the channel on 3, runs the prepare, and exits
    /// with a byte of verdicts: bit 0 is descriptor 3 still open, bits 1–6
    /// are the markers (gone for approve and setup, present for settings,
    /// which must not close them), bit 7 is descriptors 0–2 all still open.
    /// All good is 255.
    private static func descriptorProbe(_ mode: Mode) throws -> Int32 {
        var pair: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &pair) == 0 else {
            throw LaunchTestError.peer
        }
        var markers: [Int32] = []
        for _ in 0..<6 {
            let fd = fcntl(pair[1], F_DUPFD, 4)
            guard fd >= 4 else { throw LaunchTestError.peer }
            markers.append(fd)
        }
        let pid = try forkChild()
        if pid == 0 {
            _ = dup2(pair[0], 3)
            // The channel stays alive until the verdict is taken: releasing
            // it closes descriptor 3, and the child exits without running
            // deinitialisers anyway. A settings prepare answers nil and that
            // is a success, not a refusal.
            let channel: FrameChannel?
            do {
                channel = try Launch.prepare(mode)
            } catch {
                _exit(64)
            }
            let verdict = descriptorVerdict(markers: markers, mode: mode)
            _ = channel
            _exit(verdict)
        }
        _ = Darwin.close(pair[0])
        defer {
            _ = Darwin.close(pair[1])
            for fd in markers {
                _ = Darwin.close(fd)
            }
        }
        let deadline = Date().addingTimeInterval(5)
        var status: Int32 = 0
        var exited = false
        while Date() < deadline {
            let waited = waitpid(pid, &status, WNOHANG)
            if waited == pid {
                exited = true
                break
            }
            usleep(10_000)
        }
        // WIFEXITED and WEXITSTATUS are C macros the Swift overlay does not
        // import; the two lines below are their definitions.
        guard exited, status & 0x7F == 0 else {
            kill(pid, SIGKILL)
            var finalStatus: Int32 = 0
            _ = waitpid(pid, &finalStatus, 0)
            throw LaunchTestError.peer
        }
        return (status >> 8) & 0xFF
    }

    /// descriptorVerdict runs in the forked child only: it never returns to
    /// the test process. For a socket mode every marker must be closed; for
    /// settings every marker must still be open and close-on-exec marked,
    /// and descriptors 0–2 are left alone either way (review 2, M6).
    private static func descriptorVerdict(markers: [Int32], mode: Mode) -> Int32 {
        var verdict: Int32 = 0
        if fcntl(3, F_GETFD) >= 0 {
            verdict |= 1
        }
        for (index, fd) in markers.enumerated() {
            let flags = fcntl(fd, F_GETFD)
            let open = flags >= 0
            let good: Bool
            switch mode {
            case .settings:
                good = open && (flags & FD_CLOEXEC) != 0
            case .approve, .setup:
                good = !open
            }
            if good {
                verdict |= 1 << Int32(index + 1)
            }
        }
        if fcntl(0, F_GETFD) >= 0, fcntl(1, F_GETFD) >= 0, fcntl(2, F_GETFD) >= 0 {
            verdict |= 128
        }
        return verdict
    }

    func testApproveAndSetupCloseEveryDescriptorAboveThree() throws {
        XCTAssertEqual(try Self.descriptorProbe(.approve), 255, "approve did not close its descriptors above 3")
        XCTAssertEqual(try Self.descriptorProbe(.setup), 255, "setup did not close its descriptors above 3")
    }

    func testSettingsLeavesDescriptorsOpenButCloseOnExec() throws {
        XCTAssertEqual(try Self.descriptorProbe(.settings), 255, "settings disturbed descriptors it must not touch")
    }
}
