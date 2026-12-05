// Round 7 control for the PERF cluster, host half. It fails when the safeguard
// it names is removed (see the planted-removal record in the round 7 report).
// P3: an approval the person walks away from is cancelled after fifteen
// minutes. HostLoopTests.testTheApproveBoundCancelsAnOpenPopup shows the bound
// fires, through the approveBound parameter, with a 0.1 second bound; it does
// not see which bound a launch gets. The executable builds
// HostLoop(channel:epoch:) with no bound, so the fifteen minutes are the
// default, and this control pins the default the launch gets.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverHost

final class HostBoundControlsTests: XCTestCase {
    private enum PairError: Error {
        case socketpair
    }

    /// storedBound reads the approve bound a HostLoop holds, by the name of the
    /// stored property. A property that is renamed or removed reads as nil and
    /// fails the test rather than passing it.
    private func storedBound(_ loop: HostLoop) -> TimeInterval? {
        Mirror(reflecting: loop).children
            .first { $0.label == "approveBound" }
            .flatMap { $0.value as? TimeInterval }
    }

    // P3: the bound a launch gets is fifteen minutes. The static is the value
    // the init defaults to, and a HostLoop built the way the executable builds
    // it holds exactly that value; the same read returns the bound a caller
    // passes, so a zero here cannot be a property the read missed.
    func testP3DefaultApproveBoundIsFifteenMinutes() throws {
        XCTAssertEqual(HostLoop.approveBound, 15 * 60, "the approve bound constant is not fifteen minutes")

        var descriptors: [Int32] = [0, 0]
        guard socketpair(AF_UNIX, SOCK_STREAM, 0, &descriptors) == 0 else {
            throw PairError.socketpair
        }
        let channel = FrameChannel(fd: descriptors[0])
        defer {
            channel.close()
            _ = Darwin.close(descriptors[1])
        }

        let launched = HostLoop(channel: channel, epoch: 1)
        XCTAssertEqual(storedBound(launched), 15 * 60, "a launch does not get the fifteen-minute approve bound")

        let short = HostLoop(channel: channel, epoch: 1, approveBound: 0.25)
        XCTAssertEqual(storedBound(short), 0.25, "the read of the stored bound does not see a bound that was passed")
    }
}
