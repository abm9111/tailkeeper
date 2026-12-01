// The lock paths (ruling B12 and review 2, I2): state.lock guards every
// state update and session.lock serialises approve and setup launches, and
// both live in the sandbox container's Application Support. The directory is
// injected, so no test touches the real container.

import Foundation
import XCTest

@testable import ApproverApp

final class LockPathsTests: XCTestCase {
    func testBothLocksLiveUnderTheInjectedApplicationSupport() throws {
        let support = FileManager.default.temporaryDirectory
            .appendingPathComponent("lock-paths-\(UUID().uuidString)")
        let paths = LockPaths(support: support)
        XCTAssertEqual(paths.state, support.appendingPathComponent("state.lock").path)
        XCTAssertEqual(paths.session, support.appendingPathComponent("session.lock").path)
    }

    func testTheLivePathsComeFromApplicationSupport() throws {
        guard let support = FileManager.default.urls(
            for: .applicationSupportDirectory, in: .userDomainMask
        ).first else {
            throw XCTSkip("no Application Support directory is available")
        }
        let paths = try LockPaths()
        XCTAssertTrue(paths.state.hasPrefix(support.path), "state.lock is not under Application Support")
        XCTAssertTrue(paths.state.hasSuffix("state.lock"), "the state lock is not named state.lock")
        XCTAssertTrue(paths.session.hasPrefix(support.path), "session.lock is not under Application Support")
        XCTAssertTrue(paths.session.hasSuffix("session.lock"), "the session lock is not named session.lock")
    }
}
