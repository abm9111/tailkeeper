// The launch order (review 3, I8): argv to a mode, the inherited channel,
// the Team ID, the epoch move, then the mode's session. A refusal before the
// session is one line on standard error and the fixed exit code; a failed
// epoch move stops approve and setup but still opens settings (review 1,
// M-8). Every step is a recording closure, so no test runs a real session.

import ApproverCore
import ApproverHost
import Foundation
import XCTest

@testable import ApproverApp

private struct RecordingEntitlements: EntitlementReading {
    let teamID: String?

    func value(forEntitlement name: String) -> String? {
        teamID
    }
}

@MainActor
final class LaunchOrderTests: XCTestCase {
    func testOrderIsPrepareThenTeamIDThenEpochMoveThenSession() async throws {
        var steps: [String] = []
        let code = await LaunchOrder.run(
            argv: ["approve"],
            entitlements: RecordingEntitlements(teamID: "ABCDE12345"),
            prepare: { mode in
                steps.append("prepare \(mode)")
                return nil
            },
            epochMove: { teamID in
                steps.append("move \(teamID)")
            },
            session: { mode, channel, teamID in
                steps.append("session \(mode) \(channel == nil) \(teamID)")
                return 0
            },
            note: { _ in }
        )
        XCTAssertEqual(code, 0)
        XCTAssertEqual(steps, [
            "prepare approve", "move ABCDE12345", "session approve true ABCDE12345",
        ], "the launch ran in an order other than prepare, Team ID, epoch move, session")
    }

    func testUnknownArgvIsUsageWithExit64() async throws {
        var notes: [String] = []
        var ran = false
        let code = await LaunchOrder.run(
            argv: ["bogus"],
            entitlements: RecordingEntitlements(teamID: "ABCDE12345"),
            prepare: { _ in nil },
            epochMove: { _ in },
            session: { _, _, _ in
                ran = true
                return 0
            },
            note: { notes.append($0) }
        )
        XCTAssertEqual(code, 64, "an unknown argv did not exit 64")
        XCTAssertFalse(ran, "a usage refusal still ran a session")
        XCTAssertEqual(notes, [LaunchOrder.usageLine])
    }

    func testAMissingChannelExits64() async throws {
        var notes: [String] = []
        var ran = false
        let code = await LaunchOrder.run(
            argv: ["setup"],
            entitlements: RecordingEntitlements(teamID: "ABCDE12345"),
            prepare: { _ in throw LaunchError.noChannel },
            epochMove: { _ in },
            session: { _, _, _ in
                ran = true
                return 0
            },
            note: { notes.append($0) }
        )
        XCTAssertEqual(code, 64, "a launch without a channel did not exit 64")
        XCTAssertFalse(ran, "a launch without a channel still ran a session")
        XCTAssertEqual(notes, [LaunchOrder.missingChannelLine])
    }

    func testAMissingTeamIDExits66AndRunsNoSession() async throws {
        var notes: [String] = []
        var ran = false
        let code = await LaunchOrder.run(
            argv: ["settings"],
            entitlements: RecordingEntitlements(teamID: nil),
            prepare: { _ in nil },
            epochMove: { _ in },
            session: { _, _, _ in
                ran = true
                return 0
            },
            note: { notes.append($0) }
        )
        XCTAssertEqual(code, 66, "an unsigned helper did not exit 66")
        XCTAssertFalse(ran, "an unsigned helper still ran a session")
        XCTAssertEqual(notes, [LaunchOrder.unsignedLine])
    }

    func testAFailedEpochMoveStopsApprove() async throws {
        var notes: [String] = []
        var ran = false
        struct MoveFailed: Error {}
        let code = await LaunchOrder.run(
            argv: ["approve"],
            entitlements: RecordingEntitlements(teamID: "ABCDE12345"),
            prepare: { _ in nil },
            epochMove: { _ in throw MoveFailed() },
            session: { _, _, _ in
                ran = true
                return 0
            },
            note: { notes.append($0) }
        )
        XCTAssertEqual(code, 1, "a failed epoch move did not stop approve")
        XCTAssertFalse(ran, "approve ran after a failed epoch move")
        XCTAssertEqual(notes, [LaunchOrder.moveFailedLine])
    }

    /// A failed move still opens settings: the kill switch and Remove work on
    /// the settings the current epoch already has (review 1, M-8).
    func testAFailedEpochMoveStillOpensSettings() async throws {
        var notes: [String] = []
        var ran = false
        struct MoveFailed: Error {}
        let code = await LaunchOrder.run(
            argv: ["settings"],
            entitlements: RecordingEntitlements(teamID: "ABCDE12345"),
            prepare: { _ in nil },
            epochMove: { _ in throw MoveFailed() },
            session: { _, _, _ in
                ran = true
                return 0
            },
            note: { notes.append($0) }
        )
        XCTAssertEqual(code, 0, "settings did not open after a failed epoch move")
        XCTAssertTrue(ran, "the settings session never ran after a failed move")
        XCTAssertEqual(notes, [LaunchOrder.moveFailedLine], "the move failure was not announced")
    }
}
