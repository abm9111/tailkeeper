// The Team ID the helper was signed with (ruling B12, review 3, I8): it is
// read only from the process's own entitlements through an injected reader,
// so no test touches a real signature. A build that carries no Team ID is
// not signed for use, and the launch ends with exit 66.

import Foundation
import XCTest

@testable import ApproverApp

private struct FakeEntitlements: EntitlementReading {
    let values: [String: String]

    func value(forEntitlement name: String) -> String? {
        values[name]
    }
}

final class TeamIDTests: XCTestCase {
    func testTeamIDComesOnlyFromTheSignedEntitlement() throws {
        let teamID = try TeamID.read(with: FakeEntitlements(values: [
            TeamID.entitlementName: "ABCDE12345",
        ]))
        XCTAssertEqual(teamID, "ABCDE12345", "the Team ID came from somewhere other than the entitlement")
    }

    func testAnEmptyOrMissingEntitlementIsNoTeamID() {
        XCTAssertThrowsError(try TeamID.read(with: FakeEntitlements(values: [
            TeamID.entitlementName: "",
        ])), "an empty entitlement was accepted")
        XCTAssertThrowsError(try TeamID.read(with: FakeEntitlements(values: [:])), "a missing entitlement was accepted")
    }

    func testTheEntitlementNameIsPinned() {
        XCTAssertEqual(TeamID.entitlementName, "com.apple.developer.team-identifier")
    }
}
