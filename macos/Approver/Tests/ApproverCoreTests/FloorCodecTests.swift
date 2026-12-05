import Foundation
import XCTest

@testable import ApproverCore

/// The helper-side tier floor in the saved state (round 7): the key is always
/// written, an absent key is the floor of an old blob (none), an unknown value
/// fails closed, and Remove resets it.
final class FloorCodecTests: XCTestCase {
    private static let stateTemplate = #"{"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"limits":{"popups":[]},"tierFloor":X}"#

    func testFloorRoundTripsAndIsAlwaysWritten() throws {
        for floor in [nil, TierFloor.reversible, .escalation, .irreversible] {
            var state = HelperState()
            state.tierFloor = floor
            let data = try JSONEncoder().encode(state)
            XCTAssertEqual(
                try JSONDecoder().decode(HelperState.self, from: data).tierFloor,
                floor,
                "the floor \(String(describing: floor)) did not round trip"
            )
            XCTAssertEqual(try JSONDecoder().decode(HelperState.self, from: data), state)
            let text = String(decoding: data, as: UTF8.self)
            let written = floor.map { "\"\($0.rawValue)\"" } ?? "null"
            XCTAssertTrue(
                text.contains("\"tierFloor\":\(written)"),
                "the floor key is always written, so a reader never guesses: \(text)"
            )
        }
    }

    func testAbsentKeyDecodesToNoFloor() throws {
        let oldBlob = #"{"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"limits":{"popups":[]}}"#
        let state = try JSONDecoder().decode(HelperState.self, from: Data(oldBlob.utf8))
        XCTAssertNil(state.tierFloor, "an old blob loads with no floor")
        XCTAssertTrue(state.configured)

        let withNull = Self.stateTemplate.replacingOccurrences(of: "X", with: "null")
        XCTAssertNil(try JSONDecoder().decode(HelperState.self, from: Data(withNull.utf8)).tierFloor)
    }

    func testEveryKnownFloorDecodes() throws {
        for floor in [TierFloor.reversible, .escalation, .irreversible] {
            let json = Self.stateTemplate.replacingOccurrences(of: "X", with: "\"\(floor.rawValue)\"")
            XCTAssertEqual(try JSONDecoder().decode(HelperState.self, from: Data(json.utf8)).tierFloor, floor)
        }
    }

    func testUnknownFloorFailsToDecode() {
        for wrong in [#""strict""#, #""""#, #""Escalation""#, #""none""#, "1", "true", "[]", "{}"] {
            let json = Self.stateTemplate.replacingOccurrences(of: "X", with: wrong)
            XCTAssertThrowsError(
                try JSONDecoder().decode(HelperState.self, from: Data(json.utf8)),
                "the state accepted the floor \(wrong): an unknown floor must fail closed"
            )
        }
    }

    func testTombstoneResetsTheFloorAndKeepsTheRest() throws {
        var state = HelperState()
        try state.record(LedgerEntry(
            planID: "0123456789ab",
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: Date(timeIntervalSince1970: 2_000),
            keyClass: .biometric,
            outcome: "applied"
        ))
        state.killSwitch = true
        state.tierFloor = .escalation
        let before = state
        state.tombstone()
        XCTAssertNil(state.tierFloor, "Remove resets the floor, so a new setup starts with none")
        XCTAssertFalse(state.configured)
        XCTAssertEqual(state.ledger, before.ledger)
        XCTAssertTrue(state.killSwitch)
    }

    func testStricterFloorOrdersEveryPair() {
        let floors: [TierFloor?] = [nil, .irreversible, .escalation, .reversible]
        for (firstIndex, first) in floors.enumerated() {
            for (secondIndex, second) in floors.enumerated() {
                let expected = floors[max(firstIndex, secondIndex)]
                XCTAssertEqual(
                    TierFloor.stricter(first, second),
                    expected,
                    "stricter(\(String(describing: first)), \(String(describing: second)))"
                )
            }
        }
    }
}
