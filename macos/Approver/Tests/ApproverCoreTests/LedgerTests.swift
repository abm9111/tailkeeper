import Foundation
import XCTest

@testable import ApproverCore

private let ledgerBase = Date(timeIntervalSince1970: 2_000)

private func ledgerEntry(
    planID: String = "0123456789ab",
    outcome: String = "applied",
    at: Date = ledgerBase
) -> LedgerEntry {
    LedgerEntry(
        planID: planID,
        sealedSHA256Hex: String(repeating: "ab", count: 32),
        at: at,
        keyClass: .biometric,
        outcome: outcome
    )
}

final class LedgerTests: XCTestCase {
    func testUsedPlanRefused() {
        var state = HelperState()
        state.record(ledgerEntry(outcome: "applied"))
        XCTAssertTrue(state.used(planID: "0123456789ab"))
        state.record(ledgerEntry(outcome: "failed"))
        XCTAssertEqual(state.ledger.count, 1)
        XCTAssertEqual(state.ledger[0].outcome, "applied")
        state.record(ledgerEntry(outcome: "denied"))
        XCTAssertEqual(state.ledger.count, 2)
        XCTAssertTrue(state.used(planID: "0123456789ab"))

        var fresh = HelperState()
        fresh.record(ledgerEntry(outcome: "denied"))
        XCTAssertFalse(fresh.used(planID: "0123456789ab"))
        fresh.record(ledgerEntry(outcome: "applied"))
        XCTAssertTrue(fresh.used(planID: "0123456789ab"))
        XCTAssertEqual(fresh.ledger.count, 2)
    }

    func testTombstoneKeepsLedgerEpochKillSwitchLimits() throws {
        var state = HelperState()
        state.record(ledgerEntry())
        try state.accept(peerEpoch: 3, minimum: 1)
        state.killSwitch = true
        try state.limits.begin(now: ledgerBase)
        let before = state
        state.tombstone()
        XCTAssertFalse(state.configured)
        XCTAssertEqual(state.ledger, before.ledger)
        XCTAssertEqual(state.limits, before.limits)
        XCTAssertEqual(state.highestEpoch, 3)
        XCTAssertTrue(state.killSwitch)
    }

    func testEpochNeverGoesBack() throws {
        XCTAssertEqual(securityEpoch, 1)
        var state = HelperState()
        try state.accept(peerEpoch: 2, minimum: 1)
        XCTAssertEqual(state.highestEpoch, 2)
        XCTAssertThrowsError(try state.accept(peerEpoch: 1, minimum: 1)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }
        XCTAssertEqual(state.highestEpoch, 2)
        try state.accept(peerEpoch: 3, minimum: 1)
        XCTAssertEqual(state.highestEpoch, 3)
        XCTAssertThrowsError(try state.accept(peerEpoch: 4, minimum: 5)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }
        XCTAssertEqual(state.highestEpoch, 3)
    }
}
