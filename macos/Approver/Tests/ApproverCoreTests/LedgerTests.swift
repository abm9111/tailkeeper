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
    func testUsedPlanRefused() throws {
        var state = HelperState()
        try state.record(ledgerEntry(outcome: "applied"))
        XCTAssertTrue(state.used(planID: "0123456789ab"))
        XCTAssertThrowsError(try state.record(ledgerEntry(outcome: "failed"))) { error in
            XCTAssertEqual(error as? Refusal, .alreadyUsed)
        }
        XCTAssertEqual(state.ledger.count, 1)
        XCTAssertEqual(state.ledger[0].outcome, "applied")
        try state.record(ledgerEntry(outcome: "denied"))
        XCTAssertEqual(state.ledger.count, 2)
        XCTAssertTrue(state.used(planID: "0123456789ab"))

        var fresh = HelperState()
        try fresh.record(ledgerEntry(outcome: "denied"))
        XCTAssertFalse(fresh.used(planID: "0123456789ab"))
        try fresh.record(ledgerEntry(outcome: "applied"))
        XCTAssertTrue(fresh.used(planID: "0123456789ab"))
        XCTAssertEqual(fresh.ledger.count, 2)
    }

    func testRecordRefusesSecondUse() throws {
        var state = HelperState()
        try state.record(ledgerEntry(outcome: "applied"))
        XCTAssertThrowsError(try state.record(ledgerEntry(outcome: "outcome_unknown"))) { error in
            XCTAssertEqual(error as? Refusal, .alreadyUsed)
        }
        XCTAssertEqual(state.ledger.map(\.outcome), ["applied"])
    }

    func testUsedIsPerPlanAndIgnoresDenied() throws {
        var state = HelperState()
        try state.record(ledgerEntry(planID: "0123456789ab", outcome: "denied"))
        XCTAssertFalse(state.used(planID: "0123456789ab"))
        XCTAssertFalse(state.used(planID: "abcdefabcdef"))
        try state.record(ledgerEntry(planID: "abcdefabcdef", outcome: "in_flight"))
        XCTAssertTrue(state.used(planID: "abcdefabcdef"))
        XCTAssertFalse(state.used(planID: "0123456789ab"))
        XCTAssertThrowsError(try state.record(ledgerEntry(planID: "abcdefabcdef", outcome: "applied"))) { error in
            XCTAssertEqual(error as? Refusal, .alreadyUsed)
        }
    }

    func testTombstoneKeepsLedgerEpochKillSwitchLimits() throws {
        var state = HelperState()
        try state.record(ledgerEntry())
        try state.admit(peerEpoch: 3, minimum: 1)
        state.killSwitch = true
        try state.limits.begin(now: ledgerBase)
        let before = state
        state.tombstone()
        XCTAssertFalse(state.configured)
        XCTAssertEqual(state.ledger, before.ledger)
        XCTAssertEqual(state.limits, before.limits)
        XCTAssertEqual(state.highestEpoch, securityEpoch)
        XCTAssertTrue(state.killSwitch)
    }

    func testNotConfiguredRefused() throws {
        var state = HelperState()
        state.tombstone()
        XCTAssertThrowsError(try state.admit(peerEpoch: 1, minimum: 1)) { error in
            XCTAssertEqual(error as? Refusal, .notConfigured)
        }

        var killed = HelperState()
        killed.tombstone()
        killed.killSwitch = true
        XCTAssertThrowsError(try killed.admit(peerEpoch: 1, minimum: 1)) { error in
            XCTAssertEqual(error as? Refusal, .killSwitchOn, "the kill switch is checked before configuration")
        }
    }

    func testPeerCannotRatchetBeyondOwnEpoch() throws {
        XCTAssertEqual(securityEpoch, 1)
        var state = HelperState()
        try state.admit(peerEpoch: 5, minimum: 1)
        XCTAssertEqual(state.highestEpoch, securityEpoch, "a peer cannot raise the helper's own epoch")
        try state.admit(peerEpoch: 1, minimum: 1)
        XCTAssertThrowsError(try state.admit(peerEpoch: 0, minimum: 1)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }

        var minimum = HelperState()
        try minimum.admit(peerEpoch: 2, minimum: 2)
        XCTAssertEqual(minimum.highestEpoch, securityEpoch)
        XCTAssertThrowsError(try minimum.admit(peerEpoch: 1, minimum: 2)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }
    }

    func testEpochNeverGoesBack() throws {
        XCTAssertEqual(securityEpoch, 1)
        var state = HelperState()
        try state.admit(peerEpoch: 1, minimum: 1)
        XCTAssertEqual(state.highestEpoch, 1)
        XCTAssertThrowsError(try state.admit(peerEpoch: 0, minimum: 1)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }
        XCTAssertEqual(state.highestEpoch, 1)
        var newer = HelperState()
        try newer.admit(peerEpoch: 5, minimum: 1)
        XCTAssertEqual(newer.highestEpoch, securityEpoch, "a newer peer cannot raise the helper past its own epoch")
        try newer.admit(peerEpoch: 1, minimum: 1)
        XCTAssertThrowsError(try newer.admit(peerEpoch: 1, minimum: 2)) { error in
            XCTAssertEqual(error as? Refusal, .epochTooOld)
        }
    }

    func testNotRunIsNotUsed() throws {
        var state = HelperState()
        try state.record(ledgerEntry(outcome: "not_run"))
        XCTAssertFalse(state.used(planID: "0123456789ab"), "a plan that did not run can be approved again")
        try state.record(ledgerEntry(outcome: "applied"))
        XCTAssertTrue(state.used(planID: "0123456789ab"))
        XCTAssertEqual(state.ledger.map(\.outcome), ["not_run", "applied"])
    }
}
