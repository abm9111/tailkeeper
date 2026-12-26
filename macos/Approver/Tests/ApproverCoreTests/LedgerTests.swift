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

private func publicKeyBytes(_ seed: UInt8) -> [UInt8] {
    [UInt8(0x04)] + (0..<64).map { UInt8(truncatingIfNeeded: Int(seed) + $0) }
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
        state.passwordAsPresence = true
        try state.limits.begin(now: ledgerBase)
        let before = state
        state.tombstone()
        XCTAssertFalse(state.configured)
        XCTAssertEqual(state.ledger, before.ledger)
        XCTAssertEqual(state.limits, before.limits)
        XCTAssertEqual(state.highestEpoch, securityEpoch)
        XCTAssertTrue(state.killSwitch)
        XCTAssertFalse(
            state.passwordAsPresence,
            "Remove resets the opt-in, so a new setup does not inherit a weakened helper"
        )
    }

    // Review 1, M-8: the flag fails closed. A string, a number or an array in
    // its place throws; a JSON null is the absent key of an old blob and loads
    // as false.
    func testFlagDecodingRefusesWrongTypes() throws {
        let entryTemplate = #"{"at":0,"keyClass":"biometric","outcome":"applied","passwordAsPresence":X,"planID":"0123456789ab","sealedSHA256Hex":"ab"}"#
        for wrong in [#""true""#, "1", #""0""#, "[]", "{}"] {
            let json = entryTemplate.replacingOccurrences(of: "X", with: wrong)
            XCTAssertThrowsError(
                try JSONDecoder().decode(LedgerEntry.self, from: Data(json.utf8)),
                "the entry flag accepted \(wrong)"
            )
        }
        let nullEntry = entryTemplate.replacingOccurrences(of: "X", with: "null")
        XCTAssertFalse(
            try JSONDecoder().decode(LedgerEntry.self, from: Data(nullEntry.utf8)).passwordAsPresence
        )

        let stateTemplate = #"{"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"limits":{"popups":[]},"passwordAsPresence":X}"#
        for wrong in [#""true""#, "1", #""0""#, "[]", "{}"] {
            let json = stateTemplate.replacingOccurrences(of: "X", with: wrong)
            XCTAssertThrowsError(
                try JSONDecoder().decode(HelperState.self, from: Data(json.utf8)),
                "the state flag accepted \(wrong)"
            )
        }
        let nullState = stateTemplate.replacingOccurrences(of: "X", with: "null")
        XCTAssertFalse(
            try JSONDecoder().decode(HelperState.self, from: Data(nullState.utf8)).passwordAsPresence
        )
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

    // S4: a Keychain blob written by slice 1 has no passwordAsPresence key and
    // must keep loading, with the flag false, for both the state and an entry.
    func testOldBlobDecodesWithoutFlag() throws {
        let entryJSON = #"""
        {"at":0,"keyClass":"biometric","outcome":"applied","planID":"0123456789ab","sealedSHA256Hex":"abababababababababababababababababababababababababababababababab"}
        """#
        let entry = try JSONDecoder().decode(LedgerEntry.self, from: Data(entryJSON.utf8))
        XCTAssertEqual(entry.planID, "0123456789ab")
        XCTAssertEqual(entry.keyClass, .biometric)
        XCTAssertFalse(entry.passwordAsPresence)

        let stateJSON = #"""
        {"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"limits":{"popups":[]}}
        """#
        let state = try JSONDecoder().decode(HelperState.self, from: Data(stateJSON.utf8))
        XCTAssertTrue(state.configured)
        XCTAssertFalse(state.passwordAsPresence)
    }

    // S4: the flag is written even when false, and survives a round trip.
    func testFlagRoundTrips() throws {
        let entry = LedgerEntry(
            planID: "0123456789ab",
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: ledgerBase,
            keyClass: .passcode,
            outcome: "applied",
            passwordAsPresence: true
        )
        let entryData = try JSONEncoder().encode(entry)
        XCTAssertEqual(try JSONDecoder().decode(LedgerEntry.self, from: entryData), entry)
        let entryText = String(decoding: entryData, as: UTF8.self)
        XCTAssertTrue(entryText.contains("\"passwordAsPresence\":true"))

        let unflagged = LedgerEntry(
            planID: "0123456789ab",
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: ledgerBase,
            keyClass: .biometric,
            outcome: "applied"
        )
        let unflaggedData = try JSONEncoder().encode(unflagged)
        XCTAssertTrue(
            String(decoding: unflaggedData, as: UTF8.self).contains("\"passwordAsPresence\":false"),
            "the flag is always written, so an old reader sees an explicit value"
        )

        var state = HelperState()
        state.passwordAsPresence = true
        let stateData = try JSONEncoder().encode(state)
        XCTAssertEqual(try JSONDecoder().decode(HelperState.self, from: stateData), state)
        XCTAssertTrue(String(decoding: stateData, as: UTF8.self).contains("\"passwordAsPresence\":true"))
    }

    // Decision D1: a Keychain blob written before the helper kept its public
    // keys has no publicKeys member and must keep loading, with no keys; the
    // member is written from then on, even when empty.
    func testOldBlobWithoutPublicKeysDecodesEmpty() throws {
        let stateJSON = #"""
        {"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"limits":{"popups":[]},"passwordAsPresence":false}
        """#
        let state = try JSONDecoder().decode(HelperState.self, from: Data(stateJSON.utf8))
        XCTAssertTrue(state.configured)
        XCTAssertEqual(state.publicKeys, [], "an old blob decoded with keys it never held")
        let written = String(decoding: try JSONEncoder().encode(state), as: UTF8.self)
        XCTAssertTrue(
            written.contains("\"publicKeys\":[]"),
            "the member is always written, so a reader never guesses what its absence means"
        )
    }

    // Decision D1: the keys survive a round trip as {"class":..., "x963":
    // base64}, in the order they were stored.
    func testPublicKeysRoundTrip() throws {
        let passcodeBytes = publicKeyBytes(1)
        let biometricBytes = publicKeyBytes(2)
        var state = HelperState()
        state.publicKeys = [
            StoredPublicKey(keyClass: .passcode, x963: passcodeBytes),
            StoredPublicKey(keyClass: .biometric, x963: biometricBytes),
        ]
        let data = try JSONEncoder().encode(state)
        let decoded = try JSONDecoder().decode(HelperState.self, from: data)
        XCTAssertEqual(decoded, state)
        XCTAssertEqual(decoded.publicKeys.map(\.keyClass), [.passcode, .biometric])
        XCTAssertEqual(decoded.publicKeys.map(\.x963), [passcodeBytes, biometricBytes])
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.contains("\"class\":\"passcode\""))
        XCTAssertTrue(text.contains("\"class\":\"biometric\""))
        XCTAssertTrue(
            text.contains("\"x963\":\"" + Data(passcodeBytes).base64EncodedString() + "\""),
            "the key bytes are not stored as base64"
        )

        let literal = #"{"class":"biometric","x963":"BAQ="}"#
        let stored = try JSONDecoder().decode(StoredPublicKey.self, from: Data(literal.utf8))
        XCTAssertEqual(stored, StoredPublicKey(keyClass: .biometric, x963: [4, 4]))
    }

    // Decision D1: the stored keys fail closed. A class this build does not
    // know, bytes that are not base64 and a missing or mistyped member refuse,
    // so a blob this build cannot read is never read as "some other key".
    func testStoredPublicKeyRefusesWrongShapes() throws {
        let wrong = [
            #"{"class":"other","x963":"BAQ="}"#,
            #"{"class":"passcode","x963":"!!not base64!!"}"#,
            #"{"class":"passcode","x963":12}"#,
            #"{"class":"passcode"}"#,
            #"{"x963":"BAQ="}"#,
        ]
        for json in wrong {
            XCTAssertThrowsError(
                try JSONDecoder().decode(StoredPublicKey.self, from: Data(json.utf8)),
                "the stored key accepted \(json)"
            )
        }
    }

    // Decision D1: Remove forgets the keys with the rest of the configuration.
    func testTombstoneClearsThePublicKeys() {
        var state = HelperState()
        state.publicKeys = [StoredPublicKey(keyClass: .biometric, x963: publicKeyBytes(3))]
        state.tombstone()
        XCTAssertEqual(state.publicKeys, [], "a tombstone kept the public keys of the removed helper")
    }
}
