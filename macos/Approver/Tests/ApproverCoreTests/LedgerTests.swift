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

    func testPruneLedgerAgeBoundary30Days() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var state = HelperState()
        let exactCutoff = now.addingTimeInterval(-HelperState.ledgerMaxAge)
        let justInside = exactCutoff.addingTimeInterval(1)
        state.ledger = [
            ledgerEntry(planID: "000000000001", outcome: "applied", at: exactCutoff),
            ledgerEntry(planID: "000000000002", outcome: "in_flight", at: exactCutoff),
            ledgerEntry(planID: "000000000003", outcome: "in_flight", at: justInside),
            ledgerEntry(planID: "000000000004", outcome: "applied", at: justInside),
        ]

        state.pruneLedger(now: now)

        XCTAssertEqual(state.ledger.map(\.planID), ["000000000003", "000000000004"])
    }

    func testPruneLedgerReplayFloor48HoursAndClockRollback() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let eligibleAt = now.addingTimeInterval(-HelperState.ledgerReplayFloor)
        let protectedAt = eligibleAt.addingTimeInterval(1)
        let futureAt = now.addingTimeInterval(3600)
        var state = HelperState()
        state.ledger.append(ledgerEntry(planID: "000000000000", outcome: "applied", at: eligibleAt))
        for index in 1...HelperState.ledgerMaxEntries {
            let id = String(format: "%012x", index)
            let timestamp = index == HelperState.ledgerMaxEntries ? futureAt : protectedAt.addingTimeInterval(Double(index))
            state.ledger.append(ledgerEntry(planID: id, outcome: "applied", at: timestamp))
        }

        state.pruneLedger(now: now)

        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000000" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000001" })
        XCTAssertTrue(state.ledger.contains { $0.planID == String(format: "%012x", HelperState.ledgerMaxEntries) })

        // 256 recent non-in_flight entries (plus a future-dated entry) cannot be evicted.
        var recentOnly = HelperState()
        for index in 0..<HelperState.ledgerMaxEntries {
            let timestamp = index == HelperState.ledgerMaxEntries - 1
                ? futureAt
                : now.addingTimeInterval(-3600 + Double(index))
            recentOnly.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: "applied",
                at: timestamp
            ))
        }
        XCTAssertThrowsError(try recentOnly.reserveLedgerSlot(now: now)) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(recentOnly.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertTrue(recentOnly.ledger.contains { $0.at == futureAt })
    }

    func testPruneLedgerTwoTierCapAndOrderPreservation() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldBase = now.addingTimeInterval(-10 * 24 * 3600)
        var state = HelperState()
        // 1 in_flight (immune to cap while < 30 d), 255 applied, 3 noise (denied/not_run).
        state.ledger.append(ledgerEntry(planID: "000000000001", outcome: "in_flight", at: oldBase))
        state.ledger.append(ledgerEntry(planID: "000000000002", outcome: "applied", at: oldBase.addingTimeInterval(1)))
        state.ledger.append(ledgerEntry(planID: "000000000003", outcome: "denied", at: oldBase.addingTimeInterval(100)))
        state.ledger.append(ledgerEntry(planID: "000000000004", outcome: "not_run", at: oldBase.addingTimeInterval(200)))
        state.ledger.append(ledgerEntry(planID: "000000000005", outcome: "denied", at: oldBase.addingTimeInterval(300)))
        for index in 6...259 {
            state.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: index == 6 ? "outcome_unknown" : (index == 7 ? "failed" : (index == 8 ? "precondition_failed" : "applied")),
                at: oldBase.addingTimeInterval(Double(index))
            ))
        }

        state.pruneLedger(now: now)

        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000001" && $0.outcome == "in_flight" })
        // All three Tier 0 entries evicted before the older Tier 1 entry at planID ...0002.
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000003" })
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000004" })
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000005" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000002" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000006" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000007" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000008" })
        let ids = state.ledger.map(\.planID)
        XCTAssertEqual(ids, ids.sorted(), "surviving entries did not preserve original relative order")
    }

    func testPruneLedgerDenialSpamPreservesRecentSpentEntryAndTombstone() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldBase = now.addingTimeInterval(-5 * 24 * 3600)
        var state = HelperState()
        for index in 0..<260 {
            state.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: "denied",
                at: oldBase.addingTimeInterval(Double(index))
            ))
        }
        state.ledger.append(ledgerEntry(
            planID: "abcdef123456",
            outcome: "applied",
            at: now.addingTimeInterval(-3600)
        ))

        state.tombstone()
        state.pruneLedger(now: now)

        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertTrue(state.used(planID: "abcdef123456"))
    }

    func testLegacySpentIDsMigrateWithoutLockoutAndFailClosedOnWrongType() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let legacyAt = now.addingTimeInterval(-40 * 24 * 3600)
        let populatedLedger: [[String: Any]] = [
            [
                "planID": "000000000001",
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": legacyAt.timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "applied",
                "passwordAsPresence": false,
            ],
            [
                "planID": "000000000002",
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": legacyAt.timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "denied",
                "passwordAsPresence": false,
            ],
            [
                "planID": "000000000003",
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": legacyAt.timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "not_run",
                "passwordAsPresence": false,
            ],
        ]
        let missingKeyBlob: [String: Any] = [
            "ledger": populatedLedger,
            "limits": ["popups": []],
            "highestEpoch": 1,
            "killSwitch": false,
            "configured": true,
            "passwordAsPresence": false,
        ]
        var explicitEmptyBlob = missingKeyBlob
        explicitEmptyBlob["legacySpentIDs"] = []

        var migrated = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: missingKeyBlob))
        XCTAssertEqual(migrated.legacySpentIDs, ["000000000001"])
        let explicitEmpty = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: explicitEmptyBlob))
        XCTAssertEqual(explicitEmpty.legacySpentIDs, [], "explicit [] must not trigger legacy inference")

        var dupIDsBlob = missingKeyBlob
        dupIDsBlob["legacySpentIDs"] = ["000000000009", "000000000001", "000000000009"]
        let deduped = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: dupIDsBlob))
        XCTAssertEqual(deduped.legacySpentIDs, ["000000000001", "000000000009"])

        migrated.tombstone()
        migrated.pruneLedger(now: now)
        XCTAssertTrue(migrated.ledger.isEmpty)
        XCTAssertTrue(migrated.used(planID: "000000000001"), "legacy spending ID must survive pruning and tombstone")
        XCTAssertFalse(migrated.used(planID: "000000000002"))
        XCTAssertFalse(migrated.used(planID: "000000000003"))
        XCTAssertNil(migrated.prunedSpendingThrough, "legacy spending entry must not advance watermark")

        let freshText = String(decoding: try JSONEncoder().encode(HelperState()), as: UTF8.self)
        XCTAssertTrue(freshText.contains("\"legacySpentIDs\":[]"))
        XCTAssertTrue(freshText.contains("\"prunedSpendingThrough\":null"))

        let legacyTemplate = #"{"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"legacySpentIDs":X,"limits":{"popups":[]},"passwordAsPresence":false}"#
        for wrong in ["null", #""id""#, "true", "{}", "[123]"] {
            let json = legacyTemplate.replacingOccurrences(of: "X", with: wrong)
            XCTAssertThrowsError(try JSONDecoder().decode(HelperState.self, from: Data(json.utf8)), "legacySpentIDs accepted \(wrong)")
        }
        let markTemplate = #"{"configured":true,"highestEpoch":0,"killSwitch":false,"ledger":[],"legacySpentIDs":[],"limits":{"popups":[]},"passwordAsPresence":false,"prunedSpendingThrough":X}"#
        for wrong in [#""2026""#, "true", "[]", "{}"] {
            let json = markTemplate.replacingOccurrences(of: "X", with: wrong)
            XCTAssertThrowsError(try JSONDecoder().decode(HelperState.self, from: Data(json.utf8)), "prunedSpendingThrough accepted \(wrong)")
        }

        // Pre-upgrade blobs with 255, 256, and 260 historical spending entries never lock out approvals.
        for count in [255, 256, 260] {
            let entries: [[String: Any]] = (0..<count).map { index in
                [
                    "planID": String(format: "%012x", index),
                    "sealedSHA256Hex": String(repeating: "ab", count: 32),
                    "at": legacyAt.addingTimeInterval(Double(index)).timeIntervalSinceReferenceDate,
                    "keyClass": "passcode",
                    "outcome": "applied",
                    "passwordAsPresence": false,
                ]
            }
            var blob = missingKeyBlob
            blob["ledger"] = entries
            var state = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: blob))
            XCTAssertEqual(state.legacySpentIDs.count, count)
            XCTAssertNoThrow(try state.checkLedgerCapacity(now: now))
            try state.recordBounded(ledgerEntry(planID: "ffff00000999", outcome: "applied", at: now), now: now)
            state.tombstone()
            state.pruneLedger(now: now)
            XCTAssertLessThanOrEqual(state.ledger.count, HelperState.ledgerMaxEntries)
            for index in 0..<count {
                XCTAssertTrue(state.used(planID: String(format: "%012x", index)))
            }
            XCTAssertTrue(state.used(planID: "ffff00000999"))
        }
    }

    func testDirectRecordEnforcesHardCap() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var state = HelperState()
        for index in 0..<HelperState.ledgerMaxEntries {
            try state.record(ledgerEntry(planID: String(format: "%012x", index), outcome: "applied", at: now))
        }
        XCTAssertThrowsError(try state.record(ledgerEntry(planID: "ffff00000001", outcome: "denied", at: now))) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
    }

    func testRecordBoundedAndSettleLedgerRespectCapAndPruneFlag() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let ancient = now.addingTimeInterval(-40 * 24 * 3600)
        var full = HelperState()
        for index in 0..<HelperState.ledgerMaxEntries {
            full.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: index == 0 ? "in_flight" : "applied",
                at: ancient.addingTimeInterval(Double(index))
            ))
        }

        XCTAssertThrowsError(try full.recordBounded(
            ledgerEntry(planID: "ffff00000001", outcome: "denied", at: now),
            now: now,
            prune: false
        )) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(full.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertEqual(full.ledger.first?.at, ancient)

        // settleLedger replaces matching in_flight in place without pruning others when prune is false,
        // and never moves its timestamp backward relative to in_flight.at.
        try full.settleLedger(
            ledgerEntry(planID: "000000000000", outcome: "applied", at: ancient.addingTimeInterval(-60)),
            now: now,
            prune: false
        )
        XCTAssertEqual(full.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertEqual(full.ledger.first?.outcome, "applied")
        XCTAssertEqual(full.ledger.first?.at, ancient)
        XCTAssertEqual(full.ledger[1].at, ancient.addingTimeInterval(1))

        // settleLedger without a matching in_flight entry enforces cap via recordBounded.
        XCTAssertThrowsError(try full.settleLedger(
            ledgerEntry(planID: "ffff00000002", outcome: "applied", at: now),
            now: now,
            prune: false
        )) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(full.ledger.count, HelperState.ledgerMaxEntries)

        // At 255 entries, recordBounded(..., prune: false) appends without pruning ancient entries.
        var almostFull = full
        almostFull.ledger.removeLast()
        try almostFull.recordBounded(
            ledgerEntry(planID: "ffff00000003", outcome: "denied", at: now),
            now: now,
            prune: false
        )
        XCTAssertEqual(almostFull.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertEqual(almostFull.ledger[1].at, ancient.addingTimeInterval(1))

        // Pruning drops ancient post-upgrade spending entries and advances prunedSpendingThrough.
        almostFull.pruneLedger(now: now)
        XCTAssertEqual(almostFull.prunedSpendingThrough, ancient.addingTimeInterval(Double(HelperState.ledgerMaxEntries - 2)))

        // Duplicate spending entry throws .alreadyUsed before pruning mutates state.
        var dup = HelperState()
        dup.ledger.append(ledgerEntry(planID: "000000000001", outcome: "applied", at: ancient))
        dup.ledger.append(ledgerEntry(planID: "000000000002", outcome: "applied", at: now))
        XCTAssertThrowsError(try dup.recordBounded(
            ledgerEntry(planID: "000000000002", outcome: "applied", at: now),
            now: now,
            prune: true
        )) { error in
            XCTAssertEqual(error as? Refusal, .alreadyUsed)
        }
        XCTAssertEqual(dup.ledger.count, 2)
        XCTAssertNil(dup.prunedSpendingThrough)
    }

    func testCountEvictionAdvancesPrunedSpendingThroughAndBlocksBoundaryPlan() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let base = now.addingTimeInterval(-10 * 24 * 3600)
        var state = HelperState()
        for index in 0..<260 {
            state.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: "applied",
                at: base.addingTimeInterval(Double(index))
            ))
        }

        state.pruneLedger(now: now)

        let expectedMark = base.addingTimeInterval(3)
        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertEqual(state.prunedSpendingThrough, expectedMark)
        let roundTripped = try JSONDecoder().decode(HelperState.self, from: JSONEncoder().encode(state))
        XCTAssertEqual(roundTripped.prunedSpendingThrough, expectedMark)

        let markNanos = try XCTUnwrap(Policy.checkedNanos(expectedMark))
        func dummyPlan(expiresNanos: Int64) -> SealedPlan {
            SealedPlan(
                id: "abcdef012345",
                context: "test",
                tailnetID: "T1234CNTRL",
                requester: Requester(kind: "mcp", client: "test", session: "s1", verified: true),
                created: expectedMark,
                expires: expectedMark.addingTimeInterval(86_400),
                createdNanos: markNanos,
                expiresNanos: expiresNanos,
                effectiveTier: "reversible",
                flags: [],
                requiresSignature: true,
                step: TagStep(
                    device: "nAAAA11CNTRL", tags: [], effects: [], tier: "reversible",
                    credential: "helper", scopes: ["devices:core"], precondition: "",
                    preImage: [], undo: "restore_pre_image", summary: "test", operations: []
                ),
                digest: "sha256:00",
                sealedSHA256: []
            )
        }
        let boundary = markNanos + Policy.maxLifetimeNanos
        XCTAssertThrowsError(try roundTripped.requireNotPruned(dummyPlan(expiresNanos: boundary))) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }
        XCTAssertNoThrow(try roundTripped.requireNotPruned(dummyPlan(expiresNanos: boundary + 1_000_000_000)))
    }

    func testInFlightCapImmunityIsolatedFromTierZero() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldBase = now.addingTimeInterval(-10 * 24 * 3600)
        var state = HelperState()
        // Oldest entry is in_flight (< 30 d); zero Tier 0 entries exist.
        state.ledger.append(ledgerEntry(planID: "000000000001", outcome: "in_flight", at: oldBase))
        for index in 2...259 {
            state.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: "applied",
                at: oldBase.addingTimeInterval(Double(index))
            ))
        }

        state.pruneLedger(now: now)

        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000001" && $0.outcome == "in_flight" })
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000002" })
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000003" })
        XCTAssertFalse(state.ledger.contains { $0.planID == "000000000004" })
        XCTAssertTrue(state.ledger.contains { $0.planID == "000000000005" })
    }

    func testReserveLedgerSlotRefusesWhenProtectedEntriesFillCap() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldBase = now.addingTimeInterval(-5 * 24 * 3600)
        var state = HelperState()
        for index in 0..<HelperState.ledgerMaxEntries {
            state.ledger.append(ledgerEntry(
                planID: String(format: "%012x", index),
                outcome: "in_flight",
                at: oldBase.addingTimeInterval(Double(index))
            ))
        }

        XCTAssertThrowsError(try state.checkLedgerCapacity(now: now)) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertThrowsError(try state.reserveLedgerSlot(now: now)) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(state.ledger.count, HelperState.ledgerMaxEntries)
    }

    func testReserveLedgerSlotFailsClosedWhenMandatoryLegacyIDsExceed64KiB() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        var state = HelperState()
        state.legacySpentIDs = (0..<4500).map { String(format: "%012x", $0) }

        XCTAssertThrowsError(try state.reserveLedgerSlot(now: now)) { error in
            XCTAssertEqual(error as? Refusal, .stateUnsaved)
        }
        XCTAssertEqual(state.legacySpentIDs.count, 4500)
    }

    func testSettleLedgerDoesNotOverwriteConflictingInFlightDigest() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let digestA = String(repeating: "aa", count: 32)
        let digestB = String(repeating: "bb", count: 32)
        var state = HelperState()
        state.ledger.append(LedgerEntry(
            planID: "0123456789ab",
            sealedSHA256Hex: digestB,
            at: now,
            keyClass: .biometric,
            outcome: "in_flight"
        ))

        for outcome in ["not_run", "applied"] {
            let stale = LedgerEntry(
                planID: "0123456789ab",
                sealedSHA256Hex: digestA,
                at: now.addingTimeInterval(10),
                keyClass: .passcode,
                outcome: outcome
            )
            XCTAssertThrowsError(try state.settleLedger(stale, now: now, prune: true)) { error in
                XCTAssertEqual(error as? Refusal, .alreadyUsed)
            }
            XCTAssertEqual(state.ledger.count, 1)
            XCTAssertEqual(state.ledger[0].outcome, "in_flight")
            XCTAssertEqual(state.ledger[0].sealedSHA256Hex, digestB)
            XCTAssertTrue(state.used(planID: "0123456789ab"))
        }
    }
}
