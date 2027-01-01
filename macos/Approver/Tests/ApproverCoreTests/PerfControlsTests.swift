// Round 7 controls for the PERF cluster, Core half. Each test fails when the
// safeguard it names is removed (see the planted-removal record in the round 7
// report). P1: the session spends one popup slot per approval and refuses the
// next approval of a full ten-minute window or a full day before it asks
// Tailscale for anything; LimitsTests pins the budget itself, and these drive
// it through the approval session. P4: one approval adds exactly one ledger
// entry, whatever its outcome.
// P4 also checks that ledger pruning (30 d / 48 h floor / 256 cap) bounds the
// encoded state blob to <= 64 KiB on approval writes.

import Foundation
import XCTest

@testable import ApproverCore

final class PerfControlsTests: XCTestCase {
    private func run(_ session: ApprovalSession, plan index: Int, created: String = ctlCreated, expires: String = ctlExpires) async -> ApprovalResult {
        await session.run(
            sealed: ctlSealedPlan(
                id: ctlPlanID(index),
                before: ["tag:ci"],
                after: [],
                created: created,
                expires: expires
            ),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
    }

    // P1: three approvals fill the ten-minute window. The fourth is refused
    // with the time the first leaves the window, and nothing for it leaves the
    // helper: no token, no device read, no sheet, no prompt, no ledger entry.
    // Once the window has rolled the same session approves again.
    func testP1FourthApprovalInTheWindowIsRefusedBeforeAnyRequest() async throws {
        let state = CtlSpyStateStore()
        let clock = CtlClock(ctlNow)
        let transport = CtlTransport(ctlApplyResponses() + ctlApplyResponses() + ctlApplyResponses())
        let authenticator = CtlAuthenticator()
        let reviewer = CtlReviewer()
        let session = ctlMakeSession(
            transport: transport,
            authenticator: authenticator,
            reviewer: reviewer,
            state: state,
            clock: clock
        )

        for index in 1...3 {
            let result = await run(session, plan: index)
            XCTAssertEqual(result.outcome, .applied, "approval \(index) of the window did not apply")
        }
        let requestsBefore = await transport.recorded().count
        XCTAssertEqual(requestsBefore, 18, "three approvals did not make six requests each")

        let fourth = await run(session, plan: 4)
        XCTAssertEqual(
            fourth.outcome,
            .refused(.rateLimited(until: ctlNow.addingTimeInterval(Limits.window))),
            "a fourth approval in ten minutes was not rate limited"
        )
        let requestsAfter = await transport.recorded().count
        XCTAssertEqual(requestsAfter, requestsBefore, "a refused approval still sent a request")
        let prompts = await authenticator.promptCount()
        XCTAssertEqual(prompts, 3, "a refused approval opened the system sheet")
        let sheets = await reviewer.sheetCount()
        XCTAssertEqual(sheets, 3, "a refused approval opened the helper's popup")
        let ledger = await state.snapshot().ledger
        XCTAssertEqual(ledger.count, 3, "a refused approval left a ledger entry")

        await transport.append(ctlApplyResponses())
        clock.set(ctlNow.addingTimeInterval(Limits.window + 1))
        let rolled = await run(
            session,
            plan: 5,
            created: "2026-11-30T00:10:00Z",
            expires: "2026-11-30T00:20:00Z"
        )
        XCTAssertEqual(rolled.outcome, .applied, "the window did not roll after ten minutes")
    }

    // P1: a state whose day is full (twenty popups, none in the last ten
    // minutes) refuses the next approval as the daily cap, again before any
    // request, sheet or prompt.
    func testP1DayCapRefusesBeforeAnyRequest() async throws {
        let popups = (0..<Limits.dailyCap).map { ctlNow.addingTimeInterval(-700 - Double($0) * 1000) }
        let state = CtlSpyStateStore(try ctlStateWithLimits(popups: popups))
        let transport = CtlTransport(ctlApplyResponses())
        let authenticator = CtlAuthenticator()
        let reviewer = CtlReviewer()
        let session = ctlMakeSession(
            transport: transport,
            authenticator: authenticator,
            reviewer: reviewer,
            state: state
        )
        let result = await run(session, plan: 1)
        XCTAssertEqual(result.outcome, .refused(.dailyCap), "the twenty-first approval of a day was not refused")
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a day-capped approval still sent a request")
        let prompts = await authenticator.promptCount()
        XCTAssertEqual(prompts, 0, "a day-capped approval opened the system sheet")
        let sheets = await reviewer.sheetCount()
        XCTAssertEqual(sheets, 0, "a day-capped approval opened the helper's popup")
    }

    // P4: whatever an approval ends in (applied, denied at the sheet, written
    // but not confirmed, refused by the precondition re-read, refused by
    // Tailscale), it adds exactly one entry to a ledger that already holds
    // twenty-five, leaves those twenty-five as they were, and the saved state
    // grows by about one entry's encoding. The measurement is printed so the
    // report can quote it. Measured: 203 to 231 bytes per outcome (round 9);
    // the bound of 256 leaves a margin of about 25 bytes, so an entry that
    // starts to carry a new field of any real size fails it.
    func testP4EveryOutcomeAddsExactlyOneLedgerEntry() async throws {
        let scenarios: [(label: String, responses: [HTTPResponse], answer: ReviewAnswer, outcome: Outcome, ledger: String)] = [
            ("applied", ctlApplyResponses(), .approve, .applied, "applied"),
            ("denied", ctlDenyResponses(), .deny, .denied, "denied"),
            (
                "written but not confirmed",
                ctlApplyResponses(after: ["tag:ci"]),
                .approve,
                .outcomeUnknown,
                "outcome_unknown"
            ),
            (
                "precondition failed",
                [
                    ctlTokenResponse(ctlReadAccess),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                    ctlDeviceResponse(tags: ["tag:other"]),
                ],
                .approve,
                .preconditionFailed,
                "precondition_failed"
            ),
            (
                "refused by Tailscale",
                [
                    ctlTokenResponse(ctlReadAccess),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                    ctlTokenResponse(ctlWriteAccess),
                    ctlWriteResponse(403),
                ],
                .approve,
                .failed(403),
                "failed"
            ),
        ]
        var seeded = HelperState()
        seeded.ledger = (100..<125).map { ctlLedgerEntry(plan: $0) }
        let seededBytes = try JSONEncoder().encode(seeded).count

        for scenario in scenarios {
            let state = CtlSpyStateStore(seeded)
            let session = ctlMakeSession(
                transport: CtlTransport(scenario.responses),
                reviewer: CtlReviewer(answer: scenario.answer),
                state: state
            )
            let result = await run(session, plan: 1)
            XCTAssertEqual(result.outcome, scenario.outcome, "the \(scenario.label) approval did not end as built")

            let after = await state.snapshot()
            XCTAssertEqual(after.ledger.count, seeded.ledger.count + 1, "the \(scenario.label) approval did not add exactly one entry")
            XCTAssertEqual(
                Array(after.ledger.prefix(seeded.ledger.count)),
                seeded.ledger,
                "the \(scenario.label) approval changed an entry that was already there"
            )
            XCTAssertEqual(after.ledger.last?.planID, ctlPlanID(1), "the \(scenario.label) entry is not the approved plan's")
            XCTAssertEqual(after.ledger.last?.outcome, scenario.ledger, "the \(scenario.label) entry has the wrong outcome")

            let grew = try JSONEncoder().encode(after).count - seededBytes
            print("P4 measured: the \(scenario.label) approval grew the saved state by \(grew) bytes")
            XCTAssertLessThanOrEqual(grew, 256, "the \(scenario.label) approval grew the saved state by \(grew) bytes")
        }
    }

    func testP4LedgerPruningCapsStateBlobSize() async throws {
        var seeded = HelperState()
        let expiredBase = ctlNow.addingTimeInterval(-35 * 24 * 3600)
        let oldBase = ctlNow.addingTimeInterval(-10 * 24 * 3600)
        for index in 0..<20 {
            seeded.ledger.append(LedgerEntry(
                planID: ctlPlanID(1000 + index),
                sealedSHA256Hex: String(repeating: "ab", count: 32),
                at: expiredBase.addingTimeInterval(Double(index)),
                keyClass: .passcode,
                outcome: index.isMultiple(of: 2) ? "in_flight" : "applied"
            ))
        }
        for index in 0..<270 {
            let outcome = index < 40 ? "denied" : (index < 60 ? "not_run" : "applied")
            seeded.ledger.append(LedgerEntry(
                planID: ctlPlanID(2000 + index),
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: oldBase.addingTimeInterval(Double(index)),
                keyClass: .passcode,
                outcome: outcome
            ))
        }
        let state = CtlSpyStateStore(seeded)
        let session = ctlMakeSession(
            transport: CtlTransport(ctlApplyResponses()),
            reviewer: CtlReviewer(answer: .approve),
            state: state
        )

        let result = await run(session, plan: 1)

        XCTAssertEqual(result.outcome, .applied)
        let after = await state.snapshot()
        XCTAssertEqual(after.ledger.count, HelperState.ledgerMaxEntries)
        XCTAssertTrue(after.ledger.contains { $0.planID == ctlPlanID(1) && $0.outcome == "applied" })
        XCTAssertFalse(after.ledger.contains { $0.planID == ctlPlanID(1000) })
        XCTAssertFalse(after.ledger.contains { $0.planID == ctlPlanID(2000) })
        let encodedBytes = try JSONEncoder().encode(after).count
        XCTAssertLessThanOrEqual(encodedBytes, 65_536, "pruned state blob exceeded 64 KiB: \(encodedBytes) bytes")
    }

    func testP4ProtectedInFlightAtCapRefusesBeforePopupOrWrite() async throws {
        var seeded = HelperState()
        let base = ctlNow.addingTimeInterval(-5 * 24 * 3600)
        for index in 0..<HelperState.ledgerMaxEntries {
            seeded.ledger.append(LedgerEntry(
                planID: ctlPlanID(3000 + index),
                sealedSHA256Hex: String(repeating: "ef", count: 32),
                at: base.addingTimeInterval(Double(index)),
                keyClass: .passcode,
                outcome: "in_flight"
            ))
        }
        let state = CtlSpyStateStore(seeded)
        let transport = CtlTransport(ctlApplyResponses())
        let authenticator = CtlAuthenticator()
        let reviewer = CtlReviewer()
        let session = ctlMakeSession(
            transport: transport,
            authenticator: authenticator,
            reviewer: reviewer,
            state: state
        )

        let result = await run(session, plan: 1)

        XCTAssertEqual(result.outcome, .refused(.stateUnsaved))
        let prompts = await authenticator.promptCount()
        let sheets = await reviewer.sheetCount()
        XCTAssertEqual(prompts, 0, "cap exhaustion opened the system sheet")
        XCTAssertEqual(sheets, 0, "cap exhaustion opened the review popup")
        let after = await state.snapshot()
        XCTAssertEqual(after.ledger.count, HelperState.ledgerMaxEntries)
        let encodedBytes = try JSONEncoder().encode(after).count
        XCTAssertLessThanOrEqual(encodedBytes, 65_536, "saturated state blob exceeded 64 KiB: \(encodedBytes) bytes")
    }

    func testP4PreUpgradeBlobNeverExceeds64KiBAtAnySave() async throws {
        let base = ctlNow.addingTimeInterval(-10 * 24 * 3600)
        let entries: [[String: Any]] = (0..<320).map { index in
            [
                "planID": ctlPlanID(4000 + index),
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": base.addingTimeInterval(Double(index)).timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "applied",
                "passwordAsPresence": false,
            ]
        }
        let legacyBlob: [String: Any] = [
            "ledger": entries,
            "limits": ["popups": []],
            "highestEpoch": 1,
            "killSwitch": false,
            "configured": true,
            "passwordAsPresence": false,
        ]
        let decoded = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: legacyBlob))
        XCTAssertEqual(decoded.legacySpentIDs.count, 320)
        let recorder = SaveSizeStateStore(decoded)
        let session = ctlMakeSession(
            transport: CtlTransport(ctlApplyResponses()),
            reviewer: CtlReviewer(answer: .approve),
            state: recorder
        )

        let result = await run(session, plan: 1)

        XCTAssertEqual(result.outcome, .applied)
        let sizes = await recorder.savedSizes
        XCTAssertGreaterThanOrEqual(sizes.count, 2)
        for (index, size) in sizes.enumerated() {
            XCTAssertLessThanOrEqual(size, 65_536, "save #\(index + 1) exceeded 64 KiB: \(size) bytes")
        }
        let after = await recorder.snapshot()
        XCTAssertLessThanOrEqual(after.ledger.count, HelperState.ledgerMaxEntries)
        for index in 0..<320 {
            XCTAssertTrue(after.used(planID: ctlPlanID(4000 + index)))
        }
    }

    func testP4EarlyRefusalOnPreUpgradeBlobNeverExceeds64KiB() async throws {
        let base = ctlNow.addingTimeInterval(-10 * 24 * 3600)
        let entries: [[String: Any]] = (0..<320).map { index in
            [
                "planID": ctlPlanID(4000 + index),
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": base.addingTimeInterval(Double(index)).timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "applied",
                "passwordAsPresence": false,
            ]
        }
        let legacyBlob: [String: Any] = [
            "ledger": entries,
            "limits": ["popups": []],
            "highestEpoch": 1,
            "killSwitch": false,
            "configured": true,
            "passwordAsPresence": false,
        ]
        let decoded = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: legacyBlob))
        let recorder = SaveSizeStateStore(decoded)
        let session = ctlMakeSession(
            transport: CtlTransport([]),
            reviewer: CtlReviewer(answer: .approve),
            state: recorder
        )

        let result = await run(session, plan: 4000)

        XCTAssertEqual(result.outcome, .refused(.alreadyUsed))
        let sizes = await recorder.savedSizes
        XCTAssertGreaterThanOrEqual(sizes.count, 1)
        for (index, size) in sizes.enumerated() {
            XCTAssertLessThanOrEqual(size, 65_536, "early-refusal save #\(index + 1) exceeded 64 KiB: \(size) bytes")
        }
        let after = await recorder.snapshot()
        for index in 0..<320 {
            XCTAssertTrue(after.used(planID: ctlPlanID(4000 + index)))
        }
    }

    func testP4LargeLegacyHistoryRespects64KiBEncodedByteBudget() async throws {
        var seeded = HelperState()
        seeded.legacySpentIDs = (0..<1100).map { ctlPlanID(5000 + $0) }
        seeded.publicKeys = [
            StoredPublicKey(keyClass: .biometric, x963: [0x04] + Array(repeating: 0x11, count: 64)),
            StoredPublicKey(keyClass: .passcode, x963: [0x04] + Array(repeating: 0x22, count: 64)),
        ]
        let base = ctlNow.addingTimeInterval(-10 * 24 * 3600)
        for index in 0..<255 {
            seeded.ledger.append(LedgerEntry(
                planID: ctlPlanID(9000 + index),
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: base.addingTimeInterval(Double(index)),
                keyClass: .passcode,
                outcome: "applied"
            ))
        }
        XCTAssertGreaterThan(try JSONEncoder().encode(seeded).count, 65_536)
        let recorder = SaveSizeStateStore(seeded)
        let session = ctlMakeSession(
            transport: CtlTransport(ctlApplyResponses()),
            reviewer: CtlReviewer(answer: .approve),
            state: recorder
        )

        let result = await run(session, plan: 1)

        XCTAssertEqual(result.outcome, .applied)
        let sizes = await recorder.savedSizes
        XCTAssertGreaterThanOrEqual(sizes.count, 2)
        for (index, size) in sizes.enumerated() {
            XCTAssertLessThanOrEqual(size, 65_536, "byte-budget save #\(index + 1) exceeded 64 KiB: \(size) bytes")
        }
        let after = await recorder.snapshot()
        XCTAssertNotNil(after.prunedSpendingThrough)
        for index in 0..<1100 {
            XCTAssertTrue(after.used(planID: ctlPlanID(5000 + index)))
        }
    }

    func testP4EarlyRefusalAbortsOversizedNonLegacyOrMandatorySaves() async throws {
        let base = ctlNow.addingTimeInterval(-10 * 24 * 3600)

        // Case 1: mixed (1 applied + 360 not_run) stays > 64 KiB after legacy compaction.
        var mixedEntries: [[String: Any]] = [[
            "planID": ctlPlanID(4000),
            "sealedSHA256Hex": String(repeating: "ab", count: 32),
            "at": base.timeIntervalSinceReferenceDate,
            "keyClass": "passcode",
            "outcome": "applied",
            "passwordAsPresence": false,
        ]]
        for index in 0..<360 {
            mixedEntries.append([
                "planID": ctlPlanID(6000 + index),
                "sealedSHA256Hex": String(repeating: "ab", count: 32),
                "at": base.addingTimeInterval(Double(index)).timeIntervalSinceReferenceDate,
                "keyClass": "passcode",
                "outcome": "not_run",
                "passwordAsPresence": false,
            ])
        }
        let mixedBlob: [String: Any] = [
            "ledger": mixedEntries, "limits": ["popups": []],
            "highestEpoch": 1, "killSwitch": false, "configured": true, "passwordAsPresence": false,
        ]
        let mixedRecorder = SaveSizeStateStore(try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: mixedBlob)))
        let mixedSession = ctlMakeSession(transport: CtlTransport([]), reviewer: CtlReviewer(), state: mixedRecorder)
        let mixedResult = await run(mixedSession, plan: 4000)
        XCTAssertEqual(mixedResult.outcome, .refused(.alreadyUsed))
        let mixedSizes = await mixedRecorder.savedSizes
        XCTAssertTrue(mixedSizes.isEmpty)

        // Case 2: non-spending-only (360 not_run) hits no-change early refusal.
        let nonSpendingEntries = Array(mixedEntries.dropFirst())
        let nonSpendingBlob: [String: Any] = [
            "ledger": nonSpendingEntries, "limits": ["popups": []],
            "highestEpoch": 1, "killSwitch": false, "configured": true, "passwordAsPresence": false,
        ]
        let nonSpendingRecorder = SaveSizeStateStore(try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: nonSpendingBlob)))
        let nonSpendingSession = ctlMakeSession(transport: CtlTransport([]), reviewer: CtlReviewer(), state: nonSpendingRecorder)
        let noChange = await nonSpendingSession.run(
            sealed: ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: ["tag:ci"]),
            explainerModelled: true, minAssurance: .session, peerEpoch: 1
        )
        XCTAssertEqual(noChange.outcome, .refused(.unsupportedTool))
        let nonSpendingSizes = await nonSpendingRecorder.savedSizes
        XCTAssertTrue(nonSpendingSizes.isEmpty)

        // Case 3: mandatory oversized (4,500 legacySpentIDs) aborts save.
        var mandatory = HelperState()
        mandatory.legacySpentIDs = (0..<4500).map { ctlPlanID(10000 + $0) }
        let mandatoryRecorder = SaveSizeStateStore(mandatory)
        let mandatorySession = ctlMakeSession(transport: CtlTransport([]), reviewer: CtlReviewer(), state: mandatoryRecorder)
        let mandatoryResult = await run(mandatorySession, plan: 10000)
        XCTAssertEqual(mandatoryResult.outcome, .refused(.alreadyUsed))
        let mandatorySizes = await mandatoryRecorder.savedSizes
        XCTAssertTrue(mandatorySizes.isEmpty)
    }

    func testP4RecentLegacyInFlightEntriesCompactOnFreshApproval() async throws {
        let recentAt = ctlNow.addingTimeInterval(-5 * 24 * 3600)
        for count in [256, 257] {
            let entries: [[String: Any]] = (0..<count).map { index in
                [
                    "planID": ctlPlanID(7000 + index),
                    "sealedSHA256Hex": String(repeating: "ab", count: 32),
                    "at": recentAt.addingTimeInterval(Double(index)).timeIntervalSinceReferenceDate,
                    "keyClass": "passcode",
                    "outcome": "in_flight",
                    "passwordAsPresence": false,
                ]
            }
            let blob: [String: Any] = [
                "ledger": entries, "limits": ["popups": []],
                "highestEpoch": 1, "killSwitch": false, "configured": true, "passwordAsPresence": false,
            ]
            let decoded = try JSONDecoder().decode(HelperState.self, from: JSONSerialization.data(withJSONObject: blob))
            let recorder = SaveSizeStateStore(decoded)
            let session = ctlMakeSession(transport: CtlTransport(ctlApplyResponses()), reviewer: CtlReviewer(answer: .approve), state: recorder)
            let result = await run(session, plan: 1)
            XCTAssertEqual(result.outcome, .applied, "count=\(count) should compact redundant legacy in_flight rows")
            let sizes = await recorder.savedSizes
            XCTAssertGreaterThanOrEqual(sizes.count, 2)
            for size in sizes {
                XCTAssertLessThanOrEqual(size, 65_536)
            }
            let after = await recorder.snapshot()
            XCTAssertEqual(after.ledger.count, 1, "redundant legacy in_flight rows should be compacted")
            XCTAssertEqual(after.ledger.first?.planID, ctlPlanID(1))
            XCTAssertEqual(after.ledger.first?.outcome, "applied")
            for index in 0..<count {
                XCTAssertTrue(after.used(planID: ctlPlanID(7000 + index)))
            }
        }
    }

    func testP4PopupTimestampCrossingByteBudgetRefusesBeforePrompt() async throws {
        var seeded = HelperState()
        let budget = HelperState.ledgerMaxEncodedBytes - 512
        var ids = (0..<4200).map { ctlPlanID(20000 + $0) }
        seeded.legacySpentIDs = ids
        var size = try JSONEncoder().encode(seeded).count
        while size > budget - 4 {
            ids.removeLast()
            seeded.legacySpentIDs = ids
            size = try JSONEncoder().encode(seeded).count
        }
        let targetDelta = (budget - 4) - size
        ids.append(String(repeating: "z", count: max(1, targetDelta - 3)))
        seeded.legacySpentIDs = ids
        let finalBefore = try JSONEncoder().encode(seeded).count
        XCTAssertLessThanOrEqual(finalBefore, budget)
        XCTAssertGreaterThanOrEqual(finalBefore, budget - 8)

        let recorder = SaveSizeStateStore(seeded)
        let auth = CtlAuthenticator()
        let reviewer = CtlReviewer()
        let session = ctlMakeSession(
            transport: CtlTransport(ctlApplyResponses()),
            authenticator: auth,
            reviewer: reviewer,
            state: recorder
        )

        let result = await run(session, plan: 1)

        XCTAssertEqual(result.outcome, .refused(.stateUnsaved))
        let prompts = await auth.promptCount()
        let sheets = await reviewer.sheetCount()
        let sizes = await recorder.savedSizes
        XCTAssertEqual(prompts, 0, "budget overflow from popup timestamp opened the system sheet")
        XCTAssertEqual(sheets, 0, "budget overflow from popup timestamp opened the review popup")
        XCTAssertTrue(sizes.isEmpty, "failed takeSlot persisted a state mutation")
    }
}

private actor SaveSizeStateStore: StateStore {
    private var stored: HelperState
    private(set) var savedSizes: [Int] = []

    init(_ state: HelperState) {
        stored = state
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        stored = state
        savedSizes.append(try JSONEncoder().encode(state).count)
    }

    func update<T: Sendable>(_ transform: @Sendable (inout HelperState) throws -> T) async throws -> T {
        var copy = stored
        let value = try transform(&copy)
        stored = copy
        savedSizes.append(try JSONEncoder().encode(copy).count)
        return value
    }

    func snapshot() -> HelperState {
        stored
    }
}
