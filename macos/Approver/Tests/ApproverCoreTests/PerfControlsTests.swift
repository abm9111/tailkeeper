// Round 7 controls for the PERF cluster, Core half. Each test fails when the
// safeguard it names is removed (see the planted-removal record in the round 7
// report). P1: the session spends one popup slot per approval and refuses the
// next approval of a full ten-minute window or a full day before it asks
// Tailscale for anything; LimitsTests pins the budget itself, and these drive
// it through the approval session. P4: one approval adds exactly one ledger
// entry, whatever its outcome. Nothing here bounds the ledger: pruning is
// S3's, and the growth this file measures is a finding in the report.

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
}
