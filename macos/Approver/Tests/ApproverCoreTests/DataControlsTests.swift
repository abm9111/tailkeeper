// Round 7 controls for the DATA cluster, Core half. Each test fails when the
// safeguard it names is removed (see the planted-removal record in the round 7
// report). D1: every state change goes through the atomic StateStore.update;
// no writer saves a copy it loaded. D2: a state that cannot be read refuses
// and is never read as a default. The Keychain half of D2 to D5 is in
// KeychainControlsTests. Round 8 extends D1 to the writers the first version
// never ran: persistAdmission (every refusal), recordLedger (every outcome
// that records after the prompt) and setTierFloor.

import Foundation
import XCTest

@testable import ApproverCore

private struct CtlOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct CtlRemover: Remover {
    func removeAll() async throws {}
}

/// A secret store that cannot give the credentials: the run ends before any
/// token and persists only the admission.
private struct CtlNoSecrets: SecretStore {
    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String) {
        throw CtlError.unreadable
    }
}

/// A signer that fails: the approved run records "not_run" and stops.
private struct CtlFailingSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        throw CtlError.noResponse
    }
}

/// d1Session is ctlMakeSession with the signer and the secret store open, for
/// the D1 runs that need one of them to fail.
private func d1Session(
    transport: CtlTransport,
    signer: Signer = CtlSigner(),
    secrets: SecretStore = CtlSecrets(),
    state: StateStore
) -> ApprovalSession {
    ApprovalSession(
        auth: CtlAuthenticator(),
        reviewer: CtlReviewer(),
        signer: signer,
        secrets: secrets,
        state: state,
        tailscale: TailscaleClient(transport: transport),
        clock: CtlClock()
    )
}

/// A refusal before the prompt, with the state, the answers and the plan that
/// bring the run to it.
private struct D1Admission {
    let name: String
    var state: HelperState = HelperState()
    var responses: [HTTPResponse] = []
    var secrets: SecretStore = CtlSecrets()
    var sealed: [UInt8] = ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: [])
    let expected: (Outcome) -> Bool
    /// True when the refusal's own update succeeds, so the recorded epoch moves.
    let epochMoves: Bool
}

/// An outcome the run records after the prompt, through recordLedger.
private struct D1Recorded {
    let name: String
    let responses: [HTTPResponse]
    var signer: Signer = CtlSigner()
    let outcome: Outcome
    let entry: String
}

/// sentinelID names the plan a racing writer records on the nth load.
private func sentinelID(_ load: Int) -> String {
    ctlPlanID(0xF0_0000 + load)
}

/// racingWriter is the interleaving: on every load it records one spent plan
/// through update, after the load took its snapshot. A caller that saves what
/// it loaded then overwrites that plan.
private func racingWriter(_ store: CtlSpyStateStore) -> @Sendable (Int) async -> Void {
    { load in
        _ = try? await store.update { state in
            state.ledger.append(ctlLedgerEntry(plan: 0xF0_0000 + load))
        }
    }
}

final class DataControlsTests: XCTestCase {
    /// assertOnlyUpdates is the D1 verdict: nothing was saved outside update,
    /// the writer did write, and every plan a racing writer recorded between a
    /// load and a later write is still there.
    ///
    /// The racing writer records one update on every load, so `updates - loads`
    /// is what the writer under test did itself: writerUpdates asks for that
    /// many beyond the racing writer's, which a writer that wrote nothing, or
    /// wrote by saving, cannot supply.
    private func assertOnlyUpdates(
        _ store: CtlSpyStateStore,
        minimumUpdates: Int,
        writerUpdates: Int = 0,
        _ writer: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) async {
        let direct = await store.directSaves()
        XCTAssertEqual(
            direct,
            0,
            "\(writer) saved a state it had loaded instead of going through StateStore.update",
            file: file,
            line: line
        )
        let updates = await store.updates()
        XCTAssertGreaterThanOrEqual(updates, minimumUpdates, "\(writer) never wrote", file: file, line: line)
        let loads = await store.loads()
        if writerUpdates > 0 {
            XCTAssertGreaterThanOrEqual(
                updates - loads,
                writerUpdates,
                "\(writer) made fewer updates of its own than it must",
                file: file,
                line: line
            )
        }
        let state = await store.snapshot()
        if loads > 0 {
            for load in 1...loads {
                XCTAssertTrue(
                    state.ledger.contains { $0.planID == sentinelID(load) },
                    "\(writer) lost the plan a racing writer recorded during load \(load)",
                    file: file,
                    line: line
                )
            }
        }
    }

    // D1, approval writer: an applied approval and a denied one write only
    // through update, and a writer racing the start-of-run read survives.
    func testD1ApprovalWritesOnlyThroughUpdate() async throws {
        for deny in [false, true] {
            let store = CtlSpyStateStore()
            await store.setOnLoad(racingWriter(store))
            let transport = CtlTransport(deny ? ctlDenyResponses() : ctlApplyResponses())
            let session = ctlMakeSession(
                transport: transport,
                reviewer: CtlReviewer(answer: deny ? .deny : .approve),
                state: store
            )
            let result = await session.run(
                sealed: ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: []),
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: 1
            )
            let expected: Outcome = deny ? .denied : .applied
            XCTAssertEqual(result.outcome, expected, "the approval did not reach its end (deny: \(deny))")
            let state = await store.snapshot()
            XCTAssertEqual(
                state.ledger.filter { $0.planID == ctlPlanID(1) }.map(\.outcome),
                [deny ? "denied" : "applied"],
                "the approval left no ledger entry for its plan"
            )
            await assertOnlyUpdates(store, minimumUpdates: 3, "the approval session (deny: \(deny))")
        }
    }

    // D1, settings writer: every settings change, the weakening ones behind the
    // owner's sheet and Remove behind a remover, writes only through update.
    func testD1SettingsChangesWriteOnlyThroughUpdate() async throws {
        let store = CtlSpyStateStore()
        await store.setOnLoad(racingWriter(store))
        let settings = SettingsSession(owner: CtlOwner(), state: store, remover: CtlRemover())

        try await settings.setPasswordAsPresence(true)
        var state = await store.snapshot()
        XCTAssertTrue(state.passwordAsPresence, "turning the opt-in on did not land")
        try await settings.setChangesEnabled(false)
        state = await store.snapshot()
        XCTAssertTrue(state.killSwitch, "turning changes off did not land")
        try await settings.setChangesEnabled(true)
        state = await store.snapshot()
        XCTAssertFalse(state.killSwitch, "turning changes back on did not land")
        try await settings.setPasswordAsPresence(false)
        state = await store.snapshot()
        XCTAssertFalse(state.passwordAsPresence, "turning the opt-in off did not land")
        try await settings.remove()
        state = await store.snapshot()
        XCTAssertFalse(state.configured, "Remove did not leave the tombstone")
        let current = try await settings.current()
        XCTAssertTrue(current.changesEnabled)
        XCTAssertFalse(current.passwordAsPresence)

        await assertOnlyUpdates(store, minimumUpdates: 5, "the settings session")
    }

    // D1, admission writer: every refusal before the prompt raises the recorded
    // epoch through persistAdmission's one update, never by saving a loaded
    // copy. The kill switch and a stale-copy writer racing the read are both in.
    func testD1AdmissionRefusalsWriteOnlyThroughUpdate() async throws {
        let recent = [-30.0, -20.0, -10.0].map { ctlNow.addingTimeInterval($0) }
        var killed = HelperState()
        killed.killSwitch = true
        var spent = HelperState()
        spent.ledger.append(ctlLedgerEntry(plan: 1))
        let cases: [D1Admission] = [
            D1Admission(name: "the kill switch", state: killed, expected: { $0 == .refused(.killSwitchOn) }, epochMoves: false),
            D1Admission(name: "a spent plan", state: spent, expected: { $0 == .refused(.alreadyUsed) }, epochMoves: true),
            D1Admission(
                name: "a plan that changes nothing",
                sealed: ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: ["tag:ci"]),
                expected: { $0 == .refused(.unsupportedTool) },
                epochMoves: true
            ),
            D1Admission(
                name: "the rate limit",
                state: try ctlStateWithLimits(popups: recent),
                expected: { if case .refused(.rateLimited) = $0 { return true } else { return false } },
                epochMoves: true
            ),
            D1Admission(
                name: "credentials that cannot be read",
                secrets: CtlNoSecrets(),
                expected: { $0 == .failed(0) },
                epochMoves: true
            ),
            D1Admission(
                name: "a read token that cannot be fetched",
                expected: { if case .failed = $0 { return true } else { return false } },
                epochMoves: true
            ),
            D1Admission(
                name: "a device that cannot be read",
                responses: [ctlTokenResponse(ctlReadAccess)],
                expected: { if case .failed = $0 { return true } else { return false } },
                epochMoves: true
            ),
        ]
        for scenario in cases {
            let store = CtlSpyStateStore(scenario.state)
            await store.setOnLoad(racingWriter(store))
            let session = d1Session(
                transport: CtlTransport(scenario.responses),
                secrets: scenario.secrets,
                state: store
            )
            let result = await session.run(
                sealed: scenario.sealed,
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: 1
            )
            XCTAssertTrue(scenario.expected(result.outcome), "\(scenario.name) did not end the run as expected: \(result.outcome)")
            let state = await store.snapshot()
            if scenario.epochMoves {
                XCTAssertEqual(state.highestEpoch, 1, "\(scenario.name) did not record the peer epoch")
            }
            await assertOnlyUpdates(store, minimumUpdates: 2, writerUpdates: 1, "the admission after \(scenario.name)")
        }
    }

    // D1, ledger writer: every outcome recorded after the prompt (a signature
    // that fails, a re-read that fails, a precondition that drifted, a write
    // token that fails) appends its one entry through recordLedger's update.
    func testD1LedgerOutcomesWriteOnlyThroughUpdate() async throws {
        let cases: [D1Recorded] = [
            D1Recorded(
                name: "a signature that fails",
                responses: [ctlTokenResponse(ctlReadAccess), ctlDeviceResponse(tags: ["tag:ci"])],
                signer: CtlFailingSigner(),
                outcome: .notRun,
                entry: "not_run"
            ),
            D1Recorded(
                name: "a re-read that fails",
                responses: [ctlTokenResponse(ctlReadAccess), ctlDeviceResponse(tags: ["tag:ci"])],
                outcome: .notRun,
                entry: "not_run"
            ),
            D1Recorded(
                name: "a precondition that drifted",
                responses: [
                    ctlTokenResponse(ctlReadAccess),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                    ctlDeviceResponse(tags: ["tag:ci", "tag:web"]),
                ],
                outcome: .preconditionFailed,
                entry: "precondition_failed"
            ),
            D1Recorded(
                name: "a write token that fails",
                responses: [
                    ctlTokenResponse(ctlReadAccess),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                    ctlDeviceResponse(tags: ["tag:ci"]),
                ],
                outcome: .notRun,
                entry: "not_run"
            ),
        ]
        for scenario in cases {
            let store = CtlSpyStateStore()
            await store.setOnLoad(racingWriter(store))
            let session = d1Session(
                transport: CtlTransport(scenario.responses),
                signer: scenario.signer,
                state: store
            )
            let result = await session.run(
                sealed: ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: []),
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: 1
            )
            XCTAssertEqual(result.outcome, scenario.outcome, "\(scenario.name) did not end the run as expected")
            let state = await store.snapshot()
            XCTAssertEqual(
                state.ledger.filter { $0.planID == ctlPlanID(1) }.map(\.outcome),
                [scenario.entry],
                "\(scenario.name) left no ledger entry, or the wrong one"
            )
            await assertOnlyUpdates(store, minimumUpdates: 3, writerUpdates: 3, "the ledger record after \(scenario.name)")
        }
    }

    // D1, tier-floor writer: raising, moving and clearing the floor, each behind
    // the owner's sheet, write only through update and never load first.
    func testD1TierFloorChangesWriteOnlyThroughUpdate() async throws {
        let store = CtlSpyStateStore()
        await store.setOnLoad(racingWriter(store))
        let settings = SettingsSession(owner: CtlOwner(), state: store, remover: CtlRemover())

        try await settings.setTierFloor(.escalation)
        var state = await store.snapshot()
        XCTAssertEqual(state.tierFloor, .escalation, "setting the floor did not land")
        try await settings.setTierFloor(.irreversible)
        state = await store.snapshot()
        XCTAssertEqual(state.tierFloor, .irreversible, "moving the floor did not land")
        try await settings.setTierFloor(nil)
        state = await store.snapshot()
        XCTAssertNil(state.tierFloor, "clearing the floor did not land")

        await assertOnlyUpdates(store, minimumUpdates: 3, writerUpdates: 3, "the tier-floor change")
    }

    // D1, setup writer: the configured mark is one update, and a writer racing
    // the setup's state read survives it.
    func testD1SetupWritesOnlyThroughUpdate() async throws {
        let store = CtlSpyStateStore(ctlUnconfiguredState())
        await store.setOnLoad(racingWriter(store))
        let rig = CtlSetupRig(
            responses: [
                ctlTokenResponse(ctlWriteAccess, scope: TailscaleClient.writeScope),
                ctlTokenResponse(ctlWriteAccess, scope: TailscaleClient.writeScope),
            ],
            state: store
        )
        let refusal = await rig.run()
        XCTAssertNil(refusal, "setup did not finish")
        let state = await store.snapshot()
        XCTAssertTrue(state.configured, "setup did not mark the helper configured")
        let stored = await rig.secrets.stored()
        XCTAssertEqual(stored, [ctlTailnetID], "setup did not store its credential")
        await assertOnlyUpdates(store, minimumUpdates: 1, "the setup session")
    }

    // D2, approval: a state that cannot be read ends the run before any token,
    // sheet, prompt or signature. An unreadable state read as a default would
    // be a configured helper with an empty ledger.
    func testD2ApprovalWithUnreadableStateRefusesBeforeAnyRequest() async throws {
        let store = CtlSpyStateStore(loadError: CtlError.unreadable)
        let transport = CtlTransport(ctlApplyResponses())
        let authenticator = CtlAuthenticator()
        let reviewer = CtlReviewer()
        let signer = CtlSigner()
        let session = ctlMakeSession(
            transport: transport,
            authenticator: authenticator,
            reviewer: reviewer,
            signer: signer,
            state: store
        )
        let result = await session.run(
            sealed: ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: []),
            explainerModelled: true,
            minAssurance: .session,
            peerEpoch: 1
        )
        XCTAssertEqual(result.outcome, .failed(0), "an unreadable state did not refuse the approval")
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a request left the helper on an unreadable state")
        let prompts = await authenticator.promptCount()
        XCTAssertEqual(prompts, 0, "the system sheet opened on an unreadable state")
        let sheets = await reviewer.sheetCount()
        XCTAssertEqual(sheets, 0, "the helper's popup opened on an unreadable state")
        let signs = await signer.signCount()
        XCTAssertEqual(signs, 0, "a signature was made on an unreadable state")
        let updates = await store.updates()
        let direct = await store.directSaves()
        XCTAssertEqual(updates + direct, 0, "the refusal wrote over a state it could not read")
    }

    // D2, setup: a state that cannot be read ends setup before the owner is
    // asked and before anything is stored or created.
    func testD2SetupWithUnreadableStateRefusesBeforeAnySideEffect() async throws {
        let store = CtlSpyStateStore(loadError: CtlError.unreadable)
        let rig = CtlSetupRig(
            responses: [
                ctlTokenResponse(ctlWriteAccess, scope: TailscaleClient.writeScope),
                ctlTokenResponse(ctlWriteAccess, scope: TailscaleClient.writeScope),
            ],
            state: store
        )
        let refusal = await rig.run()
        XCTAssertEqual(refusal, .stateUnsaved, "an unreadable state did not refuse setup")
        let asks = await rig.owner.askCount()
        XCTAssertEqual(asks, 0, "the owner was asked on an unreadable state")
        let requests = await rig.transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a token request left the helper on an unreadable state")
        let stored = await rig.secrets.stored()
        XCTAssertTrue(stored.isEmpty, "a credential was stored on an unreadable state")
        XCTAssertEqual(rig.keys.createCount(), 0, "a key was created on an unreadable state")
        let updates = await store.updates()
        let direct = await store.directSaves()
        XCTAssertEqual(updates + direct, 0, "setup wrote over a state it could not read")
    }
}
