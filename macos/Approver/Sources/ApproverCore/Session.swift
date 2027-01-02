// The approval session (spec §3, rulings R1, R5, M5 and R8). The whole flow runs
// over protocols with in-memory fakes: the authenticator, the key, the secret
// store, the state store, the clock and the HTTP transport. The order is fixed:
// parse the bytes, admit the peer, check the limits, read the facts with a
// read-only token, decide the key class, take the popup slot, show the helper's
// own review sheet, ask the system sheet, check the answered key class, sign,
// re-read, request the write token, write the in-flight ledger entry, write
// once, read back, settle and save. The token is a
// local value: it is never stored, logged or returned. The session is an actor,
// so two runs cannot interleave and a second run is refused as busy.
//
// Every write goes through StateStore.update and mutates only the fields this
// session owns, so a settings change or a ledger entry that lands while the
// popup is open survives (review 1, I-1). The kill switch and configuration
// are re-read fresh through update before the write token is requested.

import Foundation

/// The write client's credentials for one tailnet (S2 supplies the Keychain).
public protocol SecretStore: Sendable {
    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String)
}

/// The helper's saved state (S2 supplies the Keychain). update is the one write
/// path that writes back no field the caller did not name: it loads, applies
/// the transform and saves. The default below is **not atomic across
/// processes**: two writers can interleave between its load and its save, so a
/// store that must exclude them overrides it with a lock (review 4, n-8). The
/// Keychain store does, with a process-wide gate and a file lock.
public protocol StateStore: Sendable {
    func load() async throws -> HelperState
    func save(_ state: HelperState) async throws
    func update<T: Sendable>(_ transform: @Sendable (inout HelperState) throws -> T) async throws -> T
}

public extension StateStore {
    func update<T: Sendable>(_ transform: @Sendable (inout HelperState) throws -> T) async throws -> T {
        var helper = try await load()
        let value = try transform(&helper)
        try await save(helper)
        return value
    }
}

/// The clock every limit and ledger time comes from (ruling R9).
public protocol Clock: Sendable {
    func now() -> Date
}

/// The person denied, or closed, the approval sheet.
public struct Denied: Error, Equatable {
    public init() {}
}

/// What one approval attempt did. failed(0) is a local failure before or around
/// the write (a plan that did not parse, a store that failed, a transport that
/// did not answer); a request that reached Tailscale and was refused carries its
/// status. notRun is a plan that was approved but never reached the write, so
/// the plan stays reusable and its next attempt opens a fresh popup.
public enum Outcome: Equatable, Sendable {
    case applied
    case preconditionFailed
    case failed(Int)
    case outcomeUnknown
    case notRun
    case denied
    case refused(Refusal)
}

/// The whole answer the caller records: what happened, which key answered, and
/// the signature over the signed message.
public struct ApprovalResult: Equatable, Sendable {
    public let outcome: Outcome
    public let keyClass: KeyClass?
    public let signature: [UInt8]?
    /// True only when the owner's opt-in let a Mac password satisfy a presence
    /// tier (ruling S4): the same value the signed message and the ledger carry.
    public let passwordAsPresence: Bool

    public init(
        outcome: Outcome,
        keyClass: KeyClass?,
        signature: [UInt8]?,
        passwordAsPresence: Bool = false
    ) {
        self.outcome = outcome
        self.keyClass = keyClass
        self.signature = signature
        self.passwordAsPresence = passwordAsPresence
    }
}

/// The plan and the start-of-run state an admitted run carries to the next
/// stage. Nothing in it is written back: every save is an update.
private struct AdmittedPlan: Sendable {
    let plan: SealedPlan
    let helper: HelperState
    let now: Date
}

/// The facts one read-only token fetched, with the credentials the write token
/// will need later.
private struct FetchedFacts: Sendable {
    let credentials: (clientID: String, secret: String)
    let readToken: String
    let facts: Facts
}

/// What the helper decided to ask for, the sheet it shows first and the system
/// sheet's reason (S2, R7, B1).
private struct PreparedApproval: Sendable {
    let admitted: AdmittedPlan
    let fetched: FetchedFacts
    let requirement: Requirement
    let passwordAsPresence: Bool
    let callerMinimum: Assurance
    let minimum: Assurance
    let reason: String
    let sheet: ReviewSheet

    var plan: SealedPlan { admitted.plan }
    var basis: DecisionBasis {
        DecisionBasis(plan: plan, facts: fetched.facts, passwordAsPresence: passwordAsPresence, callerMinimum: callerMinimum, minimum: minimum)
    }
}

/// The answered key class and the instant the answer stands at.
private struct ApprovedApproval: Sendable {
    let prepared: PreparedApproval
    let keyClass: KeyClass
    let at: Date

    var plan: SealedPlan { prepared.plan }
    var passwordAsPresence: Bool { prepared.passwordAsPresence }
}

/// An approval with its signature over the signed message.
private struct SignedApproval: Sendable {
    let approved: ApprovedApproval
    let signature: [UInt8]

    func result(_ outcome: Outcome) -> ApprovalResult {
        ApprovalResult(
            outcome: outcome,
            keyClass: approved.keyClass,
            signature: signature,
            passwordAsPresence: approved.passwordAsPresence
        )
    }
}

/// What one stage hands on: a value for the next stage, or the result the run
/// returns now.
private enum Stage<Value: Sendable>: Sendable {
    case proceed(Value)
    case result(ApprovalResult)
}

/// One approval attempt over the protocols above. It is an actor: one popup at a
/// time, and a second run while one is in progress is refused with busy before
/// any prompt. run is a sequence of small stages, so no single function carries
/// the whole flow (review 4, CODE-001).
public actor ApprovalSession {
    private let auth: Authenticator
    private let reviewer: ChangeReviewer
    private let signer: Signer
    private let secrets: SecretStore
    private let state: StateStore
    private let tailscale: TailscaleClient
    private let clock: Clock
    private var inProgress = false

    public init(
        auth: Authenticator,
        reviewer: ChangeReviewer,
        signer: Signer,
        secrets: SecretStore,
        state: StateStore,
        tailscale: TailscaleClient,
        clock: Clock
    ) {
        self.auth = auth
        self.reviewer = reviewer
        self.signer = signer
        self.secrets = secrets
        self.state = state
        self.tailscale = tailscale
        self.clock = clock
    }

    /// run carries one sealed plan through the approval session. A refusal
    /// before the prompt records nothing and spends no popup slot; a deny
    /// records "denied" and starts the ten-minute silence; a late failed save
    /// after a write makes the outcome unknown. Each stage hands a value
    /// forward or returns the result, so no single function is the whole flow.
    public func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        guard !inProgress else { return Self.refusedResult(.busy) }
        inProgress = true
        defer { inProgress = false }

        let admitted = await admitStage(sealed: sealed, peerEpoch: peerEpoch)
        if case let .result(result) = admitted {
            return result
        }
        guard case let .proceed(admittedPlan) = admitted else {
            return Self.failedResult(0)
        }

        let fetched = await fetchStage(admittedPlan, peerEpoch: peerEpoch)
        if case let .result(result) = fetched {
            return result
        }
        guard case let .proceed(facts) = fetched else {
            return Self.failedResult(0)
        }

        let prepared = await decideStage(
            admittedPlan,
            fetched: facts,
            explainerModelled: explainerModelled,
            minAssurance: minAssurance,
            peerEpoch: peerEpoch
        )
        if case let .result(result) = prepared {
            return result
        }
        guard case let .proceed(preparedApproval) = prepared else {
            return Self.failedResult(0)
        }

        let approved = await promptStage(preparedApproval, peerEpoch: peerEpoch)
        if case let .result(result) = approved {
            return result
        }
        guard case let .proceed(approvedApproval) = approved else {
            return Self.failedResult(0)
        }

        let signed = await signStage(approvedApproval)
        if case let .result(result) = signed {
            return result
        }
        guard case let .proceed(signedApproval) = signed else {
            return Self.failedResult(0)
        }
        return await writeStage(signedApproval)
    }

    /// admitStage parses the plan and applies every start-of-run refusal: the
    /// epoch, a used plan, a no-change plan and the popup limits. A refusal
    /// spends no slot and records nothing but the epoch.
    private func admitStage(sealed: [UInt8], peerEpoch: Int) async -> Stage<AdmittedPlan> {
        let plan: SealedPlan
        do {
            plan = try PlanParser.parse(sealed)
        } catch {
            return .result(Self.failedResult(0))
        }

        // The start-of-run copy is read only; every save below is an update.
        var helper: HelperState
        do {
            helper = try await state.load()
        } catch {
            return .result(Self.failedResult(0))
        }

        do {
            try helper.admit(peerEpoch: peerEpoch, minimum: securityEpoch)
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(error))
        }
        guard !helper.used(planID: plan.id) else {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(.alreadyUsed))
        }
        do {
            try helper.requireNotPruned(plan)
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(error))
        }
        // A plan whose tags are its own pre-image changes nothing: there is no
        // line the sheet could show, so it is refused here, before a token is
        // fetched or a popup slot is spent.
        guard plan.step.tags != plan.step.preImage else {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(.unsupportedTool))
        }

        let now = clock.now()
        do {
            try helper.limits.check(now: now)
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(error))
        }
        return .proceed(AdmittedPlan(plan: plan, helper: helper, now: now))
    }

    /// fetchStage reads the facts the decision stands on with a read-only token
    /// and keeps the credentials the write token will need later.
    private func fetchStage(_ admitted: AdmittedPlan, peerEpoch: Int) async -> Stage<FetchedFacts> {
        let plan = admitted.plan
        let credentials: (clientID: String, secret: String)
        do {
            credentials = try await secrets.credentials(tailnetID: plan.tailnetID)
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.failedResult(0))
        }

        let readToken: String
        do {
            readToken = try await tailscale.scopedToken(
                clientID: credentials.clientID,
                secret: credentials.secret,
                scope: TailscaleClient.readScope,
                tags: []
            )
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.failedResult(Self.status(of: error)))
        }

        let facts: Facts
        do {
            facts = try await tailscale.device(plan.step.device, token: readToken)
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.failedResult(Self.status(of: error)))
        }
        return .proceed(FetchedFacts(credentials: credentials, readToken: readToken, facts: facts))
    }

    /// decideStage decides what the sheet must ask for (SEC-001, R7) and builds
    /// the reason it shows.
    private func decideStage(
        _ admitted: AdmittedPlan,
        fetched: FetchedFacts,
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> Stage<PreparedApproval> {
        let plan = admitted.plan
        let minimum = Policy.effectiveMinimum(plan: plan, facts: fetched.facts, floor: admitted.helper.tierFloor, callerMinimum: minAssurance)
        let decision: Decision
        do {
            decision = try Policy.decide(
                plan: plan,
                facts: fetched.facts,
                explainerModelled: explainerModelled,
                touchIDAvailable: auth.touchIDAvailable,
                minAssurance: minimum,
                passwordAsPresence: admitted.helper.passwordAsPresence,
                now: admitted.now
            )
        } catch {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(error))
        }

        let change = Display.tagChange(before: fetched.facts.currentTags, after: plan.step.tags)
        guard let reason = Display.reason(
            deviceName: fetched.facts.deviceName,
            deviceID: fetched.facts.deviceID,
            added: change.added,
            removed: change.removed
        ) else {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(.unsupportedTool))
        }
        // A reason that would cut a tag or hide one behind "and N more" cannot
        // be shown faithfully, so the change refuses before the popup (final review F1, M1).
        guard Display.reasonFits(deviceName: fetched.facts.deviceName, deviceID: fetched.facts.deviceID,
            added: change.added, removed: change.removed) else {
            await persistAdmission(peerEpoch: peerEpoch)
            return .result(Self.refusedResult(.unsupportedTool))
        }
        let sheet = ReviewSheet.build(
            plan: plan,
            facts: fetched.facts,
            requirement: decision.requirement,
            explainerModelled: explainerModelled,
            passwordAsPresence: decision.passwordAsPresence
        )
        return .proceed(PreparedApproval(
            admitted: admitted,
            fetched: fetched,
            requirement: decision.requirement,
            passwordAsPresence: decision.passwordAsPresence,
            callerMinimum: minAssurance,
            minimum: minimum,
            reason: reason,
            sheet: sheet
        ))
    }

    /// takeSlot takes the popup slot immediately before the prompt, after every
    /// refusal above has been decided, so a refusal spends no slot. The update
    /// re-admits on fresh state, so a kill switch or a tombstone since the
    /// start refuses here and wins over the slot.
    private func takeSlot(_ prepared: PreparedApproval, peerEpoch: Int) async -> Stage<Void> {
        let plan = prepared.plan
        do {
            try await state.update { fresh in
                try fresh.admit(peerEpoch: peerEpoch, minimum: securityEpoch)
                guard !fresh.used(planID: plan.id) else { throw Refusal.alreadyUsed }
                try fresh.requireNotPruned(plan)
                try fresh.limits.begin(now: prepared.admitted.now)
                try fresh.reserveLedgerSlot(now: prepared.admitted.now)
            }
        } catch let refusal as Refusal {
            return .result(Self.refusedResult(refusal))
        } catch {
            return .result(Self.refusedResult(.stateUnsaved))
        }
        return .proceed(())
    }

    /// recheckSettings reads the owner's settings fresh after the prompt, and
    /// again immediately before the write token is minted: the kill switch
    /// works while a popup is open (review 1, I-1) and stops the token itself
    /// (final review F1, M3); an opt-in turned off since (review 4, n-2) or a
    /// tier floor that changed the decision's minimum (round 7) refuses.
    private func recheckSettings(_ prepared: PreparedApproval) async -> Stage<Void> {
        do {
            try await state.update { fresh in
                try fresh.requireDecisionStands(prepared.basis)
            }
        } catch let refusal as Refusal {
            return .result(Self.refusedResult(refusal))
        } catch {
            return .result(Self.refusedResult(.stateUnsaved))
        }
        return .proceed(())
    }

    /// promptStage takes the slot, shows the helper's own review sheet, then
    /// asks the person through the system sheet, and checks the answered
    /// class, the expiry and the fresh settings. A deny records itself; a
    /// cancel records nothing (ruling B2).
    private func promptStage(_ prepared: PreparedApproval, peerEpoch: Int) async -> Stage<ApprovedApproval> {
        // A task the caller cancelled before the popup shows nothing and
        // spends no slot (review 1, M-9).
        if Task.isCancelled { return .result(Self.notRunResult()) }
        let slot = await takeSlot(prepared, peerEpoch: peerEpoch)
        if case let .result(result) = slot {
            return .result(result)
        }

        switch await reviewer.review(prepared.sheet) {
        case .deny:
            return .result(await recordDenial(prepared))
        case .cancelled:
            return .result(Self.notRunResult())
        case .approve:
            break
        }
        // The sheet can be up when the caller cancels: an approve that lands
        // after the cancellation is not an approval, and nothing is recorded.
        if Task.isCancelled { return .result(Self.notRunResult()) }

        let keyClass: KeyClass
        do {
            keyClass = try await auth.approve(reason: prepared.reason, requirement: prepared.requirement)
        } catch {
            // A deny that lands after the caller cancelled is not a deny:
            // nothing is recorded and the silence never starts (review 1, I-1).
            if Task.isCancelled { return .result(Self.notRunResult()) }
            return .result(await recordDenial(prepared))
        }
        // An approve the sheet returned after the cancellation is not one
        // either (review 1, I-1): no signature follows it.
        if Task.isCancelled { return .result(Self.notRunResult()) }

        // The sheet is the trust anchor, but the class it answered is checked
        // here: a passcode answer to a biometric requirement, or a biometric
        // answer to a passcode-only requirement, is not an approval.
        let at = clock.now()
        guard Self.satisfies(keyClass, prepared.requirement) else {
            return .result(ApprovalResult(
                outcome: .refused(.wrongKeyClass),
                keyClass: keyClass,
                signature: nil,
                passwordAsPresence: prepared.passwordAsPresence
            ))
        }
        guard let atNanos = Policy.checkedNanos(at), atNanos < prepared.plan.expiresNanos else {
            return .result(Self.refusedResult(.expired))
        }

        let fresh = await recheckSettings(prepared)
        if case let .result(result) = fresh {
            return .result(result)
        }
        return .proceed(ApprovedApproval(prepared: prepared, keyClass: keyClass, at: at))
    }

    /// recordDenial writes the deny and starts the silence through one update.
    private func recordDenial(_ prepared: PreparedApproval) async -> ApprovalResult {
        let now = clock.now()
        let prune = HelperState.clockSane(now, since: prepared.admitted.now)
        let ledgerAt = prune ? now : prepared.admitted.now
        let suppressAt = Policy.checkedNanos(now) != nil ? now : prepared.admitted.now
        let entry = Self.ledgerEntry(plan: prepared.plan, at: ledgerAt, keyClass: Self.requiredKeyClass(prepared.requirement), outcome: "denied", passwordAsPresence: prepared.passwordAsPresence)
        _ = try? await state.update { fresh in
            fresh.limits.end(approved: false, now: suppressAt)
            try? fresh.recordBounded(entry, now: ledgerAt, prune: prune)
        }
        return ApprovalResult(outcome: .denied, keyClass: nil, signature: nil, passwordAsPresence: prepared.passwordAsPresence)
    }

    /// signStage signs the exact message the flag lives in. A signature that
    /// fails records "not_run" and leaves the plan reusable.
    private func signStage(_ approved: ApprovedApproval) async -> Stage<SignedApproval> {
        let message = SignedMessage.bytes(
            id: approved.plan.id,
            sealedSHA256: approved.plan.sealedSHA256,
            passwordAsPresence: approved.passwordAsPresence
        )
        do {
            let signature = try await signer.sign(message, keyClass: approved.keyClass)
            return .proceed(SignedApproval(approved: approved, signature: signature))
        } catch {
            await recordLedger(approved, outcome: "not_run")
            return .result(ApprovalResult(
                outcome: .notRun,
                keyClass: approved.keyClass,
                signature: nil,
                passwordAsPresence: approved.passwordAsPresence
            ))
        }
    }

    /// writeStage re-reads the device, checks the precondition, writes once.
    private func writeStage(_ signed: SignedApproval) async -> ApprovalResult {
        let approved = signed.approved
        let plan = approved.plan
        let current: Facts
        do {
            current = try await tailscale.device(
                plan.step.device,
                token: approved.prepared.fetched.readToken
            )
        } catch {
            await recordLedger(approved, outcome: "not_run")
            return ApprovalResult(
                outcome: .notRun,
                keyClass: approved.keyClass,
                signature: signed.signature,
                passwordAsPresence: approved.passwordAsPresence
            )
        }
        guard PlanParser.projection(current.currentTags) == plan.step.precondition else {
            if let refusal = await recordLedger(approved, outcome: "precondition_failed") {
                return Self.refusedResult(refusal)
            }
            return signed.result(.preconditionFailed)
        }

        // One more cancel re-check before the write token (review 2, I1): a
        // caller that cancelled after the approval gets the same unrecorded
        // notRun — no write token, no POST, no ledger entry, no silence.
        guard !Task.isCancelled else { return Self.notRunResult() }
        // The settings are read fresh once more immediately before the token
        // request (final review F1, M3): off means no tokens, so a switch
        // flipped after the post-sheet check stops the token before it exists.
        if case let .result(result) = await recheckSettings(approved.prepared) { return result }
        let writeToken: String
        do {
            writeToken = try await tailscale.scopedToken(
                clientID: approved.prepared.fetched.credentials.clientID,
                secret: approved.prepared.fetched.credentials.secret,
                scope: TailscaleClient.writeScope,
                tags: [] // keep client's own owner tag (tag:tailkeeper) for tagOwners
            )
        } catch {
            await recordLedger(approved, outcome: "not_run")
            return ApprovalResult(
                outcome: .notRun,
                keyClass: approved.keyClass,
                signature: signed.signature,
                passwordAsPresence: approved.passwordAsPresence
            )
        }
        return await postWrite(signed, writeToken: writeToken)
    }

    /// postWrite writes the in-flight entry, sends the one POST and settles on
    /// the read-back. The in-flight update re-checks the kill switch, the
    /// configuration, the opt-in and the tier floor immediately before the
    /// write (review 4, n-1, review 5, M-3, round 7); a save that fails there
    /// refuses with no key class and no signature (review 4, N-2).
    private func postWrite(_ signed: SignedApproval, writeToken: String) async -> ApprovalResult {
        let approved = signed.approved
        let plan = approved.plan
        let now = clock.now()
        guard let nowNanos = Policy.checkedNanos(now), nowNanos < plan.expiresNanos else {
            return Self.refusedResult(.expired)
        }
        let prune = HelperState.clockSane(now, since: approved.prepared.admitted.now)
        let at = prune ? now : approved.prepared.admitted.now
        let entryAt = max(at, approved.prepared.admitted.now)
        let entry = Self.ledgerEntry(plan: plan, at: entryAt, keyClass: approved.keyClass, outcome: "in_flight", passwordAsPresence: approved.passwordAsPresence)
        do {
            try await state.update { fresh in
                try fresh.requireDecisionStands(approved.prepared.basis)
                try fresh.requireNotPruned(plan)
                try fresh.recordBounded(entry, now: at, prune: prune)
            }
        } catch let refusal as Refusal {
            return Self.refusedResult(refusal)
        } catch {
            return Self.refusedResult(.stateUnsaved)
        }

        let postCheck = clock.now()
        guard let postNanos = Policy.checkedNanos(postCheck), postNanos < plan.expiresNanos else {
            let settled = await settle(
                plan: plan, keyClass: approved.keyClass, signature: signed.signature,
                passwordAsPresence: approved.passwordAsPresence, admittedNow: approved.prepared.admitted.now,
                outcome: .refused(.expired), ledger: "not_run", at: postCheck
            )
            return Self.refusedResult(settled.outcome == .refused(.expired) ? .expired : .stateUnsaved)
        }

        do {
            _ = try await tailscale.setTags(plan.step.device, tags: plan.step.tags, token: writeToken)
        } catch {
            return await settle(
                signed,
                outcome: Self.postFailure(error),
                ledger: Self.postFailureLedger(error)
            )
        }

        let readBack: Facts
        do {
            readBack = try await tailscale.device(plan.step.device, token: writeToken)
        } catch {
            return await settle(signed, outcome: .outcomeUnknown, ledger: "outcome_unknown")
        }

        let applied = readBack.currentTags.sorted() == plan.step.tags
        return await settle(
            signed,
            outcome: applied ? .applied : .outcomeUnknown,
            ledger: applied ? "applied" : "outcome_unknown"
        )
    }

    /// recordLedger appends one outcome entry through an update.
    @discardableResult
    private func recordLedger(_ approved: ApprovedApproval, outcome: String) async -> Refusal? {
        let now = clock.now()
        let prune = HelperState.clockSane(now, since: approved.prepared.admitted.now)
        let at = prune ? now : approved.prepared.admitted.now
        let entryAt = HelperState.isSpending(outcome) ? max(at, approved.prepared.admitted.now) : at
        let entry = Self.ledgerEntry(plan: approved.plan, at: entryAt, keyClass: approved.keyClass, outcome: outcome, passwordAsPresence: approved.passwordAsPresence)
        do {
            try await state.update { fresh in try fresh.recordBounded(entry, now: at, prune: prune) }
            return nil
        } catch let refusal as Refusal {
            return refusal
        } catch {
            return .stateUnsaved
        }
    }

    /// settle is the short form of the settle below, for a signed approval.
    private func settle(_ signed: SignedApproval, outcome: Outcome, ledger: String) async -> ApprovalResult {
        await settle(
            plan: signed.approved.plan, keyClass: signed.approved.keyClass, signature: signed.signature,
            passwordAsPresence: signed.approved.passwordAsPresence, admittedNow: signed.approved.prepared.admitted.now,
            outcome: outcome, ledger: ledger, at: clock.now()
        )
    }

    /// persistAdmission raises the recorded epoch through one update,
    /// compacts redundant legacy rows, and aborts before writing if oversized.
    private func persistAdmission(peerEpoch: Int) async {
        _ = try? await state.update { fresh in
            try fresh.admit(peerEpoch: peerEpoch, minimum: securityEpoch)
            try fresh.compactLegacyEntries()
            try fresh.requireWithinPersistenceBounds()
        }
    }

    /// settle replaces the in-flight entry with the outcome and releases the
    /// popup slot; a late failed save makes the outcome unknown.
    private func settle(
        plan: SealedPlan, keyClass: KeyClass, signature: [UInt8], passwordAsPresence: Bool,
        admittedNow: Date, outcome: Outcome, ledger outcomeText: String, at: Date
    ) async -> ApprovalResult {
        let prune = HelperState.clockSane(at, since: admittedNow)
        let effectiveAt = prune ? at : admittedNow
        let entryAt = max(effectiveAt, admittedNow)
        let entry = Self.ledgerEntry(plan: plan, at: entryAt, keyClass: keyClass, outcome: outcomeText, passwordAsPresence: passwordAsPresence)
        var saved = true
        do {
            try await state.update { fresh in
                try fresh.settleLedger(entry, now: effectiveAt, prune: prune)
                fresh.limits.end(approved: true, now: effectiveAt)
            }
        } catch {
            saved = false
        }
        return ApprovalResult(outcome: saved ? outcome : .outcomeUnknown, keyClass: keyClass, signature: signature, passwordAsPresence: passwordAsPresence)
    }

    private static func ledgerEntry(
        plan: SealedPlan,
        at: Date,
        keyClass: KeyClass,
        outcome: String,
        passwordAsPresence: Bool
    ) -> LedgerEntry {
        LedgerEntry(
            planID: plan.id,
            sealedSHA256Hex: hex(plan.sealedSHA256),
            at: at,
            keyClass: keyClass,
            outcome: outcome,
            passwordAsPresence: passwordAsPresence
        )
    }

    /// The answered class must satisfy the requirement the helper decided.
    private static func satisfies(_ keyClass: KeyClass, _ requirement: Requirement) -> Bool {
        switch requirement {
        case .biometricOnly:
            return keyClass == .biometric
        case .passcodeOnly:
            return keyClass == .passcode
        case .either:
            return true
        }
    }

    private static func requiredKeyClass(_ requirement: Requirement) -> KeyClass {
        requirement == .biometricOnly ? .biometric : .passcode
    }

    /// A 4xx status is a refused write; a 5xx answer, like anything the
    /// transport threw, can mean the request landed, so it is unknown.
    private static func postFailure(_ error: Error) -> Outcome {
        if let tailscaleError = error as? TailscaleError, case let .status(code) = tailscaleError {
            if (500..<600).contains(code) { return .outcomeUnknown }
            return .failed(code)
        }
        return .outcomeUnknown
    }

    private static func postFailureLedger(_ error: Error) -> String {
        if case .failed = postFailure(error) { return "failed" }
        return "outcome_unknown"
    }

    /// The unrecorded notRun a cancelled run returns (ruling B2): no key
    /// class, no signature, no flag; the slot stays spent, nothing is written.
    private static func notRunResult() -> ApprovalResult {
        ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil, passwordAsPresence: false)
    }

    private static func refusedResult(_ refusal: Refusal) -> ApprovalResult {
        ApprovalResult(outcome: .refused(refusal), keyClass: nil, signature: nil)
    }

    private static func failedResult(_ status: Int) -> ApprovalResult {
        ApprovalResult(outcome: .failed(status), keyClass: nil, signature: nil)
    }

    private static func status(of error: Error) -> Int {
        if let tailscaleError = error as? TailscaleError, case let .status(code) = tailscaleError {
            return code
        }
        return 0
    }
}

/// hex is the lowercase hex a ledger entry records the plan digest under. It
/// sits at file scope so the actor stays inside the lint ratchet's type-body
/// limit.
private func hex(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}
