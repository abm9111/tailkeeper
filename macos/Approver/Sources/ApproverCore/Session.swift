// The approval session (spec §3, rulings R1, R5, M5 and R8). The whole flow runs
// over protocols with in-memory fakes: the authenticator, the key, the secret
// store, the state store, the clock and the HTTP transport. The order is fixed:
// parse the bytes, admit the peer, check the limits, read the facts with a
// read-only token, decide the key class, take the popup slot, ask, check the
// answered key class, sign, re-read, request the write token, write the
// in-flight ledger entry, write once, read back, settle and save. The token is a
// local value: it is never stored, logged or returned. The session is an actor,
// so two runs cannot interleave and a second run is refused as busy.

import Foundation

/// What asks the person and names the key class that answered (S2 supplies
/// LocalAuthentication and the Secure Enclave; tests supply a fake).
public protocol Authenticator: Sendable {
    var touchIDAvailable: Bool { get }
    func approve(reason: String, requirement: Requirement) async throws -> KeyClass
}

/// The write client's credentials for one tailnet (S2 supplies the Keychain).
public protocol SecretStore: Sendable {
    func credentials(tailnetID: String) async throws -> (clientID: String, secret: String)
}

/// The helper's saved state (S2 supplies the Keychain).
public protocol StateStore: Sendable {
    func load() async throws -> HelperState
    func save(_ state: HelperState) async throws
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

/// One approval attempt over the protocols above. It is an actor: one popup at a
/// time, and a second run while one is in progress is refused with busy before
/// any prompt.
public actor ApprovalSession {
    private let auth: Authenticator
    private let signer: Signer
    private let secrets: SecretStore
    private let state: StateStore
    private let tailscale: TailscaleClient
    private let clock: Clock
    private var inProgress = false

    public init(
        auth: Authenticator,
        signer: Signer,
        secrets: SecretStore,
        state: StateStore,
        tailscale: TailscaleClient,
        clock: Clock
    ) {
        self.auth = auth
        self.signer = signer
        self.secrets = secrets
        self.state = state
        self.tailscale = tailscale
        self.clock = clock
    }

    /// run carries one sealed plan through the approval session. A refusal
    /// before the prompt records nothing and spends no popup slot; a deny
    /// records "denied" and starts the ten-minute silence; a write is preceded
    /// by an in-flight ledger entry, and a save that fails after the write makes
    /// the outcome unknown.
    public func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        guard !inProgress else { return Self.refusedResult(.busy) }
        inProgress = true
        defer { inProgress = false }

        let plan: SealedPlan
        do {
            plan = try PlanParser.parse(sealed)
        } catch {
            return Self.failedResult(0)
        }

        var helper: HelperState
        do {
            helper = try await state.load()
        } catch {
            return Self.failedResult(0)
        }

        do {
            try helper.admit(peerEpoch: peerEpoch, minimum: securityEpoch)
        } catch {
            return Self.refusedResult(error)
        }
        guard !helper.used(planID: plan.id) else {
            try? await state.save(helper)
            return Self.refusedResult(.alreadyUsed)
        }
        // A plan whose tags are its own pre-image changes nothing: there is no
        // line the sheet could show, so it is refused here, before a token is
        // fetched or a popup slot is spent.
        guard plan.step.tags != plan.step.preImage else {
            try? await state.save(helper)
            return Self.refusedResult(.unsupportedTool)
        }

        let now = clock.now()
        do {
            try helper.limits.check(now: now)
        } catch {
            try? await state.save(helper)
            return Self.refusedResult(error)
        }

        let credentials: (clientID: String, secret: String)
        do {
            credentials = try await secrets.credentials(tailnetID: plan.tailnetID)
        } catch {
            try? await state.save(helper)
            return Self.failedResult(0)
        }

        let readToken: String
        do {
            readToken = try await tailscale.token(
                clientID: credentials.clientID,
                secret: credentials.secret,
                scope: TailscaleClient.readScope,
                tags: []
            )
        } catch {
            try? await state.save(helper)
            return Self.failedResult(Self.status(of: error))
        }

        let facts: Facts
        do {
            facts = try await tailscale.device(plan.step.device, token: readToken)
        } catch {
            try? await state.save(helper)
            return Self.failedResult(Self.status(of: error))
        }

        let decision: Decision
        do {
            decision = try Policy.decide(
                plan: plan,
                facts: facts,
                explainerModelled: explainerModelled,
                touchIDAvailable: auth.touchIDAvailable,
                minAssurance: minAssurance,
                passwordAsPresence: helper.passwordAsPresence,
                now: now
            )
        } catch {
            try? await state.save(helper)
            return Self.refusedResult(error)
        }
        let requirement = decision.requirement
        let passwordAsPresence = decision.passwordAsPresence

        let change = Display.tagChange(before: facts.currentTags, after: plan.step.tags)
        guard let reason = Display.reason(
            deviceName: facts.deviceName,
            deviceID: facts.deviceID,
            added: change.added,
            removed: change.removed
        ) else {
            try? await state.save(helper)
            return Self.refusedResult(.unsupportedTool)
        }

        // The popup slot is taken immediately before the prompt, after every
        // refusal above has been decided, so a refusal spends no slot.
        do {
            try helper.limits.begin(now: now)
        } catch {
            try? await state.save(helper)
            return Self.refusedResult(error)
        }
        guard await save(helper) else {
            helper.limits.end(approved: true, now: now)
            return Self.refusedResult(.stateUnsaved)
        }

        let keyClass: KeyClass
        do {
            keyClass = try await auth.approve(reason: reason, requirement: requirement)
        } catch {
            let at = clock.now()
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: Self.requiredKeyClass(requirement),
                outcome: "denied",
                passwordAsPresence: passwordAsPresence
            ))
            helper.limits.end(approved: false, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .denied,
                keyClass: nil,
                signature: nil,
                passwordAsPresence: passwordAsPresence
            )
        }

        // The sheet is the trust anchor, but the class it answered is checked
        // here: a passcode answer to a biometric requirement is not an approval.
        let at = clock.now()
        guard Self.satisfies(keyClass, requirement) else {
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .refused(.wrongKeyClass),
                keyClass: keyClass,
                signature: nil,
                passwordAsPresence: passwordAsPresence
            )
        }
        guard Policy.nanos(at) < plan.expiresNanos else {
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return Self.refusedResult(.expired)
        }

        let message = SignedMessage.bytes(
            id: plan.id,
            sealedSHA256: plan.sealedSHA256,
            passwordAsPresence: passwordAsPresence
        )
        let signature: [UInt8]
        do {
            signature = try await signer.sign(message, keyClass: keyClass)
        } catch {
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: keyClass,
                outcome: "not_run",
                passwordAsPresence: passwordAsPresence
            ))
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .notRun,
                keyClass: keyClass,
                signature: nil,
                passwordAsPresence: passwordAsPresence
            )
        }

        let current: Facts
        do {
            current = try await tailscale.device(plan.step.device, token: readToken)
        } catch {
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: keyClass,
                outcome: "not_run",
                passwordAsPresence: passwordAsPresence
            ))
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .notRun,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence
            )
        }
        guard PlanParser.projection(current.currentTags) == plan.step.precondition else {
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: keyClass,
                outcome: "precondition_failed",
                passwordAsPresence: passwordAsPresence
            ))
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .preconditionFailed,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence
            )
        }

        let writeToken: String
        do {
            writeToken = try await tailscale.token(
                clientID: credentials.clientID,
                secret: credentials.secret,
                scope: TailscaleClient.writeScope,
                tags: plan.step.tags
            )
        } catch {
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: keyClass,
                outcome: "not_run",
                passwordAsPresence: passwordAsPresence
            ))
            helper.limits.end(approved: true, now: at)
            try? await state.save(helper)
            return ApprovalResult(
                outcome: .notRun,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence
            )
        }

        try? helper.record(Self.ledgerEntry(
            plan: plan,
            at: at,
            keyClass: keyClass,
            outcome: "in_flight",
            passwordAsPresence: passwordAsPresence
        ))
        guard await save(helper) else {
            helper.limits.end(approved: true, now: at)
            return ApprovalResult(
                outcome: .refused(.stateUnsaved),
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence
            )
        }

        do {
            _ = try await tailscale.setTags(plan.step.device, tags: plan.step.tags, token: writeToken)
        } catch {
            return await settle(
                &helper,
                plan: plan,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence,
                outcome: Self.postFailure(error),
                ledger: Self.postFailureLedger(error),
                at: clock.now()
            )
        }

        let readBack: Facts
        do {
            readBack = try await tailscale.device(plan.step.device, token: writeToken)
        } catch {
            return await settle(
                &helper,
                plan: plan,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence,
                outcome: .outcomeUnknown,
                ledger: "outcome_unknown",
                at: clock.now()
            )
        }

        let applied = readBack.currentTags.sorted() == plan.step.tags
        return await settle(
            &helper,
            plan: plan,
            keyClass: keyClass,
            signature: signature,
            passwordAsPresence: passwordAsPresence,
            outcome: applied ? .applied : .outcomeUnknown,
            ledger: applied ? "applied" : "outcome_unknown",
            at: clock.now()
        )
    }

    /// settle replaces the in-flight entry with the outcome, releases the popup
    /// slot and saves. A save that fails after the write makes the outcome
    /// unknown whatever the read-back said.
    private func settle(
        _ helper: inout HelperState,
        plan: SealedPlan,
        keyClass: KeyClass,
        signature: [UInt8],
        passwordAsPresence: Bool,
        outcome: Outcome,
        ledger outcomeText: String,
        at: Date
    ) async -> ApprovalResult {
        if let index = helper.ledger.lastIndex(where: { $0.planID == plan.id && $0.outcome == "in_flight" }) {
            helper.ledger[index] = LedgerEntry(
                planID: plan.id,
                sealedSHA256Hex: helper.ledger[index].sealedSHA256Hex,
                at: at,
                keyClass: keyClass,
                outcome: outcomeText,
                passwordAsPresence: passwordAsPresence
            )
        } else {
            try? helper.record(Self.ledgerEntry(
                plan: plan,
                at: at,
                keyClass: keyClass,
                outcome: outcomeText,
                passwordAsPresence: passwordAsPresence
            ))
        }
        helper.limits.end(approved: true, now: at)
        guard await save(helper) else {
            return ApprovalResult(
                outcome: .outcomeUnknown,
                keyClass: keyClass,
                signature: signature,
                passwordAsPresence: passwordAsPresence
            )
        }
        return ApprovalResult(
            outcome: outcome,
            keyClass: keyClass,
            signature: signature,
            passwordAsPresence: passwordAsPresence
        )
    }

    private func save(_ helper: HelperState) async -> Bool {
        do {
            try await state.save(helper)
            return true
        } catch {
            return false
        }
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

    private static func hex(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }
}
