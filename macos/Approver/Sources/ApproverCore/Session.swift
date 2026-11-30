// The approval session (spec §3, rulings R1, R7 and R8). The whole flow runs
// over protocols with in-memory fakes: the authenticator, the key, the secret
// store, the state store, the clock and the HTTP transport. The order is fixed:
// parse the bytes, consult the state, take the popup slot, fetch a token, fetch
// the device, decide the key class, ask, sign, re-read, write once, read back,
// record, release the slot and save the state. The token is a local value: it is
// never stored, logged or returned.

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
/// status.
public enum Outcome: Equatable, Sendable {
    case applied
    case preconditionFailed
    case failed(Int)
    case outcomeUnknown
    case denied
    case refused(Refusal)
}

/// The whole answer the caller records: what happened, which key answered, and
/// the signature over the signed message.
public struct ApprovalResult: Equatable, Sendable {
    public let outcome: Outcome
    public let keyClass: KeyClass?
    public let signature: [UInt8]?

    public init(outcome: Outcome, keyClass: KeyClass?, signature: [UInt8]?) {
        self.outcome = outcome
        self.keyClass = keyClass
        self.signature = signature
    }
}

/// One approval attempt over the protocols above.
public struct ApprovalSession: Sendable {
    private let auth: Authenticator
    private let signer: Signer
    private let secrets: SecretStore
    private let state: StateStore
    private let tailscale: TailscaleClient
    private let clock: Clock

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
    /// before the prompt records nothing; a deny records "denied" and starts the
    /// ten-minute silence, and neither requests a second token nor writes.
    public func run(sealed: [UInt8], explainerModelled: Bool, peerEpoch: Int) async -> ApprovalResult {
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

        guard !helper.killSwitch else {
            return Self.refusedResult(.killSwitchOn)
        }
        do {
            try helper.accept(peerEpoch: peerEpoch, minimum: securityEpoch)
        } catch {
            return Self.refusedResult(error)
        }
        guard !helper.used(planID: plan.id) else {
            try? await state.save(helper)
            return Self.refusedResult(.alreadyUsed)
        }

        let now = clock.now()
        do {
            try helper.limits.begin(now: now)
        } catch {
            try? await state.save(helper)
            return Self.refusedResult(error)
        }

        let credentials: (clientID: String, secret: String)
        do {
            credentials = try await secrets.credentials(tailnetID: plan.tailnetID)
        } catch {
            helper.limits.end(approved: true, now: now)
            try? await state.save(helper)
            return Self.failedResult(0)
        }

        let token: String
        do {
            token = try await tailscale.token(
                clientID: credentials.clientID,
                secret: credentials.secret,
                tags: plan.step.tags
            )
        } catch {
            helper.limits.end(approved: true, now: now)
            try? await state.save(helper)
            return Self.failedResult(Self.status(of: error))
        }

        let facts: Facts
        do {
            facts = try await tailscale.device(plan.step.device, token: token)
        } catch {
            helper.limits.end(approved: true, now: now)
            try? await state.save(helper)
            return Self.failedResult(Self.status(of: error))
        }

        let requirement: Requirement
        do {
            requirement = try Policy.requirement(
                plan: plan,
                facts: facts,
                explainerModelled: explainerModelled,
                touchIDAvailable: auth.touchIDAvailable,
                now: now
            )
        } catch {
            helper.limits.end(approved: true, now: now)
            try? await state.save(helper)
            return Self.refusedResult(error)
        }

        let change = Display.tagChange(before: facts.currentTags, after: plan.step.tags)
        // Task 9 makes reason optional: a plan that changes no tag has nothing to
        // show, so it is refused rather than approved with an empty line.
        guard let reason = Display.reason(
            deviceName: facts.deviceName,
            deviceID: facts.deviceID,
            added: change.added,
            removed: change.removed
        ) else {
            helper.limits.end(approved: true, now: now)
            try? await state.save(helper)
            return Self.refusedResult(.unsupportedTool)
        }

        let keyClass: KeyClass
        do {
            keyClass = try await auth.approve(reason: reason, requirement: requirement)
        } catch {
            try? helper.record(LedgerEntry(
                planID: plan.id,
                sealedSHA256Hex: Self.hex(plan.sealedSHA256),
                at: now,
                keyClass: Self.requiredKeyClass(requirement),
                outcome: "denied"
            ))
            helper.limits.end(approved: false, now: now)
            try? await state.save(helper)
            return ApprovalResult(outcome: .denied, keyClass: nil, signature: nil)
        }

        let message = SignedMessage.bytes(id: plan.id, sealedSHA256: plan.sealedSHA256)
        let signature: [UInt8]
        do {
            signature = try await signer.sign(message, keyClass: keyClass)
        } catch {
            let result = Self.finish(
                .failed(0),
                keyClass: keyClass,
                signature: nil,
                approved: true,
                ledger: "failed",
                plan: plan,
                now: now,
                helper: &helper
            )
            try? await state.save(helper)
            return result
        }

        let current: Facts
        do {
            current = try await tailscale.device(plan.step.device, token: token)
        } catch {
            let result = Self.finish(
                .failed(0),
                keyClass: keyClass,
                signature: signature,
                approved: true,
                ledger: "failed",
                plan: plan,
                now: now,
                helper: &helper
            )
            try? await state.save(helper)
            return result
        }
        guard PlanParser.projection(current.currentTags) == plan.step.precondition else {
            let result = Self.finish(
                .preconditionFailed,
                keyClass: keyClass,
                signature: signature,
                approved: true,
                ledger: "precondition_failed",
                plan: plan,
                now: now,
                helper: &helper
            )
            try? await state.save(helper)
            return result
        }

        do {
            _ = try await tailscale.setTags(plan.step.device, tags: plan.step.tags, token: token)
        } catch {
            let result = Self.finish(
                .failed(Self.status(of: error)),
                keyClass: keyClass,
                signature: signature,
                approved: true,
                ledger: "failed",
                plan: plan,
                now: now,
                helper: &helper
            )
            try? await state.save(helper)
            return result
        }

        let readBack: Facts
        do {
            readBack = try await tailscale.device(plan.step.device, token: token)
        } catch {
            let result = Self.finish(
                .outcomeUnknown,
                keyClass: keyClass,
                signature: signature,
                approved: true,
                ledger: "outcome_unknown",
                plan: plan,
                now: now,
                helper: &helper
            )
            try? await state.save(helper)
            return result
        }

        let applied = readBack.currentTags.sorted() == plan.step.tags
        let result = Self.finish(
            applied ? .applied : .outcomeUnknown,
            keyClass: keyClass,
            signature: signature,
            approved: true,
            ledger: applied ? "applied" : "outcome_unknown",
            plan: plan,
            now: now,
            helper: &helper
        )
        try? await state.save(helper)
        return result
    }

    private static func finish(
        _ outcome: Outcome,
        keyClass: KeyClass?,
        signature: [UInt8]?,
        approved: Bool,
        ledger outcomeText: String?,
        plan: SealedPlan,
        now: Date,
        helper: inout HelperState
    ) -> ApprovalResult {
        if let outcomeText {
            try? helper.record(LedgerEntry(
                planID: plan.id,
                sealedSHA256Hex: hex(plan.sealedSHA256),
                at: now,
                keyClass: keyClass ?? .passcode,
                outcome: outcomeText
            ))
        }
        helper.limits.end(approved: approved, now: now)
        return ApprovalResult(outcome: outcome, keyClass: keyClass, signature: signature)
    }

    private static func requiredKeyClass(_ requirement: Requirement) -> KeyClass {
        requirement == .biometricOnly ? .biometric : .passcode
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
