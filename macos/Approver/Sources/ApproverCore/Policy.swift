// The key-class decision (ruling R7 and R8). It is made from what the helper
// fetched itself: the plan's pre_image is never trusted as the device's state,
// because that is how a stale plan would get a weaker key class than the change
// now needs.

import Foundation

/// The two key classes the helper can ask for, and the assurance each carries.
public enum KeyClass: String, Sendable, Codable {
    case biometric
    case passcode

    public var assurance: String {
        self == .biometric ? "presence" : "session"
    }
}

/// What the helper must require of the approval.
public enum Requirement: Equatable, Sendable {
    case biometricOnly
    case either
    case passcodeOnly
}

/// The minimum assurance the plan's tier requires (SEC-001, ruling S2). Go
/// computes it with gate.MinAssurance and sends it in the approve body.
public enum Assurance: String, Sendable, Codable {
    case presence
    case session
}

/// What the helper will ask for, and what an approval will mean (S2): the
/// passwordAsPresence flag is true only when the owner's opt-in let a Mac
/// password satisfy a presence tier on this Mac.
public struct Decision: Equatable, Sendable {
    public let requirement: Requirement
    public let passwordAsPresence: Bool

    public init(requirement: Requirement, passwordAsPresence: Bool) {
        self.requirement = requirement
        self.passwordAsPresence = passwordAsPresence
    }
}

/// What the helper fetched about the device, never what the plan says about it.
public struct Facts: Equatable, Sendable {
    public let currentTags: [String]
    public let userOwned: Bool
    public let deviceName: String
    public let deviceID: String

    public init(currentTags: [String], userOwned: Bool, deviceName: String, deviceID: String) {
        self.currentTags = currentTags
        self.userOwned = userOwned
        self.deviceName = deviceName
        self.deviceID = deviceID
    }
}

/// Why the helper will not ask for an approval at all.
public enum Refusal: Error, Equatable {
    case unsupportedTool
    case lifetimeTooLong
    case expired
    case preconditionDrift
    case killSwitchOn
    case rateLimited(until: Date)
    case suppressedAfterDeny(until: Date)
    case dailyCap
    case busy
    case alreadyUsed
    case epochTooOld
    case notConfigured
    case wrongKeyClass
    case stateUnsaved
    case presenceUnavailable
    /// tierFloorRaised is the owner changing the helper-side tier floor, in
    /// either direction, between the decision and the write, so that the
    /// minimum the floor now gives is not the one the decision was made under:
    /// no write follows it. The case name is older than the rule and says
    /// "raised"; a lowered floor refuses under it too. The wire carries it as
    /// presence_unavailable; Go has no separate name for it.
    case tierFloorRaised
    /// A setup step the helper refused (ruling C9). The wire carries each
    /// SetupRefusal under its own name, so Go can say which step failed; the
    /// names are Messages.setupRefusalName.
    case setup(SetupRefusal)
}

/// The decision and its outright refusals.
public enum Policy {
    public static let maxLifetimeNanos: Int64 = 24 * 3600 * 1_000_000_000

    /// decide applies ruling S2 and R8 in the order the refusal list gives: a
    /// lifetime over a day, an expired plan and a precondition that no longer
    /// matches are refused before biometry is considered. With usable biometry
    /// a presence tier forces the biometric key and the opt-in is ignored; the
    /// session tier keeps S1's rules. Without usable biometry a presence tier
    /// refuses unless the owner's opt-in lets the Mac password count, in which
    /// case the decision carries passwordAsPresence = true; the session tier is
    /// passcode only and never flagged.
    public static func decide(
        plan: SealedPlan,
        facts: Facts,
        explainerModelled: Bool,
        touchIDAvailable: Bool,
        minAssurance: Assurance,
        passwordAsPresence: Bool,
        now: Date
    ) throws(Refusal) -> Decision {
        // Checked: both timestamps parse within Int64 nanoseconds, but their
        // difference need not; an overflow, a negative lifetime, an unrepresentable
        // clock date, or an expiry more than 24 h past now is a lifetime too long.
        let (lifetime, overflow) = plan.expiresNanos.subtractingReportingOverflow(plan.createdNanos)
        guard !overflow, lifetime >= 0, lifetime <= maxLifetimeNanos else { throw .lifetimeTooLong }
        guard let nowNanos = checkedNanos(now) else { throw .lifetimeTooLong }
        guard nowNanos < plan.expiresNanos else { throw .expired }
        let (remaining, remOverflow) = plan.expiresNanos.subtractingReportingOverflow(nowNanos)
        guard !remOverflow, remaining <= maxLifetimeNanos else { throw .lifetimeTooLong }
        guard PlanParser.projection(facts.currentTags) == plan.step.precondition else {
            throw .preconditionDrift
        }
        guard touchIDAvailable else {
            guard minAssurance == .session else {
                guard passwordAsPresence else { throw .presenceUnavailable }
                return Decision(requirement: .passcodeOnly, passwordAsPresence: true)
            }
            return Decision(requirement: .passcodeOnly, passwordAsPresence: false)
        }
        guard minAssurance == .session else {
            return Decision(requirement: .biometricOnly, passwordAsPresence: false)
        }
        let added = Set(plan.step.tags).subtracting(Set(facts.currentTags))
        if !added.isEmpty {
            return Decision(requirement: .biometricOnly, passwordAsPresence: false)
        }
        if facts.userOwned {
            return Decision(requirement: .biometricOnly, passwordAsPresence: false)
        }
        if !explainerModelled {
            return Decision(requirement: .biometricOnly, passwordAsPresence: false)
        }
        if stricterTier(plan) >= tierRank("escalation") {
            return Decision(requirement: .biometricOnly, passwordAsPresence: false)
        }
        return Decision(requirement: .either, passwordAsPresence: false)
    }

    /// effectiveMinimum is the minimum assurance the decision runs under: the
    /// helper-side floor wins over the caller's. A plan is ranked by its label
    /// or by what the helper itself fetched, whichever is stricter: the labels
    /// are the caller's words (the plan digest is an unkeyed hash), so they can
    /// raise the rank but never lower it below what the facts show. A plan that
    /// adds a tag the device does not carry now ranks at least escalation, so a
    /// forged "reversible" label cannot hide it. When a floor is set and that
    /// rank is at or above it, the minimum is presence, the stricter assurance,
    /// whatever the caller sent; otherwise the caller's minimum stands. A
    /// caller can only ever keep the minimum or have it raised. An unknown tier
    /// ranks 2, so it fails closed and meets every floor.
    ///
    /// Irreversible cannot be derived from facts: no fetched fact says a change
    /// is irreversible, so that rank comes from the label alone. On a Mac
    /// without Touch ID only the reversible floor ("Every change") binds a
    /// caller that mislabels an irreversible plan.
    public static func effectiveMinimum(
        plan: SealedPlan,
        facts: Facts,
        floor: TierFloor?,
        callerMinimum: Assurance
    ) -> Assurance {
        guard let floor, rank(plan, facts: facts) >= tierRank(floor.rawValue) else { return callerMinimum }
        return .presence
    }

    /// The rank a plan holds under the floor: its stricter label, or the
    /// escalation rank when it adds a tag the device does not have now.
    private static func rank(_ plan: SealedPlan, facts: Facts) -> Int {
        let adds = !Set(plan.step.tags).subtracting(Set(facts.currentTags)).isEmpty
        let factRank = tierRank(adds ? "escalation" : "reversible")
        return max(stricterTier(plan), factRank)
    }

    /// The plan's tier and the step's tier, whichever is stricter. The parser
    /// refuses an unknown tier, so an unknown rank here is a fail-closed 2.
    private static func stricterTier(_ plan: SealedPlan) -> Int {
        max(tierRank(plan.effectiveTier), tierRank(plan.step.tier))
    }

    private static func tierRank(_ tier: String) -> Int {
        switch tier {
        case "reversible":
            return 0
        case "escalation":
            return 1
        case "irreversible":
            return 2
        default:
            return 2
        }
    }

    /// nanos converts a clock reading to the integer scale the plan uses.
    public static func nanos(_ date: Date) -> Int64 {
        let seconds = date.timeIntervalSince1970
        let whole = Int64(seconds.rounded(.down))
        return whole * 1_000_000_000 + Int64(((seconds - Double(whole)) * 1_000_000_000).rounded())
    }

    /// checkedNanos returns nil instead of trapping on non-finite or out-of-range
    /// clock readings whose nanosecond timestamp does not fit in Int64.
    public static func checkedNanos(_ date: Date) -> Int64? {
        let seconds = date.timeIntervalSince1970
        guard seconds.isFinite else { return nil }
        let floored = seconds.rounded(.down)
        guard let whole = Int64(exactly: floored) else { return nil }
        let (wholeNanos, mulOverflow) = whole.multipliedReportingOverflow(by: 1_000_000_000)
        guard !mulOverflow else { return nil }
        let frac = ((seconds - floored) * 1_000_000_000).rounded()
        guard let fracNanos = Int64(exactly: frac) else { return nil }
        let (total, addOverflow) = wholeNanos.addingReportingOverflow(fracNanos)
        guard !addOverflow else { return nil }
        return total
    }
}

/// What one decision stood on: the plan, whether the opt-in let a Mac password
/// count, the minimum the caller sent and the minimum the decision used after
/// the helper-side floor, and the facts the decision used. A fresh state is
/// held against it before any write: the recheck applies the fresh floor to
/// the same plan and the same facts.
struct DecisionBasis: Sendable {
    let plan: SealedPlan
    let facts: Facts
    let passwordAsPresence: Bool
    let callerMinimum: Assurance
    let minimum: Assurance
}

extension HelperState {
    /// requireDecisionStands is the fresh-state check an approval makes after
    /// the sheet and again immediately before the write: the kill switch is
    /// off, the helper is configured, an opt-in the decision used is still on
    /// (review 4, n-2), and the minimum the helper-side floor now gives is the
    /// one the decision was made under. No write happens under a floor
    /// different from the one the decision stood on (round 7): a floor that
    /// changed the minimum while the sheet was up, whether it was raised or
    /// lowered, refuses with tierFloorRaised.
    func requireDecisionStands(_ basis: DecisionBasis) throws(Refusal) {
        guard !killSwitch else { throw .killSwitchOn }
        guard configured else { throw .notConfigured }
        if basis.passwordAsPresence, !passwordAsPresence { throw .presenceUnavailable }
        let now = Policy.effectiveMinimum(plan: basis.plan, facts: basis.facts, floor: tierFloor, callerMinimum: basis.callerMinimum)
        guard now == basis.minimum else { throw .tierFloorRaised }
    }
}
