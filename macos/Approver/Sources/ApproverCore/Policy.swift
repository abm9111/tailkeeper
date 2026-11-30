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
        // difference need not; an overflow is a lifetime too long, not a trap.
        let (lifetime, overflow) = plan.expiresNanos.subtractingReportingOverflow(plan.createdNanos)
        guard !overflow, lifetime <= maxLifetimeNanos else { throw .lifetimeTooLong }
        guard nanos(now) < plan.expiresNanos else { throw .expired }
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
}
