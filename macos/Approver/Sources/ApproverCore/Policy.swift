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
}

/// The decision and its outright refusals.
public enum Policy {
    public static let maxLifetime: TimeInterval = 24 * 3600

    /// requirement applies ruling R8 in the order the refusal list gives: a
    /// lifetime over a day, an expired plan and a precondition that no longer
    /// matches are refused; then no Touch ID means passcode only; then an added
    /// tag, a user-owned device, an unmodelled change or an escalation tier needs
    /// the biometric key; only a narrowing of a modelled reversible plan on a
    /// tagged device accepts either.
    public static func requirement(
        plan: SealedPlan,
        facts: Facts,
        explainerModelled: Bool,
        touchIDAvailable: Bool,
        now: Date
    ) throws(Refusal) -> Requirement {
        let lifetime = plan.expires.timeIntervalSince(plan.created)
        guard lifetime <= maxLifetime else { throw .lifetimeTooLong }
        guard now < plan.expires else { throw .expired }
        guard PlanParser.projection(facts.currentTags) == plan.step.precondition else {
            throw .preconditionDrift
        }
        guard touchIDAvailable else { return .passcodeOnly }
        let added = Set(plan.step.tags).subtracting(Set(facts.currentTags))
        if !added.isEmpty { return .biometricOnly }
        if facts.userOwned { return .biometricOnly }
        if !explainerModelled { return .biometricOnly }
        if plan.effectiveTier == "escalation" || plan.effectiveTier == "irreversible" {
            return .biometricOnly
        }
        return .either
    }
}
