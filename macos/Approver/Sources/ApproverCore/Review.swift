// The helper's own review popup (spec §3, rulings R5 and B1). It is not a
// security boundary: the system sheet is (R3). The sheet shows only what the
// helper fetched for itself or decided, never a name or a tag the plan claims,
// so a stale or hostile plan cannot talk the popup into a gentler change.

import Foundation

/// What the person answered on the helper's own sheet.
public enum ReviewAnswer: Equatable, Sendable {
    case approve
    case deny
    /// The window closed, or the caller cancelled: the run ends notRun.
    case cancelled
}

/// What shows the helper's own sheet (S2b supplies AppKit; tests supply a fake).
public protocol ChangeReviewer: Sendable {
    /// Shows the sheet and waits. Must answer .cancelled when the calling task is cancelled.
    func review(_ sheet: ReviewSheet) async -> ReviewAnswer
}

/// Every line the helper's own popup shows. build is pure: it reads the plan
/// only for the tags it sets and its expiry, and takes everything else from the
/// facts the helper fetched (ruling R2).
public struct ReviewSheet: Equatable, Sendable {
    public static let title = "A change to your tailnet is waiting"
    public static let requester = "Claude Desktop (not verified)"
    public static let unmodelledAlarm = "tailkeeper cannot summarise this change"

    public let deviceName: String
    public let deviceID: String
    public let personalDevice: Bool
    public let tagsNow: [String]
    public let tagsAfter: [String]
    public let added: [String]
    public let removed: [String]
    public let unmodelled: Bool
    public let expires: Date
    /// The sheet that follows: "Touch ID" for .biometricOnly, else the password
    /// or Apple Watch sheet.
    public let sheet: String
    /// Settings.passwordAsPresenceWarning when the decision uses the opt-in.
    public let passwordAsPresenceWarning: String?

    /// build assembles the sheet from the fetched facts and the decision, with
    /// every shown string through Display.sanitise.
    public static func build(
        plan: SealedPlan,
        facts: Facts,
        requirement: Requirement,
        explainerModelled: Bool,
        passwordAsPresence: Bool
    ) -> ReviewSheet {
        let change = Display.tagChange(before: facts.currentTags, after: plan.step.tags)
        return ReviewSheet(
            deviceName: Display.sanitise(facts.deviceName, limit: 64),
            deviceID: Display.sanitise(facts.deviceID),
            personalDevice: facts.userOwned,
            tagsNow: facts.currentTags.map { Display.sanitise($0) }.sorted(),
            tagsAfter: plan.step.tags.map { Display.sanitise($0) }.sorted(),
            added: change.added.map { Display.sanitise($0) },
            removed: change.removed.map { Display.sanitise($0) },
            unmodelled: !explainerModelled,
            expires: plan.expires,
            sheet: requirement == .biometricOnly ? "Touch ID" : "your Mac password or Apple Watch",
            passwordAsPresenceWarning: passwordAsPresence ? Settings.passwordAsPresenceWarning : nil
        )
    }
}
