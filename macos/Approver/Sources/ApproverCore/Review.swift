// The helper's own review popup (spec §3, rulings R5 and B1). It is not a
// security boundary: the system sheet is (R3). The sheet shows only what the
// helper fetched for itself or decided, never a name or a tag the plan claims,
// so a stale or hostile plan cannot talk the popup into a gentler change.

import Foundation

/// What the person answered on the helper's own sheet.
public enum ReviewAnswer: Equatable, Sendable {
    case approve
    case deny
    /// The caller cancelled — Go's cancel frame, the descriptor reaching EOF,
    /// or the calling task being cancelled: the run ends notRun and nothing
    /// is recorded. A window the person closes answers .deny.
    case cancelled
}

/// What shows the helper's own sheet (S2b supplies AppKit; tests supply a fake).
public protocol ChangeReviewer: Sendable {
    /// Shows the sheet and waits. Must answer .cancelled when the calling task is cancelled.
    func review(_ sheet: ReviewSheet) async -> ReviewAnswer
}

/// Every line the helper's own popup shows. build is pure: it reads the plan
/// only for the tags it sets, its expiry and its requester, and takes
/// everything else from the facts the helper fetched (ruling R2).
public struct ReviewSheet: Equatable, Sendable {
    public static let title = "A change to your tailnet is waiting"
    public static let unmodelledAlarm = "tailkeeper cannot summarise this change"
    public static let unnamedClient = "an unnamed client"
    public static let requesterSuffix = " (not verified)"
    /// The sanitise limit for a shown tag: a valid tag reaches 68 characters,
    /// so the 64-character name cap would cut two long tags into the same
    /// "..." line (review 1, M-3).
    public static let tagLimit = 80

    public let deviceName: String
    public let deviceID: String
    public let personalDevice: Bool
    public let tagsNow: [String]
    public let tagsAfter: [String]
    public let added: [String]
    public let removed: [String]
    public let unmodelled: Bool
    public let expires: Date
    /// The signed plan's client, sanitised, followed by " (not verified)":
    /// the helper cannot verify the calling chain, so the sheet never claims
    /// it did (review 1, M-1, ruling R5).
    public let requester: String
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
            tagsNow: facts.currentTags.map { Display.sanitise($0, limit: Self.tagLimit) }.sorted(),
            tagsAfter: plan.step.tags.map { Display.sanitise($0, limit: Self.tagLimit) }.sorted(),
            // The lists sort after the sanitising, so the sheet's order is the
            // sanitised order: an escape sorts before the letter the raw
            // control byte sorted after (review 4, D-I5).
            added: change.added.map { Display.sanitise($0, limit: Self.tagLimit) }.sorted(),
            removed: change.removed.map { Display.sanitise($0, limit: Self.tagLimit) }.sorted(),
            unmodelled: !explainerModelled,
            expires: plan.expires,
            requester: requesterText(plan.requester.client),
            sheet: requirement == .biometricOnly ? "Touch ID" : "your Mac password or Apple Watch",
            passwordAsPresenceWarning: passwordAsPresence ? Settings.passwordAsPresenceWarning : nil
        )
    }

    /// requesterText names the signed plan's client, sanitised at the
    /// 64-character cap, and never claims verification. A plan with no client
    /// names no one.
    public static func requesterText(_ client: String) -> String {
        let shown = client.isEmpty ? unnamedClient : Display.sanitise(client, limit: 64)
        return shown + requesterSuffix
    }
}
