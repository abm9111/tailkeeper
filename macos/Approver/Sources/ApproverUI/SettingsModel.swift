// The settings window's model (ruling B8). Every change goes through the
// SettingsSession and the model re-reads the state after each change, so the
// toggles always show what the session actually stored. A weakening change
// shows its warning before the session is called, never after: the confirm
// hook is the dialog the window injects. The model keeps no log of the
// session's steps — the order the session acted in is the fakes' business in
// tests, never the model's (review 2, fix round). The tier floor control and
// its warning line live here too (round 7): the window only shows what the
// model says.

import ApproverCore
import Foundation

/// The plain message for every settings error (ruling B8). An error never
/// leaks a Keychain status or an internal name.
public enum SettingsMessage {
    public static let allErrors: [SettingsError] = [
        .notAuthenticated, .stateUnavailable, .stateUnsaved, .removeIncomplete,
    ]

    public static func text(for error: SettingsError) -> String {
        switch error {
        case .notAuthenticated:
            return "This Mac's owner did not confirm the change. Nothing was changed."
        case .stateUnavailable:
            return "tailkeeper could not read its saved settings. Nothing was changed."
        case .stateUnsaved:
            return "tailkeeper could not save the change. Nothing was changed."
        case .removeIncomplete:
            return "Remove did not finish. Run it again."
        }
    }
}

/// The three tier floor choices the window offers (round 7), in the order the
/// control lists them. Each maps to the floor the session stores: nil is no
/// floor, the default. A floor of irreversible only is a valid stored value
/// the window does not offer, so it has no choice here.
public enum FloorChoice: CaseIterable, Equatable, Sendable {
    case noFloor
    case escalationAndIrreversible
    case everyChange

    public var label: String {
        switch self {
        case .noFloor: return "None (default)"
        case .escalationAndIrreversible: return "Escalation and irreversible"
        case .everyChange: return "Every change"
        }
    }

    public var floor: TierFloor? {
        switch self {
        case .noFloor: return nil
        case .escalationAndIrreversible: return .escalation
        case .everyChange: return .reversible
        }
    }

    /// The choice that shows a stored floor, or nil for a floor the window
    /// does not offer.
    public init?(floor: TierFloor?) {
        guard let choice = Self.allCases.first(where: { $0.floor == floor }) else { return nil }
        self = choice
    }
}

/// The settings window's model (ruling B8). confirm is the dialog the window
/// shows before a weakening change: the model calls it before it touches the
/// session and cancels when it answers false.
@MainActor
public final class SettingsModel {
    public static let optInToggleTitle = "Mac password counts as presence"
    public static let changesToggleTitle = "Turn off changes"
    public static let removeTitle = "Remove tailkeeper changes from this Mac"
    public static let floorTitle = "Require Touch ID for:"
    /// The line the window shows when the floor and this Mac cannot both be
    /// met: every approval the floor covers would be refused.
    public static let floorWarning = "Approvals will be refused until Touch ID is usable or the Mac password opt-in is on."
    /// The Remove alert names what is deleted, what is kept, and what is
    /// reset, before the session is called (ruling B8; review 1, M-5 text).
    public static let removeAlert = "Remove deletes the stored write credential and both approval keys. The kill switch, the approval ledger, the security epoch and the rate limits are kept, and the password-counts-as-presence setting is reset."

    public private(set) var passwordAsPresence = false
    public private(set) var changesEnabled = false
    public private(set) var tierFloor: TierFloor?
    public private(set) var touchIDUsable = false
    public private(set) var message = ""

    private let session: SettingsSession
    private let probeTouchID: @MainActor () -> Bool
    private let confirm: @MainActor (String) -> Bool

    /// probeTouchID answers whether this Mac can use Touch ID for an approval
    /// right now, the same question the key-class decision asks. The wiring
    /// supplies the live answer and tests a fixed one.
    public init(
        session: SettingsSession,
        probeTouchID: @escaping @MainActor () -> Bool,
        confirm: @escaping @MainActor (String) -> Bool = { _ in true }
    ) {
        self.session = session
        self.probeTouchID = probeTouchID
        self.confirm = confirm
    }

    /// The choice that shows the stored floor, or nil for a stored floor the
    /// window does not offer (irreversible only).
    public var floorChoice: FloorChoice? {
        FloorChoice(floor: tierFloor)
    }

    /// floorWarning is the line the window shows, or nil. It shows only when
    /// all three hold: the floor requires presence for at least one tier (any
    /// floor does), this Mac has no usable Touch ID, and the password opt-in
    /// is off. Then nothing the floor covers can be approved.
    public var floorWarning: String? {
        guard tierFloor != nil, !touchIDUsable, !passwordAsPresence else { return nil }
        return Self.floorWarning
    }

    /// refresh re-reads the state through the session (ruling B8): after every
    /// change, and whenever the window appears.
    public func refresh() async {
        do {
            let current = try await session.current()
            passwordAsPresence = current.passwordAsPresence
            changesEnabled = current.changesEnabled
            tierFloor = current.tierFloor
            touchIDUsable = probeTouchID()
        } catch {
            message = SettingsMessage.text(for: error)
        }
    }

    public func setPasswordAsPresence(_ on: Bool) async {
        if on {
            guard confirm(Settings.passwordAsPresenceWarning) else {
                await refresh()
                return
            }
        }
        do {
            try await session.setPasswordAsPresence(on)
            message = on ? Settings.passwordAsPresenceWarning : Self.optInOffMessage
        } catch {
            message = SettingsMessage.text(for: error)
        }
        await refresh()
    }

    public func setChangesEnabled(_ on: Bool) async {
        do {
            try await session.setChangesEnabled(on)
            message = on ? Self.changesOnMessage : Self.changesOffMessage
        } catch {
            message = SettingsMessage.text(for: error)
        }
        await refresh()
    }

    /// setTierFloor needs no dialog of the model's own: the session asks the
    /// owner for every floor change, in either direction.
    public func setTierFloor(_ choice: FloorChoice) async {
        do {
            try await session.setTierFloor(choice.floor)
            message = Self.floorMessage(choice)
        } catch {
            message = SettingsMessage.text(for: error)
        }
        await refresh()
    }

    public func remove() async {
        do {
            try await session.remove()
            message = Self.removedMessage
        } catch {
            message = SettingsMessage.text(for: error)
        }
        await refresh()
    }

    public static let optInOffMessage = "The Mac password no longer counts as presence on this Mac."
    public static let changesOnMessage = "Changes are on again. tailkeeper asks before every change."
    public static let changesOffMessage = "Changes are off. tailkeeper will not approve anything."
    public static let removedMessage = "tailkeeper's changes are removed from this Mac."

    public static func floorMessage(_ choice: FloorChoice) -> String {
        "\(floorTitle) \(choice.label)."
    }
}
