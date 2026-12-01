// The settings window's model (ruling B8). Every change goes through the
// SettingsSession and the model re-reads the state after each change, so the
// toggles always show what the session actually stored. A weakening change
// shows its warning before the session is called, never after: the confirm
// hook is the dialog the window injects. The model keeps no log of the
// session's steps — the order the session acted in is the fakes' business in
// tests, never the model's (review 2, fix round).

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

/// The settings window's model (ruling B8). confirm is the dialog the window
/// shows before a weakening change: the model calls it before it touches the
/// session and cancels when it answers false.
@MainActor
public final class SettingsModel {
    public static let optInToggleTitle = "Mac password counts as presence"
    public static let changesToggleTitle = "Turn off changes"
    public static let removeTitle = "Remove tailkeeper changes from this Mac"
    /// The Remove alert names what is deleted, what is kept, and what is
    /// reset, before the session is called (ruling B8; review 1, M-5 text).
    public static let removeAlert = "Remove deletes the stored write credential and both approval keys. The kill switch, the approval ledger, the security epoch and the rate limits are kept, and the password-counts-as-presence setting is reset."

    public private(set) var passwordAsPresence = false
    public private(set) var changesEnabled = false
    public private(set) var message = ""

    private let session: SettingsSession
    private let confirm: @MainActor (String) -> Bool

    public init(
        session: SettingsSession,
        confirm: @escaping @MainActor (String) -> Bool = { _ in true }
    ) {
        self.session = session
        self.confirm = confirm
    }

    /// refresh re-reads the state through the session (ruling B8): after every
    /// change, and whenever the window appears.
    public func refresh() async {
        do {
            let current = try await session.current()
            passwordAsPresence = current.passwordAsPresence
            changesEnabled = current.changesEnabled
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
}
