// The settings window's model (ruling B8). Every change goes through the
// SettingsSession and the model re-reads the state after each change, so the
// toggles always show what the session actually stored. A weakening change
// shows its warning before the session is called, never after: the confirm
// hook is the dialog the window injects.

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
            return "Remove did not finish. Some of the stored credential or the approval keys may remain, and tailkeeper may stay configured. Try Remove again."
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
    /// The Remove alert names what is deleted and what is kept (ruling B8).
    public static let removeAlert = "Remove deletes the stored write credential and both approval keys. The approval history, the security epoch and the rate limits are kept."
    public static let eventWarning = "warning"
    public static let eventSession = "session"
    public static let eventCancelled = "cancelled"

    public private(set) var passwordAsPresence = false
    public private(set) var changesEnabled = false
    public private(set) var message = ""
    /// The order the model acted in: the warning it showed, then the session
    /// call it made. A declined warning never reaches the session.
    public private(set) var events: [String] = []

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
            events.append(Self.eventWarning)
            guard confirm(Settings.passwordAsPresenceWarning) else {
                events.append(Self.eventCancelled)
                await refresh()
                return
            }
        }
        events.append(Self.eventSession)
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
