// The settings that weaken the helper (rulings R5, R7 and S5). Turning the
// password-as-presence opt-in on, or turning changes back on after the kill
// switch, needs device-owner authentication first; turning either one off never
// asks. Any change to the tier floor asks, in either direction (round 7). The
// opt-in and the floor live in the helper's Keychain state, never in a file an
// agent can write, and the window that calls this type is S2b.

import Foundation

/// The system authentication the settings window uses (S2b supplies
/// LocalAuthentication; tests supply a fake).
public protocol OwnerAuthenticator: Sendable {
    func authenticateOwner(reason: String) async throws
}

/// What Remove deletes (S2b supplies the Keychain and the Secure Enclave;
/// tests supply a fake).
public protocol Remover: Sendable {
    func removeAll() async throws
}

/// Why a settings change did not happen.
public enum SettingsError: Error, Equatable {
    case notAuthenticated
    case stateUnavailable
    case stateUnsaved
    /// removeIncomplete is a Remove that did not finish (review 1, M-5):
    /// either the remover stopped part way — the secrets are deleted and the
    /// keys may remain — or the tombstone could not be saved after the remover
    /// ran. The helper never reads it as a clean remove or as a change that
    /// never happened, and Remove stays repeatable.
    case removeIncomplete
}

/// The texts the settings window shows and the system sheet carries. The
/// warning is part of the reason verbatim, so the owner reads what the opt-in
/// means before the sheet accepts a fingerprint or password.
public enum Settings {
    public static let passwordAsPresenceWarning = "Anyone who knows or phishes this Mac's password can then approve widening and irreversible changes."
    public static let enablePasswordAsPresenceReason = "turn on: the Mac password counts as presence on this Mac. " + Settings.passwordAsPresenceWarning
    public static let enableChangesReason = "turn changes back on"
    public static let removeReason = "remove tailkeeper changes from this Mac"

    /// tierFloorReason names the floor the owner is moving to and what it does,
    /// so the system sheet for a raise and for a removal read differently.
    public static func tierFloorReason(for floor: TierFloor?) -> String {
        switch floor {
        case nil:
            return "remove the tier floor: changes no longer always need presence on this Mac"
        case .escalation:
            return "set the tier floor: escalation and irreversible changes always need presence on this Mac"
        case .reversible:
            return "set the tier floor: every change always needs presence on this Mac"
        case .irreversible:
            return "set the tier floor: irreversible changes always need presence on this Mac"
        }
    }
}

/// One settings change over the helper's saved state. It is an actor so two
/// changes cannot interleave. A weakening change asks the owner first and only
/// then applies one update; it never loads before the sheet, so a read cannot
/// decide to skip it. The tier floor is the exception that asks in both
/// directions; every other strengthening change applies one update without
/// asking.
/// The update mutates only the field this change owns, so a concurrent approval
/// session's ledger entry or epoch is never overwritten with a stale copy
/// (review 1, I-1).
public actor SettingsSession {
    private let owner: OwnerAuthenticator
    private let state: StateStore
    private let remover: Remover

    public init(owner: OwnerAuthenticator, state: StateStore, remover: Remover) {
        self.owner = owner
        self.state = state
        self.remover = remover
    }

    /// remove is B8: the owner authenticates, every stored secret and both keys
    /// go, and only then does the state update leave the tombstone. A remover
    /// that fails part way, and a tombstone that cannot be saved after the
    /// remover ran, both throw removeIncomplete (review 1, M-5): the removal
    /// did not finish, whatever part of it already happened, and the window
    /// must not read either as "nothing was changed". The state is touched
    /// only after the remover succeeded, so a failed removal leaves the helper
    /// configured, and Remove is repeatable.
    public func remove() async throws(SettingsError) {
        try await authenticate(Settings.removeReason)
        do {
            try await remover.removeAll()
        } catch {
            throw .removeIncomplete
        }
        do {
            try await change { helper in
                helper.tombstone()
            }
        } catch {
            throw .removeIncomplete
        }
    }

    public func setPasswordAsPresence(_ on: Bool) async throws(SettingsError) {
        if on {
            try await authenticate(Settings.enablePasswordAsPresenceReason)
        }
        try await change { helper in
            helper.passwordAsPresence = on
        }
    }

    /// setTierFloor always asks the owner first, whichever way the floor
    /// moves (round 7). The actor never loads the state before the sheet, so it
    /// cannot tell a strengthening from a weakening, and a read must not be
    /// able to decide to skip the sheet. Then one update writes the one field.
    public func setTierFloor(_ floor: TierFloor?) async throws(SettingsError) {
        try await authenticate(Settings.tierFloorReason(for: floor))
        try await change { helper in
            helper.tierFloor = floor
        }
    }

    /// setChangesEnabled takes the positive flag: true turns changes back on
    /// (kill switch off) and is the weakening change; false turns them off.
    public func setChangesEnabled(_ on: Bool) async throws(SettingsError) {
        if on {
            try await authenticate(Settings.enableChangesReason)
        }
        try await change { helper in
            helper.killSwitch = !on
        }
    }

    /// current is what the settings window shows. configured is part of it
    /// because the floor warning means something only for a configured helper:
    /// before setup there are no approvals to refuse.
    public func current() async throws(SettingsError) -> (
        passwordAsPresence: Bool,
        changesEnabled: Bool,
        tierFloor: TierFloor?,
        configured: Bool
    ) {
        let helper = try await load()
        return (
            passwordAsPresence: helper.passwordAsPresence,
            changesEnabled: !helper.killSwitch,
            tierFloor: helper.tierFloor,
            configured: helper.configured
        )
    }

    private func authenticate(_ reason: String) async throws(SettingsError) {
        do {
            try await owner.authenticateOwner(reason: reason)
        } catch {
            throw .notAuthenticated
        }
    }

    /// change applies one field through the store's atomic update. A store that
    /// cannot be read is unavailable; one that reads but cannot be saved is
    /// unsaved. Telling them apart costs one read only on the error path, after
    /// any authentication.
    private func change(_ transform: @escaping @Sendable (inout HelperState) -> Void) async throws(SettingsError) {
        do {
            try await state.update { helper in
                transform(&helper)
            }
        } catch {
            do {
                _ = try await state.load()
            } catch {
                throw .stateUnavailable
            }
            throw .stateUnsaved
        }
    }

    private func load() async throws(SettingsError) -> HelperState {
        do {
            return try await state.load()
        } catch {
            throw .stateUnavailable
        }
    }
}
