// The epoch move (ruling B9, slice 2a M6, fixed by review 1, I-2 and final
// review F1, M-2). A new security epoch has a new access group and new key
// tags. The move gates on the previous group, not the current one: a previous
// state present means the move is owed, and a current state only means the
// copies have landed and the cleanup may still be owed. It copies the
// secrets, then writes the current state: when the current group has none the
// moved state is added (configured and the opt-in reset, because Secure
// Enclave keys do not move); when one is already there — a settings write
// landed between a failed move and its retry — the two states are merged, so
// neither ledger is lost. It then always deletes the previous group's secrets
// and keys, and deletes the previous state last, as the marker that the move
// is done. A previous state that is absent but previous secrets or keys that
// are still there — left by an interrupted setup or move — are swept. The
// whole run holds the same exclusive file lock a state update takes, so it
// cannot interleave with another process's settings change. At epoch 1 there
// is no previous group and the move does nothing at all.

import ApproverCore
import Foundation
import Security

/// The lock one epoch move holds for its whole run (review 1, M-7): the same
/// exclusive file lock a state store's update takes. It is passed in, so the
/// wiring hands over the real lock file and a test hands over a fake.
public protocol StateUpdateLock: Sendable {
    /// hold takes the lock for the whole body and releases it afterwards.
    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T
}

extension StateFileLock: StateUpdateLock {
    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T {
        try await withLock(body)
    }
}

/// stateUpdateLock builds the real file lock for a path. The lock type itself
/// stays internal; the wiring only ever needs this one value.
public func stateUpdateLock(path: String) -> StateUpdateLock {
    StateFileLock(path: path)
}

/// What one launch's epoch move did.
public enum MigrationOutcome: Equatable, Sendable {
    case nothingToDo
    case moved(secrets: Int)
}

/// The one-time move from group e(N-1) to group eN.
public enum EpochMigration {
    /// run is called at launch, before any session. Both fakes in the tests
    /// stand in for the real Keychain and Secure Enclave; no test calls a live
    /// shim.
    public static func run(
        api: KeychainAPI,
        keys: KeyAPI,
        teamID: String,
        epoch: Int,
        lock: StateUpdateLock
    ) async throws -> MigrationOutcome {
        guard epoch > 1 else { return .nothingToDo }
        let current = KeychainNames.accessGroup(teamID: teamID, epoch: epoch)
        let previous = KeychainNames.accessGroup(teamID: teamID, epoch: epoch - 1)
        return try await lock.hold {
            try gated(api: api, keys: keys, epoch: epoch, current: current, previous: previous)
        }
    }

    /// gated runs inside the lock. It reads the previous state first: a state
    /// that does not decode throws before anything is copied or deleted, so a
    /// corrupt blob can never cost the helper its ledger.
    static func gated(
        api: KeychainAPI,
        keys: KeyAPI,
        epoch: Int,
        current: String,
        previous: String
    ) throws -> MigrationOutcome {
        guard let oldState = try readState(api: api, group: previous) else {
            try sweep(api: api, keys: keys, epoch: epoch, previous: previous)
            return .nothingToDo
        }
        let secrets = try readSecrets(api: api, group: previous)
        for secret in secrets {
            try KeychainStore.save(
                api: api,
                service: KeychainNames.clientService,
                account: secret.account,
                group: current,
                data: secret.data
            )
        }
        if let currentState = try readState(api: api, group: current) {
            try merge(oldState, into: currentState, api: api, group: current)
        } else {
            var moved = oldState
            moved.configured = false
            moved.passwordAsPresence = false
            try addState(moved, api: api, group: current)
        }
        try sweep(api: api, keys: keys, epoch: epoch, previous: previous)
        try KeychainStore.remove(
            api: api,
            service: KeychainNames.stateService,
            account: KeychainStateStore.account,
            group: previous
        )
        return .moved(secrets: secrets.count)
    }

    /// sweep deletes every previous secret, then both keys of the previous
    /// epoch. An item or key that is already gone is not an error, so the
    /// sweep finishes what an interrupted move or setup left behind.
    private static func sweep(api: KeychainAPI, keys: KeyAPI, epoch: Int, previous: String) throws {
        let secrets = try readSecrets(api: api, group: previous)
        for secret in secrets {
            try KeychainStore.remove(
                api: api,
                service: KeychainNames.clientService,
                account: secret.account,
                group: previous
            )
        }
        for keyClass in [KeyClass.biometric, .passcode] {
            let status = keys.delete(KeyNames.tag(keyClass, epoch: epoch - 1), previous)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError.status(status)
            }
        }
    }

    private static func readState(api: KeychainAPI, group: String) throws -> HelperState? {
        guard let data = try KeychainStore.read(
            api: api,
            service: KeychainNames.stateService,
            account: KeychainStateStore.account,
            group: group
        ) else {
            return nil
        }
        do {
            return try JSONDecoder().decode(HelperState.self, from: data)
        } catch {
            throw KeychainError.undecodable
        }
    }

    /// addState writes the moved state with one SecItemAdd (review 1, I-2): an
    /// item already in the current group means another launch finished the
    /// copy first, and its duplicate status is that success, not an error. A
    /// real save failure throws before anything in the previous group is
    /// deleted, so the next launch retries the whole move.
    private static func addState(_ state: HelperState, api: KeychainAPI, group: String) throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(state)
        } catch {
            throw KeychainError.undecodable
        }
        let query: [String: any Sendable] = [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: KeychainNames.stateService,
            kSecAttrAccount as String: KeychainStateStore.account,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
            kSecValueData as String: data,
        ]
        let status = api.add(query)
        guard status == errSecSuccess || status == errSecDuplicateItem else {
            throw KeychainError.status(status)
        }
    }

    /// merge folds a previous state into the one already in the current group
    /// (final review F1, M-2): a settings write between a failed move and its
    /// retry creates a current state of its own, and keeping that one alone
    /// would lose the previous state's ledger. The ledgers union by plan ID
    /// keeping the more final outcome, the kill switch turns on if either
    /// state had it, the recorded epoch takes the higher, and the limits, the
    /// configured flag and the opt-in stay as the current state has them —
    /// only the current-epoch helper writes the current group, so its state
    /// is the newer of the two. The merged state is written with one update;
    /// a failing write throws before anything in the previous group is
    /// deleted, so the next launch retries the whole move.
    private static func merge(
        _ old: HelperState,
        into current: HelperState,
        api: KeychainAPI,
        group: String
    ) throws {
        var merged = current
        merged.ledger = mergedLedger(current: current.ledger, previous: old.ledger)
        merged.killSwitch = current.killSwitch || old.killSwitch
        merged.highestEpoch = max(current.highestEpoch, old.highestEpoch)
        let data: Data
        do {
            data = try JSONEncoder().encode(merged)
        } catch {
            throw KeychainError.undecodable
        }
        try KeychainStore.save(
            api: api,
            service: KeychainNames.stateService,
            account: KeychainStateStore.account,
            group: group,
            data: data
        )
    }

    /// finality ranks a ledger outcome by how finished the plan is: a plan
    /// that ran, may have run or failed at the device must stay spent
    /// whatever the older state said, while a denial or a run that never
    /// started leaves the plan reusable. Unknown outcomes rank lowest, so a
    /// recognised entry always wins over one this version cannot read.
    private static func finality(of outcome: String) -> Int {
        switch outcome {
        case "applied": return 4
        case "outcome_unknown": return 3
        case "precondition_failed": return 2
        case "in_flight": return 1
        default: return 0
        }
    }

    /// mergedLedger unions both ledgers by plan ID. A plan recorded in both
    /// keeps the entry with the more final outcome; at equal finality the
    /// current state's entry wins, because it was written later.
    private static func mergedLedger(
        current: [LedgerEntry],
        previous: [LedgerEntry]
    ) -> [LedgerEntry] {
        var byPlan: [String: LedgerEntry] = [:]
        var order: [String] = []
        for entry in current {
            if byPlan[entry.planID] == nil {
                order.append(entry.planID)
            }
            byPlan[entry.planID] = entry
        }
        for entry in previous {
            if let kept = byPlan[entry.planID] {
                if finality(of: entry.outcome) > finality(of: kept.outcome) {
                    byPlan[entry.planID] = entry
                }
            } else {
                order.append(entry.planID)
                byPlan[entry.planID] = entry
            }
        }
        return order.compactMap { byPlan[$0] }
    }

    private static func readSecrets(api: KeychainAPI, group: String) throws -> [KeychainItem] {
        let (status, items) = api.copyAll([
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: KeychainNames.clientService,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
        ])
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status)
        }
        return items ?? []
    }
}
