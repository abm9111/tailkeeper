// The epoch move (ruling B9, slice 2a M6, fixed by review 1, I-2). A new
// security epoch has a new access group and new key tags. The move gates on
// the previous group, not the current one: a previous state present means the
// move is owed, and a current state only means the copies have landed and the
// cleanup may still be owed. It copies the secrets, adds the current state
// only when it is absent, then always deletes the previous group's secrets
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
        if try readState(api: api, group: current) == nil {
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
