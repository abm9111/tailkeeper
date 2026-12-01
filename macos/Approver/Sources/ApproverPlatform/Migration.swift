// The epoch move (ruling B9, slice 2a M6). A new security epoch has a new
// access group and new key tags, so a helper that has just moved up copies the
// saved state and every write client from the previous group into the current
// one, marks setup needed because a Secure Enclave key cannot move, and only
// then deletes the old items and keys. The state is written last: a copy that
// stopped early leaves no state in the current group, so the next launch runs
// the move again, and a failed copy deletes nothing. At epoch 1 there is no
// previous group and the move does nothing.

import ApproverCore
import Foundation
import Security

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
        epoch: Int
    ) throws -> MigrationOutcome {
        guard epoch > 1 else { return .nothingToDo }
        let current = KeychainNames.accessGroup(teamID: teamID, epoch: epoch)
        let previous = KeychainNames.accessGroup(teamID: teamID, epoch: epoch - 1)
        if try readState(api: api, group: current) != nil { return .nothingToDo }
        guard let oldState = try readState(api: api, group: previous) else { return .nothingToDo }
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
        var moved = oldState
        moved.configured = false
        try saveState(moved, api: api, group: current)
        for secret in secrets {
            try KeychainStore.remove(
                api: api,
                service: KeychainNames.clientService,
                account: secret.account,
                group: previous
            )
        }
        try KeychainStore.remove(
            api: api,
            service: KeychainNames.stateService,
            account: KeychainStateStore.account,
            group: previous
        )
        for keyClass in [KeyClass.biometric, .passcode] {
            let status = keys.delete(KeyNames.tag(keyClass, epoch: epoch - 1), previous)
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError.status(status)
            }
        }
        return .moved(secrets: secrets.count)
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

    private static func saveState(_ state: HelperState, api: KeychainAPI, group: String) throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(state)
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
