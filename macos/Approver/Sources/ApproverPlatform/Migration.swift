// The epoch move (ruling B9, slice 2a M6, fixed by review 1 I-2, final review
// F1 M-2 and agy review I-2). A new security epoch has a new access group and
// new key tags. The move gates on the previous group, not the current one: a
// previous state present means the move is owed, and a current state only
// means a tombstone, a settings write or an earlier copy has landed and the
// cleanup may still be owed. It reads the current state first: when the
// current group holds a tombstone (configured == false), no secrets are
// copied into it; otherwise the secrets move, then the current state is
// written (added unconfigured with the opt-in reset when absent, or merged
// with the previous state when present so neither ledger, kill switch, epoch
// nor rate-limit state is lost). The tier floor is a strengthening, so the
// move keeps it: an added state carries the previous floor, and a merge takes
// the stricter of the two. The moved state holds no public keys: the Secure
// Enclave keys they name do not move, so setup creates and stores new ones.
// It then always deletes the previous group's secrets and keys, and deletes
// the previous state last, as the marker that the move is done. A previous
// state that is absent while previous secrets or keys remain is swept. The
// whole run holds the same exclusive file lock a state update takes. At epoch
// 1 there is no previous group and the move does nothing at all.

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

    /// gated runs inside the lock. It reads the current and previous states
    /// first: a state that does not decode throws before anything is copied or
    /// deleted, so a corrupt blob can never cost the helper its ledger. When
    /// the current group already holds a tombstone (configured == false), no
    /// secret is copied into it — Remove or an earlier move already settled
    /// the current group — while the previous state is still merged in and the
    /// previous group is swept (agy review I-2).
    static func gated(
        api: KeychainAPI,
        keys: KeyAPI,
        epoch: Int,
        current: String,
        previous: String
    ) throws -> MigrationOutcome {
        let currentState = try readState(api: api, group: current)
        guard let oldState = try readState(api: api, group: previous) else {
            try sweep(api: api, keys: keys, epoch: epoch, previous: previous)
            return .nothingToDo
        }
        let copiedCount: Int
        if let currentState, !currentState.configured {
            copiedCount = 0
        } else {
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
            copiedCount = secrets.count
        }
        if let currentState {
            try merge(oldState, into: currentState, api: api, group: current)
        } else {
            var moved = oldState
            moved.configured = false
            moved.passwordAsPresence = false
            moved.publicKeys = []
            try addState(moved, api: api, group: current)
        }
        try sweep(api: api, keys: keys, epoch: epoch, previous: previous)
        try KeychainStore.remove(
            api: api,
            service: KeychainNames.stateService,
            account: KeychainStateStore.account,
            group: previous
        )
        return .moved(secrets: copiedCount)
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
    /// (final review F1 M-2, agy review I-2): a settings write or Remove
    /// between a failed move and its retry creates a current state of its own,
    /// and keeping that one alone would lose the previous state's ledger and
    /// limits. The ledgers union by plan ID keeping the most final outcome,
    /// the kill switch turns on if either state had it, the recorded epoch
    /// takes the higher, the limits merge their popup windows and later deny
    /// silence, the tier floor takes the stricter of the two (nil is the least
    /// strict, so a move never weakens it), and the configured flag and opt-in
    /// stay as the current state has them. The merged state is written with
    /// one update; a failing write throws before anything in the previous
    /// group is deleted, so the next launch retries the whole move.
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
        merged.limits = current.limits.merged(with: old.limits)
        merged.tierFloor = TierFloor.stricter(current.tierFloor, old.tierFloor)
        merged.legacySpentIDs = Array(Set(current.legacySpentIDs).union(old.legacySpentIDs)).sorted()
        merged.prunedSpendingThrough = laterDate(current.prunedSpendingThrough, old.prunedSpendingThrough)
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

    private static func laterDate(_ lhs: Date?, _ rhs: Date?) -> Date? {
        switch (lhs, rhs) {
        case let (first?, second?): return max(first, second)
        case let (first?, nil): return first
        case let (nil, second?): return second
        case (nil, nil): return nil
        }
    }

    /// finality ranks a ledger outcome by how finished the plan is: a plan
    /// that ran, may have run or failed at the device must stay spent
    /// whatever the older or later entry said, while only a denial or a run
    /// that never started leaves the plan reusable (agy review I-2). Any
    /// unrecognised outcome still ranks above denied and not_run so
    /// Ledger.used(planID:) can never flip from true to false through a merge.
    private static func finality(of outcome: String) -> Int {
        switch outcome {
        case "applied": return 5
        case "outcome_unknown": return 4
        case "failed": return 3
        case "precondition_failed": return 2
        case "in_flight": return 1
        case "denied", "not_run": return 0
        default: return 1
        }
    }

    /// combineEntries selects the higher-finality entry (tie-breaking per
    /// preferIncomingOnTie) and, for spending winners, retains the newest
    /// spending timestamp across both entries so merging never weakens replay
    /// protection by discarding a newer spending timestamp.
    private static func combineEntries(
        kept: LedgerEntry,
        incoming: LedgerEntry,
        preferIncomingOnTie: Bool
    ) -> LedgerEntry {
        let keptRank = finality(of: kept.outcome)
        let incomingRank = finality(of: incoming.outcome)
        let winner = (preferIncomingOnTie ? incomingRank >= keptRank : incomingRank > keptRank) ? incoming : kept
        guard HelperState.isSpending(winner.outcome) else { return winner }
        let newestAt = [kept, incoming]
            .filter { HelperState.isSpending($0.outcome) }
            .map(\.at)
            .max() ?? winner.at
        guard newestAt > winner.at else { return winner }
        return LedgerEntry(
            planID: winner.planID,
            sealedSHA256Hex: winner.sealedSHA256Hex,
            at: newestAt,
            keyClass: winner.keyClass,
            outcome: winner.outcome,
            passwordAsPresence: winner.passwordAsPresence
        )
    }

    /// reduceLedger collapses one ledger to its most final entry per plan ID
    /// in first-seen order; at equal finality within the same ledger, the
    /// later entry wins because it was appended later.
    private static func reduceLedger(_ entries: [LedgerEntry]) -> (order: [String], byPlan: [String: LedgerEntry]) {
        var byPlan: [String: LedgerEntry] = [:]
        var order: [String] = []
        for entry in entries {
            if let kept = byPlan[entry.planID] {
                byPlan[entry.planID] = combineEntries(kept: kept, incoming: entry, preferIncomingOnTie: true)
            } else {
                order.append(entry.planID)
                byPlan[entry.planID] = entry
            }
        }
        return (order, byPlan)
    }

    /// mergedLedger unions both ledgers by plan ID. A plan recorded in either
    /// state — including several times in one state — keeps the entry with
    /// the most final outcome; at equal finality across states, the current
    /// state's entry wins because it was written in the newer epoch.
    private static func mergedLedger(
        current: [LedgerEntry],
        previous: [LedgerEntry]
    ) -> [LedgerEntry] {
        let reducedCurrent = reduceLedger(current)
        let reducedPrevious = reduceLedger(previous)
        var byPlan = reducedCurrent.byPlan
        var order = reducedCurrent.order
        for planID in reducedPrevious.order {
            guard let entry = reducedPrevious.byPlan[planID] else { continue }
            if let kept = byPlan[planID] {
                byPlan[planID] = combineEntries(kept: kept, incoming: entry, preferIncomingOnTie: false)
            } else {
                order.append(planID)
                byPlan[planID] = entry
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
