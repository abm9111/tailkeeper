// Round 7 controls for the DATA cluster, Keychain half. Each test fails when
// the safeguard it names is removed (see the planted-removal record in the
// round 7 report). D2: a state blob that does not decode refuses and is never
// overwritten or read as a default. D3: two concurrent updates both persist
// and never run inside the load, transform and save at the same time. D4:
// every Keychain add the helper issues is this-device-only and not
// synchronised. D5: the epoch move keeps every ledger entry. The fake below
// never touches the real Keychain.

import ApproverCore
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let ctlTeamID = "ABCDE12345"
private let ctlTailnet = "T1234CNTRL"

private func ctlGroup(_ epoch: Int) -> String {
    KeychainNames.accessGroup(teamID: ctlTeamID, epoch: epoch)
}

/// CtlRendezvous makes two updaters meet inside the Keychain read: the first
/// caller waits up to patience for a second to arrive. A store that lets two
/// updates run at once lets the second arrive, so both read the same state and
/// the second save overwrites the first. A store that serialises them never
/// lets the second arrive in time, so the first gives up after patience.
private final class CtlRendezvous: @unchecked Sendable {
    private let lock = NSLock()
    private let secondArrived = DispatchSemaphore(value: 0)
    private let patience: TimeInterval
    private var arrivals = 0
    private var met = false

    init(patience: TimeInterval) {
        self.patience = patience
    }

    func arrive() {
        lock.lock()
        arrivals += 1
        let position = arrivals
        lock.unlock()
        if position == 1 {
            let result = secondArrived.wait(timeout: .now() + patience)
            lock.lock()
            met = result == .success
            lock.unlock()
        } else if position == 2 {
            secondArrived.signal()
        }
    }

    var overlapped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return met
    }
}

/// One add the keychain saw, labelled by the item it created.
private struct CtlAdd {
    let label: String
    let query: [String: any Sendable]
}

/// A Keychain in memory, keyed by service, account and access group. It
/// records every add dictionary and every mutating call, answers the
/// statuses the real keychain answers, and can make state reads meet in a
/// rendezvous.
private final class CtlKeychain: @unchecked Sendable {
    private struct ItemKey: Hashable {
        let service: String
        let account: String
        let group: String
    }

    private let lock = NSLock()
    private var items: [ItemKey: Data] = [:]
    private var addLog: [CtlAdd] = []
    private var mutations: [String] = []
    private var rendezvous: CtlRendezvous?

    func api() -> KeychainAPI {
        KeychainAPI(
            add: { query in self.add(query) },
            copyMatching: { query in self.copyMatching(query) },
            update: { query, attributes in self.update(query, attributes) },
            delete: { query in self.delete(query) },
            copyAll: { query in self.copyAll(query) }
        )
    }

    func seed(service: String, account: String, group: String, data: Data) {
        lock.lock()
        defer { lock.unlock() }
        items[ItemKey(service: service, account: account, group: group)] = data
    }

    func data(service: String, account: String, group: String) -> Data? {
        lock.lock()
        defer { lock.unlock() }
        return items[ItemKey(service: service, account: account, group: group)]
    }

    func arm(_ meeting: CtlRendezvous?) {
        lock.lock()
        defer { lock.unlock() }
        rendezvous = meeting
    }

    func adds() -> [CtlAdd] {
        lock.lock()
        defer { lock.unlock() }
        return addLog
    }

    func mutationLog() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return mutations
    }

    private func add(_ query: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query), let data = query[kSecValueData as String] as? Data else {
            return errSecParam
        }
        let kind = key.service == KeychainNames.stateService ? "state" : "client"
        addLog.append(CtlAdd(label: "\(kind) item in \(key.group)", query: query))
        mutations.append("add")
        guard items[key] == nil else { return errSecDuplicateItem }
        items[key] = data
        return errSecSuccess
    }

    private func copyMatching(_ query: [String: any Sendable]) -> (OSStatus, Data?) {
        lock.lock()
        let meeting = rendezvous
        let isState = (query[kSecAttrService as String] as? String) == KeychainNames.stateService
        lock.unlock()
        if isState, let meeting { meeting.arrive() }
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query) else { return (errSecParam, nil) }
        guard let data = items[key] else { return (errSecItemNotFound, nil) }
        return (errSecSuccess, data)
    }

    private func update(_ query: [String: any Sendable], _ attributes: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        mutations.append("update")
        guard let key = Self.itemKey(of: query) else { return errSecParam }
        guard items[key] != nil else { return errSecItemNotFound }
        if let data = attributes[kSecValueData as String] as? Data {
            items[key] = data
        }
        return errSecSuccess
    }

    private func delete(_ query: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        mutations.append("delete")
        guard let key = Self.itemKey(of: query) else { return errSecParam }
        guard items[key] != nil else { return errSecItemNotFound }
        items[key] = nil
        return errSecSuccess
    }

    private func copyAll(_ query: [String: any Sendable]) -> (OSStatus, [KeychainItem]?) {
        lock.lock()
        defer { lock.unlock() }
        let service = query[kSecAttrService as String] as? String ?? ""
        let group = query[kSecAttrAccessGroup as String] as? String ?? ""
        let found = items
            .filter { $0.key.service == service && $0.key.group == group }
            .map { KeychainItem(account: $0.key.account, data: $0.value) }
            .sorted { $0.account < $1.account }
        return (errSecSuccess, found)
    }

    private static func itemKey(of query: [String: any Sendable]) -> ItemKey? {
        guard let service = query[kSecAttrService as String] as? String,
              let account = query[kSecAttrAccount as String] as? String,
              let group = query[kSecAttrAccessGroup as String] as? String else {
            return nil
        }
        return ItemKey(service: service, account: account, group: group)
    }
}

private final class CtlFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false

    func set() {
        lock.lock()
        defer { lock.unlock() }
        value = true
    }

    func get() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}

private struct CtlAllowOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct CtlNoRemover: Remover {
    func removeAll() async throws {}
}

private struct CtlNoLock: StateUpdateLock {
    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T {
        try body()
    }
}

private let ctlNoKeys = KeyAPI(
    create: { _, _, _ in throw EnclaveError.keyMissing },
    exists: { _, _ in false },
    sign: { _, _, _, _ in throw EnclaveError.keyMissing },
    delete: { _, _ in errSecSuccess }
)

private func ctlEntry(_ index: Int, outcome: String) -> LedgerEntry {
    LedgerEntry(
        planID: String(format: "%012x", index),
        sealedSHA256Hex: String(repeating: "ab", count: 32),
        at: Date(timeIntervalSince1970: 1_700_000_000 + Double(index)),
        keyClass: .passcode,
        outcome: outcome
    )
}

final class KeychainControlsTests: XCTestCase {
    private var lockDirectory: URL!

    override func setUpWithError() throws {
        lockDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: lockDirectory, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        if let lockDirectory {
            try? FileManager.default.removeItem(at: lockDirectory)
        }
    }

    private var lockPath: String {
        lockDirectory.appendingPathComponent("helper-state.lock").path
    }

    private func stateStore(_ keychain: CtlKeychain) -> KeychainStateStore {
        KeychainStateStore(teamID: ctlTeamID, lockFile: lockPath, api: keychain.api())
    }

    // D2: a state blob that does not decode refuses on load and on update, runs
    // no transform, and is left exactly as it was. A default HelperState() is
    // configured with an empty ledger, so reading a corrupt blob as one would
    // let every spent plan run again. The settings window reads it as
    // unavailable, never as an on or off value.
    func testD2UnreadableStateRefusesAndIsNeverOverwritten() async throws {
        let blobs: [(String, Data)] = [
            ("not json", Data("not json".utf8)),
            ("empty", Data()),
            ("truncated", Data(#"{"ledger":[],"limits":"#.utf8)),
            ("missing members", Data("{}".utf8)),
            ("wrong top-level type", Data("[]".utf8)),
        ]
        for (label, blob) in blobs {
            let keychain = CtlKeychain()
            keychain.seed(service: KeychainNames.stateService, account: "state", group: ctlGroup(securityEpoch), data: blob)
            let store = stateStore(keychain)

            do {
                _ = try await store.load()
                XCTFail("load read a \(label) state")
            } catch {
                XCTAssertEqual(error as? KeychainError, .undecodable, "load of a \(label) state")
            }

            let entered = CtlFlag()
            do {
                _ = try await store.update { state in
                    entered.set()
                    state.configured = true
                }
                XCTFail("update ran over a \(label) state")
            } catch {
                XCTAssertEqual(error as? KeychainError, .undecodable, "update of a \(label) state")
            }
            XCTAssertFalse(entered.get(), "the transform ran over a \(label) state")

            let settings = SettingsSession(owner: CtlAllowOwner(), state: store, remover: CtlNoRemover())
            do {
                _ = try await settings.current()
                XCTFail("the settings window read a \(label) state")
            } catch {
                XCTAssertEqual(error, .stateUnavailable, "current() over a \(label) state")
            }
            do {
                try await settings.setChangesEnabled(false)
                XCTFail("a settings change landed on a \(label) state")
            } catch {
                XCTAssertEqual(error, .stateUnavailable, "a change over a \(label) state")
            }

            XCTAssertEqual(
                keychain.data(service: KeychainNames.stateService, account: "state", group: ctlGroup(securityEpoch)),
                blob,
                "the \(label) state was overwritten"
            )
            XCTAssertEqual(keychain.mutationLog(), [], "a \(label) state led to a keychain write")
        }
    }

    // D3: two stores opened on one lock file run two updates at once. The
    // fake makes the first read wait for a second reader: a store that
    // serialises its updates never lets the second reader in, a store that
    // does not lets both read the same state and loses one entry. The outcome
    // and the cause are both asserted.
    func testD3ConcurrentUpdatesBothPersistAndNeverOverlap() async throws {
        let keychain = CtlKeychain()
        let first = stateStore(keychain)
        let second = stateStore(keychain)
        try await first.save(HelperState())

        let meeting = CtlRendezvous(patience: 1.0)
        keychain.arm(meeting)
        let one = ctlEntry(1, outcome: "applied")
        let two = ctlEntry(2, outcome: "denied")
        async let updatedFirst: Void = first.update { state in state.ledger.append(one) }
        async let updatedSecond: Void = second.update { state in state.ledger.append(two) }
        _ = try await (updatedFirst, updatedSecond)
        keychain.arm(nil)

        XCTAssertFalse(
            meeting.overlapped,
            "two updates were inside load, transform and save at the same time"
        )
        let loaded = try await first.load()
        XCTAssertEqual(
            Set(loaded.ledger.map(\.planID)),
            Set([one.planID, two.planID]),
            "one concurrent update overwrote the other"
        )
        XCTAssertEqual(loaded.ledger.count, 2)
    }

    // D4: every add the helper issues, from the state store, the secret store
    // and both adds of the epoch move, names the this-device-only class, stays
    // out of iCloud sync and lives in the data-protection keychain under the
    // access group of its epoch. The move runs over what the first two stores
    // wrote, so it adds the secret and the state again in the next group.
    func testD4EveryKeychainAddIsThisDeviceOnlyAndNotSynchronised() async throws {
        let keychain = CtlKeychain()
        let state = stateStore(keychain)
        try await state.save(HelperState())
        let secrets = KeychainSecretStore(teamID: ctlTeamID, api: keychain.api())
        try await secrets.store(tailnetID: ctlTailnet, clientID: "kExampleClient", secret: "not-a-secret")
        let moved = try await EpochMigration.run(
            api: keychain.api(),
            keys: ctlNoKeys,
            teamID: ctlTeamID,
            epoch: 2,
            lock: CtlNoLock()
        )
        XCTAssertEqual(moved, .moved(secrets: 1), "the epoch move did not run over both items")

        let adds = keychain.adds()
        XCTAssertEqual(
            adds.map(\.label).sorted(),
            [
                "client item in \(ctlGroup(1))",
                "client item in \(ctlGroup(2))",
                "state item in \(ctlGroup(1))",
                "state item in \(ctlGroup(2))",
            ],
            "the paths that add an item are not the four this control covers"
        )
        for add in adds {
            XCTAssertEqual(
                add.query[kSecAttrAccessible as String] as? String,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String,
                "the \(add.label) is not this-device-only"
            )
            XCTAssertEqual(
                add.query[kSecAttrSynchronizable as String] as? Bool,
                false,
                "the \(add.label) may be synchronised"
            )
            XCTAssertEqual(
                add.query[kSecUseDataProtectionKeychain as String] as? Bool,
                true,
                "the \(add.label) is outside the data-protection keychain"
            )
            XCTAssertNotNil(add.query[kSecValueData as String] as? Data, "the \(add.label) carries no value")
        }
    }

    // D5: the epoch move keeps every ledger entry, in order, and every plan
    // that was spent stays spent. The ledger is eight entries over every
    // outcome the session records; the single-entry ledgers of the older
    // move tests cannot see a move that keeps only the last one or two.
    func testD5EpochMoveKeepsEveryLedgerEntry() async throws {
        let outcomes = [
            "applied", "denied", "failed", "outcome_unknown",
            "precondition_failed", "in_flight", "not_run", "applied",
        ]
        var previous = HelperState()
        previous.ledger = outcomes.enumerated().map { ctlEntry($0.offset + 1, outcome: $0.element) }
        previous.highestEpoch = 1
        let spent = previous.ledger.filter { previous.used(planID: $0.planID) }
        XCTAssertEqual(spent.count, 6, "the seeded ledger does not hold six spent plans")

        // Into an empty current group: the previous ledger moves whole.
        let moving = CtlKeychain()
        moving.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: ctlGroup(1),
            data: try JSONEncoder().encode(previous)
        )
        _ = try await EpochMigration.run(
            api: moving.api(), keys: ctlNoKeys, teamID: ctlTeamID, epoch: 2, lock: CtlNoLock()
        )
        guard let movedData = moving.data(
            service: KeychainNames.stateService, account: "state", group: ctlGroup(2)
        ) else {
            XCTFail("the state did not reach the new group")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertEqual(moved.ledger, previous.ledger, "the move changed the ledger it carried")
        for entry in previous.ledger {
            XCTAssertEqual(
                moved.used(planID: entry.planID),
                previous.used(planID: entry.planID),
                "plan \(entry.planID) changed between spent and reusable in the move"
            )
        }

        // Into a current group a settings write already created: the ledgers
        // union, and neither side loses a plan or an outcome.
        var current = HelperState()
        current.ledger = [ctlEntry(20, outcome: "applied"), ctlEntry(21, outcome: "denied")]
        let merging = CtlKeychain()
        merging.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: ctlGroup(1),
            data: try JSONEncoder().encode(previous)
        )
        merging.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: ctlGroup(2),
            data: try JSONEncoder().encode(current)
        )
        _ = try await EpochMigration.run(
            api: merging.api(), keys: ctlNoKeys, teamID: ctlTeamID, epoch: 2, lock: CtlNoLock()
        )
        guard let mergedData = merging.data(
            service: KeychainNames.stateService, account: "state", group: ctlGroup(2)
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertEqual(merged.ledger.count, 10, "the merge dropped a ledger entry")
        for entry in previous.ledger + current.ledger {
            XCTAssertEqual(
                merged.ledger.first { $0.planID == entry.planID }?.outcome,
                entry.outcome,
                "the merge lost plan \(entry.planID) or changed its outcome"
            )
        }
    }
}
