import ApproverCore
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let testTeamID = "ABCDE12345"
private let testPlanID = "plan-0123456789abcdef"
private let testTailnetOne = "T1234CNTRL"
private let testTailnetTwo = "T1234TWO"
private let testClientSecret = "not-a-secret"
private let testClientIDOne = "kExampleClientOne"
private let testClientIDTwo = "kExampleClientTwo"

/// One ordered list of what the epoch move did, shared by the two fakes.
private final class MigrationRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String] = []

    func note(_ entry: String) {
        lock.lock()
        defer { lock.unlock() }
        entries.append(entry)
    }

    func recorded() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}

/// A Keychain of items keyed by service, account and access group, so the move
/// from one group to the next is observable. Nothing here touches the real
/// Keychain.
private final class FakeMigrationKeychain: @unchecked Sendable {
    private struct ItemKey: Hashable {
        let service: String
        let account: String
        let group: String
    }

    private let lock = NSLock()
    private let recorder: MigrationRecorder
    private var items: [ItemKey: Data] = [:]
    private var failingAddService: String?

    init(recorder: MigrationRecorder) {
        self.recorder = recorder
    }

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

    func failAdds(for service: String) {
        lock.lock()
        defer { lock.unlock() }
        failingAddService = service
    }

    private func add(_ query: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query),
              let data = query[kSecValueData as String] as? Data else {
            return errSecParam
        }
        if failingAddService == key.service { return errSecAuthFailed }
        recorder.note("add:\(key.account)@\(key.group)")
        items[key] = data
        return errSecSuccess
    }

    private func copyMatching(_ query: [String: any Sendable]) -> (OSStatus, Data?) {
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query) else { return (errSecParam, nil) }
        guard let data = items[key] else { return (errSecItemNotFound, nil) }
        return (errSecSuccess, data)
    }

    private func update(_ query: [String: any Sendable], _ attributes: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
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
        guard let key = Self.itemKey(of: query) else { return errSecParam }
        items[key] = nil
        recorder.note("delete:\(key.service):\(key.account)@\(key.group)")
        return errSecSuccess
    }

    private func copyAll(_ query: [String: any Sendable]) -> (OSStatus, [KeychainItem]?) {
        lock.lock()
        defer { lock.unlock() }
        let service = query[kSecAttrService as String] as? String ?? ""
        let group = query[kSecAttrAccessGroup as String] as? String ?? ""
        recorder.note("list:\(service)@\(group)")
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

/// The Secure Enclave as the epoch move sees it: no key is created or signed,
/// and each delete records the tag and group it removed.
private final class FakeMigrationKeys: @unchecked Sendable {
    private let recorder: MigrationRecorder

    init(recorder: MigrationRecorder) {
        self.recorder = recorder
    }

    func api() -> KeyAPI {
        KeyAPI(
            create: { _, _, _ in throw EnclaveError.keyMissing },
            exists: { _, _ in false },
            sign: { _, _, _, _ in throw EnclaveError.keyMissing },
            delete: { tag, group in
                self.recorder.note("key:\(tag)@\(group)")
                return errSecSuccess
            }
        )
    }
}

private func secretItem(_ clientID: String) -> Data {
    Data("{\"client_id\":\"\(clientID)\",\"secret\":\"\(testClientSecret)\"}".utf8)
}

private func legacyState() -> HelperState {
    var state = HelperState()
    state.ledger.append(
        LedgerEntry(
            planID: testPlanID,
            sealedSHA256Hex: String(repeating: "ab", count: 32),
            at: Date(timeIntervalSince1970: 1_700_000_000),
            keyClass: .biometric,
            outcome: "applied"
        )
    )
    state.highestEpoch = 1
    state.killSwitch = true
    state.configured = true
    state.passwordAsPresence = true
    return state
}

final class MigrationTests: XCTestCase {
    private var previousGroup: String {
        KeychainNames.accessGroup(teamID: testTeamID, epoch: 1)
    }

    private var currentGroup: String {
        KeychainNames.accessGroup(teamID: testTeamID, epoch: 2)
    }

    private func run(
        keychain: FakeMigrationKeychain,
        keys: FakeMigrationKeys,
        epoch: Int
    ) throws -> MigrationOutcome {
        try EpochMigration.run(
            api: keychain.api(),
            keys: keys.api(),
            teamID: testTeamID,
            epoch: epoch
        )
    }

    // Ruling B9: at epoch 1 there is no previous group, so nothing moves.
    func testEpochOneDoesNothing() throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )

        let outcome = try run(keychain: keychain, keys: keys, epoch: 1)

        XCTAssertEqual(outcome, .nothingToDo)
        XCTAssertEqual(recorder.recorded(), [])
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
    }

    // A current group that already has state is never overwritten: the move
    // runs once, and a second launch finds its own state.
    func testCurrentStatePresentDoesNothing() throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(HelperState())
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        let outcome = try run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .nothingToDo)
        XCTAssertEqual(recorder.recorded(), [])
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup)
        )
    }

    // Ruling B9: the state and every write client move; the moved state keeps
    // the ledger, epoch, kill switch and limits and needs setup again.
    func testMovesStateUnconfiguredAndSecrets() throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let old = legacyState()
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetTwo,
            group: previousGroup,
            data: secretItem(testClientIDTwo)
        )

        let outcome = try run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 2))
        guard let movedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the state did not move to the current group")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertFalse(moved.configured, "the moved state still claims a working setup")
        XCTAssertEqual(moved.ledger, old.ledger, "the ledger did not move")
        XCTAssertEqual(moved.highestEpoch, old.highestEpoch, "the epoch did not move")
        XCTAssertTrue(moved.killSwitch, "the kill switch did not move")
        XCTAssertEqual(moved.limits, old.limits, "the limits did not move")
        XCTAssertEqual(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: currentGroup),
            secretItem(testClientIDOne),
            "the first secret did not move"
        )
        XCTAssertEqual(
            keychain.data(service: KeychainNames.clientService, account: testTailnetTwo, group: currentGroup),
            secretItem(testClientIDTwo),
            "the second secret did not move"
        )
    }

    // Ruling B9: nothing old is deleted until every copy landed.
    func testDeletesOldItemsAndKeysAfterCopy() throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        _ = try run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(
            recorder.recorded(),
            [
                "list:\(KeychainNames.clientService)@\(previousGroup)",
                "add:\(testTailnetOne)@\(currentGroup)",
                "add:state@\(currentGroup)",
                "delete:\(KeychainNames.clientService):\(testTailnetOne)@\(previousGroup)",
                "delete:\(KeychainNames.stateService):state@\(previousGroup)",
                "key:\(KeyNames.tag(.biometric, epoch: 1))@\(previousGroup)",
                "key:\(KeyNames.tag(.passcode, epoch: 1))@\(previousGroup)",
            ],
            "the move copied and deleted in another order"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup)
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
    }

    // Ruling B9: a copy that fails deletes nothing, and leaves the current
    // group with no state, so the next launch retries the move.
    func testFailedCopyDeletesNothing() throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        try keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )
        keychain.failAdds(for: KeychainNames.clientService)

        do {
            _ = try run(keychain: keychain, keys: keys, epoch: 2)
            XCTFail("a failed copy was reported as a move")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }

        let events = recorder.recorded()
        XCTAssertTrue(
            events.allSatisfy { !$0.hasPrefix("delete:") && !$0.hasPrefix("key:") },
            "a failed copy deleted the old group: \(events)"
        )
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup)
        )
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup),
            "a failed copy left a state that claims the move is done"
        )
    }

    // Ruling B9: the entitlement lists the current epoch and, above 1, the one
    // before it.
    func testAccessGroupsListCurrentThenPrevious() {
        XCTAssertEqual(
            KeychainNames.accessGroups(teamID: testTeamID, epoch: 1),
            [KeychainNames.accessGroup(teamID: testTeamID, epoch: 1)]
        )
        XCTAssertEqual(
            KeychainNames.accessGroups(teamID: testTeamID, epoch: 2),
            [
                KeychainNames.accessGroup(teamID: testTeamID, epoch: 2),
                KeychainNames.accessGroup(teamID: testTeamID, epoch: 1),
            ]
        )
        XCTAssertEqual(
            KeychainNames.accessGroups(teamID: testTeamID, epoch: 3),
            [
                KeychainNames.accessGroup(teamID: testTeamID, epoch: 3),
                KeychainNames.accessGroup(teamID: testTeamID, epoch: 2),
            ]
        )
    }
}
