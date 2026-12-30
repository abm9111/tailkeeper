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

/// One ordered list of what the epoch move did, shared by the three fakes.
final class MigrationRecorder: @unchecked Sendable {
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
final class FakeMigrationKeychain: @unchecked Sendable {
    private struct ItemKey: Hashable {
        let service: String
        let account: String
        let group: String
    }

    private let lock = NSLock()
    private let recorder: MigrationRecorder
    private var items: [ItemKey: Data] = [:]
    private var failingAddService: String?
    private var deletesToFail = 0
    private var hiddenStateGroups: Set<String> = []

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

    func allowAdds() {
        lock.lock()
        defer { lock.unlock() }
        failingAddService = nil
    }

    /// failNextDeletes makes the next count of delete calls fail the way a
    /// session that lost its keychain entitlement fails (review 1, I-2), so a
    /// test can stage the crash an interrupted move met.
    func failNextDeletes(_ count: Int) {
        lock.lock()
        defer { lock.unlock() }
        deletesToFail = count
    }

    /// hideStateReads makes reads of the state item in one group answer "not
    /// found" while the item itself stays in place — the way a keychain can
    /// report an item this process can no longer read. The add of that same
    /// item then answers the status the fake's add rule gives an existing
    /// item, which is the divergence the move's duplicate tolerance covers.
    func hideStateReads(in group: String) {
        lock.lock()
        defer { lock.unlock() }
        hiddenStateGroups.insert(group)
    }

    private func add(_ query: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query),
              let data = query[kSecValueData as String] as? Data else {
            return errSecParam
        }
        if failingAddService == key.service { return errSecAuthFailed }
        guard items[key] == nil else { return errSecDuplicateItem }
        recorder.note("add:\(key.account)@\(key.group)")
        items[key] = data
        return errSecSuccess
    }

    private func copyMatching(_ query: [String: any Sendable]) -> (OSStatus, Data?) {
        lock.lock()
        defer { lock.unlock() }
        guard let key = Self.itemKey(of: query) else { return (errSecParam, nil) }
        if key.service == KeychainNames.stateService, hiddenStateGroups.contains(key.group) {
            return (errSecItemNotFound, nil)
        }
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
        if deletesToFail > 0 {
            deletesToFail -= 1
            return errSecInteractionNotAllowed
        }
        guard items[key] != nil else { return errSecItemNotFound }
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
/// and each delete records the tag and group it removed and answers with the
/// status the test asked for.
private final class FakeMigrationKeys: @unchecked Sendable {
    private let recorder: MigrationRecorder
    private let statuses: [String: OSStatus]

    init(recorder: MigrationRecorder, statuses: [String: OSStatus] = [:]) {
        self.recorder = recorder
        self.statuses = statuses
    }

    func api() -> KeyAPI {
        KeyAPI(
            create: { _, _, _ in throw EnclaveError.keyMissing },
            exists: { _, _ in false },
            sign: { _, _, _, _ in throw EnclaveError.keyMissing },
            delete: { tag, group in
                self.recorder.note("key:\(tag)@\(group)")
                let suffix = tag.split(separator: ".").last.map(String.init) ?? tag
                return self.statuses[suffix] ?? errSecSuccess
            }
        )
    }
}

/// A lock that takes nothing: the move must work with whatever lock it is
/// handed, and only testMoveHoldsTheStateLock cares that it is held.
private struct NoopMigrationLock: StateUpdateLock {
    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T {
        try body()
    }
}

/// A lock that records when it was taken and released, so the test can see
/// the whole move ran inside one hold.
private final class RecordingMigrationLock: StateUpdateLock, @unchecked Sendable {
    private let recorder: MigrationRecorder

    init(recorder: MigrationRecorder) {
        self.recorder = recorder
    }

    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T {
        recorder.note("lock")
        defer { recorder.note("unlock") }
        return try body()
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
    ) async throws -> MigrationOutcome {
        try await EpochMigration.run(
            api: keychain.api(),
            keys: keys.api(),
            teamID: testTeamID,
            epoch: epoch,
            lock: NoopMigrationLock()
        )
    }

    // Ruling B9: at epoch 1 there is no previous group, so nothing moves.
    func testEpochOneDoesNothing() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 1)

        XCTAssertEqual(outcome, .nothingToDo)
        XCTAssertEqual(recorder.recorded(), [])
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
    }

    // Review 1, I-2 (plant T4-01): at epoch 1 the move never reads any group,
    // so a broken epoch guard would read the previous group's items.
    func testEpochOneNeverReadsAnyGroup() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 1)

        XCTAssertEqual(outcome, .nothingToDo)
        XCTAssertEqual(
            recorder.recorded(),
            [],
            "the epoch-one move read or wrote an item: \(recorder.recorded())"
        )
    }

    // Final review F1, M-2: when both the previous and the current state
    // exist — a settings write landed between a failed move and its retry —
    // the move merges the two instead of dropping one. The ledger unions by
    // plan ID keeping the more final outcome, the kill switch turns on if
    // either state had it, the recorded epoch takes the higher, and the
    // limits, the configured flag and the opt-in stay as the current state
    // has them; then the previous group is cleaned as always. (This test
    // replaces testBothStatesPresentKeepsCurrentAndCleansPrevious: the task
    // rules that both-present no longer means "current untouched", because
    // keeping the current state alone lost the previous state's ledger.)
    func testBothStatesPresentMergesAndCleansPrevious() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        var old = legacyState()
        old.ledger.append(
            LedgerEntry(
                planID: "plan-1111111111111111",
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: Date(timeIntervalSince1970: 1_700_000_100),
                keyClass: .passcode,
                outcome: "denied"
            )
        )
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        var kept = HelperState()
        kept.killSwitch = false
        kept.highestEpoch = 0
        kept.configured = true
        kept.passwordAsPresence = false
        var newerLimits = Limits()
        try newerLimits.begin(now: Date(timeIntervalSince1970: 1_700_000_500))
        newerLimits.end(approved: true, now: Date(timeIntervalSince1970: 1_700_000_500))
        kept.limits = newerLimits
        kept.ledger = [
            LedgerEntry(
                planID: testPlanID,
                sealedSHA256Hex: String(repeating: "ef", count: 32),
                at: Date(timeIntervalSince1970: 1_700_000_600),
                keyClass: .passcode,
                outcome: "denied"
            ),
            LedgerEntry(
                planID: "plan-fedcba9876543210",
                sealedSHA256Hex: String(repeating: "9e", count: 32),
                at: Date(timeIntervalSince1970: 1_700_000_700),
                keyClass: .biometric,
                outcome: "outcome_unknown"
            ),
        ]
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 1))
        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the current state vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertEqual(
            merged.ledger.map(\.planID),
            [testPlanID, "plan-fedcba9876543210", "plan-1111111111111111"],
            "the merged ledger is not the union of both states"
        )
        XCTAssertEqual(
            merged.ledger.first?.outcome,
            "applied",
            "the plan both states recorded kept the denial and lost the run"
        )
        XCTAssertTrue(merged.killSwitch, "the merge dropped the previous state's kill switch")
        XCTAssertEqual(merged.highestEpoch, 1, "the merge dropped the previous state's epoch")
        XCTAssertEqual(merged.limits, newerLimits, "the merge did not keep the newer state's limits")
        XCTAssertTrue(merged.configured, "the merge changed the current state's configured flag")
        XCTAssertFalse(merged.passwordAsPresence, "the merge changed the current state's opt-in")
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the previous secret survived the cleanup"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the previous state survived the cleanup"
        )
    }

    // Review 1, I-2 (updated for agy review I-2): a move that was interrupted
    // after the copies landed finishes its cleanup on the next launch. The
    // first launch copies the secret, writes the unconfigured state and fails
    // with -25308 in the cleanup; the next launch sees configured == false in
    // the current group, so it copies no secrets again (secrets: 0) while
    // keeping what the first launch already copied, merges the state, sweeps
    // the previous secrets and keys, and deletes the previous state last.
    func testInterruptedCleanupFinishesOnNextLaunch() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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
        keychain.failNextDeletes(1)

        do {
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
            XCTFail("the interrupted cleanup was reported as done")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecInteractionNotAllowed))
        }
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the interrupted cleanup deleted the previous secret"
        )

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 0))
        XCTAssertEqual(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: currentGroup),
            secretItem(testClientIDOne),
            "the second launch lost the secret the first launch copied"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the second launch left the previous secret behind"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the second launch left the previous state behind"
        )
        guard let movedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the second launch lost the current state")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertFalse(moved.configured, "the moved state still claims a working setup")
        XCTAssertFalse(moved.passwordAsPresence, "the moved state kept the opt-in")
    }

    // Review 1, I-2: a previous group can hold a secret without a state, left
    // by an interrupted move or a setup that died mid-copy. With no previous
    // state nothing moves, but the leftovers are swept.
    func testSecretWithoutStateIsSwept() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .nothingToDo)
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the leftover secret was not swept"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup),
            "a sweep without a previous state invented a current state"
        )
    }

    // Final review F1, M-7: the state add that lands on an item the keychain
    // already holds answers errSecDuplicateItem, and the move treats that as
    // the copy having landed instead of failing the launch. The reads here
    // say the current state is absent, so the move goes down the add path;
    // the item that is really there keeps its value, exactly as a real
    // SecItemAdd refused with -25299 leaves the item it refused to duplicate.
    // The second scenario below asserts the merge itself: with both states
    // readable the move must write the union of the two ledgers into the
    // current group, which the code before this task never did — it kept the
    // current state untouched and dropped the previous ledger — so this test
    // fails against that source too.
    func testDuplicateStateAddIsAlreadyMoved() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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
        var kept = HelperState()
        kept.killSwitch = true
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )
        keychain.hideStateReads(in: currentGroup)

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 1))
        guard let keptData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the current state vanished")
            return
        }
        XCTAssertEqual(
            try JSONDecoder().decode(HelperState.self, from: keptData),
            kept,
            "the duplicate add overwrote a state the move did not own"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the previous secret survived the cleanup"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the previous state survived the cleanup"
        )

        let secondRecorder = MigrationRecorder()
        let secondKeychain = FakeMigrationKeychain(recorder: secondRecorder)
        let secondKeys = FakeMigrationKeys(recorder: secondRecorder)
        secondKeychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )
        secondKeychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )
        secondKeychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        let secondOutcome = try await run(keychain: secondKeychain, keys: secondKeys, epoch: 2)

        XCTAssertEqual(secondOutcome, .moved(secrets: 1))
        guard let mergedData = secondKeychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        XCTAssertEqual(
            try JSONDecoder().decode(HelperState.self, from: mergedData).ledger.map(\.planID),
            [testPlanID],
            "the move kept the current state and lost the previous ledger"
        )
        XCTAssertNil(
            secondKeychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the previous state survived the cleanup"
        )
    }

    // Ruling B9: the state and every write client move; the moved state keeps
    // the ledger, epoch, kill switch and limits and needs setup again.
    func testMovesStateUnconfiguredAndSecrets() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let old = legacyState()
        keychain.seed(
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

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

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

    // Review 1, I-2: nothing old is deleted until every copy landed, and the
    // previous state is deleted last, as the marker that the cleanup is done.
    func testDeletesOldItemsAndKeysAfterCopy() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(
            recorder.recorded(),
            [
                "list:\(KeychainNames.clientService)@\(previousGroup)",
                "add:\(testTailnetOne)@\(currentGroup)",
                "add:state@\(currentGroup)",
                "list:\(KeychainNames.clientService)@\(previousGroup)",
                "delete:\(KeychainNames.clientService):\(testTailnetOne)@\(previousGroup)",
                "key:\(KeyNames.tag(.biometric, epoch: 1))@\(previousGroup)",
                "key:\(KeyNames.tag(.passcode, epoch: 1))@\(previousGroup)",
                "delete:\(KeychainNames.stateService):state@\(previousGroup)",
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
    func testFailedCopyDeletesNothing() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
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

    // Review 1, I-5 (plant T4-12): a state save that fails deletes nothing.
    // The secrets have been copied at that point, but the previous group is
    // untouched, so the next launch retries the whole move.
    func testStateSaveFailureDeletesNothing() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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
        keychain.failAdds(for: KeychainNames.stateService)

        do {
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
            XCTFail("a failed state save was reported as a move")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }

        let events = recorder.recorded()
        XCTAssertTrue(
            events.allSatisfy { !$0.hasPrefix("delete:") && !$0.hasPrefix("key:") },
            "a failed state save deleted the old group: \(events)"
        )
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup)
        )
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup),
            "a failed state save left a state in the current group"
        )
    }

    // Review 1, I-5 (plant T4-13): a corrupt previous state is not an absent
    // one. The move throws and deletes nothing, so no ledger or kill switch
    // is lost to a decode failure.
    func testCorruptOldStateThrowsAndDeletesNothing() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: Data("not-json".utf8)
        )
        keychain.seed(
            service: KeychainNames.clientService,
            account: testTailnetOne,
            group: previousGroup,
            data: secretItem(testClientIDOne)
        )

        do {
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
            XCTFail("a corrupt previous state was treated as absent")
        } catch {
            XCTAssertEqual(error as? KeychainError, .undecodable)
        }

        XCTAssertEqual(recorder.recorded(), [], "a corrupt previous state was moved or deleted")
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup)
        )
        XCTAssertNotNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup)
        )
    }

    // Review 1, I-5 (plants T4-09 and T4-10): an item or key that is already
    // gone answers "not found", and that is a success, not a failed move. A
    // Mac without Touch ID has no key B at all, so a move that refuses
    // not-found never finishes there.
    func testNotFoundStatusesAreSuccess() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder, statuses: [
            "key-b": errSecItemNotFound,
            "key-p": errSecItemNotFound,
        ])
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(legacyState())
        )

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 0))
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the previous state survived the move"
        )
        XCTAssertEqual(
            recorder.recorded().filter { $0.hasPrefix("key:") }.count,
            2,
            "the move did not ask to delete both previous keys"
        )
    }

    // Review 1, M-6 (plant T4-18): the moved state resets the opt-in as well
    // as the configuration. The owner chose password-as-presence for a setup
    // whose keys did not move, so the new epoch starts without it.
    func testMoveResetsOptIn() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let old = legacyState()
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let movedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the state did not move to the current group")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertFalse(moved.passwordAsPresence, "the opt-in survived the move")
        XCTAssertFalse(moved.configured, "the moved state still claims a working setup")
        XCTAssertTrue(moved.killSwitch, "the move lost the kill switch")
        XCTAssertEqual(moved.ledger, old.ledger, "the move lost the ledger")
    }

    // Decision D1: Secure Enclave keys do not move with the epoch, so the moved
    // state holds none of the previous epoch's public keys.
    func testMoveClearsPublicKeys() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        var old = legacyState()
        old.publicKeys = [
            StoredPublicKey(keyClass: .passcode, x963: [UInt8(0x04)] + Array(repeating: 0x11, count: 64)),
            StoredPublicKey(keyClass: .biometric, x963: [UInt8(0x04)] + Array(repeating: 0x22, count: 64)),
        ]
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let movedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the state did not move to the current group")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertEqual(moved.publicKeys, [], "the move carried keys that no longer exist")
        XCTAssertFalse(moved.configured, "the moved state still claims a working setup")
        XCTAssertEqual(moved.ledger, old.ledger, "the move lost the ledger")
    }

    // Decision D1: a merge keeps the keys of the state already in the current
    // group, which belong to that group's own setup, and imports none from the
    // previous epoch.
    func testMergeKeepsTheCurrentKeysAndNotThePreviousOnes() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        var old = legacyState()
        old.publicKeys = [StoredPublicKey(keyClass: .biometric, x963: [UInt8(0x04)] + Array(repeating: 0x11, count: 64))]
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        var kept = HelperState()
        kept.configured = true
        kept.publicKeys = [StoredPublicKey(keyClass: .passcode, x963: [UInt8(0x04)] + Array(repeating: 0x33, count: 64))]
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the current state vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertEqual(merged.publicKeys, kept.publicKeys, "the merge changed the current state's keys")
    }

    // Review 1, M-7: the whole move runs inside one hold of the same file
    // lock a state update takes, so a concurrent settings change in another
    // process cannot interleave with the copies and deletes.
    func testMoveHoldsTheStateLock() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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

        let outcome = try await EpochMigration.run(
            api: keychain.api(),
            keys: keys.api(),
            teamID: testTeamID,
            epoch: 2,
            lock: RecordingMigrationLock(recorder: recorder)
        )

        XCTAssertEqual(outcome, .moved(secrets: 1))
        let events = recorder.recorded()
        XCTAssertEqual(events.first, "lock", "the move ran before it took the lock")
        XCTAssertEqual(events.last, "unlock", "the lock was still held when the move returned")
        XCTAssertEqual(events.filter { $0 == "lock" }.count, 1, "the move took the lock more than once")
        XCTAssertTrue(
            events.contains("add:\(testTailnetOne)@\(currentGroup)"),
            "the move did nothing inside the lock"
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

    // agy review I-2: when the first launch's epoch move fails and the owner
    // then runs Remove in settings, the current group holds a tombstone
    // (configured == false). The next launch's epoch move must copy no
    // secrets into the current group while still merging the previous state's
    // ledger, kill switch and epoch and sweeping the previous group.
    func testRemoveAfterFailedMoveDoesNotResurrectSecret() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        keychain.seed(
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
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
            XCTFail("the failing first move was reported as done")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }

        var tombstoned = HelperState()
        tombstoned.tombstone()
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(tombstoned)
        )
        keychain.allowAdds()

        let outcome = try await run(keychain: keychain, keys: keys, epoch: 2)

        XCTAssertEqual(outcome, .moved(secrets: 0))
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: currentGroup),
            "the epoch move resurrected a removed secret into the current group"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.clientService, account: testTailnetOne, group: previousGroup),
            "the epoch move left the previous secret behind"
        )
        XCTAssertNil(
            keychain.data(service: KeychainNames.stateService, account: "state", group: previousGroup),
            "the epoch move left the previous state behind"
        )
        XCTAssertEqual(
            recorder.recorded().filter { $0.hasPrefix("key:") }.count,
            2,
            "the epoch move did not delete both previous keys"
        )
        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the current tombstone vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertFalse(merged.configured, "the epoch move cleared the tombstone")
        XCTAssertFalse(merged.passwordAsPresence, "the epoch move turned the opt-in back on")
        XCTAssertTrue(merged.used(planID: testPlanID), "the tombstone lost the previous ledger")
        XCTAssertTrue(merged.killSwitch, "the tombstone lost the previous kill switch")
        XCTAssertEqual(merged.highestEpoch, 1, "the tombstone lost the previous epoch")
    }

    // agy review I-2: a plan whose device POST returned 4xx is recorded as
    // "failed", which Ledger.used treats as spent. Merging it with "denied",
    // "not_run" or "in_flight" must keep "failed" and keep used(planID:) true.
    func testMergeKeepsFailedPlanSpent() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let failedAgainstDenied = "plan-2222222222222222"
        let failedAgainstNotRun = "plan-3333333333333333"
        let failedAgainstInFlight = "plan-4444444444444444"
        let digest = String(repeating: "aa", count: 32)
        var old = HelperState()
        old.ledger = [
            LedgerEntry(
                planID: failedAgainstDenied,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_100),
                keyClass: .biometric,
                outcome: "failed"
            ),
            LedgerEntry(
                planID: failedAgainstNotRun,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_200),
                keyClass: .biometric,
                outcome: "failed"
            ),
            LedgerEntry(
                planID: failedAgainstInFlight,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_300),
                keyClass: .biometric,
                outcome: "in_flight"
            ),
        ]
        var kept = HelperState()
        kept.ledger = [
            LedgerEntry(
                planID: failedAgainstDenied,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_400),
                keyClass: .passcode,
                outcome: "denied"
            ),
            LedgerEntry(
                planID: failedAgainstNotRun,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_500),
                keyClass: .passcode,
                outcome: "not_run"
            ),
            LedgerEntry(
                planID: failedAgainstInFlight,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_600),
                keyClass: .biometric,
                outcome: "failed"
            ),
        ]
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertTrue(
            merged.used(planID: failedAgainstDenied),
            "a failed plan merged with denied became reusable"
        )
        XCTAssertTrue(
            merged.used(planID: failedAgainstNotRun),
            "a failed plan merged with not_run became reusable"
        )
        XCTAssertTrue(
            merged.used(planID: failedAgainstInFlight),
            "a failed plan merged with in_flight became reusable"
        )
        XCTAssertEqual(merged.ledger.first { $0.planID == failedAgainstDenied }?.outcome, "failed")
        XCTAssertEqual(merged.ledger.first { $0.planID == failedAgainstNotRun }?.outcome, "failed")
        XCTAssertEqual(merged.ledger.first { $0.planID == failedAgainstInFlight }?.outcome, "failed")
    }

    // agy review I-2: HelperState.record permits appending "denied" after a
    // spent outcome for the same plan ID. Folding multiple entries for one
    // plan in current (and in previous) must keep the spent outcome, never
    // letting a later "denied" flip used(planID:) back to false.
    func testMergeKeepsAppliedOverLaterDeniedInCurrent() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let secondPlan = "plan-5555555555555555"
        let digest = String(repeating: "bb", count: 32)
        var old = HelperState()
        try old.record(
            LedgerEntry(
                planID: secondPlan,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_100),
                keyClass: .biometric,
                outcome: "failed"
            )
        )
        try old.record(
            LedgerEntry(
                planID: secondPlan,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_200),
                keyClass: .passcode,
                outcome: "denied"
            )
        )
        var kept = HelperState()
        try kept.record(
            LedgerEntry(
                planID: testPlanID,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_300),
                keyClass: .biometric,
                outcome: "applied"
            )
        )
        try kept.record(
            LedgerEntry(
                planID: testPlanID,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_400),
                keyClass: .passcode,
                outcome: "denied"
            )
        )
        try kept.record(
            LedgerEntry(
                planID: secondPlan,
                sealedSHA256Hex: digest,
                at: Date(timeIntervalSince1970: 1_700_000_500),
                keyClass: .passcode,
                outcome: "not_run"
            )
        )
        XCTAssertTrue(kept.used(planID: testPlanID))
        XCTAssertTrue(old.used(planID: secondPlan))
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertTrue(
            merged.used(planID: testPlanID),
            "a later denied entry in current un-spent an applied plan"
        )
        XCTAssertEqual(merged.ledger.filter { $0.planID == testPlanID }.map(\.outcome), ["applied"])
        XCTAssertTrue(
            merged.used(planID: secondPlan),
            "a later denied entry in previous un-spent a failed plan"
        )
        XCTAssertEqual(merged.ledger.filter { $0.planID == secondPlan }.map(\.outcome), ["failed"])
    }

    // agy review I-2: a settings write after a failed move creates a current
    // state with empty Limits(). Merging must keep the previous state's
    // active ten-minute deny silence and popup timestamps instead of wiping
    // both.
    func testMergeKeepsActiveSuppressionAndPopups() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let base = Date(timeIntervalSince1970: 1_700_000_000)
        var old = legacyState()
        try old.limits.begin(now: base)
        old.limits.end(approved: true, now: base)
        try old.limits.begin(now: base.addingTimeInterval(10))
        old.limits.end(approved: true, now: base.addingTimeInterval(10))
        try old.limits.begin(now: base.addingTimeInterval(20))
        old.limits.end(approved: false, now: base.addingTimeInterval(20))
        let kept = HelperState()
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup,
            data: try JSONEncoder().encode(kept)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let mergedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        var merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
        XCTAssertThrowsError(try merged.limits.check(now: base.addingTimeInterval(619))) { error in
            XCTAssertEqual(
                error as? Refusal,
                .suppressedAfterDeny(until: base.addingTimeInterval(620)),
                "the merge wiped the active ten-minute deny silence"
            )
        }
        for step in 0..<17 {
            let now = base.addingTimeInterval(621 + Double(step) * 601)
            try merged.limits.begin(now: now)
            merged.limits.end(approved: true, now: now)
        }
        let twentyFirst = base.addingTimeInterval(621 + 17 * 601)
        XCTAssertThrowsError(try merged.limits.check(now: twentyFirst)) { error in
            XCTAssertEqual(
                error as? Refusal,
                .dailyCap,
                "the merge dropped the previous popup window"
            )
        }
    }

    // Round 7: the floor is a strengthening, so merging two states takes the
    // stricter of the two, nil being the least strict, whichever state holds
    // it. The table is typed, never computed by the merge.
    func testMergeKeepsTheStricterFloor() async throws {
        let cases: [(current: TierFloor?, previous: TierFloor?, merged: TierFloor?)] = [
            (nil, nil, nil),
            (nil, .reversible, .reversible),
            (.reversible, nil, .reversible),
            (nil, .irreversible, .irreversible),
            (.escalation, .reversible, .reversible),
            (.reversible, .escalation, .reversible),
            (.irreversible, .escalation, .escalation),
            (.escalation, .irreversible, .escalation),
            (.escalation, .escalation, .escalation),
        ]
        for row in cases {
            let recorder = MigrationRecorder()
            let keychain = FakeMigrationKeychain(recorder: recorder)
            let keys = FakeMigrationKeys(recorder: recorder)
            var old = legacyState()
            old.tierFloor = row.previous
            var current = HelperState()
            current.tierFloor = row.current
            keychain.seed(
                service: KeychainNames.stateService,
                account: "state",
                group: previousGroup,
                data: try JSONEncoder().encode(old)
            )
            keychain.seed(
                service: KeychainNames.stateService,
                account: "state",
                group: currentGroup,
                data: try JSONEncoder().encode(current)
            )

            _ = try await run(keychain: keychain, keys: keys, epoch: 2)

            guard let mergedData = keychain.data(
                service: KeychainNames.stateService,
                account: "state",
                group: currentGroup
            ) else {
                XCTFail("the merged state vanished")
                return
            }
            let merged = try JSONDecoder().decode(HelperState.self, from: mergedData)
            XCTAssertEqual(
                merged.tierFloor,
                row.merged,
                "current \(String(describing: row.current)), previous \(String(describing: row.previous))"
            )
        }
    }

    // The same move into a group that has no state yet carries the previous
    // floor across: the move never drops a floor the owner set.
    func testMoveKeepsThePreviousFloorInAnAddedState() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        var old = legacyState()
        old.tierFloor = .escalation
        keychain.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: previousGroup,
            data: try JSONEncoder().encode(old)
        )

        _ = try await run(keychain: keychain, keys: keys, epoch: 2)

        guard let movedData = keychain.data(
            service: KeychainNames.stateService,
            account: "state",
            group: currentGroup
        ) else {
            XCTFail("the state did not move to the current group")
            return
        }
        let moved = try JSONDecoder().decode(HelperState.self, from: movedData)
        XCTAssertEqual(moved.tierFloor, .escalation, "the move dropped the floor")
        XCTAssertFalse(moved.configured)
        XCTAssertFalse(moved.passwordAsPresence, "the opt-in still resets on the move")
    }

    func testMergeUnionsLegacySpentIDsWithoutProtectingUnrelatedEntries() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let oldAt = now.addingTimeInterval(-80 * 24 * 3600)
        let currentAt = now.addingTimeInterval(-1 * 24 * 3600)
        let stalePostUpgradeAt = now.addingTimeInterval(-35 * 24 * 3600)
        let digest = String(repeating: "cc", count: 32)
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)

        var old = HelperState()
        old.ledger = [
            LedgerEntry(planID: "plan-equal-legacy", sealedSHA256Hex: digest, at: oldAt, keyClass: .passcode, outcome: "applied"),
            LedgerEntry(planID: "plan-diff-legacy", sealedSHA256Hex: digest, at: oldAt, keyClass: .passcode, outcome: "failed"),
            LedgerEntry(planID: "plan-nonspend", sealedSHA256Hex: digest, at: oldAt, keyClass: .passcode, outcome: "denied"),
        ]
        old.legacySpentIDs = ["plan-diff-legacy", "plan-equal-legacy"]

        var current = HelperState()
        current.ledger = [
            LedgerEntry(planID: "plan-equal-legacy", sealedSHA256Hex: digest, at: currentAt, keyClass: .passcode, outcome: "applied"),
            LedgerEntry(planID: "plan-diff-legacy", sealedSHA256Hex: digest, at: currentAt, keyClass: .passcode, outcome: "applied"),
            LedgerEntry(planID: "plan-nonspend", sealedSHA256Hex: digest, at: stalePostUpgradeAt, keyClass: .passcode, outcome: "applied"),
        ]
        for index in 0..<255 {
            current.ledger.append(LedgerEntry(
                planID: String(format: "post-%012x", index),
                sealedSHA256Hex: digest,
                at: stalePostUpgradeAt,
                keyClass: .passcode,
                outcome: "applied"
            ))
        }
        current.legacySpentIDs = ["plan-current-only"]

        keychain.seed(service: KeychainNames.stateService, account: "state", group: previousGroup, data: try JSONEncoder().encode(old))
        keychain.seed(service: KeychainNames.stateService, account: "state", group: currentGroup, data: try JSONEncoder().encode(current))
        _ = try await run(keychain: keychain, keys: keys, epoch: 2)
        let data = try XCTUnwrap(keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup))
        var merged = try JSONDecoder().decode(HelperState.self, from: data)

        XCTAssertEqual(merged.legacySpentIDs, ["plan-current-only", "plan-diff-legacy", "plan-equal-legacy"])
        merged.pruneLedger(now: now)
        XCTAssertEqual(merged.ledger.count, 2, "unrelated >30d post-upgrade entries must still prune")
        XCTAssertTrue(merged.used(planID: "plan-equal-legacy"))
        XCTAssertTrue(merged.used(planID: "plan-diff-legacy"))
        XCTAssertTrue(merged.used(planID: "plan-current-only"))
        XCTAssertFalse(merged.used(planID: "plan-nonspend"))
        XCTAssertNoThrow(try merged.checkLedgerCapacity(now: now))
    }

    func testMergePreservesNewerSpendingTimestampOnNonLegacyOverlap() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let staleAt = now.addingTimeInterval(-40 * 24 * 3600)
        let recentAt = now.addingTimeInterval(-60)
        let digest = String(repeating: "dd", count: 32)

        func mergePair(oldOutcome: String, oldAt: Date, currentOutcome: String, currentAt: Date) async throws -> HelperState {
            let recorder = MigrationRecorder()
            let keychain = FakeMigrationKeychain(recorder: recorder)
            let keys = FakeMigrationKeys(recorder: recorder)
            var old = HelperState()
            old.ledger = [LedgerEntry(planID: "overlap-plan", sealedSHA256Hex: digest, at: oldAt, keyClass: .passcode, outcome: oldOutcome)]
            var current = HelperState()
            current.ledger = [LedgerEntry(planID: "overlap-plan", sealedSHA256Hex: digest, at: currentAt, keyClass: .passcode, outcome: currentOutcome)]
            keychain.seed(service: KeychainNames.stateService, account: "state", group: previousGroup, data: try JSONEncoder().encode(old))
            keychain.seed(service: KeychainNames.stateService, account: "state", group: currentGroup, data: try JSONEncoder().encode(current))
            _ = try await run(keychain: keychain, keys: keys, epoch: 2)
            let data = try XCTUnwrap(keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup))
            return try JSONDecoder().decode(HelperState.self, from: data)
        }

        // Old applied (-40d) + current in_flight (-60s): keeps applied outcome with recent timestamp.
        var oldApplied = try await mergePair(oldOutcome: "applied", oldAt: staleAt, currentOutcome: "in_flight", currentAt: recentAt)
        XCTAssertEqual(oldApplied.ledger.first?.outcome, "applied")
        XCTAssertEqual(oldApplied.ledger.first?.at, recentAt)
        oldApplied.pruneLedger(now: now)
        XCTAssertTrue(oldApplied.used(planID: "overlap-plan"))

        // Current applied (-40d) + old in_flight (-60s): keeps applied outcome with recent timestamp.
        var currentApplied = try await mergePair(oldOutcome: "in_flight", oldAt: recentAt, currentOutcome: "applied", currentAt: staleAt)
        XCTAssertEqual(currentApplied.ledger.first?.outcome, "applied")
        XCTAssertEqual(currentApplied.ledger.first?.at, recentAt)
        currentApplied.pruneLedger(now: now)
        XCTAssertTrue(currentApplied.used(planID: "overlap-plan"))

        // Non-spending denial at -60s does not pull a stale applied timestamp forward.
        var withDenied = try await mergePair(oldOutcome: "applied", oldAt: staleAt, currentOutcome: "denied", currentAt: recentAt)
        XCTAssertEqual(withDenied.ledger.first?.outcome, "applied")
        XCTAssertEqual(withDenied.ledger.first?.at, staleAt)
        withDenied.pruneLedger(now: now)
        XCTAssertFalse(withDenied.used(planID: "overlap-plan"))
    }

    func testMergeKeepsLaterPrunedSpendingThrough() async throws {
        let recorder = MigrationRecorder()
        let keychain = FakeMigrationKeychain(recorder: recorder)
        let keys = FakeMigrationKeys(recorder: recorder)
        let earlier = Date(timeIntervalSince1970: 1_700_000_000)
        let later = Date(timeIntervalSince1970: 1_750_000_000)
        var old = legacyState()
        old.prunedSpendingThrough = later
        var current = HelperState()
        current.prunedSpendingThrough = earlier
        keychain.seed(service: KeychainNames.stateService, account: "state", group: previousGroup, data: try JSONEncoder().encode(old))
        keychain.seed(service: KeychainNames.stateService, account: "state", group: currentGroup, data: try JSONEncoder().encode(current))
        _ = try await run(keychain: keychain, keys: keys, epoch: 2)
        let data = try XCTUnwrap(keychain.data(service: KeychainNames.stateService, account: "state", group: currentGroup))
        let merged = try JSONDecoder().decode(HelperState.self, from: data)
        XCTAssertEqual(merged.prunedSpendingThrough, later, "the merge weakened prunedSpendingThrough")
    }
}
