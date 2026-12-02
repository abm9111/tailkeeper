import ApproverCore
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let testTeamID = "ABCDE12345"
private let testTailnetOne = "T1234CNTRL"
private let testTailnetTwo = "T1234TWO"
private let testClientIDOne = "kExampleClientOne"
private let testClientIDTwo = "kExampleClientTwo"
private let testClientSecretOne = "not-a-secret"
private let testClientSecretTwo = "not-a-secret-two"
private let testPlanID = "plan-0123456789abcdef"
private let testGroup = KeychainNames.accessGroup(teamID: testTeamID, epoch: securityEpoch)

/// A Keychain that keeps its items in memory and records every dictionary it
/// was handed, so a test asserts the whole query, not only that a call
/// happened. It answers the statuses the real keychain answers — duplicate
/// on an add of an existing item, not found on an update or a delete of a
/// missing one — so the stores' tolerances are exercised for real. Nothing
/// here touches the real Keychain.
private final class FakeKeychain: @unchecked Sendable {
    enum Operation: Equatable {
        case add
        case copyMatching
        case update
        case delete
    }

    private struct ItemKey: Hashable {
        let service: String
        let account: String
    }

    private let lock = NSLock()
    private var items: [ItemKey: Data] = [:]
    private var operationLog: [Operation] = []
    private var additions: [[String: any Sendable]] = []
    private var matches: [[String: any Sendable]] = []
    private var updateLog: [([String: any Sendable], [String: any Sendable])] = []
    private var deletionLog: [[String: any Sendable]] = []
    private var nextUpdateStatus: OSStatus?
    private var forcedCopyResult: (OSStatus, Data?)?
    private var forcedAddStatus: OSStatus?
    private var forcedDeleteStatus: OSStatus?

    func api() -> KeychainAPI {
        KeychainAPI(
            add: { query in self.add(query) },
            copyMatching: { query in self.copyMatching(query) },
            update: { query, attributes in self.update(query, attributes) },
            delete: { query in self.delete(query) }
        )
    }

    func forceUpdate(_ status: OSStatus?) {
        lock.lock()
        defer { lock.unlock() }
        nextUpdateStatus = status
    }

    func forceCopy(_ status: OSStatus?) {
        lock.lock()
        defer { lock.unlock() }
        forcedCopyResult = status.map { ($0, nil) }
    }

    func forceCopyResult(status: OSStatus, data: Data?) {
        lock.lock()
        defer { lock.unlock() }
        forcedCopyResult = (status, data)
    }

    func forceAdd(_ status: OSStatus?) {
        lock.lock()
        defer { lock.unlock() }
        forcedAddStatus = status
    }

    func forceDelete(_ status: OSStatus?) {
        lock.lock()
        defer { lock.unlock() }
        forcedDeleteStatus = status
    }

    func seed(service: String, account: String, data: Data) {
        lock.lock()
        defer { lock.unlock() }
        items[ItemKey(service: service, account: account)] = data
    }

    func operations() -> [Operation] {
        lock.lock()
        defer { lock.unlock() }
        return operationLog
    }

    func added() -> [[String: any Sendable]] {
        lock.lock()
        defer { lock.unlock() }
        return additions
    }

    func matched() -> [[String: any Sendable]] {
        lock.lock()
        defer { lock.unlock() }
        return matches
    }

    func updateCalls() -> [([String: any Sendable], [String: any Sendable])] {
        lock.lock()
        defer { lock.unlock() }
        return updateLog
    }

    func deleted() -> [[String: any Sendable]] {
        lock.lock()
        defer { lock.unlock() }
        return deletionLog
    }

    private func add(_ query: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        operationLog.append(.add)
        additions.append(query)
        if let status = forcedAddStatus { return status }
        guard let key = Self.itemKey(of: query),
              let data = query[kSecValueData as String] as? Data else {
            return errSecParam
        }
        guard items[key] == nil else { return errSecDuplicateItem }
        items[key] = data
        return errSecSuccess
    }

    private func copyMatching(_ query: [String: any Sendable]) -> (OSStatus, Data?) {
        lock.lock()
        defer { lock.unlock() }
        operationLog.append(.copyMatching)
        matches.append(query)
        if let forced = forcedCopyResult { return forced }
        guard let key = Self.itemKey(of: query) else { return (errSecParam, nil) }
        guard let data = items[key] else { return (errSecItemNotFound, nil) }
        return (errSecSuccess, data)
    }

    private func update(_ query: [String: any Sendable], _ attributes: [String: any Sendable]) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        operationLog.append(.update)
        updateLog.append((query, attributes))
        if let status = nextUpdateStatus {
            nextUpdateStatus = nil
            return status
        }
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
        operationLog.append(.delete)
        deletionLog.append(query)
        if let status = forcedDeleteStatus { return status }
        guard let key = Self.itemKey(of: query) else { return errSecParam }
        guard items[key] != nil else { return errSecItemNotFound }
        items[key] = nil
        return errSecSuccess
    }

    private static func itemKey(of query: [String: any Sendable]) -> ItemKey? {
        guard let service = query[kSecAttrService as String] as? String,
              let account = query[kSecAttrAccount as String] as? String else {
            return nil
        }
        return ItemKey(service: service, account: account)
    }
}

private func baseQuery(service: String, account: String) -> [String: any Sendable] {
    [
        kSecClass as String: kSecClassGenericPassword as String,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrAccessGroup as String: testGroup,
        kSecUseDataProtectionKeychain as String: true,
        kSecAttrSynchronizable as String: false,
    ]
}

private func readQuery(service: String, account: String) -> [String: any Sendable] {
    var query = baseQuery(service: service, account: account)
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne as String
    return query
}

/// assertDictionary compares every key and count, so a query with an extra or
/// changed member fails even when the interesting key looks right.
private func assertDictionary(
    _ actual: [String: any Sendable],
    equals expected: [String: any Sendable],
    _ message: String = "",
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertEqual(actual.count, expected.count, message, file: file, line: line)
    for (key, value) in expected {
        switch value {
        case let text as String:
            XCTAssertEqual(actual[key] as? String, text, "\(message) \(key)", file: file, line: line)
        case let flag as Bool:
            XCTAssertEqual(actual[key] as? Bool, flag, "\(message) \(key)", file: file, line: line)
        case let data as Data:
            XCTAssertEqual(actual[key] as? Data, data, "\(message) \(key)", file: file, line: line)
        default:
            XCTFail("the expected value for \(key) is not a type this helper compares", file: file, line: line)
        }
    }
}

private final class Flag: @unchecked Sendable {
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

/// openDescriptorCount is how many descriptors this process holds, so a test
/// can prove an update frees the lock file it opened (review 5, M-6 / plant
/// K10).
private func openDescriptorCount() -> Int {
    let limit = getdtablesize()
    guard limit > 0 else { return 0 }
    var count = 0
    for descriptor in 0..<limit where fcntl(descriptor, F_GETFD) >= 0 {
        count += 1
    }
    return count
}

final class KeychainTests: XCTestCase {
    /// The lock file every state store in one test is given. The directory is
    /// created and removed by the test case, so no run leaves a lock behind.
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

    private func stateStore(_ fake: FakeKeychain) -> KeychainStateStore {
        KeychainStateStore(teamID: testTeamID, lockFile: lockPath, api: fake.api())
    }

    func testBaseQueryIsDataProtectionThisDeviceOnly() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        try await store.store(
            tailnetID: testTailnetOne,
            clientID: testClientIDOne,
            secret: testClientSecretOne
        )

        let additions = fake.added()
        XCTAssertEqual(additions.count, 1)
        let add = additions[0]
        XCTAssertEqual(add.count, 8, "the add is the base query plus accessibility and the value")
        XCTAssertEqual(add[kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(add[kSecAttrService as String] as? String, KeychainNames.clientService)
        XCTAssertEqual(add[kSecAttrAccount as String] as? String, testTailnetOne)
        XCTAssertEqual(add[kSecAttrAccessGroup as String] as? String, testGroup)
        XCTAssertEqual(add[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(
            add[kSecAttrAccessible as String] as? String,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        )
        XCTAssertEqual(add[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertNotNil(add[kSecValueData as String] as? Data)

        try await store.remove(tailnetID: testTailnetOne)
        let deletions = fake.deleted()
        XCTAssertEqual(deletions.count, 1)
        assertDictionary(
            deletions[0],
            equals: baseQuery(service: KeychainNames.clientService, account: testTailnetOne),
            "a match query is the whole base query"
        )
        XCTAssertNil(deletions[0][kSecAttrAccessible as String])
    }

    func testReadQueryIsTheWholeBaseQueryPlusReturn() async throws {
        let fake = FakeKeychain()
        let state = try JSONEncoder().encode(HelperState())
        fake.seed(service: KeychainNames.stateService, account: "state", data: state)
        let store = stateStore(fake)
        _ = try await store.load()
        let matches = fake.matched()
        XCTAssertEqual(matches.count, 1)
        assertDictionary(
            matches[0],
            equals: readQuery(service: KeychainNames.stateService, account: "state"),
            "the read query"
        )
    }

    func testUpdateQueryAndAttributesAreWhole() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        var saved = HelperState()
        saved.highestEpoch = securityEpoch
        saved.killSwitch = true
        // The first save has no item and falls through to add; the second one
        // is the update whose query and attributes this test inspects.
        try await store.save(saved)
        try await store.save(saved)
        let calls = fake.updateCalls()
        XCTAssertEqual(calls.count, 2)
        let (query, attributes) = calls[1]
        assertDictionary(
            query,
            equals: baseQuery(service: KeychainNames.stateService, account: "state"),
            "the update query"
        )
        XCTAssertEqual(attributes.count, 1, "the update carries only the value")
        XCTAssertEqual(
            Set(attributes.keys),
            Set([kSecValueData as String]),
            "the update carries attributes no caller named"
        )
        guard let data = attributes[kSecValueData as String] as? Data else {
            XCTFail("the update carries no value")
            return
        }
        XCTAssertEqual(try JSONDecoder().decode(HelperState.self, from: data), saved)
    }

    func testAccessGroupCarriesEpoch() {
        XCTAssertEqual(
            KeychainNames.accessGroup(teamID: testTeamID, epoch: 1),
            "ABCDE12345.dev.shadow.tailkeeper.approver.e1"
        )
        XCTAssertEqual(
            KeychainNames.accessGroup(teamID: testTeamID, epoch: 2),
            "ABCDE12345.dev.shadow.tailkeeper.approver.e2"
        )
        XCTAssertNotEqual(
            KeychainNames.accessGroup(teamID: testTeamID, epoch: 1),
            KeychainNames.accessGroup(teamID: testTeamID, epoch: 2)
        )
    }

    func testMissingStateIsUnconfigured() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        let state = try await store.load()
        XCTAssertFalse(state.configured)
        XCTAssertTrue(state.ledger.isEmpty)
        XCTAssertEqual(state.highestEpoch, 0)
        XCTAssertFalse(state.killSwitch)
        XCTAssertFalse(state.passwordAsPresence)
        XCTAssertEqual(fake.operations(), [.copyMatching])
    }

    func testUndecodableStateThrows() async throws {
        let fake = FakeKeychain()
        fake.seed(service: KeychainNames.stateService, account: "state", data: Data("not json".utf8))
        let store = stateStore(fake)
        do {
            _ = try await store.load()
            XCTFail("a corrupt state item loaded")
        } catch {
            XCTAssertEqual(error as? KeychainError, .undecodable)
        }
    }

    func testSuccessWithoutPayloadThrows() async throws {
        let fake = FakeKeychain()
        fake.forceCopyResult(status: errSecSuccess, data: nil)
        let store = stateStore(fake)
        do {
            _ = try await store.load()
            XCTFail("a successful read with no item was treated as a state")
        } catch {
            XCTAssertEqual(error as? KeychainError, .undecodable)
        }
    }

    func testOtherStatusThrows() async throws {
        let fake = FakeKeychain()
        fake.forceCopy(errSecInteractionNotAllowed)
        let state = stateStore(fake)
        do {
            _ = try await state.load()
            XCTFail("a failing read was treated as an empty state")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecInteractionNotAllowed))
        }

        fake.forceAdd(errSecAuthFailed)
        let secrets = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        do {
            try await secrets.store(
                tailnetID: testTailnetOne,
                clientID: testClientIDOne,
                secret: testClientSecretOne
            )
            XCTFail("a failing add was reported as a save")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
    }

    func testNonNotFoundUpdateFailureThrows() async throws {
        let fake = FakeKeychain()
        fake.forceUpdate(errSecAuthFailed)
        let store = stateStore(fake)
        do {
            try await store.save(HelperState())
            XCTFail("a failing update was reported as a save")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
        XCTAssertEqual(fake.operations(), [.update], "a failed update fell through to add")
    }

    func testSaveUpdatesThenAddsWhenMissing() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        try await store.save(HelperState())
        XCTAssertEqual(fake.operations(), [.update, .add])
        XCTAssertEqual(fake.updateCalls().count, 1)
        XCTAssertEqual(fake.added().count, 1)

        let (query, attributes) = fake.updateCalls()[0]
        XCTAssertEqual(query[kSecAttrService as String] as? String, KeychainNames.stateService)
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, "state")
        XCTAssertNotNil(attributes[kSecValueData as String] as? Data)

        try await store.save(HelperState())
        XCTAssertEqual(fake.operations(), [.update, .add, .update])
        XCTAssertEqual(fake.updateCalls().count, 2)
        XCTAssertEqual(fake.added().count, 1, "an existing item is updated, never added again")
    }

    func testRemoveIsIdempotentAndReportsOtherFailures() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        fake.forceDelete(errSecItemNotFound)
        do {
            try await store.remove(tailnetID: testTailnetOne)
        } catch {
            XCTFail("removing a missing item threw \(error)")
        }
        XCTAssertEqual(
            fake.deleted()[0][kSecAttrAccessGroup as String] as? String,
            testGroup,
            "the delete query carried no access group"
        )

        fake.forceDelete(errSecAuthFailed)
        do {
            try await store.remove(tailnetID: testTailnetOne)
            XCTFail("a failing delete was reported as removed")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
    }

    func testSecretItemIsS9JSON() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        try await store.store(
            tailnetID: testTailnetOne,
            clientID: testClientIDOne,
            secret: testClientSecretOne
        )
        guard let data = fake.added()[0][kSecValueData as String] as? Data else {
            XCTFail("the secret item carried no value")
            return
        }
        let object = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        XCTAssertEqual(object?.count, 2, "the secret item is not S9's two-member JSON")
        XCTAssertEqual(object?["client_id"] as? String, testClientIDOne)
        XCTAssertEqual(object?["secret"] as? String, testClientSecretOne)
        XCTAssertNil(object?["clientID"])
    }

    func testCFDictionaryKeepsBooleanAndDataTypes() {
        let bridged = KeychainAPI.cfDictionary([
            "flag": true,
            "blob": Data([0x01, 0x02, 0x03]),
            "name": "value",
        ]) as NSDictionary
        XCTAssertEqual(bridged["flag"] as? Bool, true)
        XCTAssertEqual(bridged["blob"] as? Data, Data([0x01, 0x02, 0x03]))
        XCTAssertEqual(bridged["name"] as? String, "value")
        let flag = bridged["flag"] as AnyObject
        XCTAssertEqual(CFGetTypeID(flag), CFBooleanGetTypeID(), "the boolean was bridged away")
        let blob = bridged["blob"] as AnyObject
        XCTAssertEqual(CFGetTypeID(blob), CFDataGetTypeID(), "the data was bridged away")
    }

    func testStateRoundTrip() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        var saved = HelperState()
        saved.highestEpoch = securityEpoch
        saved.killSwitch = true
        saved.passwordAsPresence = true
        saved.ledger.append(
            LedgerEntry(
                planID: testPlanID,
                sealedSHA256Hex: String(repeating: "a", count: 64),
                at: Date(timeIntervalSince1970: 1_700_000_000),
                keyClass: .biometric,
                outcome: "applied",
                passwordAsPresence: true
            )
        )
        try await store.save(saved)
        let loaded = try await store.load()
        XCTAssertEqual(loaded, saved)
    }

    func testSecretRoundTripByTailnet() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        try await store.store(
            tailnetID: testTailnetOne,
            clientID: testClientIDOne,
            secret: testClientSecretOne
        )
        try await store.store(
            tailnetID: testTailnetTwo,
            clientID: testClientIDTwo,
            secret: testClientSecretTwo
        )

        let first = try await store.credentials(tailnetID: testTailnetOne)
        XCTAssertEqual(first.clientID, testClientIDOne)
        XCTAssertEqual(first.secret, testClientSecretOne)
        let second = try await store.credentials(tailnetID: testTailnetTwo)
        XCTAssertEqual(second.clientID, testClientIDTwo)
        XCTAssertEqual(second.secret, testClientSecretTwo)

        XCTAssertEqual(fake.added().count, 2, "one item per tailnet")
        XCTAssertEqual(
            Set(fake.added().compactMap { $0[kSecAttrAccount as String] as? String }),
            Set([testTailnetOne, testTailnetTwo])
        )
    }

    func testMissingSecretThrows() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        do {
            _ = try await store.credentials(tailnetID: testTailnetOne)
            XCTFail("a missing client was returned as credentials")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecItemNotFound))
        }
    }

    func testRemoveDeletesOnlyThatTailnet() async throws {
        let fake = FakeKeychain()
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        try await store.store(
            tailnetID: testTailnetOne,
            clientID: testClientIDOne,
            secret: testClientSecretOne
        )
        try await store.store(
            tailnetID: testTailnetTwo,
            clientID: testClientIDTwo,
            secret: testClientSecretTwo
        )
        try await store.remove(tailnetID: testTailnetOne)

        let deletions = fake.deleted()
        XCTAssertEqual(deletions.count, 1)
        XCTAssertEqual(deletions[0][kSecAttrAccount as String] as? String, testTailnetOne)
        XCTAssertEqual(deletions[0][kSecAttrAccessGroup as String] as? String, testGroup)
        do {
            _ = try await store.credentials(tailnetID: testTailnetOne)
            XCTFail("the removed tailnet still had credentials")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecItemNotFound))
        }
        let kept = try await store.credentials(tailnetID: testTailnetTwo)
        XCTAssertEqual(kept.clientID, testClientIDTwo)
    }

    func testSecretNeverInErrors() async throws {
        let fake = FakeKeychain()
        fake.forceAdd(errSecAuthFailed)
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        do {
            try await store.store(
                tailnetID: testTailnetOne,
                clientID: testClientIDOne,
                secret: testClientSecretOne
            )
            XCTFail("a failing add was reported as a save")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
            let text = String(describing: error)
            XCTAssertFalse(text.contains(testClientSecretOne), "the error names the secret")
            XCTAssertFalse(text.contains(testClientIDOne), "the error names the client id")
        }
    }

    func testStateUpdateGateSerializesTheCriticalSection() async throws {
        let gate = StateUpdateGate()
        await gate.acquire()
        let entered = Flag()
        let task = Task {
            await gate.acquire()
            entered.set()
            gate.release()
        }
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertFalse(entered.get(), "a second acquisition entered while the gate was held")
        gate.release()
        let deadline = Date().addingTimeInterval(2)
        while !entered.get() && Date() < deadline {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(entered.get(), "the released gate did not let the waiter in")
        await task.value
    }

    func testConcurrentUpdatesBothLand() async throws {
        let fake = FakeKeychain()
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let lockFile = directory.appendingPathComponent("helper-state.lock").path
        let store = KeychainStateStore(teamID: testTeamID, lockFile: lockFile, api: fake.api())
        try await store.save(HelperState())

        let first = LedgerEntry(
            planID: testPlanID,
            sealedSHA256Hex: String(repeating: "a", count: 64),
            at: Date(timeIntervalSince1970: 1_700_000_000),
            keyClass: .passcode,
            outcome: "denied"
        )
        let second = LedgerEntry(
            planID: "plan-fedcba9876543210",
            sealedSHA256Hex: String(repeating: "b", count: 64),
            at: Date(timeIntervalSince1970: 1_700_000_100),
            keyClass: .biometric,
            outcome: "applied"
        )
        async let one: Void = store.update { state in state.ledger.append(first) }
        async let two: Void = store.update { state in state.ledger.append(second) }
        _ = try await (one, two)

        let loaded = try await store.load()
        XCTAssertEqual(loaded.ledger.count, 2, "one concurrent update overwrote the other")
        XCTAssertEqual(Set(loaded.ledger.map { $0.planID }), Set([testPlanID, second.planID]))
        XCTAssertTrue(
            FileManager.default.fileExists(atPath: lockFile),
            "the update did not use the lock file it was given"
        )
    }

    // Review 4, N-4: a second holder of the lock must keep a change out until
    // it lets go, then the waiting update proceeds.
    func testUpdateWaitsForAnotherDescriptorHoldingTheLock() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        try await store.save(HelperState())
        let holder = open(lockPath, O_CREAT | O_RDWR, 0o600)
        XCTAssertGreaterThanOrEqual(holder, 0)
        defer { _ = Darwin.close(holder) }
        XCTAssertEqual(flock(holder, LOCK_EX | LOCK_NB), 0)

        let entered = Flag()
        let task = Task { () -> Void in
            _ = try? await store.update { state in
                entered.set()
                state.highestEpoch = 1
            }
        }
        try await Task.sleep(nanoseconds: 200_000_000)
        XCTAssertFalse(entered.get(), "the update ran while another descriptor held the lock")
        _ = flock(holder, LOCK_UN)

        let deadline = Date().addingTimeInterval(3)
        while !entered.get() && Date() < deadline {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(entered.get(), "the released lock did not let the update in")
        await task.value
        let loaded = try await store.load()
        XCTAssertEqual(loaded.highestEpoch, 1)
    }

    // Review 4, N-4: a lock file this process cannot open refuses the update
    // before any transform runs.
    func testUnopenableLockFileRefusesAndRunsNoTransform() async throws {
        let fake = FakeKeychain()
        let missing = lockDirectory.appendingPathComponent("missing/helper-state.lock").path
        let store = KeychainStateStore(teamID: testTeamID, lockFile: missing, api: fake.api())
        let entered = Flag()
        do {
            _ = try await store.update { state in
                entered.set()
                state.highestEpoch = 1
            }
            XCTFail("an update ran without its lock file")
        } catch {
            XCTAssertEqual(error as? KeychainError, .lockUnavailable)
        }
        XCTAssertFalse(entered.get(), "the transform ran without the lock")
        XCTAssertTrue(fake.operations().isEmpty, "the update touched the Keychain without the lock")
    }

    // Review 4, N-4 and n-6: a lock held past the bounded wait refuses with
    // lockUnavailable and runs no transform; it does not wait forever.
    func testLockHeldPastTheDeadlineRefusesAndRunsNoTransform() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        let holder = open(lockPath, O_CREAT | O_RDWR, 0o600)
        XCTAssertGreaterThanOrEqual(holder, 0)
        defer { _ = Darwin.close(holder) }
        XCTAssertEqual(flock(holder, LOCK_EX | LOCK_NB), 0)
        let release = Task {
            try? await Task.sleep(nanoseconds: 2_400_000_000)
            _ = flock(holder, LOCK_UN)
        }
        defer { release.cancel() }

        let entered = Flag()
        let started = Date()
        do {
            _ = try await store.update { state in
                entered.set()
                state.highestEpoch = 1
            }
            XCTFail("an update ran while another descriptor held the lock")
        } catch {
            XCTAssertEqual(error as? KeychainError, .lockUnavailable)
        }
        XCTAssertGreaterThanOrEqual(
            Date().timeIntervalSince(started),
            1.9,
            "the lock wait was shorter than the bound"
        )
        XCTAssertFalse(entered.get(), "the transform ran without the lock")
        XCTAssertTrue(fake.operations().isEmpty, "the update touched the Keychain without the lock")
    }

    // Review 4, n-6: the lock descriptor is close-on-exec, so a helper cannot
    // hand the lock to a child it execs.
    func testLockDescriptorIsCloseOnExec() throws {
        let descriptor = StateFileLock.openDescriptor(lockPath)
        XCTAssertGreaterThanOrEqual(descriptor, 0)
        defer { _ = Darwin.close(descriptor) }
        XCTAssertEqual(
            fcntl(descriptor, F_GETFD) & FD_CLOEXEC,
            FD_CLOEXEC,
            "the lock descriptor is inheritable across exec"
        )
    }

    // Review 4, N-4: the in-process gate is shared per lock path, so two stores
    // opened on one file cannot each hold a gate of their own.
    func testTheInProcessGateIsSharedPerLockPath() {
        let first = KeychainStateStore.gates.gate(for: lockPath)
        let second = KeychainStateStore.gates.gate(for: lockPath)
        let other = KeychainStateStore.gates.gate(for: lockPath + ".other")
        XCTAssertTrue(first === second, "two stores on one lock file got separate gates")
        XCTAssertFalse(first === other, "two lock files shared one gate")
    }

    // Review 5, I-2: a cancelled update must stop waiting at once. A sleep that
    // swallows cancellation spins at the lock for the rest of the deadline,
    // holding a cooperative thread for two seconds.
    func testCancelledLockWaiterReturnsAtOnce() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        let holder = open(lockPath, O_CREAT | O_RDWR, 0o600)
        XCTAssertGreaterThanOrEqual(holder, 0)
        defer { _ = Darwin.close(holder) }
        XCTAssertEqual(flock(holder, LOCK_EX | LOCK_NB), 0)

        let entered = Flag()
        let task = Task { () -> KeychainError? in
            do {
                _ = try await store.update { state in
                    entered.set()
                    state.highestEpoch = 1
                }
                return nil
            } catch {
                return error as? KeychainError
            }
        }
        try await Task.sleep(nanoseconds: 200_000_000)
        let started = Date()
        task.cancel()
        let error = await task.value
        XCTAssertEqual(error, .lockUnavailable)
        XCTAssertLessThan(
            Date().timeIntervalSince(started),
            1.0,
            "a cancelled waiter spun until the two-second deadline"
        )
        XCTAssertFalse(entered.get(), "the transform ran after cancellation")
        XCTAssertTrue(fake.operations().isEmpty, "the update touched the Keychain without the lock")
    }

    // Review 5, M-6: every update opens the lock file; an update that never
    // closes it leaks a descriptor per approval (plant K10).
    func testUpdateDoesNotLeakTheLockDescriptor() async throws {
        let fake = FakeKeychain()
        let store = stateStore(fake)
        try await store.save(HelperState())
        let before = openDescriptorCount()
        for round in 0..<20 {
            _ = try await store.update { state in
                state.highestEpoch = round
            }
        }
        XCTAssertEqual(
            openDescriptorCount(),
            before,
            "an update leaked the lock descriptor it opened"
        )
    }

    // Ruling B8: Remove deletes every write client of this helper in one call,
    // and the query names no account.
    func testRemoveAllQueryHasNoAccount() async throws {
        let fake = FakeKeychain()
        fake.forceDelete(errSecSuccess)
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        try await store.removeAll()

        let deletions = fake.deleted()
        XCTAssertEqual(deletions.count, 1)
        assertDictionary(
            deletions[0],
            equals: [
                kSecClass as String: kSecClassGenericPassword as String,
                kSecAttrService as String: KeychainNames.clientService,
                kSecAttrAccessGroup as String: testGroup,
                kSecUseDataProtectionKeychain as String: true,
            ],
            "the remove-all query"
        )
        XCTAssertNil(deletions[0][kSecAttrAccount as String], "the remove-all query named an account")
        XCTAssertNil(deletions[0][kSecAttrAccessible as String])
        XCTAssertNil(deletions[0][kSecAttrSynchronizable as String])
    }

    func testRemoveAllNotFoundIsSuccess() async throws {
        let fake = FakeKeychain()
        fake.forceDelete(errSecItemNotFound)
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        do {
            try await store.removeAll()
        } catch {
            XCTFail("removing no client threw \(error)")
        }
        XCTAssertEqual(fake.deleted().count, 1)
    }

    func testRemoveAllOtherStatusThrows() async throws {
        let fake = FakeKeychain()
        fake.forceDelete(errSecAuthFailed)
        let store = KeychainSecretStore(teamID: testTeamID, api: fake.api())
        do {
            try await store.removeAll()
            XCTFail("a failing remove-all was reported as removed")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
    }

    // Final review F1, M-7: the fake answers the statuses the real keychain
    // answers — duplicate on an add of an existing item, not found on an
    // update or a delete of a missing one — so every tolerance in the stores
    // and the epoch move is exercised the way it is met on this Mac, and a
    // fake that drifts back to overwrite-and-always-succeed fails here first.
    // The move scenario at the end pins the source side of this task: with
    // both states readable the epoch move merges the ledgers into the
    // current group, which the code before this task never wrote (it kept
    // the current state untouched), so this test fails against that source.
    func testFakeKeychainAnswersSecItemStatuses() async throws {
        let fake = FakeKeychain()
        fake.seed(service: KeychainNames.stateService, account: "state", data: Data("kept".utf8))
        let stateQuery: [String: any Sendable] = [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: KeychainNames.stateService,
            kSecAttrAccount as String: "state",
            kSecAttrAccessGroup as String: testGroup,
        ]
        var absentQuery = stateQuery
        absentQuery[kSecAttrAccount as String] = "absent"
        var addQuery = stateQuery
        addQuery[kSecValueData as String] = Data("other".utf8)
        let addStatus = fake.api().add(addQuery)
        XCTAssertEqual(addStatus, errSecDuplicateItem, "an add of an existing item answered success")
        let kept = fake.api().copyMatching(stateQuery)
        XCTAssertEqual(kept.1, Data("kept".utf8), "a duplicate add overwrote the item")
        let missingUpdate = fake.api().update(
            absentQuery,
            [kSecValueData as String: Data("value".utf8)]
        )
        XCTAssertEqual(missingUpdate, errSecItemNotFound, "an update of a missing item answered success")
        let missingDelete = fake.api().delete(absentQuery)
        XCTAssertEqual(missingDelete, errSecItemNotFound, "a delete of a missing item answered success")

        let recorder = MigrationRecorder()
        let grouped = FakeMigrationKeychain(recorder: recorder)
        var previousState = HelperState()
        previousState.ledger = [
            LedgerEntry(
                planID: testPlanID,
                sealedSHA256Hex: String(repeating: "ab", count: 32),
                at: Date(timeIntervalSince1970: 1_700_000_000),
                keyClass: .biometric,
                outcome: "applied"
            )
        ]
        previousState.highestEpoch = 1
        grouped.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: KeychainNames.accessGroup(teamID: testTeamID, epoch: 1),
            data: try JSONEncoder().encode(previousState)
        )
        grouped.seed(
            service: KeychainNames.stateService,
            account: "state",
            group: KeychainNames.accessGroup(teamID: testTeamID, epoch: 2),
            data: try JSONEncoder().encode(HelperState())
        )

        let moved = try await EpochMigration.run(
            api: grouped.api(),
            keys: KeyAPI(
                create: { _, _, _ in throw EnclaveError.keyMissing },
                exists: { _, _ in false },
                sign: { _, _, _, _ in throw EnclaveError.keyMissing },
                delete: { _, _ in errSecSuccess }
            ),
            teamID: testTeamID,
            epoch: 2,
            lock: NoopStatusTestLock()
        )

        XCTAssertEqual(moved, .moved(secrets: 0))
        guard let mergedData = grouped.data(
            service: KeychainNames.stateService,
            account: "state",
            group: KeychainNames.accessGroup(teamID: testTeamID, epoch: 2)
        ) else {
            XCTFail("the merged state vanished")
            return
        }
        XCTAssertEqual(
            try JSONDecoder().decode(HelperState.self, from: mergedData).ledger.map(\.planID),
            [testPlanID],
            "the move kept the current state and lost the previous ledger"
        )
    }
}

/// A lock that takes nothing: the merge scenario in the fake-status test
/// only needs the move to run, not to hold a real file lock.
private struct NoopStatusTestLock: StateUpdateLock {
    func hold<T: Sendable>(_ body: @Sendable () throws -> T) async throws -> T {
        try body()
    }
}
