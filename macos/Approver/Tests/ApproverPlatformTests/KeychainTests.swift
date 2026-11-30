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

/// A Keychain that keeps its items in memory and records every dictionary it
/// was handed, so a test asserts the whole query, not only that a call
/// happened. Nothing here touches the real Keychain.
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
    private var forcedCopyStatus: OSStatus?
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
        forcedCopyStatus = status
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
        items[key] = data
        return errSecSuccess
    }

    private func copyMatching(_ query: [String: any Sendable]) -> (OSStatus, Data?) {
        lock.lock()
        defer { lock.unlock() }
        operationLog.append(.copyMatching)
        matches.append(query)
        if let status = forcedCopyStatus { return (status, nil) }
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

final class KeychainTests: XCTestCase {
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
        XCTAssertEqual(
            add[kSecAttrAccessGroup as String] as? String,
            KeychainNames.accessGroup(teamID: testTeamID, epoch: securityEpoch)
        )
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
        XCTAssertEqual(deletions[0].count, 6, "a match query is the base query alone")
        XCTAssertEqual(deletions[0][kSecClass as String] as? String, kSecClassGenericPassword as String)
        XCTAssertEqual(deletions[0][kSecAttrService as String] as? String, KeychainNames.clientService)
        XCTAssertEqual(deletions[0][kSecAttrAccount as String] as? String, testTailnetOne)
        XCTAssertEqual(deletions[0][kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(deletions[0][kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertNil(deletions[0][kSecAttrAccessible as String])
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
        let store = KeychainStateStore(teamID: testTeamID, api: fake.api())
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
        let store = KeychainStateStore(teamID: testTeamID, api: fake.api())
        do {
            _ = try await store.load()
            XCTFail("a corrupt state item loaded")
        } catch {
            XCTAssertEqual(error as? KeychainError, .undecodable)
        }
    }

    func testOtherStatusThrows() async throws {
        let fake = FakeKeychain()
        fake.forceCopy(errSecInteractionNotAllowed)
        let state = KeychainStateStore(teamID: testTeamID, api: fake.api())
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

    func testSaveUpdatesThenAddsWhenMissing() async throws {
        let fake = FakeKeychain()
        let store = KeychainStateStore(teamID: testTeamID, api: fake.api())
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

    func testStateRoundTrip() async throws {
        let fake = FakeKeychain()
        let store = KeychainStateStore(teamID: testTeamID, api: fake.api())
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

}
