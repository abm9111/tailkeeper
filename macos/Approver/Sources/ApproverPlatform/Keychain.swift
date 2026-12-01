// The helper's Keychain (rulings R5 and S9). One data-protection item holds the
// helper's state; one item per tailnet holds that tailnet's write client. Both
// are generic passwords, available only on this device, never synchronised, in
// an access group that changes with the security epoch, so an older signed
// helper cannot reach what this one wrote. The four SecItem calls sit behind
// KeychainAPI: the tests hand in a fake that records every dictionary, and the
// live value is the only code that talks to the Keychain.

import ApproverCore
import Foundation
import Security

/// One item a copyAll query found: the account it was stored under and its
/// value. The epoch move re-adds both under the new access group.
public struct KeychainItem: Equatable, Sendable {
    public let account: String
    public let data: Data

    public init(account: String, data: Data) {
        self.account = account
        self.data = data
    }
}

/// The Keychain operations, as the stores see them.
public struct KeychainAPI: Sendable {
    public var add: @Sendable ([String: any Sendable]) -> OSStatus
    public var copyMatching: @Sendable ([String: any Sendable]) -> (OSStatus, Data?)
    public var update: @Sendable ([String: any Sendable], [String: any Sendable]) -> OSStatus
    public var delete: @Sendable ([String: any Sendable]) -> OSStatus
    /// copyAll lists every item a query matches, with its account and value,
    /// because the epoch move has to re-add each under the new access group and
    /// the single-item copyMatching cannot carry more than one. The default
    /// refuses, so a shim built without it cannot move anything.
    public var copyAll: @Sendable ([String: any Sendable]) -> (OSStatus, [KeychainItem]?) = { _ in
        (errSecUnimplemented, nil)
    }

    /// live is the whole Keychain surface the helper uses: five calls and no
    /// branches. No test calls it.
    public static let live = KeychainAPI(
        add: { query in
            SecItemAdd(KeychainAPI.cfDictionary(query), nil)
        },
        copyMatching: { query in
            var result: CFTypeRef?
            let status = SecItemCopyMatching(KeychainAPI.cfDictionary(query), &result)
            return (status, result as? Data)
        },
        update: { query, attributes in
            SecItemUpdate(KeychainAPI.cfDictionary(query), KeychainAPI.cfDictionary(attributes))
        },
        delete: { query in
            SecItemDelete(KeychainAPI.cfDictionary(query))
        },
        copyAll: { query in
            KeychainAPI.copyEvery(query)
        }
    )

    /// cfDictionary bridges a recorded dictionary for the SecItem calls. The
    /// values the helper uses are strings, booleans and data; a key object is
    /// never in a query.
    static func cfDictionary(_ values: [String: any Sendable]) -> CFDictionary {
        var bridged: [String: Any] = [:]
        for (key, value) in values {
            bridged[key] = value
        }
        return bridged as CFDictionary
    }

    /// copyEvery is the one live read that returns more than one item. It asks
    /// for attributes and data, so each row carries the account to re-add the
    /// value under.
    private static func copyEvery(_ query: [String: any Sendable]) -> (OSStatus, [KeychainItem]?) {
        var all = query
        all[kSecMatchLimit as String] = kSecMatchLimitAll as String
        all[kSecReturnAttributes as String] = true
        all[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(cfDictionary(all), &result)
        if status == errSecItemNotFound { return (errSecItemNotFound, []) }
        guard status == errSecSuccess else { return (status, nil) }
        guard let rows = result as? [[String: Any]] else { return (errSecDecode, nil) }
        var items: [KeychainItem] = []
        for row in rows {
            guard let account = row[kSecAttrAccount as String] as? String,
                  let data = row[kSecValueData as String] as? Data else { continue }
            items.append(KeychainItem(account: account, data: data))
        }
        return (errSecSuccess, items)
    }
}

/// Why a Keychain operation failed. The status carries no value: a secret is
/// never part of an error, a description or a log line.
public enum KeychainError: Error, Equatable {
    case status(OSStatus)
    case undecodable
    /// lockUnavailable is a lock file this process cannot open or lock: the
    /// update is refused rather than run unserialised.
    case lockUnavailable
}

extension KeychainError: CustomStringConvertible {
    public var description: String {
        switch self {
        case let .status(status):
            return "keychain status \(status)"
        case .undecodable:
            return "keychain item does not decode"
        case .lockUnavailable:
            return "keychain lock file unavailable"
        }
    }
}

/// The names and the access group the items live in.
public enum KeychainNames {
    public static let stateService = "dev.shadow.tailkeeper.approver.state"
    public static let clientService = "dev.shadow.tailkeeper.approver.client"

    /// accessGroup changes with the security epoch (ruling R5): an older
    /// signed helper cannot read the current secret or keys.
    public static func accessGroup(teamID: String, epoch: Int) -> String {
        "\(teamID).dev.shadow.tailkeeper.approver.e\(epoch)"
    }

    /// accessGroups is what the entitlement lists (ruling B9): the current
    /// group and, above epoch 1, the one before it, so the launch that moves an
    /// epoch can still read what it is moving.
    public static func accessGroups(teamID: String, epoch: Int) -> [String] {
        let current = accessGroup(teamID: teamID, epoch: epoch)
        guard epoch > 1 else { return [current] }
        return [current, accessGroup(teamID: teamID, epoch: epoch - 1)]
    }
}

/// The dictionaries every operation shares. A match, update or delete query is
/// the base query; an add carries the accessibility and the value; a read adds
/// the return keys.
private enum KeychainQuery {
    static func base(service: String, account: String, group: String) -> [String: any Sendable] {
        [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
    }

    static func add(
        service: String,
        account: String,
        group: String,
        data: Data
    ) -> [String: any Sendable] {
        var query = base(service: service, account: account, group: group)
        query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        query[kSecValueData as String] = data
        return query
    }

    static func match(service: String, account: String, group: String) -> [String: any Sendable] {
        var query = base(service: service, account: account, group: group)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne as String
        return query
    }

    /// deleteAll matches every generic-password item of a service in a group.
    /// It names no account, because Remove deletes whatever tailnets stored.
    static func deleteAll(service: String, group: String) -> [String: any Sendable] {
        [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: service,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }
}

/// The three operations both stores share, written once so the update-then-add
/// rule and the status mapping cannot drift apart.
enum KeychainStore {
    static func group(teamID: String) -> String {
        KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
    }

    /// save updates the item, and adds it once when the update reports that it
    /// is missing. Any other status is a failure, never a reset.
    static func save(
        api: KeychainAPI,
        service: String,
        account: String,
        group: String,
        data: Data
    ) throws {
        let base = KeychainQuery.base(service: service, account: account, group: group)
        let attributes: [String: any Sendable] = [kSecValueData as String: data]
        let updateStatus = api.update(base, attributes)
        if updateStatus == errSecSuccess { return }
        guard updateStatus == errSecItemNotFound else {
            throw KeychainError.status(updateStatus)
        }
        let addStatus = api.add(
            KeychainQuery.add(service: service, account: account, group: group, data: data)
        )
        guard addStatus == errSecSuccess else {
            throw KeychainError.status(addStatus)
        }
    }

    /// read returns nil only when the item is missing: every other status, and
    /// a missing payload, throws.
    static func read(
        api: KeychainAPI,
        service: String,
        account: String,
        group: String
    ) throws -> Data? {
        let (status, data) = api.copyMatching(
            KeychainQuery.match(service: service, account: account, group: group)
        )
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw KeychainError.status(status) }
        guard let data else { throw KeychainError.undecodable }
        return data
    }

    /// remove is idempotent: an item that is already gone is not an error.
    static func remove(
        api: KeychainAPI,
        service: String,
        account: String,
        group: String
    ) throws {
        let status = api.delete(KeychainQuery.base(service: service, account: account, group: group))
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status)
        }
    }
}

/// The in-process half of the update lock (review 3, task 15): an async mutex
/// that holds the whole load-transform-save. The protocol extension in
/// ApproverCore can only do load, transform and save one after the other, so a
/// second writer that lands between them would be overwritten; this gate makes
/// every update in one process run alone.
final class StateUpdateGate: @unchecked Sendable {
    private let lock = NSLock()
    private var held = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        let immediate: Bool = lock.withLock {
            if held { return false }
            held = true
            return true
        }
        guard !immediate else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let take: Bool = lock.withLock {
                if held {
                    waiters.append(continuation)
                    return false
                }
                held = true
                return true
            }
            if take { continuation.resume() }
        }
    }

    func release() {
        let next: CheckedContinuation<Void, Never>? = lock.withLock {
            if waiters.isEmpty {
                held = false
                return nil
            }
            return waiters.removeFirst()
        }
        next?.resume()
    }
}

/// The gates one process shares, keyed by the lock file they guard: two stores
/// opened on the same path must never run their updates at once, because each
/// store's own gate would let them interleave (review 4, N-4).
final class StateGateRegistry: @unchecked Sendable {
    private let lock = NSLock()
    private var gates: [String: StateUpdateGate] = [:]

    func gate(for path: String) -> StateUpdateGate {
        lock.lock()
        defer { lock.unlock() }
        if let existing = gates[path] { return existing }
        let gate = StateUpdateGate()
        gates[path] = gate
        return gate
    }
}

/// The cross-process half: an exclusive flock on the lock file the store was
/// given, so a helper started twice cannot interleave an update with itself.
/// The lock is taken without blocking the cooperative thread past a bounded
/// deadline, and the descriptor is close-on-exec (review 4, N-4 and n-6).
final class StateFileLock: @unchecked Sendable {
    /// How long an update waits for another process before it refuses.
    static let deadline: TimeInterval = 2
    /// How often a waiting update retries a non-blocking flock.
    static let retry: TimeInterval = 0.02

    private let path: String

    init(path: String) {
        self.path = path
    }

    /// openDescriptor opens the lock file close-on-exec, so a helper can never
    /// hand the lock to a child.
    static func openDescriptor(_ path: String) -> Int32 {
        open(path, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
    }

    func withLock<T>(_ body: () throws -> T) async throws -> T {
        let descriptor = Self.openDescriptor(path)
        guard descriptor >= 0 else { throw KeychainError.lockUnavailable }
        defer { _ = Darwin.close(descriptor) }
        try await acquire(descriptor)
        defer { _ = flock(descriptor, LOCK_UN) }
        return try body()
    }

    /// acquire retries a non-blocking exclusive lock until the deadline. A
    /// blocking flock on a cooperative thread waits for a same-user process
    /// with no bound at all, which is a denial of service with a fail-closed
    /// refusal as its only remedy. A cancelled waiter stops at once rather than
    /// spinning (review 5, I-2): the sleep's cancellation is the refusal.
    private func acquire(_ descriptor: Int32) async throws {
        let deadline = Self.monotonic() + Self.deadline
        while flock(descriptor, LOCK_EX | LOCK_NB) != 0 {
            let code = errno
            guard code == EWOULDBLOCK else { throw KeychainError.lockUnavailable }
            guard Self.monotonic() < deadline else { throw KeychainError.lockUnavailable }
            do {
                try await Task.sleep(nanoseconds: 20_000_000)
            } catch {
                throw KeychainError.lockUnavailable
            }
        }
    }

    private static func monotonic() -> Double {
        var now = timespec()
        clock_gettime(CLOCK_MONOTONIC, &now)
        return Double(now.tv_sec) + Double(now.tv_nsec) / 1_000_000_000
    }
}

/// The helper's saved state in one Keychain item. A missing item is a fresh,
/// unconfigured helper; an item that does not decode throws, so a corrupt blob
/// fails closed instead of quietly resetting the ledger. update overrides the
/// StateStore default with the process-wide gate for this lock path and the
/// exclusive, bounded file lock; the lock file is required, so no store can
/// run an update unserialised.
public struct KeychainStateStore: StateStore, Sendable {
    static let account = "state"

    /// gates is the registry every store in this process shares, keyed by the
    /// lock file it was given.
    static let gates = StateGateRegistry()

    private let teamID: String
    private let api: KeychainAPI
    private let fileLock: StateFileLock
    private let gate: StateUpdateGate

    public init(teamID: String, lockFile: String, api: KeychainAPI = .live) {
        self.teamID = teamID
        self.api = api
        self.fileLock = StateFileLock(path: lockFile)
        self.gate = Self.gates.gate(for: lockFile)
    }

    private var group: String {
        KeychainStore.group(teamID: teamID)
    }

    public func load() async throws -> HelperState {
        try Self.loadState(api: api, group: group)
    }

    public func save(_ state: HelperState) async throws {
        try Self.saveState(state, api: api, group: group)
    }

    /// update loads, transforms and saves while no other update in this
    /// process (and no other process) is inside the same three steps. The load
    /// happens inside the lock, never before it; a lock that cannot be taken
    /// refuses before the load, so no transform runs.
    public func update<T: Sendable>(
        _ transform: @Sendable (inout HelperState) throws -> T
    ) async throws -> T {
        await gate.acquire()
        defer { gate.release() }
        return try await fileLock.withLock {
            var helper = try Self.loadState(api: api, group: group)
            let value = try transform(&helper)
            try Self.saveState(helper, api: api, group: group)
            return value
        }
    }

    private static func loadState(api: KeychainAPI, group: String) throws -> HelperState {
        let data = try KeychainStore.read(
            api: api,
            service: KeychainNames.stateService,
            account: account,
            group: group
        )
        guard let data else {
            var helper = HelperState()
            helper.configured = false
            return helper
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
            account: account,
            group: group,
            data: data
        )
    }
}

/// One write client per tailnet, selected by the tailnet ID and never by a
/// context name (ruling R5).
public struct KeychainSecretStore: SecretStore, Sendable {
    private let teamID: String
    private let api: KeychainAPI

    /// The stored value is S9's JSON: the OAuth client id and its secret.
    private struct Credentials: Codable {
        let clientID: String
        let secret: String

        private enum CodingKeys: String, CodingKey {
            case clientID = "client_id"
            case secret
        }
    }

    public init(teamID: String, api: KeychainAPI = .live) {
        self.teamID = teamID
        self.api = api
    }

    public func credentials(tailnetID: String) async throws -> (clientID: String, secret: String) {
        guard let data = try KeychainStore.read(
            api: api,
            service: KeychainNames.clientService,
            account: tailnetID,
            group: KeychainStore.group(teamID: teamID)
        ) else {
            throw KeychainError.status(errSecItemNotFound)
        }
        let decoded: Credentials
        do {
            decoded = try JSONDecoder().decode(Credentials.self, from: data)
        } catch {
            throw KeychainError.undecodable
        }
        return (clientID: decoded.clientID, secret: decoded.secret)
    }

    public func store(tailnetID: String, clientID: String, secret: String) async throws {
        let data: Data
        do {
            data = try JSONEncoder().encode(Credentials(clientID: clientID, secret: secret))
        } catch {
            throw KeychainError.undecodable
        }
        try KeychainStore.save(
            api: api,
            service: KeychainNames.clientService,
            account: tailnetID,
            group: KeychainStore.group(teamID: teamID),
            data: data
        )
    }

    public func remove(tailnetID: String) async throws {
        try KeychainStore.remove(
            api: api,
            service: KeychainNames.clientService,
            account: tailnetID,
            group: KeychainStore.group(teamID: teamID)
        )
    }

    /// removeAll deletes every write client this helper stored (ruling B8).
    /// The query names no account, so one call covers every tailnet, and an
    /// empty service is still a success.
    public func removeAll() async throws {
        let status = api.delete(
            KeychainQuery.deleteAll(
                service: KeychainNames.clientService,
                group: KeychainStore.group(teamID: teamID)
            )
        )
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeychainError.status(status)
        }
    }
}
