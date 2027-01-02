// The helper's ledger, tombstone and epoch state (rulings R9 and R10). In S2
// this one value is the Keychain blob; here it is plain data so every refusal
// and every recovery path is a unit test.

import Foundation

/// The protocol epoch this helper speaks; a peer below it is refused.
public let securityEpoch = 1

/// What one approval did, recorded once per plan.
public struct LedgerEntry: Codable, Equatable, Sendable {
    public let planID: String
    public let sealedSHA256Hex: String
    public let at: Date
    public let keyClass: KeyClass
    public let outcome: String
    public let passwordAsPresence: Bool

    private enum CodingKeys: String, CodingKey {
        case planID
        case sealedSHA256Hex
        case at
        case keyClass
        case outcome
        case passwordAsPresence
    }

    public init(
        planID: String,
        sealedSHA256Hex: String,
        at: Date,
        keyClass: KeyClass,
        outcome: String,
        passwordAsPresence: Bool = false
    ) {
        self.planID = planID
        self.sealedSHA256Hex = sealedSHA256Hex
        self.at = at
        self.keyClass = keyClass
        self.outcome = outcome
        self.passwordAsPresence = passwordAsPresence
    }

    /// A blob written before ruling S4 has no passwordAsPresence key: it loads
    /// as false, so an old Keychain entry keeps working.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        planID = try container.decode(String.self, forKey: .planID)
        sealedSHA256Hex = try container.decode(String.self, forKey: .sealedSHA256Hex)
        at = try container.decode(Date.self, forKey: .at)
        keyClass = try container.decode(KeyClass.self, forKey: .keyClass)
        outcome = try container.decode(String.self, forKey: .outcome)
        passwordAsPresence = try container.decodeIfPresent(Bool.self, forKey: .passwordAsPresence) ?? false
    }

    /// The flag is always written, even when false, so a reader never has to
    /// guess whether an absent key means "before the flag existed".
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(planID, forKey: .planID)
        try container.encode(sealedSHA256Hex, forKey: .sealedSHA256Hex)
        try container.encode(at, forKey: .at)
        try container.encode(keyClass, forKey: .keyClass)
        try container.encode(outcome, forKey: .outcome)
        try container.encode(passwordAsPresence, forKey: .passwordAsPresence)
    }
}

/// The helper-side tier floor (R8, round 7): the lowest plan tier that always
/// needs presence on this Mac, whatever minimum assurance the caller sends. A
/// plan whose tier ranks at or above the floor is decided as a presence tier.
/// An unknown string fails to decode, so a blob this build cannot read is
/// refused, never read as "no floor".
public enum TierFloor: String, Codable, Equatable, Sendable {
    case reversible
    case escalation
    case irreversible

    /// How many tiers the floor holds to presence: reversible means every
    /// tier, irreversible only the last. No floor holds none.
    private var strictness: Int {
        switch self {
        case .reversible: return 3
        case .escalation: return 2
        case .irreversible: return 1
        }
    }

    /// stricter is the floor that holds more tiers to presence; nil is no
    /// floor and the least strict. The epoch move merges two states with it,
    /// so a move never weakens a floor either state had.
    public static func stricter(_ first: TierFloor?, _ second: TierFloor?) -> TierFloor? {
        guard let first else { return second }
        guard let second else { return first }
        return second.strictness > first.strictness ? second : first
    }
}

/// One approval public key the helper kept from setup (decision D1): the key
/// class and the 65-byte X9.63 point, stored as {"class":"biometric|passcode",
/// "x963":"<base64>"}. Approve hands these to Go before the plan, so Go can
/// compare their hash with the one it pinned at setup. A class this build does
/// not know, and bytes that are not base64, fail the decode (fail closed).
public struct StoredPublicKey: Codable, Equatable, Sendable {
    public let keyClass: KeyClass
    public let x963: [UInt8]

    private enum CodingKeys: String, CodingKey {
        case keyClass = "class"
        case x963
    }

    public init(keyClass: KeyClass, x963: [UInt8]) {
        self.keyClass = keyClass
        self.x963 = x963
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        keyClass = try container.decode(KeyClass.self, forKey: .keyClass)
        let text = try container.decode(String.self, forKey: .x963)
        guard let bytes = Data(base64Encoded: text) else {
            throw DecodingError.dataCorruptedError(
                forKey: .x963,
                in: container,
                debugDescription: "the public key is not base64"
            )
        }
        x963 = Array(bytes)
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(keyClass, forKey: .keyClass)
        try container.encode(Data(x963).base64EncodedString(), forKey: .x963)
    }
}

/// Everything the helper remembers across launches. Remove (tombstone) keeps all
/// of it except `configured`, the opt-in, the tier floor and the public keys, so
/// a re-enrolled helper still refuses a plan it already ran.
public struct HelperState: Codable, Equatable, Sendable {
    public var ledger: [LedgerEntry]
    public var limits: Limits
    public var highestEpoch: Int
    public var killSwitch: Bool
    public var configured: Bool
    /// The owner's opt-in (ruling R7): a Mac password may satisfy a presence
    /// tier on this Mac. Off unless turned on in the helper's settings window.
    public var passwordAsPresence: Bool
    /// The helper-side tier floor (round 7): nil is no floor, today's
    /// behaviour. It lives here, in the helper's own state, so a caller cannot
    /// lower it; only the settings window changes it, and every change asks
    /// the owner.
    public var tierFloor: TierFloor?
    /// The approval public keys setup created (decision D1), in the order it
    /// created them. Setup stores them in the same update that sets
    /// `configured`; Remove and an epoch move clear them, because the Secure
    /// Enclave keys they name are gone or do not move.
    public var publicKeys: [StoredPublicKey]
    /// Plan IDs of spending entries decoded from a pre-pruning Keychain blob
    /// (missing this key). Stored outside the bounded ledger so pre-upgrade
    /// installations with 256+ historical entries remain usable while preserving
    /// single-use replay protection forever.
    public var legacySpentIDs: [String]
    /// Highest timestamp of a post-upgrade spending entry that was pruned from
    /// the bounded ledger. Plans expiring at or before this watermark plus
    /// Policy.maxLifetimeNanos are refused as .expired even after a clock jump
    /// and restore across separate helper sessions.
    public var prunedSpendingThrough: Date?

    private enum CodingKeys: String, CodingKey {
        case ledger
        case limits
        case highestEpoch
        case killSwitch
        case configured
        case passwordAsPresence
        case tierFloor
        case publicKeys
        case legacySpentIDs
        case prunedSpendingThrough
    }

    public init() {
        ledger = []
        limits = Limits()
        highestEpoch = 0
        killSwitch = false
        configured = true
        passwordAsPresence = false
        tierFloor = nil
        publicKeys = []
        legacySpentIDs = []
        prunedSpendingThrough = nil
    }

    /// A blob written before ruling S4 has no passwordAsPresence key: it loads
    /// as false, so an old Keychain entry keeps working. A blob written before
    /// the tier floor has no tierFloor key: it loads as nil. A tierFloor this
    /// build does not know fails the decode (fail closed). A blob written
    /// before the helper kept its public keys has no publicKeys key: it loads
    /// as no keys. A blob written before ledger pruning has no legacySpentIDs
    /// key: existing spending plan IDs move into legacySpentIDs.
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        ledger = try container.decode([LedgerEntry].self, forKey: .ledger)
        limits = try container.decode(Limits.self, forKey: .limits)
        highestEpoch = try container.decode(Int.self, forKey: .highestEpoch)
        killSwitch = try container.decode(Bool.self, forKey: .killSwitch)
        configured = try container.decode(Bool.self, forKey: .configured)
        passwordAsPresence = try container.decodeIfPresent(Bool.self, forKey: .passwordAsPresence) ?? false
        tierFloor = try container.decodeIfPresent(TierFloor.self, forKey: .tierFloor)
        publicKeys = try container.decodeIfPresent([StoredPublicKey].self, forKey: .publicKeys) ?? []
        if container.contains(.legacySpentIDs) {
            legacySpentIDs = Array(Set(try container.decode([String].self, forKey: .legacySpentIDs))).sorted()
        } else {
            legacySpentIDs = Array(Set(ledger.filter { Self.isSpending($0.outcome) }.map(\.planID))).sorted()
        }
        prunedSpendingThrough = try container.decodeIfPresent(Date.self, forKey: .prunedSpendingThrough)
    }

    /// Optional fields are always written, even when false, nil or empty, so a
    /// reader never has to guess whether an absent key predates the field.
    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(ledger, forKey: .ledger)
        try container.encode(limits, forKey: .limits)
        try container.encode(highestEpoch, forKey: .highestEpoch)
        try container.encode(killSwitch, forKey: .killSwitch)
        try container.encode(configured, forKey: .configured)
        try container.encode(passwordAsPresence, forKey: .passwordAsPresence)
        try container.encode(tierFloor, forKey: .tierFloor)
        try container.encode(publicKeys, forKey: .publicKeys)
        try container.encode(legacySpentIDs, forKey: .legacySpentIDs)
        try container.encode(prunedSpendingThrough, forKey: .prunedSpendingThrough)
    }

    /// used reports a plan that ran or may have run: it must never be approved
    /// again, whatever its digest says. A denial and a plan that was approved
    /// but did not run leave it reusable, so the next attempt opens a fresh
    /// popup.
    public func used(planID: String) -> Bool {
        legacySpentIDs.contains(planID)
            || ledger.contains { $0.planID == planID && Self.isSpending($0.outcome) }
    }

    /// requireNotPruned refuses a plan that could have been accepted at or
    /// before prunedSpendingThrough (whose lifetime expires at or before
    /// watermark + Policy.maxLifetimeNanos), closing cross-session replay
    /// across forward clock jumps and restores.
    public func requireNotPruned(_ plan: SealedPlan) throws(Refusal) {
        guard let watermark = prunedSpendingThrough else { return }
        guard let markNanos = Policy.checkedNanos(watermark) else { throw .expired }
        let (floorNanos, overflow) = markNanos.addingReportingOverflow(Policy.maxLifetimeNanos)
        guard !overflow, plan.expiresNanos > floorNanos else { throw .expired }
    }

    /// record appends an entry within ledgerMaxEntries. A second non-denied
    /// entry for a plan that already has one is refused with alreadyUsed.
    public mutating func record(_ entry: LedgerEntry) throws(Refusal) {
        guard entry.outcome == "denied" || !used(planID: entry.planID) else {
            throw .alreadyUsed
        }
        guard ledger.count < Self.ledgerMaxEntries else {
            throw .stateUnsaved
        }
        ledger.append(entry)
    }

    /// Entries older than thirty days are dropped unconditionally, including
    /// stale in_flight markers, so repeated crashes cannot leak Keychain slots.
    public static let ledgerMaxAge: TimeInterval = 30 * 24 * 3600
    /// Entries strictly younger than 48 hours (twice Policy.maxLifetimeNanos)
    /// are never evicted, absorbing up to 24 hours of backwards clock skew.
    public static let ledgerReplayFloor: TimeInterval = 48 * 3600
    /// Hard cap on the retained ledger (~58 KiB encoded at 203-231 B/entry).
    public static let ledgerMaxEntries = 256
    /// Maximum encoded HelperState size (64 KiB).
    public static let ledgerMaxEncodedBytes = 65_536
    /// Reserved headroom for one new ledger entry (~231 B plus slack).
    private static let ledgerEntryHeadroomBytes = 512

    /// pruneLedger bounds the ledger by age (30 d) and count (256), while
    /// keeping entries younger than 48 h (including future-dated entries after
    /// a clock rollback). Under the count cap, recent in_flight entries (< 30 d)
    /// stay protected, and Tier 0 (denied, not_run) is evicted oldest-first
    /// before Tier 1 (spending outcomes). Original order of survivors is kept.
    public mutating func pruneLedger(now: Date, maxEntries: Int = Self.ledgerMaxEntries) {
        let legacyIDs = Set(legacySpentIDs)
        let maxAgeCutoff = now.addingTimeInterval(-Self.ledgerMaxAge)
        var kept: [LedgerEntry] = []
        kept.reserveCapacity(ledger.count)
        for entry in ledger {
            if !Self.isProtectedByAge(entry, now: now), entry.at <= maxAgeCutoff {
                recordPrunedSpending(entry, legacyIDs: legacyIDs)
            } else {
                kept.append(entry)
            }
        }
        ledger = kept
        let limit = max(0, maxEntries)
        guard ledger.count > limit else { return }
        let evictable = evictableLedgerIndices(now: now)
        let dropCount = min(ledger.count - limit, evictable.count)
        guard dropCount > 0 else { return }
        let dropped = Set(evictable.prefix(dropCount))
        for index in dropped { recordPrunedSpending(ledger[index], legacyIDs: legacyIDs) }
        ledger = ledger.enumerated().compactMap { dropped.contains($0.offset) ? nil : $0.element }
    }

    /// checkLedgerCapacity verifies one more ledger entry can fit within
    /// ledgerMaxEntries without evicting protected entries (fail closed before
    /// spending a popup slot or performing a write).
    public func checkLedgerCapacity(now: Date) throws(Refusal) {
        var copy = self
        try copy.reserveLedgerSlot(now: now)
    }

    /// compactLegacyEntries drops redundant ledger rows whose planID is already
    /// permanently recorded in legacySpentIDs when the state exceeds maxEntries
    /// or maxEncodedBytes (clock-independent and lossless for replay safety).
    public mutating func compactLegacyEntries(
        maxEntries: Int = Self.ledgerMaxEntries,
        maxEncodedBytes: Int = Self.ledgerMaxEncodedBytes
    ) throws(Refusal) {
        guard !legacySpentIDs.isEmpty, !ledger.isEmpty else { return }
        guard let encoded = try? JSONEncoder().encode(self).count else { throw .stateUnsaved }
        guard ledger.count > maxEntries || encoded > maxEncodedBytes else { return }
        let legacyIDs = Set(legacySpentIDs)
        ledger.removeAll { legacyIDs.contains($0.planID) }
    }

    /// requireWithinPersistenceBounds refuses to save a state that exceeds the
    /// entry cap or 64 KiB encoded byte limit (used on admission-only updates).
    public func requireWithinPersistenceBounds(
        maxEntries: Int = Self.ledgerMaxEntries,
        maxEncodedBytes: Int = Self.ledgerMaxEncodedBytes
    ) throws(Refusal) {
        guard ledger.count <= maxEntries else { throw .stateUnsaved }
        guard let encoded = try? JSONEncoder().encode(self).count, encoded <= maxEncodedBytes else {
            throw .stateUnsaved
        }
    }

    /// reserveLedgerSlot compacts redundant legacy rows, prunes down to
    /// ledgerMaxEntries - 1 and enforces the encoded 64 KiB byte budget (minus
    /// headroom for the incoming entry), or throws .stateUnsaved if protected
    /// entries or mandatory state fill it.
    public mutating func reserveLedgerSlot(now: Date) throws(Refusal) {
        let budget = Self.ledgerMaxEncodedBytes - Self.ledgerEntryHeadroomBytes
        try compactLegacyEntries(maxEntries: Self.ledgerMaxEntries - 1, maxEncodedBytes: budget)
        pruneLedger(now: now, maxEntries: Self.ledgerMaxEntries - 1)
        guard ledger.count < Self.ledgerMaxEntries else { throw .stateUnsaved }
        guard var encoded = try? JSONEncoder().encode(self).count else { throw .stateUnsaved }
        while encoded > budget {
            guard !ledger.isEmpty else { throw .stateUnsaved }
            let beforeCount = ledger.count
            let drop = max(1, (encoded - budget + 199) / 200)
            pruneLedger(now: now, maxEntries: max(0, beforeCount - drop))
            if ledger.count == beforeCount { throw .stateUnsaved }
            guard let next = try? JSONEncoder().encode(self).count else { throw .stateUnsaved }
            encoded = next
        }
    }

    /// clockSane reports whether a clock reading is representable and within
    /// one maximum plan lifetime of reference, guarding against anomalous jumps
    /// erasing live replay markers during pruning.
    public static func clockSane(_ now: Date, since reference: Date) -> Bool {
        guard Policy.checkedNanos(now) != nil else { return false }
        let delta = now.timeIntervalSince(reference)
        return delta.isFinite && abs(delta) <= TimeInterval(Policy.maxLifetimeNanos / 1_000_000_000)
    }

    /// recordBounded enforces uniqueness and ledgerMaxEntries before appending.
    /// When prune is false (anomalous clock reading), no existing entries are
    /// evicted.
    public mutating func recordBounded(_ entry: LedgerEntry, now: Date, prune: Bool = true) throws(Refusal) {
        guard entry.outcome == "denied" || !used(planID: entry.planID) else {
            throw .alreadyUsed
        }
        if prune {
            try reserveLedgerSlot(now: now)
        } else {
            guard ledger.count < Self.ledgerMaxEntries else { throw .stateUnsaved }
            let budget = Self.ledgerMaxEncodedBytes - Self.ledgerEntryHeadroomBytes
            guard let encoded = try? JSONEncoder().encode(self).count, encoded <= budget else {
                throw .stateUnsaved
            }
        }
        try record(entry)
    }

    /// settleLedger replaces the matching in_flight entry (by planID and
    /// sealed digest) in place, preserving ledger count and never moving its
    /// timestamp backward, or falls back to recordBounded when none matches.
    public mutating func settleLedger(_ entry: LedgerEntry, now: Date, prune: Bool) throws(Refusal) {
        if let index = ledger.lastIndex(where: {
            $0.planID == entry.planID
                && $0.sealedSHA256Hex == entry.sealedSHA256Hex
                && $0.outcome == "in_flight"
        }) {
            ledger[index] = LedgerEntry(
                planID: entry.planID,
                sealedSHA256Hex: ledger[index].sealedSHA256Hex,
                at: max(ledger[index].at, entry.at),
                keyClass: entry.keyClass,
                outcome: entry.outcome,
                passwordAsPresence: entry.passwordAsPresence
            )
            if prune { pruneLedger(now: now) }
        } else {
            try recordBounded(entry, now: now, prune: prune)
        }
    }

    private mutating func recordPrunedSpending(_ entry: LedgerEntry, legacyIDs: Set<String>) {
        guard Self.isSpending(entry.outcome), !legacyIDs.contains(entry.planID) else { return }
        if let existing = prunedSpendingThrough {
            prunedSpendingThrough = max(existing, entry.at)
        } else {
            prunedSpendingThrough = entry.at
        }
    }

    private func evictableLedgerIndices(now: Date) -> [Int] {
        ledger.indices
            .filter { index in
                let entry = ledger[index]
                return !Self.isProtectedByAge(entry, now: now) && entry.outcome != "in_flight"
            }
            .sorted { lhs, rhs in
                let left = ledger[lhs]
                let right = ledger[rhs]
                let leftTier = Self.isSpending(left.outcome) ? 1 : 0
                let rightTier = Self.isSpending(right.outcome) ? 1 : 0
                if leftTier != rightTier { return leftTier < rightTier }
                if left.at != right.at { return left.at < right.at }
                return lhs < rhs
            }
    }

    private static func isProtectedByAge(_ entry: LedgerEntry, now: Date) -> Bool {
        entry.at > now.addingTimeInterval(-Self.ledgerReplayFloor)
    }

    public static func isSpending(_ outcome: String) -> Bool {
        outcome != "denied" && outcome != "not_run"
    }

    /// admit is the gate every approval session passes first: no kill switch, a
    /// configured helper, and a peer epoch at least the receiver's minimum and
    /// the highest this helper has recorded. The recorded epoch then moves to
    /// the peer's, capped at this helper's own epoch, so a peer can never
    /// ratchet the helper past the version it is.
    public mutating func admit(peerEpoch: Int, minimum: Int) throws(Refusal) {
        guard !killSwitch else { throw .killSwitchOn }
        guard configured else { throw .notConfigured }
        let floor = max(minimum, highestEpoch)
        guard peerEpoch >= floor else { throw .epochTooOld }
        highestEpoch = max(highestEpoch, min(peerEpoch, securityEpoch))
    }

    /// tombstone is Remove: the helper forgets its configuration but remembers
    /// what it ran, its epoch and its limits. The opt-in is a weakening the
    /// owner chose for the removed helper, so it resets too (review 1, M-7):
    /// a new setup starts with the password-as-presence opt-in off. The tier
    /// floor is a setting of the removed helper in the same way, so it resets
    /// to no floor. The public keys name Secure Enclave keys Remove deleted, so
    /// they go too (decision D1): a removed helper hands Go no keys.
    public mutating func tombstone() {
        configured = false
        passwordAsPresence = false
        tierFloor = nil
        publicKeys = []
    }
}
