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

    private enum CodingKeys: String, CodingKey {
        case ledger
        case limits
        case highestEpoch
        case killSwitch
        case configured
        case passwordAsPresence
        case tierFloor
        case publicKeys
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
    }

    /// A blob written before ruling S4 has no passwordAsPresence key: it loads
    /// as false, so an old Keychain entry keeps working. A blob written before
    /// the tier floor has no tierFloor key: it loads as nil. A tierFloor this
    /// build does not know fails the decode (fail closed). A blob written
    /// before the helper kept its public keys has no publicKeys key: it loads
    /// as no keys.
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
    }

    /// The flag, the floor and the keys are always written, even when false, nil
    /// or empty, so a reader never has to guess whether an absent key means
    /// "before the field existed".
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
    }

    /// used reports a plan that ran or may have run: it must never be approved
    /// again, whatever its digest says. A denial and a plan that was approved
    /// but did not run leave it reusable, so the next attempt opens a fresh
    /// popup.
    public func used(planID: String) -> Bool {
        ledger.contains { $0.planID == planID && $0.outcome != "denied" && $0.outcome != "not_run" }
    }

    /// record appends an entry. A second non-denied entry for a plan that already
    /// has one is refused with alreadyUsed; denials are always recorded.
    public mutating func record(_ entry: LedgerEntry) throws(Refusal) {
        guard entry.outcome == "denied" || !used(planID: entry.planID) else {
            throw .alreadyUsed
        }
        ledger.append(entry)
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
