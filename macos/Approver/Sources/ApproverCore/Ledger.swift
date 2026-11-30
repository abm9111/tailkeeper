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

    public init(planID: String, sealedSHA256Hex: String, at: Date, keyClass: KeyClass, outcome: String) {
        self.planID = planID
        self.sealedSHA256Hex = sealedSHA256Hex
        self.at = at
        self.keyClass = keyClass
        self.outcome = outcome
    }
}

/// Everything the helper remembers across launches. Remove (tombstone) keeps all
/// of it except `configured`, so a re-enrolled helper still refuses a plan it
/// already ran.
public struct HelperState: Codable, Equatable, Sendable {
    public var ledger: [LedgerEntry]
    public var limits: Limits
    public var highestEpoch: Int
    public var killSwitch: Bool
    public var configured: Bool

    public init() {
        ledger = []
        limits = Limits()
        highestEpoch = 0
        killSwitch = false
        configured = true
    }

    /// used reports a plan that has a non-denied outcome: it must never be
    /// approved again, whatever its digest says.
    public func used(planID: String) -> Bool {
        ledger.contains { $0.planID == planID && $0.outcome != "denied" }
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
    /// what it ran, its epoch and its limits.
    public mutating func tombstone() {
        configured = false
    }

    /// accept records a peer's epoch. A peer below the receiver's minimum or below
    /// the highest epoch this helper has seen is refused; the recorded epoch only
    /// ever moves forward.
    public mutating func accept(peerEpoch: Int, minimum: Int) throws(Refusal) {
        let floor = max(minimum, highestEpoch)
        guard peerEpoch >= floor else { throw .epochTooOld }
        highestEpoch = max(highestEpoch, peerEpoch)
    }
}
