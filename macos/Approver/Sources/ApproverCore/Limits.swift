// The popup limits (ruling R9): three in any ten minutes, one at a time, ten
// minutes of silence after a deny, and at most twenty in a rolling day. All
// times come from the caller's clock, so the tests drive them directly.

import Foundation

/// The popup state the helper keeps between approvals.
public struct Limits: Codable, Equatable, Sendable {
    public static let window: TimeInterval = 600
    public static let perWindow = 3
    public static let suppression: TimeInterval = 600
    public static let dailyCap = 20

    private static let dailyWindow: TimeInterval = 24 * 3600

    private var popups: [Date]
    private var suppressedUntil: Date?
    /// busy is the in-flight mark of one process only: it is never saved, so a
    /// crash or a failed save cannot lock the helper out of every later popup.
    private var busy: Bool

    private enum CodingKeys: String, CodingKey {
        case popups
        case suppressedUntil
    }

    public init() {
        popups = []
        suppressedUntil = nil
        busy = false
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        popups = try container.decode([Date].self, forKey: .popups)
        suppressedUntil = try container.decodeIfPresent(Date.self, forKey: .suppressedUntil)
        busy = false
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(popups, forKey: .popups)
        try container.encodeIfPresent(suppressedUntil, forKey: .suppressedUntil)
    }

    /// check refuses when a popup may not be shown now: one is already in
    /// flight, a deny is still suppressing popups, the ten-minute window is
    /// full, or the rolling day is full. It records nothing, so a refusal found
    /// before the prompt spends no slot. Entries older than a day are pruned on
    /// every call.
    public mutating func check(now: Date) throws(Refusal) {
        popups.removeAll { $0 <= now.addingTimeInterval(-Self.dailyWindow) }
        guard !busy else { throw .busy }
        if let until = suppressedUntil, now < until {
            throw .suppressedAfterDeny(until: until)
        }
        let inWindow = popups.filter { $0 > now.addingTimeInterval(-Self.window) }
        if inWindow.count >= Self.perWindow {
            throw .rateLimited(until: inWindow[0].addingTimeInterval(Self.window))
        }
        guard popups.count < Self.dailyCap else { throw .dailyCap }
    }

    /// begin admits the popup now, records it and marks one in flight: check
    /// first, then spend the slot. It is called immediately before the prompt.
    public mutating func begin(now: Date) throws(Refusal) {
        try check(now: now)
        popups.append(now)
        busy = true
    }

    /// end clears the in-flight mark; a deny starts the ten-minute silence.
    public mutating func end(approved: Bool, now: Date) {
        busy = false
        if !approved {
            suppressedUntil = now.addingTimeInterval(Self.suppression)
        }
    }

    /// merged combines two popup histories so an epoch move that meets a
    /// current state written by settings keeps every popup timestamp, the
    /// later deny-suppression deadline and the fuller rolling daily window
    /// (agy review I-2). A timestamp recorded in both snapshots counts once
    /// unless one snapshot itself held repeated entries at that instant.
    public func merged(with other: Limits) -> Limits {
        var selfCounts: [Date: Int] = [:]
        for timestamp in popups {
            selfCounts[timestamp, default: 0] += 1
        }
        var otherCounts: [Date: Int] = [:]
        for timestamp in other.popups {
            otherCounts[timestamp, default: 0] += 1
        }
        var combined: [Date] = []
        for timestamp in Set(selfCounts.keys).union(otherCounts.keys).sorted() {
            let count = max(selfCounts[timestamp] ?? 0, otherCounts[timestamp] ?? 0)
            for _ in 0..<count {
                combined.append(timestamp)
            }
        }
        var result = Limits()
        result.popups = combined
        switch (suppressedUntil, other.suppressedUntil) {
        case let (lhs?, rhs?):
            result.suppressedUntil = max(lhs, rhs)
        case let (lhs?, nil):
            result.suppressedUntil = lhs
        case let (nil, rhs?):
            result.suppressedUntil = rhs
        case (nil, nil):
            result.suppressedUntil = nil
        }
        result.busy = busy || other.busy
        return result
    }
}
