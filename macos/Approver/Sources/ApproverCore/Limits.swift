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
}
