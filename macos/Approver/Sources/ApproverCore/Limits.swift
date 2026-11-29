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
    private var busy: Bool

    public init() {
        popups = []
        suppressedUntil = nil
        busy = false
    }

    /// begin records the popup now and marks one in flight. It refuses while one
    /// is in flight, during the silence after a deny, when the window is full and
    /// when the rolling day is full; a refused call records nothing.
    public mutating func begin(now: Date) throws(Refusal) {
        guard !busy else { throw .busy }
        if let until = suppressedUntil, now < until {
            throw .suppressedAfterDeny(until: until)
        }
        popups.removeAll { $0 <= now.addingTimeInterval(-Self.dailyWindow) }
        let inWindow = popups.filter { $0 > now.addingTimeInterval(-Self.window) }
        if inWindow.count >= Self.perWindow {
            throw .rateLimited(until: inWindow[0].addingTimeInterval(Self.window))
        }
        guard popups.count < Self.dailyCap else { throw .dailyCap }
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
