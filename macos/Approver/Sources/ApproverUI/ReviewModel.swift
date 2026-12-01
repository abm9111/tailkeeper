// The review popup's rows (ruling B1). The model is the whole popup's content:
// the window renders exactly these rows, so every behaviour that matters is
// testable without a window. Every text is already safe to show, because
// ReviewSheet.build ran Display.sanitise over every string it carries.

import ApproverCore
import Foundation

/// One line of the review popup. isAlarm marks a line that must show in red
/// with a warning symbol: the unmodelled alarm and the opt-in warning.
public struct ReviewRow: Equatable, Sendable {
    public let text: String
    public let isAlarm: Bool

    public init(text: String, isAlarm: Bool = false) {
        self.text = text
        self.isAlarm = isAlarm
    }
}

/// The ordered rows the window shows for one sheet (ruling B1): the device,
/// the personal-device line, the tags now and after with the added and removed
/// lists, the alarm, the requester, the expiry, and the sheet that follows.
public struct ReviewModel: Equatable, Sendable {
    public static let personalDeviceLine = "This is your personal device"
    public static let devicePrefix = "\""
    public static let deviceMiddle = "\" ("
    public static let deviceSuffix = ")"
    public static let tagsNowPrefix = "Tags now: "
    public static let tagsAfterPrefix = "Tags after: "
    public static let addedPrefix = "Added: "
    public static let removedPrefix = "Removed: "
    public static let requesterPrefix = "Asked by: "
    public static let expiryPrefix = "Expires: "
    public static let sheetPrefix = "You will then be asked for: "

    public let rows: [ReviewRow]

    public init(sheet: ReviewSheet) {
        var rows: [ReviewRow] = []
        rows.append(ReviewRow(text: Self.devicePrefix + sheet.deviceName + Self.deviceMiddle
            + sheet.deviceID + Self.deviceSuffix))
        if sheet.personalDevice {
            rows.append(ReviewRow(text: Self.personalDeviceLine))
        }
        if !sheet.tagsNow.isEmpty {
            rows.append(ReviewRow(text: Self.tagsNowPrefix + sheet.tagsNow.joined(separator: ", ")))
        }
        if !sheet.tagsAfter.isEmpty {
            rows.append(ReviewRow(text: Self.tagsAfterPrefix + sheet.tagsAfter.joined(separator: ", ")))
        }
        if !sheet.added.isEmpty {
            rows.append(ReviewRow(text: Self.addedPrefix + sheet.added.joined(separator: ", ")))
        }
        if !sheet.removed.isEmpty {
            rows.append(ReviewRow(text: Self.removedPrefix + sheet.removed.joined(separator: ", ")))
        }
        if sheet.unmodelled {
            rows.append(ReviewRow(text: ReviewSheet.unmodelledAlarm, isAlarm: true))
        }
        rows.append(ReviewRow(text: Self.requesterPrefix + ReviewSheet.requester))
        rows.append(ReviewRow(text: Self.expiryPrefix + Self.expiryText(sheet.expires)))
        rows.append(ReviewRow(text: Self.sheetPrefix + sheet.sheet))
        if let warning = sheet.passwordAsPresenceWarning {
            rows.append(ReviewRow(text: warning, isAlarm: true))
        }
        self.rows = rows
    }

    /// expiryText renders the plan's expiry as a UTC ISO-8601 instant, so the
    /// same sheet always shows the same line whatever the Mac's time zone is.
    public static func expiryText(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(identifier: "UTC")
        return formatter.string(from: date)
    }
}
