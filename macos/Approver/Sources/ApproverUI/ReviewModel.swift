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
/// the personal-device line with its consequence, the tags now and after
/// (always shown, "none" when a side is empty) with the added and removed
/// lists, the alarm, the requester, the local-time expiry, and the sheet that
/// follows.
public struct ReviewModel: Equatable, Sendable {
    public static let personalDeviceLine = "This is your personal device. This change stops it being your personal device."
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
    /// What a tag side with no tags shows (review 1, M-2): an untagged device
    /// and a full removal both keep their row, so neither can be hidden by a
    /// hostile plan.
    public static let noTags = "none"
    /// The sheet line for an `.either` decision on a Touch ID Mac (review 1,
    /// M-2): all three ways to answer. `.either` is only ever decided on a
    /// Touch ID Mac, so the model renders this line whenever the caller
    /// reports Touch ID.
    public static let eitherSheetLine = "Touch ID, your Mac password or Apple Watch"
    /// The sheet value ReviewSheet.build uses for a biometric-only tier; the
    /// model tells the biometric tier apart from the others by it.
    private static let biometricSheetValue = "Touch ID"

    public let rows: [ReviewRow]
    /// Whether this Mac has usable Touch ID. The sheet line is rendered from
    /// it (review 1, M-2): an `.either` decision only exists on a Touch ID
    /// Mac, and there the line names all three ways to answer.
    public let touchIDAvailable: Bool

    public init(sheet: ReviewSheet, touchIDAvailable: Bool = false) {
        self.touchIDAvailable = touchIDAvailable
        var rows: [ReviewRow] = []
        rows.append(ReviewRow(text: Self.devicePrefix + sheet.deviceName + Self.deviceMiddle
            + sheet.deviceID + Self.deviceSuffix))
        if sheet.personalDevice {
            rows.append(ReviewRow(text: Self.personalDeviceLine))
        }
        rows.append(ReviewRow(text: Self.tagsNowPrefix + Self.tagList(sheet.tagsNow)))
        rows.append(ReviewRow(text: Self.tagsAfterPrefix + Self.tagList(sheet.tagsAfter)))
        if !sheet.added.isEmpty {
            rows.append(ReviewRow(text: Self.addedPrefix + sheet.added.joined(separator: ", ")))
        }
        if !sheet.removed.isEmpty {
            rows.append(ReviewRow(text: Self.removedPrefix + sheet.removed.joined(separator: ", ")))
        }
        if sheet.unmodelled {
            rows.append(ReviewRow(text: ReviewSheet.unmodelledAlarm, isAlarm: true))
        }
        rows.append(ReviewRow(text: Self.requesterPrefix + sheet.requester))
        rows.append(ReviewRow(text: Self.expiryPrefix + Self.expiryText(sheet.expires)))
        rows.append(ReviewRow(text: Self.sheetPrefix + Self.sheetLine(sheet.sheet, touchIDAvailable: touchIDAvailable)))
        if let warning = sheet.passwordAsPresenceWarning {
            rows.append(ReviewRow(text: warning, isAlarm: true))
        }
        self.rows = rows
    }

    /// tagList renders one tag side: the tags joined, or "none" when the side
    /// is empty (review 1, M-2).
    private static func tagList(_ tags: [String]) -> String {
        tags.isEmpty ? noTags : tags.joined(separator: ", ")
    }

    /// sheetLine renders the sheet that follows. A biometric-only tier is
    /// already Touch ID; an `.either` decision on a Touch ID Mac names all
    /// three; without Touch ID the sheet value stands (review 1, M-2).
    private static func sheetLine(_ sheet: String, touchIDAvailable: Bool) -> String {
        if sheet == biometricSheetValue {
            return sheet
        }
        return touchIDAvailable ? eitherSheetLine : sheet
    }

    /// expiryText renders the plan's expiry in the Mac's local time, with a
    /// medium date and a short time (review 1, M-2), so the person reads the
    /// instant their clock shows instead of a UTC ISO string. The numerals
    /// stay POSIX so the digits never follow the system locale.
    public static func expiryText(_ date: Date) -> String {
        let formatter = DateFormatter()
        formatter.dateStyle = .medium
        formatter.timeStyle = .short
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = .current
        return formatter.string(from: date)
    }
}
