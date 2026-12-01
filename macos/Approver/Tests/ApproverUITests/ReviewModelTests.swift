// The review popup's rows (ruling B1). The model is the whole popup's content,
// so the row order and the alarm marking are tested here, without a window.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

private let modelPlanID = "0123456789ab"
private let modelDeviceID = "nAAAA11CNTRL"
private let modelTailnetID = "T1234CNTRL"
private let modelCreated = Date(timeIntervalSince1970: 1_795_996_800)
private let modelExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func modelPlan(tags: [String], preImage: [String] = []) -> SealedPlan {
    let step = TagStep(
        device: modelDeviceID,
        tags: tags,
        effects: [],
        tier: "reversible",
        credential: "helper",
        scopes: ["devices:core"],
        precondition: PlanParser.projection(preImage),
        preImage: preImage,
        undo: "restore_pre_image",
        summary: "Set tags on the build box",
        operations: []
    )
    return SealedPlan(
        id: modelPlanID,
        context: "test",
        tailnetID: modelTailnetID,
        requester: Requester(kind: "mcp", client: "claude-desktop", session: "session-1", verified: true),
        created: modelCreated,
        expires: modelExpiry,
        createdNanos: Policy.nanos(modelCreated),
        expiresNanos: Policy.nanos(modelExpiry),
        effectiveTier: "reversible",
        flags: [],
        requiresSignature: true,
        step: step,
        digest: "sha256:" + String(repeating: "0", count: 64),
        sealedSHA256: []
    )
}

private func modelFacts(
    name: String = "build-box",
    userOwned: Bool = false,
    tags: [String]
) -> Facts {
    Facts(currentTags: tags, userOwned: userOwned, deviceName: name, deviceID: modelDeviceID)
}

/// The expectation for the expiry row: the model renders the expiry in the
/// Mac's local time with a medium date and a short time (review 1, M-2), not
/// as a UTC ISO-8601 instant. The helper formats with POSIX numerals so the
/// digits never follow the system locale; the zone stays the Mac's own.
private func mediumShortExpiry(_ date: Date) -> String {
    let formatter = DateFormatter()
    formatter.dateStyle = .medium
    formatter.timeStyle = .short
    formatter.locale = Locale(identifier: "en_US_POSIX")
    formatter.timeZone = .current
    return formatter.string(from: date)
}

final class ReviewModelTests: XCTestCase {
    func testRowOrder() {
        let narrowing = ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci"], preImage: ["tag:ci", "tag:web"]),
            facts: modelFacts(tags: ["tag:ci", "tag:web"]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        let model = ReviewModel(sheet: narrowing)

        XCTAssertEqual(model.rows.map { $0.text }, [
            "\"build-box\" (\(modelDeviceID))",
            "Tags now: tag:ci, tag:web",
            "Tags after: tag:ci",
            "Removed: tag:web",
            "Asked by: claude-desktop (not verified)",
            "Expires: " + mediumShortExpiry(modelExpiry),
            "You will then be asked for: your Mac password or Apple Watch",
        ], "the popup shows the B1 order: device, personal line, tags now, after, added, removed, alarm, requester, expiry, sheet. The expiry row asserts the local medium-and-short form (edited in the fix round: the expiry moved from a UTC ISO instant to the Mac's local time, review 1 M-2)")
        XCTAssertTrue(model.rows.allSatisfy { !$0.isAlarm }, "nothing alarms on a modelled, non-opt-in change")

        let personal = ReviewModel(sheet: ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci", "tag:web"], preImage: ["tag:ci"]),
            facts: modelFacts(userOwned: true, tags: ["tag:ci"]),
            requirement: .biometricOnly,
            explainerModelled: true,
            passwordAsPresence: false
        ))
        XCTAssertEqual(personal.rows[0].text, "\"build-box\" (\(modelDeviceID))")
        XCTAssertEqual(personal.rows[1].text, ReviewModel.personalDeviceLine, "a user-owned device names itself personal")
        XCTAssertEqual(personal.rows[2].text, "Tags now: tag:ci")
        XCTAssertEqual(personal.rows[3].text, "Tags after: tag:ci, tag:web")
        XCTAssertEqual(personal.rows[4].text, "Added: tag:web")
    }

    func testAlarmRowsAreMarked() {
        let sheet = ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci", "tag:web"]),
            facts: modelFacts(userOwned: true, tags: ["tag:ci"]),
            requirement: .biometricOnly,
            explainerModelled: false,
            passwordAsPresence: true
        )
        let model = ReviewModel(sheet: sheet)

        XCTAssertEqual(model.rows.filter { $0.isAlarm }.map { $0.text }, [
            ReviewSheet.unmodelledAlarm,
            Settings.passwordAsPresenceWarning,
        ], "only the unmodelled alarm and the opt-in warning are alarms")
        XCTAssertEqual(model.rows.filter { !$0.isAlarm }.count, model.rows.count - 2)
    }

    /// Review 1, M-2: the personal-device line must carry the consequence the
    /// spec names, not only the fact.
    func testPersonalDeviceLineNamesTheConsequence() {
        let sheet = ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci"]),
            facts: modelFacts(userOwned: true, tags: []),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        let model = ReviewModel(sheet: sheet)

        XCTAssertEqual(
            model.rows[1].text,
            "This is your personal device. This change stops it being your personal device.",
            "the personal-device line says what the change does to the device"
        )
    }

    /// Review 1, M-2 and review 2 (popup probe): "Tags now" and "Tags after"
    /// are always shown, with "none" when a side has no tags, so an untagged
    /// device and a full removal both render their row.
    func testTagRowsAreAlwaysShownWithNoneWhenEmpty() {
        let sheet = ReviewSheet.build(
            plan: modelPlan(tags: []),
            facts: modelFacts(tags: []),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        let model = ReviewModel(sheet: sheet)

        XCTAssertEqual(model.rows.map { $0.text }, [
            "\"build-box\" (\(modelDeviceID))",
            "Tags now: none",
            "Tags after: none",
            "Asked by: claude-desktop (not verified)",
            "Expires: " + mediumShortExpiry(modelExpiry),
            "You will then be asked for: your Mac password or Apple Watch",
        ], "an untagged device still shows both tag rows, each saying none")
    }

    /// Review 1, M-2: the `.either` line on a Touch ID Mac names all three
    /// ways the person can answer, because Touch ID is available there. The
    /// decision only reaches `.either` when Touch ID exists, so the model
    /// renders the three-way line whenever the caller reports Touch ID.
    func testEitherSheetNamesTouchIDAndPasswordWhenTouchIDIsAvailable() {
        let sheet = ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci"]),
            facts: modelFacts(tags: ["tag:ci"]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        let withTouchID = ReviewModel(sheet: sheet, touchIDAvailable: true)
        XCTAssertEqual(
            withTouchID.rows.last?.text,
            "You will then be asked for: Touch ID, your Mac password or Apple Watch",
            "on a Touch ID Mac the either line names Touch ID first"
        )

        let withoutTouchID = ReviewModel(sheet: sheet, touchIDAvailable: false)
        XCTAssertEqual(
            withoutTouchID.rows.last?.text,
            "You will then be asked for: your Mac password or Apple Watch",
            "without Touch ID the either line stays the password line"
        )
    }

    /// The sheet line for a biometric-only tier stays "Touch ID", whatever the
    /// Mac reports about biometry: the tier is already decided.
    func testBiometricOnlySheetStaysTouchID() {
        let sheet = ReviewSheet.build(
            plan: modelPlan(tags: ["tag:ci"]),
            facts: modelFacts(tags: []),
            requirement: .biometricOnly,
            explainerModelled: true,
            passwordAsPresence: false
        )
        let model = ReviewModel(sheet: sheet, touchIDAvailable: false)
        XCTAssertEqual(
            model.rows.last?.text,
            "You will then be asked for: Touch ID"
        )
    }
}
