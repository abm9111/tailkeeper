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
            "Expires: 2026-11-30T00:10:00Z",
            "You will then be asked for: your Mac password or Apple Watch",
        ], "the popup shows the B1 order: device, personal line, tags now, after, added, removed, alarm, requester, expiry, sheet")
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
}
