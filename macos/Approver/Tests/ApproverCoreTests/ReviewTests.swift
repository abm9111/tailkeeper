import Foundation
import XCTest

@testable import ApproverCore

private let reviewPlanID = "0123456789ab"
private let reviewDeviceID = "nAAAA11CNTRL"
private let reviewTailnetID = "T1234CNTRL"
private let reviewCreated = Date(timeIntervalSince1970: 1_795_996_800)
private let reviewExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func reviewPlan(tags: [String], preImage: [String] = [], expires: Date = reviewExpiry) -> SealedPlan {
    let step = TagStep(
        device: reviewDeviceID,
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
        id: reviewPlanID,
        context: "test",
        tailnetID: reviewTailnetID,
        requester: Requester(kind: "mcp", client: "claude-desktop", session: "session-1", verified: true),
        created: reviewCreated,
        expires: expires,
        createdNanos: Policy.nanos(reviewCreated),
        expiresNanos: Policy.nanos(expires),
        effectiveTier: "reversible",
        flags: [],
        requiresSignature: true,
        step: step,
        digest: "sha256:" + String(repeating: "0", count: 64),
        sealedSHA256: []
    )
}

private func reviewFacts(
    name: String = "build-box",
    userOwned: Bool = false,
    tags: [String] = ["tag:ci"]
) -> Facts {
    Facts(currentTags: tags, userOwned: userOwned, deviceName: name, deviceID: reviewDeviceID)
}

final class ReviewTests: XCTestCase {
    func testTitleAndRequesterAreFixed() {
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(ReviewSheet.title, "A change to your tailnet is waiting")
        XCTAssertEqual(ReviewSheet.requester, "Claude Desktop (not verified)")
        XCTAssertEqual(sheet.deviceName, "build-box")
        XCTAssertEqual(sheet.deviceID, reviewDeviceID)
    }

    func testNameIsSanitisedAndCut() {
        // Ninety-nine printable characters plus one bidi override (U+202E): the
        // sanitised text is past 64 characters, so it is cut.
        let hostile = String(repeating: "a", count: 99) + "\u{202E}"
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(name: hostile),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(sheet.deviceName.utf8.count, 64, "a long name is cut to the 64-character cap")
        XCTAssertTrue(sheet.deviceName.hasSuffix("..."), "the cut is marked")
        XCTAssertFalse(sheet.deviceName.contains("\u{202E}"), "the bidi override reached the sheet")
        XCTAssertTrue(
            sheet.deviceName.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value <= 0x7E },
            "the sheet's name is printable ASCII"
        )

        let shortSheet = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(name: "box\u{202E}"),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertEqual(shortSheet.deviceName, "box\\u{202E}", "a bidi override is shown as its escape")
    }

    func testAddedAndRemovedFromFetchedTags() {
        // The plan's pre_image claims only tag:ci was there, while the fetched
        // device also carries tag:web. The sheet must follow the facts.
        let narrowing = ReviewSheet.build(
            plan: reviewPlan(tags: ["tag:ci"], preImage: ["tag:ci"]),
            facts: reviewFacts(tags: ["tag:ci", "tag:web"]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(narrowing.tagsNow, ["tag:ci", "tag:web"])
        XCTAssertEqual(narrowing.tagsAfter, ["tag:ci"])
        XCTAssertEqual(narrowing.added, [])
        XCTAssertEqual(narrowing.removed, ["tag:web"], "the sheet used the plan's pre-image, not the facts")

        let widening = ReviewSheet.build(
            plan: reviewPlan(tags: ["tag:ci", "tag:web"], preImage: ["tag:ci"]),
            facts: reviewFacts(tags: ["tag:ci"]),
            requirement: .biometricOnly,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(widening.added, ["tag:web"])
        XCTAssertEqual(widening.removed, [])
    }

    func testPersonalDevice() {
        let personal = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(userOwned: true),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertTrue(personal.personalDevice)

        let shared = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(userOwned: false),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertFalse(shared.personalDevice)
    }

    func testUnmodelledAlarm() {
        let unmodelled = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .biometricOnly,
            explainerModelled: false,
            passwordAsPresence: false
        )
        XCTAssertTrue(unmodelled.unmodelled)
        XCTAssertEqual(ReviewSheet.unmodelledAlarm, "tailkeeper cannot summarise this change")

        let modelled = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .biometricOnly,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertFalse(modelled.unmodelled)
    }

    func testSheetNamesTouchIDOnlyForBiometricOnly() {
        let requirements: [(Requirement, String)] = [
            (.biometricOnly, "Touch ID"),
            (.either, "your Mac password or Apple Watch"),
            (.passcodeOnly, "your Mac password or Apple Watch"),
        ]
        for (requirement, expected) in requirements {
            let sheet = ReviewSheet.build(
                plan: reviewPlan(tags: []),
                facts: reviewFacts(),
                requirement: requirement,
                explainerModelled: true,
                passwordAsPresence: false
            )
            XCTAssertEqual(sheet.sheet, expected, "\(requirement) names the wrong sheet")
        }
    }

    func testOptInWarningOnlyWhenUsed() {
        let used = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .passcodeOnly,
            explainerModelled: true,
            passwordAsPresence: true
        )
        XCTAssertEqual(used.passwordAsPresenceWarning, Settings.passwordAsPresenceWarning)

        let unused = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .passcodeOnly,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertNil(unused.passwordAsPresenceWarning)
    }

    func testExpiryFromPlan() {
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: [], expires: reviewExpiry),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertEqual(sheet.expires, reviewExpiry)
    }
}
