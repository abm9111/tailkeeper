import Foundation
import XCTest

@testable import ApproverCore

private let reviewPlanID = "0123456789ab"
private let reviewDeviceID = "nAAAA11CNTRL"
private let reviewTailnetID = "T1234CNTRL"
private let reviewCreated = Date(timeIntervalSince1970: 1_795_996_800)
private let reviewExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func reviewPlan(
    tags: [String],
    preImage: [String] = [],
    expires: Date = reviewExpiry,
    client: String = "claude-desktop"
) -> SealedPlan {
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
        requester: Requester(kind: "mcp", client: client, session: "session-1", verified: true),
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
    // Edited for review 1 M-1: the fixed requester constant is gone from core,
    // and the sheet now names the signed plan's client instead.
    func testTitleIsFixedAndRequesterComesFromThePlan() {
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(ReviewSheet.title, "A change to your tailnet is waiting")
        XCTAssertEqual(sheet.requester, "claude-desktop (not verified)")
        XCTAssertEqual(sheet.deviceName, "build-box")
        XCTAssertEqual(sheet.deviceID, reviewDeviceID)
    }

    // The plan's client reaches the sheet sanitised at the 64-character cap,
    // and never claims verification, because the helper cannot verify the
    // calling chain (review 1, M-1, ruling R5). A plan with no client names
    // no one.
    func testRequesterFromPlan() {
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: []),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertEqual(sheet.requester, "claude-desktop (not verified)")

        let hostile = ReviewSheet.build(
            plan: reviewPlan(tags: [], client: "cl\u{202E}ient\u{01}"),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertEqual(hostile.requester, "cl\\u{202E}ient\\u{1} (not verified)")

        let unnamed = ReviewSheet.build(
            plan: reviewPlan(tags: [], client: ""),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertEqual(unnamed.requester, "an unnamed client (not verified)")

        let long = ReviewSheet.build(
            plan: reviewPlan(tags: [], client: String(repeating: "a", count: 99) + "\u{202E}"),
            facts: reviewFacts(),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
        XCTAssertTrue(long.requester.hasSuffix(" (not verified)"))
        XCTAssertTrue(
            long.requester.dropLast(" (not verified)".count).utf8.count <= 64,
            "a long client is cut to the 64-character cap before the suffix"
        )
        XCTAssertFalse(long.requester.contains("\u{202E}"), "the bidi override reached the sheet")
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

    // A fetched tag can carry a bidi override or a control byte (review 1,
    // I-4): both reach the sheet as visible escapes, and a tag whose escapes
    // push it past the 64-character name cap is not cut, because valid tags
    // reach 68 characters and the sheet's tag limit is wider.
    func testFetchedTagsAreSanitised() {
        let bidi = "tag:" + String(repeating: "a", count: 62) + "\u{202E}"
        let control = "tag:watch\u{01}"
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: [bidi, control], preImage: [bidi, control]),
            facts: reviewFacts(tags: [bidi, control]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(sheet.tagsNow, [
            "tag:" + String(repeating: "a", count: 62) + "\\u{202E}",
            "tag:watch\\u{1}",
        ])
        XCTAssertEqual(sheet.tagsAfter, sheet.tagsNow)
        XCTAssertEqual(sheet.added, [])
        XCTAssertEqual(sheet.removed, [])
    }

    // The sheet sorts every tag list, so the same change always renders the
    // same lines (review 1, I-4: the unsorted plant survived the session
    // tests).
    func testTagListsAreSorted() {
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: ["tag:web", "tag:ci"]),
            facts: reviewFacts(tags: ["tag:web", "tag:ci", "tag:api"]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(sheet.tagsNow, ["tag:api", "tag:ci", "tag:web"])
        XCTAssertEqual(sheet.tagsAfter, ["tag:ci", "tag:web"])
        XCTAssertEqual(sheet.added, [])
        XCTAssertEqual(sheet.removed, ["tag:api"])
    }

    // The added and removed lists are sanitised at the 80-character tag limit
    // and sorted after the sanitising, so the sheet's lines are the sanitised
    // order: an escape ("\\u{7F}") sorts before the letter the raw control
    // byte sorted after, and the person sees one consistent order on every
    // row (review 4, D-I5 — the sort-before-sanitise shape survived). The
    // before and after lists differ, so both lists carry entries, and they
    // carry a bidi override and a control byte.
    func testAddedAndRemovedAreSanitised() {
        let before = ["tag:ma", "tag:m\u{7F}ore", "tag:w\u{202E}atch"]
        let after = ["tag:m\u{7F}ew", "tag:mz"]
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: after),
            facts: reviewFacts(tags: before),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(sheet.tagsNow, [
            "tag:m\\u{7F}ore",
            "tag:ma",
            "tag:w\\u{202E}atch",
        ])
        XCTAssertEqual(sheet.tagsAfter, ["tag:m\\u{7F}ew", "tag:mz"])
        XCTAssertEqual(sheet.added, ["tag:m\\u{7F}ew", "tag:mz"], "the added list is sorted after sanitising")
        XCTAssertEqual(sheet.removed, [
            "tag:m\\u{7F}ore",
            "tag:ma",
            "tag:w\\u{202E}atch",
        ], "the removed list is sorted after sanitising")
        for shown in sheet.added + sheet.removed {
            XCTAssertTrue(
                shown.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value <= 0x7E },
                "a control byte or a bidi override reached the sheet raw"
            )
        }
    }

    // Two 68-character tags differing only in their last character: the old
    // 64-character cap cut both to the same "..." line (review 1, M-3), so
    // the person could not tell which tag was being removed.
    func testLongTagsStayDistinct() {
        let kept = "tag:" + String(repeating: "a", count: 63) + "1"
        let dropped = "tag:" + String(repeating: "a", count: 63) + "2"
        let sheet = ReviewSheet.build(
            plan: reviewPlan(tags: [kept], preImage: [dropped, kept]),
            facts: reviewFacts(tags: [dropped, kept]),
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )

        XCTAssertEqual(sheet.tagsAfter, [kept])
        XCTAssertEqual(sheet.tagsNow, [kept, dropped])
        XCTAssertEqual(sheet.removed, [dropped])
        XCTAssertNotEqual(sheet.tagsNow, sheet.tagsAfter, "two long tags differing at the end rendered alike")
    }
}
