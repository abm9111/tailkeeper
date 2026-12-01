// The review window's own behaviours (ruling B1): Deny is the default button
// bound to Esc, Approve has no key equivalent and starts disabled until the
// 1.5 s delay after the window becomes key, a person closing the window
// answers .deny, and a cancelled task answers .cancelled. Each test skips with
// a reason when no window can be created; the same behaviours live on the
// model tests where a window is not needed.

import AppKit
import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

private let windowPlanID = "0123456789ab"
private let windowDeviceID = "nAAAA11CNTRL"
private let windowTailnetID = "T1234CNTRL"
private let windowCreated = Date(timeIntervalSince1970: 1_795_996_800)
private let windowExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func windowPlan(tags: [String], preImage: [String] = []) -> SealedPlan {
    let step = TagStep(
        device: windowDeviceID,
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
        id: windowPlanID,
        context: "test",
        tailnetID: windowTailnetID,
        requester: Requester(kind: "mcp", client: "claude-desktop", session: "session-1", verified: true),
        created: windowCreated,
        expires: windowExpiry,
        createdNanos: Policy.nanos(windowCreated),
        expiresNanos: Policy.nanos(windowExpiry),
        effectiveTier: "reversible",
        flags: [],
        requiresSignature: true,
        step: step,
        digest: "sha256:" + String(repeating: "0", count: 64),
        sealedSHA256: []
    )
}

private func windowSheet() -> ReviewSheet {
    ReviewSheet.build(
        plan: windowPlan(tags: ["tag:ci"], preImage: ["tag:ci", "tag:web"]),
        facts: Facts(
            currentTags: ["tag:ci", "tag:web"],
            userOwned: false,
            deviceName: "build-box",
            deviceID: windowDeviceID
        ),
        requirement: .either,
        explainerModelled: true,
        passwordAsPresence: false
    )
}

/// The scheduler the tests fire by hand: the 1.5 s delay never elapses on its
/// own during a test.
@MainActor
private final class WindowFakeScheduler: ApproveScheduler {
    private(set) var scheduledCount = 0
    private var fires: [@MainActor @Sendable () -> Void] = []

    func schedule(seconds: Double, fire: @escaping @MainActor @Sendable () -> Void) {
        scheduledCount += 1
        fires.append(fire)
    }

    func cancelAll() {
        fires.removeAll()
    }

    func fireAll() async {
        let pending = fires
        fires.removeAll()
        for fire in pending {
            fire()
        }
    }
}

final class WindowTests: XCTestCase {
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            throw XCTSkip("no window server session is available, so no window can be created")
        }
    }

    @MainActor
    private func waitUntilWindow(_ controller: ReviewWindowController) async throws -> NSWindow {
        for _ in 0..<100 {
            if let window = controller.window { return window }
            await Task.yield()
        }
        XCTFail("the review window never appeared")
        throw XCTSkip("the review window never appeared")
    }

    @MainActor
    func testDenyIsDefaultAndEscape() async throws {
        try Self.requireWindowSession()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)
        let deny = try XCTUnwrap(controller.denyButton)
        let approve = try XCTUnwrap(controller.approveButton)

        XCTAssertEqual(deny.keyEquivalent, "\u{1B}", "Deny is the default, bound to Esc")
        XCTAssertTrue(deny.keyEquivalentModifierMask.isEmpty, "Esc carries no modifier")
        XCTAssertEqual(approve.keyEquivalent, "", "Approve is never the keyboard default")
        XCTAssertNil(window.defaultButtonCell, "no default button, so Return can never approve")

        window.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    @MainActor
    func testApproveHasNoKeyEquivalentAndStartsDisabled() async throws {
        try Self.requireWindowSession()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        let review = Task { await controller.review(windowSheet()) }
        _ = try await waitUntilWindow(controller)
        let approve = try XCTUnwrap(controller.approveButton)

        XCTAssertFalse(approve.isEnabled, "Approve starts disabled")
        XCTAssertEqual(approve.keyEquivalent, "", "Approve has no key equivalent")

        controller.window?.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    @MainActor
    func testApproveEnablesAfterDelay() async throws {
        try Self.requireWindowSession()
        let scheduler = WindowFakeScheduler()
        let controller = ReviewWindowController(scheduler: scheduler)
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)
        let approve = try XCTUnwrap(controller.approveButton)
        XCTAssertFalse(approve.isEnabled)
        XCTAssertEqual(
            scheduler.scheduledCount,
            1,
            "the delay is scheduled once the window shows and takes key"
        )

        // Losing key cancels the delay and disables Approve; regaining key
        // restarts it. The delegate events are driven directly, because the
        // test host's app is never active.
        controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification, object: window))
        XCTAssertFalse(approve.isEnabled, "Approve is disabled again while the window is not key")
        controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification, object: window))
        XCTAssertEqual(scheduler.scheduledCount, 2, "regaining key restarts the delay")
        XCTAssertFalse(approve.isEnabled, "Approve is still disabled before the delay ends")

        await scheduler.fireAll()
        XCTAssertTrue(approve.isEnabled, "Approve is enabled once the 1.5 s delay has passed")

        window.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    @MainActor
    func testCloseAnswersDeny() async throws {
        try Self.requireWindowSession()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        let review = Task { await controller.review(windowSheet()) }
        _ = try await waitUntilWindow(controller)

        controller.window?.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny, "a window the person closes is a deny")
    }

    @MainActor
    func testCancelAnswersCancelled() async throws {
        try Self.requireWindowSession()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)

        review.cancel()
        let answer = await review.value
        XCTAssertEqual(answer, .cancelled, "a cancelled task never counts as a deny")
        XCTAssertFalse(window.isVisible, "the window is closed")
    }
}
