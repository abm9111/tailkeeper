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
/// own during a test. It records the seconds of every schedule and keeps the
/// fires of cancelled timers as stale fires, so a test can fire an old timer
/// after the controller restarted the delay (review 2, I6).
@MainActor
private final class WindowFakeScheduler: ApproveScheduler {
    private(set) var scheduledCount = 0
    private(set) var scheduledSeconds: [Double] = []
    private(set) var cancelAllCount = 0
    private var fires: [@MainActor @Sendable () -> Void] = []
    private var staleFires: [@MainActor @Sendable () -> Void] = []

    func schedule(seconds: Double, fire: @escaping @MainActor @Sendable () -> Void) {
        scheduledCount += 1
        scheduledSeconds.append(seconds)
        fires.append(fire)
    }

    func cancelAll() {
        cancelAllCount += 1
        staleFires.append(contentsOf: fires)
        fires.removeAll()
    }

    func fireAll() async {
        let pending = fires
        fires.removeAll()
        for fire in pending {
            fire()
        }
    }

    /// fireStale fires the timers a cancelAll cancelled: what an older
    /// generation's timer would do if the controller failed to cancel it.
    func fireStale() async {
        let pending = staleFires
        staleFires.removeAll()
        for fire in pending {
            fire()
        }
    }
}

/// The activator the tests record: showing a window must have activated the
/// app exactly once (review 4, D-I5).
@MainActor
private final class RecordingActivator: AppActivating {
    private(set) var activateCount = 0

    func activate() {
        activateCount += 1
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
        XCTAssertEqual(
            scheduler.scheduledSeconds,
            [1.5],
            "the delay asks the scheduler for exactly the 1.5 s the spec fixes"
        )
        XCTAssertEqual(
            scheduler.cancelAllCount,
            1,
            "scheduling cancels any earlier timer first (review 2, I6)"
        )

        // Losing key cancels the delay and disables Approve; regaining key
        // restarts it. The delegate events are driven directly, because the
        // test host's app is never active. (Edited in the fix round: the fire
        // closure now also re-checks the window's key state, which the test
        // drives through the same delegate events.)
        controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification, object: window))
        XCTAssertFalse(approve.isEnabled, "Approve is disabled again while the window is not key")
        controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification, object: window))
        XCTAssertEqual(scheduler.scheduledCount, 2, "regaining key restarts the delay")
        XCTAssertEqual(scheduler.scheduledSeconds, [1.5, 1.5], "every restart asks for the same 1.5 s")
        XCTAssertFalse(approve.isEnabled, "Approve is still disabled before the delay ends")

        await scheduler.fireAll()
        XCTAssertTrue(approve.isEnabled, "Approve is enabled once the 1.5 s delay has passed")

        window.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    /// Review 2, I6: an old timer that fires after the delay restarted must
    /// leave Approve disabled. Losing key and regaining key restart the delay,
    /// so the cancelled timer belongs to a generation the controller threw
    /// away.
    @MainActor
    func testOldTimerFiringAfterARestartLeavesApproveDisabled() async throws {
        try Self.requireWindowSession()
        let scheduler = WindowFakeScheduler()
        let controller = ReviewWindowController(scheduler: scheduler)
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)
        let approve = try XCTUnwrap(controller.approveButton)

        controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification, object: window))
        controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification, object: window))

        await scheduler.fireStale()
        XCTAssertFalse(
            approve.isEnabled,
            "the cancelled timer of the earlier schedule must not enable Approve"
        )
        await scheduler.fireAll()
        XCTAssertTrue(approve.isEnabled, "the restarted timer still enables Approve")

        window.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    /// Review 2, I6: losing key after the delay passed disables Approve again,
    /// and even a fired timer from before the loss must not re-enable it.
    @MainActor
    func testLosingKeyDisablesAnEnabledApprove() async throws {
        try Self.requireWindowSession()
        let scheduler = WindowFakeScheduler()
        let controller = ReviewWindowController(scheduler: scheduler)
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)
        let approve = try XCTUnwrap(controller.approveButton)

        controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification, object: window))
        await scheduler.fireAll()
        XCTAssertTrue(approve.isEnabled, "Approve is enabled while the popup is key")

        controller.windowDidResignKey(Notification(name: NSWindow.didResignKeyNotification, object: window))
        XCTAssertFalse(approve.isEnabled, "losing key disables Approve after it was enabled")
        await scheduler.fireStale()
        XCTAssertFalse(
            approve.isEnabled,
            "a timer fired after the loss cannot bring Approve back while the popup is not key"
        )

        window.performClose(nil)
        let answer = await review.value
        XCTAssertEqual(answer, .deny)
    }

    /// Review 1, M-9 (window side): a task cancelled before the popup is built
    /// answers .cancelled and never builds or shows a window.
    @MainActor
    func testCancelledTaskBuildsNoWindow() async throws {
        try Self.requireWindowSession()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        let review = Task { await controller.review(windowSheet()) }
        review.cancel()

        let answer = await review.value
        XCTAssertEqual(answer, .cancelled)
        XCTAssertNil(controller.window, "a cancelled task never builds the review window")
    }

    /// Review 1, M-2: the alarm rows render in the system red colour, so the
    /// unmodelled alarm and the opt-in warning cannot read as ordinary text.
    @MainActor
    func testAlarmRowsRenderInSystemRed() {
        let alarm = ReviewWindowController.rowLabel(ReviewRow(text: "tailkeeper cannot summarise this change", isAlarm: true))
        XCTAssertEqual(alarm.textColor, NSColor.systemRed, "an alarm row shows in red")

        let plain = ReviewWindowController.rowLabel(ReviewRow(text: "Tags now: tag:ci"))
        XCTAssertNotEqual(plain.textColor, NSColor.systemRed, "an ordinary row keeps the label colour")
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

    /// Review 4, D-I5: showing the popup activates the app through the
    /// injected activator, so a helper exec'd without window-server focus
    /// brings its window forward.
    @MainActor
    func testShowingTheReviewWindowActivatesTheApp() async throws {
        try Self.requireWindowSession()
        let recorder = RecordingActivator()
        let controller = ReviewWindowController(scheduler: WindowFakeScheduler(), activator: recorder)
        let review = Task { await controller.review(windowSheet()) }
        _ = try await waitUntilWindow(controller)

        XCTAssertEqual(recorder.activateCount, 1, "the popup did not activate the app when it was shown")

        controller.window?.performClose(nil)
        _ = await review.value
    }
}
