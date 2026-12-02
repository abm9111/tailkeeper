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

private func windowSheet(
    tags: [String] = ["tag:ci"],
    preImage: [String] = ["tag:ci", "tag:web"],
    currentTags: [String]? = nil
) -> ReviewSheet {
    ReviewSheet.build(
        plan: windowPlan(tags: tags, preImage: preImage),
        facts: Facts(
            currentTags: currentTags ?? ["tag:ci", "tag:web"],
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
    /// Final F2, I-3: without a display the window tests cannot say anything,
    /// so CI must not read a skip as a pass. When the environment asks for a
    /// window session, a missing one is a failure, not a skip.
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            if ProcessInfo.processInfo.environment["APPROVER_REQUIRE_WINDOW"] == "1" {
                XCTFail("APPROVER_REQUIRE_WINDOW=1, but no window server session is available")
            }
            throw XCTSkip("no window server session is available, so no window can be created")
        }
    }

    /// The Quit menu item ⌘Q performs (final F2, I-1): the same item
    /// HelperMenu installs for every mode, built here because HelperMenu
    /// lives in ApproverApp, which this bundle does not import. The previous
    /// menu and delegate are restored by the callers.
    @MainActor
    static func installQuitMenu() {
        let item = NSMenuItem()
        let menu = NSMenu(title: "tailkeeper Approver")
        let quit = NSMenuItem(
            title: "Quit tailkeeper Approver",
            action: #selector(NSApplication.terminate(_:)),
            keyEquivalent: "q"
        )
        quit.keyEquivalentModifierMask = .command
        menu.addItem(quit)
        item.submenu = menu
        NSApp.mainMenu = menu
    }

    /// Posts one ⌘Q keyDown through NSApp and lets the application dispatch
    /// it, so the Quit menu item's key equivalent runs the way a person's
    /// keystroke does.
    @MainActor
    static func postCommandQ(to app: NSApplication, window: NSWindow) {
        let event = NSEvent.keyEvent(
            with: .keyDown,
            location: .zero,
            modifierFlags: [.command],
            timestamp: ProcessInfo.processInfo.systemUptime,
            windowNumber: window.windowNumber,
            context: nil,
            characters: "q",
            charactersIgnoringModifiers: "q",
            isARepeat: false,
            keyCode: 12
        )
        guard let event else {
            XCTFail("the ⌘Q key event could not be built")
            return
        }
        app.postEvent(event, atStart: true)
        while let next: NSEvent = app.nextEvent(
            matching: .any, until: Date(timeIntervalSinceNow: 1), inMode: .default, dequeue: true
        ) {
            app.sendEvent(next)
            if next.type == .keyDown {
                break
            }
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

    /// Final F2, I-2: the live activator takes focus even when another app is
    /// frontmost and orders the helper's windows front regardless — a hidden
    /// window becomes visible through activate. Plain activate() measured
    /// non-key popups in the final review; only the ignoring-other-apps form
    /// took focus, and the window order regardless of focus.
    @MainActor
    func testTheSystemActivatorOrdersHiddenWindowsFront() throws {
        try Self.requireWindowSession()
        let window = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 120, height: 80),
            styleMask: [.titled],
            backing: .buffered,
            defer: false
        )
        defer { window.orderOut(nil) }
        window.orderOut(nil)
        XCTAssertFalse(window.isVisible, "the window started hidden")

        SystemActivator().activate()

        XCTAssertTrue(window.isVisible, "activate did not order the hidden window front regardless")
    }

    /// Final F2, M-4 survivor W6: losing key disables an enabled Approve
    /// through a real resign — the window's own didResignKey path, driven
    /// with the real notification from the real notification centre — and a
    /// timer left over from before the resign cannot bring Approve back,
    /// because the fire closure re-checks the key state. (The test host's
    /// app can never become active — measured: activate + makeKey leaves
    /// isActive=false, isKeyWindow=false — so no window-server resign can be
    /// driven here; the resign goes through the delegate with the real
    /// notification, as every window test in this suite does.)
    @MainActor
    func testARealResignKeyDisablesAnEnabledApprove() async throws {
        try Self.requireWindowSession()
        let scheduler = WindowFakeScheduler()
        let controller = ReviewWindowController(scheduler: scheduler)
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)
        let approve = try XCTUnwrap(controller.approveButton)

        controller.windowDidBecomeKey(
            Notification(name: NSWindow.didBecomeKeyNotification, object: window)
        )
        await scheduler.fireAll()
        XCTAssertTrue(approve.isEnabled, "Approve was not enabled before the resign")

        let resignNotification = Notification(name: NSWindow.didResignKeyNotification, object: window)
        NotificationCenter.default.post(resignNotification)
        controller.windowDidResignKey(resignNotification)
        XCTAssertFalse(approve.isEnabled, "a real resign while Approve was enabled left Approve enabled")
        XCTAssertEqual(
            scheduler.scheduledCount, 2,
            "the resign restarted the delay (a third schedule) instead of only cancelling it"
        )

        // Regaining key restarts the delay — a pending timer of the current
        // generation — and a resign while it is pending cancels it: only the
        // key-state re-check in the fire closure can keep Approve disabled
        // when that timer fires.
        controller.windowDidBecomeKey(
            Notification(name: NSWindow.didBecomeKeyNotification, object: window)
        )
        XCTAssertFalse(approve.isEnabled, "Approve enabled before the restarted delay ended")
        controller.windowDidResignKey(resignNotification)
        XCTAssertFalse(approve.isEnabled, "the second resign did not disable Approve")

        await scheduler.fireStale()
        XCTAssertFalse(
            approve.isEnabled,
            "a current-generation timer fired after a resign re-enabled Approve while the popup is not key"
        )

        window.performClose(nil)
        _ = await review.value
    }

    /// Final F2, M-1: a hostile sheet with sixteen tags of sixty-eight
    /// characters scrolls inside a bounded scroll view, and Approve and Deny
    /// sit outside it, so they are reachable on any screen.
    @MainActor
    func testSixteenLongTagsScrollInsideABoundedPopup() async throws {
        try Self.requireWindowSession()
        let longTag = "tag:" + String(repeating: "a", count: 64)
        let otherTag = "tag:" + String(repeating: "b", count: 64)
        let scheduler = WindowFakeScheduler()
        let controller = ReviewWindowController(scheduler: scheduler)
        // The device's fetched tags are sixteen different long tags, so the
        // now, after, added and removed rows are all sixteen-tag lines and
        // the sheet is far taller than any bound — it really scrolls.
        let review = Task {
            await controller.review(
                windowSheet(
                    tags: Array(repeating: longTag, count: 16),
                    preImage: Array(repeating: otherTag, count: 16),
                    currentTags: Array(repeating: otherTag, count: 16)
                )
            )
        }
        let window = try await waitUntilWindow(controller)

        let bound = ReviewWindowController.maximumContentHeight()
        let scroll = try XCTUnwrap(
            window.contentView?.subviews.compactMap { $0 as? NSScrollView }.first,
            "the popup has no scroll view"
        )
        window.contentView?.layoutSubtreeIfNeeded()
        scroll.layoutSubtreeIfNeeded()
        XCTAssertLessThanOrEqual(
            scroll.frame.height, bound + 1,
            "the content scroll view exceeded two thirds of the screen's visible frame"
        )
        // The document view's frame lags until the clip view reflects a
        // scroll, so the content's fitting height is what says whether the
        // sixteen long tags really overflow.
        let contentHeight = (scroll.documentView as? NSStackView)?.fittingSize.height ?? 0
        XCTAssertGreaterThan(
            contentHeight, scroll.contentSize.height,
            "the sixteen long tags did not overflow, so nothing actually scrolls"
        )
        let approve = try XCTUnwrap(controller.approveButton)
        let deny = try XCTUnwrap(controller.denyButton)
        XCTAssertNil(approve.enclosingScrollView, "Approve must sit outside the scroll view")
        XCTAssertNil(deny.enclosingScrollView, "Deny must sit outside the scroll view")
        XCTAssertLessThanOrEqual(
            window.frame.height, bound + 200,
            "the popup itself grew past the scroll bound plus the button row"
        )

        window.performClose(nil)
        _ = await review.value
    }

    /// Final F2, I-1: ⌘Q with the popup open is not a termination. The
    /// routed close answers deny through the popup's normal close path, and
    /// a real terminate request returns instead of ending the launch.
    @MainActor
    func testCommandQAnswersDenyAndTheLaunchWouldNotTerminate() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousMenu = app.mainMenu
        let previousDelegate = app.delegate
        defer {
            app.mainMenu = previousMenu
            app.delegate = previousDelegate
        }
        Self.installQuitMenu()
        let router = TerminationRouter()
        app.delegate = router

        let controller = ReviewWindowController(scheduler: WindowFakeScheduler())
        router.route { [weak controller] in controller?.window?.performClose(nil) }
        let review = Task { await controller.review(windowSheet()) }
        let window = try await waitUntilWindow(controller)

        Self.postCommandQ(to: app, window: window)
        let answer = await review.value
        XCTAssertEqual(answer, .deny, "⌘Q with the popup open did not answer deny")
        XCTAssertFalse(window.isVisible, "the routed close did not close the popup")

        app.terminate(nil)
        XCTAssertTrue(window.windowNumber >= 0, "terminate ended the launch instead of being cancelled")
    }
}
