// The event loop's shape (review 2, C1; review 4, D-C1): the whole launch
// lives under a running NSApplication — top-level code starts the launch's
// body in a main-actor task and then runs the application, whose loop
// services the task's continuations. Entered the other way round, with the
// loop from inside an async task after a suspension, the body never starts:
// review 4's probe showed the production shape produce no output and never
// exit. The test replaces the shared application's sendEvent for the
// duration of one run, starts a body the way main does, and asserts that a
// body which suspends like the epoch move still runs and that its code is
// the code the launch ends with; without a window server session no event
// can be delivered, so the loop-running tests skip.

import AppKit
import ApproverHost
import Foundation
import ObjectiveC
import XCTest

@testable import ApproverApp

/// The probe sits on the shared application's sendEvent for the duration of
/// one run: every event the running application dispatches passes the
/// replacement, which records the type and calls the original.
private final class SendEventProbe: @unchecked Sendable {
    static let shared = SendEventProbe()

    private let lock = NSLock()
    private var events: [NSEvent.EventType] = []
    private var original: (@convention(c) (AnyObject, Selector, NSEvent) -> Void)?
    private var selector: Selector?

    var received: [NSEvent.EventType] {
        lock.lock()
        defer { lock.unlock() }
        return events
    }

    func record(_ type: NSEvent.EventType) {
        lock.lock()
        events.append(type)
        lock.unlock()
    }

    func watch() {
        lock.lock()
        defer { lock.unlock() }
        guard original == nil else { return }
        let selector = #selector(NSApplication.sendEvent(_:))
        guard let method = class_getInstanceMethod(NSApplication.self, selector) else { return }
        let implementation = method_getImplementation(method)
        let callOriginal = unsafeBitCast(
            implementation,
            to: (@convention(c) (AnyObject, Selector, NSEvent) -> Void).self
        )
        self.selector = selector
        let block: @convention(block) (AnyObject, NSEvent) -> Void = { receiver, event in
            SendEventProbe.shared.record(event.type)
            callOriginal(receiver, selector, event)
        }
        original = callOriginal
        method_setImplementation(method, imp_implementationWithBlock(block))
    }
}

@MainActor
private final class CodeBox: @unchecked Sendable {
    var code: Int32 = -1
}

/// Posts the event that lets a stop take effect: NSApplication.stop only
/// acts when the next event is processed.
@MainActor
private func postWakeup(to app: NSApplication) {
    let event = NSEvent.otherEvent(
        with: .applicationDefined,
        location: .zero,
        modifierFlags: [],
        timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: 0,
        context: nil,
        subtype: 0,
        data1: 0,
        data2: 0
    )
    if let event {
        app.postEvent(event, atStart: false)
    }
}

/// The watchdog (review 4, D-C1): a body that never starts leaves the loop
/// running forever, and a test blocked in that loop would hang the suite.
/// The watchdog fails the test after its timeout instead, stops the loop,
/// and — when the loop was entered from inside a task after a suspension,
/// so even a main-queue stop cannot take effect — force-stops the run loop
/// from a background queue one second later. finish disarms it on the
/// normal path.
private final class LoopWatchdog: @unchecked Sendable {
    private var item: DispatchWorkItem?
    private let app: NSApplication
    private let timeout: TimeInterval
    private let note: String

    init(app: NSApplication, timeout: TimeInterval, note: String) {
        self.app = app
        self.timeout = timeout
        self.note = note
    }

    func arm() {
        let workItem = DispatchWorkItem { [weak self] in
            guard let self, self.item?.isCancelled != true else { return }
            XCTFail(self.note)
            // XCTFail's report is printed when the test ends, and the hard
            // fallback below ends the run first: say the reason here, too.
            FileHandle.standardError.write(Data("\nwatchdog: \(self.note)\n".utf8))
            DispatchQueue.main.async {
                self.app.stop(nil)
                postWakeup(to: self.app)
            }
            // A loop entered from inside a task after a suspension — the
            // D-C1 hang — jams the main queue, so the stop above cannot run:
            // end the run here rather than hang the suite.
            DispatchQueue.global().asyncAfter(deadline: .now() + 1) {
                exit(EXIT_FAILURE)
            }
        }
        item = workItem
        DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: workItem)
    }

    func disarm() {
        item?.cancel()
    }
}

@MainActor
final class AppLoopTests: XCTestCase {
    /// Final F2, I-3: without a display no event can be delivered, so CI
    /// must not read a skip as a pass. When the environment asks for a window
    /// session, a missing one is a failure, not a skip.
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            if ProcessInfo.processInfo.environment["APPROVER_REQUIRE_WINDOW"] == "1" {
                XCTFail("APPROVER_REQUIRE_WINDOW=1, but no window server session is available")
            }
            throw XCTSkip("no window server session is available, so no event can be delivered")
        }
    }

    /// The launch the way main runs it: the body starts in a main-actor
    /// task, the application runs above it, and a body that suspends like
    /// the epoch move does still runs and posts an event the loop delivers.
    func testLoopRunsBodyAfterARealSuspension() throws {
        try Self.requireWindowSession()
        SendEventProbe.shared.watch()
        let app = NSApplication.shared
        let box = CodeBox()
        let watchdog = LoopWatchdog(
            app: app,
            timeout: 5,
            note: "the body never started: the launch ran for 5 s and no event arrived"
        )
        watchdog.arm()
        AppLoop.start(
            background: {
                // A real suspension, as the epoch move does (review 4, D-C1):
                // the body leaves the main actor and comes back before it
                // does anything.
                await withCheckedContinuation { continuation in
                    DispatchQueue.global().async { continuation.resume(returning: ()) }
                }
                postWakeup(to: app)
                return 42
            },
            finish: { code in
                box.code = code
                watchdog.disarm()
                app.stop(nil)
                postWakeup(to: app)
            }
        )
        app.run()
        XCTAssertEqual(box.code, 42, "the launch did not end with the body's code")
        XCTAssertTrue(
            SendEventProbe.shared.received.contains(.applicationDefined),
            "the event the body posted after its suspension never reached sendEvent"
        )
    }

    /// A body returning 42 ends the launch with 42, never 0 (review 4, D-I5).
    func testLoopExitsWithTheBodysCode() throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let box = CodeBox()
        let watchdog = LoopWatchdog(
            app: app,
            timeout: 5,
            note: "the body never finished: the launch ran for 5 s without ending"
        )
        watchdog.arm()
        AppLoop.start(
            background: { 42 },
            finish: { code in
                box.code = code
                watchdog.disarm()
                app.stop(nil)
                postWakeup(to: app)
            }
        )
        app.run()
        XCTAssertEqual(box.code, 42, "a body returning 42 did not end the launch with 42")
    }

    /// approve and setup are accessory (review 4, D-I5), so the popup and
    /// the setup window come up without a Dock icon; settings keeps the
    /// default it has always had.
    func testApproveAndSetupUseAccessoryPolicy() {
        XCTAssertEqual(AppLoop.policy(for: .approve), .accessory, "approve did not choose the accessory policy")
        XCTAssertEqual(AppLoop.policy(for: .setup), .accessory, "setup did not choose the accessory policy")
        XCTAssertNil(AppLoop.policy(for: .settings), "settings must keep the policy it has always had")
    }
}
