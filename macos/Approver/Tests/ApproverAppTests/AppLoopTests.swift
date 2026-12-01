// The event loop (review 2, C1): approve and setup run NSApplication, or no
// click, keystroke or paste can ever arrive — review 2's probes showed a
// window with no running application receives nothing. The test replaces the
// shared application's sendEvent for the duration of one run, posts one
// application-defined event from the background task, and asserts the
// running application delivered it; without a window server session nothing
// can be delivered, so it skips.

import AppKit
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

@MainActor
final class AppLoopTests: XCTestCase {
    func testAnEventPostedUnderTheLoopReachesSendEvent() throws {
        guard !NSScreen.screens.isEmpty else {
            throw XCTSkip("no window server session is available, so no event can be delivered")
        }
        SendEventProbe.shared.watch()
        let box = CodeBox()
        let app = NSApplication.shared
        AppLoop.run(
            app: app,
            policy: .accessory,
            delegate: nil,
            background: { @MainActor in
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
                return 0
            },
            finish: { box.code = $0 }
        )
        XCTAssertEqual(box.code, 0, "the loop did not end with the background task's code")
        XCTAssertTrue(
            SendEventProbe.shared.received.contains(.applicationDefined),
            "the event the mode posted under the loop never reached sendEvent"
        )
        XCTAssertNotNil(app.mainMenu, "the loop did not install the minimal menu")
    }
}
