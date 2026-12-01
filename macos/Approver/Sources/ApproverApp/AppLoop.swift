// The event loop (review 2, C1): approve and setup run NSApplication, or no
// click, keystroke or paste can ever arrive — review 2's probes showed a
// window with no running application receives nothing. The loop sets the
// activation policy, installs the minimal menu, starts the mode's work in a
// task on the main actor, and runs the application until that task returns;
// the task's return value is the code the process ends with.

import AppKit
import Foundation

@MainActor
public enum AppLoop {
    /// run is the loop every windowed mode lives under. The background task
    /// runs the mode's session and returns its exit code; when it returns,
    /// the loop stops and `finish` receives the code. The live wiring passes
    /// the default, which exits the process; a test records the code, so the
    /// loop's delivery of events stays testable.
    public static func run(
        app: NSApplication = NSApplication.shared,
        policy: NSApplication.ActivationPolicy,
        delegate: NSApplicationDelegate?,
        background: @escaping @MainActor () async -> Int32,
        finish: @escaping (Int32) -> Void = { exit($0) }
    ) {
        app.setActivationPolicy(policy)
        HelperMenu.install(in: app)
        app.delegate = delegate
        let box = ExitBox()
        Task { @MainActor in
            box.code = await background()
            app.stop(nil)
            // stop(_) takes effect when the next event is processed: post
            // one, so the loop ends even when nothing else is pending.
            if let event = NSEvent.otherEvent(
                with: .applicationDefined,
                location: .zero,
                modifierFlags: [],
                timestamp: ProcessInfo.processInfo.systemUptime,
                windowNumber: 0,
                context: nil,
                subtype: 0,
                data1: 0,
                data2: 0
            ) {
                app.postEvent(event, atStart: false)
            }
        }
        app.run()
        finish(box.code)
    }
}

/// The code the background task ended the loop with, handed from inside the
/// running loop out to the caller.
final class ExitBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Int32 = 0

    var code: Int32 {
        get {
            lock.lock()
            defer { lock.unlock() }
            return value
        }
        set {
            lock.lock()
            value = newValue
            lock.unlock()
        }
    }
}
