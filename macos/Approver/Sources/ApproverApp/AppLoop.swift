// The event loop's shape (review 2, C1; review 4, D-C1): the whole launch
// lives under a running NSApplication — without it no click, keystroke or
// paste can ever arrive — and the launch's body starts in a main-actor task
// the running loop services. Entered the other way round, with the loop from
// inside an async task after a suspension, the body never starts: review 4's
// probe showed the production shape produce no output and never exit. The
// top level therefore never awaits before the loop: it chooses the policy,
// installs the minimal menu, starts the body, and runs the application.

import AppKit
import ApproverHost
import Foundation

@MainActor
public enum AppLoop {
    /// policy is the activation policy a mode runs under: approve and setup
    /// are accessory (review 4, D-I5), so the popup and the setup window
    /// come up without a Dock icon; settings keeps the default it has always
    /// had, and the caller leaves the policy alone when this is nil.
    public static func policy(for mode: Mode) -> NSApplication.ActivationPolicy? {
        switch mode {
        case .approve, .setup:
            return .accessory
        case .settings:
            return nil
        }
    }

    /// start begins the launch's body in a main-actor task and returns. The
    /// caller runs the application afterwards (review 4, D-C1): the running
    /// loop services the task's continuations, so the body starts no matter
    /// how the epoch move suspends. When the body returns, finish receives
    /// its code; the live wiring leaves finish at the default, which ends
    /// the process with the body's code — never 0 (review 4, D-I5).
    public static func start(
        background: @escaping @MainActor () async -> Int32,
        finish: @escaping @MainActor (Int32) -> Void = { exit($0) }
    ) {
        Task { @MainActor in
            finish(await background())
        }
    }
}
