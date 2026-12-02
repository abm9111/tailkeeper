// The launch composition (review 5, Check 1): one synchronous, tested
// function does what the executable's top level used to do — the activation
// policy, the minimal menu, AppLoop.start with the launch order, and then
// the application's run(). The function is synchronous on purpose: any
// suspension between its entry and the application's run is the review 4,
// D-C1 shape again, where a body that suspends never starts because nothing
// services the main queue until the loop runs. main.swift keeps only the
// live wiring: it builds the wiring and calls this one function.

import AppKit
import ApproverHost
import Foundation

/// The application one launch runs under (review 5, Check 1). The live value
/// is NSApplication's own loop; a test passes a fake whose run() spins the
/// main run loop until the body finishes.
public protocol ApplicationRunning: AnyObject, Sendable {
    /// run pumps the application until the launch's body ends the process
    /// or marks the launch done.
    @MainActor func run()
}

/// The live application: NSApplication's own loop, entered from the
/// synchronous composition. No test constructs it.
@MainActor
public final class LiveApplication: ApplicationRunning {
    public init() {}

    public func run() {
        NSApplication.shared.run()
    }
}

@MainActor
public enum HelperMain {
    /// The one line a launch that cannot start at all prints on standard
    /// error: this Mac has no Application Support folder for the helper.
    public static let noSupportLine =
        "approver: this Mac has no Application Support folder for tailkeeper\n"

    /// The wiring one launch runs, built by the executable: the body for the
    /// arguments (nil when the launch cannot start at all), whether these
    /// arguments run accessory (the acceptance probes do; the modes come
    /// from AppLoop.policy), and where the body's code goes — the live
    /// wiring ends the process with it.
    public struct Wiring: Sendable {
        public let body: @MainActor @Sendable ([String]) -> (@MainActor () async -> Int32)?
        public let accessory: @Sendable ([String]) -> Bool
        public let finish: @MainActor @Sendable (Int32) -> Void

        public init(
            body: @escaping @MainActor @Sendable ([String]) -> (@MainActor () async -> Int32)?,
            accessory: @escaping @Sendable ([String]) -> Bool,
            finish: @escaping @MainActor @Sendable (Int32) -> Void = { exit($0) }
        ) {
            self.body = body
            self.accessory = accessory
            self.finish = finish
        }
    }

    /// run performs the whole launch composition: the policy, the minimal
    /// menu, the body under the event loop, and the application's run. It is
    /// synchronous and returns only when the application's run does, so the
    /// executable's top level never awaits before the loop (review 4, D-C1).
    public static func run(
        arguments: [String],
        wiring: Wiring,
        application: ApplicationRunning
    ) {
        let app = NSApplication.shared
        if wiring.accessory(arguments) {
            app.setActivationPolicy(.accessory)
        } else if let mode = (try? Launch.mode(arguments)) ?? nil, let policy = AppLoop.policy(for: mode) {
            app.setActivationPolicy(policy)
        }
        HelperMenu.install(in: app)
        guard let background = wiring.body(arguments) else {
            // The launch cannot start at all: one line, then the same finish
            // the body's code takes, with 1 — never 0 (final F2, M-4's A4).
            // The live finish ends the process; a test's finish records the
            // code, so the composition returns and no application runs.
            FileHandle.standardError.write(Data(noSupportLine.utf8))
            wiring.finish(1)
            return
        }
        AppLoop.start(background: background, finish: wiring.finish)
        application.run()
    }
}
