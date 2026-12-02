// The approve launch's Quit route (final F2, I-1), lifted out of the
// executable's wiring into ApproverApp so a test can install and drive it
// (final re-check G, item 3): ⌘Q with the popup open is not a termination —
// the route closes the review popup, whose close answers deny through the
// popup's normal path, and the termination itself is cancelled, so the
// launch stays alive and still writes its one result frame.

import AppKit
import ApproverUI
import Foundation

@MainActor
public enum ApproveQuitRoute {
    /// install makes the router the application's delegate and gives it the
    /// popup's close as the Quit route — exactly what the executable's
    /// approve wiring does.
    public static func install(router: TerminationRouter, reviewer: ReviewWindowController) {
        NSApplication.shared.delegate = router
        router.route { reviewer.window?.performClose(nil) }
    }
}
