// ⌘Q routing (final F2, I-1): the Quit menu item is installed for every
// mode, but approve and setup have a session on the wire — terminating there
// would end the launch with no result frame, or with a half-done setup. Their
// application delegate therefore cancels the termination and routes the Quit
// to the mode's own close path: the review popup answers deny through its
// normal close, and the setup model runs its window-close path, which cancels
// the owned run, waits for its undo, and reports the cancelled refusal.
// Settings keeps its own delegate, which lets the launch terminate.

import AppKit

/// What routes a termination request to a mode's close path. The router is
/// the application delegate of approve and setup; the tests drive it
/// directly.
@MainActor
public protocol TerminationRouting: NSObjectProtocol {
    /// route installs the closure a termination request runs before the
    /// termination is cancelled.
    func route(_ route: @escaping @MainActor @Sendable () -> Void)

    /// applicationShouldTerminate runs the routed closure and cancels the
    /// termination: the launch stays alive and the close path answers.
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply
}

@MainActor
public final class TerminationRouter: NSObject, NSApplicationDelegate, TerminationRouting {
    private var onClose: (@MainActor @Sendable () -> Void)?

    public override init() {
        super.init()
    }

    public func route(_ route: @escaping @MainActor @Sendable () -> Void) {
        onClose = route
    }

    public func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        onClose?()
        return .terminateCancel
    }
}
