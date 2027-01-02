// The helper's own review popup (ruling B1). It is not a security boundary:
// the system sheet is (R3). Deny is the default button bound to Esc, Approve
// has no key equivalent and stays disabled for 1.5 s after the window becomes
// key (the delay restarts if the window loses and regains key), a person
// closing the window answers .deny, and a cancelled task closes the window and
// answers .cancelled. The controller is @MainActor: every AppKit touch happens
// there, and ChangeReviewer.review hops in.

import AppKit
import ApproverCore
import Foundation

/// What schedules the approve delay. Tests inject a fake they fire by hand;
/// the live value sleeps in a cancelled task.
public protocol ApproveScheduler: Sendable {
    @MainActor func schedule(seconds: Double, fire: @escaping @MainActor @Sendable () -> Void)
    @MainActor func cancelAll()
}

/// What activates the app when a window is shown. The helper is exec'd
/// without window-server focus, so a shown window must bring the app forward
/// itself (review 2, C1 window side); tests inject a recorder (review 4,
/// D-I5).
@MainActor
public protocol AppActivating: Sendable {
    func activate()
}

/// The live activator: NSApplication's own activate, with the deprecated
/// ignoring-other-apps form and an unconditional front order. A directly
/// exec'd helper comes up while another app is frontmost; plain activate()
/// measured non-key popups in the final review (final F2, I-2) — only the
/// ignoring-other-apps form took focus, and the window must come to the
/// front regardless of focus.
public struct SystemActivator: AppActivating {
    public init() {}

    public func activate() {
        Self.activateIgnoringOtherApps(NSApplication.shared)
        // The window order happens regardless: a helper exec'd from a session
        // whose window was closed (a review answer never came) must still
        // come up visible, active or not.
        for window in NSApplication.shared.windows {
            window.orderFrontRegardless()
        }
    }

    /// activateIgnoringOtherApps calls the one form that takes focus from
    /// the frontmost app. The call is made through the method's Objective-C
    /// implementation, which carries no availability annotation: this one
    /// shim is the only place the macOS 14 deprecation of
    /// activate(ignoringOtherApps:) is silenced, because no other call
    /// brings a directly exec'd helper's popup to the front (final F2, I-2).
    @MainActor
    static func activateIgnoringOtherApps(_ app: NSApplication) {
        let selector = NSSelectorFromString("activateIgnoringOtherApps:")
        guard let method = class_getInstanceMethod(NSApplication.self, selector) else {
            app.activate()
            return
        }
        typealias Call = @convention(c) (AnyObject, Selector, Bool) -> Void
        let call = unsafeBitCast(method_getImplementation(method), to: Call.self)
        call(app, selector, true)
    }
}

/// The live scheduler: one sleep per delay, cancelled with the window.
public final class RunLoopApproveScheduler: ApproveScheduler, @unchecked Sendable {
    private let lock = NSLock()
    private var tasks: [Task<Void, Never>] = []

    public init() {}

    public func schedule(seconds: Double, fire: @escaping @MainActor @Sendable () -> Void) {
        let task = Task {
            try? await Task.sleep(nanoseconds: UInt64(seconds * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await MainActor.run { fire() }
        }
        lock.withLock {
            tasks.append(task)
        }
    }

    public func cancelAll() {
        let pending = lock.withLock {
            let held = tasks
            tasks.removeAll()
            return held
        }
        for task in pending {
            task.cancel()
        }
    }
}

@MainActor
public final class ReviewWindowController: NSWindowController, NSWindowDelegate, ChangeReviewer {
    /// The approve delay the spec fixes: a person has 1.5 s to read the popup
    /// before the button that confirms appears.
    public static let approveDelaySeconds = 1.5
    public static let approveIdentifier = NSUserInterfaceItemIdentifier("approver-approve")
    public static let denyIdentifier = NSUserInterfaceItemIdentifier("approver-deny")
    static let escapeKeyEquivalent = "\u{1B}"

    public private(set) weak var approveButton: NSButton?
    public private(set) weak var denyButton: NSButton?

    private let scheduler: any ApproveScheduler
    /// Whether this Mac has usable Touch ID; the model renders the sheet line
    /// from it (review 1, M-2).
    private let touchIDAvailable: Bool
    /// Brings the app forward when the popup is shown (review 4, D-I5).
    private let activator: any AppActivating
    private var completedAnswer: ReviewAnswer?
    private var continuation: CheckedContinuation<ReviewAnswer, Never>?
    private var isClosing = false
    /// Whether the popup is the key window right now. The delegate's
    /// didBecomeKey and didResignKey maintain it; the fire closure reads it
    /// instead of `window?.isKeyWindow` because the two carry the same fact
    /// (a lost key delivers didResignKey) and the tracked flag works in a
    /// test host whose app can never become active (review 2, I6).
    private var windowIsKey = false
    /// The generation of the current approve delay: every schedule takes the
    /// next number, and a fire from an older generation does nothing (review
    /// 2, I6).
    private var scheduleGeneration = 0

    public init(
        scheduler: any ApproveScheduler = RunLoopApproveScheduler(),
        touchIDAvailable: Bool = false,
        activator: any AppActivating = SystemActivator()
    ) {
        self.scheduler = scheduler
        self.touchIDAvailable = touchIDAvailable
        self.activator = activator
        super.init(window: nil)
    }

    public required init?(coder: NSCoder) {
        self.scheduler = RunLoopApproveScheduler()
        self.touchIDAvailable = false
        self.activator = SystemActivator()
        super.init(coder: coder)
    }

    /// Whether the popup has already been approved by the person.
    public var approved: Bool {
        completedAnswer == .approve
    }

    /// review shows the popup and waits for the answer. Cancellation closes
    /// the window and answers .cancelled (ruling B2); a task already
    /// cancelled never builds the window (review 1, M-9), and a reviewer
    /// already closed by ⌘Q before the popup answers .deny at once without
    /// showing a window (agy review I-3).
    public func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
        guard !Task.isCancelled else {
            return .cancelled
        }
        if let answer = completedAnswer {
            return answer
        }
        setUpWindow(sheet)
        return await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                self.receive(continuation)
            }
        } onCancel: { [weak self] in
            Task { @MainActor [weak self] in
                self?.cancel()
            }
        }
    }

    /// quit handles ⌘Q before or while the popup is open (agy review I-3):
    /// before the window is built it marks the reviewer pre-closed so review
    /// answers .deny at once without showing a window; while the window is
    /// open it closes the window, which answers .deny through windowWillClose.
    public func quit() {
        guard completedAnswer == nil else { return }
        if let window {
            window.performClose(nil)
        } else {
            finish(.deny)
        }
    }

    /// cancel is the cancellation path: the run ends notRun, so the slot stays
    /// spent and nothing is recorded (ruling B2).
    public func cancel() {
        finish(.cancelled)
    }

    @objc func approveClicked(_ sender: NSButton) {
        finish(.approve)
    }

    @objc func denyClicked(_ sender: NSButton) {
        finish(.deny)
    }

    public func windowWillClose(_ notification: Notification) {
        finish(.deny)
    }

    public func windowDidBecomeKey(_ notification: Notification) {
        windowIsKey = true
        scheduleApproveDelay()
    }

    public func windowDidResignKey(_ notification: Notification) {
        windowIsKey = false
        scheduler.cancelAll()
        approveButton?.isEnabled = false
    }

    /// finish answers once: the first answer wins, so a close that races an
    /// approve can never turn an approval into a deny or the reverse.
    private func finish(_ answer: ReviewAnswer) {
        guard completedAnswer == nil else { return }
        completedAnswer = answer
        scheduler.cancelAll()
        if let continuation {
            self.continuation = nil
            continuation.resume(returning: answer)
        }
        if !isClosing {
            isClosing = true
            window?.close()
        }
    }

    private func receive(_ continuation: CheckedContinuation<ReviewAnswer, Never>) {
        if let answer = completedAnswer {
            continuation.resume(returning: answer)
        } else {
            self.continuation = continuation
        }
    }

    /// scheduleApproveDelay restarts the 1.5 s delay: every call cancels the
    /// timers of the schedules before it, disables Approve, and schedules a
    /// fire that belongs to this generation only (review 2, I6). The fire
    /// enables Approve only while its generation is still the current one and
    /// the popup is the key window.
    private func scheduleApproveDelay() {
        guard completedAnswer == nil else { return }
        scheduler.cancelAll()
        approveButton?.isEnabled = false
        scheduleGeneration += 1
        let generation = scheduleGeneration
        scheduler.schedule(seconds: Self.approveDelaySeconds) { [weak self] in
            guard let self, self.scheduleGeneration == generation, self.windowIsKey else {
                return
            }
            self.approveButton?.isEnabled = true
        }
    }

    private func setUpWindow(_ sheet: ReviewSheet) {
        guard window == nil else { return }
        let approve = NSButton(title: "Approve", target: self, action: #selector(approveClicked(_:)))
        approve.identifier = Self.approveIdentifier
        approve.isEnabled = false
        let deny = NSButton(title: "Deny", target: self, action: #selector(denyClicked(_:)))
        deny.identifier = Self.denyIdentifier
        deny.keyEquivalent = Self.escapeKeyEquivalent
        deny.keyEquivalentModifierMask = []
        approveButton = approve
        denyButton = deny

        let model = ReviewModel(sheet: sheet, touchIDAvailable: touchIDAvailable)
        // The rows scroll (final F2, M-1): a hostile plan can carry sixteen
        // tags of sixty-eight characters, and an unbounded popup would put
        // its buttons off screen. The content scrolls to at most two thirds
        // of the screen's visible frame; Approve and Deny sit outside the
        // scroll view, so they are always reachable.
        let column = NSStackView(views: model.rows.map(Self.rowLabel))
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 6
        column.translatesAutoresizingMaskIntoConstraints = false

        let scroll = NSScrollView()
        scroll.hasVerticalScroller = true
        scroll.documentView = column
        scroll.translatesAutoresizingMaskIntoConstraints = false

        let actions = NSStackView(views: [Self.spacer(), approve, deny])
        actions.translatesAutoresizingMaskIntoConstraints = false

        let bound = Self.maximumContentHeight()
        let container = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 360))
        container.addSubview(scroll)
        container.addSubview(actions)
        NSLayoutConstraint.activate([
            scroll.topAnchor.constraint(equalTo: container.topAnchor, constant: 16),
            scroll.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            scroll.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            actions.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            actions.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            actions.bottomAnchor.constraint(equalTo: container.bottomAnchor, constant: -16),
            actions.topAnchor.constraint(equalTo: scroll.bottomAnchor, constant: 12),
            column.leadingAnchor.constraint(equalTo: scroll.contentView.leadingAnchor, constant: 16),
            column.topAnchor.constraint(equalTo: scroll.contentView.topAnchor, constant: 16),
            column.bottomAnchor.constraint(equalTo: scroll.contentView.bottomAnchor, constant: -16),
            column.widthAnchor.constraint(equalToConstant: 396),
        ])

        // The scroll view's height is the content's fitting height, capped at
        // the bound: a short sheet gets a window that fits it, a long sheet
        // scrolls inside the bound.
        container.layoutSubtreeIfNeeded()
        let contentHeight = min(column.fittingSize.height + 32, bound)
        NSLayoutConstraint.activate([
            scroll.heightAnchor.constraint(equalToConstant: contentHeight),
        ])

        let popup = NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 460, height: 360),
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        popup.title = ReviewSheet.title
        popup.contentView = container
        popup.delegate = self
        popup.level = .floating
        popup.collectionBehavior.insert(.moveToActiveSpace)
        window = popup
        container.layoutSubtreeIfNeeded()
        popup.setContentSize(NSSize(width: 460, height: container.fittingSize.height))
        popup.center()
        popup.makeKeyAndOrderFront(nil)
        // The popup is shown by a helper exec'd without a parent window
        // server focus: the app brings itself forward so the person actually
        // sees the popup (review 2, C1 window side; injected for tests,
        // review 4, D-I5).
        activator.activate()
        // The delay starts when the popup becomes key. makeKeyAndOrderFront is
        // that moment when the app is already active; the delegate's
        // windowDidBecomeKey covers the case where the key arrives later, and
        // the restart on every loss and regain of key is the same path.
        scheduleApproveDelay()
    }

    /// maximumContentHeight is the scroll view's bound: two thirds of the
    /// main screen's visible frame capped at 600 points, so the button row
    /// stays on screen without creating oversized popups on tall displays.
    static func maximumContentHeight() -> CGFloat {
        maximumContentHeight(visibleHeight: NSScreen.main?.visibleFrame.height)
    }

    nonisolated static func maximumContentHeight(visibleHeight: CGFloat?) -> CGFloat {
        guard let visibleHeight else { return 600 }
        return min(visibleHeight * 2.0 / 3.0, 600)
    }

    private static func spacer() -> NSView {
        let flexible = NSView()
        flexible.setContentHuggingPriority(.init(1), for: .horizontal)
        return flexible
    }

    /// rowLabel renders one model row. An alarm row shows in red with a
    /// warning symbol, so the unmodelled alarm and the opt-in warning cannot
    /// read as ordinary text.
    static func rowLabel(_ row: ReviewRow) -> NSTextField {
        let label = NSTextField(wrappingLabelWithString: row.isAlarm ? "⚠️ " + row.text : row.text)
        label.isEditable = false
        label.isSelectable = true
        label.maximumNumberOfLines = 0
        label.preferredMaxLayoutWidth = 420
        if row.isAlarm {
            label.textColor = .systemRed
        }
        return label
    }
}
