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

/// The live activator: NSApplication's own activate.
public struct SystemActivator: AppActivating {
    public init() {}

    public func activate() {
        NSApplication.shared.activate()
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

    /// review shows the popup and waits for the answer. Cancellation closes
    /// the window and answers .cancelled (ruling B2); a task already
    /// cancelled never builds the window (review 1, M-9).
    public func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
        guard !Task.isCancelled else {
            return .cancelled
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
        let actions = NSStackView(views: [Self.spacer(), approve, deny])
        let column = NSStackView(views: model.rows.map(Self.rowLabel) + [actions])
        column.orientation = .vertical
        column.alignment = .leading
        column.spacing = 6
        column.edgeInsets = NSEdgeInsets(top: 16, left: 16, bottom: 16, right: 16)
        column.translatesAutoresizingMaskIntoConstraints = false

        let container = NSView(frame: NSRect(x: 0, y: 0, width: 460, height: 360))
        container.addSubview(column)
        NSLayoutConstraint.activate([
            column.topAnchor.constraint(equalTo: container.topAnchor, constant: 16),
            column.leadingAnchor.constraint(equalTo: container.leadingAnchor, constant: 16),
            column.trailingAnchor.constraint(equalTo: container.trailingAnchor, constant: -16),
            column.bottomAnchor.constraint(lessThanOrEqualTo: container.bottomAnchor, constant: -16),
        ])

        let popup = NSWindow(
            contentRect: container.frame,
            styleMask: [.titled, .closable],
            backing: .buffered,
            defer: false
        )
        popup.title = ReviewSheet.title
        popup.contentView = container
        popup.delegate = self
        window = popup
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
