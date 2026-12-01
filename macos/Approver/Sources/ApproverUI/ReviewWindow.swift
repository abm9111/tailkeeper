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
    private var completedAnswer: ReviewAnswer?
    private var continuation: CheckedContinuation<ReviewAnswer, Never>?
    private var isClosing = false

    public init(scheduler: any ApproveScheduler = RunLoopApproveScheduler()) {
        self.scheduler = scheduler
        super.init(window: nil)
    }

    public required init?(coder: NSCoder) {
        self.scheduler = RunLoopApproveScheduler()
        super.init(coder: coder)
    }

    /// review shows the popup and waits for the answer. Cancellation closes
    /// the window and answers .cancelled (ruling B2).
    public func review(_ sheet: ReviewSheet) async -> ReviewAnswer {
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
        scheduleApproveDelay()
    }

    public func windowDidResignKey(_ notification: Notification) {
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

    private func scheduleApproveDelay() {
        guard completedAnswer == nil else { return }
        approveButton?.isEnabled = false
        scheduler.schedule(seconds: Self.approveDelaySeconds) { [weak self] in
            self?.approveButton?.isEnabled = true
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

        let model = ReviewModel(sheet: sheet)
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
    private static func rowLabel(_ row: ReviewRow) -> NSTextField {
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
