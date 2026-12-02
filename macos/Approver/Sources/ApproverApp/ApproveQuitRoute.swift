// The approve launch's Quit route (final F2, I-1), lifted out of the
// executable's wiring into ApproverApp so a test can install and drive it
// (final re-check G, item 3): ⌘Q with the popup open is not a termination —
// the route closes the review popup, whose close answers deny through the
// popup's normal path, and the termination itself is cancelled, so the
// launch stays alive and still writes its one result frame.

import AppKit
import ApproverCore
import ApproverHost
import ApproverUI
import Foundation

private actor SessionTaskBox {
    private var task: Task<ApprovalResult, Never>?

    func set(_ task: Task<ApprovalResult, Never>) {
        self.task = task
    }

    func cancel() {
        task?.cancel()
    }
}

private struct QuitCancellingApprovalRunner: ApprovalRunner {
    let inner: any ApprovalRunner
    let box: SessionTaskBox

    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        let task = Task {
            await inner.run(
                sealed: sealed,
                explainerModelled: explainerModelled,
                minAssurance: minAssurance,
                peerEpoch: peerEpoch
            )
        }
        await box.set(task)
        return await withTaskCancellationHandler {
            await task.value
        } onCancel: {
            task.cancel()
        }
    }
}

@MainActor
public enum ApproveQuitRoute {
    /// install makes the router the application's delegate and gives it the
    /// popup's quit route — pre-closing before the popup, or closing the
    /// popup while it is open (agy review I-3).
    public static func install(router: TerminationRouter, reviewer: ReviewWindowController) {
        NSApplication.shared.delegate = router
        router.route { reviewer.quit() }
    }

    /// install with a wrapped ApprovalRunner also cancels the active
    /// approval session task when ⌘Q arrives after Approve while the system
    /// authentication sheet is up (agy review I-3).
    public static func install(
        router: TerminationRouter,
        reviewer: ReviewWindowController,
        wrapping runner: any ApprovalRunner
    ) -> any ApprovalRunner {
        let box = SessionTaskBox()
        NSApplication.shared.delegate = router
        router.route {
            if reviewer.approved {
                Task { await box.cancel() }
            } else {
                reviewer.quit()
            }
        }
        return QuitCancellingApprovalRunner(inner: runner, box: box)
    }

    /// runPopup runs the review popup with the Quit route installed and the
    /// router retained for the whole review, returning the answer. Both
    /// Acceptance.popup and its test call this seam (agy review I-3).
    public static func runPopup(
        reviewer: ReviewWindowController,
        sheet: ReviewSheet
    ) async -> ReviewAnswer {
        let router = TerminationRouter()
        install(router: router, reviewer: reviewer)
        let answer = await reviewer.review(sheet)
        withExtendedLifetime(router) {}
        return answer
    }
}
