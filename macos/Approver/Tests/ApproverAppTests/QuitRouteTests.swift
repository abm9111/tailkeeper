// The Quit routes through their seams (final F2, I-1, final re-check G, item
// 3): WindowSetupRunner(termination:) installs the setup route, and the
// approve route ApproveQuitRoute.install installs the popup's close. The
// tests drive applicationShouldTerminate directly and never call
// NSApp.terminate — a terminate-now regression must fail the assertions, not
// end the whole test process with a green run — and every wait on a route
// runs under an XCTWaiter with a ten-second timeout. Each test skips with a
// reason when no window server session is available.

import AppKit
import ApproverCore
import ApproverHost
import ApproverUI
import XCTest

@testable import ApproverApp

private let quitRoutePlanID = "0123456789ab"
private let quitRouteDeviceID = "nAAAA11CNTRL"
private let quitRouteTailnetID = "T1234CNTRL"
private let quitRouteCreated = Date(timeIntervalSince1970: 1_795_996_800)
private let quitRouteExpiry = Date(timeIntervalSince1970: 1_795_997_400)

private func quitRoutePlan() -> SealedPlan {
    let step = TagStep(
        device: quitRouteDeviceID,
        tags: ["tag:ci"],
        effects: [],
        tier: "reversible",
        credential: "helper",
        scopes: ["devices:core"],
        precondition: PlanParser.projection(["tag:ci", "tag:web"]),
        preImage: ["tag:ci", "tag:web"],
        undo: "restore_pre_image",
        summary: "Set tags on the build box",
        operations: []
    )
    return SealedPlan(
        id: quitRoutePlanID,
        context: "test",
        tailnetID: quitRouteTailnetID,
        requester: Requester(kind: "mcp", client: "claude-desktop", session: "session-1", verified: true),
        created: quitRouteCreated,
        expires: quitRouteExpiry,
        createdNanos: Policy.nanos(quitRouteCreated),
        expiresNanos: Policy.nanos(quitRouteExpiry),
        effectiveTier: "reversible",
        flags: [],
        requiresSignature: true,
        step: step,
        digest: "sha256:" + String(repeating: "0", count: 64),
        sealedSHA256: []
    )
}

private func quitRouteSheet() -> ReviewSheet {
    ReviewSheet.build(
        plan: quitRoutePlan(),
        facts: Facts(
            currentTags: ["tag:ci", "tag:web"],
            userOwned: false,
            deviceName: "build-box",
            deviceID: quitRouteDeviceID
        ),
        requirement: .either,
        explainerModelled: true,
        passwordAsPresence: false
    )
}

/// A no-op activator: the tests must not steal focus from whatever the test
/// host has in front.
@MainActor
private final class QuitRouteActivator: AppActivating {
    func activate() {}
}

/// The router the setup test drives: the runner's route is installed on it,
/// and applicationShouldTerminate is called directly, never through
/// NSApp.terminate.
@MainActor
private final class QuitRouteRecorder: NSObject, TerminationRouting {
    private(set) var installedRoutes = 0
    private var onClose: (@MainActor @Sendable () -> Void)?

    func route(_ route: @escaping @MainActor @Sendable () -> Void) {
        installedRoutes += 1
        onClose = route
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        onClose?()
        return .terminateCancel
    }
}

private actor QuitRouteAnswers {
    private var answers: [ReviewAnswer] = []

    func put(_ answer: ReviewAnswer) {
        answers.append(answer)
    }

    func take() -> ReviewAnswer? {
        answers.first
    }
}

private actor QuitRouteRefusals {
    private var refusals: [SetupRefusal?] = []

    func put(_ refusal: SetupRefusal?) {
        refusals.append(refusal)
    }

    func take() -> SetupRefusal?? {
        refusals.first
    }
}

// The session fakes below build a SetupSession the Quit route never runs:
// the window's model starts no run until the person clicks, and the routed
// close answers before any click.
private struct QuitRouteOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct QuitRouteAuthenticator: Authenticator {
    var touchIDAvailable: Bool { false }
    var biometryUsable: Bool { false }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        .passcode
    }
}

private struct QuitRouteSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        [0x30, 0x01]
    }
}

private struct QuitRouteKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, [UInt8](repeating: 0x04, count: 65))]
    }

    func deleteKeys() throws {}
}

private actor QuitRouteWriter: SecretWriter {
    func store(tailnetID: String, clientID: String, secret: String) async throws {}
    func remove(tailnetID: String) async throws {}
}

private actor QuitRouteState: StateStore {
    func load() async throws -> HelperState {
        HelperState()
    }

    func save(_ state: HelperState) async throws {}
}

private struct QuitRouteTransport: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        throw TailscaleError.badBody
    }
}

@MainActor
private final class QuitRouteImmediateScheduler: ApproveScheduler {
    private var fires: [@MainActor @Sendable () -> Void] = []

    func schedule(seconds: Double, fire: @escaping @MainActor @Sendable () -> Void) {
        fires.append(fire)
    }

    func cancelAll() {
        fires.removeAll()
    }

    func fireAll() {
        let pending = fires
        fires.removeAll()
        for fire in pending {
            fire()
        }
    }
}

private actor SheetSuspendingRunner: ApprovalRunner {
    private let reviewer: ReviewWindowController
    private var sheetEntered = false
    private(set) var contextInvalidated = false

    init(reviewer: ReviewWindowController) {
        self.reviewer = reviewer
    }

    func hasEnteredSheet() -> Bool {
        sheetEntered
    }

    private func markSheetEntered() {
        sheetEntered = true
    }

    private func markInvalidated() {
        contextInvalidated = true
    }

    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult {
        _ = (sealed, explainerModelled, minAssurance, peerEpoch)
        let answer = await reviewer.review(quitRouteSheet())
        guard answer == .approve else {
            return ApprovalResult(outcome: .denied, keyClass: nil, signature: nil)
        }
        markSheetEntered()
        return await withTaskCancellationHandler {
            let deadline = Date().addingTimeInterval(5)
            while !Task.isCancelled, Date() < deadline {
                try? await Task.sleep(nanoseconds: 5_000_000)
            }
            return ApprovalResult(outcome: .notRun, keyClass: nil, signature: nil)
        } onCancel: {
            Task { await self.markInvalidated() }
        }
    }
}

@MainActor
final class QuitRouteTests: XCTestCase {
    /// Final F2, I-3: without a display the window tests cannot say anything,
    /// so CI must not read a skip as a pass. When the environment asks for a
    /// window session, a missing one is a failure, not a skip.
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            if ProcessInfo.processInfo.environment["APPROVER_REQUIRE_WINDOW"] == "1" {
                XCTFail("APPROVER_REQUIRE_WINDOW=1, but no window server session is available")
            }
            throw XCTSkip("no window server session is available, so no window can be created")
        }
    }

    private static func quitRouteSession() -> SetupSession {
        SetupSession(
            owner: QuitRouteOwner(),
            auth: QuitRouteAuthenticator(),
            signer: QuitRouteSigner(),
            keys: QuitRouteKeyMaker(),
            secrets: QuitRouteWriter(),
            state: QuitRouteState(),
            tailscale: TailscaleClient(transport: QuitRouteTransport())
        )
    }

    private static let quitRouteBody = SetupBody(
        epoch: securityEpoch,
        tags: ["tag:tailkeeper"],
        tailnetID: quitRouteTailnetID
    )

    @MainActor
    private func waitUntilWindow(_ controller: ReviewWindowController) async throws -> NSWindow {
        for _ in 0..<100 {
            if let window = controller.window { return window }
            await Task.yield()
        }
        XCTFail("the review window never appeared")
        throw XCTSkip("the review window never appeared")
    }

    /// The approve route (final re-check G, item 3): installing it makes the
    /// router the delegate, the routed close answers deny through the popup's
    /// normal close path, and the termination itself comes back cancelled.
    /// The route is driven by calling applicationShouldTerminate directly —
    /// never NSApp.terminate, which in a terminate-now regression would end
    /// the test process mid-bundle with a green run.
    @MainActor
    func testTheApproveQuitRouteClosesThePopupAndCancelsTheTermination() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousDelegate = app.delegate
        defer { app.delegate = previousDelegate }

        let controller = ReviewWindowController(activator: QuitRouteActivator())
        let router = TerminationRouter()
        ApproveQuitRoute.install(router: router, reviewer: controller)

        let answered = XCTestExpectation(description: "the popup answered the routed close")
        let answers = QuitRouteAnswers()
        let review = Task {
            let answer = await controller.review(quitRouteSheet())
            await answers.put(answer)
            answered.fulfill()
        }
        let window = try await waitUntilWindow(controller)
        XCTAssertTrue(window.isVisible, "the popup was not up when the Quit route ran")

        XCTAssertEqual(
            router.applicationShouldTerminate(app), .terminateCancel,
            "the approve Quit route did not cancel the termination"
        )
        let result = await XCTWaiter().fulfillment(of: [answered], timeout: 10)
        XCTAssertEqual(result, .completed, "the routed close never reached the popup within ten seconds")
        let observed = await answers.take()
        let answer = try XCTUnwrap(observed, "the routed close produced no answer")
        XCTAssertEqual(answer, .deny, "the approve Quit route did not answer deny through the popup's close")
        _ = await review.value
        XCTAssertFalse(window.isVisible, "the routed close left the popup on screen")
    }

    /// The setup route (final re-check G, item 3): WindowSetupRunner built
    /// with a termination router installs the route for its window's model,
    /// the routed close cancels the runner's wait with the cancelled refusal,
    /// and the termination itself comes back cancelled.
    @MainActor
    func testWindowSetupRunnerInstallsAQuitRouteThatCancelsTheRun() async throws {
        try Self.requireWindowSession()
        let recorder = QuitRouteRecorder()
        let runner = WindowSetupRunner(session: Self.quitRouteSession(), termination: recorder)

        let answered = XCTestExpectation(description: "the setup run answered the routed close")
        let refusals = QuitRouteRefusals()
        let run = Task {
            do {
                _ = try await runner.run(body: Self.quitRouteBody)
                await refusals.put(nil)
            } catch {
                await refusals.put(error as? SetupRefusal)
            }
            answered.fulfill()
        }

        for _ in 0..<100 where recorder.installedRoutes == 0 {
            await Task.yield()
        }
        XCTAssertEqual(recorder.installedRoutes, 1, "the setup runner did not install its Quit route")

        XCTAssertEqual(
            recorder.applicationShouldTerminate(NSApplication.shared), .terminateCancel,
            "the setup Quit route did not cancel the termination"
        )
        let result = await XCTWaiter().fulfillment(of: [answered], timeout: 10)
        XCTAssertEqual(result, .completed, "the routed close never reached the setup run within ten seconds")
        let observed = await refusals.take().flatMap { $0 }
        let refusal = try XCTUnwrap(observed, "the routed close produced no refusal")
        XCTAssertEqual(refusal, .cancelled, "the routed close did not cancel the owned run")
        _ = await run.value
    }

    /// Agy review I-3: ⌘Q before the popup opens marks the reviewer pre-closed,
    /// so review answers .deny at once without showing a window.
    @MainActor
    func testApproveQuitBeforePopupDeniesWithoutShowingWindow() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousDelegate = app.delegate
        defer { app.delegate = previousDelegate }

        let controller = ReviewWindowController(activator: QuitRouteActivator())
        let router = TerminationRouter()
        ApproveQuitRoute.install(router: router, reviewer: controller)

        XCTAssertEqual(
            router.applicationShouldTerminate(app), .terminateCancel,
            "the approve Quit route did not cancel the termination before the popup"
        )

        let answered = XCTestExpectation(description: "pre-closed reviewer answered immediately")
        let answers = QuitRouteAnswers()
        let review = Task {
            let answer = await controller.review(quitRouteSheet())
            await answers.put(answer)
            answered.fulfill()
        }
        let result = await XCTWaiter().fulfillment(of: [answered], timeout: 10)
        XCTAssertEqual(result, .completed, "pre-closed reviewer did not answer within ten seconds")
        let observed = await answers.take()
        XCTAssertEqual(observed, .deny, "⌘Q before the popup did not answer deny")
        XCTAssertNil(controller.window, "⌘Q before the popup still created a window")
        _ = await review.value
    }

    /// Agy review I-3: ⌘Q after Approve while the system sheet is up cancels
    /// the approval session task and returns unrecorded notRun.
    @MainActor
    func testApproveQuitDuringSystemSheetCancelsSessionAndReturnsNotRun() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousDelegate = app.delegate
        defer { app.delegate = previousDelegate }

        let scheduler = QuitRouteImmediateScheduler()
        let controller = ReviewWindowController(scheduler: scheduler, activator: QuitRouteActivator())
        let inner = SheetSuspendingRunner(reviewer: controller)
        let router = TerminationRouter()
        let wrapped = ApproveQuitRoute.install(router: router, reviewer: controller, wrapping: inner)

        let finished = XCTestExpectation(description: "the approve session ended on Quit during the sheet")
        let run = Task {
            let result = await wrapped.run(
                sealed: [],
                explainerModelled: true,
                minAssurance: .session,
                peerEpoch: securityEpoch
            )
            finished.fulfill()
            return result
        }

        let window = try await waitUntilWindow(controller)
        controller.windowDidBecomeKey(Notification(name: NSWindow.didBecomeKeyNotification, object: window))
        scheduler.fireAll()
        let approveButton = try XCTUnwrap(controller.approveButton)
        approveButton.performClick(nil)

        let sheetDeadline = Date().addingTimeInterval(2)
        while !(await inner.hasEnteredSheet()), Date() < sheetDeadline {
            try? await Task.sleep(nanoseconds: 5_000_000)
        }
        let entered = await inner.hasEnteredSheet()
        XCTAssertTrue(entered, "the runner never reached the system sheet")

        XCTAssertEqual(
            router.applicationShouldTerminate(app), .terminateCancel,
            "the approve Quit route did not cancel the termination during the sheet"
        )
        let waitResult = await XCTWaiter().fulfillment(of: [finished], timeout: 10)
        XCTAssertEqual(waitResult, .completed, "⌘Q during the sheet did not end the session within ten seconds")
        let approvalResult = await run.value
        if case .notRun = approvalResult.outcome {
        } else {
            XCTFail("⌘Q during the sheet did not return notRun")
        }
        let invalidated = await inner.contextInvalidated
        XCTAssertTrue(invalidated, "⌘Q during the sheet did not cancel the session task")
    }

    /// Agy review I-3: the acceptance popup probe installs the same router and
    /// route, so ⌘Q while the popup is up answers .deny (printing popup: denied).
    @MainActor
    func testAcceptancePopupRouteSeamDeniesOnQuit() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousDelegate = app.delegate
        defer { app.delegate = previousDelegate }

        let controller = ReviewWindowController(activator: QuitRouteActivator())
        let answered = XCTestExpectation(description: "the acceptance popup probe answered Quit")
        let answers = QuitRouteAnswers()
        let probe = Task {
            let answer = await ApproveQuitRoute.runPopup(reviewer: controller, sheet: quitRouteSheet())
            await answers.put(answer)
            answered.fulfill()
        }

        _ = try await waitUntilWindow(controller)
        let router = try XCTUnwrap(app.delegate as? TerminationRouter, "the popup probe did not install a TerminationRouter")
        XCTAssertEqual(
            router.applicationShouldTerminate(app), .terminateCancel,
            "the popup probe Quit route did not cancel the termination"
        )
        let result = await XCTWaiter().fulfillment(of: [answered], timeout: 10)
        XCTAssertEqual(result, .completed, "the popup probe never answered Quit within ten seconds")
        let observed = await answers.take()
        XCTAssertEqual(observed, .deny, "the popup probe did not answer deny on ⌘Q")
        _ = await probe.value
    }

    @MainActor
    func testWindowSetupRunnerQuitRouteBeginsClosingSynchronously() async throws {
        try Self.requireWindowSession()
        let recorder = QuitRouteRecorder()
        let runner = WindowSetupRunner(session: Self.quitRouteSession(), termination: recorder)
        let runDone = XCTestExpectation(description: "setup runner completed after Quit route")
        let run = Task {
            _ = try? await runner.run(body: Self.quitRouteBody)
            runDone.fulfill()
        }
        let deadline = Date().addingTimeInterval(5)
        while runner.controller == nil || recorder.installedRoutes == 0, Date() < deadline {
            await Task.yield()
        }
        let controller = try XCTUnwrap(runner.controller)
        controller.model.clientID = "k1234567890abcdef"
        controller.model.secret = "not-a-real-client-secret"

        XCTAssertEqual(recorder.applicationShouldTerminate(NSApplication.shared), .terminateCancel)
        XCTAssertEqual(controller.model.clientID, "", "Quit route did not clear clientID synchronously")
        XCTAssertEqual(controller.model.secret, "", "Quit route did not clear secret synchronously")

        let finishDeadline = Date().addingTimeInterval(5)
        while !controller.model.finished, Date() < finishDeadline {
            await Task.yield()
        }
        XCTAssertTrue(controller.model.finished, "Quit route did not finish within 5 s")
        let result = await XCTWaiter().fulfillment(of: [runDone], timeout: 10)
        XCTAssertEqual(result, .completed, "setup runner hung after Quit route")
        guard result == .completed else { return }
        _ = await run.value
    }
}
