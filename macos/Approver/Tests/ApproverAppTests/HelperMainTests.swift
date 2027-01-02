// The launch composition (review 5, Check 1): one synchronous, tested
// function in ApproverApp does everything main.swift used to do — the
// activation policy, the minimal menu, AppLoop.start with the launch order,
// and then the application's run(). The tests drive it through a fake
// application whose run() spins the main run loop until the body finishes,
// so a body that suspends the way the epoch move does still runs, and a
// composition that drops or defers the run goes red instead of hanging.

import AppKit
import ApproverApp
import ApproverCore
import ApproverHost
import XCTest

@testable import ApproverApp

/// The Team ID a test launch reads: never a real signature.
private struct FixedEntitlements: EntitlementReading {
    let teamID: String?

    func value(forEntitlement name: String) -> String? {
        teamID
    }
}

/// Records the launch steps in the order they happen: "run" when the
/// application's run is entered, "order" when the launch order starts,
/// "session" when the mode's session runs, and the code the launch ends with.
@MainActor
private final class StepLog {
    var steps: [String] = []
    var code: Int32 = -1
    var done = false
}

/// The fake application (review 5, Check 1): run() records its entry — and
/// what the composition had already done by then — then spins the main run
/// loop until the body's finish marks the launch done, or the watchdog
/// deadline passes, so a body that never starts fails the test instead of
/// hanging the suite.
@MainActor
private final class FakeApplication: ApplicationRunning {
    private let log: StepLog
    private let deadline: Date
    private(set) var runEntries = 0
    private(set) var mainMenuItemsAtEntry: Int?
    private(set) var policyAtEntry: NSApplication.ActivationPolicy?

    init(log: StepLog, watchdog: TimeInterval) {
        self.log = log
        self.deadline = Date().addingTimeInterval(watchdog)
    }

    func run() {
        runEntries += 1
        log.steps.append("run")
        let app = NSApplication.shared
        mainMenuItemsAtEntry = app.mainMenu?.numberOfItems
        policyAtEntry = app.activationPolicy()
        while !log.done && Date() < deadline {
            RunLoop.main.run(mode: .default, before: Date(timeIntervalSinceNow: 0.05))
        }
    }
}

@MainActor
private func simpleWiring(log: StepLog) -> HelperMain.Wiring {
    HelperMain.Wiring(
        body: { _ in
            {
                log.steps.append("order")
                return 7
            }
        },
        accessory: { _ in false },
        finish: { code in
            log.code = code
            log.done = true
        }
    )
}

/// The launch the way the live wiring builds it: the launch order with an
/// epoch move that hops to the global executor and back (review 4, D-C1),
/// the way the real move suspends.
@MainActor
private func suspendingWiring(log: StepLog) -> HelperMain.Wiring {
    HelperMain.Wiring(
        body: { argv in
            {
                log.steps.append("order")
                return await LaunchOrder.run(
                    argv: argv,
                    entitlements: FixedEntitlements(teamID: "ABCDE12345"),
                    prepare: { _ in nil },
                    epochMove: { _ in
                        await withCheckedContinuation { continuation in
                            DispatchQueue.global().async { continuation.resume(returning: ()) }
                        }
                    },
                    session: { _, _, _ in
                        log.steps.append("session")
                        return 42
                    },
                    note: { _ in }
                )
            }
        },
        accessory: { _ in false },
        finish: { code in
            log.code = code
            log.done = true
        }
    )
}

@MainActor
final class HelperMainTests: XCTestCase {
    /// The composition starts the body even when the epoch move suspends on
    /// the global executor, and ends the launch with the body's code (review
    /// 4, D-C1; review 5, Check 1). The watchdog is the fake's own 5 s
    /// deadline: a body that never starts fails instead of hanging.
    func testCompositionStartsBodyAfterSuspendingEpochMove() {
        let log = StepLog()
        let fake = FakeApplication(log: log, watchdog: 5)
        HelperMain.run(arguments: ["approve"], wiring: suspendingWiring(log: log), application: fake)
        XCTAssertEqual(log.code, 42, "the launch did not end with the session's code")
        XCTAssertEqual(
            log.steps, ["run", "order", "session"],
            "the launch order began before the application ran, or a step was lost after the suspension"
        )
        XCTAssertEqual(fake.runEntries, 1, "the composition did not run the application exactly once")
    }

    /// The minimal menu is installed and approve runs accessory before the
    /// application's run is entered (review 3, I4; review 4, D-I5); settings
    /// uses regular so it activates cleanly and stays Cmd-Tab reachable.
    func testCompositionInstallsMenuAndPolicyBeforeRun() {
        let app = NSApplication.shared
        let before = app.activationPolicy()
        defer { app.setActivationPolicy(before) }

        let log = StepLog()
        let approve = FakeApplication(log: log, watchdog: 5)
        HelperMain.run(arguments: ["approve"], wiring: simpleWiring(log: log), application: approve)
        XCTAssertEqual(
            approve.mainMenuItemsAtEntry, 2,
            "the minimal menu was not installed before the application's run"
        )
        XCTAssertEqual(
            approve.policyAtEntry, .accessory,
            "approve did not already run accessory when the application's run was entered"
        )

        let settingsLog = StepLog()
        let settings = FakeApplication(log: settingsLog, watchdog: 5)
        HelperMain.run(arguments: ["settings"], wiring: simpleWiring(log: settingsLog), application: settings)
        XCTAssertEqual(settings.policyAtEntry, .regular, "settings did not use the regular activation policy")
        XCTAssertEqual(
            settings.mainMenuItemsAtEntry, 2,
            "the minimal menu was not installed before the application's run"
        )
    }

    /// The composition runs the application exactly once, and before the
    /// launch order begins: a body that starts first is the review 4, D-C1
    /// shape, which in the real process hangs or dies before any window.
    func testCompositionCallsRunExactlyOnce() {
        let app = NSApplication.shared
        let before = app.activationPolicy()
        defer { app.setActivationPolicy(before) }

        let log = StepLog()
        let fake = FakeApplication(log: log, watchdog: 5)
        HelperMain.run(arguments: ["settings"], wiring: simpleWiring(log: log), application: fake)
        XCTAssertEqual(fake.runEntries, 1, "the composition called the application's run \(fake.runEntries) times")
        XCTAssertEqual(
            log.steps.first, "run",
            "the launch order began before the application ran (the review 4, D-C1 shape)"
        )
    }

    /// Final F2, M-4 survivor A4: a launch that cannot start at all — no
    /// Application Support folder — ends with 1 through the same finish the
    /// body's code takes, never 0, and never runs the application.
    @MainActor
    func testALaunchWithoutApplicationSupportEndsWithOne() {
        let log = StepLog()
        let wiring = HelperMain.Wiring(
            body: { _ -> (@MainActor () async -> Int32)? in nil },
            accessory: { _ in false },
            finish: { code in
                log.code = code
                log.done = true
            }
        )
        let fake = FakeApplication(log: log, watchdog: 5)
        HelperMain.run(arguments: ["approve"], wiring: wiring, application: fake)
        XCTAssertEqual(log.code, 1, "a launch that cannot start did not end with 1")
        XCTAssertEqual(fake.runEntries, 0, "the application ran for a launch that cannot start")
        XCTAssertFalse(log.steps.contains("order"), "the launch order began without Application Support")
    }
}
