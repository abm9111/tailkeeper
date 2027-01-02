// The settings window through its real controller (review 2, C2 and the fix
// round): the "Turn off changes" box is ticked exactly when the kill switch
// is on, ticking turns the changes off without a prompt, unticking asks the
// owner through the session, a declined opt-in warning leaves the box off,
// and Remove shows its alert first and a cancel changes nothing. Each test
// skips with a reason when no window server session is available.

import AppKit
import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

private final class SettingsWindowTrail: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    private var ownerReasons: [String] = []
    private var removeCalls = 0
    private var savedStates: [HelperState] = []

    func note(_ line: String) {
        lock.withLock { lines.append(line) }
    }

    func ownerAsked(_ reason: String) {
        lock.withLock {
            ownerReasons.append(reason)
            lines.append("owner")
        }
    }

    func removerCalled() {
        lock.withLock { removeCalls += 1 }
    }

    func saved(_ state: HelperState) {
        lock.withLock {
            savedStates.append(state)
            lines.append("save")
        }
    }

    func trail() -> [String] { lock.withLock { lines } }
    func reasons() -> [String] { lock.withLock { ownerReasons } }
    func removes() -> Int { lock.withLock { removeCalls } }
    func lastSaved() -> HelperState? { lock.withLock { savedStates.last } }
}

private enum SettingsWindowRefusal: Error {
    case refused
}

private struct SettingsWindowOwner: OwnerAuthenticator {
    let trail: SettingsWindowTrail
    var shouldRefuse = false

    func authenticateOwner(reason: String) async throws {
        if shouldRefuse {
            throw SettingsWindowRefusal.refused
        }
        trail.ownerAsked(reason)
    }
}

private enum SettingsWindowLoadFailure: Error {
    case unreadable
}

/// The fake state store. loadsFail makes every read fail from the start;
/// loadsFailAfterSave lets the first write land and fails every read after it:
/// a change that was stored and a refresh that then cannot read.
private actor SettingsWindowState: StateStore {
    let trail: SettingsWindowTrail
    private var stored: HelperState
    private var loadsFail: Bool
    private let loadsFailAfterSave: Bool

    init(trail: SettingsWindowTrail, state: HelperState, loadsFail: Bool = false, loadsFailAfterSave: Bool = false) {
        self.trail = trail
        stored = state
        self.loadsFail = loadsFail
        self.loadsFailAfterSave = loadsFailAfterSave
    }

    func load() async throws -> HelperState {
        if loadsFail {
            throw SettingsWindowLoadFailure.unreadable
        }
        return stored
    }

    func save(_ state: HelperState) async throws {
        trail.saved(state)
        stored = state
        if loadsFailAfterSave {
            loadsFail = true
        }
    }
}

private struct SettingsWindowRemover: Remover {
    let trail: SettingsWindowTrail

    func removeAll() async throws {
        trail.removerCalled()
    }
}

/// The confirm hook the model calls before the opt-in turns on: the test
/// decides the answer and the trail records that the warning was asked.
@MainActor
private final class SettingsWindowConfirm: @unchecked Sendable {
    private let lock = NSLock()
    private var answer: Bool
    private let trail: SettingsWindowTrail

    init(answer: Bool, trail: SettingsWindowTrail) {
        self.answer = answer
        self.trail = trail
    }

    func confirm(_ warning: String) -> Bool {
        trail.note("confirm")
        return lock.withLock { answer }
    }
}

/// The Remove alert fake: it records that the alert was asked and answers.
@MainActor
private final class SettingsWindowRemoveAlert: RemoveConfirming {
    private let answer: Bool
    private let trail: SettingsWindowTrail

    init(answer: Bool, trail: SettingsWindowTrail) {
        self.answer = answer
        self.trail = trail
    }

    func confirmRemove() -> Bool {
        trail.note("remove-alert")
        return answer
    }
}

@MainActor
private final class SettingsWindowRecordingActivator: AppActivating {
    private(set) var activateCount = 0

    func activate() {
        activateCount += 1
    }
}

@MainActor
private func makeSettingsController(
    trail: SettingsWindowTrail,
    state: HelperState,
    confirm: SettingsWindowConfirm,
    removeAlert: SettingsWindowRemoveAlert,
    ownerRefuses: Bool = false,
    touchIDUsable: Bool = true,
    loadsFail: Bool = false,
    loadsFailAfterSave: Bool = false,
    activator: any AppActivating = SettingsWindowRecordingActivator()
) -> SettingsWindowController {
    let session = SettingsSession(
        owner: SettingsWindowOwner(trail: trail, shouldRefuse: ownerRefuses),
        state: SettingsWindowState(
            trail: trail,
            state: state,
            loadsFail: loadsFail,
            loadsFailAfterSave: loadsFailAfterSave
        ),
        remover: SettingsWindowRemover(trail: trail)
    )
    let model = SettingsModel(
        session: session,
        probeTouchID: { touchIDUsable },
        confirm: { warning in confirm.confirm(warning) }
    )
    return SettingsWindowController(model: model, removeConfirm: removeAlert, activator: activator)
}

@MainActor
private func settle(_ condition: () async -> Bool) async {
    for _ in 0..<2_000 {
        if await condition() {
            return
        }
        await Task.yield()
    }
    XCTFail("the click never settled")
}

final class SettingsWindowTests: XCTestCase {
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

    /// Review 2, C2: a fresh helper with changes on shows the box unticked,
    /// and ticking it turns the changes off with no owner prompt.
    @MainActor
    func testTickingChangesBoxTurnsChangesOffWithoutAskingTheOwner() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        let controller = makeSettingsController(
            trail: trail,
            state: HelperState(),
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail)
        )
        await controller.show()

        XCTAssertEqual(controller.changesCheckbox.state, .off, "changes on means the box is unticked")

        controller.changesCheckbox.performClick(nil)
        // The click alone flips the box; settling waits for the whole round
        // trip through the session and the refresh back into the box.
        await settle { trail.lastSaved()?.killSwitch == true && controller.changesCheckbox.state == .on }

        XCTAssertTrue(trail.lastSaved()?.killSwitch == true, "the kill switch was stored")
        XCTAssertEqual(
            controller.changesCheckbox.state,
            .on,
            "after the kill switch the box is ticked, matching the state it shows"
        )
        XCTAssertEqual(trail.removes(), 0)
        XCTAssertTrue(trail.reasons().isEmpty, "turning the changes off never asks the owner")
    }

    /// Review 2, C2: unticking the box turns the changes back on, which is
    /// the weakening change, so the session asks the owner first.
    @MainActor
    func testUntickingChangesBoxAsksTheOwnerAndTurnsChangesOn() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        var state = HelperState()
        state.killSwitch = true
        let controller = makeSettingsController(
            trail: trail,
            state: state,
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail)
        )
        await controller.show()

        XCTAssertEqual(controller.changesCheckbox.state, .on, "the kill switch on means the box is ticked")

        controller.changesCheckbox.performClick(nil)
        await settle { trail.lastSaved()?.killSwitch == false && controller.changesCheckbox.state == .off }

        XCTAssertEqual(trail.reasons(), [Settings.enableChangesReason], "unticking asks the owner")
        XCTAssertTrue(trail.lastSaved()?.killSwitch == false, "the changes are back on")
        XCTAssertEqual(controller.changesCheckbox.state, .off, "the box shows the changes-on state unticked")
    }

    /// Declining the opt-in warning leaves the box off and never reaches the
    /// session.
    @MainActor
    func testDeclinedOptInWarningLeavesOptInOff() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        let controller = makeSettingsController(
            trail: trail,
            state: HelperState(),
            confirm: SettingsWindowConfirm(answer: false, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail)
        )
        await controller.show()

        XCTAssertEqual(controller.optInCheckbox.state, .off)

        controller.optInCheckbox.performClick(nil)
        await settle { trail.trail() == ["confirm"] && controller.optInCheckbox.state == .off }

        XCTAssertEqual(trail.trail(), ["confirm"], "a declined warning never reaches the session")
        XCTAssertEqual(controller.optInCheckbox.state, .off, "declining leaves the opt-in box off")
        XCTAssertTrue(trail.reasons().isEmpty)
    }

    /// Remove shows its alert before the session runs, and a cancel changes
    /// nothing.
    @MainActor
    func testRemoveCancelShowsTheAlertAndChangesNothing() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        var state = HelperState()
        state.passwordAsPresence = true
        let controller = makeSettingsController(
            trail: trail,
            state: state,
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: false, trail: trail)
        )
        await controller.show()

        controller.removeButton.performClick(nil)
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertTrue(trail.trail().contains("remove-alert"), "the alert is shown first")
        XCTAssertEqual(trail.removes(), 0, "a cancelled alert removes nothing")
        XCTAssertEqual(trail.reasons(), [], "a cancelled alert never asks the owner")
        XCTAssertEqual(controller.model.message, "", "a cancelled alert leaves no failure message")
    }

    /// Round 7: the popup lists the model's three labels in order, shows the
    /// stored floor, and picking another asks the owner through the session
    /// before the floor is stored.
    @MainActor
    func testPickingAFloorAsksTheOwnerAndStoresIt() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        var state = HelperState()
        state.tierFloor = .escalation
        let controller = makeSettingsController(
            trail: trail,
            state: state,
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail)
        )
        await controller.show()

        XCTAssertEqual(
            controller.floorPopUp.itemTitles,
            ["None (default)", "Escalation and irreversible", "Every change"]
        )
        XCTAssertEqual(controller.floorPopUp.titleOfSelectedItem, "Escalation and irreversible")

        controller.floorPopUp.selectItem(withTitle: "Every change")
        controller.floorPopUp.sendAction(controller.floorPopUp.action, to: controller.floorPopUp.target)
        await settle { trail.lastSaved()?.tierFloor == .reversible }

        XCTAssertEqual(
            trail.reasons(),
            [Settings.tierFloorReason(for: .reversible)],
            "a floor change always asks the owner, naming the target"
        )
        XCTAssertEqual(trail.lastSaved()?.tierFloor, .reversible)
        XCTAssertEqual(controller.floorPopUp.titleOfSelectedItem, "Every change")
    }

    /// A floor change the owner declines leaves the stored floor, and the
    /// popup goes back to showing it.
    @MainActor
    func testDeclinedFloorChangePutsThePopupBack() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        let controller = makeSettingsController(
            trail: trail,
            state: HelperState(),
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail),
            ownerRefuses: true
        )
        await controller.show()
        XCTAssertEqual(controller.floorPopUp.titleOfSelectedItem, "None (default)")

        controller.floorPopUp.selectItem(withTitle: "Every change")
        controller.floorPopUp.sendAction(controller.floorPopUp.action, to: controller.floorPopUp.target)
        await settle { controller.model.message == SettingsMessage.text(for: .notAuthenticated) }
        await settle { controller.floorPopUp.titleOfSelectedItem == "None (default)" }

        XCTAssertNil(trail.lastSaved(), "a declined sheet saved a floor")
        XCTAssertEqual(controller.floorPopUp.titleOfSelectedItem, "None (default)")
    }

    /// The warning line is on screen only when the model says so: a configured
    /// helper, a floor, no usable Touch ID and the opt-in off. The view decides
    /// nothing itself.
    @MainActor
    func testFloorWarningLineShowsOnlyInTheStatedCondition() async throws {
        try Self.requireWindowSession()
        let cases: [(configured: Bool, floor: TierFloor?, optIn: Bool, touchID: Bool, shown: Bool)] = [
            (true, .escalation, false, false, true),
            (true, .reversible, false, false, true),
            (false, .escalation, false, false, false),
            (false, .reversible, false, false, false),
            (true, nil, false, false, false),
            (true, .escalation, true, false, false),
            (true, .escalation, false, true, false),
        ]
        for row in cases {
            let trail = SettingsWindowTrail()
            var state = HelperState()
            state.configured = row.configured
            state.tierFloor = row.floor
            state.passwordAsPresence = row.optIn
            let controller = makeSettingsController(
                trail: trail,
                state: state,
                confirm: SettingsWindowConfirm(answer: true, trail: trail),
                removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail),
                touchIDUsable: row.touchID
            )
            await controller.show()

            let context = "configured \(row.configured), floor \(String(describing: row.floor)), "
                + "opt-in \(row.optIn), Touch ID \(row.touchID)"
            XCTAssertEqual(controller.floorWarningLabel.isHidden, !row.shown, context)
            XCTAssertEqual(
                controller.floorWarningLabel.stringValue,
                row.shown ? SettingsModel.floorWarning : "",
                context
            )
        }
    }

    /// Round 9: a state that cannot be read on the first show is not drawn as
    /// the defaults. The popup selects nothing and is off, the error line is
    /// on screen, no warning shows, and a click that reaches the popup anyway
    /// asks nothing and stores nothing.
    @MainActor
    func testUnreadableStateDisablesTheFloorPopUpAndSelectsNothing() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        var state = HelperState()
        state.tierFloor = .reversible
        let controller = makeSettingsController(
            trail: trail,
            state: state,
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail),
            touchIDUsable: false,
            loadsFail: true
        )

        await controller.show()

        XCTAssertFalse(controller.floorPopUp.isEnabled, "the floor popup is on over an unread state")
        XCTAssertEqual(controller.floorPopUp.indexOfSelectedItem, -1, "the popup shows a floor nothing read")
        XCTAssertNil(controller.floorPopUp.titleOfSelectedItem)
        XCTAssertFalse(controller.stateErrorLabel.isHidden)
        XCTAssertEqual(
            controller.stateErrorLabel.stringValue,
            "The settings could not be read. Close and reopen this window."
        )
        XCTAssertTrue(controller.floorWarningLabel.isHidden, "a warning was drawn from values nothing read")

        controller.floorPopUp.selectItem(withTitle: "None (default)")
        controller.floorPopUp.sendAction(controller.floorPopUp.action, to: controller.floorPopUp.target)
        try await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(trail.trail(), [], "a disabled popup asked the owner or saved a floor")
    }

    /// Round 9: the floor write is stored and the refresh after it cannot
    /// read. The popup must not go back to the old floor as if it were
    /// current: it shows nothing, is off, and the error line is up.
    @MainActor
    func testFloorWriteThenFailedRefreshDoesNotPutTheOldFloorBack() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        var state = HelperState()
        state.tierFloor = .escalation
        let controller = makeSettingsController(
            trail: trail,
            state: state,
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail),
            loadsFailAfterSave: true
        )
        await controller.show()
        XCTAssertEqual(controller.floorPopUp.titleOfSelectedItem, "Escalation and irreversible")
        XCTAssertTrue(controller.floorPopUp.isEnabled)
        XCTAssertTrue(controller.stateErrorLabel.isHidden)

        controller.floorPopUp.selectItem(withTitle: "Every change")
        controller.floorPopUp.sendAction(controller.floorPopUp.action, to: controller.floorPopUp.target)
        await settle { trail.lastSaved()?.tierFloor == .reversible && !controller.floorPopUp.isEnabled }

        XCTAssertEqual(trail.lastSaved()?.tierFloor, .reversible, "the write did not land")
        XCTAssertEqual(controller.floorPopUp.indexOfSelectedItem, -1, "the popup shows a floor nothing read")
        XCTAssertNotEqual(
            controller.floorPopUp.titleOfSelectedItem,
            "Escalation and irreversible",
            "the popup went back to the old floor as if it were current"
        )
        XCTAssertFalse(controller.floorPopUp.isEnabled)
        XCTAssertFalse(controller.stateErrorLabel.isHidden)
        XCTAssertEqual(controller.stateErrorLabel.stringValue, SettingsModel.unreadableLine)
        XCTAssertEqual(controller.model.message, SettingsModel.floorMessage(.everyChange))
    }

    @MainActor
    func testShowActivatesAppAndMovesToActiveSpace() async throws {
        try Self.requireWindowSession()
        let trail = SettingsWindowTrail()
        let activator = SettingsWindowRecordingActivator()
        let controller = makeSettingsController(
            trail: trail,
            state: HelperState(),
            confirm: SettingsWindowConfirm(answer: true, trail: trail),
            removeAlert: SettingsWindowRemoveAlert(answer: true, trail: trail),
            activator: activator
        )

        await controller.show()

        XCTAssertEqual(activator.activateCount, 1, "showing settings must activate the app")
        XCTAssertTrue(
            controller.window?.collectionBehavior.contains(.moveToActiveSpace) == true,
            "the settings window must move to the active Space"
        )
    }
}
