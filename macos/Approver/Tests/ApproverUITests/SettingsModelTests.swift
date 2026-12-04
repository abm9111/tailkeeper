// The settings window's model (ruling B8). Every change goes through the
// SettingsSession and the model re-reads the state after each change; the
// password-as-presence opt-in shows its warning before the session is called.
// The order the session acted in is recorded by the fake session's parts (the
// owner, the state store and the injected confirm hook), never by the model
// (review 2, fix round): the model carries no event log of its own.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

/// What the fake session's parts did, in order. The trail is written under a
/// lock because the confirm hook is a synchronous @MainActor call the model
/// makes in the middle of an async run.
private final class SettingsTrail: @unchecked Sendable {
    private let lock = NSLock()
    private var lines: [String] = []
    private var ownerReasons: [String] = []
    private var removeCalls = 0
    private var savedStates: [HelperState] = []

    func note(_ line: String) {
        lock.withLock {
            lines.append(line)
        }
    }

    func ownerAsked(_ reason: String) {
        lock.withLock {
            ownerReasons.append(reason)
            lines.append("owner")
        }
    }

    func removerCalled() {
        lock.withLock {
            removeCalls += 1
        }
    }

    func saved(_ state: HelperState) {
        lock.withLock {
            savedStates.append(state)
            lines.append("save")
        }
    }

    func trail() -> [String] {
        lock.withLock {
            lines
        }
    }

    func reasons() -> [String] {
        lock.withLock {
            ownerReasons
        }
    }

    func removes() -> Int {
        lock.withLock {
            removeCalls
        }
    }

    func lastSaved() -> HelperState? {
        lock.withLock {
            savedStates.last
        }
    }
}

private struct SettingsTrailOwner: OwnerAuthenticator {
    let trail: SettingsTrail
    var shouldRefuse = false

    func authenticateOwner(reason: String) async throws {
        if shouldRefuse {
            throw SettingsAuthRefusal.refused
        }
        trail.ownerAsked(reason)
    }
}

/// A refusal of its own: the owner fake must fail without touching the trail,
/// because a refused authentication never records an owner event.
private enum SettingsAuthRefusal: Error {
    case refused
}

private actor SettingsTrailState: StateStore {
    let trail: SettingsTrail
    private var stored: HelperState

    init(trail: SettingsTrail, state: HelperState) {
        self.trail = trail
        stored = state
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        trail.saved(state)
        stored = state
    }
}

private struct SettingsTrailRemover: Remover {
    let trail: SettingsTrail

    func removeAll() async throws {
        trail.removerCalled()
    }
}

@MainActor
private final class SettingsConfirmBox: Sendable {
    private let lock = NSLock()
    private var answer: Bool
    private let trail: SettingsTrail

    init(answer: Bool, trail: SettingsTrail) {
        self.answer = answer
        self.trail = trail
    }

    func setAnswer(_ value: Bool) {
        lock.withLock {
            answer = value
        }
    }

    func confirm(_ warning: String) -> Bool {
        trail.note("confirm")
        return lock.withLock {
            answer
        }
    }
}

@MainActor
private func makeSettingsFixture(
    trail: SettingsTrail,
    state: HelperState,
    confirm: SettingsConfirmBox,
    ownerRefuses: Bool = false,
    touchIDUsable: Bool = true
) -> SettingsModel {
    let session = SettingsSession(
        owner: SettingsTrailOwner(trail: trail, shouldRefuse: ownerRefuses),
        state: SettingsTrailState(trail: trail, state: state),
        remover: SettingsTrailRemover(trail: trail)
    )
    return SettingsModel(
        session: session,
        probeTouchID: { touchIDUsable },
        confirm: { warning in confirm.confirm(warning) }
    )
}

final class SettingsModelTests: XCTestCase {
    func testEveryErrorHasAMessage() {
        var seen: Set<String> = []
        for error in SettingsMessage.allErrors {
            let text = SettingsMessage.text(for: error)
            XCTAssertFalse(text.isEmpty, "\(error) has an empty message")
            seen.insert(text)
        }
        XCTAssertEqual(seen.count, SettingsMessage.allErrors.count, "two settings errors share one message")
    }

    /// The warning is shown before the session is called, never after. The
    /// order is recorded by the fake session's parts, not by the model (the
    /// model's own event log was removed in the fix round).
    @MainActor
    func testOptInWarningComesBeforeTheOwnerIsAsked() async {
        let trail = SettingsTrail()
        let confirm = SettingsConfirmBox(answer: true, trail: trail)
        let model = makeSettingsFixture(trail: trail, state: HelperState(), confirm: confirm)

        await model.setPasswordAsPresence(true)

        XCTAssertEqual(
            trail.trail(),
            ["confirm", "owner", "save"],
            "the warning is shown before the owner is asked, and the session saves only after"
        )
        XCTAssertEqual(trail.reasons(), [Settings.enablePasswordAsPresenceReason])
        XCTAssertEqual(model.message, Settings.passwordAsPresenceWarning, "the R3 threat line stays visible")
        XCTAssertEqual(model.passwordAsPresence, true, "the model re-read the state after the change")
    }

    @MainActor
    func testDeclinedOptInWarningStoresNothing() async {
        let trail = SettingsTrail()
        let confirm = SettingsConfirmBox(answer: false, trail: trail)
        let model = makeSettingsFixture(trail: trail, state: HelperState(), confirm: confirm)

        await model.setPasswordAsPresence(true)

        XCTAssertEqual(
            trail.trail(),
            ["confirm"],
            "a declined warning never reaches the session"
        )
        XCTAssertEqual(model.passwordAsPresence, false, "declining leaves the opt-in off")
    }

    /// Review 1, M-5: a Remove that did not finish is not reported as
    /// "nothing was changed"; the window says to run Remove again.
    func testRemoveIncompleteTextSaysToRunItAgain() {
        XCTAssertEqual(
            SettingsMessage.text(for: .removeIncomplete),
            "Remove did not finish. Run it again."
        )
    }

    /// The Remove alert names what is kept and what is reset before the
    /// session is called (review 1, M-5 text; ruling B8).
    @MainActor
    func testRemoveAlertNamesWhatIsKeptAndWhatIsReset() {
        XCTAssertTrue(
            SettingsModel.removeAlert.contains("kill switch"),
            "the alert says the kill switch is kept"
        )
        XCTAssertTrue(
            SettingsModel.removeAlert.contains("ledger"),
            "the alert says the approval ledger is kept"
        )
        XCTAssertTrue(
            SettingsModel.removeAlert.contains("reset"),
            "the alert says the opt-in is reset"
        )
    }

    // Round 7: the three options, their labels and the floor each stores.
    func testFloorChoicesCarryTheirLabelsAndFloors() {
        XCTAssertEqual(
            FloorChoice.allCases.map(\.label),
            ["None (default)", "Escalation and irreversible", "Every change"]
        )
        XCTAssertEqual(FloorChoice.allCases.map(\.floor), [nil, .escalation, .reversible])
        for choice in FloorChoice.allCases {
            XCTAssertEqual(FloorChoice(floor: choice.floor), choice, "\(choice.label) does not map back")
        }
        XCTAssertNil(
            FloorChoice(floor: .irreversible),
            "a stored floor the window does not offer must not show as another one"
        )
    }

    @MainActor
    func testPickingAFloorAsksTheOwnerThenStoresIt() async {
        for choice in FloorChoice.allCases {
            let trail = SettingsTrail()
            let confirm = SettingsConfirmBox(answer: true, trail: trail)
            let model = makeSettingsFixture(trail: trail, state: HelperState(), confirm: confirm)

            await model.setTierFloor(choice)

            XCTAssertEqual(trail.trail(), ["owner", "save"], "\(choice.label): the owner is asked, then one save")
            XCTAssertEqual(trail.reasons(), [Settings.tierFloorReason(for: choice.floor)])
            XCTAssertEqual(trail.lastSaved()?.tierFloor, choice.floor, "\(choice.label) stored the wrong floor")
            XCTAssertEqual(model.tierFloor, choice.floor, "the model re-read the state after the change")
            XCTAssertEqual(model.floorChoice, choice)
            XCTAssertEqual(model.message, SettingsModel.floorMessage(choice))
        }
    }

    @MainActor
    func testRefusedFloorChangeStoresNothingAndKeepsTheFloor() async {
        let trail = SettingsTrail()
        let confirm = SettingsConfirmBox(answer: true, trail: trail)
        var state = HelperState()
        state.tierFloor = .escalation
        let model = makeSettingsFixture(trail: trail, state: state, confirm: confirm, ownerRefuses: true)
        await model.refresh()

        await model.setTierFloor(.noFloor)

        XCTAssertEqual(trail.trail(), [], "a refused sheet saved something")
        XCTAssertEqual(model.tierFloor, .escalation, "the model shows a floor the state does not hold")
        XCTAssertEqual(model.floorChoice, .escalationAndIrreversible)
        XCTAssertEqual(model.message, SettingsMessage.text(for: .notAuthenticated))
    }

    // Round 7: the warning shows only when all three hold: a floor that
    // requires presence for at least one tier, no usable Touch ID on this Mac,
    // and the password opt-in off. Every other combination shows nothing.
    @MainActor
    func testFloorWarningShowsOnlyWhenAllThreeConditionsHold() async {
        let floors: [TierFloor?] = [nil, .reversible, .escalation, .irreversible]
        for floor in floors {
            for touchID in [false, true] {
                for optIn in [false, true] {
                    let trail = SettingsTrail()
                    var state = HelperState()
                    state.tierFloor = floor
                    state.passwordAsPresence = optIn
                    let model = makeSettingsFixture(
                        trail: trail,
                        state: state,
                        confirm: SettingsConfirmBox(answer: true, trail: trail),
                        touchIDUsable: touchID
                    )
                    await model.refresh()

                    let expected = floor != nil && !touchID && !optIn
                        ? "Approvals will be refused until Touch ID is usable or the Mac password opt-in is on."
                        : nil
                    XCTAssertEqual(
                        model.floorWarning,
                        expected,
                        "floor \(String(describing: floor)), Touch ID usable \(touchID), opt-in \(optIn)"
                    )
                }
            }
        }
    }

    // The warning follows the state the model re-reads: turning the opt-in on
    // clears it without a window reopening.
    @MainActor
    func testFloorWarningClearsWhenTheOptInTurnsOn() async {
        let trail = SettingsTrail()
        var state = HelperState()
        state.tierFloor = .reversible
        let model = makeSettingsFixture(
            trail: trail,
            state: state,
            confirm: SettingsConfirmBox(answer: true, trail: trail),
            touchIDUsable: false
        )
        await model.refresh()
        XCTAssertEqual(model.floorWarning, SettingsModel.floorWarning)

        await model.setPasswordAsPresence(true)

        XCTAssertNil(model.floorWarning)
    }
}
