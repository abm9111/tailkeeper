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

/// A read that fails: what the window sees when the Keychain blob cannot be
/// decoded or the item cannot be read.
private enum SettingsTrailLoadFailure: Error {
    case unreadable
}

/// The fake state store. loadsFail makes every read fail from the start;
/// loadsFailAfterSave lets the first write land and fails every read after it,
/// the case of a change that was stored and a refresh that then cannot read.
private actor SettingsTrailState: StateStore {
    let trail: SettingsTrail
    private var stored: HelperState
    private var loadsFail: Bool
    private let loadsFailAfterSave: Bool

    init(trail: SettingsTrail, state: HelperState, loadsFail: Bool = false, loadsFailAfterSave: Bool = false) {
        self.trail = trail
        stored = state
        self.loadsFail = loadsFail
        self.loadsFailAfterSave = loadsFailAfterSave
    }

    func load() async throws -> HelperState {
        if loadsFail {
            throw SettingsTrailLoadFailure.unreadable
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

    func setLoadsFail(_ value: Bool) {
        loadsFail = value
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
    touchIDUsable: Bool = true,
    loadsFail: Bool = false,
    loadsFailAfterSave: Bool = false,
    store: SettingsTrailState? = nil
) -> SettingsModel {
    let session = SettingsSession(
        owner: SettingsTrailOwner(trail: trail, shouldRefuse: ownerRefuses),
        state: store ?? SettingsTrailState(
            trail: trail,
            state: state,
            loadsFail: loadsFail,
            loadsFailAfterSave: loadsFailAfterSave
        ),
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
        XCTAssertTrue(
            SettingsModel.removeAlert.contains("tier floor"),
            "the alert says Remove also resets the tier floor"
        )
        XCTAssertTrue(
            SettingsModel.removeAlert.contains("password-counts-as-presence"),
            "the alert still names the opt-in"
        )
    }

    // Presence is Touch ID or, with the opt-in, the Mac password, so the title
    // of the floor control does not say Touch ID.
    @MainActor
    func testFloorTitleDoesNotNameTouchID() {
        XCTAssertEqual(SettingsModel.floorTitle, "Always require presence for:")
        XCTAssertFalse(SettingsModel.floorTitle.contains("Touch ID"))
        XCTAssertEqual(
            SettingsModel.floorMessage(.everyChange),
            "Always require presence for: Every change."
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

    // Round 9: the warning shows only when all four hold: the helper is
    // configured (before setup there are no approvals to refuse), a floor is
    // set, Touch ID is not usable on this Mac, and the password opt-in is off.
    // Every other combination shows nothing.
    @MainActor
    func testFloorWarningShowsOnlyWhenAllFourConditionsHold() async {
        let floors: [TierFloor?] = [nil, .reversible, .escalation, .irreversible]
        for configured in [false, true] {
            for floor in floors {
                for touchID in [false, true] {
                    for optIn in [false, true] {
                        let trail = SettingsTrail()
                        var state = HelperState()
                        state.configured = configured
                        state.tierFloor = floor
                        state.passwordAsPresence = optIn
                        let model = makeSettingsFixture(
                            trail: trail,
                            state: state,
                            confirm: SettingsConfirmBox(answer: true, trail: trail),
                            touchIDUsable: touchID
                        )
                        await model.refresh()

                        let expected = configured && floor != nil && !touchID && !optIn
                            ? "Changes this floor covers will be refused until Touch ID is usable or the Mac password opt-in is on."
                            : nil
                        XCTAssertEqual(
                            model.floorWarning,
                            expected,
                            "configured \(configured), floor \(String(describing: floor)), "
                                + "Touch ID usable \(touchID), opt-in \(optIn)"
                        )
                    }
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

    // Round 9: a state that cannot be read is shown as unread, never as the
    // defaults. Nothing is selected in the floor control, the control is off,
    // the error line is exposed and no warning is built from guessed values.
    @MainActor
    func testFirstRefreshThatCannotReadShowsNothingAsStored() async {
        let trail = SettingsTrail()
        var state = HelperState()
        state.tierFloor = .reversible
        let model = makeSettingsFixture(
            trail: trail,
            state: state,
            confirm: SettingsConfirmBox(answer: true, trail: trail),
            touchIDUsable: false,
            loadsFail: true
        )

        await model.refresh()

        XCTAssertEqual(
            SettingsModel.unreadableLine,
            "The settings could not be read. Close and reopen this window."
        )
        XCTAssertEqual(model.stateErrorLine, SettingsModel.unreadableLine)
        XCTAssertFalse(model.floorControlEnabled, "the floor control stayed on over an unread state")
        XCTAssertNil(model.floorChoice, "the floor control selected a value nothing was read for")
        XCTAssertNil(model.floorWarning, "a warning was built from values nothing was read for")
        XCTAssertEqual(model.message, "", "a failed read is not a refused change")
        XCTAssertEqual(trail.trail(), [], "a failed read saved something")
    }

    // After a read works again the line goes, the control is back on and the
    // floor shows as stored.
    @MainActor
    func testReadableRefreshAfterAFailedOneShowsTheStoredFloor() async {
        let trail = SettingsTrail()
        var state = HelperState()
        state.tierFloor = .escalation
        let store = SettingsTrailState(trail: trail, state: state, loadsFail: true)
        let model = makeSettingsFixture(
            trail: trail,
            state: state,
            confirm: SettingsConfirmBox(answer: true, trail: trail),
            store: store
        )
        await model.refresh()
        XCTAssertEqual(model.stateErrorLine, SettingsModel.unreadableLine)
        XCTAssertNil(model.floorChoice)

        await store.setLoadsFail(false)
        await model.refresh()

        XCTAssertNil(model.stateErrorLine, "the line stayed after a read worked")
        XCTAssertTrue(model.floorControlEnabled)
        XCTAssertEqual(model.floorChoice, .escalationAndIrreversible)
    }

    // Round 9: the floor write is stored, the refresh that follows cannot read.
    // The model must not go back to the old floor as if it were current, and
    // the success line of the change that did land stays.
    @MainActor
    func testFloorWriteThenFailedRefreshDoesNotRevertToTheOldFloor() async {
        let trail = SettingsTrail()
        var state = HelperState()
        state.tierFloor = .escalation
        let model = makeSettingsFixture(
            trail: trail,
            state: state,
            confirm: SettingsConfirmBox(answer: true, trail: trail),
            touchIDUsable: false,
            loadsFailAfterSave: true
        )
        await model.refresh()
        XCTAssertEqual(model.floorChoice, .escalationAndIrreversible)

        await model.setTierFloor(.everyChange)

        XCTAssertEqual(trail.lastSaved()?.tierFloor, .reversible, "the write did not land")
        XCTAssertEqual(trail.trail(), ["owner", "save"])
        XCTAssertEqual(model.stateErrorLine, SettingsModel.unreadableLine)
        XCTAssertNil(model.floorChoice, "the model went back to the old floor as if it were current")
        XCTAssertFalse(model.floorControlEnabled)
        XCTAssertNil(model.floorWarning)
        XCTAssertEqual(
            model.message,
            SettingsModel.floorMessage(.everyChange),
            "the failed read overwrote the line for a change that was stored"
        )
    }
}
