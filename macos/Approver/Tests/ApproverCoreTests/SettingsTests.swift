import Foundation
import XCTest

@testable import ApproverCore

private enum SettingsTestError: Error {
    case authenticationFailed
    case loadFailed
    case saveFailed
    case keyDeleteFailed
}

private actor FakeOwner: OwnerAuthenticator {
    private var reasons: [String] = []
    private let failure: Error?

    init(failure: Error? = nil) {
        self.failure = failure
    }

    func authenticateOwner(reason: String) async throws {
        reasons.append(reason)
        if let failure { throw failure }
    }

    func recordedReasons() -> [String] {
        reasons
    }
}

/// RacingOwner writes a ledger entry while the owner's sheet is up: the moment
/// a settings change must not overwrite.
private actor RacingOwner: OwnerAuthenticator {
    private let state: FakeSettingsState

    init(state: FakeSettingsState) {
        self.state = state
    }

    func authenticateOwner(reason: String) async throws {
        _ = try await state.update { fresh in
            try? fresh.record(LedgerEntry(
                planID: "fedcba987654",
                sealedSHA256Hex: String(repeating: "cd", count: 32),
                at: Date(timeIntervalSince1970: 2_000),
                keyClass: .biometric,
                outcome: "applied"
            ))
            fresh.highestEpoch = 1
        }
    }
}

/// FloorProbeOwner records what the state held at the moment the owner was
/// asked: the proof that the sheet comes before the update, never after it.
private actor FloorProbeOwner: OwnerAuthenticator {
    private let state: FakeSettingsState
    private var observed: [(floor: TierFloor?, saves: Int)] = []

    init(state: FakeSettingsState) {
        self.state = state
    }

    func authenticateOwner(reason: String) async throws {
        let floor = await state.snapshot().tierFloor
        let saves = await state.saveCount()
        observed.append((floor: floor, saves: saves))
    }

    func observations() -> [(floor: TierFloor?, saves: Int)] {
        observed
    }
}

private actor FakeSettingsState: StateStore {
    private var stored: HelperState
    private let loadFailure: Error?
    private let saveFailure: Error?
    private var saves = 0

    init(
        _ state: HelperState = HelperState(),
        loadFailure: Error? = nil,
        saveFailure: Error? = nil
    ) {
        stored = state
        self.loadFailure = loadFailure
        self.saveFailure = saveFailure
    }

    func load() async throws -> HelperState {
        if let loadFailure { throw loadFailure }
        return stored
    }

    func save(_ state: HelperState) async throws {
        if let saveFailure { throw saveFailure }
        saves += 1
        stored = state
    }

    func snapshot() -> HelperState {
        stored
    }

    func saveCount() -> Int {
        saves
    }
}

/// A remover that records how often it ran and whether the owner had already
/// been asked when it did.
private actor FakeRemover: Remover {
    private let failure: Error?
    private let owner: FakeOwner?
    private var calls = 0
    private var ownerAsked = false

    init(failure: Error? = nil, owner: FakeOwner? = nil) {
        self.failure = failure
        self.owner = owner
    }

    func removeAll() async throws {
        calls += 1
        if let owner {
            ownerAsked = await owner.recordedReasons().contains(Settings.removeReason)
        }
        if let failure { throw failure }
    }

    func callCount() -> Int {
        calls
    }

    func askedOwnerFirst() -> Bool {
        ownerAsked
    }
}

/// One log shared by the ordered fakes below: what the owner's sheet and the
/// state store did, in the order they did it.
private final class OrderedEvents: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [String] = []

    func note(_ event: String) {
        lock.withLock {
            events.append(event)
        }
    }

    func all() -> [String] {
        lock.withLock {
            events
        }
    }
}

private struct OrderedOwner: OwnerAuthenticator {
    let log: OrderedEvents
    var failure: Error?

    func authenticateOwner(reason: String) async throws {
        log.note("owner")
        if let failure { throw failure }
    }
}

/// OrderedState records every load and save through the shared log. The
/// default update the protocol supplies is one load then one save, so an
/// update shows in the log as "load", "save".
private actor OrderedState: StateStore {
    private let log: OrderedEvents
    private var stored: HelperState

    init(log: OrderedEvents, state: HelperState) {
        self.log = log
        stored = state
    }

    func load() async throws -> HelperState {
        log.note("load")
        return stored
    }

    func save(_ state: HelperState) async throws {
        log.note("save")
        stored = state
    }

    func snapshot() -> HelperState {
        stored
    }
}

final class SettingsTests: XCTestCase {
    func testEnablingOptInAsksWithWarning() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.setPasswordAsPresence(true)

        let reasons = await owner.recordedReasons()
        XCTAssertEqual(reasons, [Settings.enablePasswordAsPresenceReason])
        XCTAssertTrue(reasons.first?.contains(Settings.passwordAsPresenceWarning) == true)
        let current = try await settings.current()
        XCTAssertTrue(current.passwordAsPresence)
        XCTAssertTrue(current.changesEnabled)
        let saved = await state.snapshot()
        XCTAssertTrue(saved.passwordAsPresence)
    }

    func testEnablingOptInRefusedWithoutAuthentication() async throws {
        let owner = FakeOwner(failure: SettingsTestError.authenticationFailed)
        let state = FakeSettingsState()
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.setPasswordAsPresence(true)
            XCTFail("a failed authentication must not turn the opt-in on")
        } catch {
            XCTAssertEqual(error, .notAuthenticated)
        }

        let saved = await state.snapshot()
        XCTAssertFalse(saved.passwordAsPresence)
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a refused authentication saves nothing")
    }

    func testDisablingOptInNeverAsks() async throws {
        var initial = HelperState()
        initial.passwordAsPresence = true
        let owner = FakeOwner()
        let state = FakeSettingsState(initial)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.setPasswordAsPresence(false)

        let reasons = await owner.recordedReasons()
        XCTAssertTrue(reasons.isEmpty, "making the helper stronger never asks")
        let current = try await settings.current()
        XCTAssertFalse(current.passwordAsPresence)
    }

    func testReenablingChangesAsks() async throws {
        var initial = HelperState()
        initial.killSwitch = true
        let owner = FakeOwner()
        let state = FakeSettingsState(initial)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)
        let before = try await settings.current()
        XCTAssertFalse(before.changesEnabled)

        try await settings.setChangesEnabled(true)

        let reasons = await owner.recordedReasons()
        XCTAssertEqual(reasons, [Settings.enableChangesReason])
        let after = try await settings.current()
        XCTAssertTrue(after.changesEnabled)
        let saved = await state.snapshot()
        XCTAssertFalse(saved.killSwitch)
    }

    func testKillSwitchOnNeverAsks() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.setChangesEnabled(false)

        let reasons = await owner.recordedReasons()
        XCTAssertTrue(reasons.isEmpty, "the kill switch never needs the owner's password")
        let current = try await settings.current()
        XCTAssertFalse(current.changesEnabled)
        let saved = await state.snapshot()
        XCTAssertTrue(saved.killSwitch)
    }

    func testLoadFailureIsStateUnavailable() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState(loadFailure: SettingsTestError.loadFailed)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.setPasswordAsPresence(false)
            XCTFail("a load that fails must not change anything")
        } catch {
            XCTAssertEqual(error, .stateUnavailable)
        }
        do {
            _ = try await settings.current()
            XCTFail("a load that fails has no current value")
        } catch {
            XCTAssertEqual(error, .stateUnavailable)
        }
        let reasons = await owner.recordedReasons()
        XCTAssertTrue(reasons.isEmpty)
    }

    func testSaveFailureIsStateUnsaved() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState(saveFailure: SettingsTestError.saveFailed)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.setPasswordAsPresence(false)
            XCTFail("a save that fails must be reported")
        } catch {
            XCTAssertEqual(error, .stateUnsaved)
        }
    }

    // Review 1, I-4 / plant T5: turning changes back on is a weakening, so a
    // failed or cancelled sheet must not release the kill switch.
    func testReenablingChangesRefusedWithoutAuthentication() async throws {
        var initial = HelperState()
        initial.killSwitch = true
        let owner = FakeOwner(failure: SettingsTestError.authenticationFailed)
        let state = FakeSettingsState(initial)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.setChangesEnabled(true)
            XCTFail("a failed authentication must not turn changes back on")
        } catch {
            XCTAssertEqual(error, .notAuthenticated)
        }

        let saved = await state.snapshot()
        XCTAssertTrue(saved.killSwitch, "the kill switch is still on")
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a refused authentication saves nothing")
    }

    // Review 1, I-1 / PROBE3: the settings sheet takes seconds, and an approval
    // can write its ledger in that time. The settings save must be an update
    // that keeps the concurrent entry, not a stale copy loaded before the sheet.
    func testOptInChangeDuringAuthenticationKeepsConcurrentLedger() async throws {
        let state = FakeSettingsState()
        let owner = RacingOwner(state: state)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.setPasswordAsPresence(true)

        let saved = await state.snapshot()
        XCTAssertTrue(saved.passwordAsPresence)
        XCTAssertEqual(
            saved.ledger.map(\.planID),
            ["fedcba987654"],
            "the settings save wrote back a copy loaded before the sheet"
        )
        XCTAssertEqual(saved.highestEpoch, 1, "the settings save rolled the epoch back")
    }

    // A weaker helper must always authenticate, even when the read says the
    // setting is already on: skipping the sheet would let a caller race the read.
    func testWeakeningAlwaysAuthenticatesEvenIfAlreadyOn() async throws {
        var initial = HelperState()
        initial.passwordAsPresence = true
        let owner = FakeOwner()
        let state = FakeSettingsState(initial)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.setPasswordAsPresence(true)

        let reasons = await owner.recordedReasons()
        XCTAssertEqual(reasons, [Settings.enablePasswordAsPresenceReason])
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 1)
    }

    // Ruling B8: Remove asks the owner before it deletes anything.
    func testRemoveAsksOwnerFirst() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let remover = FakeRemover(owner: owner)
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.remove()

        let reasons = await owner.recordedReasons()
        XCTAssertEqual(reasons, [Settings.removeReason])
        let calls = await remover.callCount()
        XCTAssertEqual(calls, 1)
        let askedFirst = await remover.askedOwnerFirst()
        XCTAssertTrue(askedFirst, "the remover ran before the owner was asked")
    }

    // A refused sheet deletes nothing and saves nothing.
    func testRemoveNotAuthenticatedChangesNothing() async throws {
        let owner = FakeOwner(failure: SettingsTestError.authenticationFailed)
        let state = FakeSettingsState()
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.remove()
            XCTFail("a failed authentication must not remove anything")
        } catch {
            XCTAssertEqual(error, .notAuthenticated)
        }

        let calls = await remover.callCount()
        XCTAssertEqual(calls, 0, "the remover ran without the owner's sheet")
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a refused authentication saves nothing")
        let saved = await state.snapshot()
        XCTAssertTrue(saved.configured)
    }

    // Ruling B8: the tombstone keeps the ledger, epoch, kill switch and limits;
    // it clears the configuration and the opt-in (M-7).
    func testRemoveTombstonesAfterRemover() async throws {
        var initial = HelperState()
        initial.ledger.append(
            LedgerEntry(
                planID: "plan-0123456789abcdef",
                sealedSHA256Hex: String(repeating: "ab", count: 32),
                at: Date(timeIntervalSince1970: 1_700_000_000),
                keyClass: .biometric,
                outcome: "applied"
            )
        )
        initial.highestEpoch = 2
        initial.killSwitch = true
        initial.configured = true
        initial.passwordAsPresence = true
        var limited = initial.limits
        try limited.begin(now: Date(timeIntervalSince1970: 1_700_000_000))
        initial.limits = limited
        let owner = FakeOwner()
        let state = FakeSettingsState(initial)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        try await settings.remove()

        let saved = await state.snapshot()
        XCTAssertFalse(saved.configured, "the helper is still configured after Remove")
        XCTAssertFalse(saved.passwordAsPresence, "the opt-in survived Remove")
        XCTAssertEqual(saved.ledger, initial.ledger, "the ledger was lost")
        XCTAssertEqual(saved.highestEpoch, initial.highestEpoch, "the epoch was lost")
        XCTAssertTrue(saved.killSwitch, "the kill switch was lost")
        XCTAssertEqual(saved.limits, initial.limits, "the limits were lost")
    }

    // Remove resets the tier floor to none, through SettingsSession.remove()
    // itself: a remove() that stopped leaving the tombstone, or a tombstone
    // that stopped clearing the floor, leaves a floor in the stored state. The
    // Remove alert says the floor is reset, and this is the test behind it.
    func testRemoveLeavesNoTierFloorInTheStoredState() async throws {
        for floor in [TierFloor.reversible, .escalation, .irreversible] {
            var initial = HelperState()
            initial.tierFloor = floor
            let state = FakeSettingsState(initial)
            let settings = SettingsSession(owner: FakeOwner(), state: state, remover: FakeRemover())

            try await settings.remove()

            let saved = await state.snapshot()
            XCTAssertNil(saved.tierFloor, "the \(floor.rawValue) floor survived Remove")
            XCTAssertFalse(saved.configured, "Remove did not leave the tombstone")
            let current = try await settings.current()
            XCTAssertNil(current.tierFloor, "the settings read still shows the \(floor.rawValue) floor after Remove")
        }
    }

    // Decision D1: Remove clears the public keys the helper kept for approve,
    // through SettingsSession.remove() itself, and a Remove that did not finish
    // leaves them: the keys are still the ones the Secure Enclave holds.
    func testRemoveClearsThePublicKeys() async throws {
        var initial = HelperState()
        initial.publicKeys = [
            StoredPublicKey(keyClass: .passcode, x963: [UInt8(0x04)] + Array(repeating: 0x11, count: 64)),
            StoredPublicKey(keyClass: .biometric, x963: [UInt8(0x04)] + Array(repeating: 0x22, count: 64)),
        ]
        let state = FakeSettingsState(initial)
        let settings = SettingsSession(owner: FakeOwner(), state: state, remover: FakeRemover())

        try await settings.remove()

        let saved = await state.snapshot()
        XCTAssertEqual(saved.publicKeys, [], "Remove left the public keys in the stored state")
        XCTAssertFalse(saved.configured, "Remove did not leave the tombstone")

        let kept = FakeSettingsState(initial)
        let failing = SettingsSession(
            owner: FakeOwner(),
            state: kept,
            remover: FakeRemover(failure: SettingsTestError.keyDeleteFailed)
        )
        do {
            try await failing.remove()
            XCTFail("a failing remover did not refuse")
        } catch {
            XCTAssertEqual(error, .removeIncomplete)
        }
        let unchanged = await kept.snapshot()
        XCTAssertEqual(unchanged.publicKeys, initial.publicKeys, "a Remove that did not finish dropped the keys")
    }

    // A remover that fails leaves the state as it was, and the settings window
    // gets its own error. Edited for review 1, M-5: the error case is renamed
    // to removeIncomplete, because a remover that stopped part way has already
    // deleted the secrets, so "nothing was changed" would be wrong.
    func testRemoveFailureLeavesStateConfigured() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let remover = FakeRemover(failure: SettingsTestError.keyDeleteFailed)
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.remove()
            XCTFail("a failed Remove was reported as done")
        } catch {
            XCTAssertEqual(error, .removeIncomplete)
        }

        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a failed Remove wrote the tombstone anyway")
        let saved = await state.snapshot()
        XCTAssertTrue(saved.configured, "a failed Remove left the helper unconfigured")
    }

    // Review 1, M-5: a tombstone that cannot be saved after the remover ran is
    // a removal that did not finish, not a change that never happened. The
    // window must not read it as "nothing was changed".
    func testRemoveIncompleteWhenTombstoneFails() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState(saveFailure: SettingsTestError.saveFailed)
        let remover = FakeRemover()
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.remove()
            XCTFail("a tombstone that could not be saved was reported as removed")
        } catch {
            XCTAssertEqual(
                error,
                .removeIncomplete,
                "a half removal must not read as a clean remove or as an unsaved settings change"
            )
        }

        let calls = await remover.callCount()
        XCTAssertEqual(calls, 1, "the remover did not run before the tombstone failed")
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a failed tombstone was saved anyway")
        let saved = await state.snapshot()
        XCTAssertTrue(saved.configured, "a failed tombstone cleared the configuration")
    }

    // Review 1, I-6 / M-5: a remover that fails part way — here the key delete
    // after the secrets went — is an incomplete removal, and the state is
    // untouched so the helper stays configured rather than claiming the secrets
    // are gone.
    func testRemoveIncompleteWhenKeyDeleteFails() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let remover = FakeRemover(failure: SettingsTestError.keyDeleteFailed)
        let settings = SettingsSession(owner: owner, state: state, remover: remover)

        do {
            try await settings.remove()
            XCTFail("a remover that failed part way was reported as removed")
        } catch {
            XCTAssertEqual(error, .removeIncomplete)
        }

        let saves = await state.saveCount()
        XCTAssertEqual(saves, 0, "a failed removal wrote the tombstone anyway")
        let saved = await state.snapshot()
        XCTAssertTrue(saved.configured, "a failed removal left the helper unconfigured")
    }

    // Round 7: every floor change asks the owner first, and the update comes
    // only after the sheet. The probe owner saw no save and the old floor.
    func testSetTierFloorAsksTheOwnerBeforeItUpdatesState() async throws {
        let state = FakeSettingsState()
        let owner = FloorProbeOwner(state: state)
        let settings = SettingsSession(owner: owner, state: state, remover: FakeRemover())

        try await settings.setTierFloor(.escalation)

        let seen = await owner.observations()
        XCTAssertEqual(seen.count, 1, "the owner was asked once")
        XCTAssertNil(seen.first?.floor, "the floor was already stored when the owner was asked")
        XCTAssertEqual(seen.first?.saves, 0, "the state was saved before the owner was asked")
        let saved = await state.snapshot()
        XCTAssertEqual(saved.tierFloor, .escalation, "a successful change writes the field")
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 1, "one update")
        let current = try await settings.current()
        XCTAssertEqual(current.tierFloor, .escalation)
    }

    // The sheet comes first and nothing is loaded before it: an actor that read
    // the floor first could decide a move was a strengthening and skip the
    // sheet. The log has the sheet, then the one update (a load and a save);
    // a refused sheet leaves nothing after it, not even a load.
    func testSetTierFloorLoadsNothingBeforeTheOwnerSheet() async throws {
        let moves: [(from: TierFloor?, to: TierFloor?)] = [
            (nil, .reversible), (.reversible, nil), (.escalation, .irreversible), (.irreversible, .escalation),
        ]
        for move in moves {
            let label = "\(String(describing: move.from)) to \(String(describing: move.to))"
            var initial = HelperState()
            initial.tierFloor = move.from
            let log = OrderedEvents()
            let state = OrderedState(log: log, state: initial)
            let settings = SettingsSession(owner: OrderedOwner(log: log), state: state, remover: FakeRemover())

            try await settings.setTierFloor(move.to)

            let events = log.all()
            XCTAssertEqual(events.first, "owner", "\(label): something ran before the owner's sheet: \(events)")
            XCTAssertEqual(events.filter { $0 == "owner" }.count, 1, "\(label): the sheet did not run exactly once")
            XCTAssertEqual(
                events,
                ["owner", "load", "save"],
                "\(label): the sheet, then one update, and no load before the sheet"
            )
            let saved = await state.snapshot()
            XCTAssertEqual(saved.tierFloor, move.to, "\(label): the update did not store the floor")
        }

        var initial = HelperState()
        initial.tierFloor = .escalation
        let log = OrderedEvents()
        let state = OrderedState(log: log, state: initial)
        let refused = OrderedOwner(log: log, failure: SettingsTestError.authenticationFailed)
        let settings = SettingsSession(owner: refused, state: state, remover: FakeRemover())
        do {
            try await settings.setTierFloor(nil)
            XCTFail("a refused sheet changed the floor")
        } catch {
            XCTAssertEqual(error, .notAuthenticated)
        }
        XCTAssertEqual(log.all(), ["owner"], "a refused sheet is followed by a load or a save")
        let saved = await state.snapshot()
        XCTAssertEqual(saved.tierFloor, .escalation)
    }

    // The actor cannot tell a strengthening from a weakening before the sheet,
    // so it asks for both: nil to a floor, a floor to nil, and one floor to
    // another, with the one reason each time.
    func testSetTierFloorAsksInEveryDirection() async throws {
        let moves: [(from: TierFloor?, to: TierFloor?)] = [
            (nil, .reversible), (.reversible, nil), (.escalation, .irreversible),
            (.irreversible, .escalation), (nil, nil), (.escalation, .escalation),
        ]
        for move in moves {
            var initial = HelperState()
            initial.tierFloor = move.from
            let owner = FakeOwner()
            let state = FakeSettingsState(initial)
            let settings = SettingsSession(owner: owner, state: state, remover: FakeRemover())

            try await settings.setTierFloor(move.to)

            let reasons = await owner.recordedReasons()
            XCTAssertEqual(
                reasons,
                [Settings.tierFloorReason(for: move.to)],
                "\(String(describing: move.from)) to \(String(describing: move.to)) did not ask"
            )
            let saved = await state.snapshot()
            XCTAssertEqual(saved.tierFloor, move.to)
        }
    }

    // The sheet names the floor the owner is moving to and what it does, so a
    // removal never reads like a raise. The texts are typed here, not computed.
    func testSetTierFloorNamesTheTargetFloorInTheSheetReason() async throws {
        let expected: [(floor: TierFloor?, reason: String)] = [
            (nil, "remove the tier floor: changes no longer always need presence on this Mac"),
            (.escalation, "set the tier floor: escalation and irreversible changes always need presence on this Mac"),
            (.reversible, "set the tier floor: every change always needs presence on this Mac"),
            (.irreversible, "set the tier floor: irreversible changes always need presence on this Mac"),
        ]
        for row in expected {
            XCTAssertEqual(Settings.tierFloorReason(for: row.floor), row.reason)
            let owner = FakeOwner()
            let settings = SettingsSession(owner: owner, state: FakeSettingsState(HelperState()), remover: FakeRemover())

            try await settings.setTierFloor(row.floor)

            let reasons = await owner.recordedReasons()
            XCTAssertEqual(reasons, [row.reason], "the sheet for \(String(describing: row.floor)) did not name it")
        }
    }

    // A fake owner that refuses leaves the state unchanged: the floor stays and
    // nothing is saved, whichever way the change would have gone.
    func testSetTierFloorRefusedWithoutAuthentication() async throws {
        let moves: [(from: TierFloor?, to: TierFloor?)] = [(nil, .reversible), (.escalation, nil)]
        for move in moves {
            var initial = HelperState()
            initial.tierFloor = move.from
            let owner = FakeOwner(failure: SettingsTestError.authenticationFailed)
            let state = FakeSettingsState(initial)
            let settings = SettingsSession(owner: owner, state: state, remover: FakeRemover())

            do {
                try await settings.setTierFloor(move.to)
                XCTFail("a failed authentication changed the floor")
            } catch {
                XCTAssertEqual(error, .notAuthenticated)
            }

            let saved = await state.snapshot()
            XCTAssertEqual(saved.tierFloor, move.from, "a refused sheet changed the stored floor")
            let saves = await state.saveCount()
            XCTAssertEqual(saves, 0, "a refused authentication saves nothing")
        }
    }

    func testSetTierFloorReportsAFailingStore() async throws {
        let loadFails = SettingsSession(
            owner: FakeOwner(),
            state: FakeSettingsState(loadFailure: SettingsTestError.loadFailed),
            remover: FakeRemover()
        )
        do {
            try await loadFails.setTierFloor(.reversible)
            XCTFail("a load that fails must not change the floor")
        } catch {
            XCTAssertEqual(error, .stateUnavailable)
        }

        let saveFails = SettingsSession(
            owner: FakeOwner(),
            state: FakeSettingsState(saveFailure: SettingsTestError.saveFailed),
            remover: FakeRemover()
        )
        do {
            try await saveFails.setTierFloor(.reversible)
            XCTFail("a save that fails must be reported")
        } catch {
            XCTAssertEqual(error, .stateUnsaved)
        }
    }

    // The update writes only the floor: a ledger entry and epoch that land
    // while the owner's sheet is up survive the change.
    func testSetTierFloorKeepsAConcurrentLedgerEntry() async throws {
        let state = FakeSettingsState()
        let settings = SettingsSession(
            owner: RacingOwner(state: state),
            state: state,
            remover: FakeRemover()
        )

        try await settings.setTierFloor(.reversible)

        let saved = await state.snapshot()
        XCTAssertEqual(saved.tierFloor, .reversible)
        XCTAssertEqual(saved.ledger.map(\.planID), ["fedcba987654"], "the floor change dropped the ledger entry")
        XCTAssertEqual(saved.highestEpoch, 1)
    }
}
