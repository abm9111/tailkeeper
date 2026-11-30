import Foundation
import XCTest

@testable import ApproverCore

private enum SettingsTestError: Error {
    case authenticationFailed
    case loadFailed
    case saveFailed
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

final class SettingsTests: XCTestCase {
    func testEnablingOptInAsksWithWarning() async throws {
        let owner = FakeOwner()
        let state = FakeSettingsState()
        let settings = SettingsSession(owner: owner, state: state)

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
        let settings = SettingsSession(owner: owner, state: state)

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
        let settings = SettingsSession(owner: owner, state: state)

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
        let settings = SettingsSession(owner: owner, state: state)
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
        let settings = SettingsSession(owner: owner, state: state)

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
        let settings = SettingsSession(owner: owner, state: state)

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
        let settings = SettingsSession(owner: owner, state: state)

        do {
            try await settings.setPasswordAsPresence(false)
            XCTFail("a save that fails must be reported")
        } catch {
            XCTAssertEqual(error, .stateUnsaved)
        }
    }

    // A weaker helper must always authenticate, even when the read says the
    // setting is already on: skipping the sheet would let a caller race the read.
    func testWeakeningAlwaysAuthenticatesEvenIfAlreadyOn() async throws {
        var initial = HelperState()
        initial.passwordAsPresence = true
        let owner = FakeOwner()
        let state = FakeSettingsState(initial)
        let settings = SettingsSession(owner: owner, state: state)

        try await settings.setPasswordAsPresence(true)

        let reasons = await owner.recordedReasons()
        XCTAssertEqual(reasons, [Settings.enablePasswordAsPresenceReason])
        let saves = await state.saveCount()
        XCTAssertEqual(saves, 1)
    }
}
