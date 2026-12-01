// The settings window's model (ruling B8). Every change goes through the
// SettingsSession and the model re-reads the state after each change; the
// password-as-presence opt-in shows its warning before the session is called.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

private final class SettingsFlagOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private actor SettingsModelState: StateStore {
    private var stored: HelperState

    init(_ state: HelperState = HelperState()) {
        stored = state
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        stored = state
    }

    func snapshot() -> HelperState {
        stored
    }
}

private struct SettingsFlagRemover: Remover {
    func removeAll() async throws {}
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

    @MainActor
    func testOptInShowsWarningFirst() async {
        let state = SettingsModelState()
        let session = SettingsSession(
            owner: SettingsFlagOwner(),
            state: state,
            remover: SettingsFlagRemover()
        )
        let model = SettingsModel(session: session)

        await model.setPasswordAsPresence(true)

        XCTAssertEqual(
            model.events,
            [SettingsModel.eventWarning, SettingsModel.eventSession],
            "the warning is shown before the session is called, never after"
        )
        XCTAssertEqual(model.message, Settings.passwordAsPresenceWarning, "the R3 threat line stays visible")
        let current = try? await session.current()
        XCTAssertEqual(current?.passwordAsPresence, true, "the session stored the opt-in")
        XCTAssertEqual(model.passwordAsPresence, true, "the model re-read the state after the change")
    }
}
