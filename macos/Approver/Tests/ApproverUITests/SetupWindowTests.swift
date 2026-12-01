// The setup window through its real controller (review 2, I4 window side and
// M3, review 3, I8): the secret field is a secure text field, a paste clears
// the pasteboard while a keystroke does not, and closing the window finishes
// the run with the cancelled refusal. Each test skips with a reason when no
// window server session is available.

import AppKit
import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

@MainActor
private final class SetupWindowPasteboard: PasteboardClearing {
    private(set) var clears = 0

    func clearContents() {
        clears += 1
    }
}

private struct SetupWindowOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct SetupWindowAuthenticator: Authenticator {
    var touchIDAvailable: Bool { false }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        .passcode
    }
}

private struct SetupWindowSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        [0x30, 0x01]
    }
}

private struct SetupWindowKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, [UInt8](repeating: 0x04, count: 65))]
    }

    func deleteKeys() {}
}

private actor SetupWindowWriter: SecretWriter {
    func store(tailnetID: String, clientID: String, secret: String) async throws {}
    func remove(tailnetID: String) async throws {}
}

private actor SetupWindowState: StateStore {
    func load() async throws -> HelperState {
        HelperState()
    }

    func save(_ state: HelperState) async throws {}
}

private struct SetupWindowTransport: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        throw TailscaleError.badBody
    }
}

@MainActor
private func makeSetupController() -> (SetupWindowController, SetupWindowPasteboard) {
    let pasteboard = SetupWindowPasteboard()
    let session = SetupSession(
        owner: SetupWindowOwner(),
        auth: SetupWindowAuthenticator(),
        signer: SetupWindowSigner(),
        keys: SetupWindowKeyMaker(),
        secrets: SetupWindowWriter(),
        state: SetupWindowState(),
        tailscale: TailscaleClient(transport: SetupWindowTransport())
    )
    let model = SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
    return (SetupWindowController(model: model), pasteboard)
}

final class SetupWindowTests: XCTestCase {
    private static func requireWindowSession() throws {
        guard !NSScreen.screens.isEmpty else {
            throw XCTSkip("no window server session is available, so no window can be created")
        }
    }

    /// R4: the secret field never shows or echoes what was pasted into it.
    @MainActor
    func testSecretFieldIsSecureTextEntry() throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()

        XCTAssertTrue(controller.secretField is NSSecureTextField, "the secret field is a secure text field")
        XCTAssertTrue(controller.secretField.cell is NSSecureTextFieldCell, "secure event input is on")
    }

    /// Review 2, M3: the field editor's change hook fires for every edit; the
    /// controller hands the field's text to the model, and only a paste — more
    /// than one character added — clears the pasteboard.
    @MainActor
    func testPasteClearsThePasteboardAndAKeystrokeDoesNot() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()

        controller.clientField.stringValue = "k"
        controller.controlTextDidChange(Notification(
            name: NSControl.textDidChangeNotification,
            object: controller.clientField
        ))
        XCTAssertEqual(pasteboard.clears, 0, "one typed character is not a paste")

        controller.clientField.stringValue = "k1234567890abcdef"
        controller.controlTextDidChange(Notification(
            name: NSControl.textDidChangeNotification,
            object: controller.clientField
        ))
        XCTAssertEqual(pasteboard.clears, 1, "a paste clears the pasteboard at once")

        controller.secretField.stringValue = "s"
        controller.controlTextDidChange(Notification(
            name: NSControl.textDidChangeNotification,
            object: controller.secretField
        ))
        controller.secretField.stringValue = "not-a-real-client-secret"
        controller.controlTextDidChange(Notification(
            name: NSControl.textDidChangeNotification,
            object: controller.secretField
        ))
        XCTAssertEqual(pasteboard.clears, 2, "a paste in the secret field clears the pasteboard too")
    }

    /// Review 2, I4: closing the setup window finishes the run with the
    /// cancelled refusal, so the runner never waits on a closed window.
    @MainActor
    func testClosingTheSetupWindowFinishesWithCancelledRefusal() throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        _ = controller.window

        controller.window?.performClose(nil)

        XCTAssertEqual(controller.model.refusal, .cancelled, "the close is the cancelled refusal")
        XCTAssertTrue(controller.model.finished, "the close finishes the run")
    }
}
