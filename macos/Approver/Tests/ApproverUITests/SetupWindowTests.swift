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
private final class RecordingActivator: AppActivating {
    private(set) var activateCount = 0

    func activate() {
        activateCount += 1
    }
}

@MainActor
private func makeSetupController(
    activator: any AppActivating = SystemActivator()
) -> (SetupWindowController, SetupWindowPasteboard) {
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
    return (SetupWindowController(model: model, activator: activator), pasteboard)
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

        XCTAssertTrue(type(of: controller.secretField) == NSSecureTextField.self, "the secret field is a secure text field")
        XCTAssertTrue(controller.secretField.cell is NSSecureTextFieldCell, "secure event input is on")
    }

    /// Review 2, M3 and review 4, D-I2: the field editor's should-change hook
    /// carries the text an edit inserts; only a change that inserts more than
    /// one character — a paste, including a select-all replace-paste of the
    /// same length — clears the pasteboard, while a keystroke does not.
    /// (Edited in the fix round: the controller now forwards the inserted
    /// text through the text view delegate instead of the whole field text.)
    @MainActor
    func testPasteClearsThePasteboardAndAKeystrokeDoesNot() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        _ = controller.window

        controller.controlTextDidBeginEditing(Notification(
            name: NSControl.textDidBeginEditingNotification,
            object: controller.clientField
        ))
        let editor = NSTextView()
        _ = controller.textView(
            editor,
            shouldChangeTextIn: NSRange(location: 0, length: 0),
            replacementString: "k"
        )
        XCTAssertEqual(pasteboard.clears, 0, "one typed character is not a paste")

        _ = controller.textView(
            editor,
            shouldChangeTextIn: NSRange(location: 1, length: 0),
            replacementString: "1234567890abcdef"
        )
        XCTAssertEqual(pasteboard.clears, 1, "a paste clears the pasteboard at once")

        _ = controller.textView(
            editor,
            shouldChangeTextIn: NSRange(location: 0, length: 17),
            replacementString: "replaced-client-id"
        )
        XCTAssertEqual(pasteboard.clears, 2, "a select-all replace-paste of the same length clears the pasteboard again")

        controller.controlTextDidBeginEditing(Notification(
            name: NSControl.textDidBeginEditingNotification,
            object: controller.secretField
        ))
        _ = controller.textView(
            editor,
            shouldChangeTextIn: NSRange(location: 0, length: 0),
            replacementString: "not-a-real-client-secret"
        )
        XCTAssertEqual(pasteboard.clears, 3, "a paste in the secret field clears the pasteboard too")
    }

    /// Review 2, I4: closing the setup window finishes the run with the
    /// cancelled refusal, so the runner never waits on a closed window. The
    /// close is awaited because it waits for the owned run's undo (review 4,
    /// D-I1).
    @MainActor
    func testClosingTheSetupWindowFinishesWithCancelledRefusal() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        _ = controller.window

        controller.window?.performClose(nil)
        for _ in 0..<100 where !controller.model.finished {
            await Task.yield()
        }

        XCTAssertEqual(controller.model.refusal, .cancelled, "the close is the cancelled refusal")
        XCTAssertTrue(controller.model.finished, "the close finishes the run")
    }

    /// Review 4, D-I5: the setup window activates the app when it is shown,
    /// through the injected activator.
    @MainActor
    func testShowingTheSetupWindowActivatesTheApp() throws {
        try Self.requireWindowSession()
        let recorder = RecordingActivator()
        let (controller, _) = makeSetupController(activator: recorder)
        _ = controller.window

        controller.showWindow(nil)

        XCTAssertEqual(recorder.activateCount, 1, "the setup window did not activate the app when shown")
    }
}
