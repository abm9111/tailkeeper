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

private let setupWindowFakeClientID = "k1234567890abcdef"
private let setupWindowFakePasteSecret = "not-a-real-client-secret"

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
    var biometryUsable: Bool { false }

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

    func deleteKeys() throws {}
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

    // Review 5, E-C1: the old tests called `controller.textView(_:shouldChange
    // TextIn:replacementString:)` and `controlTextDidBeginEditing` directly,
    // which neither drives real AppKit editing nor reaches the secure field's
    // own field editor — the very thing the delegate swap broke. These five
    // tests replace that test and edit through the real window: makeFirstResponder
    // installs the field editor, insertText performs the edit.

    /// Review 5, E-C1: the first edit of the real secret field must not raise.
    /// The delegate-swap controller claimed the secure field editor's delegate
    /// in controlTextDidBeginEditing, and AppKit raised
    /// NSInternalInconsistencyException ("NSSecureTextFieldCell is not secure
    /// because the secure field editor's delegate must be an
    /// NSSecureTextField") the moment editing began, so this test failed by
    /// crashing before the fix.
    @MainActor
    func testRealSecretFieldEditDoesNotRaise() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        editor.insertText(setupWindowFakePasteSecret)

        XCTAssertEqual(controller.secretField.stringValue, setupWindowFakePasteSecret, "the edit landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a paste into the secret field cleared the pasteboard")
    }

    /// Review 2, M3 through the real window: typing one character at a time
    /// into the client field and into the secret field never clears the
    /// pasteboard (review 5, E-C1 — the controller sees the change through
    /// controlTextDidChange and diffs it against the field's previous text,
    /// and a keystroke inserts one character). Both fields are edited so the
    /// test reaches the secure field editor the delegate swap broke.
    @MainActor
    func testTypingDoesNotClearPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.clientField)
        let clientEditor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        for character in setupWindowFakeClientID {
            clientEditor.insertText(String(character))
        }

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        for character in "not-a-secret" {
            secretEditor.insertText(String(character))
        }

        XCTAssertEqual(controller.clientField.stringValue, setupWindowFakeClientID, "the keystrokes landed in the client field")
        XCTAssertEqual(controller.secretField.stringValue, "not-a-secret", "the keystrokes landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 0, "typing one character at a time never clears the pasteboard")
    }

    /// Review 4, R4 through the real window: a paste into either field clears
    /// the pasteboard at once (review 5, E-C1).
    @MainActor
    func testPasteClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.clientField)
        let clientEditor = try XCTUnwrap(controller.clientField.currentEditor() as? NSTextView)
        clientEditor.insertText(setupWindowFakeClientID)
        XCTAssertEqual(pasteboard.clears, 1, "a paste into the client field cleared the pasteboard at once")

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        secretEditor.insertText(setupWindowFakePasteSecret)
        XCTAssertEqual(pasteboard.clears, 2, "a paste into the secret field cleared the pasteboard too")
    }

    /// Review 5, D2: a paste that inserts exactly two characters — the
    /// smallest paste the old two-character-difference check missed — clears
    /// the pasteboard (review 5, E-C1). It lands in the secret field, so the
    /// test reaches the secure field editor the delegate swap broke.
    @MainActor
    func testTwoCharacterPasteClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        editor.insertText("ab")

        XCTAssertEqual(controller.secretField.stringValue, "ab", "the paste landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a two-character paste cleared the pasteboard")
    }

    /// Review 4, D-I2 through the real window: select all, then paste the
    /// same length — the field's length never grows, so only the inserted
    /// text can tell a paste from a keystroke; the prefix and suffix diff
    /// yields the whole replacement and clears the pasteboard (review 5,
    /// E-C1). It runs on the secret field, so the test reaches the secure
    /// field editor the delegate swap broke.
    @MainActor
    func testReplacePasteOfSameLengthClearsPasteboard() throws {
        try Self.requireWindowSession()
        let (controller, pasteboard) = makeSetupController()
        let window = try XCTUnwrap(controller.window)

        window.makeFirstResponder(controller.secretField)
        let editor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        for character in "abcd" {
            editor.insertText(String(character))
        }
        XCTAssertEqual(pasteboard.clears, 0, "typing the field's first content never clears the pasteboard")

        editor.selectAll(nil)
        editor.insertText("wxyz")

        XCTAssertEqual(controller.secretField.stringValue, "wxyz", "the replace landed in the secret field")
        XCTAssertEqual(pasteboard.clears, 1, "a select-all replace-paste of the same length cleared the pasteboard")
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
