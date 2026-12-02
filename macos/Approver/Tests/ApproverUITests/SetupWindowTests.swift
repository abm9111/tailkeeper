// The setup window through its real controller (review 2, I4 window side and
// M3, review 3, I8): the secret field is a secure text field, a paste clears
// the pasteboard while a keystroke does not, and closing the window finishes
// the run with the cancelled refusal. Each test skips with a reason when no
// window server session is available.

import AppKit
import ApproverCore
import CryptoKit
import Foundation
import XCTest

@testable import ApproverUI

private let setupWindowFakeClientID = "k1234567890abcdef"
private let setupWindowFakePasteSecret = "not-a-real-client-secret"

/// The key the success path proves with: createKeys returns its public point
/// and the signer signs with it, so the session's CryptoKit check passes
/// (the same shape SetupModelTests uses).
private let setupWindowProofKey = P256.Signing.PrivateKey()

private struct SetupWindowGoodSigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        Array(try setupWindowProofKey.signature(for: Data(message)).derRepresentation)
    }
}

private struct SetupWindowGoodKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, Array(setupWindowProofKey.publicKey.x963Representation))]
    }

    func deleteKeys() {}
}

private actor SetupWindowGoodHTTP: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        let text = "{\"access_token\":\"fake-window-token\",\"scope\":\"" + TailscaleClient.writeScope + "\"}"
        return HTTPResponse(status: 200, headers: [:], body: Array(text.utf8))
    }
}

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
        var helper = HelperState()
        helper.configured = false
        return helper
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

/// A controller whose session succeeds end to end: the transport answers a
/// well-scoped token, the signer signs with the key createKeys returned, and
/// the state store saves. The window-side tests for a finished run use it.
@MainActor
private func makeSucceedingController(
    activator: any AppActivating = SystemActivator()
) -> (SetupWindowController, SetupWindowPasteboard) {
    let pasteboard = SetupWindowPasteboard()
    let session = SetupSession(
        owner: SetupWindowOwner(),
        auth: SetupWindowAuthenticator(),
        signer: SetupWindowGoodSigner(),
        keys: SetupWindowGoodKeyMaker(),
        secrets: SetupWindowWriter(),
        state: SetupWindowState(),
        tailscale: TailscaleClient(transport: SetupWindowGoodHTTP())
    )
    let model = SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
    return (SetupWindowController(model: model, activator: activator), pasteboard)
}

/// The Quit menu item ⌘Q performs (final F2, I-1), built here because
/// HelperMenu lives in ApproverApp, which this bundle does not import.
@MainActor
private func installQuitMenu() {
    let item = NSMenuItem()
    let menu = NSMenu(title: "tailkeeper Approver")
    let quit = NSMenuItem(
        title: "Quit tailkeeper Approver",
        action: #selector(NSApplication.terminate(_:)),
        keyEquivalent: "q"
    )
    quit.keyEquivalentModifierMask = .command
    menu.addItem(quit)
    item.submenu = menu
    NSApp.mainMenu = menu
}

/// Posts one ⌘Q keyDown through NSApp and lets the application dispatch it.
@MainActor
private func postCommandQ(to app: NSApplication, window: NSWindow) throws {
    let event = NSEvent.keyEvent(
        with: .keyDown,
        location: .zero,
        modifierFlags: [.command],
        timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: window.windowNumber,
        context: nil,
        characters: "q",
        charactersIgnoringModifiers: "q",
        isARepeat: false,
        keyCode: 12
    )
    guard let event else {
        XCTFail("the ⌘Q key event could not be built")
        return
    }
    app.postEvent(event, atStart: true)
    while let next: NSEvent = app.nextEvent(
        matching: .any, until: Date(timeIntervalSinceNow: 1), inMode: .default, dequeue: true
    ) {
        app.sendEvent(next)
        if next.type == .keyDown {
            break
        }
    }
}

final class SetupWindowTests: XCTestCase {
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
    // tests replace that test and edit through the real window:
    // makeFirstResponder installs the field editor, insertText with a
    // replacement range performs the edit. (Edited in the final round: the
    // one-argument insertText(_:), deprecated for years, is replaced with the
    // current insertText(_:replacementRange:) — the gate forbids compiler
    // warnings, and both forms drive the same editing path.)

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
        editor.insertText(setupWindowFakePasteSecret, replacementRange: editor.selectedRange())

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
            clientEditor.insertText(String(character), replacementRange: clientEditor.selectedRange())
        }

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        for character in "not-a-secret" {
            secretEditor.insertText(String(character), replacementRange: secretEditor.selectedRange())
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
        clientEditor.insertText(setupWindowFakeClientID, replacementRange: clientEditor.selectedRange())
        XCTAssertEqual(pasteboard.clears, 1, "a paste into the client field cleared the pasteboard at once")

        window.makeFirstResponder(controller.secretField)
        let secretEditor = try XCTUnwrap(controller.secretField.currentEditor() as? NSTextView)
        secretEditor.insertText(setupWindowFakePasteSecret, replacementRange: secretEditor.selectedRange())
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
        editor.insertText("ab", replacementRange: editor.selectedRange())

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
            editor.insertText(String(character), replacementRange: editor.selectedRange())
        }
        XCTAssertEqual(pasteboard.clears, 0, "typing the field's first content never clears the pasteboard")

        editor.selectAll(nil)
        editor.insertText("wxyz", replacementRange: editor.selectedRange())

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

    /// Final F2, M-4 survivor U5: the status label shows the model's message
    /// — the refusal's plain text, not nothing.
    @MainActor
    func testTheStatusLabelShowsTheModelsMessage() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSetupController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret

        controller.setUpButton.performClick(nil)
        var shown = false
        for _ in 0..<300 {
            if !controller.statusLabel.stringValue.isEmpty {
                shown = true
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(shown, "the status label stayed empty after the run refused")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupMessage.text(for: .tokenFailed))
    }

    /// Final F2, M-5 and VIGIL SEC-001: once the run is finished, Set up
    /// stays disabled and both fields are cleared — the pasted client ID and
    /// the secret live nowhere once setup ended.
    @MainActor
    func testAFinishedRunClearsBothFieldsAndDisablesSetUp() async throws {
        try Self.requireWindowSession()
        let (controller, _) = makeSucceedingController()
        controller.clientField.stringValue = setupWindowFakeClientID
        controller.secretField.stringValue = setupWindowFakePasteSecret
        XCTAssertTrue(controller.setUpButton.isEnabled, "Set up starts enabled")

        controller.setUpButton.performClick(nil)
        var finished = false
        for _ in 0..<300 {
            if controller.model.finished {
                finished = true
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(finished, "the succeeding run never finished")
        XCTAssertFalse(controller.setUpButton.isEnabled, "Set up was re-enabled after the run finished")
        XCTAssertEqual(controller.clientField.stringValue, "", "the client ID stayed in the field after setup ended")
        XCTAssertEqual(controller.secretField.stringValue, "", "the secret stayed in the field after setup ended")
        XCTAssertEqual(controller.statusLabel.stringValue, SetupModel.successMessage)
    }

    /// Final F2, I-1: ⌘Q with the setup window open routes to the model's own
    /// close path — the owned run is cancelled and the run finishes with the
    /// cancelled refusal — and the launch would not terminate.
    @MainActor
    func testCommandQRoutesSetupToTheCancelledRefusalWithoutTerminating() async throws {
        try Self.requireWindowSession()
        let app = NSApplication.shared
        let previousMenu = app.mainMenu
        let previousDelegate = app.delegate
        defer {
            app.mainMenu = previousMenu
            app.delegate = previousDelegate
        }
        installQuitMenu()
        let router = TerminationRouter()
        app.delegate = router

        let (controller, _) = makeSetupController()
        let model = controller.model
        router.route { Task { await model.windowClosed() } }
        controller.showWindow(nil)

        try postCommandQ(to: app, window: try XCTUnwrap(controller.window))
        var finished = false
        for _ in 0..<300 {
            if model.finished {
                finished = true
                break
            }
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(finished, "⌘Q did not finish the setup run")
        XCTAssertEqual(model.refusal, .cancelled, "⌘Q did not answer the cancelled refusal")

        app.terminate(nil)
        XCTAssertTrue(model.finished, "terminate ended the launch instead of being cancelled")
    }
}
