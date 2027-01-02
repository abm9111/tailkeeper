// The setup window's model (ruling B7 and R4). The paste comes from this
// window, never from Go; the pasteboard is cleared the moment a paste lands in
// either field; the Set up button runs the real SetupSession; and every
// refusal shows the one plain message written for it.

import AppKit
import ApproverCore
import Foundation

/// What clears the pasteboard. The live value is the system pasteboard; tests
/// inject a recorder (ruling R4).
@MainActor
public protocol PasteboardClearing: Sendable {
    func clearContents()
}

/// The live pasteboard (ruling R4): cleared as soon as a paste lands.
public struct SystemPasteboard: PasteboardClearing {
    public init() {}

    public func clearContents() {
        NSPasteboard.general.clearContents()
    }
}

/// The plain message for every setup refusal (ruling B7): the window never
/// invents a sentence from an error's text.
public enum SetupMessage {
    public static let allRefusals: [SetupRefusal] = [
        .badPaste, .notAuthenticated, .overScoped, .scopeMissing, .wrongScope, .tokenFailed, .storeFailed,
        .keysFailed, .testDenied, .stateUnsaved, .epochTooOld,
        .alreadyConfigured, .proofFailed, .inProgress, .cancelled, .undoIncomplete,
    ]

    public static func text(for refusal: SetupRefusal) -> String {
        switch refusal {
        case .badPaste:
            return "The client ID or the secret is not in the shape the console shows. Check for stray characters and paste again."
        case .notAuthenticated:
            return "This Mac's owner did not confirm setup. Nothing was stored."
        case .overScoped:
            return "This OAuth client can do more than tailkeeper allows. Create a client with only Devices: Core write."
        case .scopeMissing:
            return "Tailscale's answer did not say what this OAuth client may do. Nothing was stored."
        case .wrongScope:
            return "This OAuth client's scope is not exactly Devices: Core write. Create a client with only that scope."
        case .tokenFailed:
            return "Tailscale did not give a token for these tags. Check the client's tags."
        case .storeFailed:
            return "The credential could not be stored in this Mac's Keychain. Nothing was stored."
        case .keysFailed:
            return "The approval keys could not be created. The stored credential was removed; try setup again."
        case .testDenied:
            return "The test approval did not finish. The stored credential was removed; try setup again."
        case .stateUnsaved:
            return "tailkeeper could not save that setup finished. The stored credential and keys were removed; try setup again."
        case .epochTooOld:
            return "This copy of the helper is older than the one this Mac last used. Get a current tailkeeper."
        case .alreadyConfigured:
            return "Changes are already set up on this Mac. Remove them in settings first."
        case .proofFailed:
            return "The new approval keys did not pass their test. The stored credential and keys were removed; try setup again."
        case .inProgress:
            return "A setup is already running on this Mac."
        case .cancelled:
            return "Setup was cancelled. Nothing was stored."
        case .undoIncomplete:
            return "Setup did not finish and could not remove what it stored. Open settings and use Remove."
        }
    }
}

/// The setup window's model (ruling B7). didPaste is the paste hook the two
/// fields call; setUp runs the session and carries the refusal's message.
@MainActor
public final class SetupModel {
    public static let explanation = "tailkeeper stores this client's write credential in this Mac's Keychain and creates two approval keys. tailkeeper will ask before every change it makes to your tailnet."
    public static let clipboardWarning = "Clipboard managers and Universal Clipboard may keep a copy."
    public static let successMessage = "Setup finished. tailkeeper will ask before every change."

    public enum Field: String, Sendable {
        case clientID
        case secret
    }

    public var clientID = ""
    public var secret = ""
    public private(set) var message = ""
    /// The refusal setUp ended with, or nil while it has not run or it
    /// succeeded: the host loop needs the refusal's name on the wire, and the
    /// message alone cannot carry it.
    public private(set) var refusal: SetupRefusal?
    /// Whether the run is over and the window runner can stop waiting. A
    /// recoverable refusal keeps the window up so the person can retry;
    /// success and every other refusal finish the run (review 2, I4 window
    /// side).
    public private(set) var finished = false
    public private(set) var publicKeys: [(KeyClass, [UInt8])] = []
    /// How often the pasteboard was cleared: the window clears it as soon as a
    /// paste lands in either field (ruling R4).
    public private(set) var pasteClears = 0
    /// Single-subscriber hook called synchronously on the main actor after a
    /// session run or close updates status, credentials, or finished state, so
    /// the attached window controller updates and clears its fields before any
    /// poller observes `finished`.
    var onChange: (@MainActor () -> Void)?

    private let session: SetupSession
    private let body: SetupBody
    private let pasteboard: any PasteboardClearing
    /// All runs the model owns, keyed by ID so concurrent direct setUp()
    /// calls never overwrite an earlier in-flight task before windowClosed()
    /// cancels and awaits it.
    private var runs: [UUID: Task<Void, Never>] = [:]
    /// Set as soon as windowClosed() or cancelRunning() begins, before it
    /// awaits the owned run's undo, so no new run can start while closing and
    /// a recoverable refusal from the cancelled run cannot re-enable controls.
    private var closing = false
    /// Set once the window close (or the host's cancel) has reported: a
    /// refusal or result arriving after it is ignored (review 4, D-I1).
    private var closeReported = false

    /// Whether the window can start or retry a setup run.
    var canStart: Bool {
        !finished && !closing && !closeReported
    }

    public init(
        session: SetupSession,
        body: SetupBody,
        pasteboard: any PasteboardClearing = SystemPasteboard()
    ) {
        self.session = session
        self.body = body
        self.pasteboard = pasteboard
    }

    /// didPaste runs for every edit that reaches a field, with the text the
    /// edit inserts — what the controller's prefix and suffix diff of the
    /// field's previous and new text leaves in the middle (review 5, E-C1),
    /// not the whole field text, so a select-all replace-paste of the same or
    /// a shorter length is still seen as a paste. The pasteboard is cleared
    /// when one change inserts more than one character, before anything else
    /// can copy the same value again; a keystroke inserts one character and
    /// never clears.
    public func didPaste(_ field: Field, inserted: String) {
        guard inserted.count > 1 else { return }
        pasteboard.clearContents()
        pasteClears += 1
    }

    /// beginClosing marks the close synchronously on the main actor before any
    /// async wait, clears pasted credentials, and notifies the attached window
    /// so no queued start or recoverable refusal can re-enable controls or
    /// repopulate fields.
    public func beginClosing() {
        closing = true
        clearCredentials()
        onChange?()
    }

    /// windowClosed is the close path (review 2, I4, review 4, D-I1): the
    /// person abandoned setup, so closing starts at once, every owned run is
    /// cancelled and its undo — the stored secret and the created keys — is
    /// waited for before the close sets the cancelled refusal and message,
    /// clears credentials, marks finished, and notifies the attached window.
    /// A run that already finished keeps its own answer.
    public func windowClosed() async {
        beginClosing()
        let pending = Array(runs)
        for (_, task) in pending {
            task.cancel()
        }
        for (_, task) in pending {
            await task.value
        }
        for (id, _) in pending {
            runs.removeValue(forKey: id)
        }
        closeReported = true
        guard !finished else { return }
        refusal = SetupRefusal.cancelled
        message = SetupMessage.text(for: .cancelled)
        finished = true
        onChange?()
    }

    /// cancelRunning is the host's cancel path (review 4, D-I1): Go's cancel
    /// frame, the EOF and the setup bound arrive here through the window
    /// runner, and it behaves exactly like a window close — cancel the owned
    /// run, wait for its undo, report cancelled.
    public func cancelRunning() async {
        await windowClosed()
    }

    /// isRecoverable tells a refusal the person can fix from the window — a
    /// fresh paste, the client's tags or scope, the owner's confirmation or
    /// the test approval — from one that ends the run.
    public static func isRecoverable(_ refusal: SetupRefusal) -> Bool {
        switch refusal {
        case .badPaste, .notAuthenticated, .overScoped, .scopeMissing, .wrongScope, .tokenFailed,
             .testDenied, .proofFailed:
            return true
        case .storeFailed, .keysFailed, .stateUnsaved, .epochTooOld, .alreadyConfigured,
             .inProgress, .cancelled, .undoIncomplete:
            return false
        }
    }

    /// setUp runs the real setup session in a task the model owns, so the
    /// window close and the host's cancel can cancel it and wait for its undo
    /// (review 4, D-I1). Every refusal after the secret is stored has already
    /// undone the secret and the keys; this only reports. A recoverable
    /// refusal — a fresh paste, the client's tags or scope, the owner's
    /// confirmation, the test approval — keeps the window up for a retry;
    /// success and every other refusal finish the run (review 2, I4).
    public func setUp() async {
        guard canStart, runs.isEmpty else { return }
        let id = UUID()
        let task = Task { await self.runSession(id: id) }
        runs[id] = task
        await task.value
        runs.removeValue(forKey: id)
    }

    /// runSession is one session run with its reporting. A refusal or result
    /// that arrives after the close reported is ignored (review 4, D-I1):
    /// the close's cancelled refusal stands, so a run that starts after it —
    /// or reports after it — changes nothing. A run that is over for good —
    /// success or a non-recoverable refusal — clears the pasted client ID
    /// and secret (VIGIL SEC-001); a recoverable refusal keeps them, because
    /// the retry needs them.
    private func runSession(id: UUID) async {
        guard canStart else { return }
        refusal = nil
        do {
            let keys = try await session.run(body: body, clientID: clientID, secret: secret)
            guard !closeReported else { return }
            refusal = nil
            publicKeys = keys
            message = Self.successMessage
            clearCredentials()
            finished = true
            runs.removeValue(forKey: id)
            onChange?()
        } catch {
            guard !closeReported else { return }
            if closing, Self.isRecoverable(error) { return }
            refusal = error
            finished = !Self.isRecoverable(error)
            message = SetupMessage.text(for: error)
            if finished {
                clearCredentials()
            }
            runs.removeValue(forKey: id)
            onChange?()
        }
    }

    /// clearCredentials wipes the pasted client ID and secret once the run
    /// is over for good: the values live nowhere once setup ended (VIGIL
    /// SEC-001).
    private func clearCredentials() {
        clientID = ""
        secret = ""
    }
}
