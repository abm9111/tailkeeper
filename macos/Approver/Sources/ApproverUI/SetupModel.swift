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
        .badPaste, .notAuthenticated, .overScoped, .tokenFailed, .storeFailed,
        .keysFailed, .testDenied, .stateUnsaved, .epochTooOld,
        .alreadyConfigured, .proofFailed, .inProgress, .cancelled,
    ]

    public static func text(for refusal: SetupRefusal) -> String {
        switch refusal {
        case .badPaste:
            return "The client ID or the secret is not in the shape the console shows. Check for stray characters and paste again."
        case .notAuthenticated:
            return "This Mac's owner did not confirm setup. Nothing was stored."
        case .overScoped:
            return "This OAuth client can do more than tailkeeper allows. Create a client with only Devices: Core write."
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

    private let session: SetupSession
    private let body: SetupBody
    private let pasteboard: any PasteboardClearing
    /// What each field held before the current edit: a paste adds more than
    /// one character, a keystroke adds one (review 2, M3).
    private var lastClientID = ""
    private var lastSecret = ""

    public init(
        session: SetupSession,
        body: SetupBody,
        pasteboard: any PasteboardClearing = SystemPasteboard()
    ) {
        self.session = session
        self.body = body
        self.pasteboard = pasteboard
    }

    /// didPaste runs as soon as an edit lands in a field: the pasteboard is
    /// cleared when the edit added more than one character — a paste, not a
    /// keystroke (review 2, M3) — before anything else can copy the same
    /// value again.
    public func didPaste(_ field: Field, text: String) {
        let previous = field == .clientID ? lastClientID : lastSecret
        if text.count > previous.count + 1 {
            pasteboard.clearContents()
            pasteClears += 1
        }
        if field == .clientID {
            lastClientID = text
        } else {
            lastSecret = text
        }
    }

    /// windowClosed is the close path (review 2, I4): the person abandoned
    /// setup, so the run ends with the cancelled refusal and the runner stops
    /// waiting.
    public func windowClosed() {
        guard !finished else { return }
        refusal = SetupRefusal.cancelled
        finished = true
    }

    /// isRecoverable tells a refusal the person can fix from the window — a
    /// fresh paste, the client's tags or scope, the owner's confirmation or
    /// the test approval — from one that ends the run.
    public static func isRecoverable(_ refusal: SetupRefusal) -> Bool {
        switch refusal {
        case .badPaste, .notAuthenticated, .overScoped, .tokenFailed, .testDenied, .proofFailed:
            return true
        case .storeFailed, .keysFailed, .stateUnsaved, .epochTooOld, .alreadyConfigured,
             .inProgress, .cancelled:
            return false
        }
    }

    /// setUp runs the real setup session. Every refusal after the secret is
    /// stored has already undone the secret and the keys; this only reports.
    /// A recoverable refusal — a fresh paste, the client's tags or scope, the
    /// owner's confirmation, the test approval — keeps the window up for a
    /// retry; success and every other refusal finish the run (review 2, I4).
    public func setUp() async {
        refusal = nil
        do {
            let keys = try await session.run(body: body, clientID: clientID, secret: secret)
            publicKeys = keys
            message = Self.successMessage
            finished = true
        } catch {
            refusal = error
            finished = !Self.isRecoverable(error)
            message = SetupMessage.text(for: error)
        }
    }
}
