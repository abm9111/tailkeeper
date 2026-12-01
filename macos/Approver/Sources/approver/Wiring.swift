// The live object graph (rulings B3, B5, B7 and B12): the executable wires
// the platform adapters to the core sessions, reads this copy's Team ID from
// its own entitlements, and runs one mode. Every window touch happens on the
// main actor; the host loop calls in from a nonisolated task and hops.

import AppKit
import ApproverCore
import ApproverHost
import ApproverPlatform
import ApproverUI
import Foundation
import Security

/// Why the executable refused to start. The error carries no value: the Team
/// ID is never part of a message, a log line or an exit status.
enum WiringError: Error {
    case teamID
    case lockPath
}

/// The Team ID the executable was signed with (ruling B12), read from its own
/// entitlements through the security task. A build that carries none is not
/// signed for use, and the caller exits 66.
enum TeamID {
    static let entitlementName = "com.apple.developer.team-identifier"

    static func read() throws -> String {
        guard let task = SecTaskCreateFromSelf(nil) else {
            throw WiringError.teamID
        }
        guard let value = SecTaskCopyValueForEntitlement(task, entitlementName as CFString, nil) as? String,
              !value.isEmpty else {
            throw WiringError.teamID
        }
        return value
    }
}

/// The Secure Enclave signer as setup's KeyMaker (ruling B7).
extension SecureEnclaveSigner: KeyMaker {
    /// createKeys creates key P always and key B when this Mac can evaluate
    /// biometrics, which is the same check the session's flag is built from:
    /// the signer refuses to create a key the Mac cannot use, whatever the
    /// session believes, and creates key B the session did not expect when
    /// biometry exists but key B was not there yet.
    public func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        _ = biometric
        return try createKeys()
    }

    /// deleteKeys is KeyMaker's removal, which reports nothing: the remover
    /// uses the reported form, setup's undo does not need the statuses.
    public func deleteKeys() {
        _ = deleteKeys() as [KeyClass: OSStatus]
    }
}

/// The Keychain secret store as setup's SecretWriter (ruling B7).
extension KeychainSecretStore: SecretWriter {}

/// The system clock every limit and ledger time comes from.
struct SystemClock: ApproverCore.Clock {
    func now() -> Date {
        Date()
    }
}

/// Ends the helper when the person closes its last window.
final class ApproverAppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }
}

/// One session per launch, over the live adapters (rulings B5 and B12).
@MainActor
enum Wiring {
    /// The lock file in the sandbox container's Application Support (ruling
    /// B12); the state store creates it 0600 when it first locks it.
    static func lockFilePath() throws -> String {
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        guard let support else {
            throw WiringError.lockPath
        }
        return support.appendingPathComponent("state.lock").path
    }

    static func runApprove(channel: FrameChannel?, teamID: String) async -> Int32 {
        guard let channel else {
            return Launch.refusalExitCode
        }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = try? KeychainStateStore(teamID: teamID, lockFile: lockFilePath())
        guard let state else {
            return Launch.refusalExitCode
        }
        let session = ApprovalSession(
            auth: auth,
            reviewer: ReviewWindowController(touchIDAvailable: auth.touchIDAvailable),
            signer: signer,
            secrets: KeychainSecretStore(teamID: teamID),
            state: state,
            tailscale: TailscaleClient(transport: URLSessionTransport()),
            clock: SystemClock()
        )
        let loop = HostLoop(channel: channel, epoch: securityEpoch)
        return await loop.approve(with: session)
    }

    static func runSetup(channel: FrameChannel?, teamID: String) async -> Int32 {
        guard let channel else {
            return Launch.refusalExitCode
        }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = try? KeychainStateStore(teamID: teamID, lockFile: lockFilePath())
        guard let state else {
            return Launch.refusalExitCode
        }
        let secrets = KeychainSecretStore(teamID: teamID)
        let session = SetupSession(
            owner: auth,
            auth: auth,
            signer: signer,
            keys: signer,
            secrets: secrets,
            state: state,
            tailscale: TailscaleClient(transport: URLSessionTransport())
        )
        let loop = HostLoop(channel: channel, epoch: securityEpoch)
        return await loop.setup(with: WindowSetupRunner(session: session))
    }

    /// runSettings shows the settings window and runs the app until the person
    /// closes it. It never returns: the app's termination ends the process.
    static func runSettings(teamID: String) -> Never {
        let app = NSApplication.shared
        // The delegate is held for the app's whole life: NSApplication's
        // delegate reference is weak.
        let delegate = ApproverAppDelegate()
        app.delegate = delegate
        let state = try? KeychainStateStore(teamID: teamID, lockFile: lockFilePath())
        guard let state else {
            FileHandle.standardError.write(Data("approver: the saved settings are unavailable\n".utf8))
            exit(Int32(1))
        }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let session = SettingsSession(
            owner: auth,
            state: state,
            remover: LiveRemover(secrets: KeychainSecretStore(teamID: teamID), signer: signer)
        )
        let model = SettingsModel(session: session, confirm: Self.confirmWarning)
        let controller = SettingsWindowController(model: model)
        Task {
            await controller.show()
            app.activate()
        }
        app.run()
        exit(Int32(0))
    }

    /// confirmWarning is the settings window's dialog before the opt-in is
    /// turned on: the R3 threat line, shown before any session call.
    private static func confirmWarning(_ warning: String) -> Bool {
        let alert = NSAlert()
        alert.messageText = SettingsModel.optInToggleTitle
        alert.informativeText = warning
        alert.addButton(withTitle: "Turn on")
        alert.addButton(withTitle: "Cancel")
        alert.alertStyle = .warning
        return alert.runModal() == .alertFirstButtonReturn
    }
}

/// The setup window's runner (ruling B5): the window collects the paste and
/// drives the real SetupSession; the runner waits on the model's finished
/// state — a recoverable refusal keeps the window up for a retry, so the
/// message alone cannot say when the run is over (review 2, I4 window side)
/// — and hands the loop the public keys or the refusal the run ended with.
@MainActor
final class WindowSetupRunner: SetupRunner {
    /// How often the runner looks whether the window finished.
    private static let pollNanoseconds: UInt64 = 50_000_000

    private let session: SetupSession
    private var controller: SetupWindowController?

    init(session: SetupSession) {
        self.session = session
    }

    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        let model = SetupModel(session: session, body: body)
        let controller = SetupWindowController(model: model)
        self.controller = controller
        controller.showWindow(nil)
        NSApplication.shared.activate()
        while !model.finished {
            if Task.isCancelled {
                // The run was cancelled before the window finished: the
                // cancelled refusal travels, and the host loop writes the one
                // refused result.
                throw SetupRefusal.cancelled
            }
            try? await Task.sleep(nanoseconds: Self.pollNanoseconds)
        }
        if let refusal = model.refusal {
            throw refusal
        }
        return model.publicKeys
    }
}
