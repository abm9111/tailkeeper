// The live object graph (rulings B3, B5, B7 and B12): the executable wires
// the platform adapters to the core sessions and runs one mode under the
// app's event loop. The testable wiring — the Team ID, the lock paths, the
// session lock, the menu, the event loop, the launch order and the setup
// window's runner — lives in ApproverApp; this file keeps only the live
// adapters. Every window touch happens on the main actor; the host loop
// calls in from a nonisolated task and hops.

import AppKit
import ApproverApp
import ApproverCore
import ApproverHost
import ApproverPlatform
import ApproverUI
import Foundation

/// The Secure Enclave signer as setup's KeyMaker (ruling B7).
extension SecureEnclaveSigner: KeyMaker {
    /// createKeys honours the session's flag (review 3, M9): key B is created
    /// only when the session believes biometry is usable, and the signer
    /// refuses to create a key the Mac cannot use, whatever the session
    /// believes.
    public func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        try createKeys(biometryAvailable: biometric)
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
    /// runApprove is the approve mode under the event loop (review 2, C1):
    /// the popup lives only while NSApplication is running, and the loop's
    /// finish ends the process with the session's code. It never returns.
    static func runApprove(channel: FrameChannel?, teamID: String, paths: LockPaths) -> Never {
        guard let channel else {
            exit(Launch.exitCode(.noChannel))
        }
        AppLoop.run(
            policy: .accessory,
            delegate: nil,
            background: {
                await approveSession(channel: channel, teamID: teamID, paths: paths)
            }
        )
        exit(Launch.exitCode(.noChannel))
    }

    /// runSetup is the setup mode under the event loop, and never returns
    /// either. The undo closure runs when Go vanished after a finished setup
    /// (review 2, M8): the secret and the keys go and the helper is not
    /// configured.
    static func runSetup(channel: FrameChannel?, teamID: String, paths: LockPaths) -> Never {
        guard let channel else {
            exit(Launch.exitCode(.noChannel))
        }
        AppLoop.run(
            policy: .accessory,
            delegate: nil,
            background: {
                await setupSession(channel: channel, teamID: teamID, paths: paths)
            }
        )
        exit(Launch.exitCode(.noChannel))
    }

    /// approveSession is one approve launch: the session lock, the live
    /// adapters, the host loop, exit 0 or 65.
    private static func approveSession(channel: FrameChannel, teamID: String, paths: LockPaths) async -> Int32 {
        guard let lock = await SessionGate.admit(channel: channel, lockPath: paths.session) else {
            return 0
        }
        defer { lock.release() }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = KeychainStateStore(teamID: teamID, lockFile: paths.state)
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

    /// setupSession is one setup launch, and its undo closure removes the
    /// secret, deletes the keys it created and clears configured, so no
    /// working write credential is left on a Mac whose owner never saw the
    /// keys.
    private static func setupSession(channel: FrameChannel, teamID: String, paths: LockPaths) async -> Int32 {
        guard let lock = await SessionGate.admit(channel: channel, lockPath: paths.session) else {
            return 0
        }
        defer { lock.release() }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = KeychainStateStore(teamID: teamID, lockFile: paths.state)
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
        let undo: @Sendable (String) async -> Void = { tailnetID in
            try? await secrets.remove(tailnetID: tailnetID)
            _ = signer.deleteKeys() as [KeyClass: OSStatus]
            if var helper = try? await state.load() {
                helper.configured = false
                try? await state.save(helper)
            }
        }
        let loop = HostLoop(channel: channel, epoch: securityEpoch)
        return await loop.setup(with: WindowSetupRunner(session: session), undo: undo)
    }

    /// runSettings shows the settings window and runs the app until the person
    /// closes it. It never returns: the app's termination ends the process.
    static func runSettings(teamID: String, lockPath: String) -> Never {
        let app = NSApplication.shared
        HelperMenu.install(in: app)
        // The delegate is held for the app's whole life: NSApplication's
        // delegate reference is weak.
        let delegate = ApproverAppDelegate()
        app.delegate = delegate
        let state = KeychainStateStore(teamID: teamID, lockFile: lockPath)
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
