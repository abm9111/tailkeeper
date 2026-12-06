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
import Security

/// The Secure Enclave signer as setup's KeyMaker (ruling B7).
extension SecureEnclaveSigner: KeyMaker {
    /// createKeys honours the session's flag (review 3, M9): key B is created
    /// only when the session believes biometry is usable, and the signer
    /// refuses to create a key the Mac cannot use, whatever the session
    /// believes.
    public func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        try createKeys(biometryAvailable: biometric)
    }

    /// deleteKeys is KeyMaker's removal, which reports a failed deletion
    /// (final review F1, M5): a status that is neither success nor "already
    /// gone" throws, so setup's undo can tell the owner Remove is needed.
    public func deleteKeys() throws {
        for (_, status) in deleteKeys() as [KeyClass: OSStatus] {
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw EnclaveError.status(status)
            }
        }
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

/// Ends the helper when the person closes its last window, and lets the
/// settings body await that termination (review 4, D-C1): the body awaits
/// inside the loop the top level runs, so the launch does not end under the
/// open window.
final class ApproverAppDelegate: NSObject, NSApplicationDelegate {
    private var termination: CheckedContinuation<Void, Never>?

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    /// applicationWillTerminate resumes the awaiting body: the launch then
    /// returns and the process ends with its code.
    func applicationWillTerminate(_ notification: Notification) {
        termination?.resume()
        termination = nil
    }

    /// awaitTermination suspends the caller until the app terminates.
    func awaitTermination() async {
        await withCheckedContinuation { continuation in
            self.termination = continuation
        }
    }
}

/// One session per launch, over the live adapters (rulings B5 and B12). The
/// modes are bodies under the loop the top level runs (review 4, D-C1): each
/// awaits its one session and returns the exit code the launch ends with;
/// none of them touches the loop.
@MainActor
enum Wiring {
    /// runApprove is the approve mode's body: the session lock, the live
    /// adapters, the host loop, exit 0 or 65.
    static func runApprove(channel: FrameChannel?, teamID: String, paths: LockPaths) async -> Int32 {
        guard let channel else {
            return Launch.exitCode(.noChannel)
        }
        return await approveSession(channel: channel, teamID: teamID, paths: paths)
    }

    /// runSetup is the setup mode's body. The undo closure runs when Go
    /// vanished after a finished setup (review 2, M8): the secret and the
    /// keys go and the helper is not configured.
    static func runSetup(channel: FrameChannel?, teamID: String, paths: LockPaths) async -> Int32 {
        guard let channel else {
            return Launch.exitCode(.noChannel)
        }
        return await setupSession(channel: channel, teamID: teamID, paths: paths)
    }

    /// liveState is the one state store the setup and approve launches share:
    /// setup writes the public keys into it and approve reads them back, so
    /// both build it here and neither can name another Keychain item (decision
    /// D1). Settings reads the same item through its own lock path.
    private static func liveState(teamID: String, paths: LockPaths) -> KeychainStateStore {
        KeychainStateStore(teamID: teamID, lockFile: paths.state)
    }

    /// approveSession is one approve launch: the session lock, the live
    /// adapters, the host loop, exit 0 or 65. ⌘Q routes to the popup's own
    /// close path (final F2, I-1): the routed performClose answers deny the
    /// same way a click on the window's close button does, and the
    /// termination itself is cancelled.
    private static func approveSession(channel: FrameChannel, teamID: String, paths: LockPaths) async -> Int32 {
        let outcome = await SessionGate.admit(channel: channel, lockPath: paths.session)
        guard case .admitted(let lock) = outcome else {
            // A held lock answers its one busy result and the launch ends 0
            // (review 2, I2); a lock that cannot open is not busy: the launch
            // ends 70 with a line on standard error (task 25) — never 0.
            if case .busy = outcome {
                return 0
            }
            return SessionGate.openFailedExitCode
        }
        defer { lock.release() }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = liveState(teamID: teamID, paths: paths)
        let reviewer = ReviewWindowController(touchIDAvailable: auth.touchIDAvailable)
        let router = TerminationRouter()
        let session = ApprovalSession(
            auth: auth,
            reviewer: reviewer,
            signer: signer,
            secrets: KeychainSecretStore(teamID: teamID),
            state: state,
            tailscale: TailscaleClient(transport: URLSessionTransport()),
            clock: SystemClock()
        )
        // The Quit route lives in ApproverApp (final re-check G, item 3;
        // agy review I-3), so a test installs and drives exactly this seam.
        let quitRunner = ApproveQuitRoute.install(router: router, reviewer: reviewer, wrapping: session)
        let loop = HostLoop(channel: channel, epoch: securityEpoch)
        let code = await loop.approve(with: quitRunner, keys: StatePublicKeys(state: state))
        withExtendedLifetime(router) {}
        return code
    }

    /// setupSession is one setup launch, and its undo closure removes the
    /// secret, deletes the keys it created and clears configured, so no
    /// working write credential is left on a Mac whose owner never saw the
    /// keys.
    private static func setupSession(channel: FrameChannel, teamID: String, paths: LockPaths) async -> Int32 {
        let outcome = await SessionGate.admit(channel: channel, lockPath: paths.session)
        guard case .admitted(let lock) = outcome else {
            // A held lock answers its one busy result and the launch ends 0
            // (review 2, I2); a lock that cannot open is not busy: the launch
            // ends 70 with a line on standard error (task 25) — never 0.
            if case .busy = outcome {
                return 0
            }
            return SessionGate.openFailedExitCode
        }
        defer { lock.release() }
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: teamID, box: box, evaluator: SystemPolicyEvaluator())
        let signer = SecureEnclaveSigner(teamID: teamID, box: box)
        let state = liveState(teamID: teamID, paths: paths)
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
            // The clear goes through the state store's update, never a load
            // then a save (VIGIL DATA-001): a settings kill switch toggled
            // while the undo runs is kept, not reverted.
            // The public keys setup stored name the keys deleted just above,
            // so they go in the same update (decision D1).
            try? await state.update {
                $0.configured = false
                $0.publicKeys = []
            }
        }
        // ⌘Q routes to the model's own close path (final F2, I-1): the
        // router is the launch's application delegate and the runner gives
        // it the model once the window exists.
        let router = TerminationRouter()
        NSApplication.shared.delegate = router
        let loop = HostLoop(channel: channel, epoch: securityEpoch)
        return await loop.setup(with: WindowSetupRunner(session: session, termination: router), undo: undo)
    }

    /// runSettings shows the settings window and awaits the app's
    /// termination: the person closing the last window ends the app
    /// (applicationShouldTerminateAfterLastWindowClosed), the body returns
    /// 0, and the launch ends with it. It runs no loop of its own — the top
    /// level runs the one loop every mode lives under (review 4, D-C1).
    static func runSettings(teamID: String, lockPath: String) async -> Int32 {
        let app = NSApplication.shared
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
        let model = SettingsModel(
            session: session,
            probeTouchID: { auth.touchIDAvailable },
            confirm: Self.confirmWarning
        )
        let controller = SettingsWindowController(model: model)
        await controller.show()
        app.activate()
        await delegate.awaitTermination()
        return Int32(0)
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
