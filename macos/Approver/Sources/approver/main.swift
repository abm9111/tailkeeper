// The helper's entry point (rulings B4 and B12, review 4, D-C1): top-level
// synchronous code. The launch order — argv, the inherited channel, the Team
// ID, the epoch move, the one session — runs in a main-actor task, and the
// top level then sets the activation policy, installs the minimal menu, and
// runs the application whose loop services the task: the mode's body starts
// no matter how the epoch move suspends, which the old await-first shape
// could never do (review 4's probe: no output, still running after 16 s).
// This file keeps only the live wiring: the real entitlement reader, the
// real Keychain migration and the per-mode live adapters. A refusal before
// any session is a plain line on standard error and one of the fixed exit
// codes.

import AppKit
import ApproverApp
import ApproverCore
import ApproverHost
import ApproverPlatform
import ApproverUI
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())

let app = NSApplication.shared

#if APPROVER_ACCEPTANCE
if Acceptance.isProbe(arguments) {
    app.setActivationPolicy(.accessory)
    HelperMenu.install(in: app)
    AppLoop.start {
        await Acceptance.exitCode(for: arguments) ?? 1
    }
    app.run()
    exit(0)
}
#endif

let paths: LockPaths
do {
    paths = try LockPaths()
} catch {
    FileHandle.standardError.write(Data("approver: this Mac has no Application Support folder for tailkeeper\n".utf8))
    exit(1)
}

if let mode = (try? Launch.mode(arguments)) ?? nil, let policy = AppLoop.policy(for: mode) {
    app.setActivationPolicy(policy)
}
HelperMenu.install(in: app)

AppLoop.start {
    exit(await LaunchOrder.run(
        argv: arguments,
        entitlements: SecurityTaskEntitlements(),
        prepare: { try Launch.prepare($0) },
        epochMove: { teamID in
            let lock = stateUpdateLock(path: paths.state)
            _ = try await EpochMigration.run(
                api: .live,
                keys: .live,
                teamID: teamID,
                epoch: securityEpoch,
                lock: lock
            )
        },
        session: { mode, channel, teamID in
            switch mode {
            case .settings:
                return await Wiring.runSettings(teamID: teamID, lockPath: paths.state)
            case .approve:
                return await Wiring.runApprove(channel: channel, teamID: teamID, paths: paths)
            case .setup:
                return await Wiring.runSetup(channel: channel, teamID: teamID, paths: paths)
            }
        }
    ))
}
app.run()
