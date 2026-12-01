// The helper's entry point (rulings B4 and B12): the launch order in
// ApproverApp decides the mode, prepares the inherited channel, reads the
// Team ID, runs the epoch move, and then the one session of this launch runs
// under the app's event loop. This file keeps only the live wiring: the real
// entitlement reader, the real Keychain migration and the per-mode live
// adapters. A refusal before any session is a plain line on standard error
// and one of the fixed exit codes.

import AppKit
import ApproverApp
import ApproverCore
import ApproverHost
import ApproverPlatform
import ApproverUI
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())

#if APPROVER_ACCEPTANCE
if let code = await Acceptance.exitCode(for: arguments) {
    exit(code)
}
#endif

let paths: LockPaths
do {
    paths = try LockPaths()
} catch {
    FileHandle.standardError.write(Data("approver: this Mac has no Application Support folder for tailkeeper\n".utf8))
    exit(1)
}

let exitCode = await LaunchOrder.run(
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
            Wiring.runSettings(teamID: teamID, lockPath: paths.state)
        case .approve:
            Wiring.runApprove(channel: channel, teamID: teamID, paths: paths)
        case .setup:
            Wiring.runSetup(channel: channel, teamID: teamID, paths: paths)
        }
    }
)
exit(exitCode)
