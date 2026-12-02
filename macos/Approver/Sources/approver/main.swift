// The helper's entry point (rulings B4 and B12, review 4's D-C1, review 5's
// Check 1): the launch composition — the activation policy, the minimal
// menu, the launch order under the application's loop, and the run itself —
// lives in ApproverApp's HelperMain, where the tests drive it with a fake
// application and an epoch move that suspends. This file keeps only the
// live wiring: the real entitlement reader, the real Keychain migration and
// the per-mode live adapters. A refusal before any session is a plain line
// on standard error and one of the fixed exit codes.

import AppKit
import ApproverApp
import ApproverCore
import ApproverHost
import ApproverPlatform
import ApproverUI
import Foundation

let arguments = Array(CommandLine.arguments.dropFirst())

HelperMain.run(
    arguments: arguments,
    wiring: HelperMain.Wiring(
        body: { argv in
            #if APPROVER_ACCEPTANCE
            if Acceptance.isProbe(argv) {
                return { await Acceptance.exitCode(for: argv) ?? 1 }
            }
            #endif
            let paths: LockPaths
            do {
                paths = try LockPaths()
            } catch {
                return nil
            }
            // The launch-time check that this Mac can actually provide the
            // locks the mode needs (task 25, final F2 M-2): approve and setup
            // must find both lock files openable — a lock that cannot be
            // opened ends the launch with 70 and one line on standard error,
            // never 0, or the peer cannot tell the failure from a finished
            // session. Settings takes no session lock, so only the state
            // lock is probed for it, and an unknown argv (refused by the
            // launch order with 64) needs no lock it would never take.
            guard LockFiles.canOpen(LockFiles.requiredLocks(for: try? Launch.mode(argv)), in: paths) else {
                FileHandle.standardError.write(Data(LockFiles.openFailedLine.utf8))
                return { LockFiles.openFailedExitCode }
            }
            return {
                await LaunchOrder.run(
                    argv: argv,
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
                )
            }
        },
        accessory: { argv in
            #if APPROVER_ACCEPTANCE
            return Acceptance.isProbe(argv)
            #else
            return false
            #endif
        },
        finish: { exit($0) }
    ),
    application: LiveApplication()
)
