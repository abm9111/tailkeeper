// The helper's entry point (rulings B4 and B12): argv decides the mode, the
// launch is prepared, the Team ID is read, the epoch move runs, and then the
// one session of this launch runs. A refusal before any session is a plain
// line on standard error and one of the fixed exit codes.

import AppKit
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

let mode: Mode
do {
    mode = try Launch.mode(arguments)
} catch {
    FileHandle.standardError.write(Data("usage: approver [settings|approve|setup]\n".utf8))
    exit(Launch.exitCode(.usage))
}

let channel: FrameChannel?
do {
    channel = try Launch.prepare(mode)
} catch {
    FileHandle.standardError.write(Data("approver: the inherited channel is missing\n".utf8))
    exit(Launch.exitCode(.noChannel))
}

let teamID: String
do {
    teamID = try TeamID.read()
} catch {
    FileHandle.standardError.write(Data("this copy of the helper is not signed for use\n".utf8))
    exit(66)
}

do {
    let lock = stateUpdateLock(path: try await Wiring.lockFilePath())
    _ = try await EpochMigration.run(
        api: .live,
        keys: .live,
        teamID: teamID,
        epoch: securityEpoch,
        lock: lock
    )
} catch {
    FileHandle.standardError.write(Data("approver: the saved settings could not be moved to this epoch\n".utf8))
    exit(1)
}

switch mode {
case .settings:
    Wiring.runSettings(teamID: teamID)
case .approve:
    exit(await Wiring.runApprove(channel: channel, teamID: teamID))
case .setup:
    exit(await Wiring.runSetup(channel: channel, teamID: teamID))
}
