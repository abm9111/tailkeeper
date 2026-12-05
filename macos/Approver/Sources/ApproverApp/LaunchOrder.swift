// The launch order (review 3, I8): argv to a mode, the inherited channel,
// the Team ID, the epoch move, then the mode's session. Every refusal before
// the session is one line on standard error and the fixed exit code. A
// failed epoch move stops approve and setup, but still opens settings,
// whose Remove and kill switch work on the settings the current epoch
// already has (review 1, M-8) — one line says the move did not finish.

import ApproverCore
import ApproverHost
import Foundation

@MainActor
public enum LaunchOrder {
    /// The session a prepared launch runs: the mode, the channel it
    /// inherited (nil for settings) and the Team ID. The live wiring runs
    /// the mode's adapters; a test records the call.
    public typealias Session = @MainActor (Mode, FrameChannel?, String) async -> Int32

    /// The one line each refusal prints on standard error.
    public static let usageLine = "usage: approver [settings|approve|setup]\n"
    public static let missingChannelLine = "approver: the inherited channel is missing\n"
    public static let unsignedLine = "this copy of the helper is not signed for use\n"
    public static let moveFailedLine =
        "approver: the saved settings could not be moved to this epoch; the settings window still opens\n"

    /// run performs the order and returns the process's exit code.
    public static func run(
        argv: [String],
        entitlements: EntitlementReading,
        prepare: (Mode) throws -> FrameChannel?,
        epochMove: (String) async throws -> Void,
        session: Session,
        note: (String) -> Void = { FileHandle.standardError.write(Data($0.utf8)) }
    ) async -> Int32 {
        let mode: Mode
        do {
            mode = try Launch.mode(argv)
        } catch {
            note(usageLine)
            return Launch.exitCode(.usage)
        }
        let channel: FrameChannel?
        do {
            channel = try prepare(mode)
        } catch {
            note(missingChannelLine)
            return Launch.exitCode(.noChannel)
        }
        let teamID: String
        do {
            teamID = try TeamID.read(with: entitlements)
        } catch {
            note(unsignedLine)
            return 66
        }
        do {
            try await epochMove(teamID)
        } catch {
            note(moveFailedLine)
            switch mode {
            case .settings:
                break
            case .approve, .setup:
                return 1
            }
        }
        return await session(mode, channel, teamID)
    }
}
