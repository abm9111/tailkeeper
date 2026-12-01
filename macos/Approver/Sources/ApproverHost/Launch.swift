// The launch rules (rulings B3 and B4): four argv shapes, descriptor 3 as the
// one inherited socket, and every other descriptor closed — marked
// close-on-exec across exec, and closed outright above the channel for the
// socket launches, which never exec again. The helper never binds, listens or
// accepts; a launch that cannot use what it was given refuses before any
// session starts.

import ApproverCore
import Foundation

/// What one launch does. An empty argv (opened from Finder) and "settings"
/// both show the settings window; "approve" and "setup" are the Go-driven
/// sessions and need the inherited channel.
public enum Mode: Equatable, Sendable {
    case settings
    case approve
    case setup
}

/// Why a launch did not start.
public enum LaunchError: Error, Equatable {
    case usage
    case noChannel
}

/// How a launch is decided and prepared (B4).
public enum Launch {
    /// The one descriptor the channel may arrive on.
    public static let channelDescriptor: Int32 = 3
    /// Both refusals exit 64: the launch was wrong, not the peer.
    public static let refusalExitCode: Int32 = 64

    /// mode maps argv, without argv[0], to the one mode it names. LaunchServices
    /// key-value pairs (`-Apple…`/`-NS…`, appended when an app is opened again
    /// while it is already running) also open settings. Anything else is a
    /// usage error: no other argv shape is accepted.
    public static func mode(_ argv: [String]) throws(LaunchError) -> Mode {
        switch argv {
        case [], ["settings"]:
            return .settings
        case ["approve"]:
            return .approve
        case ["setup"]:
            return .setup
        default:
            if isFinderOpenArguments(argv) {
                return .settings
            }
            throw .usage
        }
    }

    /// isFinderOpenArguments says whether argv is made only of LaunchServices
    /// key-value pairs: an even count whose keys are `-Apple…`/`-NS…` and
    /// whose values are anything (review 3, M10).
    static func isFinderOpenArguments(_ argv: [String]) -> Bool {
        guard !argv.isEmpty, argv.count % 2 == 0 else { return false }
        for (index, argument) in argv.enumerated() where index % 2 == 0 {
            guard argument.hasPrefix("-Apple") || argument.hasPrefix("-NS") else {
                return false
            }
        }
        return true
    }

    /// prepare marks every descriptor except the channel close-on-exec first,
    /// so nothing else survives the launch, then checks the channel, and a
    /// socket launch closes what it inherited above the channel (review 2,
    /// M6) — this helper never execs again, so a mark alone is not enough. A
    /// settings launch needs no channel and returns nil; approve and setup
    /// need a connected AF_UNIX stream socket and refuse anything else.
    public static func prepare(_ mode: Mode) throws(LaunchError) -> FrameChannel? {
        _ = Descriptors.markCloseOnExec(except: [channelDescriptor])
        switch mode {
        case .settings:
            return nil
        case .approve, .setup:
            guard Descriptors.isStreamSocket(channelDescriptor) else { throw .noChannel }
            _ = Descriptors.closeAbove(channelDescriptor)
            return FrameChannel(fd: channelDescriptor)
        }
    }

    /// exitCode is the process status a launch refusal ends with.
    public static func exitCode(_ error: LaunchError) -> Int32 {
        switch error {
        case .usage, .noChannel:
            return refusalExitCode
        }
    }
}
