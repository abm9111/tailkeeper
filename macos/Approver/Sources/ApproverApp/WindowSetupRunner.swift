// The setup window's runner (ruling B5): the window collects the paste and
// drives the real SetupSession; the runner waits on the model's finished
// state — a recoverable refusal keeps the window up for a retry, so the
// message alone cannot say when the run is over (review 2, I4 window side)
// — and hands the loop the public keys or the refusal the run ended with.

import AppKit
import ApproverCore
import ApproverHost
import ApproverUI
import Foundation

/// What the runner waits on (task 15): the model's finished flag, its
/// refusal, its public keys, and the cancel path (review 4, D-I1). SetupModel
/// is the live value; a test injects a fake, so the wait itself is tested
/// without a window.
@MainActor
public protocol SetupWindowModeling: AnyObject, Sendable {
    var finished: Bool { get }
    var refusal: SetupRefusal? { get }
    var publicKeys: [(KeyClass, [UInt8])] { get }
    /// The host's cancel path: cancel the run the model owns and wait for
    /// its undo (review 4, D-I1).
    func cancelRunning() async
}

extension SetupModel: SetupWindowModeling {}

@MainActor
public final class WindowSetupRunner: SetupRunner {
    /// How often the runner looks whether the window finished.
    static let pollNanoseconds: UInt64 = 50_000_000

    private let session: SetupSession
    /// The app delegate of a setup launch (final F2, I-1): a termination
    /// request routes to the model's own close path instead of ending the
    /// launch.
    private let termination: (any TerminationRouting)?
    private(set) var controller: SetupWindowController?

    public init(session: SetupSession, termination: (any TerminationRouting)? = nil) {
        self.session = session
        self.termination = termination
    }

    public func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        let model = SetupModel(session: session, body: body)
        let controller = SetupWindowController(model: model)
        self.controller = controller
        // ⌘Q routes to the model's own close path (final F2, I-1): the owned
        // run is cancelled, its undo is awaited, and the launch is not
        // terminated.
        termination?.route {
            model.beginClosing()
            Task { await model.windowClosed() }
        }
        // The window controller activates the app when the window is shown
        // (review 4, D-I5): the helper is exec'd without window-server focus.
        controller.showWindow(nil)
        return try await Self.awaitModel(model)
    }

    /// awaitModel is the wait the window's runner does: the model's finished
    /// state, not its message — a recoverable refusal leaves the window up
    /// with its message shown, and only finished says the run is over. A
    /// cancelled task — Go's cancel, the EOF or the setup bound — cancels the
    /// model's owned run and waits for its undo before it answers the
    /// cancelled refusal, so the host loop writes its refused result only
    /// after the stored secret and the keys are gone (review 4, D-I1).
    static func awaitModel(_ model: any SetupWindowModeling) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        while !model.finished {
            if Task.isCancelled {
                await model.cancelRunning()
                if model.finished, model.refusal == nil {
                    return model.publicKeys
                }
                throw SetupRefusal.cancelled
            }
            try? await Task.sleep(nanoseconds: pollNanoseconds)
        }
        if let refusal = model.refusal {
            throw refusal
        }
        return model.publicKeys
    }
}
