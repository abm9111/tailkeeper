// The host loop (ruling B5): one session per launch over the inherited socket.
// Approve answers hello, writes public_keys (decision D1, ruling C3) or a
// not_configured refusal when it holds none, reads one approve frame and runs
// it while watching for cancel or EOF; setup reads one setup frame and answers
// public_keys or a refused result, under the same cancel reader and a
// fifteen-minute bound. A cancel or an EOF cancels the session task, whose
// reviewer answers .cancelled, and exactly one result frame goes back.

import ApproverCore
import Foundation

/// What runs one approval: ApprovalSession in the executable, a fake in tests.
public protocol ApprovalRunner: Sendable {
    func run(
        sealed: [UInt8],
        explainerModelled: Bool,
        minAssurance: Assurance,
        peerEpoch: Int
    ) async -> ApprovalResult
}

extension ApprovalSession: ApprovalRunner {}

/// What the helper holds to hand Go before it reads a plan (decision D1): the
/// approval public keys setup created, each with its class and 65-byte X9.63
/// point. Empty means the helper has no keys to offer. The executable gives it
/// the saved state; tests give it a fixed list.
public protocol PublicKeysProvider: Sendable {
    func publicKeys() async -> [(KeyClass, [UInt8])]
}

/// What runs one setup: the executable's window-driven session, a fake in
/// tests. The window collects the paste; the host never sees it.
public protocol SetupRunner: Sendable {
    func run(body: SetupBody) async throws(SetupRefusal) -> [(KeyClass, [UInt8])]
}

/// The whole session over the inherited channel. It is a value: the executable
/// makes one and calls one method, and the launch ends when it returns.
public struct HostLoop: Sendable {
    /// A launch that reached the wire and could not speak it exits 65; a result
    /// that was written exits 0.
    public static let wireErrorExitCode: Int32 = 65
    /// How long one cancel watcher blocks before it checks the session again.
    private static let cancelSlice: TimeInterval = 0.05
    /// The longest a setup window may stay open (review 2, I4 host side): the
    /// person has fifteen minutes to finish before the helper cancels the run
    /// and answers the one refused result.
    public static let setupBound: TimeInterval = 15 * 60
    /// The longest an approval may stay open (final F2, task 29): the same
    /// fifteen minutes as setup. A popup that outlives the bound is cancelled,
    /// whose reviewer answers .cancelled, and the notRun result travels — so
    /// the session lock is never held by a popup the person walked away from.
    public static let approveBound: TimeInterval = 15 * 60

    private let channel: FrameChannel
    private let epoch: Int
    private let timeout: TimeInterval
    private let bound: TimeInterval
    private let approveBound: TimeInterval

    public init(
        channel: FrameChannel,
        epoch: Int,
        timeout: TimeInterval = 10,
        approveBound: TimeInterval = HostLoop.approveBound,
        setupBound: TimeInterval = HostLoop.setupBound
    ) {
        self.channel = channel
        self.epoch = epoch
        self.timeout = timeout
        self.approveBound = approveBound
        self.bound = setupBound
    }

    /// approve runs B5's approval shape: hello in and out, public_keys, one
    /// approve frame, one session, one result. Right after the hello answer
    /// the helper writes its public keys, so Go can compare them with its pin
    /// before any plan byte leaves it (decision D1, ruling C3). A helper that
    /// holds none writes one refused not_configured result instead and reads no
    /// approve frame; the launch still exits 0, because a refusal is a result
    /// the peer reads. A public_keys frame that cannot be written, a second
    /// approve frame, any other frame while the session runs, a timeout or an
    /// EOF is a wire error.
    public func approve(with runner: ApprovalRunner, keys: PublicKeysProvider) async -> Int32 {
        do {
            try handshake()
            let held = await keys.publicKeys()
            guard !held.isEmpty else {
                try writeResult(Self.notConfiguredResult)
                return 0
            }
            try channel.write(Messages.publicKeys(held), timeout: timeout)
            let frame = try channel.read(timeout: timeout)
            let body = try Messages.decodeApprove(frame)
            switch await runApproval(body, with: runner, bound: approveBound) {
            case let .result(result):
                try writeResult(result)
                return 0
            case .wire:
                channel.close()
                return Self.wireErrorExitCode
            }
        } catch {
            channel.close()
            return Self.wireErrorExitCode
        }
    }

    /// setup runs B5's setup shape: hello in and out, one setup frame, then
    /// public_keys on success or a refused result. The runner gets the same
    /// reader as approve (review 2, I4 host side): a cancel frame, an EOF or
    /// the setup bound cancels the runner's task, whose window answers the
    /// cancelled refusal, and the one refused result travels back. A refusal
    /// is a result the peer reads, not a launch failure, so the launch still
    /// exits 0. The undo closure runs when the peer vanished after a finished
    /// setup (review 2, M8): the secret and the keys go and the helper is not
    /// configured, so no working write credential is left on a Mac whose
    /// owner never saw the keys.
    public func setup(
        with runner: SetupRunner,
        undo: (@Sendable (String) async -> Void)? = nil
    ) async -> Int32 {
        do {
            try handshake()
            let frame = try channel.read(timeout: timeout)
            let body = try Messages.decodeSetup(frame)
            let box = SetupBox()
            let session = Task {
                let outcome: SetupOutcome
                do {
                    outcome = .keys(try await runner.run(body: body))
                } catch let refusal as SetupRefusal {
                    outcome = .refusal(refusal)
                }
                await box.put(outcome)
                return outcome
            }
            let deadline = Self.monotonic() + bound
            while true {
                if let outcome = await box.take() {
                    session.cancel()
                    _ = try? await session.value
                    return await finishSetup(outcome, body: body, undo: undo)
                }
                if Self.monotonic() >= deadline {
                    return await cancelSetup(session: session, box: box, body: body, undo: undo)
                }
                switch watchForCancel() {
                case .idle:
                    continue
                case .cancelled:
                    return await cancelSetup(session: session, box: box, body: body, undo: undo)
                case .wire:
                    session.cancel()
                    _ = try? await session.value
                    let outcome = await box.take() ?? .refusal(.cancelled)
                    if case .keys = outcome {
                        await undo?(body.tailnetID)
                    }
                    channel.close()
                    return Self.wireErrorExitCode
                }
            }
        } catch {
            channel.close()
            return Self.wireErrorExitCode
        }
    }

    /// cancelSetup ends a setup when Go's cancel or the setup bound wins the
    /// race: if the session finished with keys anyway (e.g. markConfigured
    /// completed during cancellation), it undoes the secret, keys and
    /// configured state before reporting the cancelled refusal (agy review I-1).
    private func cancelSetup(
        session: Task<SetupOutcome, any Error>,
        box: SetupBox,
        body: SetupBody,
        undo: (@Sendable (String) async -> Void)?
    ) async -> Int32 {
        session.cancel()
        _ = try? await session.value
        let outcome = await box.take() ?? .refusal(.cancelled)
        let reported: SetupOutcome
        switch outcome {
        case .keys:
            await undo?(body.tailnetID)
            reported = .refusal(.cancelled)
        case .refusal:
            reported = outcome
        }
        return await finishSetup(reported, body: body, undo: undo)
    }

    /// finishSetup ends one setup: public_keys on success, or the one refused
    /// result for a refusal. A finished setup whose keys never reached Go is
    /// undone (review 2, M8), and a launch that could not write its refusal
    /// is a wire error.
    private func finishSetup(
        _ outcome: SetupOutcome,
        body: SetupBody,
        undo: (@Sendable (String) async -> Void)?
    ) async -> Int32 {
        switch outcome {
        case let .keys(keys):
            do {
                try channel.write(Messages.publicKeys(keys), timeout: timeout)
                return 0
            } catch {
                // The finished setup's keys never reached Go (final re-check
                // G, item 1): the undo runs here too, not only in the loop's
                // EOF branch, so no working write credential is left on a Mac
                // whose owner never saw the public keys.
                await undo?(body.tailnetID)
                channel.close()
                return Self.wireErrorExitCode
            }
        case let .refusal(refusal):
            do {
                try writeResult(Self.setupResult(refusal))
                return 0
            } catch {
                channel.close()
                return Self.wireErrorExitCode
            }
        }
    }

    /// handshake reads the peer's hello, refuses an epoch below this helper's,
    /// and answers with this helper's epoch.
    private func handshake() throws {
        let frame = try channel.read(timeout: timeout)
        let peerEpoch = try Messages.decodeHello(frame)
        guard peerEpoch >= epoch else { throw HostLoopError.wire }
        try channel.write(Messages.hello(epoch: epoch), timeout: timeout)
    }

    /// runApproval races the session against a cancel watcher and the
    /// approve bound (task 29). Whichever ends first decides: a finished
    /// session's result is written, and a cancel, an EOF, a stray frame or
    /// the bound cancels the session and returns its .cancelled notRun (or a
    /// wire error when the channel is gone).
    private func runApproval(_ body: ApproveBody, with runner: ApprovalRunner, bound: TimeInterval) async -> RunOutcome {
        let box = ResultBox()
        let session = Task {
            let result = await runner.run(
                sealed: body.sealed,
                explainerModelled: body.explainerModelled,
                minAssurance: body.minAssurance,
                peerEpoch: body.epoch
            )
            await box.put(result)
            return result
        }
        let deadline = Self.monotonic() + bound
        while true {
            if let result = await box.take() {
                session.cancel()
                _ = await session.value
                return .result(result)
            }
            if Self.monotonic() >= deadline {
                session.cancel()
                return .result(await session.value)
            }
            switch watchForCancel() {
            case .idle:
                continue
            case .cancelled:
                session.cancel()
                return .result(await session.value)
            case .wire:
                session.cancel()
                _ = await session.value
                return .wire
            }
        }
    }

    /// watchForCancel reads one short slice: a cancel frame, a timeout (the
    /// session keeps running), or a wire error.
    private func watchForCancel() -> CancelWatch {
        do {
            let frame = try channel.read(timeout: Self.cancelSlice)
            return frame.kind == .cancel ? .cancelled : .wire
        } catch {
            if case .timeout = error { return .idle }
            return .wire
        }
    }

    private func writeResult(_ result: ApprovalResult) throws {
        try channel.write(Messages.result(result, now: Date()), timeout: timeout)
    }

    /// notConfiguredResult is the one frame an approve launch writes when the
    /// helper holds no public keys: the refusal Go already knows by this name.
    private static let notConfiguredResult = ApprovalResult(
        outcome: .refused(.notConfigured),
        keyClass: nil,
        signature: nil
    )

    /// setupResult turns a setup refusal into the one result frame B5 allows.
    /// Every setup step travels under its own name (ruling C9): Go's closed set
    /// holds one name for each SetupRefusal, so the person is told which step
    /// failed and not only that the helper is not configured.
    private static func setupResult(_ refusal: SetupRefusal) -> ApprovalResult {
        ApprovalResult(outcome: .refused(.setup(refusal)), keyClass: nil, signature: nil)
    }

    /// monotonic is the clock the setup bound runs on: it never steps with
    /// the wall clock, so a time change cannot stretch or cut the window.
    private static func monotonic() -> Double {
        var now = timespec()
        clock_gettime(CLOCK_MONOTONIC, &now)
        return Double(now.tv_sec) + Double(now.tv_nsec) / 1_000_000_000
    }
}

/// Why the loop stopped without writing a result.
private enum HostLoopError: Error {
    case wire
}

private enum RunOutcome {
    case result(ApprovalResult)
    case wire
}

private enum CancelWatch {
    case idle
    case cancelled
    case wire
}

/// The session's result, handed from the child task to the loop's poll.
private actor ResultBox {
    private var result: ApprovalResult?

    func put(_ value: ApprovalResult) {
        result = value
    }

    func take() -> ApprovalResult? {
        result
    }
}

/// How one setup run ended: the keys the window collected, or the refusal it
/// threw.
enum SetupOutcome {
    case keys([(KeyClass, [UInt8])])
    case refusal(SetupRefusal)
}

/// The setup's outcome, handed from the child task to the loop's poll.
private actor SetupBox {
    private var outcome: SetupOutcome?

    func put(_ value: SetupOutcome) {
        outcome = value
    }

    func take() -> SetupOutcome? {
        outcome
    }
}
