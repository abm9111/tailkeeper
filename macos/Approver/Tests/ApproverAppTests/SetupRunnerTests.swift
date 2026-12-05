// The setup window's runner wait (task 15 and review 2, I4): the runner
// waits on the model's finished state, never on its message — a recoverable
// refusal keeps the window up with its message shown — and a cancelled task
// answers the cancelled refusal. The model is a fake, so no test builds a
// window.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverApp

@MainActor
private final class FakeSetupModel: SetupWindowModeling {
    var finished = false
    var refusal: SetupRefusal?
    var publicKeys: [(KeyClass, [UInt8])] = []
    private(set) var cancelRunningCalls = 0

    func cancelRunning() async {
        cancelRunningCalls += 1
    }
}

/// UndoingSetupModel stands in for a window model that owns a running setup:
/// startRun parks a task that, on cancellation, performs the session's undo
/// (100 ms here, so a runner that answers before the undo finished is seen),
/// and cancelRunning cancels and waits for it — the shape the fix gives the
/// real SetupModel (review 4, D-I1).
@MainActor
private final class UndoingSetupModel: SetupWindowModeling {
    var finished = false
    var refusal: SetupRefusal?
    var publicKeys: [(KeyClass, [UInt8])] = []
    private(set) var undoDone = false
    private var running: Task<Void, Never>?

    func startRun() {
        running = Task {
            let deadline = Date().addingTimeInterval(5)
            while !Task.isCancelled, Date() < deadline {
                try? await Task.sleep(nanoseconds: 5_000_000)
            }
            try? await Task.sleep(nanoseconds: 100_000_000)
            undoDone = true
        }
    }

    func cancelRunning() async {
        running?.cancel()
        await running?.value
    }
}

/// FinishingOnCancelModel stands in for a setup whose markConfigured finished
/// just as the host's cancel arrived: cancelRunning waits for the run, which
/// sets finished = true, refusal = nil, and publicKeys.
@MainActor
private final class FinishingOnCancelModel: SetupWindowModeling {
    var finished = false
    var refusal: SetupRefusal?
    var publicKeys: [(KeyClass, [UInt8])] = []
    private let point: [UInt8]

    init(point: [UInt8]) {
        self.point = point
    }

    func cancelRunning() async {
        publicKeys = [(.passcode, point)]
        refusal = nil
        finished = true
    }
}

@MainActor
private final class CompletionBox {
    var done = false
}

@MainActor
final class SetupRunnerTests: XCTestCase {
    private static let passcodePoint = [UInt8](repeating: 0x04, count: 65)

    func testTheRunnerReturnsThePublicKeysWhenTheModelFinishes() async throws {
        let model = FakeSetupModel()
        model.finished = true
        model.publicKeys = [(.passcode, Self.passcodePoint)]

        let keys = try await WindowSetupRunner.awaitModel(model)
        XCTAssertEqual(keys.map { $0.0 }, [.passcode], "the runner lost the finished run's key class")
        XCTAssertEqual(keys.map { $0.1 }, [Self.passcodePoint], "the runner lost the finished run's keys")
    }

    func testTheRunnerWaitsForFinishedAndNotForTheMessage() async throws {
        let model = FakeSetupModel()
        let completion = CompletionBox()
        // A recoverable refusal: its message is already on the screen, but
        // the window stays up for a retry, so the runner must keep waiting.
        model.refusal = SetupRefusal.badPaste

        let task = Task {
            defer { completion.done = true }
            _ = try await WindowSetupRunner.awaitModel(model)
        }
        try await Task.sleep(nanoseconds: 120_000_000)
        XCTAssertFalse(completion.done, "the runner stopped on the message while the window was still up")

        model.finished = true
        do {
            _ = try await task.value
            XCTFail("a finished run with a refusal returned keys")
        } catch {
            XCTAssertEqual(error as? SetupRefusal, .badPaste, "the runner lost the refusal the run ended with")
        }
    }

    func testACancelledWaitAnswersTheCancelledRefusal() async throws {
        let model = FakeSetupModel()
        let task = Task {
            try await WindowSetupRunner.awaitModel(model)
        }
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("a cancelled wait returned keys")
        } catch {
            XCTAssertEqual(error as? SetupRefusal, .cancelled, "a cancelled wait did not answer cancelled")
        }
    }

    /// Review 4, D-I1, host side: the host's cancel reaches the model's owned
    /// run through cancelRunning, and the runner waits for the undo before it
    /// answers the cancelled refusal — the undo (100 ms in the fake) must be
    /// done when the throw is observed.
    @MainActor
    func testHostCancelDuringSetupUndoes() async throws {
        let model = UndoingSetupModel()
        model.startRun()

        let waited = Task { try await WindowSetupRunner.awaitModel(model) }
        try await Task.sleep(nanoseconds: 50_000_000)
        waited.cancel()

        do {
            _ = try await waited.value
            XCTFail("a cancelled host wait returned keys")
        } catch {
            XCTAssertEqual(error as? SetupRefusal, .cancelled, "the host's cancel did not answer the cancelled refusal")
        }
        XCTAssertTrue(model.undoDone, "the runner answered before the model's undo finished")
    }

    /// Agy review I-1: if the session finished markConfigured with keys and no
    /// refusal while cancelRunning waited for it, awaitModel returns the keys
    /// instead of throwing cancelled and stranding configured = true.
    @MainActor
    func testAwaitModelReturnsKeysWhenSessionFinishesDuringCancel() async throws {
        let model = FinishingOnCancelModel(point: Self.passcodePoint)
        let waited = Task { try await WindowSetupRunner.awaitModel(model) }
        try await Task.sleep(nanoseconds: 20_000_000)
        waited.cancel()

        let keys = try await waited.value
        XCTAssertEqual(keys.map { $0.0 }, [.passcode], "awaitModel dropped the finished run's key class")
        XCTAssertEqual(keys.map { $0.1 }, [Self.passcodePoint], "awaitModel dropped the finished run's keys")
    }
}
