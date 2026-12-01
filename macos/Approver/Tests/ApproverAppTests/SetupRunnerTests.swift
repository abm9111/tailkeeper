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
            try await WindowSetupRunner.awaitModel(model)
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
}
