// The setup window's model (ruling B7 and R4). Every SetupRefusal has one
// plain message, and a paste landing in either field clears the pasteboard at
// once through the injected pasteboard protocol.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverUI

private struct SetupUIOwner: OwnerAuthenticator {
    func authenticateOwner(reason: String) async throws {}
}

private struct SetupUIAuthenticator: Authenticator {
    var touchIDAvailable: Bool { false }

    func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        .passcode
    }
}

private struct SetupUISigner: Signer {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        [0x30, 0x01]
    }
}

private struct SetupUIKeyMaker: KeyMaker {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        [(KeyClass.passcode, [UInt8](repeating: 0x04, count: 65))]
    }

    func deleteKeys() {}
}

private actor SetupUIWriter: SecretWriter {
    func store(tailnetID: String, clientID: String, secret: String) async throws {}
    func remove(tailnetID: String) async throws {}
}

private actor SetupUIState: StateStore {
    private var stored: HelperState

    init() {
        stored = HelperState()
    }

    func load() async throws -> HelperState {
        stored
    }

    func save(_ state: HelperState) async throws {
        stored = state
    }
}

private struct SetupUITransport: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        throw TailscaleError.badBody
    }
}

@MainActor
private final class RecordingPasteboard: PasteboardClearing {
    private(set) var clears = 0

    func clearContents() {
        clears += 1
    }
}

@MainActor
private func makeSetupModel(pasteboard: RecordingPasteboard) -> SetupModel {
    let session = SetupSession(
        owner: SetupUIOwner(),
        auth: SetupUIAuthenticator(),
        signer: SetupUISigner(),
        keys: SetupUIKeyMaker(),
        secrets: SetupUIWriter(),
        state: SetupUIState(),
        tailscale: TailscaleClient(transport: SetupUITransport())
    )
    return SetupModel(
        session: session,
        body: SetupBody(epoch: securityEpoch, tags: ["tag:tailkeeper"], tailnetID: "T1234CNTRL"),
        pasteboard: pasteboard
    )
}

final class SetupModelTests: XCTestCase {
    func testEveryRefusalHasAMessage() {
        var seen: Set<String> = []
        for refusal in SetupMessage.allRefusals {
            let text = SetupMessage.text(for: refusal)
            XCTAssertFalse(text.isEmpty, "\(refusal) has an empty message")
            seen.insert(text)
        }
        XCTAssertEqual(seen.count, SetupMessage.allRefusals.count, "two setup refusals share one message")
    }

    @MainActor
    func testPasteClearsPasteboard() async throws {
        let pasteboard = RecordingPasteboard()
        let model = makeSetupModel(pasteboard: pasteboard)

        model.didPaste(.clientID)
        model.didPaste(.secret)

        XCTAssertEqual(pasteboard.clears, 2, "a paste landing in either field clears the pasteboard at once")
    }
}
