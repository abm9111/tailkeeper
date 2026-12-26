import Foundation
import XCTest

@testable import ApproverCore
@testable import ApproverHost

private enum StateTestError: Error {
    case unreadable
}

/// FixedState hands back the one state it was given, or fails to load it.
private actor FixedState: StateStore {
    private let stored: HelperState
    private let loadFailure: Error?

    init(_ state: HelperState, loadFailure: Error? = nil) {
        stored = state
        self.loadFailure = loadFailure
    }

    func load() async throws -> HelperState {
        if let loadFailure { throw loadFailure }
        return stored
    }

    func save(_ state: HelperState) async throws {
        _ = state
    }
}

private func point(_ fill: UInt8) -> [UInt8] {
    [UInt8(0x04)] + Array(repeating: fill, count: 64)
}

final class StatePublicKeysTests: XCTestCase {
    // Decision D1: a configured helper hands over the keys setup stored, in
    // the order it stored them, with their classes.
    func testReturnsTheConfiguredKeys() async throws {
        var state = HelperState()
        state.configured = true
        state.publicKeys = [
            StoredPublicKey(keyClass: .passcode, x963: point(0x11)),
            StoredPublicKey(keyClass: .biometric, x963: point(0x22)),
        ]
        let provider = StatePublicKeys(state: FixedState(state))

        let keys = await provider.publicKeys()

        XCTAssertEqual(keys.map { $0.0 }, [.passcode, .biometric])
        XCTAssertEqual(keys.map { $0.1 }, [point(0x11), point(0x22)])
    }

    // Decision D1: no keys unless the helper is configured and holds some. A
    // tombstone that somehow kept keys, a configured blob written before the
    // keys were kept and a helper that was never set up all answer none, so
    // approve refuses not_configured instead of sending a pin that cannot match.
    func testEmptyWhenNotConfigured() async throws {
        var removed = HelperState()
        removed.configured = false
        removed.publicKeys = [StoredPublicKey(keyClass: .passcode, x963: point(0x11))]
        let tombstone = await StatePublicKeys(state: FixedState(removed)).publicKeys()
        XCTAssertTrue(tombstone.isEmpty, "a helper that is not configured handed over keys")

        var old = HelperState()
        old.configured = true
        old.publicKeys = []
        let oldBlob = await StatePublicKeys(state: FixedState(old)).publicKeys()
        XCTAssertTrue(oldBlob.isEmpty, "a configured helper with no stored keys invented some")

        var fresh = HelperState()
        fresh.configured = false
        let never = await StatePublicKeys(state: FixedState(fresh)).publicKeys()
        XCTAssertTrue(never.isEmpty, "a helper that was never set up handed over keys")
    }

    // Decision D1: a state that cannot be loaded is no keys, never a crash and
    // never a guess.
    func testEmptyWhenTheStateCannotBeLoaded() async throws {
        var state = HelperState()
        state.configured = true
        state.publicKeys = [StoredPublicKey(keyClass: .passcode, x963: point(0x11))]
        let provider = StatePublicKeys(state: FixedState(state, loadFailure: StateTestError.unreadable))

        let keys = await provider.publicKeys()

        XCTAssertTrue(keys.isEmpty, "an unreadable state handed over keys")
    }
}
