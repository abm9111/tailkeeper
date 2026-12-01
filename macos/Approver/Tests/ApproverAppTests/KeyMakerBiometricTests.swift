// createKeys honours the session's flag (review 3, M9): the wiring passes
// whether this Mac has usable biometry, and the signer creates key B only
// when it says so — the live decision and the flag cannot silently disagree.
// The key API is an in-memory recorder; no test touches the Secure Enclave.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverPlatform

private final class KeyRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var tags: [String] = []

    func record(_ tag: String) {
        lock.lock()
        tags.append(tag)
        lock.unlock()
    }

    func created() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return tags
    }
}

private func recordingAPI(recorder: KeyRecorder) -> KeyAPI {
    KeyAPI(
        create: { tag, _, _ in
            recorder.record(tag)
            return [UInt8](repeating: 0x04, count: 65)
        },
        exists: { _, _ in false },
        sign: { _, _, _, _ in [0x30, 0x01] },
        delete: { _, _ in errSecSuccess }
    )
}

final class KeyMakerBiometricTests: XCTestCase {
    func testBiometricTrueCreatesBothKeys() throws {
        let recorder = KeyRecorder()
        let signer = SecureEnclaveSigner(
            teamID: "ABCDE12345",
            box: ApprovalContextBox(),
            api: recordingAPI(recorder: recorder),
            canEvaluateBiometrics: { false }
        )
        let keys = try signer.createKeys(biometryAvailable: true)
        XCTAssertEqual(keys.map { $0.0 }, [.passcode, .biometric], "a biometric run did not create both keys")
        XCTAssertEqual(recorder.created().count, 2, "a biometric run created the wrong number of keys")
    }

    func testBiometricFalseCreatesOnlyKeyP() throws {
        let recorder = KeyRecorder()
        let signer = SecureEnclaveSigner(
            teamID: "ABCDE12345",
            box: ApprovalContextBox(),
            api: recordingAPI(recorder: recorder),
            canEvaluateBiometrics: { true }
        )
        let keys = try signer.createKeys(biometryAvailable: false)
        XCTAssertEqual(keys.map { $0.0 }, [.passcode], "a non-biometric run did not create only key P")
        XCTAssertEqual(recorder.created().count, 1, "a non-biometric run created the wrong number of keys")
    }
}
