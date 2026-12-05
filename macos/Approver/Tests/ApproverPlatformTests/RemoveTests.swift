import ApproverCore
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let testTeamID = "ABCDE12345"

/// One ordered list of what Remove did, shared by the two fakes.
private final class RemoveRecorder: @unchecked Sendable {
    private let lock = NSLock()
    private var entries: [String] = []

    func note(_ entry: String) {
        lock.lock()
        defer { lock.unlock() }
        entries.append(entry)
    }

    func recorded() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }
}

/// The Keychain as Remove sees it: the secret delete records one event, and
/// every write is refused, because Remove never writes.
private final class RemoveKeychain: @unchecked Sendable {
    private let recorder: RemoveRecorder
    private let deleteStatus: OSStatus

    init(recorder: RemoveRecorder, deleteStatus: OSStatus = errSecSuccess) {
        self.recorder = recorder
        self.deleteStatus = deleteStatus
    }

    func api() -> KeychainAPI {
        KeychainAPI(
            add: { _ in errSecUnimplemented },
            copyMatching: { _ in (errSecItemNotFound, nil) },
            update: { _, _ in errSecUnimplemented },
            delete: { query in
                if (query[kSecAttrService as String] as? String) == KeychainNames.clientService {
                    self.recorder.note("secret")
                }
                return self.deleteStatus
            }
        )
    }
}

/// The Secure Enclave as Remove sees it: no key is ever created or signed, and
/// each delete records the class it removed.
private final class RemoveKeys: @unchecked Sendable {
    private let recorder: RemoveRecorder
    private let statuses: [String: OSStatus]

    init(recorder: RemoveRecorder, statuses: [String: OSStatus] = [:]) {
        self.recorder = recorder
        self.statuses = statuses
    }

    func api() -> KeyAPI {
        KeyAPI(
            create: { _, _, _ in throw EnclaveError.keyMissing },
            exists: { _, _ in false },
            sign: { _, _, _, _ in throw EnclaveError.keyMissing },
            delete: { tag, _ in
                let suffix = tag.split(separator: ".").last.map(String.init) ?? tag
                self.recorder.note(suffix)
                return self.statuses[suffix] ?? errSecSuccess
            }
        )
    }
}

final class RemoveTests: XCTestCase {
    private func remover(
        recorder: RemoveRecorder,
        keys: RemoveKeys,
        deleteStatus: OSStatus = errSecSuccess
    ) -> LiveRemover {
        let secrets = KeychainSecretStore(
            teamID: testTeamID,
            api: RemoveKeychain(recorder: recorder, deleteStatus: deleteStatus).api()
        )
        let signer = SecureEnclaveSigner(
            teamID: testTeamID,
            box: ApprovalContextBox(),
            api: keys.api(),
            canEvaluateBiometrics: { false }
        )
        return LiveRemover(secrets: secrets, signer: signer)
    }

    // Ruling B8: every write client goes first, then both keys of this epoch.
    func testRemovesSecretsThenKeys() async throws {
        let recorder = RemoveRecorder()
        let keys = RemoveKeys(recorder: recorder)

        try await remover(recorder: recorder, keys: keys).removeAll()

        XCTAssertEqual(recorder.recorded(), ["secret", "key-b", "key-p"])
    }

    // A key the Secure Enclave refuses to delete is a failed Remove, not a
    // silent one; the secret is already gone.
    func testKeyDeleteFailureThrows() async throws {
        let recorder = RemoveRecorder()
        let keys = RemoveKeys(recorder: recorder, statuses: ["key-b": errSecAuthFailed])

        do {
            try await remover(recorder: recorder, keys: keys).removeAll()
            XCTFail("a failed key delete was reported as removed")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
        XCTAssertEqual(recorder.recorded(), ["secret", "key-b", "key-p"])
    }

    // Review 1, I-6 (plant T2-15): a key that was never created is already
    // removed. Every Mac without Touch ID has no key B at all, so a Remove
    // that answers "not found" as a failure would delete the secret and then
    // throw, forever.
    func testMissingKeyBIsNotAFailure() async throws {
        let recorder = RemoveRecorder()
        let keys = RemoveKeys(recorder: recorder, statuses: ["key-b": errSecItemNotFound])

        try await remover(recorder: recorder, keys: keys).removeAll()

        XCTAssertEqual(
            recorder.recorded(),
            ["secret", "key-b", "key-p"],
            "the remove did not ask to delete both keys"
        )
    }

    // Review 1, I-6: the same tolerance for key P, which is missing after a
    // Remove that stopped part way.
    func testMissingKeyPIsNotAFailure() async throws {
        let recorder = RemoveRecorder()
        let keys = RemoveKeys(recorder: recorder, statuses: ["key-p": errSecItemNotFound])

        try await remover(recorder: recorder, keys: keys).removeAll()

        XCTAssertEqual(
            recorder.recorded(),
            ["secret", "key-b", "key-p"],
            "the remove did not ask to delete both keys"
        )
    }

    // agy review I-2: above epoch 1 the entitlement lists both the current and
    // the previous epoch group, and Remove deletes secrets and keys in every
    // group KeychainNames.accessGroups names so a previous-epoch item cannot
    // survive Remove.
    func testRemoveDeletesAcrossBothEpochGroups() async throws {
        let recorder = RemoveRecorder()
        let currentGroup = KeychainNames.accessGroup(teamID: testTeamID, epoch: 2)
        let previousGroup = KeychainNames.accessGroup(teamID: testTeamID, epoch: 1)
        let api = KeychainAPI(
            add: { _ in errSecUnimplemented },
            copyMatching: { _ in (errSecItemNotFound, nil) },
            update: { _, _ in errSecUnimplemented },
            delete: { query in
                guard (query[kSecClass as String] as? String) == (kSecClassGenericPassword as String),
                      (query[kSecAttrService as String] as? String) == KeychainNames.clientService,
                      (query[kSecUseDataProtectionKeychain as String] as? Bool) == true,
                      query[kSecAttrAccount as String] == nil,
                      let group = query[kSecAttrAccessGroup as String] as? String else {
                    return errSecParam
                }
                recorder.note("client@\(group)")
                return group == currentGroup ? errSecItemNotFound : errSecSuccess
            }
        )
        let keyAPI = KeyAPI(
            create: { _, _, _ in throw EnclaveError.keyMissing },
            exists: { _, _ in false },
            sign: { _, _, _, _ in throw EnclaveError.keyMissing },
            delete: { tag, group in
                recorder.note("\(tag)@\(group)")
                return tag.hasSuffix(".key-b") ? errSecItemNotFound : errSecSuccess
            }
        )
        let secrets = KeychainSecretStore(teamID: testTeamID, api: api)
        let signer = SecureEnclaveSigner(
            teamID: testTeamID,
            box: ApprovalContextBox(),
            api: keyAPI,
            canEvaluateBiometrics: { false }
        )

        try await LiveRemover(secrets: secrets, signer: signer, epoch: 2).removeAll()

        XCTAssertEqual(
            recorder.recorded(),
            [
                "client@\(currentGroup)",
                "client@\(previousGroup)",
                "\(KeyNames.tag(.biometric, epoch: 2))@\(currentGroup)",
                "\(KeyNames.tag(.passcode, epoch: 2))@\(currentGroup)",
                "\(KeyNames.tag(.biometric, epoch: 1))@\(previousGroup)",
                "\(KeyNames.tag(.passcode, epoch: 1))@\(previousGroup)",
            ],
            "Remove did not delete secrets and keys across both epoch groups"
        )

        let failingKeys = KeyAPI(
            create: { _, _, _ in throw EnclaveError.keyMissing },
            exists: { _, _ in false },
            sign: { _, _, _, _ in throw EnclaveError.keyMissing },
            delete: { _, group in
                group == previousGroup ? errSecAuthFailed : errSecSuccess
            }
        )
        let failingSigner = SecureEnclaveSigner(
            teamID: testTeamID,
            box: ApprovalContextBox(),
            api: failingKeys,
            canEvaluateBiometrics: { false }
        )
        do {
            try await LiveRemover(secrets: secrets, signer: failingSigner, epoch: 2).removeAll()
            XCTFail("a failing previous-epoch key delete was reported as removed")
        } catch {
            XCTAssertEqual(error as? KeychainError, .status(errSecAuthFailed))
        }
    }
}
