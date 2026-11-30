import ApproverCore
import CryptoKit
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let testTeamID = "ABCDE12345"
private let testPlanID = "plan-0123456789abcdef"
private let testSealedDigest = [UInt8](repeating: 0xAB, count: 32)

/// Why the fake sheet refused. It is never reported past Denied.
private struct EvaluationFailed: Error {}

/// The system sheet as the tests see it: it records what it was asked and
/// hands back an opaque token standing in for the evaluated LAContext. No test
/// calls LocalAuthentication.
private final class FakeEvaluator: PolicyEvaluator, @unchecked Sendable {
    private let lock = NSLock()
    private let context = NSObject()
    private var biometrics: Bool
    private var failure: Error?
    private var calls: [(biometricOnly: Bool, reason: String)] = []

    init(biometrics: Bool = true) {
        self.biometrics = biometrics
    }

    func fail(with error: Error) {
        lock.lock()
        defer { lock.unlock() }
        failure = error
    }

    func canEvaluateBiometrics() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return biometrics
    }

    func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken {
        let (failure, token) = record(biometricOnly: biometricOnly, reason: reason)
        if let failure { throw failure }
        return token
    }

    private func record(
        biometricOnly: Bool,
        reason: String
    ) -> (Error?, AuthToken) {
        lock.lock()
        defer { lock.unlock() }
        calls.append((biometricOnly: biometricOnly, reason: reason))
        return (failure, AuthToken(context: context))
    }

    func recordedCalls() -> [(biometricOnly: Bool, reason: String)] {
        lock.lock()
        defer { lock.unlock() }
        return calls
    }
}

/// Why the fake key operation failed.
private enum FakeKeyError: Error {
    case missing
}

/// Signs with a CryptoKit software key per tag. It stands in for the Secure
/// Enclave: no test creates a real key or asks the system anything.
private final class FakeKeys: @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: P256.Signing.PrivateKey] = [:]
    private var createLog: [(tag: String, keyClass: KeyClass, group: String)] = []
    private var signLog: [(tag: String, group: String, message: [UInt8])] = []

    func api() -> KeyAPI {
        KeyAPI(
            create: { tag, keyClass, group in
                try self.create(tag: tag, keyClass: keyClass, group: group)
            },
            exists: { tag, _ in self.exists(tag) },
            sign: { tag, group, message, _ in
                try self.sign(tag: tag, group: group, message: message)
            },
            delete: { tag, _ in self.delete(tag) }
        )
    }

    func createCalls() -> [(tag: String, keyClass: KeyClass, group: String)] {
        lock.lock()
        defer { lock.unlock() }
        return createLog
    }

    func signCalls() -> [(tag: String, group: String, message: [UInt8])] {
        lock.lock()
        defer { lock.unlock() }
        return signLog
    }

    private func create(tag: String, keyClass: KeyClass, group: String) throws -> [UInt8] {
        lock.lock()
        defer { lock.unlock() }
        let key = P256.Signing.PrivateKey()
        keys[tag] = key
        createLog.append((tag: tag, keyClass: keyClass, group: group))
        return [UInt8](key.publicKey.x963Representation)
    }

    private func exists(_ tag: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return keys[tag] != nil
    }

    private func sign(tag: String, group: String, message: [UInt8]) throws -> [UInt8] {
        lock.lock()
        let key = keys[tag]
        signLog.append((tag: tag, group: group, message: message))
        lock.unlock()
        guard let key else { throw FakeKeyError.missing }
        return [UInt8](try key.signature(for: Data(message)).derRepresentation)
    }

    private func delete(_ tag: String) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        keys[tag] = nil
        return errSecSuccess
    }
}

final class EnclaveTests: XCTestCase {
    func testBiometricRequirementUsesBiometricPolicy() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let answered = try await auth.approve(reason: "Add tag:ci", requirement: .biometricOnly)
        XCTAssertEqual(answered, .biometric)
        let calls = evaluator.recordedCalls()
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls[0].biometricOnly, true)
        XCTAssertEqual(calls[0].reason, "Add tag:ci")
        XCTAssertNotNil(box.take(for: .biometric))
    }

    func testEitherIsReportedAsPasscode() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let answered = try await auth.approve(reason: "Narrow the change", requirement: .either)
        XCTAssertEqual(answered, .passcode, "macOS never says which factor answered either")
        let calls = evaluator.recordedCalls()
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls[0].biometricOnly, false)
        XCTAssertNil(box.take(for: .biometric))
        XCTAssertNotNil(box.take(for: .passcode))
    }

    func testPasscodeOnlyUsesOwnerPolicy() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let answered = try await auth.approve(reason: "Approve", requirement: .passcodeOnly)
        XCTAssertEqual(answered, .passcode)
        let calls = evaluator.recordedCalls()
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls[0].biometricOnly, false)
        XCTAssertNotNil(box.take(for: .passcode))
    }

    func testDeniedEvaluationThrowsDenied() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        evaluator.fail(with: EvaluationFailed())
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: FakeKeys().api()
        )
        do {
            _ = try await auth.approve(reason: "Approve", requirement: .biometricOnly)
            XCTFail("a denied sheet was reported as an approval")
        } catch {
            XCTAssertEqual(error as? Denied, Denied())
        }
        XCTAssertNil(box.take(for: .biometric))
        XCTAssertNil(box.take(for: .passcode))
    }

    func testSignWithoutApprovalRefused() async throws {
        let box = ApprovalContextBox()
        let keys = FakeKeys()
        let signer = SecureEnclaveSigner(teamID: testTeamID, box: box, api: keys.api())
        _ = try signer.createKeys()
        do {
            _ = try await signer.sign([1, 2, 3], keyClass: .biometric)
            XCTFail("a signature was made without a fresh sheet")
        } catch {
            XCTAssertEqual(error as? EnclaveError, .noFreshAuthentication)
        }
    }

    func testTokenIsTakenOnce() {
        let box = ApprovalContextBox()
        box.put(AuthToken(context: NSObject()), for: .biometric)
        XCTAssertNotNil(box.take(for: .biometric))
        XCTAssertNil(box.take(for: .biometric), "a second take reused the sheet")
    }

    func testTokenForOtherClassNotUsed() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        _ = try await auth.approve(reason: "Approve", requirement: .biometricOnly)
        let signer = SecureEnclaveSigner(teamID: testTeamID, box: box, api: keys.api())
        do {
            _ = try await signer.sign([1], keyClass: .passcode)
            XCTFail("the biometric token signed a passcode key")
        } catch {
            XCTAssertEqual(error as? EnclaveError, .noFreshAuthentication)
        }
        XCTAssertNotNil(box.take(for: .biometric), "the biometric token was not spent")
    }

    func testTouchIDUnavailableWithoutKeyB() throws {
        let box = ApprovalContextBox()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: FakeEvaluator(biometrics: true),
            keys: keys.api()
        )
        XCTAssertFalse(auth.touchIDAvailable, "biometry without key B is not usable")

        _ = try SecureEnclaveSigner(teamID: testTeamID, box: box, api: keys.api()).createKeys()
        XCTAssertTrue(auth.touchIDAvailable)

        let offline = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: FakeEvaluator(biometrics: false),
            keys: keys.api()
        )
        XCTAssertFalse(offline.touchIDAvailable, "key B without usable biometry is not usable")
    }

    func testOwnerAuthenticationStoresNoToken() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: FakeKeys().api()
        )
        try await auth.authenticateOwner(reason: "Turn on: the Mac password counts as presence")
        let calls = evaluator.recordedCalls()
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls[0].biometricOnly, false)
        XCTAssertNil(box.take(for: .biometric))
        XCTAssertNil(box.take(for: .passcode), "owner authentication left a signing token")
    }

    func testKeyTagsCarryEpoch() {
        XCTAssertEqual(
            KeyNames.tag(.biometric, epoch: 1),
            "dev.shadow.tailkeeper.approver.e1.key-b"
        )
        XCTAssertEqual(
            KeyNames.tag(.passcode, epoch: 1),
            "dev.shadow.tailkeeper.approver.e1.key-p"
        )
        XCTAssertEqual(
            KeyNames.tag(.biometric, epoch: 2),
            "dev.shadow.tailkeeper.approver.e2.key-b"
        )
        XCTAssertNotEqual(
            KeyNames.tag(.biometric, epoch: 1),
            KeyNames.tag(.biometric, epoch: 2)
        )
    }

    func testCreateKeysReturnsBothClasses() throws {
        let box = ApprovalContextBox()
        let keys = FakeKeys()
        let signer = SecureEnclaveSigner(teamID: testTeamID, box: box, api: keys.api())
        let created = try signer.createKeys()
        XCTAssertEqual(created.count, 2)
        XCTAssertEqual(created.map { $0.0 }, [.biometric, .passcode])
        for (_, publicKey) in created {
            XCTAssertEqual(publicKey.count, 65, "an X9.63 P-256 point is 65 bytes")
            XCTAssertEqual(publicKey.first, 0x04)
        }

        let calls = keys.createCalls()
        XCTAssertEqual(calls.count, 2)
        XCTAssertEqual(calls.map { $0.keyClass }, [.biometric, .passcode])
        XCTAssertEqual(calls.map { $0.tag }, [
            KeyNames.tag(.biometric, epoch: securityEpoch),
            KeyNames.tag(.passcode, epoch: securityEpoch),
        ])
        let group = KeychainNames.accessGroup(teamID: testTeamID, epoch: securityEpoch)
        for call in calls {
            XCTAssertEqual(call.group, group)
        }
    }

    func testSignedBytesVerifyWithSoftwareKey() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let signer = SecureEnclaveSigner(teamID: testTeamID, box: box, api: keys.api())
        let created = try signer.createKeys()
        guard let biometric = created.first(where: { $0.0 == .biometric }) else {
            XCTFail("no biometric key was created")
            return
        }
        let publicKey = try P256.Signing.PublicKey(rawRepresentation: Data(biometric.1.dropFirst()))

        _ = try await auth.approve(reason: "Add tag:ci", requirement: .biometricOnly)
        let message = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: testSealedDigest,
            passwordAsPresence: false
        )
        let signature = try await signer.sign(message, keyClass: .biometric)
        let parsed = try P256.Signing.ECDSASignature(derRepresentation: Data(signature))
        XCTAssertTrue(publicKey.isValidSignature(parsed, for: Data(message)))
        XCTAssertEqual(keys.signCalls().last?.message, message, "the signer signed other bytes")
    }
}
