import ApproverCore
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import XCTest

@testable import ApproverPlatform

private let testTeamID = "ABCDE12345"
private let testPlanID = "plan-0123456789abcdef"
private let testSealedDigest = [UInt8](repeating: 0xAB, count: 32)
private let testGroup = KeychainNames.accessGroup(teamID: testTeamID, epoch: securityEpoch)
private let passcodeTag = KeyNames.tag(.passcode, epoch: securityEpoch)
private let biometricTag = KeyNames.tag(.biometric, epoch: securityEpoch)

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

    /// handedContext is the object inside every token this sheet returns, so a
    /// test can check the signer handed it the context the sheet evaluated.
    func handedContext() -> AnyObject {
        lock.lock()
        defer { lock.unlock() }
        return context
    }
}

/// Why the fake key operation failed.
private enum FakeKeyError: Error, Equatable {
    case missing
}

/// Signs with a CryptoKit software key per tag. It stands in for the Secure
/// Enclave: no test creates a real key or asks the system anything.
private final class FakeKeys: @unchecked Sendable {
    private let lock = NSLock()
    private var keys: [String: P256.Signing.PrivateKey] = [:]
    private var createLog: [(tag: String, keyClass: KeyClass, group: String)] = []
    private var existsLog: [(tag: String, group: String)] = []
    private var signLog: [(tag: String, group: String, message: [UInt8], token: AuthToken)] = []
    private var deleteLog: [(tag: String, group: String)] = []
    private var createFailures: [KeyClass: Error] = [:]
    private var deleteStatuses: [String: OSStatus] = [:]
    private var operations: [String] = []

    func api() -> KeyAPI {
        KeyAPI(
            create: { tag, keyClass, group in
                try self.create(tag: tag, keyClass: keyClass, group: group)
            },
            exists: { tag, group in self.exists(tag: tag, group: group) },
            sign: { tag, group, message, token in
                try self.sign(tag: tag, group: group, message: message, token: token)
            },
            delete: { tag, group in self.delete(tag: tag, group: group) }
        )
    }

    func failCreate(for keyClass: KeyClass, with error: Error) {
        lock.lock()
        defer { lock.unlock() }
        createFailures[keyClass] = error
    }

    func forceDeleteStatus(_ status: OSStatus, for keyClass: KeyClass) {
        lock.lock()
        defer { lock.unlock() }
        deleteStatuses[KeyNames.tag(keyClass, epoch: securityEpoch)] = status
    }

    func createCalls() -> [(tag: String, keyClass: KeyClass, group: String)] {
        lock.lock()
        defer { lock.unlock() }
        return createLog
    }

    func existsCalls() -> [(tag: String, group: String)] {
        lock.lock()
        defer { lock.unlock() }
        return existsLog
    }

    func signCalls() -> [(tag: String, group: String, message: [UInt8], token: AuthToken)] {
        lock.lock()
        defer { lock.unlock() }
        return signLog
    }

    func deleteCalls() -> [(tag: String, group: String)] {
        lock.lock()
        defer { lock.unlock() }
        return deleteLog
    }

    func operationLog() -> [String] {
        lock.lock()
        defer { lock.unlock() }
        return operations
    }

    func stored(tag: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return keys[tag] != nil
    }

    private func create(tag: String, keyClass: KeyClass, group: String) throws -> [UInt8] {
        lock.lock()
        defer { lock.unlock() }
        operations.append("create " + tag)
        createLog.append((tag: tag, keyClass: keyClass, group: group))
        if let failure = createFailures[keyClass] { throw failure }
        let key = P256.Signing.PrivateKey()
        keys[tag] = key
        return [UInt8](key.publicKey.x963Representation)
    }

    private func exists(tag: String, group: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        existsLog.append((tag: tag, group: group))
        return keys[tag] != nil
    }

    private func sign(
        tag: String,
        group: String,
        message: [UInt8],
        token: AuthToken
    ) throws -> [UInt8] {
        lock.lock()
        let key = keys[tag]
        signLog.append((tag: tag, group: group, message: message, token: token))
        lock.unlock()
        guard let key else { throw FakeKeyError.missing }
        return [UInt8](try key.signature(for: Data(message)).derRepresentation)
    }

    private func delete(tag: String, group: String) -> OSStatus {
        lock.lock()
        defer { lock.unlock() }
        operations.append("delete " + tag)
        deleteLog.append((tag: tag, group: group))
        keys[tag] = nil
        return deleteStatuses[tag] ?? errSecSuccess
    }
}

final class EnclaveTests: XCTestCase {
    private func makeSigner(
        _ keys: FakeKeys,
        biometrics: Bool = true,
        box: ApprovalContextBox
    ) -> SecureEnclaveSigner {
        SecureEnclaveSigner(
            teamID: testTeamID,
            box: box,
            api: keys.api(),
            canEvaluateBiometrics: { biometrics }
        )
    }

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
        let signer = makeSigner(keys, box: box)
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

    func testStaleTokenIsRefused() {
        let box = ApprovalContextBox()
        let stale = AuthToken(
            context: NSObject(),
            createdAt: Date(timeIntervalSinceNow: -61)
        )
        box.put(stale, for: .biometric)
        XCTAssertNil(box.take(for: .biometric), "a token older than the approval window was accepted")

        let fresh = AuthToken(
            context: NSObject(),
            createdAt: Date(timeIntervalSinceNow: -59)
        )
        box.put(fresh, for: .passcode)
        XCTAssertNotNil(box.take(for: .passcode), "a token inside the approval window was refused")
    }

    func testApproveClearsBothClassesFirst() async throws {
        let box = ApprovalContextBox()
        box.put(AuthToken(context: NSObject()), for: .biometric)
        box.put(AuthToken(context: NSObject()), for: .passcode)
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: FakeEvaluator(biometrics: false),
            keys: FakeKeys().api()
        )
        _ = try await auth.approve(reason: "Approve", requirement: .passcodeOnly)
        XCTAssertNil(box.take(for: .biometric), "an earlier biometric token survived the next approval")
        XCTAssertNotNil(box.take(for: .passcode), "the fresh passcode token was not stored")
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
        let signer = makeSigner(keys, box: box)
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

        _ = try makeSigner(keys, box: box).createKeys()
        XCTAssertTrue(auth.touchIDAvailable)
        let exists = keys.existsCalls()
        XCTAssertEqual(exists.count, 2, "touchIDAvailable is checked before and after key B exists")
        for call in exists {
            XCTAssertEqual(call.tag, biometricTag)
            XCTAssertEqual(call.group, testGroup, "the exists check carried another access group")
        }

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

    func testCreateKeysWithoutBiometryReturnsOnlyPasscode() throws {
        let keys = FakeKeys()
        let signer = makeSigner(keys, biometrics: false, box: ApprovalContextBox())
        let created = try signer.createKeys()
        XCTAssertEqual(created.map { $0.0 }, [.passcode])
        XCTAssertEqual(created.count, 1)
        XCTAssertEqual(created[0].1.count, 65, "an X9.63 P-256 point is 65 bytes")
        XCTAssertEqual(created[0].1.first, 0x04)

        let calls = keys.createCalls()
        XCTAssertEqual(calls.map { $0.keyClass }, [.passcode])
        XCTAssertEqual(calls.map { $0.tag }, [passcodeTag])
        XCTAssertEqual(calls.map { $0.group }, [testGroup])
        XCTAssertEqual(keys.deleteCalls().map { $0.tag }, [passcodeTag])
        XCTAssertEqual(keys.deleteCalls().map { $0.group }, [testGroup])
        XCTAssertFalse(keys.stored(tag: biometricTag), "a biometric key was created without usable biometry")
        XCTAssertEqual(keys.operationLog(), ["delete " + passcodeTag, "create " + passcodeTag])
    }

    func testCreateKeysWithBiometryCreatesPasscodeThenBiometric() throws {
        let keys = FakeKeys()
        let signer = makeSigner(keys, biometrics: true, box: ApprovalContextBox())
        let created = try signer.createKeys()
        XCTAssertEqual(created.map { $0.0 }, [.passcode, .biometric])
        for (_, publicKey) in created {
            XCTAssertEqual(publicKey.count, 65, "an X9.63 P-256 point is 65 bytes")
            XCTAssertEqual(publicKey.first, 0x04)
        }

        let calls = keys.createCalls()
        XCTAssertEqual(calls.map { $0.keyClass }, [.passcode, .biometric])
        XCTAssertEqual(calls.map { $0.tag }, [passcodeTag, biometricTag])
        XCTAssertEqual(calls.map { $0.group }, [testGroup, testGroup])
        XCTAssertEqual(keys.deleteCalls().map { $0.tag }, [passcodeTag, biometricTag])
        XCTAssertEqual(keys.deleteCalls().map { $0.group }, [testGroup, testGroup])
        XCTAssertEqual(keys.operationLog(), [
            "delete " + passcodeTag,
            "create " + passcodeTag,
            "delete " + biometricTag,
            "create " + biometricTag,
        ])
    }

    func testCreateKeysFailureRemovesCreatedKeys() {
        let keys = FakeKeys()
        keys.failCreate(for: .biometric, with: FakeKeyError.missing)
        let signer = makeSigner(keys, biometrics: true, box: ApprovalContextBox())
        do {
            _ = try signer.createKeys()
            XCTFail("a failed key creation was reported as success")
        } catch {
            XCTAssertEqual(error as? FakeKeyError, .missing, "the original failure was replaced")
        }
        XCTAssertFalse(keys.stored(tag: passcodeTag), "a partly created key set survived the failure")
        XCTAssertFalse(keys.stored(tag: biometricTag), "a partly created key set survived the failure")
        XCTAssertEqual(keys.deleteCalls().map { $0.tag }, [passcodeTag, biometricTag, passcodeTag])
    }

    func testCreateKeysPasscodeFailureLeavesNothing() {
        let keys = FakeKeys()
        keys.failCreate(for: .passcode, with: FakeKeyError.missing)
        let signer = makeSigner(keys, biometrics: true, box: ApprovalContextBox())
        do {
            _ = try signer.createKeys()
            XCTFail("a failed key creation was reported as success")
        } catch {
            XCTAssertEqual(error as? FakeKeyError, .missing, "the original failure was replaced")
        }
        XCTAssertFalse(keys.stored(tag: passcodeTag))
        XCTAssertFalse(keys.stored(tag: biometricTag))
        XCTAssertEqual(keys.deleteCalls().map { $0.tag }, [passcodeTag])
        XCTAssertEqual(keys.createCalls().count, 1)
    }

    func testDeleteKeysReportsStatusesAndTargets() {
        let keys = FakeKeys()
        keys.forceDeleteStatus(errSecAuthFailed, for: .biometric)
        let signer = makeSigner(keys, box: ApprovalContextBox())
        let statuses = signer.deleteKeys()
        XCTAssertEqual(statuses[.passcode], errSecSuccess)
        XCTAssertEqual(statuses[.biometric], errSecAuthFailed)
        XCTAssertEqual(keys.deleteCalls().map { $0.tag }, [biometricTag, passcodeTag])
        XCTAssertEqual(keys.deleteCalls().map { $0.group }, [testGroup, testGroup])
    }

    func testSignedBytesUseTheAnsweredContextAndGroup() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let signer = makeSigner(keys, box: box)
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

        let call = keys.signCalls().last
        XCTAssertEqual(call?.message, message, "the signer signed other bytes")
        XCTAssertEqual(call?.tag, biometricTag)
        XCTAssertEqual(call?.group, testGroup)
        XCTAssertTrue(
            call?.token.context === evaluator.handedContext(),
            "the signer carried a context other than the one the sheet evaluated"
        )
    }

    // Review 3, I4: the lookup builder's context branch attaches the context
    // the sheet evaluated and forbids the system from asking a second time.
    func testKeyLookupWithContextCarriesItAndForbidsInteraction() {
        let context = LAContext()
        context.interactionNotAllowed = false
        let tag = "dev.example.context"
        let query = KeyAttributes.lookup(tag: tag, group: testGroup, context: context)
        XCTAssertEqual(query.count, 7)
        let attached = query[kSecUseAuthenticationContext as String] as? LAContext
        XCTAssertTrue(attached === context, "the lookup did not carry the evaluated context")
        XCTAssertTrue(context.interactionNotAllowed, "the lookup allowed a second sheet")
        XCTAssertEqual(query[kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, testGroup)
        XCTAssertEqual(query[kSecReturnRef as String] as? Bool, true)
    }

    // Review 3, I4: a passcode approval signs with key P's tag, never key B's.
    func testPasscodeApprovalSignsWithKeyPTag() async throws {
        let box = ApprovalContextBox()
        let evaluator = FakeEvaluator()
        let keys = FakeKeys()
        let auth = LocalAuthenticator(
            teamID: testTeamID,
            box: box,
            evaluator: evaluator,
            keys: keys.api()
        )
        let signer = makeSigner(keys, box: box)
        _ = try signer.createKeys()
        _ = try await auth.approve(reason: "Approve", requirement: .passcodeOnly)
        let message = SignedMessage.bytes(
            id: testPlanID,
            sealedSHA256: testSealedDigest,
            passwordAsPresence: false
        )
        _ = try await signer.sign(message, keyClass: .passcode)
        let call = keys.signCalls().last
        XCTAssertEqual(call?.tag, passcodeTag, "a passcode approval signed with another key")
        XCTAssertEqual(call?.group, testGroup)
        XCTAssertEqual(call?.message, message)
    }

    func testNonContextTokenIsRefused() {
        let token = AuthToken(context: NSObject())
        do {
            _ = try KeyAPI.authenticationContext(token)
            XCTFail("a token that is not an LAContext was handed to the key lookup")
        } catch {
            XCTAssertEqual(error as? EnclaveError, .noFreshAuthentication)
        }
    }

    func testKeyFlagsCarryPrivateKeyUsage() {
        XCTAssertEqual(
            KeyAttributes.flags(for: .biometric),
            [.privateKeyUsage, .biometryCurrentSet]
        )
        XCTAssertTrue(KeyAttributes.flags(for: .biometric).contains(.privateKeyUsage))
        if #available(macOS 15.0, *) {
            XCTAssertEqual(
                KeyAttributes.flags(for: .passcode),
                [.privateKeyUsage, .devicePasscode, .or, .companion]
            )
        } else {
            XCTAssertEqual(
                KeyAttributes.flags(for: .passcode),
                [.privateKeyUsage, .devicePasscode]
            )
        }
        XCTAssertTrue(KeyAttributes.flags(for: .passcode).contains(.privateKeyUsage))
    }

    func testKeyCreationDictionaryIsS0Shape() throws {
        let access = try KeyAttributes.accessControl(for: .biometric)
        let attributes = KeyAttributes.creation(
            tag: "dev.example.creation",
            keyClass: .biometric,
            group: testGroup,
            access: access
        )
        XCTAssertEqual(attributes.count, 6)
        XCTAssertEqual(
            attributes[kSecAttrKeyType as String] as? String,
            kSecAttrKeyTypeECSECPrimeRandom as String
        )
        XCTAssertEqual(attributes[kSecAttrKeySizeInBits as String] as? Int, 256)
        XCTAssertEqual(
            attributes[kSecAttrTokenID as String] as? String,
            kSecAttrTokenIDSecureEnclave as String
        )
        XCTAssertEqual(attributes[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(attributes[kSecAttrAccessGroup as String] as? String, testGroup)
        XCTAssertNil(attributes[kSecAttrApplicationTag as String])

        guard let privateAttributes = attributes[kSecPrivateKeyAttrs as String] as? [String: Any] else {
            XCTFail("the creation has no private-key attributes")
            return
        }
        XCTAssertEqual(privateAttributes.count, 3)
        XCTAssertEqual(privateAttributes[kSecAttrIsPermanent as String] as? Bool, true)
        XCTAssertEqual(
            privateAttributes[kSecAttrApplicationTag as String] as? Data,
            Data("dev.example.creation".utf8)
        )
        XCTAssertTrue(
            (privateAttributes[kSecAttrAccessControl as String] as AnyObject) === access,
            "the access control the caller passed is not the one in the creation"
        )
        XCTAssertNil(
            privateAttributes[kSecAttrAccessGroup as String],
            "the access group is nested in the private-key attributes"
        )
    }

    func testKeyLookupQueryIsS0Shape() {
        let tag = "dev.example.lookup"
        let query = KeyAttributes.lookup(tag: tag, group: testGroup, context: nil)
        XCTAssertEqual(query.count, 6)
        XCTAssertEqual(query[kSecClass as String] as? String, kSecClassKey as String)
        XCTAssertEqual(query[kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertEqual(
            query[kSecAttrKeyType as String] as? String,
            kSecAttrKeyTypeECSECPrimeRandom as String
        )
        XCTAssertEqual(query[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, testGroup)
        XCTAssertEqual(query[kSecReturnRef as String] as? Bool, true)
        XCTAssertNil(query[kSecUseAuthenticationContext as String])
        XCTAssertNil(query[kSecUseAuthenticationUI as String])
    }

    func testExistenceAndDeletionQueriesAreWhole() {
        let tag = "dev.example.existence"
        let existence = KeyAttributes.existence(tag: tag, group: testGroup)
        XCTAssertEqual(existence.count, 8)
        XCTAssertEqual(
            existence[kSecUseAuthenticationUI as String] as? String,
            kSecUseAuthenticationUISkip as String,
            "an existence check can show the system sheet"
        )
        XCTAssertEqual(existence[kSecMatchLimit as String] as? String, kSecMatchLimitOne as String)
        XCTAssertEqual(existence[kSecAttrAccessGroup as String] as? String, testGroup)
        XCTAssertNil(existence[kSecUseAuthenticationContext as String])

        let deletion = KeyAttributes.deletion(tag: tag, group: testGroup)
        XCTAssertEqual(deletion.count, 4)
        XCTAssertEqual(deletion[kSecClass as String] as? String, kSecClassKey as String)
        XCTAssertEqual(deletion[kSecAttrApplicationTag as String] as? Data, Data(tag.utf8))
        XCTAssertEqual(deletion[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(deletion[kSecAttrAccessGroup as String] as? String, testGroup)
    }

    func testErrorMappingCarriesOSStatus() {
        let failure = CFErrorCreate(
            nil,
            NSOSStatusErrorDomain as CFString,
            -25293,
            nil
        )!
        let mapped = KeyAPI.mappedError(Unmanaged.passRetained(failure), fallback: .keyMissing)
        XCTAssertEqual(mapped, .status(-25293), "the platform failure lost its OSStatus")
    }

    func testErrorMappingKeepsFallbackForOtherDomains() {
        let failure = CFErrorCreate(nil, "example.domain" as CFString, 7, nil)!
        let mapped = KeyAPI.mappedError(Unmanaged.passRetained(failure), fallback: .keyMissing)
        XCTAssertEqual(mapped, .keyMissing)
        XCTAssertEqual(KeyAPI.mappedError(nil, fallback: .keyMissing), .keyMissing)
    }

    func testForeignCFTypeRefIsNotAKey() {
        let foreign: CFTypeRef = "not a key" as CFString
        XCTAssertNil(KeyAPI.key(from: foreign), "a non-SecKey CFTypeRef was cast to a key")
        XCTAssertNil(KeyAPI.key(from: nil))
    }

    // Review 3 M1: a real software SecKey made in memory — no Keychain, no
    // Secure Enclave — goes through key(from:) and comes back as the same
    // object, and then signs.
    func testRealKeyPassesKeyFromCast() throws {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom as String,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            XCTFail("a software key could not be made in memory: \(String(describing: error))")
            return
        }
        let found = KeyAPI.key(from: key as CFTypeRef)
        XCTAssertEqual(found, key, "a real SecKey did not survive key(from:)")
        guard let found else { return }
        let signature = SecKeyCreateSignature(
            found,
            .ecdsaSignatureMessageX962SHA256,
            Data("tailkeeper-setup-v1".utf8) as CFData,
            &error
        )
        XCTAssertNotNil(signature, "the key key(from:) returned could not sign")
    }
}
