// The Secure Enclave keys and the system sheet (rulings R3 and S10). Key B
// proves a current fingerprint; key P accepts the device passcode, or a paired
// companion device where the system offers it. The evaluator is a protocol so
// every test runs without LocalAuthentication, and the live implementation is
// a fresh LAContext per call: the context the sheet evaluated is the one
// token the signer can take, exactly once, with interaction turned off, so a
// signature never shows a second sheet.

import ApproverCore
import Foundation
import LocalAuthentication
import Security

/// The system sheet, behind a protocol so a fake can stand in for it.
public protocol PolicyEvaluator: Sendable {
    func canEvaluateBiometrics() -> Bool
    func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken
}

/// The evaluated context, as the signer needs it. Its one property is opaque:
/// only the live key code looks inside, and it checks the type first.
public struct AuthToken: @unchecked Sendable {
    public let context: AnyObject

    public init(context: AnyObject) {
        self.context = context
    }
}

/// The single-use handoff between the sheet and the signature. A token is
/// taken once: a second take for the same class is nil, so one approval cannot
/// sign twice, and a token for one class cannot sign the other.
public final class ApprovalContextBox: @unchecked Sendable {
    private let lock = NSLock()
    private var tokens: [KeyClass: AuthToken] = [:]

    public init() {}

    public func put(_ token: AuthToken, for keyClass: KeyClass) {
        lock.lock()
        defer { lock.unlock() }
        tokens[keyClass] = token
    }

    public func take(for keyClass: KeyClass) -> AuthToken? {
        lock.lock()
        defer { lock.unlock() }
        return tokens.removeValue(forKey: keyClass)
    }
}

/// The Secure Enclave operations the signer and setup need.
public struct KeyAPI: Sendable {
    /// create returns the new key's X9.63 public point (65 bytes).
    public var create: @Sendable (_ tag: String, _ keyClass: KeyClass, _ group: String) throws -> [UInt8]
    public var exists: @Sendable (_ tag: String, _ group: String) -> Bool
    public var sign: @Sendable (
        _ tag: String,
        _ group: String,
        _ message: [UInt8],
        _ token: AuthToken
    ) throws -> [UInt8]
    public var delete: @Sendable (_ tag: String, _ group: String) -> OSStatus

    /// live is the whole Secure Enclave surface. No test calls it.
    public static let live = KeyAPI(
        create: { tag, keyClass, group in
            try KeyAPI.create(tag: tag, keyClass: keyClass, group: group)
        },
        exists: { tag, group in
            KeyAPI.find(tag: tag, group: group, context: nil).status == errSecSuccess
        },
        sign: { tag, group, message, token in
            try KeyAPI.sign(tag: tag, group: group, message: message, token: token)
        },
        delete: { tag, group in
            SecItemDelete(KeyAPI.keyQuery(tag: tag, group: group) as CFDictionary)
        }
    )

    /// Why the signer refused before the key was used.
    private struct Found {
        let status: OSStatus
        let key: SecKey?
    }

    private static func keyQuery(tag: String, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey as String,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom as String,
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    /// accessFlags is S10's table: key B proves a current fingerprint and is
    /// invalidated when the enrolled set changes; key P takes the device
    /// passcode, or a paired companion device on macOS 15 and later.
    private static func accessFlags(for keyClass: KeyClass) -> SecAccessControlCreateFlags {
        if keyClass == .biometric {
            return [.biometryCurrentSet]
        }
        if #available(macOS 15.0, *) {
            return [.devicePasscode, .or, .companion]
        }
        return [.devicePasscode]
    }

    private static func create(tag: String, keyClass: KeyClass, group: String) throws -> [UInt8] {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            accessFlags(for: keyClass),
            &error
        ) else {
            throw EnclaveError.keyMissing
        }
        let attributes: [String: Any] = [
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave as String,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom as String,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessGroup as String: group,
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error),
              let publicKey = SecKeyCopyPublicKey(key),
              let representation = SecKeyCopyExternalRepresentation(publicKey, &error) else {
            throw EnclaveError.keyMissing
        }
        return Array(representation as Data)
    }

    /// find copies the key's reference, with the evaluated context when there
    /// is one. interactionNotAllowed keeps that sheet from appearing twice.
    private static func find(tag: String, group: String, context: AuthToken?) -> Found {
        var query = keyQuery(tag: tag, group: group)
        query[kSecReturnRef as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne as String
        if let evaluated = context?.context as? LAContext {
            evaluated.interactionNotAllowed = true
            query[kSecUseAuthenticationContext as String] = evaluated
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let result else {
            return Found(status: status, key: nil)
        }
        let key = result as! SecKey
        return Found(status: status, key: key)
    }

    private static func sign(
        tag: String,
        group: String,
        message: [UInt8],
        token: AuthToken
    ) throws -> [UInt8] {
        let found = find(tag: tag, group: group, context: token)
        guard found.status == errSecSuccess, let key = found.key else {
            throw EnclaveError.keyMissing
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            Data(message) as CFData,
            &error
        ) else {
            throw EnclaveError.keyMissing
        }
        return Array(signature as Data)
    }
}

/// Why a signing or a key operation was refused.
public enum EnclaveError: Error, Equatable {
    case noFreshAuthentication
    case keyMissing
}

/// The key tags (ruling S10): both carry the security epoch, so an epoch
/// change makes the old keys unreachable.
public enum KeyNames {
    public static func tag(_ keyClass: KeyClass, epoch: Int) -> String {
        let suffix = keyClass == .biometric ? "key-b" : "key-p"
        return "dev.shadow.tailkeeper.approver.e\(epoch).\(suffix)"
    }
}

/// The signer that hands a message to the Secure Enclave. It signs only with
/// the token the sheet left for that class, and the token is spent by the
/// attempt whether or not the key then signs.
public struct SecureEnclaveSigner: Signer, Sendable {
    private let teamID: String
    private let box: ApprovalContextBox
    private let api: KeyAPI

    public init(teamID: String, box: ApprovalContextBox, api: KeyAPI = .live) {
        self.teamID = teamID
        self.box = box
        self.api = api
    }

    public func createKeys() throws -> [(KeyClass, [UInt8])] {
        let group = KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
        return try [KeyClass.biometric, .passcode].map { keyClass in
            (keyClass, try api.create(KeyNames.tag(keyClass, epoch: securityEpoch), keyClass, group))
        }
    }

    public func deleteKeys() {
        let group = KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
        for keyClass in [KeyClass.biometric, .passcode] {
            _ = api.delete(KeyNames.tag(keyClass, epoch: securityEpoch), group)
        }
    }

    public func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        guard let token = box.take(for: keyClass) else {
            throw EnclaveError.noFreshAuthentication
        }
        return try api.sign(
            KeyNames.tag(keyClass, epoch: securityEpoch),
            KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch),
            message,
            token
        )
    }
}

/// The live sheet: a fresh LAContext per call. The context that answered is
/// the one the signer receives.
public struct SystemPolicyEvaluator: PolicyEvaluator, Sendable {
    public init() {}

    public func canEvaluateBiometrics() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    public func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken {
        let context = LAContext()
        let policy: LAPolicy = biometricOnly
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        _ = try await context.evaluatePolicy(policy, localizedReason: reason)
        return AuthToken(context: context)
    }
}

/// The approval sheet and the owner's settings sheet, over one evaluator.
/// `either` asks the owner policy and is reported as passcode, because macOS
/// does not say whether the passcode or a companion device answered; the
/// owner authentication used by settings stores no token, so it cannot sign.
public struct LocalAuthenticator: Authenticator, OwnerAuthenticator, Sendable {
    private let teamID: String
    private let box: ApprovalContextBox
    private let evaluator: PolicyEvaluator
    private let keys: KeyAPI

    public init(
        teamID: String,
        box: ApprovalContextBox,
        evaluator: PolicyEvaluator,
        keys: KeyAPI = .live
    ) {
        self.teamID = teamID
        self.box = box
        self.evaluator = evaluator
        self.keys = keys
    }

    /// touchIDAvailable is usable biometry now and key B already created.
    public var touchIDAvailable: Bool {
        let group = KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
        let tag = KeyNames.tag(.biometric, epoch: securityEpoch)
        return evaluator.canEvaluateBiometrics() && keys.exists(tag, group)
    }

    public func approve(reason: String, requirement: Requirement) async throws -> KeyClass {
        let biometricOnly: Bool
        let keyClass: KeyClass
        switch requirement {
        case .biometricOnly:
            biometricOnly = true
            keyClass = .biometric
        case .passcodeOnly, .either:
            biometricOnly = false
            keyClass = .passcode
        }
        let token: AuthToken
        do {
            token = try await evaluator.evaluate(biometricOnly: biometricOnly, reason: reason)
        } catch {
            throw Denied()
        }
        box.put(token, for: keyClass)
        return keyClass
    }

    public func authenticateOwner(reason: String) async throws {
        do {
            _ = try await evaluator.evaluate(biometricOnly: false, reason: reason)
        } catch {
            throw Denied()
        }
    }
}
