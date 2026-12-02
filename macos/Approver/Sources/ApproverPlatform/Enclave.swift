// The Secure Enclave keys and the system sheet (rulings R3, S0 and S10). Key B
// proves a current fingerprint; key P accepts the device passcode, or a paired
// companion device where the system offers it. Every dictionary and every flag
// the live calls use is built by a pure function in KeyAttributes, so the
// tests compare whole dictionaries and exact flag sets instead of trusting
// that a call happened; only the live KeyAPI touches the Secure Enclave. The
// evaluator is a protocol so every test runs without LocalAuthentication, and
// the live implementation is a fresh LAContext per call: the context the sheet
// evaluated is the one token the signer can take, exactly once and only within
// the approval window, with interaction turned off, so a signature never shows
// a second sheet.

import ApproverCore
import Foundation
// preconcurrency: an LAContext crosses into withTaskCancellationHandler's
// @Sendable cancel handler, where the same single context is invalidated.
@preconcurrency import LocalAuthentication
import Security

/// The system sheet, behind a protocol so a fake can stand in for it.
public protocol PolicyEvaluator: Sendable {
    func canEvaluateBiometrics() -> Bool
    func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken
}

/// The evaluated context, as the signer needs it. Its one property is opaque:
/// only the live key code looks inside, and it checks the type first. The
/// creation time bounds how long a token can outlive its approval (review 3,
/// M1): a token older than the sheet's 60-second window is refused.
public struct AuthToken: @unchecked Sendable {
    public let context: AnyObject
    public let createdAt: Date

    public init(context: AnyObject, createdAt: Date = Date()) {
        self.context = context
        self.createdAt = createdAt
    }
}

/// The single-use handoff between the sheet and the signature. A token is
/// taken once: a second take for the same class is nil, so one approval cannot
/// sign twice, a token for one class cannot sign the other, and a stale token
/// cannot sign at all.
public final class ApprovalContextBox: @unchecked Sendable {
    /// How long a token stays usable: the same 60-second window the approval
    /// popup lives in (spec section 3).
    public static let lifetime: TimeInterval = 60

    private let lock = NSLock()
    private var tokens: [KeyClass: AuthToken] = [:]

    public init() {}

    public func put(_ token: AuthToken, for keyClass: KeyClass) {
        lock.lock()
        defer { lock.unlock() }
        tokens[keyClass] = token
    }

    public func take(for keyClass: KeyClass, at now: Date = Date()) -> AuthToken? {
        lock.lock()
        defer { lock.unlock() }
        guard let token = tokens.removeValue(forKey: keyClass) else { return nil }
        guard now.timeIntervalSince(token.createdAt) <= Self.lifetime else { return nil }
        return token
    }

    /// clear drops every class, so an approval that never reaches signing
    /// cannot leave a token for a later one to use.
    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        tokens.removeAll()
    }
}

/// Every attribute dictionary the key code uses, in the shape the S0 spike
/// proved on the owner's Mac: data-protection keychain, the access group at
/// the top level, and `.privateKeyUsage` in the access-control flags. Pure
/// functions, so a test compares the whole value.
public enum KeyAttributes {
    /// flags is S10's table, plus the `.privateKeyUsage` the S0 spike proved
    /// is required: key B proves a current fingerprint and is invalidated when
    /// the enrolled set changes; key P takes the device passcode, or a paired
    /// companion device on macOS 15 and later.
    public static func flags(for keyClass: KeyClass) -> SecAccessControlCreateFlags {
        let factor: SecAccessControlCreateFlags
        if keyClass == .biometric {
            factor = [.biometryCurrentSet]
        } else if #available(macOS 15.0, *) {
            factor = [.devicePasscode, .or, .companion]
        } else {
            factor = [.devicePasscode]
        }
        return SecAccessControlCreateFlags.privateKeyUsage.union(factor)
    }

    /// accessControl builds the object the creation points at. It is the only
    /// place the protection class is named.
    public static func accessControl(for keyClass: KeyClass) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            flags(for: keyClass),
            &error
        ) else {
            throw KeyAPI.mappedError(error, fallback: .keyMissing)
        }
        return access
    }

    /// creation is the S0 attribute set: the token, type and size at the top
    /// level with the data-protection keychain and the access group, and the
    /// tag, permanence and access control inside the private-key attributes.
    public static func creation(
        tag: String,
        keyClass: KeyClass,
        group: String,
        access: SecAccessControl
    ) -> [String: Any] {
        _ = keyClass
        return [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom as String,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave as String,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: group,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: Data(tag.utf8),
                kSecAttrAccessControl as String: access,
            ] as [String: Any],
        ]
    }

    /// lookup is S0's copy-matching query. When a context is supplied it is
    /// the one the sheet evaluated, with interaction off so signing cannot
    /// raise a second sheet.
    public static func lookup(
        tag: String,
        group: String,
        context: LAContext?
    ) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey as String,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom as String,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: group,
            kSecReturnRef as String: true,
        ]
        if let context {
            context.interactionNotAllowed = true
            query[kSecUseAuthenticationContext as String] = context
        }
        return query
    }

    /// existence asks whether a key is there without ever showing a sheet.
    public static func existence(tag: String, group: String) -> [String: Any] {
        var query = lookup(tag: tag, group: group, context: nil)
        query[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUISkip as String
        query[kSecMatchLimit as String] = kSecMatchLimitOne as String
        return query
    }

    /// deletion is the S0 delete query: class, tag, data protection and group.
    public static func deletion(tag: String, group: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassKey as String,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrAccessGroup as String: group,
        ]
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

    /// live is the whole Secure Enclave surface: four calls and no branches.
    /// No test calls it.
    public static let live = KeyAPI(
        create: { tag, keyClass, group in
            try KeyAPI.makeKey(tag: tag, keyClass: keyClass, group: group)
        },
        exists: { tag, group in
            var result: CFTypeRef?
            return SecItemCopyMatching(
                KeyAttributes.existence(tag: tag, group: group) as CFDictionary,
                &result
            ) == errSecSuccess
        },
        sign: { tag, group, message, token in
            try KeyAPI.signature(tag: tag, group: group, message: message, token: token)
        },
        delete: { tag, group in
            SecItemDelete(KeyAttributes.deletion(tag: tag, group: group) as CFDictionary)
        }
    )

    private static func makeKey(tag: String, keyClass: KeyClass, group: String) throws -> [UInt8] {
        let access = try KeyAttributes.accessControl(for: keyClass)
        let attributes = KeyAttributes.creation(
            tag: tag,
            keyClass: keyClass,
            group: group,
            access: access
        )
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            throw mappedError(error, fallback: .keyMissing)
        }
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw EnclaveError.keyMissing
        }
        guard let representation = SecKeyCopyExternalRepresentation(publicKey, &error) else {
            throw mappedError(error, fallback: .keyMissing)
        }
        return Array(representation as Data)
    }

    /// authenticationContext refuses a token that is not the evaluated
    /// LAContext: a query without it would ask the system again, and signing
    /// without a fresh context is refused (ruling S10).
    static func authenticationContext(_ token: AuthToken) throws -> LAContext {
        guard let context = token.context as? LAContext else {
            throw EnclaveError.noFreshAuthentication
        }
        return context
    }

    private static func signature(
        tag: String,
        group: String,
        message: [UInt8],
        token: AuthToken
    ) throws -> [UInt8] {
        let context = try authenticationContext(token)
        let query = KeyAttributes.lookup(tag: tag, group: group, context: context)
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            throw EnclaveError.status(status)
        }
        guard let key = key(from: result) else {
            throw EnclaveError.keyMissing
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            Data(message) as CFData,
            &error
        ) else {
            throw mappedError(error, fallback: .keyMissing)
        }
        return Array(signature as Data)
    }

    /// key checks the CFTypeID before the cast, as the S0 spike did, and then
    /// downcasts the reference the check just proved is a SecKey: Swift treats
    /// both `as!` and `as?` to a CoreFoundation type as a compile error, and the
    /// lint ratchet refuses the force cast, so the guarded downcast is the one
    /// spelling left.
    static func key(from result: CFTypeRef?) -> SecKey? {
        guard let result, CFGetTypeID(result) == SecKeyGetTypeID() else { return nil }
        return unsafeDowncast(result, to: SecKey.self)
    }

    /// mappedError keeps the OSStatus a Security failure carries instead of
    /// flattening every platform failure to keyMissing (review 3, M3).
    static func mappedError(_ error: Unmanaged<CFError>?, fallback: EnclaveError) -> EnclaveError {
        guard let error else { return fallback }
        let failure = error.takeRetainedValue()
        guard (CFErrorGetDomain(failure) as String) == NSOSStatusErrorDomain else {
            return fallback
        }
        return .status(OSStatus(CFErrorGetCode(failure)))
    }
}

/// Why a signing or a key operation was refused.
public enum EnclaveError: Error, Equatable {
    case noFreshAuthentication
    case keyMissing
    /// status carries the platform's own OSStatus, so a setup failure names
    /// what Security said instead of a generic "missing key".
    case status(OSStatus)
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
/// attempt whether or not the key then signs. Setup creates key P always, and
/// key B only when this Mac can evaluate biometrics (review 3, I1): the
/// owner's Mac has no usable Touch ID, and failing there must not stop P from
/// being created. Each tag is deleted first, as the S0 spike did, so a retry
/// cannot leave a second key under the same tag.
public struct SecureEnclaveSigner: Signer, Sendable {
    private let teamID: String
    private let box: ApprovalContextBox
    private let api: KeyAPI
    private let biometricsAvailable: @Sendable () -> Bool

    public init(
        teamID: String,
        box: ApprovalContextBox,
        api: KeyAPI = .live,
        canEvaluateBiometrics: @escaping @Sendable () -> Bool = {
            SystemPolicyEvaluator().canEvaluateBiometrics()
        }
    ) {
        self.teamID = teamID
        self.box = box
        self.api = api
        self.biometricsAvailable = canEvaluateBiometrics
    }

    /// createKeys returns the classes that exist after the call. A failure
    /// deletes what this call created and rethrows the original error, so a
    /// partial set is never reported as a setup.
    public func createKeys() throws -> [(KeyClass, [UInt8])] {
        try createKeys(biometryAvailable: biometricsAvailable())
    }

    /// createKeys(biometryAvailable:) is the same creation with the caller's
    /// own answer (review 3, M9): the session's flag decides whether key B is
    /// created, so the live biometry check and the wiring's flag cannot
    /// silently disagree.
    public func createKeys(biometryAvailable: Bool) throws -> [(KeyClass, [UInt8])] {
        let group = KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
        var created: [(KeyClass, [UInt8])] = []
        do {
            created.append((.passcode, try make(.passcode, group: group)))
            if biometryAvailable {
                created.append((.biometric, try make(.biometric, group: group)))
            }
            return created
        } catch {
            for (keyClass, _) in created {
                _ = api.delete(KeyNames.tag(keyClass, epoch: securityEpoch), group)
            }
            throw error
        }
    }

    private func make(_ keyClass: KeyClass, group: String) throws -> [UInt8] {
        let tag = KeyNames.tag(keyClass, epoch: securityEpoch)
        _ = api.delete(tag, group)
        return try api.create(tag, keyClass, group)
    }

    /// deleteKeys removes both classes and reports each status, so a failed
    /// removal is not silently treated as removed.
    @discardableResult
    public func deleteKeys() -> [KeyClass: OSStatus] {
        let group = KeychainNames.accessGroup(teamID: teamID, epoch: securityEpoch)
        var statuses: [KeyClass: OSStatus] = [:]
        for keyClass in [KeyClass.biometric, .passcode] {
            statuses[keyClass] = api.delete(KeyNames.tag(keyClass, epoch: securityEpoch), group)
        }
        return statuses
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
/// the one the signer receives. A biometric-only sheet hides the password
/// fallback, and an evaluation that reports false is a denial, not a success.
public struct SystemPolicyEvaluator: PolicyEvaluator, Sendable {
    public init() {}

    public func canEvaluateBiometrics() -> Bool {
        LAContext().canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
    }

    public func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken {
        let context = LAContext()
        if biometricOnly {
            context.localizedFallbackTitle = ""
        }
        let policy: LAPolicy = biometricOnly
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        // A cancel while the sheet is up invalidates the context, so the
        // pending evaluatePolicy returns at once and the sheet goes away
        // (review 1, I-1): nothing can be approved after the caller gave up.
        let answered: Bool = try await withTaskCancellationHandler {
            try await context.evaluatePolicy(policy, localizedReason: reason)
        } onCancel: {
            context.invalidate()
        }
        guard answered else {
            throw Denied()
        }
        return AuthToken(context: context)
    }
}

/// The approval sheet and the owner's settings sheet, over one evaluator.
/// `either` asks the owner policy and is reported as passcode, because macOS
/// does not say whether the passcode or a companion device answered; the
/// owner authentication used by settings stores no token, so it cannot sign.
/// approve clears both classes first, so a token from an earlier attempt can
/// never be spent by this one.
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

    /// biometryUsable is usable biometry now, without asking whether key B
    /// exists (final review F1, C1): setup asks this, so a Touch ID Mac
    /// creates key B before the key exists; touchIDAvailable keeps meaning
    /// usable biometry and a created key B, which is what the key-class
    /// decision reads.
    public var biometryUsable: Bool {
        evaluator.canEvaluateBiometrics()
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
        box.clear()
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
