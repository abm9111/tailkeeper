// The acceptance probes (ruling B13), compiled only into a build made with
// --acceptance: `approver acceptance <probe>` runs one probe against this Mac's
// real Keychain, Secure Enclave and LocalAuthentication and prints one status
// line. No probe prints a key, an identifier or the Team ID, and the release
// build compiles none of this file: check-bundle.sh refuses a binary that
// names a probe (ruling B11). The owner runs the probes by hand and records
// the statuses only (docs/approver-acceptance.md).
#if APPROVER_ACCEPTANCE

import AppKit
import ApproverApp
import ApproverCore
import ApproverPlatform
import ApproverUI
import CryptoKit
import Foundation
import Security

enum Acceptance {
    /// The probe names argv can carry, and the service the state probe uses:
    /// separate from the helper's own items, so cleanup cannot touch them.
    static let probeNames = [
        "keychain", "keys", "sign-p", "sign-b", "either", "no-second-sheet",
        "biometric-only", "exists-uiskip", "clamshell", "popup", "cleanup",
    ]
    static let service = "dev.shadow.tailkeeper.approver.acceptance"
    /// The message the signature probes sign: the setup test message over the
    /// test tailnet ID, never a real one.
    static let message = SetupSession.testMessage(tailnetID: "T1234CNTRL")

    /// exitCode is nil unless argv names exactly one known probe; a probe
    /// exits 0 when its status is ok and 1 when it is not.
    static func exitCode(for arguments: [String]) async -> Int32? {
        guard arguments.count == 2, arguments[0] == "acceptance",
              probeNames.contains(arguments[1]) else {
            return nil
        }
        return await run(arguments[1])
    }

    static func run(_ probe: String) async -> Int32 {
        do {
            switch probe {
            case "keychain":
                try keychain()
            case "keys":
                try keys()
            case "sign-p":
                try await sign(keyClass: .passcode, biometricOnly: false)
            case "sign-b":
                try await sign(keyClass: .biometric, biometricOnly: true)
            case "either":
                try await either()
            case "no-second-sheet":
                try await noSecondSheet()
            case "biometric-only":
                try await biometricOnly()
            case "exists-uiskip":
                try existsUISkip()
            case "clamshell":
                try clamshell()
            case "popup":
                try await popup()
            case "cleanup":
                try cleanup()
            default:
                throw ProbeFailure()
            }
            print("\(probe): ok")
            return 0
        } catch {
            print("\(probe): fail (\(describe(error)))")
            return 1
        }
    }

    /// Why a probe did not reach its ok status. It carries no value.
    struct ProbeFailure: Error {}

    /// The failure a probe's status line names (review 3, I6): the enclave
    /// error's case, or the OSStatus a status case carries, so the first
    /// signed run can tell a missing entitlement (-34018) from no usable
    /// biometry (-25293) or a duplicate item (-25299). Never a key, an
    /// identifier or the Team ID.
    static func describe(_ error: Error) -> String {
        guard let failure = error as? EnclaveError else {
            return "unknown"
        }
        switch failure {
        case .noFreshAuthentication:
            return "noFreshAuthentication"
        case .keyMissing:
            return "keyMissing"
        case .status(let status):
            return "status \(status)"
        }
    }

    // MARK: the probes

    /// keychain: a state round trip in the acceptance service.
    static func keychain() throws {
        let team = try TeamID.read(with: SecurityTaskEntitlements())
        let group = KeychainNames.accessGroup(teamID: team, epoch: securityEpoch)
        let api = KeychainAPI.live
        let payload = Data("{\"configured\":false}".utf8)
        let base: [String: any Sendable] = [
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: Self.service,
            kSecAttrAccount as String: "state",
            kSecAttrAccessGroup as String: group,
            kSecUseDataProtectionKeychain as String: true,
            kSecAttrSynchronizable as String: false,
        ]
        var add = base
        add[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly as String
        add[kSecValueData as String] = payload
        guard api.add(add) == errSecSuccess else {
            throw ProbeFailure()
        }
        var read = base
        read[kSecReturnData as String] = true
        read[kSecMatchLimit as String] = kSecMatchLimitOne as String
        let (status, data) = api.copyMatching(read)
        guard status == errSecSuccess, data == payload else {
            _ = api.delete(base)
            throw ProbeFailure()
        }
        guard api.delete(base) == errSecSuccess else {
            throw ProbeFailure()
        }
    }

    /// keys: create key P always, and key B when this Mac can evaluate
    /// biometrics, under the acceptance tag suffix.
    static func keys() throws {
        let api = KeyAPI.live
        _ = try createKey(.passcode, api: api)
        let evaluator = SystemPolicyEvaluator()
        if evaluator.canEvaluateBiometrics() {
            _ = try createKey(.biometric, api: api)
        }
    }

    /// sign-p and sign-b: create the key, show the sheet, sign, verify.
    static func sign(keyClass: KeyClass, biometricOnly: Bool) async throws {
        let api = KeyAPI.live
        let point = try createKey(keyClass, api: api)
        let evaluator = SystemPolicyEvaluator()
        let token = try await evaluator.evaluate(
            biometricOnly: biometricOnly,
            reason: "acceptance probe: sign with key \(keyClass.rawValue)"
        )
        let signature = try api.sign(tag(keyClass), try group(), Self.message, token)
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data(point))
        let derived = try P256.Signing.ECDSASignature(derRepresentation: Data(signature))
        guard publicKey.isValidSignature(derived, for: Data(Self.message)) else {
            throw ProbeFailure()
        }
    }

    /// either: what a `either` requirement reports on this Mac (I5 run 1).
    static func either() async throws {
        let team = try TeamID.read(with: SecurityTaskEntitlements())
        let api = KeyAPI.live
        _ = try createKey(.passcode, api: api)
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: team, box: box, evaluator: SystemPolicyEvaluator())
        let keyClass = try await auth.approve(reason: "acceptance probe: either", requirement: .either)
        print("either: \(keyClass.rawValue)")
    }

    /// no-second-sheet: one evaluated context signs once (I5 run 2). The box
    /// hands the token out once; a second take is nil, so a second signature
    /// is refused without ever showing a sheet.
    static func noSecondSheet() async throws {
        let team = try TeamID.read(with: SecurityTaskEntitlements())
        let api = KeyAPI.live
        _ = try createKey(.passcode, api: api)
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(teamID: team, box: box, evaluator: SystemPolicyEvaluator())
        _ = try await auth.approve(reason: "acceptance probe: no second sheet", requirement: .passcodeOnly)
        guard let token = box.take(for: .passcode) else {
            throw ProbeFailure()
        }
        _ = try api.sign(tag(.passcode), try group(), Self.message, token)
        guard box.take(for: .passcode) == nil else {
            throw ProbeFailure()
        }
    }

    /// biometric-only: the biometric sheet hides the password fallback (I5
    /// run 3). Needs usable biometry; without it the probe fails.
    static func biometricOnly() async throws {
        let api = KeyAPI.live
        let point = try createKey(.biometric, api: api)
        let evaluator = SystemPolicyEvaluator()
        let token = try await evaluator.evaluate(
            biometricOnly: true,
            reason: "acceptance probe: biometric only"
        )
        let signature = try api.sign(tag(.biometric), try group(), Self.message, token)
        let publicKey = try P256.Signing.PublicKey(x963Representation: Data(point))
        let derived = try P256.Signing.ECDSASignature(derRepresentation: Data(signature))
        guard publicKey.isValidSignature(derived, for: Data(Self.message)) else {
            throw ProbeFailure()
        }
    }

    /// exists-uiskip: a key is found and deleted through the UI-skip query,
    /// which never shows a sheet (review 3, n-5).
    static func existsUISkip() throws {
        let api = KeyAPI.live
        _ = try createKey(.passcode, api: api)
        guard api.exists(tag(.passcode), try group()) else {
            throw ProbeFailure()
        }
        guard api.delete(tag(.passcode), try group()) == errSecSuccess else {
            throw ProbeFailure()
        }
        guard !api.exists(tag(.passcode), try group()) else {
            throw ProbeFailure()
        }
    }

    /// clamshell: what setup reports with the lid closed (review 3, n-9) —
    /// the same canEvaluateBiometrics the key decision uses.
    static func clamshell() throws {
        let biometrics = SystemPolicyEvaluator().canEvaluateBiometrics()
        print("clamshell: biometrics=\(biometrics ? "yes" : "no")")
    }

    /// popup: the review popup over a made-up sheet, under the event loop
    /// every windowed mode runs (review 2, C1): without NSApplication
    /// running, no click or keystroke can arrive. The person watches that
    /// Approve stays disabled for 1.5 s, that Esc denies and that Return does
    /// not approve; the probe reports the answer.
    static func popup() async throws {
        let box = ProbeAnswerBox()
        await MainActor.run {
            AppLoop.run(
                policy: .accessory,
                delegate: nil,
                background: {
                    let reviewer = ReviewWindowController()
                    box.set(await reviewer.review(Self.sheet()))
                    return 0
                },
                finish: { _ in }
            )
        }
        guard let answer = box.answer else {
            throw ProbeFailure()
        }
        switch answer {
        case .approve:
            print("popup: approved")
        case .deny:
            print("popup: denied")
        case .cancelled:
            print("popup: cancelled")
        }
    }

    /// The answer the popup probe's loop produced, handed from the running
    /// application out to the probe.
    private final class ProbeAnswerBox: @unchecked Sendable {
        private let lock = NSLock()
        private var value: ReviewAnswer?

        func set(_ answer: ReviewAnswer) {
            lock.lock()
            defer { lock.unlock() }
            value = answer
        }

        var answer: ReviewAnswer? {
            lock.lock()
            defer { lock.unlock() }
            return value
        }
    }

    /// cleanup: delete every acceptance item and key this build made.
    static func cleanup() throws {
        let team = try TeamID.read(with: SecurityTaskEntitlements())
        let api = KeychainAPI.live
        let keys = KeyAPI.live
        _ = keys.delete(tag(.passcode), try group())
        _ = keys.delete(tag(.biometric), try group())
        _ = api.delete([
            kSecClass as String: kSecClassGenericPassword as String,
            kSecAttrService as String: Self.service,
            kSecAttrAccessGroup as String: KeychainNames.accessGroup(teamID: team, epoch: securityEpoch),
            kSecUseDataProtectionKeychain as String: true,
        ])
    }

    // MARK: shared probe parts

    private static func group() throws -> String {
        KeychainNames.accessGroup(teamID: try TeamID.read(with: SecurityTaskEntitlements()), epoch: securityEpoch)
    }

    /// tag is the epoch tag with the acceptance suffix, so a probe key can
    /// never be mistaken for a setup key.
    private static func tag(_ keyClass: KeyClass) -> String {
        KeyNames.tag(keyClass, epoch: securityEpoch) + ".acceptance"
    }

    /// createKey makes one acceptance key and leaves it for the probe (and
    /// cleanup) to use.
    private static func createKey(_ keyClass: KeyClass, api: KeyAPI) throws -> [UInt8] {
        let group = try group()
        _ = api.delete(tag(keyClass), group)
        return try api.create(tag(keyClass), keyClass, group)
    }

    /// sheet builds the made-up sheet the popup probe shows: the same pure
    /// builder the approval shows, over a made-up plan and facts.
    private static func sheet() -> ReviewSheet {
        let now = Date()
        let plan = SealedPlan(
            id: "acceptance",
            context: "acceptance",
            tailnetID: "T1234CNTRL",
            requester: Requester(kind: "mcp", client: "acceptance", session: "acceptance", verified: false),
            created: now,
            expires: now.addingTimeInterval(3600),
            createdNanos: 0,
            expiresNanos: 0,
            effectiveTier: "standard",
            flags: [],
            requiresSignature: true,
            step: TagStep(
                device: "nAAAA11CNTRL",
                tags: ["tag:acceptance", "tag:extra"],
                effects: [],
                tier: "standard",
                credential: "helper",
                scopes: ["devices:core"],
                precondition: "sha256-acceptance",
                preImage: ["tag:acceptance"],
                undo: "",
                summary: "",
                operations: []
            ),
            digest: "acceptance",
            sealedSHA256: []
        )
        let facts = Facts(
            currentTags: ["tag:acceptance"],
            userOwned: true,
            deviceName: "acceptance device",
            deviceID: "nAAAA11CNTRL"
        )
        return ReviewSheet.build(
            plan: plan,
            facts: facts,
            requirement: .either,
            explainerModelled: true,
            passwordAsPresence: false
        )
    }
}

#endif
