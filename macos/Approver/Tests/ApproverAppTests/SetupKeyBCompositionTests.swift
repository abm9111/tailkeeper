// The final-review F1 C1 composition: live LocalAuthenticator and
// SecureEnclaveSigner over a stateful in-memory key API and an evaluator that
// reports usable biometry, through the real SetupSession. A Mac with usable
// Touch ID must end setup with key B created, because setup asks
// biometryUsable — not touchIDAvailable, which is false until key B exists.
// No test touches the Keychain, the Secure Enclave or LocalAuthentication:
// every Apple call is behind the injected KeyAPI and PolicyEvaluator.

import ApproverCore
import CryptoKit
import Foundation
import Security
import XCTest

@testable import ApproverPlatform

private let compositionTeamID = "ABCDE12345"
private let compositionTailnetID = "T1234CNTRL"
private let compositionClientID = "kCompositionClient01"
private let compositionSecret = "EXAMPLE-not-a-real-credential"
private let compositionGrantBody = "{\"access_token\":\"EXAMPLE-setup-token\",\"scope\":\"devices:core\"}"

/// The wiring's KeyMaker conformance lives in the executable target, which
/// tests cannot import; this shim carries the same two adapter lines,
/// including the throwing deleteKeys the undo reports through (final review
/// F1, M5).
extension SecureEnclaveSigner: KeyMaker {
    public func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])] {
        try createKeys(biometryAvailable: biometric)
    }

    public func deleteKeys() throws {
        for (_, status) in deleteKeys() as [KeyClass: OSStatus] {
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw EnclaveError.status(status)
            }
        }
    }
}

/// InMemoryKeyring is the stateful fake KeyAPI: create generates a real
/// in-memory P-256 key under the tag and returns its X9.63 point, exists
/// reports what the ring holds, sign signs with the stored key, delete
/// removes it. A key exists only after create, exactly like the enclave.
private final class InMemoryKeyring: @unchecked Sendable {
    private let lock = NSLock()
    private var privateKeys: [String: P256.Signing.PrivateKey] = [:]

    func api() -> KeyAPI {
        KeyAPI(
            create: { tag, _, _ in
                let key = P256.Signing.PrivateKey()
                self.lock.lock()
                self.privateKeys[tag] = key
                self.lock.unlock()
                return Array(key.publicKey.x963Representation)
            },
            exists: { tag, _ in
                self.lock.lock()
                defer { self.lock.unlock() }
                return self.privateKeys[tag] != nil
            },
            sign: { tag, _, message, _ in
                self.lock.lock()
                let key = self.privateKeys[tag]
                self.lock.unlock()
                guard let key else { throw EnclaveError.keyMissing }
                return Array(try key.signature(for: Data(message)).derRepresentation)
            },
            delete: { tag, _ in
                self.lock.lock()
                defer { self.lock.unlock() }
                return self.privateKeys.removeValue(forKey: tag) == nil ? errSecItemNotFound : errSecSuccess
            }
        )
    }

    func holds(_ tag: String) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return privateKeys[tag] != nil
    }
}

/// The evaluator that reports usable biometry and answers the sheet with a
/// token, with no system sheet behind it.
private struct UsableBiometricsEvaluator: PolicyEvaluator {
    func canEvaluateBiometrics() -> Bool {
        true
    }

    func evaluate(biometricOnly: Bool, reason: String) async throws -> AuthToken {
        AuthToken(context: NSObject())
    }
}

private actor RecordingSecrets: SecretWriter {
    private var stored: [String] = []

    func store(tailnetID: String, clientID: String, secret: String) async throws {
        stored.append(tailnetID)
    }

    func remove(tailnetID: String) async throws {}

    func storedCount() -> Int {
        stored.count
    }
}

private actor UnconfiguredState: StateStore {
    private var helper: HelperState

    init() {
        helper = HelperState()
        helper.configured = false
    }

    func load() async throws -> HelperState {
        helper
    }

    func save(_ state: HelperState) async throws {
        helper = state
    }
}

private struct GrantingTransport: Transport {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        HTTPResponse(status: 200, headers: [:], body: Array(compositionGrantBody.utf8))
    }
}

final class SetupKeyBCompositionTests: XCTestCase {
    func testSetupOnATouchIDMacCreatesKeyB() async throws {
        let keyring = InMemoryKeyring()
        let box = ApprovalContextBox()
        let auth = LocalAuthenticator(
            teamID: compositionTeamID,
            box: box,
            evaluator: UsableBiometricsEvaluator(),
            keys: keyring.api()
        )
        let signer = SecureEnclaveSigner(teamID: compositionTeamID, box: box, api: keyring.api())
        let secrets = RecordingSecrets()
        let session = SetupSession(
            owner: auth,
            auth: auth,
            signer: signer,
            keys: signer,
            secrets: secrets,
            state: UnconfiguredState(),
            tailscale: TailscaleClient(transport: GrantingTransport())
        )
        let body = SetupBody(epoch: 1, tags: ["tag:ci"], tailnetID: compositionTailnetID)

        let created = try await session.run(body: body, clientID: compositionClientID, secret: compositionSecret)

        XCTAssertEqual(created.map { $0.0 }, [.passcode, .biometric], "a Mac with usable Touch ID ended setup without key B")
        let biometricTag = KeyNames.tag(.biometric, epoch: securityEpoch)
        let group = KeychainNames.accessGroup(teamID: compositionTeamID, epoch: securityEpoch)
        XCTAssertTrue(keyring.holds(biometricTag), "key B is not in the key ring after setup")
        XCTAssertTrue(keyring.api().exists(biometricTag, group), "the key API does not find key B after setup")
        XCTAssertTrue(auth.touchIDAvailable, "a Mac that created key B does not report Touch ID available")
        let stored = await secrets.storedCount()
        XCTAssertEqual(stored, 1, "setup did not store the credential once")
    }
}
