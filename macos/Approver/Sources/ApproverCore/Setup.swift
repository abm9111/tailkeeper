// The setup session (spec §2, rulings B6, B7 and R5). Setup is the one place
// the helper stores a write credential, so every step that can fail is ordered
// and every failure after the secret is stored undoes it: no Mac is left with a
// working write secret whose owner saw an error. The paste comes from the
// helper's own window, never from Go; the token that proves the client's scope
// is discarded unused; and the helper is configured only after the keys have
// signed one test message.

import Foundation

/// The keys setup creates. The live value is SecureEnclaveSigner, wired by the
/// executable: createKeys takes whether usable biometry exists, creates key P
/// always and key B only when it does, and deleteKeys removes both.
public protocol KeyMaker: Sendable {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])]
    func deleteKeys()
}

/// Where setup stores the write client's credentials. The live value is
/// KeychainSecretStore, wired by the executable: one item per tailnet, selected
/// by the tailnet ID and never by a context name (R5).
public protocol SecretWriter: Sendable {
    func store(tailnetID: String, clientID: String, secret: String) async throws
    func remove(tailnetID: String) async throws
}

/// Why setup did not finish. Each case names the step that refused, so the
/// window can say what to fix without inventing a message from an error's text.
public enum SetupRefusal: Error, Equatable {
    case badPaste
    case notAuthenticated
    case overScoped
    case tokenFailed
    case storeFailed
    case keysFailed
    case testDenied
    case stateUnsaved
    case epochTooOld
}

/// One setup run: validate the paste, ask the owner, prove the client's scope,
/// store the secret, create the keys, sign one test message, then mark the
/// helper configured. Any failure after the store removes the secret and the
/// keys it created. It is an actor so two setup runs cannot interleave.
public actor SetupSession {
    /// The owner authentication and the test approval both carry this reason.
    public static let setupReason = "set up tailkeeper changes on this Mac"
    /// The paste bounds B7 gives: a client ID of at most 128 printable ASCII
    /// bytes and a secret of at most 256, neither containing a space.
    public static let maxClientIDLength = 128
    public static let maxSecretLength = 256

    private let owner: OwnerAuthenticator
    private let auth: Authenticator
    private let signer: Signer
    private let keys: KeyMaker
    private let secrets: SecretWriter
    private let state: StateStore
    private let tailscale: TailscaleClient

    public init(
        owner: OwnerAuthenticator,
        auth: Authenticator,
        signer: Signer,
        keys: KeyMaker,
        secrets: SecretWriter,
        state: StateStore,
        tailscale: TailscaleClient
    ) {
        self.owner = owner
        self.auth = auth
        self.signer = signer
        self.keys = keys
        self.secrets = secrets
        self.state = state
        self.tailscale = tailscale
    }

    /// testMessage is the exact byte string the test approval signs (B7):
    /// "tailkeeper-setup-v1", a newline, and the tailnet ID, with no trailing
    /// newline.
    public static func testMessage(tailnetID: String) -> [UInt8] {
        Array("tailkeeper-setup-v1\n".utf8) + Array(tailnetID.utf8)
    }

    /// run is B7's order. The paste is validated before the owner is asked, the
    /// epoch is checked before either, and the token's scope is checked before
    /// the secret is stored, so an over-scoped client never leaves a credential
    /// behind.
    public func run(
        body: SetupBody,
        clientID: String,
        secret: String
    ) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        let paste = try Self.paste(clientID: clientID, secret: secret)
        try await checkEpoch(body.epoch)
        try await authenticateOwner()

        let grant = try await requestGrant(body: body, paste: paste)
        guard grant.scope == TailscaleClient.writeScope else { throw .overScoped }

        try await storeSecret(paste, tailnetID: body.tailnetID)
        let created = try await createKeys(tailnetID: body.tailnetID)
        try await proveKeys(tailnetID: body.tailnetID)
        try await markConfigured(epoch: body.epoch, tailnetID: body.tailnetID)
        return created
    }

    /// checkEpoch refuses a peer below this helper's epoch or below the highest
    /// epoch it has already recorded, before any side effect.
    private func checkEpoch(_ peerEpoch: Int) async throws(SetupRefusal) {
        let helper: HelperState
        do {
            helper = try await state.load()
        } catch {
            throw .stateUnsaved
        }
        let floor = max(securityEpoch, helper.highestEpoch)
        guard peerEpoch >= floor else { throw .epochTooOld }
    }

    private func authenticateOwner() async throws(SetupRefusal) {
        do {
            try await owner.authenticateOwner(reason: Self.setupReason)
        } catch {
            throw .notAuthenticated
        }
    }

    private func requestGrant(body: SetupBody, paste: Paste) async throws(SetupRefusal) -> TokenGrant {
        do {
            return try await tailscale.tokenGrant(
                clientID: paste.clientID,
                secret: paste.secret,
                scope: TailscaleClient.writeScope,
                tags: body.tags
            )
        } catch {
            throw .tokenFailed
        }
    }

    private func storeSecret(_ paste: Paste, tailnetID: String) async throws(SetupRefusal) {
        do {
            try await secrets.store(tailnetID: tailnetID, clientID: paste.clientID, secret: paste.secret)
        } catch {
            throw .storeFailed
        }
    }

    private func createKeys(tailnetID: String) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        do {
            return try keys.createKeys(biometric: auth.touchIDAvailable)
        } catch {
            await undo(tailnetID: tailnetID)
            throw .keysFailed
        }
    }

    /// proveKeys signs one message with a key the helper just created, through
    /// the real authenticator and signer. A denied sheet, a failed signature and
    /// a key class no created key matches all undo the setup.
    private func proveKeys(tailnetID: String) async throws(SetupRefusal) {
        do {
            let keyClass = try await auth.approve(reason: Self.setupReason, requirement: .either)
            _ = try await signer.sign(Self.testMessage(tailnetID: tailnetID), keyClass: keyClass)
        } catch {
            await undo(tailnetID: tailnetID)
            throw .testDenied
        }
    }

    /// markConfigured is the last step: the helper becomes configured only after
    /// the test approval succeeded, and a state that cannot be saved undoes the
    /// secret and the keys rather than leaving a configured-looking failure.
    private func markConfigured(epoch: Int, tailnetID: String) async throws(SetupRefusal) {
        do {
            try await state.update { helper in
                helper.configured = true
                helper.highestEpoch = max(helper.highestEpoch, min(epoch, securityEpoch))
            }
        } catch {
            await undo(tailnetID: tailnetID)
            throw .stateUnsaved
        }
    }

    /// undo removes the secret first, then the keys. A removal that fails is not
    /// retried here: the refusal already tells the owner setup failed, and the
    /// settings window's Remove is the way to clear anything left behind.
    private func undo(tailnetID: String) async {
        try? await secrets.remove(tailnetID: tailnetID)
        keys.deleteKeys()
    }

    /// Paste is the trimmed pair the window handed over. It is a value, so the
    /// untrimmed strings never travel further than this function.
    private struct Paste: Sendable {
        let clientID: String
        let secret: String
    }

    /// paste trims the surrounding whitespace and then requires 1 to the
    /// limit of printable ASCII bytes without a space (B7).
    private static func paste(clientID: String, secret: String) throws(SetupRefusal) -> Paste {
        guard let id = printable(clientID, limit: maxClientIDLength),
              let value = printable(secret, limit: maxSecretLength) else {
            throw .badPaste
        }
        return Paste(clientID: id, secret: value)
    }

    private static func printable(_ text: String, limit: Int) -> String? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let bytes = Array(trimmed.utf8)
        guard (1...limit).contains(bytes.count) else { return nil }
        guard bytes.allSatisfy({ $0 >= 0x21 && $0 <= 0x7E }) else { return nil }
        return trimmed
    }
}
