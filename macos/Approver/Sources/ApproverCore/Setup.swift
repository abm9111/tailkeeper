// The setup session (spec §2, rulings B6, B7 and R5). Setup is the one place
// the helper stores a write credential, so every step that can fail is ordered
// and every failure after the secret is stored undoes it: no Mac is left with a
// working write secret whose owner saw an error. The paste comes from the
// helper's own window, never from Go; both tokens the client proves are
// discarded unused; and the helper is configured only after the keys have
// signed one test message per created key class and every signature verified.

import CryptoKit
import Foundation

/// The keys setup creates. The live value is SecureEnclaveSigner, wired by the
/// executable: createKeys takes whether usable biometry exists, creates key P
/// always and key B only when it does, and deleteKeys removes both.
public protocol KeyMaker: Sendable {
    func createKeys(biometric: Bool) throws -> [(KeyClass, [UInt8])]
    /// throws so a failed deletion is reported (final review F1, M5): setup's
    /// undo must be able to tell the owner a key could not be removed.
    func deleteKeys() throws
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
    /// The reported scope is not devices:core but contains it as an item and
    /// names more: the client can do more than tailkeeper allows (API-001).
    case overScoped
    /// The answer names no scope: the member is absent or empty (API-001).
    case scopeMissing
    /// Any other scope that is not exactly devices:core, such as a narrower
    /// one or one that does not contain it (API-001).
    case wrongScope
    case tokenFailed
    case storeFailed
    case keysFailed
    case testDenied
    case proofFailed
    case stateUnsaved
    case epochTooOld
    case alreadyConfigured
    case inProgress
    /// The person closed the setup window (review 3, I8): the window, not the
    /// session, throws it, and it ends the run without storing anything.
    case cancelled
    /// The undo could not remove everything setup stored or created (final
    /// review F1, M5): the run replaces its original refusal with this one, so
    /// the owner is told to run Remove in the settings window instead of being
    /// told the stored credential is gone.
    case undoIncomplete
}

/// One setup run: validate the paste, check the epoch, refuse a helper that is
/// already configured, ask the owner, prove the client's own scope with an
/// un-narrowed request, prove the narrowed grant, store the secret, create the
/// keys, sign one test message per created key class, then mark the helper
/// configured. Any failure after the store removes the secret and the keys it
/// created — a thrown refusal or a cancelled task alike (review 4, D-I1).
/// It is an actor, and the inProgress flag makes the claim true even
/// across the awaits (review 2, M2): a second run while one is running refuses
/// instead of interleaving.
public actor SetupSession {
    /// The owner authentication and the test approvals all carry this reason.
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

    private var inProgress = false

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

    /// testMessage is the exact byte string the test approvals sign (B7):
    /// "tailkeeper-setup-v1", a newline, and the tailnet ID, with no trailing
    /// newline.
    public static func testMessage(tailnetID: String) -> [UInt8] {
        Array("tailkeeper-setup-v1\n".utf8) + Array(tailnetID.utf8)
    }

    /// run is B7's order. The paste is validated before anything else runs, the
    /// epoch and the configured gate are checked before the owner is asked, and
    /// the client's own scope is checked before the secret is stored, so an
    /// over-scoped client never leaves a credential behind. A cancelled task —
    /// the window close, Go's cancel, the EOF or the setup bound — answers the
    /// cancelled refusal at the await it is parked in (review 4, D-I1), and
    /// once the secret is stored a cancellation undoes exactly like a thrown
    /// refusal.
    public func run(
        body: SetupBody,
        clientID: String,
        secret: String
    ) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        guard !inProgress else { throw .inProgress }
        inProgress = true
        defer { inProgress = false }
        let paste = try Self.paste(clientID: clientID, secret: secret)
        try Self.checkCancelled()
        let helper = try await currentState()
        try Self.checkCancelled()
        try checkEpoch(body.epoch, helper: helper)
        guard !helper.configured else { throw .alreadyConfigured }

        try Self.checkCancelled()
        try await authenticateOwner()
        try Self.checkCancelled()

        // Review 2, I3: two token requests. The probe asks the endpoint what
        // the client itself may do, with no scope and no tags; only a client
        // whose own grant is exactly devices:core goes on to the narrowed
        // request that carries the setup tags. Both tokens are discarded
        // unused, and the probe's response shape is unverified against the
        // live endpoint until slice 3's live item 6, so a missing scope member
        // refuses here and fails closed.
        let probe = try await requestScopeProbe(paste)
        try Self.checkScope(probe.scope)
        try Self.checkCancelled()
        let grant = try await requestGrant(body: body, paste: paste)
        try Self.checkScope(grant.scope)

        try Self.checkCancelled()
        // From the moment the store is called every failure — a thrown refusal
        // or a cancellation, including one that surfaces while the store runs
        // or at the check right after it (review 5, E-I1) — undoes the secret
        // and the keys, in exactly one place.
        do {
            try await storeSecret(paste, tailnetID: body.tailnetID)
            try Self.checkCancelled()
            let created = try await keyedSteps(epoch: body.epoch, tailnetID: body.tailnetID)
            return created
        } catch {
            // A failed undo replaces the refusal: the owner must be told the
            // cleanup did not finish, not that the stored credential is gone
            // (final review F1, M5).
            if !(await undo(tailnetID: body.tailnetID)) {
                throw SetupRefusal.undoIncomplete
            }
            throw error
        }
    }

    /// checkScope accepts exactly devices:core and names every other answer
    /// by what it was (API-001): no scope at all (absent, empty or only
    /// whitespace) is scopeMissing; a scope that holds devices:core as one
    /// whitespace-separated item beside at least one other item is
    /// overScoped; anything else, including devices:core with stray
    /// whitespace around it, is wrongScope.
    private static func checkScope(_ reported: String?) throws(SetupRefusal) {
        if reported == TailscaleClient.writeScope { return }
        let items = (reported ?? "").split(whereSeparator: \.isWhitespace).map(String.init)
        if items.isEmpty { throw .scopeMissing }
        if items.contains(TailscaleClient.writeScope), items.contains(where: { $0 != TailscaleClient.writeScope }) {
            throw .overScoped
        }
        throw .wrongScope
    }

    /// checkCancelled turns a cancelled task into the cancelled refusal at
    /// every await boundary (review 4, D-I1): a cancel must stop the run
    /// between steps, not after the next one.
    private static func checkCancelled() throws(SetupRefusal) {
        if Task.isCancelled {
            throw SetupRefusal.cancelled
        }
    }

    /// keyedSteps is the part of setup that runs after the secret is stored:
    /// create the keys, prove each created key class with one test approval,
    /// then mark the helper configured. run's catch undoes whatever these
    /// steps stored or created.
    private func keyedSteps(epoch: Int, tailnetID: String) async throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        let created = try createKeys()
        try await proveKeys(tailnetID: tailnetID, created: created)
        try await markConfigured(epoch: epoch, tailnetID: tailnetID, created: created)
        return created
    }

    /// currentState loads the state the epoch and the configured gate read.
    private func currentState() async throws(SetupRefusal) -> HelperState {
        do {
            return try await state.load()
        } catch {
            try Self.checkCancelled()
            throw .stateUnsaved
        }
    }

    /// checkEpoch refuses a peer below this helper's epoch or below the highest
    /// epoch it has already recorded, before any side effect.
    private func checkEpoch(_ peerEpoch: Int, helper: HelperState) throws(SetupRefusal) {
        let floor = max(securityEpoch, helper.highestEpoch)
        guard peerEpoch >= floor else { throw .epochTooOld }
    }

    private func authenticateOwner() async throws(SetupRefusal) {
        do {
            try await owner.authenticateOwner(reason: Self.setupReason)
        } catch {
            try Self.checkCancelled()
            throw .notAuthenticated
        }
    }

    private func requestScopeProbe(_ paste: Paste) async throws(SetupRefusal) -> TokenGrant {
        do {
            return try await tailscale.scopeProbe(clientID: paste.clientID, secret: paste.secret)
        } catch {
            try Self.checkCancelled()
            throw .tokenFailed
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
            try Self.checkCancelled()
            throw .tokenFailed
        }
    }

    private func storeSecret(_ paste: Paste, tailnetID: String) async throws(SetupRefusal) {
        do {
            try await secrets.store(tailnetID: tailnetID, clientID: paste.clientID, secret: paste.secret)
        } catch {
            try Self.checkCancelled()
            throw .storeFailed
        }
    }

    private func createKeys() throws(SetupRefusal) -> [(KeyClass, [UInt8])] {
        do {
            // biometryUsable, not touchIDAvailable (final review F1, C1):
            // before setup runs key B does not exist, so touchIDAvailable
            // would be false on every Mac and a Touch ID Mac would never get
            // key B.
            return try keys.createKeys(biometric: auth.biometryUsable)
        } catch {
            throw .keysFailed
        }
    }

    /// proveKeys signs the test message once per created key class, through the
    /// real authenticator and signer, and verifies every signature with
    /// CryptoKit against the public key createKeys returned (review 2, M1).
    /// Key B signs behind the biometric-only sheet it was created with; key P
    /// behind the passcode-only one. A denied sheet, an answered class that is
    /// not the one asked for, a signature that does not verify and any other
    /// failure refuses as testDenied or proofFailed; a cancellation answers
    /// cancelled at the await it is parked in (review 4, D-I1). run undoes
    /// whatever these steps stored or created.
    private func proveKeys(tailnetID: String, created: [(KeyClass, [UInt8])]) async throws(SetupRefusal) {
        let message = Self.testMessage(tailnetID: tailnetID)
        for (keyClass, publicKey) in created {
            try Self.checkCancelled()
            let requirement: Requirement = keyClass == .biometric ? .biometricOnly : .passcodeOnly
            let answered: KeyClass
            do {
                answered = try await auth.approve(reason: Self.setupReason, requirement: requirement)
            } catch {
                try Self.checkCancelled()
                throw SetupRefusal.testDenied
            }
            try Self.checkCancelled()
            guard answered == keyClass else { throw SetupRefusal.proofFailed }
            let signature: [UInt8]
            do {
                signature = try await signer.sign(message, keyClass: answered)
            } catch {
                try Self.checkCancelled()
                throw SetupRefusal.testDenied
            }
            try Self.checkCancelled()
            guard Self.verifies(signature, message: message, publicKey: publicKey) else {
                throw SetupRefusal.proofFailed
            }
        }
    }

    /// verifies checks an X9.62 DER signature over SHA-256 of the message —
    /// the shape SecKeyCreateSignature's .ecdsaSignatureMessageX962SHA256 and
    /// CryptoKit both use — against the 65-byte X9.63 point createKeys
    /// returned.
    private static func verifies(_ signature: [UInt8], message: [UInt8], publicKey: [UInt8]) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: Data(publicKey)),
              let answer = try? P256.Signing.ECDSASignature(derRepresentation: Data(signature)) else {
            return false
        }
        return key.isValidSignature(answer, for: Data(message))
    }

    /// markConfigured is the last step: the helper becomes configured only after
    /// the test approvals succeeded, and a state that cannot be saved undoes the
    /// secret and the keys rather than leaving a configured-looking failure.
    /// The cancelled task is checked before the save, so a close that arrived
    /// during the proofs cannot configure a helper whose undo is next; once the
    /// save succeeded the run is complete and reports its keys. The created
    /// public keys go into the same update (decision D1), so the state never
    /// holds keys before every proof passed and never says configured without
    /// them.
    private func markConfigured(
        epoch: Int,
        tailnetID: String,
        created: [(KeyClass, [UInt8])]
    ) async throws(SetupRefusal) {
        try Self.checkCancelled()
        let stored = created.map { StoredPublicKey(keyClass: $0.0, x963: $0.1) }
        do {
            try await state.update { helper in
                helper.configured = true
                helper.highestEpoch = max(helper.highestEpoch, min(epoch, securityEpoch))
                helper.publicKeys = stored
            }
        } catch {
            throw .stateUnsaved
        }
    }

    /// undo removes the secret first, then the keys, on a thrown refusal or a
    /// cancellation after the secret was stored (review 4, D-I1). It reports
    /// whether the removal fully succeeded (final review F1, M5): run throws
    /// undoIncomplete when it did not, so the owner is told to use Remove in
    /// the settings window instead of being told the credential is gone. A
    /// failed removal is not retried here.
    private func undo(tailnetID: String) async -> Bool {
        do {
            try await secrets.remove(tailnetID: tailnetID)
        } catch {
            return false
        }
        do {
            try keys.deleteKeys()
        } catch {
            return false
        }
        return true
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
