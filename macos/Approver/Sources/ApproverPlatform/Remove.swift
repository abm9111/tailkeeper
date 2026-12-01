// The live Remove (ruling B8): delete every write client this helper stored,
// then both Secure Enclave keys of the current epoch. A key status other than
// success or "not found" is a failed Remove, reported to the settings window;
// the tombstone is only written after both steps succeeded. Keys are already
// unreachable after the access-group change, so a failed removal is a repair,
// not a leak.

import ApproverCore
import Security

/// The live Remover. The secret store and the signer are the same values the
/// helper uses elsewhere, so Remove touches exactly what setup wrote.
public struct LiveRemover: Remover {
    private let secrets: KeychainSecretStore
    private let signer: SecureEnclaveSigner

    public init(secrets: KeychainSecretStore, signer: SecureEnclaveSigner) {
        self.secrets = secrets
        self.signer = signer
    }

    /// removeAll deletes the secrets first and the keys second. A key that the
    /// Secure Enclave refuses to delete throws its status; a key that is
    /// already gone is not an error, so Remove is repeatable.
    public func removeAll() async throws {
        try await secrets.removeAll()
        for (_, status) in signer.deleteKeys() where status != errSecSuccess && status != errSecItemNotFound {
            throw KeychainError.status(status)
        }
    }
}
