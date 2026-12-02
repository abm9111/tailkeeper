// The live Remove (ruling B8, agy review I-2): delete every write client this
// helper stored and both Secure Enclave keys across every access group the
// entitlement lists (current, and previous above epoch 1). A key status other
// than success or "not found" is a failed Remove, reported to the settings
// window; the tombstone is only written after every deletion succeeded.

import ApproverCore
import Security

/// The live Remover. The secret store and the signer are the same values the
/// helper uses elsewhere, so Remove touches the same stores setup wrote and
/// covers every epoch group in KeychainNames.accessGroups.
public struct LiveRemover: Remover {
    private let secrets: KeychainSecretStore
    private let signer: SecureEnclaveSigner
    private let epoch: Int

    public init(
        secrets: KeychainSecretStore,
        signer: SecureEnclaveSigner,
        epoch: Int = securityEpoch
    ) {
        self.secrets = secrets
        self.signer = signer
        self.epoch = epoch
    }

    /// removeAll deletes the secrets in each entitled epoch group first and
    /// both keys in each group second. A key that the Secure Enclave refuses
    /// to delete throws its status after every key deletion has been tried; a
    /// key that is already gone is not an error, so Remove is repeatable.
    public func removeAll() async throws {
        let groups = KeychainNames.accessGroups(teamID: secrets.teamID, epoch: epoch)
        for group in groups {
            let status = secrets.api.delete(
                KeychainQuery.deleteAll(service: KeychainNames.clientService, group: group)
            )
            guard status == errSecSuccess || status == errSecItemNotFound else {
                throw KeychainError.status(status)
            }
        }
        var keyFailure: OSStatus?
        for (offset, group) in groups.enumerated() {
            let groupEpoch = epoch - offset
            for keyClass in [KeyClass.biometric, .passcode] {
                let status = signer.api.delete(KeyNames.tag(keyClass, epoch: groupEpoch), group)
                if status != errSecSuccess, status != errSecItemNotFound, keyFailure == nil {
                    keyFailure = status
                }
            }
        }
        if let keyFailure {
            throw KeychainError.status(keyFailure)
        }
    }
}
