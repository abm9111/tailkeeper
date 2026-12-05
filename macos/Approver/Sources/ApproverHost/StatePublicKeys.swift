// The live PublicKeysProvider (decision D1, ruling C3): the keys setup stored in
// the helper's state, handed to Go after the hello answer so it can compare them
// with the hash it pinned. The provider reads the state, it never creates a key
// and never touches the Secure Enclave.

import ApproverCore
import Foundation

/// The saved state's public keys. A helper that is not configured, a state that
/// holds none (a blob written before the helper kept them) and a state that
/// cannot be loaded all answer an empty list, so the approve launch refuses
/// not_configured rather than offering a pin that cannot match.
public struct StatePublicKeys: PublicKeysProvider {
    private let state: StateStore

    public init(state: StateStore) {
        self.state = state
    }

    public func publicKeys() async -> [(KeyClass, [UInt8])] {
        guard let helper = try? await state.load(), helper.configured else {
            return []
        }
        return helper.publicKeys.map { ($0.keyClass, $0.x963) }
    }
}
