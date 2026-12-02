// The signed message (ruling R6): the exact bytes a Touch ID approval covers,
// and the one operation the Secure Enclave key performs. In this slice a
// software P-256 key signs in the tests; the protocol is the whole contract.
// The Authenticator protocol lives here beside the Signer it pairs with: it
// moved out of Session.swift because that file sat at the lint ratchet's
// file-length limit when the final-review fix needed the lines.

import Foundation

/// What asks the person and names the key class that answered (S2 supplies
/// LocalAuthentication and the Secure Enclave; tests supply a fake).
public protocol Authenticator: Sendable {
    /// Whether this Mac can evaluate biometrics now, whether or not key B
    /// already exists: setup creates key B on this answer (final review F1,
    /// C1). touchIDAvailable keeps meaning usable biometry and a created
    /// key B, which is what the key-class decision reads.
    var biometryUsable: Bool { get }
    var touchIDAvailable: Bool { get }
    func approve(reason: String, requirement: Requirement) async throws -> KeyClass
}

/// The message both sides sign and verify (R6): "tailkeeper-plan-v1", a
/// newline, the plan ID, a newline, and "sha256:" with the lowercase hex
/// SHA-256 of the sealed plan bytes. When passwordAsPresence is true (ruling
/// S3) a fourth line, "password-as-presence", follows. There is no trailing
/// newline, so the unflagged message is byte-identical to slice 1's.
public enum SignedMessage {
    public static func bytes(id: String, sealedSHA256: [UInt8], passwordAsPresence: Bool) -> [UInt8] {
        var out = Array(("tailkeeper-plan-v1\n" + id + "\nsha256:").utf8)
        let digits = Array("0123456789abcdef".utf8)
        out.reserveCapacity(out.count + sealedSHA256.count * 2)
        for byte in sealedSHA256 {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        if passwordAsPresence {
            out.append(contentsOf: Array("\npassword-as-presence".utf8))
        }
        return out
    }
}

/// What the approval sheet is signed with: key B or key P (R7). The signature
/// is X9.62 DER over SHA-256 of the message, which Go verifies with
/// ecdsa.VerifyASN1.
public protocol Signer: Sendable {
    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8]
}
