import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let goSealedPlan = Array(#"{"digest":"sha256:00","id":"0123456789ab","version":2}"#.utf8)

private struct SoftwareSigner: Signer {
    let pair: P256.Signing.PrivateKey

    func sign(_ message: [UInt8], keyClass: KeyClass) async throws -> [UInt8] {
        let signature = try pair.signature(for: Data(message))
        return Array(signature.derRepresentation)
    }
}

final class SigningTests: XCTestCase {
    // R6, and the same literal Go's TestMessageIsExactBytes checks.
    func testMessageBytesMatchGoLiteral() {
        let digest = Array(SHA256.hash(data: Data(goSealedPlan)))
        let message = SignedMessage.bytes(
            id: "0123456789ab",
            sealedSHA256: digest,
            passwordAsPresence: false
        )
        let want = "tailkeeper-plan-v1\n0123456789ab\nsha256:3f22ac63cff41ad9f2054ff9262055fcd702d0e3325db17d00c47af5eda47b57"
        XCTAssertEqual(String(decoding: message, as: UTF8.self), want)
    }

    // The unflagged message is byte-identical to slice 1's R6 message: old
    // signed messages and Go's existing verifier keep working.
    func testUnflaggedMessageIsSliceOneBytes() {
        let digest = Array(SHA256.hash(data: Data(goSealedPlan)))
        let message = SignedMessage.bytes(
            id: "0123456789ab",
            sealedSHA256: digest,
            passwordAsPresence: false
        )
        let want = Array(
            "tailkeeper-plan-v1\n0123456789ab\nsha256:3f22ac63cff41ad9f2054ff9262055fcd702d0e3325db17d00c47af5eda47b57".utf8
        )
        XCTAssertEqual(message, want)
        XCTAssertFalse(String(decoding: message, as: UTF8.self).hasSuffix("\n"))
    }

    // Ruling S3: the opt-in adds exactly one line and no trailing newline, so
    // the flag is inside the signed bytes rather than beside them.
    func testFlaggedMessageAddsOneLine() {
        let digest = Array(SHA256.hash(data: Data(goSealedPlan)))
        let message = SignedMessage.bytes(
            id: "0123456789ab",
            sealedSHA256: digest,
            passwordAsPresence: true
        )
        let want = Array(
            "tailkeeper-plan-v1\n0123456789ab\nsha256:3f22ac63cff41ad9f2054ff9262055fcd702d0e3325db17d00c47af5eda47b57\npassword-as-presence".utf8
        )
        XCTAssertEqual(message, want)
        XCTAssertTrue(String(decoding: message, as: UTF8.self).hasSuffix("\npassword-as-presence"))
        XCTAssertFalse(String(decoding: message, as: UTF8.self).hasSuffix("\n"))
    }

    func testSoftwareKeySignatureVerifies() async throws {
        // A software P-256 key stands in for the Secure Enclave (ruling R1). The
        // signature is X9.62 DER over SHA-256 of the message, which is what Go
        // checks with ecdsa.VerifyASN1.
        let pair = P256.Signing.PrivateKey()
        let signer = SoftwareSigner(pair: pair)
        let message = SignedMessage.bytes(
            id: "0123456789ab",
            sealedSHA256: Array(SHA256.hash(data: Data(goSealedPlan))),
            passwordAsPresence: false
        )
        let der = try await signer.sign(message, keyClass: .biometric)
        let signature = try P256.Signing.ECDSASignature(derRepresentation: der)
        XCTAssertTrue(pair.publicKey.isValidSignature(signature, for: Data(message)))
        XCTAssertFalse(pair.publicKey.isValidSignature(signature, for: Data(message + [0x21])))
        XCTAssertEqual(KeyClass.biometric.assurance, "presence")
        XCTAssertEqual(KeyClass.passcode.assurance, "session")
    }
}
