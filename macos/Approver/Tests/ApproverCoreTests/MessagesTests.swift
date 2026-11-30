import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

/// Which wire-level refusal an error is, so a test names it without repeating a
/// message that the decoder is free to word differently.
private enum RefusalKind: Equatable {
    case wrongKind
    case notCanonical
    case badField
}

private func messageError<T>(_ body: () throws -> T) -> WireError? {
    do {
        _ = try body()
        return nil
    } catch let error as WireError {
        return error
    } catch {
        return nil
    }
}

private func refusalKind(_ error: WireError?) -> RefusalKind? {
    guard case let .message(message) = error else { return nil }
    switch message {
    case .wrongKind(_, _):
        return .wrongKind
    case .notCanonical:
        return .notCanonical
    case .badField(_):
        return .badField
    }
}

private func helloBody(_ epoch: String) -> JSONValue {
    .object([("epoch", .number(epoch))])
}

private func helloFrame(_ body: JSONValue) -> Frame {
    Frame(kind: .hello, body: body)
}

private func approveBody(
    epoch: String = "1",
    modelled: Bool = false,
    assurance: String = "session",
    sealed: String = "c2VhbGVk",
    extra: Bool = false
) -> JSONValue {
    var members: [(key: String, value: JSONValue)] = [
        ("epoch", .number(epoch)),
        ("explainer_modelled", .bool(modelled)),
        ("min_assurance", .string(assurance)),
        ("sealed", .string(sealed)),
    ]
    if extra {
        members.append(("extra", .bool(true)))
    }
    return .object(members)
}

private func resultBody(
    keyClass: JSONValue = .null,
    outcome: String = "applied",
    passwordAsPresence: Bool = false,
    refusal: String = "",
    retryAfterSeconds: String = "0",
    signature: JSONValue = .null,
    status: String = "0",
    extra: Bool = false
) -> JSONValue {
    var members: [(key: String, value: JSONValue)] = [
        ("key_class", keyClass),
        ("outcome", .string(outcome)),
        ("password_as_presence", .bool(passwordAsPresence)),
        ("refusal", .string(refusal)),
        ("retry_after_seconds", .number(retryAfterSeconds)),
        ("signature", signature),
        ("status", .number(status)),
    ]
    if extra {
        members.append(("extra", .bool(true)))
    }
    return .object(members)
}

private func publicKey(_ keyClass: String, _ point: [UInt8], extra: Bool = false) -> JSONValue {
    var members: [(key: String, value: JSONValue)] = [
        ("class", .string(keyClass)),
        ("x963", .string(Data(point).base64EncodedString())),
    ]
    if extra {
        members.append(("extra", .bool(true)))
    }
    return .object(members)
}

private func publicKeysFrame(_ keys: [JSONValue]) -> Frame {
    Frame(kind: .publicKeys, body: .array(keys))
}

private func x963(_ key: P256.Signing.PrivateKey) -> [UInt8] {
    Array(key.publicKey.x963Representation)
}

final class MessagesTests: XCTestCase {
    func testMessagesHelloRoundTrip() throws {
        let frame = Messages.hello(epoch: 3)
        XCTAssertEqual(frame.kind, .hello)
        XCTAssertEqual(try Messages.decodeHello(frame), 3)
        XCTAssertEqual(try Wire.decode(try Wire.encode(frame)), frame)
    }

    func testMessagesHelloRefusals() {
        let cases: [(String, Frame, RefusalKind)] = [
            ("wrong kind", Frame(kind: .approve, body: helloBody("1")), .wrongKind),
            ("unknown member", helloFrame(.object([("epoch", .number("1")), ("extra", .bool(true))])), .notCanonical),
            ("case variant", helloFrame(.object([("Epoch", .number("1"))])), .notCanonical),
            ("not an object", helloFrame(.null), .notCanonical),
            ("non-integer epoch", helloFrame(helloBody("1.0")), .notCanonical),
            ("zero epoch", helloFrame(helloBody("0")), .badField),
            ("negative epoch", helloFrame(helloBody("-1")), .badField),
        ]
        for (name, frame, want) in cases {
            XCTAssertEqual(refusalKind(messageError { try Messages.decodeHello(frame) }), want, name)
        }
    }

    func testMessagesApproveRoundTrip() throws {
        let body = ApproveBody(
            epoch: 2,
            explainerModelled: true,
            minAssurance: .presence,
            sealed: Array("sealed".utf8)
        )
        let frame = Messages.approve(body)
        XCTAssertEqual(frame.kind, .approve)
        XCTAssertEqual(try Messages.decodeApprove(frame), body)
        XCTAssertEqual(try Wire.decode(try Wire.encode(frame)), frame)
    }

    func testMessagesApproveRefusals() {
        let missing = JSONValue.object([
            ("epoch", .number("1")),
            ("min_assurance", .string("session")),
            ("sealed", .string("c2VhbGVk")),
        ])
        let cases: [(String, Frame, RefusalKind)] = [
            ("wrong kind", Frame(kind: .hello, body: approveBody()), .wrongKind),
            ("unknown member", Frame(kind: .approve, body: approveBody(extra: true)), .notCanonical),
            ("missing member", Frame(kind: .approve, body: missing), .notCanonical),
            ("non-canonical base64", Frame(kind: .approve, body: approveBody(sealed: "YR==")), .notCanonical),
            ("zero epoch", Frame(kind: .approve, body: approveBody(epoch: "0")), .badField),
            ("unknown assurance", Frame(kind: .approve, body: approveBody(assurance: "admin")), .badField),
            ("empty sealed", Frame(kind: .approve, body: approveBody(sealed: "")), .badField),
        ]
        for (name, frame, want) in cases {
            XCTAssertEqual(refusalKind(messageError { try Messages.decodeApprove(frame) }), want, name)
        }
    }

    func testMessagesResultRoundTrip() throws {
        let applied = ApprovalResult(
            outcome: .applied,
            keyClass: .biometric,
            signature: [1, 2, 3],
            passwordAsPresence: true
        )
        let body = try Messages.decodeResult(Messages.result(applied))
        XCTAssertEqual(body.keyClass, .biometric)
        XCTAssertEqual(body.outcome, "applied")
        XCTAssertTrue(body.passwordAsPresence)
        XCTAssertEqual(body.refusal, "")
        XCTAssertEqual(body.retryAfterSeconds, 0)
        XCTAssertEqual(body.signature, [1, 2, 3])
        XCTAssertEqual(body.status, 0)

        let failed = ApprovalResult(outcome: .failed(503), keyClass: nil, signature: nil)
        let failedBody = try Messages.decodeResult(Messages.result(failed))
        XCTAssertEqual(failedBody.outcome, "failed")
        XCTAssertEqual(failedBody.status, 503)
        XCTAssertNil(failedBody.keyClass)
        XCTAssertNil(failedBody.signature)

        let refused = ApprovalResult(
            outcome: .refused(.rateLimited(until: Date(timeIntervalSince1970: 0))),
            keyClass: .passcode,
            signature: nil
        )
        let refusedBody = try Messages.decodeResult(Messages.result(refused))
        XCTAssertEqual(refusedBody.outcome, "refused")
        XCTAssertEqual(refusedBody.refusal, "rate_limited")
        XCTAssertEqual(refusedBody.keyClass, .passcode)
    }

    func testMessagesResultRefusals() {
        let missing = JSONValue.object([
            ("key_class", .null),
            ("outcome", .string("applied")),
            ("password_as_presence", .bool(false)),
            ("refusal", .string("")),
            ("retry_after_seconds", .number("0")),
            ("signature", .null),
        ])
        let cases: [(String, Frame, RefusalKind)] = [
            ("wrong kind", Frame(kind: .approve, body: resultBody()), .wrongKind),
            ("unknown member", Frame(kind: .result, body: resultBody(extra: true)), .notCanonical),
            ("missing member", Frame(kind: .result, body: missing), .notCanonical),
            ("non-canonical base64", Frame(kind: .result, body: resultBody(signature: .string("YR=="))), .notCanonical),
            ("unknown outcome", Frame(kind: .result, body: resultBody(outcome: "mystery")), .badField),
            ("refusal on an applied result", Frame(kind: .result, body: resultBody(refusal: "busy")), .badField),
            ("refused without a refusal", Frame(kind: .result, body: resultBody(outcome: "refused")), .badField),
            ("unknown refusal", Frame(kind: .result, body: resultBody(outcome: "refused", refusal: "mystery")), .badField),
            ("negative status", Frame(kind: .result, body: resultBody(status: "-1")), .badField),
            ("negative retry", Frame(kind: .result,
                body: resultBody(outcome: "refused", refusal: "rate_limited", retryAfterSeconds: "-1")), .badField),
            ("unknown key class", Frame(kind: .result, body: resultBody(keyClass: .string("webauthn"))), .badField),
        ]
        for (name, frame, want) in cases {
            XCTAssertEqual(refusalKind(messageError { try Messages.decodeResult(frame) }), want, name)
        }
    }

    func testMessagesPublicKeysRoundTrip() throws {
        let first = P256.Signing.PrivateKey()
        let second = P256.Signing.PrivateKey()
        let keys: [(KeyClass, [UInt8])] = [(.biometric, x963(first)), (.passcode, x963(second))]
        let frame = Messages.publicKeys(keys)
        XCTAssertEqual(frame.kind, .publicKeys)
        let decoded = try Messages.decodePublicKeys(frame)
        XCTAssertEqual(decoded.count, 2)
        XCTAssertEqual(decoded[0].0, .biometric)
        XCTAssertEqual(decoded[0].1, keys[0].1)
        XCTAssertEqual(decoded[1].0, .passcode)
        XCTAssertEqual(decoded[1].1, keys[1].1)
        XCTAssertEqual(try Wire.decode(try Wire.encode(frame)), frame)
    }

    func testMessagesPublicKeysRefusals() {
        let point = x963(P256.Signing.PrivateKey())
        let cases: [(String, Frame, RefusalKind)] = [
            ("wrong kind", Frame(kind: .hello, body: .array([publicKey("biometric", point)])), .wrongKind),
            ("not an array", Frame(kind: .publicKeys, body: .object([])), .notCanonical),
            ("empty list", publicKeysFrame([]), .badField),
            ("unknown member", publicKeysFrame([publicKey("biometric", point, extra: true)]), .notCanonical),
            ("unknown class", publicKeysFrame([publicKey("webauthn", point)]), .badField),
            ("short point", publicKeysFrame([publicKey("biometric", Array(point.dropLast()))]), .badField),
            ("wrong prefix", publicKeysFrame([publicKey("biometric", [3] + Array(point.dropFirst()))]), .badField),
            ("not a point", publicKeysFrame([
                publicKey("biometric", [4] + [UInt8](repeating: 0, count: 64)),
            ]), .badField),
            ("duplicate point", publicKeysFrame([
                publicKey("biometric", point),
                publicKey("passcode", point),
            ]), .badField),
            ("non-canonical base64", publicKeysFrame([
                .object([("class", .string("biometric")), ("x963", .string("YR=="))]),
            ]), .notCanonical),
        ]
        for (name, frame, want) in cases {
            XCTAssertEqual(refusalKind(messageError { try Messages.decodePublicKeys(frame) }), want, name)
        }
    }

    func testMessagesCancelBody() throws {
        let frame = Messages.cancel()
        XCTAssertEqual(frame, Frame(kind: .cancel, body: .null))
        XCTAssertEqual(try Wire.decode(try Wire.encode(frame)), frame)
    }

    func testRefusalNamesAreGoNames() {
        let goNames = [
            "unsupported_tool", "lifetime_too_long", "expired", "precondition_drift",
            "kill_switch_on", "rate_limited", "suppressed_after_deny", "daily_cap",
            "busy", "already_used", "epoch_too_old", "not_configured",
            "wrong_key_class", "state_unsaved", "presence_unavailable",
        ]
        XCTAssertEqual(Messages.refusals, goNames)
        let cases: [Refusal] = [
            .unsupportedTool, .lifetimeTooLong, .expired, .preconditionDrift,
            .killSwitchOn, .rateLimited(until: Date(timeIntervalSince1970: 0)),
            .suppressedAfterDeny(until: Date(timeIntervalSince1970: 0)), .dailyCap,
            .busy, .alreadyUsed, .epochTooOld, .notConfigured,
            .wrongKeyClass, .stateUnsaved, .presenceUnavailable,
        ]
        XCTAssertEqual(cases.map(Messages.refusalName), goNames)
    }

    func testOutcomeNames() {
        let goNames = [
            "applied", "precondition_failed", "failed", "outcome_unknown",
            "not_run", "denied", "refused",
        ]
        XCTAssertEqual(Messages.outcomes, goNames)
        XCTAssertEqual(Messages.outcomeName(.applied), "applied")
        XCTAssertEqual(Messages.outcomeName(.preconditionFailed), "precondition_failed")
        XCTAssertEqual(Messages.outcomeName(.failed(500)), "failed")
        XCTAssertEqual(Messages.outcomeName(.outcomeUnknown), "outcome_unknown")
        XCTAssertEqual(Messages.outcomeName(.notRun), "not_run")
        XCTAssertEqual(Messages.outcomeName(.denied), "denied")
        XCTAssertEqual(Messages.outcomeName(.refused(.busy)), "refused")
    }
}
