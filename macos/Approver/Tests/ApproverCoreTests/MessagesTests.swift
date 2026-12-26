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

private let messageNow = Date(timeIntervalSince1970: 1_795_996_805)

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

private func setupMembers(_ body: SetupBody) -> JSONValue {
    .object([
        ("epoch", .number(String(body.epoch))),
        ("tags", .array(body.tags.map { JSONValue.string($0) })),
        ("tailnet_id", .string(body.tailnetID)),
    ])
}

private func setupTags(_ count: Int) -> [String] {
    (0..<count).map { String(format: "tag:t%02d", $0) }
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

    func testSetupRoundTrip() throws {
        let body = SetupBody(epoch: 2, tags: ["tag:a", "tag:b"], tailnetID: "T1234CNTRL")
        let bytes = body.encode()
        XCTAssertEqual(try SetupBody.parse(bytes), body)
        let frame = try Wire.decode(bytes)
        XCTAssertEqual(frame.kind, .setup)
        XCTAssertEqual(try Messages.decodeSetup(frame), body)
        XCTAssertEqual(try Wire.encode(frame), bytes)
    }

    func testSetupRefusals() {
        let valid = SetupBody(epoch: 1, tags: ["tag:a"], tailnetID: "T1234CNTRL")
        let cases: [(String, Frame, RefusalKind)] = [
            ("wrong kind", Frame(kind: .hello, body: setupMembers(valid)), .wrongKind),
            ("unknown member", Frame(kind: .setup, body: .object([
                ("epoch", .number("1")),
                ("extra", .bool(true)),
                ("tags", .array([.string("tag:a")])),
                ("tailnet_id", .string("T1234CNTRL")),
            ])), .notCanonical),
            ("case variant", Frame(kind: .setup, body: .object([
                ("Epoch", .number("1")),
                ("tags", .array([.string("tag:a")])),
                ("tailnet_id", .string("T1234CNTRL")),
            ])), .notCanonical),
            ("zero epoch", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 0, tags: ["tag:a"], tailnetID: "T1234CNTRL")
            )), .badField),
            ("no tags", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: [], tailnetID: "T1234CNTRL")
            )), .badField),
            ("17 tags", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: setupTags(17), tailnetID: "T1234CNTRL")
            )), .badField),
            ("unsorted tags", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:b", "tag:a"], tailnetID: "T1234CNTRL")
            )), .badField),
            ("duplicate tag", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:a", "tag:a"], tailnetID: "T1234CNTRL")
            )), .badField),
            ("bad tag character", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:A"], tailnetID: "T1234CNTRL")
            )), .badField),
            ("65-character tag", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:" + String(repeating: "a", count: 65)], tailnetID: "T1234CNTRL")
            )), .badField),
            ("tailnet with a space", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:a"], tailnetID: "T1234 CNTRL")
            )), .badField),
            ("empty tailnet", Frame(kind: .setup, body: setupMembers(
                SetupBody(epoch: 1, tags: ["tag:a"], tailnetID: "")
            )), .badField),
        ]
        for (name, frame, want) in cases {
            XCTAssertEqual(refusalKind(messageError { try Messages.decodeSetup(frame) }), want, name)
        }
    }

    // DEL (0x7F) is one past printable ASCII, and a tailnet ID holding it is
    // refused for the field's reason, not the shape's (review 1 I-7): the
    // corpus holds the boundary as setup-tailnet-del, and this test reads it
    // back, so a parser that lets the range drift to 0x7F fails a named test
    // and a corpus that lost the case fails before the parser ever runs.
    func testSetupTailnetDELIsRefused() throws {
        let frame = Frame(kind: .setup, body: setupMembers(
            SetupBody(epoch: 1, tags: ["tag:a"], tailnetID: "T1234CNTRL\u{7F}")
        ))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeSetup(frame) }), .badField)
        let corpus = try Wire.decode(try corpusBytes("bodies/setup-tailnet-del.bin"))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeSetup(corpus) }), .badField)
    }

    // The "tag:" prefix is what makes the name a tag (review 1 I-7): the
    // corpus holds the rule as setup-tag-no-prefix, and this test reads it
    // back, so a parser that validates the name without requiring the prefix
    // fails a named test and a corpus that lost the case fails before the
    // parser ever runs.
    func testSetupTagPrefixIsRequired() throws {
        let frame = Frame(kind: .setup, body: setupMembers(
            SetupBody(epoch: 1, tags: ["ci-bot"], tailnetID: "T1234CNTRL")
        ))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeSetup(frame) }), .badField)
        let corpus = try Wire.decode(try corpusBytes("bodies/setup-tag-no-prefix.bin"))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeSetup(corpus) }), .badField)
    }

    func testMessagesResultRoundTrip() throws {
        let applied = ApprovalResult(
            outcome: .applied,
            keyClass: .biometric,
            signature: [1, 2, 3],
            passwordAsPresence: true
        )
        let body = try Messages.decodeResult(Messages.result(applied, now: messageNow))
        XCTAssertEqual(body.keyClass, .biometric)
        XCTAssertEqual(body.outcome, "applied")
        XCTAssertTrue(body.passwordAsPresence)
        XCTAssertEqual(body.refusal, "")
        XCTAssertEqual(body.retryAfterSeconds, 0)
        XCTAssertEqual(body.signature, [1, 2, 3])
        XCTAssertEqual(body.status, 0)

        let failed = ApprovalResult(outcome: .failed(503), keyClass: nil, signature: nil)
        let failedBody = try Messages.decodeResult(Messages.result(failed, now: messageNow))
        XCTAssertEqual(failedBody.outcome, "failed")
        XCTAssertEqual(failedBody.status, 503)
        XCTAssertNil(failedBody.keyClass)
        XCTAssertNil(failedBody.signature)

        let refused = ApprovalResult(
            outcome: .refused(.rateLimited(until: Date(timeIntervalSince1970: 0))),
            keyClass: .passcode,
            signature: nil
        )
        let refusedBody = try Messages.decodeResult(Messages.result(refused, now: messageNow))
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
            "bad_paste", "not_authenticated", "over_scoped", "scope_missing",
            "wrong_scope", "token_failed", "store_failed", "keys_failed",
            "test_denied", "proof_failed", "already_configured", "in_progress",
            "cancelled", "undo_incomplete",
        ]
        XCTAssertEqual(goNames.count, 29)
        XCTAssertEqual(Messages.refusals, goNames)
        let cases: [Refusal] = [
            .unsupportedTool, .lifetimeTooLong, .expired, .preconditionDrift,
            .killSwitchOn, .rateLimited(until: Date(timeIntervalSince1970: 0)),
            .suppressedAfterDeny(until: Date(timeIntervalSince1970: 0)), .dailyCap,
            .busy, .alreadyUsed, .epochTooOld, .notConfigured,
            .wrongKeyClass, .stateUnsaved, .presenceUnavailable,
            .setup(.badPaste), .setup(.notAuthenticated), .setup(.overScoped),
            .setup(.scopeMissing), .setup(.wrongScope), .setup(.tokenFailed),
            .setup(.storeFailed), .setup(.keysFailed), .setup(.testDenied),
            .setup(.proofFailed), .setup(.alreadyConfigured), .setup(.inProgress),
            .setup(.cancelled), .setup(.undoIncomplete),
        ]
        XCTAssertEqual(cases.map(Messages.refusalName), goNames)
    }

    /// Every SetupRefusal case has a name of its own and every name is in the
    /// closed set (ruling C9): epochTooOld and stateUnsaved keep the names the
    /// Refusal cases already use, and the other fourteen are new.
    func testSetupRefusalNamesAreTheirOwn() {
        let rows: [(SetupRefusal, String)] = [
            (.badPaste, "bad_paste"), (.notAuthenticated, "not_authenticated"),
            (.overScoped, "over_scoped"), (.scopeMissing, "scope_missing"),
            (.wrongScope, "wrong_scope"), (.tokenFailed, "token_failed"),
            (.storeFailed, "store_failed"), (.keysFailed, "keys_failed"),
            (.testDenied, "test_denied"), (.proofFailed, "proof_failed"),
            (.stateUnsaved, "state_unsaved"), (.epochTooOld, "epoch_too_old"),
            (.alreadyConfigured, "already_configured"), (.inProgress, "in_progress"),
            (.cancelled, "cancelled"), (.undoIncomplete, "undo_incomplete"),
        ]
        XCTAssertEqual(rows.count, 16, "a SetupRefusal case has no row in this table")
        var seen = Set<String>()
        for (refusal, name) in rows {
            XCTAssertEqual(Messages.setupRefusalName(refusal), name, "\(refusal) travels under the wrong name")
            XCTAssertEqual(Messages.refusalName(.setup(refusal)), name, "\(refusal) is named differently as a Refusal")
            XCTAssertTrue(Messages.refusals.contains(name), "\(name) is not in the closed set")
            XCTAssertTrue(seen.insert(name).inserted, "\(name) names two setup refusals")
        }
        XCTAssertNotEqual(Messages.refusalName(.setup(.cancelled)), Messages.refusalName(.notConfigured))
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

    // Review 1, I-8 / plant M20: every decoded approve field is compared, not
    // only the verdict. A decoder that reads explainer_modelled as always true
    // passes every corpus check that compares accept and refuse alone.
    func testApproveDecoderReadsEveryField() throws {
        for epoch in [1, 7] {
            for modelled in [false, true] {
                for assurance in [Assurance.presence, Assurance.session] {
                    let sealed = Array("sealed-\(epoch)-\(modelled)-\(assurance.rawValue)".utf8)
                    let body = ApproveBody(
                        epoch: epoch,
                        explainerModelled: modelled,
                        minAssurance: assurance,
                        sealed: sealed
                    )
                    let decoded = try Messages.decodeApprove(Messages.approve(body))
                    XCTAssertEqual(decoded.epoch, epoch)
                    XCTAssertEqual(decoded.explainerModelled, modelled)
                    XCTAssertEqual(decoded.minAssurance, assurance)
                    XCTAssertEqual(decoded.sealed, sealed)
                }
            }
        }
    }

    // Review 1, M-6: Frame.init is public, so a typed decoder can be handed an
    // in-process object Wire.decode would have refused. Duplicate and unsorted
    // members are not canonical.
    func testDecodersRefuseDuplicateAndUnsortedMembers() {
        let duplicateHello = Frame(kind: .hello, body: .object([
            ("epoch", .number("1")),
            ("epoch", .number("2")),
        ]))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeHello(duplicateHello) }), .notCanonical)
        let unsortedApprove = Frame(kind: .approve, body: .object([
            ("sealed", .string("c2VhbGVk")),
            ("epoch", .number("1")),
            ("explainer_modelled", .bool(false)),
            ("min_assurance", .string("session")),
        ]))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeApprove(unsortedApprove) }), .notCanonical)
        let duplicateResult = Frame(kind: .result, body: .object([
            ("key_class", .null),
            ("key_class", .null),
            ("outcome", .string("applied")),
            ("password_as_presence", .bool(false)),
            ("refusal", .string("")),
            ("retry_after_seconds", .number("0")),
            ("signature", .null),
            ("status", .number("0")),
        ]))
        XCTAssertEqual(refusalKind(messageError { try Messages.decodeResult(duplicateResult) }), .notCanonical)
    }

    // Review 1, M-5: a refusal that ends later carries the whole seconds left,
    // rounded up; every other outcome carries zero.
    func testResultRetryAfterSeconds() throws {
        let rateLimited = ApprovalResult(
            outcome: .refused(.rateLimited(until: messageNow.addingTimeInterval(600))),
            keyClass: nil,
            signature: nil
        )
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(rateLimited, now: messageNow)).retryAfterSeconds,
            600
        )
        let suppressed = ApprovalResult(
            outcome: .refused(.suppressedAfterDeny(until: messageNow.addingTimeInterval(90.5))),
            keyClass: nil,
            signature: nil
        )
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(suppressed, now: messageNow)).retryAfterSeconds,
            91
        )
        let past = ApprovalResult(
            outcome: .refused(.rateLimited(until: messageNow.addingTimeInterval(-10))),
            keyClass: nil,
            signature: nil
        )
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(past, now: messageNow)).retryAfterSeconds,
            0
        )
        let applied = ApprovalResult(outcome: .applied, keyClass: .biometric, signature: nil)
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(applied, now: messageNow)).retryAfterSeconds,
            0
        )
    }

    // Review 4, n-8: a status is 0 (no request was made) or an HTTP status
    // between 100 and 599, exactly as Go's decoder has it; a body outside the
    // range is refused rather than carried into the ledger.
    func testResultStatusIsHTTPSHaped() throws {
        for status in ["-1", "99", "600"] {
            let frame = Frame(kind: .result, body: resultBody(status: status))
            XCTAssertEqual(
                refusalKind(messageError { try Messages.decodeResult(frame) }),
                .badField,
                "status \(status) is not a status a response can carry"
            )
        }
        for status in ["0", "100", "599"] {
            let frame = Frame(kind: .result, body: resultBody(status: status))
            let body = try Messages.decodeResult(frame)
            XCTAssertEqual(body.status, Int(status), "status \(status) is a status a response can carry")
        }
    }

    // Review 5, M-4: a local failure code outside the HTTP range is written as
    // 0, never as a status the decoder refuses, so the helper's own result
    // always reads back.
    func testResultFailedStatusOutsideTheHTTPRangeEncodesAsZero() throws {
        for code in [-1, 99, 600, 1000] {
            let result = ApprovalResult(outcome: .failed(code), keyClass: nil, signature: nil)
            let body = try Messages.decodeResult(Messages.result(result, now: messageNow))
            XCTAssertEqual(body.status, 0, "a local failure code of \(code) was written as a status")
        }
        for code in [100, 200, 599] {
            let result = ApprovalResult(outcome: .failed(code), keyClass: nil, signature: nil)
            let body = try Messages.decodeResult(Messages.result(result, now: messageNow))
            XCTAssertEqual(body.status, code, "an HTTP failure code of \(code) lost its status")
        }
    }

    // Review 4, n-7: a refusal that ends further away than a day is clamped to
    // the same 86400 the decoders cap, so the helper always writes a body it
    // can itself read back.
    func testResultRetryAfterSecondsClampsToADay() throws {
        let far = ApprovalResult(
            outcome: .refused(.rateLimited(until: messageNow.addingTimeInterval(10 * 24 * 3600))),
            keyClass: nil,
            signature: nil
        )
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(far, now: messageNow)).retryAfterSeconds,
            86400
        )
        let farSuppression = ApprovalResult(
            outcome: .refused(.suppressedAfterDeny(until: messageNow.addingTimeInterval(2 * 24 * 3600))),
            keyClass: nil,
            signature: nil
        )
        XCTAssertEqual(
            try Messages.decodeResult(Messages.result(farSuppression, now: messageNow)).retryAfterSeconds,
            86400
        )
    }
}
