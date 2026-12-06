// The typed bodies of the Go-helper protocol (ruling S6). Wire.swift carries the
// frame; this file gives each kind one strict body, so a member the protocol
// does not define, a missing member, a case variant and a non-canonical byte
// string are refused before any value is trusted. Every byte string is standard
// base64 with padding, decoded and re-encoded to prove it is canonical: Go's
// decoder accepts some other spellings, and the corpus must not let the two
// sides read different bytes for the same field.

import CryptoKit
import Foundation

/// The approve message: the peer's epoch, whether the explainer modelled the
/// change, the tier's minimum assurance (SEC-001) and the sealed plan bytes.
public struct ApproveBody: Equatable, Sendable {
    public let epoch: Int
    public let explainerModelled: Bool
    public let minAssurance: Assurance
    public let sealed: [UInt8]

    public init(epoch: Int, explainerModelled: Bool, minAssurance: Assurance, sealed: [UInt8]) {
        self.epoch = epoch
        self.explainerModelled = explainerModelled
        self.minAssurance = minAssurance
        self.sealed = sealed
    }
}

/// The result message: what the helper did, which key answered, whether the
/// opt-in let a password count as presence, a refusal name, the retry delay, the
/// signature and the HTTP status. Outcome and refusal are the S6 names, checked
/// against the closed sets on decode.
public struct ResultBody: Equatable, Sendable {
    public let keyClass: KeyClass?
    public let outcome: String
    public let passwordAsPresence: Bool
    public let refusal: String
    public let retryAfterSeconds: Int
    public let signature: [UInt8]?
    public let status: Int

    public init(
        keyClass: KeyClass?,
        outcome: String,
        passwordAsPresence: Bool,
        refusal: String,
        retryAfterSeconds: Int,
        signature: [UInt8]?,
        status: Int
    ) {
        self.keyClass = keyClass
        self.outcome = outcome
        self.passwordAsPresence = passwordAsPresence
        self.refusal = refusal
        self.retryAfterSeconds = retryAfterSeconds
        self.signature = signature
        self.status = status
    }
}

/// The setup message (B6): the epoch, the tags tailkeeper may manage and the
/// tailnet the write client belongs to. S3 sends it and the helper parses it.
public struct SetupBody: Equatable, Sendable {
    public let epoch: Int
    public let tags: [String]
    public let tailnetID: String

    public init(epoch: Int, tags: [String], tailnetID: String) {
        self.epoch = epoch
        self.tags = tags
        self.tailnetID = tailnetID
    }

    /// encode writes the setup frame Wire.decode reads back. A value B6 refuses
    /// is still encoded: the parser is the one place the rule lives.
    public func encode() -> [UInt8] {
        (try? Wire.encode(Messages.setup(self))) ?? []
    }

    /// parse reads a setup frame and requires every field B6 defines.
    public static func parse(_ bytes: [UInt8]) throws(WireError) -> SetupBody {
        try Messages.decodeSetup(Wire.decode(bytes))
    }
}

/// Why a frame body is not one this side accepts. A frame read by the wrong
/// decoder, bytes that are not the canonical encoding of the body they claim,
/// and a decoded body whose value breaks a closed set or a range are three
/// different findings, and the corpus keeps them apart.
public enum MessageError: Error, Equatable, Sendable {
    case wrongKind(expected: String, got: String)
    case notCanonical
    case badField(String)
}

/// The typed bodies both sides speak (S6). Only the helper-facing half is here:
/// Go writes the hello and approve frames, the helper writes the result and
/// public_keys frames, and both read what the other wrote.
public enum Messages {
    /// Outcomes is the closed set of result outcomes (S6), Go's Outcomes.
    public static let outcomes = [
        "applied", "precondition_failed", "failed", "outcome_unknown",
        "not_run", "denied", "refused",
    ]

    /// Refusals is the closed set of refusal names (S6): the Refusal cases in
    /// snake_case, presence_unavailable (R7), and the fourteen setup refusals
    /// that travel under their own names (ruling C9), Go's Refusals.
    public static let refusals = [
        "unsupported_tool", "lifetime_too_long", "expired", "precondition_drift",
        "kill_switch_on", "rate_limited", "suppressed_after_deny", "daily_cap",
        "busy", "already_used", "epoch_too_old", "not_configured",
        "wrong_key_class", "state_unsaved", "presence_unavailable",
        "bad_paste", "not_authenticated", "over_scoped", "scope_missing",
        "wrong_scope", "token_failed", "store_failed", "keys_failed",
        "test_denied", "proof_failed", "already_configured", "in_progress",
        "cancelled", "undo_incomplete",
    ]

    /// maxRetryAfterSeconds caps the delay a result may name, Go's
    /// MaxRetryAfterSeconds (M-3).
    private static let maxRetryAfterSeconds = 86400

    /// minimumStatus and maximumStatus bound the HTTP status a result may name,
    /// Go's MinStatus and MaxStatus (n-8): 0 means no request was made, and
    /// every other status is one a response can carry.
    private static let minimumStatus = 100
    private static let maximumStatus = 599

    /// hello builds the hello frame at the given epoch.
    public static func hello(epoch: Int) -> Frame {
        Frame(kind: .hello, body: .object([("epoch", .number(String(epoch)))]))
    }

    /// decodeHello reads the hello body and requires an epoch of at least 1.
    public static func decodeHello(_ f: Frame) throws(WireError) -> Int {
        guard f.kind == .hello else { throw wrongKind(.hello, f.kind) }
        guard let members = objectMembers(f.body, allowed: ["epoch"]),
              let epochValue = field(members, "epoch"),
              let epoch = integer(epochValue) else {
            throw .message(.notCanonical)
        }
        guard epoch >= 1 else {
            throw .message(.badField("the hello body names epoch \(epoch), and an epoch is at least 1"))
        }
        return epoch
    }

    /// approve builds the approve frame. Go does not send one from this side,
    /// but the round trip keeps the encoder and the decoder in step.
    public static func approve(_ body: ApproveBody) -> Frame {
        Frame(kind: .approve, body: .object([
            ("epoch", .number(String(body.epoch))),
            ("explainer_modelled", .bool(body.explainerModelled)),
            ("min_assurance", .string(body.minAssurance.rawValue)),
            ("sealed", .string(encodeBase64(body.sealed))),
        ]))
    }

    /// decodeApprove reads the approve body: an epoch of at least 1, a minimum
    /// assurance of presence or session, and a sealed plan that is not empty.
    public static func decodeApprove(_ f: Frame) throws(WireError) -> ApproveBody {
        guard f.kind == .approve else { throw wrongKind(.approve, f.kind) }
        guard let members = objectMembers(
                f.body,
                allowed: ["epoch", "explainer_modelled", "min_assurance", "sealed"]
              ),
              let epochValue = field(members, "epoch"),
              let epoch = integer(epochValue),
              let modelledValue = field(members, "explainer_modelled"),
              let modelled = boolean(modelledValue),
              let assuranceValue = field(members, "min_assurance"),
              let assuranceText = string(assuranceValue),
              let sealedValue = field(members, "sealed"),
              let sealed = base64Bytes(sealedValue) else {
            throw .message(.notCanonical)
        }
        // The canonical base64 check comes before the semantic ones, the order
        // Go's decoder keeps: a body with two defects is refused for the shape
        // both sides can agree on.
        guard let assurance = Assurance(rawValue: assuranceText) else {
            throw .message(.badField("min_assurance names \(assuranceText), and it is presence or session"))
        }
        guard epoch >= 1 else {
            throw .message(.badField("the approve body names epoch \(epoch), and an epoch is at least 1"))
        }
        guard !sealed.isEmpty else {
            throw .message(.badField("the approve body's sealed plan is empty"))
        }
        return ApproveBody(
            epoch: epoch,
            explainerModelled: modelled,
            minAssurance: assurance,
            sealed: sealed
        )
    }

    /// maximumSetupTags, maximumSetupTagLength and maximumTailnetIDLength bound
    /// the setup body, Go's maxSetupTags, maxSetupTagLength and
    /// maxTailnetIDLength (B6).
    private static let maximumSetupTags = 16
    private static let maximumSetupTagLength = 64
    private static let maximumTailnetIDLength = 64

    /// setup builds the setup frame (B6): the epoch, the tags and the tailnet.
    public static func setup(_ body: SetupBody) -> Frame {
        Frame(kind: .setup, body: .object([
            ("epoch", .number(String(body.epoch))),
            ("tags", .array(body.tags.map { JSONValue.string($0) })),
            ("tailnet_id", .string(body.tailnetID)),
        ]))
    }

    /// decodeSetup reads the setup body: an epoch of at least 1, one to sixteen
    /// sorted unique tags and a printable tailnet ID (B6).
    public static func decodeSetup(_ f: Frame) throws(WireError) -> SetupBody {
        guard f.kind == .setup else { throw wrongKind(.setup, f.kind) }
        guard let members = objectMembers(f.body, allowed: ["epoch", "tags", "tailnet_id"]),
              let epochValue = field(members, "epoch"),
              let epoch = integer(epochValue),
              let tagsValue = field(members, "tags"),
              let tailnetValue = field(members, "tailnet_id"),
              let tailnet = string(tailnetValue) else {
            throw .message(.notCanonical)
        }
        var tags: [String] = []
        switch tagsValue {
        case .null:
            break
        case let .array(tagValues):
            for value in tagValues {
                guard let tag = string(value) else { throw .message(.notCanonical) }
                tags.append(tag)
            }
        default:
            throw .message(.notCanonical)
        }
        guard epoch >= 1 else {
            throw .message(.badField("the setup body names epoch \(epoch), and an epoch is at least 1"))
        }
        guard (1...maximumSetupTags).contains(tags.count) else {
            throw .message(.badField(
                "the setup body names \(tags.count) tags, and a setup names 1 to \(maximumSetupTags)"
            ))
        }
        var previous: [UInt8]?
        for tag in tags {
            guard validTag(tag) else {
                throw .message(.badField(
                    "the setup body's tag \(tag) is not tag: and 1 to \(maximumSetupTagLength) of a-z, 0-9 or -"
                ))
            }
            let bytes = Array(tag.utf8)
            if let previous, !previous.lexicographicallyPrecedes(bytes) {
                throw .message(.badField("the setup body's tags are not sorted and unique"))
            }
            previous = bytes
        }
        guard validTailnetID(tailnet) else {
            throw .message(.badField(
                "the setup body's tailnet ID is not 1 to \(maximumTailnetIDLength) printable characters without a space"
            ))
        }
        return SetupBody(epoch: epoch, tags: tags, tailnetID: tailnet)
    }

    /// result builds the result frame from an approval result. now is the
    /// instant the frame is written: a rate limit or a deny suppression carries
    /// the date it ends, and retry_after_seconds is the whole seconds left,
    /// rounded up and never negative (review 1, M-5).
    public static func result(_ r: ApprovalResult, now: Date) -> Frame {
        var refusalText = ""
        if case let .refused(refusal) = r.outcome {
            refusalText = refusalName(refusal)
        }
        // A local failure's code is written only when it is a status a response
        // could carry; anything else becomes 0, the value the decoder accepts
        // for "no request answered", so the helper never writes a body it would
        // itself refuse (review 5, M-4).
        var status = 0
        if case let .failed(code) = r.outcome,
           code >= minimumStatus, code <= maximumStatus {
            status = code
        }
        let signature: JSONValue = r.signature.map { .string(encodeBase64($0)) } ?? .null
        return Frame(kind: .result, body: .object([
            ("key_class", r.keyClass.map { JSONValue.string($0.rawValue) } ?? .null),
            ("outcome", .string(outcomeName(r.outcome))),
            ("password_as_presence", .bool(r.passwordAsPresence)),
            ("refusal", .string(refusalText)),
            ("retry_after_seconds", .number(String(retryAfterSeconds(r.outcome, now: now)))),
            ("signature", signature),
            ("status", .number(String(status))),
        ]))
    }

    /// retryAfterSeconds is how long the caller must wait before asking again.
    /// Only the two time-carrying refusals have one; every other outcome is 0.
    private static func retryAfterSeconds(_ outcome: Outcome, now: Date) -> Int {
        let until: Date?
        switch outcome {
        case let .refused(.rateLimited(date)), let .refused(.suppressedAfterDeny(date)):
            until = date
        default:
            until = nil
        }
        guard let until else { return 0 }
        let seconds = until.timeIntervalSince(now)
        guard seconds > 0 else { return 0 }
        let rounded = seconds.rounded(.up)
        // The decoders cap a delay at a day, so the helper never writes a body
        // it would itself refuse (review 4, n-7).
        guard rounded < Double(maxRetryAfterSeconds) else { return maxRetryAfterSeconds }
        return Int(rounded)
    }

    /// decodeResult reads the result body: an outcome and, when it is refused,
    /// a refusal from the closed sets; non-negative status and retry delay; and
    /// a null key class or one of the two classes.
    public static func decodeResult(_ f: Frame) throws(WireError) -> ResultBody {
        guard f.kind == .result else { throw wrongKind(.result, f.kind) }
        guard let members = objectMembers(f.body, allowed: [
                "key_class", "outcome", "password_as_presence", "refusal",
                "retry_after_seconds", "signature", "status",
              ]),
              let classValue = field(members, "key_class"),
              let outcomeValue = field(members, "outcome"),
              let outcome = string(outcomeValue),
              let passwordValue = field(members, "password_as_presence"),
              let password = boolean(passwordValue),
              let refusalValue = field(members, "refusal"),
              let refusalText = string(refusalValue),
              let retryValue = field(members, "retry_after_seconds"),
              let retry = integer(retryValue),
              let signatureValue = field(members, "signature"),
              let signatureBox = optionalBase64Bytes(signatureValue),
              let statusValue = field(members, "status"),
              let status = integer(statusValue) else {
            throw .message(.notCanonical)
        }
        let classText: String?
        switch classValue {
        case .null:
            classText = nil
        case let .string(text):
            classText = text
        default:
            throw .message(.notCanonical)
        }
        guard outcomes.contains(outcome) else {
            throw .message(.badField("the result body names the outcome \(outcome), and that is not an outcome"))
        }
        if outcome == "refused" {
            guard refusals.contains(refusalText) else {
                throw .message(.badField(
                    "the result body names the refusal \(refusalText) for a refused outcome, and that is not a refusal"
                ))
            }
        } else if refusalText != "" {
            throw .message(.badField(
                "the result body names the refusal \(refusalText) with the outcome \(outcome), and only a refused outcome carries one"
            ))
        }
        if let signature = signatureBox, !signature.isEmpty,
           outcome == "denied" || outcome == "refused" {
            throw .message(.badField(
                "the result body carries a signature with the outcome \(outcome), and a denied or refused result carries none"
            ))
        }
        guard status == 0 || (status >= minimumStatus && status <= maximumStatus) else {
            throw .message(.badField(
                "the result body's status is \(status), and a status is 0 or \(minimumStatus) to \(maximumStatus)"
            ))
        }
        guard retry >= 0 else {
            throw .message(.badField(
                "the result body's retry_after_seconds is \(retry), and a delay is not negative"
            ))
        }
        guard retry <= maxRetryAfterSeconds else {
            throw .message(.badField(
                "the result body's retry_after_seconds is \(retry), and a delay is at most \(maxRetryAfterSeconds)"
            ))
        }
        let keyClass: KeyClass?
        if let text = classText {
            guard let parsed = KeyClass(rawValue: text) else {
                throw .message(.badField("key_class names \(text), and a class is biometric or passcode"))
            }
            keyClass = parsed
        } else {
            keyClass = nil
        }
        return ResultBody(
            keyClass: keyClass,
            outcome: outcome,
            passwordAsPresence: password,
            refusal: refusalText,
            retryAfterSeconds: retry,
            signature: signatureBox,
            status: status
        )
    }

    /// publicKeys builds the public_keys frame: each key's class and its 65-byte
    /// X9.63 point, base64-encoded.
    public static func publicKeys(_ keys: [(KeyClass, [UInt8])]) -> Frame {
        Frame(kind: .publicKeys, body: .array(keys.map { entry in
            .object([
                ("class", .string(entry.0.rawValue)),
                ("x963", .string(encodeBase64(entry.1))),
            ])
        }))
    }

    /// decodePublicKeys reads the public_keys body: each entry's class is one of
    /// the two, and its x963 is exactly the 65-byte uncompressed P-256 point.
    /// Every point must be on the curve and no point may be pinned twice.
    public static func decodePublicKeys(_ f: Frame) throws(WireError) -> [(KeyClass, [UInt8])] {
        guard f.kind == .publicKeys else { throw wrongKind(.publicKeys, f.kind) }
        guard case let .array(items) = f.body else { throw .message(.notCanonical) }
        var keys: [(KeyClass, [UInt8])] = []
        var seen = Set<[UInt8]>()
        for item in items {
            guard let members = objectMembers(item, allowed: ["class", "x963"]),
                  let classValue = field(members, "class"),
                  let classText = string(classValue),
                  let pointValue = field(members, "x963"),
                  let point = base64Bytes(pointValue) else {
                throw .message(.notCanonical)
            }
            guard let parsed = KeyClass(rawValue: classText) else {
                throw .message(.badField(
                    "a public key names the class \(classText), and a class is biometric or passcode"
                ))
            }
            guard point.count == 65, point[0] == 4 else {
                throw .message(.badField("a public key's x963 is not a 65-byte uncompressed P-256 point"))
            }
            guard validPoint(point) else {
                throw .message(.badField("a public key's x963 is not a P-256 point"))
            }
            guard seen.insert(point).inserted else {
                throw .message(.badField("the same public key is pinned twice"))
            }
            keys.append((parsed, point))
        }
        guard !keys.isEmpty else {
            throw .message(.badField("no Touch ID key is pinned, so no approval can be verified"))
        }
        return keys
    }

    /// cancel builds the cancel frame, whose body is null (S6).
    public static func cancel() -> Frame {
        Frame(kind: .cancel, body: .null)
    }

    /// refusalName is the S6 name of a refusal: Go's Refusals entry for it.
    public static func refusalName(_ r: Refusal) -> String {
        switch r {
        case .unsupportedTool:
            return "unsupported_tool"
        case .lifetimeTooLong:
            return "lifetime_too_long"
        case .expired:
            return "expired"
        case .preconditionDrift:
            return "precondition_drift"
        case .killSwitchOn:
            return "kill_switch_on"
        case .rateLimited(_):
            return "rate_limited"
        case .suppressedAfterDeny(_):
            return "suppressed_after_deny"
        case .dailyCap:
            return "daily_cap"
        case .busy:
            return "busy"
        case .alreadyUsed:
            return "already_used"
        case .epochTooOld:
            return "epoch_too_old"
        case .notConfigured:
            return "not_configured"
        case .wrongKeyClass:
            return "wrong_key_class"
        case .stateUnsaved:
            return "state_unsaved"
        case .presenceUnavailable, .tierFloorRaised:
            return "presence_unavailable"
        case let .setup(refusal):
            return setupRefusalName(refusal)
        }
    }

    /// setupRefusalName is the wire name of a setup refusal (ruling C9): the
    /// case in snake_case. epochTooOld and stateUnsaved keep the names the
    /// Refusal cases of the same meaning already use, and every other case has a
    /// name of its own, so Go can tell the step that failed.
    public static func setupRefusalName(_ r: SetupRefusal) -> String {
        switch r {
        case .badPaste:
            return "bad_paste"
        case .notAuthenticated:
            return "not_authenticated"
        case .overScoped:
            return "over_scoped"
        case .scopeMissing:
            return "scope_missing"
        case .wrongScope:
            return "wrong_scope"
        case .tokenFailed:
            return "token_failed"
        case .storeFailed:
            return "store_failed"
        case .keysFailed:
            return "keys_failed"
        case .testDenied:
            return "test_denied"
        case .proofFailed:
            return "proof_failed"
        case .stateUnsaved:
            return "state_unsaved"
        case .epochTooOld:
            return "epoch_too_old"
        case .alreadyConfigured:
            return "already_configured"
        case .inProgress:
            return "in_progress"
        case .cancelled:
            return "cancelled"
        case .undoIncomplete:
            return "undo_incomplete"
        }
    }

    /// outcomeName is the S6 name of an outcome: Go's Outcomes entry for it.
    public static func outcomeName(_ o: Outcome) -> String {
        switch o {
        case .applied:
            return "applied"
        case .preconditionFailed:
            return "precondition_failed"
        case .failed(_):
            return "failed"
        case .outcomeUnknown:
            return "outcome_unknown"
        case .notRun:
            return "not_run"
        case .denied:
            return "denied"
        case .refused(_):
            return "refused"
        }
    }

    private static func wrongKind(_ expected: Kind, _ got: Kind) -> WireError {
        .message(.wrongKind(expected: expected.rawValue, got: got.rawValue))
    }

    /// objectMembers returns the members of a body object with only the keys the
    /// body defines, in strictly ascending UTF-8 key order: an extra key, a
    /// duplicate, an unsorted member or a non-object is not canonical. Wire.decode
    /// has already refused these bytes, but Frame.init is public and a typed
    /// decoder can be handed an in-process frame (review 1, M-6).
    private static func objectMembers(
        _ value: JSONValue,
        allowed: Set<String>
    ) -> [(key: String, value: JSONValue)]? {
        guard case let .object(members) = value else { return nil }
        var previous: [UInt8]?
        for member in members {
            guard allowed.contains(member.key) else { return nil }
            let bytes = Array(member.key.utf8)
            if let previous, !previous.lexicographicallyPrecedes(bytes) {
                return nil
            }
            previous = bytes
        }
        return members
    }

    private static func field(
        _ members: [(key: String, value: JSONValue)],
        _ name: String
    ) -> JSONValue? {
        members.first { $0.key == name }?.value
    }

    private static func string(_ value: JSONValue) -> String? {
        guard case let .string(text) = value else { return nil }
        return text
    }

    private static func boolean(_ value: JSONValue) -> Bool? {
        guard case let .bool(flag) = value else { return nil }
        return flag
    }

    /// integer accepts only a JSON number spelled as the integer it decodes to:
    /// "1.0" and "1e2" are numbers Go refuses to decode into an int, and its
    /// canonical re-encoding refuses them too.
    private static func integer(_ value: JSONValue) -> Int? {
        guard case let .number(spelling) = value,
              let number = Int(spelling),
              String(number) == spelling else {
            return nil
        }
        return number
    }

    /// base64Bytes reads a standard base64 string with padding and proves it is
    /// canonical by re-encoding it. null is the empty byte string, as it is for
    /// Go's []byte fields.
    private static func base64Bytes(_ value: JSONValue) -> [UInt8]? {
        switch value {
        case .null:
            return []
        case let .string(text):
            guard let data = Data(base64Encoded: text), data.base64EncodedString() == text else {
                return nil
            }
            return Array(data)
        default:
            return nil
        }
    }

    /// optionalBase64Bytes distinguishes a null (no bytes) from bytes: the outer
    /// nil is a body that is not canonical, the inner nil is null.
    private static func optionalBase64Bytes(_ value: JSONValue) -> [UInt8]?? {
        switch value {
        case .null:
            return .some(nil)
        case let .string(text):
            guard let data = Data(base64Encoded: text), data.base64EncodedString() == text else {
                return nil
            }
            return .some(Array(data))
        default:
            return nil
        }
    }

    private static func encodeBase64(_ bytes: [UInt8]) -> String {
        Data(bytes).base64EncodedString()
    }

    /// validTag reports whether tag is "tag:" and 1 to 64 characters of a-z,
    /// 0-9 or -, Go's validSetupTag.
    private static func validTag(_ tag: String) -> Bool {
        guard tag.hasPrefix("tag:") else { return false }
        let name = Array(tag.utf8.dropFirst(4))
        guard (1...maximumSetupTagLength).contains(name.count) else { return false }
        return name.allSatisfy { byte in
            (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39) || byte == 0x2D
        }
    }

    /// validTailnetID reports whether text is 1 to 64 printable ASCII bytes
    /// without a space, Go's validTailnetID.
    private static func validTailnetID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard (1...maximumTailnetIDLength).contains(bytes.count) else { return false }
        return bytes.allSatisfy { $0 >= 0x21 && $0 <= 0x7E }
    }

    /// validPoint is the same check Go's ecdsa.ParseUncompressedPublicKey makes:
    /// the point must lie on P-256.
    private static func validPoint(_ x963: [UInt8]) -> Bool {
        (try? P256.Signing.PublicKey(x963Representation: Data(x963))) != nil
    }
}
