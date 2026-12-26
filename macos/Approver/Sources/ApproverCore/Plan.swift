// The sealed plan the approver reads (design §3, rulings R4 and R5). The parser
// is the approver's only view of a plan: it refuses bytes that are not Go's
// canonical form, keys the plan schema does not have, an approval or a results
// array, and any digest that does not cover the rest of the file.

import CryptoKit
import Foundation

/// Who asked for the plan.
public struct Requester: Equatable, Sendable {
    public let kind: String
    public let client: String
    public let session: String
    public let verified: Bool

    public init(kind: String, client: String, session: String, verified: Bool) {
        self.kind = kind
        self.client = client
        self.session = session
        self.verified = verified
    }
}

/// The one step a plan of this slice may carry: a tag change on one device.
public struct TagStep: Equatable, Sendable {
    public let device: String
    public let tags: [String]
    public let effects: [String]
    public let tier: String
    public let credential: String
    public let scopes: [String]
    public let precondition: String
    public let preImage: [String]
    public let undo: String
    public let summary: String
    public let operations: [String]

    public init(
        device: String,
        tags: [String],
        effects: [String],
        tier: String,
        credential: String,
        scopes: [String],
        precondition: String,
        preImage: [String],
        undo: String,
        summary: String,
        operations: [String]
    ) {
        self.device = device
        self.tags = tags
        self.effects = effects
        self.tier = tier
        self.credential = credential
        self.scopes = scopes
        self.precondition = precondition
        self.preImage = preImage
        self.undo = undo
        self.summary = summary
        self.operations = operations
    }
}

/// A plan as it was sealed to disk: no approval, no results, and the digest that
/// covers every other field.
public struct SealedPlan: Equatable, Sendable {
    public let id: String
    public let context: String
    public let tailnetID: String
    public let requester: Requester
    public let created: Date
    public let expires: Date
    /// created and expires as exact integer nanoseconds since the epoch: the
    /// lifetime and expiry decisions read these, never the Date values.
    public let createdNanos: Int64
    public let expiresNanos: Int64
    public let effectiveTier: String
    public let flags: [String]
    public let requiresSignature: Bool
    public let step: TagStep
    public let digest: String
    public let sealedSHA256: [UInt8]

    public init(
        id: String,
        context: String,
        tailnetID: String,
        requester: Requester,
        created: Date,
        expires: Date,
        createdNanos: Int64,
        expiresNanos: Int64,
        effectiveTier: String,
        flags: [String],
        requiresSignature: Bool,
        step: TagStep,
        digest: String,
        sealedSHA256: [UInt8]
    ) {
        self.id = id
        self.context = context
        self.tailnetID = tailnetID
        self.requester = requester
        self.created = created
        self.expires = expires
        self.createdNanos = createdNanos
        self.expiresNanos = expiresNanos
        self.effectiveTier = effectiveTier
        self.flags = flags
        self.requiresSignature = requiresSignature
        self.step = step
        self.digest = digest
        self.sealedSHA256 = sealedSHA256
    }
}

/// Why a byte string is not a sealed plan this slice accepts.
public enum PlanError: Error, Equatable {
    case json(JSONError)
    case notCanonical
    case unknownKey(String)
    case missingKey(String)
    case wrongType(String)
    case unsupportedVersion(Int)
    case unsupportedTool(String)
    case badField(String)
    case digestMismatch
    case hasApprovalOrResults
}

/// The strict plan parser and the projection helper the precondition uses.
public enum PlanParser {
    private static let rootKeys = [
        "version", "id", "context", "tailnet_id", "requester", "created", "expires",
        "effective_tier", "flags", "requires_signature", "steps", "digest",
    ]
    private static let requesterKeys = ["kind", "client", "session", "verified"]
    private static let stepKeys = [
        "tool", "effects", "tier", "credential", "scopes", "args", "precondition",
        "pre_image", "undo", "summary", "operations",
    ]
    private static let argsKeys = ["device", "tags"]
    /// The longest tag name, the part after "tag:", Go's plan.MaxTagName.
    private static let maxTagNameBytes = 64
    private static let preconditionKeys = ["kind", "value"]

    /// parse reads a sealed plan. The order is the brief's: strict JSON, then the
    /// canonical form, then the schema, the version, the one allowed step, the
    /// field shapes, and last the digest the file claims.
    public static func parse(_ sealed: [UInt8]) throws(PlanError) -> SealedPlan {
        let value: JSONValue
        do {
            value = try StrictJSON.parse(sealed)
        } catch {
            throw .json(error)
        }
        guard StrictJSON.canonical(value) == sealed else { throw .notCanonical }
        guard case let .object(rootMembers) = value else { throw .wrongType("plan") }
        for member in rootMembers where member.key == "approval" || member.key == "results" {
            throw .hasApprovalOrResults
        }
        let root = try object(value, field: "plan", keys: rootKeys)

        let versionText = try number(root["version"], "version")
        guard let version = Int(versionText) else { throw .badField("version") }
        guard version == 2 else { throw .unsupportedVersion(version) }

        guard case let .array(stepValues)? = root["steps"] else { throw .wrongType("steps") }
        guard stepValues.count == 1, let stepValue = stepValues.first else { throw .badField("steps") }
        let stepFields = try object(stepValue, field: "steps", keys: stepKeys)
        let tool = try string(stepFields["tool"], "tool")
        guard tool == "device_set_tags" else { throw .unsupportedTool(tool) }

        let args = try object(require(stepFields["args"], "args"), field: "args", keys: argsKeys)
        let device = try string(args["device"], "device")
        guard isDeviceID(device) else { throw .badField("device") }
        let tags = try tagList(args["tags"], "tags")

        let precondition = try object(
            require(stepFields["precondition"], "precondition"),
            field: "precondition",
            keys: preconditionKeys
        )
        let preconditionKind = try string(precondition["kind"], "precondition.kind")
        guard preconditionKind == "projection" else { throw .badField("precondition") }
        let preconditionValue = try string(precondition["value"], "precondition.value")
        guard isDigest(preconditionValue) else { throw .badField("precondition") }

        let preImage = try tagList(require(stepFields["pre_image"], "pre_image"), "pre_image")

        let requesterFields = try object(
            require(root["requester"], "requester"),
            field: "requester",
            keys: requesterKeys
        )
        let requester = Requester(
            kind: try string(requesterFields["kind"], "requester.kind"),
            client: try string(requesterFields["client"], "requester.client"),
            session: try string(requesterFields["session"], "requester.session"),
            verified: try bool(requesterFields["verified"], "requester.verified")
        )

        let id = try string(root["id"], "id")
        guard isPlanID(id) else { throw .badField("id") }
        let context = try string(root["context"], "context")
        let tailnetID = try string(root["tailnet_id"], "tailnet_id")
        let (created, createdNanos) = try timestamp(root["created"], "created")
        let (expires, expiresNanos) = try timestamp(root["expires"], "expires")
        let effectiveTier = try string(root["effective_tier"], "effective_tier")
        guard isTier(effectiveTier) else { throw .badField("effective_tier") }
        let stepTier = try string(stepFields["tier"], "tier")
        guard isTier(stepTier) else { throw .badField("tier") }
        let flags = try strings(root["flags"], "flags")
        let requiresSignature = try bool(root["requires_signature"], "requires_signature")
        let digest = try string(root["digest"], "digest")
        guard isDigest(digest) else { throw .badField("digest") }

        let step = TagStep(
            device: device,
            tags: tags,
            effects: try strings(stepFields["effects"], "effects"),
            tier: stepTier,
            credential: try string(stepFields["credential"], "credential"),
            scopes: try strings(stepFields["scopes"], "scopes"),
            precondition: preconditionValue,
            preImage: preImage,
            undo: try string(stepFields["undo"], "undo"),
            summary: try string(stepFields["summary"], "summary"),
            operations: try strings(stepFields["operations"], "operations")
        )

        let bodyMembers: [(key: String, value: JSONValue)] = rootMembers.map { member in
            if member.key == "digest" {
                return (key: "digest", value: JSONValue.string(""))
            }
            return member
        }
        let body = StrictJSON.canonical(.object(bodyMembers))
        let expected = "sha256:" + hex(Array(SHA256.hash(data: Data(body))))
        guard digest == expected else { throw .digestMismatch }

        return SealedPlan(
            id: id,
            context: context,
            tailnetID: tailnetID,
            requester: requester,
            created: created,
            expires: expires,
            createdNanos: createdNanos,
            expiresNanos: expiresNanos,
            effectiveTier: effectiveTier,
            flags: flags,
            requiresSignature: requiresSignature,
            step: step,
            digest: digest,
            sealedSHA256: Array(SHA256.hash(data: Data(sealed)))
        )
    }

    /// projection is the precondition value of a tag set: "sha256:" and the
    /// lowercase hexadecimal SHA-256 of the canonical sorted tag array.
    public static func projection(_ tags: [String]) -> String {
        let sorted = tags.sorted()
        let bytes = StrictJSON.canonical(.array(sorted.map { .string($0) }))
        return "sha256:" + hex(Array(SHA256.hash(data: Data(bytes))))
    }

    private static func object(_ value: JSONValue, field: String, keys: [String]) throws(PlanError) -> [String: JSONValue] {
        guard case let .object(members) = value else { throw .wrongType(field) }
        var result: [String: JSONValue] = [:]
        for member in members {
            guard keys.contains(member.key) else { throw .unknownKey(member.key) }
            result[member.key] = member.value
        }
        for key in keys where result[key] == nil { throw .missingKey(key) }
        return result
    }

    private static func require(_ value: JSONValue?, _ field: String) throws(PlanError) -> JSONValue {
        guard let value else { throw .missingKey(field) }
        return value
    }

    private static func string(_ value: JSONValue?, _ field: String) throws(PlanError) -> String {
        guard let value, case let .string(text) = value else { throw .wrongType(field) }
        return text
    }

    private static func number(_ value: JSONValue?, _ field: String) throws(PlanError) -> String {
        guard let value, case let .number(text) = value else { throw .wrongType(field) }
        return text
    }

    private static func bool(_ value: JSONValue?, _ field: String) throws(PlanError) -> Bool {
        guard let value, case let .bool(flag) = value else { throw .wrongType(field) }
        return flag
    }

    private static func strings(_ value: JSONValue?, _ field: String) throws(PlanError) -> [String] {
        guard let value, case let .array(items) = value else { throw .wrongType(field) }
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items {
            guard case let .string(text) = item else { throw .wrongType(field) }
            result.append(text)
        }
        return result
    }

    private static func tagList(_ value: JSONValue?, _ field: String) throws(PlanError) -> [String] {
        let tags = try strings(value, field)
        guard tags.count <= 32 else { throw .badField(field) }
        for tag in tags where !isTag(tag) { throw .badField(field) }
        guard tags == tags.sorted(), Set(tags).count == tags.count else { throw .badField(field) }
        return tags
    }

    private static func timestamp(_ value: JSONValue?, _ field: String) throws(PlanError) -> (Date, Int64) {
        let text = try string(value, field)
        guard let nanos = parseTimestampNanos(text) else { throw .badField(field) }
        return (dateFromNanos(nanos), nanos)
    }

    private static func isPlanID(_ text: String) -> Bool {
        let bytes = Array(text.utf8)
        guard bytes.count == 12 else { return false }
        return bytes.allSatisfy(isLowerHex)
    }

    /// Go's nodeIDRE, ^n[A-Za-z0-9]{3,}CNTRL$, as a byte check.
    private static func isDeviceID(_ text: String) -> Bool {
        let suffix = Array("CNTRL".utf8)
        let bytes = Array(text.utf8)
        guard bytes.count >= 1 + 3 + suffix.count, bytes[0] == 0x6E else { return false }
        guard Array(bytes.suffix(suffix.count)) == suffix else { return false }
        for byte in bytes[1..<(bytes.count - suffix.count)] where !isAlnum(byte) {
            return false
        }
        return true
    }

    private static func isAlnum(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39)
    }

    private static func isTier(_ text: String) -> Bool {
        text == "reversible" || text == "escalation" || text == "irreversible"
    }

    /// isTag is Go's plan.ValidTag (ruling C10): "tag:" and 1 to 64 name bytes
    /// of a-z, 0-9 or -. 64 is the length the setup window and the popup
    /// accept, not Tailscale's own limit.
    private static func isTag(_ text: String) -> Bool {
        let prefix = Array("tag:".utf8)
        let bytes = Array(text.utf8)
        guard bytes.count > prefix.count, bytes.count <= prefix.count + maxTagNameBytes,
              Array(bytes.prefix(prefix.count)) == prefix else { return false }
        for byte in bytes.dropFirst(prefix.count) {
            let lower = byte >= 0x61 && byte <= 0x7A
            let digit = byte >= 0x30 && byte <= 0x39
            guard lower || digit || byte == 0x2D else { return false }
        }
        return true
    }

    private static func isDigest(_ text: String) -> Bool {
        let prefix = Array("sha256:".utf8)
        let bytes = Array(text.utf8)
        guard bytes.count == prefix.count + 64, Array(bytes.prefix(prefix.count)) == prefix else {
            return false
        }
        return bytes.dropFirst(prefix.count).allSatisfy(isLowerHex)
    }

    private static func isLowerHex(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
    }

    private static func hex(_ bytes: [UInt8]) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    /// parseTimestampNanos reads an RFC 3339 timestamp into exact integer
    /// nanoseconds since the epoch: the offset is applied, and digits past the
    /// ninth fraction are consumed but do not count, as Go's time.Parse does.
    private static func parseTimestampNanos(_ text: String) -> Int64? {
        let b = Array(text.utf8)
        guard b.count >= 20 else { return nil }
        func digits(_ start: Int, _ count: Int) -> Int? {
            guard start + count <= b.count else { return nil }
            var value = 0
            for offset in 0..<count {
                let byte = b[start + offset]
                guard byte >= 0x30, byte <= 0x39 else { return nil }
                value = value * 10 + Int(byte - 0x30)
            }
            return value
        }
        guard let year = digits(0, 4), b[4] == 0x2D,
              let month = digits(5, 2), b[7] == 0x2D,
              let day = digits(8, 2), b[10] == 0x54,
              let hour = digits(11, 2), b[13] == 0x3A,
              let minute = digits(14, 2), b[16] == 0x3A,
              let second = digits(17, 2) else { return nil }
        // A year before the epoch or past four digits cannot be a plan time, and
        // computing its nanosecond count would trap. Every product below reports
        // overflow instead, so a far-future year is a bad field, never a crash.
        guard year >= 1970, year <= 9999 else { return nil }
        guard month >= 1, month <= 12, day >= 1, day <= daysInMonth(year: year, month: month),
              hour <= 23, minute <= 59, second <= 59 else { return nil }
        var index = 19
        var fraction: Int64 = 0
        if index < b.count, b[index] == 0x2E {
            index += 1
            var kept = 0
            while index < b.count, b[index] >= 0x30, b[index] <= 0x39 {
                if kept < 9 {
                    fraction = fraction * 10 + Int64(b[index] - 0x30)
                    kept += 1
                }
                index += 1
            }
            guard kept > 0 else { return nil }
            while kept < 9 {
                fraction *= 10
                kept += 1
            }
        }
        var offset = 0
        if index < b.count, b[index] == 0x5A {
            index += 1
        } else if index < b.count, b[index] == 0x2B || b[index] == 0x2D {
            let sign = b[index] == 0x2D ? -1 : 1
            guard index + 6 <= b.count, let offsetHour = digits(index + 1, 2),
                  b[index + 3] == 0x3A, let offsetMinute = digits(index + 4, 2),
                  offsetHour <= 23, offsetMinute <= 59 else { return nil }
            offset = sign * (offsetHour * 3600 + offsetMinute * 60)
            index += 6
        } else {
            return nil
        }
        guard index == b.count else { return nil }
        let dayNumber = Int64(daysFromCivil(year: year, month: month, day: day))
        let daySeconds = dayNumber.multipliedReportingOverflow(by: 86_400)
        guard !daySeconds.overflow else { return nil }
        let seconds = daySeconds.partialValue.addingReportingOverflow(
            Int64(hour * 3600 + minute * 60 + second - offset)
        )
        guard !seconds.overflow else { return nil }
        let nanos = seconds.partialValue.multipliedReportingOverflow(by: 1_000_000_000)
        guard !nanos.overflow else { return nil }
        let total = nanos.partialValue.addingReportingOverflow(fraction)
        guard !total.overflow else { return nil }
        return total.partialValue
    }

    private static func dateFromNanos(_ nanos: Int64) -> Date {
        let seconds = nanos / 1_000_000_000
        let remainder = nanos % 1_000_000_000
        return Date(timeIntervalSince1970: Double(seconds) + Double(remainder) / 1_000_000_000)
    }

    private static func daysInMonth(year: Int, month: Int) -> Int {
        switch month {
        case 1, 3, 5, 7, 8, 10, 12:
            return 31
        case 4, 6, 9, 11:
            return 30
        case 2:
            return isLeapYear(year) ? 29 : 28
        default:
            return 0
        }
    }

    private static func isLeapYear(_ year: Int) -> Bool {
        (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    }

    private static func daysFromCivil(year: Int, month: Int, day: Int) -> Int {
        let shiftedYear = month <= 2 ? year - 1 : year
        let era = (shiftedYear >= 0 ? shiftedYear : shiftedYear - 399) / 400
        let yearOfEra = shiftedYear - era * 400
        let dayOfYear = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + day - 1
        let dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
        return era * 146097 + dayOfEra - 719468
    }
}
