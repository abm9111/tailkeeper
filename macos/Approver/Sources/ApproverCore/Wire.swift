// The Go-helper wire frames (ruling R11): a 4-byte big-endian length and then
// one canonical JSON object, {"body":…,"kind":…}. The Go codec in
// internal/approver/wire.go is the other half; the conformance corpus (Task 6)
// holds both to the same bytes.

import Foundation

/// One message kind of the protocol (R11). The set is closed.
public enum Kind: String, Sendable, CaseIterable {
    case hello
    case approve
    case result
    case cancel
    case publicKeys = "public_keys"
    case setup
    case auditQuery = "audit_query"
    case auditReply = "audit_reply"
}

/// One wire message: its kind and the body that kind defines.
public struct Frame: Equatable, Sendable {
    public let kind: Kind
    public let body: JSONValue

    public init(kind: Kind, body: JSONValue) {
        self.kind = kind
        self.body = body
    }
}

/// Why a byte string is not a frame this side accepts.
public enum WireError: Error, Equatable {
    case tooLarge
    case short
    case trailing
    case unknownKind(String)
    case json(JSONError)
    /// The frame is well formed and its body is not: one of the typed-body
    /// decoders in Messages.swift refused it (S6).
    case message(MessageError)
}

/// The frame codec both sides speak (R11).
public enum Wire {
    /// The largest payload one frame may carry. This is Go's MaxFrame, 64 KiB:
    /// the 4-byte length prefix is not counted, so a whole frame on the wire may
    /// be 64 KiB + 4 bytes.
    public static let maxPayload = 64 * 1024
    /// The earlier name for maxPayload, kept for callers that already use it.
    public static let maxFrame = maxPayload

    /// encode returns one frame: the length, then the canonical object
    /// {"body":…,"kind":…}. A payload over the limit is refused.
    public static func encode(_ frame: Frame) throws(WireError) -> [UInt8] {
        let payload = StrictJSON.canonical(.object([
            (key: "body", value: frame.body),
            (key: "kind", value: .string(frame.kind.rawValue)),
        ]))
        guard payload.count <= maxPayload else { throw .tooLarge }
        let count = payload.count
        var out: [UInt8] = [
            UInt8((count >> 24) & 0xFF),
            UInt8((count >> 16) & 0xFF),
            UInt8((count >> 8) & 0xFF),
            UInt8(count & 0xFF),
        ]
        out.append(contentsOf: payload)
        return out
    }

    /// decode reads exactly one frame: the length must match the bytes that
    /// follow, no more and no fewer, and the kind must be one both sides know.
    /// Both members are required: Go refuses an object without a body, because
    /// a re-encoded nil body is null rather than absent, so a missing one is a
    /// frame this side must refuse too.
    public static func decode(_ bytes: [UInt8]) throws(WireError) -> Frame {
        guard bytes.count >= 4 else { throw .short }
        let length = bytes[0..<4].reduce(0) { ($0 << 8) | Int($1) }
        guard length <= maxPayload else { throw .tooLarge }
        let total = 4 + length
        guard bytes.count >= total else { throw .short }
        guard bytes.count == total else { throw .trailing }
        let payload = Array(bytes[4..<total])
        let value: JSONValue
        do {
            value = try StrictJSON.parse(payload)
        } catch {
            throw .json(error)
        }
        // The frame is exactly the canonical encoding of the object it carries:
        // a space, a second spelling of a number or a different escaping would
        // let the helper and Go read different bytes for the same frame.
        guard StrictJSON.canonical(value) == payload else { throw .json(.syntax(offset: 0)) }
        guard case let .object(members) = value else { throw .json(.syntax(offset: 0)) }
        var kindText: String?
        var body: JSONValue?
        for member in members {
            switch member.key {
            case "kind":
                guard case let .string(text) = member.value else { throw .json(.syntax(offset: 0)) }
                kindText = text
            case "body":
                body = member.value
            default:
                throw .json(.syntax(offset: 0))
            }
        }
        guard let text = kindText else { throw .json(.syntax(offset: 0)) }
        guard let body else { throw .json(.syntax(offset: 0)) }
        guard let kind = Kind(rawValue: text) else { throw .unknownKind(text) }
        return Frame(kind: kind, body: body)
    }
}
