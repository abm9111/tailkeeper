// Strict JSON reading and canonical writing (rulings R3 and R4). The approver
// sees the exact bytes of a sealed plan, so it has its own reader: it refuses a
// duplicate key at any depth, keeps every number in the spelling it was read in,
// and writes the canonical form Go's encoding/json writes with SetEscapeHTML off.

import Foundation

/// A JSON value as read from a sealed file. Object members keep the order they
/// were read in; the canonical writer sorts them by UTF-8 bytes.
public enum JSONValue: Equatable, Sendable {
    case null
    case bool(Bool)
    case number(String)
    case string(String)
    case array([JSONValue])
    case object([(key: String, value: JSONValue)])

    public static func == (lhs: JSONValue, rhs: JSONValue) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null):
            return true
        case let (.bool(a), .bool(b)):
            return a == b
        case let (.number(a), .number(b)):
            return a == b
        case let (.string(a), .string(b)):
            return a == b
        case let (.array(a), .array(b)):
            return a == b
        case let (.object(a), .object(b)):
            guard a.count == b.count else { return false }
            for (left, right) in zip(a, b) {
                if left.key != right.key || left.value != right.value { return false }
            }
            return true
        default:
            return false
        }
    }
}

/// Why a byte string is not the strict JSON the approver accepts.
public enum JSONError: Error, Equatable {
    case tooLarge
    case invalidUTF8
    case syntax(offset: Int)
    case duplicateKey(String)
    case trailingData
    case depth
}

/// The strict reader and the canonical writer.
public enum StrictJSON {
    public static let maxBytes = 64 * 1024
    public static let maxDepth = 32

    /// parse reads one JSON value from bytes. Anything after it but whitespace is
    /// trailingData; a string that is not valid UTF-8 is invalidUTF8, never U+FFFD.
    public static func parse(_ bytes: [UInt8]) throws(JSONError) -> JSONValue {
        guard bytes.count <= maxBytes else { throw .tooLarge }
        var reader = Reader(bytes: bytes)
        let value = try reader.value(depth: 0)
        reader.skipWhitespace()
        guard reader.index == bytes.count else { throw .trailingData }
        return value
    }

    /// canonical writes value as Go writes a plan: no whitespace, object keys
    /// sorted by UTF-8 bytes, strings escaped like encoding/json without HTML
    /// escaping, numbers in the spelling they carry.
    public static func canonical(_ value: JSONValue) -> [UInt8] {
        var out: [UInt8] = []
        write(value, into: &out)
        return out
    }

    private static func write(_ value: JSONValue, into out: inout [UInt8]) {
        switch value {
        case .null:
            out.append(contentsOf: "null".utf8)
        case let .bool(flag):
            out.append(contentsOf: (flag ? "true" : "false").utf8)
        case let .number(spelling):
            out.append(contentsOf: spelling.utf8)
        case let .string(text):
            writeString(text, into: &out)
        case let .array(items):
            out.append(0x5B)
            for (position, item) in items.enumerated() {
                if position > 0 { out.append(0x2C) }
                write(item, into: &out)
            }
            out.append(0x5D)
        case let .object(members):
            out.append(0x7B)
            let sorted = members.sorted { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }
            for (position, member) in sorted.enumerated() {
                if position > 0 { out.append(0x2C) }
                writeString(member.key, into: &out)
                out.append(0x3A)
                write(member.value, into: &out)
            }
            out.append(0x7D)
        }
    }

    private static func writeString(_ text: String, into out: inout [UInt8]) {
        out.append(0x22)
        for scalar in text.unicodeScalars {
            switch scalar.value {
            case 0x22:
                out.append(contentsOf: "\\\"".utf8)
            case 0x5C:
                out.append(contentsOf: "\\\\".utf8)
            case 0x08:
                out.append(contentsOf: "\\b".utf8)
            case 0x0C:
                out.append(contentsOf: "\\f".utf8)
            case 0x0A:
                out.append(contentsOf: "\\n".utf8)
            case 0x0D:
                out.append(contentsOf: "\\r".utf8)
            case 0x09:
                out.append(contentsOf: "\\t".utf8)
            case 0x00...0x1F:
                out.append(contentsOf: "\\u00".utf8)
                out.append(hexDigit(UInt8(scalar.value >> 4)))
                out.append(hexDigit(UInt8(scalar.value & 0x0F)))
            case 0x2028:
                out.append(contentsOf: "\\u2028".utf8)
            case 0x2029:
                out.append(contentsOf: "\\u2029".utf8)
            default:
                out.append(contentsOf: String(scalar).utf8)
            }
        }
        out.append(0x22)
    }

    private static func hexDigit(_ value: UInt8) -> UInt8 {
        value < 10 ? 0x30 + value : 0x61 + (value - 10)
    }
}

private struct Reader {
    let bytes: [UInt8]
    var index = 0

    mutating func value(depth: Int) throws(JSONError) -> JSONValue {
        guard depth <= StrictJSON.maxDepth else { throw .depth }
        skipWhitespace()
        guard index < bytes.count else { throw .syntax(offset: index) }
        switch bytes[index] {
        case 0x7B:
            return try object(depth: depth)
        case 0x5B:
            return try array(depth: depth)
        case 0x22:
            return .string(try string())
        case 0x74:
            try literal("true")
            return .bool(true)
        case 0x66:
            try literal("false")
            return .bool(false)
        case 0x6E:
            try literal("null")
            return .null
        default:
            if bytes[index] == 0x2D || (bytes[index] >= 0x30 && bytes[index] <= 0x39) {
                return .number(try number())
            }
            throw .syntax(offset: index)
        }
    }

    mutating func skipWhitespace() {
        while index < bytes.count {
            switch bytes[index] {
            case 0x20, 0x09, 0x0A, 0x0D:
                index += 1
            default:
                return
            }
        }
    }

    mutating func literal(_ text: String) throws(JSONError) {
        for byte in text.utf8 {
            guard index < bytes.count, bytes[index] == byte else { throw .syntax(offset: index) }
            index += 1
        }
    }

    mutating func object(depth: Int) throws(JSONError) -> JSONValue {
        index += 1
        var members: [(key: String, value: JSONValue)] = []
        var seen: Set<[UInt8]> = []
        skipWhitespace()
        if index < bytes.count, bytes[index] == 0x7D {
            index += 1
            return .object(members)
        }
        while true {
            skipWhitespace()
            guard index < bytes.count, bytes[index] == 0x22 else { throw .syntax(offset: index) }
            let key = try string()
            // Go compares map keys by their bytes: "é" and "e" followed by a
            // combining acute are different keys even though Swift's String
            // equality calls them equal.
            let keyBytes = Array(key.utf8)
            if seen.contains(keyBytes) { throw .duplicateKey(key) }
            seen.insert(keyBytes)
            skipWhitespace()
            guard index < bytes.count, bytes[index] == 0x3A else { throw .syntax(offset: index) }
            index += 1
            let member = try value(depth: depth + 1)
            members.append((key: key, value: member))
            skipWhitespace()
            guard index < bytes.count else { throw .syntax(offset: index) }
            if bytes[index] == 0x2C {
                index += 1
                continue
            }
            if bytes[index] == 0x7D {
                index += 1
                return .object(members)
            }
            throw .syntax(offset: index)
        }
    }

    mutating func array(depth: Int) throws(JSONError) -> JSONValue {
        index += 1
        var items: [JSONValue] = []
        skipWhitespace()
        if index < bytes.count, bytes[index] == 0x5D {
            index += 1
            return .array(items)
        }
        while true {
            items.append(try value(depth: depth + 1))
            skipWhitespace()
            guard index < bytes.count else { throw .syntax(offset: index) }
            if bytes[index] == 0x2C {
                index += 1
                continue
            }
            if bytes[index] == 0x5D {
                index += 1
                return .array(items)
            }
            throw .syntax(offset: index)
        }
    }

    mutating func string() throws(JSONError) -> String {
        index += 1
        var out: [UInt8] = []
        while index < bytes.count {
            let byte = bytes[index]
            switch byte {
            case 0x22:
                index += 1
                // Validate the bytes, then decode them without validating again:
                // String(decoding:) keeps a leading U+FEFF, which is the byte
                // sequence Go reads and writes, while String(validating:as:)
                // (which would also keep it) needs macOS 15.
                guard String(bytes: out, encoding: .utf8) != nil else { throw .invalidUTF8 }
                return String(decoding: out, as: UTF8.self)
            case 0x5C:
                index += 1
                guard index < bytes.count else { throw .syntax(offset: index) }
                switch bytes[index] {
                case 0x22:
                    out.append(0x22)
                    index += 1
                case 0x5C:
                    out.append(0x5C)
                    index += 1
                case 0x2F:
                    out.append(0x2F)
                    index += 1
                case 0x62:
                    out.append(0x08)
                    index += 1
                case 0x66:
                    out.append(0x0C)
                    index += 1
                case 0x6E:
                    out.append(0x0A)
                    index += 1
                case 0x72:
                    out.append(0x0D)
                    index += 1
                case 0x74:
                    out.append(0x09)
                    index += 1
                case 0x75:
                    index += 1
                    let scalar = try unicodeEscape()
                    // unicodeEscape refuses a lone surrogate, so this cast is
                    // the one place a scalar could still fail; the lint ratchet
                    // refuses a force unwrap, and the failure is syntax anyway.
                    guard let unicode = UnicodeScalar(scalar) else {
                        throw .syntax(offset: index)
                    }
                    out.append(contentsOf: String(unicode).utf8)
                default:
                    throw .syntax(offset: index)
                }
            case 0x00...0x1F:
                throw .syntax(offset: index)
            default:
                out.append(byte)
                index += 1
            }
        }
        throw .syntax(offset: index)
    }

    mutating func unicodeEscape() throws(JSONError) -> UInt32 {
        guard let first = hex4() else { throw .syntax(offset: index) }
        if first >= 0xD800 && first <= 0xDBFF {
            guard index + 1 < bytes.count, bytes[index] == 0x5C, bytes[index + 1] == 0x75 else {
                throw .syntax(offset: index)
            }
            index += 2
            guard let second = hex4(), second >= 0xDC00, second <= 0xDFFF else {
                throw .syntax(offset: index)
            }
            return 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
        }
        guard !(first >= 0xDC00 && first <= 0xDFFF) else { throw .syntax(offset: index) }
        return first
    }

    mutating func hex4() -> UInt32? {
        guard index + 4 <= bytes.count else { return nil }
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let digit = hexValue(bytes[index]) else { return nil }
            value = value << 4 | digit
            index += 1
        }
        return value
    }

    func hexValue(_ byte: UInt8) -> UInt32? {
        switch byte {
        case 0x30...0x39:
            return UInt32(byte - 0x30)
        case 0x41...0x46:
            return UInt32(byte - 0x41 + 10)
        case 0x61...0x66:
            return UInt32(byte - 0x61 + 10)
        default:
            return nil
        }
    }

    mutating func number() throws(JSONError) -> String {
        let start = index
        if index < bytes.count, bytes[index] == 0x2D { index += 1 }
        guard index < bytes.count else { throw .syntax(offset: index) }
        if bytes[index] == 0x30 {
            index += 1
        } else if bytes[index] >= 0x31 && bytes[index] <= 0x39 {
            index += 1
            while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
        } else {
            throw .syntax(offset: index)
        }
        if index < bytes.count, bytes[index] == 0x2E {
            index += 1
            let digits = index
            while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
            guard index > digits else { throw .syntax(offset: index) }
        }
        if index < bytes.count, bytes[index] == 0x65 || bytes[index] == 0x45 {
            index += 1
            if index < bytes.count, bytes[index] == 0x2B || bytes[index] == 0x2D { index += 1 }
            let digits = index
            while index < bytes.count, bytes[index] >= 0x30, bytes[index] <= 0x39 { index += 1 }
            guard index > digits else { throw .syntax(offset: index) }
        }
        return String(decoding: bytes[start..<index], as: UTF8.self)
    }
}
