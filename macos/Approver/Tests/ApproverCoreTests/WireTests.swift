import XCTest

@testable import ApproverCore

final class WireTests: XCTestCase {
    private func body() -> JSONValue {
        .object([
            ("n", .number("1.0")),
            ("tags", .array([.string("a"), .string("b")])),
        ])
    }

    private func decodeError(_ bytes: [UInt8]) -> WireError? {
        do {
            _ = try Wire.decode(bytes)
            return nil
        } catch {
            return error
        }
    }

    private func encodeError(_ frame: Frame) -> WireError? {
        do {
            _ = try Wire.encode(frame)
            return nil
        } catch {
            return error
        }
    }

    private func prefixed(_ payload: [UInt8]) -> [UInt8] {
        let count = payload.count
        return [
            UInt8((count >> 24) & 0xFF),
            UInt8((count >> 16) & 0xFF),
            UInt8((count >> 8) & 0xFF),
            UInt8(count & 0xFF),
        ] + payload
    }

    func testRoundTrip() throws {
        for kind in Kind.allCases {
            let frame = Frame(kind: kind, body: body())
            let bytes = try Wire.encode(frame)
            XCTAssertGreaterThanOrEqual(bytes.count, 4)
            let length = bytes[0..<4].reduce(0) { ($0 << 8) | Int($1) }
            XCTAssertEqual(length, bytes.count - 4)
            let expected = "{\"body\":{\"n\":1.0,\"tags\":[\"a\",\"b\"]},\"kind\":\"" + kind.rawValue + "\"}"
            XCTAssertEqual(String(decoding: bytes[4...], as: UTF8.self), expected)
            XCTAssertEqual(try Wire.decode(bytes), frame)
        }
        XCTAssertEqual(Kind.publicKeys.rawValue, "public_keys")
        XCTAssertEqual(Kind.auditQuery.rawValue, "audit_query")
        XCTAssertEqual(Kind.auditReply.rawValue, "audit_reply")
    }

    func testRefusesOversizeShortAndTrailing() throws {
        let good = try Wire.encode(Frame(kind: .hello, body: .object([("seq", .number("1"))])))
        XCTAssertEqual(decodeError(Array(good.prefix(3))), .short)
        let overLimit = Wire.maxFrame + 1
        let over: [UInt8] = [
            UInt8((overLimit >> 24) & 0xFF),
            UInt8((overLimit >> 16) & 0xFF),
            UInt8((overLimit >> 8) & 0xFF),
            UInt8(overLimit & 0xFF),
        ]
        XCTAssertEqual(decodeError(over), .tooLarge)
        XCTAssertEqual(decodeError(Array(good.dropLast())), .short)
        XCTAssertEqual(decodeError(good + [0x78]), .trailing)
        let big = Frame(kind: .hello, body: .string(String(repeating: "a", count: Wire.maxFrame)))
        XCTAssertEqual(encodeError(big), .tooLarge)
    }

    func testExactlyMaxFrameAcceptedAndOneMoreRefused() throws {
        // Go's MaxFrame is the payload limit: the 4-byte length prefix is not
        // counted, so a whole frame may be MaxFrame + 4 bytes on the wire.
        XCTAssertEqual(Wire.maxPayload, 64 * 1024)
        XCTAssertEqual(Wire.maxFrame, Wire.maxPayload)
        let wrapper = 26
        let biggest = Frame(
            kind: .hello,
            body: .string(String(repeating: "a", count: Wire.maxPayload - wrapper))
        )
        let bytes = try Wire.encode(biggest)
        XCTAssertEqual(bytes.count, 4 + Wire.maxPayload)
        XCTAssertEqual(
            bytes[0..<4].reduce(0) { ($0 << 8) | Int($1) },
            Wire.maxPayload,
            "the prefix carries the payload count, not the frame size"
        )
        XCTAssertEqual(try Wire.decode(bytes), biggest)

        let oneMore = Frame(
            kind: .hello,
            body: .string(String(repeating: "a", count: Wire.maxPayload - wrapper + 1))
        )
        XCTAssertEqual(encodeError(oneMore), .tooLarge)

        var prefix: [UInt8] = [0x00, 0x01, 0x00, 0x01]
        prefix.append(0x7B)
        XCTAssertEqual(decodeError(prefix), .tooLarge, "a declared length over the limit is refused")
    }

    func testRefusesUnknownKind() {
        let payload = Array(#"{"body":{},"kind":"unknown"}"#.utf8)
        XCTAssertEqual(decodeError(prefixed(payload)), .unknownKind("unknown"))
        let missing = Array(#"{"body":{}}"#.utf8)
        XCTAssertEqual(decodeError(prefixed(missing)), .json(.syntax(offset: 0)))
        let extra = Array(#"{"body":{},"kind":"hello","extra":1}"#.utf8)
        XCTAssertNotNil(decodeError(prefixed(extra)))
        let notAnObject = Array("[1,2]".utf8)
        XCTAssertNotNil(decodeError(prefixed(notAnObject)))
    }

    func testMissingBodyRefused() {
        let missingBody = Array(#"{"kind":"hello"}"#.utf8)
        XCTAssertEqual(
            decodeError(prefixed(missingBody)),
            .json(.syntax(offset: 0)),
            "a frame without a body was accepted"
        )
        let missingKind = Array(#"{"body":{}}"#.utf8)
        XCTAssertEqual(
            decodeError(prefixed(missingKind)),
            .json(.syntax(offset: 0)),
            "a frame without a kind was accepted"
        )
        let bodyOnly = Array(#"{"body":null}"#.utf8)
        XCTAssertEqual(
            decodeError(prefixed(bodyOnly)),
            .json(.syntax(offset: 0)),
            "a frame without a kind was accepted"
        )
    }
}
