import XCTest

@testable import ApproverCore

final class JSONTests: XCTestCase {
    private func bytes(_ text: String) -> [UInt8] {
        Array(text.utf8)
    }

    private func parseError(_ input: [UInt8]) -> JSONError? {
        do {
            _ = try StrictJSON.parse(input)
            return nil
        } catch {
            return error
        }
    }

    func testRefusesDuplicateKeyAtAnyDepth() {
        XCTAssertEqual(parseError(bytes(#"{"a":1,"a":2}"#)), .duplicateKey("a"))
        XCTAssertEqual(parseError(bytes(#"{"outer":{"inner":1,"inner":2}}"#)), .duplicateKey("inner"))
        XCTAssertEqual(parseError(bytes(#"[{"a":1,"a":2}]"#)), .duplicateKey("a"))
    }

    func testKeepsNumberSpelling() throws {
        let input = bytes("[1.50,-0,1e3]")
        let value = try StrictJSON.parse(input)
        XCTAssertEqual(StrictJSON.canonical(value), input)
    }

    func testRefusesInvalidUTF8() {
        XCTAssertEqual(parseError([0x22, 0xC3, 0x28, 0x22]), .invalidUTF8)
    }

    func testRefusesTrailingData() {
        XCTAssertEqual(parseError(bytes("null true")), .trailingData)
        XCTAssertEqual(parseError(bytes("{}x")), .trailingData)
    }

    func testRefusesOverSizeAndDepth() {
        XCTAssertEqual(parseError(Array(repeating: 0x20, count: StrictJSON.maxBytes + 1)), .tooLarge)
        let deep = Array(repeating: UInt8(0x5B), count: 33) + bytes("null") + Array(repeating: UInt8(0x5D), count: 33)
        XCTAssertEqual(parseError(deep), .depth)
        let allowed = Array(repeating: UInt8(0x5B), count: 32) + bytes("null") + Array(repeating: UInt8(0x5D), count: 32)
        XCTAssertNoThrow(try StrictJSON.parse(allowed))
    }

    func testCanonicalEscapesLikeGo() {
        let cases: [(String, String)] = [
            ("\u{08}", "\"\\b\""),
            ("\u{0C}", "\"\\f\""),
            ("\u{1F}", "\"\\u001f\""),
            ("\u{2028}", "\"\\u2028\""),
            ("\u{2029}", "\"\\u2029\""),
            ("\"\\\n\r\t", "\"\\\"\\\\\\n\\r\\t\""),
            ("\u{7F}", "\"\u{7F}\""),
            ("<&>/", "\"<&>/\""),
            ("😀", "\"😀\""),
        ]
        for (input, expected) in cases {
            XCTAssertEqual(String(decoding: StrictJSON.canonical(.string(input)), as: UTF8.self), expected, input)
        }
    }

    func testCanonicalSortsKeysByUTF8Bytes() {
        let value = JSONValue.object([
            ("z", .number("1")),
            ("é", .number("2")),
            ("B", .number("3")),
            ("a", .number("4")),
        ])
        XCTAssertEqual(String(decoding: StrictJSON.canonical(value), as: UTF8.self), #"{"B":3,"a":4,"z":1,"é":2}"#)
    }

    func testKeepsLeadingBOMInKeysAndStrings() throws {
        let input: [UInt8] = [
            0x7B, 0x22, 0xEF, 0xBB, 0xBF, 0x69, 0x64, 0x22, 0x3A,
            0x22, 0xEF, 0xBB, 0xBF, 0x61, 0x22, 0x7D,
        ]
        let value = try StrictJSON.parse(input)
        guard case let .object(members) = value else { return XCTFail("not an object") }
        XCTAssertEqual(members.count, 1)
        XCTAssertEqual(members[0].key, "\u{FEFF}id")
        guard case let .string(text) = members[0].value else { return XCTFail("not a string") }
        XCTAssertEqual(text, "\u{FEFF}a")
        XCTAssertEqual(StrictJSON.canonical(value), input)
    }

    func testDuplicateCheckIsByBytes() throws {
        let input = bytes("{\"é\":1,\"e\u{0301}\":2}")
        let value = try StrictJSON.parse(input)
        guard case let .object(members) = value else { return XCTFail("not an object") }
        XCTAssertEqual(members.count, 2, "keys that differ in UTF-8 bytes are different keys")
        XCTAssertEqual(parseError(bytes(#"{"a":1,"a":2}"#)), .duplicateKey("a"))
    }

    func testExactly64KiBAcceptedAndOneMoreRefused() throws {
        let padding = String(repeating: "a", count: StrictJSON.maxBytes - 5)
        let accepted = Array("\"\u{FEFF}".utf8) + Array(padding.utf8) + [0x22]
        XCTAssertEqual(accepted.count, StrictJSON.maxBytes)
        let value = try StrictJSON.parse(accepted)
        guard case let .string(text) = value else { return XCTFail("not a string") }
        XCTAssertEqual(text, "\u{FEFF}" + padding)
        XCTAssertEqual(StrictJSON.canonical(value), accepted)

        let tooLong = Array("\"\u{FEFF}".utf8) + Array(padding.utf8) + [0x61, 0x22]
        XCTAssertEqual(tooLong.count, StrictJSON.maxBytes + 1)
        XCTAssertEqual(parseError(tooLong), .tooLarge)
    }

    func testRefusesRawControlCharactersInStrings() throws {
        for control: UInt8 in [0x00, 0x01, 0x09, 0x0A, 0x0D, 0x1F] {
            let input: [UInt8] = [0x22, 0x61, control, 0x62, 0x22]
            XCTAssertEqual(parseError(input), .syntax(offset: 2), "raw 0x\(String(control, radix: 16))")
        }
        XCTAssertNotNil(parseError([0x7B, 0x22, 0x01, 0x22, 0x3A, 0x31, 0x7D]))

        let kept: [UInt8] = [0x22, 0xEF, 0xBB, 0xBF, 0x61, 0x22]
        XCTAssertEqual(try StrictJSON.parse(kept), .string("\u{FEFF}a"), "a raw BOM is data, not a control")
    }

    func testSurrogateEscapes() throws {
        XCTAssertEqual(try StrictJSON.parse(bytes("\"\\uD83D\\uDE00\"")), .string("😀"))
        XCTAssertNotNil(parseError(bytes("\"\\uD800\"")))
        XCTAssertNotNil(parseError(bytes("\"\\uD800\\u0041\"")))
        XCTAssertNotNil(parseError(bytes("\"\\uDC00\"")))
        let raw: [UInt8] = [0x22, 0xEF, 0xBB, 0xBF] + Array("😀".utf8) + [0x22]
        XCTAssertEqual(try StrictJSON.parse(raw), .string("\u{FEFF}😀"))
    }

    func testCanonicalSortsKeysByUTF8NotUTF16() throws {
        let halfWidth = "\u{FF61}"
        let emoji = "\u{1F600}"
        let value = JSONValue.object([(emoji, .number("2")), (halfWidth, .number("1"))])
        XCTAssertEqual(
            String(decoding: StrictJSON.canonical(value), as: UTF8.self),
            "{\"\u{FF61}\":1,\"\u{1F600}\":2}",
            "UTF-8 puts U+FF61 before U+1F600; UTF-16 would put the surrogate pair first"
        )
        let input = bytes("{\"\u{FEFF}\":0,\"\u{FF61}\":1,\"\u{1F600}\":2}")
        let parsed = try StrictJSON.parse(input)
        XCTAssertEqual(StrictJSON.canonical(parsed), input)
    }
}
