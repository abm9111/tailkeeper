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
}
