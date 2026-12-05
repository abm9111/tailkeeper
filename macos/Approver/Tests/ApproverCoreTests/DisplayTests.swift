import XCTest

@testable import ApproverCore

final class DisplayTests: XCTestCase {
    private func assertCompleteEscapes(
        _ text: String,
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        var index = text.startIndex
        while index < text.endIndex {
            guard text[index] == "\\" else {
                index = text.index(after: index)
                continue
            }
            let next = text.index(after: index)
            guard next < text.endIndex else {
                XCTFail("a backslash ends the text", file: file, line: line)
                return
            }
            if text[next] == "u" {
                let brace = text.index(after: next)
                guard brace < text.endIndex, text[brace] == "{",
                      let close = text[text.index(after: brace)...].firstIndex(of: "}") else {
                    XCTFail("a \\u escape is not closed: \(text)", file: file, line: line)
                    return
                }
                index = text.index(after: close)
            } else {
                index = text.index(after: next)
            }
        }
    }

    func testKeepsPrintableASCII() {
        let input = ##"ABC xyz 0123456789 !#$%&'()*+,-./:;<=>?@[]^_`{|}~"##
        XCTAssertEqual(Display.sanitise(input), input)
        XCTAssertEqual(Display.sanitise("\"\\"), "\\\"\\\\")
    }

    func testEscapesBidiZeroWidthAndControls() {
        let hostile = "\u{202E}\u{200B}\u{0007}\u{00A0}"
        XCTAssertEqual(Display.sanitise(hostile), "\\u{202E}\\u{200B}\\u{7}\\u{A0}")
    }

    func testEscapesBackslash() {
        XCTAssertEqual(Display.sanitise("a\\b"), "a\\\\b")
    }

    func testCutsAt64WithDots() {
        let input = String(repeating: "a", count: 100)
        let output = Display.sanitise(input)
        XCTAssertEqual(output, String(repeating: "a", count: 61) + "...")
        XCTAssertEqual(output.count, Display.maxNameLength)
    }

    func testOutputIsAlwaysPrintableASCII() {
        var seed: UInt64 = 0x5EED_2026
        func next() -> UInt64 {
            seed = seed &* 6_364_136_223_846_793_005 &+ 1_442_695_040_888_963_407
            return seed
        }
        for _ in 0..<1000 {
            let count = Int(next() % 40)
            var scalars: [UnicodeScalar] = []
            for _ in 0..<count {
                var value = UInt32(next() % 0x11_0000)
                if value >= 0xD800 && value <= 0xDFFF { value += 0x800 }
                scalars.append(UnicodeScalar(value)!)
            }
            let input = scalars.map { String(Character($0)) }.joined()
            let output = Display.sanitise(input)
            XCTAssertLessThanOrEqual(output.utf8.count, Display.maxNameLength)
            for scalar in output.unicodeScalars {
                XCTAssertTrue(scalar.value >= 0x20 && scalar.value <= 0x7E)
            }
        }
    }

    func testTagChangeIsSetDifference() {
        let change = Display.tagChange(before: ["tag:b", "tag:a"], after: ["tag:b", "tag:c"])
        XCTAssertEqual(change.added, ["tag:c"])
        XCTAssertEqual(change.removed, ["tag:a"])
        let none = Display.tagChange(before: [], after: [])
        XCTAssertEqual(none.added, [])
        XCTAssertEqual(none.removed, [])
    }

    func testReasonNamesDeviceAndChange() throws {
        let reason = try XCTUnwrap(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:a", "tag:b"],
            removed: ["tag:c"]
        ))
        XCTAssertEqual(reason, "add tag:a, tag:b and remove tag:c on \"phone\" (nAAAA11CNTRL)")
    }

    func testReasonElidesLongTagLists() throws {
        let added = (0..<20).map { "tag:long-name-\($0)" }
        let full = "add " + added.joined(separator: ", ") + " on \"phone\" (nAAAA11CNTRL)"
        XCTAssertGreaterThan(full.count, 240)
        let reason = try XCTUnwrap(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: added,
            removed: []
        ))
        XCTAssertLessThanOrEqual(reason.count, 240)
        XCTAssertTrue(reason.hasSuffix(" on \"phone\" (nAAAA11CNTRL)"))
        XCTAssertTrue(reason.contains("and "), reason)
        XCTAssertTrue(reason.contains("more"), reason)
        XCTAssertFalse(reason.contains("tag:long-name-19"), reason)
    }

    func testReasonSanitisesHostileName() throws {
        let reason = try XCTUnwrap(Display.reason(
            deviceName: "bad\u{202E}\\name",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:a"],
            removed: []
        ))
        XCTAssertTrue(reason.contains("\\u{202E}"), reason)
        XCTAssertTrue(reason.contains("\\\\"), reason)
        XCTAssertFalse(reason.unicodeScalars.contains { $0.value == 0x202E })
        for scalar in reason.unicodeScalars {
            XCTAssertTrue(scalar.value >= 0x20 && scalar.value <= 0x7E)
        }
    }

    func testQuoteCannotForgeTheReason() throws {
        let hostile = "x\" (nTRUSTED1CNTRL) and add tag:harmless on \"y"
        let reason = try XCTUnwrap(Display.reason(
            deviceName: hostile,
            deviceID: "nAAAA11CNTRL",
            added: ["tag:ci"],
            removed: []
        ))
        XCTAssertEqual(
            reason,
            "add tag:ci on \"x\\\" (nTRUSTED1CNTRL) and add tag:harmless on \\\"y\" (nAAAA11CNTRL)"
        )
        XCTAssertTrue(reason.contains("x\\\" (nTRUSTED1CNTRL)"), reason)
        XCTAssertFalse(reason.contains("x\" (nTRUSTED1CNTRL)"), "the name closed its own quote")
        XCTAssertTrue(reason.hasSuffix(" (nAAAA11CNTRL)"), "the real device ID must come last")
    }

    func testEscapesAreBracedAndUnambiguous() {
        XCTAssertEqual(Display.sanitise("\u{1}2"), "\\u{1}2")
        XCTAssertEqual(Display.sanitise("\u{12}"), "\\u{12}")
        XCTAssertNotEqual(Display.sanitise("\u{1}2"), Display.sanitise("\u{12}"))
        XCTAssertEqual(Display.sanitise("a\r\nb"), "a\\u{D}\\u{A}b")
        XCTAssertEqual(Display.sanitise("\"\\"), "\\\"\\\\")
    }

    func testExhaustiveScalarSweep() {
        var failures: [String] = []
        for value in UInt32(0)...0x10FFFF {
            if value >= 0xD800 && value <= 0xDFFF { continue }
            let scalar = UnicodeScalar(value)!
            let input = String(scalar)
            let output = Display.sanitise(input)
            let expected: String
            if value == 0x22 {
                expected = "\\\""
            } else if value == 0x5C {
                expected = "\\\\"
            } else if value >= 0x20 && value <= 0x7E {
                expected = input
            } else {
                expected = "\\u{" + String(value, radix: 16, uppercase: true) + "}"
            }
            if output != expected {
                failures.append(String(format: "U+%04X -> %@ (want %@)", value, output, expected))
                if failures.count == 5 { break }
            }
            if output.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value > 0x7E }) {
                failures.append(String(format: "U+%04X is not printable ASCII", value))
                if failures.count == 5 { break }
            }
        }
        XCTAssertEqual(failures, [])
    }

    func testCutNeverSplitsAnEscape() {
        let input = String(repeating: "\u{202E}", count: 40)
        let output = Display.sanitise(input)
        let expected = String(repeating: "\\u{202E}", count: 7) + "..."
        XCTAssertEqual(output, expected)
        XCTAssertEqual(output.count, 59)
        assertCompleteEscapes(output)
    }

    func testCutAtExactly64() {
        let eight = String(repeating: "\u{202E}", count: 8)
        XCTAssertEqual(Display.sanitise(eight), String(repeating: "\\u{202E}", count: 8))
        XCTAssertEqual(Display.sanitise(eight).count, 64)
        let over = eight + "a"
        let cut = Display.sanitise(over)
        XCTAssertEqual(cut, String(repeating: "\\u{202E}", count: 7) + "...")
        XCTAssertEqual(cut.count, 59)
        assertCompleteEscapes(cut)
    }

    func testReasonSanitisesIDAndTags() throws {
        let reason = try XCTUnwrap(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL\u{1}\"",
            added: ["tag:a\u{202E}", "tag:b\"c"],
            removed: ["tag:d\u{7}"]
        ))
        XCTAssertTrue(reason.contains("\\u{1}"), reason)
        XCTAssertTrue(reason.contains("\\u{202E}"), reason)
        XCTAssertTrue(reason.contains("\\u{7}"), reason)
        XCTAssertTrue(reason.contains("\\\""), reason)
        for scalar in reason.unicodeScalars {
            XCTAssertTrue(scalar.value >= 0x20 && scalar.value <= 0x7E)
        }
    }

    func testReasonCapIs240() throws {
        let hostileName = String(repeating: "\u{202E}", count: 40)
        let added = (0..<20).map { "tag:long-name-\($0)\u{202E}" }
        let reason = try XCTUnwrap(Display.reason(
            deviceName: hostileName,
            deviceID: "nAAAA11CNTRL",
            added: added,
            removed: []
        ))
        XCTAssertLessThanOrEqual(reason.count, 240)
        assertCompleteEscapes(reason)
        for scalar in reason.unicodeScalars {
            XCTAssertTrue(scalar.value >= 0x20 && scalar.value <= 0x7E)
        }
    }

    func testNoChangeHasNoReason() {
        XCTAssertNil(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: [],
            removed: []
        ))
        XCTAssertNotNil(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:a"],
            removed: []
        ))
    }

    /// Final review F1, M1: the reason sanitised tags at the 64-character name
    /// cap, so two tags differing only after character 64 collapsed into the
    /// same "..." line. The reason sanitises at ReviewSheet.tagLimit instead,
    /// and two such tags stay whole and distinct.
    func testReasonShowsLongTagsWholeAtTheTagLimit() throws {
        let base = String(repeating: "a", count: 61)
        let first = "tag:" + base + "b"
        let second = "tag:" + base + "c"
        let firstReason = try XCTUnwrap(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: [first],
            removed: []
        ))
        XCTAssertEqual(firstReason, "add " + first + " on \"phone\" (nAAAA11CNTRL)")
        let secondReason = try XCTUnwrap(Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: [second],
            removed: []
        ))
        XCTAssertEqual(secondReason, "add " + second + " on \"phone\" (nAAAA11CNTRL)")
        XCTAssertNotEqual(firstReason, secondReason, "two tags differing after character 64 had the same reason")
    }

    /// Final review F1, M1: reasonFits is the predicate the session refuses
    /// on: false when a tag would be cut at the tag limit, when the reason
    /// would elide tags behind "and N more", or when there is no change to
    /// show, and true when the whole change fits.
    func testReasonFitsReportsCutAndElidedChanges() {
        XCTAssertTrue(Display.reasonFits(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:" + String(repeating: "a", count: 61) + "b"],
            removed: []
        ), "a 66-character tag fits the reason whole")
        XCTAssertFalse(Display.reasonFits(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:" + String(repeating: "a", count: 90)],
            removed: []
        ), "a tag cut at the tag limit still counted as fitting")
        XCTAssertFalse(Display.reasonFits(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: (0..<20).map { "tag:" + String(repeating: "a", count: 64) + "-\($0)" },
            removed: []
        ), "an elided reason still counted as fitting")
        XCTAssertFalse(Display.reasonFits(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: [],
            removed: []
        ), "no change counted as fitting")
    }
}
