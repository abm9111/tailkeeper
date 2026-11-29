import XCTest

@testable import ApproverCore

final class DisplayTests: XCTestCase {
    func testKeepsPrintableASCII() {
        let input = ##"ABC xyz 0123456789 !"#$%&'()*+,-./:;<=>?@[]^_`{|}~"##
        XCTAssertEqual(Display.sanitise(input), input)
    }

    func testEscapesBidiZeroWidthAndControls() {
        let hostile = "\u{202E}\u{200B}\u{0007}\u{00A0}"
        XCTAssertEqual(Display.sanitise(hostile), "\\u202E\\u200B\\u7\\uA0")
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

    func testReasonNamesDeviceAndChange() {
        let reason = Display.reason(
            deviceName: "phone",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:a", "tag:b"],
            removed: ["tag:c"]
        )
        XCTAssertEqual(reason, "add tag:a, tag:b and remove tag:c on \"phone\" (nAAAA11CNTRL)")
    }

    func testReasonElidesLongTagLists() {
        let added = (0..<20).map { "tag:long-name-\($0)" }
        let full = "add " + added.joined(separator: ", ") + " on \"phone\" (nAAAA11CNTRL)"
        XCTAssertGreaterThan(full.count, 240)
        let reason = Display.reason(deviceName: "phone", deviceID: "nAAAA11CNTRL", added: added, removed: [])
        XCTAssertLessThanOrEqual(reason.count, 240)
        XCTAssertTrue(reason.hasSuffix(" on \"phone\" (nAAAA11CNTRL)"))
        XCTAssertTrue(reason.contains("and "), reason)
        XCTAssertTrue(reason.contains("more"), reason)
        XCTAssertFalse(reason.contains("tag:long-name-19"), reason)
    }

    func testReasonSanitisesHostileName() {
        let reason = Display.reason(
            deviceName: "bad\u{202E}\\name",
            deviceID: "nAAAA11CNTRL",
            added: ["tag:a"],
            removed: []
        )
        XCTAssertTrue(reason.contains("\\u202E"), reason)
        XCTAssertTrue(reason.contains("\\\\"), reason)
        XCTAssertFalse(reason.unicodeScalars.contains { $0.value == 0x202E })
        for scalar in reason.unicodeScalars {
            XCTAssertTrue(scalar.value >= 0x20 && scalar.value <= 0x7E)
        }
    }
}
