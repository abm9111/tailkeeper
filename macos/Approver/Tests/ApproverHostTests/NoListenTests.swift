import Foundation
import XCTest

final class NoListenTests: XCTestCase {
    /// testSourcesNeverListen guards ruling R8 and B4: the helper inherits its
    /// one socket and never accepts another, so no source file may name a
    /// listening API: a bind, listen or accept call, an NWListener, an
    /// NSXPCListener or a CFSocketCreate (review 3, M5). Comment lines are
    /// skipped: the Channel code explains in prose why listen is never used,
    /// and the scan is for code.
    func testSourcesNeverListen() throws {
        let package = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let sources = package.appendingPathComponent("Sources")
        let files = try FileManager.default.subpathsOfDirectory(atPath: sources.path)
        let names = ["NWListener", "NSXPCListener", "CFSocketCreate"]
        let calls = "\\b(bind|listen|accept)\\s*\\("
        var offenders: [String] = []
        for file in files.sorted() where file.hasSuffix(".swift") {
            let url = sources.appendingPathComponent(file)
            let text = try String(contentsOf: url, encoding: .utf8)
            for (number, line) in text.components(separatedBy: .newlines).enumerated() {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.hasPrefix("//") { continue }
                for name in names where line.contains(name) {
                    offenders.append("\(file):\(number + 1): \(name)")
                }
                if line.range(of: calls, options: .regularExpression) != nil {
                    offenders.append("\(file):\(number + 1): a bind, listen or accept call")
                }
            }
        }
        XCTAssertTrue(offenders.isEmpty, "the helper declares or calls a listening API: \(offenders)")
    }
}
