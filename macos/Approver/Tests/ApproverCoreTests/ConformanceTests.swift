import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let corpusRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("../internal/approver/testdata/conformance")
    .standardizedFileURL

private struct ManifestEntry {
    let file: String
    let accept: Bool
    let sha256: String
    let digest: String
    let projection: String
}

private enum ManifestError: Error {
    case shape(String)
}

private func hexString(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

private func member(_ members: [(key: String, value: JSONValue)], _ name: String) throws -> JSONValue {
    guard let value = members.first(where: { $0.key == name })?.value else {
        throw ManifestError.shape("manifest.json has no \(name)")
    }
    return value
}

private func stringMember(_ members: [(key: String, value: JSONValue)], _ name: String) throws -> String {
    guard case let .string(text) = try member(members, name) else {
        throw ManifestError.shape("manifest.json's \(name) is not a string")
    }
    return text
}

private func boolMember(_ members: [(key: String, value: JSONValue)], _ name: String) throws -> Bool {
    guard case let .bool(flag) = try member(members, name) else {
        throw ManifestError.shape("manifest.json's \(name) is not a bool")
    }
    return flag
}

private func manifestEntries() throws -> [ManifestEntry] {
    let data = try Data(contentsOf: corpusRoot.appendingPathComponent("manifest.json"))
    let value: JSONValue
    do {
        value = try StrictJSON.parse(Array(data))
    } catch {
        throw ManifestError.shape("manifest.json: \(error)")
    }
    guard case let .object(root) = value else {
        throw ManifestError.shape("manifest.json is not an object")
    }
    guard case let .array(files) = try member(root, "files") else {
        throw ManifestError.shape("manifest.json's files is not an array")
    }
    var entries: [ManifestEntry] = []
    for file in files {
        guard case let .object(members) = file else {
            throw ManifestError.shape("a manifest row is not an object")
        }
        entries.append(ManifestEntry(
            file: try stringMember(members, "file"),
            accept: try boolMember(members, "accept"),
            sha256: try stringMember(members, "sha256"),
            digest: try stringMember(members, "digest"),
            projection: try stringMember(members, "projection")
        ))
    }
    return entries
}

private func planError(_ bytes: [UInt8]) -> PlanError? {
    do {
        _ = try PlanParser.parse(bytes)
        return nil
    } catch {
        return error
    }
}

private func frameError(_ bytes: [UInt8]) -> WireError? {
    do {
        _ = try Wire.decode(bytes)
        return nil
    } catch {
        return error
    }
}

final class ConformanceTests: XCTestCase {
    func testEveryManifestFileExists() throws {
        let entries = try manifestEntries()
        XCTAssertFalse(entries.isEmpty, "the corpus manifest lists no files")
        var listed = Set<String>()
        for entry in entries {
            let url = corpusRoot.appendingPathComponent(entry.file)
            XCTAssertTrue(FileManager.default.fileExists(atPath: url.path), "\(entry.file) is listed but absent")
            XCTAssertTrue(listed.insert(entry.file).inserted, "\(entry.file) is listed twice")
        }
        for directory in ["plans", "frames"] {
            let url = corpusRoot.appendingPathComponent(directory)
            let names = try FileManager.default.contentsOfDirectory(atPath: url.path)
            for name in names {
                XCTAssertTrue(listed.contains(directory + "/" + name), "\(directory)/\(name) is not in the manifest")
            }
        }
    }

    func testCorpusMatchesManifest() throws {
        let entries = try manifestEntries()
        XCTAssertFalse(entries.isEmpty, "the corpus manifest lists no files")
        for entry in entries {
            let url = corpusRoot.appendingPathComponent(entry.file)
            let bytes = Array(try Data(contentsOf: url))
            let sha = hexString(Array(SHA256.hash(data: Data(bytes))))
            XCTAssertEqual(sha, entry.sha256, "\(entry.file) does not hash to the manifest value")

            if entry.file.hasPrefix("plans/") {
                if entry.accept {
                    let plan = try PlanParser.parse(bytes)
                    XCTAssertEqual(plan.digest, entry.digest, "\(entry.file) digest")
                    XCTAssertEqual(plan.step.precondition, entry.projection, "\(entry.file) precondition")
                    XCTAssertEqual(
                        PlanParser.projection(plan.step.preImage),
                        entry.projection,
                        "\(entry.file) pre-image projection"
                    )
                } else {
                    XCTAssertNotNil(planError(bytes), "\(entry.file) is not refused by Swift")
                    XCTAssertEqual(entry.digest, "", "\(entry.file) carries a digest but is refused")
                    XCTAssertEqual(entry.projection, "", "\(entry.file) carries a projection but is refused")
                }
            } else if entry.file.hasPrefix("frames/") {
                if entry.accept {
                    XCTAssertNoThrow(try Wire.decode(bytes), "\(entry.file) is refused by Swift")
                } else {
                    XCTAssertNotNil(frameError(bytes), "\(entry.file) is not refused by Swift")
                }
                XCTAssertEqual(entry.digest, "", "\(entry.file) is a frame but carries a digest")
                XCTAssertEqual(entry.projection, "", "\(entry.file) is a frame but carries a projection")
            } else {
                XCTFail("\(entry.file) is in no corpus directory")
            }
        }
    }
}
