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

/// The manifest format this test reads; the Go generator writes version 2.
private let manifestVersion = 2

/// The corpus is only a conformance corpus if it is this large.
private let minimumEntries = 40

/// Every file the manifest must list, by name: a case that quietly disappears
/// would otherwise let both sides agree on less.
private let requiredCaseNames: [String] = [
    "frames/approve.bin",
    "frames/audit-query.bin",
    "frames/audit-reply.bin",
    "frames/bom-key.bin",
    "frames/cancel.bin",
    "frames/case-variant.bin",
    "frames/control-key.bin",
    "frames/duplicate-kind.bin",
    "frames/hello-empty-body.bin",
    "frames/hello.bin",
    "frames/invalid-utf8.bin",
    "frames/max-payload.bin",
    "frames/missing-body.bin",
    "frames/non-ascii-key.bin",
    "frames/over-limit.bin",
    "frames/public-keys-empty.bin",
    "frames/public-keys.bin",
    "frames/result-null.bin",
    "frames/result.bin",
    "frames/second-value.bin",
    "frames/short.bin",
    "frames/trailing.bin",
    "frames/unknown-kind.bin",
    "frames/unknown-member.bin",
    "frames/whitespace.bin",
    "plans/tampered-approval.json",
    "plans/tampered-bad-field.json",
    "plans/tampered-digest.json",
    "plans/tampered-duplicate-key.json",
    "plans/tampered-invalid-utf8.json",
    "plans/tampered-results.json",
    "plans/tampered-unknown-key.json",
    "plans/tampered-whitespace.json",
    "plans/valid-empty-tags.json",
    "plans/valid-flags.json",
    "plans/valid-hostile-controls.json",
    "plans/valid-hostile-tags.json",
    "plans/valid-html-summary.json",
    "plans/valid-narrowing.json",
    "plans/valid-u2028-summary.json",
    "plans/valid-unicode.json",
    "plans/valid-user-owned.json",
    "plans/valid-widening.json",
]

private struct ManifestEntry {
    let file: String
    let accept: Bool
    let sha256: String
    let digest: String
    let projection: String
    let reason: String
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
    guard case let .number(versionText) = try member(root, "version"), versionText == "\(manifestVersion)" else {
        throw ManifestError.shape("manifest.json is not version \(manifestVersion)")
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
            projection: try stringMember(members, "projection"),
            reason: try stringMember(members, "reason")
        ))
    }
    return entries
}

private func corpusBytes(_ file: String) throws -> [UInt8] {
    Array(try Data(contentsOf: corpusRoot.appendingPathComponent(file)))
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

/// jsonReason maps a strict-JSON refusal onto the vocabulary the manifest uses.
private func jsonReason(_ error: JSONError) -> String {
    switch error {
    case .duplicateKey:
        return "duplicate_key"
    case .invalidUTF8:
        return "invalid_utf8"
    case .tooLarge:
        return "too_large"
    case .syntax(offset: _), .trailingData, .depth:
        return "not_canonical"
    }
}

/// planReason maps a plan refusal onto the manifest's vocabulary.
private func planReason(_ error: PlanError) -> String {
    switch error {
    case .json(let json):
        return jsonReason(json)
    case .notCanonical:
        return "not_canonical"
    case .unknownKey(_):
        return "unknown_key"
    case .missingKey(_):
        return "missing_key"
    case .wrongType(_), .unsupportedVersion(_), .badField(_):
        return "bad_field"
    case .unsupportedTool(_):
        return "unsupported_tool"
    case .digestMismatch:
        return "digest_mismatch"
    case .hasApprovalOrResults:
        return "has_approval"
    }
}

/// wireReason maps a frame refusal onto the manifest's vocabulary.
private func wireReason(_ error: WireError) -> String {
    switch error {
    case .tooLarge:
        return "too_large"
    case .short:
        return "short"
    case .trailing:
        return "trailing"
    case .unknownKind(_):
        return "unknown_kind"
    case .json(let json):
        return jsonReason(json)
    }
}

final class ConformanceTests: XCTestCase {
    // The corpus is large enough to mean something, and every named case is there.
    func testCorpusIsNotEmpty() throws {
        let entries = try manifestEntries()
        XCTAssertGreaterThanOrEqual(
            entries.count, minimumEntries,
            "the corpus manifest lists \(entries.count) files, want at least \(minimumEntries)"
        )
        var listed = Set<String>()
        for entry in entries {
            listed.insert(entry.file)
        }
        for name in requiredCaseNames {
            XCTAssertTrue(listed.contains(name), "\(name) is in no manifest row")
        }
    }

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
            let bytes = try corpusBytes(entry.file)
            let sha = hexString(Array(SHA256.hash(data: Data(bytes))))
            XCTAssertEqual(sha, entry.sha256, "\(entry.file) does not hash to the manifest value")
            XCTAssertEqual(entry.accept, entry.reason.isEmpty, "\(entry.file): accept is \(entry.accept) and reason is \(entry.reason)")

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

    // Go wrote every accepted frame; decoding and re-encoding it must give back
    // the same bytes, so the two canonical writers agree.
    func testSwiftReencodesGoFramesExactly() throws {
        var checked = 0
        for entry in try manifestEntries() where entry.file.hasPrefix("frames/") && entry.accept {
            let bytes = try corpusBytes(entry.file)
            let frame = try Wire.decode(bytes)
            XCTAssertEqual(try Wire.encode(frame), bytes, "\(entry.file) does not re-encode to Go's bytes")
            checked += 1
        }
        XCTAssertGreaterThan(checked, 0, "the corpus holds no accepted frame")
    }

    // Every refused file's Swift error maps onto the reason the manifest names.
    func testRefusalReasonsMatch() throws {
        var checked = 0
        for entry in try manifestEntries() where !entry.accept {
            let bytes = try corpusBytes(entry.file)
            if entry.file.hasPrefix("plans/") {
                guard let error = planError(bytes) else {
                    XCTFail("\(entry.file) is not refused by Swift")
                    continue
                }
                XCTAssertEqual(planReason(error), entry.reason, "\(entry.file) refusal reason")
            } else if entry.file.hasPrefix("frames/") {
                guard let error = frameError(bytes) else {
                    XCTFail("\(entry.file) is not refused by Swift")
                    continue
                }
                XCTAssertEqual(wireReason(error), entry.reason, "\(entry.file) refusal reason")
            } else {
                XCTFail("\(entry.file) is in no corpus directory")
            }
            checked += 1
        }
        XCTAssertGreaterThan(checked, 0, "the corpus holds no refused file")
    }
}
