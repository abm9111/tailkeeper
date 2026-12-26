import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

let corpusRoot = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("../internal/approver/testdata/conformance")
    .standardizedFileURL

/// The manifest format this test reads; the Go generator writes version 9,
/// whose edition adds the plan that removes a tag of 65 name characters, so the
/// pre-image holds a tag the parser refuses while every tag the plan sets is
/// valid (plan review R2-1), refused as bad_field on both sides. Version 8
/// added the two plans on the tag-length edge (ruling C10): 64 name characters
/// accepted and 65 refused. Version 7 added the fourteen accepted result bodies
/// that refuse under the setup refusal names (ruling C9), and version 6 put
/// setup-null-tags in canonical key order with bad_field on both sides (agy
/// review M-2).
private let manifestVersion = 9

/// The corpus is only a conformance corpus if it is this large.
private let minimumEntries = 80

/// Every file the manifest must list, by name: a case that quietly disappears
/// would otherwise let both sides agree on less.
private let requiredCaseNames: [String] = [
    "bodies/approve-case-variant.bin",
    "bodies/approve-empty-sealed.bin",
    "bodies/approve-missing-member.bin",
    "bodies/approve-non-canonical-base64.bin",
    "bodies/approve-null-sealed.bin",
    "bodies/approve-unpadded-base64.bin",
    "bodies/approve-unknown-assurance.bin",
    "bodies/approve-unknown-member.bin",
    "bodies/approve-url-safe-base64.bin",
    "bodies/approve-valid.bin",
    "bodies/approve-wrong-kind.bin",
    "bodies/approve-zero-epoch.bin",
    "bodies/hello-case-variant.bin",
    "bodies/hello-negative-epoch.bin",
    "bodies/hello-negative-zero.bin",
    "bodies/hello-not-object.bin",
    "bodies/hello-unknown-member.bin",
    "bodies/hello-valid.bin",
    "bodies/hello-wrong-kind.bin",
    "bodies/hello-zero-epoch.bin",
    "bodies/public-keys-case-variant.bin",
    "bodies/public-keys-duplicate-point.bin",
    "bodies/public-keys-empty.bin",
    "bodies/public-keys-non-canonical-base64.bin",
    "bodies/public-keys-not-a-point.bin",
    "bodies/public-keys-not-array.bin",
    "bodies/public-keys-short-point.bin",
    "bodies/public-keys-unknown-class.bin",
    "bodies/public-keys-unknown-member.bin",
    "bodies/public-keys-valid.bin",
    "bodies/public-keys-wrong-kind.bin",
    "bodies/public-keys-wrong-prefix.bin",
    "bodies/setup-16-tags.bin",
    "bodies/setup-17-tags.bin",
    "bodies/setup-bad-tag-char.bin",
    "bodies/setup-case-variant.bin",
    "bodies/setup-duplicate-member.bin",
    "bodies/setup-duplicate-tag.bin",
    "bodies/setup-epoch-negative-zero.bin",
    "bodies/setup-missing-member.bin",
    "bodies/setup-no-tags.bin",
    "bodies/setup-null-tags.bin",
    "bodies/setup-tag-64.bin",
    "bodies/setup-tag-65.bin",
    "bodies/setup-tag-empty-name.bin",
    "bodies/setup-tag-hyphen-digit.bin",
    "bodies/setup-tag-no-prefix.bin",
    "bodies/setup-tag-underscore.bin",
    "bodies/setup-tailnet-64.bin",
    "bodies/setup-tailnet-65.bin",
    "bodies/setup-tailnet-del.bin",
    "bodies/setup-tailnet-empty.bin",
    "bodies/setup-tailnet-non-ascii.bin",
    "bodies/setup-tailnet-space.bin",
    "bodies/setup-unknown-member.bin",
    "bodies/setup-unsorted-tags.bin",
    "bodies/setup-valid.bin",
    "bodies/setup-wrong-kind.bin",
    "bodies/setup-zero-epoch.bin",
    "bodies/result-case-variant.bin",
    "bodies/result-empty-signature.bin",
    "bodies/result-flagged-valid.bin",
    "bodies/result-missing-member.bin",
    "bodies/result-negative-retry.bin",
    "bodies/result-negative-status.bin",
    "bodies/result-non-canonical-base64.bin",
    "bodies/result-not-run-signed.bin",
    "bodies/result-refused-without-refusal.bin",
    "bodies/result-refusal-on-applied.bin",
    "bodies/result-retry-at-limit.bin",
    "bodies/result-retry-over-limit.bin",
    "bodies/result-signature-on-denied.bin",
    "bodies/result-signature-on-refused.bin",
    "bodies/result-signature-without-key-class.bin",
    "bodies/result-status-above-http.bin",
    "bodies/result-status-at-maximum.bin",
    "bodies/result-status-at-minimum.bin",
    "bodies/result-status-below-http.bin",
    "bodies/result-unpadded-base64.bin",
    "bodies/result-unknown-key-class.bin",
    "bodies/result-unknown-member.bin",
    "bodies/result-unknown-outcome.bin",
    "bodies/result-unknown-refusal.bin",
    "bodies/result-url-safe-base64.bin",
    "bodies/result-valid-refused.bin",
    "bodies/result-valid-refused-bad-paste.bin",
    "bodies/result-valid-refused-not-authenticated.bin",
    "bodies/result-valid-refused-over-scoped.bin",
    "bodies/result-valid-refused-scope-missing.bin",
    "bodies/result-valid-refused-wrong-scope.bin",
    "bodies/result-valid-refused-token-failed.bin",
    "bodies/result-valid-refused-store-failed.bin",
    "bodies/result-valid-refused-keys-failed.bin",
    "bodies/result-valid-refused-test-denied.bin",
    "bodies/result-valid-refused-proof-failed.bin",
    "bodies/result-valid-refused-already-configured.bin",
    "bodies/result-valid-refused-in-progress.bin",
    "bodies/result-valid-refused-cancelled.bin",
    "bodies/result-valid-refused-undo-incomplete.bin",
    "bodies/result-valid.bin",
    "bodies/result-wrong-kind.bin",
    "frames/approve.bin",
    "frames/audit-query.bin",
    "frames/audit-reply.bin",
    "frames/bom-key.bin",
    "frames/cancel.bin",
    "frames/case-variant.bin",
    "frames/control-key.bin",
    "frames/duplicate-kind.bin",
    "frames/hello-duplicate-member.bin",
    "frames/hello-empty-body.bin",
    "frames/hello-plus-one-epoch.bin",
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
    "messages/flagged.txt",
    "messages/plain.txt",
    "plans/bad-tag-65.json",
    "plans/pre-image-tag-65.json",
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
    "plans/valid-tag-64.json",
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

func corpusBytes(_ file: String) throws -> [UInt8] {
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
    case .message(let message):
        return messageReason(message)
    }
}

/// messageReason maps a typed-body refusal onto the manifest's vocabulary: a
/// frame read by the wrong decoder, bytes that are not the canonical encoding
/// of the body they claim, and a decoded body whose value breaks a closed set
/// or a range.
private func messageReason(_ error: MessageError) -> String {
    switch error {
    case .wrongKind(_, _):
        return "wrong_kind"
    case .notCanonical:
        return "not_canonical"
    case .badField(_):
        return "bad_field"
    }
}

/// expectedBodyKind names the decoder a bodies/ file is for, from the first
/// token of its file name.
private func expectedBodyKind(_ file: String) -> Kind? {
    let name = file.hasPrefix("bodies/") ? String(file.dropFirst("bodies/".count)) : file
    if name.hasPrefix("hello-") {
        return .hello
    }
    if name.hasPrefix("approve-") {
        return .approve
    }
    if name.hasPrefix("result-") {
        return .result
    }
    if name.hasPrefix("public-keys-") {
        return .publicKeys
    }
    if name.hasPrefix("setup-") {
        return .setup
    }
    return nil
}

/// bodyCase decodes one body file with the decoder its name selects and reports
/// the manifest reason its refusal carries.
private func bodyCase(_ kind: Kind, _ frame: Frame) -> (accept: Bool, reason: String) {
    do {
        switch kind {
        case .hello:
            _ = try Messages.decodeHello(frame)
        case .approve:
            _ = try Messages.decodeApprove(frame)
        case .result:
            _ = try Messages.decodeResult(frame)
        case .publicKeys:
            _ = try Messages.decodePublicKeys(frame)
        case .setup:
            _ = try Messages.decodeSetup(frame)
        default:
            return (false, "wrong_kind")
        }
        return (true, "")
    } catch {
        return (false, wireReason(error))
    }
}

/// bodyOutcome reads one bodies/ file the way its name selects. Most bodies
/// are decided by the body decoder; a body with a duplicate member is refused
/// before any body decoder runs, by the frame reader, and the frame's reason
/// is the manifest's.
private func bodyOutcome(_ kind: Kind, _ bytes: [UInt8]) -> (accept: Bool, reason: String) {
    let frame: Frame
    do {
        frame = try Wire.decode(bytes)
    } catch {
        return (false, wireReason(error))
    }
    return bodyCase(kind, frame)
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
        for directory in ["plans", "frames", "bodies", "messages"] {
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
            } else if entry.file.hasPrefix("bodies/") {
                guard let kind = expectedBodyKind(entry.file) else {
                    XCTFail("\(entry.file) names no body kind")
                    continue
                }
                let outcome = bodyOutcome(kind, bytes)
                XCTAssertEqual(outcome.accept, entry.accept, "\(entry.file) acceptance")
                if !entry.accept {
                    XCTAssertEqual(outcome.reason, entry.reason, "\(entry.file) refusal reason")
                }
                XCTAssertEqual(entry.digest, "", "\(entry.file) is a body but carries a digest")
                XCTAssertEqual(entry.projection, "", "\(entry.file) is a body but carries a projection")
            } else if entry.file.hasPrefix("messages/") {
                XCTAssertTrue(entry.accept, "\(entry.file) is a signed message and is accepted")
                XCTAssertEqual(entry.reason, "", "\(entry.file) is a signed message and carries no reason")
                XCTAssertEqual(entry.digest, "", "\(entry.file) is a message but carries a digest")
                XCTAssertEqual(entry.projection, "", "\(entry.file) is a message but carries a projection")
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
            } else if entry.file.hasPrefix("bodies/") {
                // testBodies maps every body refusal, frame level included;
                // the plan and frame arms above stay exactly as they were.
            } else if entry.file.hasPrefix("messages/") {
                XCTFail("\(entry.file) is a signed message and is accepted")
            } else {
                XCTFail("\(entry.file) is in no corpus directory")
            }
            checked += 1
        }
        XCTAssertGreaterThan(checked, 0, "the corpus holds no refused file")
    }

    // Every typed body is decoded by both languages: accepted when the manifest
    // accepts it, refused for the manifest's reason when it does not.
    func testBodies() throws {
        var checked = 0
        for entry in try manifestEntries() where entry.file.hasPrefix("bodies/") {
            guard let kind = expectedBodyKind(entry.file) else {
                XCTFail("\(entry.file) names no body kind")
                continue
            }
            let outcome = bodyOutcome(kind, try corpusBytes(entry.file))
            XCTAssertEqual(outcome.accept, entry.accept, "\(entry.file) acceptance")
            if !entry.accept {
                XCTAssertEqual(outcome.reason, entry.reason, "\(entry.file) refusal reason")
            }
            checked += 1
        }
        XCTAssertGreaterThan(checked, 0, "the corpus holds no typed body")
    }

    // Swift produces the signed-message bytes Go writes, flag off and on, for
    // the one plan the messages cover (plans/valid-widening.json).
    func testSignedMessages() throws {
        let plan = try PlanParser.parse(try corpusBytes("plans/valid-widening.json"))
        let plain = SignedMessage.bytes(
            id: plan.id,
            sealedSHA256: plan.sealedSHA256,
            passwordAsPresence: false
        )
        let flagged = SignedMessage.bytes(
            id: plan.id,
            sealedSHA256: plan.sealedSHA256,
            passwordAsPresence: true
        )
        XCTAssertEqual(try corpusBytes("messages/plain.txt"), plain, "the plain message differs from Go's")
        XCTAssertEqual(try corpusBytes("messages/flagged.txt"), flagged, "the flagged message differs from Go's")
        XCTAssertEqual(Array(flagged.prefix(plain.count)), plain, "the flag changes the plain message")
        XCTAssertEqual(
            String(decoding: flagged.dropFirst(plain.count), as: UTF8.self),
            "\npassword-as-presence",
            "the flag adds no line or the wrong one"
        )
    }

    // Agy review M-2: a canonical setup body with null tags reaches
    // Messages.decodeSetup and is refused as bad_field, matching Go's
    // DecodeSetup and the version-6 corpus file bodies/setup-null-tags.bin.
    func testSetupNullTagsIsCanonicalAndRefusedAsBadField() throws {
        let inMemory = Frame(kind: .setup, body: .object([
            ("epoch", .number("1")),
            ("tags", .null),
            ("tailnet_id", .string("T1234CNTRL")),
        ]))
        XCTAssertEqual(bodyCase(.setup, inMemory).accept, false)
        XCTAssertEqual(bodyCase(.setup, inMemory).reason, "bad_field")
        let bytes = try corpusBytes("bodies/setup-null-tags.bin")
        let decoded = try Wire.decode(bytes)
        XCTAssertEqual(decoded, inMemory)
        XCTAssertEqual(bodyCase(.setup, decoded).accept, false)
        XCTAssertEqual(bodyCase(.setup, decoded).reason, "bad_field")
    }
}
