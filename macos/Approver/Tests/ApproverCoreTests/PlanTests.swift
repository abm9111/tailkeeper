import CryptoKit
import Foundation
import XCTest

@testable import ApproverCore

private let fixtureCreated = Date(timeIntervalSince1970: 1_795_910_400)
private let fixtureExpires = Date(timeIntervalSince1970: 1_795_996_800)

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

private func stepValue(
    tool: String = "device_set_tags",
    device: String = "nAAAA11CNTRL",
    tags: [String] = ["tag:a", "tag:b"],
    preImage: [String] = ["tag:a"],
    projectionTags: [String]? = nil
) -> JSONValue {
    let projected = projectionTags ?? preImage
    return JSONValue.object([
        ("tool", .string(tool)),
        ("effects", .array([.string("access_grant")])),
        ("tier", .string("escalation")),
        ("credential", .string("write")),
        ("scopes", .array([.string("devices:core")])),
        ("args", .object([
            ("device", .string(device)),
            ("tags", .array(tags.map { .string($0) })),
        ])),
        ("precondition", .object([
            ("kind", .string("projection")),
            ("value", .string(PlanParser.projection(projected))),
        ])),
        ("pre_image", .array(preImage.map { .string($0) })),
        ("undo", .string("restore_pre_image")),
        ("summary", .string("Set tags")),
        ("operations", .array([.string("POST /api/v2/device/" + device + "/tags")])),
    ])
}

private func planMembers(
    steps: [JSONValue],
    extra: [(key: String, value: JSONValue)] = []
) -> [(key: String, value: JSONValue)] {
    var members: [(key: String, value: JSONValue)] = [
        ("version", .number("2")),
        ("id", .string("0123456789ab")),
        ("context", .string("prod")),
        ("tailnet_id", .string("T1234CNTRL")),
        ("requester", .object([
            ("kind", .string("cli")),
            ("client", .string("tailkeeper")),
            ("session", .string("session-1")),
            ("verified", .bool(false)),
        ])),
        ("created", .string("2026-11-29T00:00:00Z")),
        ("expires", .string("2026-11-30T00:00:00Z")),
        ("effective_tier", .string("escalation")),
        ("flags", .array([])),
        ("requires_signature", .bool(false)),
        ("steps", .array(steps)),
        ("digest", .string("")),
    ]
    members.append(contentsOf: extra)
    return members
}

private func sealed(_ members: [(key: String, value: JSONValue)], digest: String? = nil) -> [UInt8] {
    let digestValue: String
    if let digest {
        digestValue = digest
    } else {
        let bodyMembers: [(key: String, value: JSONValue)] = members.map { member in
            if member.key == "digest" {
                return (key: "digest", value: JSONValue.string(""))
            }
            return member
        }
        let body = StrictJSON.canonical(.object(bodyMembers))
        digestValue = "sha256:" + hexString(Array(SHA256.hash(data: Data(body))))
    }
    let finalMembers: [(key: String, value: JSONValue)] = members.map { member in
        if member.key == "digest" {
            return (key: "digest", value: JSONValue.string(digestValue))
        }
        return member
    }
    return StrictJSON.canonical(.object(finalMembers))
}

private func assertPlanError(
    _ input: [UInt8],
    _ expected: PlanError,
    file: StaticString = #filePath,
    line: UInt = #line
) {
    XCTAssertThrowsError(try PlanParser.parse(input), file: file, line: line) { error in
        XCTAssertEqual(error as? PlanError, expected, file: file, line: line)
    }
}

final class PlanTests: XCTestCase {
    func testParsesAValidSealedPlan() throws {
        let input = sealed(planMembers(steps: [stepValue()]))
        let plan = try PlanParser.parse(input)
        XCTAssertEqual(plan.id, "0123456789ab")
        XCTAssertEqual(plan.context, "prod")
        XCTAssertEqual(plan.tailnetID, "T1234CNTRL")
        XCTAssertEqual(plan.requester, Requester(kind: "cli", client: "tailkeeper", session: "session-1", verified: false))
        XCTAssertEqual(plan.created, fixtureCreated)
        XCTAssertEqual(plan.expires, fixtureExpires)
        XCTAssertEqual(plan.effectiveTier, "escalation")
        XCTAssertEqual(plan.flags, [])
        XCTAssertFalse(plan.requiresSignature)
        XCTAssertEqual(plan.step.device, "nAAAA11CNTRL")
        XCTAssertEqual(plan.step.tags, ["tag:a", "tag:b"])
        XCTAssertEqual(plan.step.preImage, ["tag:a"])
        XCTAssertEqual(plan.step.precondition, PlanParser.projection(["tag:a"]))
        XCTAssertEqual(plan.step.tier, "escalation")
        XCTAssertEqual(plan.step.credential, "write")
        XCTAssertEqual(plan.step.effects, ["access_grant"])
        XCTAssertEqual(plan.step.scopes, ["devices:core"])
        XCTAssertEqual(plan.step.undo, "restore_pre_image")
        XCTAssertEqual(plan.step.summary, "Set tags")
        XCTAssertEqual(plan.step.operations, ["POST /api/v2/device/nAAAA11CNTRL/tags"])
        XCTAssertTrue(plan.digest.hasPrefix("sha256:"))
        XCTAssertEqual(plan.sealedSHA256, Array(SHA256.hash(data: Data(input))))
    }

    func testRefusesNonCanonicalBytes() {
        var input = sealed(planMembers(steps: [stepValue()]))
        input.insert(0x20, at: 1)
        assertPlanError(input, .notCanonical)
    }

    func testRefusesUnknownKey() {
        let input = sealed(planMembers(steps: [stepValue()], extra: [("surprise", .bool(true))]))
        assertPlanError(input, .unknownKey("surprise"))
    }

    func testRefusesApprovalField() {
        let approval: JSONValue = .object([("approver", .string("touchid"))])
        let withApproval = sealed(planMembers(steps: [stepValue()], extra: [("approval", approval)]))
        assertPlanError(withApproval, .hasApprovalOrResults)
        let withResults = sealed(planMembers(steps: [stepValue()], extra: [("results", .array([]))]))
        assertPlanError(withResults, .hasApprovalOrResults)
    }

    func testRefusesDigestMismatch() {
        let input = sealed(planMembers(steps: [stepValue()]), digest: "sha256:" + String(repeating: "0", count: 64))
        assertPlanError(input, .digestMismatch)
    }

    func testRefusesSecondStepAndOtherTools() {
        let twoSteps = sealed(planMembers(steps: [stepValue(), stepValue()]))
        assertPlanError(twoSteps, .badField("steps"))
        let otherTool = sealed(planMembers(steps: [stepValue(tool: "device_get")]))
        assertPlanError(otherTool, .unsupportedTool("device_get"))
    }

    func testRefusesBadTagAndDeviceShapes() {
        assertPlanError(sealed(planMembers(steps: [stepValue(device: "x123")])), .badField("device"))
        assertPlanError(sealed(planMembers(steps: [stepValue(tags: ["tag:Upper"])])), .badField("tags"))
        assertPlanError(sealed(planMembers(steps: [stepValue(tags: ["tag:b", "tag:a"])])), .badField("tags"))
        assertPlanError(sealed(planMembers(steps: [stepValue(tags: ["tag:a", "tag:a"])])), .badField("tags"))
        let many = (0..<33).map { "tag:t" + String(format: "%02d", $0) }
        assertPlanError(sealed(planMembers(steps: [stepValue(tags: many)])), .badField("tags"))
    }

    func testSealedHashIsOverExactBytes() throws {
        let input = sealed(planMembers(steps: [stepValue()]))
        let plan = try PlanParser.parse(input)
        XCTAssertEqual(plan.sealedSHA256, Array(SHA256.hash(data: Data(input))))
        let body = StrictJSON.canonical(.object(planMembers(steps: [stepValue()])))
        XCTAssertNotEqual(plan.sealedSHA256, Array(SHA256.hash(data: Data(body))))
    }

    func testProjectionMatchesGoFormat() {
        let canonical = StrictJSON.canonical(.array([.string("tag:a"), .string("tag:b")]))
        let expected = "sha256:" + hexString(Array(SHA256.hash(data: Data(canonical))))
        XCTAssertEqual(PlanParser.projection(["tag:b", "tag:a"]), expected)
        XCTAssertEqual(PlanParser.projection(["tag:a", "tag:b"]), expected)
        XCTAssertEqual(String(decoding: canonical, as: UTF8.self), #"["tag:a","tag:b"]"#)
    }
}
