import Foundation
import XCTest

@testable import ApproverCore

private let policyBase = Date(timeIntervalSince1970: 1_795_910_400)

private func policyPlan(
    tier: String = "reversible",
    tags: [String] = ["tag:a", "tag:b"],
    preImage: [String] = ["tag:a"],
    projectionTags: [String]? = nil,
    created: Date = policyBase,
    lifetime: TimeInterval = 24 * 3600
) -> SealedPlan {
    let step = TagStep(
        device: "nAAAA11CNTRL",
        tags: tags,
        effects: tier == "reversible" ? ["access_revoke"] : ["access_grant"],
        tier: tier,
        credential: "write",
        scopes: ["devices:core"],
        precondition: PlanParser.projection(projectionTags ?? preImage),
        preImage: preImage,
        undo: "restore_pre_image",
        summary: "Set tags",
        operations: ["POST /api/v2/device/nAAAA11CNTRL/tags"]
    )
    return SealedPlan(
        id: "0123456789ab",
        context: "prod",
        tailnetID: "T1234CNTRL",
        requester: Requester(kind: "cli", client: "tailkeeper", session: "session-1", verified: false),
        created: created,
        expires: created.addingTimeInterval(lifetime),
        effectiveTier: tier,
        flags: [],
        requiresSignature: false,
        step: step,
        digest: "sha256:" + String(repeating: "0", count: 64),
        sealedSHA256: []
    )
}

private func policyFacts(tags: [String] = ["tag:a"], owned: Bool = false) -> Facts {
    Facts(currentTags: tags, userOwned: owned, deviceName: "phone", deviceID: "nAAAA11CNTRL")
}

final class PolicyTests: XCTestCase {
    func testAddedTagNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a", "tag:b"], preImage: ["tag:a"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .biometricOnly)
    }

    func testUserOwnedNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"], owned: true),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .biometricOnly)
    }

    func testUnmodelledNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: false,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .biometricOnly)
    }

    func testEscalationTierNeedsBiometricEvenIfFactsNarrow() throws {
        let plan = policyPlan(tier: "escalation", tags: ["tag:a"], preImage: ["tag:a"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .biometricOnly)
    }

    func testNarrowingAcceptsEither() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .either)
    }

    func testNoTouchIDMeansPasscodeOnly() throws {
        let plan = policyPlan(tier: "irreversible", tags: ["tag:a", "tag:b"], preImage: ["tag:a"])
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"], owned: true),
            explainerModelled: false,
            touchIDAvailable: false,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .passcodeOnly)
    }

    func testRefusesLifetimeOver24h() {
        let plan = policyPlan(lifetime: 25 * 3600)
        XCTAssertThrowsError(try Policy.requirement(
            plan: plan,
            facts: policyFacts(),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testRefusesExpired() {
        let plan = policyPlan(lifetime: 24 * 3600)
        XCTAssertThrowsError(try Policy.requirement(
            plan: plan,
            facts: policyFacts(),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }
    }

    func testRefusesPreconditionDrift() {
        let plan = policyPlan(preImage: ["tag:a"])
        XCTAssertThrowsError(try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:b"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .preconditionDrift)
        }
    }

    func testUsesFetchedTagsNotPlanPreImage() throws {
        // Read against the plan's pre-image the change looks like a narrowing:
        // it drops tag:d. The tags fetched now are the real state, and against
        // them the plan adds tag:c. A decision that reads pre_image instead of
        // the fetched tags would accept either key class; this is the detector.
        let plan = policyPlan(
            tier: "reversible",
            tags: ["tag:a", "tag:b", "tag:c"],
            preImage: ["tag:a", "tag:b", "tag:c", "tag:d"],
            projectionTags: ["tag:a", "tag:b"]
        )
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .biometricOnly)
    }
}
