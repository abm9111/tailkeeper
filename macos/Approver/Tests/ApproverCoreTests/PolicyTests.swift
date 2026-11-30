import Foundation
import XCTest

@testable import ApproverCore

private let policyBase = Date(timeIntervalSince1970: 1_795_910_400)
private let dayNanos: Int64 = 24 * 3600 * 1_000_000_000

private func nanos(_ date: Date) -> Int64 {
    let seconds = date.timeIntervalSince1970
    let whole = Int64(seconds.rounded(.down))
    return whole * 1_000_000_000 + Int64(((seconds - Double(whole)) * 1_000_000_000).rounded())
}

private func policyPlan(
    tier: String = "reversible",
    stepTier: String? = nil,
    tags: [String] = ["tag:a", "tag:b"],
    preImage: [String] = ["tag:a"],
    projectionTags: [String]? = nil,
    created: Date = policyBase,
    lifetime: TimeInterval = 24 * 3600,
    createdNanos: Int64? = nil,
    lifetimeNanos: Int64? = nil,
    expiresNanos: Int64? = nil
) -> SealedPlan {
    let createdNanoseconds = createdNanos ?? nanos(created)
    let expiresNanoseconds = expiresNanos ?? (createdNanoseconds
        + (lifetimeNanos ?? Int64((lifetime * 1_000_000_000).rounded())))
    let step = TagStep(
        device: "nAAAA11CNTRL",
        tags: tags,
        effects: tier == "reversible" ? ["access_revoke"] : ["access_grant"],
        tier: stepTier ?? tier,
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
        createdNanos: createdNanoseconds,
        expiresNanos: expiresNanoseconds,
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

    func testIrreversibleNeedsBiometric() throws {
        let narrowing = policyPlan(
            tier: "irreversible",
            stepTier: "reversible",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let narrowingRequirement = try Policy.requirement(
            plan: narrowing,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(narrowingRequirement, .biometricOnly)

        // The step's tier is irreversible even though the plan's is reversible.
        let raised = policyPlan(
            tier: "reversible",
            stepTier: "irreversible",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let raisedRequirement = try Policy.requirement(
            plan: raised,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(raisedRequirement, .biometricOnly)
    }

    func testStepTierCanOnlyRaise() throws {
        let raised = policyPlan(
            tier: "reversible",
            stepTier: "escalation",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let raisedRequirement = try Policy.requirement(
            plan: raised,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(raisedRequirement, .biometricOnly)

        let lowered = policyPlan(
            tier: "escalation",
            stepTier: "reversible",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let loweredRequirement = try Policy.requirement(
            plan: lowered,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(loweredRequirement, .biometricOnly)
    }

    func testRefusalsComeBeforeNoTouchIDAnswer() {
        // The Dates say exactly 24 h; the integer nanoseconds say one more.
        // A refusal must read the nanoseconds before it considers Touch ID.
        let tooLong = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            lifetime: 24 * 3600,
            lifetimeNanos: dayNanos + 1
        )
        XCTAssertThrowsError(try Policy.requirement(
            plan: tooLong,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: false,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }

        let expired = policyPlan(tags: ["tag:a"], preImage: ["tag:a"])
        XCTAssertThrowsError(try Policy.requirement(
            plan: expired,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: false,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }

        let drifted = policyPlan(tags: ["tag:a"], preImage: ["tag:a"])
        XCTAssertThrowsError(try Policy.requirement(
            plan: drifted,
            facts: policyFacts(tags: ["tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .preconditionDrift)
        }
    }

    func testLifetimeOneMinuteOver24hRefused() {
        let overByNanoseconds = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            lifetime: 24 * 3600,
            lifetimeNanos: dayNanos + 60 * 1_000_000_000
        )
        XCTAssertThrowsError(try Policy.requirement(
            plan: overByNanoseconds,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }

        let overByDates = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            lifetime: 24 * 3600 + 60
        )
        XCTAssertThrowsError(try Policy.requirement(
            plan: overByDates,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testLifetimeIsCreatedToExpiresNotNow() throws {
        // The Dates span 25 h, but the plan's integer fields span exactly 24 h:
        // the lifetime is expires − created in nanoseconds, never "created to now".
        let plan = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            lifetime: 25 * 3600,
            lifetimeNanos: dayNanos
        )
        let requirement = try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .either, "a 24 h plan is not refused because its Dates look longer")
        XCTAssertThrowsError(try Policy.requirement(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }
    }

    func testExactly24hAcceptedNear2038() throws {
        let created = Date(timeIntervalSince1970: 2_147_483_648)
        let createdNanoseconds: Int64 = 2_147_483_648_000_000_000
        let exact = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            created: created,
            lifetime: 24 * 3600,
            createdNanos: createdNanoseconds,
            lifetimeNanos: dayNanos
        )
        let requirement = try Policy.requirement(
            plan: exact,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: created.addingTimeInterval(60)
        )
        XCTAssertEqual(requirement, .either)

        let oneNanoOver = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            created: created,
            lifetime: 24 * 3600,
            createdNanos: createdNanoseconds,
            lifetimeNanos: dayNanos + 1
        )
        XCTAssertThrowsError(try Policy.requirement(
            plan: oneNanoOver,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: created.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testLifetimeOverflowRefusedNotTrapped() {
        // A created just before the epoch (a +23:59 offset on 1970-01-01) and an
        // expires near the end of the Int64 nanosecond range both parse, but
        // expires - created does not fit in Int64: the helper must refuse the
        // plan, not trap on the subtraction.
        let overflowing = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            createdNanos: -86_340_000_000_000,
            expiresNanos: Int64.max - 1
        )
        XCTAssertThrowsError(try Policy.requirement(
            plan: overflowing,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: true,
            now: policyBase
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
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
