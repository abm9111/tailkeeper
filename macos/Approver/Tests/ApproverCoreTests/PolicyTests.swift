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

/// Every S1 test now goes through decide with the session tier: the assurance
/// S1 always assumed. The decision's flag is asserted false in each test.
private func sessionDecision(
    plan: SealedPlan,
    facts: Facts,
    explainerModelled: Bool = true,
    touchIDAvailable: Bool,
    now: Date = policyBase.addingTimeInterval(60)
) throws -> Decision {
    try Policy.decide(
        plan: plan,
        facts: facts,
        explainerModelled: explainerModelled,
        touchIDAvailable: touchIDAvailable,
        minAssurance: .session,
        passwordAsPresence: false,
        now: now
    )
}

/// The literal expected table of the exhaustive decision test. It is typed
/// from ruling S2, never computed by the code under test.
private enum ExpectedDecision: Equatable {
    case decided(Requirement, Bool)
    case refused(Refusal)
}

private struct DecisionRow {
    let touchID: Bool
    let assurance: Assurance
    let optIn: Bool
    let expected: ExpectedDecision
}

final class PolicyTests: XCTestCase {
    func testAddedTagNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a", "tag:b"], preImage: ["tag:a"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testUserOwnedNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"], owned: true),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testUnmodelledNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: false,
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testEscalationTierNeedsBiometricEvenIfFactsNarrow() throws {
        let plan = policyPlan(tier: "escalation", tags: ["tag:a"], preImage: ["tag:a"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testNarrowingAcceptsEither() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .either)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testNoTouchIDMeansPasscodeOnly() throws {
        let plan = policyPlan(tier: "irreversible", tags: ["tag:a", "tag:b"], preImage: ["tag:a"])
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"], owned: true),
            explainerModelled: false,
            touchIDAvailable: false
        )
        XCTAssertEqual(decision.requirement, .passcodeOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testRefusesLifetimeOver24h() {
        let plan = policyPlan(lifetime: 25 * 3600)
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(),
            touchIDAvailable: true
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testRefusesExpired() {
        let plan = policyPlan(lifetime: 24 * 3600)
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(),
            touchIDAvailable: true,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }
    }

    func testRefusesPreconditionDrift() {
        let plan = policyPlan(preImage: ["tag:a"])
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:b"]),
            touchIDAvailable: true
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
        let narrowingDecision = try sessionDecision(
            plan: narrowing,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(narrowingDecision.requirement, .biometricOnly)
        XCTAssertFalse(narrowingDecision.passwordAsPresence)

        // The step's tier is irreversible even though the plan's is reversible.
        let raised = policyPlan(
            tier: "reversible",
            stepTier: "irreversible",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let raisedDecision = try sessionDecision(
            plan: raised,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(raisedDecision.requirement, .biometricOnly)
        XCTAssertFalse(raisedDecision.passwordAsPresence)
    }

    func testStepTierCanOnlyRaise() throws {
        let raised = policyPlan(
            tier: "reversible",
            stepTier: "escalation",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let raisedDecision = try sessionDecision(
            plan: raised,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(raisedDecision.requirement, .biometricOnly)
        XCTAssertFalse(raisedDecision.passwordAsPresence)

        let lowered = policyPlan(
            tier: "escalation",
            stepTier: "reversible",
            tags: ["tag:a"],
            preImage: ["tag:a"]
        )
        let loweredDecision = try sessionDecision(
            plan: lowered,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(loweredDecision.requirement, .biometricOnly)
        XCTAssertFalse(loweredDecision.passwordAsPresence)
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
        XCTAssertThrowsError(try sessionDecision(
            plan: tooLong,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: false
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }

        let expired = policyPlan(tags: ["tag:a"], preImage: ["tag:a"])
        XCTAssertThrowsError(try sessionDecision(
            plan: expired,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: false,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }

        let drifted = policyPlan(tags: ["tag:a"], preImage: ["tag:a"])
        XCTAssertThrowsError(try sessionDecision(
            plan: drifted,
            facts: policyFacts(tags: ["tag:b"]),
            touchIDAvailable: false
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
        XCTAssertThrowsError(try sessionDecision(
            plan: overByNanoseconds,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }

        let overByDates = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            lifetime: 24 * 3600 + 60
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: overByDates,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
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
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .either, "a 24 h plan is not refused because its Dates look longer")
        XCTAssertFalse(decision.passwordAsPresence)
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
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
        let decision = try sessionDecision(
            plan: exact,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: created.addingTimeInterval(60)
        )
        XCTAssertEqual(decision.requirement, .either)
        XCTAssertFalse(decision.passwordAsPresence)

        let oneNanoOver = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            created: created,
            lifetime: 24 * 3600,
            createdNanos: createdNanoseconds,
            lifetimeNanos: dayNanos + 1
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: oneNanoOver,
            facts: policyFacts(tags: ["tag:a"]),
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
        XCTAssertThrowsError(try sessionDecision(
            plan: overflowing,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: policyBase
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testFutureDatedPlanBeyond24hFromNowRefused() {
        let created = policyBase.addingTimeInterval(40 * 24 * 3600)
        let plan = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            created: created,
            lifetime: 24 * 3600,
            lifetimeNanos: dayNanos
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: policyBase
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testNegativeLifetimeRefused() {
        let createdNanos = nanos(policyBase.addingTimeInterval(600))
        let expiresNanos = nanos(policyBase.addingTimeInterval(300))
        let plan = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            createdNanos: createdNanos,
            expiresNanos: expiresNanos
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: policyBase
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testRemainingLifetime24hBoundaryAndOverflow() throws {
        let createdNanos = nanos(policyBase)
        let exact = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            createdNanos: createdNanos,
            expiresNanos: createdNanos + dayNanos
        )
        let decision = try sessionDecision(
            plan: exact,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: policyBase
        )
        XCTAssertEqual(decision.requirement, .either)

        let oneNanoOver = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            createdNanos: createdNanos + 1,
            expiresNanos: createdNanos + dayNanos + 1
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: oneNanoOver,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: policyBase
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }

        let overflowing = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            createdNanos: Int64.max - 10,
            expiresNanos: Int64.max - 1
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: overflowing,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: Date(timeIntervalSince1970: -1_000_000)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testExtremeFutureClockDateRefusesWithoutTrapping() {
        let plan = policyPlan(
            tags: ["tag:a"],
            preImage: ["tag:a"],
            created: policyBase,
            lifetime: 600
        )
        XCTAssertThrowsError(try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            touchIDAvailable: true,
            now: Date(timeIntervalSince1970: 10_000_000_000)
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
        let decision = try sessionDecision(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            touchIDAvailable: true
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    // SEC-001 and ruling S2: a presence tier on a Mac with usable biometry
    // forces the biometric key even for a change S1 would let either key sign.
    func testPresenceTierWithTouchIDNeedsBiometric() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let decision = try Policy.decide(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: true,
            minAssurance: .presence,
            passwordAsPresence: false,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testPresenceTierWithoutBiometryRefusesWhenOptInOff() {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        XCTAssertThrowsError(try Policy.decide(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .presence,
            passwordAsPresence: false,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .presenceUnavailable)
        }
    }

    func testPresenceTierWithoutBiometryAcceptsPasscodeWhenOptInOn() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let decision = try Policy.decide(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .presence,
            passwordAsPresence: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(decision.requirement, .passcodeOnly)
        XCTAssertTrue(decision.passwordAsPresence)
    }

    func testOptInIgnoredWhenBiometryUsable() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let decision = try Policy.decide(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: true,
            minAssurance: .presence,
            passwordAsPresence: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(decision.requirement, .biometricOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testOptInDoesNotFlagSessionTier() throws {
        let plan = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let decision = try Policy.decide(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .session,
            passwordAsPresence: true,
            now: policyBase.addingTimeInterval(60)
        )
        XCTAssertEqual(decision.requirement, .passcodeOnly)
        XCTAssertFalse(decision.passwordAsPresence)
    }

    func testRefusalsComeBeforePresenceCheck() {
        let expired = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        XCTAssertThrowsError(try Policy.decide(
            plan: expired,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .presence,
            passwordAsPresence: false,
            now: policyBase.addingTimeInterval(24 * 3600)
        )) { error in
            XCTAssertEqual(error as? Refusal, .expired)
        }
    }

    func testPreconditionDriftComesBeforePresenceCheck() {
        // Review 1, I-6 / plant D6: a drifted plan must be refused for the
        // drift, not turned into a passcodeOnly decision the owner is prompted
        // for. The plan's precondition no longer matches the fetched tags.
        let drifted = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        XCTAssertThrowsError(try Policy.decide(
            plan: drifted,
            facts: policyFacts(tags: ["tag:a"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .presence,
            passwordAsPresence: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .preconditionDrift)
        }
    }

    func testLifetimeTooLongComesBeforePresenceCheck() {
        // Review 1, I-6: an over-long lifetime is refused before the presence
        // rule is consulted, even when the opt-in is on.
        let longLived = policyPlan(
            tier: "reversible",
            tags: ["tag:a"],
            preImage: ["tag:a", "tag:b"],
            lifetime: 25 * 3600
        )
        XCTAssertThrowsError(try Policy.decide(
            plan: longLived,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            explainerModelled: true,
            touchIDAvailable: false,
            minAssurance: .presence,
            passwordAsPresence: true,
            now: policyBase.addingTimeInterval(60)
        )) { error in
            XCTAssertEqual(error as? Refusal, .lifetimeTooLong)
        }
    }

    func testDecisionTableIsExhaustive() {
        // Typed from ruling S2, never computed by the code under test: one
        // narrowing, tagged, modelled, reversible plan (S1's "either") against
        // every combination of usable biometry, minimum assurance and the opt-in.
        // The same rows then run over the four plans whose session tier needs the
        // biometric key, so a flag made to depend on a device fact (plant D9) or
        // an opt-in honoured past the presence rule cannot hide (review 1, I-6).
        let narrowing = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let facts = policyFacts(tags: ["tag:a", "tag:b"])
        let rows: [DecisionRow] = [
            DecisionRow(
                touchID: true,
                assurance: .presence,
                optIn: false,
                expected: .decided(.biometricOnly, false)
            ),
            DecisionRow(
                touchID: true,
                assurance: .presence,
                optIn: true,
                expected: .decided(.biometricOnly, false)
            ),
            DecisionRow(
                touchID: true,
                assurance: .session,
                optIn: false,
                expected: .decided(.either, false)
            ),
            DecisionRow(
                touchID: true,
                assurance: .session,
                optIn: true,
                expected: .decided(.either, false)
            ),
            DecisionRow(
                touchID: false,
                assurance: .presence,
                optIn: false,
                expected: .refused(.presenceUnavailable)
            ),
            DecisionRow(
                touchID: false,
                assurance: .presence,
                optIn: true,
                expected: .decided(.passcodeOnly, true)
            ),
            DecisionRow(
                touchID: false,
                assurance: .session,
                optIn: false,
                expected: .decided(.passcodeOnly, false)
            ),
            DecisionRow(
                touchID: false,
                assurance: .session,
                optIn: true,
                expected: .decided(.passcodeOnly, false)
            ),
        ]
        XCTAssertEqual(rows.count, 8)
        // A plan that adds a tag, is irreversible, touches a user-owned device
        // or that the explainer did not model makes S1's session tier biometric
        // too; every other row is unchanged.
        let strictRows: [DecisionRow] = rows.map { row in
            if row.touchID, row.assurance == .session {
                return DecisionRow(
                    touchID: row.touchID,
                    assurance: row.assurance,
                    optIn: row.optIn,
                    expected: .decided(.biometricOnly, false)
                )
            }
            return row
        }
        assertDecisionTable(plan: narrowing, facts: facts, modelled: true, rows: rows)
        assertDecisionTable(
            plan: policyPlan(tier: "reversible", tags: ["tag:a", "tag:b"], preImage: ["tag:a"]),
            facts: policyFacts(tags: ["tag:a"]),
            modelled: true,
            rows: strictRows
        )
        assertDecisionTable(
            plan: policyPlan(tier: "irreversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"]),
            facts: facts,
            modelled: true,
            rows: strictRows
        )
        assertDecisionTable(
            plan: policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"]),
            facts: policyFacts(tags: ["tag:a", "tag:b"], owned: true),
            modelled: true,
            rows: strictRows
        )
        assertDecisionTable(
            plan: policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"]),
            facts: facts,
            modelled: false,
            rows: strictRows
        )
    }

    // Round 7: the helper-side floor against the caller's minimum. The table is
    // typed from the design, never computed by the code under test: a floor
    // holds every tier at or above it to presence, whatever the caller sent;
    // a caller's presence minimum is never lowered by any floor.
    func testEffectiveMinimumOverTiersFloorsAndCallers() {
        // The default plan's tags, so the plan adds no tag and the facts dimension stays quiet.
        let noAddFacts = policyFacts(tags: ["tag:a", "tag:b"])
        struct Row {
            let tier: String
            let floor: TierFloor?
            let session: Assurance
            let presence: Assurance
        }
        let rows = [
            Row(tier: "reversible", floor: nil, session: .session, presence: .presence),
            Row(tier: "reversible", floor: .reversible, session: .presence, presence: .presence),
            Row(tier: "reversible", floor: .escalation, session: .session, presence: .presence),
            Row(tier: "reversible", floor: .irreversible, session: .session, presence: .presence),
            Row(tier: "escalation", floor: nil, session: .session, presence: .presence),
            Row(tier: "escalation", floor: .reversible, session: .presence, presence: .presence),
            Row(tier: "escalation", floor: .escalation, session: .presence, presence: .presence),
            Row(tier: "escalation", floor: .irreversible, session: .session, presence: .presence),
            Row(tier: "irreversible", floor: nil, session: .session, presence: .presence),
            Row(tier: "irreversible", floor: .reversible, session: .presence, presence: .presence),
            Row(tier: "irreversible", floor: .escalation, session: .presence, presence: .presence),
            Row(tier: "irreversible", floor: .irreversible, session: .presence, presence: .presence),
        ]
        for row in rows {
            let plan = policyPlan(tier: row.tier)
            XCTAssertEqual(
                Policy.effectiveMinimum(plan: plan, facts: noAddFacts, floor: row.floor, callerMinimum: .session),
                row.session,
                "tier \(row.tier), floor \(String(describing: row.floor)), caller session"
            )
            XCTAssertEqual(
                Policy.effectiveMinimum(plan: plan, facts: noAddFacts, floor: row.floor, callerMinimum: .presence),
                row.presence,
                "tier \(row.tier), floor \(String(describing: row.floor)), caller presence"
            )
        }
    }

    // The facts dimension (round 8): the plan digest is an unkeyed hash, so the
    // tier label is the caller's word. A plan is ranked by its label or by the
    // helper's own fetch, whichever is stricter: adding a tag the device does
    // not carry now ranks at least escalation, whatever the label says. Facts
    // cannot show a change is irreversible, so that rank is the label's alone.
    // The expected minimums are typed from that rule, for a session caller.
    func testEffectiveMinimumRanksByTheLabelOrTheFactsWhicheverIsStricter() {
        struct Row {
            let label: String
            let adds: Bool
            let escalationFloor: Assurance
            let irreversibleFloor: Assurance
        }
        let rows = [
            Row(label: "reversible", adds: false, escalationFloor: .session, irreversibleFloor: .session),
            Row(label: "reversible", adds: true, escalationFloor: .presence, irreversibleFloor: .session),
            Row(label: "escalation", adds: false, escalationFloor: .presence, irreversibleFloor: .session),
            Row(label: "escalation", adds: true, escalationFloor: .presence, irreversibleFloor: .session),
            Row(label: "irreversible", adds: false, escalationFloor: .presence, irreversibleFloor: .presence),
            Row(label: "irreversible", adds: true, escalationFloor: .presence, irreversibleFloor: .presence),
        ]
        for row in rows {
            // The plan's tags are tag:a and tag:b: with tag:b already on the
            // device it adds nothing; without it, it adds tag:b.
            let plan = policyPlan(tier: row.label)
            let facts = policyFacts(tags: row.adds ? ["tag:a"] : ["tag:a", "tag:b"])
            let name = "label \(row.label), adds a tag \(row.adds)"
            func minimum(_ floor: TierFloor?) -> Assurance {
                Policy.effectiveMinimum(plan: plan, facts: facts, floor: floor, callerMinimum: .session)
            }
            XCTAssertEqual(minimum(nil), .session, "\(name): no floor")
            XCTAssertEqual(minimum(.reversible), .presence, "\(name): the every-change floor")
            XCTAssertEqual(minimum(.escalation), row.escalationFloor, "\(name): the escalation floor")
            XCTAssertEqual(minimum(.irreversible), row.irreversibleFloor, "\(name): the irreversible floor")
        }
    }

    // A plan that only removes tags, or keeps them, adds nothing: the facts
    // raise no rank, and the reversible label stays reversible.
    func testEffectiveMinimumFactsDoNotRaiseAPlanThatOnlyRemovesTags() {
        let removes = policyPlan(tier: "reversible", tags: ["tag:a"], preImage: ["tag:a", "tag:b"])
        let facts = policyFacts(tags: ["tag:a", "tag:b"])
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: removes, facts: facts, floor: .escalation, callerMinimum: .session),
            .session
        )
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: removes, facts: facts, floor: .escalation, callerMinimum: .presence),
            .presence,
            "the caller's own presence minimum stands"
        )
    }

    // The step's tier counts as well as the plan's: whichever is stricter meets
    // the floor, the same way the key-class decision reads it.
    func testEffectiveMinimumReadsTheStricterOfPlanAndStepTier() {
        let noAddFacts = policyFacts(tags: ["tag:a", "tag:b"])
        let stepStricter = policyPlan(tier: "reversible", stepTier: "irreversible")
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: stepStricter, facts: noAddFacts, floor: .irreversible, callerMinimum: .session),
            .presence
        )
        let planStricter = policyPlan(tier: "irreversible", stepTier: "reversible")
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: planStricter, facts: noAddFacts, floor: .irreversible, callerMinimum: .session),
            .presence
        )
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: stepStricter, facts: noAddFacts, floor: nil, callerMinimum: .session),
            .session
        )
    }

    // An unknown tier ranks as the strictest (fail closed), so it meets every
    // floor.
    func testEffectiveMinimumFailsClosedOnAnUnknownTier() {
        let plan = policyPlan(tier: "unheard-of")
        let noAddFacts = policyFacts(tags: ["tag:a", "tag:b"])
        for floor in [TierFloor.reversible, .escalation, .irreversible] {
            XCTAssertEqual(
                Policy.effectiveMinimum(plan: plan, facts: noAddFacts, floor: floor, callerMinimum: .session),
                .presence,
                "an unknown tier slipped under the \(floor.rawValue) floor"
            )
        }
        XCTAssertEqual(
            Policy.effectiveMinimum(plan: plan, facts: noAddFacts, floor: nil, callerMinimum: .session),
            .session
        )
    }

    // The effective minimum feeds decide: a floor turns a session-minimum
    // caller into a presence tier, which refuses without Touch ID unless the
    // opt-in lets the password count.
    func testFloorDecidesAsAPresenceTier() throws {
        let plan = policyPlan(tier: "escalation")
        let minimum = Policy.effectiveMinimum(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            floor: .escalation,
            callerMinimum: .session
        )
        func decide(optIn: Bool) throws -> Decision {
            try Policy.decide(
                plan: plan,
                facts: policyFacts(),
                explainerModelled: true,
                touchIDAvailable: false,
                minAssurance: minimum,
                passwordAsPresence: optIn,
                now: policyBase.addingTimeInterval(60)
            )
        }
        XCTAssertThrowsError(try decide(optIn: false)) { error in
            XCTAssertEqual(error as? Refusal, .presenceUnavailable)
        }
        XCTAssertEqual(
            try decide(optIn: true),
            Decision(requirement: .passcodeOnly, passwordAsPresence: true)
        )
    }

    // The fresh-state check the session makes before a write.
    func testDecisionStandsRefusesAFloorThatMovedTheMinimum() {
        let plan = policyPlan(tier: "reversible")
        // The plan adds nothing to these tags, so the facts leave its rank at its label's.
        let facts = policyFacts(tags: ["tag:a", "tag:b"])
        func basis(minimum: Assurance, optIn: Bool = false) -> DecisionBasis {
            DecisionBasis(plan: plan, facts: facts, passwordAsPresence: optIn, callerMinimum: .session, minimum: minimum)
        }
        var state = HelperState()
        XCTAssertNoThrow(try state.requireDecisionStands(basis(minimum: .session)))
        state.tierFloor = .reversible
        XCTAssertThrowsError(try state.requireDecisionStands(basis(minimum: .session))) { error in
            XCTAssertEqual(error as? Refusal, .tierFloorRaised)
        }
        XCTAssertNoThrow(try state.requireDecisionStands(basis(minimum: .presence)))
        state.tierFloor = .escalation
        XCTAssertNoThrow(
            try state.requireDecisionStands(basis(minimum: .session)),
            "a floor above the plan's tier leaves the minimum alone"
        )
        state.killSwitch = true
        XCTAssertThrowsError(try state.requireDecisionStands(basis(minimum: .session))) { error in
            XCTAssertEqual(error as? Refusal, .killSwitchOn)
        }
        state.killSwitch = false
        state.configured = false
        XCTAssertThrowsError(try state.requireDecisionStands(basis(minimum: .session))) { error in
            XCTAssertEqual(error as? Refusal, .notConfigured)
        }
        state.configured = true
        XCTAssertThrowsError(try state.requireDecisionStands(basis(minimum: .presence, optIn: true))) { error in
            XCTAssertEqual(error as? Refusal, .presenceUnavailable)
        }
    }

    // The recheck refuses a floor that moved the minimum in either direction.
    // The decision here was made under a floor that held the plan to presence;
    // the owner then lowered the floor (to a weaker one the plan no longer
    // meets, or to none) while the sheet was up, so the minimum the floor now
    // gives is the caller's, not the one the decision stood on. A lowered
    // floor that still holds the plan to presence changes nothing.
    func testDecisionStandsRefusesAFloorLoweredSinceTheDecision() {
        let plan = policyPlan(tier: "escalation")
        let facts = policyFacts(tags: ["tag:a", "tag:b"])
        let decidedUnderAFloor = DecisionBasis(
            plan: plan,
            facts: facts,
            passwordAsPresence: false,
            callerMinimum: .session,
            minimum: .presence
        )
        var state = HelperState()
        state.tierFloor = .reversible
        XCTAssertNoThrow(
            try state.requireDecisionStands(decidedUnderAFloor),
            "the floor the decision stood on still holds"
        )
        state.tierFloor = .escalation
        XCTAssertNoThrow(
            try state.requireDecisionStands(decidedUnderAFloor),
            "a lowered floor that still covers the plan leaves the minimum as it was"
        )
        state.tierFloor = .irreversible
        XCTAssertThrowsError(
            try state.requireDecisionStands(decidedUnderAFloor),
            "a floor lowered past the plan's tier stood the decision"
        ) { error in
            XCTAssertEqual(error as? Refusal, .tierFloorRaised)
        }
        state.tierFloor = nil
        XCTAssertThrowsError(
            try state.requireDecisionStands(decidedUnderAFloor),
            "a floor removed while the sheet was up stood the decision"
        ) { error in
            XCTAssertEqual(error as? Refusal, .tierFloorRaised)
        }
    }

    // The recheck applies the fresh floor to the same plan and the same facts:
    // a reversible-labelled plan that adds a tag meets an escalation floor
    // raised since the decision, so the approval refuses, where ranking by the
    // label alone would have let it through.
    func testDecisionStandsRanksTheStoredFactsAgainstAFloorRaisedSinceTheDecision() {
        let plan = policyPlan(tier: "reversible")
        let adds = DecisionBasis(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            passwordAsPresence: false,
            callerMinimum: .session,
            minimum: .session
        )
        var state = HelperState()
        XCTAssertNoThrow(try state.requireDecisionStands(adds))
        state.tierFloor = .escalation
        XCTAssertThrowsError(try state.requireDecisionStands(adds)) { error in
            XCTAssertEqual(error as? Refusal, .tierFloorRaised)
        }
        let heldToPresence = DecisionBasis(
            plan: plan,
            facts: policyFacts(tags: ["tag:a"]),
            passwordAsPresence: false,
            callerMinimum: .session,
            minimum: .presence
        )
        XCTAssertNoThrow(try state.requireDecisionStands(heldToPresence))
        let removes = DecisionBasis(
            plan: plan,
            facts: policyFacts(tags: ["tag:a", "tag:b"]),
            passwordAsPresence: false,
            callerMinimum: .session,
            minimum: .session
        )
        XCTAssertNoThrow(try state.requireDecisionStands(removes), "a plan that adds nothing keeps the minimum")
    }

    private func assertDecisionTable(
        plan: SealedPlan,
        facts: Facts,
        modelled: Bool,
        rows: [DecisionRow],
        file: StaticString = #filePath,
        line: UInt = #line
    ) {
        for row in rows {
            let actual: ExpectedDecision
            do {
                let decision = try Policy.decide(
                    plan: plan,
                    facts: facts,
                    explainerModelled: modelled,
                    touchIDAvailable: row.touchID,
                    minAssurance: row.assurance,
                    passwordAsPresence: row.optIn,
                    now: policyBase.addingTimeInterval(60)
                )
                actual = .decided(decision.requirement, decision.passwordAsPresence)
            } catch {
                actual = .refused(error)
            }
            XCTAssertEqual(
                actual,
                row.expected,
                "Touch ID \(row.touchID), \(row.assurance.rawValue), opt-in \(row.optIn), tier \(plan.effectiveTier), modelled \(modelled)",
                file: file,
                line: line
            )
        }
    }
}
