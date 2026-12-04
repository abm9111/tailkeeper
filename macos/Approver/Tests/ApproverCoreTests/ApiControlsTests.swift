// Round 7 controls for the API cluster, Core half. Each test fails when the
// safeguard it names is removed (see the planted-removal record in the round 7
// report). A2: a token or setup response over the size cap is refused, and
// the cap is pinned at its boundary. A4: a token answer whose scope is missing
// or is not exactly the scope that was asked for is refused, at setup, so a
// grant the helper cannot read is never stored, and at approval time (round
// 9), so the read token and the write token a run uses are never taken on
// trust. The Transport half of A1 is in
// TransportControlsTests; A3 and A5 are covered by older tests the report
// names.

import Foundation
import XCTest

@testable import ApproverCore

/// ctlTokenBody builds a valid token answer of exactly size bytes: the
/// member the client reads, then one string member that only pads. A body
/// refused for its size must be refused for nothing else, so the same shape
/// is accepted at the cap.
private func ctlTokenBody(size: Int) -> [UInt8] {
    let head = #"{"access_token":"EXAMPLE-issued-token","scope":"devices:core","pad":""#
    let tail = #""}"#
    let padding = size - head.utf8.count - tail.utf8.count
    precondition(padding >= 0, "the requested size is smaller than the token answer")
    return Array((head + String(repeating: "a", count: padding) + tail).utf8)
}

final class ApiControlsTests: XCTestCase {
    /// The cap on a token answer is 64 KiB: StrictJSON.maxBytes is the bound
    /// the client's parse enforces, below the 1 MiB the transport and the
    /// client's own body check allow.
    private let tokenCap = 64 * 1024

    private func grant(
        of body: [UInt8],
        _ ask: (TailscaleClient) async throws -> TokenGrant
    ) async -> Result<TokenGrant, TailscaleError> {
        let transport = CtlTransport([HTTPResponse(status: 200, headers: [:], body: body)])
        do {
            return .success(try await ask(TailscaleClient(transport: transport)))
        } catch let error as TailscaleError {
            return .failure(error)
        } catch {
            return .failure(.refusedRequest("unexpected error"))
        }
    }

    // A2: both token requests (the narrowed grant and the scope probe setup
    // sends) accept a valid answer of exactly 64 KiB and refuse one byte more,
    // and a 1 MiB answer, with a bad-body refusal that names no token.
    func testA2TokenAnswerOverTheCapIsRefused() async throws {
        let asks: [(String, @Sendable (TailscaleClient) async throws -> TokenGrant)] = [
            ("tokenGrant", { client in
                try await client.tokenGrant(
                    clientID: ctlClientID,
                    secret: ctlClientCredential,
                    scope: TailscaleClient.writeScope,
                    tags: ["tag:ci"]
                )
            }),
            ("scopeProbe", { client in
                try await client.scopeProbe(clientID: ctlClientID, secret: ctlClientCredential)
            }),
        ]
        for (name, ask) in asks {
            let atCap = await grant(of: ctlTokenBody(size: tokenCap), ask)
            XCTAssertEqual(
                try atCap.get(),
                TokenGrant(token: "EXAMPLE-issued-token", scope: "devices:core"),
                "\(name) refused an answer of exactly the cap"
            )
            for size in [tokenCap + 1, 1024 * 1024] {
                let over = await grant(of: ctlTokenBody(size: size), ask)
                switch over {
                case .success:
                    XCTFail("\(name) accepted a \(size)-byte token answer")
                case let .failure(error):
                    XCTAssertEqual(error, .badBody, "\(name) refused a \(size)-byte answer for another reason")
                }
            }
        }
    }

    // A4: setup checks the scope of the narrowed grant as well as the probe's.
    // The probe here answers exactly devices:core, so setup reaches the
    // narrowed request; an answer with no scope member, an empty scope, a
    // read-only scope or a wider one then refuses before anything is stored,
    // created or configured.
    func testA4NarrowedGrantWithoutTheExactScopeRefusesAndStoresNothing() async throws {
        let narrowed: [(scope: String?, expected: SetupRefusal)] = [
            (nil, .scopeMissing),
            ("", .scopeMissing),
            ("devices:core:read", .wrongScope),
            ("devices:core devices:routes", .overScoped),
        ]
        for (scope, expected) in narrowed {
            let state = CtlSpyStateStore(ctlUnconfiguredState())
            let rig = CtlSetupRig(
                responses: [
                    ctlTokenResponse(ctlWriteAccess, scope: TailscaleClient.writeScope),
                    ctlTokenResponse(ctlWriteAccess, scope: scope),
                ],
                state: state
            )
            let refusal = await rig.run()
            let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
            XCTAssertEqual(refusal, expected, "a narrowed grant with \(label) was accepted or misnamed")
            let requests = await rig.transport.recorded()
            XCTAssertEqual(requests.count, 2, "\(label): setup did not reach the narrowed request")
            let asks = await rig.owner.askCount()
            XCTAssertEqual(asks, 1, "\(label): the owner was not asked exactly once")
            let stored = await rig.secrets.stored()
            XCTAssertTrue(stored.isEmpty, "\(label): the credential was stored")
            XCTAssertEqual(rig.keys.createCount(), 0, "\(label): a key was created")
            let snapshot = await state.snapshot()
            XCTAssertFalse(snapshot.configured, "\(label): the helper was marked configured")
            let writes = await state.updates() + state.directSaves()
            XCTAssertEqual(writes, 0, "\(label): setup wrote state")
        }
    }

    /// A scope member that is not exactly the one asked for, per token. The
    /// exact scope is left out: each row is a grant the client must refuse.
    private static let readSlotBad: [String?] = [
        nil, "", "devices:core", "devices:core:read devices:routes", "devices:core:read ", "all",
    ]
    private static let writeSlotBad: [String?] = [
        nil, "", "devices:core:read", "devices:core devices:routes", " devices:core", "all",
    ]

    // A4, approval time, client: scopedToken returns the bearer value for the
    // exact scope and throws scopeMismatch for every other answer, a missing
    // scope member and an empty one included. The mismatch is its own error:
    // a transport failure and a bad body stay what they were.
    func testA4ScopedTokenAcceptsOnlyTheExactScope() async throws {
        let slots: [(asked: String, tags: [String], bad: [String?])] = [
            (TailscaleClient.readScope, [], Self.readSlotBad),
            (TailscaleClient.writeScope, ["tag:ci"], Self.writeSlotBad),
        ]
        for slot in slots {
            let exact = TailscaleClient(transport: CtlTransport([ctlTokenResponse(ctlWriteAccess, scope: slot.asked)]))
            let token = try await exact.scopedToken(
                clientID: ctlClientID,
                secret: ctlClientCredential,
                scope: slot.asked,
                tags: slot.tags
            )
            XCTAssertEqual(token, ctlWriteAccess, "scopedToken refused the exact scope \(slot.asked)")
            for scope in slot.bad {
                let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
                let client = TailscaleClient(transport: CtlTransport([ctlTokenResponse(ctlWriteAccess, scope: scope)]))
                do {
                    let leaked = try await client.scopedToken(
                        clientID: ctlClientID,
                        secret: ctlClientCredential,
                        scope: slot.asked,
                        tags: slot.tags
                    )
                    XCTFail("\(slot.asked) token with \(label) was accepted: \(leaked.count) bytes returned")
                } catch let error as TailscaleError {
                    XCTAssertEqual(error, .scopeMismatch, "\(slot.asked) token with \(label) was refused for another reason")
                }
            }
        }

        let failing = TailscaleClient(transport: CtlTransport([]))
        do {
            _ = try await failing.scopedToken(
                clientID: ctlClientID,
                secret: ctlClientCredential,
                scope: TailscaleClient.readScope,
                tags: []
            )
            XCTFail("a transport failure produced a token")
        } catch let error as TailscaleError {
            XCTFail("a transport failure became \(error)")
        } catch {
            XCTAssertEqual(error as? CtlError, .noResponse, "a transport failure was changed on its way out")
        }
    }

    // A4, approval time, session: a read token whose grant is wider or names no
    // scope ends the run before the device read, the popup, the signer and the
    // ledger; a write token like it ends the run not_run with one not_run entry
    // and no tag write. The same scripts with the exact scope apply, so the
    // refusals come from the scope and not from the fixture.
    func testA4ApprovalTimeTokensWithoutTheExactScopeAreRefused() async throws {
        let sealed = ctlSealedPlan(id: ctlPlanID(1), before: ["tag:ci"], after: [])
        let before = ["tag:ci"]

        for scope in Self.readSlotBad {
            let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
            let transport = CtlTransport(
                [ctlTokenResponse(ctlReadAccess, scope: scope)] + Array(ctlApplyResponses(before: before).dropFirst())
            )
            let authenticator = CtlAuthenticator()
            let signer = CtlSigner()
            let store = CtlSpyStateStore()
            let session = ctlMakeSession(
                transport: transport,
                authenticator: authenticator,
                signer: signer,
                state: store
            )
            let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
            XCTAssertEqual(result.outcome, .failed(0), "a read token with \(label) was used")
            let requests = await transport.recorded()
            XCTAssertEqual(requests.count, 1, "\(label): a request followed the refused read token")
            let prompts = await authenticator.promptCount()
            XCTAssertEqual(prompts, 0, "\(label): the popup opened")
            let signs = await signer.signCount()
            XCTAssertEqual(signs, 0, "\(label): something was signed")
            let state = await store.snapshot()
            XCTAssertTrue(state.ledger.isEmpty, "\(label): the ledger was written")
        }

        for scope in Self.writeSlotBad {
            let label = scope.map { "scope \"\($0)\"" } ?? "no scope member"
            var responses = ctlApplyResponses(before: before)
            responses[3] = ctlTokenResponse(ctlWriteAccess, scope: scope)
            let transport = CtlTransport(responses)
            let signer = CtlSigner()
            let store = CtlSpyStateStore()
            let session = ctlMakeSession(transport: transport, signer: signer, state: store)
            let result = await session.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
            XCTAssertEqual(result.outcome, .notRun, "a write token with \(label) was used")
            let requests = await transport.recorded()
            XCTAssertEqual(requests.count, 4, "\(label): a request followed the refused write token")
            XCTAssertFalse(
                requests.contains { $0.url.path.hasSuffix("/tags") },
                "\(label): a tag write was sent"
            )
            let signs = await signer.signCount()
            XCTAssertEqual(signs, 1, "\(label): something was signed after the refused token")
            let state = await store.snapshot()
            XCTAssertEqual(state.ledger.map(\.outcome), ["not_run"], "\(label): the ledger does not say not_run")
        }

        // The control: the exact scopes, and the run applies.
        let control = CtlTransport(ctlApplyResponses(before: before))
        let controlSession = ctlMakeSession(transport: control, state: CtlSpyStateStore())
        let applied = await controlSession.run(sealed: sealed, explainerModelled: true, minAssurance: .session, peerEpoch: 1)
        XCTAssertEqual(applied.outcome, .applied, "the control run with the exact scopes did not apply")
        let controlRequests = await control.recorded()
        XCTAssertEqual(controlRequests.count, 6, "the control run did not send its six requests")
    }
}
