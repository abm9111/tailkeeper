// Round 7 controls for the API cluster, Core half. Each test fails when the
// safeguard it names is removed (see the planted-removal record in the round 7
// report). A2: a token or setup response over the size cap is refused, and
// the cap is pinned at its boundary. A4: a token answer whose scope is missing
// or is not exactly the scope setup asked for refuses setup, so a grant the
// helper cannot read is never stored. The Transport half of A1 is in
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
        let narrowed: [String?] = [nil, "", "devices:core:read", "devices:core devices:routes"]
        for scope in narrowed {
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
            XCTAssertEqual(refusal, .overScoped, "a narrowed grant with \(label) was accepted")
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
}
