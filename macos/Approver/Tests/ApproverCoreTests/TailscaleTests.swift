import Foundation
import XCTest

@testable import ApproverCore

private let testClientID = "kTestClient01"
private let testClientCredential = "EXAMPLE-not-a-real-credential"
private let testAccessToken = "EXAMPLE-not-a-real-access-token"

private let tokenBody = Array(#"{"access_token":"EXAMPLE-issued-token","expires_in":3600,"token_type":"bearer"}"#.utf8)
private let deviceBody = Array(
    #"{"hostname":"build-box","name":"build-box","nodeId":"nAAAA11CNTRL","tags":[],"user":"alice@example.com"}"#.utf8
)
private let taggedDeviceBody = Array(
    #"{"hostname":"build-box","name":"build-box","nodeId":"nAAAA11CNTRL","tags":["tag:ci"],"user":"tagged-devices"}"#.utf8
)
private let testEncodedCredential = "a&b=c+d%e f"

private enum TailscaleTestError: Error {
    case noResponse
}

private actor TailscaleFakeTransport: Transport {
    private var responses: [HTTPResponse]
    private var requests: [HTTPRequest] = []

    init(_ responses: [HTTPResponse]) {
        self.responses = responses
    }

    func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        requests.append(request)
        guard !responses.isEmpty else { throw TailscaleTestError.noResponse }
        return responses.removeFirst()
    }

    func recorded() -> [HTTPRequest] {
        requests
    }
}

private func response(_ status: Int, _ body: [UInt8] = []) -> HTTPResponse {
    HTTPResponse(status: status, headers: ["Content-Type": "application/json"], body: body)
}

private func formFields(_ body: [UInt8]) -> [String: String] {
    var fields: [String: String] = [:]
    var name = ""
    var value: [UInt8] = []
    var readingName = true

    func flush() {
        guard !name.isEmpty else { return }
        fields[name] = String(decoding: value, as: UTF8.self)
        name = ""
        value = []
    }

    var index = 0
    while index < body.count {
        let byte = body[index]
        if byte == 0x3D && readingName {
            readingName = false
            index += 1
            continue
        }
        if byte == 0x26 {
            flush()
            readingName = true
            index += 1
            continue
        }
        if byte == 0x2B {
            if readingName {
                name.append(" ")
            } else {
                value.append(0x20)
            }
            index += 1
            continue
        }
        if byte == 0x25, index + 2 < body.count,
           let high = hexValue(body[index + 1]), let low = hexValue(body[index + 2]) {
            let decoded = high << 4 | low
            if readingName {
                name.append(Character(UnicodeScalar(decoded)))
            } else {
                value.append(decoded)
            }
            index += 3
            continue
        }
        if readingName {
            name.append(Character(UnicodeScalar(byte)))
        } else {
            value.append(byte)
        }
        index += 1
    }
    flush()
    return fields
}

private func hexValue(_ byte: UInt8) -> UInt8? {
    switch byte {
    case 0x30...0x39:
        return byte - 0x30
    case 0x41...0x46:
        return byte - 0x41 + 10
    case 0x61...0x66:
        return byte - 0x61 + 10
    default:
        return nil
    }
}

final class TailscaleTests: XCTestCase {
    func testOnlyPinnedHost() async throws {
        let transport = TailscaleFakeTransport([
            response(200, tokenBody),
            response(200, deviceBody),
            response(200),
        ])
        let client = TailscaleClient(transport: transport)
        let token = try await client.token(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci"]
        )
        XCTAssertEqual(token, "EXAMPLE-issued-token")
        _ = try await client.device("nAAAA11CNTRL", token: testAccessToken)
        let status = try await client.setTags("nAAAA11CNTRL", tags: ["tag:ci"], token: testAccessToken)
        XCTAssertEqual(status, 200)

        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 3)
        for request in requests {
            XCTAssertEqual(request.url.scheme, "https")
            XCTAssertEqual(request.url.host, TailscaleClient.host)
            XCTAssertNil(request.url.port)
            XCTAssertNil(request.url.user)
        }
        XCTAssertEqual(requests[0].method, "POST")
        XCTAssertEqual(requests[0].url.path, "/api/v2/oauth/token")
        XCTAssertEqual(requests[1].method, "GET")
        XCTAssertEqual(requests[1].url.path, "/api/v2/device/nAAAA11CNTRL")
        XCTAssertEqual(requests[1].url.query, "fields=default")
        XCTAssertEqual(requests[2].method, "POST")
        XCTAssertEqual(requests[2].url.path, "/api/v2/device/nAAAA11CNTRL/tags")
    }

    func testTokenRequestCarriesScopeAndTags() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        let token = try await client.token(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci", "tag:build"]
        )
        XCTAssertEqual(token, "EXAMPLE-issued-token")
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let request = requests[0]
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.url.path, "/api/v2/oauth/token")
        XCTAssertEqual(request.headers["Content-Type"], "application/x-www-form-urlencoded")
        XCTAssertNil(request.headers["Authorization"])
        let fields = formFields(request.body)
        XCTAssertEqual(fields["client_id"], testClientID)
        XCTAssertEqual(fields["client_secret"], testClientCredential)
        XCTAssertEqual(fields["scope"], "devices:core")
        XCTAssertEqual(fields["tags"], "tag:ci tag:build")
    }

    func testTokenRequestHasGrantTypeAndEncodesValues() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        _ = try await client.token(
            clientID: testClientID,
            secret: testEncodedCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci"]
        )
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let body = String(decoding: requests[0].body, as: UTF8.self)
        XCTAssertTrue(body.contains("grant_type=client_credentials"), body)
        XCTAssertTrue(body.contains("client_secret=a%26b%3Dc%2Bd%25e+f"), body)
        XCTAssertFalse(body.contains(testEncodedCredential), "the credential was not escaped")
        let fields = formFields(requests[0].body)
        XCTAssertEqual(fields["grant_type"], "client_credentials")
        XCTAssertEqual(fields["client_secret"], testEncodedCredential)
        XCTAssertEqual(fields["scope"], "devices:core")
    }

    /// The scope probe (review 2, I3) asks the endpoint what the client itself
    /// may do: no scope member and no tags. Its body is asserted byte for byte.
    func testScopeProbeRequestHasNoScopeOrTags() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        let grant = try await client.scopeProbe(clientID: testClientID, secret: testClientCredential)
        XCTAssertEqual(grant.token, "EXAMPLE-issued-token")
        XCTAssertNil(grant.scope, "an answer without a scope member reported one")
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let request = requests[0]
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.url.host, TailscaleClient.host)
        XCTAssertEqual(request.url.path, "/api/v2/oauth/token")
        XCTAssertEqual(request.headers["Content-Type"], "application/x-www-form-urlencoded")
        XCTAssertNil(request.headers["Authorization"])
        let fields = formFields(request.body)
        XCTAssertEqual(fields["grant_type"], "client_credentials")
        XCTAssertEqual(fields["client_id"], testClientID)
        XCTAssertEqual(fields["client_secret"], testClientCredential)
        XCTAssertNil(fields["scope"], "the scope probe asked for a scope")
        XCTAssertNil(fields["tags"], "the scope probe carried tags")
        XCTAssertEqual(
            String(decoding: request.body, as: UTF8.self),
            "grant_type=client_credentials&client_id=kTestClient01&client_secret=EXAMPLE-not-a-real-credential"
        )
    }

    /// The narrowed request carries the scope and the setup tags; its body is
    /// asserted byte for byte.
    func testNarrowedRequestCarriesScopeAndTags() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        let grant = try await client.tokenGrant(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci", "tag:build"]
        )
        XCTAssertEqual(grant.token, "EXAMPLE-issued-token")
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let request = requests[0]
        XCTAssertEqual(request.method, "POST")
        XCTAssertEqual(request.url.host, TailscaleClient.host)
        XCTAssertEqual(request.url.path, "/api/v2/oauth/token")
        XCTAssertEqual(request.headers["Content-Type"], "application/x-www-form-urlencoded")
        XCTAssertNil(request.headers["Authorization"])
        let fields = formFields(request.body)
        XCTAssertEqual(fields["grant_type"], "client_credentials")
        XCTAssertEqual(fields["client_id"], testClientID)
        XCTAssertEqual(fields["client_secret"], testClientCredential)
        XCTAssertEqual(fields["scope"], "devices:core")
        XCTAssertEqual(fields["tags"], "tag:ci tag:build")
        XCTAssertEqual(
            String(decoding: request.body, as: UTF8.self),
            "grant_type=client_credentials&client_id=kTestClient01"
                + "&client_secret=EXAMPLE-not-a-real-credential&scope=devices%3Acore&tags=tag%3Aci+tag%3Abuild"
        )
    }

    /// No description, reflection, dump or error of the client ever carries the
    /// pasted secret or an issued token.
    func testScopeProbeHidesTheSecretInDescriptionsAndErrors() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        _ = try await client.scopeProbe(clientID: testClientID, secret: testClientCredential)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let request = requests[0]
        var dumped = ""
        dump(request, to: &dumped)
        for text in [String(describing: request), String(reflecting: request), dumped] {
            XCTAssertFalse(text.contains(testClientCredential), text)
            XCTAssertFalse(text.contains(testAccessToken), text)
        }
        let failing = TailscaleClient(transport: TailscaleFakeTransport([response(500)]))
        do {
            _ = try await failing.scopeProbe(clientID: testClientID, secret: testClientCredential)
            XCTFail("a 500 answer was accepted")
        } catch {
            let text = String(describing: error) + String(reflecting: error)
            XCTAssertFalse(text.contains(testClientCredential), text)
            XCTAssertFalse(text.contains(testAccessToken), text)
        }
    }

    func testReadTokenHasNoTags() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        _ = try await client.token(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.readScope,
            tags: []
        )
        let requests = await transport.recorded()
        let fields = formFields(requests[0].body)
        XCTAssertEqual(fields["scope"], "devices:core:read")
        XCTAssertNil(fields["tags"], "a read token is not scoped to any tag")
        XCTAssertEqual(fields["grant_type"], "client_credentials")
    }

    func testTokenGrantReadsScope() async throws {
        let granted = Array(#"{"access_token":"EXAMPLE-issued-token","scope":"devices:core"}"#.utf8)
        let transport = TailscaleFakeTransport([response(200, granted)])
        let client = TailscaleClient(transport: transport)
        let grant = try await client.tokenGrant(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci"]
        )
        XCTAssertEqual(grant, TokenGrant(token: "EXAMPLE-issued-token", scope: "devices:core"))
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(formFields(requests[0].body)["scope"], "devices:core")
        XCTAssertEqual(formFields(requests[0].body)["tags"], "tag:ci")
    }

    func testTokenGrantScopeMissingIsNil() async throws {
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        let grant = try await client.tokenGrant(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci"]
        )
        XCTAssertEqual(grant.token, "EXAMPLE-issued-token")
        XCTAssertNil(grant.scope, "a token answer without a scope reported one")
    }

    func testRedirectRefused() async throws {
        let tokenTransport = TailscaleFakeTransport([response(302)])
        let tokenClient = TailscaleClient(transport: tokenTransport)
        do {
            _ = try await tokenClient.token(
                clientID: testClientID,
                secret: testClientCredential,
                scope: TailscaleClient.readScope,
                tags: []
            )
            XCTFail("a redirect was followed")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .redirect)
        }

        let deviceTransport = TailscaleFakeTransport([response(307)])
        let deviceClient = TailscaleClient(transport: deviceTransport)
        do {
            _ = try await deviceClient.device("nAAAA11CNTRL", token: testAccessToken)
            XCTFail("a redirect was followed")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .redirect)
        }
    }

    func testBadDeviceIDNeverReachesThePath() async throws {
        let transport = TailscaleFakeTransport([])
        let client = TailscaleClient(transport: transport)
        for id in [
            "n../../etc/passwd", "n", "xAAAA11CNTRL", "nAA AA", "nA;rm",
            "nAAAA11", "nAACNTRL", "nAAAA11CNTRLx", "nAAAA11cntrl", "nAAAA11CNTRL/../x",
        ] {
            do {
                _ = try await client.device(id, token: testAccessToken)
                XCTFail("device \(id) was accepted")
            } catch {
                guard let error = error as? TailscaleError, case .refusedRequest = error else {
                    XCTFail("device \(id) failed with \(error), want refusedRequest")
                    continue
                }
            }
            do {
                _ = try await client.setTags(id, tags: ["tag:ci"], token: testAccessToken)
                XCTFail("setTags \(id) was accepted")
            } catch {
                guard let error = error as? TailscaleError, case .refusedRequest = error else {
                    XCTFail("setTags \(id) failed with \(error), want refusedRequest")
                    continue
                }
            }
        }
        let requests = await transport.recorded()
        XCTAssertTrue(requests.isEmpty, "a refused id reached the transport")
    }

    func testUserOwnedReadFromDevice() async throws {
        let transport = TailscaleFakeTransport([
            response(200, deviceBody),
            response(200, taggedDeviceBody),
        ])
        let client = TailscaleClient(transport: transport)
        let untagged = try await client.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertEqual(
            untagged,
            Facts(currentTags: [], userOwned: true, deviceName: "build-box", deviceID: "nAAAA11CNTRL")
        )
        let tagged = try await client.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertEqual(
            tagged,
            Facts(currentTags: ["tag:ci"], userOwned: false, deviceName: "build-box", deviceID: "nAAAA11CNTRL")
        )
    }

    func testFactsUseNodeIdNotLegacyId() async throws {
        let body = Array(
            #"{"id":"1234567890","name":"build-box","nodeId":"nAAAA11CNTRL","tags":[],"user":"alice@example.com"}"#.utf8
        )
        let transport = TailscaleFakeTransport([response(200, body)])
        let client = TailscaleClient(transport: transport)
        let facts = try await client.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertEqual(
            facts,
            Facts(currentTags: [], userOwned: true, deviceName: "build-box", deviceID: "nAAAA11CNTRL"),
            "the device facts come from nodeId, never from the legacy device id"
        )
    }

    func testUserOwnedComesFromEmptyTags() async throws {
        let consoleTagged = Array(
            #"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":["tag:ci"],"user":"alice@example.com"}"#.utf8
        )
        let consoleClient = TailscaleClient(transport: TailscaleFakeTransport([response(200, consoleTagged)]))
        let consoleFacts = try await consoleClient.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertFalse(
            consoleFacts.userOwned,
            "a device carrying tags is already tag-owned even when user names the enrolling login"
        )
        XCTAssertEqual(consoleFacts.currentTags, ["tag:ci"])

        let tagged = Array(
            #"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":["tag:ci"],"user":"tagged-devices"}"#.utf8
        )
        let taggedClient = TailscaleClient(transport: TailscaleFakeTransport([response(200, tagged)]))
        let taggedFacts = try await taggedClient.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertFalse(taggedFacts.userOwned)

        let emptyTaggedUser = Array(
            #"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":[],"user":"tagged-devices"}"#.utf8
        )
        let emptyClient = TailscaleClient(transport: TailscaleFakeTransport([response(200, emptyTaggedUser)]))
        let emptyFacts = try await emptyClient.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertTrue(
            emptyFacts.userOwned,
            "a device with no tags fails closed as user-owned even if user is tagged-devices"
        )

        let omittedTags = Array(
            #"{"name":"build-box","nodeId":"nAAAA11CNTRL","user":"alice@example.com"}"#.utf8
        )
        let omittedClient = TailscaleClient(transport: TailscaleFakeTransport([response(200, omittedTags)]))
        let omittedFacts = try await omittedClient.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertTrue(omittedFacts.userOwned)
        XCTAssertEqual(omittedFacts.currentTags, [])

        let nullTags = Array(
            #"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":null,"user":"tagged-devices"}"#.utf8
        )
        let nullClient = TailscaleClient(transport: TailscaleFakeTransport([response(200, nullTags)]))
        let nullFacts = try await nullClient.device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertTrue(nullFacts.userOwned, "JSON null tags matches Go and fails closed as user-owned")
        XCTAssertEqual(nullFacts.currentTags, [])
    }

    func testMissingUserIsBadBody() async throws {
        let valid = Array(#"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":[],"user":"alice@example.com"}"#.utf8)
        let validTransport = TailscaleFakeTransport([response(200, valid)])
        _ = try await TailscaleClient(transport: validTransport).device("nAAAA11CNTRL", token: testAccessToken)

        let noUser = Array(#"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":[]}"#.utf8)
        let transport = TailscaleFakeTransport([response(200, noUser)])
        do {
            _ = try await TailscaleClient(transport: transport).device("nAAAA11CNTRL", token: testAccessToken)
            XCTFail("a device without a user was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .badBody)
        }
    }

    func testNonStringTagIsBadBody() async throws {
        let valid = Array(#"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":["tag:ci"],"user":"tagged-devices"}"#.utf8)
        let validTransport = TailscaleFakeTransport([response(200, valid)])
        _ = try await TailscaleClient(transport: validTransport).device("nAAAA11CNTRL", token: testAccessToken)

        let numeric = Array(#"{"name":"build-box","nodeId":"nAAAA11CNTRL","tags":[1],"user":"tagged-devices"}"#.utf8)
        let transport = TailscaleFakeTransport([response(200, numeric)])
        do {
            _ = try await TailscaleClient(transport: transport).device("nAAAA11CNTRL", token: testAccessToken)
            XCTFail("a non-string tag was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .badBody)
        }
    }

    func testReturnedNodeIdMustMatch() async throws {
        let otherID = Array(#"{"id":"1234567890","name":"build-box","nodeId":"nAAAA11CNTRL","tags":[],"user":"alice@example.com"}"#.utf8)
        let otherTransport = TailscaleFakeTransport([response(200, otherID)])
        let facts = try await TailscaleClient(transport: otherTransport)
            .device("nAAAA11CNTRL", token: testAccessToken)
        XCTAssertEqual(facts.deviceID, "nAAAA11CNTRL")

        let wrong = Array(#"{"name":"build-box","nodeId":"nBBBB22CNTRL","tags":[],"user":"alice@example.com"}"#.utf8)
        let transport = TailscaleFakeTransport([response(200, wrong)])
        do {
            _ = try await TailscaleClient(transport: transport).device("nAAAA11CNTRL", token: testAccessToken)
            XCTFail("another device's answer was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .badBody)
        }
    }

    func testHostIsLiteralApiTailscaleCom() async throws {
        XCTAssertEqual(TailscaleClient.host, "api.tailscale.com")
        let transport = TailscaleFakeTransport([response(200, tokenBody)])
        let client = TailscaleClient(transport: transport)
        _ = try await client.token(
            clientID: testClientID,
            secret: testClientCredential,
            scope: TailscaleClient.writeScope,
            tags: ["tag:ci"]
        )
        let requests = await transport.recorded()
        XCTAssertEqual(requests[0].url.host, "api.tailscale.com")
        XCTAssertEqual(
            String(describing: requests[0]),
            "POST api.tailscale.com/api/v2/oauth/token"
        )
    }

    func testDeviceIDWithPercentQueryOrHashRefused() async throws {
        let transport = TailscaleFakeTransport([response(200)])
        let client = TailscaleClient(transport: transport)
        for id in ["nAAAA%11CNTRL", "nAAAA11CNTRL?x=1", "nAAAA11CNTRL#frag"] {
            do {
                _ = try await client.setTags(id, tags: ["tag:ci"], token: testAccessToken)
                XCTFail("setTags \(id) was accepted")
            } catch {
                guard let error = error as? TailscaleError, case .refusedRequest = error else {
                    XCTFail("setTags \(id) failed with \(error), want refusedRequest")
                    continue
                }
            }
        }
        _ = try await client.setTags("nAAAA11CNTRL", tags: ["tag:ci"], token: testAccessToken)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        XCTAssertEqual(
            String(describing: requests[0]),
            "POST api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags"
        )
    }

    func testPostCarriesBearerAndExactBody() async throws {
        let transport = TailscaleFakeTransport([response(200)])
        let client = TailscaleClient(transport: transport)
        _ = try await client.setTags("nAAAA11CNTRL", tags: ["tag:a", "tag:b"], token: testAccessToken)
        let requests = await transport.recorded()
        XCTAssertEqual(requests.count, 1)
        let request = requests[0]
        XCTAssertEqual(request.headers["Authorization"], "Bearer " + testAccessToken)
        XCTAssertEqual(request.headers["Content-Type"], "application/json")
        XCTAssertEqual(String(decoding: request.body, as: UTF8.self), #"{"tags":["tag:a","tag:b"]}"#)
        XCTAssertEqual(
            String(describing: request),
            "POST api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags"
        )
    }

    func testOversizeResponseRefused() async throws {
        // A tag write does not parse its answer, so the size cap is the only
        // bound on what a server can make the helper hold in memory.
        var huge = Array(#"{"access_token":"EXAMPLE-issued-token"}"#.utf8)
        huge.append(contentsOf: Array(repeating: 0x20, count: 1024 * 1024))
        XCTAssertGreaterThan(huge.count, 1024 * 1024)
        let transport = TailscaleFakeTransport([response(200, huge)])
        let client = TailscaleClient(transport: transport)
        do {
            _ = try await client.setTags("nAAAA11CNTRL", tags: ["tag:ci"], token: testAccessToken)
            XCTFail("a response over 1 MiB was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .badBody)
        }
    }

    func testDescriptionsHideSecrets() {
        let request = HTTPRequest(
            method: "POST",
            url: URL(string: "https://api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags")!,
            headers: ["Authorization": "Bearer " + testAccessToken],
            body: Array(("{\"access_token\":\"" + testAccessToken + "\"}").utf8)
        )
        let response = HTTPResponse(
            status: 200,
            headers: ["Set-Cookie": testAccessToken],
            body: Array(testAccessToken.utf8)
        )
        let descriptions = [
            String(describing: request),
            String(reflecting: request),
            String(describing: response),
            String(reflecting: response),
        ]
        var dumped = ""
        dump(request, to: &dumped)
        dump(response, to: &dumped)
        for text in descriptions + [dumped] {
            XCTAssertFalse(text.contains(testAccessToken), text)
            XCTAssertFalse(text.contains("Authorization"), text)
        }
        XCTAssertTrue(String(describing: request).contains("POST"))
        XCTAssertTrue(String(describing: request).contains("api.tailscale.com"))
        XCTAssertTrue(String(describing: request).contains("/api/v2/device/nAAAA11CNTRL/tags"))
        XCTAssertTrue(String(describing: response).contains("200"))
    }

    func testEmptyAccessTokenRefused() async throws {
        for body in [
            #"{"access_token":"","expires_in":3600,"token_type":"bearer"}"#,
            #"{"access_token":null}"#,
            #"{"expires_in":3600}"#,
        ] {
            let transport = TailscaleFakeTransport([response(200, Array(body.utf8))])
            let client = TailscaleClient(transport: transport)
            do {
                _ = try await client.token(
                    clientID: testClientID,
                    secret: testClientCredential,
                    scope: TailscaleClient.readScope,
                    tags: []
                )
                XCTFail("an empty access token was accepted: \(body)")
            } catch {
                XCTAssertEqual(error as? TailscaleError, .badBody, body)
            }
        }
    }

    func testServerErrorAndBadBodyRefused() async throws {
        let statusTransport = TailscaleFakeTransport([response(500)])
        let statusClient = TailscaleClient(transport: statusTransport)
        do {
            _ = try await statusClient.token(
                clientID: testClientID,
                secret: testClientCredential,
                scope: TailscaleClient.readScope,
                tags: []
            )
            XCTFail("a 500 answer was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .status(500))
        }

        let bodyTransport = TailscaleFakeTransport([response(200, Array("not json".utf8))])
        let bodyClient = TailscaleClient(transport: bodyTransport)
        do {
            _ = try await bodyClient.device("nAAAA11CNTRL", token: testAccessToken)
            XCTFail("a body that is not JSON was accepted")
        } catch {
            XCTAssertEqual(error as? TailscaleError, .badBody)
        }
    }

    func testRequestDescriptionHidesSecret() {
        let request = HTTPRequest(
            method: "POST",
            url: URL(string: "https://api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags?client_secret=" + testAccessToken)!,
            headers: ["Authorization": "Bearer " + testAccessToken],
            body: Array(("{\"access_token\":\"" + testAccessToken + "\"}").utf8)
        )
        let description = String(describing: request)
        XCTAssertFalse(description.contains(testAccessToken), "the description carried the body or a header")
        XCTAssertFalse(description.contains("Authorization"), "the description carried a header name")
        XCTAssertEqual(description, "POST api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags")

        // A path that percent-encodes control characters, a quote and a bidi
        // override must stay as it was written: decoding it puts all four into
        // the string verbatim, so a log line could be forged.
        let forged = HTTPRequest(
            method: "POST",
            url: URL(
                string: "https://api.tailscale.com/api/v2/device/nAAAA11CNTRL%0Aforged%0D%22quoted%22%E2%80%AEright-to-left"
            )!,
            headers: ["Authorization": "Bearer " + testAccessToken],
            body: []
        )
        let forgedDescription = String(describing: forged)
        XCTAssertFalse(forgedDescription.contains("\n"), forgedDescription)
        XCTAssertFalse(forgedDescription.contains("\r"), forgedDescription)
        XCTAssertFalse(forgedDescription.contains("\u{202E}"), forgedDescription)
        XCTAssertFalse(forgedDescription.contains("\""), forgedDescription)
        XCTAssertTrue(forgedDescription.contains("%0A"), forgedDescription)
    }

    func testRequestReflectionHidesSecret() {
        let request = HTTPRequest(
            method: "POST",
            url: URL(string: "https://api.tailscale.com/api/v2/oauth/token?client_secret=" + testAccessToken)!,
            headers: ["Authorization": "Bearer " + testAccessToken],
            body: Array(testAccessToken.utf8)
        )
        var dumped = ""
        dump(request, to: &dumped)
        let reflected = String(reflecting: request)
        for text in [dumped, reflected] {
            XCTAssertFalse(text.contains(testAccessToken), text)
            XCTAssertFalse(text.contains("Authorization"), text)
        }

        let forged = HTTPRequest(
            method: "GET",
            url: URL(string: "https://api.tailscale.com/api/v2/x%0Ay%22z%E2%80%AEw")!,
            headers: [:],
            body: []
        )
        var forgedDump = ""
        dump(forged, to: &forgedDump)
        let forgedReflection = String(reflecting: forged)
        XCTAssertTrue(forgedDump.contains("%0A"), forgedDump)
        XCTAssertTrue(forgedReflection.contains("%0A"), forgedReflection)
        XCTAssertFalse(forgedReflection.contains("\n"), forgedReflection)
        XCTAssertFalse(forgedReflection.contains("\u{202E}"), forgedReflection)
    }

    func testResponseDescriptionHidesToken() {
        let response = HTTPResponse(
            status: 200,
            headers: ["Set-Cookie": testAccessToken],
            body: Array(("{\"access_token\":\"" + testAccessToken + "\"}").utf8)
        )
        let same = HTTPResponse(
            status: 200,
            headers: ["Set-Cookie": testAccessToken],
            body: Array(("{\"access_token\":\"" + testAccessToken + "\"}").utf8)
        )
        let different = HTTPResponse(status: 200, headers: [:], body: [])
        // Redaction must not blur two answers: the token-bearing one still
        // compares as itself and differs from one without the token.
        XCTAssertEqual(response, same)
        XCTAssertNotEqual(response, different)
        for text in [String(describing: response), String(reflecting: response)] {
            XCTAssertEqual(text, "HTTP 200")
        }
        var dumped = ""
        dump(response, to: &dumped)
        XCTAssertFalse(dumped.contains(testAccessToken), dumped)
        XCTAssertFalse(dumped.contains("Set-Cookie"), dumped)
    }

    func testRequestMirrorHasExactlyMethodHostAndPath() {
        let request = HTTPRequest(
            method: "POST",
            url: userInfoURL("/api/v2/device/nAAAA11CNTRL/tags", query: "client_secret=" + testAccessToken),
            headers: ["Authorization": "Bearer " + testAccessToken],
            body: Array(testAccessToken.utf8)
        )
        let mirror = request.customMirror
        XCTAssertEqual(mirror.children.count, 3, "the mirror carries a member beyond the three safe ones")
        var labels: [String] = []
        var values: [String] = []
        for child in mirror.children {
            labels.append(child.label ?? "")
            values.append((child.value as? String) ?? "")
        }
        XCTAssertEqual(labels, ["method", "host", "path"])
        XCTAssertEqual(values, ["POST", "api.tailscale.com", "/api/v2/device/nAAAA11CNTRL/tags"])
        var dumped = ""
        dump(request, to: &dumped)
        XCTAssertFalse(dumped.contains(testAccessToken), dumped)
        XCTAssertFalse(dumped.contains("example-user"), dumped)
        XCTAssertFalse(dumped.contains("example-pass"), dumped)
        XCTAssertFalse(dumped.contains("Authorization"), dumped)
    }

    func testRequestDescriptionSanitisesMethodAndHidesUserInfo() {
        let forgedMethod = "POST\nX-Injected: yes"
        let request = HTTPRequest(
            method: forgedMethod,
            url: userInfoURL("/api/v2/device/nAAAA11CNTRL"),
            headers: [:],
            body: []
        )
        let description = String(describing: request)
        XCTAssertFalse(description.contains("\n"), description)
        XCTAssertTrue(description.contains("\\u{A}"), description)
        XCTAssertTrue(description.hasPrefix("POST\\u{A}X-Injected: yes api.tailscale.com"), description)
        XCTAssertFalse(description.contains("example-user"), description)
        XCTAssertFalse(description.contains("example-pass"), description)

        var dumped = ""
        dump(request, to: &dumped)
        XCTAssertFalse(dumped.contains("\nX-Injected"), dumped)
        XCTAssertFalse(dumped.contains("example-pass"), dumped)
    }
}

/// A URL whose user info is set through URLComponents, so no credential-shaped
/// literal sits in the source for the secret scanners to flag.
private func userInfoURL(_ path: String, query: String? = nil) -> URL {
    var parts = URLComponents()
    parts.scheme = "https"
    parts.user = "example-user"
    parts.password = "example-pass"
    parts.host = "api.tailscale.com"
    parts.path = path
    parts.query = query
    return parts.url!
}
