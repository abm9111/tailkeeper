import ApproverCore
import Foundation
import XCTest

@testable import ApproverPlatform

private let testTransportAccessToken = "EXAMPLE-not-a-real-transport-token"

private enum StubTestError: Error {
    case badURL
}

/// The stub's answers and what it saw. One lock makes the state safe for the
/// URL loading system's threads and the test; no request leaves the process.
private final class StubStore: @unchecked Sendable {
    struct Reply: Sendable {
        var status: Int
        var headers: [String: String]
        var body: [UInt8]
    }

    static let shared = StubStore()

    private let lock = NSLock()
    private var handler: (@Sendable (URLRequest) -> Reply)?
    private var seen: [URLRequest] = []

    func reset(handler: (@Sendable (URLRequest) -> Reply)?) {
        lock.lock()
        defer { lock.unlock() }
        self.handler = handler
        seen = []
    }

    func record(_ request: URLRequest) {
        lock.lock()
        defer { lock.unlock() }
        seen.append(request)
    }

    func reply(to request: URLRequest) -> Reply {
        lock.lock()
        let handler = self.handler
        lock.unlock()
        guard let handler else {
            return Reply(status: 500, headers: [:], body: [])
        }
        return handler(request)
    }

    func requests() -> [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }
}

/// Answers every request itself: it records the request and returns the reply
/// the current test installed. It never opens a socket.
private final class StubURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        StubStore.shared.record(request)
        let reply = StubStore.shared.reply(to: request)
        guard let url = request.url,
              let response = HTTPURLResponse(
                  url: url,
                  statusCode: reply.status,
                  httpVersion: "HTTP/1.1",
                  headerFields: reply.headers
              ) else {
            client?.urlProtocol(self, didFailWithError: StubTestError.badURL)
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        if !reply.body.isEmpty {
            client?.urlProtocol(self, didLoad: Data(reply.body))
        }
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

private func bodyBytes(_ request: URLRequest) -> [UInt8] {
    if let body = request.httpBody {
        return Array(body)
    }
    guard let stream = request.httpBodyStream else {
        return []
    }
    stream.open()
    defer { stream.close() }
    let bufferSize = 4096
    var buffer = [UInt8](repeating: 0, count: bufferSize)
    var bytes: [UInt8] = []
    while true {
        let read = buffer.withUnsafeMutableBufferPointer { pointer -> Int in
            guard let base = pointer.baseAddress else { return -1 }
            return stream.read(base, maxLength: bufferSize)
        }
        if read <= 0 { break }
        bytes.append(contentsOf: buffer[0..<read])
    }
    return bytes
}

final class TransportTests: XCTestCase {
    override func setUp() {
        super.setUp()
        StubStore.shared.reset(handler: nil)
    }

    private func makeRequest(path: String, method: String = "POST") throws -> HTTPRequest {
        guard let url = URL(string: "https://api.tailscale.com" + path) else {
            throw StubTestError.badURL
        }
        return HTTPRequest(method: method, url: url, headers: ["Accept": "application/json"], body: [])
    }

    func testSendsMethodHeadersAndBody() async throws {
        StubStore.shared.reset { _ in
            StubStore.Reply(
                status: 200,
                headers: ["Content-Type": "application/json"],
                body: Array(#"{"ok":true}"#.utf8)
            )
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let body = Array(#"{"tags":["tag:ci"]}"#.utf8)
        let request = HTTPRequest(
            method: "POST",
            url: URL(string: "https://api.tailscale.com/api/v2/device/nAAAA11CNTRL/tags")!,
            headers: [
                "Accept": "application/json",
                "Authorization": "Bearer " + testTransportAccessToken,
            ],
            body: body
        )
        let response = try await transport.send(request)
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(String(decoding: response.body, as: UTF8.self), #"{"ok":true}"#)
        XCTAssertEqual(response.headers["Content-Type"], "application/json")

        let seen = StubStore.shared.requests()
        XCTAssertEqual(seen.count, 1)
        XCTAssertEqual(seen[0].httpMethod, "POST")
        XCTAssertEqual(seen[0].url?.absoluteString, request.url.absoluteString)
        XCTAssertEqual(seen[0].value(forHTTPHeaderField: "Accept"), "application/json")
        XCTAssertEqual(
            seen[0].value(forHTTPHeaderField: "Authorization"),
            "Bearer " + testTransportAccessToken
        )
        XCTAssertEqual(bodyBytes(seen[0]), body)
    }

    func testRefusesOtherHost() async throws {
        StubStore.shared.reset { _ in
            StubStore.Reply(status: 200, headers: [:], body: [])
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let refused = [
            "https://evil.example/api/v2/oauth/token",
            "https://api.tailscale.com:8443/api/v2/oauth/token",
            "https://redacted@api.tailscale.com/api/v2/oauth/token",
        ]
        for text in refused {
            guard let url = URL(string: text) else {
                XCTFail("could not build \(text)")
                continue
            }
            let request = HTTPRequest(method: "GET", url: url, headers: [:], body: [])
            do {
                _ = try await transport.send(request)
                XCTFail("\(text) was allowed")
            } catch {
                XCTAssertEqual(error as? TransportError, .hostNotAllowed, text)
            }
        }
        XCTAssertTrue(StubStore.shared.requests().isEmpty, "the stub saw a request for a refused host")
    }

    func testRefusesHTTP() async throws {
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let request = HTTPRequest(
            method: "GET",
            url: URL(string: "http://api.tailscale.com/api/v2/device/nAAAA11CNTRL")!,
            headers: [:],
            body: []
        )
        do {
            _ = try await transport.send(request)
            XCTFail("a plain HTTP request was sent")
        } catch {
            XCTAssertEqual(error as? TransportError, .notHTTP)
        }
        XCTAssertTrue(StubStore.shared.requests().isEmpty, "the stub saw a refused HTTP request")
    }

    func testRefusesRedirect() async throws {
        StubStore.shared.reset { _ in
            StubStore.Reply(
                status: 302,
                headers: ["Location": "https://api.tailscale.com/api/v2/elsewhere"],
                body: []
            )
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        do {
            _ = try await transport.send(try makeRequest(path: "/api/v2/oauth/token"))
            XCTFail("a redirect was followed")
        } catch {
            XCTAssertEqual(error as? TransportError, .redirectRefused)
        }
        XCTAssertEqual(
            StubStore.shared.requests().count,
            1,
            "the transport asked the stub for the redirect target"
        )
    }

    func testRefusesOversizeBody() async throws {
        let oversize = URLSessionTransport.maxResponseBytes + 1
        StubStore.shared.reset { _ in
            StubStore.Reply(
                status: 200,
                headers: [:],
                body: [UInt8](repeating: 0x20, count: oversize)
            )
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        do {
            _ = try await transport.send(try makeRequest(path: "/api/v2/device/nAAAA11CNTRL"))
            XCTFail("a body over 1 MiB was accepted")
        } catch {
            XCTAssertEqual(error as? TransportError, .tooLarge)
        }
    }

    func testNoCookiesStored() async throws {
        StubStore.shared.reset { _ in
            StubStore.Reply(
                status: 200,
                headers: ["Set-Cookie": "session=EXAMPLE-not-a-real-cookie; Path=/"],
                body: []
            )
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let request = try makeRequest(path: "/api/v2/oauth/token")
        _ = try await transport.send(request)
        _ = try await transport.send(request)
        let seen = StubStore.shared.requests()
        XCTAssertEqual(seen.count, 2)
        XCTAssertNil(
            seen[1].value(forHTTPHeaderField: "Cookie"),
            "the transport stored a cookie from the first answer and sent it back"
        )
    }

    func testTimeoutIsFifteenSeconds() throws {
        XCTAssertEqual(URLSessionTransport.timeout, 15)
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        XCTAssertEqual(transport.requestTimeout, 15)
    }
}
