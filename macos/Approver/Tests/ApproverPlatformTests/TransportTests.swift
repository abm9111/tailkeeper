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

/// Answers with a plain URLResponse, which is not an HTTP answer at all.
private final class PlainURLProtocol: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        StubStore.shared.record(request)
        guard let url = request.url else {
            client?.urlProtocol(self, didFailWithError: StubTestError.badURL)
            return
        }
        let response = URLResponse(
            url: url,
            mimeType: "text/plain",
            expectedContentLength: 0,
            textEncodingName: nil
        )
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// A redirect as the URL loading system really delivers one: the protocol
/// calls wasRedirectedTo, then delivers the 3xx answer and finishes. The
/// session delegate decides whether the redirect is followed.
private final class RedirectURLProtocol: URLProtocol {
    static let originalPath = "/api/v2/oauth/token"
    static let targetPath = "/api/v2/elsewhere"

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        StubStore.shared.record(request)
        guard let url = request.url,
              let response = HTTPURLResponse(
                  url: url,
                  statusCode: 302,
                  httpVersion: "HTTP/1.1",
                  headerFields: ["Location": "https://api.tailscale.com" + Self.targetPath]
              ),
              let target = URL(string: "https://api.tailscale.com" + Self.targetPath) else {
            client?.urlProtocol(self, didFailWithError: StubTestError.badURL)
            return
        }
        client?.urlProtocol(
            self,
            wasRedirectedTo: URLRequest(url: target),
            redirectResponse: response
        )
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

/// What the streaming stub produced and whether it was stopped. One lock for
/// the producer thread, the loading system and the test.
private final class StreamingStore: @unchecked Sendable {
    static let shared = StreamingStore()

    private let lock = NSLock()
    private var sent = 0
    private var stops = 0

    func reset() {
        lock.lock()
        defer { lock.unlock() }
        sent = 0
        stops = 0
    }

    func recordSent() {
        lock.lock()
        defer { lock.unlock() }
        sent += 1
    }

    func recordStop() {
        lock.lock()
        defer { lock.unlock() }
        stops += 1
    }

    func sentChunks() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return sent
    }

    func stopCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return stops
    }
}

/// Produces 4 MiB in 4 KiB chunks, one millisecond apart, until it finishes
/// or the loading system stops it. A transport that holds the whole body
/// before checking the cap reads every chunk; one that streams stops at 1 MiB.
private final class StreamingURLProtocol: URLProtocol {
    static let chunkSize = 4096
    static let chunkCount = 1024

    private var driver: StreamDriver?

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        StubStore.shared.record(request)
        guard let url = request.url,
              let response = HTTPURLResponse(
                  url: url,
                  statusCode: 200,
                  httpVersion: "HTTP/1.1",
                  headerFields: ["Content-Length": String(Self.chunkSize * Self.chunkCount)]
              ) else {
            client?.urlProtocol(self, didFailWithError: StubTestError.badURL)
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        let driver = StreamDriver(client: client, source: self)
        self.driver = driver
        Thread.detachNewThread { driver.run() }
    }

    override func stopLoading() {
        driver?.stop()
    }
}

/// Produces the stream on its own thread and stops when the loading system
/// cancels the task. It holds the non-Sendable client and source behind this
/// unchecked conformance so the thread closure captures only a Sendable
/// value; every mutable field is under one lock.
private final class StreamDriver: @unchecked Sendable {
    private let client: URLProtocolClient?
    private let source: URLProtocol
    private let lock = NSLock()
    private var stopped = false

    init(client: URLProtocolClient?, source: URLProtocol) {
        self.client = client
        self.source = source
    }

    func run() {
        var index = 0
        while index < StreamingURLProtocol.chunkCount {
            guard !isStopped() else { return }
            client?.urlProtocol(
                source,
                didLoad: Data(repeating: 0x20, count: StreamingURLProtocol.chunkSize)
            )
            StreamingStore.shared.recordSent()
            index += 1
            usleep(1000)
        }
        client?.urlProtocolDidFinishLoading(source)
    }

    func stop() {
        lock.lock()
        stopped = true
        lock.unlock()
        StreamingStore.shared.recordStop()
    }

    private func isStopped() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }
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
        StreamingStore.shared.reset()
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

    func testRefusesLookalikeHosts() async throws {
        StubStore.shared.reset { _ in
            StubStore.Reply(status: 200, headers: [:], body: [])
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let refused = [
            "https://api.tailscale.com.evil.example/api/v2/oauth/token",
            "https://evilapi.tailscale.com/api/v2/oauth/token",
            "https://api.tailscale.com.attacker.example/api/v2/oauth/token",
            "https://api.tailscale.co/api/v2/oauth/token",
            "https://api.tailscale.com./api/v2/oauth/token",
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
        XCTAssertTrue(StubStore.shared.requests().isEmpty, "a lookalike host reached the stub")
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
        let transport = URLSessionTransport(protocolClasses: [RedirectURLProtocol.self])
        do {
            _ = try await transport.send(try makeRequest(path: RedirectURLProtocol.originalPath))
            XCTFail("a redirect was followed")
        } catch {
            XCTAssertEqual(error as? TransportError, .redirectRefused)
        }
        let seen = StubStore.shared.requests()
        XCTAssertEqual(seen.count, 1, "the transport asked the stub for the redirect target")
        XCTAssertEqual(seen[0].url?.path(), RedirectURLProtocol.originalPath)
        for request in seen {
            XCTAssertNotEqual(
                request.url?.path(),
                RedirectURLProtocol.targetPath,
                "the redirect delegate let the target request through"
            )
        }
    }

    func testRefusesNonHTTPAnswer() async throws {
        let transport = URLSessionTransport(protocolClasses: [PlainURLProtocol.self])
        do {
            _ = try await transport.send(try makeRequest(path: "/api/v2/device/nAAAA11CNTRL"))
            XCTFail("a non-HTTP answer was accepted")
        } catch {
            XCTAssertEqual(error as? TransportError, .notHTTP)
        }
        XCTAssertEqual(StubStore.shared.requests().count, 1)
    }

    func testAcceptsExactlyOneMiB() async throws {
        let exact = URLSessionTransport.maxResponseBytes
        StubStore.shared.reset { _ in
            StubStore.Reply(
                status: 200,
                headers: [:],
                body: [UInt8](repeating: 0x20, count: exact)
            )
        }
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        let response = try await transport.send(try makeRequest(path: "/api/v2/device/nAAAA11CNTRL"))
        XCTAssertEqual(response.body.count, exact)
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

    func testRefusesOversizeStreamBeforeReadingItAll() async throws {
        let transport = URLSessionTransport(protocolClasses: [StreamingURLProtocol.self])
        do {
            _ = try await transport.send(try makeRequest(path: "/api/v2/device/nAAAA11CNTRL"))
            XCTFail("a 4 MiB stream was accepted")
        } catch {
            XCTAssertEqual(error as? TransportError, .tooLarge)
        }
        let deadline = Date().addingTimeInterval(2)
        while StreamingStore.shared.stopCount() == 0
            && StreamingStore.shared.sentChunks() < StreamingURLProtocol.chunkCount
            && Date() < deadline {
            try await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertLessThan(
            StreamingStore.shared.sentChunks(),
            StreamingURLProtocol.chunkCount,
            "the transport read the whole stream before the cap"
        )
        XCTAssertGreaterThan(StreamingStore.shared.stopCount(), 0, "the stream was not stopped")
    }

    func testSessionKeepsNoCookiesCacheOrCredentials() {
        let configuration = URLSessionTransport.ephemeralConfiguration()
        XCTAssertNil(configuration.httpCookieStorage, "the session can store cookies")
        XCTAssertEqual(configuration.httpCookieAcceptPolicy, .never)
        XCTAssertFalse(configuration.httpShouldSetCookies)
        XCTAssertNil(configuration.urlCache, "the session can cache responses")
        XCTAssertNil(configuration.urlCredentialStorage, "the session can store credentials")
        XCTAssertEqual(configuration.requestCachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertEqual(configuration.timeoutIntervalForRequest, 15)
        XCTAssertEqual(configuration.timeoutIntervalForResource, 15)
    }

    func testTimeoutIsFifteenSeconds() throws {
        XCTAssertEqual(URLSessionTransport.timeout, 15)
        let transport = URLSessionTransport(protocolClasses: [StubURLProtocol.self])
        XCTAssertEqual(transport.requestTimeout, 15)
    }
}
