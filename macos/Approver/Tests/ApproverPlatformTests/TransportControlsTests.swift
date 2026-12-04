// Round 7 controls for the API cluster, Transport half. Each test fails when
// the safeguard it names is removed (see the planted-removal record in the
// round 7 report). A1: every HTTP request the helper builds carries an
// explicit timeout, and URLSessionTransport is the only HTTP client in
// Sources. The session-level timeouts are pinned by TransportTests
// (testSessionKeepsNoCookiesCacheOrCredentials and testTimeoutIsFifteenSeconds);
// this file pins the other half, the timeout on the request itself, and the
// claim that no second client exists. No test here opens a socket: the
// URLProtocol stub answers in process.

import ApproverCore
import Foundation
import XCTest

@testable import ApproverPlatform

/// CtlRequestStore keeps what the stub saw: the request as URLSession hands
/// it to a protocol, with the timeout the transport gave it.
private final class CtlRequestStore: @unchecked Sendable {
    static let shared = CtlRequestStore()

    private let lock = NSLock()
    private var seen: [URLRequest] = []

    func reset() {
        lock.lock()
        defer { lock.unlock() }
        seen = []
    }

    func record(_ request: URLRequest) {
        lock.lock()
        defer { lock.unlock() }
        seen.append(request)
    }

    func requests() -> [URLRequest] {
        lock.lock()
        defer { lock.unlock() }
        return seen
    }
}

/// Answers every request with an empty 200 and records it. It never opens a
/// socket.
private final class CtlTimeoutStub: URLProtocol {
    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        CtlRequestStore.shared.record(request)
        guard let url = request.url,
              let response = HTTPURLResponse(
                  url: url,
                  statusCode: 200,
                  httpVersion: "HTTP/1.1",
                  headerFields: [:]
              ) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}
}

final class TransportControlsTests: XCTestCase {
    // A1, request half: the URLRequest the transport builds carries the
    // fifteen-second bound itself, for the token request (POST) and the reads
    // and writes the client sends. A request left at URLRequest's default is
    // sixty seconds, whatever the configuration says.
    func testA1EveryRequestCarriesTheFifteenSecondBound() async throws {
        CtlRequestStore.shared.reset()
        let transport = URLSessionTransport(protocolClasses: [CtlTimeoutStub.self])
        let paths: [(String, String)] = [
            ("POST", "/api/v2/oauth/token"),
            ("GET", "/api/v2/device/nAAAA11CNTRL"),
            ("POST", "/api/v2/device/nAAAA11CNTRL/tags"),
        ]
        for (method, path) in paths {
            guard let url = URL(string: "https://api.tailscale.com" + path) else {
                XCTFail("the test URL for \(path) did not build")
                return
            }
            let response = try await transport.send(
                HTTPRequest(method: method, url: url, headers: ["Accept": "application/json"], body: [])
            )
            XCTAssertEqual(response.status, 200)
        }
        let seen = CtlRequestStore.shared.requests()
        XCTAssertEqual(seen.map { $0.httpMethod ?? "" }, paths.map(\.0), "the stub did not see all three requests")
        for request in seen {
            let target = (request.httpMethod ?? "") + " " + (request.url?.path ?? "")
            XCTAssertEqual(
                request.timeoutInterval,
                URLSessionTransport.timeout,
                "\(target) left the helper without the transport's timeout"
            )
        }
        XCTAssertEqual(URLSessionTransport.timeout, 15, "the transport's bound is not fifteen seconds")
    }

    /// sourcesDirectory finds macos/Approver/Sources from this file, so the
    /// scan reads the code the package builds. The test target sits at
    /// macos/Approver/Tests/<target>/<file>.
    private func sourcesDirectory() -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("Sources", isDirectory: true)
    }

    private func swiftFiles(under directory: URL) -> [URL] {
        guard let walker = FileManager.default.enumerator(
            at: directory,
            includingPropertiesForKeys: nil
        ) else {
            return []
        }
        return walker.compactMap { $0 as? URL }.filter { $0.pathExtension == "swift" }
    }

    /// code is the file's text without the lines that are only a comment, so a
    /// sentence that names URLSession is not read as a client.
    private func code(of file: URL) throws -> String {
        try String(contentsOf: file, encoding: .utf8)
            .split(separator: "\n", omittingEmptySubsequences: false)
            .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("//") }
            .joined(separator: "\n")
    }

    // A1, client half: Sources holds one HTTP client. Any other file that
    // names URLSession, URLRequest, a URLSession configuration, NSURLConnection
    // or a Network.framework connection is a client this control has not
    // seen, with no timeout asserted. The scan names the files it read.
    func testA1URLSessionTransportIsTheOnlyHTTPClientInSources() throws {
        let sources = sourcesDirectory()
        let files = swiftFiles(under: sources)
        XCTAssertGreaterThan(files.count, 30, "the scan found no Sources at \(sources.path)")
        let transport = sources.appendingPathComponent("ApproverPlatform/Transport.swift")
        XCTAssertTrue(files.contains(transport), "the scan did not find ApproverPlatform/Transport.swift")

        let tokens = try NSRegularExpression(
            pattern: #"\b(URLSession|URLSessionConfiguration|URLRequest|NSURLConnection|NWConnection)\b"#
        )
        var strays: [String] = []
        for file in files where file != transport {
            let text = try code(of: file)
            let range = NSRange(text.startIndex..., in: text)
            if tokens.firstMatch(in: text, range: range) != nil {
                strays.append(file.path.replacingOccurrences(of: sources.path + "/", with: ""))
            }
        }
        XCTAssertEqual(strays, [], "an HTTP client outside Transport.swift has no asserted timeout")

        // Inside Transport.swift there is one session and one request builder,
        // the two this file and TransportTests pin.
        let text = try code(of: transport)
        let sessions = text.components(separatedBy: "URLSession(").count - 1
        let requests = text.components(separatedBy: "URLRequest(").count - 1
        XCTAssertEqual(sessions, 1, "Transport.swift builds \(sessions) sessions, not one")
        XCTAssertEqual(requests, 1, "Transport.swift builds \(requests) requests, not one")
    }
}
