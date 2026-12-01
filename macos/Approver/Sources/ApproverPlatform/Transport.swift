// The only transport the helper has (rulings R12 and S11). It speaks HTTPS to
// the pinned host and nowhere else, refuses redirects rather than following
// them, keeps no cookies, cache or credentials, and refuses an answer larger
// than 1 MiB. A test injects a URLProtocol stub, so no test touches a network.

import ApproverCore
import Foundation

/// Why the transport refused a request or an answer.
public enum TransportError: Error, Equatable {
    case hostNotAllowed
    case redirectRefused
    case tooLarge
    case notHTTP
}

/// URLSession with an ephemeral configuration, a 15-second request timeout and
/// a delegate that refuses every redirect.
public final class URLSessionTransport: Transport, @unchecked Sendable {
    /// The largest response body the helper will hold.
    public static let maxResponseBytes = 1 << 20
    /// How long one request may take.
    public static let timeout: TimeInterval = 15

    private let session: URLSession
    private let redirects = RedirectRefuser()

    public convenience init() {
        self.init(configuration: Self.ephemeralConfiguration())
    }

    /// init(protocolClasses:) is for tests: the injected URLProtocol answers
    /// every request in process, and a refused request never reaches it.
    convenience init(protocolClasses: [AnyClass]) {
        let configuration = Self.ephemeralConfiguration()
        configuration.protocolClasses = protocolClasses
        self.init(configuration: configuration)
    }

    private init(configuration: URLSessionConfiguration) {
        // The session keeps the delegate alive; the property keeps it visible
        // for the life of the transport.
        session = URLSession(
            configuration: configuration,
            delegate: redirects,
            delegateQueue: nil
        )
    }

    deinit {
        session.invalidateAndCancel()
    }

    /// requestTimeout is the value the session actually applies, so a test can
    /// pin the deadline and not only the constant.
    var requestTimeout: TimeInterval {
        session.configuration.timeoutIntervalForRequest
    }

    /// send performs one request against the pinned host. A URL that is not
    /// https, names another host, another port or user info is refused before
    /// the session sees it; a 3xx answer is refused even if the delegate could
    /// not stop the redirect.
    public func send(_ request: HTTPRequest) async throws -> HTTPResponse {
        guard request.url.scheme == "https" else { throw TransportError.notHTTP }
        guard request.url.host == TailscaleClient.host else { throw TransportError.hostNotAllowed }
        guard request.url.port == nil || request.url.port == 443 else {
            throw TransportError.hostNotAllowed
        }
        guard request.url.user == nil, request.url.password == nil else {
            throw TransportError.hostNotAllowed
        }

        var urlRequest = URLRequest(
            url: request.url,
            cachePolicy: .reloadIgnoringLocalCacheData,
            timeoutInterval: Self.timeout
        )
        urlRequest.httpMethod = request.method
        urlRequest.httpBody = request.body.isEmpty ? nil : Data(request.body)
        for (name, value) in request.headers {
            urlRequest.setValue(value, forHTTPHeaderField: name)
        }

        // The body is read while it streams (review 3, I2): a 4 MiB answer
        // must not be held in memory before the cap is checked. The length
        // the answer declares is refused before the first byte, and the
        // accumulated bytes are checked before every append.
        let stream: URLSession.AsyncBytes
        let answer: URLResponse
        (stream, answer) = try await session.bytes(for: urlRequest)
        guard let http = answer as? HTTPURLResponse else {
            stream.task.cancel()
            throw TransportError.notHTTP
        }
        if (300..<400).contains(http.statusCode) {
            stream.task.cancel()
            throw TransportError.redirectRefused
        }
        if http.expectedContentLength > Int64(Self.maxResponseBytes) {
            stream.task.cancel()
            throw TransportError.tooLarge
        }
        var data = Data()
        if http.expectedContentLength > 0 {
            data.reserveCapacity(
                Int(min(http.expectedContentLength, Int64(Self.maxResponseBytes)))
            )
        }
        for try await byte in stream {
            guard data.count < Self.maxResponseBytes else {
                stream.task.cancel()
                throw TransportError.tooLarge
            }
            data.append(byte)
        }

        var headers: [String: String] = [:]
        for (name, value) in http.allHeaderFields {
            if let name = name as? String, let value = value as? String {
                headers[name] = value
            }
        }
        return HTTPResponse(status: http.statusCode, headers: headers, body: Array(data))
    }

    static func ephemeralConfiguration() -> URLSessionConfiguration {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = timeout
        configuration.timeoutIntervalForResource = timeout
        configuration.httpCookieStorage = nil
        configuration.httpCookieAcceptPolicy = .never
        configuration.httpShouldSetCookies = false
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        return configuration
    }
}

/// Refuses every redirect: the task completes with the 3xx answer, which send
/// maps to redirectRefused.
private final class RedirectRefuser: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}
