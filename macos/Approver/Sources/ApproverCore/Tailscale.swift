// The write client's HTTP layer (ruling R12). Every request is built inside
// this type, on the one pinned host; the transport is injected so tests never
// touch a network, and a base URL is not a parameter, so no test can point the
// client elsewhere. Redirects are refused rather than followed.

import Foundation

/// One HTTP request the client builds.
public struct HTTPRequest: Equatable, Sendable {
    public let method: String
    public let url: URL
    public let headers: [String: String]
    public let body: [UInt8]

    public init(method: String, url: URL, headers: [String: String], body: [UInt8]) {
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
    }
}

/// One HTTP response a transport returns.
public struct HTTPResponse: Sendable {
    public let status: Int
    public let headers: [String: String]
    public let body: [UInt8]

    public init(status: Int, headers: [String: String], body: [UInt8]) {
        self.status = status
        self.headers = headers
        self.body = body
    }
}

/// Where requests go. S2 supplies URLSession with redirects refused; tests
/// supply a recording fake.
public protocol Transport: Sendable {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse
}

/// Why the write client refused an answer. A request it will not build is
/// refusedRequest, and nothing reaches the transport.
public enum TailscaleError: Error, Equatable {
    case refusedRequest(String)
    case redirect
    case status(Int)
    case badBody
}

/// The pinned write client: the OAuth token request, one device read and one
/// tag write, and nothing else (R12).
public struct TailscaleClient: Sendable {
    /// The only host any request may name (R12).
    public static let host = "api.tailscale.com"

    private static let oauthScope = "devices:core"

    private let transport: Transport

    public init(transport: Transport) {
        self.transport = transport
    }

    /// token asks for a devices:core token for the client and its tags. The
    /// form is client_id, client_secret, scope and the space-joined tags.
    public func token(clientID: String, secret: String, tags: [String]) async throws -> String {
        let form = [
            "client_id=" + Self.formEncode(clientID),
            "client_secret=" + Self.formEncode(secret),
            "scope=" + Self.formEncode(Self.oauthScope),
            "tags=" + Self.formEncode(tags.joined(separator: " ")),
        ].joined(separator: "&")
        let request = HTTPRequest(
            method: "POST",
            url: try Self.url(path: "/api/v2/oauth/token"),
            headers: [
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            ],
            body: Array(form.utf8)
        )
        let response = try await transport.send(request)
        try Self.check(response)
        return try Self.accessToken(from: response.body)
    }

    /// device reads the facts the key-class decision uses (R8). The ID must be
    /// a node ID before it may become part of a path.
    public func device(_ id: String, token: String) async throws -> Facts {
        guard Self.isDeviceID(id) else {
            throw TailscaleError.refusedRequest("the device ID is not a Tailscale node ID")
        }
        let request = HTTPRequest(
            method: "GET",
            url: try Self.url(path: "/api/v2/device/" + id, query: "fields=default"),
            headers: [
                "Accept": "application/json",
                "Authorization": "Bearer " + token,
            ],
            body: []
        )
        let response = try await transport.send(request)
        try Self.check(response)
        return try Self.facts(from: response.body, requestedID: id)
    }

    /// setTags sends the one tag write and returns the status. The ID is
    /// checked exactly as it is for a read.
    public func setTags(_ id: String, tags: [String], token: String) async throws -> Int {
        guard Self.isDeviceID(id) else {
            throw TailscaleError.refusedRequest("the device ID is not a Tailscale node ID")
        }
        let body = StrictJSON.canonical(.object([
            (key: "tags", value: .array(tags.map { .string($0) })),
        ]))
        let request = HTTPRequest(
            method: "POST",
            url: try Self.url(path: "/api/v2/device/" + id + "/tags"),
            headers: [
                "Accept": "application/json",
                "Authorization": "Bearer " + token,
                "Content-Type": "application/json",
            ],
            body: body
        )
        let response = try await transport.send(request)
        try Self.check(response)
        return response.status
    }

    private static func url(path: String, query: String? = nil) throws(TailscaleError) -> URL {
        var text = "https://" + host + path
        if let query {
            text += "?" + query
        }
        guard let url = URL(string: text), url.scheme == "https", url.host == host else {
            throw .refusedRequest("the client could not build a URL on its pinned host")
        }
        return url
    }

    private static func check(_ response: HTTPResponse) throws(TailscaleError) {
        if (300..<400).contains(response.status) {
            throw .redirect
        }
        guard (200..<300).contains(response.status) else {
            throw .status(response.status)
        }
    }

    private static func accessToken(from body: [UInt8]) throws(TailscaleError) -> String {
        let value: JSONValue
        do {
            value = try StrictJSON.parse(body)
        } catch {
            throw .badBody
        }
        guard case let .object(members) = value,
              let tokenValue = members.first(where: { $0.key == "access_token" })?.value,
              case let .string(token) = tokenValue,
              !token.isEmpty else {
            throw .badBody
        }
        return token
    }

    private static func facts(from body: [UInt8], requestedID: String) throws(TailscaleError) -> Facts {
        let value: JSONValue
        do {
            value = try StrictJSON.parse(body)
        } catch {
            throw .badBody
        }
        guard case let .object(members) = value else { throw .badBody }
        func member(_ name: String) -> JSONValue? {
            members.first(where: { $0.key == name })?.value
        }
        guard let idValue = member("id"), case let .string(id) = idValue, id == requestedID else {
            throw .badBody
        }
        guard let nameValue = member("name"), case let .string(name) = nameValue else {
            throw .badBody
        }
        var tags: [String] = []
        if let tagsValue = member("tags") {
            guard case let .array(items) = tagsValue else { throw .badBody }
            for item in items {
                guard case let .string(tag) = item else { throw .badBody }
                tags.append(tag)
            }
        }
        return Facts(currentTags: tags, userOwned: tags.isEmpty, deviceName: name, deviceID: id)
    }

    private static func isDeviceID(_ id: String) -> Bool {
        let bytes = Array(id.utf8)
        guard bytes.count >= 2, bytes[0] == 0x6E else { return false }
        return bytes.dropFirst().allSatisfy { byte in
            (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A) || (byte >= 0x30 && byte <= 0x39)
        }
    }

    private static func formEncode(_ text: String) -> String {
        let digits = Array("0123456789ABCDEF".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(text.utf8.count)
        for byte in text.utf8 {
            let unreserved = (byte >= 0x41 && byte <= 0x5A)
                || (byte >= 0x61 && byte <= 0x7A)
                || (byte >= 0x30 && byte <= 0x39)
                || byte == 0x2D || byte == 0x2E || byte == 0x5F || byte == 0x7E
            if unreserved {
                out.append(byte)
            } else {
                out.append(0x25)
                out.append(digits[Int(byte >> 4)])
                out.append(digits[Int(byte & 0x0F)])
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
