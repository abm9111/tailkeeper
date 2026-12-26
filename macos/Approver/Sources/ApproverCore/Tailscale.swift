// The write client's HTTP layer (ruling R12). Every request is built inside
// this type, on the one pinned host; the transport is injected so tests never
// touch a network, and a base URL is not a parameter, so no test can point the
// client elsewhere. Redirects are refused rather than followed.

import Foundation

/// One HTTP request the client builds. Its description names only the method,
/// the pinned host and the path: headers and body can carry a bearer token.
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

extension HTTPRequest: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "\(Self.redactedMethod(method)) \(Self.redactedTarget(url))"
    }

    public var debugDescription: String {
        description
    }

    public var customMirror: Mirror {
        Mirror(
            self,
            children: [
                "method": Self.redactedMethod(method),
                "host": Self.redactedHost(url),
                "path": Self.redactedPath(url),
            ],
            displayStyle: .struct
        )
    }

    /// redactedTarget names the host and the path as they were written. The
    /// query, the user info and the fragment are never printed: a query can
    /// carry a token. The path keeps its percent escapes and is sanitised, so a
    /// decoded newline, carriage return, quote or bidi override cannot forge a
    /// log line or a string interpolation.
    private static func redactedTarget(_ url: URL) -> String {
        redactedHost(url) + redactedPath(url)
    }

    /// redactedMethod sanitises the method the same way the path is: every
    /// method this client builds is ASCII, but a description of a request it
    /// did not build must not be able to forge a log line either.
    private static func redactedMethod(_ method: String) -> String {
        Display.sanitise(method, limit: Display.maxReasonLength)
    }

    private static func redactedHost(_ url: URL) -> String {
        Display.sanitise(url.host ?? "", limit: Display.maxReasonLength)
    }

    private static func redactedPath(_ url: URL) -> String {
        Display.sanitise(url.path(percentEncoded: true), limit: Display.maxReasonLength)
    }
}

/// One HTTP response a transport returns. Its description names only the
/// status: headers and body can carry a token.
public struct HTTPResponse: Equatable, Sendable {
    public let status: Int
    public let headers: [String: String]
    public let body: [UInt8]

    public init(status: Int, headers: [String: String], body: [UInt8]) {
        self.status = status
        self.headers = headers
        self.body = body
    }
}

extension HTTPResponse: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
    public var description: String {
        "HTTP \(status)"
    }

    public var debugDescription: String {
        description
    }

    public var customMirror: Mirror {
        Mirror(self, children: ["status": status], displayStyle: .struct)
    }
}

/// Where requests go. S2 supplies URLSession with redirects refused; tests
/// supply a recording fake.
public protocol Transport: Sendable {
    func send(_ request: HTTPRequest) async throws -> HTTPResponse
}

/// Why the write client refused an answer. A request it will not build is
/// refusedRequest, and nothing reaches the transport. scopeMismatch is an
/// answer that arrived whole but whose scope is missing or is not exactly the
/// scope asked for (scopedToken): it is not a transport failure, and a token
/// that came with it is never returned.
public enum TailscaleError: Error, Equatable {
    case refusedRequest(String)
    case redirect
    case status(Int)
    case badBody
    case scopeMismatch
}

/// One token the endpoint granted (B7): the bearer value and the scope the
/// answer says it grants. A missing scope is nil, never "exactly what was
/// asked": setup refuses a grant whose scope it cannot read.
public struct TokenGrant: Equatable, Sendable {
    public let token: String
    public let scope: String?

    public init(token: String, scope: String?) {
        self.token = token
        self.scope = scope
    }
}

/// The pinned write client: the OAuth token request, one device read and one
/// tag write, and nothing else (R12).
public struct TailscaleClient: Sendable {
    /// The only host any request may name (R12).
    public static let host = "api.tailscale.com"
    /// The scope of the token fetched before the prompt: reading the facts the
    /// key-class decision needs, and nothing else.
    public static let readScope = "devices:core:read"
    /// The scope of the token fetched only after an approval: the one write.
    public static let writeScope = "devices:core"

    private static let maxBodyBytes = 1024 * 1024

    private let transport: Transport

    public init(transport: Transport) {
        self.transport = transport
    }

    /// token asks for one OAuth token and returns its bearer value without
    /// looking at the scope the answer reports. The approval session never
    /// calls it (round 9): it uses scopedToken. Only the request-shape tests
    /// still read the bare value.
    public func token(clientID: String, secret: String, scope: String, tags: [String]) async throws -> String {
        try await tokenGrant(clientID: clientID, secret: secret, scope: scope, tags: tags).token
    }

    /// scopedToken asks for one OAuth token and returns its bearer value only
    /// when the answer reports exactly the scope that was asked for (round 9):
    /// the read token and the write token an approval uses. Anything else, a
    /// wider scope, a narrower one, an empty one or no scope member at all
    /// (nil), throws scopeMismatch and the token is dropped, so a grant that
    /// is not the one requested is never used. The shape of a live token
    /// answer is unverified until slice 3's live item 6; until then a grant
    /// that does not name its scope fails closed here.
    public func scopedToken(clientID: String, secret: String, scope: String, tags: [String]) async throws -> String {
        let grant = try await tokenGrant(clientID: clientID, secret: secret, scope: scope, tags: tags)
        guard grant.scope == scope else { throw TailscaleError.scopeMismatch }
        return grant.token
    }

    /// scopeProbe asks the endpoint what the client itself may do: an OAuth
    /// client-credentials request with no scope member and no tags (review 2,
    /// I3). A narrowed request only proves what the caller asked for, so setup
    /// first reads this answer's scope member, which must name the client's own
    /// grant exactly. The answer shape of an un-narrowed request is unverified
    /// against the live endpoint until slice 3's live item 6; until then a
    /// missing scope member arrives as a nil scope and setup refuses it, which
    /// fails closed.
    public func scopeProbe(clientID: String, secret: String) async throws -> TokenGrant {
        try await tokenRequest(fields: [
            "grant_type=client_credentials",
            "client_id=" + Self.formEncode(clientID),
            "client_secret=" + Self.formEncode(secret),
        ])
    }

    /// tokenGrant asks for one OAuth token and keeps the scope the answer
    /// reports (B7). scope is readScope, which takes no tags and only reads, or
    /// writeScope, which carries tags only for setup's tag-ownership check and
    /// omits tags for approval-time writes so the token keeps the client's own
    /// owner tag. The body is application/x-www-form-urlencoded: space is "+",
    /// and "&", "=", "+" and "%" are escaped. A read scope with tags, or a
    /// scope this client does not know, is refused before anything is sent.
    public func tokenGrant(
        clientID: String,
        secret: String,
        scope: String,
        tags: [String]
    ) async throws -> TokenGrant {
        guard scope == Self.readScope || scope == Self.writeScope else {
            throw TailscaleError.refusedRequest("the token scope is not one this client asks for")
        }
        guard scope != Self.readScope || tags.isEmpty else {
            throw TailscaleError.refusedRequest("a read token takes no tags")
        }
        var fields = [
            "grant_type=client_credentials",
            "client_id=" + Self.formEncode(clientID),
            "client_secret=" + Self.formEncode(secret),
            "scope=" + Self.formEncode(scope),
        ]
        if !tags.isEmpty {
            fields.append("tags=" + Self.formEncode(tags.joined(separator: " ")))
        }
        return try await tokenRequest(fields: fields)
    }

    /// tokenRequest posts one OAuth client-credentials request and reads the
    /// grant out of the answer. Both token shapes build their fields where the
    /// scope rules live; this is the one place a token request is sent.
    private func tokenRequest(fields: [String]) async throws -> TokenGrant {
        let request = HTTPRequest(
            method: "POST",
            url: try Self.url(path: "/api/v2/oauth/token"),
            headers: [
                "Accept": "application/json",
                "Content-Type": "application/x-www-form-urlencoded",
            ],
            body: Array(fields.joined(separator: "&").utf8)
        )
        let response = try await transport.send(request)
        try Self.check(response)
        return try Self.grant(from: response.body)
    }

    /// device reads the facts the key-class decision uses (R8). The ID must be
    /// a node ID before it may become part of a path, and the answer must name
    /// that same node ID in nodeId and carry its user.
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
        guard response.body.count <= maxBodyBytes else { throw .badBody }
        if (300..<400).contains(response.status) {
            throw .redirect
        }
        guard (200..<300).contains(response.status) else {
            throw .status(response.status)
        }
    }

    /// grant reads the token answer: an access token that is not empty, and the
    /// optional scope member. A scope that is present but is not a string is a
    /// body this client refuses rather than one whose scope is unknown.
    private static func grant(from body: [UInt8]) throws(TailscaleError) -> TokenGrant {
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
        let scope: String?
        if let scopeValue = members.first(where: { $0.key == "scope" })?.value {
            guard case let .string(text) = scopeValue else { throw .badBody }
            scope = text
        } else {
            scope = nil
        }
        return TokenGrant(token: token, scope: scope)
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
        // nodeId is the Tailscale node ID; the legacy id is a different number
        // and matching it would accept an answer about another device.
        guard let nodeValue = member("nodeId"), case let .string(nodeID) = nodeValue,
              nodeID == requestedID else {
            throw .badBody
        }
        guard let nameValue = member("name"), case let .string(name) = nameValue else {
            throw .badBody
        }
        // A missing or non-string user is a malformed device answer.
        guard let userValue = member("user"), case .string = userValue else {
            throw .badBody
        }
        var tags: [String] = []
        if let tagsValue = member("tags"), tagsValue != .null {
            guard case let .array(items) = tagsValue else { throw .badBody }
            for item in items {
                guard case let .string(tag) = item else { throw .badBody }
                tags.append(tag)
            }
        }
        // A device carrying tags is already tag-owned even when Tailscale
        // reports the enrolling login in user; empty tags fail closed as
        // user-owned.
        return Facts(
            currentTags: tags,
            userOwned: tags.isEmpty,
            deviceName: name,
            deviceID: nodeID
        )
    }

    /// Go's nodeIDRE, ^n[A-Za-z0-9]{3,}CNTRL$, as a byte check.
    private static func isDeviceID(_ id: String) -> Bool {
        let suffix = Array("CNTRL".utf8)
        let bytes = Array(id.utf8)
        guard bytes.count >= 1 + 3 + suffix.count, bytes[0] == 0x6E else { return false }
        guard Array(bytes.suffix(suffix.count)) == suffix else { return false }
        for byte in bytes[1..<(bytes.count - suffix.count)] {
            let letter = (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A)
            let digit = byte >= 0x30 && byte <= 0x39
            guard letter || digit else { return false }
        }
        return true
    }

    /// formEncode writes one application/x-www-form-urlencoded value.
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
            } else if byte == 0x20 {
                out.append(0x2B)
            } else {
                out.append(0x25)
                out.append(digits[Int(byte >> 4)])
                out.append(digits[Int(byte & 0x0F)])
            }
        }
        return String(decoding: out, as: UTF8.self)
    }
}
