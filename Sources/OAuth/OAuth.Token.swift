public import IETF_RFC_6749
public import IETF_RFC_6750
public import Time

extension OAuth {
    // UNFROZEN: a token answer may gain fields
    public struct Token: Hashable, Sendable {
        public let access: OAuth.Hidden<IETF.RFC.`6750`.Bearer>
        public let refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>?
        public let issued: Time.Instant
        public let expires: Time.Instant?
        public let scope: IETF.RFC.`6749`.Scope?

        public init(
            access: OAuth.Hidden<IETF.RFC.`6750`.Bearer>,
            refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>? = nil,
            issued: Time.Instant,
            expires: Time.Instant? = nil,
            scope: IETF.RFC.`6749`.Scope? = nil
        ) {
            self.access = access
            self.refresh = refresh
            self.issued = issued
            self.expires = expires
            self.scope = scope
        }
    }
}

extension OAuth.Token {
    init(_ response: IETF.RFC.`6749`.Token.Response, asked: Time.Instant, scope: IETF.RFC.`6749`.Scope?, after old: OAuth.Token?) throws(OAuth.Error) {
        guard response.tokenType == .bearer else { throw .kind(response.tokenType) }
        let bearer: IETF.RFC.`6750`.Bearer
        do throws(IETF.RFC.`6750`.Bearer.Error) {
            bearer = try IETF.RFC.`6750`.Bearer(token: response.accessToken.rawValue)
        } catch {
            throw .malformed
        }
        self.init(
            access: OAuth.Hidden(bearer),
            refresh: response.refreshToken.map { OAuth.Hidden($0) } ?? old?.refresh,
            issued: asked,
            expires: try response.expiresIn.map { lifetime throws(OAuth.Error) in try asked.end(of: lifetime) },
            scope: response.scope ?? scope
        )
    }
}

extension OAuth.Token {
    public func ends(within margin: Duration, at now: Time.Instant) -> Bool {
        guard let expires else { return false }
        return expires - now <= min(margin, (expires - issued) / 2)
    }
}
