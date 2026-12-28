public import IETF_RFC_6749
public import IETF_RFC_6750
public import IETF_RFC_8259
import Product_Macro
public import Time

extension OAuth {
    // UNFROZEN: a token answer may gain fields
    @Memberwise
    public struct Token: Hashable, Sendable {
        public let access: OAuth.Hidden<IETF.RFC.`6750`.Bearer>
        @Default(nil)
        public let refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>?
        public let issued: Time.Instant
        @Default(nil)
        public let expires: Time.Instant?
        @Default(nil)
        public let scope: IETF.RFC.`6749`.Scope?
        @Default(OAuth.Hidden(IETF.RFC.`8259`.Object()))
        public let extensions: OAuth.Hidden<IETF.RFC.`8259`.Object>
        @Default(nil)
        public let renewable: Time.Instant?
    }
}

extension OAuth.Token {
    init(
        _ response: IETF.RFC.`6749`.Token.Response,
        asked: Time.Instant,
        scope: IETF.RFC.`6749`.Scope?,
        replacing refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>?,
        renewable: Time.Instant?
    ) throws(OAuth.Error) {
        guard response.tokenType == .bearer else { throw .kind(response.tokenType) }
        let bearer: IETF.RFC.`6750`.Bearer
        do throws(IETF.RFC.`6750`.Bearer.Error) {
            bearer = try IETF.RFC.`6750`.Bearer(token: response.accessToken.rawValue)
        } catch {
            throw .malformed
        }
        self.init(
            access: OAuth.Hidden(bearer),
            refresh: response.refreshToken.map { OAuth.Hidden($0) } ?? refresh,
            issued: asked,
            expires: try response.expiresIn.map { lifetime throws(OAuth.Error) in try asked.end(of: lifetime) },
            scope: response.scope ?? scope,
            extensions: OAuth.Hidden(response.extensions),
            renewable: try response.renewable(asked: asked) ?? (response.refreshToken.map { $0 == refresh?.value } ?? true ? renewable : nil)
        )
    }
}

extension IETF.RFC.`6749`.Token.Response {
    fileprivate func renewable(asked: Time.Instant) throws(OAuth.Error) -> Time.Instant? {
        guard let value = extensions["refresh_token_expires_in"], !value.isNull else { return nil }
        guard let seconds = value.number?.int64, seconds >= 0 else { throw .malformed }
        return try asked.end(of: .seconds(seconds))
    }
}

extension OAuth.Token {
    public func ends(within margin: Duration, at now: Time.Instant) -> Bool {
        guard let expires else { return false }
        return expires - now <= min(margin, (expires - issued) / 2)
    }
}
