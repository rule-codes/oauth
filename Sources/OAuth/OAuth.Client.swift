public import IETF_RFC_6749
public import IETF_RFC_7591
public import Time

extension OAuth {
    // UNFROZEN: a client may gain other ways to prove who it is
    public struct Client: Hashable, Sendable {
        public let identifier: IETF.RFC.`6749`.Client.Identifier
        public let authentication: Authentication
        public let expires: Time.Instant?

        public init(
            _ identifier: IETF.RFC.`6749`.Client.Identifier,
            authentication: Authentication = .none,
            expires: Time.Instant? = nil
        ) {
            self.identifier = identifier
            self.authentication = authentication
            self.expires = expires
        }
    }
}

extension OAuth.Client {
    public init(_ information: IETF.RFC.`7591`.Information) throws(OAuth.Error) {
        let method = information.metadata.effective.authMethod
        guard let secret = information.secret, method != "none" else {
            guard information.secret != nil || method == "none" || information.metadata.tokenEndpointAuthMethod == nil else {
                throw .authentication(method)
            }
            self.init(information.identifier)
            return
        }
        let hidden: OAuth.Hidden<IETF.RFC.`6749`.Client.Secret>
        do throws(IETF.RFC.`6749`.Error) {
            hidden = OAuth.Hidden(try IETF.RFC.`6749`.Client.Secret(secret.value))
        } catch {
            throw .message(error)
        }
        switch method {
        case "client_secret_basic": self.init(information.identifier, authentication: .basic(hidden), expires: secret.expiry)
        case "client_secret_post": self.init(information.identifier, authentication: .post(hidden), expires: secret.expiry)
        default: throw .authentication(method)
        }
    }
}

extension OAuth.Client {
    var named: IETF.RFC.`6749`.Client.Identifier? {
        if case .basic = authentication { nil } else { identifier }
    }

    var proof: [IETF.RFC.`6749`.Parameter] {
        guard case .post(let secret) = authentication else { return [] }
        return password(secret).parameters.filter { $0.name != "client_id" }
    }

    var authorization: String? {
        guard case .basic(let secret) = authentication else { return nil }
        return password(secret).authorizationHeaderValue()
    }

    private func password(_ secret: OAuth.Hidden<IETF.RFC.`6749`.Client.Secret>) -> IETF.RFC.`6749`.Client.Password {
        IETF.RFC.`6749`.Client.Password(identifier: identifier, secret: secret.value)
    }
}
