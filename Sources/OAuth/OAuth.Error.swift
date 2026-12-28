public import HTTP
public import HTTP_Client
public import IETF_RFC_3986
public import IETF_RFC_6749
public import IETF_RFC_7591
public import IETF_RFC_8414
public import IETF_RFC_9110
public import IETF_RFC_9728

extension OAuth {
    // UNFROZEN: a list of failure kinds that will grow
    public enum Error: Swift.Error, Hashable {
        case insecure(IETF.RFC.`3986`.URI.Host?)
        case absent(OAuth.Endpoint.Role)
        case unproven
        case authentication(String)
        case state
        case issuer
        case forbidden(IETF.RFC.`6749`.Authorization.Error)
        case refused(IETF.RFC.`6749`.Token.Error)
        case unregistered(IETF.RFC.`7591`.Refusal)
        case kind(IETF.RFC.`6749`.Token.Kind)
        case ended
        case message(IETF.RFC.`6749`.Error)
        case metadata(IETF.RFC.`8414`.Error)
        case resource(IETF.RFC.`9728`.Error)
        case registration(IETF.RFC.`7591`.Error)
        case malformed
        case status(IETF.RFC.`9110`.Status)
        case store(OAuth.Store.Error)
        case client(HTTP.Client.Error)
        case interrupted
    }
}

extension OAuth.Error {
    public var needsConsent: Bool {
        switch self {
        case .ended: true
        case .refused(let refusal): refusal.code == .invalidGrant
        default: false
        }
    }
}
