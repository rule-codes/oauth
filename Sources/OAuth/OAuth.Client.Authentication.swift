public import IETF_RFC_6749

extension OAuth.Client {
    // UNFROZEN: a list of ways to authenticate that will grow
    public enum Authentication: Hashable, Sendable {
        case none
        case basic(OAuth.Hidden<IETF.RFC.`6749`.Client.Secret>)
        case post(OAuth.Hidden<IETF.RFC.`6749`.Client.Secret>)
    }
}
