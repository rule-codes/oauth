public import IETF_RFC_3986
public import IETF_RFC_6749
public import IETF_RFC_7636

extension OAuth {
    // UNFROZEN: an attempt may gain parts of a later grant
    public struct Attempt: Hashable, Sendable {
        public let address: IETF.RFC.`3986`.URI
        public let redirect: IETF.RFC.`3986`.URI
        public let state: OAuth.Hidden<IETF.RFC.`6749`.State>
        public let verifier: OAuth.Hidden<IETF.RFC.`7636`.Code.Verifier>
        public let scope: IETF.RFC.`6749`.Scope?

        public init(
            address: IETF.RFC.`3986`.URI,
            redirect: IETF.RFC.`3986`.URI,
            state: OAuth.Hidden<IETF.RFC.`6749`.State>,
            verifier: OAuth.Hidden<IETF.RFC.`7636`.Code.Verifier>,
            scope: IETF.RFC.`6749`.Scope? = nil
        ) {
            self.address = address
            self.redirect = redirect
            self.state = state
            self.verifier = verifier
            self.scope = scope
        }
    }
}
