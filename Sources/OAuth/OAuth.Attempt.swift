public import IETF_RFC_3986
public import IETF_RFC_6749
public import IETF_RFC_7636
import Product_Macro

extension OAuth {
    // UNFROZEN: an attempt may gain parts of a later grant
    @Memberwise
    public struct Attempt: Hashable, Sendable {
        public let address: IETF.RFC.`3986`.URI
        public let redirect: IETF.RFC.`3986`.URI
        public let state: OAuth.Hidden<IETF.RFC.`6749`.State>
        public let verifier: OAuth.Hidden<IETF.RFC.`7636`.Code.Verifier>
        @Default(nil)
        public let scope: IETF.RFC.`6749`.Scope?
    }
}
