public import IETF_RFC_3986

extension OAuth {
    public struct Endpoint: Hashable, Sendable {
        public let address: IETF.RFC.`3986`.URI

        public init(_ address: IETF.RFC.`3986`.URI) throws(OAuth.Error) {
            guard let host = address.host, host != .registeredName(""), address.unheldPort == nil,
                address.userinfo == nil, address.fragment == nil,
                address.isHTTP, address.isSecure || host.isLoopback
            else { throw .insecure(address.host) }
            self.address = address
        }
    }
}

extension OAuth.Endpoint {
    init(reading text: String) throws(OAuth.Error) {
        let address: IETF.RFC.`3986`.URI
        do throws(IETF.RFC.`3986`.Error) {
            address = try IETF.RFC.`3986`.URI(text)
        } catch {
            throw .malformed
        }
        try self.init(address)
    }
}
