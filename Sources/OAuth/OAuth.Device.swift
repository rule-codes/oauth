public import IETF_RFC_3986
public import IETF_RFC_8628
public import Time

extension OAuth {
    // UNFROZEN: a device answer may gain fields
    public struct Device: Hashable, Sendable {
        public let code: OAuth.Hidden<IETF.RFC.`8628`.Device.Code>
        public let user: IETF.RFC.`8628`.User.Code
        public let verification: IETF.RFC.`3986`.URI
        public let complete: IETF.RFC.`3986`.URI?
        public let expires: Time.Instant
        public let interval: Duration

        public init(
            code: OAuth.Hidden<IETF.RFC.`8628`.Device.Code>,
            user: IETF.RFC.`8628`.User.Code,
            verification: IETF.RFC.`3986`.URI,
            complete: IETF.RFC.`3986`.URI? = nil,
            expires: Time.Instant,
            interval: Duration
        ) {
            self.code = code
            self.user = user
            self.verification = verification
            self.complete = complete
            self.expires = expires
            self.interval = interval
        }
    }
}

extension OAuth.Device {
    init(_ response: IETF.RFC.`8628`.Authorization.Response, asked: Time.Instant) throws(OAuth.Error) {
        self.init(
            code: OAuth.Hidden(response.device),
            user: response.user,
            verification: try OAuth.Endpoint(response.verification).address,
            complete: try response.complete.map { address throws(OAuth.Error) in try OAuth.Endpoint(address).address },
            expires: try asked.end(of: response.expiresIn),
            interval: max(response.interval, .seconds(1))
        )
    }
}
