public import Byte
public import IETF_RFC_7636
import IETF_RFC_8259
import IETF_RFC_8414
public import IETF_RFC_9207

extension OAuth.Server {
    // UNFROZEN: a server's metadata may gain endpoints
    public struct Metadata: Hashable, Sendable {
        public let issuer: IETF.RFC.`9207`.Issuer
        public let token: OAuth.Endpoint
        public let authorization: OAuth.Endpoint?
        public let registration: OAuth.Endpoint?
        public let device: OAuth.Endpoint?
        public let challenges: [String]
        public let absence: IETF.RFC.`9207`.Issuer.Absence

        public init(
            issuer: IETF.RFC.`9207`.Issuer,
            token: OAuth.Endpoint,
            authorization: OAuth.Endpoint? = nil,
            registration: OAuth.Endpoint? = nil,
            device: OAuth.Endpoint? = nil,
            challenges: [String] = [],
            absence: IETF.RFC.`9207`.Issuer.Absence = .allowed
        ) {
            self.issuer = issuer
            self.token = token
            self.authorization = authorization
            self.registration = registration
            self.device = device
            self.challenges = challenges
            self.absence = absence
        }
    }
}

extension OAuth.Server.Metadata {
    public init(decoding bytes: [Byte], from issuer: IETF.RFC.`9207`.Issuer) throws(OAuth.Error) {
        let value: IETF.RFC.`8259`.Value
        do throws(IETF.RFC.`8259`.Error) {
            value = try IETF.RFC.`8259`.Decode.parse(bytes)
        } catch {
            throw .metadata(.invalidJSON(error))
        }
        guard let object = value.object else { throw .metadata(.notAnObject) }
        let metadata: IETF.RFC.`8414`.Metadata
        do throws(IETF.RFC.`8414`.Error) {
            metadata = try IETF.RFC.`8414`.Metadata(json: object)
        } catch {
            throw .metadata(error)
        }
        guard metadata.issuer == issuer.uri.value else { throw .metadata(.issuerMismatch) }
        let endpoint = metadata.endpoint
        guard let token = endpoint.token else { throw .absent(.token) }
        self.init(
            issuer: issuer,
            token: try OAuth.Endpoint(reading: token),
            authorization: try endpoint.authorization.map { text throws(OAuth.Error) in try OAuth.Endpoint(reading: text) },
            registration: try endpoint.registration.map { text throws(OAuth.Error) in try OAuth.Endpoint(reading: text) },
            device: try object["device_authorization_endpoint"]?.string.map { text throws(OAuth.Error) in try OAuth.Endpoint(reading: text) },
            challenges: Array(metadata.challenge),
            absence: object["authorization_response_iss_parameter_supported"]?.bool == true ? .forbidden : .allowed
        )
    }
}

extension OAuth.Server.Metadata {
    var proves: Bool { challenges.isEmpty || challenges.contains(IETF.RFC.`7636`.Code.Challenge.Method.s256.description) }
}
