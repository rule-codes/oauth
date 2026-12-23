import Byte
public import Clock_Concurrency
public import HTTP
public import HTTP_Client
public import IETF_RFC_3986
public import IETF_RFC_6749
public import IETF_RFC_7591
import IETF_RFC_7636
import IETF_RFC_8414
import IETF_RFC_8628
public import IETF_RFC_8707
import IETF_RFC_9110
public import IETF_RFC_9207
import Secret

extension OAuth {
    // UNFROZEN: a server may gain capabilities
    public struct Server: Sendable {
        public let metadata: Metadata
        public let resources: [IETF.RFC.`8707`.Resource]
        let client: HTTP.Client
        let wall: Clock.Wall

        public init(
            _ metadata: Metadata,
            resources: [IETF.RFC.`8707`.Resource] = [],
            over client: HTTP.Client,
            wall: Clock.Wall
        ) {
            self.metadata = metadata
            self.resources = resources
            self.client = client
            self.wall = wall
        }
    }
}

extension OAuth.Server {
    public init(
        at issuer: IETF.RFC.`9207`.Issuer,
        resources: [IETF.RFC.`8707`.Resource] = [],
        over client: HTTP.Client,
        wall: Clock.Wall
    ) async throws(OAuth.Error) {
        var missing = IETF.RFC.`9110`.Status.notFound
        for location in try Self.locations(of: issuer) {
            let response = try await client.document(at: location)
            guard response.status == .ok else {
                missing = response.status
                continue
            }
            let metadata = try Metadata(decoding: response.content ?? [], from: issuer)
            self.init(metadata, resources: resources, over: client, wall: wall)
            return
        }
        throw .status(missing)
    }

    static func locations(of issuer: IETF.RFC.`9207`.Issuer) throws(OAuth.Error) -> [OAuth.Endpoint] {
        let name = issuer.uri.value
        let openID = "openid-configuration"
        let texts: [String]
        do throws(IETF.RFC.`8414`.Error) {
            let first = try IETF.RFC.`8414`.Metadata.location(of: name)
            let second = try IETF.RFC.`8414`.Metadata.location(of: name, suffix: openID)
            let third = (name.hasSuffix("/") ? String(name.dropLast()) : name) + "/.well-known/" + openID
            texts = second == third ? [first, second] : [first, second, third]
        } catch {
            throw .metadata(error)
        }
        return try texts.map { text throws(OAuth.Error) in try OAuth.Endpoint(reading: text) }
    }
}

extension OAuth.Server {
    func answer(
        to body: String,
        at endpoint: OAuth.Endpoint,
        as client: OAuth.Client
    ) async throws(OAuth.Error) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
        try await self.client.answer(
            to: Array(body.utf8),
            type: IETF.RFC.`6749`.Token.Request.contentType,
            at: endpoint,
            authorization: client.authorization
        )
    }

    var extensions: [IETF.RFC.`6749`.Parameter] { resources.map(\.parameter) }
}

extension OAuth.Server {
    public func register(_ metadata: IETF.RFC.`7591`.Metadata) async throws(OAuth.Error) -> OAuth.Client {
        guard let endpoint = self.metadata.registration else { throw .absent(.registration) }
        let response = try await client.answer(to: metadata.encoded(), type: "application/json", at: endpoint)
        let bytes = (response.content ?? []).map(\.bitPattern)
        guard response.status.isSuccessful else {
            let refusal: IETF.RFC.`7591`.Refusal
            do throws(IETF.RFC.`7591`.Error) {
                refusal = try IETF.RFC.`7591`.Refusal(decoding: bytes)
            } catch {
                throw .status(response.status)
            }
            throw .unregistered(refusal)
        }
        let information: IETF.RFC.`7591`.Information
        do throws(IETF.RFC.`7591`.Error) {
            information = try IETF.RFC.`7591`.Information(decoding: bytes)
        } catch {
            throw .registration(error)
        }
        return try OAuth.Client(information)
    }
}

extension OAuth.Server {
    public func attempt(
        as client: OAuth.Client,
        redirect: IETF.RFC.`3986`.URI,
        scope: IETF.RFC.`6749`.Scope? = nil,
        extensions: [IETF.RFC.`6749`.Parameter] = [],
        using generator: inout some RandomNumberGenerator
    ) throws(OAuth.Error) -> OAuth.Attempt {
        guard let endpoint = metadata.authorization else { throw .absent(.authorization) }
        guard metadata.proves else { throw .unproven }
        if redirect.isHTTP { _ = try OAuth.Endpoint(redirect) }
        let state = Secret(using: &generator).encoded
        let verifier = Secret(using: &generator).encoded
        return try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            let state = try IETF.RFC.`6749`.State(state)
            let verifier = try IETF.RFC.`7636`.Code.Verifier(verifier)
            let request = try IETF.RFC.`7636`.Authorization.request(
                clientID: client.identifier,
                redirectURI: redirect,
                scope: scope,
                state: state,
                challenge: IETF.RFC.`7636`.Code.Challenge(verifier: verifier),
                extensions: self.extensions + extensions
            )
            return OAuth.Attempt(
                address: request.uri(endpoint: endpoint.address),
                redirect: redirect,
                state: OAuth.Hidden(state),
                verifier: OAuth.Hidden(verifier),
                scope: scope
            )
        }
    }
}

extension OAuth.Server {
    public func device(as client: OAuth.Client, scope: IETF.RFC.`6749`.Scope? = nil) async throws(OAuth.Error) -> OAuth.Device {
        guard let endpoint = metadata.device else { throw .absent(.device) }
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`8628`.Authorization.Request(clientID: client.named, scope: scope, extensions: extensions + client.proof).body
        }
        let asked = wall.now
        let response = try await answer(to: body, at: endpoint, as: client)
        let bytes = (response.content ?? []).map(\.bitPattern)
        if let refusal = OAuth.Server.refusal(in: bytes) { throw .refused(refusal) }
        guard response.status.isSuccessful else { throw .status(response.status) }
        let read = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`8628`.Authorization.Response(decoding: bytes)
        }
        return try OAuth.Device(read, asked: asked)
    }
}
