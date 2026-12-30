package import Byte
public import HTTP
public import HTTP_Client
import IETF_RFC_6750
public import IETF_RFC_9110

extension HTTP.Client {
    package func document(at endpoint: OAuth.Endpoint) async throws(OAuth.Error) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
        try await response(to: .get, at: endpoint)
    }

    func answer(
        to body: [UInt8],
        type: String,
        at endpoint: OAuth.Endpoint,
        authorization: String? = nil
    ) async throws(OAuth.Error) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
        var fields = [(IETF.RFC.`9110`.Field.Name.contentType, type)]
        if let authorization { fields.append((.authorization, authorization)) }
        return try await response(to: .post, at: endpoint, fields: fields, body: body.map { Byte(bitPattern: $0) })
    }

    private func response(
        to method: IETF.RFC.`9110`.Method,
        at endpoint: OAuth.Endpoint,
        fields: [(IETF.RFC.`9110`.Field.Name, String)] = [],
        body: [Byte]? = nil
    ) async throws(OAuth.Error) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
        var headers: IETF.RFC.`9110`.Message.Headers = [IETF.RFC.`9110`.Field(name: .accept, value: .init(unchecked: "application/json"))]
        for (name, text) in fields {
            headers.append(IETF.RFC.`9110`.Field(name: name, value: .init(unchecked: text)))
        }
        do throws(HTTP.Client.Error) {
            return try await send(
                IETF.RFC.`9110`.Message.Request(method: method, target: .resource(endpoint.address), headers: headers, content: body)
            )
        } catch {
            throw .client(error)
        }
    }
}

extension HTTP.Client {
    public func authorized<Store>(by credential: OAuth.Credential<Store>) -> Self {
        authorized(by: credential) { token throws(IETF.RFC.`9110`.Field.Error) in
            IETF.RFC.`9110`.Field(name: .authorization, value: try .init(token.access.value.authorizationHeaderValue()))
        }
    }

    public func authorized<Store>(
        by credential: OAuth.Credential<Store>,
        writing field: @escaping @Sendable (OAuth.Token) throws(IETF.RFC.`9110`.Field.Error) -> IETF.RFC.`9110`.Field
    ) -> Self {
        authorized(wrapping: { client in
            Self(
                send: { request throws(HTTP.Client.Error) in
                    try await credential.response(to: request, writing: field) { request throws(HTTP.Client.Error) in try await client.send(request) }
                },
                streaming: HTTP.Client.Streaming { request throws(HTTP.Client.Error) in
                    try await credential.response(to: request, writing: field) { request throws(HTTP.Client.Error) in try await client.stream(request) }
                }
            )
        })
    }
}
