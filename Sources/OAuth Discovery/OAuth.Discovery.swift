#if Discovery
    public import Byte
    public import Clock_Concurrency
    public import HTTP
    public import HTTP_Client
    public import HTTP_Client_Public
    public import IETF_RFC_3986
    import IETF_RFC_6749
    import IETF_RFC_8707
    public import IETF_RFC_9110
    import IETF_RFC_9207
    public import IETF_RFC_9728
    public import OAuth

    extension OAuth {
        // UNFROZEN: discovery may gain limits
        public struct Discovery: Sendable {
            let client: HTTP.Client
            let wall: Clock.Wall

            public init(over client: HTTP.Client.Public, wall: Clock.Wall) {
                self.wall = wall
                self.client = HTTP.Client { request throws(HTTP.Client.Error) in
                    do throws(HTTP.Client.Public.Error) {
                        return try await client.send(request)
                    } catch {
                        switch error {
                        case .client(let error): throw error
                        case .malformed: throw .malformed
                        default: throw .unreachable
                        }
                    }
                }
            }
        }
    }

    extension OAuth.Discovery {
        public func server(
            for address: IETF.RFC.`3986`.URI,
            refused response: IETF.RFC.`9110`.Message.Response<[Byte]>? = nil
        ) async throws(OAuth.Error) -> OAuth.Server {
            let resource = try await resource(at: address, refused: response)
            guard let issuer = resource.authorizationServers.first else { throw .absent(.server) }
            return try await server(issuer, for: resource)
        }

        public func resource(
            at address: IETF.RFC.`3986`.URI,
            refused response: IETF.RFC.`9110`.Message.Response<[Byte]>? = nil
        ) async throws(OAuth.Error) -> IETF.RFC.`9728`.Metadata {
            let location = try location(of: address, refused: response)
            let answer = try await client.document(at: location)
            guard answer.status == .ok else { throw .status(answer.status) }
            let resource = try Self.resource { () throws(IETF.RFC.`9728`.Error) in
                try IETF.RFC.`9728`.Metadata(decoding: (answer.content ?? []).map(\.bitPattern))
            }
            guard resource.resource.value == address.value else {
                throw .resource(.invalidParameter("resource", reason: "must be the address asked for"))
            }
            return resource
        }

        public func server(
            _ issuer: IETF.RFC.`3986`.URI,
            for resource: IETF.RFC.`9728`.Metadata
        ) async throws(OAuth.Error) -> OAuth.Server {
            let named: IETF.RFC.`9207`.Issuer
            let asked: IETF.RFC.`8707`.Resource
            do throws(IETF.RFC.`6749`.Error) {
                named = try IETF.RFC.`9207`.Issuer(issuer)
                asked = try IETF.RFC.`8707`.Resource(resource.resource)
            } catch {
                throw .message(error)
            }
            let server = try await OAuth.Server(at: named, resources: [asked], over: client, wall: wall)
            if let authorization = server.metadata.authorization {
                do throws(HTTP.Client.Public.Error) {
                    try HTTP.Client.Public.admit(authorization.address)
                } catch {
                    throw .insecure(authorization.address.host)
                }
            }
            return server
        }
    }

    extension OAuth.Discovery {
        func location(
            of address: IETF.RFC.`3986`.URI,
            refused response: IETF.RFC.`9110`.Message.Response<[Byte]>?
        ) throws(OAuth.Error) -> OAuth.Endpoint {
            for value in response?.headers[.wwwAuthenticate] ?? [] {
                let challenge: IETF.RFC.`9728`.Challenge
                do throws(IETF.RFC.`9728`.Error) {
                    challenge = try IETF.RFC.`9728`.Challenge.parse(from: value.text)
                } catch {
                    continue
                }
                return try OAuth.Endpoint(challenge.metadata)
            }
            return try OAuth.Endpoint(
                Self.resource { () throws(IETF.RFC.`9728`.Error) in try IETF.RFC.`9728`.Metadata.location(of: address) }
            )
        }

        static func resource<Value>(_ make: () throws(IETF.RFC.`9728`.Error) -> Value) throws(OAuth.Error) -> Value {
            do throws(IETF.RFC.`9728`.Error) {
                return try make()
            } catch {
                throw .resource(error)
            }
        }
    }
#endif
