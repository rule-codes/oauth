#if Discovery
    import Byte
    import Clock_Concurrency
    import Domain_Name_System
    import HTTP
    import HTTP_Client
    import HTTP_Client_Public
    import IETF_RFC_1035
    import IETF_RFC_3986
    import IETF_RFC_8707
    import IETF_RFC_9110
    import IETF_RFC_9728
    import IP_Address
    import OAuth
    import OAuth_Discovery
    import Testing
    import Time

    @Suite struct `OAuth.Discovery Tests` {
        struct Names: DNS.Resolver.`Protocol` {
            struct Unknown: Swift.Error {}

            static func v4(_ a: Byte, _ b: Byte, _ c: Byte, _ d: Byte) -> IP.Address { .v4(.init(a, b, c, d)) }

            func resolve(_ query: DNS.Query) async throws(Unknown) -> [IP.Address] {
                switch query.name.name.lowercased() {
                case "inside.example.com": [Self.v4(Byte(bitPattern: 10), Byte(bitPattern: 0), Byte(bitPattern: 0), Byte(bitPattern: 7))]
                case "gone.example.com": throw Unknown()
                default: [Self.v4(Byte(bitPattern: 93), Byte(bitPattern: 184), Byte(bitPattern: 215), Byte(bitPattern: 14))]
                }
            }
        }

        typealias Response = IETF.RFC.`9110`.Message.Response<[Byte]>

        static func document(_ text: String) -> Response { Response(status: .ok, content: text.utf8.map { Byte(bitPattern: $0) }) }

        static func resource(_ address: String, server: String) -> Response {
            document(#"{"resource":"\#(address)","authorization_servers":["\#(server)"]}"#)
        }

        static func server(_ issuer: String, authorization: String? = nil) -> Response {
            document(
                #"{"issuer":"\#(issuer)","token_endpoint":"\#(issuer)/token","authorization_endpoint":"\#(authorization ?? issuer + "/authorize")","response_types_supported":["code"]}"#
            )
        }

        static func discovery(_ pages: [String: Response]) -> OAuth.Discovery {
            discovery(at: HTTP.Client.answered { request in pages[request.target.reference ?? ""] ?? Response(status: .notFound) })
        }

        static func discovery(at site: HTTP.Client) -> OAuth.Discovery {
            OAuth.Discovery(
                over: HTTP.Client.Public(connect: { _ in site }, resolver: Names(), redirects: 0, size: 65536, media: []),
                wall: Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            )
        }

        static func uri(_ text: String) throws -> IETF.RFC.`3986`.URI { try IETF.RFC.`3986`.URI(text) }

        static let api = "https://api.example.com/mcp"

        static let place = "https://api.example.com/.well-known/oauth-protected-resource/mcp"

        static let auth = "https://auth.example.com"

        @Test func `the server is found from the resource, and tokens are asked for that resource`() async throws {
            let discovery = Self.discovery([
                Self.place: Self.resource(Self.api, server: Self.auth),
                Self.auth + "/.well-known/oauth-authorization-server": Self.server(Self.auth),
            ])
            let server = try await discovery.server(for: Self.uri(Self.api))
            #expect(server.metadata.token.address.value == Self.auth + "/token")
            #expect(server.resources.map(\.uri.value) == [Self.api])
        }

        @Test func `the place that a 401 names goes before the well-known one`() async throws {
            let discovery = Self.discovery(["https://api.example.com/about": Self.resource(Self.api, server: Self.auth)])
            let refused = Response(
                status: .unauthorized,
                headers: [
                    .init(name: .wwwAuthenticate, value: .init(unchecked: #"Basic realm="x""#)),
                    .init(name: .wwwAuthenticate, value: .init(unchecked: #"Bearer resource_metadata="https://api.example.com/about""#)),
                ]
            )
            let resource = try await discovery.resource(at: Self.uri(Self.api), refused: refused)
            #expect(resource.authorizationServers.map(\.value) == [Self.auth])
        }

        @Test func `metadata of another resource, or without a server, is refused`() async throws {
            let other = Self.discovery([Self.place: Self.resource("https://other.example.com/", server: Self.auth)])
            await #expect(throws: OAuth.Error.resource(.invalidParameter("resource", reason: "must be the address asked for"))) {
                try await other.server(for: Self.uri(Self.api))
            }
            let none = Self.discovery([Self.place: Self.document(#"{"resource":"\#(Self.api)"}"#)])
            await #expect(throws: OAuth.Error.absent(.server)) { try await none.server(for: Self.uri(Self.api)) }
        }

        @Test(arguments: ["https://inside.example.com", "https://127.0.0.1", "https://localhost", "https://gone.example.com"])
        func `a server at an address that is not public is not asked`(issuer: String) async throws {
            let discovery = Self.discovery([
                Self.place: Self.resource(Self.api, server: issuer),
                issuer + "/.well-known/oauth-authorization-server": Self.server(issuer),
            ])
            await #expect(throws: OAuth.Error.client(.unreachable)) { try await discovery.server(for: Self.uri(Self.api)) }
        }

        @Test func `a resource without metadata, and metadata that cannot be read, are refused`() async throws {
            await #expect(throws: OAuth.Error.status(.notFound)) { try await Self.discovery([:]).server(for: Self.uri(Self.api)) }
            for page in [Response(status: .ok), Self.document("")] {
                let error = await #expect(throws: OAuth.Error.self) {
                    try await Self.discovery([Self.place: page]).server(for: Self.uri(Self.api))
                }
                guard case .resource(.invalidJSON) = error else {
                    Issue.record("\(String(describing: error))")
                    return
                }
            }
        }

        @Test func `a server that is no https address is refused`() async throws {
            let discovery = Self.discovery([Self.place: Self.resource(Self.api, server: Self.auth)])
            let resource = try await discovery.resource(at: Self.uri(Self.api))
            await #expect(throws: OAuth.Error.message(.invalidParameter("iss", reason: "must use the https scheme"))) {
                try await discovery.server(Self.uri("http://auth.example.com"), for: resource)
            }
        }

        @Test func `the failure of the client below is the one reported, and a host that is no domain name is malformed`() async throws {
            let away = Self.discovery(at: HTTP.Client { _ throws(HTTP.Client.Error) in throw .interrupted })
            await #expect(throws: OAuth.Error.client(.interrupted)) { try await away.server(for: Self.uri(Self.api)) }
            let long = "https://" + String(repeating: "a", count: 64) + ".example.com/"
            await #expect(throws: OAuth.Error.client(.malformed)) { try await away.server(for: Self.uri(long)) }
        }

        @Test func `an authorization address on the own machine is not taken from a stranger`() async throws {
            let discovery = Self.discovery([
                Self.place: Self.resource(Self.api, server: Self.auth),
                Self.auth + "/.well-known/oauth-authorization-server": Self.server(Self.auth, authorization: "http://127.0.0.1/open"),
            ])
            await #expect(throws: OAuth.Error.insecure(try Self.uri("http://127.0.0.1").host)) {
                try await discovery.server(for: Self.uri(Self.api))
            }
        }
    }
#endif
