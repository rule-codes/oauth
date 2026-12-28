#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import Clock_Concurrency
    import Domain_Name_System
    import HTTP
    import HTTP_Client
    import HTTP_Client_Public
    import IETF_RFC_1035
    import IETF_RFC_3986
    import IETF_RFC_9110
    import IETF_RFC_9728
    import IP_Address
    import OAuth
    import OAuth_Discovery
    import Testing
    import Time

    extension Allocations {
        struct Names: DNS.Resolver.`Protocol` {
            func resolve(_: DNS.Query) async throws(Never) -> [IP.Address] {
                [.v4(.init(Byte(bitPattern: 93), Byte(bitPattern: 184), Byte(bitPattern: 215), Byte(bitPattern: 14)))]
            }
        }

        static let api = "https://api.example.com/mcp"

        static func site() -> HTTP.Client {
            func document(_ text: String) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
                IETF.RFC.`9110`.Message.Response<[Byte]>(status: .ok, content: text.utf8.map { Byte(bitPattern: $0) })
            }
            let resource = document(#"{"resource":"https://api.example.com/mcp","authorization_servers":["https://auth.example.com"]}"#)
            let server = document(
                #"{"issuer":"https://auth.example.com","token_endpoint":"https://auth.example.com/token","authorization_endpoint":"https://auth.example.com/authorize","response_types_supported":["code"]}"#
            )
            return HTTP.Client.answered { request in
                (request.target.reference ?? "").contains("oauth-protected-resource") ? resource : server
            }
        }

        static func client() -> HTTP.Client.Public {
            let site = site()
            return HTTP.Client.Public(connect: { _ in site }, resolver: Names(), redirects: 0, size: 65536, media: [])
        }

        static func discovery() -> OAuth.Discovery {
            OAuth.Discovery(over: client(), wall: Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0)))
        }

        // CEILING: The client it keeps is a new one whose closures hold the public client.
        @Test
        func `OAuth.Discovery.init(over:wall:) keeps the client it is given`() {
            let client = Self.client()
            let wall = Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            Self.record("OAuth.Discovery.init(over:wall:)", expected: 3) {
                Benchmark.consume(OAuth.Discovery(over: client, wall: wall))
            }
        }

        // CEILING: The well-known address, the request through the public client and the metadata read from the answer are each made for this one question.
        @Test
        func `OAuth.Discovery.resource(at:refused:) of the well-known place`() throws {
            let discovery = Self.discovery()
            let address = try IETF.RFC.`3986`.URI(Self.api)
            Self.record("OAuth.Discovery.resource(at:refused:)", expected: 124) {
                do { Benchmark.consume(try await discovery.resource(at: address)) } catch {}
            }
        }

        // CEILING: It reads the resource and then its server, each one request with its answer.
        @Test
        func `OAuth.Discovery.server(for:refused:) of a resource and its server`() throws {
            let discovery = Self.discovery()
            let address = try IETF.RFC.`3986`.URI(Self.api)
            Self.record("OAuth.Discovery.server(for:refused:)", expected: 164) {
                do { Benchmark.consume(try await discovery.server(for: address)) } catch {}
            }
        }

        // CEILING: The issuer, the resource, the places to ask, the request and the server's metadata are each made for this one server.
        @Test
        func `OAuth.Discovery.server(_:for:) of a resource already read`() throws {
            let discovery = Self.discovery()
            let resource = try IETF.RFC.`9728`.Metadata(
                decoding: Array(#"{"resource":"https://api.example.com/mcp","authorization_servers":["https://auth.example.com"]}"#.utf8)
            )
            let issuer = try IETF.RFC.`3986`.URI("https://auth.example.com")
            Self.record("OAuth.Discovery.server(_:for:)", expected: 43) {
                do { Benchmark.consume(try await discovery.server(issuer, for: resource)) } catch {}
            }
        }
    }
#endif
