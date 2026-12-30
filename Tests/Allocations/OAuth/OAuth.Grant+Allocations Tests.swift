#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import Clock_Concurrency
    import HTTP
    import HTTP_Client
    import IETF_RFC_3986
    import IETF_RFC_6749
    import IETF_RFC_6750
    import IETF_RFC_7591
    import IETF_RFC_7636
    import IETF_RFC_9110
    import IETF_RFC_9207
    import OAuth
    import Testing
    import Time

    extension Allocations {
        static func reply(_ text: String) -> IETF.RFC.`9110`.Message.Response<[Byte]> {
            IETF.RFC.`9110`.Message.Response<[Byte]>(status: .ok, content: text.utf8.map { Byte(bitPattern: $0) })
        }

        static func site(_ text: String) -> HTTP.Client {
            let answer = reply(text)
            return HTTP.Client.answered { _ in answer }
        }

        static let issued = #"{"access_token":"one","token_type":"bearer","expires_in":3600}"#

        static let described =
            #"{"issuer":"https://auth.example.com","token_endpoint":"https://auth.example.com/token","response_types_supported":["code"]}"#

        static func server(answering text: String) throws -> OAuth.Server {
            OAuth.Server(
                OAuth.Server.Metadata(
                    issuer: try IETF.RFC.`9207`.Issuer("https://auth.example.com"),
                    token: try OAuth.Endpoint(IETF.RFC.`3986`.URI("https://auth.example.com/token")),
                    authorization: try OAuth.Endpoint(IETF.RFC.`3986`.URI("https://auth.example.com/authorize")),
                    registration: try OAuth.Endpoint(IETF.RFC.`3986`.URI("https://auth.example.com/register")),
                    device: try OAuth.Endpoint(IETF.RFC.`3986`.URI("https://auth.example.com/device"))
                ),
                over: site(text),
                wall: Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            )
        }

        static func token() throws -> OAuth.Token {
            OAuth.Token(
                access: OAuth.Hidden(try IETF.RFC.`6750`.Bearer(token: "one")),
                refresh: OAuth.Hidden(try .init("again")),
                issued: Time.Instant(secondsSinceUnixEpoch: 0),
                expires: Time.Instant(secondsSinceUnixEpoch: 3600)
            )
        }

        static func client() throws -> OAuth.Client { OAuth.Client(try .init("app")) }

        @Test
        func `OAuth.Token.ends(within:at:) of a token that still holds`() throws {
            let token = try Self.token()
            let now = Time.Instant(secondsSinceUnixEpoch: 10)
            Self.record("OAuth.Token.ends(within:at:)", expected: 0) {
                Benchmark.consume(token.ends(within: .seconds(60), at: now))
            }
        }

        @Test
        func `OAuth.Store.Memory.token() of a store that holds one`() throws {
            let store = OAuth.Store.Memory(try Self.token())
            Self.record("OAuth.Store.Memory.token()", expected: 0) {
                Benchmark.consume(await store.token())
            }
        }

        @Test
        func `OAuth.Store.Memory.save(_:) over a token`() throws {
            let token = try Self.token()
            let store = OAuth.Store.Memory(token)
            Self.record("OAuth.Store.Memory.save(_:)", expected: 0) {
                await store.save(token)
            }
        }

        @Test
        func `OAuth.Server.init(_:resources:over:wall:) keeps what it is given`() throws {
            let metadata = try Self.server(answering: Self.issued).metadata
            let site = Self.site(Self.issued)
            let wall = Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            Self.record("OAuth.Server.init(_:resources:over:wall:)", expected: 0) {
                Benchmark.consume(OAuth.Server(metadata, over: site, wall: wall))
            }
        }

        // CEILING: The JSON read from the document and the endpoints' URIs are each made for this one document.
        @Test
        func `OAuth.Server.Metadata.init(decoding:from:) of the members it requires`() throws {
            let issuer = try IETF.RFC.`9207`.Issuer("https://auth.example.com")
            let bytes = Self.reply(Self.described).content ?? []
            Self.record("OAuth.Server.Metadata.init(decoding:from:)", expected: 12) {
                do { Benchmark.consume(try OAuth.Server.Metadata(decoding: bytes, from: issuer)) } catch {}
            }
        }

        // CEILING: The places to ask, the request and the metadata read from the answer are each made for this one server.
        @Test
        func `OAuth.Server.init(at:resources:over:wall:) of a server that names itself`() throws {
            let issuer = try IETF.RFC.`9207`.Issuer("https://auth.example.com")
            let site = Self.site(Self.described)
            let wall = Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            Self.record("OAuth.Server.init(at:resources:over:wall:)", expected: 28) {
                do { Benchmark.consume(try await OAuth.Server(at: issuer, over: site, wall: wall)) } catch {}
            }
        }

        // CEILING: The metadata written as JSON, the request and the registration read from the answer are each made for this one request.
        @Test
        func `OAuth.Server.register(_:) of a client without a secret`() throws {
            let server = try Self.server(answering: #"{"client_id":"app","token_endpoint_auth_method":"none"}"#)
            let metadata = IETF.RFC.`7591`.Metadata(redirects: [try IETF.RFC.`3986`.URI("https://app.example.com/cb")])
            Self.record("OAuth.Server.register(_:)", expected: 67) {
                do { Benchmark.consume(try await server.register(metadata)) } catch {}
            }
        }

        // CEILING: The state, the verifier, its challenge and the address that carries them are each made for this one attempt.
        @Test
        func `OAuth.Server.attempt(as:redirect:scope:extensions:using:) with a redirect over HTTPS`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let redirect = try IETF.RFC.`3986`.URI("https://app.example.com/cb")
            var generator = SystemRandomNumberGenerator()
            Self.record("OAuth.Server.attempt(as:redirect:scope:extensions:using:)", expected: 25) {
                do { Benchmark.consume(try server.attempt(as: client, redirect: redirect, using: &generator)) } catch {}
            }
        }

        // CEILING: The request body, its headers, the answer read from JSON and its two addresses are each made for this one request.
        @Test
        func `OAuth.Server.device(as:scope:) of a client without a secret`() throws {
            let server = try Self.server(
                answering: #"{"device_code":"dev","user_code":"WDJB-MJHT","verification_uri":"https://auth.example.com/go","expires_in":600,"interval":5}"#
            )
            let client = try Self.client()
            Self.record("OAuth.Server.device(as:scope:)", expected: 148) {
                do { Benchmark.consume(try await server.device(as: client)) } catch {}
            }
        }

        // CEILING: The redirect's parameters are read from the answer, then one token request is made with its body, headers and answer.
        @Test
        func `OAuth.Server.token(for:answer:as:) of an attempt that was allowed`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let redirect = try IETF.RFC.`3986`.URI("https://app.example.com/cb")
            let attempt = OAuth.Attempt(
                address: redirect,
                redirect: redirect,
                state: OAuth.Hidden(try .init("state")),
                verifier: OAuth.Hidden(try .init("0123456789012345678901234567890123456789012"))
            )
            let answer = try IETF.RFC.`3986`.URI("https://app.example.com/cb?code=abc&state=state")
            Self.record("OAuth.Server.token(for:answer:as:)", expected: 22) {
                do { Benchmark.consume(try await server.token(for: attempt, answer: answer, as: client)) } catch {}
            }
        }

        // CEILING: The request body, its headers and the answer read from JSON are each made for this one request.
        @Test
        func `OAuth.Server.token(for:redirect:as:scope:) of a code`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let code = OAuth.Hidden(try IETF.RFC.`6749`.Authorization.Code("abc"))
            Self.record("OAuth.Server.token(for:redirect:as:scope:)", expected: 17) {
                do { Benchmark.consume(try await server.token(for: code, as: client)) } catch {}
            }
        }

        // CEILING: The request body, its headers and the answer read from JSON are each made for this one request.
        @Test
        func `OAuth.Server.refresh(_:as:) of a token with a refresh token`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let token = try Self.token()
            Self.record("OAuth.Server.refresh(_:as:)", expected: 17) {
                do { Benchmark.consume(try await server.refresh(token, as: client)) } catch {}
            }
        }

        // CEILING: The request body, its headers and the answer read from JSON are each made for this one request.
        @Test
        func `OAuth.Server.refresh(_:as:scope:) of a refresh token`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let refresh = OAuth.Hidden(try IETF.RFC.`6749`.Token.Refresh("again"))
            Self.record("OAuth.Server.refresh(_:as:scope:)", expected: 17) {
                do { Benchmark.consume(try await server.refresh(refresh, as: client)) } catch {}
            }
        }

        // CEILING: The actor is one object, and the closure that renews holds the server and the client.
        @Test
        func `OAuth.Credential.init(refreshedBy:as:in:margin:) over an empty store`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let store = OAuth.Store.Memory()
            Self.record("OAuth.Credential.init(refreshedBy:as:in:margin:)", expected: 2) {
                Benchmark.consume(OAuth.Credential(refreshedBy: server, as: client, in: store))
            }
        }

        // CEILING: The actor is one object, and the closure that renews holds the refresh token, the server and the client.
        @Test
        func `OAuth.Credential.init(refreshing:by:as:in:margin:) over an empty store`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let store = OAuth.Store.Memory()
            let refresh = OAuth.Hidden(try IETF.RFC.`6749`.Token.Refresh("again"))
            Self.record("OAuth.Credential.init(refreshing:by:as:in:margin:)", expected: 2) {
                Benchmark.consume(OAuth.Credential(refreshing: refresh, by: server, as: client, in: store))
            }
        }

        // CEILING: The actor is one object, and the closure that renews holds the server and the client.
        @Test
        func `OAuth.Credential.init(grantedBy:to:scope:in:margin:) over an empty store`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let store = OAuth.Store.Memory()
            Self.record("OAuth.Credential.init(grantedBy:to:scope:in:margin:)", expected: 2) {
                Benchmark.consume(OAuth.Credential(grantedBy: server, to: client, in: store))
            }
        }

        @Test
        func `OAuth.Credential.init(in:margin:wall:renew:) over an empty store`() {
            let store = OAuth.Store.Memory()
            let wall = Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            Self.record("OAuth.Credential.init(in:margin:wall:renew:)", expected: 1) {
                Benchmark.consume(OAuth.Credential(in: store, wall: wall) { _ throws(OAuth.Error) in throw .ended })
            }
        }

        // CEILING: The storage is of the task that waits for the actor, not of the token.
        @Test
        func `OAuth.Credential.replace(with:) over a memory store`() throws {
            let token = try Self.token()
            let credential = OAuth.Credential(
                grantedBy: try Self.server(answering: Self.issued),
                to: try Self.client(),
                in: OAuth.Store.Memory()
            )
            Self.record("OAuth.Credential.replace(with:)", expected: 1) {
                do { try await credential.replace(with: token) } catch {}
            }
        }

        // CEILING: The client it returns holds two closures, each with what it captures, and the client as it was, for an address of another host.
        @Test
        func `HTTP.Client.authorized(by:) wraps the client it is given`() throws {
            let credential = OAuth.Credential(
                grantedBy: try Self.server(answering: Self.issued),
                to: try Self.client(),
                in: OAuth.Store.Memory()
            )
            let site = Self.site(Self.issued)
            Self.record("HTTP.Client.authorized(by:)", expected: 4) {
                Benchmark.consume(site.authorized(by: credential))
            }
        }

        // CEILING: The request body, its headers and the answer read from JSON are each made for this one request.
        @Test
        func `OAuth.Server.token(for:as:scope:) of a grant the caller writes`() throws {
            let server = try Self.server(answering: Self.issued)
            let client = try Self.client()
            let grant = [IETF.RFC.`6749`.Parameter(name: "grant_type", value: "urn:example:grant")]
            Self.record("OAuth.Server.token(for:as:scope:)", expected: 17) {
                do { Benchmark.consume(try await server.token(for: grant, as: client)) } catch {}
            }
        }

        // CEILING: The client it returns holds two closures, each with what it captures, and the client as it was, for an address of another host.
        @Test
        func `HTTP.Client.authorized(by:writing:) wraps the client it is given`() throws {
            let credential = OAuth.Credential(
                grantedBy: try Self.server(answering: Self.issued),
                to: try Self.client(),
                in: OAuth.Store.Memory()
            )
            let site = Self.site(Self.issued)
            let field = IETF.RFC.`9110`.Field(name: .authorization, value: .init(unchecked: "Own token"))
            let write: @Sendable (OAuth.Token) throws(IETF.RFC.`9110`.Field.Error) -> IETF.RFC.`9110`.Field = { _ in field }
            Self.record("HTTP.Client.authorized(by:writing:)", expected: 4) {
                Benchmark.consume(site.authorized(by: credential, writing: write))
            }
        }

        @Test
        func `OAuth.Error.needsConsent of a refusal`() throws {
            let error = OAuth.Error.refused(try .init(code: .invalidGrant))
            Self.record("OAuth.Error.needsConsent", expected: 0) { Benchmark.consume(error.needsConsent) }
        }
    }
#endif
