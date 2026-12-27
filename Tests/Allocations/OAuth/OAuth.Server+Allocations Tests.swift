#if (os(macOS) || os(Linux)) && !DEBUG
    import Benchmark
    import Byte
    import Clock_Concurrency
    import HTTP
    import HTTP_Client
    import IETF_RFC_3986
    import IETF_RFC_6749
    import IETF_RFC_6750
    import IETF_RFC_8628
    import IETF_RFC_9110
    import IETF_RFC_9207
    import OAuth
    import Testing
    import Time

    extension Allocations {
        static func server() throws -> OAuth.Server {
            let answer = IETF.RFC.`9110`.Message.Response<[Byte]>(
                status: .ok,
                content: #"{"access_token":"one","token_type":"bearer","expires_in":3600}"#.utf8.map { Byte(bitPattern: $0) }
            )
            return OAuth.Server(
                OAuth.Server.Metadata(
                    issuer: try IETF.RFC.`9207`.Issuer("https://auth.example.com"),
                    token: try OAuth.Endpoint(IETF.RFC.`3986`.URI("https://auth.example.com/token"))
                ),
                over: HTTP.Client.answered { _ in answer },
                wall: Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0))
            )
        }

        static func device() throws -> OAuth.Device {
            OAuth.Device(
                code: OAuth.Hidden(try .init("dev")),
                user: try .init("WDJB-MJHT"),
                verification: try IETF.RFC.`3986`.URI("https://auth.example.com/go"),
                expires: Time.Instant(secondsSinceUnixEpoch: 60),
                interval: .seconds(5)
            )
        }

        @Test
        func `OAuth.Device.init(code:user:verification:complete:expires:interval:) keeps what it is given`() throws {
            let device = try Self.device()
            Self.record("OAuth.Device.init(code:user:verification:complete:expires:interval:)", expected: 0) {
                Benchmark.consume(
                    OAuth.Device(
                        code: device.code,
                        user: device.user,
                        verification: device.verification,
                        expires: device.expires,
                        interval: device.interval
                    )
                )
            }
        }

        // CEILING: The request body, its headers and the answer read from JSON are each made for this one request.
        @Test
        func `OAuth.Server.token(as:scope:) of a client without a secret`() throws {
            let server = try Self.server()
            let client = OAuth.Client(try .init("app"))
            Self.record("OAuth.Server.token(as:scope:)", expected: 17) {
                do { Benchmark.consume(try await server.token(as: client)) } catch {}
            }
        }

        // CEILING: Each time the server is asked costs one request, with its body, headers and answer.
        @Test
        func `OAuth.Server.token(for:as:scope:clock:) of a device allowed at the first time`() throws {
            let server = try Self.server()
            let client = OAuth.Client(try .init("app"))
            let device = try Self.device()
            let clock = Clock.Immediate()
            Self.record("OAuth.Server.token(for:as:scope:clock:)", expected: 17) {
                do { Benchmark.consume(try await server.token(for: device, as: client, clock: clock)) } catch {}
            }
        }

        // CEILING: The storage is of the task that waits for the actor, not of the token: one call allocates twice, three in a row three times.
        @Test
        func `OAuth.Credential.token() of a token that still holds`() throws {
            let token = OAuth.Token(
                access: OAuth.Hidden(try IETF.RFC.`6750`.Bearer(token: "one")),
                issued: Time.Instant(secondsSinceUnixEpoch: 0)
            )
            let credential = OAuth.Credential(refreshedBy: try Self.server(), as: OAuth.Client(try .init("app")), in: OAuth.Store.Memory(token))
            Self.record("OAuth.Credential.token()", expected: 2) {
                do { Benchmark.consume(try await credential.token()) } catch {}
            }
        }
    }
#endif
