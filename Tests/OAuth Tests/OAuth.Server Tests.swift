import Clock_Concurrency
import HTTP
import HTTP_Client
import IETF_RFC_3986
import IETF_RFC_6749
import IETF_RFC_6750
import IETF_RFC_7591
import IETF_RFC_7636
import IETF_RFC_8414
import IETF_RFC_8628
import IETF_RFC_8707
import IETF_RFC_9110
import IETF_RFC_9207
import OAuth
import Random
import Testing
import Time

@Suite struct `OAuth.Server Tests` {
    static func attempt(_ server: OAuth.Server, as client: OAuth.Client) throws -> OAuth.Attempt {
        var generator = Random.Splitmix64(seed: 1)
        return try attempt(server, as: client, using: &generator)
    }

    static func attempt(_ server: OAuth.Server, as client: OAuth.Client, using generator: inout Random.Splitmix64) throws -> OAuth.Attempt {
        try server.attempt(
            as: client,
            redirect: Fixture.uri("https://app.example.com/back"),
            scope: .init("read"),
            using: &generator
        )
    }

    static func back(_ attempt: OAuth.Attempt, _ query: String) throws -> IETF.RFC.`3986`.URI {
        try Fixture.uri("https://app.example.com/back?state=\(attempt.state.value.rawValue)&\(query)")
    }

    @Test func `the metadata is found at the second place when the first has none`() async throws {
        let desk = Fixture.Desk([Fixture.answer("", status: .notFound), Fixture.answer(`OAuth.Server.Metadata Tests`.document())])
        let server = try await OAuth.Server(at: .init(Fixture.issuer), over: desk.client, wall: Fixture.wall(Clock.Test()))
        #expect(server.metadata.issuer.uri.value == Fixture.issuer)
        #expect(
            await desk.addresses == [
                "https://auth.example.com/.well-known/oauth-authorization-server",
                "https://auth.example.com/.well-known/openid-configuration",
            ]
        )
    }

    @Test(arguments: ["/tenant", "/tenant/"])
    func `an issuer with a path is also asked below that path`(path: String) async throws {
        let issuer = Fixture.issuer + path
        let desk = Fixture.Desk { _, count in
            count < 3 ? Fixture.answer("", status: .notFound) : Fixture.answer(`OAuth.Server.Metadata Tests`.document(issuer: issuer))
        }
        let server = try await OAuth.Server(at: .init(issuer), over: desk.client, wall: Fixture.wall(Clock.Test()))
        #expect(server.metadata.issuer.uri.value == issuer)
        #expect(
            await desk.addresses == [
                "https://auth.example.com/.well-known/oauth-authorization-server/tenant",
                "https://auth.example.com/.well-known/openid-configuration/tenant",
                "https://auth.example.com/tenant/.well-known/openid-configuration",
            ]
        )
    }

    @Test func `an issuer without a host is refused before anything is sent`() async throws {
        let desk = Fixture.Desk([])
        await #expect(throws: OAuth.Error.metadata(.invalidParameter("issuer", reason: "must be an absolute https URI"))) {
            try await OAuth.Server(at: .init("https:/path"), over: desk.client, wall: Fixture.wall(Clock.Test()))
        }
        #expect(await desk.requests.isEmpty)
    }

    @Test func `an answer without a body is refused as an empty one is`() async throws {
        for answer in [Fixture.Response(status: .ok), Fixture.answer("")] {
            let desk = Fixture.Desk { _, _ in answer }
            let found = await #expect(throws: OAuth.Error.self) {
                try await OAuth.Server(at: .init(Fixture.issuer), over: desk.client, wall: Fixture.wall(Clock.Test()))
            }
            guard case .metadata(.invalidJSON) = found else {
                Issue.record("\(String(describing: found))")
                return
            }
            let given = await #expect(throws: OAuth.Error.self) { try await Fixture.server(desk).token(as: Fixture.app()) }
            guard case .message(.invalidJSON) = given else {
                Issue.record("\(String(describing: given))")
                return
            }
            let registered = await #expect(throws: OAuth.Error.self) { try await Fixture.server(desk).register(.init()) }
            guard case .registration(.invalidJSON) = registered else {
                Issue.record("\(String(describing: registered))")
                return
            }
            let device = await #expect(throws: OAuth.Error.self) { try await Fixture.server(desk).device(as: Fixture.app()) }
            guard case .message(.invalidJSON) = device else {
                Issue.record("\(String(describing: device))")
                return
            }
        }
    }

    @Test func `metadata that names another issuer is refused, and so is none at all`() async throws {
        let other = Fixture.Desk([Fixture.answer(`OAuth.Server.Metadata Tests`.document(issuer: "https://other.example.com"))])
        await #expect(throws: OAuth.Error.metadata(.issuerMismatch)) {
            try await OAuth.Server(at: .init(Fixture.issuer), over: other.client, wall: Fixture.wall(Clock.Test()))
        }
        let none = Fixture.Desk { _, _ in Fixture.answer("", status: .notFound) }
        await #expect(throws: OAuth.Error.status(.notFound)) {
            try await OAuth.Server(at: .init(Fixture.issuer), over: none.client, wall: Fixture.wall(Clock.Test()))
        }
    }

    @Test func `a client is registered where the server allows it`() async throws {
        let desk = Fixture.Desk([
            Fixture.answer(#"{"client_id":"new","client_secret":"word","client_secret_expires_at":0,"redirect_uris":[]}"#, status: .created),
            Fixture.answer(#"{"error":"invalid_redirect_uri"}"#, status: .badRequest),
            Fixture.answer("<html>", status: .badGateway),
        ])
        let server = try Fixture.server(desk)
        let client = try await server.register(.init(name: "App"))
        #expect(client.identifier.rawValue == "new")
        #expect(client.authentication == .basic(OAuth.Hidden(try .init("word"))))
        await #expect(throws: OAuth.Error.unregistered(.init(.invalidRedirectURI))) { try await server.register(.init()) }
        await #expect(throws: OAuth.Error.status(.badGateway)) { try await server.register(.init()) }
        let closed = OAuth.Server.Metadata(issuer: server.metadata.issuer, token: server.metadata.token)
        await #expect(throws: OAuth.Error.absent(.registration)) {
            try await Fixture.server(desk, metadata: closed).register(.init())
        }
    }

    @Test func `the authorization code grant sends the verifier that its challenge was made of`() async throws {
        let desk = Fixture.Desk([Fixture.granted("one", refresh: "again")])
        let clock = Clock.Test()
        let resource = try IETF.RFC.`8707`.Resource("https://api.example.com/")
        let server = OAuth.Server(try Fixture.metadata(), resources: [resource], over: desk.client, wall: Fixture.wall(clock))
        let attempt = try Self.attempt(server, as: Fixture.app())
        let asked = try IETF.RFC.`6749`.Authorization.Request(uri: attempt.address)
        #expect(asked.state == attempt.state.value)
        #expect(asked.extensions.contains(resource.parameter))
        let challenge = try #require(try IETF.RFC.`7636`.Authorization.challenge(in: asked))
        let token = try await server.token(for: attempt, answer: Self.back(attempt, "code=c"), as: Fixture.app())
        let sent = try IETF.RFC.`6749`.Token.Request(body: #require(await desk.bodies.first))
        let verifier = try #require(try IETF.RFC.`7636`.Token.verifier(in: sent))
        #expect(challenge.method == .s256)
        #expect(challenge.isVerified(by: verifier))
        #expect(sent.code.rawValue == "c")
        #expect(sent.redirectURI == attempt.redirect)
        #expect(sent.extensions.contains(resource.parameter))
        #expect(token.access.value.token == "one")
        #expect(token.refresh?.value.rawValue == "again")
        #expect(token.expires == Time.Instant(secondsSinceUnixEpoch: 3600))
        #expect(token.scope?.rawValue == "read")
    }

    @Test func `two attempts share neither state nor verifier`() throws {
        let server = try Fixture.server(Fixture.Desk([]))
        var generator = Random.Splitmix64(seed: 1)
        let first = try Self.attempt(server, as: Fixture.app(), using: &generator)
        let second = try Self.attempt(server, as: Fixture.app(), using: &generator)
        #expect(first.state != second.state)
        #expect(first.verifier != second.verifier)
    }

    @Test func `a wrong or missing state is refused before anything is sent, an error answer included`() async throws {
        let desk = Fixture.Desk([])
        let server = try Fixture.server(desk)
        let attempt = try Self.attempt(server, as: Fixture.app())
        for query in ["code=c&state=other", "code=c", "error=access_denied&state=other"] {
            await #expect(throws: OAuth.Error.state) {
                try await server.token(for: attempt, answer: Fixture.uri("https://app.example.com/back?" + query), as: Fixture.app())
            }
        }
        #expect(await desk.requests.isEmpty)
    }

    @Test func `a wrong issuer is refused, and a missing one where the server promises it`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("one") }
        let server = try Fixture.server(desk, metadata: Fixture.metadata(absence: .forbidden))
        let attempt = try Self.attempt(server, as: Fixture.app())
        for query in ["code=c&iss=https%3A%2F%2Fother.example.com", "code=c"] {
            await #expect(throws: OAuth.Error.issuer) {
                try await server.token(for: attempt, answer: Self.back(attempt, query), as: Fixture.app())
            }
        }
        #expect(await desk.requests.isEmpty)
        let token = try await server.token(
            for: attempt,
            answer: Self.back(attempt, "code=c&iss=https%3A%2F%2Fauth.example.com"),
            as: Fixture.app()
        )
        #expect(token.access.value.token == "one")
    }

    @Test func `an answer that is an error is that error`() async throws {
        let server = try Fixture.server(Fixture.Desk([]))
        let attempt = try Self.attempt(server, as: Fixture.app())
        let denied = try IETF.RFC.`6749`.Authorization.Error(code: .accessDenied, state: attempt.state.value)
        await #expect(throws: OAuth.Error.forbidden(denied)) {
            try await server.token(for: attempt, answer: Self.back(attempt, "error=access_denied"), as: Fixture.app())
        }
    }

    @Test func `the issuer of an error answer is checked before the error is reported`() async throws {
        let desk = Fixture.Desk([])
        let server = try Fixture.server(desk, metadata: Fixture.metadata(absence: .forbidden))
        let attempt = try Self.attempt(server, as: Fixture.app())
        for query in ["error=access_denied&iss=https%3A%2F%2Fother.example.com", "error=access_denied"] {
            await #expect(throws: OAuth.Error.issuer) {
                try await server.token(for: attempt, answer: Self.back(attempt, query), as: Fixture.app())
            }
        }
        let denied = try IETF.RFC.`9207`.Authorization.error(
            code: .accessDenied,
            state: attempt.state.value,
            issuer: server.metadata.issuer
        )
        await #expect(throws: OAuth.Error.forbidden(denied)) {
            try await server.token(
                for: attempt,
                answer: Self.back(attempt, "error=access_denied&iss=https%3A%2F%2Fauth.example.com"),
                as: Fixture.app()
            )
        }
        #expect(await desk.requests.isEmpty)
    }

    @Test func `a verifier the server refuses, also with status 200, is a refusal`() async throws {
        let refusal = try OAuth.Error.refused(.init(code: .invalidGrant))
        for status in [IETF.RFC.`9110`.Status.badRequest, .ok] {
            let server = try Fixture.server(Fixture.Desk([Fixture.answer(Fixture.refused, status: status)]))
            let attempt = try Self.attempt(server, as: Fixture.app())
            await #expect(throws: refusal) {
                try await server.token(for: attempt, answer: Self.back(attempt, "code=c"), as: Fixture.app())
            }
        }
    }

    @Test func `a server without S256 and a redirect without https get no attempt`() throws {
        let desk = Fixture.Desk([])
        #expect(throws: OAuth.Error.unproven) {
            try Self.attempt(Fixture.server(desk, metadata: Fixture.metadata(challenges: ["plain"])), as: Fixture.app())
        }
        var generator = Random.Splitmix64(seed: 1)
        let redirect = try Fixture.uri("http://app.example.com/back")
        #expect(throws: OAuth.Error.insecure(redirect.host)) {
            try Fixture.server(desk).attempt(as: Fixture.app(), redirect: redirect, using: &generator)
        }
        let own = try Fixture.server(desk).attempt(as: Fixture.app(), redirect: Fixture.uri("app.example:/back"), using: &generator)
        #expect(own.redirect.value == "app.example:/back")
    }

    @Test func `the client credentials grant authenticates in the header or in the body`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("one") }
        let server = try Fixture.server(desk)
        let secret = OAuth.Hidden(try IETF.RFC.`6749`.Client.Secret("word"))
        _ = try await server.token(as: OAuth.Client(.init("app"), authentication: .basic(secret)), scope: .init("read"))
        _ = try await server.token(as: OAuth.Client(.init("app"), authentication: .post(secret)))
        #expect(
            await desk.bodies == [
                "grant_type=client_credentials&scope=read", "grant_type=client_credentials&client_id=app&client_secret=word",
            ]
        )
        #expect(await desk.requests.map { $0.headers[.authorization].map(\.text) } == [["Basic YXBwOndvcmQ="], []])
    }

    @Test func `a token of another kind, no token and a lifetime past all time are refused`() async throws {
        let desk = Fixture.Desk([
            Fixture.answer(#"{"access_token":"a","token_type":"mac"}"#),
            Fixture.answer("<html>", status: .badGateway),
            Fixture.granted("a", lifetime: Int.max),
            Fixture.answer(#"{"token_type":"bearer"}"#),
            Fixture.granted("a b"),
        ])
        let clock = Clock.Test(now: .init(Time.Instant(secondsSinceUnixEpoch: 1)))
        let server = try Fixture.server(desk, clock: clock)
        await #expect(throws: OAuth.Error.kind(try .init("mac"))) { try await server.token(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.status(.badGateway)) { try await server.token(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.malformed) { try await server.token(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.message(.missingParameter("access_token"))) { try await server.token(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.malformed) { try await server.token(as: Fixture.app()) }
    }

    @Test func `a refresh keeps the refresh token when the answer has no new one`() async throws {
        let desk = Fixture.Desk([Fixture.granted("two"), Fixture.granted("three", refresh: "next")])
        let server = try Fixture.server(desk)
        let second = try await server.refresh(Fixture.token("one", refresh: "again"), as: Fixture.app())
        #expect(second.refresh?.value.rawValue == "again")
        let third = try await server.refresh(second, as: Fixture.app())
        #expect(third.refresh?.value.rawValue == "next")
        #expect(await desk.bodies.first == "grant_type=refresh_token&refresh_token=again&client_id=app")
        await #expect(throws: OAuth.Error.ended) { try await server.refresh(Fixture.token("one"), as: Fixture.app()) }
    }

    @Test func `a grant the caller writes is sent as it is, with the proof of the client`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("one") }
        let server = try Fixture.server(desk)
        let secret = OAuth.Hidden(try IETF.RFC.`6749`.Client.Secret("word"))
        let grant = [IETF.RFC.`6749`.Parameter(name: "grant_type", value: "urn:example:grant"), .init(name: "proof", value: "a&b")]
        let token = try await server.token(for: grant, as: OAuth.Client(.init("app"), authentication: .basic(secret)), scope: .init("read"))
        _ = try await server.token(for: grant, as: OAuth.Client(.init("app"), authentication: .post(secret)))
        #expect(token.access.value.token == "one")
        #expect(token.scope?.rawValue == "read")
        #expect(
            await desk.bodies == [
                "grant_type=urn%3Aexample%3Agrant&proof=a%26b",
                "grant_type=urn%3Aexample%3Agrant&proof=a%26b&client_id=app&client_secret=word",
            ]
        )
        #expect(await desk.requests.map { $0.headers[.authorization].map(\.text) } == [["Basic YXBwOndvcmQ="], []])
    }

    @Test func `a server's own name for a bearer token is read as one, and no other name is`() async throws {
        let desk = Fixture.Desk([
            Fixture.answer(#"{"access_token":"a","token_type":"Own Token"}"#),
            Fixture.answer(#"{"access_token":"b","token_type":"bearer"}"#),
            Fixture.answer(#"{"access_token":"c","token_type":"mac"}"#),
            Fixture.answer("<html>"),
        ])
        let plain = try Fixture.metadata()
        let server = try Fixture.server(desk, metadata: .init(issuer: plain.issuer, token: plain.token, bearers: ["Own Token"]))
        #expect(try await server.token(as: Fixture.app()).access.value.token == "a")
        #expect(try await server.token(as: Fixture.app()).access.value.token == "b")
        await #expect(throws: OAuth.Error.kind(try .init("mac"))) { try await server.token(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.self) { try await server.token(as: Fixture.app()) }
        #expect(await desk.requests.count == 4)
    }

    @Test func `a refresh token that has ended is not sent, and its end stays with it`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk([
            Fixture.answer(#"{"access_token":"a","token_type":"bearer","refresh_token":"r","refresh_token_expires_in":100}"#),
            Fixture.granted("b"),
            Fixture.granted("c", refresh: "r"),
            Fixture.granted("d", refresh: "s"),
            Fixture.answer(#"{"access_token":"e","token_type":"bearer","refresh_token_expires_in":-1}"#),
        ])
        let server = try Fixture.server(desk, clock: clock)
        let start = Time.Instant(secondsSinceUnixEpoch: 0)
        let first = try await server.token(as: Fixture.app())
        #expect(first.renewable == start + .seconds(100))
        await clock.advance(by: .seconds(99))
        let second = try await server.refresh(first, as: Fixture.app())
        #expect(second.renewable == start + .seconds(100))
        let third = try await server.refresh(second, as: Fixture.app())
        #expect(third.renewable == start + .seconds(100))
        let fourth = try await server.refresh(third, as: Fixture.app())
        #expect(fourth.renewable == nil)
        await #expect(throws: OAuth.Error.malformed) { try await server.refresh(fourth, as: Fixture.app()) }
        await clock.advance(by: .seconds(1))
        await #expect(throws: OAuth.Error.ended) { try await server.refresh(third, as: Fixture.app()) }
        #expect(await desk.requests.count == 5)
    }

    @Test func `only an end or a refused grant needs a new consent`() throws {
        #expect(OAuth.Error.ended.needsConsent)
        #expect(OAuth.Error.refused(try .init(code: .invalidGrant)).needsConsent)
        #expect(!OAuth.Error.refused(try .init(code: .invalidClient)).needsConsent)
        #expect(!OAuth.Error.client(.unreachable).needsConsent)
    }

    @Test func `a refresh token kept by itself is enough for a refresh`() async throws {
        let desk = Fixture.Desk([Fixture.granted("one"), Fixture.granted("two", refresh: "next")])
        let server = try Fixture.server(desk)
        let kept = OAuth.Hidden(try IETF.RFC.`6749`.Token.Refresh("kept"))
        let first = try await server.refresh(kept, as: Fixture.app(), scope: .init("read"))
        #expect(first.access.value.token == "one")
        #expect(first.refresh == kept)
        #expect(first.scope == (try .init("read")))
        #expect(try await server.refresh(kept, as: Fixture.app()).refresh?.value.rawValue == "next")
        #expect(await desk.bodies == Array(repeating: "grant_type=refresh_token&refresh_token=kept&client_id=app", count: 2))
    }

    @Test func `a code that no attempt asked for is exchanged with its redirect or without`() async throws {
        let desk = Fixture.Desk([Fixture.granted("one", refresh: "again"), Fixture.granted("two"), Fixture.answer(Fixture.refused, status: .badRequest)])
        let server = try Fixture.server(desk)
        let code = OAuth.Hidden(try IETF.RFC.`6749`.Authorization.Code("given"))
        let secret = OAuth.Hidden(try IETF.RFC.`6749`.Client.Secret("word"))
        let first = try await server.token(
            for: code,
            redirect: Fixture.uri("https://app.example.com/back"),
            as: OAuth.Client(.init("app"), authentication: .post(secret)),
            scope: .init("read")
        )
        #expect(first.refresh?.value.rawValue == "again")
        #expect(first.scope == (try .init("read")))
        #expect(try await server.token(for: code, as: Fixture.app()).access.value.token == "two")
        #expect(
            await desk.bodies == [
                "grant_type=authorization_code&code=given&redirect_uri=https%3A%2F%2Fapp.example.com%2Fback&client_id=app&client_secret=word",
                "grant_type=authorization_code&code=given&client_id=app",
            ]
        )
        await #expect(throws: OAuth.Error.refused(try .init(code: .invalidGrant))) { try await server.token(for: code, as: Fixture.app()) }
    }
}

extension `OAuth.Server Tests` {
    static let device =
        #"{"device_code":"dev","user_code":"WDJB-MJHT","verification_uri":"https://auth.example.com/go","expires_in":60,"interval":5}"#

    static func pending(_ code: String) -> Fixture.Response { Fixture.answer(#"{"error":"\#(code)"}"#, status: .badRequest) }

    static func poll(_ replies: [Fixture.Response?]) async throws -> (result: Result<OAuth.Token, OAuth.Error>, seconds: [Int64]) {
        let clock = Clock.Immediate()
        let start = clock.now
        let wall = Clock.Wall { Time.Instant(secondsSinceUnixEpoch: 0) + start.duration(to: clock.now) }
        let answers = [Fixture.answer(device)] + replies
        let desk = Fixture.Desk(at: wall) { _, count in answers[min(count, answers.count) - 1] }
        let server = OAuth.Server(try Fixture.metadata(), over: desk.client, wall: wall)
        let device = try await server.device(as: Fixture.app(), scope: .init("read"))
        #expect(device.user.rawValue == "WDJB-MJHT")
        let client = try Fixture.app()
        do throws(OAuth.Error) {
            return (.success(try await server.token(for: device, as: client, clock: clock)), await desk.seconds)
        } catch {
            return (.failure(error), await desk.seconds)
        }
    }

    @Test func `the device grant asks at the pace the server sets, slower when told`() async throws {
        let poll = try await Self.poll([Self.pending("authorization_pending"), Self.pending("slow_down"), Fixture.granted("one")])
        #expect(try poll.result.get().access.value.token == "one")
        #expect(poll.seconds == [0, 5, 10, 20])
    }

    @Test func `the device grant ends when the person refuses or the code ends`() async throws {
        let refused = try await Self.poll([Self.pending("access_denied")])
        #expect(refused.result == .failure(.refused(try .init(code: .init("access_denied")))))
        #expect(try await Self.poll([Self.pending("expired_token")]).result == .failure(.ended))
        let late = try await Self.poll([Self.pending("authorization_pending")])
        #expect(late.result == .failure(.ended))
        #expect(late.seconds == [0, 5, 10, 15, 20, 25, 30, 35, 40, 45, 50, 55])
    }

    @Test func `the device grant waits twice as long after each time the server cannot be reached`() async throws {
        let poll = try await Self.poll([nil, nil, Fixture.granted("one")])
        #expect(try poll.result.get().access.value.token == "one")
        #expect(poll.seconds == [0, 5, 15, 35])
        let away = try await Self.poll([nil])
        #expect(away.result == .failure(.ended))
        #expect(away.seconds == [0, 5, 15, 35])
    }

    @Test func `a device is refused as the server refuses it`() async throws {
        let desk = Fixture.Desk([Self.pending("invalid_client"), Fixture.answer("<html>", status: .badGateway)])
        let server = try Fixture.server(desk)
        await #expect(throws: OAuth.Error.refused(try .init(code: .invalidClient))) { try await server.device(as: Fixture.app()) }
        await #expect(throws: OAuth.Error.status(.badGateway)) { try await server.device(as: Fixture.app()) }
    }

    @Test func `a server without an authorization or a device endpoint says so before anything is sent`() async throws {
        let desk = Fixture.Desk([])
        let whole = try Fixture.metadata()
        let server = try Fixture.server(desk, metadata: OAuth.Server.Metadata(issuer: whole.issuer, token: whole.token))
        #expect(throws: OAuth.Error.absent(.authorization)) { try Self.attempt(server, as: Fixture.app()) }
        await #expect(throws: OAuth.Error.absent(.device)) { try await server.device(as: Fixture.app()) }
        #expect(await desk.requests.isEmpty)
    }

    @Test func `a refusal of another kind and a failing server end the device grant`() async throws {
        #expect(try await Self.poll([Self.pending("invalid_client")]).result == .failure(.refused(try .init(code: .invalidClient))))
        #expect(try await Self.poll([Fixture.answer("", status: .badGateway)]).result == .failure(.status(.badGateway)))
    }

    @Test(arguments: [Duration.seconds(Int64.min), .seconds(-1), .zero])
    func `a device is asked for at most once a second, whatever pace it states`(interval: Duration) async throws {
        let clock = Clock.Immediate()
        let start = clock.now
        let wall = Clock.Wall { Time.Instant(secondsSinceUnixEpoch: 0) + start.duration(to: clock.now) }
        let desk = Fixture.Desk(at: wall) { _, _ in nil }
        let device = OAuth.Device(
            code: OAuth.Hidden(try .init("dev")),
            user: try .init("WDJB-MJHT"),
            verification: try Fixture.uri("https://auth.example.com/go"),
            expires: Time.Instant(secondsSinceUnixEpoch: 10),
            interval: interval
        )
        #expect(device.interval == .seconds(1))
        let server = OAuth.Server(try Fixture.metadata(), over: desk.client, wall: wall)
        await #expect(throws: OAuth.Error.ended) { try await server.token(for: device, as: Fixture.app(), clock: clock) }
        #expect(await desk.seconds == [1, 3, 7])
    }

    @Test func `a device grant that is cancelled says it was interrupted`() async throws {
        let desk = Fixture.Desk([Fixture.answer(Self.device)])
        let server = try Fixture.server(desk)
        let client = try Fixture.app()
        let device = try await server.device(as: client)
        let asked = Task { try await server.token(for: device, as: client, clock: Clock.Test()) }
        asked.cancel()
        await #expect(throws: OAuth.Error.interrupted) { try await asked.value }
        #expect(await desk.requests.count == 1)
    }

    static func token(onAClockEndingIn left: Duration) async throws -> OAuth.Token {
        let desk = Fixture.Desk([Fixture.answer(device), Fixture.granted("one")])
        let server = try Fixture.server(desk)
        let asked = try await server.device(as: Fixture.app())
        let end = Time.Instant(secondsSinceUnixEpoch: Int64.max)
        return try await server.token(for: asked, as: Fixture.app(), clock: Clock.Immediate(now: .init(end - left)))
    }

    @Test func `a device grant on a clock that ends before the next question stops the process`() async throws {
        #expect(try await Self.token(onAClockEndingIn: .seconds(5)).access.value.token == "one")
        await #expect(processExitsWith: .failure) {
            let token = try await `OAuth.Server Tests`.token(onAClockEndingIn: .seconds(4))
            print(token)
        }
    }

    @Test func `the complete verification address of a device answer is kept`() async throws {
        let answer = Self.device.replacing(
            #""interval":5"#,
            with: #""interval":5,"verification_uri_complete":"https://auth.example.com/go?user_code=WDJB-MJHT""#
        )
        let server = try Fixture.server(Fixture.Desk([Fixture.answer(answer)]))
        let device = try await server.device(as: Fixture.app())
        #expect(device.complete?.value == "https://auth.example.com/go?user_code=WDJB-MJHT")
    }

    @Test func `a pace longer than the life of the code ends the grant without a request`() async throws {
        let answer = Self.device.replacing(#""interval":5"#, with: #""interval":9223372036854775807"#)
        let desk = Fixture.Desk([Fixture.answer(answer)])
        let server = try Fixture.server(desk)
        let device = try await server.device(as: Fixture.app())
        await #expect(throws: OAuth.Error.ended) { try await server.token(for: device, as: Fixture.app(), clock: Clock.Test()) }
        #expect(await desk.requests.count == 1)
    }
}
