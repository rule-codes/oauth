import Byte
import Clock_Concurrency
import HTTP
import HTTP_Client
import IETF_RFC_3986
import IETF_RFC_6749
import IETF_RFC_6750
import IETF_RFC_9110
import OAuth
import Testing

@Suite struct `OAuth.Credential Tests` {
    struct Broken: OAuth.Store.`Protocol` {
        var isReadable = true

        func token() async throws(OAuth.Store.Error) -> OAuth.Token? {
            guard isReadable else { throw .unreadable }
            return nil
        }

        func save(_ token: OAuth.Token) async throws(OAuth.Store.Error) { throw .unwritable }
    }

    struct Slow: OAuth.Store.`Protocol` {
        let gate = Fixture.Gate()

        func token() async throws(OAuth.Store.Error) -> OAuth.Token? {
            await gate.pass()
            return nil
        }

        func save(_ token: OAuth.Token) async throws(OAuth.Store.Error) {}
    }

    static func api(accepting tokens: Set<String>) -> Fixture.Desk {
        Fixture.Desk { request, _ in
            let given = request.headers[.authorization].map(\.text)
            let isKnown = given.count == 1 && tokens.contains { given == ["Bearer " + $0] }
            return Fixture.answer("", status: isKnown ? .ok : .unauthorized)
        }
    }

    static func request() -> Fixture.Request {
        Fixture.Request(method: .get, target: .init(unchecked: "/things"), headers: [.init(name: .authorization, value: .init(unchecked: "Basic old"))])
    }

    static func statuses(of client: HTTP.Client, count: Int) async throws -> [IETF.RFC.`9110`.Status] {
        try await withThrowingTaskGroup(of: IETF.RFC.`9110`.Status.self) { group in
            for _ in 0..<count { group.addTask { try await client.send(Self.request()).status } }
            var statuses: [IETF.RFC.`9110`.Status] = []
            for try await status in group { statuses.append(status) }
            return statuses
        }
    }

    @Test func `the token is put on the request in the place of what stood there, and kept until shortly before its end`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk([Fixture.granted("two", refresh: "next")])
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let api = Self.api(accepting: ["one", "two"])
        let client = api.client.authorized(by: OAuth.Credential(refreshedBy: try Fixture.server(desk, clock: clock), as: try Fixture.app(), in: store))
        #expect(try await client.send(Self.request()).status == .ok)
        await clock.advance(by: .seconds(3539))
        #expect(try await client.stream(Self.request()).status == .ok)
        #expect(await desk.requests.isEmpty)
        await clock.advance(by: .seconds(1))
        #expect(try await client.send(Self.request()).status == .ok)
        #expect(await desk.requests.count == 1)
        #expect(await api.requests.map { $0.headers[.authorization].map(\.text) } == [["Bearer one"], ["Bearer one"], ["Bearer two"]])
        #expect(await store.token()?.refresh?.value.rawValue == "next")
    }

    @Test func `twenty requests at the moment a token ends share one refresh`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk { _, _ in Fixture.granted("two") }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let api = Self.api(accepting: ["two"])
        let client = api.client.authorized(by: OAuth.Credential(refreshedBy: try Fixture.server(desk, clock: clock), as: try Fixture.app(), in: store))
        await clock.advance(by: .seconds(3600))
        #expect(try await Self.statuses(of: client, count: 20) == Array(repeating: .ok, count: 20))
        #expect(await desk.requests.count == 1)
        #expect(await api.requests.count == 20)
    }

    @Test func `twenty requests answered 401 share one refresh, and each is tried again once`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("two") }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let api = Self.api(accepting: ["two"])
        let client = api.client.authorized(by: OAuth.Credential(refreshedBy: try Fixture.server(desk), as: try Fixture.app(), in: store))
        #expect(try await Self.statuses(of: client, count: 20) == Array(repeating: .ok, count: 20))
        #expect(await desk.requests.count == 1)
        #expect(await api.requests.count <= 40)
    }

    @Test func `a refresh that is refused is asked once, and the server's own 401 comes back`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk { _, _ in Fixture.answer(Fixture.refused, status: .badRequest) }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(desk, clock: clock), as: try Fixture.app(), in: store)
        let api = Self.api(accepting: ["fresh"])
        let client = api.client.authorized(by: credential)
        await clock.advance(by: .seconds(3600))
        #expect(try await client.send(Self.request()).status == .unauthorized)
        #expect(try await client.send(Self.request()).status == .unauthorized)
        #expect(await api.requests.map { $0.headers[.authorization].map(\.text) } == [["Bearer one"], ["Bearer one"]])
        #expect(await desk.requests.count == 1)
        await #expect(throws: OAuth.Error.refused(try .init(code: .invalidGrant))) { try await credential.token() }
        try await credential.replace(with: Fixture.token("fresh", lifetime: nil))
        #expect(try await client.send(Self.request()).status == .ok)
        #expect(await store.token()?.access.value.token == "fresh")
    }

    @Test func `a second 401 comes back, with no third try`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("two") }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let api = Self.api(accepting: [])
        let client = api.client.authorized(by: OAuth.Credential(refreshedBy: try Fixture.server(desk), as: try Fixture.app(), in: store))
        #expect(try await client.send(Self.request()).status == .unauthorized)
        #expect(await api.requests.count == 2)
        #expect(await desk.requests.count == 1)
    }

    @Test func `a server that cannot be reached does no harm while the token still holds`() async throws {
        let clock = Clock.Test()
        let away = HTTP.Client { _ throws(HTTP.Client.Error) in throw .unreachable }
        let server = OAuth.Server(try Fixture.metadata(), over: away, wall: Fixture.wall(clock))
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let client = Self.api(accepting: ["one"]).client.authorized(by: OAuth.Credential(refreshedBy: server, as: try Fixture.app(), in: store))
        await clock.advance(by: .seconds(3550))
        #expect(try await client.send(Self.request()).status == .ok)
        await clock.advance(by: .seconds(50))
        await #expect(throws: HTTP.Client.Error.unreachable) { try await client.send(Self.request()) }
    }

    @Test func `a renewal of the caller's own gives the first token and each next one, once for calls that wait together`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk { _, _ in Fixture.answer("") }
        let credential = OAuth.Credential(in: OAuth.Store.Memory(), wall: Fixture.wall(clock)) { old throws(OAuth.Error) in
            do throws(HTTP.Client.Error) { _ = try await desk.client.send(Self.request()) } catch { throw .client(error) }
            do {
                return try Fixture.token(old == nil ? "one" : "two", lifetime: old == nil ? .seconds(1800) : nil)
            } catch {
                throw .malformed
            }
        }
        let client = Self.api(accepting: ["one", "two"]).client.authorized(by: credential)
        #expect(try await Self.statuses(of: client, count: 20) == Array(repeating: .ok, count: 20))
        #expect(await desk.requests.count == 1)
        await clock.advance(by: .seconds(1739))
        #expect(try await credential.token().access.value.token == "one")
        await clock.advance(by: .seconds(1))
        #expect(try await credential.token().access.value.token == "two")
        #expect(await desk.requests.count == 2)
    }

    @Test func `client credentials ask for the first token and for each next one`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk { _, count in Fixture.granted("t\(count)") }
        let credential = OAuth.Credential(grantedBy: try Fixture.server(desk, clock: clock), to: try Fixture.app(), in: OAuth.Store.Memory())
        #expect(try await credential.token().access.value.token == "t1")
        #expect(try await credential.token().access.value.token == "t1")
        await clock.advance(by: .seconds(3600))
        #expect(try await credential.token().access.value.token == "t2")
        #expect(await desk.bodies.last == "grant_type=client_credentials&client_id=app")
    }

    @Test func `a refresh token alone gets the first token, and a newer one takes its place`() async throws {
        let clock = Clock.Test()
        let desk = Fixture.Desk { _, count in Fixture.granted("t\(count)", refresh: count == 2 ? "next" : nil) }
        let credential = OAuth.Credential(
            refreshing: OAuth.Hidden(try .init("kept")),
            by: try Fixture.server(desk, clock: clock),
            as: try Fixture.app(),
            in: OAuth.Store.Memory()
        )
        for access in ["t1", "t2", "t3"] {
            #expect(try await credential.token().access.value.token == access)
            #expect(try await credential.token().access.value.token == access)
            await clock.advance(by: .seconds(3600))
        }
        #expect(
            await desk.bodies == ["kept", "kept", "next"].map { "grant_type=refresh_token&refresh_token=\($0)&client_id=app" }
        )
    }

    @Test func `a stored token without a refresh token is renewed with the one given`() async throws {
        let desk = Fixture.Desk([Fixture.granted("two")])
        let store = OAuth.Store.Memory(try Fixture.token("one", lifetime: .zero))
        let credential = OAuth.Credential(refreshing: OAuth.Hidden(try .init("kept")), by: try Fixture.server(desk), as: try Fixture.app(), in: store)
        #expect(try await credential.token().access.value.token == "two")
        #expect(await store.token()?.refresh?.value.rawValue == "kept")
    }

    @Test func `a store that cannot be written says so once, and the new token is still used`() async throws {
        let desk = Fixture.Desk { _, _ in Fixture.granted("one") }
        let credential = OAuth.Credential(grantedBy: try Fixture.server(desk), to: try Fixture.app(), in: Broken())
        await #expect(throws: OAuth.Error.store(.unwritable)) { try await credential.token() }
        #expect(try await credential.token().access.value.token == "one")
        #expect(await desk.requests.count == 1)
    }

    @Test func `with no token at all the request goes as it is`() async throws {
        let api = Self.api(accepting: [])
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(Fixture.Desk([])), as: try Fixture.app(), in: OAuth.Store.Memory())
        #expect(try await api.client.authorized(by: credential).send(Self.request()).status == .unauthorized)
        #expect(await api.requests.map { $0.headers[.authorization].map(\.text) } == [["Basic old"]])
    }

    @Test func `a store that cannot be read says so, and a request is not sent without its token`() async throws {
        let api = Self.api(accepting: [])
        let credential = OAuth.Credential(grantedBy: try Fixture.server(Fixture.Desk([])), to: try Fixture.app(), in: Broken(isReadable: false))
        await #expect(throws: OAuth.Error.store(.unreadable)) { try await credential.token() }
        await #expect(throws: HTTP.Client.Error.unreachable) { try await api.client.authorized(by: credential).send(Self.request()) }
        #expect(await api.requests.isEmpty)
    }

    @Test func `a service with a header of its own gets the token there, and nothing else is touched`() async throws {
        let name = try IETF.RFC.`9110`.Field.Name("X-Own-Token")
        let api = Fixture.Desk { request, _ in
            Fixture.answer("", status: request.headers[name].map(\.text) == ["two"] ? .ok : .unauthorized)
        }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(Fixture.Desk([Fixture.granted("two")])), as: try Fixture.app(), in: store)
        let client = api.client.authorized(by: credential) { token throws(IETF.RFC.`9110`.Field.Error) in
            IETF.RFC.`9110`.Field(name: name, value: try .init(token.access.value.token))
        }
        var request = Self.request()
        request.headers.append(IETF.RFC.`9110`.Field(name: name, value: .init(unchecked: "old")))
        #expect(try await client.send(request).status == .ok)
        #expect(await api.requests.map { $0.headers[name].map(\.text) } == [["one"], ["two"]])
        #expect(await api.requests.last?.headers[.authorization] == request.headers[.authorization])
    }

    enum Order: CaseIterable, Sendable {
        case originFirst, credentialFirst
    }

    @Test(arguments: Order.allCases)
    func `the token goes to the client's own origins, and a call to another host goes without it`(order: Order) async throws {
        let api = Fixture.Desk { _, _ in Fixture.answer("") }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again"))
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(Fixture.Desk([])), as: try Fixture.app(), in: store)
        let origin = IETF.RFC.`3986`.URI(unchecked: "https://api.shop.example")
        let other = IETF.RFC.`3986`.URI(unchecked: "https://files.shop.example")
        let client =
            switch order {
            case .originFirst: api.client.origin(origin, and: [other]).authorized(by: credential)
            case .credentialFirst: api.client.authorized(by: credential).origin(origin, and: [other])
            }
        let addresses = ["https://api.shop.example/a", "https://files.shop.example/b", "https://elsewhere.example/c", "http://api.shop.example/d"]
        for address in addresses {
            let target = IETF.RFC.`3986`.URI(unchecked: address)
            let request = Fixture.Request(method: .get, target: .resource(target))
            #expect(try await client.reaching(target).send(request).status == .ok)
            #expect(try await client.reaching(target).stream(request).status == .ok)
        }
        #expect(
            await api.requests.map { $0.headers[.authorization].map(\.text) }
                == [["Bearer one"], ["Bearer one"], ["Bearer one"], ["Bearer one"], [], [], [], []]
        )
    }

    @Test func `a token that no header can hold is not sent`() async throws {
        let api = Self.api(accepting: [])
        let store = OAuth.Store.Memory(try Fixture.token("a\0b"))
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(Fixture.Desk([])), as: try Fixture.app(), in: store)
        await #expect(throws: HTTP.Client.Error.malformed) { try await api.client.authorized(by: credential).send(Self.request()) }
        #expect(await api.requests.isEmpty)
    }

    @Test func `a token given while the store is read goes before what the store holds`() async throws {
        let desk = Fixture.Desk([])
        let store = Slow()
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(desk), as: try Fixture.app(), in: store)
        let asked = Task { try await credential.token() }
        await store.gate.arrival()
        try await credential.replace(with: Fixture.token("given"))
        store.gate.open()
        #expect(try await asked.value.access.value.token == "given")
        #expect(await desk.requests.isEmpty)
    }

    @Test(arguments: [Fixture.granted("two"), Fixture.answer(Fixture.refused, status: .badRequest)])
    func `a token given during a refresh stays, whatever the refresh answers, and is refreshed in its turn`(first: Fixture.Response) async throws {
        let clock = Clock.Test()
        let gate = Fixture.Gate()
        let desk = Fixture.Desk { _, count in
            if count == 1 { await gate.pass() }
            return count == 1 ? first : Fixture.granted("three")
        }
        let store = OAuth.Store.Memory(try Fixture.token("one", refresh: "again", lifetime: .zero))
        let credential = OAuth.Credential(refreshedBy: try Fixture.server(desk, clock: clock), as: try Fixture.app(), in: store)
        let asked = Task { try await credential.token() }
        await gate.arrival()
        try await credential.replace(with: Fixture.token("given", refresh: "newer"))
        gate.open()
        #expect(try await asked.value.access.value.token == "given")
        #expect(await store.token()?.access.value.token == "given")
        await clock.advance(by: .seconds(3600))
        #expect(try await credential.token().access.value.token == "three")
        #expect(await desk.bodies.last == "grant_type=refresh_token&refresh_token=newer&client_id=app")
    }
}
