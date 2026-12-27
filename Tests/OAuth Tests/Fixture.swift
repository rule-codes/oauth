import Byte
import Clock_Concurrency
import HTTP
import HTTP_Client
import IETF_RFC_3986
import IETF_RFC_6749
import IETF_RFC_6750
import IETF_RFC_9110
import IETF_RFC_9207
import OAuth
import Time

enum Fixture {
    typealias Request = IETF.RFC.`9110`.Message.Request<[Byte]>
    typealias Response = IETF.RFC.`9110`.Message.Response<[Byte]>

    static let issuer = "https://auth.example.com"

    static let refused = #"{"error":"invalid_grant"}"#
}

extension Fixture {
    struct Chance: RandomNumberGenerator {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            let mixed = (state ^ (state >> 30)) &* 0xBF58_476D_1CE4_E5B9
            return mixed ^ (mixed >> 31)
        }
    }
}

extension Fixture {
    actor Desk {
        private(set) var requests: [Request] = []
        private(set) var seconds: [Int64] = []
        private let wall: Clock.Wall
        private let reply: @Sendable (Request, Int) async -> Response?

        init(
            at wall: Clock.Wall = Clock.Wall(fixed: Time.Instant(secondsSinceUnixEpoch: 0)),
            _ reply: @escaping @Sendable (Request, Int) async -> Response?
        ) {
            self.wall = wall
            self.reply = reply
        }

        init(_ replies: [Response]) {
            self.init { _, count in count <= replies.count ? replies[count - 1] : Fixture.answer("", status: .internalServerError) }
        }

        func answer(_ request: Request) async throws(HTTP.Client.Error) -> Response {
            requests.append(request)
            seconds.append(wall.now.seconds)
            guard let response = await reply(request, requests.count) else { throw .unreachable }
            return response
        }

        nonisolated var client: HTTP.Client {
            HTTP.Client { request throws(HTTP.Client.Error) in try await self.answer(request) }
        }

        var bodies: [String] { requests.map { Fixture.text($0.content ?? []) } }

        var addresses: [String] { requests.map { $0.target.reference ?? "" } }
    }
}

extension Fixture {
    struct Gate: Sendable {
        private let arrived = AsyncStream.makeStream(of: Void.self)
        private let opened = AsyncStream.makeStream(of: Void.self)

        func pass() async {
            arrived.continuation.finish()
            for await _ in opened.stream {}
        }

        func arrival() async { for await _ in arrived.stream {} }

        func open() { opened.continuation.finish() }
    }
}

extension Fixture {
    static func uri(_ text: String) throws -> IETF.RFC.`3986`.URI { try IETF.RFC.`3986`.URI(text) }

    static func bytes(_ text: String) -> [Byte] { text.utf8.map { Byte(bitPattern: $0) } }

    static func text(_ bytes: [Byte]) -> String { String(decoding: bytes.map(\.bitPattern), as: UTF8.self) }

    static func answer(_ text: String, status: IETF.RFC.`9110`.Status = .ok) -> Response {
        Response(status: status, content: bytes(text))
    }

    static func granted(_ access: String, refresh: String? = nil, lifetime: Int = 3600) -> Response {
        let refresh = refresh.map { #","refresh_token":"\#($0)""# } ?? ""
        return answer(#"{"access_token":"\#(access)","token_type":"bearer","expires_in":\#(lifetime)\#(refresh)}"#)
    }

    static func wall(_ clock: Clock.Test) -> Clock.Wall { Clock.Wall { clock.now.underlying } }

    static func metadata(
        challenges: [String] = ["S256"],
        absence: IETF.RFC.`9207`.Issuer.Absence = .allowed
    ) throws -> OAuth.Server.Metadata {
        OAuth.Server.Metadata(
            issuer: try IETF.RFC.`9207`.Issuer(issuer),
            token: try OAuth.Endpoint(uri(issuer + "/token")),
            authorization: try OAuth.Endpoint(uri(issuer + "/authorize")),
            registration: try OAuth.Endpoint(uri(issuer + "/register")),
            device: try OAuth.Endpoint(uri(issuer + "/device")),
            challenges: challenges,
            absence: absence
        )
    }

    static func server(_ desk: Desk, clock: Clock.Test = Clock.Test(), metadata: OAuth.Server.Metadata? = nil) throws -> OAuth.Server {
        OAuth.Server(try metadata ?? Self.metadata(), over: desk.client, wall: wall(clock))
    }

    static func app() throws -> OAuth.Client { OAuth.Client(try .init("app")) }

    static func token(_ access: String, refresh: String? = nil, lifetime: Duration? = .seconds(3600)) throws -> OAuth.Token {
        let start = Time.Instant(secondsSinceUnixEpoch: 0)
        return OAuth.Token(
            access: OAuth.Hidden(try IETF.RFC.`6750`.Bearer(token: access)),
            refresh: try refresh.map { OAuth.Hidden(try IETF.RFC.`6749`.Token.Refresh($0)) },
            issued: start,
            expires: lifetime.map { start + $0 }
        )
    }
}
