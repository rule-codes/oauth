import IETF_RFC_6749
import IETF_RFC_7591
import OAuth
import Testing
import Time

@Suite struct `OAuth.Client Tests` {
    static func information(method: String?, secret: String?) throws -> IETF.RFC.`7591`.Information {
        IETF.RFC.`7591`.Information(
            identifier: try .init("app"),
            secret: secret.map { .init($0, expiry: Time.Instant(secondsSinceUnixEpoch: 9)) },
            metadata: .init(tokenEndpointAuthMethod: method)
        )
    }

    @Test func `a registered client authenticates as the server answered`() throws {
        let hidden = OAuth.Hidden(try IETF.RFC.`6749`.Client.Secret("word"))
        #expect(try OAuth.Client(Self.information(method: nil, secret: "word")).authentication == .basic(hidden))
        #expect(try OAuth.Client(Self.information(method: "client_secret_post", secret: "word")).authentication == .post(hidden))
        #expect(try OAuth.Client(Self.information(method: "none", secret: nil)).authentication == .none)
        #expect(try OAuth.Client(Self.information(method: nil, secret: nil)).authentication == .none)
        #expect(try OAuth.Client(Self.information(method: nil, secret: "word")).expires == Time.Instant(secondsSinceUnixEpoch: 9))
    }

    @Test func `a method this package has not, or a secret that is missing, is refused`() throws {
        #expect(throws: OAuth.Error.authentication("private_key_jwt")) {
            try OAuth.Client(Self.information(method: "private_key_jwt", secret: "word"))
        }
        #expect(throws: OAuth.Error.authentication("client_secret_basic")) {
            try OAuth.Client(Self.information(method: "client_secret_basic", secret: nil))
        }
    }

    @Test func `a secret that RFC 6749 does not allow is refused`() throws {
        #expect(throws: OAuth.Error.message(.invalidParameter("client_secret", reason: "must contain only VSCHAR characters"))) {
            try OAuth.Client(Self.information(method: nil, secret: "wo\nrd"))
        }
    }
}
