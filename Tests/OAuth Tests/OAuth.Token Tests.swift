import IETF_RFC_6749
import IETF_RFC_8259
import OAuth
import Testing
import Time

@Suite struct `OAuth.Token Tests` {
    @Test func `a token ends the margin before its end, and one without an end never does`() throws {
        let token = try Fixture.token("a")
        #expect(!token.ends(within: .seconds(60), at: Time.Instant(secondsSinceUnixEpoch: 3539)))
        #expect(token.ends(within: .seconds(60), at: Time.Instant(secondsSinceUnixEpoch: 3540)))
        #expect(!token.ends(within: .zero, at: Time.Instant(secondsSinceUnixEpoch: 3599)))
        #expect(try !Fixture.token("a", lifetime: nil).ends(within: .seconds(60), at: Time.Instant(secondsSinceUnixEpoch: 1 << 32)))
    }

    @Test func `the margin is at most half of a short life`() throws {
        let token = try Fixture.token("a", lifetime: .seconds(30))
        #expect(!token.ends(within: .seconds(60), at: Time.Instant(secondsSinceUnixEpoch: 14)))
        #expect(token.ends(within: .seconds(60), at: Time.Instant(secondsSinceUnixEpoch: 15)))
    }

    @Test func `what a server adds to its answer is kept, and never printed`() async throws {
        let desk = Fixture.Desk([Fixture.answer(#"{"access_token":"a","token_type":"bearer","tenant":"https://tenant.example.com"}"#)])
        let token = try await Fixture.server(desk).token(for: OAuth.Hidden(.init("code")), as: Fixture.app())
        #expect(token.extensions.value["tenant"]?.string == "https://tenant.example.com")
        #expect(token.extensions.value["access_token"] == nil)
        #expect(!String(reflecting: token).contains("tenant.example.com"))
        #expect(try Fixture.token("a").extensions.value.isEmpty)
    }
}
