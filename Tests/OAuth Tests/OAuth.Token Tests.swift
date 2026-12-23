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
}
