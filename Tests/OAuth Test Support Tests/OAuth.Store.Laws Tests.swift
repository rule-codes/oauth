import IETF_RFC_6750
import OAuth_Test_Support
import Testing
import Time

@Suite struct `OAuth.Store.Laws Tests` {
    static func token(_ access: String) throws -> OAuth.Token {
        OAuth.Token(
            access: OAuth.Hidden(try IETF.RFC.`6750`.Bearer(token: access)),
            issued: Time.Instant(secondsSinceUnixEpoch: 1_800_000_000)
        )
    }

    actor First: OAuth.Store.`Protocol` {
        var held: OAuth.Token?

        func token() -> OAuth.Token? { held }

        func save(_ token: OAuth.Token) { held = held ?? token }
    }

    @Test func `the store in memory keeps the laws of a store`() async throws {
        let one = try Self.token("access-invented")
        let next = try Self.token("access-renewed")
        #expect(try await OAuth.Store.Laws.keeps(OAuth.Store.Memory(), one))
        #expect(try await OAuth.Store.Laws.replaces(OAuth.Store.Memory(), one, with: next))
    }

    @Test func `a store that keeps only its first token breaks them`() async throws {
        let one = try Self.token("access-invented")
        let next = try Self.token("access-renewed")
        #expect(try await !OAuth.Store.Laws.replaces(First(), one, with: next))
    }
}
