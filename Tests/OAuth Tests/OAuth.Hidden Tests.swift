import IETF_RFC_6749
import IETF_RFC_6750
import IETF_RFC_7636
import OAuth
import Random
import Testing

@Suite struct `OAuth.Hidden Tests` {
    @Test func `a token shows none of its secrets, however it is printed`() throws {
        let token = try Fixture.token("access-word", refresh: "refresh-word")
        var dumped = ""
        dump(token, to: &dumped)
        for text in ["\(token)", String(reflecting: token), dumped, "\(token.access)", "\([token.refresh])"] {
            #expect(!text.contains("-word"))
            #expect(text.contains("hidden"))
        }
        #expect(token.access.value.token == "access-word")
    }

    @Test func `a client and an attempt show none of their secrets`() throws {
        let client = OAuth.Client(try .init("app"), authentication: .post(OAuth.Hidden(try .init("client-word"))))
        #expect(!String(reflecting: client).contains("client-word"))
        var generator = Random.Splitmix64(seed: 1)
        let attempt = try Fixture.server(Fixture.Desk([])).attempt(
            as: client,
            redirect: Fixture.uri("https://app.example.com/back"),
            using: &generator
        )
        #expect(!String(reflecting: attempt).contains(attempt.verifier.value.rawValue))
    }
}
