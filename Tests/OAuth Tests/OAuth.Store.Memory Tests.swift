import OAuth
import Testing

@Suite struct `OAuth.Store.Memory Tests` {
    @Test func `it gives back the token saved last`() async throws {
        let store = OAuth.Store.Memory()
        #expect(await store.token() == nil)
        await store.save(try Fixture.token("a"))
        await store.save(try Fixture.token("b"))
        #expect(await store.token() == (try Fixture.token("b")))
    }
}
