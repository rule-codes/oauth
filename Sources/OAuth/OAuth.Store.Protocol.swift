extension OAuth.Store {
    public protocol `Protocol`: Sendable {
        func token() async throws(OAuth.Store.Error) -> OAuth.Token?

        func save(_ token: OAuth.Token) async throws(OAuth.Store.Error)
    }
}
