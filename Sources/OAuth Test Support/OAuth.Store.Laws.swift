public import OAuth

extension OAuth.Store {
    public enum Laws {}
}

extension OAuth.Store.Laws {
    public static func keeps(
        _ store: some OAuth.Store.`Protocol`,
        _ token: OAuth.Token
    ) async throws(OAuth.Store.Error) -> Bool {
        try await store.save(token)
        return try await store.token() == token
    }

    public static func replaces(
        _ store: some OAuth.Store.`Protocol`,
        _ token: OAuth.Token,
        with next: OAuth.Token
    ) async throws(OAuth.Store.Error) -> Bool {
        try await store.save(token)
        try await store.save(next)
        return try await store.token() == next
    }
}
