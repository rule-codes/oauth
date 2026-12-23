extension OAuth.Store {
    public actor Memory {
        var held: OAuth.Token?

        public init(_ token: OAuth.Token? = nil) {
            self.held = token
        }
    }
}

extension OAuth.Store.Memory: OAuth.Store.`Protocol` {
    public func token() -> OAuth.Token? { held }

    public func save(_ token: OAuth.Token) { held = token }
}
