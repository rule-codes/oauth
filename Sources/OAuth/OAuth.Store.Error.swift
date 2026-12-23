extension OAuth.Store {
    @frozen public enum Error: Swift.Error, Hashable {
        case unreadable
        case unwritable
    }
}
