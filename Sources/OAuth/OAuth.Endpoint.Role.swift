extension OAuth.Endpoint {
    // UNFROZEN: a list of endpoints that will grow
    public enum Role: Hashable, Sendable {
        case server
        case authorization
        case token
        case registration
        case device
    }
}
