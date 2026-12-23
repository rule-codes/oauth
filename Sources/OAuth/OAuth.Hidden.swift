extension OAuth {
    public struct Hidden<Value: Hashable & Sendable>: Hashable, Sendable {
        public let value: Value

        public init(_ value: Value) {
            self.value = value
        }
    }
}

extension OAuth.Hidden: CustomStringConvertible {
    public var description: String { "hidden" }
}

extension OAuth.Hidden: CustomDebugStringConvertible {
    public var debugDescription: String { description }
}

#if !hasFeature(Embedded)
    extension OAuth.Hidden: CustomReflectable {
        public var customMirror: Mirror { Mirror(self, children: []) }
    }
#endif
