import Byte
public import Clock_Concurrency
import HTTP
import HTTP_Client
public import IETF_RFC_6749
import IETF_RFC_6750
import IETF_RFC_9110

extension OAuth {
    public actor Credential<Store: OAuth.Store.`Protocol`> {
        let store: Store
        let margin: Duration
        let wall: Clock.Wall
        let renew: @Sendable (OAuth.Token?) async throws(OAuth.Error) -> OAuth.Token
        var held: OAuth.Token?
        var isRead = false
        var refusal: OAuth.Error?
        var renewal: Task<Result<OAuth.Token, OAuth.Error>, Never>?

        public init(
            in store: Store,
            margin: Duration = .seconds(60),
            wall: Clock.Wall,
            renew: @escaping @Sendable (OAuth.Token?) async throws(OAuth.Error) -> OAuth.Token
        ) {
            self.store = store
            self.margin = margin
            self.wall = wall
            self.renew = renew
        }
    }
}

extension OAuth.Credential {
    public init(refreshedBy server: OAuth.Server, as client: OAuth.Client, in store: Store, margin: Duration = .seconds(60)) {
        self.init(in: store, margin: margin, wall: server.wall) { token throws(OAuth.Error) in
            guard let token else { throw .ended }
            return try await server.refresh(token, as: client)
        }
    }

    public init(
        refreshing refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>,
        by server: OAuth.Server,
        as client: OAuth.Client,
        in store: Store,
        margin: Duration = .seconds(60)
    ) {
        self.init(in: store, margin: margin, wall: server.wall) { token throws(OAuth.Error) in
            guard let token, token.refresh != nil else { return try await server.refresh(refresh, as: client, scope: token?.scope) }
            return try await server.refresh(token, as: client)
        }
    }

    public init(
        grantedBy server: OAuth.Server,
        to client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope? = nil,
        in store: Store,
        margin: Duration = .seconds(60)
    ) {
        self.init(in: store, margin: margin, wall: server.wall) { _ throws(OAuth.Error) in
            try await server.token(as: client, scope: scope)
        }
    }
}

extension OAuth.Credential {
    public func token() async throws(OAuth.Error) -> OAuth.Token {
        if let token = usable(insteadOf: nil) { return token }
        return try await token(insteadOf: nil)
    }

    public func replace(with token: OAuth.Token) async throws(OAuth.Error) {
        held = token
        isRead = true
        refusal = nil
        try await save(token)
    }

    func token(insteadOf rejected: OAuth.Token?) async throws(OAuth.Error) -> OAuth.Token {
        if let token = usable(insteadOf: rejected) { return token }
        let running = renewal ?? start(insteadOf: rejected)
        switch await running.value {
        case .success(let token): return token

        case .failure(let error):
            if case .store = error { throw error }
            guard let held, held != rejected, !held.ends(within: .zero, at: wall.now) else { throw error }
            return held
        }
    }

    private func usable(insteadOf rejected: OAuth.Token?) -> OAuth.Token? {
        guard let held, held != rejected, !held.ends(within: margin, at: wall.now) else { return nil }
        return held
    }

    private func start(insteadOf rejected: OAuth.Token?) -> Task<Result<OAuth.Token, OAuth.Error>, Never> {
        let task = Task { await self.outcome(insteadOf: rejected) }
        renewal = task
        return task
    }

    private func outcome(insteadOf rejected: OAuth.Token?) async -> Result<OAuth.Token, OAuth.Error> {
        defer { renewal = nil }
        do throws(OAuth.Error) {
            return .success(try await renewed(insteadOf: rejected))
        } catch {
            return .failure(error)
        }
    }

    private func renewed(insteadOf rejected: OAuth.Token?) async throws(OAuth.Error) -> OAuth.Token {
        try await read()
        if let token = usable(insteadOf: rejected) { return token }
        if let refusal { throw refusal }
        let old = held
        let token: OAuth.Token
        do throws(OAuth.Error) {
            token = try await renew(old)
        } catch {
            note(error, of: old)
            throw error
        }
        if let held, held != old { return held }
        held = token
        try await save(token)
        return token
    }

    private func note(_ error: OAuth.Error, of token: OAuth.Token?) {
        if case .refused = error, held == token { refusal = error }
    }

    private func read() async throws(OAuth.Error) {
        guard !isRead else { return }
        let stored: OAuth.Token?
        do throws(OAuth.Store.Error) {
            stored = try await store.token()
        } catch {
            throw .store(error)
        }
        guard !isRead else { return }
        held = stored
        isRead = true
    }

    private func save(_ token: OAuth.Token) async throws(OAuth.Error) {
        do throws(OAuth.Store.Error) {
            try await store.save(token)
        } catch {
            throw .store(error)
        }
    }
}

extension OAuth.Credential {
    nonisolated func response<Content>(
        to request: IETF.RFC.`9110`.Message.Request<[Byte]>,
        writing field: @Sendable (OAuth.Token) throws(IETF.RFC.`9110`.Field.Error) -> IETF.RFC.`9110`.Field,
        from send: @Sendable (IETF.RFC.`9110`.Message.Request<[Byte]>) async throws(HTTP.Client.Error) -> IETF.RFC.`9110`.Message.Response<Content>
    ) async throws(HTTP.Client.Error) -> IETF.RFC.`9110`.Message.Response<Content> {
        guard let token = try await current() else { return try await send(request) }
        let first = try await send(try request.authorized(by: token, writing: field))
        guard first.status == .unauthorized else { return first }
        let next: OAuth.Token
        do throws(OAuth.Error) {
            next = try await self.token(insteadOf: token)
        } catch {
            return first
        }
        return try await send(try request.authorized(by: next, writing: field))
    }

    private func current() async throws(HTTP.Client.Error) -> OAuth.Token? {
        do throws(OAuth.Error) {
            return try await token()
        } catch {
            switch error {
            case .refused, .ended: return held
            case .client(let error): throw error
            default: throw .unreachable
            }
        }
    }
}
