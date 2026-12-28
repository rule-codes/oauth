import Byte
public import Clock_Concurrency
import HTTP
import HTTP_Client
public import IETF_RFC_3986
public import IETF_RFC_6749
import IETF_RFC_7636
import IETF_RFC_8259
import IETF_RFC_8628
import IETF_RFC_9110
import IETF_RFC_9207
import Time
import WHATWG_URL_Form_Encoding

extension OAuth.Server {
    public func token(
        for attempt: OAuth.Attempt,
        answer: IETF.RFC.`3986`.URI,
        as client: OAuth.Client
    ) async throws(OAuth.Error) -> OAuth.Token {
        let code = try code(of: attempt, in: answer)
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`7636`.Token.request(
                code: code,
                redirectURI: attempt.redirect,
                clientID: client.named,
                verifier: attempt.verifier.value,
                extensions: extensions + client.proof
            ).body
        }
        return try await token(answering: body, as: client, scope: attempt.scope)
    }

    func code(of attempt: OAuth.Attempt, in answer: IETF.RFC.`3986`.URI) throws(OAuth.Error) -> IETF.RFC.`6749`.Authorization.Code {
        let redirect = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in try IETF.RFC.`6749`.Authorization.Redirect(uri: answer) }
        guard redirect.state == attempt.state.value else { throw .state }
        switch redirect {
        case .error(let error):
            do throws(IETF.RFC.`6749`.Error) {
                try IETF.RFC.`9207`.Authorization.check(error, issuer: metadata.issuer, absence: metadata.absence)
            } catch {
                throw .issuer
            }
            throw .forbidden(error)

        case .response(let response):
            do throws(IETF.RFC.`6749`.Error) {
                try IETF.RFC.`9207`.Authorization.check(response, issuer: metadata.issuer, absence: metadata.absence)
            } catch {
                throw .issuer
            }
            return response.code
        }
    }
}

extension OAuth.Server {
    public func token(as client: OAuth.Client, scope: IETF.RFC.`6749`.Scope? = nil) async throws(OAuth.Error) -> OAuth.Token {
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`6749`.Client.Request(scope: scope, clientID: client.named, extensions: extensions + client.proof).body
        }
        return try await token(answering: body, as: client, scope: scope)
    }

    public func token(
        for code: OAuth.Hidden<IETF.RFC.`6749`.Authorization.Code>,
        redirect: IETF.RFC.`3986`.URI? = nil,
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope? = nil
    ) async throws(OAuth.Error) -> OAuth.Token {
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`6749`.Token.Request(
                code: code.value,
                redirectURI: redirect,
                clientID: client.named,
                extensions: extensions + client.proof
            ).body
        }
        return try await token(answering: body, as: client, scope: scope)
    }

    public func refresh(_ token: OAuth.Token, as client: OAuth.Client) async throws(OAuth.Error) -> OAuth.Token {
        guard let refresh = token.refresh else { throw .ended }
        if let renewable = token.renewable, renewable <= wall.now { throw .ended }
        return try await self.refresh(refresh, as: client, scope: token.scope, renewable: token.renewable)
    }

    public func refresh(
        _ refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>,
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope? = nil
    ) async throws(OAuth.Error) -> OAuth.Token {
        try await self.refresh(refresh, as: client, scope: scope, renewable: nil)
    }

    public func token(
        for grant: [IETF.RFC.`6749`.Parameter],
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope? = nil
    ) async throws(OAuth.Error) -> OAuth.Token {
        let named = client.named.map { [IETF.RFC.`6749`.Parameter(name: "client_id", value: $0.description)] } ?? []
        let body = WHATWG.Form_URL_Encoded.serialize((grant + named + extensions + client.proof).map { ($0.name, $0.value) })
        return try await token(answering: body, as: client, scope: scope)
    }

    private func refresh(
        _ refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>,
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope?,
        renewable: Time.Instant?
    ) async throws(OAuth.Error) -> OAuth.Token {
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`6749`.Token.Refresh.Request(
                refreshToken: refresh.value,
                clientID: client.named,
                extensions: extensions + client.proof
            ).body
        }
        return try await token(answering: body, as: client, scope: scope, replacing: refresh, renewable: renewable)
    }
}

extension OAuth.Server {
    public func token(
        for device: OAuth.Device,
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope? = nil,
        clock: some Clock.`Protocol`<Duration>
    ) async throws(OAuth.Error) -> OAuth.Token {
        let body = try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in
            try IETF.RFC.`8628`.Token.Request(
                deviceCode: device.code.value,
                clientID: client.named,
                extensions: client.proof
            ).body
        }
        var interval = device.interval
        while interval < device.expires - wall.now {
            do {
                try await clock.sleep(for: interval)
            } catch {
                throw .interrupted
            }
            do throws(OAuth.Error) {
                return try await token(answering: body, as: client, scope: scope)
            } catch {
                interval = try OAuth.Server.interval(after: error, interval, left: device.expires - wall.now)
            }
        }
        throw .ended
    }

    static func interval(after error: OAuth.Error, _ interval: Duration, left: Duration) throws(OAuth.Error) -> Duration {
        switch error {
        case .client(.unreachable): return min(interval, left / 2) * 2

        case .refused(let refusal):
            guard let code = IETF.RFC.`8628`.Token.Error.Code(refusal) else { throw error }
            if code == .expiredToken { throw .ended }
            guard !code.isFinal, let next = code.interval(after: interval) else { throw error }
            return next

        default: throw error
        }
    }
}

extension OAuth.Server {
    static func message<Message>(
        _ make: () throws(IETF.RFC.`6749`.Error) -> Message
    ) throws(OAuth.Error) -> Message {
        do throws(IETF.RFC.`6749`.Error) {
            return try make()
        } catch {
            throw .message(error)
        }
    }

    func token(
        answering body: String,
        as client: OAuth.Client,
        scope: IETF.RFC.`6749`.Scope?,
        replacing refresh: OAuth.Hidden<IETF.RFC.`6749`.Token.Refresh>? = nil,
        renewable: Time.Instant? = nil
    ) async throws(OAuth.Error) -> OAuth.Token {
        let asked = wall.now
        let response = try await answer(to: body, at: metadata.token, as: client)
        let bytes = (response.content ?? []).map(\.bitPattern)
        if let refusal = OAuth.Server.refusal(in: bytes) { throw .refused(refusal) }
        guard response.status.isSuccessful else { throw .status(response.status) }
        let read = try reply(decoding: bytes)
        return try OAuth.Token(read, asked: asked, scope: scope, replacing: refresh, renewable: renewable)
    }

    private func reply(decoding bytes: [UInt8]) throws(OAuth.Error) -> IETF.RFC.`6749`.Token.Response {
        if let object = object(in: bytes) {
            return try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in try IETF.RFC.`6749`.Token.Response(json: object) }
        }
        return try OAuth.Server.message { () throws(IETF.RFC.`6749`.Error) in try IETF.RFC.`6749`.Token.Response(decoding: bytes) }
    }

    private func object(in bytes: [UInt8]) -> IETF.RFC.`8259`.Object? {
        guard !metadata.bearers.isEmpty else { return nil }
        let value: IETF.RFC.`8259`.Value
        do throws(IETF.RFC.`8259`.Error) {
            value = try IETF.RFC.`8259`.Decode.parse(bytes.map { Byte(bitPattern: $0) })
        } catch {
            return nil
        }
        guard var object = value.object else { return nil }
        if let kind = object["token_type"]?.string, metadata.bearers.contains(kind) {
            object["token_type"] = .string(IETF.RFC.`6749`.Token.Kind.bearer.description)
        }
        return object
    }

    static func refusal(in bytes: [UInt8]) -> IETF.RFC.`6749`.Token.Error? {
        do throws(IETF.RFC.`6749`.Error) {
            return try IETF.RFC.`6749`.Token.Error(decoding: bytes)
        } catch {
            return nil
        }
    }
}
