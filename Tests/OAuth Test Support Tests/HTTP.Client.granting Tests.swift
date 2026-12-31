import Byte
import HTTP
import HTTP_Client
import IETF_RFC_6749
import IETF_RFC_9110
import OAuth_Test_Support
import Testing

@Suite struct `HTTP.Client.granting Tests` {
    static func answer(of client: HTTP.Client) async throws -> IETF.RFC.`9110`.Message.Response<[Byte]> {
        try await client.send(.init(method: .post, target: IETF.RFC.`9110`.Target(unchecked: "/token")))
    }

    @Test func `the granting client answers with the token response`() async throws {
        let response = try IETF.RFC.`6749`.Token.Response(accessToken: .init("access-invented"), tokenType: .bearer)
        let answer = try await Self.answer(of: .granting(response))
        #expect(answer.status == .ok)
        #expect(answer.content == response.encoded().map(Byte.init(bitPattern:)))
    }

    @Test func `the refusing client answers with the status of the refusal`() async throws {
        let error = try IETF.RFC.`6749`.Token.Error(code: .invalidGrant)
        let answer = try await Self.answer(of: .refusing(error))
        #expect(answer.status == .badRequest)
    }
}
