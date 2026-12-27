import IETF_RFC_3986
import IETF_RFC_8414
import IETF_RFC_9207
import OAuth
import Testing

@Suite struct `OAuth.Server.Metadata Tests` {
    static func document(issuer: String = Fixture.issuer, token: String = "https://auth.example.com/token", more: String = "") -> String {
        #"{"issuer":"\#(issuer)","token_endpoint":"\#(token)","authorization_endpoint":"https://auth.example.com/authorize","response_types_supported":["code"]\#(more)}"#
    }

    static func read(_ text: String) throws -> OAuth.Server.Metadata {
        try OAuth.Server.Metadata(decoding: Fixture.bytes(text), from: .init(Fixture.issuer))
    }

    @Test func `the endpoints, the device endpoint and the issuer promise are read`() throws {
        let more =
            #","device_authorization_endpoint":"https://auth.example.com/device","authorization_response_iss_parameter_supported":true,"code_challenge_methods_supported":["S256"]"#
        let metadata = try Self.read(Self.document(more: more))
        #expect(metadata.token.address.value == "https://auth.example.com/token")
        #expect(metadata.device?.address.value == "https://auth.example.com/device")
        #expect(metadata.registration == nil)
        #expect(metadata.absence == .forbidden)
        #expect(metadata.challenges == ["S256"])
        #expect(try Self.read(Self.document()).absence == .allowed)
    }

    @Test func `the registration endpoint is read`() throws {
        let metadata = try Self.read(Self.document(more: #","registration_endpoint":"https://auth.example.com/register""#))
        #expect(metadata.registration?.address.value == "https://auth.example.com/register")
    }

    @Test func `another issuer, an endpoint without https and a missing token endpoint are refused`() throws {
        #expect(throws: OAuth.Error.metadata(.issuerMismatch)) { try Self.read(Self.document(issuer: "https://other.example.com")) }
        #expect(throws: OAuth.Error.self) { try Self.read(Self.document(token: "http://auth.example.com/token")) }
        #expect(throws: OAuth.Error.absent(.token)) {
            try Self.read(
                #"{"issuer":"https://auth.example.com","authorization_endpoint":"https://auth.example.com/a","response_types_supported":["token"],"grant_types_supported":["implicit"]}"#
            )
        }
        #expect(throws: OAuth.Error.metadata(.notAnObject)) { try Self.read("[]") }
    }

    @Test func `a document that is no JSON, names no issuer or has an address that cannot be read is refused`() throws {
        #expect(throws: OAuth.Error.metadata(.missingParameter("issuer"))) { try Self.read("{}") }
        #expect(throws: OAuth.Error.malformed) {
            try Self.read(Self.document(more: #","device_authorization_endpoint":"https://[""#))
        }
        let error = #expect(throws: OAuth.Error.self) { try Self.read("{") }
        guard case .metadata(.invalidJSON) = error else {
            Issue.record("\(String(describing: error))")
            return
        }
    }
}
