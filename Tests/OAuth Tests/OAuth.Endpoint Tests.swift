import IETF_RFC_3986
import OAuth
import Testing

@Suite struct `OAuth.Endpoint Tests` {
    @Test(arguments: ["https://auth.example.com/token", "http://127.0.0.1:8080/token", "http://localhost/token", "http://[::1]/token"])
    func `https, and http to the own machine, are taken`(address: String) throws {
        #expect(try OAuth.Endpoint(Fixture.uri(address)).address.value == address)
    }

    @Test(arguments: [
        "http://auth.example.com/token", "http://localhost.example.com/", "ftp://127.0.0.1/", "https://user:word@auth.example.com/",
        "https://auth.example.com/#part", "/token",
    ])
    func `any other address is refused`(address: String) throws {
        let address = try Fixture.uri(address)
        #expect(throws: OAuth.Error.insecure(address.host)) { try OAuth.Endpoint(address) }
    }
}

extension `OAuth.Endpoint Tests` {
    @Test(arguments: ["https:///token", "https://auth.example.com:65536/token"])
    func `an empty host and a port that Port cannot hold are refused`(address: String) throws {
        let address = try Fixture.uri(address)
        #expect(throws: OAuth.Error.insecure(address.host)) { try OAuth.Endpoint(address) }
    }
}
