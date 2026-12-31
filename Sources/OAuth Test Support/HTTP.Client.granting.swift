import Byte_Test_Support
public import HTTP_Client
public import IETF_RFC_6749
import IETF_RFC_9110

extension HTTP.Client {
    public static func granting(_ response: IETF.RFC.`6749`.Token.Response) -> HTTP.Client {
        let content = response.encoded().map(Byte.init(bitPattern:))
        return .answered { _ in IETF.RFC.`9110`.Message.Response(status: .ok, content: content) }
    }

    public static func refusing(_ error: IETF.RFC.`6749`.Token.Error) -> HTTP.Client {
        let content = error.encoded().map(Byte.init(bitPattern:))
        return .answered { _ in IETF.RFC.`9110`.Message.Response(status: error.status(), content: content) }
    }
}
