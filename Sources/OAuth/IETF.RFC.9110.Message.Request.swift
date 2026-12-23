import Byte
import HTTP
import HTTP_Client
import IETF_RFC_6750
import IETF_RFC_9110

extension IETF.RFC.`9110`.Message.Request {
    func authorized(by token: OAuth.Token) throws(HTTP.Client.Error) -> Self {
        var request = self
        request.headers.remove(.authorization)
        do throws(IETF.RFC.`9110`.Field.Error) {
            request.headers.append(IETF.RFC.`9110`.Field(name: .authorization, value: try .init(token.access.value.authorizationHeaderValue())))
        } catch {
            throw .malformed
        }
        return request
    }
}
