import Byte
import HTTP
import HTTP_Client
import IETF_RFC_9110

extension IETF.RFC.`9110`.Message.Request {
    func authorized(
        by token: OAuth.Token,
        writing field: (OAuth.Token) throws(IETF.RFC.`9110`.Field.Error) -> IETF.RFC.`9110`.Field
    ) throws(HTTP.Client.Error) -> Self {
        var request = self
        do throws(IETF.RFC.`9110`.Field.Error) {
            let written = try field(token)
            request.headers.remove(written.name)
            request.headers.append(written)
        } catch {
            throw .malformed
        }
        return request
    }
}
