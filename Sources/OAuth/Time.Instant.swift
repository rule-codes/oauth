import Time

extension Time.Instant {
    func end(of lifetime: Duration) throws(OAuth.Error) -> Time.Instant {
        do throws(Time.Instant.Error) {
            return try advanced(exactly: lifetime)
        } catch {
            throw .malformed
        }
    }
}
