use super::*;

/// Pluggable current-version ETag lookup used to enforce `If-Match` optimistic locking on mutating requests.
pub trait EtagValidator: Send + Sync + 'static {
    /// Returns the current strong ETag for the resource identified by `request`, if it exists.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming mutating HTTP request carrying an `If-Match` precondition.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Current resource ETag, or `None` when the resource does not exist.
    fn current_etag(&self, request: &Request) -> Option<String>;
}
