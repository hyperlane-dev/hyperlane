use super::*;

thread_local! {
    /// Worker-local pool of boxed HTTP/2 `Stream` wrappers reused across requests.
    pub(crate) static H2_STREAM_POOL: RefCell<Vec<Stream>> = const { RefCell::new(Vec::new()) };
}
