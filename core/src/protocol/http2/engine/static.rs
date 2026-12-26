use super::*;

thread_local! {
    /// Worker-local pool of boxed HTTP/2 `Stream` wrappers reused across requests.
    pub(crate) static H2_STREAM_POOL: RefCell<Vec<Stream>> = const { RefCell::new(Vec::new()) };
    /// Unique non-zero per-thread address tag identifying the active single-task HTTP/2 owner.
    pub(crate) static H2_THREAD_TAG: u8 = const { 0 };
}
