use super::*;

thread_local! {
    /// Worker-local pool of boxed `Stream` wrappers paired with their reusable HTTP/2 state handles.
    pub(crate) static H2_STREAM_POOL: RefCell<Vec<PooledH2Stream>> =
        const { RefCell::new(Vec::new()) };
    /// Worker-local pool of reusable heap byte buffers backing large HTTP/2 DATA frames.
    pub(crate) static H2_BODY_POOL: RefCell<Vec<Vec<u8>>> =
        const { RefCell::new(Vec::new()) };
}
