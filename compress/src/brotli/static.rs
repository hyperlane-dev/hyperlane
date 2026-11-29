use super::*;

thread_local! {
    /// Thread-local typed buffer pool reused across Brotli encode and decode operations.
    pub(crate) static BROTLI_BUFFER_POOL: RefCell<BrotliBufferPool> = RefCell::new(BrotliBufferPool::default());
}
