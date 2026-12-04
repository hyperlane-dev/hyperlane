use super::*;

thread_local! {
    /// Thread-local typed buffer pool reused across Brotli encode and decode operations.
    pub(crate) static BROTLI_BUFFER_POOL: RefCell<BrotliBufferPool> = RefCell::new(BrotliBufferPool::default());
    /// Thread-local reusable scratch buffer for Brotli streaming encode output.
    pub(crate) static BROTLI_ENCODE_SCRATCH: RefCell<[u8; BROTLI_ENCODE_SCRATCH_LEN]> = const { RefCell::new([0u8; BROTLI_ENCODE_SCRATCH_LEN]) };
    /// Thread-local reusable scratch buffer for Brotli streaming decode output.
    pub(crate) static BROTLI_DECODE_SCRATCH: RefCell<[u8; BROTLI_DECODE_SCRATCH_LEN]> = const { RefCell::new([0u8; BROTLI_DECODE_SCRATCH_LEN]) };
}
