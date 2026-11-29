use super::*;

thread_local! {
    /// Thread-local reusable raw DEFLATE compressor state.
    pub(crate) static DEFLATE_COMPRESSOR: RefCell<flate2::Compress> = RefCell::new(flate2::Compress::new(Compression::default(), false));
    /// Thread-local reusable raw DEFLATE decompressor state.
    pub(crate) static DEFLATE_DECOMPRESSOR: RefCell<Decompress> = RefCell::new(Decompress::new(false));
}
