use super::*;

thread_local! {
    /// Thread-local reusable fast gzip compressor state for small and medium payloads.
    pub(crate) static GZIP_FAST_COMPRESSOR: RefCell<flate2::Compress> =
        RefCell::new(flate2::Compress::new_gzip(Compression::new(GZIP_FAST_LEVEL), GZIP_WINDOW_BITS));
    /// Thread-local reusable gzip compressor state for large payloads.
    pub(crate) static GZIP_COMPRESSOR: RefCell<flate2::Compress> =
        RefCell::new(flate2::Compress::new_gzip(Compression::new(GZIP_DEFAULT_LEVEL), GZIP_WINDOW_BITS));
}
