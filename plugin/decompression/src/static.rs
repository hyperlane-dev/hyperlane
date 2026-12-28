use super::*;

/// Global compiled decompression engine installed once via [`DecompressionPlugin::init`].
pub(crate) static DECOMPRESSION_ENGINE: OnceLock<DecompressionEngine> = OnceLock::new();

/// Global counter assigning worker threads to distinct cache-line-aligned telemetry stripes.
pub(crate) static TELEMETRY_STRIPE_COUNTER: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    /// Worker-local stripe index into [`DecompressionEngineInner::telemetry`].
    pub(crate) static TELEMETRY_STRIPE_IDX: usize =
        TELEMETRY_STRIPE_COUNTER.fetch_add(1, Ordering::Relaxed) & (TELEMETRY_STRIPE_COUNT - 1);

    /// Worker-local reusable 8 KiB decompression chunk buffer eliminating per-request stack zeroing.
    pub(crate) static DECODE_SCRATCH_BUF: RefCell<Box<[u8; DECODE_CHUNK_BYTES]>> =
        RefCell::new(Box::new([0u8; DECODE_CHUNK_BYTES]));

    /// Worker-local reusable raw-deflate inflate state eliminating per-request ~40 KiB allocations.
    pub(crate) static TLS_DECOMPRESS_RAW: RefCell<Decompress> =
        RefCell::new(Decompress::new(false));

    /// Worker-local reusable zlib-wrapped inflate state eliminating per-request ~40 KiB allocations.
    pub(crate) static TLS_DECOMPRESS_ZLIB: RefCell<Decompress> =
        RefCell::new(Decompress::new(true));
}
