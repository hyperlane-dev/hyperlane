/// Pre-encoded RFC 7932 empty Brotli stream (`WBITS=16`, `ISLAST=1`, `ISLASTEMPTY=1`).
pub(crate) const BROTLI_EMPTY_STREAM: &[u8] = &[0x06];

/// Minimum Brotli sliding window size in bits for compact L1-resident small-payload encoding.
pub(crate) const BROTLI_MIN_WINDOW_BITS: u32 = 10;

/// RFC 7932 window gap subtracted from `1 << lgwin` for backward distance bounds.
pub(crate) const BROTLI_WINDOW_GAP: usize = 16;

/// Maximum cached buffers retained per element type in the thread-local Brotli pool.
pub(crate) const BROTLI_MAX_POOL_PER_TYPE: usize = 16;

/// Maximum byte size of a single buffer eligible for retention in the thread-local Brotli pool.
pub(crate) const BROTLI_MAX_POOL_BYTES: usize = 2 * 1024 * 1024;

/// Maximum capacity ratio relative to requested length when reusing a pooled Brotli slice.
pub(crate) const BROTLI_POOL_MAX_WASTE_RATIO: usize = 4;

/// Minimum element capacity threshold exempt from the pooled slice waste ratio cap.
pub(crate) const BROTLI_POOL_SMALL_ELEM_THRESHOLD: usize = 256;

/// Heap-pinned scratch buffer size used when streaming encoded Brotli output (`2 * 64 KiB + 1 KiB` so payloads up to 64 KiB compress in-place).
pub(crate) const BROTLI_ENCODE_SCRATCH_LEN: usize = 132_096;

/// Stack scratch buffer size used when streaming decoded Brotli output.
pub(crate) const BROTLI_DECODE_SCRATCH_LEN: usize = 32_768;

/// Maximum speculative initial capacity when decoding Brotli payloads.
pub(crate) const BROTLI_HINT_DIRECT_CAP: usize = 256 * 1024;
