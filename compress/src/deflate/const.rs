/// Pre-encoded RFC 1951 empty raw DEFLATE stream (final fixed Huffman block with single EOB).
pub(crate) const DEFLATE_EMPTY_STREAM: &[u8] = &[0x03, 0x00];

/// Minimum output buffer reserve increment during raw deflate compression and decompression.
pub(crate) const DEFLATE_MIN_RESERVE: usize = 4096;

/// Fast raw deflate compression level for typical HTTP response payloads.
pub(crate) const DEFLATE_FAST_LEVEL: u32 = 1;

/// Maximum payload size in bytes that uses the fast raw deflate level.
pub(crate) const DEFLATE_FAST_MAX_BYTES: usize = 256 * 1024;

/// Default raw deflate compression level for large payloads requiring higher density.
pub(crate) const DEFLATE_DEFAULT_LEVEL: u32 = 4;

/// Maximum per-step output buffer growth increment while decompressing raw deflate streams.
pub(crate) const DEFLATE_MAX_GROW_STEP: usize = 1024 * 1024;

/// Maximum speculative initial capacity when decoding raw deflate payloads.
pub(crate) const DEFLATE_HINT_DIRECT_CAP: usize = 256 * 1024;

/// Maximum uncompressed payload length that reserves full input size plus framing to avoid mid-stream reallocations.
pub(crate) const DEFLATE_DIRECT_RESERVE_MAX: usize = 32 * 1024;
