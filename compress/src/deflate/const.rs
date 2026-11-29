/// Minimum output buffer reserve increment during raw deflate compression and decompression.
pub(crate) const DEFLATE_MIN_RESERVE: usize = 4096;

/// Maximum per-step output buffer growth increment while decompressing raw deflate streams.
pub(crate) const DEFLATE_MAX_GROW_STEP: usize = 1024 * 1024;
