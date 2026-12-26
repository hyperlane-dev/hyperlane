/// Pre-encoded RFC 1952 empty gzip member (10-byte header + empty deflate + zero CRC32/ISIZE).
pub(crate) const GZIP_EMPTY_STREAM: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
];

/// Length in bytes of the fixed RFC 1952 gzip member header.
pub(crate) const GZIP_HEADER_LEN: usize = 10;

/// Length in bytes of the RFC 1952 gzip member trailer (CRC32 + ISIZE).
pub(crate) const GZIP_TRAILER_LEN: usize = 8;

/// Fast gzip compression level for typical HTTP response payloads.
pub(crate) const GZIP_FAST_LEVEL: u32 = 1;

/// Maximum payload size in bytes that uses the fast gzip level.
pub(crate) const GZIP_FAST_MAX_BYTES: usize = 256 * 1024;

/// Default gzip compression level for large payloads requiring higher density.
pub(crate) const GZIP_DEFAULT_LEVEL: u32 = 4;

/// Standard RFC 1952 DEFLATE window size in bits (`32 KiB`).
pub(crate) const GZIP_WINDOW_BITS: u8 = 15;

/// Maximum ratio of trusted trailer ISIZE hint relative to compressed input length.
pub(crate) const GZIP_HINT_MAX_RATIO: usize = 256;

/// Maximum direct preallocation size trusted from the trailer ISIZE hint when `buffer_size` is smaller.
pub(crate) const GZIP_HINT_DIRECT_CAP: usize = 1024 * 1024;

/// Extra headroom added to a trusted trailer ISIZE hint to avoid a final reallocation on `StreamEnd`.
pub(crate) const GZIP_HINT_HEADROOM: usize = 16;

/// Minimum fallback preallocation capacity when no trusted trailer ISIZE hint is available.
pub(crate) const GZIP_FALLBACK_RESERVE: usize = 4096;
