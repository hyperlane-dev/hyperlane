/// [`Context`](hyperlane::Context) attribute key storing [`TusDecisionRecord`](crate::TusDecisionRecord).
pub const ATTR_TUS_DECISION: &str = "hyperlane.tus.decision";

/// Supported TUS protocol version string (`"1.0.0"`).
pub const TUS_PROTOCOL_VERSION: &str = "1.0.0";

/// Required `Content-Type` for TUS `PATCH` and `creation-with-upload` bodies.
pub const TUS_OFFSET_CONTENT_TYPE: &str = "application/offset+octet-stream";

/// TUS protocol version request and response header name (`tus-resumable`).
pub const HEADER_TUS_RESUMABLE: &str = "tus-resumable";

/// TUS supported protocol versions response header name (`tus-version`).
pub const HEADER_TUS_VERSION: &str = "tus-version";

/// TUS maximum upload size response header name (`tus-max-size`).
pub const HEADER_TUS_MAX_SIZE: &str = "tus-max-size";

/// TUS advertised protocol extensions response header name (`tus-extension`).
pub const HEADER_TUS_EXTENSION: &str = "tus-extension";

/// TUS advertised checksum algorithms response header name (`tus-checksum-algorithm`).
pub const HEADER_TUS_CHECKSUM_ALGORITHM: &str = "tus-checksum-algorithm";

/// TUS byte offset request and response header name (`upload-offset`).
pub const HEADER_UPLOAD_OFFSET: &str = "upload-offset";

/// TUS total upload byte length request and response header name (`upload-length`).
pub const HEADER_UPLOAD_LENGTH: &str = "upload-length";

/// TUS deferred length indicator header name (`upload-defer-length`).
pub const HEADER_UPLOAD_DEFER_LENGTH: &str = "upload-defer-length";

/// TUS base64 key-value metadata header name (`upload-metadata`).
pub const HEADER_UPLOAD_METADATA: &str = "upload-metadata";

/// TUS chunk checksum request header name (`upload-checksum`).
pub const HEADER_UPLOAD_CHECKSUM: &str = "upload-checksum";

/// TUS session expiration timestamp response header name (`upload-expires`).
pub const HEADER_UPLOAD_EXPIRES: &str = "upload-expires";

/// HTTP status code `460 Checksum Mismatch` defined by the TUS checksum extension.
pub const TUS_STATUS_CHECKSUM_MISMATCH: usize = 460;

/// Default TUS endpoint URL prefix (`"/files"`).
pub const DEFAULT_TUS_ENDPOINT_PREFIX: &str = "/files";

/// Default maximum total upload size per session in bytes (`100 MiB`).
pub const DEFAULT_MAX_UPLOAD_SIZE: usize = 100 * 1024 * 1024;

/// Default maximum single `PATCH` chunk size in bytes (`16 MiB`).
pub const DEFAULT_MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Default upload session expiration TTL in seconds (`86400`, 24 hours; `0` disables expiration).
pub const DEFAULT_UPLOAD_TTL_SECS: u64 = 86_400;

/// Default maximum concurrent active upload sessions across all 32 shards.
pub const DEFAULT_MAX_ACTIVE_UPLOADS: usize = 4096;

/// Default maximum `Upload-Metadata` header length in bytes (`8 KiB`).
pub const DEFAULT_MAX_METADATA_BYTES: usize = 8192;

/// Default `Content-Type` header emitted on TUS error responses.
pub const DEFAULT_ERROR_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Internal [`Context`](hyperlane::Context) attribute key passing a pending TUS response from `try_handle_sync` to `handle`.
pub(crate) const ATTR_TUS_PENDING_RESPONSE: &str = "hyperlane.tus.pending_response";

/// Preformatted internal attribute map key for [`ATTR_TUS_DECISION`].
pub(crate) const ATTR_TUS_DECISION_MAP_KEY: &str = "External(\"hyperlane.tus.decision\")";

/// Preformatted internal attribute map key for [`ATTR_TUS_PENDING_RESPONSE`].
pub(crate) const ATTR_TUS_PENDING_MAP_KEY: &str = "External(\"hyperlane.tus.pending_response\")";

/// Stack buffer capacity in bytes for direct single-buffer HTTP/1.1 TUS wire framing.
pub(crate) const TUS_WIRE_STACK_CAP: usize = 512;

/// Maximum number of response headers carried on a stack-allocated [`crate::TusPendingResponse`].
pub(crate) const TUS_PENDING_MAX_HEADERS: usize = 6;

/// Capacity threshold below which attribute maps scan linearly without SipHash.
pub(crate) const SMALL_ATTR_MAP_CAP: usize = 16;

/// ASCII space byte used between HTTP/1.1 status code and reason phrase.
pub(crate) const WIRE_BYTE_SPACE: u8 = b' ';

/// ASCII colon byte separating HTTP/1.1 header name and value in direct wire frames.
pub(crate) const WIRE_BYTE_COLON: u8 = b':';

/// Number of cache-line-aligned session store shards.
pub(crate) const SESSION_SHARD_COUNT: usize = 32;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Stack buffer size for formatting `usize` / `u64` decimal integers.
pub(crate) const INT_STACK_BUF_LEN: usize = 20;

/// Value for `Cache-Control` on TUS `HEAD` offset responses.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Value for `Upload-Defer-Length` indicating deferred length.
pub(crate) const DEFER_LENGTH_ONE: &str = "1";

/// Checksum algorithm token for SHA-256.
pub(crate) const ALGO_SHA256: &str = "sha256";

/// Checksum algorithm token for CRC32 (IEEE 802.3).
pub(crate) const ALGO_CRC32: &str = "crc32";

/// Advertised checksum algorithms header value.
pub(crate) const SUPPORTED_CHECKSUM_ALGORITHMS: &str = "sha256,crc32";

/// Extension token for upload creation.
pub(crate) const EXT_CREATION: &str = "creation";

/// Extension token for creation-with-upload.
pub(crate) const EXT_CREATION_WITH_UPLOAD: &str = "creation-with-upload";

/// Extension token for upload termination.
pub(crate) const EXT_TERMINATION: &str = "termination";

/// Extension token for checksum verification.
pub(crate) const EXT_CHECKSUM: &str = "checksum";

/// Extension token for upload expiration.
pub(crate) const EXT_EXPIRATION: &str = "expiration";

/// SWAR mask with the high bit of every byte set (`0x80`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HIGH_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR mask with every byte set to ASCII space (`0x20`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR mask with every byte set to ASCII DEL (`0x7f`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7f7f_7f7f_7f7f_7f7f;

/// SWAR mask with the low bit of every byte set (`0x01`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// Small-map linear scan capacity threshold avoiding hashing on compact request header maps.
pub(crate) const SMALL_HEADER_MAP_CAP: usize = 16;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: usize = u32::MAX as usize;

/// Two-digit ASCII decimal lookup table for branch-light integer and IMF-fixdate formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Lowercase two-character hexadecimal pair table for zero-branch upload ID encoding.
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Fixed length in bytes of an RFC 9110 IMF-fixdate string.
pub(crate) const IMF_FIXDATE_LEN: usize = 29;

/// Trailing `" GMT"` suffix for RFC 9110 IMF-fixdate strings.
pub(crate) const IMF_GMT_SUFFIX: &[u8; 4] = b" GMT";

/// Slicing-by-8 IEEE 802.3 CRC-32 lookup tables (polynomial `0xEDB88320`, reflected).
pub(crate) const CRC32_SLICE8_TABLES: [[u32; 256]; 8] = {
    let mut tables: [[u32; 256]; 8] = [[0; 256]; 8];
    let mut idx: usize = 0;
    while idx < 256 {
        let mut crc: u32 = idx as u32;
        let mut bit: usize = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        tables[0][idx] = crc;
        idx += 1;
    }
    let mut t: usize = 1;
    while t < 8 {
        let mut i: usize = 0;
        while i < 256 {
            let prev: u32 = tables[t - 1][i];
            tables[t][i] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            i += 1;
        }
        t += 1;
    }
    tables
};

/// Standard RFC 4648 base64 encoding alphabet.
pub(crate) const BASE64_ENCODE_TABLE: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard RFC 4648 base64 decoding lookup table (`0xFF` = invalid).
pub(crate) const BASE64_DECODE_TABLE: [u8; 256] = {
    let mut table: [u8; 256] = [0xFF; 256];
    let mut idx: usize = 0;
    while idx < 64 {
        table[BASE64_ENCODE_TABLE[idx] as usize] = idx as u8;
        idx += 1;
    }
    table
};

/// Three-letter weekday names for RFC 9110 IMF-fixdate formatting (Sunday = `0`).
pub(crate) const IMF_DAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// Three-letter month names for RFC 9110 IMF-fixdate formatting (January = `0`).
pub(crate) const IMF_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// HTTP/1.1 CRLF line delimiter.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// HTTP/1.1 header name/value separator.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// HTTP/1.1 status line prefix.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for TUS `460 Checksum Mismatch`.
pub(crate) const REASON_CHECKSUM_MISMATCH: &str = "Checksum Mismatch";

/// Default error body for missing or mismatched `Tus-Resumable` (`412`).
pub(crate) const BODY_ERR_VERSION: &str = "unsupported tus-resumable version";

/// Default error body for invalid `Content-Type` on `PATCH` (`415`).
pub(crate) const BODY_ERR_MEDIA_TYPE: &str =
    "expected content-type application/offset+octet-stream";

/// Default error body for `Upload-Offset` conflict (`409`).
pub(crate) const BODY_ERR_OFFSET_CONFLICT: &str = "upload-offset does not match current offset";

/// Default error body for `Upload-Checksum` mismatch (`460`).
pub(crate) const BODY_ERR_CHECKSUM_MISMATCH: &str = "upload checksum mismatch";

/// Default error body for upload or chunk size exceeding limits (`413`).
pub(crate) const BODY_ERR_TOO_LARGE: &str = "upload exceeds configured size limit";

/// Default error body for missing or expired upload session (`404`).
pub(crate) const BODY_ERR_NOT_FOUND: &str = "upload session not found";

/// Default error body for malformed TUS headers or request (`400`).
pub(crate) const BODY_ERR_BAD_REQUEST: &str = "malformed tus request";

/// Default error body for unsupported HTTP method on TUS endpoint (`405`).
pub(crate) const BODY_ERR_METHOD_NOT_ALLOWED: &str = "method not allowed on tus endpoint";

/// Default error body when active upload capacity is exhausted (`503`).
pub(crate) const BODY_ERR_CAPACITY_FULL: &str = "active upload session capacity reached";

/// Configuration validation error for invalid endpoint prefix.
pub(crate) const ERR_INVALID_PREFIX: &str = "invalid tus endpoint prefix: ";

/// Configuration validation error for zero `max_upload_size`.
pub(crate) const ERR_INVALID_MAX_UPLOAD_SIZE: &str = "tus max_upload_size must be at least 1";

/// Configuration validation error for zero or excessive `max_chunk_size`.
pub(crate) const ERR_INVALID_MAX_CHUNK_SIZE: &str =
    "tus max_chunk_size must be between 1 and max_upload_size";

/// Configuration validation error for zero `max_active_uploads`.
pub(crate) const ERR_INVALID_MAX_ACTIVE: &str = "tus max_active_uploads must be at least 1";

/// Configuration validation error for invalid error `Content-Type`.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid tus header value: ";

/// Initialization error when [`TusPlugin::init`](crate::TusPlugin::init) is called twice.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "tus plugin already initialized";
