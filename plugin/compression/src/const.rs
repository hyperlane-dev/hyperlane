/// Default minimum response body size eligible for compression (`1024` bytes).
pub const DEFAULT_MIN_COMPRESS_BYTES: usize = 1024;

/// Default maximum decompressed inbound request payload size (`16 MiB`).
pub const DEFAULT_MAX_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Default decompression buffer chunk size (`8 KiB`).
pub const DEFAULT_DECODE_BUFFER_SIZE: usize = 8192;

/// Default `Content-Type` for compression rejection wire responses.
pub const DEFAULT_ERROR_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted when an inbound request uses an unsupported `Content-Encoding`.
pub const DEFAULT_UNSUPPORTED_ENCODING_BODY: &[u8] =
    br#"{"error":"unsupported_media_type","message":"unsupported content-encoding"}"#;

/// Default JSON body emitted when a decompressed request exceeds the configured limit.
pub const DEFAULT_DECOMPRESS_LIMIT_BODY: &[u8] =
    br#"{"error":"payload_too_large","message":"decompressed request body exceeds limit"}"#;

/// MIME prefixes skipped by default because payloads are already compressed or streamed.
pub(crate) const DEFAULT_SKIP_MIME_PREFIXES: &[&str] = &[
    "image/",
    "video/",
    "audio/",
    "font/",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/zstd",
    "application/octet-stream",
    "text/event-stream",
];

/// Cache-Control directive disallowing intermediaries from applying content codings.
pub(crate) const CACHE_CONTROL_NO_TRANSFORM: &str = "no-transform";

/// Identity content-encoding token.
pub(crate) const CONTENT_ENCODING_IDENTITY: &str = "identity";

/// Lowercase ASCII `gzip` token bytes for zero-allocation fallback negotiation.
pub(crate) const GZIP_TOKEN_BYTES: &[u8] = b"gzip";

/// Lowercase ASCII `deflate` token bytes for zero-allocation fallback negotiation.
pub(crate) const DEFLATE_TOKEN_BYTES: &[u8] = b"deflate";

/// Wildcard `Vary` header value.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Private context map key stashing a synchronous `413`/`415` reject across `try_handle_sync -> handle`.
pub(crate) const ATTR_COMPRESSION_REJECT_MAP_KEY: &str = "__hyperlane_plugin_compression_reject";

/// Common exact `Accept-Encoding` fast-path value `"gzip"`.
pub(crate) const AE_GZIP: &str = "gzip";

/// Common exact `Accept-Encoding` fast-path value `"br"`.
pub(crate) const AE_BR: &str = "br";

/// Common exact `Accept-Encoding` fast-path value `"deflate"`.
pub(crate) const AE_DEFLATE: &str = "deflate";

/// Common browser `Accept-Encoding` fast-path value `"gzip, deflate, br"`.
pub(crate) const AE_GZIP_DEFLATE_BR: &str = "gzip, deflate, br";

/// Common browser `Accept-Encoding` fast-path value `"gzip, deflate, br, zstd"`.
pub(crate) const AE_GZIP_DEFLATE_BR_ZSTD: &str = "gzip, deflate, br, zstd";

/// Common browser `Accept-Encoding` fast-path value `"br, gzip, deflate"`.
pub(crate) const AE_BR_GZIP_DEFLATE: &str = "br, gzip, deflate";

/// Common modern browser `Accept-Encoding` fast-path value `"zstd, br, gzip, deflate"`.
pub(crate) const AE_ZSTD_BR_GZIP_DEFLATE: &str = "zstd, br, gzip, deflate";

/// Common modern browser `Accept-Encoding` fast-path value `"br, gzip, deflate, zstd"`.
pub(crate) const AE_BR_GZIP_DEFLATE_ZSTD: &str = "br, gzip, deflate, zstd";

/// Common modern browser `Accept-Encoding` fast-path value `"gzip, deflate, zstd"`.
pub(crate) const AE_GZIP_DEFLATE_ZSTD: &str = "gzip, deflate, zstd";

/// SWAR broadcast low-bit mask across 8 bytes (`0x01` repeated).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast high-bit mask across 8 bytes (`0x80` repeated).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Common `Accept-Encoding` fast-path value `"gzip, br"`.
pub(crate) const AE_GZIP_BR: &str = "gzip, br";

/// Common `Accept-Encoding` fast-path value `"br, gzip"`.
pub(crate) const AE_BR_GZIP: &str = "br, gzip";

/// Common `Accept-Encoding` fast-path value `"gzip, deflate"`.
pub(crate) const AE_GZIP_DEFLATE: &str = "gzip, deflate";

/// Minimum RFC 1952 gzip frame size (`10`-byte header + `8`-byte CRC32/ISIZE trailer).
pub(crate) const GZIP_MIN_FRAME_LEN: usize = 18;

/// RFC 1952 gzip header magic byte 0 (`0x1f`).
pub(crate) const GZIP_ID1: u8 = 0x1f;

/// RFC 1952 gzip header magic byte 1 (`0x8b`).
pub(crate) const GZIP_ID2: u8 = 0x8b;

/// RFC 1952 gzip DEFLATE compression method byte (`0x08`).
pub(crate) const GZIP_METHOD_DEFLATE: u8 = 0x08;

/// Stack buffer capacity for decimal formatting of `Content-Length` integers.
pub(crate) const USIZE_STACK_BUF_LEN: usize = 20;

/// ASCII digit zero byte (`0`).
pub(crate) const ASCII_ZERO: u8 = b'0';

/// ASCII semicolon byte (`;`) separating media type from MIME parameters.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII comma byte (`,`) separating header directive tokens.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII lowercase bit (`0x20`) folding uppercase letters into lowercase.
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// Byte length of the `"no-transform"` `Cache-Control` directive.
pub(crate) const NO_TRANSFORM_LEN: usize = CACHE_CONTROL_NO_TRANSFORM.len();

/// Maximum hash map bucket capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Lowercase `"application/"` media-type prefix used for fast subtype prefiltering.
pub(crate) const APPLICATION_SLASH_PREFIX: &[u8] = b"application/";

/// Byte length of [`APPLICATION_SLASH_PREFIX`].
pub(crate) const APPLICATION_SLASH_LEN: usize = 12;

/// Lowercase ASCII `'a'` byte used to detect `application/*` media types.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// Lowercase ASCII `'n'` byte starting `"no-transform"`.
pub(crate) const BYTE_LOWER_N: u8 = b'n';

/// ASCII hyphen byte `'-'` at offset 2 of `"no-transform"`.
pub(crate) const BYTE_DASH: u8 = b'-';

/// Lowercase ASCII `'t'` byte at offset 3 of `"no-transform"`.
pub(crate) const BYTE_LOWER_T: u8 = b't';

/// Lowercase ASCII `"br"` content-encoding token bytes.
pub(crate) const BR_TOKEN_BYTES: &[u8] = b"br";

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: usize = u32::MAX as usize;

/// Two-digit ASCII decimal lookup table for branch-light integer formatting.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";
