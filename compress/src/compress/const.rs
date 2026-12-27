/// The header name for content encoding.
pub(crate) const CONTENT_ENCODING: &str = "content-encoding";

/// An empty string.
pub(crate) const EMPTY_STR: &str = "";

/// The content encoding type for gzip.
pub(crate) const CONTENT_ENCODING_GZIP: &str = "gzip";

/// The content encoding type for deflate.
pub(crate) const CONTENT_ENCODING_DEFLATE: &str = "deflate";

/// The content encoding type for brotli.
pub(crate) const CONTENT_ENCODING_BROTLI: &str = "br";

/// The default brotli compression quality balancing ratio, encode speed, and decode speed.
pub(crate) const BROTLI_DEFAULT_QUALITY: u32 = 1;

/// The default brotli sliding window size, in bits.
pub(crate) const BROTLI_DEFAULT_WINDOW_BITS: u32 = 22;

/// ASCII comma delimiter byte used when scanning `Accept-Encoding` lists.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon parameter delimiter byte used when scanning `Accept-Encoding` lists.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals delimiter byte used when scanning `Accept-Encoding` parameters.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII wildcard byte (`'*'`) matching any supported encoding.
pub(crate) const BYTE_WILDCARD: u8 = b'*';

/// ASCII lowercase `'q'` byte for quality parameter matching.
pub(crate) const BYTE_Q_LOWER: u8 = b'q';

/// ASCII case-folding bit (`0x20`).
pub(crate) const BYTE_CASE_BIT: u8 = 0x20;

/// Lowercase `'b'` byte for fast `br` matching.
pub(crate) const BYTE_B_LOWER: u8 = b'b';

/// Lowercase `'r'` byte for fast `br` matching.
pub(crate) const BYTE_R_LOWER: u8 = b'r';

/// Packed 4-byte lowercase native-endian key for `"gzip"`.
pub(crate) const CODING_GZIP_U32: u32 = u32::from_ne_bytes(*b"gzip");

/// Lowercase byte slice for `"x-gzip"`.
pub(crate) const CODING_X_GZIP_BYTES: &[u8] = b"x-gzip";

/// Lowercase byte slice for `"deflate"`.
pub(crate) const CODING_DEFLATE_BYTES: &[u8] = b"deflate";

/// The quality (scaled by 1000) a coding counts as when no `q` parameter is present.
pub(crate) const DEFAULT_QUALITY_MILLI: u16 = 1000;

/// Maximum decompressed output size permitted per decode call to defend against decompression bombs.
pub(crate) const MAX_DECOMPRESSED_BYTES: usize = 64 * 1024 * 1024;

/// ASCII digit `'0'` byte used when parsing RFC 9110 `Accept-Encoding` quality values.
pub(crate) const QVALUE_DIGIT_ZERO: u8 = b'0';

/// ASCII digit `'1'` byte used when parsing RFC 9110 `Accept-Encoding` quality values.
pub(crate) const QVALUE_DIGIT_ONE: u8 = b'1';

/// ASCII decimal point `'.'` byte used when parsing RFC 9110 `Accept-Encoding` quality values.
pub(crate) const QVALUE_DECIMAL_POINT: u8 = b'.';

/// Common browser `Accept-Encoding` header listing gzip, deflate, brotli, and zstd.
pub(crate) const ACCEPT_ENCODING_FAST_GZIP_DEFLATE_BR_ZSTD: &str = "gzip, deflate, br, zstd";

/// Common browser `Accept-Encoding` header listing gzip, deflate, and brotli.
pub(crate) const ACCEPT_ENCODING_FAST_GZIP_DEFLATE_BR: &str = "gzip, deflate, br";

/// Common client `Accept-Encoding` header listing brotli, gzip, and deflate.
pub(crate) const ACCEPT_ENCODING_FAST_BR_GZIP_DEFLATE: &str = "br, gzip, deflate";

/// Common legacy `Accept-Encoding` header listing gzip and deflate.
pub(crate) const ACCEPT_ENCODING_FAST_GZIP_DEFLATE: &str = "gzip, deflate";
