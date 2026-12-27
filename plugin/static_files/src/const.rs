use super::*;

/// Default URL mount prefix served by [`crate::StaticFilesHook`].
pub const DEFAULT_STATIC_MOUNT_PREFIX: &str = "/";

/// Default directory index filename.
pub const DEFAULT_STATIC_INDEX_FILE: &str = "index.html";

/// Default `Cache-Control` header applied to served static files.
pub const DEFAULT_STATIC_CACHE_CONTROL: &str = "public, max-age=3600";

/// Default maximum total memory budget for the sharded hot-file cache (32 MiB).
pub const DEFAULT_STATIC_MAX_CACHE_BYTES: usize = 32 * 1024 * 1024;

/// Default maximum single file size eligible for in-memory hot caching (1 MiB).
pub const DEFAULT_STATIC_MAX_FILE_CACHE_BYTES: usize = 1024 * 1024;

/// Number of independent hot-file cache shards (`64`, power of two).
pub(crate) const STATIC_CACHE_SHARDS: usize = 64;

/// `Accept-Ranges` value advertising byte-range support.
pub(crate) const ACCEPT_RANGES_BYTES: &str = "bytes";

/// `Content-Encoding` token for Brotli precompressed sidecars.
pub(crate) const ENCODING_BR: &str = "br";

/// `Content-Encoding` token for Gzip precompressed sidecars.
pub(crate) const ENCODING_GZIP: &str = "gzip";

/// File extension suffix for Brotli sidecar assets.
pub(crate) const SIDECAR_BR_EXT: &str = ".br";

/// File extension suffix for Gzip sidecar assets.
pub(crate) const SIDECAR_GZ_EXT: &str = ".gz";

/// `Vary` token emitted when serving negotiated precompressed sidecars.
pub(crate) const VARY_ACCEPT_ENCODING: &str = "Accept-Encoding";

/// Lowercase hexadecimal alphabet used for stack-allocated strong ETag formatting.
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Bitmask flag indicating client accepts Brotli content encoding.
pub(crate) const ENCODING_MASK_BR: u8 = 0b01;

/// Bitmask flag indicating client accepts Gzip content encoding.
pub(crate) const ENCODING_MASK_GZIP: u8 = 0b10;

/// Prefix for RFC 9110 `Content-Range` satisfied partial responses.
pub(crate) const CONTENT_RANGE_BYTES_PREFIX: &str = "bytes ";

/// Prefix for RFC 9110 `Content-Range` unsatisfiable (`416`) responses.
pub(crate) const CONTENT_RANGE_UNSAT_PREFIX: &str = "bytes */";

/// Stack buffer capacity in bytes for formatting `Content-Range` headers without heap allocation.
pub(crate) const CONTENT_RANGE_STACK_CAP: usize = 64;

/// Stack buffer capacity in bytes for lowercasing file extensions during MIME lookup.
pub(crate) const MIME_EXT_STACK_CAP: usize = 24;

/// Stack buffer capacity in bytes for formatting file ETags (`"<hex>-<hex>"`).
pub(crate) const ETAG_STACK_CAP: usize = 40;

/// Wildcard `If-None-Match` token.
pub(crate) const ETAG_WILDCARD: &str = "*";

/// Multiplicative 64-bit mixing constant for zero-allocation [`FxHasher`].
pub(crate) const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// 256-entry ASCII hex nibble decode table (`0..=15` valid, `0xFF` invalid).
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFFu8; 256];
    let mut c: usize = b'0' as usize;
    while c <= b'9' as usize {
        table[c] = (c - b'0' as usize) as u8;
        c += 1;
    }
    let mut c: usize = b'a' as usize;
    while c <= b'f' as usize {
        table[c] = (c - b'a' as usize + 10) as u8;
        c += 1;
    }
    let mut c: usize = b'A' as usize;
    while c <= b'F' as usize {
        table[c] = (c - b'A' as usize + 10) as u8;
        c += 1;
    }
    table
};

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// ASCII forward slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII percent byte.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII dot byte.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII double quote byte.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII hyphen byte.
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII semicolon byte.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII zero digit byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Lowercase fast-path extension byte array for `js`.
pub(crate) const EXT_JS: [u8; 2] = *b"js";

/// Lowercase fast-path extension byte array for `mp4`.
pub(crate) const EXT_MP4: [u8; 3] = *b"mp4";

/// Lowercase fast-path extension byte array for `mp3`.
pub(crate) const EXT_MP3: [u8; 3] = *b"mp3";

/// Lowercase fast-path extension byte array for `woff2`.
pub(crate) const EXT_WOFF2: [u8; 5] = *b"woff2";

/// Quality-factor parameter prefix lowercase (`"q="`).
pub(crate) const QUALITY_PREFIX_LOWER: &str = "q=";

/// Quality-factor parameter prefix uppercase (`"Q="`).
pub(crate) const QUALITY_PREFIX_UPPER: &str = "Q=";

/// Bounded TTL for negative path-miss cache entries avoiding repeated disk probes on unmatched GETs.
pub(crate) const STATIC_NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(2);

/// Maximum total negative path-miss entries retained across all 64 cache shards.
pub(crate) const STATIC_MAX_NEGATIVE_ENTRIES: usize = 4_096;

/// HTTP/1.1 header line terminator bytes.
pub(crate) const STATIC_WIRE_CRLF: &[u8] = b"\r\n";

/// HTTP/1.1 header name-value separator bytes.
pub(crate) const STATIC_WIRE_COLON_SPACE: &[u8] = b": ";

/// Prebuilt HTTP/1.1 `200 OK` status line prefix used for fast wire header splicing.
pub(crate) const STATIC_WIRE_STATUS_200: &[u8] = b"HTTP/1.1 200 OK\r\n";

/// Prebuilt HTTP/1.1 `304 Not Modified` status line prefix used for fast wire header splicing.
pub(crate) const STATIC_WIRE_STATUS_304: &[u8] = b"HTTP/1.1 304 Not Modified\r\n";

/// `Range` header unit prefix bytes (`b"bytes="`).
pub(crate) const RANGE_BYTES_PREFIX_BYTES: &[u8; 6] = b"bytes=";

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// Four-byte native-endian packed lowercase extension key for `html`.
pub(crate) const EXT_HTML_U32: u32 = u32::from_ne_bytes(*b"html");

/// Four-byte native-endian packed lowercase extension key for `json`.
pub(crate) const EXT_JSON_U32: u32 = u32::from_ne_bytes(*b"json");

/// Four-byte native-endian packed lowercase extension key for `wasm`.
pub(crate) const EXT_WASM_U32: u32 = u32::from_ne_bytes(*b"wasm");

/// Four-byte native-endian packed lowercase extension key for `webp`.
pub(crate) const EXT_WEBP_U32: u32 = u32::from_ne_bytes(*b"webp");

/// Four-byte native-endian packed lowercase extension key for `jpeg`.
pub(crate) const EXT_JPEG_U32: u32 = u32::from_ne_bytes(*b"jpeg");

/// Four-byte native-endian packed lowercase extension key for `woff`.
pub(crate) const EXT_WOFF_U32: u32 = u32::from_ne_bytes(*b"woff");

/// Four-byte native-endian packed lowercase extension key for `webm`.
pub(crate) const EXT_WEBM_U32: u32 = u32::from_ne_bytes(*b"webm");

/// Common browser `Accept-Encoding` literal supporting both Brotli and Gzip.
pub(crate) const AE_COMMON_GZIP_DEFLATE_BR: &str = "gzip, deflate, br";

/// Common browser `Accept-Encoding` literal supporting Brotli, Gzip, and Zstd.
pub(crate) const AE_COMMON_GZIP_DEFLATE_BR_ZSTD: &str = "gzip, deflate, br, zstd";

/// Common `Accept-Encoding` literal requesting Gzip only.
pub(crate) const AE_COMMON_GZIP: &str = "gzip";

/// Common `Accept-Encoding` literal requesting Brotli only.
pub(crate) const AE_COMMON_BR: &str = "br";

/// Common `Accept-Encoding` literal requesting Gzip and Brotli.
pub(crate) const AE_COMMON_GZIP_BR: &str = "gzip, br";

/// Common `Accept-Encoding` literal requesting Brotli and Gzip.
pub(crate) const AE_COMMON_BR_GZIP: &str = "br, gzip";

/// Common `Accept-Encoding` literal requesting Gzip and Deflate.
pub(crate) const AE_COMMON_GZIP_DEFLATE: &str = "gzip, deflate";

/// Bitmask of byte lengths matching static-file conflict header names (`4, 12, 13, 14, 16`).
pub(crate) const CONFLICT_HEADER_LEN_MASK: u32 =
    ((1 << 4) | (1 << 12)) | ((1 << 13) | (1 << 14)) | (1 << 16);

/// ASCII comma delimiter byte.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII `'W'` byte starting weak ETag prefix `W/`.
pub(crate) const BYTE_UPPER_W: u8 = b'W';

/// Lowercase `content-length` header name checked for conflict before splicing prebuilt wire bytes.
pub(crate) const CONTENT_LENGTH_LOWER: &str = "content-length";

/// Small-map linear scan capacity threshold avoiding SipHash on compact HTTP header maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// SWAR broadcast constant with the lowest bit set in every byte lane.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `'/'` (`0x2F`) for 8-byte parallel delimiter detection.
pub(crate) const SWAR_SLASH: u64 = 0x2F2F_2F2F_2F2F_2F2F;

/// SWAR broadcast of `'\\'` (`0x5C`) for 8-byte parallel backslash detection.
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast of `'%'` (`0x25`) for 8-byte parallel percent detection.
pub(crate) const SWAR_PERCENT: u64 = 0x2525_2525_2525_2525;

/// Packed 3-byte lowercase extension key for `css`.
pub(crate) const EXT_CSS_U32: u32 = u32::from_le_bytes([b'c', b's', b's', 0]);

/// Packed 3-byte lowercase extension key for `png`.
pub(crate) const EXT_PNG_U32: u32 = u32::from_le_bytes([b'p', b'n', b'g', 0]);

/// Packed 3-byte lowercase extension key for `jpg`.
pub(crate) const EXT_JPG_U32: u32 = u32::from_le_bytes([b'j', b'p', b'g', 0]);

/// Packed 3-byte lowercase extension key for `svg`.
pub(crate) const EXT_SVG_U32: u32 = u32::from_le_bytes([b's', b'v', b'g', 0]);

/// Packed 3-byte lowercase extension key for `gif`.
pub(crate) const EXT_GIF_U32: u32 = u32::from_le_bytes([b'g', b'i', b'f', 0]);

/// Packed 3-byte lowercase extension key for `ico`.
pub(crate) const EXT_ICO_U32: u32 = u32::from_le_bytes([b'i', b'c', b'o', 0]);

/// Packed 3-byte lowercase extension key for `htm`.
pub(crate) const EXT_HTM_U32: u32 = u32::from_le_bytes([b'h', b't', b'm', 0]);

/// Packed 3-byte lowercase extension key for `txt`.
pub(crate) const EXT_TXT_U32: u32 = u32::from_le_bytes([b't', b'x', b't', 0]);

/// Packed 3-byte lowercase extension key for `xml`.
pub(crate) const EXT_XML_U32: u32 = u32::from_le_bytes([b'x', b'm', b'l', 0]);

/// Packed 3-byte lowercase extension key for `pdf`.
pub(crate) const EXT_PDF_U32: u32 = u32::from_le_bytes([b'p', b'd', b'f', 0]);

/// Packed 3-byte lowercase extension key for `ttf`.
pub(crate) const EXT_TTF_U32: u32 = u32::from_le_bytes([b't', b't', b'f', 0]);

/// Packed 3-byte lowercase extension key for `otf`.
pub(crate) const EXT_OTF_U32: u32 = u32::from_le_bytes([b'o', b't', b'f', 0]);

/// Packed 3-byte lowercase extension key for `mp4`.
pub(crate) const EXT_MP4_U32: u32 = u32::from_le_bytes([b'm', b'p', b'4', 0]);

/// Packed 3-byte lowercase extension key for `mp3`.
pub(crate) const EXT_MP3_U32: u32 = u32::from_le_bytes([b'm', b'p', b'3', 0]);
