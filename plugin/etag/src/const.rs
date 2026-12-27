/// Default minimum response body length eligible for automatic ETag generation (`0` = all 2xx bodies).
pub const DEFAULT_MIN_ETAG_BYTES: usize = 0;

/// Default `Content-Type` emitted for `412 Precondition Failed` rejections.
pub const DEFAULT_PRECONDITION_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted when `If-Match` fails (`412 Precondition Failed`).
pub const DEFAULT_PRECONDITION_BODY: &[u8] =
    br#"{"error":"precondition_failed","message":"entity tag precondition failed"}"#;

/// Lowercase hexadecimal alphabet used by 16-byte NEON table-lookup encoding.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_DIGITS_16: [u8; 16] = *b"0123456789abcdef";

/// Two-character lowercase hexadecimal lookup table for portable scalar byte-to-hex formatting.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"\
000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Weak ETag prefix bytes (`b"W/"`).
pub(crate) const WEAK_PREFIX_BYTES: &[u8] = b"W/";

/// ASCII comma delimiter separating entity tags in `If-Match` / `If-None-Match` lists.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII double-quote byte delimiting opaque entity-tag values.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII space byte trimmed as HTTP optional whitespace.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte trimmed as HTTP optional whitespace.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII asterisk wildcard byte (`*`).
pub(crate) const BYTE_ASTERISK: u8 = b'*';

/// SWAR constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Root slash constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Preformatted context attribute map key marking a synchronous `If-Match` precondition rejection.
pub(crate) const ATTR_MAP_KEY_IF_MATCH_REJECT: &str =
    "External(\"hyperlane_plugin_etag_if_match_reject\")";

/// Maximum map capacity scanned linearly to avoid SipHash on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Signed byte just above ASCII space (`0x21`) for SSE2 entity-tag validation.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_AFTER_SPACE_I8: i8 = 0x21;
