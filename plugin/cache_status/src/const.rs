/// RFC 9211 `Cache-Status` HTTP response header name.
pub const CACHE_STATUS_HEADER: &str = "cache-status";

/// Legacy `X-Cache` response header name inspected during automatic derivation.
pub const X_CACHE_HEADER: &str = "x-cache";

/// Standard HTTP `Age` response header name inspected during automatic derivation.
pub const AGE_HEADER: &str = "age";

/// Standard HTTP `Cache-Control` response header name inspected during automatic derivation.
pub const CACHE_CONTROL_HEADER: &str = "cache-control";

/// Request `Context` attribute key storing per-request [`crate::CacheStatusContext`].
pub const CACHE_STATUS_ATTR: &str = "cache_status_context";

/// Default cache identifier emitted when none is explicitly configured.
pub const DEFAULT_CACHE_NAME: &str = "hyperlane";

/// Stack byte buffer capacity (`512 B`) for zero-allocation RFC 9211 serialization.
pub(crate) const STACK_SERIALIZE_CAP: usize = 512;

/// Preformatted `Context` attribute map key for [`CACHE_STATUS_ATTR`].
pub(crate) const CACHE_STATUS_ATTR_MAP_KEY: &str = "External(\"cache_status_context\")";

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum permitted byte length of a configured cache identifier name.
pub(crate) const MAX_CACHE_NAME_LEN: usize = 128;

/// Maximum permitted byte length of a configured path prefix.
pub(crate) const MAX_PREFIX_LEN: usize = 2048;

/// Maximum permitted byte length of a `key` or `detail` parameter string.
pub(crate) const MAX_PARAM_STR_LEN: usize = 256;

/// Minimum valid HTTP forward status code (`100`).
pub(crate) const MIN_HTTP_STATUS_CODE: u16 = 100;

/// Maximum valid HTTP forward status code (`599`).
pub(crate) const MAX_HTTP_STATUS_CODE: u16 = 599;

/// Lookup table for RFC 9110 default heuristically cacheable status codes (`200`, `203`, `204`, `206`, `300`, `301`, `404`, `410`).
pub(crate) const CACHEABLE_STATUS_LUT: [bool; 512] = {
    let mut lut: [bool; 512] = [false; 512];
    lut[200] = true;
    lut[203] = true;
    lut[204] = true;
    lut[206] = true;
    lut[300] = true;
    lut[301] = true;
    lut[404] = true;
    lut[410] = true;
    lut
};

/// RFC 9211 `hit` parameter token.
pub(crate) const PARAM_HIT: &str = "; hit";

/// RFC 9211 `fwd=` parameter prefix.
pub(crate) const PARAM_FWD_PREFIX: &str = "; fwd=";

/// RFC 9211 `fwd-status=` parameter prefix.
pub(crate) const PARAM_FWD_STATUS_PREFIX: &str = "; fwd-status=";

/// RFC 9211 `ttl=` parameter prefix.
pub(crate) const PARAM_TTL_PREFIX: &str = "; ttl=";

/// RFC 9211 `stored` parameter token.
pub(crate) const PARAM_STORED: &str = "; stored";

/// RFC 9211 `collapsed` parameter token.
pub(crate) const PARAM_COLLAPSED: &str = "; collapsed";

/// RFC 9211 `key="` parameter prefix.
pub(crate) const PARAM_KEY_PREFIX: &str = "; key=\"";

/// RFC 9211 `detail="` parameter prefix.
pub(crate) const PARAM_DETAIL_PREFIX: &str = "; detail=\"";

/// RFC 8941 list member separator used when appending to an upstream `Cache-Status` header.
pub(crate) const LIST_MEMBER_SEP: &str = ", ";

/// RFC 9211 `fwd=bypass` token.
pub(crate) const FWD_BYPASS: &str = "bypass";

/// RFC 9211 `fwd=method` token.
pub(crate) const FWD_METHOD: &str = "method";

/// RFC 9211 `fwd=uri-miss` token.
pub(crate) const FWD_URI_MISS: &str = "uri-miss";

/// RFC 9211 `fwd=vary-miss` token.
pub(crate) const FWD_VARY_MISS: &str = "vary-miss";

/// RFC 9211 `fwd=miss` token.
pub(crate) const FWD_MISS: &str = "miss";

/// RFC 9211 `fwd=request` token.
pub(crate) const FWD_REQUEST: &str = "request";

/// RFC 9211 `fwd=stale` token.
pub(crate) const FWD_STALE: &str = "stale";

/// RFC 9211 `fwd=partial` token.
pub(crate) const FWD_PARTIAL: &str = "partial";

/// `X-Cache` token recognized as a cache hit.
pub(crate) const X_CACHE_HIT: &str = "hit";

/// `X-Cache` token recognized as a cache miss.
pub(crate) const X_CACHE_MISS: &str = "miss";

/// `X-Cache` token recognized as a cache bypass.
pub(crate) const X_CACHE_BYPASS: &str = "bypass";

/// `X-Cache` token recognized as a stale entry.
pub(crate) const X_CACHE_STALE: &str = "stale";

/// `X-Cache` token recognized as an expired entry.
pub(crate) const X_CACHE_EXPIRED: &str = "expired";

/// `X-Cache` token recognized as a revalidated entry.
pub(crate) const X_CACHE_REVALIDATED: &str = "revalidated";

/// `Cache-Control` `s-maxage=` directive prefix.
pub(crate) const CC_S_MAXAGE_PREFIX: &str = "s-maxage=";

/// `Cache-Control` `max-age=` directive prefix.
pub(crate) const CC_MAXAGE_PREFIX: &str = "max-age=";

/// `Cache-Control` `no-store` directive token.
pub(crate) const CC_NO_STORE: &str = "no-store";

/// Root path literal.
pub(crate) const SLASH_STR: &str = "/";

/// ASCII space byte (`0x20`).
pub(crate) const ASCII_SPACE_BYTE: u8 = 0x20;

/// Highest ASCII printable byte (`0x7E`, `~`).
pub(crate) const ASCII_TILDE_BYTE: u8 = 0x7E;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const ASCII_DEL_BYTE: u8 = 0x7F;

/// ASCII double-quote byte (`0x22`).
pub(crate) const ASCII_QUOTE_BYTE: u8 = b'"';

/// ASCII backslash byte (`0x5C`).
pub(crate) const ASCII_BACKSLASH_BYTE: u8 = b'\\';

/// Two-digit ASCII decimal lookup table for branch-light integer formatting.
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

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact RFC 8941 structured-field token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_SF_TOKEN_LO_LUT: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3F, 0x15, 0x34, 0x15, 0x3D, 0x1D,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact RFC 8941 structured-field token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_SF_TOKEN_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// RFC 8941 structured-field token character lookup table (`tchar` plus `:` and `/`).
pub(crate) const SF_TOKEN_TABLE: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        table[idx] = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
                    | b':'
                    | b'/'
            );
        idx += 1;
    }
    table
};

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating `0x20` across all 8 lanes of a `u64` for `< 0x20` detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACE_BOUND: u64 = SWAR_LO_ONES * 0x20;

/// SWAR constant repeating `0x21` across all 8 lanes of a `u64` for `<= 0x20` detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LOW_BOUND: u64 = SWAR_LO_ONES * 0x21;

/// SWAR constant repeating `0x7F` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL_MASK: u64 = SWAR_LO_ONES * 0x7F;

/// SWAR constant repeating `"` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUOTE_MASK: u64 = SWAR_LO_ONES * (b'"' as u64);

/// SWAR constant repeating `\` across all 8 lanes of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH_MASK: u64 = SWAR_LO_ONES * (b'\\' as u64);

/// Error display message when a configured cache name is invalid.
pub(crate) const ERR_INVALID_CACHE_NAME: &str =
    "cache-status cache name must be non-empty, bounded printable ASCII";

/// Error display message when a configured path rule prefix is invalid.
pub(crate) const ERR_INVALID_PREFIX: &str =
    "cache-status path prefix must start with '/' and contain no control or whitespace bytes";

/// Error display message when a configured `key` parameter is invalid.
pub(crate) const ERR_INVALID_KEY: &str =
    "cache-status key parameter must be bounded printable ASCII";

/// Error display message when a configured `detail` parameter is invalid.
pub(crate) const ERR_INVALID_DETAIL: &str =
    "cache-status detail parameter must be bounded printable ASCII";

/// Error display message when a configured `fwd-status` code is outside `100..=599`.
pub(crate) const ERR_INVALID_FWD_STATUS: &str =
    "cache-status fwd-status must be a valid HTTP status code in 100..=599";

/// Error display message when [`crate::CacheStatusPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "cache-status plugin is already initialized";

/// Debug struct label for [`crate::CacheStatusEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "CacheStatusEngine";

/// Debug field name for compiled default header.
pub(crate) const DEBUG_FIELD_DEFAULT_HEADER: &str = "default_header";

/// Debug field name for path rule count.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";

/// Debug field name for upstream preservation flag.
pub(crate) const DEBUG_FIELD_PRESERVE_UPSTREAM: &str = "preserve_upstream";
