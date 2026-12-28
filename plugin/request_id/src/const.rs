/// Default request middleware priority for [`RequestIdRequestHook`].
pub const REQUEST_ID_REQUEST_PRIORITY: isize = -114;

/// Default response middleware priority for [`RequestIdResponseHook`].
pub const REQUEST_ID_RESPONSE_PRIORITY: isize = -50;

/// Default incoming request header name carrying a caller-supplied request ID.
pub const DEFAULT_REQUEST_ID_HEADER: &str = "x-request-id";

/// Default outgoing response header name echoing the active request ID.
pub const DEFAULT_RESPONSE_ID_HEADER: &str = "x-request-id";

/// Default [`hyperlane::Context`] attribute key storing the active request ID string.
pub const DEFAULT_REQUEST_ID_ATTR_KEY: &str = "request_id";

/// [`hyperlane::Context`] attribute key storing the [`crate::RequestIdDecision`] recorded by [`crate::RequestIdRequestHook`].
pub const REQUEST_ID_DECISION_ATTR_KEY: &str = "hyperlane.request_id.decision";

/// Default minimum accepted length in bytes for incoming caller-supplied request IDs.
pub const DEFAULT_MIN_ID_LENGTH: usize = 1;

/// Default maximum accepted length in bytes for incoming caller-supplied request IDs.
pub const DEFAULT_MAX_ID_LENGTH: usize = 128;

/// Hard upper bound in bytes permitted for `max_length` configuration.
pub const MAX_ALLOWED_ID_LENGTH: usize = 1024;

/// Default `400 Bad Request` plain-text body emitted when `TrustValidOrReject400` rejects a malformed ID.
pub const DEFAULT_REJECTED_BODY: &str = "Invalid request ID header";

/// Preformatted default [`hyperlane::Context`] attribute map key for `"request_id"`.
pub(crate) const DEFAULT_ATTR_MAP_KEY: &str = "External(\"request_id\")";

/// Preformatted [`hyperlane::Context`] attribute map key for [`REQUEST_ID_DECISION_ATTR_KEY`].
pub(crate) const DECISION_ATTR_MAP_KEY: &str = "External(\"hyperlane.request_id.decision\")";

/// Preformatted internal [`hyperlane::Context`] attribute map key flagging a staged `400 Bad Request` rejection.
pub(crate) const PENDING_REJECT_MAP_KEY: &str = "External(\"hyperlane.request_id.pending_reject\")";

/// External attribute map key prefix matching `format!("{:?}", ContextKey::External(key))`.
pub(crate) const EXTERNAL_KEY_PREFIX: &str = "External(\"";

/// External attribute map key suffix matching `format!("{:?}", ContextKey::External(key))`.
pub(crate) const EXTERNAL_KEY_SUFFIX: &str = "\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Exact excluded path count threshold above which a `HashSetXxHash3_64` index is built.
pub(crate) const EXCLUDE_HASH_THRESHOLD: usize = 8;

/// Stack byte buffer capacity for zero-allocation prefixed ID generation.
pub(crate) const STACK_ID_BUF_LEN: usize = 128;

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Exact byte length of a canonical hyphenated RFC 9562 UUIDv7 string.
pub(crate) const UUID_V7_STR_LEN: usize = 36;

/// Exact byte length of a canonical Crockford Base32 ULID string.
pub(crate) const ULID_STR_LEN: usize = 26;

/// `Content-Type` header value emitted on `400 Bad Request` rejections.
pub(crate) const REJECTED_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII hyphen byte (`'-'`).
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII dot byte (`'.'`).
#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII underscore byte (`'_'`).
#[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII space byte (`' '`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// SplitMix64 golden-ratio increment constant for PRNG seeding.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// RFC 9562 UUIDv7 12-bit sub-millisecond counter mask (`0x0FFF`).
pub(crate) const UUID_V7_SEQ_MASK: u16 = 0x0FFF;

/// RFC 9562 UUIDv7 version nibble (`0x7000`).
pub(crate) const UUID_V7_VERSION_BITS: u16 = 0x7000;

/// RFC 9562 UUID variant 1 (`10xx` in top two bits of clock-seq high byte).
pub(crate) const UUID_VARIANT_MASK: u64 = 0x3FFF_FFFF_FFFF_FFFF;

/// RFC 9562 UUID variant 1 high-bit marker (`0x8000_0000_0000_0000`).
pub(crate) const UUID_VARIANT_BITS: u64 = 0x8000_0000_0000_0000;

/// ULID high 16-bit random field mask (`0xFFFF`).
pub(crate) const ULID_RAND_HI_MASK: u16 = 0xFFFF;

/// Method exclusion bit for HTTP `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method exclusion bit for HTTP `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method exclusion bit for HTTP `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 2;

/// Method exclusion bit for HTTP `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method exclusion bit for HTTP `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method exclusion bit for HTTP `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method exclusion bit for HTTP `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method exclusion bit for any other HTTP method.
pub(crate) const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Lowercase hexadecimal digit lookup table for UUIDv7 and prefixed hex formatting.
pub(crate) const HEX_LOWER_LUT: &[u8; 16] = b"0123456789abcdef";

/// Two-character lowercase hexadecimal lookup table for fast byte-pair UUIDv7 encoding.
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"000102030405060708090a0b0c0d0e0f\
101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f\
303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f\
505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f\
707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f\
909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// Crockford Base32 alphabet for canonical 26-byte ULID encoding.
pub(crate) const CROCKFORD_B32_LUT: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Base62 alphabet (`0-9A-Za-z`) for compact Stripe-style prefixed request IDs.
pub(crate) const BASE62_LUT: &[u8; 62] =
    b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// Two-character Base62 lookup table (`62 * 62 = 3844` pairs) eliminating integer division on Base62 generation.
pub(crate) const BASE62_PAIR_LUT: [[u8; 2]; 3844] = {
    let mut table: [[u8; 2]; 3844] = [[0u8; 2]; 3844];
    let mut i: usize = 0;
    while i < 62 {
        let mut j: usize = 0;
        while j < 62 {
            table[i * 62 + j] = [BASE62_LUT[i], BASE62_LUT[j]];
            j += 1;
        }
        i += 1;
    }
    table
};

/// SIMD high-nibble class mask for exact `[A-Za-z0-9._-]` request ID byte validation (NEON & SSSE3).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const ID_HI_LUT_SIMD: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SIMD low-nibble class mask for exact `[A-Za-z0-9._-]` request ID byte validation (NEON & SSSE3).
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const ID_LO_LUT_SIMD: [u8; 16] = [
    0x1A, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1E, 0x1C, 0x04, 0x04, 0x05, 0x05, 0x0C,
];

/// Lookup table marking valid incoming request ID bytes (`[A-Za-z0-9._-]`).
pub(crate) const VALID_ID_BYTE_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = b'0' as usize;
    while i <= b'9' as usize {
        lut[i] = true;
        i += 1;
    }
    i = b'A' as usize;
    while i <= b'Z' as usize {
        lut[i] = true;
        i += 1;
    }
    i = b'a' as usize;
    while i <= b'z' as usize {
        lut[i] = true;
        i += 1;
    }
    lut[b'.' as usize] = true;
    lut[b'_' as usize] = true;
    lut[b'-' as usize] = true;
    lut
};

/// Lookup table marking valid HTTP header field name token bytes per RFC 9110 §5.6.2.
pub(crate) const VALID_HEADER_NAME_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = VALID_ID_BYTE_LUT;
    lut[b'!' as usize] = true;
    lut[b'#' as usize] = true;
    lut[b'$' as usize] = true;
    lut[b'%' as usize] = true;
    lut[b'&' as usize] = true;
    lut[b'\'' as usize] = true;
    lut[b'*' as usize] = true;
    lut[b'+' as usize] = true;
    lut[b'^' as usize] = true;
    lut[b'`' as usize] = true;
    lut[b'|' as usize] = true;
    lut[b'~' as usize] = true;
    lut
};

/// Debug representation label for [`crate::RequestIdStrategy::UuidV7`].
pub(crate) const DEBUG_UUID_V7: &str = "UuidV7";

/// Debug representation label for [`crate::RequestIdStrategy::Ulid`].
pub(crate) const DEBUG_ULID: &str = "Ulid";

/// Debug representation label for [`crate::RequestIdStrategy::PrefixedBase62`].
pub(crate) const DEBUG_PREFIXED_BASE62: &str = "PrefixedBase62";

/// Debug representation label for [`crate::RequestIdStrategy::PrefixedHex`].
pub(crate) const DEBUG_PREFIXED_HEX: &str = "PrefixedHex";

/// Debug field name for strategy `prefix`.
pub(crate) const DEBUG_FIELD_PREFIX: &str = "prefix";

/// Debug field name for strategy `random_len`.
pub(crate) const DEBUG_FIELD_RANDOM_LEN: &str = "random_len";

/// Debug representation label for [`crate::RequestIdStrategy::Custom`].
pub(crate) const DEBUG_CUSTOM_GENERATOR: &str = "Custom(<fn>)";

/// Error message prefix when a configured header name is empty or contains invalid token bytes.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid request-id header name: ";

/// Error message when `attribute_key` is empty or contains quotes or control bytes.
pub(crate) const ERR_INVALID_ATTR_KEY: &str =
    "request-id attribute key must be non-empty without quotes or control characters";

/// Error message when `min_length` or `max_length` bounds are invalid.
pub(crate) const ERR_INVALID_LENGTH_BOUNDS: &str =
    "request-id length bounds must satisfy 1 <= min_length <= max_length <= 1024";

/// Error message when a prefixed strategy specifies an invalid prefix or zero random length.
pub(crate) const ERR_INVALID_STRATEGY: &str = "prefixed request-id strategy requires valid [A-Za-z0-9._-] prefix and positive random_len within max_length";

/// Error message prefix when a configured exclusion path or prefix is malformed.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid request-id path: ";

/// Error message when [`crate::RequestIdPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "request-id plugin is already initialized";
