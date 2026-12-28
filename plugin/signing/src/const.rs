/// HTTP method bitmask matching `GET`.
pub const SIGNING_METHOD_GET: u16 = 1 << 0;

/// HTTP method bitmask matching `POST`.
pub const SIGNING_METHOD_POST: u16 = 1 << 1;

/// HTTP method bitmask matching `PUT`.
pub const SIGNING_METHOD_PUT: u16 = 1 << 2;

/// HTTP method bitmask matching `DELETE`.
pub const SIGNING_METHOD_DELETE: u16 = 1 << 3;

/// HTTP method bitmask matching `PATCH`.
pub const SIGNING_METHOD_PATCH: u16 = 1 << 4;

/// HTTP method bitmask matching `HEAD`.
pub const SIGNING_METHOD_HEAD: u16 = 1 << 5;

/// HTTP method bitmask matching `OPTIONS`.
pub const SIGNING_METHOD_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask matching `CONNECT`.
pub const SIGNING_METHOD_CONNECT: u16 = 1 << 7;

/// HTTP method bitmask matching `TRACE`.
pub const SIGNING_METHOD_TRACE: u16 = 1 << 8;

/// HTTP method bitmask matching every HTTP method.
pub const SIGNING_METHOD_ANY: u16 = 0xFFFF;

/// Default request header carrying the signing key identifier.
pub const DEFAULT_KEY_ID_HEADER: &str = "x-signature-key-id";

/// Default request header carrying the Unix timestamp in seconds.
pub const DEFAULT_TIMESTAMP_HEADER: &str = "x-signature-timestamp";

/// Default request header carrying the per-request anti-replay nonce.
pub const DEFAULT_NONCE_HEADER: &str = "x-signature-nonce";

/// Default request header carrying the HMAC-SHA256 signature.
pub const DEFAULT_SIGNATURE_HEADER: &str = "x-signature";

/// Default maximum permitted clock skew in seconds (`300` = 5 minutes).
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;

/// Default maximum distinct nonces retained across all 64 replay shards.
pub const DEFAULT_MAX_NONCES: usize = 65_536;

/// Context attribute key storing the verified [`SigningIdentity`].
pub const ATTR_SIGNING_IDENTITY: &str = "hyperlane.signing.identity";

/// Context attribute key storing the last [`SigningOutcome`].
pub const ATTR_SIGNING_OUTCOME: &str = "hyperlane.signing.outcome";

/// Preformatted `Context` attribute map key for [`ATTR_SIGNING_IDENTITY`].
pub(crate) const ATTR_SIGNING_IDENTITY_MAP_KEY: &str = "External(\"hyperlane.signing.identity\")";

/// Preformatted `Context` attribute map key for [`ATTR_SIGNING_OUTCOME`].
pub(crate) const ATTR_SIGNING_OUTCOME_MAP_KEY: &str = "External(\"hyperlane.signing.outcome\")";

/// Preformatted `Context` attribute map key stashing a synchronous rejection outcome for async `401` emission.
pub(crate) const ATTR_SIGNING_REJECT_MAP_KEY: &str = "External(\"hyperlane.signing.reject\")";

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum signing key count scanned linearly in a compact flat slice avoiding hashing.
pub(crate) const SMALL_KEY_LINEAR_LIMIT: usize = 8;

/// Stack buffer capacity for sorting canonical query parameter pairs without heap allocation.
pub(crate) const STACK_QUERY_SORT_CAP: usize = 16;

/// Stack buffer capacity for copying a verified `key_id` across context borrows without heap allocation.
pub(crate) const STACK_IDENTITY_KEY_CAP: usize = 64;

/// Stack buffer capacity for copying a verified `nonce` across context borrows without heap allocation.
pub(crate) const STACK_IDENTITY_NONCE_CAP: usize = 128;

/// Stack buffer capacity for assembling contiguous canonical signing bases without per-field SHA-256 buffering.
pub(crate) const STACK_CANONICAL_CAP: usize = 512;

/// Stack buffer capacity for single-shot `XxHash3_64` nonce fingerprinting without streaming hasher init.
pub(crate) const STACK_NONCE_FP_CAP: usize = 160;

/// Precomputed lowercase hex SHA-256 digest of an empty HTTP request body (`b""`).
pub(crate) const EMPTY_BODY_SHA256_HEX: &[u8; 64] =
    b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Number of cache-line-aligned replay guard shards (power of two).
pub(crate) const NONCE_SHARD_COUNT: usize = 64;

/// Bitmask mapping a hash to a replay shard index.
pub(crate) const NONCE_SHARD_MASK: usize = NONCE_SHARD_COUNT - 1;

/// Minimum nonce capacity enforced per shard when `max_nonces` is small.
pub(crate) const MIN_NONCES_PER_SHARD: usize = 16;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask selecting one atomic telemetry stripe.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Optional signature value prefix stripped before 64-hex decoding.
pub(crate) const SIG_PREFIX_SHA256: &str = "sha256=";

/// Response header advertising signature authentication on `401 Unauthorized`.
pub(crate) const HEADER_WWW_AUTHENTICATE: &str = "www-authenticate";

/// Header value emitted in `WWW-Authenticate` on `401 Unauthorized`.
pub(crate) const VALUE_WWW_AUTHENTICATE: &str = "Signature";

/// Content-Type for plain-text `401 Unauthorized` responses.
pub(crate) const REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Body bytes for `401 Unauthorized` when required signing headers are missing or malformed.
pub(crate) const BODY_REJECT_MISSING: &[u8] = b"missing or malformed request signature headers";

/// Body bytes for `401 Unauthorized` when key ID is unknown.
pub(crate) const BODY_REJECT_UNKNOWN_KEY: &[u8] = b"unknown signing key identifier";

/// Body bytes for `401 Unauthorized` when key is expired or timestamp is out of window.
pub(crate) const BODY_REJECT_EXPIRED: &[u8] = b"expired signing key or timestamp out of window";

/// Body bytes for `401 Unauthorized` when nonce replay is detected.
pub(crate) const BODY_REJECT_REPLAY: &[u8] = b"replayed request signature nonce";

/// Body bytes for `401 Unauthorized` when HMAC verification fails.
pub(crate) const BODY_REJECT_SIGNATURE: &[u8] = b"invalid request signature";

/// Redacted secret placeholder printed by [`Debug`] for [`SigningKey`].
pub(crate) const REDACTED_SECRET: &str = "<redacted>";

/// Debug struct label for [`SigningKey`].
pub(crate) const DEBUG_SIGNING_KEY: &str = "SigningKey";

/// Debug field label for `key_id`.
pub(crate) const DEBUG_FIELD_KEY_ID: &str = "key_id";

/// Debug field label for `secret`.
pub(crate) const DEBUG_FIELD_SECRET: &str = "secret";

/// Debug field label for `expires_at`.
pub(crate) const DEBUG_FIELD_EXPIRES_AT: &str = "expires_at";

/// Error display message for [`SigningError::EmptyKeyId`].
pub(crate) const ERR_EMPTY_KEY_ID: &str = "signing key id must not be empty";

/// Error display message for [`SigningError::EmptyKeySecret`].
pub(crate) const ERR_EMPTY_KEY_SECRET: &str = "signing key secret must not be empty";

/// Error display message for [`SigningError::DuplicateKeyId`].
pub(crate) const ERR_DUPLICATE_KEY_ID: &str = "duplicate signing key id in rotation ring";

/// Error display message for [`SigningError::NoKeysConfigured`].
pub(crate) const ERR_NO_KEYS: &str = "signing configuration requires at least one key";

/// Error display message for [`SigningError::InvalidMaxSkew`].
pub(crate) const ERR_INVALID_MAX_SKEW: &str = "signing max_skew_secs must be greater than zero";

/// Error display message for [`SigningError::EmptyHeaderName`].
pub(crate) const ERR_EMPTY_HEADER_NAME: &str = "signing header name must not be empty";

/// Error display message for [`SigningError::EmptyPathPrefix`].
pub(crate) const ERR_EMPTY_PATH_PREFIX: &str = "signing path prefix must not be empty";

/// Slash ASCII byte used for segment-bounded prefix checks.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Newline byte separating fields in the canonical signing base.
pub(crate) const BYTE_LF: &[u8] = b"\n";

/// Colon byte separating signed header name and value in the canonical signing base.
pub(crate) const BYTE_COLON: &[u8] = b":";

/// Ampersand byte joining sorted query pairs in the canonical signing base.
pub(crate) const BYTE_AMP: &[u8] = b"&";

/// Equals byte joining query key and value in the canonical signing base.
pub(crate) const BYTE_EQ: &[u8] = b"=";

/// Root path literal.
pub(crate) const ROOT_PREFIX: &str = "/";

/// FIPS 180-4 SHA-256 initial hash values `H0..H7`.
pub(crate) const SHA256_INIT: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// FIPS 180-4 SHA-256 round constants grouped into four 16-round blocks.
#[cfg(any(
    test,
    not(all(
        target_arch = "aarch64",
        target_feature = "sha2",
        target_endian = "little"
    ))
))]
pub(crate) const SHA256_K_BLOCKS: [[u32; 16]; 4] = [
    [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
    ],
    [
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
    ],
    [
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
    ],
    [
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ],
];

/// Flat 64-entry FIPS 180-4 SHA-256 round constants for ARMv8 hardware SHA-256 rounds.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
pub(crate) const SHA256_K_FLAT: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Big-endian bit length `768` (`(64 + 32) * 8`) for the outer HMAC-SHA256 block.
#[cfg(not(all(
    target_arch = "aarch64",
    target_feature = "sha2",
    target_endian = "little"
)))]
pub(crate) const HMAC_OUTER_BIT_LEN_BE: [u8; 8] = (768u64).to_be_bytes();

/// 16-byte lowercase ASCII hex alphabet loaded directly into NEON table registers.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_LOWER_ALPHABET: [u8; 16] = *b"0123456789abcdef";

/// Stack scratch capacity for lowercasing outbound signed header names without heap allocation.
pub(crate) const STACK_HEADER_NAME_CAP: usize = 64;

/// Canonical uppercase ASCII bytes for HTTP `GET`.
pub(crate) const METHOD_BYTES_GET: &[u8] = b"GET";

/// Canonical uppercase ASCII bytes for HTTP `POST`.
pub(crate) const METHOD_BYTES_POST: &[u8] = b"POST";

/// Canonical uppercase ASCII bytes for HTTP `PUT`.
pub(crate) const METHOD_BYTES_PUT: &[u8] = b"PUT";

/// Canonical uppercase ASCII bytes for HTTP `DELETE`.
pub(crate) const METHOD_BYTES_DELETE: &[u8] = b"DELETE";

/// Canonical uppercase ASCII bytes for HTTP `PATCH`.
pub(crate) const METHOD_BYTES_PATCH: &[u8] = b"PATCH";

/// Canonical uppercase ASCII bytes for HTTP `HEAD`.
pub(crate) const METHOD_BYTES_HEAD: &[u8] = b"HEAD";

/// Canonical uppercase ASCII bytes for HTTP `OPTIONS`.
pub(crate) const METHOD_BYTES_OPTIONS: &[u8] = b"OPTIONS";

/// Canonical uppercase ASCII bytes for HTTP `CONNECT`.
pub(crate) const METHOD_BYTES_CONNECT: &[u8] = b"CONNECT";

/// Canonical uppercase ASCII bytes for HTTP `TRACE`.
pub(crate) const METHOD_BYTES_TRACE: &[u8] = b"TRACE";

/// Lowercase ASCII hexadecimal lookup pairs for every byte `0x00..=0xFF`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_LOWER_PAIRS: [[u8; 2]; 256] = {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut table: [[u8; 2]; 256] = [[0u8; 2]; 256];
    let mut i: usize = 0;
    while i < 256 {
        table[i] = [DIGITS[i >> 4], DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

/// Compile-time ASCII hex nibble decode table (`0xFF` = invalid).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0xFF; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        table[i] = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0xFF,
        };
        i += 1;
    }
    table
};
