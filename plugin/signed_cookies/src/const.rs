/// Context attribute key storing the [`SignedCookiesReport`](crate::SignedCookiesReport) produced on request verification.
pub const ATTR_SIGNED_COOKIES_REPORT: &str = "hyperlane.signed_cookies.report";

/// Optional forwarded request header listing verified signed cookie names (comma-separated).
pub const HEADER_SIGNED_COOKIES_VERIFIED: &str = "x-signed-cookies-verified";

/// Optional forwarded request header listing verified cookie names signed by a retired key awaiting rotation.
pub const HEADER_SIGNED_COOKIES_ROTATED: &str = "x-signed-cookies-rotated";

/// Signed cookie envelope version prefix (`v1.<kid>.<ts>.<value>.<sig>`).
pub const ENVELOPE_VERSION_PREFIX: &str = "v1";

/// Default clock-skew leeway in seconds applied when evaluating timestamped cookie expiration (`30s`).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;

/// Default `Set-Cookie` attributes applied when transparently re-signing a rotated cookie on the response.
pub const DEFAULT_ROTATION_COOKIE_ATTRS: &str = "Path=/; HttpOnly; SameSite=Lax";

/// Minimum HMAC-SHA256 secret key length in bytes (`128` bits).
pub const MIN_SECRET_KEY_BYTES: usize = 16;

/// Maximum key identifier (`kid`) length in bytes (`32`).
pub const MAX_KEY_ID_LEN: usize = 32;

/// Maximum `Cookie` header byte length processed per request (`16 KiB`).
pub const MAX_COOKIE_HEADER_BYTES: usize = 16_384;

/// Maximum number of cookies parsed per request (`128`).
pub const MAX_COOKIES_PER_REQUEST: usize = 128;

/// Unpadded Base64URL length in bytes of a 256-bit HMAC-SHA256 signature tag (`43`).
pub const HMAC_B64URL_LEN: usize = 43;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Threshold above which key-ring lookup switches from linear scan to `XxHash3_64` hash map.
pub(crate) const KEY_MAP_THRESHOLD: usize = 8;

/// Small-map capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// Maximum exact scope or excluded path entries scanned linearly before switching to `XxHash3_64`.
pub(crate) const LINEAR_FILTER_LIMIT: usize = 8;

/// Preformatted `Context` attributes map key for [`ATTR_SIGNED_COOKIES_REPORT`].
pub(crate) const ATTR_REPORT_MAP_KEY: &str = "External(\"hyperlane.signed_cookies.report\")";

/// NEON shuffle indices loading 12 source bytes into 4 big-endian 24-bit lanes for Base64URL encoding.
#[cfg(target_arch = "aarch64")]
pub(crate) const BASE64URL_ENC_SHUFFLE_NEON: [u8; 16] =
    [2, 1, 0, 255, 5, 4, 3, 255, 8, 7, 6, 255, 11, 10, 9, 255];

/// NEON high-nibble class mask for exact RFC 6265 cookie-name (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_NAME_HI_LUT_NEON: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON low-nibble class mask for exact RFC 6265 cookie-name (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_NAME_LO_LUT_NEON: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// NEON high-nibble class mask for exact RFC 6265 cookie-octet value validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_VAL_HI_LUT_NEON: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON low-nibble class mask for exact RFC 6265 cookie-octet value validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const COOKIE_VAL_LO_LUT_NEON: [u8; 16] = [
    0x1E, 0x1F, 0x1E, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1F, 0x1D, 0x16, 0x1F, 0x1F, 0x0F,
];

/// RFC 6265bis `__Host-` cookie name prefix requiring `Secure`, `Path=/`, and no `Domain`.
pub(crate) const COOKIE_PREFIX_HOST: &str = "__Host-";

/// RFC 6265bis `__Secure-` cookie name prefix requiring `Secure`.
pub(crate) const COOKIE_PREFIX_SECURE: &str = "__Secure-";

/// Lowercase `Set-Cookie` attribute name `secure`.
pub(crate) const ATTR_SECURE_LOWER: &str = "secure";

/// Lowercase `Set-Cookie` attribute name `domain`.
pub(crate) const ATTR_DOMAIN_LOWER: &str = "domain";

/// Lowercase `Set-Cookie` attribute name `path`.
pub(crate) const ATTR_PATH_LOWER: &str = "path";

/// Canonical `Secure` attribute token appended during `__Host-`/`__Secure-` auto-hardening.
pub(crate) const ATTR_SECURE_CANONICAL: &str = "; Secure";

/// Canonical `Path=/` attribute token appended during `__Host-` auto-hardening.
pub(crate) const ATTR_PATH_ROOT_CANONICAL: &str = "; Path=/";

/// Root path literal `/`.
pub(crate) const ROOT_PATH_STR: &str = "/";

/// Semicolon + space separator used when rebuilding `Cookie` headers.
pub(crate) const COOKIE_PAIR_SEP: &str = "; ";

/// Prefix byte slice for version 1 signed envelopes (`b"v1."`).
pub(crate) const ENVELOPE_V1_DOT: &str = "v1.";

/// ASCII `'0'` digit base byte.
pub(crate) const BYTE_ASCII_ZERO: u8 = b'0';

/// ASCII `';'` cookie pair separator byte.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII `'='` cookie name-value separator byte.
pub(crate) const BYTE_EQUAL: u8 = b'=';

/// Prebuilt frozen HTTP/1.1 `400 Bad Request` wire response emitted on [`TamperPolicy::Reject400`](crate::TamperPolicy::Reject400).
pub(crate) const FROZEN_400_WIRE: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncache-control: no-store\r\nconnection: keep-alive\r\ncontent-length: 68\r\n\r\n{\"error\":\"invalid_cookie\",\"error_description\":\"Signed cookie error\"}";

/// Error body JSON for `400 Bad Request` fallback response population.
pub(crate) const BODY_400_JSON: &[u8] =
    br#"{"error":"invalid_cookie","error_description":"Signed cookie error"}"#;

/// JSON content type for `400 Bad Request` fallback response population.
pub(crate) const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Cache-Control header value for `400 Bad Request` fallback response population.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Error display message for empty key ring.
pub(crate) const ERR_EMPTY_KEY_RING: &str = "signed cookie key ring must contain at least one key";

/// Error display prefix for duplicate key ID.
pub(crate) const ERR_DUPLICATE_KEY_ID: &str = "duplicate signing key identifier: ";

/// Error display prefix for invalid key ID.
pub(crate) const ERR_INVALID_KEY_ID: &str = "invalid signing key identifier: ";

/// Error display prefix for weak secret key.
pub(crate) const ERR_WEAK_SECRET_KEY: &str = "secret key shorter than 16 bytes for kid: ";

/// Error display prefix for missing active key ID.
pub(crate) const ERR_ACTIVE_KEY_NOT_FOUND: &str = "active signing key not found in key ring: ";

/// Error display prefix for invalid route path.
pub(crate) const ERR_INVALID_PATH: &str = "route path or prefix must start with '/': ";

/// Error display prefix for invalid cookie name.
pub(crate) const ERR_INVALID_COOKIE_NAME: &str = "invalid RFC 6265 cookie name: ";

/// Error display message for invalid cookie value.
pub(crate) const ERR_INVALID_COOKIE_VALUE: &str =
    "invalid RFC 6265 cookie value containing forbidden bytes";

/// Error display prefix for `__Host-`/`__Secure-` prefix invariant violations.
pub(crate) const ERR_PREFIX_INVARIANT: &str = "RFC 6265bis cookie prefix invariant violated for: ";

/// Error display message for double plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "SignedCookiesPlugin has already been initialized";

/// Status label for valid signed cookie.
pub(crate) const STATUS_VALID: &str = "valid";

/// Status label for valid signed cookie requiring rotation to active key.
pub(crate) const STATUS_VALID_NEEDS_ROTATION: &str = "valid_needs_rotation";

/// Status label for tampered signed cookie.
pub(crate) const STATUS_TAMPERED: &str = "tampered";

/// Status label for expired signed cookie.
pub(crate) const STATUS_EXPIRED: &str = "expired";

/// Status label for unknown key ID.
pub(crate) const STATUS_UNKNOWN_KEY: &str = "unknown_key";

/// Status label for malformed envelope.
pub(crate) const STATUS_MALFORMED: &str = "malformed";

/// RFC 4648 URL-safe Base64 alphabet (64 ASCII bytes, no padding).
pub(crate) const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// FIPS 180-4 SHA-256 initial hash values (`H0..H7`).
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

/// FIPS 180-4 SHA-256 64 round constants in flat order for ARMv8 `sha2` hardware compression.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const SHA256_K: [u32; 64] = [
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

/// Padding words `w[8..12]` for the fixed 96-byte outer HMAC-SHA256 compression block.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const OUTER_HMAC_PAD_WORDS: [u32; 4] = [0x8000_0000, 0, 0, 0];

/// Tail bit-length words `w[12..16]` (`96 * 8 = 768` bits) for the outer HMAC-SHA256 block.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const OUTER_HMAC_TAIL_WORDS: [u32; 4] = [0, 0, 0, 96 * 8];

/// Maximum inner message length handled by the zero-overhead 2-block stack SHA-256 fast path.
pub(crate) const STACK_HMAC_MAX_MSG_LEN: usize = 119;

/// FIPS 180-4 SHA-256 64 round constants grouped in four 16-word blocks.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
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

/// 256-byte LUT marking valid RFC 6265 cookie-name token bytes (RFC 2616 `tchar`).
pub(crate) const COOKIE_NAME_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ok: bool = (b >= b'a' as usize && b <= b'z' as usize)
            || (b >= b'A' as usize && b <= b'Z' as usize)
            || (b >= b'0' as usize && b <= b'9' as usize)
            || matches!(
                b as u8,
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
            );
        table[b] = ok;
        b += 1;
    }
    table
};

/// 256-byte LUT marking valid RFC 6265 cookie-octet bytes (printable ASCII excluding space, `"`, `,`, `;`, `\`).
pub(crate) const COOKIE_VALUE_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0x21;
    while b <= 0x7e {
        let byte: u8 = b as u8;
        if byte != b'"' && byte != b',' && byte != b';' && byte != b'\\' {
            table[b] = true;
        }
        b += 1;
    }
    table
};

/// 256-byte LUT marking valid key identifier (`kid`) characters (`[A-Za-z0-9_-]`, no `.`).
pub(crate) const KID_CHAR_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let byte: u8 = b as u8;
        table[b] = byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_';
        b += 1;
    }
    table
};

/// 8-byte SWAR low-bit broadcast constant (`0x0101_0101_0101_0101`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// 8-byte SWAR high-bit broadcast constant (`0x8080_8080_8080_8080`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
