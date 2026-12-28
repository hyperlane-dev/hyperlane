/// Default `Strict-Transport-Security` header value (1 year, includeSubDomains).
pub const DEFAULT_HSTS_VALUE: &str = "max-age=31536000; includeSubDomains";

/// Default `Content-Security-Policy` value for strict web defaults.
pub const DEFAULT_CSP_STRICT: &str =
    "default-src 'self'; frame-ancestors 'none'; object-src 'none'";

/// Default `X-Frame-Options` header value.
pub const DEFAULT_X_FRAME_OPTIONS: &str = "DENY";

/// Default `X-Content-Type-Options` header value.
pub const DEFAULT_X_CONTENT_TYPE_OPTIONS: &str = "nosniff";

/// Default `Referrer-Policy` header value.
pub const DEFAULT_REFERRER_POLICY: &str = "strict-origin-when-cross-origin";

/// Default `Permissions-Policy` header value disabling sensitive browser APIs.
pub const DEFAULT_PERMISSIONS_POLICY: &str = "geolocation=(), microphone=(), camera=()";

/// Default `Cross-Origin-Opener-Policy` header value.
pub const DEFAULT_COOP_VALUE: &str = "same-origin";

/// Default `Cross-Origin-Embedder-Policy` header value.
pub const DEFAULT_COEP_VALUE: &str = "require-corp";

/// Default `Cross-Origin-Resource-Policy` header value.
pub const DEFAULT_CORP_VALUE: &str = "same-origin";

/// Default double-submit CSRF cookie name.
pub const DEFAULT_CSRF_COOKIE_NAME: &str = "csrf_token";

/// Default CSRF request header name.
pub const DEFAULT_CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Default maximum URI path length in bytes (8 KiB).
pub const DEFAULT_MAX_URI_BYTES: usize = 8 * 1024;

/// Default maximum request body size in bytes (`0` means defer to core `RequestConfig`).
pub const DEFAULT_SECURITY_MAX_BODY_BYTES: usize = 0;

/// Lowercase hexadecimal digits used for HMAC signature encoding.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Allowed RFC 2616 / RFC 6265 punctuation bytes inside a valid cookie name token.
pub(crate) const COOKIE_TOKEN_PUNCTUATION: &[u8] = b"!#$%&'*+-.^_`|~";

/// Stack buffer length for lowercasing custom header names without heap allocation.
pub(crate) const STACK_HEADER_NAME_LEN: usize = 64;

/// Maximum entry count scanned linearly before promoting host/path allowlists to `O(1)` hash sets.
pub(crate) const HASH_LOOKUP_THRESHOLD: usize = 4;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer length for lowercasing `Host` headers during `O(1)` hash-set lookup.
pub(crate) const STACK_HOST_LOWER_LEN: usize = 128;

/// Equals delimiter separating cookie name and value.
pub(crate) const COOKIE_KV_DELIMITER: char = '=';

/// Violation message when request body exceeds configured limit.
pub(crate) const MSG_BODY_TOO_LARGE: &str = "request body exceeds security limit";

/// Violation message when request URI exceeds configured limit.
pub(crate) const MSG_URI_TOO_LONG: &str = "request URI exceeds security limit";

/// Violation message when `Host` header is missing or not allowlisted.
pub(crate) const MSG_INVALID_HOST: &str = "untrusted Host header";

/// Violation message when path traversal or NUL byte is detected.
pub(crate) const MSG_PATH_TRAVERSAL: &str = "path traversal sequence rejected";

/// Violation message when CSRF token is missing or invalid.
pub(crate) const MSG_CSRF_INVALID: &str = "invalid or missing CSRF token";

/// SHA-256 initial hash state `H0..H7` per FIPS 180-4.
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

/// Two-character lowercase hexadecimal lookup table for every byte `0x00..=0xFF`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_ENCODE_PAIRS: [[u8; 2]; 256] = {
    let mut table: [[u8; 2]; 256] = [[0u8; 2]; 256];
    let mut i: usize = 0;
    while i < 256 {
        table[i] = [HEX_DIGITS[i >> 4], HEX_DIGITS[i & 0x0F]];
        i += 1;
    }
    table
};

/// 16-byte lowercase ASCII hex alphabet loaded directly into NEON/SSSE3 table registers.
#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", target_feature = "ssse3")
))]
pub(crate) const HEX_LOWER_ALPHABET: [u8; 16] = *b"0123456789abcdef";

/// SWAR broadcast constant with the lowest bit set in every byte lane.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `'.'` (`0x2E`) for 8-byte parallel path-traversal prefiltering.
pub(crate) const SWAR_DOT: u64 = 0x2E2E_2E2E_2E2E_2E2E;

/// SWAR broadcast of `'%'` (`0x25`) for 8-byte parallel path-traversal prefiltering.
pub(crate) const SWAR_PERCENT: u64 = 0x2525_2525_2525_2525;

/// SWAR broadcast of `'\\'` (`0x5C`) for 8-byte parallel path-traversal prefiltering.
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast of `';'` (`0x3B`) for 8-byte parallel cookie pair scanning.
pub(crate) const SWAR_SEMICOLON: u64 = 0x3B3B_3B3B_3B3B_3B3B;

/// SWAR broadcast of `0x20` for 8-byte parallel ASCII control-byte detection.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast of `0x7F` for 8-byte parallel ASCII `DEL` detection.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// 256-entry RFC 6265 / RFC 2616 cookie token character validity lookup table.
pub(crate) const COOKIE_TOKEN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut c: usize = b'0' as usize;
    while c <= b'9' as usize {
        table[c] = true;
        c += 1;
    }
    let mut c: usize = b'A' as usize;
    while c <= b'Z' as usize {
        table[c] = true;
        c += 1;
    }
    let mut c: usize = b'a' as usize;
    while c <= b'z' as usize {
        table[c] = true;
        c += 1;
    }
    let mut i: usize = 0;
    while i < COOKIE_TOKEN_PUNCTUATION.len() {
        table[COOKIE_TOKEN_PUNCTUATION[i] as usize] = true;
        i += 1;
    }
    table
};

/// ASCII `'A'` byte boundary for SIMD host lowercasing.
#[cfg(target_arch = "aarch64")]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII `'Z'` byte boundary for SIMD host lowercasing.
#[cfg(target_arch = "aarch64")]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII byte immediately before `'A'` (`64`) for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BEFORE_UPPER_A: i8 = (b'A' - 1) as i8;

/// ASCII byte immediately after `'Z'` (`91`) for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_AFTER_UPPER_Z: i8 = (b'Z' + 1) as i8;

/// ASCII case-folding bit (`0x20`) converting `'A'..='Z'` to `'a'..='z'`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// HTTP/1.1 `400 Bad Request` frozen wire status line.
pub(crate) const WIRE_STATUS_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\n";

/// HTTP/1.1 `403 Forbidden` frozen wire status line.
pub(crate) const WIRE_STATUS_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\n";

/// HTTP/1.1 `413 Payload Too Large` frozen wire status line.
pub(crate) const WIRE_STATUS_413: &[u8] = b"HTTP/1.1 413 Payload Too Large\r\n";

/// HTTP/1.1 `414 URI Too Long` frozen wire status line.
pub(crate) const WIRE_STATUS_414: &[u8] = b"HTTP/1.1 414 URI Too Long\r\n";

/// HTTP header separator (`: `).
pub(crate) const WIRE_COLON_SPACE: &[u8] = b": ";

/// HTTP/1.1 CRLF line ending (`\r\n`).
pub(crate) const WIRE_CRLF: &[u8] = b"\r\n";

/// Default HTTP/1.1 empty-body violation framing suffix matching `Response::build()`.
pub(crate) const WIRE_EMPTY_BODY_TAIL: &[u8] =
    b"connection: keep-alive\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: 0\r\n\r\n";

/// ASCII backslash byte.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII dot byte.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII percent byte.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII `'0'` byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `'2'` byte.
pub(crate) const BYTE_TWO: u8 = b'2';

/// ASCII `'5'` byte.
pub(crate) const BYTE_FIVE: u8 = b'5';

/// ASCII `'c'` byte.
pub(crate) const BYTE_LOWER_C: u8 = b'c';

/// ASCII `'C'` byte.
pub(crate) const BYTE_UPPER_C: u8 = b'C';

/// ASCII `'e'` byte.
pub(crate) const BYTE_LOWER_E: u8 = b'e';

/// ASCII `'E'` byte.
pub(crate) const BYTE_UPPER_E: u8 = b'E';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII semicolon byte separating cookie pairs in a `Cookie` header.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte separating cookie name and value.
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// Preformatted internal attribute map key marking a stashed security rejection.
pub(crate) const ATTR_SECURITY_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_security_reject\")";

/// SHA-256 round constants `K[0..64]` per FIPS 180-4.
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
