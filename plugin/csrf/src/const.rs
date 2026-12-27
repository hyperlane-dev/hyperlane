/// Default CSRF cookie name (`__Host-` prefix enforces Secure, Path=/, and host-only scope).
pub const DEFAULT_CSRF_COOKIE_NAME: &str = "__Host-csrf";

/// Default HTTP request header carrying the submitted CSRF token.
pub const DEFAULT_CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Default URL-encoded form body field name carrying the submitted CSRF token.
pub const DEFAULT_CSRF_FORM_FIELD_NAME: &str = "_csrf";

/// Default cookie path attribute.
pub const DEFAULT_CSRF_COOKIE_PATH: &str = "/";

/// Default HTTP rejection status code (`403 Forbidden`).
pub const DEFAULT_CSRF_REJECT_STATUS: usize = 403;

/// Default rejection `Content-Type` header value.
pub const DEFAULT_CSRF_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection body payload.
pub const DEFAULT_CSRF_REJECT_BODY: &[u8] = b"CSRF validation failed";

/// Context attribute key storing the latest [`super::CsrfOutcome`] for downstream inspection.
pub const ATTR_CSRF_OUTCOME: &str = "hyperlane.csrf.outcome";

/// Internal context attribute key flagging a synchronous CSRF rejection staged by `try_handle_sync`.
pub(crate) const ATTR_CSRF_REJECT_PENDING: &str = "hyperlane.csrf.reject_pending";

/// Internal context attribute key noting that the incoming request already carried a valid CSRF cookie.
pub(crate) const ATTR_CSRF_COOKIE_VALID: &str = "hyperlane.csrf.cookie_valid";

/// HKDF-SHA256 salt used to derive the domain-separated CSRF signing key.
pub(crate) const CSRF_HKDF_SALT: &[u8] = b"hyperlane-plugin-csrf-v1-salt";

/// HKDF-SHA256 info label binding derived keys exclusively to CSRF token MACs.
pub(crate) const CSRF_HKDF_INFO: &[u8] = b"hyperlane-csrf-token-hmac-sha256-v1";

/// Fetch Metadata `Sec-Fetch-Site` value indicating same-origin requests.
pub(crate) const FETCH_SITE_SAME_ORIGIN: &str = "same-origin";

/// Fetch Metadata `Sec-Fetch-Site` value indicating same-site requests.
pub(crate) const FETCH_SITE_SAME_SITE: &str = "same-site";

/// Fetch Metadata `Sec-Fetch-Site` value indicating user-initiated navigations.
pub(crate) const FETCH_SITE_NONE: &str = "none";

/// Fetch Metadata `Sec-Fetch-Site` value indicating cross-site requests.
pub(crate) const FETCH_SITE_CROSS_SITE: &str = "cross-site";

/// Content-Type prefix identifying URL-encoded HTML form submissions.
pub(crate) const FORM_URLENCODED_PREFIX: &str = "application/x-www-form-urlencoded";

/// Scheme separator inside `Origin` and `Referer` URLs.
pub(crate) const SCHEME_SEPARATOR: &str = "://";

/// Null origin sentinel emitted by sandboxed iframes and privacy-stripped redirects.
pub(crate) const NULL_ORIGIN: &str = "null";

/// Prebuilt HTTP/1.1 wire response prefix.
pub(crate) const HTTP11_WIRE_PREFIX: &str = "HTTP/1.1 ";

/// Prebuilt HTTP/1.1 wire header separator and `Content-Type` field prefix.
pub(crate) const WIRE_HEADER_CONTENT_TYPE: &str = "\r\ncontent-type: ";

/// Prebuilt HTTP/1.1 wire `Content-Length` field prefix.
pub(crate) const WIRE_HEADER_CONTENT_LENGTH: &str = "\r\ncontent-length: ";

/// Prebuilt HTTP/1.1 wire `Cache-Control: no-store` header and header terminator.
pub(crate) const WIRE_HEADER_TAIL: &str = "\r\ncache-control: no-store\r\n\r\n";

/// Cookie attribute delimiter (`"; "`).
pub(crate) const COOKIE_ATTR_SEP: &str = "; ";

/// Canonical `CsrfOutcome` label for safe HTTP methods.
pub(crate) const OUTCOME_ALLOW_SAFE: &str = "allow_safe";

/// Canonical `CsrfOutcome` label for exempt path prefixes.
pub(crate) const OUTCOME_ALLOW_EXEMPT: &str = "allow_exempt";

/// Canonical `CsrfOutcome` label for verified CSRF tokens.
pub(crate) const OUTCOME_ALLOW_TOKEN: &str = "allow_token";

/// Canonical `CsrfOutcome` label for missing CSRF tokens.
pub(crate) const OUTCOME_BLOCKED_MISSING: &str = "blocked_missing";

/// Canonical `CsrfOutcome` label for mismatched or forged CSRF tokens.
pub(crate) const OUTCOME_BLOCKED_MISMATCH: &str = "blocked_mismatch";

/// Canonical `CsrfOutcome` label for blocked Fetch Metadata, `Origin`, or `Referer`.
pub(crate) const OUTCOME_BLOCKED_ORIGIN: &str = "blocked_origin";

/// Method bitmask flag for `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask flag for `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask flag for `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 2;

/// Method bitmask flag for `TRACE`.
pub(crate) const METHOD_BIT_TRACE: u16 = 1 << 3;

/// Method bitmask flag for `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 4;

/// Method bitmask flag for `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 5;

/// Method bitmask flag for `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 6;

/// Method bitmask flag for `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 7;

/// Method bitmask flag for `CONNECT`.
pub(crate) const METHOD_BIT_CONNECT: u16 = 1 << 8;

/// Number of cache-line-aligned per-thread telemetry counter stripes (power of two).
pub(crate) const CSRF_METRIC_STRIPES: usize = 32;

/// Maximum map capacity scanned linearly to avoid SipHash overhead on small header/attribute tables.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for lowercasing origin/header names without heap allocation.
pub(crate) const STACK_LOWER_CAP: usize = 256;

/// Stack buffer capacity for lowercasing custom header names.
pub(crate) const STACK_HEADER_NAME_LEN: usize = 64;

/// Maximum URL-encoded form body bytes scanned when extracting a fallback CSRF token.
pub(crate) const MAX_FORM_SCAN_BYTES: usize = 64 * 1024;

/// Length in ASCII hex characters of an unmasked 32-byte HMAC-SHA256 MAC.
pub(crate) const UNMASKED_MAC_HEX_LEN: usize = 64;

/// Length in ASCII hex characters of a BREACH-masked 64-byte `(mask || mac ^ mask)` payload.
pub(crate) const MASKED_MAC_HEX_LEN: usize = 128;

/// Semicolon delimiter separating cookie pairs in a `Cookie` header.
pub(crate) const COOKIE_PAIR_DELIMITER: char = ';';

/// Equals delimiter separating cookie names from values.
pub(crate) const COOKIE_KV_DELIMITER: char = '=';

/// Byte value for ASCII semicolon (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// Byte value for ASCII equals (`'='`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// Byte value for ASCII ampersand (`'&'`).
pub(crate) const BYTE_AMPERSAND: u8 = b'&';

/// Byte value for ASCII forward slash (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Byte value for ASCII dot (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// Byte value for ASCII HTAB (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// RFC 6265 cookie token punctuation characters.
pub(crate) const COOKIE_TOKEN_PUNCTUATION: &[u8] = b"!#$%&'*+-.^_`|~";

/// Lookup table classifying valid RFC 6265 HTTP cookie token bytes in `O(1)`.
pub(crate) const COOKIE_TOKEN_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        let mut ok: bool = ch.is_ascii_alphanumeric();
        if !ok {
            let mut j: usize = 0;
            while j < COOKIE_TOKEN_PUNCTUATION.len() {
                if COOKIE_TOKEN_PUNCTUATION[j] == ch {
                    ok = true;
                    break;
                }
                j += 1;
            }
        }
        table[b] = ok;
        b += 1;
    }
    table
};

/// Lowercase ASCII hexadecimal digits.
#[cfg(not(target_arch = "x86_64"))]
pub(crate) const HEX_DIGITS_LOWER: &[u8; 16] = b"0123456789abcdef";

/// ASCII `'0'` byte boundary for hex decoding.
pub(crate) const BYTE_ASCII_ZERO: u8 = b'0';

/// ASCII `'a'` byte boundary for lowercase hex decoding.
pub(crate) const BYTE_ASCII_LOWER_A: u8 = b'a';

/// ASCII `'A'` byte boundary for uppercase hex decoding and SIMD lowercasing.
pub(crate) const BYTE_ASCII_UPPER_A: u8 = b'A';

/// ASCII `'Z'` byte boundary for SIMD lowercasing.
#[cfg(target_arch = "aarch64")]
pub(crate) const BYTE_ASCII_UPPER_Z: u8 = b'Z';

/// ASCII byte immediately before `'A'` (`'@'`, `64`) for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BEFORE_UPPER_A: i8 = (b'A' - 1) as i8;

/// ASCII byte immediately after `'Z'` (`'['`, `91`) for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_AFTER_UPPER_Z: i8 = (b'Z' + 1) as i8;

/// ASCII case-folding bit (`0x20`) converting `'A'..='Z'` to `'a'..='z'`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// Maximum trusted-origin count scanned linearly with a 64-bit length mask before hashing.
pub(crate) const TRUSTED_ORIGIN_SMALL_LIMIT: usize = 8;

/// Sentinel value inside [`HEX_DECODE_LUT`] indicating a non-hex byte.
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const HEX_DECODE_INVALID: u8 = 0x80;

/// Branchless 256-entry ASCII hex nibble lookup table (`0..=15` or [`HEX_DECODE_INVALID`]).
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const HEX_DECODE_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [HEX_DECODE_INVALID; 256];
    let mut i: usize = 0;
    while i < 10 {
        table[(BYTE_ASCII_ZERO as usize) + i] = i as u8;
        i += 1;
    }
    let mut j: usize = 0;
    while j < 6 {
        table[(BYTE_ASCII_LOWER_A as usize) + j] = (10 + j) as u8;
        table[(BYTE_ASCII_UPPER_A as usize) + j] = (10 + j) as u8;
        j += 1;
    }
    table
};

/// Constant HMAC-SHA256 outer SHA-256 padding words `w[8..12]` (`0x80` after 32-byte inner digest).
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const HMAC_OUTER_PAD_M2: [u32; 4] = [0x8000_0000, 0, 0, 0];

/// Constant HMAC-SHA256 outer SHA-256 padding words `w[12..16]` (`768` total bits = 96 bytes).
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) const HMAC_OUTER_PAD_M3: [u32; 4] = [0, 0, 0, 768];

/// ASCII `'?'` query delimiter byte.
pub(crate) const BYTE_QUERY_MARK: u8 = b'?';

/// ASCII `'#'` fragment delimiter byte.
pub(crate) const BYTE_FRAGMENT_HASH: u8 = b'#';

/// Precomputed 2-byte lowercase ASCII hex pairs for every byte `0x00..=0xFF`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const HEX_ENCODE_PAIRS: [[u8; 2]; 256] = {
    let mut table: [[u8; 2]; 256] = [[0u8; 2]; 256];
    let mut b: usize = 0;
    while b < 256 {
        table[b] = [HEX_DIGITS_LOWER[b >> 4], HEX_DIGITS_LOWER[b & 0x0f]];
        b += 1;
    }
    table
};

/// SHA-256 initial hash values (FIPS 180-4 §5.3.3).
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

/// SHA-256 round constants (FIPS 180-4 §4.2.2).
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
