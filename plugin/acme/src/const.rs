/// Default RFC 8555 §8.3 HTTP-01 ACME challenge path prefix.
pub const DEFAULT_ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge/";

/// Minimum RFC 8555 §8.3 Base64URL token and thumbprint length in bytes (256-bit entropy = 43 chars).
pub const MIN_ACME_TOKEN_LEN: usize = 43;

/// Maximum permitted RFC 8555 §8.3 Base64URL token and thumbprint length in bytes.
pub const MAX_ACME_TOKEN_LEN: usize = 128;

/// Maximum permitted ACME key authorization byte length (`<token>.<thumbprint>`).
pub const MAX_ACME_KEY_AUTH_LEN: usize = 512;

/// Default maximum number of concurrently registered dynamic ACME challenges.
pub const DEFAULT_MAX_CHALLENGES: usize = 4096;

/// `Content-Type` response header name.
pub const CONTENT_TYPE_HEADER: &str = "content-type";

/// `Cache-Control` response header name.
pub const CACHE_CONTROL_HEADER: &str = "cache-control";

/// `Allow` response header name emitted on `405 Method Not Allowed`.
pub const ALLOW_HEADER: &str = "allow";

/// Default RFC 8555 §8.3 `Content-Type` header value (`application/octet-stream`).
pub const CONTENT_TYPE_OCTET_STREAM: &str = "application/octet-stream";

/// Optional plain-text `Content-Type` header value (`text/plain; charset=utf-8`).
pub const CONTENT_TYPE_TEXT_PLAIN: &str = "text/plain; charset=utf-8";

/// `Cache-Control` directive preventing intermediaries from caching ephemeral ACME tokens.
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// `Allow` header value permitting only `GET` and `HEAD` on ACME HTTP-01 endpoints.
pub const ALLOW_GET_HEAD: &str = "GET, HEAD";

/// Preformatted `Context` attribute map key for staged ACME challenge response handoff.
pub(crate) const ACME_STAGED_RESPONSE_MAP_KEY: &str =
    "External(\"hyperlane.acme.staged_response\")";

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Stack buffer capacity in bytes for decimal `usize` formatting.
pub(crate) const USIZE_STACK_CAP: usize = 20;

/// Two-digit ASCII decimal lookup table for zero-allocation integer formatting.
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

/// Single-pass 256-entry lookup table marking control, whitespace, DEL, and forbidden URI authority bytes in HTTP `Host`.
pub(crate) const HOST_BAD_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        table[idx] = b <= ASCII_SPACE_BYTE
            || b == ASCII_DEL_BYTE
            || b == b'/'
            || b == b'\\'
            || b == b'@'
            || b == b'?'
            || b == b'#';
        idx += 1;
    }
    table
};

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of sharded challenge buckets reducing lock contention across worker threads.
pub(crate) const CHALLENGE_SHARD_COUNT: usize = 16;

/// Bitmask mapping a token hash into `0..CHALLENGE_SHARD_COUNT`.
pub(crate) const CHALLENGE_SHARD_MASK: usize = CHALLENGE_SHARD_COUNT - 1;

/// Exact-entry count threshold above which an `XxHash3_64` set replaces linear host scanning.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Maximum permitted byte length of a configured or incoming HTTP host value.
pub(crate) const MAX_HOST_LEN: usize = 253;

/// Maximum permitted byte length of a configured ACME path prefix.
pub(crate) const MAX_PREFIX_LEN: usize = 256;

/// ASCII space byte threshold (`0x20`).
pub(crate) const ASCII_SPACE_BYTE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const ASCII_DEL_BYTE: u8 = 0x7F;

/// ASCII forward slash byte (`/`).
pub(crate) const ASCII_SLASH_BYTE: u8 = b'/';

/// ASCII left bracket byte (`[`).
pub(crate) const ASCII_LBRACKET_BYTE: u8 = b'[';

/// ASCII digit `'0'` byte (`0x30`).
pub(crate) const ASCII_DIGIT_ZERO: u8 = b'0';

/// ASCII digit `'9'` byte (`0x39`).
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_DIGIT_NINE: u8 = b'9';

/// ASCII uppercase `'A'` byte (`0x41`).
pub(crate) const ASCII_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte (`0x5A`).
pub(crate) const ASCII_UPPER_Z: u8 = b'Z';

/// ASCII lowercase `'a'` byte (`0x61`).
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_LOWER_A: u8 = b'a';

/// ASCII hyphen `'-'` byte (`0x2D`) permitted in Base64URL tokens.
pub(crate) const ASCII_HYPHEN_BYTE: u8 = b'-';

/// ASCII underscore `'_'` byte (`0x5F`) permitted in Base64URL tokens.
pub(crate) const ASCII_UNDERSCORE_BYTE: u8 = b'_';

/// ASCII dot `'.'` byte (`0x2E`) separating token and thumbprint in key authorizations.
pub(crate) const ASCII_DOT_BYTE: u8 = b'.';

/// Maximum byte span of ASCII digits (`'9' - '0'`).
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_DIGIT_SPAN: u8 = ASCII_DIGIT_NINE - ASCII_DIGIT_ZERO;

/// Maximum byte span of ASCII letters (`'Z' - 'A'`).
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_ALPHA_SPAN: u8 = ASCII_UPPER_Z - ASCII_UPPER_A;

/// ASCII bitmask folding uppercase letters into lowercase (`0x20`).
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const ASCII_LOWER_BIT: u8 = 0x20;

/// NEON high-nibble bit selector table for RFC 8555 Base64URL (`[A-Za-z0-9_-]`) lookup.
#[cfg(target_arch = "aarch64")]
pub(crate) const BASE64URL_NIBBLE_HI_NEON: [u8; 16] = [
    1 << 0,
    1 << 1,
    1 << 2,
    1 << 3,
    1 << 4,
    1 << 5,
    1 << 6,
    1 << 7,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
];

/// NEON low-nibble bitmask table marking valid Base64URL bytes `[A-Za-z0-9_-]`.
#[cfg(target_arch = "aarch64")]
pub(crate) const BASE64URL_NIBBLE_LO_NEON: [u8; 16] = {
    let mut lut: [u8; 16] = [0u8; 16];
    let mut b: usize = 0;
    while b < 128 {
        let ch: u8 = b as u8;
        if ch.is_ascii_alphanumeric() || ch == ASCII_HYPHEN_BYTE || ch == ASCII_UNDERSCORE_BYTE {
            lut[b & 0x0F] |= 1u8 << (b >> 4);
        }
        b += 1;
    }
    lut
};

/// ASCII closing bracket byte (`']'`) ending an IPv6 literal in a `Host` header.
pub(crate) const ASCII_RBRACKET_BYTE: u8 = b']';

/// ASCII colon byte (`':'`) separating host and port in a `Host` header.
pub(crate) const ASCII_COLON_BYTE: u8 = b':';

/// Stack buffer capacity for zero-allocation stateless `<token>.<thumbprint>` assembly (`128 + 1 + 128`).
pub(crate) const STATELESS_KEY_AUTH_STACK_CAP: usize = MAX_ACME_TOKEN_LEN * 2 + 1;

/// Multiplicative 64-bit mixing constant for O(1) ACME challenge shard dispatch.
pub(crate) const SHARD_MIX_K: u64 = 0x9E37_79B9_7F4A_7C15;

/// Zero content-length value string.
pub(crate) const ZERO_STR: &str = "0";

/// Frozen HTTP/1.1 `200 OK` prefix with `application/octet-stream` and `cache-control: no-store`.
pub(crate) const WIRE_H1_200_OCTET_PREFIX: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: application/octet-stream\r\ncache-control: no-store\r\ncontent-length: ";

/// Frozen HTTP/1.1 `200 OK` prefix with `text/plain; charset=utf-8` and `cache-control: no-store`.
pub(crate) const WIRE_H1_200_PLAIN_PREFIX: &[u8] =
    b"HTTP/1.1 200 OK\r\ncontent-type: text/plain; charset=utf-8\r\ncache-control: no-store\r\ncontent-length: ";

/// Frozen HTTP/1.1 header terminator `\r\n\r\n`.
pub(crate) const WIRE_H1_CRLF_CRLF: &[u8] = b"\r\n\r\n";

/// Frozen HTTP/1.1 `400 Bad Request` response for malformed ACME challenge tokens.
pub(crate) const WIRE_H1_400_INVALID_TOKEN: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\ncache-control: no-store\r\ncontent-length: 0\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` response for disallowed ACME challenge hosts.
pub(crate) const WIRE_H1_403_HOST_REJECTED: &[u8] =
    b"HTTP/1.1 403 Forbidden\r\ncache-control: no-store\r\ncontent-length: 0\r\n\r\n";

/// Frozen HTTP/1.1 `404 Not Found` response for unknown or expired ACME challenge tokens.
pub(crate) const WIRE_H1_404_NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\ncache-control: no-store\r\ncontent-length: 0\r\n\r\n";

/// Frozen HTTP/1.1 `405 Method Not Allowed` response for non-`GET`/`HEAD` ACME requests.
pub(crate) const WIRE_H1_405_METHOD_NOT_ALLOWED: &[u8] =
    b"HTTP/1.1 405 Method Not Allowed\r\nallow: GET, HEAD\r\ncache-control: no-store\r\ncontent-length: 0\r\n\r\n";

/// Error display message for an invalid configured challenge prefix.
pub(crate) const ERR_INVALID_PREFIX: &str =
    "acme prefix must start with '/', contain at least one path segment, and have no control bytes";

/// Error display message for an invalid RFC 8555 Base64URL token.
pub(crate) const ERR_INVALID_TOKEN: &str =
    "acme token must be 43..=128 Base64URL characters ([A-Za-z0-9_-])";

/// Error display message for an invalid ACME key authorization payload.
pub(crate) const ERR_INVALID_KEY_AUTHORIZATION: &str = "acme key authorization must be non-empty, bounded, and contain only Base64URL characters and '.'";

/// Error display message for an invalid ACME account JWK thumbprint.
pub(crate) const ERR_INVALID_THUMBPRINT: &str =
    "acme account thumbprint must be 43..=128 Base64URL characters ([A-Za-z0-9_-])";

/// Error display message for an invalid configured hostname.
pub(crate) const ERR_INVALID_HOST: &str =
    "acme configured host must be a valid non-empty hostname without control or delimiter bytes";

/// Error display message for zero capacity or full challenge store.
pub(crate) const ERR_INVALID_CAPACITY: &str =
    "acme challenge store capacity must be non-zero and not exceeded";

/// Error display message when [`crate::AcmePlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "acme plugin is already initialized";

/// Debug struct label for [`crate::AcmeEngine`].
pub(crate) const DEBUG_ACME_ENGINE: &str = "AcmeEngine";

/// Debug field name for `mode`.
pub(crate) const DEBUG_FIELD_MODE: &str = "mode";

/// Debug field name for `prefix`.
pub(crate) const DEBUG_FIELD_PREFIX: &str = "prefix";

/// Debug field name for `content_type`.
pub(crate) const DEBUG_FIELD_CONTENT_TYPE: &str = "content_type";
