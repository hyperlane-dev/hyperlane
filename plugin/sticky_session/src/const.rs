/// Request middleware priority for [`StickySessionRequestHook`].
pub const STICKY_SESSION_REQUEST_ORDER: isize = -160;

/// Response middleware priority for [`StickySessionResponseHook`].
pub const STICKY_SESSION_RESPONSE_ORDER: isize = -6;

/// Context attribute key storing [`StickySessionSummary`].
pub const STICKY_SESSION_ATTR: &str = "hyperlane_sticky_session_summary";

/// Default sticky session cookie name (`"hl_sticky"`).
pub const DEFAULT_COOKIE_NAME: &str = "hl_sticky";

/// Strict `__Host-` prefixed cookie name used by [`StickySessionPreset::StrictSecureApi`].
pub const STRICT_HOST_COOKIE_NAME: &str = "__Host-hl_sticky";

/// Canary pool cookie name used by [`StickySessionPreset::WeightedCanaryPool`].
pub const CANARY_COOKIE_NAME: &str = "hl_canary_sticky";

/// Default request header injected with the resolved upstream backend identifier.
pub const DEFAULT_UPSTREAM_HEADER: &str = "x-upstream-backend";

/// Default optional diagnostic response header reporting sticky affinity actions.
pub const DEFAULT_DIAGNOSTIC_HEADER: &str = "x-sticky-session-action";

/// Default sticky session cookie path (`"/"`).
pub const DEFAULT_COOKIE_PATH: &str = "/";

/// Default sticky session cookie lifetime in seconds (`3600` seconds / 1 hour).
pub const DEFAULT_TTL_SECS: u64 = 3_600;

/// Default sliding renewal window in seconds (`900` seconds / 15 minutes).
pub const DEFAULT_RENEW_WINDOW_SECS: u64 = 900;

/// Minimum required HMAC-SHA256 signing key length in bytes (`16` bytes / 128 bits).
pub const MIN_SIGNING_KEY_LEN: usize = 16;

/// Maximum permitted backend identifier length in bytes (`64` bytes).
pub const MAX_BACKEND_ID_LEN: usize = 64;

/// Maximum permitted backend weight (`1000`).
pub const MAX_BACKEND_WEIGHT: u16 = 1_000;

/// Maximum permitted number of configured upstream backends (`256`).
pub const MAX_BACKENDS: usize = 256;

/// Diagnostic header label when a valid sticky cookie pinned the request to its backend.
pub const ACTION_LABEL_PINNED: &str = "pinned";

/// Diagnostic header label when a valid sticky cookie was pinned and queued for sliding renewal.
pub const ACTION_LABEL_RENEWED: &str = "renewed";

/// Diagnostic header label when a valid cookie signed by the secondary key was rotated to the primary key.
pub const ACTION_LABEL_ROTATED: &str = "rotated";

/// Diagnostic header label when no cookie was present and a new backend was assigned via consistent hash.
pub const ACTION_LABEL_ASSIGNED: &str = "assigned";

/// Diagnostic header label when a pinned backend was unhealthy/removed or cookie was invalid/expired and failed over.
pub const ACTION_LABEL_FAILOVER: &str = "failover";

/// Diagnostic header label when the request bypassed sticky session affinity.
pub const ACTION_LABEL_BYPASSED: &str = "bypassed";

/// Diagnostic header label when no healthy upstream backend was available.
pub const ACTION_LABEL_NO_HEALTHY: &str = "no-healthy-backend";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Steady-state consistent bucket table size for `O(1)` backend selection (power of two).
pub(crate) const CONSISTENT_BUCKET_COUNT: usize = 256;

/// Bitmask mapping a 64-bit hash to `0..CONSISTENT_BUCKET_COUNT`.
pub(crate) const CONSISTENT_BUCKET_MASK: usize = CONSISTENT_BUCKET_COUNT - 1;

/// Maximum exact excluded paths scanned linearly before switching to `HashSetXxHash3_64`.
pub(crate) const EXCLUDED_SMALL_MAX: usize = 8;

/// Maximum backends scanned linearly by ID before switching to `HashMapXxHash3_64`.
pub(crate) const BACKEND_SMALL_MAX: usize = 16;

/// Maximum `Context` or header map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Bit flag marking a backend as healthy in its atomic state byte.
pub(crate) const BACKEND_FLAG_HEALTHY: u8 = 1 << 0;

/// Bit flag marking a backend as draining in its atomic state byte.
pub(crate) const BACKEND_FLAG_DRAINING: u8 = 1 << 1;

/// Preformatted `Context::attributes` map key for [`STICKY_SESSION_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_sticky_session_summary\")";

/// Private `Context::attributes` map key storing the keep-alive reusable pending Set-Cookie slot.
pub(crate) const ATTR_MAP_KEY_RESPONSE_PLAN: &str = "__hyperlane_sticky_session_response_plan";

/// Default tenant header used by [`StickySessionPreset::StrictSecureApi`].
pub(crate) const STRICT_API_AFFINITY_HEADER: &str = "x-tenant-id";

/// Strict API preset TTL in seconds (`1800` seconds / 30 minutes).
pub(crate) const STRICT_API_TTL_SECS: u64 = 1_800;

/// Strict API preset sliding renewal window in seconds (`300` seconds / 5 minutes).
pub(crate) const STRICT_API_RENEW_WINDOW_SECS: u64 = 300;

/// Canary pool preset TTL in seconds (`7200` seconds / 2 hours).
pub(crate) const CANARY_TTL_SECS: u64 = 7_200;

/// Canary pool preset sliding renewal window in seconds (`1800` seconds / 30 minutes).
pub(crate) const CANARY_RENEW_WINDOW_SECS: u64 = 1_800;

/// RFC 6265bis `__Host-` cookie prefix.
pub(crate) const HOST_COOKIE_PREFIX: &str = "__Host-";

/// RFC 6265bis `__Secure-` cookie prefix.
pub(crate) const SECURE_COOKIE_PREFIX: &str = "__Secure-";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical `Vary` token name for `Cookie`.
pub(crate) const VARY_COOKIE_TOKEN: &str = "Cookie";

/// Wildcard `Vary` header value.
pub(crate) const VARY_WILDCARD: &str = "*";

/// `Set-Cookie` attribute fragment for `Max-Age=`.
pub(crate) const SET_COOKIE_MAX_AGE: &str = "; Max-Age=";

/// `Set-Cookie` attribute fragment for `Path=`.
pub(crate) const SET_COOKIE_PATH: &str = "; Path=";

/// `Set-Cookie` attribute fragment for `Domain=`.
pub(crate) const SET_COOKIE_DOMAIN: &str = "; Domain=";

/// `Set-Cookie` attribute fragment for `HttpOnly`.
pub(crate) const SET_COOKIE_HTTP_ONLY: &str = "; HttpOnly";

/// `Set-Cookie` attribute fragment for `Secure`.
pub(crate) const SET_COOKIE_SECURE: &str = "; Secure";

/// `Set-Cookie` attribute fragment for `SameSite=Lax`.
pub(crate) const SET_COOKIE_SAMESITE_LAX: &str = "; SameSite=Lax";

/// `Set-Cookie` attribute fragment for `SameSite=Strict`.
pub(crate) const SET_COOKIE_SAMESITE_STRICT: &str = "; SameSite=Strict";

/// `Set-Cookie` attribute fragment for `SameSite=None`.
pub(crate) const SET_COOKIE_SAMESITE_NONE: &str = "; SameSite=None";

/// Encoded Base64URL length of a full 32-byte HMAC-SHA256 digest without padding (`43` chars).
pub(crate) const HMAC_B64URL_LEN: usize = 43;

/// Maximum stack buffer size for `<backend_id>.<exp_unix_secs>` HMAC signing message (`64 + 1 + 20 = 85`).
pub(crate) const SIGN_MSG_STACK_CAP: usize = 96;

/// ASCII byte constants for fast delimiter parsing.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals byte (`'='`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII space byte (`' '`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`'\t'`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII digit zero byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Permitted non-alphanumeric RFC 9110 HTTP token bytes.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// RFC 4648 Base64URL alphabet without padding.
pub(crate) const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Byte-shuffle indices packing four 3-byte big-endian groups into four little-endian `u32` lanes on ARM64 NEON.
#[cfg(target_arch = "aarch64")]
pub(crate) const B64URL_SHUFFLE_NEON: [u8; 16] =
    [2, 1, 0, 255, 5, 4, 3, 255, 8, 7, 6, 255, 11, 10, 9, 255];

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

/// Branchless 256-entry decode lookup table for RFC 4648 Base64URL (`0..=63`, `0xFF` invalid).
pub(crate) const B64URL_DECODE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0xFF; 256];
    let mut i: usize = 0;
    while i < 64 {
        lut[B64URL_ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    lut
};

/// Branchless 256-entry lookup table for valid backend identifier characters (`[a-zA-Z0-9_-]`).
pub(crate) const BACKEND_ID_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = b'0' as usize;
    while i <= b'9' as usize {
        lut[i] = true;
        i += 1;
    }
    let mut u: usize = b'A' as usize;
    while u <= b'Z' as usize {
        lut[u] = true;
        u += 1;
    }
    let mut l: usize = b'a' as usize;
    while l <= b'z' as usize {
        lut[l] = true;
        l += 1;
    }
    lut[b'-' as usize] = true;
    lut[b'_' as usize] = true;
    lut
};

/// FIPS 180-4 SHA-256 initial hash state `H0..H7`.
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

/// FIPS 180-4 SHA-256 round constants `K[0..64]`.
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

/// HMAC inner pad XOR byte (`0x36`).
pub(crate) const HMAC_IPAD: u8 = 0x36;

/// HMAC outer pad XOR byte (`0x5C`).
pub(crate) const HMAC_OPAD: u8 = 0x5C;

/// WYHASH prime secret 0 for fast domain-separated consistent hashing.
pub(crate) const WYHASH_SECRET0: u64 = 0xA076_1D64_78BD_642F;

/// WYHASH prime secret 1 for fast domain-separated consistent hashing.
pub(crate) const WYHASH_SECRET1: u64 = 0xE703_7ED1_A0B4_28DB;

/// SplitMix64 golden-ratio Weyl increment constant.
pub(crate) const SPLITMIX_GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;

/// SplitMix64 first avalanche multiplier.
pub(crate) const SPLITMIX_MUL1: u64 = 0xBF58_476D_1CE4_E5B9;

/// SplitMix64 second avalanche multiplier.
pub(crate) const SPLITMIX_MUL2: u64 = 0x94D0_49BB_1331_11EB;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// Error display message for empty backend pool.
pub(crate) const ERR_EMPTY_BACKENDS: &str = "sticky-session backend pool must not be empty";

/// Error display message when backend count exceeds [`MAX_BACKENDS`].
pub(crate) const ERR_TOO_MANY_BACKENDS: &str =
    "sticky-session backend count exceeds maximum of 256";

/// Error display prefix for invalid backend identifier.
pub(crate) const ERR_INVALID_BACKEND_ID: &str = "invalid sticky-session backend id: ";

/// Error display prefix for duplicate backend identifier.
pub(crate) const ERR_DUPLICATE_BACKEND_ID: &str = "duplicate sticky-session backend id: ";

/// Error display prefix for invalid backend weight.
pub(crate) const ERR_INVALID_BACKEND_WEIGHT: &str =
    "invalid sticky-session backend weight (require 1..=1000) for: ";

/// Error display message for signing key shorter than [`MIN_SIGNING_KEY_LEN`].
pub(crate) const ERR_WEAK_SIGNING_KEY: &str =
    "sticky-session HMAC signing key must be at least 16 bytes";

/// Error display prefix for invalid cookie name.
pub(crate) const ERR_INVALID_COOKIE_NAME: &str = "invalid sticky-session cookie name: ";

/// Error display message for RFC 6265bis `__Host-` / `__Secure-` / `SameSite=None` invariant violations.
pub(crate) const ERR_COOKIE_HARDENING: &str =
    "sticky-session cookie hardening invariant violated (__Host-/__Secure-/SameSite=None)";

/// Error display prefix for invalid HTTP header name.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid sticky-session header name: ";

/// Error display prefix for invalid cookie attribute or path value.
pub(crate) const ERR_INVALID_PATH: &str = "invalid sticky-session path or cookie attribute: ";

/// Error display message for invalid TTL or renewal window configuration.
pub(crate) const ERR_INVALID_TTL: &str =
    "invalid sticky-session ttl_secs (must be > 0) or renew_window_secs (>= ttl_secs)";

/// Error display message when [`StickySessionPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "sticky-session plugin is already initialized";

/// Debug struct name for [`StickySessionEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "StickySessionEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field label for `backend_count`.
pub(crate) const DEBUG_FIELD_BACKEND_COUNT: &str = "backend_count";

/// Debug field label for `ttl_secs`.
pub(crate) const DEBUG_FIELD_TTL_SECS: &str = "ttl_secs";
