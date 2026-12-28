/// Request middleware priority for [`ReplayGuardRequestHook`].
pub const REPLAY_GUARD_REQUEST_ORDER: isize = -157;

/// Response middleware priority for [`ReplayGuardResponseHook`].
pub const REPLAY_GUARD_RESPONSE_ORDER: isize = -9;

/// Context attribute key storing [`ReplayGuardSummary`].
pub const REPLAY_GUARD_ATTR: &str = "hyperlane_replay_guard_summary";

/// Default request header carrying the per-request cryptographic nonce.
pub const DEFAULT_NONCE_HEADER: &str = "x-nonce";

/// Default request header carrying the Unix timestamp (seconds or milliseconds).
pub const DEFAULT_TIMESTAMP_HEADER: &str = "x-timestamp";

/// Default diagnostic response header reporting the anti-replay enforcement action.
pub const DEFAULT_DIAGNOSTIC_HEADER: &str = "x-replay-guard-action";

/// Default maximum accepted request age in seconds (`300` seconds / 5 minutes).
pub const DEFAULT_MAX_AGE_SECS: u64 = 300;

/// Default maximum tolerated client clock skew into the future in seconds (`30` seconds).
pub const DEFAULT_MAX_FUTURE_SKEW_SECS: u64 = 30;

/// Default minimum required nonce byte length (`16` bytes).
pub const DEFAULT_MIN_NONCE_LEN: usize = 16;

/// Default maximum permitted nonce byte length (`128` bytes).
pub const DEFAULT_MAX_NONCE_LEN: usize = 128;

/// Hard upper bound for configured `max_nonce_len` (`512` bytes).
pub const MAX_ALLOWED_NONCE_LEN: usize = 512;

/// Default total nonce replay entries tracked across all 64 shards (`65_536`).
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 65_536;

/// Default `Content-Type` header emitted on anti-replay rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/problem+json; charset=utf-8";

/// Default RFC 9457 JSON body emitted on `400 Bad Request` missing or malformed header rejections.
pub const DEFAULT_BAD_REQUEST_BODY: &str = r#"{"type":"about:blank","title":"Bad Request","status":400,"detail":"missing or invalid anti-replay nonce or timestamp"}"#;

/// Default RFC 9457 JSON body emitted on `401 Unauthorized` expired or future timestamp rejections.
pub const DEFAULT_TIMESTAMP_BODY: &str = r#"{"type":"about:blank","title":"Unauthorized","status":401,"detail":"request timestamp is outside the permitted anti-replay window"}"#;

/// Default RFC 9457 JSON body emitted on `409 Conflict` replayed nonce rejections.
pub const DEFAULT_REPLAY_BODY: &str = r#"{"type":"about:blank","title":"Conflict","status":409,"detail":"nonce has already been consumed within the anti-replay window"}"#;

/// HTTP method bitmask flag for `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitmask flag for `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// HTTP method bitmask flag for `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// HTTP method bitmask flag for `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// HTTP method bitmask flag for `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// HTTP method bitmask flag for `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// HTTP method bitmask flag for `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask flag for `CONNECT`.
pub const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// HTTP method bitmask flag for `TRACE`.
pub const METHOD_BIT_TRACE: u16 = 1 << 8;

/// HTTP method bitmask flag for custom or unknown HTTP methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// Default method bitmask covering state-changing HTTP mutations (`POST`, `PUT`, `PATCH`, `DELETE`).
pub const METHOD_MASK_MUTATIONS: u16 =
    METHOD_BIT_POST + METHOD_BIT_PUT + METHOD_BIT_PATCH + METHOD_BIT_DELETE;

/// Method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03FF;

/// Diagnostic header label emitted when a request passed anti-replay validation.
pub const ACTION_LABEL_ALLOWED: &str = "allowed";

/// Diagnostic header label emitted when a request bypassed anti-replay validation.
pub const ACTION_LABEL_BYPASSED: &str = "bypassed";

/// Diagnostic header label emitted when `monitor_only` recorded a violation without blocking.
pub const ACTION_LABEL_MONITOR_VIOLATION: &str = "monitor-violation";

/// Diagnostic header label emitted on `400 Bad Request` missing or malformed nonce/timestamp.
pub const ACTION_LABEL_REJECTED_BAD_REQUEST: &str = "rejected-bad-request";

/// Diagnostic header label emitted on `401 Unauthorized` timestamp window violation.
pub const ACTION_LABEL_REJECTED_TIMESTAMP: &str = "rejected-timestamp";

/// Diagnostic header label emitted on `409 Conflict` duplicate nonce replay.
pub const ACTION_LABEL_REJECTED_REPLAY: &str = "rejected-replay";

/// Number of cache-line-aligned nonce replay table shards (power of two).
pub(crate) const REPLAY_SHARD_COUNT: usize = 64;

/// `Cache-Control` response header name emitted on anti-replay rejection responses.
pub(crate) const CACHE_CONTROL_HEADER: &str = "cache-control";

/// `Cache-Control` response header value preventing caching of anti-replay rejections.
pub(crate) const CACHE_CONTROL_NO_STORE: &str = "no-store";

/// Bitmask mapping a 64-bit nonce digest to `0..REPLAY_SHARD_COUNT`.
pub(crate) const REPLAY_SHARD_MASK: usize = REPLAY_SHARD_COUNT - 1;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Maximum exact excluded paths scanned linearly before switching to `HashSetXxHash3_64`.
pub(crate) const EXCLUDED_SMALL_MAX: usize = 8;

/// Maximum `Context` attribute map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Auto-detection threshold distinguishing Unix seconds (`< 10^10`) from Unix milliseconds (`>= 10^10`).
pub(crate) const AUTO_MILLIS_THRESHOLD: u64 = 10_000_000_000;

/// Milliseconds per second conversion factor.
pub(crate) const MILLIS_PER_SEC: u64 = 1_000;

/// Preformatted `Context::attributes` map key for [`REPLAY_GUARD_ATTR`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_replay_guard_summary\")";

/// Private `Context::attributes` map key storing the keep-alive reusable pending rejection slot.
pub(crate) const ATTR_MAP_KEY_PENDING_REJECT: &str = "__hyperlane_replay_guard_pending_reject";

/// Pending rejection slot value indicating no rejection is queued.
pub(crate) const PENDING_REJECT_NONE: u8 = 0;

/// Pending rejection slot value indicating `400 Bad Request`.
pub(crate) const PENDING_REJECT_BAD_REQUEST: u8 = 1;

/// Pending rejection slot value indicating `401 Unauthorized`.
pub(crate) const PENDING_REJECT_TIMESTAMP: u8 = 2;

/// Pending rejection slot value indicating `409 Conflict`.
pub(crate) const PENDING_REJECT_REPLAY: u8 = 3;

/// Payment preset maximum request age in seconds (`60` seconds).
pub(crate) const PAYMENT_MAX_AGE_SECS: u64 = 60;

/// Payment preset maximum future clock skew in seconds (`5` seconds).
pub(crate) const PAYMENT_MAX_FUTURE_SKEW_SECS: u64 = 5;

/// Payment preset minimum hexadecimal nonce length (`24` characters).
pub(crate) const PAYMENT_MIN_NONCE_LEN: usize = 24;

/// Webhook preset maximum future clock skew in seconds (`60` seconds).
pub(crate) const WEBHOOK_MAX_FUTURE_SKEW_SECS: u64 = 60;

/// Webhook preset minimum nonce length (`8` characters).
pub(crate) const WEBHOOK_MIN_NONCE_LEN: usize = 8;

/// Root route path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// ASCII `'0'` byte offset.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `' '` space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII `'\t'` tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII `'/'` slash byte.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Minimum printable non-whitespace ASCII byte (`'!'`, `0x21`).
pub(crate) const PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`'~'`, `0x7E`).
pub(crate) const PRINTABLE_MAX: u8 = 0x7E;

/// SWAR mask selecting the high nibble of every byte lane in a `u64`.
pub(crate) const SWAR_HI_NIBBLE: u64 = 0xF0F0_F0F0_F0F0_F0F0;

/// SWAR constant representing eight ASCII `'0'` (`0x30`) bytes.
pub(crate) const SWAR_ASCII_ZERO: u64 = 0x3030_3030_3030_3030;

/// SWAR constant adding `6` to each byte lane to detect non-digits `> '9'`.
pub(crate) const SWAR_DIGIT_ADD6: u64 = 0x0606_0606_0606_0606;

/// SWAR mask selecting the low nibble of every byte lane in a `u64`.
pub(crate) const SWAR_LO_NIBBLE: u64 = 0x0F0F_0F0F_0F0F_0F0F;

/// WYHASH prime secret 0 for fast 64-bit domain-separated replay hashing.
pub(crate) const WYHASH_SECRET0: u64 = 0xA076_1D64_78BD_642F;

/// WYHASH prime secret 1 for fast 64-bit domain-separated replay hashing.
pub(crate) const WYHASH_SECRET1: u64 = 0xE703_7ED1_A0B4_28DB;

/// WYHASH prime secret 2 for fast 64-bit domain-separated replay hashing.
pub(crate) const WYHASH_SECRET2: u64 = 0x8EBC_6AF0_9C88_C6E3;

/// WYHASH domain separator byte between scope key and nonce payload.
pub(crate) const SCOPE_NONCE_SEP: u8 = 0x1F;

/// Permitted non-alphanumeric RFC 9110 HTTP header token punctuation bytes.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// Low-nibble 16-byte exact lookup table for hexadecimal `[0-9a-fA-F]` NEON `vqtbl1q_u8` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_NIBBLE_LO: [u8; 16] = [
    0x01, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// High-nibble 16-byte exact lookup table for hexadecimal `[0-9a-fA-F]` NEON `vqtbl1q_u8` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const HEX_NIBBLE_HI: [u8; 16] = [
    0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Low-nibble 16-byte exact lookup table for Base64URL `[a-zA-Z0-9_-]` NEON `vqtbl1q_u8` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const B64URL_NIBBLE_LO: [u8; 16] = [
    0x2A, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3C, 0x14, 0x14, 0x15, 0x14, 0x1C,
];

/// High-nibble 16-byte exact lookup table for Base64URL `[a-zA-Z0-9_-]` NEON `vqtbl1q_u8` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const B64URL_NIBBLE_HI: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// Branchless 256-entry lookup table for valid hexadecimal `[0-9a-fA-F]` bytes.
pub(crate) const HEX_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = b'0' as usize;
    while i <= b'9' as usize {
        lut[i] = true;
        i += 1;
    }
    let mut a: usize = b'a' as usize;
    while a <= b'f' as usize {
        lut[a] = true;
        a += 1;
    }
    let mut u: usize = b'A' as usize;
    while u <= b'F' as usize {
        lut[u] = true;
        u += 1;
    }
    lut
};

/// Branchless 256-entry lookup table for valid Base64URL `[a-zA-Z0-9_-]` bytes.
pub(crate) const B64URL_LUT: [bool; 256] = {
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

/// Error message prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid replay-guard header name: ";

/// Error message prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid replay-guard header value: ";

/// Error message prefix for invalid excluded paths or prefixes.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid replay-guard path: ";

/// Error message for invalid nonce length bounds.
pub(crate) const ERR_INVALID_NONCE_BOUNDS: &str =
    "invalid replay-guard nonce length bounds (require 1 <= min <= max <= 512)";

/// Error message for invalid time window or table capacity parameters.
pub(crate) const ERR_INVALID_WINDOW_OR_CAPACITY: &str =
    "invalid replay-guard max_age_secs or max_tracked_nonces (must be > 0)";

/// Error message when `ReplayGuardPlugin::init` is invoked more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "replay-guard plugin is already initialized";

/// Debug struct label for [`ReplayGuardEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "ReplayGuardEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field label for `max_age_secs`.
pub(crate) const DEBUG_FIELD_MAX_AGE_SECS: &str = "max_age_secs";

/// Debug field label for `per_shard_cap`.
pub(crate) const DEBUG_FIELD_PER_SHARD_CAP: &str = "per_shard_cap";

/// Precomputed domain-separation WYHASH seed for global unscoped nonces (`scope = &[]`).
pub(crate) const EMPTY_SCOPE_SEED: u64 = {
    let w0: u128 = (WYHASH_SECRET2 as u128).wrapping_mul(0u128);
    let s0: u64 = (w0 as u64) ^ ((w0 >> 64) as u64);
    let w1: u128 = ((s0 ^ (SCOPE_NONCE_SEP as u64)) as u128).wrapping_mul(WYHASH_SECRET1 as u128);
    (w1 as u64) ^ ((w1 >> 64) as u64)
};
