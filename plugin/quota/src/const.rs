/// Response header reporting the active plan quota limit for the window.
pub const HEADER_X_QUOTA_LIMIT: &str = "x-quota-limit";

/// Response header reporting the remaining quota units in the active window.
pub const HEADER_X_QUOTA_REMAINING: &str = "x-quota-remaining";

/// Response header reporting whole seconds until the active window resets.
pub const HEADER_X_QUOTA_RESET: &str = "x-quota-reset";

/// Response header emitted when usage crosses `soft_warn_bps` or enters overage.
pub const HEADER_X_QUOTA_WARNING: &str = "x-quota-warning";

/// Standard HTTP `Retry-After` response header name emitted on `429` rejections.
pub const HEADER_RETRY_AFTER: &str = "retry-after";

/// Default request header carrying the caller's quota partition key.
pub const DEFAULT_QUOTA_KEY_HEADER: &str = "x-api-key";

/// Default request header carrying the caller's quota tier/plan name.
pub const DEFAULT_QUOTA_TIER_HEADER: &str = "x-quota-tier";

/// Default plan name applied when no tier header or subject tier matches.
pub const DEFAULT_QUOTA_PLAN_NAME: &str = "default";

/// Default maximum distinct tracked quota keys across all 64 shards.
pub const DEFAULT_QUOTA_MAX_KEYS: usize = 65_536;

/// Context attribute key storing a caller-attached [`QuotaSubject`].
pub const ATTR_QUOTA_SUBJECT: &str = "hyperlane.quota.subject";

/// Context attribute key storing the evaluated [`QuotaDecision`].
pub const ATTR_QUOTA_DECISION: &str = "hyperlane.quota.decision";

/// Method bitmask matching HTTP `GET`.
pub const QUOTA_METHOD_GET: u16 = 1 << 0;

/// Method bitmask matching HTTP `POST`.
pub const QUOTA_METHOD_POST: u16 = 1 << 1;

/// Method bitmask matching HTTP `PUT`.
pub const QUOTA_METHOD_PUT: u16 = 1 << 2;

/// Method bitmask matching HTTP `DELETE`.
pub const QUOTA_METHOD_DELETE: u16 = 1 << 3;

/// Method bitmask matching HTTP `PATCH`.
pub const QUOTA_METHOD_PATCH: u16 = 1 << 4;

/// Method bitmask matching HTTP `HEAD`.
pub const QUOTA_METHOD_HEAD: u16 = 1 << 5;

/// Method bitmask matching HTTP `OPTIONS`.
pub const QUOTA_METHOD_OPTIONS: u16 = 1 << 6;

/// Method bitmask matching all HTTP methods.
pub const QUOTA_METHOD_ANY: u16 = u16::MAX;

/// Number of cache-line-aligned quota store shards (power of two).
pub(crate) const QUOTA_SHARD_COUNT: usize = 64;

/// Number of cache-line-aligned telemetry stripes (power of two).
pub(crate) const QUOTA_METRIC_STRIPES: usize = 32;

/// Basis points denominator (`100.00% = 10_000`).
pub(crate) const QUOTA_BPS_MAX: u16 = 10_000;

/// Milliseconds per second.
pub(crate) const QUOTA_MS_PER_SEC: u64 = 1_000;

/// FNV-1a 64-bit offset basis for shard hashing.
pub(crate) const QUOTA_FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;

/// FNV-1a 64-bit prime multiplier for shard hashing.
pub(crate) const QUOTA_FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Root path slash prefix.
pub(crate) const QUOTA_ROOT_SLASH: &str = "/";

/// Fallback anonymous partition key when no key attribute or header is provided.
pub(crate) const QUOTA_ANONYMOUS_KEY: &str = "anonymous";

/// Warning header value emitted when soft-warning threshold is crossed.
pub(crate) const QUOTA_WARNING_SOFT: &str = "approaching-limit";

/// Warning header value emitted when request is admitted into overage headroom.
pub(crate) const QUOTA_WARNING_OVERAGE: &str = "overage";

/// Preformatted internal attribute map key for [`ATTR_QUOTA_SUBJECT`].
pub(crate) const ATTR_QUOTA_SUBJECT_MAP_KEY: &str = "External(\"hyperlane.quota.subject\")";

/// Preformatted internal attribute map key for `hyperlane.quota.resolved_key`.
pub(crate) const ATTR_QUOTA_RESOLVED_KEY_MAP_KEY: &str =
    "External(\"hyperlane.quota.resolved_key\")";

/// Preformatted internal attribute map key for `hyperlane.quota.plan_idx`.
pub(crate) const ATTR_QUOTA_PLAN_IDX_MAP_KEY: &str = "External(\"hyperlane.quota.plan_idx\")";

/// Small-map linear scan threshold avoiding SipHash probing on compact attribute/header maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Stack lowercase buffer capacity for zero-allocation mixed-case tier lookup.
pub(crate) const TIER_LOWER_STACK_CAP: usize = 64;

/// Stack key copy capacity for zero-allocation keep-alive response-metering key storage.
pub(crate) const METER_KEY_STACK_CAP: usize = 128;

/// Preformatted internal attribute map key for [`ATTR_QUOTA_DECISION`].
pub(crate) const ATTR_QUOTA_DECISION_MAP_KEY: &str = "External(\"hyperlane.quota.decision\")";

/// Context attribute key stashing `Retry-After` seconds when a synchronous rejection occurs.
pub(crate) const ATTR_QUOTA_REJECT_RETRY_AFTER: &str = "hyperlane.quota.reject_retry_after";

/// Preformatted internal attribute map key for [`ATTR_QUOTA_REJECT_RETRY_AFTER`].
pub(crate) const ATTR_QUOTA_REJECT_MAP_KEY: &str =
    "External(\"hyperlane.quota.reject_retry_after\")";

/// JSON content type for `429 Too Many Requests` rejection responses.
pub(crate) const QUOTA_JSON_CONTENT_TYPE: &str = "application/json";

/// Prebuilt JSON error payload for quota-exceeded `429` responses.
pub(crate) const QUOTA_429_BODY: &[u8] = b"{\"error\":\"quota_exceeded\",\"status\":429}";

/// Prebuilt HTTP/1.1 `429` status line and static header prefix before `retry-after`.
pub(crate) const QUOTA_429_WIRE_PREFIX: &[u8] =
    b"HTTP/1.1 429 Too Many Requests\r\ncontent-type:application/json\r\nconnection:keep-alive\r\ncontent-length:39\r\nretry-after:";

/// HTTP CRLF header terminator pair.
pub(crate) const QUOTA_WIRE_DOUBLE_CRLF: &[u8] = b"\r\n\r\n";

/// Error message when a plan name is empty.
pub(crate) const ERR_EMPTY_PLAN_NAME: &str = "quota plan name must not be empty";

/// Error message when `window_secs` is zero.
pub(crate) const ERR_INVALID_WINDOW_SECS: &str = "quota plan window_secs must be greater than zero";

/// Error message when `budget` is zero.
pub(crate) const ERR_INVALID_BUDGET: &str = "quota plan budget must be greater than zero";

/// Error message when `soft_warn_bps` exceeds `10_000`.
pub(crate) const ERR_INVALID_SOFT_WARN_BPS: &str = "quota plan soft_warn_bps must not exceed 10000";

/// Error message when no plans are configured.
pub(crate) const ERR_NO_PLANS: &str = "at least one quota plan must be configured";

/// Error message when `default_plan` is not registered.
pub(crate) const ERR_UNKNOWN_DEFAULT_PLAN: &str = "default quota plan was not found in plans";

/// Error message when a route cost path is empty.
pub(crate) const ERR_EMPTY_ROUTE_PATH: &str = "quota route path must not be empty";

/// Error message when a route cost is zero.
pub(crate) const ERR_INVALID_ROUTE_COST: &str = "quota route cost must be greater than zero";

/// ASCII `'/'` slash byte for segment-bounded prefix checks.
pub(crate) const QUOTA_BYTE_SLASH: u8 = b'/';

/// ASCII `'0'` byte for decimal digit rendering.
pub(crate) const QUOTA_BYTE_ZERO: u8 = b'0';

/// Upper bound below which precomputed 64-bit reciprocal division is exact.
pub(crate) const FAST_DIV_MAX: u64 = 1u64 << 62;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// Reciprocal multiplier for branchless `u32` division by `1000` (`ceil(2^38 / 1000)`).
pub(crate) const RECIP_DIV1000_MUL: u64 = 0x1062_4DD3;

/// Right-shift applied after [`RECIP_DIV1000_MUL`] multiplication.
pub(crate) const RECIP_DIV1000_SHIFT: u32 = 38;

/// Upper bound below which 32-bit reciprocal `div_ceil(1000)` is exact.
pub(crate) const FAST_DIV1000_MAX: u64 = (u32::MAX as u64) - 999;

/// Two-digit ASCII decimal lookup table for branch-light `u64` serialization.
pub(crate) const QUOTA_DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// Preformatted `"0"`..=`"99"` decimal strings avoiding division on common quota reset and remaining values.
pub(crate) const QUOTA_DEC_0_99: [&str; 100] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99",
];

/// Maximum shard key count stored in a contiguous small vector before promoting to `HashMapXxHash3_64`.
pub(crate) const QUOTA_SHARD_SMALL_LIMIT: usize = 8;

/// Maximum prefix route-cost rule count scanned linearly before enabling 256-bucket CSR indexing.
pub(crate) const QUOTA_PREFIX_CSR_THRESHOLD: usize = 4;

/// Number of CSR bucket boundary offsets (`256 + 1`).
pub(crate) const QUOTA_PREFIX_CSR_OFFSETS_LEN: usize = 257;
