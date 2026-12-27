/// Context attribute key storing the per-request [`HedgedRequestSummary`](crate::HedgedRequestSummary).
pub const HEDGED_REQUEST_ATTR: &str = "hyperlane_plugin_hedged_request.summary";

/// Response header advertising the active hedging policy mode (`adaptive`, `fixed`, `monitor`, or `bypass`).
pub const HEADER_X_HEDGE_POLICY: &str = "x-hedge-policy";

/// Response header advertising the selected hedge delay threshold in milliseconds.
pub const HEADER_X_HEDGE_DELAY_MS: &str = "x-hedge-delay-ms";

/// Response header indicating whether the request was eligible for hedging (`1` or `0`).
pub const HEADER_X_HEDGE_ELIGIBLE: &str = "x-hedge-eligible";

/// Response header reporting remaining whole hedge tokens in the route tier budget.
pub const HEADER_X_HEDGE_BUDGET_REMAINING: &str = "x-hedge-budget-remaining";

/// Request/response header identifying upstream hedge attempts (`1` = primary, `>= 2` = hedge probe).
pub const HEADER_X_HEDGE_ATTEMPT: &str = "x-hedge-attempt";

/// Inbound request header opting a request out of hedging when set to `"1"` or `"true"`.
pub const HEADER_X_NO_HEDGE: &str = "x-no-hedge";

/// Default inbound header enabling idempotent write (`POST`/`PUT`) hedging opt-in.
pub const DEFAULT_IDEMPOTENCY_KEY_HEADER: &str = "idempotency-key";

/// Method bitmask bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 2;

/// Method bitmask bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 3;

/// Method bitmask bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 4;

/// Method bitmask bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method bitmask bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 6;

/// Default safe method bitmask (`GET | HEAD | OPTIONS`).
pub const DEFAULT_SAFE_METHOD_MASK: u16 = METHOD_BIT_GET + METHOD_BIT_HEAD + METHOD_BIT_OPTIONS;

/// Default minimum hedge delay clamp in milliseconds (`5` ms).
pub const DEFAULT_MIN_HEDGE_DELAY_MS: u64 = 5;

/// Default cold-start or fixed hedge delay in milliseconds (`50` ms).
pub const DEFAULT_INITIAL_HEDGE_DELAY_MS: u64 = 50;

/// Default maximum hedge delay clamp in milliseconds (`2_000` ms).
pub const DEFAULT_MAX_HEDGE_DELAY_MS: u64 = 2_000;

/// Default adaptive target quantile in basis points (`9_500` = `p95`).
pub const DEFAULT_TARGET_QUANTILE_BPS: u16 = 9_500;

/// Default minimum completed samples required before transitioning from cold-start delay (`32`).
pub const DEFAULT_MIN_SAMPLES: u64 = 32;

/// Default rolling histogram window sample count triggering atomic halving decay (`1_024`).
pub const DEFAULT_ROLLING_WINDOW_SAMPLES: u64 = 1_024;

/// Default maximum hedge traffic ratio in basis points (`1_000` = 10% of total eligible traffic).
pub const DEFAULT_MAX_HEDGE_RATIO_BPS: u16 = 1_000;

/// Default token-bucket burst capacity in whole hedge permits (`32`).
pub const DEFAULT_BUDGET_BURST_TOKENS: u64 = 32;

/// Default maximum concurrent in-flight hedge attempts before circuit-breaking (`64`).
pub const DEFAULT_MAX_INFLIGHT_HEDGES: u64 = 64;

/// Default request deadline budget in milliseconds (`5_000` ms).
pub const DEFAULT_DEADLINE_BUDGET_MS: u64 = 5_000;

/// Default maximum total attempts (`2` = 1 primary + 1 hedge).
pub const DEFAULT_MAX_ATTEMPTS: u8 = 2;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Number of logarithmic latency histogram buckets per route tier (`32`).
pub(crate) const HISTOGRAM_BUCKETS: usize = 32;

/// Recompute cadence mask for refreshing cached adaptive quantile delay (`8` samples).
pub(crate) const RECOMPUTE_INTERVAL_MASK: u64 = 7;

/// Basis-point denominator (`10_000` = `100.00%`).
pub(crate) const BPS_DENOM: u64 = 10_000;

/// Minimum allowed target quantile in basis points (`5_000` = `p50`).
pub(crate) const MIN_QUANTILE_BPS: u16 = 5_000;

/// Maximum allowed target quantile in basis points (`9_999` = `p99.99`).
pub(crate) const MAX_QUANTILE_BPS: u16 = 9_999;

/// Maximum allowed hedge ratio in basis points (`5_000` = `50%`).
pub(crate) const MAX_HEDGE_RATIO_BPS: u16 = 5_000;

/// Maximum allowed total attempts per request (`4`).
pub(crate) const MAX_CONFIGURABLE_ATTEMPTS: u8 = 4;

/// Maximum number of configured per-prefix route rules (`256`).
pub(crate) const MAX_ROUTE_RULES: usize = 256;

/// Small-map linear scan threshold avoiding SipHash on compact header/attribute maps (`16`).
pub(crate) const SMALL_MAP_LIMIT: usize = 16;

/// Exact excluded path count threshold above which an `XxHash3_64` set is built (`16`).
pub(crate) const EXCLUDED_SMALL_MAX: usize = 16;

/// Preformatted `Context` attribute map key for [`HEDGED_REQUEST_ATTR`].
pub(crate) const HEDGED_REQUEST_ATTR_MAP_KEY: &str =
    "External(\"hyperlane_plugin_hedged_request.summary\")";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Stack buffer capacity for formatting `u64` ASCII decimal values (`20`).
pub(crate) const U64_STACK_CAP: usize = 20;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`RECIP_DIV100_MUL`] multiplication.
pub(crate) const RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// `X-Hedge-Policy` header value for adaptive quantile hedging.
pub(crate) const POLICY_LABEL_ADAPTIVE: &str = "adaptive";

/// `X-Hedge-Policy` header value for fixed delay hedging.
pub(crate) const POLICY_LABEL_FIXED: &str = "fixed";

/// `X-Hedge-Policy` header value for monitor-only dry-run mode.
pub(crate) const POLICY_LABEL_MONITOR: &str = "monitor";

/// `X-Hedge-Policy` header value for bypassed or opted-out requests.
pub(crate) const POLICY_LABEL_BYPASS: &str = "bypass";

/// `X-Hedge-Eligible` header value when eligible (`"1"`).
pub(crate) const ELIGIBLE_TRUE_STR: &str = "1";

/// `X-Hedge-Eligible` header value when ineligible (`"0"`).
pub(crate) const ELIGIBLE_FALSE_STR: &str = "0";

/// `Cache-Control` directive token suppressing hedging (`no-store`).
pub(crate) const DIRECTIVE_NO_STORE: &[u8] = b"no-store";

/// `X-No-Hedge` opt-out literal `"1"`.
pub(crate) const OPT_OUT_ONE: &str = "1";

/// `X-No-Hedge` opt-out literal `"true"`.
pub(crate) const OPT_OUT_TRUE: &str = "true";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII `'0'` byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII `'9'` byte.
pub(crate) const BYTE_NINE: u8 = b'9';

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

/// RFC 9110 HTTP token byte lookup table (`1` = valid tchar, `0` = invalid).
pub(crate) const HTTP_TOKEN_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut b: usize = 0;
    while b < 256 {
        let ch: u8 = b as u8;
        if ch.is_ascii_alphanumeric()
            || ch == b'!'
            || ch == b'#'
            || ch == b'$'
            || ch == b'%'
            || ch == b'&'
            || ch == b'\''
            || ch == b'*'
            || ch == b'+'
            || ch == b'-'
            || ch == b'.'
            || ch == b'^'
            || ch == b'_'
            || ch == b'`'
            || ch == b'|'
            || ch == b'~'
        {
            lut[b] = 1;
        }
        b += 1;
    }
    lut
};

/// Preset `AggressiveReadP90` target quantile (`9_000` = `p90`).
pub(crate) const PRESET_AGGRESSIVE_QUANTILE_BPS: u16 = 9_000;

/// Preset `AggressiveReadP90` minimum hedge delay (`2` ms).
pub(crate) const PRESET_AGGRESSIVE_MIN_DELAY_MS: u64 = 2;

/// Preset `AggressiveReadP90` cold-start delay (`20` ms).
pub(crate) const PRESET_AGGRESSIVE_INIT_DELAY_MS: u64 = 20;

/// Preset `AggressiveReadP90` maximum hedge delay (`1_000` ms).
pub(crate) const PRESET_AGGRESSIVE_MAX_DELAY_MS: u64 = 1_000;

/// Preset `AggressiveReadP90` hedge ratio (`1_500` = 15%).
pub(crate) const PRESET_AGGRESSIVE_RATIO_BPS: u16 = 1_500;

/// Preset `AggressiveReadP90` burst tokens (`48`).
pub(crate) const PRESET_AGGRESSIVE_BURST: u64 = 48;

/// Preset `AggressiveReadP90` max inflight hedges (`96`).
pub(crate) const PRESET_AGGRESSIVE_INFLIGHT: u64 = 96;

/// Preset `Conservative5PctBudget` target quantile (`9_900` = `p99`).
pub(crate) const PRESET_CONSERVATIVE_QUANTILE_BPS: u16 = 9_900;

/// Preset `Conservative5PctBudget` minimum hedge delay (`15` ms).
pub(crate) const PRESET_CONSERVATIVE_MIN_DELAY_MS: u64 = 15;

/// Preset `Conservative5PctBudget` cold-start delay (`100` ms).
pub(crate) const PRESET_CONSERVATIVE_INIT_DELAY_MS: u64 = 100;

/// Preset `Conservative5PctBudget` maximum hedge delay (`3_000` ms).
pub(crate) const PRESET_CONSERVATIVE_MAX_DELAY_MS: u64 = 3_000;

/// Preset `Conservative5PctBudget` hedge ratio (`500` = 5%).
pub(crate) const PRESET_CONSERVATIVE_RATIO_BPS: u16 = 500;

/// Preset `Conservative5PctBudget` burst tokens (`16`).
pub(crate) const PRESET_CONSERVATIVE_BURST: u64 = 16;

/// Preset `Conservative5PctBudget` max inflight hedges (`32`).
pub(crate) const PRESET_CONSERVATIVE_INFLIGHT: u64 = 32;

/// Preset `FixedDelayEdge` fixed delay (`35` ms).
pub(crate) const PRESET_FIXED_DELAY_MS: u64 = 35;

/// Preset `FixedDelayEdge` hedge ratio (`1_000` = 10%).
pub(crate) const PRESET_FIXED_RATIO_BPS: u16 = 1_000;

/// SWAR broadcast constant with low bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with high bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` for control byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` for DEL byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Debug struct label for [`HedgedRequestEngine`](crate::HedgedRequestEngine).
pub(crate) const DEBUG_ENGINE_NAME: &str = "HedgedRequestEngine";

/// Debug field name for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field name for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// Debug field name for `route_rule_count`.
pub(crate) const DEBUG_FIELD_ROUTE_RULES: &str = "route_rule_count";

/// Debug field name for `global_hedge_delay_ms`.
pub(crate) const DEBUG_FIELD_GLOBAL_DELAY_MS: &str = "global_hedge_delay_ms";

/// Error message for invalid delay bounds (`1 <= min <= initial <= max`).
pub(crate) const ERR_INVALID_DELAY_BOUNDS: &str = "hedged request requires 1 <= min_hedge_delay_ms <= initial_hedge_delay_ms <= max_hedge_delay_ms";

/// Error message for invalid target quantile outside `[5000, 9999]`.
pub(crate) const ERR_INVALID_QUANTILE: &str =
    "hedged request target_quantile_bps must be within 5000..=9999";

/// Error message for invalid rolling window (`0` or `< min_samples`).
pub(crate) const ERR_INVALID_WINDOW: &str =
    "hedged request rolling_window_samples must be non-zero and >= min_samples";

/// Error message for invalid hedge ratio outside `[1, 5000]`.
pub(crate) const ERR_INVALID_HEDGE_RATIO: &str =
    "hedged request max_hedge_ratio_bps must be within 1..=5000";

/// Error message for invalid budget burst or inflight cap (`0`).
pub(crate) const ERR_INVALID_BUDGET_CAP: &str =
    "hedged request budget_burst_tokens and max_inflight_hedges must be greater than zero";

/// Error message for invalid deadline budget (`0`).
pub(crate) const ERR_INVALID_DEADLINE_BUDGET: &str =
    "hedged request deadline_budget_ms must be greater than zero";

/// Error message for invalid max attempts outside `[2, 4]`.
pub(crate) const ERR_INVALID_MAX_ATTEMPTS: &str =
    "hedged request max_attempts must be within 2..=4";

/// Error message for empty allowed method mask.
pub(crate) const ERR_EMPTY_METHOD_MASK: &str =
    "hedged request allowed_methods mask must not be empty";

/// Error message prefix for invalid HTTP header name.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid hedged request HTTP header name: ";

/// Error message prefix for invalid path or prefix.
pub(crate) const ERR_INVALID_PATH: &str = "invalid hedged request path or prefix: ";

/// Error message prefix for duplicate route rule prefix.
pub(crate) const ERR_DUPLICATE_ROUTE_RULE: &str = "duplicate hedged request route prefix: ";

/// Error message when route rules exceed [`MAX_ROUTE_RULES`].
pub(crate) const ERR_TOO_MANY_ROUTE_RULES: &str =
    "hedged request route rules exceed maximum limit of 256";

/// Error message when [`HedgedRequestPlugin::init`](crate::HedgedRequestPlugin::init) is called twice.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "hedged request plugin is already initialized";
