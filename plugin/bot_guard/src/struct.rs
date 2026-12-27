use super::*;

/// Immutable risk assessment stored in [`Context`] under [`ATTR_BOT_GUARD_ASSESSMENT`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct BotAssessment {
    /// Primary `User-Agent` classification from the Aho-Corasick DFA.
    #[get(type(copy))]
    pub(crate) category: BotCategory,
    /// Computed composite bot risk score (`0..=100`).
    #[get(type(copy))]
    pub(crate) risk_score: u16,
    /// Bitmask of triggered [`ANOMALY_*`](crate) header and behavioral flags.
    #[get(type(copy))]
    pub(crate) anomaly_mask: u16,
    /// Final policy evaluation decision.
    #[get(type(copy))]
    pub(crate) decision: BotGuardDecision,
}

/// Top-level configuration for [`BotGuardEngine`] and [`BotGuardPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BotGuardConfig {
    /// Active enforcement mode (`Block`, `TagHeader`, or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: BotGuardMode,
    /// Enables built-in verified search and social crawler allowlist signatures.
    #[get(type(copy))]
    pub(crate) enable_builtin_crawlers: bool,
    /// Enables built-in malicious scanner and scraper denylist signatures.
    #[get(type(copy))]
    pub(crate) enable_builtin_malicious: bool,
    /// Enables built-in headless browser and scripted client signatures.
    #[get(type(copy))]
    pub(crate) enable_builtin_headless: bool,
    /// When `true`, verified crawlers bypass anomaly scoring and rate-anomaly blocking.
    #[get(type(copy))]
    pub(crate) trust_verified_crawlers: bool,
    /// Additional custom verified crawler `User-Agent` substrings (case-insensitive).
    pub(crate) custom_allow_crawlers: Vec<String>,
    /// Additional custom malicious bot `User-Agent` substrings (case-insensitive).
    pub(crate) custom_deny_bots: Vec<String>,
    /// Additional custom headless/automation `User-Agent` substrings (case-insensitive).
    pub(crate) custom_headless_bots: Vec<String>,
    /// Maximum accepted `User-Agent` byte length before flagging [`ANOMALY_OVERSIZED_UA`].
    #[get(type(copy))]
    pub(crate) max_ua_len: usize,
    /// Composite risk score threshold (`1..=100`) triggering a block or monitor alert.
    #[get(type(copy))]
    pub(crate) risk_threshold: u16,
    /// Risk weight added on [`BotCategory::HeadlessAutomation`] matches.
    #[get(type(copy))]
    pub(crate) weight_headless: u16,
    /// Risk weight added on [`ANOMALY_MISSING_UA`].
    #[get(type(copy))]
    pub(crate) weight_missing_ua: u16,
    /// Risk weight added on [`ANOMALY_OVERSIZED_UA`].
    #[get(type(copy))]
    pub(crate) weight_oversized_ua: u16,
    /// Risk weight added on [`ANOMALY_MISSING_ACCEPT`].
    #[get(type(copy))]
    pub(crate) weight_missing_accept: u16,
    /// Risk weight added on [`ANOMALY_MISSING_ACCEPT_LANGUAGE`].
    #[get(type(copy))]
    pub(crate) weight_missing_accept_language: u16,
    /// Risk weight added on [`ANOMALY_MISSING_SEC_FETCH`].
    #[get(type(copy))]
    pub(crate) weight_missing_sec_fetch: u16,
    /// Risk weight added on [`ANOMALY_MISSING_SEC_CH_UA`].
    #[get(type(copy))]
    pub(crate) weight_missing_sec_ch_ua: u16,
    /// Risk weight added on [`ANOMALY_HTTP10_MODERN_BROWSER`].
    #[get(type(copy))]
    pub(crate) weight_http10_browser: u16,
    /// Behavioral rate-anomaly window duration in milliseconds.
    #[get(type(copy))]
    pub(crate) rate_window_ms: u64,
    /// Maximum requests per client key within `rate_window_ms` (`0` disables behavioral rate tracking).
    #[get(type(copy))]
    pub(crate) rate_max_requests: u32,
    /// Maximum tracked client entries across all 64 behavioral rate shards.
    #[get(type(copy))]
    pub(crate) max_tracked_clients: usize,
    /// When `true`, client key extraction inspects `X-Forwarded-For` and `X-Real-IP` before peer address.
    #[get(type(copy))]
    pub(crate) trust_proxy_headers: bool,
    /// Whether `TagHeader` mode writes tags onto downstream request headers.
    #[get(type(copy))]
    pub(crate) tag_request_headers: bool,
    /// Whether `TagHeader` mode writes tags onto HTTP response headers.
    #[get(type(copy))]
    pub(crate) tag_response_headers: bool,
    /// Header name carrying the classified bot category.
    pub(crate) category_header: String,
    /// Header name carrying the composite risk score.
    pub(crate) score_header: String,
    /// Header name carrying the hexadecimal anomaly mask.
    pub(crate) anomalies_header: String,
    /// Exact request paths exempt from bot mitigation.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempt from bot mitigation.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Optional segment-bounded path prefixes included in bot mitigation (empty includes all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Bitmask of HTTP methods subject to bot mitigation (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// `Content-Type` header emitted on rejected requests.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on `403 Forbidden` blocks.
    pub(crate) block_body: Vec<u8>,
    /// Response body bytes emitted on `429 Too Many Requests` rate blocks.
    pub(crate) rate_limit_body: Vec<u8>,
}

/// Aggregated point-in-time telemetry snapshot reported by [`BotGuardEngine::metrics`] and [`BotGuardPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BotGuardMetricsSnapshot {
    /// Total requests inspected by the engine.
    #[get(type(copy))]
    pub(crate) evaluated: u64,
    /// Requests allowed through without blocking.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Requests actively blocked with `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Requests actively blocked with `429 Too Many Requests`.
    #[get(type(copy))]
    pub(crate) rate_limited: u64,
    /// Requests flagged as violations in [`BotGuardMode::Monitor`].
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Requests tagged with bot metadata headers in [`BotGuardMode::TagHeader`].
    #[get(type(copy))]
    pub(crate) tagged: u64,
    /// Requests bypassed by route or method scoping.
    #[get(type(copy))]
    pub(crate) exempted: u64,
    /// Requests classified as [`BotCategory::VerifiedCrawler`].
    #[get(type(copy))]
    pub(crate) verified_crawlers: u64,
    /// Requests classified as [`BotCategory::MaliciousBot`].
    #[get(type(copy))]
    pub(crate) malicious_bots: u64,
    /// Requests classified as [`BotCategory::HeadlessAutomation`].
    #[get(type(copy))]
    pub(crate) headless_bots: u64,
    /// Requests exhibiting at least one header or protocol anomaly.
    #[get(type(copy))]
    pub(crate) header_anomalies: u64,
}

/// Pre-compiled case-insensitive alphabet-compressed Aho-Corasick DFA over `User-Agent` bytes.
#[derive(Clone, Debug)]
pub(crate) struct UaDfa {
    /// Case-folded byte-to-equivalence-class table (`0` represents all unused bytes).
    pub(crate) class_map: [u8; 256],
    /// Pre-multiplied flat row-major transitions (`(class_code << 30) | (next_state * stride)`).
    pub(crate) transitions: Box<[u32]>,
    /// Low-nibble 16-byte SIMD mask table for 1-byte root-state skip prefiltering.
    pub(crate) root_start_lo: [u8; 16],
    /// High-nibble 16-byte SIMD mask table for 1-byte root-state skip prefiltering.
    pub(crate) root_start_hi: [u8; 16],
    /// Whether all compiled patterns are ASCII `>= 3` bytes enabling 3-byte 8-bucket Teddy SIMD skipping.
    #[cfg(target_arch = "aarch64")]
    pub(crate) use_teddy3: bool,
    /// Whether all compiled patterns are ASCII `>= 3` bytes enabling 3-byte 8-bucket Teddy SIMD skipping.
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) use_teddy3: bool,
    /// 64-byte folded ASCII bucket mask for pattern byte 0 (`aarch64` `vqtbl4q_u8`).
    #[cfg(target_arch = "aarch64")]
    pub(crate) teddy_t0: [u8; 64],
    /// 64-byte folded ASCII bucket mask for pattern byte 1 (`aarch64` `vqtbl4q_u8`).
    #[cfg(target_arch = "aarch64")]
    pub(crate) teddy_t1: [u8; 64],
    /// 64-byte folded ASCII bucket mask for pattern byte 2 (`aarch64` `vqtbl4q_u8`).
    #[cfg(target_arch = "aarch64")]
    pub(crate) teddy_t2: [u8; 64],
    /// Low-nibble bucket mask for pattern byte 0 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_lo0: [u8; 16],
    /// High-nibble bucket mask for pattern byte 0 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_hi0: [u8; 16],
    /// Low-nibble bucket mask for pattern byte 1 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_lo1: [u8; 16],
    /// High-nibble bucket mask for pattern byte 1 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_hi1: [u8; 16],
    /// Low-nibble bucket mask for pattern byte 2 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_lo2: [u8; 16],
    /// High-nibble bucket mask for pattern byte 2 (`x86_64` SSSE3 `pshufb`).
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    pub(crate) teddy_hi2: [u8; 16],
}

/// Fixed-size behavioral rate-tracking entry stored inside one [`BotRateShard`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct BotRateEntry {
    /// 64-bit `XxHash3_64` digest of the client key (`0` = empty slot).
    pub(crate) key_hash: u64,
    /// Monotonic millisecond timestamp when the active window started.
    pub(crate) window_start_ms: u64,
    /// Request count observed within the current window.
    pub(crate) count: u32,
}

/// Cache-line-aligned behavioral rate shard protecting a lock-free hot slot and bounded overflow table.
#[repr(align(128))]
pub(crate) struct BotRateShard {
    /// Lock-free hot client `key_hash` (`0` = empty, `1` = claiming, `>= 2` = pinned client hash).
    pub(crate) fast_key: AtomicU64,
    /// Packed `(window_start_ms << 24) | count` for `fast_key`.
    pub(crate) fast_state: AtomicU64,
    /// Bounded ring/table of overflow client windows protected by an uncontended shard lock.
    pub(crate) entries: Mutex<Vec<BotRateEntry>>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct BotTelemetryStripe {
    /// Total inspected requests.
    pub(crate) evaluated: AtomicU64,
    /// Allowed requests.
    pub(crate) allowed: AtomicU64,
    /// `403` blocked requests.
    pub(crate) blocked: AtomicU64,
    /// `429` rate-limited requests.
    pub(crate) rate_limited: AtomicU64,
    /// Monitored violation requests.
    pub(crate) monitored: AtomicU64,
    /// Tagged requests.
    pub(crate) tagged: AtomicU64,
    /// Exempted requests.
    pub(crate) exempted: AtomicU64,
    /// Verified crawler requests.
    pub(crate) verified_crawlers: AtomicU64,
    /// Malicious bot requests.
    pub(crate) malicious_bots: AtomicU64,
    /// Headless automation requests.
    pub(crate) headless_bots: AtomicU64,
    /// Header-anomaly requests.
    pub(crate) header_anomalies: AtomicU64,
}

/// Shared immutable state backing [`BotGuardEngine`].
pub(crate) struct BotGuardEngineInner {
    /// Active enforcement mode.
    pub(crate) mode: BotGuardMode,
    /// Whether verified crawlers bypass anomaly and rate blocking.
    pub(crate) trust_verified_crawlers: bool,
    /// Pre-compiled case-insensitive Aho-Corasick `User-Agent` DFA.
    pub(crate) ua_dfa: UaDfa,
    /// Maximum accepted `User-Agent` byte length.
    pub(crate) max_ua_len: usize,
    /// Composite risk threshold (`1..=100`).
    pub(crate) risk_threshold: u16,
    /// Headless automation risk weight.
    pub(crate) weight_headless: u16,
    /// Missing `User-Agent` risk weight.
    pub(crate) weight_missing_ua: u16,
    /// Oversized `User-Agent` risk weight.
    pub(crate) weight_oversized_ua: u16,
    /// Missing `Accept` risk weight.
    pub(crate) weight_missing_accept: u16,
    /// Missing `Accept-Language` risk weight.
    pub(crate) weight_missing_accept_language: u16,
    /// Missing `Sec-Fetch-*` risk weight.
    pub(crate) weight_missing_sec_fetch: u16,
    /// Missing `Sec-CH-UA` risk weight.
    pub(crate) weight_missing_sec_ch_ua: u16,
    /// HTTP/1.0 modern-browser mismatch risk weight.
    pub(crate) weight_http10_browser: u16,
    /// Behavioral rate window length in milliseconds.
    pub(crate) rate_window_ms: u64,
    /// Maximum requests per window (`0` disables rate tracking).
    pub(crate) rate_max_requests: u32,
    /// Maximum client entries stored per shard.
    pub(crate) per_shard_cap: usize,
    /// Whether to inspect `X-Forwarded-For`/`X-Real-IP` when extracting client rate key.
    pub(crate) trust_proxy_headers: bool,
    /// 64 cache-line-aligned behavioral rate shards.
    pub(crate) rate_shards: Box<[BotRateShard; RATE_SHARD_COUNT]>,
    /// Whether `TagHeader` stamps request headers.
    pub(crate) tag_request_headers: bool,
    /// Whether `TagHeader` stamps response headers.
    pub(crate) tag_response_headers: bool,
    /// Configured category tag header name.
    pub(crate) category_header: String,
    /// Configured score tag header name.
    pub(crate) score_header: String,
    /// Configured anomalies tag header name.
    pub(crate) anomalies_header: String,
    /// Pre-lowercased category tag header name for zero-allocation request header updates.
    pub(crate) category_header_lower: String,
    /// Pre-lowercased score tag header name for zero-allocation request header updates.
    pub(crate) score_header_lower: String,
    /// Pre-lowercased anomalies tag header name for zero-allocation request header updates.
    pub(crate) anomalies_header_lower: String,
    /// Fast flag indicating whether any path/prefix include or exempt filters are configured.
    pub(crate) has_exemption_rules: bool,
    /// Linear small exact exempt path table.
    pub(crate) exempt_small: Box<[String]>,
    /// Optional `XxHash3_64` exact exempt path set when count exceeds [`EXEMPT_SET_THRESHOLD`].
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of exact exempt paths.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Minimum byte length among exact exempt paths.
    pub(crate) min_exempt_len: usize,
    /// Maximum byte length among exact exempt paths.
    pub(crate) max_exempt_len: usize,
    /// Segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root exempt prefixes.
    pub(crate) exempt_prefix_mask: [u64; 4],
    /// Whether a root `"/"` exempt prefix exists.
    pub(crate) has_root_exempt_prefix: bool,
    /// Minimum byte length among exempt prefixes.
    pub(crate) min_exempt_prefix_len: usize,
    /// Optional segment-bounded included path prefixes.
    pub(crate) include_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root included prefixes.
    pub(crate) include_prefix_mask: [u64; 4],
    /// Whether a root `"/"` included prefix exists.
    pub(crate) has_root_include_prefix: bool,
    /// Minimum byte length among included prefixes.
    pub(crate) min_include_prefix_len: usize,
    /// Active HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// `Content-Type` header emitted on rejected responses.
    pub(crate) reject_content_type: String,
    /// Response body emitted on `403` blocks.
    pub(crate) block_body: Vec<u8>,
    /// Response body emitted on `429` rate blocks.
    pub(crate) rate_limit_body: Vec<u8>,
    /// `Retry-After` seconds string emitted on `429` responses.
    pub(crate) retry_after_secs: String,
    /// Frozen HTTP/1.1 `403 Forbidden` full wire response.
    pub(crate) prebuilt_block_wire: Vec<u8>,
    /// Frozen HTTP/1.1 `403 Forbidden` `HEAD`-only wire response.
    pub(crate) prebuilt_block_head_wire: Vec<u8>,
    /// Frozen HTTP/1.1 `429 Too Many Requests` full wire response.
    pub(crate) prebuilt_rate_wire: Vec<u8>,
    /// Frozen HTTP/1.1 `429 Too Many Requests` `HEAD`-only wire response.
    pub(crate) prebuilt_rate_head_wire: Vec<u8>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[BotTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation bot mitigation engine.
#[derive(Clone)]
pub struct BotGuardEngine {
    /// Shared immutable compiled bot-guard engine state.
    pub(crate) inner: Arc<BotGuardEngineInner>,
}

/// Process-wide lifecycle controller for the opt-in [`BotGuardHook`] middleware.
pub struct BotGuardPlugin;

/// Opt-in [`ServerHook`] automatically registered at request middleware priority `-123`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-123)]
pub struct BotGuardHook;

/// Borrowed bot-detection headers extracted from incoming request headers.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedBotHeaders<'a> {
    /// Borrowed first `User-Agent` value, if present.
    pub(crate) user_agent: Option<&'a str>,
    /// Whether `Accept` header is present with at least one value.
    pub(crate) has_accept: bool,
    /// Whether `Accept-Language` header is present with at least one value.
    pub(crate) has_accept_language: bool,
    /// Whether `Sec-Fetch-Mode` or `Sec-Fetch-Site` was already observed during single-pass scan.
    pub(crate) has_sec_fetch: bool,
    /// Whether `Sec-CH-UA` was already observed during single-pass scan.
    pub(crate) has_sec_ch_ua: bool,
    /// Whether `Sec-*` headers were already captured during the single-pass scan.
    pub(crate) scanned_sec_headers: bool,
    /// Borrowed first `X-Forwarded-For` value when proxy rate-key extraction is active.
    pub(crate) x_forwarded_for: Option<&'a str>,
    /// Borrowed first `X-Real-IP` value when proxy rate-key extraction is active.
    pub(crate) x_real_ip: Option<&'a str>,
}
