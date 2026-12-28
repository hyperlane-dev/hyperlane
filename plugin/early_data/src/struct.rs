use super::*;

/// Path-scoped RFC 8470 early-data override rule (exact or segment-bounded prefix).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct EarlyDataPathRule {
    /// Target path or prefix starting with `'/'` (for example `"/auth"` or `"/api/v1/idempotent"`).
    pub(crate) path: String,
    /// Matching mode (`Exact` or `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: EarlyDataPathMatch,
    /// Policy action applied on match (`Allow`, `Reject`, or `Bypass`).
    #[get(type(copy))]
    pub(crate) action: EarlyDataPathAction,
}

/// Top-level RFC 8470 configuration compiled into an immutable [`EarlyDataEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct EarlyDataConfig {
    /// Operating mode (`Strict`, `AllowSafe`, or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: EarlyDataMode,
    /// HTTP methods treated as safe for 0-RTT early data in `AllowSafe` mode (default `GET`, `HEAD`, `OPTIONS`, `TRACE`).
    pub(crate) safe_methods: Vec<Method>,
    /// Path-scoped override rules (exact rules take precedence over longest-prefix rules).
    pub(crate) path_rules: Vec<EarlyDataPathRule>,
    /// When `true`, rejects safe-method `Early-Data: 1` requests carrying any query parameters unless overridden by an `Allow` rule.
    #[get(type(copy))]
    pub(crate) reject_safe_with_query: bool,
    /// When `true`, rejects malformed `Early-Data` header values with `425 Too Early` in `Strict`/`AllowSafe` modes.
    #[get(type(copy))]
    pub(crate) reject_malformed_header: bool,
    /// Controls `Vary: Early-Data` response header injection.
    #[get(type(copy))]
    pub(crate) vary_policy: EarlyDataVaryPolicy,
    /// Emits optional `Early-Data-Status` diagnostic response header when `true`.
    #[get(type(copy))]
    pub(crate) emit_status_header: bool,
    /// Wire format (`Json` or `PlainText`) for pre-baked `425 Too Early` responses.
    #[get(type(copy))]
    pub(crate) response_format: EarlyDataResponseFormat,
    /// Optional `Retry-After` header seconds emitted on `425 Too Early` responses.
    #[get(type(copy))]
    pub(crate) retry_after_secs: Option<u64>,
    /// Human-readable message embedded in `425 Too Early` response payloads.
    pub(crate) rejected_message: String,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct EarlyDataMetricsSnapshot {
    /// Total requests inspected by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests carrying an `Early-Data` header (valid or malformed).
    #[get(type(copy))]
    pub(crate) early_data_requests: u64,
    /// Total `Early-Data: 1` requests admitted via safe methods or `Allow` path rules.
    #[get(type(copy))]
    pub(crate) allowed_early_data: u64,
    /// Total requests rejected with `425 Too Early`.
    #[get(type(copy))]
    pub(crate) rejected_425: u64,
    /// Total unsafe or malformed early-data requests observed and allowed in `Monitor` mode.
    #[get(type(copy))]
    pub(crate) monitored_unsafe: u64,
    /// Total requests carrying a malformed `Early-Data` header value.
    #[get(type(copy))]
    pub(crate) malformed_header: u64,
    /// Total responses where `Vary: Early-Data` was injected or merged.
    #[get(type(copy))]
    pub(crate) vary_injected: u64,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct EarlyDataTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total requests carrying an `Early-Data` header.
    pub(crate) early_data_requests: AtomicU64,
    /// Total allowed early-data requests.
    pub(crate) allowed_early_data: AtomicU64,
    /// Total `425 Too Early` rejections.
    pub(crate) rejected_425: AtomicU64,
    /// Total monitored unsafe early-data requests.
    pub(crate) monitored_unsafe: AtomicU64,
    /// Total malformed `Early-Data` headers observed.
    pub(crate) malformed_header: AtomicU64,
    /// Total `Vary: Early-Data` header injections or merges.
    pub(crate) vary_injected: AtomicU64,
}

/// Compiled segment-bounded prefix path override entry.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix starting with `'/'`.
    pub(crate) prefix: String,
    /// Policy action applied when matched.
    pub(crate) action: EarlyDataPathAction,
}

/// Compiled exact and prefix path-rule matcher.
pub(crate) struct CompiledPathRules {
    /// Fast flag (`false` when no path rules are configured).
    pub(crate) has_rules: bool,
    /// Fast flag (`true` when any exact or prefix rule uses [`EarlyDataPathAction::Bypass`]).
    pub(crate) has_bypass_rules: bool,
    /// Whether an exact rule exists for `"/"`.
    pub(crate) has_root_exact: bool,
    /// Minimum normalized length across non-root exact rules.
    pub(crate) exact_min_len: usize,
    /// 256-bit mixed prefilter mask for non-root exact rules.
    pub(crate) exact_byte_mask: [u64; 4],
    /// 64-bit length bitmask prefilter for non-root exact rules.
    pub(crate) exact_len_mask: u64,
    /// Linearly scanned exact rules when count `<= 8`.
    pub(crate) exact_small: Box<[(String, EarlyDataPathAction)]>,
    /// `XxHash3_64` exact rule table when count `> 8`.
    pub(crate) exact_map: Option<HashMapXxHash3_64<String, EarlyDataPathAction>>,
    /// Whether a catch-all `"/"` prefix rule exists.
    pub(crate) has_root_prefix: bool,
    /// Minimum normalized length across non-root prefix rules.
    pub(crate) prefix_min_len: usize,
    /// 256-bit mixed prefilter mask for non-root prefix rules.
    pub(crate) prefix_byte_mask: [u64; 4],
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefixes: Box<[CompiledPrefixRule]>,
}

/// Immutable compiled state backing [`EarlyDataEngine`].
pub(crate) struct EarlyDataEngineInner {
    /// Operating mode (`Strict`, `AllowSafe`, or `Monitor`).
    pub(crate) mode: EarlyDataMode,
    /// Bitmask of standard HTTP methods considered safe for 0-RTT early data.
    pub(crate) safe_methods_mask: u16,
    /// Compiled exact and longest-prefix path override rules.
    pub(crate) path_rules: CompiledPathRules,
    /// Rejects safe methods carrying query strings when `true`.
    pub(crate) reject_safe_with_query: bool,
    /// Rejects malformed `Early-Data` headers when `true`.
    pub(crate) reject_malformed_header: bool,
    /// `Vary: Early-Data` response header policy.
    pub(crate) vary_policy: EarlyDataVaryPolicy,
    /// Emits `Early-Data-Status` response header when `true`.
    pub(crate) emit_status_header: bool,
    /// Precomputed response dispatch mode (`0` = noop, `1` = unconditional `Vary: Early-Data`, `2` = general).
    pub(crate) response_fast_mode: u8,
    /// `Content-Type` header string for `425 Too Early` responses.
    pub(crate) content_type: &'static str,
    /// Optional `Retry-After` decimal string for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) retry_after_str: Option<String>,
    /// Pre-serialized `425 Too Early` response body for HTTP/2 and HTTP/3 fallback responses.
    pub(crate) rejected_body: Box<[u8]>,
    /// Frozen HTTP/1.1 `425 Too Early` response wire bytes (with body).
    pub(crate) wire_425: Box<[u8]>,
    /// Frozen HTTP/1.1 `425 Too Early` response wire bytes for `HEAD` requests (bodyless).
    pub(crate) wire_425_head: Box<[u8]>,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[EarlyDataTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled, immutable, zero-allocation RFC 8470 TLS 0-RTT Early Data protection engine.
#[derive(Clone)]
pub struct EarlyDataEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<EarlyDataEngineInner>,
}

/// Process-wide singleton facade for installing and inspecting [`EarlyDataEngine`].
#[derive(Clone, Copy, Debug, Default)]
pub struct EarlyDataPlugin;

/// Opt-in request middleware enforcing RFC 8470 TLS 0-RTT Early Data replay protection (`priority = -117`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-117)]
pub struct EarlyDataRequestHook;

/// Opt-in response middleware injecting deduplicated `Vary: Early-Data` and optional `Early-Data-Status` headers (`priority = -47`).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-47)]
pub struct EarlyDataResponseHook;
