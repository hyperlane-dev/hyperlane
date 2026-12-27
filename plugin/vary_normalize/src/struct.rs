use super::*;

/// Path-scoped override customizing whether request and/or response normalization executes.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct VaryNormalizePathRule {
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: VaryNormalizePathMatch,
    /// Action applied to matching paths (`Normalize`, `Bypass`, `RequestOnly`, or `ResponseOnly`).
    #[get(type(copy))]
    pub(crate) action: VaryNormalizePathAction,
}

/// Per-request cache-key normalization state stored in [`Context`] under [`VARY_NORMALIZE_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct VaryNormalizeContext {
    /// Bucketed device class extracted from `User-Agent`, if enabled.
    #[get(type(copy))]
    pub(crate) device_class: Option<DeviceClass>,
    /// Canonical `Accept-Encoding` value produced by request normalization, if modified or evaluated.
    pub(crate) normalized_encoding: Option<String>,
    /// Canonical `Accept-Language` value produced by request normalization, if modified or evaluated.
    pub(crate) normalized_language: Option<String>,
    /// Whether inbound `Save-Data` normalized to `"on"`.
    #[get(type(copy))]
    pub(crate) save_data_on: bool,
    /// When `true`, suppresses outbound `Vary` normalization for this request.
    #[get(type(copy))]
    pub(crate) suppress_response: bool,
    /// Additional canonical lowercase `Vary` tokens requested dynamically by application handlers.
    pub(crate) extra_vary_tokens: Vec<String>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`VaryNormalizeEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct VaryNormalizeConfig {
    /// Strategy normalizing inbound `Accept-Encoding` headers.
    #[get(type(copy))]
    pub(crate) accept_encoding_mode: AcceptEncodingMode,
    /// Ordered preference list of supported compressed encodings (`br`, `zstd`, `gzip`, `deflate`).
    pub(crate) encoding_priority: Vec<String>,
    /// Strategy normalizing inbound `Accept-Language` headers.
    #[get(type(copy))]
    pub(crate) accept_language_mode: AcceptLanguageMode,
    /// Allowlist of canonical lowercase language tags used in [`AcceptLanguageMode::Allowlist`].
    pub(crate) allowed_languages: Vec<String>,
    /// Optional fallback language tag emitted when no tag matches or the header is empty.
    pub(crate) fallback_language: Option<String>,
    /// Strategy normalizing inbound `Save-Data` headers.
    #[get(type(copy))]
    pub(crate) save_data_mode: SaveDataMode,
    /// When `true`, classifies `User-Agent` into `bot`/`mobile`/`tablet`/`desktop`.
    #[get(type(copy))]
    pub(crate) device_class_enabled: bool,
    /// Optional request header name receiving the canonical device-class bucket (default `x-device-class`).
    pub(crate) device_class_header: Option<String>,
    /// When `true`, deduplicates, normalizes case, sorts, filters, and appends outbound `Vary` tokens.
    #[get(type(copy))]
    pub(crate) normalize_response_vary: bool,
    /// Case formatting applied to outbound `Vary` tokens (`CanonicalTitle` or `Lowercase`).
    #[get(type(copy))]
    pub(crate) vary_case_style: VaryCaseStyle,
    /// High-cardinality field names stripped from outbound `Vary` headers (e.g. `User-Agent`, `Cookie`).
    pub(crate) strip_vary_tokens: Vec<String>,
    /// Required canonical field names appended to outbound `Vary` headers without duplication.
    pub(crate) append_vary_tokens: Vec<String>,
    /// Ordered path-scoped include/exclude overrides (`Exact` and segment-bounded `Prefix`).
    pub(crate) path_rules: Vec<VaryNormalizePathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`VaryNormalizeEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct VaryNormalizeMetricsSnapshot {
    /// Total requests observed by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed by path rules or disabled configuration.
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Requests whose `Accept-Encoding` header was normalized.
    #[get(type(copy))]
    pub(crate) encoding_normalized: u64,
    /// Requests whose `Accept-Language` header was normalized.
    #[get(type(copy))]
    pub(crate) language_normalized: u64,
    /// Requests whose `Save-Data` header normalized to `"on"`.
    #[get(type(copy))]
    pub(crate) save_data_normalized: u64,
    /// Requests whose `Save-Data` header was stripped.
    #[get(type(copy))]
    pub(crate) save_data_stripped: u64,
    /// Requests bucketed as [`DeviceClass::Bot`].
    #[get(type(copy))]
    pub(crate) device_bot: u64,
    /// Requests bucketed as [`DeviceClass::Mobile`].
    #[get(type(copy))]
    pub(crate) device_mobile: u64,
    /// Requests bucketed as [`DeviceClass::Tablet`].
    #[get(type(copy))]
    pub(crate) device_tablet: u64,
    /// Requests bucketed as [`DeviceClass::Desktop`].
    #[get(type(copy))]
    pub(crate) device_desktop: u64,
    /// Responses whose outbound `Vary` header was normalized and written.
    #[get(type(copy))]
    pub(crate) vary_normalized: u64,
    /// Responses where `Vary: *` dominance collapsed the header to `"*"`.
    #[get(type(copy))]
    pub(crate) vary_wildcard_collapsed: u64,
    /// Total high-cardinality tokens stripped from outbound `Vary` headers.
    #[get(type(copy))]
    pub(crate) vary_tokens_stripped: u64,
    /// Total required canonical tokens appended to outbound `Vary` headers.
    #[get(type(copy))]
    pub(crate) vary_tokens_appended: u64,
    /// Responses where an empty `Vary` header was removed after stripping.
    #[get(type(copy))]
    pub(crate) vary_removed_empty: u64,
    /// Responses served via frozen static `Vary` string fast paths without heap allocation.
    #[get(type(copy))]
    pub(crate) vary_static_fast_hits: u64,
    /// Responses skipped by path rules, dynamic suppression, or disabled configuration.
    #[get(type(copy))]
    pub(crate) responses_bypassed: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation [`VaryNormalizeEngine`].
#[derive(Clone)]
pub struct VaryNormalizeEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<VaryNormalizeEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-vary-normalize`.
pub struct VaryNormalizePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-139`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-139)]
pub struct VaryNormalizeRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-27`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-27)]
pub struct VaryNormalizeResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct VaryNormalizeTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Bypassed requests counter.
    pub(crate) requests_bypassed: AtomicU64,
    /// Normalized `Accept-Encoding` counter.
    pub(crate) encoding_normalized: AtomicU64,
    /// Normalized `Accept-Language` counter.
    pub(crate) language_normalized: AtomicU64,
    /// Normalized `Save-Data: on` counter.
    pub(crate) save_data_normalized: AtomicU64,
    /// Stripped `Save-Data` counter.
    pub(crate) save_data_stripped: AtomicU64,
    /// Device class `bot` counter.
    pub(crate) device_bot: AtomicU64,
    /// Device class `mobile` counter.
    pub(crate) device_mobile: AtomicU64,
    /// Device class `tablet` counter.
    pub(crate) device_tablet: AtomicU64,
    /// Device class `desktop` counter.
    pub(crate) device_desktop: AtomicU64,
    /// Normalized outbound `Vary` counter.
    pub(crate) vary_normalized: AtomicU64,
    /// Wildcard `Vary: *` collapses counter.
    pub(crate) vary_wildcard_collapsed: AtomicU64,
    /// Stripped outbound `Vary` tokens counter.
    pub(crate) vary_tokens_stripped: AtomicU64,
    /// Appended outbound `Vary` tokens counter.
    pub(crate) vary_tokens_appended: AtomicU64,
    /// Removed empty `Vary` headers counter.
    pub(crate) vary_removed_empty: AtomicU64,
    /// Frozen static `Vary` fast-path hits counter.
    pub(crate) vary_static_fast_hits: AtomicU64,
    /// Bypassed responses counter.
    pub(crate) responses_bypassed: AtomicU64,
}

/// Precompiled segment-bounded prefix path rule.
#[derive(Clone)]
pub(crate) struct CompiledVaryPrefixRule {
    /// Normalized prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Effective normalization action for matching paths.
    pub(crate) action: VaryNormalizePathAction,
}

/// Shared immutable compiled state backing [`VaryNormalizeEngine`].
pub(crate) struct VaryNormalizeEngineInner {
    /// Strategy normalizing inbound `Accept-Encoding`.
    pub(crate) accept_encoding_mode: AcceptEncodingMode,
    /// Ordered supported encoding bit flags (`0..encoding_order_len`).
    pub(crate) encoding_order: [u8; ENCODING_PRIORITY_SLOTS],
    /// Count of active entries in `encoding_order`.
    pub(crate) encoding_order_len: usize,
    /// Bitmask of all supported compressed encodings in `encoding_order`.
    pub(crate) encoding_supported_mask: u8,
    /// Whether `encoding_order` equals the default `[br, zstd, gzip, deflate]` order.
    pub(crate) encoding_is_default_order: bool,
    /// Strategy normalizing inbound `Accept-Language`.
    pub(crate) accept_language_mode: AcceptLanguageMode,
    /// Compiled canonical lowercase allowlist for `Accept-Language`.
    pub(crate) allowed_languages: Box<[Box<str>]>,
    /// Optional canonical lowercase fallback language tag.
    pub(crate) fallback_language: Option<Box<str>>,
    /// Strategy normalizing inbound `Save-Data`.
    pub(crate) save_data_mode: SaveDataMode,
    /// Whether `User-Agent` device-class bucketing is enabled.
    pub(crate) device_class_enabled: bool,
    /// Optional canonical lowercase request header name storing device class.
    pub(crate) device_class_header: Option<Box<str>>,
    /// Whether any inbound request normalization feature is active.
    pub(crate) any_request_work: bool,
    /// Whether outbound `Vary` normalization is active.
    pub(crate) normalize_response_vary: bool,
    /// Output casing style for normalized `Vary` tokens.
    pub(crate) vary_case_style: VaryCaseStyle,
    /// Pre-normalized lowercase set of high-cardinality tokens stripped from `Vary`.
    pub(crate) strip_vary_tokens: HashSet<Box<str>>,
    /// Pre-normalized deduplicated sorted lowercase tokens appended to `Vary`.
    pub(crate) append_vary_tokens: Box<[Box<str>]>,
    /// `O(1)` exact-path action override table.
    pub(crate) exact_path_rules: HashMap<Box<str>, VaryNormalizePathAction>,
    /// 256-bit first-segment byte prefilter mask for `exact_path_rules`.
    pub(crate) exact_path_mask: [u64; 4],
    /// Whether root `"/"` is registered in `exact_path_rules`.
    pub(crate) exact_path_has_root: bool,
    /// Minimum normalized length across non-root exact path rules.
    pub(crate) exact_path_min_len: usize,
    /// Maximum normalized length across non-root exact path rules.
    pub(crate) exact_path_max_len: usize,
    /// Segment-bounded prefix overrides ordered longest-prefix first.
    pub(crate) prefix_path_rules: Box<[CompiledVaryPrefixRule]>,
    /// 256-bit first-segment byte prefilter mask for `prefix_path_rules`.
    pub(crate) prefix_path_mask: [u64; 4],
    /// Whether root `"/"` is registered in `prefix_path_rules`.
    pub(crate) prefix_path_has_root: bool,
    /// Minimum normalized length across non-root prefix path rules.
    pub(crate) prefix_path_min_len: usize,
    /// Fast flag skipping path rule lookup when no rules are configured.
    pub(crate) has_path_rules: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[VaryNormalizeTelemetryStripe; TELEMETRY_STRIPES]>,
}
