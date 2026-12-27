use super::*;

/// Named canary cohort paired with its deterministic traffic weight in basis points (`0..=10_000`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CanaryCohort {
    /// Safe ASCII cohort identifier (`[A-Za-z0-9._-]`, 1..=64 bytes).
    pub(crate) name: String,
    /// Traffic share in basis points (`0..=10_000`; `100` = `1.00%`).
    #[get(type(copy))]
    pub(crate) weight_bps: u16,
}

/// Sticky `Set-Cookie` emission configuration for keeping a client pinned to its assigned cohort.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CanaryStickyCookieConfig {
    /// Emits a sticky `Set-Cookie` response header when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Cookie name written in `Set-Cookie` (default `"canary_cohort"`).
    pub(crate) cookie_name: String,
    /// Cookie lifetime in seconds (`Max-Age`).
    #[get(type(copy))]
    pub(crate) max_age_secs: u64,
    /// Cookie `Path` attribute (must start with `'/'`).
    pub(crate) path: String,
    /// Includes the `HttpOnly` attribute when `true`.
    #[get(type(copy))]
    pub(crate) http_only: bool,
    /// Includes the `Secure` attribute when `true`.
    #[get(type(copy))]
    pub(crate) secure: bool,
    /// `SameSite` attribute emitted on the sticky cookie.
    #[get(type(copy))]
    pub(crate) same_site: CanaryCookieSameSite,
}

/// Top-level configuration for [`CanaryHeaderPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CanaryHeaderConfig {
    /// Weighted canary cohorts evaluated in declaration order (cumulative weight `<= 10_000` bps).
    pub(crate) cohorts: Vec<CanaryCohort>,
    /// Fallback cohort assigned when the bucket exceeds cumulative weights or no hash key exists.
    pub(crate) fallback_cohort: String,
    /// Domain-separation salt mixed into `XxHash3_64` consistent-hash bucketing.
    pub(crate) hash_salt: String,
    /// Request attribute source used as consistent-hash bucketing input.
    #[get(type(copy))]
    pub(crate) hash_key_source: CanaryHashKeySource,
    /// Request header name read when `hash_key_source` inspects a header (default `"x-user-id"`).
    pub(crate) key_header: String,
    /// Request cookie name read when `hash_key_source` is [`CanaryHashKeySource::Cookie`].
    pub(crate) key_cookie: String,
    /// Upstream routing header injected on requests (default `"x-canary-cohort"`).
    pub(crate) cohort_header: String,
    /// Optional upstream header carrying the numeric `0..9999` bucket (default `"x-canary-bucket"`).
    pub(crate) bucket_header: String,
    /// Injects `bucket_header` onto requests when `true`.
    #[get(type(copy))]
    pub(crate) emit_bucket_header: bool,
    /// Incoming request header forcing an explicit cohort override (default `"x-canary-force"`).
    pub(crate) override_header: String,
    /// Honors `override_header` when its value matches a configured cohort or fallback.
    #[get(type(copy))]
    pub(crate) allow_override_header: bool,
    /// Cookie name inspected for sticky cohort assignment (default `"canary_cohort"`).
    pub(crate) cohort_cookie_name: String,
    /// Honors incoming `cohort_cookie_name` before falling back to consistent hashing.
    #[get(type(copy))]
    pub(crate) honor_cohort_cookie: bool,
    /// Sticky response `Set-Cookie` emission configuration.
    pub(crate) sticky_cookie: CanaryStickyCookieConfig,
    /// Emits the diagnostic response trace header when `true`.
    #[get(type(copy))]
    pub(crate) emit_trace_header: bool,
    /// Diagnostic response header name (default `"x-canary-trace"`).
    pub(crate) trace_header: String,
    /// Merges canary decision headers into the response `Vary` header when `true`.
    #[get(type(copy))]
    pub(crate) merge_vary_headers: bool,
    /// Optional path allowlist (empty = all paths included; trailing `*` denotes prefix match).
    pub(crate) include_paths: Vec<String>,
    /// Path blocklist excluded from canary routing (trailing `*` denotes prefix match).
    pub(crate) exclude_paths: Vec<String>,
    /// Dry-run mode evaluating cohorts and telemetry without injecting upstream routing headers or cookies.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Per-request canary routing summary attached to [`Context`] under [`ATTR_CANARY_HEADER_SUMMARY`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct CanaryHeaderSummary {
    /// Selected cohort name (empty when bypassed).
    pub(crate) cohort: String,
    /// Deterministic consistent-hash bucket in `0..10_000` basis points (`0` when overridden/bypassed).
    #[get(type(copy))]
    pub(crate) bucket_bps: u16,
    /// Mechanism that produced the decision.
    #[get(type(copy))]
    pub(crate) source: CanarySource,
    /// `true` when selected via explicit override header.
    #[get(type(copy))]
    pub(crate) overridden: bool,
    /// `true` when upstream routing headers were injected (`false` when bypassed or `monitor_only`).
    #[get(type(copy))]
    pub(crate) applied: bool,
}

/// Point-in-time snapshot of 32-stripe cache-line-aligned canary routing telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CanaryHeaderStatsSnapshot {
    /// Total requests evaluated by the plugin.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests bypassed by path include/exclude rules.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total requests routed via explicit override header.
    #[get(type(copy))]
    pub(crate) override_hits: u64,
    /// Total requests routed via incoming sticky canary cookie.
    #[get(type(copy))]
    pub(crate) cookie_hits: u64,
    /// Total requests assigned to a weighted cohort via consistent hashing.
    #[get(type(copy))]
    pub(crate) hash_assigned: u64,
    /// Total requests assigned to the fallback cohort.
    #[get(type(copy))]
    pub(crate) fallback_assigned: u64,
    /// Total requests evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only_hits: u64,
    /// Total incoming override header values rejected as unknown or invalid tokens.
    #[get(type(copy))]
    pub(crate) invalid_overrides: u64,
    /// Total sticky `Set-Cookie` response headers emitted.
    #[get(type(copy))]
    pub(crate) sticky_cookies_set: u64,
    /// Total responses whose `Vary` header was created or extended.
    #[get(type(copy))]
    pub(crate) vary_headers_merged: u64,
}

/// Single 128-byte cache-line-aligned atomic telemetry stripe.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct CanaryStatsStripe {
    /// Total requests evaluated on this stripe.
    pub(crate) total_requests: AtomicU64,
    /// Total path-bypassed requests on this stripe.
    pub(crate) bypassed: AtomicU64,
    /// Total override-header hits on this stripe.
    pub(crate) override_hits: AtomicU64,
    /// Total sticky-cookie hits on this stripe.
    pub(crate) cookie_hits: AtomicU64,
    /// Total consistent-hash assignments on this stripe.
    pub(crate) hash_assigned: AtomicU64,
    /// Total fallback assignments on this stripe.
    pub(crate) fallback_assigned: AtomicU64,
    /// Total monitor-only evaluations on this stripe.
    pub(crate) monitor_only_hits: AtomicU64,
    /// Total invalid/unknown override header values on this stripe.
    pub(crate) invalid_overrides: AtomicU64,
    /// Total sticky `Set-Cookie` emissions on this stripe.
    pub(crate) sticky_cookies_set: AtomicU64,
    /// Total `Vary` header merges on this stripe.
    pub(crate) vary_headers_merged: AtomicU64,
}

/// 32-stripe cache-line-aligned lock-free telemetry table for [`CanaryHeaderPlugin`].
#[derive(Debug)]
pub(crate) struct CanaryHeaderStats {
    /// Fixed 32-stripe atomic counter array preventing cross-core false sharing.
    pub(crate) stripes: Box<[CanaryStatsStripe; CANARY_STATS_STRIPES]>,
}

/// Compiled weighted cohort entry with cumulative threshold and prebuilt sticky cookie header.
#[derive(Clone, Debug)]
pub(crate) struct CompiledCohort {
    /// Normalized cohort name.
    pub(crate) name: Box<str>,
    /// Exclusive upper cumulative basis-point threshold (`0..=10_000`).
    pub(crate) upper_bps: u16,
    /// Dense index inside [`CompiledCanaryHeader::all_cohorts`].
    pub(crate) all_idx: usize,
    /// Prebuilt sticky `Set-Cookie` header value when sticky cookies are enabled.
    pub(crate) sticky_cookie_header: Box<str>,
}

/// Compiled exact and segment-bounded prefix path matcher with 256-bit mixed prefilter masks.
#[derive(Debug)]
pub(crate) struct CompiledPathScope {
    /// `true` when at least one exact or prefix entry is configured.
    pub(crate) has_rules: bool,
    /// Small linear exact path slice when `len <= EXACT_PATH_LINEAR_LIMIT`.
    pub(crate) exact_small: Box<[Box<str>]>,
    /// Hash set of exact paths when `len > EXACT_PATH_LINEAR_LIMIT`.
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit mixed prefilter mask over non-root exact paths.
    pub(crate) exact_mask: PathMixMask,
    /// Minimum byte length among exact paths.
    pub(crate) exact_min_len: usize,
    /// Maximum byte length among exact paths.
    pub(crate) exact_max_len: usize,
    /// Whether exact `"/"` is included.
    pub(crate) has_root_exact: bool,
    /// Normalized segment-bounded path prefixes sorted longest-first.
    pub(crate) prefixes: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask over non-root prefixes.
    pub(crate) prefix_mask: PathMixMask,
    /// Minimum byte length among non-root prefixes.
    pub(crate) prefix_min_len: usize,
    /// Whether catch-all prefix `"/"` is included.
    pub(crate) has_root_prefix: bool,
}

/// Keep-alive reusable per-request handoff state read by [`CanaryHeaderResponseHook`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CanaryResponseState {
    /// `true` when the request hook evaluated this request and response processing applies.
    pub(crate) active: bool,
    /// Index of the chosen cohort inside `CompiledCanaryHeader::all_cohorts`, or `usize::MAX` for bypassed.
    pub(crate) cohort_idx: usize,
    /// Deterministic bucket in `0..10_000`.
    pub(crate) bucket_bps: u16,
    /// Routing decision source.
    pub(crate) source: CanarySource,
    /// `true` when sticky `Set-Cookie` should be emitted on the response.
    pub(crate) emit_sticky_cookie: bool,
}

/// Precompiled immutable runtime state of [`CanaryHeaderPlugin`].
#[derive(Debug)]
pub(crate) struct CompiledCanaryHeader {
    /// Weighted cohorts sorted in declaration order with cumulative `upper_bps`.
    pub(crate) weighted_cohorts: Box<[CompiledCohort]>,
    /// All valid cohorts including the fallback cohort at `fallback_idx`.
    pub(crate) all_cohorts: Box<[CompiledCohort]>,
    /// Index of the fallback cohort inside `all_cohorts`.
    pub(crate) fallback_idx: usize,
    /// Consistent-hash domain separation prefix (`salt || HASH_DOMAIN_SEP`).
    pub(crate) hash_prefix: Box<[u8]>,
    /// Input key source for deterministic consistent hashing.
    pub(crate) hash_key_source: CanaryHashKeySource,
    /// Lowercased request header name carrying the bucketing key.
    pub(crate) key_header_lower: Box<str>,
    /// Cookie name carrying the bucketing key when `hash_key_source == Cookie`.
    pub(crate) key_cookie_name: Box<str>,
    /// Lowercased request header injected with the selected cohort name.
    pub(crate) cohort_header_lower: Box<str>,
    /// Lowercased request header injected with the numeric bucket value.
    pub(crate) bucket_header_lower: Box<str>,
    /// Whether `bucket_header_lower` is injected on requests.
    pub(crate) emit_bucket_header: bool,
    /// Lowercased request header carrying explicit cohort overrides.
    pub(crate) override_header_lower: Box<str>,
    /// Whether explicit override headers are honored.
    pub(crate) allow_override_header: bool,
    /// Cookie name inspected for incoming sticky cohort overrides.
    pub(crate) cohort_cookie_name: Box<str>,
    /// Whether incoming cohort cookies are honored.
    pub(crate) honor_cohort_cookie: bool,
    /// Whether sticky `Set-Cookie` emission is enabled.
    pub(crate) emit_sticky_cookie: bool,
    /// Whether the diagnostic trace response header is emitted.
    pub(crate) emit_trace_header: bool,
    /// Lowercased diagnostic trace response header name.
    pub(crate) trace_header_lower: Box<str>,
    /// Whether response `Vary` merging is enabled.
    pub(crate) merge_vary_headers: bool,
    /// Precomputed `Vary` header tokens derived from enabled request inputs.
    pub(crate) vary_tokens: Box<[Box<str>]>,
    /// Prejoined comma-separated `Vary` header value for fresh responses.
    pub(crate) vary_joined: Box<str>,
    /// Optional include path scope (`has_rules == false` means include all paths).
    pub(crate) include_scope: CompiledPathScope,
    /// Exclude path scope.
    pub(crate) exclude_scope: CompiledPathScope,
    /// Dry-run mode flag.
    pub(crate) monitor_only: bool,
    /// 32-stripe cache-line-aligned atomic telemetry.
    pub(crate) stats: CanaryHeaderStats,
}

/// Compiled thread-safe enterprise canary traffic tagging and cohort routing plugin.
#[derive(Clone, Debug)]
pub struct CanaryHeaderPlugin {
    /// Shared compiled canary runtime.
    pub(crate) inner: Arc<CompiledCanaryHeader>,
}

/// Opt-in request middleware assigning canary cohorts and injecting upstream routing headers at priority `-159`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-159)]
pub struct CanaryHeaderRequestHook;

/// Opt-in response middleware merging `Vary`, emitting sticky `Set-Cookie`, and echoing `X-Canary-Trace` at priority `-7`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-7)]
pub struct CanaryHeaderResponseHook;
