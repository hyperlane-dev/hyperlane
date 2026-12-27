use super::*;

/// Stack-allocated 24-byte Base64URL cryptographic CSP nonce (`128` bits of entropy, zero heap allocations).
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct CspNonce {
    /// Fixed 24-byte ASCII Base64URL representation of the 128-bit cryptographic nonce.
    #[get(type(copy))]
    pub(crate) bytes: [u8; CSP_NONCE_LEN],
}

/// Declarative CSP Level 3 directive policy compiled into a zero-allocation template.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CspPolicy {
    /// `default-src` source expression list (e.g., `"'self'"`).
    pub(crate) default_src: Option<String>,
    /// `script-src` source expression list.
    pub(crate) script_src: Option<String>,
    /// `style-src` source expression list.
    pub(crate) style_src: Option<String>,
    /// `img-src` source expression list.
    pub(crate) img_src: Option<String>,
    /// `connect-src` source expression list.
    pub(crate) connect_src: Option<String>,
    /// `font-src` source expression list.
    pub(crate) font_src: Option<String>,
    /// `frame-ancestors` source expression list (e.g., `"'none'"`).
    pub(crate) frame_ancestors: Option<String>,
    /// `base-uri` source expression list (e.g., `"'self'"`).
    pub(crate) base_uri: Option<String>,
    /// `form-action` source expression list (e.g., `"'self'"`).
    pub(crate) form_action: Option<String>,
    /// Whether to emit the `upgrade-insecure-requests` directive.
    #[get(type(copy))]
    pub(crate) upgrade_insecure_requests: bool,
    /// Whether to inject `'strict-dynamic'` into `script-src`.
    #[get(type(copy))]
    pub(crate) strict_dynamic: bool,
    /// Whether to splice the per-request `'nonce-<value>'` token into `script-src`.
    #[get(type(copy))]
    pub(crate) nonce_in_script_src: bool,
    /// Whether to splice the per-request `'nonce-<value>'` token into `style-src`.
    #[get(type(copy))]
    pub(crate) nonce_in_style_src: bool,
    /// Optional `report-to` endpoint group token.
    pub(crate) report_to: Option<String>,
    /// Optional legacy `report-uri` endpoint URL.
    pub(crate) report_uri: Option<String>,
    /// Additional custom CSP directives (`(directive_name, directive_value)`).
    pub(crate) extra_directives: Vec<(String, String)>,
}

/// One `Reporting-Endpoints` header member (`group="url"`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CspReportingEndpoint {
    /// Endpoint group token referenced by `report-to`.
    pub(crate) group: String,
    /// Target reporting collector URL.
    pub(crate) url: String,
}

/// Segment-bounded path-prefix override rule adjusting CSP policy, mode, filter, or exemption.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CspRouteRule {
    /// Segment-bounded path prefix (e.g., `"/api"`, `"/admin"`, `"/docs"`).
    pub(crate) path_prefix: String,
    /// Optional override primary policy applied to matching paths.
    pub(crate) policy: Option<CspPolicy>,
    /// Optional override enforcement mode applied to matching paths.
    #[get(type(copy))]
    pub(crate) mode: Option<CspMode>,
    /// Optional override `Content-Type` filter applied to matching paths.
    #[get(type(copy))]
    pub(crate) content_type_filter: Option<CspContentTypeFilter>,
    /// When `true`, skips CSP header emission and nonce generation for matching paths.
    #[get(type(copy))]
    pub(crate) skip: bool,
}

/// Top-level configuration compiled into an immutable [`CspEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CspConfig {
    /// Operating mode ([`CspMode::Enforce`], [`CspMode::ReportOnly`], or [`CspMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: CspMode,
    /// Primary CSP policy emitted under `Content-Security-Policy` (or `Report-Only` in `ReportOnly` mode).
    pub(crate) policy: CspPolicy,
    /// Optional secondary policy always emitted under `Content-Security-Policy-Report-Only` in `Enforce` mode.
    pub(crate) report_only_policy: Option<CspPolicy>,
    /// Response `Content-Type` filter controlling which responses receive CSP headers.
    #[get(type(copy))]
    pub(crate) content_type_filter: CspContentTypeFilter,
    /// When `true`, preserves any CSP header already set by upstream handlers or routes.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Optional `Reporting-Endpoints` members emitted alongside CSP headers.
    pub(crate) reporting_endpoints: Vec<CspReportingEndpoint>,
    /// Optional request path activating the built-in `POST` CSP violation report receiver endpoint.
    pub(crate) violation_report_path: Option<String>,
    /// Maximum body size in bytes accepted by the built-in violation report receiver.
    #[get(type(copy))]
    pub(crate) max_report_bytes: usize,
    /// Segment-bounded path-prefix policy overrides (longest matching prefix wins).
    pub(crate) route_rules: Vec<CspRouteRule>,
    /// Exact request paths exempted from CSP header emission and nonce generation.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempted from CSP header emission and nonce generation.
    pub(crate) exempt_prefixes: Vec<String>,
}

/// Normalized CSP violation report parsed from `application/csp-report` or `application/reports+json`.
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct CspViolationReport {
    /// URI of the document in which the violation occurred.
    pub(crate) document_uri: String,
    /// Violated directive name (falls back to `effective_directive` for Reporting API payloads).
    pub(crate) violated_directive: String,
    /// Effective directive name that triggered the violation.
    pub(crate) effective_directive: String,
    /// Blocked resource URI or keyword (e.g., `"inline"`, `"eval"`, `"https://evil.example"`).
    pub(crate) blocked_uri: String,
    /// Enforcement disposition (`"enforce"` or `"report"`).
    pub(crate) disposition: String,
    /// HTTP status code of the protected resource, if reported.
    #[get(type(copy))]
    pub(crate) status_code: u16,
}

/// Point-in-time aggregated telemetry snapshot reported by [`CspEngine::metrics`] and [`CspPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CspMetricsSnapshot {
    /// Total `Content-Security-Policy` headers emitted.
    #[get(type(copy))]
    pub(crate) applied: u64,
    /// Total `Content-Security-Policy-Report-Only` headers emitted.
    #[get(type(copy))]
    pub(crate) report_only_applied: u64,
    /// Total per-request 128-bit cryptographic nonces generated.
    #[get(type(copy))]
    pub(crate) nonces_generated: u64,
    /// Total individual CSP violation reports received and parsed by the built-in collector.
    #[get(type(copy))]
    pub(crate) violations_received: u64,
    /// Total requests or responses skipped due to exemptions, `Content-Type` filtering, `skip_if_present`, or `Monitor` mode.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Total requests or responses matched by a path-prefix [`CspRouteRule`] override.
    #[get(type(copy))]
    pub(crate) overridden: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CspTelemetryStripe {
    /// Enforced CSP headers applied counter.
    pub(crate) applied: AtomicU64,
    /// Report-only CSP headers applied counter.
    pub(crate) report_only_applied: AtomicU64,
    /// Cryptographic nonces generated counter.
    pub(crate) nonces_generated: AtomicU64,
    /// CSP violation reports received counter.
    pub(crate) violations_received: AtomicU64,
    /// Skipped evaluations counter.
    pub(crate) skipped: AtomicU64,
    /// Route-rule override hits counter.
    pub(crate) overridden: AtomicU64,
}

/// Thread-local RFC 8439 ChaCha20 CSPRNG buffering 4 x 128-bit nonces per block.
pub(crate) struct ChaCha20Rng {
    /// 256-bit secret key seeded from OS entropy.
    pub(crate) key: [u32; 8],
    /// 96-bit stream nonce derived from OS entropy and per-thread counter.
    pub(crate) nonce: [u32; 3],
    /// Monotonic 32-bit block counter (rekeys automatically on wrap).
    pub(crate) counter: u32,
    /// Buffered 64-byte ChaCha20 keystream block.
    pub(crate) buffer: [u8; CHACHA_BLOCK_BYTES],
    /// Next unread byte offset in `buffer` (`CHACHA_BLOCK_BYTES` triggers block refill).
    pub(crate) offset: usize,
}

/// Precompiled CSP header template split around optional `'nonce-...'` splice points.
pub(crate) struct CompiledCspPolicy {
    /// Static header segments interleaved with per-request nonces (`len == 1` when no nonce is needed).
    pub(crate) segments: Box<[String]>,
    /// Exact output byte length after splicing every nonce (`segments` lengths + `nonce_slots * 24`).
    pub(crate) exact_capacity: usize,
    /// Whether this compiled policy requires a per-request cryptographic nonce.
    pub(crate) requires_nonce: bool,
}

/// Precompiled segment-bounded route override rule sorted by descending prefix length.
pub(crate) struct CompiledRouteOverride {
    /// Normalized path prefix (no trailing slash unless `"/"`).
    pub(crate) path_prefix: String,
    /// Optional compiled override policy.
    pub(crate) policy: Option<CompiledCspPolicy>,
    /// Optional override enforcement mode.
    pub(crate) mode: Option<CspMode>,
    /// Optional override `Content-Type` filter.
    pub(crate) content_type_filter: Option<CspContentTypeFilter>,
    /// Whether matching paths skip CSP processing completely.
    pub(crate) skip: bool,
}

/// Immutable compiled CSP engine state shared across worker threads via [`Arc`].
pub(crate) struct CspEngineInner {
    /// Base enforcement mode.
    pub(crate) mode: CspMode,
    /// Compiled primary policy template.
    pub(crate) policy: CompiledCspPolicy,
    /// Optional compiled secondary report-only policy template.
    pub(crate) report_only_policy: Option<CompiledCspPolicy>,
    /// Default response `Content-Type` filter.
    pub(crate) content_type_filter: CspContentTypeFilter,
    /// Whether existing CSP headers on a response are preserved untouched.
    pub(crate) skip_if_present: bool,
    /// Pre-formatted `Reporting-Endpoints` header value, if configured.
    pub(crate) reporting_endpoints_header: Option<String>,
    /// Optional normalized path for the built-in `POST` CSP violation collector endpoint.
    pub(crate) violation_report_path: Option<String>,
    /// Maximum accepted violation report payload length in bytes.
    pub(crate) max_report_bytes: usize,
    /// Optional user callback invoked on each parsed violation report.
    pub(crate) on_violation: Option<ViolationHandler>,
    /// Precompiled route override rules sorted by descending `path_prefix.len()`.
    pub(crate) route_rules: Box<[CompiledRouteOverride]>,
    /// 256-bit second-byte prefilter mask for non-root `route_rules`.
    pub(crate) route_rule_mask: [u64; 4],
    /// Minimum normalized length among non-root `route_rules`.
    pub(crate) route_rule_min_len: usize,
    /// Whether `route_rules` contains a root `"/"` rule.
    pub(crate) route_rule_has_root: bool,
    /// Whether `"/"` is an exact exempt path.
    pub(crate) exempt_root_exact: bool,
    /// 256-bit second-byte prefilter mask for non-root exact exempt paths.
    pub(crate) exempt_exact_mask: [u64; 4],
    /// 64-bit length mask for non-root exact exempt paths (`len < 64`).
    pub(crate) exempt_exact_len_mask: u64,
    /// Whether any exact exempt path has length `>= 64`.
    pub(crate) exempt_exact_has_long: bool,
    /// Linear table of exempt exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exempt_small: Box<[String]>,
    /// Optional `XxHash3_64` set of exempt exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// Whether `"/"` is an exempt prefix.
    pub(crate) exempt_root_prefix: bool,
    /// 256-bit second-byte prefilter mask for non-root exempt prefixes.
    pub(crate) exempt_prefix_mask: [u64; 4],
    /// Minimum normalized length among non-root exempt prefixes.
    pub(crate) exempt_prefix_min_len: usize,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// Fast flag skipping all exemption checks when no exempt paths or prefixes exist.
    pub(crate) has_exemptions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[CspTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation CSP Level 3 engine.
#[derive(Clone)]
pub struct CspEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<CspEngineInner>,
}

/// Process-wide lifecycle controller for [`CspRequestHook`] and [`CspResponseHook`].
pub struct CspPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-81` (generates per-request nonces and handles violation reports).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-81)]
pub struct CspRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-51` (emits precompiled CSP and `Reporting-Endpoints` headers).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-51)]
pub struct CspResponseHook;
