use super::*;

/// Path-scoped `Cross-Origin-Resource-Policy` override rule.
#[derive(Clone, Data, Debug, Eq, Hash, PartialEq)]
pub struct CorpPathRule {
    /// Exact or segment-bounded prefix match strategy.
    #[get(type(copy))]
    pub(crate) match_kind: CorpPathMatchKind,
    /// Normalized path or segment-bounded prefix starting with `'/'`.
    pub(crate) path: String,
    /// Override `Cross-Origin-Resource-Policy` directive applied to matching paths.
    #[get(type(copy))]
    pub(crate) directive: CorpDirective,
}

/// Declarative configuration compiled into an immutable zero-allocation [`CorpEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CorpConfig {
    /// Enables CORP enforcement and response header emission when `true`.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default `Cross-Origin-Resource-Policy` directive applied when no path rule matches.
    #[get(type(copy))]
    pub(crate) default_policy: CorpDirective,
    /// Enables non-blocking report/audit mode when `true` (logs violations without rejecting).
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Rejects malformed `Sec-Fetch-Site`, `Origin`, or `Host` headers with `400 Bad Request` when `true`.
    #[get(type(copy))]
    pub(crate) reject_malformed_headers: bool,
    /// When `true`, only enforces request blocking when `Sec-Fetch-Mode: no-cors` (still stamps CORP header).
    #[get(type(copy))]
    pub(crate) enforce_no_cors_only: bool,
    /// Merges `Origin` and `Sec-Fetch-Site` into outgoing `Vary` response headers when `true`.
    #[get(type(copy))]
    pub(crate) manage_vary: bool,
    /// Preserves an existing `Cross-Origin-Resource-Policy` response header when `true`.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// Optional list of lowercased `Sec-Fetch-Mode` tokens blocked on cross-origin requests.
    pub(crate) blocked_fetch_modes: Vec<String>,
    /// Optional list of lowercased `Sec-Fetch-Dest` tokens blocked on cross-origin requests.
    pub(crate) blocked_fetch_dests: Vec<String>,
    /// Exact or segment-bounded prefix path overrides evaluated before `default_policy`.
    pub(crate) path_rules: Vec<CorpPathRule>,
    /// Exact normalized request paths bypassed from CORP enforcement and header stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded request path prefixes bypassed from CORP enforcement and header stamping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Exact trusted origins (for example `"https://partner.example.com"`) exempted from blocking.
    pub(crate) trusted_origins: Vec<String>,
    /// Trusted registrable site/host suffixes (for example `"partner.example.com"`) exempted from blocking.
    pub(crate) trusted_sites: Vec<String>,
    /// Plain-text response body emitted on `403 Forbidden` rejections.
    pub(crate) forbidden_body: String,
    /// Plain-text response body emitted on `400 Bad Request` malformed-header rejections.
    pub(crate) malformed_body: String,
    /// `Content-Type` header emitted on rejection responses.
    pub(crate) reject_content_type: String,
}

/// Reusable per-request CORP evaluation summary stored inside [`Context`] under [`ATTR_CORP_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CorpSummary {
    /// Active `Cross-Origin-Resource-Policy` directive selected for this request.
    #[get(type(copy))]
    pub(crate) directive: CorpDirective,
    /// Enforcement decision taken by [`CorpEngine`].
    #[get(type(copy))]
    pub(crate) decision: CorpDecision,
    /// Specific violation reason when blocked or monitor-blocked.
    #[get(type(copy))]
    pub(crate) reason: CorpViolationReason,
    /// `true` when evaluated under `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when the request matched a configured path override rule.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct CorpMetricsSnapshot {
    /// Total requests inspected by [`CorpEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests permitted directly under the active CORP policy.
    #[get(type(copy))]
    pub(crate) allowed_requests: u64,
    /// Total cross-origin requests permitted via trusted origin/site allowlists.
    #[get(type(copy))]
    pub(crate) trusted_allowed: u64,
    /// Total requests bypassed because the engine is disabled or the path was excluded.
    #[get(type(copy))]
    pub(crate) bypassed_requests: u64,
    /// Total requests rejected with `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) blocked_forbidden: u64,
    /// Total requests rejected with `400 Bad Request` due to malformed headers.
    #[get(type(copy))]
    pub(crate) blocked_malformed: u64,
    /// Total violations observed without blocking in `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) monitor_violations: u64,
    /// Total responses stamped with a `Cross-Origin-Resource-Policy` header.
    #[get(type(copy))]
    pub(crate) headers_emitted: u64,
    /// Total responses whose `Vary` header was updated with `Origin` / `Sec-Fetch-Site`.
    #[get(type(copy))]
    pub(crate) vary_headers_updated: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct CorpTelemetryStripe {
    /// Total requests inspected.
    pub(crate) total_requests: AtomicU64,
    /// Total requests permitted directly.
    pub(crate) allowed_requests: AtomicU64,
    /// Total requests permitted via trusted allowlist.
    pub(crate) trusted_allowed: AtomicU64,
    /// Total requests bypassed.
    pub(crate) bypassed_requests: AtomicU64,
    /// Total `403 Forbidden` blocks.
    pub(crate) blocked_forbidden: AtomicU64,
    /// Total `400 Bad Request` blocks.
    pub(crate) blocked_malformed: AtomicU64,
    /// Total monitor-only violations.
    pub(crate) monitor_violations: AtomicU64,
    /// Total `Cross-Origin-Resource-Policy` headers emitted.
    pub(crate) headers_emitted: AtomicU64,
    /// Total `Vary` headers updated.
    pub(crate) vary_headers_updated: AtomicU64,
}

/// Compiled segment-bounded prefix path override rule.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Override directive.
    pub(crate) directive: CorpDirective,
}

/// Keep-alive reusable attribute slot staging a pending async HTTP/1.1 wire rejection.
pub(crate) struct PendingCorpSlot {
    /// Pending wire action staged by `try_handle_sync`.
    pub(crate) kind: PendingWireKind,
}

/// Borrowed Fetch/CORP request headers extracted in a single linear pass on small header maps.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedCorpHeaders<'a> {
    /// Borrowed `Sec-Fetch-Site` value.
    pub(crate) sec_fetch_site: Option<&'a str>,
    /// Borrowed `Sec-Fetch-Mode` value.
    pub(crate) sec_fetch_mode: Option<&'a str>,
    /// Borrowed `Sec-Fetch-Dest` value.
    pub(crate) sec_fetch_dest: Option<&'a str>,
    /// Borrowed `Origin` value.
    pub(crate) origin: Option<&'a str>,
    /// Borrowed `Referer` value.
    pub(crate) referer: Option<&'a str>,
    /// Borrowed `Host` value.
    pub(crate) host: Option<&'a str>,
}

/// Pre-baked frozen HTTP/1.1 rejection wire buffers indexed by [`CorpDirective`] (`0..3`).
pub(crate) struct FrozenWireSet {
    /// Frozen `403 Forbidden` full responses (`[SameOrigin, SameSite, CrossOrigin]`).
    pub(crate) wire_403_full: [Arc<[u8]>; 3],
    /// Frozen `403 Forbidden` `HEAD` responses (`[SameOrigin, SameSite, CrossOrigin]`).
    pub(crate) wire_403_head: [Arc<[u8]>; 3],
    /// Frozen `400 Bad Request` full responses (`[SameOrigin, SameSite, CrossOrigin]`).
    pub(crate) wire_400_full: [Arc<[u8]>; 3],
    /// Frozen `400 Bad Request` `HEAD` responses (`[SameOrigin, SameSite, CrossOrigin]`).
    pub(crate) wire_400_head: [Arc<[u8]>; 3],
}

/// Shared immutable compiled state backing [`CorpEngine`].
pub(crate) struct CorpEngineInner {
    /// Whether CORP middleware is enabled.
    pub(crate) enabled: bool,
    /// Default directive when no path override matches.
    pub(crate) default_policy: CorpDirective,
    /// Report-only audit mode flag.
    pub(crate) monitor_only: bool,
    /// Strict `400` malformed-header rejection flag.
    pub(crate) reject_malformed_headers: bool,
    /// Enforce request blocking only on `Sec-Fetch-Mode: no-cors`.
    pub(crate) enforce_no_cors_only: bool,
    /// Whether `Vary: Origin, Sec-Fetch-Site` is managed.
    pub(crate) manage_vary: bool,
    /// Whether pre-existing CORP response headers are preserved.
    pub(crate) skip_if_present: bool,
    /// Lowercased blocked `Sec-Fetch-Mode` tokens.
    pub(crate) blocked_modes: Box<[Box<str>]>,
    /// Lowercased blocked `Sec-Fetch-Dest` tokens.
    pub(crate) blocked_dests: Box<[Box<str>]>,
    /// Small linear table of exact path overrides (`<= 8` entries).
    pub(crate) exact_rules_small: Box<[(Box<str>, CorpDirective)]>,
    /// `XxHash3_64` hash map of exact path overrides (`> 8` entries).
    pub(crate) exact_rules_map: Option<HashMapXxHash3_64<String, CorpDirective>>,
    /// 64-bit length mask for exact path overrides.
    pub(crate) exact_rule_len_mask: u64,
    /// 256-bit first-segment byte mask over byte 1 of exact path overrides.
    pub(crate) exact_rule_first_mask: [u64; 4],
    /// Whether root `"/"` has an exact path override.
    pub(crate) exact_rule_has_root: bool,
    /// Segment-bounded prefix path overrides sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit first-segment byte mask over byte 1 of prefix path overrides.
    pub(crate) prefix_rule_first_mask: [u64; 4],
    /// Whether root `"/"` exists in prefix path overrides.
    pub(crate) prefix_rule_has_root: bool,
    /// Small linear list of exact excluded paths (`<= 8` entries).
    pub(crate) excluded_small: Box<[Box<str>]>,
    /// `XxHash3_64` hash set of exact excluded paths (`> 8` entries).
    pub(crate) excluded_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length mask for exact excluded paths.
    pub(crate) excluded_len_mask: u64,
    /// Segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit first-segment byte mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether root `"/"` exists in exclusions.
    pub(crate) excluded_has_root: bool,
    /// Fast flag indicating whether any exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Small linear list of lowercased trusted origins (`<= 8` entries).
    pub(crate) trusted_origins_small: Box<[Box<str>]>,
    /// `XxHash3_64` set of lowercased trusted origins (`> 8` entries).
    pub(crate) trusted_origins_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length mask over trusted origins (`len < 64`).
    pub(crate) trusted_origin_len_mask: u64,
    /// Lowercased trusted site/host suffixes.
    pub(crate) trusted_sites: Box<[Box<str>]>,
    /// 256-bit last-byte mask over trusted sites.
    pub(crate) trusted_site_last_mask: [u64; 4],
    /// Rejection body bytes for `403 Forbidden`.
    pub(crate) forbidden_body: Box<[u8]>,
    /// Rejection body bytes for `400 Bad Request`.
    pub(crate) malformed_body: Box<[u8]>,
    /// Rejection `Content-Type` header value.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen HTTP/1.1 `403`/`400` full and `HEAD` wire frames.
    pub(crate) wires: FrozenWireSet,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[CorpTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation Fetch/WHATWG CORP engine.
#[derive(Clone)]
pub struct CorpEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<CorpEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection facade for `hyperlane-plugin-cross-origin-resource-policy`.
pub struct CorpPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-181`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-181)]
pub struct CrossOriginResourcePolicyRequestHook;

/// Opt-in response [`ServerHook`] automatically registered at priority `-89`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-89)]
pub struct CrossOriginResourcePolicyResponseHook;
