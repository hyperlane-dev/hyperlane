use super::*;

/// Segment-bounded path or extension rule controlling SRI enforcement per route.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SriPathRule {
    /// Normalized path pattern (`"/assets"`) or lowercase extension (`".js"`).
    pub(crate) pattern: String,
    /// Match semantics (`Exact`, `Prefix`, or `Extension`).
    #[get(type(copy))]
    pub(crate) match_kind: SriPathMatch,
    /// Policy action applied when the rule matches.
    #[get(type(copy))]
    pub(crate) action: SriRuleAction,
}

/// Configuration for [`SubresourceIntegrityEngine`] and [`SubresourceIntegrityPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SriConfig {
    /// Primary SRI algorithm used for default stamping and helper computation.
    #[get(type(copy))]
    pub(crate) default_algorithm: SriAlgorithm,
    /// Minimum acceptable SRI algorithm strength when validating client-supplied SRI headers.
    #[get(type(copy))]
    pub(crate) min_algorithm: SriAlgorithm,
    /// Ordered list of SRI algorithms stamped onto eligible responses (`X-Content-SRI`).
    pub(crate) stamp_algorithms: Vec<SriAlgorithm>,
    /// W3C `Integrity-Policy` `blocked-destinations` list (`script`, `style`).
    pub(crate) blocked_destinations: Vec<SriDestination>,
    /// Emits `sources=(inline)` inside `Integrity-Policy` when `true`.
    #[get(type(copy))]
    pub(crate) allow_inline_sources: bool,
    /// Optional W3C Reporting API endpoint tokens emitted as `endpoints=(...)`.
    pub(crate) report_endpoints: Vec<String>,
    /// Emits `Integrity-Policy` header on eligible responses when `true`.
    #[get(type(copy))]
    pub(crate) emit_integrity_policy: bool,
    /// Emits `Integrity-Policy-Report-Only` header on eligible responses when `true`.
    #[get(type(copy))]
    pub(crate) emit_report_only_policy: bool,
    /// Records violations in telemetry and [`SriSummary`] without rejecting requests when `true`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Rejects (or monitors) requests missing a client SRI header when `true`.
    #[get(type(copy))]
    pub(crate) require_client_sri_header: bool,
    /// Verifies client SRI headers against the incoming request body when `true`.
    #[get(type(copy))]
    pub(crate) verify_request_body_sri: bool,
    /// Stamps computed SRI integrity tokens onto eligible responses when `true`.
    #[get(type(copy))]
    pub(crate) stamp_response_sri: bool,
    /// Response header name receiving stamped SRI tokens (default `"x-content-sri"`).
    pub(crate) response_sri_header: String,
    /// Client request header names inspected for SRI digests (default `["x-sri-digest", "sec-sri-integrity"]`).
    pub(crate) client_sri_headers: Vec<String>,
    /// Exact path -> expected W3C SRI digest string pins verified on matching requests.
    pub(crate) pinned_digests: Vec<(String, String)>,
    /// Ordered segment-bounded path and extension override rules.
    pub(crate) path_rules: Vec<SriPathRule>,
    /// Maximum total entries retained across all 64 response digest cache shards.
    #[get(type(copy))]
    pub(crate) cache_max_entries: usize,
    /// Maximum response/request body length in bytes eligible for SRI digest hashing.
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
}

/// Per-request keep-alive-reusable Subresource Integrity evaluation summary stored on [`Context`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct SriSummary {
    /// Final request-phase SRI enforcement decision.
    #[get(type(copy))]
    pub(crate) decision: SriDecision,
    /// Inbound client SRI header validation result.
    #[get(type(copy))]
    pub(crate) client_header_outcome: SriClientHeaderOutcome,
    /// Strongest verified SRI algorithm from the request, if any.
    #[get(type(copy))]
    pub(crate) matched_algorithm: Option<SriAlgorithm>,
    /// Stamped `X-Content-SRI` header value emitted on the response, if any.
    #[get(type(clone))]
    pub(crate) stamped_integrity: Option<String>,
    /// Indicates whether `Integrity-Policy` was emitted on the response.
    #[get(type(copy))]
    pub(crate) policy_header_emitted: bool,
    /// Indicates whether `Integrity-Policy-Report-Only` was emitted on the response.
    #[get(type(copy))]
    pub(crate) report_only_header_emitted: bool,
    /// Indicates whether the response digest was served from the 64-shard `XxHash3_64` cache.
    #[get(type(copy))]
    pub(crate) cache_hit: bool,
}

/// Snapshot of aggregated lock-free telemetry counters across all 32 cache-line-aligned stripes.
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct SriStats {
    /// Total requests evaluated by the SRI engine.
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Requests exempted by a matching path or extension rule.
    #[get(type(copy))]
    pub(crate) requests_exempt: u64,
    /// Requests with violations allowed through in monitor-only mode.
    #[get(type(copy))]
    pub(crate) requests_monitored: u64,
    /// Requests carrying a valid client SRI header passing strength and pin/body checks.
    #[get(type(copy))]
    pub(crate) client_digests_valid: u64,
    /// Requests rejected (or flagged in monitor mode) for malformed, weak, missing, or mismatched SRI headers.
    #[get(type(copy))]
    pub(crate) client_digests_rejected: u64,
    /// Request bodies cryptographically verified against client SRI digests.
    #[get(type(copy))]
    pub(crate) body_digests_verified: u64,
    /// Request bodies failing cryptographic SRI verification.
    #[get(type(copy))]
    pub(crate) body_digests_mismatched: u64,
    /// Responses stamped with `X-Content-SRI` (or configured response SRI header).
    #[get(type(copy))]
    pub(crate) responses_stamped: u64,
    /// Responses receiving an `Integrity-Policy` header.
    #[get(type(copy))]
    pub(crate) policy_headers_emitted: u64,
    /// Responses receiving an `Integrity-Policy-Report-Only` header.
    #[get(type(copy))]
    pub(crate) report_only_headers_emitted: u64,
    /// 64-shard response digest cache hits.
    #[get(type(copy))]
    pub(crate) cache_hits: u64,
    /// 64-shard response digest cache misses requiring cryptographic hashing.
    #[get(type(copy))]
    pub(crate) cache_misses: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SriTelemetryStripe {
    /// Requests evaluated on this stripe.
    pub(crate) requests_evaluated: AtomicU64,
    /// Requests exempted on this stripe.
    pub(crate) requests_exempt: AtomicU64,
    /// Requests monitored on this stripe.
    pub(crate) requests_monitored: AtomicU64,
    /// Valid client SRI headers on this stripe.
    pub(crate) client_digests_valid: AtomicU64,
    /// Rejected or flagged client SRI headers on this stripe.
    pub(crate) client_digests_rejected: AtomicU64,
    /// Verified request bodies on this stripe.
    pub(crate) body_digests_verified: AtomicU64,
    /// Mismatched request bodies on this stripe.
    pub(crate) body_digests_mismatched: AtomicU64,
    /// Stamped responses on this stripe.
    pub(crate) responses_stamped: AtomicU64,
    /// Emitted `Integrity-Policy` headers on this stripe.
    pub(crate) policy_headers_emitted: AtomicU64,
    /// Emitted `Integrity-Policy-Report-Only` headers on this stripe.
    pub(crate) report_only_headers_emitted: AtomicU64,
    /// Response digest cache hits on this stripe.
    pub(crate) cache_hits: AtomicU64,
    /// Response digest cache misses on this stripe.
    pub(crate) cache_misses: AtomicU64,
}

/// Cache-line-aligned shard of the 64-way `XxHash3_64` response digest cache.
#[repr(align(128))]
pub(crate) struct DigestCacheShard {
    /// Per-shard mutex guarding cached digest strings.
    pub(crate) map: Mutex<DigestCacheShardMap>,
}

/// Compiled path/extension rule table with 256-bit prefilter masks and length bounds.
pub(crate) struct CompiledRuleTable {
    /// Compiled exact-path rules `(path, action)`.
    pub(crate) exact_rules: Box<[(String, SriRuleAction)]>,
    /// 256-bit prefilter mask on byte index 1 (or 0 for `"/"`) of exact rules.
    pub(crate) exact_mask: PrefilterMask256,
    /// 64-bit length bitmask of exact rules.
    pub(crate) exact_len_mask: u64,
    /// Compiled segment-bounded prefix rules `(prefix, action)`.
    pub(crate) prefix_rules: Box<[(String, SriRuleAction)]>,
    /// 256-bit prefilter mask on byte index 1 of non-root prefix rules.
    pub(crate) prefix_mask: PrefilterMask256,
    /// Whether any prefix rule is root `"/"`.
    pub(crate) prefix_has_root: bool,
    /// Minimum prefix byte length.
    pub(crate) prefix_min_len: usize,
    /// Compiled lowercase extension rules `(ext, action)` such as `".js"`.
    pub(crate) ext_rules: Box<[(String, SriRuleAction)]>,
    /// 256-bit ASCII-folded last-byte prefilter mask across all extension rules.
    pub(crate) ext_last_mask: PrefilterMask256,
    /// Minimum extension byte length.
    pub(crate) ext_min_len: usize,
}

/// Compiled exact-path pinned SRI digest table with 256-bit prefilter masks.
pub(crate) struct CompiledPinTable {
    /// Exact path -> canonical expected SRI digest string.
    pub(crate) pins: Box<[(String, String)]>,
    /// 256-bit prefilter mask on byte index 1 (or 0 for `"/"`) of pinned paths.
    pub(crate) byte_mask: PrefilterMask256,
    /// 64-bit length bitmask of pinned paths.
    pub(crate) len_mask: u64,
}

/// Shared immutable compiled state of [`SubresourceIntegrityEngine`].
pub(crate) struct SriEngineInner {
    /// Original validated configuration.
    pub(crate) config: SriConfig,
    /// Ordered unique stamping algorithms.
    pub(crate) stamp_algorithms: Box<[SriAlgorithm]>,
    /// Compact bitmask of `stamp_algorithms` for cache keys.
    pub(crate) stamp_alg_mask: u8,
    /// Lowercase response header name for stamped SRI values.
    pub(crate) response_sri_header: String,
    /// Lowercase client SRI request header names.
    pub(crate) client_sri_headers: Box<[String]>,
    /// 64-bit length bitmask of configured client SRI header names.
    pub(crate) client_hdr_len_mask: u64,
    /// Pre-compiled `Integrity-Policy` wire value (empty when no directives).
    pub(crate) policy_header_value: Option<Arc<str>>,
    /// Pre-compiled `Integrity-Policy-Report-Only` wire value (empty when no directives).
    pub(crate) report_only_header_value: Option<Arc<str>>,
    /// Compiled path and extension rule table with 256-bit prefilter masks.
    pub(crate) rules: CompiledRuleTable,
    /// Compiled exact-path pinned digest table.
    pub(crate) pins: CompiledPinTable,
    /// Per-shard digest cache capacity ceiling.
    pub(crate) shard_cap: usize,
    /// 64-shard `XxHash3_64` response digest cache.
    pub(crate) cache_shards: Box<[DigestCacheShard; DIGEST_CACHE_SHARDS]>,
    /// 32-stripe cache-line-aligned atomic telemetry.
    pub(crate) telemetry: Box<[SriTelemetryStripe; TELEMETRY_STRIPES]>,
    /// Frozen HTTP/1.1 `400 Bad Request` full wire frame.
    pub(crate) wire_400_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` `HEAD` wire frame.
    pub(crate) wire_400_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` full wire frame.
    pub(crate) wire_403_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` `HEAD` wire frame.
    pub(crate) wire_403_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 `422 Unprocessable Entity` full wire frame.
    pub(crate) wire_422_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `422 Unprocessable Entity` `HEAD` wire frame.
    pub(crate) wire_422_head: Arc<[u8]>,
}

/// Thread-safe compiled Subresource Integrity engine.
#[derive(Clone)]
pub struct SubresourceIntegrityEngine {
    /// Shared compiled state.
    pub(crate) inner: Arc<SriEngineInner>,
}

/// Process-global Subresource Integrity plugin facade.
#[derive(Clone)]
pub struct SubresourceIntegrityPlugin {
    /// Compiled SRI engine backing this plugin.
    pub(crate) engine: SubresourceIntegrityEngine,
}

/// Request middleware hook registered at unique priority slot `#[request_middleware(-182)]`.
#[request_middleware(-182)]
pub struct SubresourceIntegrityRequestHook {
    /// Optional deferred HTTP/1.1 rejection wire frame staged by `try_handle_sync`.
    pub(crate) reject_wire: Option<Arc<[u8]>>,
}

/// Response middleware hook registered at unique priority slot `#[response_middleware(-90)]`.
#[response_middleware(-90)]
pub struct SubresourceIntegrityResponseHook;
