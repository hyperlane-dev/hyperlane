use super::*;

/// Parsed RFC 9530 `Want-Repr-Digest` or `Want-Content-Digest` priority weights (`0..=10`).
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct WantDigestPreference {
    /// Requested priority weight for `sha-256` (`0` explicitly rejects, `1..=10` requests).
    #[get(type(copy))]
    pub(crate) sha256_weight: Option<u8>,
    /// Requested priority weight for `sha-512` (`0` explicitly rejects, `1..=10` requests).
    #[get(type(copy))]
    pub(crate) sha512_weight: Option<u8>,
}

/// Effective RFC 9530 response digest policy applied to matching requests.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ResponseDigestPolicy {
    /// Default digest algorithm(s) emitted when not overridden by client `Want-*` negotiation.
    #[get(type(copy))]
    pub(crate) algorithm: ResponseDigestAlgorithm,
    /// When `true`, stamps `Repr-Digest` on eligible responses.
    #[get(type(copy))]
    pub(crate) emit_repr_digest: bool,
    /// When `true`, stamps `Content-Digest` on eligible responses.
    #[get(type(copy))]
    pub(crate) emit_content_digest: bool,
    /// When `true`, parses and honors `Want-Repr-Digest` and `Want-Content-Digest` weights (`0..=10`).
    #[get(type(copy))]
    pub(crate) honor_want_headers: bool,
    /// When `true`, emits a digest header only if the corresponding `Want-*` header positively requested a supported algorithm.
    #[get(type(copy))]
    pub(crate) negotiated_only: bool,
    /// When `true`, replaces any pre-existing `Repr-Digest` or `Content-Digest` header; when `false`, preserves existing headers.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// When `true`, computes digests and populates [`ResponseDigestSummary`] without mutating response headers.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, bypasses request preference parsing and response digest stamping completely.
    #[get(type(copy))]
    pub(crate) bypass: bool,
    /// Eligible HTTP status codes (`100..=599`) compiled into a 512-bit status bitmask.
    pub(crate) eligible_status_codes: Vec<u16>,
    /// Optional lowercase MIME media-type allowlist (e.g. `application/json`, `text/`); empty allows all non-excluded types.
    pub(crate) allowed_content_types: Vec<String>,
    /// Lowercase MIME media-type exclusions (e.g. `text/event-stream`, `video/`).
    pub(crate) excluded_content_types: Vec<String>,
    /// Minimum response body length in bytes required before hashing.
    #[get(type(copy))]
    pub(crate) min_body_bytes: usize,
    /// Maximum response body length in bytes hashed; larger bodies are skipped cleanly.
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
}

/// Segment-bounded path override applying a custom [`ResponseDigestPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ResponseDigestPathRule {
    /// Diagnostic rule label recorded in [`ResponseDigestSummary`] and optional `X-Response-Digest-Rule`.
    pub(crate) name: String,
    /// Normalized exact path or segment-bounded prefix (must start with `/`).
    pub(crate) pattern: String,
    /// Whether `pattern` matches exact paths or segment-bounded prefixes.
    #[get(type(copy))]
    pub(crate) match_kind: ResponseDigestPathMatch,
    /// Effective response digest policy applied to matching requests.
    pub(crate) policy: ResponseDigestPolicy,
}

/// Per-request RFC 9530 response digest state stashed in [`Context`] under [`RESPONSE_DIGEST_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct ResponseDigestSummary {
    /// Diagnostic name of the matched rule (`"default"`, custom rule name, `"bypassed"`, or `"monitor-only"`).
    pub(crate) rule_name: String,
    /// Parsed `Want-Repr-Digest` preference weights from the incoming request.
    #[get(type(copy))]
    pub(crate) want_repr: WantDigestPreference,
    /// Parsed `Want-Content-Digest` preference weights from the incoming request.
    #[get(type(copy))]
    pub(crate) want_content: WantDigestPreference,
    /// Whether this request matched an exclusion, bypass rule, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether a custom [`ResponseDigestPathRule`] matched this request.
    #[get(type(copy))]
    pub(crate) matched_rule: bool,
    /// Whether `monitor_only` suppressed response header stamping.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether a `Repr-Digest` header was stamped on the response.
    #[get(type(copy))]
    pub(crate) repr_digest_emitted: bool,
    /// Whether a `Content-Digest` header was stamped on the response.
    #[get(type(copy))]
    pub(crate) content_digest_emitted: bool,
    /// Computed `Repr-Digest` structured-field value when computed.
    pub(crate) repr_digest_value: Option<String>,
    /// Computed `Content-Digest` structured-field value when computed.
    pub(crate) content_digest_value: Option<String>,
    /// Response body byte length inspected during the response phase.
    #[get(type(copy))]
    pub(crate) body_bytes: usize,
    /// Primary outcome or skip reason recorded for this exchange.
    #[get(type(copy))]
    pub(crate) skip_reason: ResponseDigestSkipReason,
}

/// Declarative configuration compiled into an immutable zero-allocation [`ResponseDigestEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ResponseDigestConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Default policy applied when no path exclusion or custom path rule matches.
    pub(crate) default_policy: ResponseDigestPolicy,
    /// When `true`, stamps the diagnostic `X-Response-Digest-Rule` response header.
    #[get(type(copy))]
    pub(crate) emit_rule_header: bool,
    /// Exact paths bypassed completely from preference parsing and response digest stamping.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed completely from preference parsing and response digest stamping.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Ordered exact and segment-bounded prefix path policy overrides.
    pub(crate) path_rules: Vec<ResponseDigestPathRule>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`ResponseDigestEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ResponseDigestMetricsSnapshot {
    /// Total requests evaluated by the request phase.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests bypassed via disabled config, exclusions, or bypass rules.
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Requests matched by a custom [`ResponseDigestPathRule`].
    #[get(type(copy))]
    pub(crate) path_rule_matches: u64,
    /// Requests carrying at least one `Want-Repr-Digest` or `Want-Content-Digest` header.
    #[get(type(copy))]
    pub(crate) want_headers_parsed: u64,
    /// Total responses evaluated by the response phase.
    #[get(type(copy))]
    pub(crate) responses_checked: u64,
    /// Responses bypassed during the response phase.
    #[get(type(copy))]
    pub(crate) responses_bypassed: u64,
    /// Responses skipped because status code was not in the configured status bitmask.
    #[get(type(copy))]
    pub(crate) responses_skipped_status: u64,
    /// Responses skipped because `Content-Type` failed allowlist or matched exclusions.
    #[get(type(copy))]
    pub(crate) responses_skipped_content_type: u64,
    /// Responses skipped because body length fell outside `min_body_bytes..=max_body_bytes`.
    #[get(type(copy))]
    pub(crate) responses_skipped_body_bounds: u64,
    /// Responses skipped because existing digest headers were preserved.
    #[get(type(copy))]
    pub(crate) responses_skipped_existing: u64,
    /// Responses skipped because no algorithm was selected after `Want-*` negotiation.
    #[get(type(copy))]
    pub(crate) responses_skipped_unnegotiated: u64,
    /// Responses observed in `monitor_only` mode without modifying response headers.
    #[get(type(copy))]
    pub(crate) responses_monitor_only: u64,
    /// Total `Repr-Digest` headers stamped on responses.
    #[get(type(copy))]
    pub(crate) repr_digests_emitted: u64,
    /// Total `Content-Digest` headers stamped on responses.
    #[get(type(copy))]
    pub(crate) content_digests_emitted: u64,
    /// Total SHA-256 digests computed.
    #[get(type(copy))]
    pub(crate) sha256_computed: u64,
    /// Total SHA-512 digests computed.
    #[get(type(copy))]
    pub(crate) sha512_computed: u64,
    /// Diagnostic `X-Response-Digest-Rule` headers written.
    #[get(type(copy))]
    pub(crate) rule_headers_written: u64,
}

/// Thread-safe cloneable handle to a compiled [`ResponseDigestEngine`].
#[derive(Clone)]
pub struct ResponseDigestEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<ResponseDigestEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-response-digest`.
pub struct ResponseDigestPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-152`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-152)]
pub struct ResponseDigestRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-14`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-14)]
pub struct ResponseDigestResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ResponseDigestTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Requests bypassed.
    pub(crate) requests_bypassed: AtomicU64,
    /// Path rules matched.
    pub(crate) path_rule_matches: AtomicU64,
    /// Requests with parsed `Want-*` headers.
    pub(crate) want_headers_parsed: AtomicU64,
    /// Responses evaluated.
    pub(crate) responses_checked: AtomicU64,
    /// Responses bypassed.
    pub(crate) responses_bypassed: AtomicU64,
    /// Responses skipped by status bitmask.
    pub(crate) responses_skipped_status: AtomicU64,
    /// Responses skipped by `Content-Type`.
    pub(crate) responses_skipped_content_type: AtomicU64,
    /// Responses skipped by body size bounds.
    pub(crate) responses_skipped_body_bounds: AtomicU64,
    /// Responses skipped due to preserved existing headers.
    pub(crate) responses_skipped_existing: AtomicU64,
    /// Responses skipped due to empty negotiated algorithm set.
    pub(crate) responses_skipped_unnegotiated: AtomicU64,
    /// Responses observed under `monitor_only`.
    pub(crate) responses_monitor_only: AtomicU64,
    /// `Repr-Digest` headers stamped.
    pub(crate) repr_digests_emitted: AtomicU64,
    /// `Content-Digest` headers stamped.
    pub(crate) content_digests_emitted: AtomicU64,
    /// SHA-256 digests computed.
    pub(crate) sha256_computed: AtomicU64,
    /// SHA-512 digests computed.
    pub(crate) sha512_computed: AtomicU64,
    /// Diagnostic `X-Response-Digest-Rule` headers written.
    pub(crate) rule_headers_written: AtomicU64,
}

/// 256-bit first-byte prefix prefilter mask rejecting non-matching path prefixes in O(1).
#[derive(Clone, Copy, Default)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit lanes covering all 256 byte values.
    pub(crate) bits: [u64; 4],
}

/// 512-bit status code bitmask covering HTTP status codes `100..=599` in O(1).
#[derive(Clone, Copy, Default)]
pub(crate) struct StatusMask512 {
    /// Eight 64-bit lanes indexing `(status_code - 100)`.
    pub(crate) bits: [u64; 8],
}

/// Compiled immutable policy used on request and response hot paths.
#[derive(Clone)]
pub(crate) struct CompiledDigestPolicy {
    /// Default digest algorithm selection.
    pub(crate) algorithm: ResponseDigestAlgorithm,
    /// Whether to emit `Repr-Digest`.
    pub(crate) emit_repr_digest: bool,
    /// Whether to emit `Content-Digest`.
    pub(crate) emit_content_digest: bool,
    /// Whether to honor `Want-Repr-Digest` and `Want-Content-Digest`.
    pub(crate) honor_want_headers: bool,
    /// Whether to emit only when positively negotiated by `Want-*`.
    pub(crate) negotiated_only: bool,
    /// Whether to overwrite pre-existing digest headers.
    pub(crate) overwrite_existing: bool,
    /// Monitor-only mode flag.
    pub(crate) monitor_only: bool,
    /// Bypass mode flag.
    pub(crate) bypass: bool,
    /// O(1) 512-bit eligible status mask.
    pub(crate) status_mask: StatusMask512,
    /// Lowercase allowed MIME types / prefixes (empty allows all non-excluded).
    pub(crate) allowed_content_types: Box<[Arc<str>]>,
    /// Lowercase excluded MIME types / prefixes.
    pub(crate) excluded_content_types: Box<[Arc<str>]>,
    /// Inclusive minimum response body length.
    pub(crate) min_body_bytes: usize,
    /// Inclusive maximum response body length.
    pub(crate) max_body_bytes: usize,
}

/// Compiled segment-bounded prefix rule entry.
#[derive(Clone)]
pub(crate) struct CompiledPrefixRule {
    /// Diagnostic rule label.
    pub(crate) name: Arc<str>,
    /// Normalized prefix pattern starting with `/`.
    pub(crate) prefix: Box<str>,
    /// Compiled policy for matching paths.
    pub(crate) policy: CompiledDigestPolicy,
}

/// Compiled exact-path rule entry.
#[derive(Clone)]
pub(crate) struct CompiledExactRule {
    /// Diagnostic rule label.
    pub(crate) name: Arc<str>,
    /// Compiled policy for this exact path.
    pub(crate) policy: CompiledDigestPolicy,
}

/// Immutable compiled state shared across threads inside [`ResponseDigestEngine`].
pub(crate) struct ResponseDigestEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Whether to emit `X-Response-Digest-Rule`.
    pub(crate) emit_rule_header: bool,
    /// Default policy.
    pub(crate) default_policy: CompiledDigestPolicy,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Whether `"/"` is an exact excluded path.
    pub(crate) excluded_root_exact: bool,
    /// 256-bit second-byte prefilter mask for non-root exact excluded paths.
    pub(crate) excluded_exact_mask: PrefixMask256,
    /// 64-bit length mask for non-root exact excluded paths (`len < 64`, bit 0 for `>= 64`).
    pub(crate) excluded_exact_len_mask: u64,
    /// Small linear table of non-root exact excluded paths (`len <= EXACT_SMALL_LIMIT`).
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// `XxHash3_64` set for larger exact excluded path lists.
    pub(crate) excluded_exact_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// Segment-bounded excluded prefixes sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Arc<str>]>,
    /// 256-bit first-byte prefilter mask over the first byte after `/` of `excluded_prefixes`.
    pub(crate) excluded_prefix_mask: PrefixMask256,
    /// Whether `"/"` is in `excluded_prefixes`.
    pub(crate) excluded_root_prefix: bool,
    /// Optional exact rule for root `"/"`.
    pub(crate) exact_root_rule: Option<CompiledExactRule>,
    /// 256-bit second-byte prefilter mask for non-root exact path rules.
    pub(crate) exact_rule_mask: PrefixMask256,
    /// 64-bit length mask for non-root exact path rules.
    pub(crate) exact_rule_len_mask: u64,
    /// Small linear table of non-root exact path rules (`len <= EXACT_SMALL_LIMIT`).
    pub(crate) exact_rules_small: Box<[(Box<str>, CompiledExactRule)]>,
    /// `XxHash3_64` map for larger exact path rule sets.
    pub(crate) exact_rules: Option<HashMapXxHash3_64<Box<str>, CompiledExactRule>>,
    /// Segment-bounded prefix path rules sorted longest-first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit first-byte prefilter mask over the first byte after `/` of `prefix_rules`.
    pub(crate) rule_prefix_mask: PrefixMask256,
    /// Whether a `"/"` catch-all prefix rule exists.
    pub(crate) has_root_prefix_rule: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) stripes: [ResponseDigestTelemetryStripe; TELEMETRY_STRIPES],
}
