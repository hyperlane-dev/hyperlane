use super::*;

/// Per-field complexity weight multiplier applied when analyzing GraphQL selection sets.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GraphQlFieldWeight {
    /// Exact GraphQL field name (case-sensitive per GraphQL specification).
    pub(crate) field_name: String,
    /// Complexity weight charged each time this field is selected (must be `>= 1`).
    #[get(type(copy))]
    pub(crate) weight: u16,
}

/// Declarative configuration compiled into an immutable zero-allocation [`GraphQlDepthEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GraphQlDepthConfig {
    /// Global enable toggle; when `false`, both middleware hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Enforcement action taken when a violation is detected and `monitor_only` is `false`.
    #[get(type(copy))]
    pub(crate) action: GraphQlDepthAction,
    /// When `true`, analyzes requests and records telemetry/summaries without blocking traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Exact normalized GraphQL endpoint paths to inspect (default `["/graphql"]`).
    pub(crate) paths: Vec<String>,
    /// Segment-bounded normalized GraphQL endpoint path prefixes to inspect.
    pub(crate) path_prefixes: Vec<String>,
    /// When `true`, inspects `GET` requests carrying a `?query=...` URL query parameter.
    #[get(type(copy))]
    pub(crate) allow_get_queries: bool,
    /// Maximum allowed selection-set nesting depth (`0` disables depth capping).
    #[get(type(copy))]
    pub(crate) max_depth: u16,
    /// Maximum allowed weighted field complexity score (`0` disables complexity capping).
    #[get(type(copy))]
    pub(crate) max_complexity: u32,
    /// Maximum allowed field aliases per request (`0` disables alias capping).
    #[get(type(copy))]
    pub(crate) max_aliases: u16,
    /// Maximum allowed `@directive` usages per request (`0` disables directive capping).
    #[get(type(copy))]
    pub(crate) max_directives: u16,
    /// Maximum allowed root-level fields across operations (`0` disables root-field capping).
    #[get(type(copy))]
    pub(crate) max_root_fields: u16,
    /// Maximum allowed total selected fields across operations (`0` disables total-field capping).
    #[get(type(copy))]
    pub(crate) max_total_fields: u32,
    /// Maximum allowed operations in a JSON batch array (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_batch_operations: u16,
    /// Maximum allowed lexical GraphQL tokens (`0` disables token capping).
    #[get(type(copy))]
    pub(crate) max_tokens: u32,
    /// Maximum allowed raw query or payload byte length (`>= 16`).
    #[get(type(copy))]
    pub(crate) max_query_bytes: usize,
    /// When `true`, blocks GraphQL introspection queries (`__schema`, `__type`, and optionally `__typename`).
    #[get(type(copy))]
    pub(crate) block_introspection: bool,
    /// When `true` alongside `block_introspection`, permits `__typename` while still blocking `__schema` and `__type`.
    #[get(type(copy))]
    pub(crate) allow_typename: bool,
    /// When `true`, rejects malformed GraphQL syntax or malformed JSON envelopes.
    #[get(type(copy))]
    pub(crate) reject_malformed: bool,
    /// Weighted complexity multipliers for expensive fields (e.g. `connections`, `edges`, `search`).
    pub(crate) field_weights: Vec<GraphQlFieldWeight>,
    /// HTTP status code emitted for policy violations (`400`, `413`, or `429`).
    #[get(type(copy))]
    pub(crate) reject_status_code: usize,
    /// HTTP status code emitted for oversized payloads (`400`, `413`, or `429`).
    #[get(type(copy))]
    pub(crate) too_large_status_code: usize,
    /// When `true`, emits `X-GraphQL-Depth`, `X-GraphQL-Complexity`, `X-GraphQL-Aliases`, and `X-GraphQL-Decision` on responses.
    #[get(type(copy))]
    pub(crate) emit_headers: bool,
}

/// Structural metrics produced by analyzing one GraphQL query or JSON payload.
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct GraphQlQueryMetrics {
    /// Maximum resolved selection-set nesting depth (including named fragment spreads).
    #[get(type(copy))]
    pub(crate) max_depth: u16,
    /// Computed weighted field complexity score across all operations.
    #[get(type(copy))]
    pub(crate) complexity: u32,
    /// Total field aliases counted across all operations and resolved fragments.
    #[get(type(copy))]
    pub(crate) aliases: u16,
    /// Total `@directive` occurrences counted across all operations and resolved fragments.
    #[get(type(copy))]
    pub(crate) directives: u16,
    /// Total root-level fields across all operations.
    #[get(type(copy))]
    pub(crate) root_fields: u16,
    /// Total selected fields across all operations and resolved fragments.
    #[get(type(copy))]
    pub(crate) total_fields: u32,
    /// Total GraphQL lexical tokens scanned before completion or early abort.
    #[get(type(copy))]
    pub(crate) token_count: u32,
    /// Number of operations in the request (`1` for single query, `N` for JSON batch array).
    #[get(type(copy))]
    pub(crate) batch_operations: u16,
    /// Total GraphQL query bytes inspected.
    #[get(type(copy))]
    pub(crate) query_bytes: u32,
    /// Whether an introspection field (`__schema`, `__type`, or disallowed `__typename`) was observed.
    #[get(type(copy))]
    pub(crate) introspection_detected: bool,
    /// Whether a cyclic named fragment spread graph was detected.
    #[get(type(copy))]
    pub(crate) cyclic_fragment: bool,
    /// First policy violation encountered, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<GraphQlDepthViolation>,
}

/// Per-request GraphQL depth evaluation summary stashed in [`Context`] under [`GRAPHQL_DEPTH_ATTR`].
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct GraphQlDepthSummary {
    /// Final policy decision for this request.
    #[get(type(copy))]
    pub(crate) decision: GraphQlDepthDecision,
    /// First policy violation detected, if any.
    #[get(type(copy))]
    pub(crate) violation: Option<GraphQlDepthViolation>,
    /// Maximum resolved selection-set depth.
    #[get(type(copy))]
    pub(crate) max_depth: u16,
    /// Computed weighted complexity score.
    #[get(type(copy))]
    pub(crate) complexity: u32,
    /// Observed field alias count.
    #[get(type(copy))]
    pub(crate) aliases: u16,
    /// Observed directive count.
    #[get(type(copy))]
    pub(crate) directives: u16,
    /// Observed root field count.
    #[get(type(copy))]
    pub(crate) root_fields: u16,
    /// Observed total field count.
    #[get(type(copy))]
    pub(crate) total_fields: u32,
    /// Observed lexical token count.
    #[get(type(copy))]
    pub(crate) token_count: u32,
    /// Observed batch operation count.
    #[get(type(copy))]
    pub(crate) batch_operations: u16,
    /// Observed query byte length.
    #[get(type(copy))]
    pub(crate) query_bytes: u32,
    /// Whether `monitor_only` dry-run mode was active.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether the request was explicitly bypassed via [`GraphQlDepthPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: bool,
}

/// Aggregated lock-free telemetry snapshot reported by [`GraphQlDepthEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct GraphQlDepthStats {
    /// Total requests evaluated by the request hook.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Requests allowed after passing all GraphQL depth/complexity checks.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Requests explicitly bypassed via [`GraphQlDepthPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests skipped due to disabled mode, non-matching path, unsupported method, or content type.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Requests rejected under [`GraphQlDepthAction::Block`].
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Requests allowed with diagnostic tags under [`GraphQlDepthAction::TagOnly`].
    #[get(type(copy))]
    pub(crate) tagged: u64,
    /// Violating requests recorded under `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Cumulative `MaxDepthExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_depth: u64,
    /// Cumulative `MaxComplexityExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_complexity: u64,
    /// Cumulative `MaxAliasesExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_aliases: u64,
    /// Cumulative `MaxDirectivesExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_directives: u64,
    /// Cumulative `MaxRootFieldsExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_root_fields: u64,
    /// Cumulative `MaxTotalFieldsExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_total_fields: u64,
    /// Cumulative `MaxBatchOperationsExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_batch: u64,
    /// Cumulative `IntrospectionBlocked` violations.
    #[get(type(copy))]
    pub(crate) violations_introspection: u64,
    /// Cumulative `MaxTokensExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_tokens: u64,
    /// Cumulative `MaxQueryBytesExceeded` violations.
    #[get(type(copy))]
    pub(crate) violations_query_bytes: u64,
    /// Cumulative `CyclicFragmentDetected` violations.
    #[get(type(copy))]
    pub(crate) violations_cyclic_fragment: u64,
    /// Cumulative `MalformedQuery` violations.
    #[get(type(copy))]
    pub(crate) violations_malformed: u64,
    /// Cumulative GraphQL query bytes inspected across all analyzed requests.
    #[get(type(copy))]
    pub(crate) total_query_bytes_scanned: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation [`GraphQlDepthEngine`].
#[derive(Clone)]
pub struct GraphQlDepthEngine {
    /// Shared immutable compiled policy, prefilters, frozen wire frames, and 32-stripe telemetry.
    pub(crate) inner: Arc<GraphQlDepthEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-graphql-depth`.
pub struct GraphQlDepthPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-167`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-167)]
pub struct GraphQlDepthRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-72`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-72)]
pub struct GraphQlDepthResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct GraphQlDepthTelemetryStripe {
    /// Requests allowed after analysis.
    pub(crate) allowed: AtomicU64,
    /// Requests bypassed via attribute.
    pub(crate) bypassed: AtomicU64,
    /// Requests skipped.
    pub(crate) skipped: AtomicU64,
    /// Requests blocked.
    pub(crate) blocked: AtomicU64,
    /// Requests tagged only.
    pub(crate) tagged: AtomicU64,
    /// Requests monitored only.
    pub(crate) monitored: AtomicU64,
    /// Depth violations.
    pub(crate) violations_depth: AtomicU64,
    /// Complexity violations.
    pub(crate) violations_complexity: AtomicU64,
    /// Alias violations.
    pub(crate) violations_aliases: AtomicU64,
    /// Directive violations.
    pub(crate) violations_directives: AtomicU64,
    /// Root field violations.
    pub(crate) violations_root_fields: AtomicU64,
    /// Total field violations.
    pub(crate) violations_total_fields: AtomicU64,
    /// Batch operation violations.
    pub(crate) violations_batch: AtomicU64,
    /// Introspection violations.
    pub(crate) violations_introspection: AtomicU64,
    /// Token violations.
    pub(crate) violations_tokens: AtomicU64,
    /// Query bytes violations.
    pub(crate) violations_query_bytes: AtomicU64,
    /// Cyclic fragment violations.
    pub(crate) violations_cyclic_fragment: AtomicU64,
    /// Malformed query violations.
    pub(crate) violations_malformed: AtomicU64,
    /// Total query bytes scanned.
    pub(crate) total_query_bytes_scanned: AtomicU64,
}

/// Keep-alive reusable slot storing a pending rejection violation for async HTTP wire emission.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PendingRejectSlot {
    /// Pending violation to emit when `Some`, or `None` when clear.
    pub(crate) violation: Option<GraphQlDepthViolation>,
}

/// Compiled O(1) matcher for configured GraphQL field complexity weights.
pub(crate) struct CompiledFieldWeights {
    /// 256-bit first-byte mask across configured field names.
    pub(crate) first_mask: ByteMask256,
    /// 64-bit length mask (`1..=63`, bit 0 indicates length `>= 64`).
    pub(crate) len_mask: u64,
    /// Sorted `(field_name, weight)` table for cache-friendly lookup.
    pub(crate) entries: Box<[(Box<str>, u32)]>,
}

/// Stack-allocated metadata for one named GraphQL fragment definition during single-pass analysis.
#[derive(Clone, Copy, Default)]
pub(crate) struct StackFragmentEntry {
    /// Start byte offset of fragment name within the query buffer.
    pub(crate) name_start: usize,
    /// Byte length of fragment name.
    pub(crate) name_len: usize,
    /// Maximum selection-set depth inside this fragment (excluding nested spreads).
    pub(crate) own_max_depth: u16,
    /// Weighted complexity inside this fragment (excluding nested spreads).
    pub(crate) own_complexity: u32,
    /// Alias count inside this fragment (excluding nested spreads).
    pub(crate) own_aliases: u16,
    /// Directive count inside this fragment (excluding nested spreads).
    pub(crate) own_directives: u16,
    /// Total selected fields inside this fragment (excluding nested spreads).
    pub(crate) own_total_fields: u32,
    /// Whether this fragment directly selects a blocked introspection field.
    pub(crate) own_introspection: bool,
}

/// Stack-allocated reference to a named fragment spread `...FragName`.
#[derive(Clone, Copy, Default)]
pub(crate) struct StackFragmentSpread {
    /// Owner fragment index (`0..frag_count`) or [`SPREAD_OWNER_OPERATION`] for an operation.
    pub(crate) owner_frag: u8,
    /// Selection-set depth at the spread point.
    pub(crate) depth_at_spread: u16,
    /// Start byte offset of the referenced fragment name in the query buffer.
    pub(crate) name_start: usize,
    /// Byte length of the referenced fragment name.
    pub(crate) name_len: usize,
}

/// Resolved effective metrics for a named fragment after transitive spread expansion.
#[derive(Clone, Copy, Default)]
pub(crate) struct ResolvedFragmentMetrics {
    /// Effective maximum depth contributed by the fragment and its transitive spreads.
    pub(crate) max_depth: u16,
    /// Effective weighted complexity contributed by the fragment and its transitive spreads.
    pub(crate) complexity: u32,
    /// Effective alias count contributed by the fragment and its transitive spreads.
    pub(crate) aliases: u16,
    /// Effective directive count contributed by the fragment and its transitive spreads.
    pub(crate) directives: u16,
    /// Effective total field count contributed by the fragment and its transitive spreads.
    pub(crate) total_fields: u32,
    /// Whether the fragment or any transitive spread performs blocked introspection.
    pub(crate) introspection: bool,
}

/// Immutable compiled state shared across threads inside [`GraphQlDepthEngine`].
pub(crate) struct GraphQlDepthEngineInner {
    /// Global enable flag.
    pub(crate) enabled: bool,
    /// Enforcement mode (`Block` or `TagOnly`).
    pub(crate) action: GraphQlDepthAction,
    /// Dry-run audit mode flag.
    pub(crate) monitor_only: bool,
    /// Allow `GET ?query=...` inspection.
    pub(crate) allow_get_queries: bool,
    /// Compile-time normalized max depth (`u16::MAX` when unlimited).
    pub(crate) max_depth: u16,
    /// Compile-time normalized max complexity (`u32::MAX` when unlimited).
    pub(crate) max_complexity: u32,
    /// Compile-time normalized max aliases (`u16::MAX` when unlimited).
    pub(crate) max_aliases: u16,
    /// Compile-time normalized max directives (`u16::MAX` when unlimited).
    pub(crate) max_directives: u16,
    /// Compile-time normalized max root fields (`u16::MAX` when unlimited).
    pub(crate) max_root_fields: u16,
    /// Compile-time normalized max total fields (`u32::MAX` when unlimited).
    pub(crate) max_total_fields: u32,
    /// Maximum JSON batch array operations.
    pub(crate) max_batch_operations: u16,
    /// Compile-time normalized max tokens (`u32::MAX` when unlimited).
    pub(crate) max_tokens: u32,
    /// Maximum raw query or payload bytes.
    pub(crate) max_query_bytes: usize,
    /// Block introspection fields flag.
    pub(crate) block_introspection: bool,
    /// Permit `__typename` when `block_introspection` is `true`.
    pub(crate) allow_typename: bool,
    /// Reject malformed queries or JSON envelopes.
    pub(crate) reject_malformed: bool,
    /// Emit `X-GraphQL-*` diagnostic response headers.
    pub(crate) emit_headers: bool,
    /// HTTP rejection status code for policy violations.
    pub(crate) reject_status_code: usize,
    /// HTTP rejection status code for oversized query payloads.
    pub(crate) too_large_status_code: usize,
    /// Whether root `"/"` is matched as an exact path.
    pub(crate) exact_has_root: bool,
    /// 256-bit first-byte-after-slash mask for exact paths.
    pub(crate) exact_first_mask: ByteMask256,
    /// 64-bit length mask for exact paths.
    pub(crate) exact_len_mask: u64,
    /// Small inline exact path list (`<= 8`).
    pub(crate) exact_small: Box<[Box<str>]>,
    /// Large exact path set (`> 8`).
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// Whether root `"/"` is matched as a prefix.
    pub(crate) prefix_has_root: bool,
    /// 256-bit first-byte-after-slash mask for path prefixes.
    pub(crate) prefix_first_mask: ByteMask256,
    /// Segment-bounded path prefixes.
    pub(crate) prefixes: Box<[Box<str>]>,
    /// Compiled weighted field multiplier matcher.
    pub(crate) field_weights: CompiledFieldWeights,
    /// Pre-frozen HTTP/1.1 full rejection wire frames for every violation variant.
    pub(crate) frozen_wire_full: FrozenWireTable,
    /// Pre-frozen HTTP/1.1 `HEAD` rejection wire frames for every violation variant.
    pub(crate) frozen_wire_head: FrozenWireTable,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) stripes: [GraphQlDepthTelemetryStripe; TELEMETRY_STRIPES],
}
