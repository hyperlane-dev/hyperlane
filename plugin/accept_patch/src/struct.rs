use super::*;

/// Segment-bounded exact or longest-prefix per-path policy override for RFC 5789 `Accept-Patch` / `Accept-Post` / `Allow`.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AcceptPatchPathRule {
    /// Normalized exact path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Exact or segment-bounded prefix matching strategy.
    #[get(type(copy))]
    pub(crate) match_kind: AcceptPatchPathMatch,
    /// Allowed `PATCH` media types for this path (empty inherits global `patch_media_types` unless `bypass` is `true`).
    pub(crate) patch_media_types: Vec<String>,
    /// Allowed `POST` media types for this path (empty inherits global `post_media_types`).
    pub(crate) post_media_types: Vec<String>,
    /// Optional `Allow` methods list for this path (empty inherits global `allow_methods`).
    pub(crate) allow_methods: Vec<String>,
    /// Optional per-path override for `enforce_patch` (`None` inherits global).
    #[get(type(copy))]
    pub(crate) enforce_patch: Option<bool>,
    /// Optional per-path override for `enforce_post` (`None` inherits global).
    #[get(type(copy))]
    pub(crate) enforce_post: Option<bool>,
    /// Optional per-path override for `handle_options` (`None` inherits global).
    #[get(type(copy))]
    pub(crate) handle_options: Option<bool>,
    /// Optional per-path override for `monitor_only` (`None` inherits global).
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
    /// When `true`, completely bypasses enforcement and header advertisement on matching paths.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Declarative configuration compiled into an immutable zero-allocation [`AcceptPatchEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AcceptPatchConfig {
    /// Master switch enabling or disabling enforcement and capability header advertisement.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Allowed RFC 5789 `PATCH` media types advertised in `Accept-Patch` (e.g. `application/merge-patch+json`).
    pub(crate) patch_media_types: Vec<String>,
    /// Optional Linked Data `POST` media types advertised in `Accept-Post`.
    pub(crate) post_media_types: Vec<String>,
    /// Optional HTTP method tokens advertised in `Allow` (e.g. `GET`, `HEAD`, `OPTIONS`, `PATCH`).
    pub(crate) allow_methods: Vec<String>,
    /// When `true`, validates inbound `PATCH` requests' `Content-Type` against `patch_media_types`.
    #[get(type(copy))]
    pub(crate) enforce_patch: bool,
    /// When `true` and `post_media_types` is non-empty, validates inbound `POST` requests' `Content-Type`.
    #[get(type(copy))]
    pub(crate) enforce_post: bool,
    /// When `true`, missing `Content-Type` on enforced `PATCH`/`POST` requests is rejected with `415`.
    #[get(type(copy))]
    pub(crate) require_content_type: bool,
    /// When `true`, short-circuits inbound `OPTIONS` requests with frozen `204 No Content` capability frames.
    #[get(type(copy))]
    pub(crate) handle_options: bool,
    /// Controls which response status codes/methods receive `Accept-Patch` / `Accept-Post` / `Allow`.
    #[get(type(copy))]
    pub(crate) advertise_mode: AcceptPatchAdvertiseMode,
    /// When `true`, overwrites existing route-supplied `Accept-Patch` / `Accept-Post` / `Allow` headers.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// Non-blocking audit mode recording `Monitored` telemetry without rejecting `415`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Emits `X-Accept-Patch-Action` diagnostic header on responses when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_header: bool,
    /// `Content-Type` header emitted on `415 Unsupported Media Type` responses.
    pub(crate) reject_content_type: String,
    /// Response body emitted on `415 Unsupported Media Type` responses.
    pub(crate) reject_body: String,
    /// Exact normalized request paths bypassed completely.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed completely.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Segment-bounded per-path policy overrides evaluated exact-first, then longest-prefix.
    pub(crate) path_rules: Vec<AcceptPatchPathRule>,
}

/// Per-request evaluation summary stored in [`Context`] attributes under [`ATTR_ACCEPT_PATCH_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AcceptPatchSummary {
    /// Final request decision outcome.
    #[get(type(copy))]
    pub(crate) outcome: AcceptPatchOutcome,
    /// Whether a per-path [`AcceptPatchPathRule`] override matched this request.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
    /// Whether this request's HTTP method was subject to media-type enforcement (`PATCH` or enforced `POST`).
    #[get(type(copy))]
    pub(crate) method_enforced: bool,
    /// Whether the inbound `Content-Type` matched the active policy's allowed media types.
    #[get(type(copy))]
    pub(crate) media_type_valid: bool,
    /// Whether `Accept-Patch` was stamped onto the response.
    #[get(type(copy))]
    pub(crate) advertised_accept_patch: bool,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AcceptPatchMetricsSnapshot {
    /// Total requests inspected by [`AcceptPatchEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total inbound `PATCH` requests validated and allowed.
    #[get(type(copy))]
    pub(crate) patch_allowed: u64,
    /// Total inbound `POST` requests validated and allowed when `enforce_post` is active.
    #[get(type(copy))]
    pub(crate) post_allowed: u64,
    /// Total requests rejected with `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) rejected_415: u64,
    /// Total unsupported media-type requests observed under `monitor_only` mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total inbound `OPTIONS` discovery requests handled with frozen `204 No Content`.
    #[get(type(copy))]
    pub(crate) options_handled: u64,
    /// Total responses where capability headers (`Accept-Patch` / `Accept-Post` / `Allow`) were stamped.
    #[get(type(copy))]
    pub(crate) headers_advertised: u64,
    /// Total requests bypassed via disabled policy, exclusion rule, or bypass path rule.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 5789 `Accept-Patch` engine.
#[derive(Clone)]
pub struct AcceptPatchEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<AcceptPatchEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] facade for `hyperlane-plugin-accept-patch`.
pub struct AcceptPatchPlugin;

/// Opt-in request middleware [`ServerHook`] automatically registered at priority `-147`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-147)]
pub struct AcceptPatchRequestHook;

/// Opt-in response middleware [`ServerHook`] automatically registered at priority `-19`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-19)]
pub struct AcceptPatchResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AcceptPatchTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Validated `PATCH` requests allowed.
    pub(crate) patch_allowed: AtomicU64,
    /// Validated `POST` requests allowed.
    pub(crate) post_allowed: AtomicU64,
    /// Requests rejected with `415 Unsupported Media Type`.
    pub(crate) rejected_415: AtomicU64,
    /// Unsupported requests observed in `monitor_only` mode.
    pub(crate) monitored: AtomicU64,
    /// `OPTIONS` requests handled with `204 No Content`.
    pub(crate) options_handled: AtomicU64,
    /// Responses stamped with capability headers.
    pub(crate) headers_advertised: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
}

/// Precompiled immutable policy bundle with frozen capability headers and prebuilt `415`/`204` wire frames.
pub(crate) struct CompiledAcceptPatchPolicy {
    /// When `true`, bypasses all validation and header advertisement.
    pub(crate) bypass: bool,
    /// Normalized lowercase allowed `PATCH` media types (`type/subtype`).
    pub(crate) patch_types: Box<[Box<str>]>,
    /// 64-bit length prefilter mask across `patch_types` (`bit i` set when an entry has length `i`).
    pub(crate) patch_len_mask: u64,
    /// Normalized lowercase allowed `POST` media types (`type/subtype`).
    pub(crate) post_types: Box<[Box<str>]>,
    /// 64-bit length prefilter mask across `post_types` (`bit i` set when an entry has length `i`).
    pub(crate) post_len_mask: u64,
    /// Pre-frozen comma-separated `Accept-Patch` header value, if non-empty.
    pub(crate) accept_patch_header: Option<Box<str>>,
    /// Pre-frozen comma-separated `Accept-Post` header value, if non-empty.
    pub(crate) accept_post_header: Option<Box<str>>,
    /// Pre-frozen comma-separated `Allow` header value, if non-empty.
    pub(crate) allow_header: Option<Box<str>>,
    /// Whether inbound `PATCH` `Content-Type` enforcement is enabled.
    pub(crate) enforce_patch: bool,
    /// Whether inbound `POST` `Content-Type` enforcement is enabled.
    pub(crate) enforce_post: bool,
    /// Whether inbound `OPTIONS` requests are short-circuited with `204 No Content`.
    pub(crate) handle_options: bool,
    /// Whether mismatches are audited without rejecting.
    pub(crate) monitor_only: bool,
    /// Pre-frozen HTTP/1.1 `415 Unsupported Media Type` full wire frame (with body and `Accept-Patch`).
    pub(crate) wire_415_full: Arc<[u8]>,
    /// Pre-frozen HTTP/1.1 `415 Unsupported Media Type` header-only wire frame (`HEAD`).
    pub(crate) wire_415_head: Arc<[u8]>,
    /// Pre-frozen HTTP/1.1 `204 No Content` `OPTIONS` wire frame carrying `Accept-Patch` / `Accept-Post` / `Allow`.
    pub(crate) wire_204_options: Arc<[u8]>,
}

/// Compiled segment-bounded prefix rule sorted longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `AcceptPatchEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Keep-alive reusable attribute slot for pending wire-frame handoff from `try_handle_sync` to `handle`.
pub(crate) struct PendingWireSlot {
    /// Optional pending short-circuit response kind to emit asynchronously.
    pub(crate) pending: Option<PendingWireKind>,
}

/// Shared immutable compiled state backing [`AcceptPatchEngine`].
pub(crate) struct AcceptPatchEngineInner {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Index 0 is the global default policy; indices `1..` are per-path override policies.
    pub(crate) policies: Box<[CompiledAcceptPatchPolicy]>,
    /// Linear small-set exact-path overrides (`<= EXACT_LINEAR_THRESHOLD`).
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path override map when exact rules exceed [`EXACT_LINEAR_THRESHOLD`].
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 256-bit mixed prefilter mask for exact-path overrides.
    pub(crate) exact_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root exact-path overrides.
    pub(crate) exact_rule_min_len: usize,
    /// Maximum normalized length across non-root exact-path overrides.
    pub(crate) exact_rule_max_len: usize,
    /// Whether exact-path overrides contain root `"/"`.
    pub(crate) exact_rule_has_root: bool,
    /// Segment-bounded prefix overrides sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit prefix prefilter mask for `prefix_rules`.
    pub(crate) prefix_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_rules`.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether `prefix_rules` contains a root `"/"` rule.
    pub(crate) prefix_rule_has_root: bool,
    /// Whether missing `Content-Type` fails enforced `PATCH`/`POST` validation.
    pub(crate) require_content_type: bool,
    /// Response header advertisement trigger mode.
    pub(crate) advertise_mode: AcceptPatchAdvertiseMode,
    /// Whether response header stamping overwrites existing values.
    pub(crate) overwrite_existing: bool,
    /// Whether `X-Accept-Patch-Action` diagnostic header is emitted.
    pub(crate) emit_diagnostic_header: bool,
    /// Frozen `Content-Type` for HTTP/2 and HTTP/3 `415` fallback responses.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen response body bytes for HTTP/2 and HTTP/3 `415` fallback responses.
    pub(crate) reject_body: Box<[u8]>,
    /// Exact excluded normalized paths.
    pub(crate) excluded_paths: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask for `excluded_paths`.
    pub(crate) exclude_exact_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_paths`.
    pub(crate) exclude_exact_min_len: usize,
    /// Maximum normalized length across non-root `excluded_paths`.
    pub(crate) exclude_exact_max_len: usize,
    /// Whether `excluded_paths` contains root `"/"`.
    pub(crate) exclude_exact_has_root: bool,
    /// Segment-bounded excluded normalized prefixes.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// 256-bit prefix prefilter mask for `excluded_prefixes`.
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_prefixes`.
    pub(crate) exclude_prefix_min_len: usize,
    /// Whether `excluded_prefixes` contains a root `"/"` exclusion.
    pub(crate) exclude_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[AcceptPatchTelemetryStripe; TELEMETRY_STRIPES]>,
}
