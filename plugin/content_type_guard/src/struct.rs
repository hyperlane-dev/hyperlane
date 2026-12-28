use super::*;

/// Declarative RFC 9110 `Content-Type` enforcement and `X-Content-Type-Options: nosniff` policy.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ContentTypeGuardPolicy {
    /// Permitted MIME media-type patterns (`type/subtype` or `type/*`). Empty permits any non-denied valid media type.
    pub(crate) allowed_types: Vec<String>,
    /// Explicitly denied MIME media-type patterns (`type/subtype` or `type/*`), evaluated before `allowed_types`.
    pub(crate) denied_types: Vec<String>,
    /// Optional required lowercase charset parameter (for example `"utf-8"`).
    pub(crate) required_charset: Option<String>,
    /// Bitmask of HTTP methods subject to request `Content-Type` enforcement (defaults to [`METHOD_MASK_BODY_BEARING`]).
    #[get(type(copy))]
    pub(crate) enforced_methods: u16,
    /// When `true`, allows enforced-method requests with an empty body and absent/zero `Content-Length` to omit `Content-Type`.
    #[get(type(copy))]
    pub(crate) allow_empty_body: bool,
    /// When `true`, rejects syntactically malformed or oversized `Content-Type` headers with `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) reject_malformed: bool,
    /// When `true`, emits `Accept-Post` (and `Accept-Patch` when `PATCH` is enforced) on `415` responses.
    #[get(type(copy))]
    pub(crate) emit_accept_post: bool,
    /// When `true`, emits `X-Content-Type-Options: nosniff` on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_nosniff: bool,
    /// Optional fallback `Content-Type` header emitted on responses lacking `Content-Type`.
    pub(crate) default_response_content_type: Option<String>,
}

/// Path-scoped override mapping an exact path or segment-bounded prefix to a [`ContentTypeGuardPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ContentTypeGuardPathRule {
    /// Normalized path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: ContentTypeGuardPathMatch,
    /// Content-Type guard policy applied when this rule matches.
    pub(crate) policy: ContentTypeGuardPolicy,
}

/// Top-level declarative configuration compiled into an immutable [`ContentTypeGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ContentTypeGuardConfig {
    /// Fallback policy applied when no exact or prefix path override matches.
    pub(crate) default_policy: ContentTypeGuardPolicy,
    /// Ordered exact and segment-bounded prefix path override rules.
    pub(crate) rules: Vec<ContentTypeGuardPathRule>,
    /// When `true`, skips overwriting `X-Content-Type-Options` or `Content-Type` headers already present on responses.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
}

/// Parsed RFC 9110 `Content-Type` media type and extracted parameter metadata.
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ParsedMediaType {
    /// Normalized lowercase `type/subtype` media-type string.
    pub(crate) media_type: String,
    /// Normalized lowercase primary type before `/`.
    pub(crate) kind: String,
    /// Normalized lowercase subtype after `/`.
    pub(crate) subtype: String,
    /// Optional normalized lowercase `charset` parameter value.
    pub(crate) charset: Option<String>,
    /// Optional `boundary` parameter value (preserving original case).
    pub(crate) boundary: Option<String>,
}

/// Request evaluation decision metadata exposed via [`ContentTypeGuardPlugin::get_decision`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct ContentTypeGuardDecision {
    /// Classification of the guard decision (`Allowed`, `Bypassed`, or `Rejected*`).
    #[get(type(copy))]
    pub(crate) outcome: ContentTypeGuardOutcome,
    /// Normalized lowercase `type/subtype` parsed from the request `Content-Type`, if valid.
    pub(crate) media_type: Option<String>,
    /// Normalized lowercase `charset` parameter parsed from the request `Content-Type`, if present.
    pub(crate) charset: Option<String>,
    /// Whether a path override rule matched rather than the default policy.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
    /// Whether `X-Content-Type-Options: nosniff` is active for this request's policy.
    #[get(type(copy))]
    pub(crate) nosniff_enabled: bool,
}

/// Point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct ContentTypeGuardMetricsSnapshot {
    /// Total requests evaluated by the request hook or [`ContentTypeGuardEngine::evaluate_request`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total requests allowed after passing media-type and charset validation.
    #[get(type(copy))]
    pub(crate) requests_allowed: u64,
    /// Total requests bypassed (unenforced method, empty body, or pass-through policy).
    #[get(type(copy))]
    pub(crate) requests_bypassed: u64,
    /// Total requests rejected with HTTP `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) rejected_415_total: u64,
    /// Total rejections caused by a missing `Content-Type` header.
    #[get(type(copy))]
    pub(crate) rejected_missing: u64,
    /// Total rejections caused by a malformed or oversized `Content-Type` header.
    #[get(type(copy))]
    pub(crate) rejected_malformed: u64,
    /// Total rejections caused by a denied or non-allowlisted media type.
    #[get(type(copy))]
    pub(crate) rejected_media_type: u64,
    /// Total rejections caused by a missing or mismatched required charset.
    #[get(type(copy))]
    pub(crate) rejected_charset: u64,
    /// Total `X-Content-Type-Options: nosniff` headers injected on responses.
    #[get(type(copy))]
    pub(crate) nosniff_injected: u64,
    /// Total fallback `Content-Type` headers injected on responses.
    #[get(type(copy))]
    pub(crate) default_ct_injected: u64,
    /// Total `Accept-Post` / `Accept-Patch` hint headers injected on `415` responses.
    #[get(type(copy))]
    pub(crate) accept_post_injected: u64,
}

/// Thread-safe cloneable handle to a compiled RFC 9110 `Content-Type` guard middleware engine.
#[derive(Clone)]
pub struct ContentTypeGuardEngine {
    /// Shared immutable compiled policy tables, frozen `415` wire frames, and striped telemetry.
    pub(crate) inner: Arc<ContentTypeGuardEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-content-type-guard`.
pub struct ContentTypeGuardPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-136`.
#[request_middleware(-136)]
pub struct ContentTypeGuardRequestHook {
    /// Deferred frozen HTTP/1.x `415 Unsupported Media Type` wire payload to flush asynchronously.
    pub(crate) reject_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] registered at priority `-30`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-30)]
pub struct ContentTypeGuardResponseHook;

/// Borrowed zero-allocation view of a parsed RFC 9110 `Content-Type` backed by a 256-byte stack buffer.
pub(crate) struct BorrowedMediaType<'a> {
    /// Normalized lowercase `type/subtype` slice.
    pub(crate) media_type: &'a str,
    /// Normalized lowercase primary type slice before `/`.
    pub(crate) kind: &'a str,
    /// Normalized lowercase subtype slice after `/`.
    pub(crate) subtype: &'a str,
    /// Optional normalized lowercase `charset` slice.
    pub(crate) charset: Option<&'a str>,
    /// Optional `boundary` slice preserving original case.
    pub(crate) boundary: Option<&'a str>,
}

/// Lightweight matched decision slot stored inside [`Context`] with zero allocation on common paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct GuardContextSlot {
    /// Index into `ContentTypeGuardEngineInner::policies` (`0` = default, `1..` = overrides).
    pub(crate) policy_idx: usize,
    /// Whether this match came from a path override rule.
    pub(crate) matched_override: bool,
    /// Evaluation outcome for this request.
    pub(crate) outcome: ContentTypeGuardOutcome,
    /// Optional index into `CompiledPolicy::allowed_types` for zero-alloc `media_type` reconstruction.
    pub(crate) allowed_type_idx: Option<usize>,
    /// Optional owned `media_type` when matched outside a static `allowed_types` entry.
    pub(crate) owned_media_type: Option<Box<str>>,
    /// Optional owned `charset` when different from the policy's static `required_charset`.
    pub(crate) owned_charset: Option<Box<str>>,
    /// Whether `charset` equals the policy's `required_charset` (avoids cloning on strict matches).
    pub(crate) matched_required_charset: bool,
}

/// Precompiled lowercase media-type matcher supporting exact `type/subtype` and wildcard `type/*`.
pub(crate) struct CompiledMediaPattern {
    /// Normalized lowercase `type/subtype` or `type/*` pattern.
    pub(crate) full: Box<str>,
    /// Lowercase primary type before `/`.
    pub(crate) kind: Box<str>,
    /// Lowercase subtype after `/` (`None` when wildcard `*`).
    pub(crate) subtype: Option<Box<str>>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct ContentTypeGuardTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total requests evaluated and allowed (coalesces 2 hot-path atomics into 1).
    pub(crate) evaluated_and_allowed: AtomicU64,
    /// Total requests allowed.
    pub(crate) requests_allowed: AtomicU64,
    /// Total requests bypassed.
    pub(crate) requests_bypassed: AtomicU64,
    /// Total `415` rejections.
    pub(crate) rejected_415_total: AtomicU64,
    /// Total missing-header rejections.
    pub(crate) rejected_missing: AtomicU64,
    /// Total malformed-header rejections.
    pub(crate) rejected_malformed: AtomicU64,
    /// Total unsupported-media-type rejections.
    pub(crate) rejected_media_type: AtomicU64,
    /// Total charset rejections.
    pub(crate) rejected_charset: AtomicU64,
    /// Total `nosniff` headers injected.
    pub(crate) nosniff_injected: AtomicU64,
    /// Total default `Content-Type` headers injected.
    pub(crate) default_ct_injected: AtomicU64,
    /// Total `Accept-Post`/`Accept-Patch` headers injected.
    pub(crate) accept_post_injected: AtomicU64,
}

/// Precompiled immutable policy holding frozen `415` wire frames and reusable `Context` attribute slots.
pub(crate) struct CompiledPolicy {
    /// Compiled allowed media-type patterns (empty allows any valid non-denied type).
    pub(crate) allowed_types: Box<[CompiledMediaPattern]>,
    /// Compiled denied media-type patterns (checked first).
    pub(crate) denied_types: Box<[CompiledMediaPattern]>,
    /// Optional required lowercase charset value.
    pub(crate) required_charset: Option<Box<str>>,
    /// Bitmask of enforced HTTP methods.
    pub(crate) enforced_methods: u16,
    /// Whether empty-body requests may omit `Content-Type`.
    pub(crate) allow_empty_body: bool,
    /// Whether malformed `Content-Type` headers trigger `415`.
    pub(crate) reject_malformed: bool,
    /// Whether `X-Content-Type-Options: nosniff` is emitted on responses.
    pub(crate) emit_nosniff: bool,
    /// Optional fallback response `Content-Type` header value.
    pub(crate) default_response_content_type: Option<Box<str>>,
    /// Pre-formatted comma-separated `Accept-Post`/`Accept-Patch` hint value, if non-empty.
    pub(crate) accept_hint_value: Option<Box<str>>,
    /// Whether `Accept-Patch` is also emitted alongside `Accept-Post` (`PATCH` in `enforced_methods`).
    pub(crate) include_accept_patch: bool,
    /// Pre-serialized frozen HTTP/1.1 `415` wire response with JSON body.
    pub(crate) wire_415_full: Arc<[u8]>,
    /// Pre-serialized frozen HTTP/1.1 `415` wire response for `HEAD` (no body).
    pub(crate) wire_415_head: Arc<[u8]>,
    /// Pre-allocated `Context` attribute slot for bypassed requests (zero per-request allocation).
    pub(crate) bypassed_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for missing-header `415` rejections (zero per-request allocation).
    pub(crate) missing_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slot for malformed-header `415` rejections (zero per-request allocation).
    pub(crate) malformed_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slots for exact `allowed_types[i]` matches with no extra charset allocation.
    pub(crate) allowed_slot_attrs: Box<[ArcAnySendSync]>,
    /// Pre-allocated `Context` attribute slots for exact `allowed_types[i]` matches satisfying `required_charset`.
    pub(crate) allowed_charset_slot_attrs: Box<[ArcAnySendSync]>,
    /// Pre-allocated `Context` attribute slots for exact `allowed_types[i]` + `charset=utf-8` when no charset is required.
    pub(crate) allowed_utf8_slot_attrs: Box<[ArcAnySendSync]>,
    /// Precomputed canonical `<type/subtype>; charset=<cs>` fast-match strings paired with `allowed_types`.
    pub(crate) allowed_charset_fast: Box<[Box<str>]>,
    /// Precomputed compact `<type/subtype>;charset=<cs>` fast-match strings paired with `allowed_types`.
    pub(crate) allowed_charset_compact_fast: Box<[Box<str>]>,
}

/// Precompiled segment-bounded prefix override ordered longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `ContentTypeGuardEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`ContentTypeGuardEngine`].
pub(crate) struct ContentTypeGuardEngineInner {
    /// Compiled policies (`policies[0]` is default; `policies[1..]` are path overrides).
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// `O(1)` exact-path lookup mapping normalized path -> policy index.
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// Optional exact-path policy index for `"/"`.
    pub(crate) exact_root_idx: Option<usize>,
    /// 256-bit second-byte prefilter mask for non-root exact rules.
    pub(crate) exact_mask: [u64; 4],
    /// 64-bit length mask for non-root exact rules (`len < 64`).
    pub(crate) exact_len_mask: u64,
    /// Whether any non-root exact rule has length `>= 64`.
    pub(crate) exact_has_long: bool,
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// Optional root `"/"` prefix rule index.
    pub(crate) prefix_has_root: bool,
    /// 256-bit second-byte prefilter mask for non-root prefix rules.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root prefix rules.
    pub(crate) prefix_min_len: usize,
    /// Fast flag skipping exact-map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Whether existing response headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[ContentTypeGuardTelemetryStripe; TELEMETRY_STRIPES]>,
}
