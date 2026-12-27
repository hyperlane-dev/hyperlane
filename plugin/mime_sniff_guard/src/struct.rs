use super::*;

/// Per-path enforcement overrides compiled into [`MimeSniffGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MimeSniffPathRule {
    /// Diagnostic rule name stored in [`MimeSniffGuardSummary`].
    pub(crate) name: String,
    /// Normalized exact path or segment-bounded prefix starting with `'/'`.
    pub(crate) pattern: String,
    /// Exact or segment-bounded prefix matching strategy.
    #[get(type(copy))]
    pub(crate) match_kind: MimeSniffPathMatch,
    /// When `true`, bypasses all request and response MIME-sniffing checks on matching paths.
    #[get(type(copy))]
    pub(crate) bypass: bool,
    /// Optional override controlling whether `X-Content-Type-Options: nosniff` is stamped.
    #[get(type(copy))]
    pub(crate) emit_nosniff: Option<bool>,
    /// Optional override controlling whether polyglot uploads are blocked.
    #[get(type(copy))]
    pub(crate) block_polyglot_uploads: Option<bool>,
    /// Optional override controlling whether executable uploads are blocked.
    #[get(type(copy))]
    pub(crate) block_executable_uploads: Option<bool>,
    /// Optional override controlling whether response bodies are verified against declared `Content-Type`.
    #[get(type(copy))]
    pub(crate) verify_response_mime: Option<bool>,
    /// Optional override enabling non-blocking `monitor_only` mode on matching paths.
    #[get(type(copy))]
    pub(crate) monitor_only: Option<bool>,
}

/// Declarative configuration compiled into an immutable zero-allocation [`MimeSniffGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MimeSniffGuardConfig {
    /// Master switch enabling or disabling middleware evaluation.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// When `true`, stamps `X-Content-Type-Options: nosniff` on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_nosniff: bool,
    /// When `true`, overwrites an existing `X-Content-Type-Options` header with `nosniff`.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// When `true` and `overwrite_existing` is `false`, preserves any existing `X-Content-Type-Options` header.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
    /// When `true`, inspects request upload bodies against declared `Content-Type` to block polyglot and MIME-confusion attacks.
    #[get(type(copy))]
    pub(crate) block_polyglot_uploads: bool,
    /// When `true`, rejects uploaded `ELF`, `Mach-O`, `PE`, and `WASM` executables with `415 Unsupported Media Type`.
    #[get(type(copy))]
    pub(crate) block_executable_uploads: bool,
    /// When `true`, verifies outgoing response bodies against declared `Content-Type` and records mismatches.
    #[get(type(copy))]
    pub(crate) verify_response_mime: bool,
    /// Maximum leading payload bytes inspected for magic-byte and embedded polyglot signatures (default `512`).
    #[get(type(copy))]
    pub(crate) max_inspect_bytes: usize,
    /// Non-blocking audit mode recording telemetry and summaries without rejecting uploads or mutating `nosniff`.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Emits `X-Mime-Sniff-Action` diagnostic response header when `true`.
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
    /// Exact normalized request paths bypassed completely.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed completely.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Segment-bounded per-path policy overrides evaluated exact-first, then longest-prefix.
    pub(crate) path_rules: Vec<MimeSniffPathRule>,
}

/// Per-request evaluation summary stored in [`Context`] attributes under [`ATTR_MIME_SNIFF_SUMMARY`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct MimeSniffGuardSummary {
    /// Final evaluation outcome.
    #[get(type(copy))]
    pub(crate) outcome: MimeSniffGuardOutcome,
    /// Magic-byte content kind detected from the inspected request or response payload.
    #[get(type(copy))]
    pub(crate) detected_kind: DetectedMimeKind,
    /// Name of the matched rule (`"default"` or path rule name), or empty when bypassed early.
    pub(crate) rule_name: String,
    /// `true` when an embedded HTML/SVG polyglot signature was detected inside a binary payload.
    #[get(type(copy))]
    pub(crate) polyglot_detected: bool,
    /// `true` when `X-Content-Type-Options: nosniff` was written onto the response.
    #[get(type(copy))]
    pub(crate) nosniff_stamped: bool,
}

/// Aggregated lock-free telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct MimeSniffGuardMetricsSnapshot {
    /// Total requests evaluated by [`MimeSniffGuardEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total upload requests inspected and allowed cleanly.
    #[get(type(copy))]
    pub(crate) uploads_allowed: u64,
    /// Total upload requests blocked with `415` due to polyglot/HTML-in-media/SVG-script payloads.
    #[get(type(copy))]
    pub(crate) blocked_polyglot: u64,
    /// Total upload requests blocked with `415` due to executable payloads (`ELF`/`Mach-O`/`PE`/`WASM`).
    #[get(type(copy))]
    pub(crate) blocked_executable: u64,
    /// Total upload requests blocked with `415` due to declared-vs-detected MIME mismatch.
    #[get(type(copy))]
    pub(crate) blocked_mime_mismatch: u64,
    /// Total violations observed in `monitor_only` mode without blocking.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total responses stamped with `X-Content-Type-Options: nosniff`.
    #[get(type(copy))]
    pub(crate) nosniff_stamped: u64,
    /// Total outgoing responses flagged by `verify_response_mime`.
    #[get(type(copy))]
    pub(crate) response_mime_mismatches: u64,
    /// Total requests bypassed via disabled policy, exclusion rule, or bypass path rule.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Thread-safe cloneable handle to a compiled zero-allocation MIME-sniffing and polyglot guard engine.
#[derive(Clone)]
pub struct MimeSniffGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<MimeSniffGuardEngineInner>,
}

/// Process-wide lifecycle controller, standalone detector, and [`Context`] facade for `hyperlane-plugin-mime-sniff-guard`.
pub struct MimeSniffGuardPlugin;

/// Opt-in request middleware [`ServerHook`] automatically registered at priority `-154`.
#[derive(Clone, Default)]
#[request_middleware(-154)]
pub struct MimeSniffGuardRequestHook {
    /// Deferred frozen HTTP/1.1 `415` wire buffer staged by `try_handle_sync` when blocking an upload.
    pub(crate) reject_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] automatically registered at priority `-12`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-12)]
pub struct MimeSniffGuardResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct MimeSniffTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Allowed uploads.
    pub(crate) uploads_allowed: AtomicU64,
    /// Blocked polyglot uploads.
    pub(crate) blocked_polyglot: AtomicU64,
    /// Blocked executable uploads.
    pub(crate) blocked_executable: AtomicU64,
    /// Blocked MIME mismatch uploads.
    pub(crate) blocked_mime_mismatch: AtomicU64,
    /// Monitored violations.
    pub(crate) monitored: AtomicU64,
    /// Responses stamped with `nosniff`.
    pub(crate) nosniff_stamped: AtomicU64,
    /// Response MIME mismatches detected.
    pub(crate) response_mime_mismatches: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
}

/// Precompiled immutable policy bundle resolved per request path.
pub(crate) struct CompiledMimeSniffPolicy {
    /// Diagnostic rule label.
    pub(crate) name: Box<str>,
    /// When `true`, bypasses all inspection and header stamping.
    pub(crate) bypass: bool,
    /// Whether `X-Content-Type-Options: nosniff` is stamped on responses.
    pub(crate) emit_nosniff: bool,
    /// Whether polyglot uploads are blocked.
    pub(crate) block_polyglot_uploads: bool,
    /// Whether executable uploads are blocked.
    pub(crate) block_executable_uploads: bool,
    /// Whether response bodies are verified against declared `Content-Type`.
    pub(crate) verify_response_mime: bool,
    /// Non-blocking audit mode switch.
    pub(crate) monitor_only: bool,
}

/// Compiled segment-bounded prefix rule sorted longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix bytes without trailing slash (except `"/"`).
    pub(crate) prefix: Box<[u8]>,
    /// Index into `MimeSniffGuardEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Keep-alive reusable attribute slot carrying a deferred frozen HTTP/1.1 `415` wire buffer.
#[derive(Clone)]
pub(crate) struct PendingRejectSlot {
    /// Pending frozen HTTP/1.1 `415` wire buffer, if any.
    pub(crate) wire: Option<Arc<[u8]>>,
}

/// Shared immutable compiled state backing [`MimeSniffGuardEngine`].
pub(crate) struct MimeSniffGuardEngineInner {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Index 0 is the global default policy; indices `1..` are per-path override policies.
    pub(crate) policies: Box<[CompiledMimeSniffPolicy]>,
    /// Linear small-set exact-path overrides (`<= SMALL_RULE_LINEAR_THRESHOLD`).
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path override map when exact rules exceed [`SMALL_RULE_LINEAR_THRESHOLD`].
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// 256-bit mixed prefilter mask for exact-path overrides.
    pub(crate) exact_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root exact-path overrides.
    pub(crate) exact_rule_min_len: usize,
    /// Whether exact-path overrides contain root `"/"`.
    pub(crate) exact_rule_has_root: bool,
    /// Segment-bounded prefix overrides sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit mixed prefilter mask for `prefix_rules`.
    pub(crate) prefix_rule_mask: [u64; 4],
    /// Minimum normalized length across non-root `prefix_rules`.
    pub(crate) prefix_rule_min_len: usize,
    /// Whether `prefix_rules` contains a root `"/"` rule.
    pub(crate) prefix_rule_has_root: bool,
    /// Exact excluded normalized paths.
    pub(crate) excluded_paths: Box<[Box<str>]>,
    /// 256-bit mixed prefilter mask for `excluded_paths`.
    pub(crate) exclude_exact_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_paths`.
    pub(crate) exclude_exact_min_len: usize,
    /// Whether `excluded_paths` contains root `"/"`.
    pub(crate) exclude_exact_has_root: bool,
    /// Segment-bounded excluded normalized prefixes.
    pub(crate) excluded_prefixes: Box<[Box<[u8]>]>,
    /// 256-bit mixed prefilter mask for `excluded_prefixes`.
    pub(crate) exclude_prefix_mask: [u64; 4],
    /// Minimum normalized length across non-root `excluded_prefixes`.
    pub(crate) exclude_prefix_min_len: usize,
    /// Whether `excluded_prefixes` contains root `"/"`.
    pub(crate) exclude_prefix_has_root: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Whether an existing `X-Content-Type-Options` header is overwritten.
    pub(crate) overwrite_existing: bool,
    /// Whether an existing `X-Content-Type-Options` header is preserved when not overwriting.
    pub(crate) skip_if_present: bool,
    /// Maximum leading payload bytes inspected.
    pub(crate) max_inspect_bytes: usize,
    /// Whether `X-Mime-Sniff-Action` diagnostic response header is emitted.
    pub(crate) emit_diagnostic_headers: bool,
    /// Frozen HTTP/1.1 `415` wire frames `(full, head)` for polyglot rejections.
    pub(crate) wire_415_polyglot: FrozenWirePair,
    /// Frozen HTTP/1.1 `415` wire frames `(full, head)` for executable rejections.
    pub(crate) wire_415_executable: FrozenWirePair,
    /// Frozen HTTP/1.1 `415` wire frames `(full, head)` for MIME mismatch rejections.
    pub(crate) wire_415_mismatch: FrozenWirePair,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[MimeSniffTelemetryStripe; TELEMETRY_STRIPES]>,
}
