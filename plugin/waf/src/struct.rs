use super::*;

/// Single signature rule compiled into the Aho-Corasick DFA.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct WafRule {
    /// Stable rule identifier reported in [`WafMatch`].
    pub(crate) id: String,
    /// Case-insensitive substring pattern matched by the DFA.
    pub(crate) pattern: String,
    /// Threat category associated with this rule.
    #[get(type(copy))]
    pub(crate) category: WafCategory,
}

/// Diagnostic details of the first WAF signature that matched a request.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct WafMatch {
    /// Matched rule identifier.
    pub(crate) rule_id: String,
    /// Threat category of the matched rule.
    #[get(type(copy))]
    pub(crate) category: WafCategory,
    /// Request component where the signature matched.
    #[get(type(copy))]
    pub(crate) location: WafLocation,
}

/// Evaluation result returned by [`WafEngine::evaluate`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct WafDecision {
    /// Final enforcement decision (`Allow`, `Exempt`, `Monitor`, or `Block`).
    #[get(type(copy))]
    pub(crate) action: WafAction,
    /// Matched rule metadata when a signature triggered.
    pub(crate) matched: Option<WafMatch>,
}

/// Point-in-time snapshot of [`WafEngine`] lock-free telemetry counters.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct WafMetricsSnapshot {
    /// Total requests inspected by the engine (excluding exempt paths).
    #[get(type(copy))]
    pub(crate) inspected_total: u64,
    /// Total requests rejected in [`WafMode::Block`].
    #[get(type(copy))]
    pub(crate) blocked_total: u64,
    /// Total requests flagged in [`WafMode::Monitor`].
    #[get(type(copy))]
    pub(crate) monitored_total: u64,
    /// Total requests bypassed via exempt paths or prefixes.
    #[get(type(copy))]
    pub(crate) exempt_total: u64,
}

/// User-facing configuration for [`WafEngine`] and [`WafPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct WafConfig {
    /// Active enforcement mode (`Block` by default).
    #[get(type(copy))]
    pub(crate) mode: WafMode,
    /// Enables built-in SQL injection rules.
    #[get(type(copy))]
    pub(crate) enable_sqli: bool,
    /// Enables built-in XSS rules.
    #[get(type(copy))]
    pub(crate) enable_xss: bool,
    /// Enables built-in path traversal / LFI rules.
    #[get(type(copy))]
    pub(crate) enable_path_traversal: bool,
    /// Enables built-in command injection rules.
    #[get(type(copy))]
    pub(crate) enable_cmd_injection: bool,
    /// Enables built-in SSRF / XXE / JNDI rules.
    #[get(type(copy))]
    pub(crate) enable_ssrf_xxe: bool,
    /// Enables built-in scanner `User-Agent` rules.
    #[get(type(copy))]
    pub(crate) enable_scanner_ua: bool,
    /// Enables inspection of request paths.
    #[get(type(copy))]
    pub(crate) inspect_path: bool,
    /// Enables inspection of query keys and values.
    #[get(type(copy))]
    pub(crate) inspect_query: bool,
    /// Enables inspection of request headers.
    #[get(type(copy))]
    pub(crate) inspect_headers: bool,
    /// Enables inspection of request bodies up to `max_body_inspect_bytes`.
    #[get(type(copy))]
    pub(crate) inspect_body: bool,
    /// Maximum prefix of request body bytes scanned (`0` scans the entire body).
    #[get(type(copy))]
    pub(crate) max_body_inspect_bytes: usize,
    /// Exact request paths exempt from WAF inspection.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempt from WAF inspection.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Additional custom rules compiled into the primary payload DFA.
    pub(crate) custom_rules: Vec<WafRule>,
    /// HTTP status code emitted on blocked requests (default `403 Forbidden`).
    #[get(type(copy))]
    pub(crate) reject_status: HttpStatus,
    /// `Content-Type` header emitted on blocked requests.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on blocked requests.
    pub(crate) reject_body: Vec<u8>,
}

/// Compact metadata stored per compiled signature inside [`AhoCorasickDfa`].
#[derive(Clone, Debug)]
pub(crate) struct CompiledRuleMeta {
    /// Stable rule identifier.
    pub(crate) id: String,
    /// Threat category.
    pub(crate) category: WafCategory,
}

/// Alphabet-compressed flat-table Aho-Corasick DFA for zero-allocation `O(n)` multi-pattern matching.
#[derive(Clone, Debug)]
pub(crate) struct AhoCorasickDfa {
    /// `true` when every compiled pattern has length `>= 2`, enabling 2-byte Teddy SIMD skipping.
    pub(crate) use_teddy: bool,
    /// 8-bucket Teddy byte-0 low-nibble mask table (case-folded with `| 0x20`).
    pub(crate) teddy_b0_lo: [u8; 16],
    /// 8-bucket Teddy byte-0 high-nibble mask table (case-folded with `| 0x20`).
    pub(crate) teddy_b0_hi: [u8; 16],
    /// 8-bucket Teddy byte-1 low-nibble mask table (case-folded with `| 0x20`).
    pub(crate) teddy_b1_lo: [u8; 16],
    /// 8-bucket Teddy byte-1 high-nibble mask table (case-folded with `| 0x20`).
    pub(crate) teddy_b1_hi: [u8; 16],
    /// Low-nibble bitmask table for exact 1-byte SIMD root-state fallback when 1-byte patterns exist.
    pub(crate) root_start_lo: [u8; 16],
    /// High-nibble bitmask table for exact 1-byte SIMD root-state fallback when 1-byte patterns exist.
    pub(crate) root_start_hi: [u8; 16],
    /// Case-folded byte-to-equivalence-class lookup table (`0` represents all unused bytes).
    pub(crate) class_map: [u8; 256],
    /// Number of equivalence classes per state row (stride of `transitions`).
    pub(crate) stride: usize,
    /// Flat row-major transition table (`transitions[state * stride + class] -> next_state`).
    pub(crate) transitions: Box<[u32]>,
    /// Matched rule index per state (`NO_MATCH` if non-accepting).
    pub(crate) outputs: Box<[u32]>,
    /// Compiled rule metadata indexed by `outputs[state]`.
    pub(crate) rules: Box<[CompiledRuleMeta]>,
}

/// Single cache-line-aligned per-thread telemetry counter stripe for [`WafMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct WafMetricStripe {
    /// Total inspected requests recorded on this stripe.
    pub(crate) inspected_total: AtomicU64,
    /// Total blocked requests recorded on this stripe.
    pub(crate) blocked_total: AtomicU64,
    /// Total monitored matches recorded on this stripe.
    pub(crate) monitored_total: AtomicU64,
    /// Total exempt requests recorded on this stripe.
    pub(crate) exempt_total: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic telemetry counters for [`WafEngine`].
#[derive(Debug)]
pub(crate) struct WafMetrics {
    /// Per-thread counter stripes summed lazily during [`WafEngine::metrics`].
    pub(crate) stripes: Box<[WafMetricStripe; WAF_METRIC_STRIPES]>,
}

/// Keep-alive reusable attribute slot marking a synchronously staged WAF rejection.
pub(crate) struct WafRejectPending {
    /// Whether a synchronous rejection is pending async wire flush in [`WafHook::handle`].
    pub(crate) pending: bool,
}

/// Precompiled zero-allocation Web Application Firewall engine.
#[derive(Debug)]
pub struct WafEngine {
    /// Cached enforcement mode avoiding repeated config getter lookups.
    pub(crate) mode: WafMode,
    /// Fast boolean skipping all exemption checks when no exemptions are configured.
    pub(crate) has_exemptions: bool,
    /// Whether any exempt path or prefix has length `<= 1` (such as `"/"`).
    pub(crate) has_root_exempt: bool,
    /// Cached path-inspection enablement flag.
    pub(crate) inspect_path: bool,
    /// Cached query-inspection enablement flag.
    pub(crate) inspect_query: bool,
    /// Cached header-inspection enablement flag.
    pub(crate) inspect_headers: bool,
    /// Cached body-inspection enablement flag.
    pub(crate) inspect_body: bool,
    /// Cached `User-Agent` DFA non-empty flag.
    pub(crate) has_ua_dfa: bool,
    /// Cached maximum body bytes scanned per request.
    pub(crate) max_body_inspect_bytes: usize,
    /// 256-bit prefilter mask over byte 1 of all exact exempt paths and exempt prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Primary Aho-Corasick DFA for path, query, header, and body payloads.
    pub(crate) payload_dfa: AhoCorasickDfa,
    /// Dedicated Aho-Corasick DFA for automated scanner `User-Agent` signatures.
    pub(crate) ua_dfa: AhoCorasickDfa,
    /// Lock-free atomic telemetry counters.
    pub(crate) metrics: WafMetrics,
    /// Small linear list of exact exempt paths when hash set is not used.
    pub(crate) exempt_paths_small: Vec<String>,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Optional O(1) hash set of exact exempt paths when count exceeds [`EXEMPT_HASH_THRESHOLD`].
    pub(crate) exempt_path_set: Option<HashSetXxHash3_64<String>>,
    /// Prebuilt frozen HTTP/1.1 rejection wire bytes for zero-allocation blocking.
    pub(crate) prebuilt_reject_wire: Arc<[u8]>,
    /// Retained configuration snapshot.
    pub(crate) config: WafConfig,
}

/// Opt-in process-wide WAF plugin wrapper holding a shared [`WafEngine`].
#[derive(Clone, Debug)]
pub struct WafPlugin {
    /// Shared compiled WAF engine.
    pub(crate) engine: Arc<WafEngine>,
}

/// Opt-in [`ServerHook`] automatically registered at request middleware priority `-103`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-103)]
pub struct WafHook;
