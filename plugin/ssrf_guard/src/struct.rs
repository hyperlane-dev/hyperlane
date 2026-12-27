use super::*;

/// Declarative OWASP SSRF and cloud metadata protection policy.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SsrfGuardPolicy {
    /// Master enable switch; when `false`, requests bypass inspection transparently.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// When `true`, records telemetry and `Monitored` summaries without rejecting requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// HTTP status emitted when blocking an SSRF payload (`400 Bad Request` or `403 Forbidden`).
    #[get(type(copy))]
    pub(crate) reject_status: SsrfGuardRejectStatus,
    /// Bitmask of HTTP methods inspected by this policy (defaults to [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) enforced_methods: u16,
    /// When `true`, permits both `http:` and `https:`; when `false`, restricts targets to `https:` only.
    #[get(type(copy))]
    pub(crate) allow_http: bool,
    /// When `true`, permits RFC 1918, RFC 6598 CGNAT, IPv6 ULA (`fc00::/7`), and `*.internal` targets.
    #[get(type(copy))]
    pub(crate) allow_private_ips: bool,
    /// When `true`, permits loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`) targets.
    #[get(type(copy))]
    pub(crate) allow_loopback: bool,
    /// When `true`, blocks AWS/GCP/Azure/Alibaba/Tencent cloud instance metadata IPs and hostnames.
    #[get(type(copy))]
    pub(crate) block_cloud_metadata: bool,
    /// When `true`, blocks URLs containing `@` userinfo credentials/spoofing in the authority component.
    #[get(type(copy))]
    pub(crate) block_userinfo: bool,
    /// Maximum permitted target URL length in bytes (`1..=MAX_CONFIGURABLE_URL_LENGTH`).
    #[get(type(copy))]
    pub(crate) max_url_length: usize,
    /// Optional port allowlist (empty allows any valid port `1..=65535`; e.g., `[80, 443]`).
    pub(crate) allowed_ports: Vec<u16>,
    /// Optional host allowlist supporting exact (`"api.example.com"`) and wildcard (`"*.example.com"`) entries.
    pub(crate) allowed_hosts: Vec<String>,
    /// Explicit host denylist supporting exact and wildcard (`"*.evil.test"`) entries.
    pub(crate) blocked_hosts: Vec<String>,
    /// Query parameter names inspected for target URLs on incoming requests.
    pub(crate) query_params: Vec<String>,
    /// Request header names (lowercased) inspected for target URLs on incoming requests.
    pub(crate) header_names: Vec<String>,
    /// When `true`, emits the diagnostic `X-SSRF-Guard` response header (`allow`/`monitor`/`block`/`bypass`).
    #[get(type(copy))]
    pub(crate) emit_guard_header: bool,
}

/// Path-scoped override mapping an exact path or segment-bounded prefix to an [`SsrfGuardPolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SsrfGuardPathRule {
    /// Normalized path or segment-bounded prefix starting with `/`.
    pub(crate) pattern: String,
    /// Path matching mode (`Exact` or segment-bounded `Prefix`).
    #[get(type(copy))]
    pub(crate) match_kind: SsrfGuardPathMatch,
    /// SSRF guard policy applied when this rule matches.
    pub(crate) policy: SsrfGuardPolicy,
}

/// Top-level declarative configuration compiled into an immutable [`SsrfGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SsrfGuardConfig {
    /// Fallback policy applied when no exact or prefix path override matches.
    pub(crate) default_policy: SsrfGuardPolicy,
    /// Ordered exact and segment-bounded prefix path override rules.
    pub(crate) rules: Vec<SsrfGuardPathRule>,
    /// Exact paths bypassed without SSRF inspection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed without SSRF inspection.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, preserves an already present `X-SSRF-Guard` header on outgoing responses.
    #[get(type(copy))]
    pub(crate) skip_if_present: bool,
}

/// Standalone URL validation result returned by [`SsrfGuardConfig::validate_target_url`] and [`SsrfGuardEngine::inspect_url`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SsrfGuardInspection {
    /// `true` when the target URL passed every configured OWASP SSRF rule.
    #[get(type(copy))]
    pub(crate) allowed: bool,
    /// First detected SSRF threat when `allowed == false`.
    #[get(type(copy))]
    pub(crate) threat: Option<SsrfGuardThreat>,
    /// Effective target TCP port (explicit or scheme default `80`/`443`), if parsed.
    #[get(type(copy))]
    pub(crate) port: Option<u16>,
    /// `true` when the parsed scheme was `https:`.
    #[get(type(copy))]
    pub(crate) is_https: bool,
}

/// Per-request SSRF evaluation metadata stored in [`Context`] under [`ATTR_SSRF_GUARD_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SsrfGuardSummary {
    /// Classification of the guard decision (`Allowed`, `Monitored`, `Blocked`, or `Bypassed`).
    #[get(type(copy))]
    pub(crate) outcome: SsrfGuardOutcome,
    /// First detected threat when `outcome` is `Blocked` or `Monitored`.
    #[get(type(copy))]
    pub(crate) threat: Option<SsrfGuardThreat>,
    /// Number of URL-bearing query parameters and request headers inspected on this request.
    #[get(type(copy))]
    pub(crate) inspected_targets: usize,
    /// HTTP status code (`400` or `403`) when `outcome == Blocked`.
    #[get(type(copy))]
    pub(crate) reject_status: Option<u16>,
    /// Whether a path override rule matched rather than `default_policy`.
    #[get(type(copy))]
    pub(crate) matched_override: bool,
}

/// Point-in-time telemetry snapshot summed across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SsrfGuardMetricsSnapshot {
    /// Total requests evaluated by the request hook or [`SsrfGuardEngine::evaluate_request`].
    #[get(type(copy))]
    pub(crate) requests_evaluated: u64,
    /// Total individual URL-bearing query/header targets inspected.
    #[get(type(copy))]
    pub(crate) targets_inspected: u64,
    /// Total clean requests allowed through.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests flagged under `monitor_only` audit mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total requests blocked with `400 Bad Request` or `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) blocked_total: u64,
    /// Total requests bypassed (disabled policy, excluded path/prefix, or excluded method).
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total disallowed-scheme detections.
    #[get(type(copy))]
    pub(crate) threat_scheme: u64,
    /// Total userinfo spoofing detections.
    #[get(type(copy))]
    pub(crate) threat_userinfo: u64,
    /// Total CRLF/control/NUL/backslash smuggling detections.
    #[get(type(copy))]
    pub(crate) threat_injection: u64,
    /// Total cloud metadata host/IP detections.
    #[get(type(copy))]
    pub(crate) threat_cloud_metadata: u64,
    /// Total loopback address/hostname detections.
    #[get(type(copy))]
    pub(crate) threat_loopback: u64,
    /// Total link-local address/hostname detections.
    #[get(type(copy))]
    pub(crate) threat_link_local: u64,
    /// Total RFC 1918 / CGNAT / ULA / `.internal` detections.
    #[get(type(copy))]
    pub(crate) threat_private_ip: u64,
    /// Total unspecified, multicast, documentation, or reserved IP detections.
    #[get(type(copy))]
    pub(crate) threat_reserved_ip: u64,
    /// Total `blocked_hosts`, `allowed_hosts`, or `allowed_ports` policy rejections.
    #[get(type(copy))]
    pub(crate) threat_host_or_port: u64,
    /// Total malformed URL or `max_url_length` rejections.
    #[get(type(copy))]
    pub(crate) threat_malformed_or_long: u64,
    /// Total `X-SSRF-Guard` diagnostic response headers injected.
    #[get(type(copy))]
    pub(crate) guard_header_injected: u64,
}

/// Thread-safe cloneable handle to a compiled OWASP SSRF guard engine.
#[derive(Clone)]
pub struct SsrfGuardEngine {
    /// Shared immutable compiled policy tables, frozen wire frames, and striped telemetry.
    pub(crate) inner: Arc<SsrfGuardEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] inspection namespace for `hyperlane-plugin-ssrf-guard`.
pub struct SsrfGuardPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-144`.
#[request_middleware(-144)]
pub struct SsrfGuardRequestHook {
    /// Deferred frozen HTTP/1.1 `400`/`403` wire frame to flush asynchronously.
    pub(crate) pending_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware [`ServerHook`] registered at priority `-22`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-22)]
pub struct SsrfGuardResponseHook;

/// Lightweight summary slot stored inside [`Context`] with keep-alive key-slot reuse.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SsrfGuardContextSlot {
    /// Index into `SsrfGuardEngineInner::policies` (`0` = default, `1..` = overrides).
    pub(crate) policy_idx: usize,
    /// Materialized summary snapshot.
    pub(crate) summary: SsrfGuardSummary,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SsrfGuardTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) requests_evaluated: AtomicU64,
    /// Total URL targets inspected.
    pub(crate) targets_inspected: AtomicU64,
    /// Total clean allowed requests.
    pub(crate) allowed: AtomicU64,
    /// Total audited requests in `monitor_only` mode.
    pub(crate) monitored: AtomicU64,
    /// Total blocked requests.
    pub(crate) blocked_total: AtomicU64,
    /// Total bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Disallowed-scheme detections.
    pub(crate) threat_scheme: AtomicU64,
    /// Userinfo spoofing detections.
    pub(crate) threat_userinfo: AtomicU64,
    /// CRLF/CTL/backslash detections.
    pub(crate) threat_injection: AtomicU64,
    /// Cloud metadata host/IP detections.
    pub(crate) threat_cloud_metadata: AtomicU64,
    /// Loopback detections.
    pub(crate) threat_loopback: AtomicU64,
    /// Link-local detections.
    pub(crate) threat_link_local: AtomicU64,
    /// Private network detections.
    pub(crate) threat_private_ip: AtomicU64,
    /// Reserved/unspecified/multicast detections.
    pub(crate) threat_reserved_ip: AtomicU64,
    /// Host allowlist/denylist or port policy detections.
    pub(crate) threat_host_or_port: AtomicU64,
    /// Malformed or oversized URL detections.
    pub(crate) threat_malformed_or_long: AtomicU64,
    /// Diagnostic `X-SSRF-Guard` headers injected.
    pub(crate) guard_header_injected: AtomicU64,
}

/// Precompiled immutable policy holding frozen HTTP/1.1 rejection wire frames and reusable `Context` slots.
pub(crate) struct CompiledPolicy {
    /// Whether inspection is enabled.
    pub(crate) enabled: bool,
    /// Whether detections are audited without blocking.
    pub(crate) monitor_only: bool,
    /// Rejection HTTP status code (`400` or `403`).
    pub(crate) reject_status: SsrfGuardRejectStatus,
    /// Bitmask of enforced HTTP methods.
    pub(crate) enforced_methods: u16,
    /// Whether plaintext `http:` scheme is permitted.
    pub(crate) allow_http: bool,
    /// Whether RFC 1918 / CGNAT / ULA / `.internal` targets are permitted.
    pub(crate) allow_private_ips: bool,
    /// Whether loopback targets are permitted.
    pub(crate) allow_loopback: bool,
    /// Whether cloud instance metadata endpoints are blocked.
    pub(crate) block_cloud_metadata: bool,
    /// Whether `@` userinfo authority spoofing is blocked.
    pub(crate) block_userinfo: bool,
    /// Maximum permitted target URL length in bytes.
    pub(crate) max_url_length: usize,
    /// Permitted TCP ports (empty allows any valid port).
    pub(crate) allowed_ports: Box<[u16]>,
    /// Exact lowercase allowed hostnames.
    pub(crate) allowed_exact_hosts: Box<[Box<str>]>,
    /// 64-bit length mask prefiltering `allowed_exact_hosts`.
    pub(crate) allowed_exact_len_mask: u64,
    /// Leading-dot lowercase allowed host suffixes (e.g., `".example.com"`).
    pub(crate) allowed_suffix_hosts: Box<[Box<str>]>,
    /// Exact lowercase blocked hostnames.
    pub(crate) blocked_exact_hosts: Box<[Box<str>]>,
    /// 64-bit length mask prefiltering `blocked_exact_hosts`.
    pub(crate) blocked_exact_len_mask: u64,
    /// Leading-dot lowercase blocked host suffixes.
    pub(crate) blocked_suffix_hosts: Box<[Box<str>]>,
    /// Query parameter names inspected for target URLs.
    pub(crate) query_params: Box<[Box<str>]>,
    /// 256-bit first-byte prefilter mask over `query_params`.
    pub(crate) query_param_first_mask: [u64; 4],
    /// 64-bit length prefilter mask over `query_params`.
    pub(crate) query_param_len_mask: u64,
    /// Lowercase request header names inspected for target URLs.
    pub(crate) header_names: Box<[Box<str>]>,
    /// 256-bit first-byte prefilter mask over `header_names`.
    pub(crate) header_name_first_mask: [u64; 4],
    /// 64-bit length prefilter mask over `header_names`.
    pub(crate) header_name_len_mask: u64,
    /// Whether `X-SSRF-Guard` diagnostic header is emitted on responses.
    pub(crate) emit_guard_header: bool,
    /// Frozen HTTP/1.1 `400`/`403` full wire frame with JSON body.
    pub(crate) wire_reject_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `400`/`403` header-only wire frame for `HEAD`.
    pub(crate) wire_reject_head: Arc<[u8]>,
    /// Pre-allocated `Context` attribute slot for bypassed requests.
    pub(crate) bypass_slot_attr: ArcAnySendSync,
    /// Pre-allocated `Context` attribute slots for clean allowed requests (`0..=4` targets).
    pub(crate) allow_target_slots: [ArcAnySendSync; 5],
}

/// Precompiled segment-bounded prefix override ordered longest-prefix first.
pub(crate) struct CompiledPrefixRule {
    /// Normalized prefix string without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Index into `SsrfGuardEngineInner::policies`.
    pub(crate) policy_idx: usize,
}

/// Shared immutable compiled state backing [`SsrfGuardEngine`].
pub(crate) struct SsrfGuardEngineInner {
    /// Compiled policies (`policies[0]` is default; `policies[1..]` are path overrides).
    pub(crate) policies: Box<[CompiledPolicy]>,
    /// `O(1)` exact-path lookup mapping normalized path -> policy index.
    pub(crate) exact_map: HashMapXxHash3_64<Box<str>, usize>,
    /// Optional exact-path override policy index for root `"/"`.
    pub(crate) exact_root_idx: Option<usize>,
    /// 64-bit length mask prefiltering non-root exact path overrides.
    pub(crate) exact_len_mask: u64,
    /// 256-bit second-byte mask prefiltering non-root exact path overrides.
    pub(crate) exact_byte1_mask: [u64; 4],
    /// Segment-bounded prefix rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// Fast flag skipping exact-map lookup when no exact rules exist.
    pub(crate) has_exact: bool,
    /// Fast flag skipping prefix scan when no prefix rules exist.
    pub(crate) has_prefixes: bool,
    /// Minimum prefix length across non-root `prefix_rules`.
    pub(crate) min_prefix_rule_len: usize,
    /// 256-bit prefilter mask over byte index 1 of non-root `prefix_rules`.
    pub(crate) prefix_rule_byte1_mask: [u64; 4],
    /// Whether any prefix rule equals `"/"`.
    pub(crate) has_root_prefix_rule: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Whether `"/"` is an exact excluded path.
    pub(crate) has_root_excluded_exact: bool,
    /// 64-bit length mask prefiltering non-root exact excluded paths.
    pub(crate) excluded_exact_len_mask: u64,
    /// 256-bit second-byte mask prefiltering non-root exact excluded paths.
    pub(crate) excluded_exact_byte1_mask: [u64; 4],
    /// Exact excluded paths bypassed without inspection.
    pub(crate) excluded_exact: Box<[Box<str>]>,
    /// Segment-bounded excluded prefixes bypassed without inspection.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Minimum prefix length across non-root `excluded_prefixes`.
    pub(crate) min_excluded_prefix_len: usize,
    /// 256-bit prefilter mask over byte index 1 of non-root `excluded_prefixes`.
    pub(crate) excluded_prefix_byte1_mask: [u64; 4],
    /// Whether any excluded prefix equals `"/"`.
    pub(crate) has_root_excluded_prefix: bool,
    /// Whether existing `X-SSRF-Guard` response headers skip overwriting.
    pub(crate) skip_if_present: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[SsrfGuardTelemetryStripe; TELEMETRY_STRIPES]>,
}
