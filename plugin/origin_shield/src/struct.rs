use super::*;

/// Per-route policy override controlling verification mode, enforcement action, and header stripping.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OriginShieldRouteRule {
    /// Normalized path or segment-bounded prefix (e.g. `"/healthz"` or `"/api"`).
    pub(crate) path: String,
    /// When `true`, matches `path` and any sub-path delimited by `/`; when `false`, matches exact path only.
    #[get(type(copy))]
    pub(crate) is_prefix: bool,
    /// Verification mode applied to matching requests.
    #[get(type(copy))]
    pub(crate) mode: OriginShieldMode,
    /// Optional enforcement action overriding the global [`OriginShieldConfig::get_action`].
    #[get(type(copy))]
    pub(crate) action: Option<OriginShieldAction>,
    /// Optional secret-header stripping override for matching requests.
    #[get(type(copy))]
    pub(crate) strip_secret_header: Option<bool>,
}

/// Declarative configuration compiled into an immutable [`OriginShieldEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OriginShieldConfig {
    /// Global enable toggle; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Global verification mode (`CidrAndSecret` by default).
    #[get(type(copy))]
    pub(crate) mode: OriginShieldMode,
    /// Global enforcement action when verification fails (`Block` by default).
    #[get(type(copy))]
    pub(crate) action: OriginShieldAction,
    /// Trusted CDN/edge IPv4 and IPv6 CIDR ranges (e.g. `"173.245.48.0/20"`, `"2400:cb00::/32"`).
    pub(crate) trusted_cidrs: Vec<String>,
    /// When `true`, loopback peers (`127.0.0.0/8`, `::1`) pass CIDR verification for local health checks.
    #[get(type(copy))]
    pub(crate) allow_loopback: bool,
    /// Request header name (normalized lowercase) carrying the shared edge secret.
    pub(crate) secret_header: String,
    /// Active primary shared secret for static or HMAC-SHA256 verification.
    pub(crate) primary_secret: Option<String>,
    /// Optional secondary shared secret enabling zero-downtime key rotation.
    pub(crate) secondary_secret: Option<String>,
    /// When `true`, verifies HMAC-SHA256 timestamped tokens in `signature_header` instead of plain static secrets.
    #[get(type(copy))]
    pub(crate) hmac_enabled: bool,
    /// Request header name (normalized lowercase) carrying `t=<unix_secs>,v1=<hex>` HMAC-SHA256 signatures.
    pub(crate) signature_header: String,
    /// Maximum tolerated clock skew in seconds for HMAC-SHA256 timestamps (`300` s default).
    #[get(type(copy))]
    pub(crate) clock_skew_secs: u64,
    /// Per-route policy overrides evaluated by exact match first, then longest segment-bounded prefix.
    pub(crate) route_rules: Vec<OriginShieldRouteRule>,
    /// When `true`, strips `secret_header` and `signature_header` from incoming requests before downstream handlers run.
    #[get(type(copy))]
    pub(crate) strip_secret_header: bool,
    /// Response header names (normalized lowercase) stripped on outgoing responses to hide origin internals.
    pub(crate) strip_origin_server_headers: Vec<String>,
    /// When `true`, emits `X-Origin-Shield: verified|bypass|rejected` on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_shield_status_header: bool,
    /// When `true`, evaluates requests and records telemetry without blocking direct-to-origin traffic.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// HTTP status code emitted on blocked requests (`400..=599`, default `403`).
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on frozen rejection responses.
    pub(crate) reject_content_type: String,
    /// Response body payload emitted on frozen rejection responses.
    pub(crate) reject_body: String,
}

/// Per-request origin-shield verification summary stashed in [`Context`] under [`ORIGIN_SHIELD_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct OriginShieldSummary {
    /// Detailed verification decision for this request.
    #[get(type(copy))]
    pub(crate) decision: OriginShieldDecision,
    /// Canonical diagnostic status label (`verified|bypass|rejected`).
    pub(crate) status_label: String,
    /// Effective verification mode applied after per-route rule resolution.
    #[get(type(copy))]
    pub(crate) applied_mode: OriginShieldMode,
    /// Connecting peer IP address evaluated, if available.
    #[get(type(copy))]
    pub(crate) peer_ip: Option<IpAddr>,
    /// `true` when the peer IP matched a trusted CIDR or permitted loopback address.
    #[get(type(copy))]
    pub(crate) cidr_matched: bool,
    /// `true` when the request presented a valid static secret or HMAC-SHA256 signature.
    #[get(type(copy))]
    pub(crate) secret_matched: bool,
    /// `true` when verification succeeded via the secondary rotation key.
    #[get(type(copy))]
    pub(crate) used_secondary_secret: bool,
    /// `true` when verification used HMAC-SHA256 timestamped signature mode.
    #[get(type(copy))]
    pub(crate) used_hmac: bool,
    /// `true` when the request was blocked with a rejection response.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// `true` when origin shielding was bypassed via disabled state, exempt route, or manual bypass.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Number of sensitive shield headers stripped from the incoming request.
    #[get(type(copy))]
    pub(crate) stripped_request_headers: usize,
    /// Number of internal origin headers stripped from the outgoing response.
    #[get(type(copy))]
    pub(crate) stripped_response_headers: usize,
}

/// Point-in-time aggregated lock-free telemetry snapshot reported by [`OriginShieldEngine::stats`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct OriginShieldStats {
    /// Total requests evaluated by [`OriginShieldEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses processed by [`OriginShieldEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Requests that passed origin-shield verification.
    #[get(type(copy))]
    pub(crate) verified_requests: u64,
    /// Requests whose peer IP matched a trusted edge CIDR.
    #[get(type(copy))]
    pub(crate) verified_cidr: u64,
    /// Requests verified via the primary static secret.
    #[get(type(copy))]
    pub(crate) verified_primary_secret: u64,
    /// Requests verified via the secondary rotation static secret.
    #[get(type(copy))]
    pub(crate) verified_secondary_secret: u64,
    /// Requests verified via HMAC-SHA256 timestamped signatures.
    #[get(type(copy))]
    pub(crate) verified_hmac: u64,
    /// Requests admitted via loopback CIDR exemption.
    #[get(type(copy))]
    pub(crate) verified_loopback: u64,
    /// Requests bypassed because the engine was disabled.
    #[get(type(copy))]
    pub(crate) bypass_disabled: u64,
    /// Requests bypassed by an `Exempt` per-route rule.
    #[get(type(copy))]
    pub(crate) bypass_exempt_route: u64,
    /// Requests bypassed via [`OriginShieldPlugin::bypass_request`].
    #[get(type(copy))]
    pub(crate) bypass_manual: u64,
    /// Requests rejected due to untrusted or missing peer IP CIDR.
    #[get(type(copy))]
    pub(crate) rejected_cidr: u64,
    /// Requests rejected due to missing or mismatched static shared secret.
    #[get(type(copy))]
    pub(crate) rejected_secret: u64,
    /// Requests rejected due to missing, malformed, or invalid HMAC-SHA256 signature.
    #[get(type(copy))]
    pub(crate) rejected_hmac_invalid: u64,
    /// Requests rejected due to HMAC-SHA256 timestamp exceeding `clock_skew_secs`.
    #[get(type(copy))]
    pub(crate) rejected_hmac_expired: u64,
    /// Rejection responses actively blocked and emitted on the wire.
    #[get(type(copy))]
    pub(crate) blocked_responses: u64,
    /// Failed requests allowed through in `TagOnly` mode.
    #[get(type(copy))]
    pub(crate) tagged_only_requests: u64,
    /// Failed requests observed without blocking in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
    /// Total sensitive shield headers stripped from incoming requests.
    #[get(type(copy))]
    pub(crate) stripped_request_headers: u64,
    /// Total internal origin headers stripped from outgoing responses.
    #[get(type(copy))]
    pub(crate) stripped_response_headers: u64,
}

/// Thread-safe cloneable handle to a compiled [`OriginShieldEngine`].
#[derive(Clone)]
pub struct OriginShieldEngine {
    /// Shared immutable compiled CIDR tables, HMAC keys, route policy table, frozen wire frames, and telemetry.
    pub(crate) inner: Arc<OriginShieldEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace for `hyperlane-plugin-origin-shield`.
pub struct OriginShieldPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-169`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-169)]
pub struct OriginShieldRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-76`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-76)]
pub struct OriginShieldResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct OriginShieldTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) total_requests: AtomicU64,
    /// Total finalized responses.
    pub(crate) total_responses: AtomicU64,
    /// Verified requests.
    pub(crate) verified_requests: AtomicU64,
    /// CIDR matches.
    pub(crate) verified_cidr: AtomicU64,
    /// Primary static secret matches.
    pub(crate) verified_primary_secret: AtomicU64,
    /// Secondary rotation static secret matches.
    pub(crate) verified_secondary_secret: AtomicU64,
    /// Valid HMAC-SHA256 matches.
    pub(crate) verified_hmac: AtomicU64,
    /// Loopback CIDR matches.
    pub(crate) verified_loopback: AtomicU64,
    /// Disabled bypass count.
    pub(crate) bypass_disabled: AtomicU64,
    /// Exempt route bypass count.
    pub(crate) bypass_exempt_route: AtomicU64,
    /// Manual bypass count.
    pub(crate) bypass_manual: AtomicU64,
    /// CIDR rejection count.
    pub(crate) rejected_cidr: AtomicU64,
    /// Static secret rejection count.
    pub(crate) rejected_secret: AtomicU64,
    /// Invalid HMAC rejection count.
    pub(crate) rejected_hmac_invalid: AtomicU64,
    /// Expired HMAC rejection count.
    pub(crate) rejected_hmac_expired: AtomicU64,
    /// Actively blocked responses.
    pub(crate) blocked_responses: AtomicU64,
    /// Tag-only violations.
    pub(crate) tagged_only_requests: AtomicU64,
    /// Monitor-only violations.
    pub(crate) monitor_only_violations: AtomicU64,
    /// Stripped request shield headers.
    pub(crate) stripped_request_headers: AtomicU64,
    /// Stripped response internal headers.
    pub(crate) stripped_response_headers: AtomicU64,
}

/// Compiled O(1) DIR-16 IPv4 CIDR allowlist table with sorted `/17`–`/32` buckets.
pub(crate) struct V4Dir16AllowTable {
    /// Fast guard skipping array indexing when no IPv4 CIDRs are configured.
    pub(crate) has_entries: bool,
    /// 65,536-entry `/16` direct lookup table (`0` = miss, `1` = direct hit, `DIR16_INDIRECT_BIT | idx` = bucket).
    pub(crate) tbl16: Box<[u32; DIR16_TABLE_LEN]>,
    /// Disjoint sorted interval buckets for `/17`–`/32` prefixes.
    pub(crate) long_buckets: Box<[Box<[V4Interval]>]>,
}

/// Compiled sorted disjoint binary-search IPv6 CIDR allowlist table.
pub(crate) struct V6AllowTable {
    /// Merged sorted disjoint inclusive IPv6 address intervals.
    pub(crate) intervals: Box<[V6Interval]>,
}

/// Compiled per-route override rule entry.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRouteRule {
    /// Normalized path or prefix string.
    pub(crate) path: String,
    /// Verification mode override.
    pub(crate) mode: OriginShieldMode,
    /// Optional enforcement action override.
    pub(crate) action: Option<OriginShieldAction>,
    /// Optional secret-header stripping override.
    pub(crate) strip_secret_header: Option<bool>,
}

/// Compiled per-route policy table supporting exact lookup and 256-bit prefiltered longest-prefix matching.
pub(crate) struct CompiledRouteTable {
    /// Exact path override rules.
    pub(crate) exact: Box<[CompiledRouteRule]>,
    /// Segment-bounded prefix override rules sorted descending by path length (longest match first).
    pub(crate) prefixes: Box<[CompiledRouteRule]>,
    /// 256-bit prefilter mask keyed by the byte immediately following the leading `/` of each prefix rule.
    pub(crate) prefix_first_byte_mask: [u64; 4],
    /// `true` when the root prefix `"/"` is registered in `prefixes`.
    pub(crate) has_root_prefix: bool,
}

/// Pre-validated components assembled into [`OriginShieldEngineInner`].
pub(crate) struct CompiledOriginParts {
    /// Normalized lowercase secret header name.
    pub(crate) secret_header: String,
    /// Normalized lowercase signature header name.
    pub(crate) signature_header: String,
    /// Validated rejection `Content-Type` header value.
    pub(crate) reject_content_type: String,
    /// Normalized lowercase response headers to scrub.
    pub(crate) strip_origin_server_headers: Vec<String>,
    /// Optional primary secret raw bytes.
    pub(crate) primary_secret: Option<Box<[u8]>>,
    /// Optional secondary secret raw bytes.
    pub(crate) secondary_secret: Option<Box<[u8]>>,
    /// Optional precompiled primary HMAC-SHA256 key.
    pub(crate) primary_hmac: Option<Key>,
    /// Optional precompiled secondary HMAC-SHA256 key.
    pub(crate) secondary_hmac: Option<Key>,
    /// Compiled IPv4 DIR-16 table.
    pub(crate) v4_table: V4Dir16AllowTable,
    /// Compiled IPv6 interval table.
    pub(crate) v6_table: V6AllowTable,
    /// Compiled per-route override table.
    pub(crate) route_table: CompiledRouteTable,
}

/// Immutable compiled internals of [`OriginShieldEngine`].
pub(crate) struct OriginShieldEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Global verification mode.
    pub(crate) mode: OriginShieldMode,
    /// Global enforcement action.
    pub(crate) action: OriginShieldAction,
    /// Compiled O(1) DIR-16 IPv4 allowlist table.
    pub(crate) v4_table: V4Dir16AllowTable,
    /// Compiled sorted binary-search IPv6 allowlist table.
    pub(crate) v6_table: V6AllowTable,
    /// Whether loopback peers (`127.0.0.0/8`, `::1`) pass CIDR verification.
    pub(crate) allow_loopback: bool,
    /// Normalized lowercase secret header name.
    pub(crate) secret_header: String,
    /// Optional primary secret raw bytes.
    pub(crate) primary_secret: Option<Box<[u8]>>,
    /// Optional secondary rotation secret raw bytes.
    pub(crate) secondary_secret: Option<Box<[u8]>>,
    /// Precompiled primary HMAC-SHA256 key.
    pub(crate) primary_hmac: Option<Key>,
    /// Precompiled secondary rotation HMAC-SHA256 key.
    pub(crate) secondary_hmac: Option<Key>,
    /// Whether HMAC-SHA256 timestamped signature verification is enabled.
    pub(crate) hmac_enabled: bool,
    /// Normalized lowercase signature header name.
    pub(crate) signature_header: String,
    /// Maximum allowed HMAC timestamp skew in seconds.
    pub(crate) clock_skew_secs: u64,
    /// Compiled exact and prefix per-route overrides.
    pub(crate) route_table: CompiledRouteTable,
    /// Default setting for stripping secret/signature headers from incoming requests.
    pub(crate) strip_secret_header: bool,
    /// Normalized lowercase response headers to strip on outgoing responses.
    pub(crate) strip_origin_server_headers: Box<[String]>,
    /// Whether to emit `X-Origin-Shield` on outgoing responses.
    pub(crate) emit_shield_status_header: bool,
    /// Whether `monitor_only` dry-run mode is enabled.
    pub(crate) monitor_only: bool,
    /// HTTP status code for blocked requests.
    pub(crate) reject_status: usize,
    /// `Content-Type` header value for blocked responses.
    pub(crate) reject_content_type: String,
    /// Response body bytes for blocked responses.
    pub(crate) reject_body: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 full wire frame for blocked non-`HEAD` requests.
    pub(crate) frozen_h1_full: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 header-only wire frame for blocked `HEAD` requests.
    pub(crate) frozen_h1_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: TelemetryStripeArray,
}
