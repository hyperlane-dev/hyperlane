use super::*;

/// Per-route mTLS policy override rule (for example `/healthz` exempt, `/admin/*` pinned fingerprint, `/internal/*` SPIFFE trust-domain).
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct MtlsRouteRule {
    /// Human-readable route rule label recorded in [`MtlsGuardSummary::get_matched_route`].
    pub(crate) name: String,
    /// Normalized `/`-anchored path or segment-bounded prefix pattern.
    pub(crate) pattern: String,
    /// Exact or segment-bounded prefix matching strategy.
    #[get(type(copy))]
    pub(crate) match_kind: MtlsPathMatch,
    /// When `true`, requests matching this route bypass mTLS enforcement completely.
    #[get(type(copy))]
    pub(crate) exempt: bool,
    /// When `true`, requests matching this route require a pinned SHA-256 fingerprint match.
    #[get(type(copy))]
    pub(crate) require_pinned_fingerprint: bool,
    /// Optional route-scoped SHA-256 fingerprint allowlist (overrides global pins when non-empty).
    pub(crate) allowed_fingerprints: Vec<String>,
    /// Optional route-scoped SPIFFE URI allow/prefix rules (overrides global SPIFFE rules when non-empty).
    pub(crate) allowed_spiffe_rules: Vec<String>,
    /// Optional route-scoped Subject CN allowlist (overrides global CN list when non-empty).
    pub(crate) allowed_cns: Vec<String>,
    /// Optional route-scoped Subject OU allowlist (overrides global OU list when non-empty).
    pub(crate) allowed_ous: Vec<String>,
    /// Optional route-scoped Issuer DN allowlist (overrides global Issuer list when non-empty).
    pub(crate) allowed_issuers: Vec<String>,
    /// Optional route-scoped DNS SAN allowlist (overrides global DNS SAN list when non-empty).
    pub(crate) allowed_dns_sans: Vec<String>,
}

/// Declarative enterprise configuration for [`MtlsGuardEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MtlsGuardConfig {
    /// Master enable switch for the plugin.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Enforcement mode (`Block` or `TagOnly`).
    #[get(type(copy))]
    pub(crate) mode: MtlsGuardMode,
    /// When `true`, evaluates all policies and records telemetry/headers without rejecting requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Trusted edge/ingress proxy IP/CIDR list (`IPv4/mask` or `IPv6/mask`) authorized to forward client-cert headers.
    pub(crate) trusted_proxy_cidrs: Vec<String>,
    /// When `true`, rejects or ignores client-cert headers from peers outside `trusted_proxy_cidrs`.
    #[get(type(copy))]
    pub(crate) enforce_trusted_proxy: bool,
    /// When `true`, strips all forwarded client-cert headers from untrusted peers to prevent downstream spoofing.
    #[get(type(copy))]
    pub(crate) strip_untrusted_client_cert_headers: bool,
    /// When `true`, requests without a verified client certificate are rejected (or tagged/monitored).
    #[get(type(copy))]
    pub(crate) require_client_cert: bool,
    /// Enables Envoy/Istio `X-Forwarded-Client-Cert` (`XFCC`) extraction.
    #[get(type(copy))]
    pub(crate) accept_xfcc_header: bool,
    /// Enables Nginx/HAProxy/Cloudflare `X-SSL-Client-*` extraction.
    #[get(type(copy))]
    pub(crate) accept_nginx_ssl_headers: bool,
    /// When `true`, validates `X-SSL-Client-Not-After` against the current UTC Unix clock.
    #[get(type(copy))]
    pub(crate) check_expiration: bool,
    /// Global SHA-256 certificate fingerprint allowlist (64-char or colon-separated hex).
    pub(crate) allowed_fingerprints: Vec<String>,
    /// Global SHA-256 revoked certificate fingerprint blocklist (CRL; always overrides allowlists).
    pub(crate) revoked_fingerprints: Vec<String>,
    /// Global SPIFFE URI allow/prefix rules (`spiffe://<trust-domain>` or `spiffe://<trust-domain>/<workload-path>`).
    pub(crate) allowed_spiffe_rules: Vec<String>,
    /// Global case-insensitive Subject Common Name (`CN`) allowlist.
    pub(crate) allowed_cns: Vec<String>,
    /// Global case-insensitive Subject Organizational Unit (`OU`) allowlist.
    pub(crate) allowed_ous: Vec<String>,
    /// Global case-insensitive Issuer DN allowlist.
    pub(crate) allowed_issuers: Vec<String>,
    /// Global case-insensitive DNS Subject Alternative Name (`DNS` SAN) allowlist.
    pub(crate) allowed_dns_sans: Vec<String>,
    /// Ordered per-route policy overrides (exact rules take precedence over longest-prefix rules).
    pub(crate) route_rules: Vec<MtlsRouteRule>,
    /// Exact `/`-anchored paths excluded from mTLS enforcement.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded `/`-anchored path prefixes excluded from mTLS enforcement.
    pub(crate) excluded_prefixes: Vec<String>,
    /// When `true`, propagates `X-Client-Identity`, `X-Client-Spiffe-Id`, and `X-Mtls-Status` request headers to downstream handlers on verified requests.
    #[get(type(copy))]
    pub(crate) propagate_identity_headers: bool,
    /// When `true`, stamps `X-Mtls-Status` on outgoing HTTP responses.
    #[get(type(copy))]
    pub(crate) emit_status_header: bool,
    /// HTTP status code returned for missing, unverified, expired, malformed, or untrusted-proxy certificates (default `401`).
    #[get(type(copy))]
    pub(crate) unauthenticated_status_code: usize,
    /// HTTP status code returned for revoked certificates or denied SPIFFE/fingerprint/CN/OU/Issuer/SAN policies (default `403`).
    #[get(type(copy))]
    pub(crate) forbidden_status_code: usize,
    /// `Content-Type` header sent on blocked responses.
    pub(crate) reject_content_type: String,
    /// Response body sent on blocked responses.
    pub(crate) reject_body: String,
}

/// Per-request mTLS evaluation summary stored in [`Context`] with keep-alive slot reuse.
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct MtlsGuardSummary {
    /// Final mTLS evaluation decision.
    #[get(type(copy))]
    pub(crate) decision: MtlsGuardDecision,
    /// Header source from which client certificate metadata was extracted.
    #[get(type(copy))]
    pub(crate) cert_source: MtlsCertSource,
    /// Whether the request violated the active mTLS policy.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// Whether `monitor_only` dry-run mode was active.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Whether an active rejection was enforced (not `monitor_only` and not `TagOnly`).
    #[get(type(copy))]
    pub(crate) enforced: bool,
    /// Whether spoofed client-cert headers were stripped from an untrusted peer.
    #[get(type(copy))]
    pub(crate) spoof_stripped: bool,
    /// Matched route rule name, or empty string when the global policy applied.
    pub(crate) matched_route: String,
    /// Normalized lowercase 64-char SHA-256 certificate fingerprint, if extracted.
    pub(crate) fingerprint_hex: String,
    /// Extracted SPIFFE URI (`spiffe://...`), if present.
    pub(crate) spiffe_id: String,
    /// Extracted Subject `CN`, if present.
    pub(crate) subject_cn: String,
    /// Extracted Subject `OU`, if present.
    pub(crate) subject_ou: String,
    /// Extracted Issuer DN, if present.
    pub(crate) issuer_dn: String,
    /// Extracted DNS SAN, if present.
    pub(crate) dns_san: String,
}

/// Aggregated lock-free telemetry snapshot collected across all 32 atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct MtlsGuardStats {
    /// Total requests evaluated by [`MtlsGuardEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests allowed to proceed to downstream handlers.
    #[get(type(copy))]
    pub(crate) allowed_requests: u64,
    /// Requests allowed because the plugin is disabled.
    #[get(type(copy))]
    pub(crate) allowed_disabled: u64,
    /// Requests allowed via global path/prefix exclusions.
    #[get(type(copy))]
    pub(crate) allowed_excluded: u64,
    /// Requests allowed via an exempt [`MtlsRouteRule`].
    #[get(type(copy))]
    pub(crate) allowed_exempt_route: u64,
    /// Requests allowed after passing mTLS certificate verification and policy checks.
    #[get(type(copy))]
    pub(crate) allowed_verified: u64,
    /// Total requests that failed mTLS verification or authorization.
    #[get(type(copy))]
    pub(crate) blocked_requests: u64,
    /// Failed requests actively rejected with `401`/`403`.
    #[get(type(copy))]
    pub(crate) blocked_enforced: u64,
    /// Failed requests observed in `monitor_only` mode without blocking.
    #[get(type(copy))]
    pub(crate) blocked_monitor_only: u64,
    /// Failed requests tagged in `TagOnly` mode without blocking.
    #[get(type(copy))]
    pub(crate) blocked_tagged: u64,
    /// Failures caused by a missing client certificate.
    #[get(type(copy))]
    pub(crate) blocked_missing_cert: u64,
    /// Failures caused by proxy-reported verification failure (`NONE`/`FAILED:...`).
    #[get(type(copy))]
    pub(crate) blocked_verify_failed: u64,
    /// Failures caused by an expired client certificate.
    #[get(type(copy))]
    pub(crate) blocked_expired: u64,
    /// Failures caused by a revoked certificate fingerprint in the CRL blocklist.
    #[get(type(copy))]
    pub(crate) blocked_revoked: u64,
    /// Failures caused by an untrusted peer IP outside `trusted_proxy_cidrs`.
    #[get(type(copy))]
    pub(crate) blocked_untrusted_proxy: u64,
    /// Failures caused by a non-pinned certificate fingerprint.
    #[get(type(copy))]
    pub(crate) blocked_unpinned: u64,
    /// Failures caused by a missing or disallowed SPIFFE URI.
    #[get(type(copy))]
    pub(crate) blocked_spiffe_denied: u64,
    /// Failures caused by a disallowed Subject CN, OU, or Issuer DN.
    #[get(type(copy))]
    pub(crate) blocked_subject_denied: u64,
    /// Failures caused by a disallowed DNS SAN.
    #[get(type(copy))]
    pub(crate) blocked_san_denied: u64,
    /// Failures caused by syntactically malformed XFCC, fingerprint, or expiry headers.
    #[get(type(copy))]
    pub(crate) blocked_malformed: u64,
    /// Count of requests where untrusted client-cert headers were stripped.
    #[get(type(copy))]
    pub(crate) spoofed_headers_stripped: u64,
    /// Count of verified requests where downstream identity headers were propagated.
    #[get(type(copy))]
    pub(crate) identity_headers_propagated: u64,
}

/// Immutable compiled zero-allocation mTLS verification engine.
#[derive(Clone, Debug)]
pub struct MtlsGuardEngine {
    /// Shared immutable compiled state.
    pub(crate) inner: Arc<MtlsGuardEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] helper facade for `hyperlane-plugin-mtls-guard`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MtlsGuardPlugin;

/// Zero-future synchronous request middleware hook (`priority = -170`) enforcing zero-trust mTLS client certificates.
#[request_middleware(-170)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MtlsGuardRequestHook;

/// Zero-future synchronous response middleware hook (`priority = -77`) stamping `X-Mtls-Status` diagnostics.
#[response_middleware(-77)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MtlsGuardResponseHook;

/// 256-bit ASCII byte prefilter bitmask used for O(1) rejection of non-matching paths and SPIFFE URIs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PrefixMask256 {
    /// Four 64-bit bitmask words covering byte values `0..=255`.
    pub(crate) words: [u64; 4],
}

/// Cache-line-aligned atomic telemetry stripe preventing false sharing across worker cores.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct MtlsTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Total requests allowed.
    pub(crate) allowed_requests: AtomicU64,
    /// Requests allowed while disabled.
    pub(crate) allowed_disabled: AtomicU64,
    /// Requests allowed by global exclusion.
    pub(crate) allowed_excluded: AtomicU64,
    /// Requests allowed by an exempt route rule.
    pub(crate) allowed_exempt_route: AtomicU64,
    /// Requests allowed after verification.
    pub(crate) allowed_verified: AtomicU64,
    /// Total failed/blocked evaluations.
    pub(crate) blocked_requests: AtomicU64,
    /// Actively enforced rejections.
    pub(crate) blocked_enforced: AtomicU64,
    /// Dry-run monitor-only observations.
    pub(crate) blocked_monitor_only: AtomicU64,
    /// TagOnly observations.
    pub(crate) blocked_tagged: AtomicU64,
    /// Missing certificate count.
    pub(crate) blocked_missing_cert: AtomicU64,
    /// Proxy verification failure count.
    pub(crate) blocked_verify_failed: AtomicU64,
    /// Expired certificate count.
    pub(crate) blocked_expired: AtomicU64,
    /// Revoked fingerprint count.
    pub(crate) blocked_revoked: AtomicU64,
    /// Untrusted proxy rejection count.
    pub(crate) blocked_untrusted_proxy: AtomicU64,
    /// Unpinned fingerprint count.
    pub(crate) blocked_unpinned: AtomicU64,
    /// SPIFFE authorization failure count.
    pub(crate) blocked_spiffe_denied: AtomicU64,
    /// Subject/Issuer authorization failure count.
    pub(crate) blocked_subject_denied: AtomicU64,
    /// DNS SAN authorization failure count.
    pub(crate) blocked_san_denied: AtomicU64,
    /// Malformed header count.
    pub(crate) blocked_malformed: AtomicU64,
    /// Spoofed header strip count.
    pub(crate) spoofed_headers_stripped: AtomicU64,
    /// Identity header propagation count.
    pub(crate) identity_headers_propagated: AtomicU64,
}

/// Compiled DIR-16 IPv4 and binary-search IPv6 trusted-proxy CIDR matcher.
#[derive(Debug)]
pub(crate) struct CompiledProxyCidrs {
    /// Whether any trusted proxy CIDR was configured.
    pub(crate) has_rules: bool,
    /// Optional DIR-16 `/16` lookup table (`0 = none`, `1 = full /16`, `2 = fine binary search`).
    pub(crate) ipv4_dir16: Option<Ipv4Dir16Table>,
    /// Merged sorted disjoint IPv4 ranges for `/17..=/32` prefixes.
    pub(crate) ipv4_fine: Box<[Ipv4Range]>,
    /// Merged sorted disjoint IPv6 ranges.
    pub(crate) ipv6_ranges: Box<[Ipv6Range]>,
}

/// Compiled segment-bounded SPIFFE trust-domain or workload URI rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CompiledSpiffeRule {
    /// Lowercased normalized SPIFFE URI prefix or exact URI (`spiffe://...`).
    pub(crate) normalized: Box<str>,
    /// When `true`, matches `normalized` identically or followed by `'/'` (or any path under trust domain).
    pub(crate) is_prefix: bool,
}

/// Compiled identity authorization policy scope shared by global defaults and route overrides.
#[derive(Clone, Debug, Default)]
pub(crate) struct CompiledPolicyScope {
    /// Whether a pinned SHA-256 fingerprint is strictly required.
    pub(crate) require_pinned_fingerprint: bool,
    /// Sorted pinned SHA-256 fingerprints (`[u8; 32]`) searched via binary search.
    pub(crate) allowed_fingerprints: Box<[[u8; SHA256_BYTES]]>,
    /// 256-bit prefilter over the first trust-domain byte after `spiffe://`.
    pub(crate) spiffe_first_mask: PrefixMask256,
    /// Compiled SPIFFE URI allow/prefix rules.
    pub(crate) spiffe_rules: Box<[CompiledSpiffeRule]>,
    /// 64-bit length mask over allowed Subject CNs.
    pub(crate) cn_len_mask: u64,
    /// Lowercased Subject CN allowlist.
    pub(crate) allowed_cns: Box<[Box<str>]>,
    /// 64-bit length mask over allowed Subject OUs.
    pub(crate) ou_len_mask: u64,
    /// Lowercased Subject OU allowlist.
    pub(crate) allowed_ous: Box<[Box<str>]>,
    /// 64-bit length mask over allowed Issuer DNs.
    pub(crate) issuer_len_mask: u64,
    /// Lowercased Issuer DN allowlist.
    pub(crate) allowed_issuers: Box<[Box<str>]>,
    /// 64-bit length mask over allowed DNS SANs.
    pub(crate) dns_san_len_mask: u64,
    /// Lowercased DNS SAN allowlist.
    pub(crate) allowed_dns_sans: Box<[Box<str>]>,
}

/// Compiled per-route override rule.
#[derive(Clone, Debug)]
pub(crate) struct CompiledRouteRule {
    /// Rule label.
    pub(crate) name: Box<str>,
    /// Normalized `/`-anchored path or prefix pattern.
    pub(crate) pattern: Box<str>,
    /// Whether matching requests bypass mTLS enforcement.
    pub(crate) exempt: bool,
    /// Effective compiled policy scope for this route.
    pub(crate) scope: CompiledPolicyScope,
}

/// Zero-allocation borrowed result from single-pass request client-cert header extraction.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ExtractedCertHeaders<'a> {
    /// Raw Envoy/Istio `X-Forwarded-Client-Cert` header value.
    pub(crate) xfcc: Option<&'a str>,
    /// Raw `X-SSL-Client-Verify` header value.
    pub(crate) ssl_verify: Option<&'a str>,
    /// Raw `X-SSL-Client-S-DN` header value.
    pub(crate) ssl_subject_dn: Option<&'a str>,
    /// Raw `X-SSL-Client-I-DN` header value.
    pub(crate) ssl_issuer_dn: Option<&'a str>,
    /// Raw `X-SSL-Client-Fingerprint` header value.
    pub(crate) ssl_fingerprint: Option<&'a str>,
    /// Raw `X-SSL-Client-Not-After` header value.
    pub(crate) ssl_not_after: Option<&'a str>,
    /// Whether any recognized client-cert header was present on the request.
    pub(crate) has_any_cert_header: bool,
}

/// Zero-allocation borrowed fields parsed from an Envoy/Istio `X-Forwarded-Client-Cert` element.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ParsedXfcc<'a> {
    /// SHA-256 certificate hash (`Hash=...`).
    pub(crate) hash: Option<&'a str>,
    /// Subject DN (`Subject="..."`).
    pub(crate) subject: Option<&'a str>,
    /// SPIFFE or SAN URI (`URI=spiffe://...`).
    pub(crate) uri: Option<&'a str>,
    /// DNS SAN (`DNS=...`).
    pub(crate) dns: Option<&'a str>,
    /// Raw PEM/URL-encoded certificate (`Cert=...`).
    pub(crate) cert: Option<&'a str>,
    /// Proxy identity (`By=...`).
    pub(crate) by: Option<&'a str>,
    /// Whether the XFCC header had a syntax error (for example an unterminated quote).
    pub(crate) malformed: bool,
}

/// Owned evaluation payload extracted from incoming client certificate headers.
#[derive(Clone, Debug, Default)]
pub(crate) struct HeaderEvalOutcome {
    /// Final mTLS evaluation decision.
    pub(crate) decision: MtlsGuardDecision,
    /// Extracted client certificate header source.
    pub(crate) source: MtlsCertSource,
    /// Decoded binary SHA-256 fingerprint, if present.
    pub(crate) fingerprint: Option<[u8; SHA256_BYTES]>,
    /// Extracted SPIFFE URI.
    pub(crate) spiffe_id: String,
    /// Extracted Subject CN.
    pub(crate) subject_cn: String,
    /// Extracted Subject OU.
    pub(crate) subject_ou: String,
    /// Extracted Issuer DN.
    pub(crate) issuer_dn: String,
    /// Extracted DNS SAN.
    pub(crate) dns_san: String,
}

/// Borrowed input bundle written into a keep-alive reusable [`MtlsGuardSummary`] slot.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SummaryUpdate<'a> {
    /// Final evaluation decision.
    pub(crate) decision: MtlsGuardDecision,
    /// Header source.
    pub(crate) cert_source: MtlsCertSource,
    /// Whether the request violated policy.
    pub(crate) blocked: bool,
    /// Whether `monitor_only` mode was active.
    pub(crate) monitor_only: bool,
    /// Whether active rejection was enforced.
    pub(crate) enforced: bool,
    /// Whether untrusted headers were stripped.
    pub(crate) spoof_stripped: bool,
    /// Matched route rule name.
    pub(crate) matched_route: &'a str,
    /// Extracted binary SHA-256 fingerprint.
    pub(crate) fingerprint: Option<&'a [u8; SHA256_BYTES]>,
    /// Extracted SPIFFE URI.
    pub(crate) spiffe_id: &'a str,
    /// Extracted Subject CN.
    pub(crate) subject_cn: &'a str,
    /// Extracted Subject OU.
    pub(crate) subject_ou: &'a str,
    /// Extracted Issuer DN.
    pub(crate) issuer_dn: &'a str,
    /// Extracted DNS SAN.
    pub(crate) dns_san: &'a str,
}

/// Immutable compiled state shared by [`MtlsGuardEngine`].
#[derive(Debug)]
pub(crate) struct MtlsGuardEngineInner {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Active enforcement mode.
    pub(crate) mode: MtlsGuardMode,
    /// Dry-run audit mode flag.
    pub(crate) monitor_only: bool,
    /// Compiled DIR-16 IPv4 + IPv6 trusted-proxy CIDR table.
    pub(crate) trusted_proxies: CompiledProxyCidrs,
    /// Whether untrusted peers are rejected/ignored.
    pub(crate) enforce_trusted_proxy: bool,
    /// Whether client-cert headers from untrusted peers are stripped.
    pub(crate) strip_untrusted_client_cert_headers: bool,
    /// Whether a client certificate is mandatory.
    pub(crate) require_client_cert: bool,
    /// Whether Envoy XFCC headers are accepted.
    pub(crate) accept_xfcc_header: bool,
    /// Whether Nginx SSL headers are accepted.
    pub(crate) accept_nginx_ssl_headers: bool,
    /// Whether `X-SSL-Client-Not-After` expiration is enforced.
    pub(crate) check_expiration: bool,
    /// Sorted CRL revoked SHA-256 fingerprints (`[u8; 32]`).
    pub(crate) revoked_fingerprints: Box<[[u8; SHA256_BYTES]]>,
    /// Global compiled policy scope.
    pub(crate) global_scope: CompiledPolicyScope,
    /// Whether any route override rules exist.
    pub(crate) has_route_rules: bool,
    /// Root exact route override (`"/"`), if configured.
    pub(crate) exact_root_route: Option<CompiledRouteRule>,
    /// 256-bit prefilter for non-root exact route rules.
    pub(crate) exact_route_mask: PrefixMask256,
    /// 64-bit length mask for non-root exact route rules.
    pub(crate) exact_route_len_mask: u64,
    /// Compiled non-root exact route rules.
    pub(crate) exact_routes: Box<[CompiledRouteRule]>,
    /// Whether a root prefix route rule (`"/"`) exists.
    pub(crate) has_root_prefix_route: bool,
    /// 256-bit prefilter for non-root prefix route rules.
    pub(crate) prefix_route_mask: PrefixMask256,
    /// Compiled prefix route rules sorted longest-first.
    pub(crate) prefix_routes: Box<[CompiledRouteRule]>,
    /// Whether any global path/prefix exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Whether root `"/"` is globally excluded.
    pub(crate) excluded_root_exact: bool,
    /// 256-bit prefilter for non-root exact exclusions.
    pub(crate) excluded_exact_mask: PrefixMask256,
    /// 64-bit length mask for non-root exact exclusions.
    pub(crate) excluded_exact_len_mask: u64,
    /// Small-array exact exclusions.
    pub(crate) excluded_exact_small: Box<[Box<str>]>,
    /// Large-set exact exclusions.
    pub(crate) excluded_exact_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// Whether root `"/"` is excluded as a prefix.
    pub(crate) excluded_root_prefix: bool,
    /// 256-bit prefilter for non-root prefix exclusions.
    pub(crate) excluded_prefix_mask: PrefixMask256,
    /// Non-root prefix exclusions sorted longest-first.
    pub(crate) excluded_prefixes: Box<[Box<str>]>,
    /// Whether downstream identity headers are propagated on verified requests.
    pub(crate) propagate_identity_headers: bool,
    /// Whether `X-Mtls-Status` is stamped on outgoing responses.
    pub(crate) emit_status_header: bool,
    /// HTTP status code for unauthenticated rejections (`401`).
    pub(crate) unauthenticated_status_code: usize,
    /// HTTP status code for forbidden rejections (`403`).
    pub(crate) forbidden_status_code: usize,
    /// Pre-validated rejection `Content-Type`.
    pub(crate) reject_content_type: Box<str>,
    /// Pre-validated rejection body.
    pub(crate) reject_body: Box<str>,
    /// Pre-frozen HTTP/1.1 full wire frame for `unauthenticated_status_code`.
    pub(crate) prebuilt_unauth_wire: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 `HEAD` wire frame for `unauthenticated_status_code`.
    pub(crate) prebuilt_unauth_head_wire: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 full wire frame for `forbidden_status_code`.
    pub(crate) prebuilt_forbidden_wire: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 `HEAD` wire frame for `forbidden_status_code`.
    pub(crate) prebuilt_forbidden_head_wire: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) stripes: Box<MtlsTelemetryStripeArray>,
}
