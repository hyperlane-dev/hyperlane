use super::*;

/// O(1) 88-byte L1-resident 676-bit perfect-hash bitmap covering all ISO-3166-1 alpha-2 country codes (`AA..=ZZ`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GeoCountryBitmap {
    /// Eleven 64-bit words storing bit `(c0 - b'A') * 26 + (c1 - b'A')`.
    pub(crate) words: [u64; COUNTRY_BITMAP_WORDS],
}

/// Declarative geographic perimeter policy compiled for either the default perimeter or a route override.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GeoFencePolicy {
    /// Perimeter mode (`AllowList` or `DenyList`).
    #[get(type(copy))]
    pub(crate) mode: GeoFenceMode,
    /// ISO-3166-1 alpha-2 country codes governed by `mode`.
    pub(crate) countries: Vec<String>,
    /// 7-bit continent bitmask (`CONTINENT_AF`..`CONTINENT_SA`) governed by `mode`.
    #[get(type(copy))]
    pub(crate) continents: u8,
    /// Autonomous System Numbers (`u32`) governed by `mode`.
    pub(crate) asns: Vec<u32>,
    /// Country codes that trigger [`GeoFenceAction::Challenge`] regardless of `mode`.
    pub(crate) challenge_countries: Vec<String>,
    /// ASNs that trigger [`GeoFenceAction::Challenge`] regardless of `mode`.
    pub(crate) challenge_asns: Vec<u32>,
    /// Enforcement action taken on perimeter violation (or `TagOnly`/`Allow` for non-blocking modes).
    #[get(type(copy))]
    pub(crate) action: GeoFenceAction,
    /// Policy applied when no valid geographic identity is present (or peer proxy is untrusted).
    #[get(type(copy))]
    pub(crate) unknown_country_policy: UnknownCountryPolicy,
    /// Target regional redirect URL required when `action == GeoFenceAction::Redirect`.
    pub(crate) redirect_url: Option<String>,
    /// HTTP redirect status code (`302` or `307`).
    #[get(type(copy))]
    pub(crate) redirect_status: u16,
    /// HTTP block status code (`451` or `403`).
    #[get(type(copy))]
    pub(crate) block_status: u16,
    /// HTTP challenge status code (`403` or `451`).
    #[get(type(copy))]
    pub(crate) challenge_status: u16,
    /// Custom header name emitted on [`GeoFenceAction::Challenge`] responses.
    pub(crate) challenge_header_name: String,
    /// Custom header value emitted on [`GeoFenceAction::Challenge`] responses.
    pub(crate) challenge_header_value: String,
    /// Policy identifier emitted via `X-Geo-Policy` and stored in [`GeoFenceSummary`].
    pub(crate) policy_name: String,
}

/// Segment-bounded path-prefix override pairing a route prefix with a custom [`GeoFencePolicy`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GeoFenceRouteRule {
    /// Segment-bounded path prefix starting with `'/'` (for example `"/eu"` or `"/admin"`).
    pub(crate) path_prefix: String,
    /// Policy applied when this route prefix matches.
    pub(crate) policy: GeoFencePolicy,
}

/// Top-level declarative configuration compiled into an immutable [`GeoFencePlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GeoFenceConfig {
    /// Default geographic perimeter policy applied when no route override matches.
    pub(crate) default_policy: GeoFencePolicy,
    /// Ordered priority chain of edge/CDN country headers (default: `CF-IPCountry`, `CloudFront-Viewer-Country`, `X-Country-Code`).
    pub(crate) country_headers: Vec<String>,
    /// Edge/CDN header name carrying geographic region/subdivision (`X-Geo-Region`).
    pub(crate) region_header: String,
    /// Edge/CDN header name carrying 2-letter continent code (`X-Geo-Continent`).
    pub(crate) continent_header: String,
    /// Edge/CDN header name carrying client ASN (`X-Geo-ASN`).
    pub(crate) asn_header: String,
    /// Optional trusted-proxy CIDR list (IPv4 and IPv6); when non-empty, geo headers are ignored from non-matching peers.
    pub(crate) trusted_proxies: Vec<String>,
    /// Segment-bounded route override rules evaluated longest-prefix first.
    pub(crate) route_rules: Vec<GeoFenceRouteRule>,
    /// Exact request paths excluded from geo-fence evaluation.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from geo-fence evaluation.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Dry-run audit mode: evaluates policies and records `Monitored` telemetry without blocking or redirecting.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// When `true`, echoes `X-Geo-Fence-Status`, `X-Geo-Country`, `X-Geo-Continent`, and `X-Geo-Policy` onto responses.
    #[get(type(copy))]
    pub(crate) emit_response_headers: bool,
}

/// Per-request geographic identity and decision summary stored in [`Context`] under [`ATTR_GEO_FENCE_SUMMARY`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct GeoFenceSummary {
    /// Resolved uppercase ISO-3166-1 alpha-2 country code, if present and trusted.
    #[get(type(copy))]
    pub(crate) country: Option<[u8; 2]>,
    /// Resolved geographic continent, if present and trusted.
    #[get(type(copy))]
    pub(crate) continent: Option<GeoContinent>,
    /// Resolved client ASN, if present and trusted.
    #[get(type(copy))]
    pub(crate) asn: Option<u32>,
    /// Resolved geographic region/subdivision string, if present and trusted.
    pub(crate) region: Option<String>,
    /// Whether the peer IP satisfied the trusted-proxy gate (always `true` when no trusted proxies are configured).
    #[get(type(copy))]
    pub(crate) trusted_proxy: bool,
    /// Final geo-fence outcome for this request.
    #[get(type(copy))]
    pub(crate) outcome: GeoFenceOutcome,
    /// Matched policy identifier (`"default"` or route rule policy name).
    pub(crate) policy_name: String,
    /// Whether a [`GeoFenceRouteRule`] override matched this request.
    #[get(type(copy))]
    pub(crate) matched_route_rule: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`GeoFenceStats::snapshot`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct GeoFenceStatsSnapshot {
    /// Total requests evaluated by the geo-fence engine.
    #[get(type(copy))]
    pub(crate) requests_total: u64,
    /// Total requests admitted cleanly.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests admitted and tagged with geographic identity headers.
    #[get(type(copy))]
    pub(crate) tagged: u64,
    /// Total requests redirected (`302`/`307`).
    #[get(type(copy))]
    pub(crate) redirected: u64,
    /// Total requests challenged (`403`/`451` with challenge header).
    #[get(type(copy))]
    pub(crate) challenged: u64,
    /// Total requests blocked (`451`/`403`).
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Total perimeter violations permitted in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total requests excluded by exact or prefix path exclusions.
    #[get(type(copy))]
    pub(crate) excluded: u64,
    /// Total requests evaluated with unknown geographic identity.
    #[get(type(copy))]
    pub(crate) unknown_country: u64,
    /// Total requests whose edge geo headers were discarded due to an untrusted proxy peer.
    #[get(type(copy))]
    pub(crate) untrusted_proxy: u64,
    /// Total requests matched by a segment-bounded route override rule.
    #[get(type(copy))]
    pub(crate) route_rule_hits: u64,
    /// Total responses enriched with geo-fence debug/status headers.
    #[get(type(copy))]
    pub(crate) response_headers_emitted: u64,
}

/// 32-stripe 128-byte cache-line-aligned atomic telemetry container for [`GeoFencePlugin`].
pub struct GeoFenceStats {
    /// Cache-line-isolated atomic stripes indexed by thread-local stripe ID.
    pub(crate) stripes: Box<[GeoFenceStatsStripe; GEO_FENCE_STATS_STRIPES]>,
}

/// Thread-safe cloneable handle to a compiled zero-overhead geographic perimeter enforcement plugin.
#[derive(Clone)]
pub struct GeoFencePlugin {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<GeoFencePluginInner>,
}

/// Opt-in request middleware enforcing geographic perimeter rules at priority `-166`.
#[derive(Clone, Debug, Default)]
#[request_middleware(-166)]
pub struct GeoFenceRequestHook {
    /// Pre-frozen HTTP/1.1 wire payload staged by `try_handle_sync` for async flush.
    pub(crate) pending_wire: Option<Arc<[u8]>>,
}

/// Opt-in response middleware echoing geographic decision headers at priority `-71`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-71)]
pub struct GeoFenceResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct GeoFenceStatsStripe {
    /// Total requests evaluated.
    pub(crate) requests_total: AtomicU64,
    /// Admitted requests.
    pub(crate) allowed: AtomicU64,
    /// Tagged requests.
    pub(crate) tagged: AtomicU64,
    /// Redirected requests.
    pub(crate) redirected: AtomicU64,
    /// Challenged requests.
    pub(crate) challenged: AtomicU64,
    /// Blocked requests.
    pub(crate) blocked: AtomicU64,
    /// Monitored violations.
    pub(crate) monitored: AtomicU64,
    /// Path-excluded requests.
    pub(crate) excluded: AtomicU64,
    /// Requests with unknown country.
    pub(crate) unknown_country: AtomicU64,
    /// Requests rejected by the trusted-proxy CIDR gate.
    pub(crate) untrusted_proxy: AtomicU64,
    /// Requests matching a route override rule.
    pub(crate) route_rule_hits: AtomicU64,
    /// Responses enriched with response headers.
    pub(crate) response_headers_emitted: AtomicU64,
}

/// Compiled DIR-16 IPv4 and sorted disjoint IPv6 trusted-proxy CIDR matcher.
pub(crate) struct CompiledTrustedProxies {
    /// `true` when at least one trusted-proxy CIDR is configured.
    pub(crate) enabled: bool,
    /// Optional 64 KiB DIR-16 IPv4 root table (`0` = miss, `1` = full `/16` hit, `2` = check `v4_sub`).
    pub(crate) v4_dir16: Option<Box<[u8]>>,
    /// Merged sorted disjoint IPv4 `(start, end)` sub-`/16` intervals.
    pub(crate) v4_sub: Box<[(u32, u32)]>,
    /// Merged sorted disjoint IPv6 `(start, end)` intervals.
    pub(crate) v6_ranges: Box<[(u128, u128)]>,
}

/// Compiled immutable geographic perimeter policy with O(1) bitmaps and pre-frozen HTTP/1.1 wire frames.
pub(crate) struct CompiledGeoFencePolicy {
    /// Perimeter evaluation mode (`AllowList` or `DenyList`).
    pub(crate) mode: GeoFenceMode,
    /// O(1) 676-bit ISO-3166-1 alpha-2 country bitmap.
    pub(crate) countries: GeoCountryBitmap,
    /// `true` when `countries` has at least one country bit set.
    pub(crate) has_countries: bool,
    /// 7-bit continent bitmask (`0` = none configured).
    pub(crate) continents: u8,
    /// Sorted deduplicated `u32` ASN list.
    pub(crate) asns: Box<[u32]>,
    /// O(1) 676-bit challenge country bitmap.
    pub(crate) challenge_countries: GeoCountryBitmap,
    /// `true` when `challenge_countries` has at least one country bit set.
    pub(crate) has_challenge_countries: bool,
    /// Sorted deduplicated `u32` challenge ASN list.
    pub(crate) challenge_asns: Box<[u32]>,
    /// Enforcement action applied on perimeter violation.
    pub(crate) action: GeoFenceAction,
    /// Policy for unknown geographic identity.
    pub(crate) unknown_country_policy: UnknownCountryPolicy,
    /// Optional frozen regional redirect target URL.
    pub(crate) redirect_url: Option<Box<str>>,
    /// Redirect HTTP status code (`302` or `307`).
    pub(crate) redirect_status: u16,
    /// Block HTTP status code (`451` or `403`).
    pub(crate) block_status: u16,
    /// Challenge HTTP status code (`403` or `451`).
    pub(crate) challenge_status: u16,
    /// Lowercase challenge header name.
    pub(crate) challenge_header_name: Box<str>,
    /// Frozen challenge header value.
    pub(crate) challenge_header_value: Box<str>,
    /// Frozen policy identifier string.
    pub(crate) policy_name: Box<str>,
    /// Frozen HTTP/1.1 full wire frame for [`GeoFenceAction::Block`].
    pub(crate) wire_block_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` wire frame for [`GeoFenceAction::Block`].
    pub(crate) wire_block_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 full wire frame for [`GeoFenceAction::Challenge`].
    pub(crate) wire_challenge_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` wire frame for [`GeoFenceAction::Challenge`].
    pub(crate) wire_challenge_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 full wire frame for [`GeoFenceAction::Redirect`].
    pub(crate) wire_redirect_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `HEAD` wire frame for [`GeoFenceAction::Redirect`].
    pub(crate) wire_redirect_head: Arc<[u8]>,
}

/// Compiled segment-bounded route override rule sorted longest-prefix first.
pub(crate) struct CompiledRouteRule {
    /// Normalized path prefix without trailing slash (except `"/"`).
    pub(crate) prefix: Box<str>,
    /// Compiled policy for matching requests.
    pub(crate) policy: CompiledGeoFencePolicy,
}

/// Compiled exact and prefix path exclusion table accelerated by 256-bit prefilter bitmasks.
pub(crate) struct CompiledPathExclusions {
    /// `true` when any exact or prefix exclusion is configured.
    pub(crate) has_any: bool,
    /// `true` when `"/"` is an exact exclusion.
    pub(crate) root_exact: bool,
    /// `true` when `"/"` is a prefix exclusion (excludes all paths).
    pub(crate) root_prefix: bool,
    /// 256-bit second-byte mask for non-root exact exclusions.
    pub(crate) exact_mask: ByteBitset256,
    /// 64-bit length mask for non-root exact exclusions (`len <= 63`).
    pub(crate) exact_len_mask: u64,
    /// `true` when any exact exclusion has length `>= 64`.
    pub(crate) exact_has_long: bool,
    /// Linearly scanned exact exclusions (`len <= EXACT_SMALL_LIMIT`).
    pub(crate) exact_small: Box<[Box<str>]>,
    /// Hash set for larger exact exclusions (`len > EXACT_SMALL_LIMIT`).
    pub(crate) exact_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// 256-bit second-byte mask for non-root prefix exclusions.
    pub(crate) prefix_mask: ByteBitset256,
    /// Minimum byte length among non-root prefix exclusions.
    pub(crate) prefix_min_len: usize,
    /// Segment-bounded non-root prefix exclusions sorted longest-first.
    pub(crate) prefixes: Box<[Box<str>]>,
}

/// Zero-allocation borrowed summary payload passed to [`stash_summary_fields_in_place`].
pub(crate) struct GeoSummaryDraft<'a> {
    /// Resolved country code.
    pub(crate) country: Option<[u8; 2]>,
    /// Resolved continent.
    pub(crate) continent: Option<GeoContinent>,
    /// Resolved ASN.
    pub(crate) asn: Option<u32>,
    /// Borrowed region slice.
    pub(crate) region: Option<&'a str>,
    /// Whether peer proxy was trusted.
    pub(crate) trusted_proxy: bool,
    /// Final geo-fence outcome.
    pub(crate) outcome: GeoFenceOutcome,
    /// Borrowed matched policy name.
    pub(crate) policy_name: &'a str,
    /// Whether a route rule matched.
    pub(crate) matched_route_rule: bool,
}

/// Immutable compiled state backing [`GeoFencePlugin`].
pub(crate) struct GeoFencePluginInner {
    /// Default compiled perimeter policy.
    pub(crate) default_policy: CompiledGeoFencePolicy,
    /// Lowercased ordered priority chain of country header names.
    pub(crate) country_headers: Box<[Box<str>]>,
    /// Lowercased region header name.
    pub(crate) region_header: Box<str>,
    /// Lowercased continent header name.
    pub(crate) continent_header: Box<str>,
    /// Lowercased ASN header name.
    pub(crate) asn_header: Box<str>,
    /// 64-bit folded length mask (`1 << (len & 63)`) of all configured geo header names for 1-cycle small-map filtering.
    pub(crate) geo_header_len_mask: u64,
    /// Compiled DIR-16 IPv4 + IPv6 trusted-proxy CIDR gate.
    pub(crate) trusted_proxies: CompiledTrustedProxies,
    /// Compiled segment-bounded route override rules sorted longest-prefix first.
    pub(crate) route_rules: Box<[CompiledRouteRule]>,
    /// 256-bit second-byte prefilter mask for non-root `route_rules`.
    pub(crate) route_rule_mask: ByteBitset256,
    /// Minimum byte length among non-root `route_rules`.
    pub(crate) route_rule_min_len: usize,
    /// `true` when `route_rules` contains a root `"/"` rule.
    pub(crate) route_rule_has_root: bool,
    /// Compiled exact and prefix path exclusions.
    pub(crate) exclusions: CompiledPathExclusions,
    /// Dry-run monitor-only toggle.
    pub(crate) monitor_only: bool,
    /// Response header emission toggle.
    pub(crate) emit_response_headers: bool,
    /// 32-stripe cache-line-aligned atomic telemetry container.
    pub(crate) stats: GeoFenceStats,
}
