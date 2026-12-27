use super::*;

/// Compact 12-byte GeoIP and ASN metadata record stored in the compiled lookup table.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, Hash, PartialEq)]
pub struct GeoRecord {
    /// Uppercase ISO-3166-1 alpha-2 country code (`*b"US"`, or `[0, 0]` when unknown).
    #[get(type(copy))]
    pub(crate) country: [u8; 2],
    /// Uppercase 2-byte continent code (`*b"NA"`, `*b"EU"`, etc., or `[0, 0]` when unknown).
    #[get(type(copy))]
    pub(crate) continent: [u8; 2],
    /// Autonomous System Number (`0` when unknown).
    #[get(type(copy))]
    pub(crate) asn: u32,
    /// Bitmask of network classification flags (`GEO_FLAG_PROXY`, `GEO_FLAG_TOR`, `GEO_FLAG_DATACENTER`, `GEO_FLAG_BOT`).
    #[get(type(copy))]
    pub(crate) flags: u8,
}

/// Source CIDR-to-[`GeoRecord`] mapping entry compiled into [`GeoIpEngine`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct GeoCidrEntry {
    /// IPv4 or IPv6 CIDR prefix.
    #[get(type(copy))]
    pub(crate) cidr: GeoCidr,
    /// GeoIP and ASN metadata associated with `cidr`.
    #[get(type(copy))]
    pub(crate) record: GeoRecord,
}

/// O(1) 88-byte L1-resident bitset covering all 676 ISO-3166-1 alpha-2 country codes (`AA..=ZZ`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CountryBitset {
    /// Eleven 64-bit words holding 704 bits (`(c0 - b'A') * 26 + (c1 - b'A')`).
    pub(crate) words: [u64; COUNTRY_BITSET_WORDS],
}

/// Resolved GeoIP lookup and policy evaluation result stored in [`Context`] under [`ATTR_GEO_INFO`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct GeoLookup {
    /// Canonicalized client IP address (IPv4-mapped IPv6 normalized to IPv4), when resolved.
    #[get(type(copy))]
    pub(crate) ip: Option<IpAddr>,
    /// `true` when `ip` was extracted from a trusted proxy forwarding header.
    #[get(type(copy))]
    pub(crate) via_proxy: bool,
    /// Matched GeoIP/ASN database record, when found.
    #[get(type(copy))]
    pub(crate) record: Option<GeoRecord>,
    /// Final policy evaluation decision.
    #[get(type(copy))]
    pub(crate) decision: GeoDecision,
}

/// Top-level configuration for [`GeoIpEngine`] and [`GeoIpPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct GeoIpConfig {
    /// Enforcement mode (`Enforce`, `Monitor`, or `EnrichOnly`).
    #[get(type(copy))]
    pub(crate) mode: GeoIpMode,
    /// Source CIDR-to-[`GeoRecord`] database entries.
    pub(crate) entries: Vec<GeoCidrEntry>,
    /// ISO-3166-1 alpha-2 country allowlist bitset (empty allows all countries not denied).
    #[get(type(copy))]
    pub(crate) allow_countries: CountryBitset,
    /// ISO-3166-1 alpha-2 country denylist bitset (evaluated before allowlist).
    #[get(type(copy))]
    pub(crate) deny_countries: CountryBitset,
    /// Continent allowlist bitmask (`CONTINENT_MASK_NONE` allows all continents not denied).
    #[get(type(copy))]
    pub(crate) allow_continents: u8,
    /// Continent denylist bitmask (evaluated before allowlist).
    #[get(type(copy))]
    pub(crate) deny_continents: u8,
    /// ASN allowlist (empty allows all ASNs not denied).
    pub(crate) allow_asns: Vec<u32>,
    /// ASN denylist (evaluated before allowlist).
    pub(crate) deny_asns: Vec<u32>,
    /// Risk-flag denylist bitmask (`GEO_FLAG_PROXY | GEO_FLAG_TOR | ...`).
    #[get(type(copy))]
    pub(crate) deny_flags: u8,
    /// When `true`, requests whose IP is not present in the GeoIP database are blocked.
    #[get(type(copy))]
    pub(crate) block_unknown_geo: bool,
    /// When `true`, requests whose client IP cannot be determined are blocked.
    #[get(type(copy))]
    pub(crate) block_unknown_ip: bool,
    /// Trusted proxy CIDRs permitted to supply forwarding headers.
    pub(crate) trusted_proxies: Vec<GeoCidr>,
    /// Maximum trusted proxy hops peeled right-to-left before stopping.
    #[get(type(copy))]
    pub(crate) max_trusted_hops: usize,
    /// Whether `CF-Connecting-IP` is inspected first when the direct peer is a trusted proxy.
    #[get(type(copy))]
    pub(crate) trust_cf_connecting_ip: bool,
    /// Whether `X-Forwarded-For` is inspected using right-to-left trusted-hop peeling.
    #[get(type(copy))]
    pub(crate) trust_x_forwarded_for: bool,
    /// Whether RFC 7239 `Forwarded` (`for=...`) is inspected as a fallback.
    #[get(type(copy))]
    pub(crate) trust_forwarded: bool,
    /// Whether `X-Real-IP` is inspected as a fallback.
    #[get(type(copy))]
    pub(crate) trust_x_real_ip: bool,
    /// Whether to enrich downstream request headers with resolved GeoIP metadata.
    #[get(type(copy))]
    pub(crate) enrich_request_headers: bool,
    /// Whether to attach resolved GeoIP headers onto the HTTP response as well.
    #[get(type(copy))]
    pub(crate) enrich_response_headers: bool,
    /// Header name used for country enrichment (default `X-Geo-Country`).
    pub(crate) country_header: String,
    /// Header name used for continent enrichment (default `X-Geo-Continent`).
    pub(crate) continent_header: String,
    /// Header name used for ASN enrichment (default `X-Geo-ASN`).
    pub(crate) asn_header: String,
    /// Header name used for risk-flag enrichment (default `X-Geo-Flags`).
    pub(crate) flags_header: String,
    /// Exact request paths exempt from GeoIP evaluation.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes exempt from GeoIP evaluation.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Optional segment-bounded path prefixes included in GeoIP evaluation (empty includes all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Bitmask of HTTP methods subject to GeoIP evaluation (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// HTTP status emitted on rejected requests (default `451 Unavailable For Legal Reasons`).
    #[get(type(copy))]
    pub(crate) reject_status: HttpStatus,
    /// `Content-Type` header emitted on rejected requests.
    pub(crate) reject_content_type: String,
    /// Response body bytes emitted on rejected requests.
    pub(crate) reject_body: Vec<u8>,
}

/// Immutable telemetry snapshot reported by [`GeoIpEngine::metrics`] and [`GeoIpPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct GeoIpMetricsSnapshot {
    /// Total requests inspected by the GeoIP engine.
    #[get(type(copy))]
    pub(crate) evaluated: u64,
    /// Requests allowed through policy checks.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Requests actively blocked in [`GeoIpMode::Enforce`].
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Requests flagged as policy violations in [`GeoIpMode::Monitor`].
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Requests enriched with at least one GeoIP header.
    #[get(type(copy))]
    pub(crate) enriched: u64,
    /// Requests bypassed by route or method scoping.
    #[get(type(copy))]
    pub(crate) exempted: u64,
    /// Requests where no client IP could be determined.
    #[get(type(copy))]
    pub(crate) unknown_ip: u64,
    /// Requests where a client IP had no matching GeoIP database entry.
    #[get(type(copy))]
    pub(crate) unknown_geo: u64,
    /// Violations caused by country allowlist or denylist rules.
    #[get(type(copy))]
    pub(crate) blocked_country: u64,
    /// Violations caused by continent allowlist or denylist rules.
    #[get(type(copy))]
    pub(crate) blocked_continent: u64,
    /// Violations caused by ASN allowlist or denylist rules.
    #[get(type(copy))]
    pub(crate) blocked_asn: u64,
    /// Violations caused by network risk flags.
    #[get(type(copy))]
    pub(crate) blocked_flag: u64,
}

/// Compact 6-byte disjoint LPM-flattened sub-`/16` IPv4 interval inside a DIR-16 bucket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct V4SubSpan {
    /// Inclusive low 16-bit start address inside the `/16` prefix.
    pub(crate) start_lo: u16,
    /// Inclusive low 16-bit end address inside the `/16` prefix.
    pub(crate) end_lo: u16,
    /// 1-based index into `GeoCidrDb::records`.
    pub(crate) record_idx: u16,
}

/// Metadata header for one DIR-16 bucket containing `/17..=/32` sub-prefixes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct V4BucketMeta {
    /// Start index into `GeoCidrDb::v4_sub`.
    pub(crate) start: u32,
    /// Number of sorted disjoint [`V4SubSpan`] entries in this bucket.
    pub(crate) len: u32,
    /// Covering `<= /16` fallback record index (`0` = none).
    pub(crate) fallback_record: u16,
}

/// Disjoint LPM-flattened IPv6 interval inside one `/8` radix bucket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct V6Span {
    /// Inclusive 128-bit start address.
    pub(crate) start: u128,
    /// Inclusive 128-bit end address.
    pub(crate) end: u128,
    /// 1-based index into `GeoCidrDb::records`.
    pub(crate) record_idx: u16,
}

/// Compiled zero-allocation IPv4 DIR-16 + IPv6 `/8` CSR radix GeoIP lookup database.
#[derive(Clone, Debug)]
pub(crate) struct GeoCidrDb {
    /// Direct 65,536-entry IPv4 `/16` root table (`0` = miss, `1..=65535` = record, `DIR16_BUCKET_FLAG | idx` = bucket).
    pub(crate) dir16: Box<[u32]>,
    /// Bucket descriptors referenced by `DIR16_BUCKET_FLAG` entries in `dir16`.
    pub(crate) v4_buckets: Box<[V4BucketMeta]>,
    /// Contiguous sorted disjoint IPv4 sub-`/16` LPM intervals across all buckets.
    pub(crate) v4_sub: Box<[V4SubSpan]>,
    /// IPv6 `/8` CSR bucket boundary offsets (`v6_offsets[b]..v6_offsets[b + 1]`).
    pub(crate) v6_offsets: Box<[u32; V6_OFFSET_LEN]>,
    /// Contiguous sorted disjoint IPv6 LPM intervals across all `/8` buckets.
    pub(crate) v6_spans: Box<[V6Span]>,
    /// Deduplicated compact [`GeoRecord`] table indexed by 1-based `record_idx - 1`.
    pub(crate) records: Box<[GeoRecord]>,
}

/// Compiled sorted disjoint trusted-proxy IPv4/IPv6 CIDR matcher.
#[derive(Clone, Debug, Default)]
pub(crate) struct TrustedProxyTable {
    /// Merged sorted disjoint IPv4 `(start, end)` intervals.
    pub(crate) v4: Box<[(u32, u32)]>,
    /// Merged sorted disjoint IPv6 `(start, end)` intervals.
    pub(crate) v6: Box<[(u128, u128)]>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct GeoTelemetryStripe {
    /// Total inspected requests.
    pub(crate) evaluated: AtomicU64,
    /// Allowed requests.
    pub(crate) allowed: AtomicU64,
    /// Blocked requests (`Enforce` mode).
    pub(crate) blocked: AtomicU64,
    /// Monitored violations (`Monitor` mode).
    pub(crate) monitored: AtomicU64,
    /// Enriched requests.
    pub(crate) enriched: AtomicU64,
    /// Exempted requests.
    pub(crate) exempted: AtomicU64,
    /// Requests with unknown client IP.
    pub(crate) unknown_ip: AtomicU64,
    /// Requests with unknown GeoIP entry.
    pub(crate) unknown_geo: AtomicU64,
    /// Country violations.
    pub(crate) blocked_country: AtomicU64,
    /// Continent violations.
    pub(crate) blocked_continent: AtomicU64,
    /// ASN violations.
    pub(crate) blocked_asn: AtomicU64,
    /// Risk-flag violations.
    pub(crate) blocked_flag: AtomicU64,
}

/// Shared immutable state backing [`GeoIpEngine`].
pub(crate) struct GeoIpEngineInner {
    /// Active operating mode.
    pub(crate) mode: GeoIpMode,
    /// Compiled IPv4/IPv6 CIDR GeoIP database.
    pub(crate) db: GeoCidrDb,
    /// ISO-3166-1 alpha-2 country allowlist bitset.
    pub(crate) allow_countries: CountryBitset,
    /// `true` when `allow_countries` has at least one country bit set.
    pub(crate) has_allow_countries: bool,
    /// ISO-3166-1 alpha-2 country denylist bitset.
    pub(crate) deny_countries: CountryBitset,
    /// `true` when `deny_countries` has at least one country bit set.
    pub(crate) has_deny_countries: bool,
    /// Continent allowlist bitmask (`0` = allow all).
    pub(crate) allow_continents: u8,
    /// Continent denylist bitmask.
    pub(crate) deny_continents: u8,
    /// Small linear ASN allowlist (`len <= ASN_SMALL_THRESHOLD`).
    pub(crate) allow_asns_small: Box<[u32]>,
    /// Optional ASN allowlist set (`len > ASN_SMALL_THRESHOLD`).
    pub(crate) allow_asns: Option<HashSetXxHash3_64<u32>>,
    /// Small linear ASN denylist (`len <= ASN_SMALL_THRESHOLD`).
    pub(crate) deny_asns_small: Box<[u32]>,
    /// Optional ASN denylist set (`len > ASN_SMALL_THRESHOLD`).
    pub(crate) deny_asns: Option<HashSetXxHash3_64<u32>>,
    /// Risk-flag denylist bitmask.
    pub(crate) deny_flags: u8,
    /// Whether unknown GeoIP lookup triggers a block.
    pub(crate) block_unknown_geo: bool,
    /// Whether unknown client IP triggers a block.
    pub(crate) block_unknown_ip: bool,
    /// Compiled trusted proxy table.
    pub(crate) trusted_proxies: TrustedProxyTable,
    /// Maximum trusted proxy hops peeled right-to-left.
    pub(crate) max_trusted_hops: usize,
    /// Whether `CF-Connecting-IP` is trusted.
    pub(crate) trust_cf_connecting_ip: bool,
    /// Whether `X-Forwarded-For` is trusted.
    pub(crate) trust_x_forwarded_for: bool,
    /// Whether RFC 7239 `Forwarded` is trusted.
    pub(crate) trust_forwarded: bool,
    /// Whether `X-Real-IP` is trusted.
    pub(crate) trust_x_real_ip: bool,
    /// Whether to enrich request headers.
    pub(crate) enrich_request_headers: bool,
    /// Whether to enrich response headers.
    pub(crate) enrich_response_headers: bool,
    /// Downstream country header name.
    pub(crate) country_header: String,
    /// Downstream continent header name.
    pub(crate) continent_header: String,
    /// Downstream ASN header name.
    pub(crate) asn_header: String,
    /// Downstream flags header name.
    pub(crate) flags_header: String,
    /// Pre-lowercased downstream country header name.
    pub(crate) country_header_lower: String,
    /// Pre-lowercased downstream continent header name.
    pub(crate) continent_header_lower: String,
    /// Pre-lowercased downstream ASN header name.
    pub(crate) asn_header_lower: String,
    /// Pre-lowercased downstream flags header name.
    pub(crate) flags_header_lower: String,
    /// Fast flag indicating whether any path/prefix include or exempt rules are configured.
    pub(crate) has_exemption_rules: bool,
    /// Small inline exact exempt path list (`len <= EXEMPT_SET_THRESHOLD`).
    pub(crate) exempt_small: Box<[String]>,
    /// `O(1)` exact exempt path set (`len > EXEMPT_SET_THRESHOLD`).
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of exact exempt paths.
    pub(crate) exempt_first_mask: u64,
    /// Minimum byte length among exact exempt paths.
    pub(crate) min_exempt_len: usize,
    /// Maximum byte length among exact exempt paths.
    pub(crate) max_exempt_len: usize,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[String]>,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of non-root exempt prefixes.
    pub(crate) exempt_prefix_mask: u64,
    /// Whether a root `"/"` exempt prefix exists.
    pub(crate) has_root_exempt_prefix: bool,
    /// Minimum byte length among exempt prefixes.
    pub(crate) min_exempt_prefix_len: usize,
    /// Normalized segment-bounded included path prefixes (empty = include all).
    pub(crate) include_prefixes: Box<[String]>,
    /// Compact 64-bit folded prefilter mask over byte 1 (`b & 63`) of non-root included prefixes.
    pub(crate) include_prefix_mask: u64,
    /// Whether a root `"/"` included prefix exists.
    pub(crate) has_root_include_prefix: bool,
    /// Minimum byte length among included prefixes.
    pub(crate) min_include_prefix_len: usize,
    /// Eligible HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// HTTP rejection status.
    pub(crate) reject_status: HttpStatus,
    /// HTTP rejection `Content-Type`.
    pub(crate) reject_content_type: String,
    /// HTTP rejection body bytes.
    pub(crate) reject_body: Vec<u8>,
    /// Prebuilt frozen HTTP/1.1 rejection response bytes (full body).
    pub(crate) prebuilt_reject_wire: Vec<u8>,
    /// Prebuilt frozen HTTP/1.1 rejection head bytes for `HEAD` requests.
    pub(crate) prebuilt_reject_head_wire: Vec<u8>,
    /// 32-stripe cache-line-aligned atomic telemetry array.
    pub(crate) telemetry: Box<[GeoTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled zero-allocation-hot-path GeoIP and ASN policy + enrichment engine.
#[derive(Clone)]
pub struct GeoIpEngine {
    /// Shared immutable compiled database, policies, frozen wire responses, and telemetry.
    pub(crate) inner: Arc<GeoIpEngineInner>,
}

/// Zero-sized namespace exposing [`GeoIpPlugin`] initialization, engine access, and telemetry APIs.
pub struct GeoIpPlugin;

/// Auto-registered request middleware (`order = -124`) enforcing GeoIP/ASN policy and enriching context/headers.
#[request_middleware(-124)]
pub struct GeoIpHook;

/// Borrowed forwarding headers extracted in a single pass on small request header maps.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedGeoProxyHeaders<'a> {
    /// Borrowed `CF-Connecting-IP` header values, if enabled and present.
    pub(crate) cf_connecting_ip: Option<&'a VecDeque<String>>,
    /// Borrowed `X-Forwarded-For` header values, if enabled and present.
    pub(crate) x_forwarded_for: Option<&'a VecDeque<String>>,
    /// Borrowed RFC 7239 `Forwarded` header values, if enabled and present.
    pub(crate) forwarded: Option<&'a VecDeque<String>>,
    /// Borrowed `X-Real-IP` header values, if enabled and present.
    pub(crate) x_real_ip: Option<&'a VecDeque<String>>,
}
