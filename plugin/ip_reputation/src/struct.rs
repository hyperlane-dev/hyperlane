use super::*;

/// Threat-intelligence CIDR rule assigning a numeric score (`0..=100`) and category bitflags.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct IpReputationEntry {
    /// IPv4 or IPv6 CIDR notation (e.g. `"198.51.100.0/24"`, `"2001:db8::/32"`) or bare IP.
    pub(crate) cidr: String,
    /// Threat severity score in `0..=100`.
    #[get(type(copy))]
    pub(crate) threat_score: u8,
    /// Bitwise OR of `CATEGORY_*` flags classifying this CIDR block.
    #[get(type(copy))]
    pub(crate) category_flags: u8,
}

/// Declarative configuration compiled into an immutable zero-allocation [`IpReputationPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct IpReputationConfig {
    /// Master switch enabling or disabling IP reputation evaluation.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Threat-intelligence CIDR entries compiled into the DIR-16 IPv4 and radix IPv6 tables.
    pub(crate) threat_entries: Vec<IpReputationEntry>,
    /// Allowlisted CIDRs or bare IPs that always bypass threat lists (`O(1)` IPv4 / radix IPv6).
    pub(crate) allowlist: Vec<String>,
    /// Trusted proxy CIDRs or bare IPs authorized to supply client forwarding headers.
    pub(crate) trusted_proxies: Vec<String>,
    /// Maximum trusted reverse-proxy hops peeled right-to-left before stopping.
    #[get(type(copy))]
    pub(crate) max_trusted_hops: usize,
    /// Whether RFC 7239 `Forwarded` (`for=...`) is inspected when `X-Forwarded-For` is absent.
    #[get(type(copy))]
    pub(crate) trust_forwarded_header: bool,
    /// Whether `X-Real-IP` is inspected when `X-Forwarded-For` and `Forwarded` are absent.
    #[get(type(copy))]
    pub(crate) trust_x_real_ip: bool,
    /// Minimum threat score triggering [`IpReputationAction::TagOnly`].
    #[get(type(copy))]
    pub(crate) tag_score_threshold: u8,
    /// Minimum threat score triggering [`IpReputationAction::Challenge`].
    #[get(type(copy))]
    pub(crate) challenge_score_threshold: u8,
    /// Minimum threat score triggering [`IpReputationAction::Block`].
    #[get(type(copy))]
    pub(crate) block_score_threshold: u8,
    /// Category bitflags triggering at least [`IpReputationAction::TagOnly`].
    #[get(type(copy))]
    pub(crate) tag_categories: u8,
    /// Category bitflags triggering at least [`IpReputationAction::Challenge`].
    #[get(type(copy))]
    pub(crate) challenge_categories: u8,
    /// Category bitflags triggering [`IpReputationAction::Block`].
    #[get(type(copy))]
    pub(crate) block_categories: u8,
    /// HTTP status code (`429` or `403`) emitted on [`IpReputationAction::Challenge`] responses.
    #[get(type(copy))]
    pub(crate) challenge_status: IpReputationChallengeStatus,
    /// `Retry-After` delay in seconds emitted on [`IpReputationAction::Challenge`] responses.
    #[get(type(copy))]
    pub(crate) challenge_retry_after_secs: u64,
    /// `Content-Type` header emitted on `Challenge` and `Block` rejections.
    pub(crate) reject_content_type: String,
    /// Response body emitted on `Challenge` rejections.
    pub(crate) challenge_body: String,
    /// Response body emitted on `Block` (`403 Forbidden`) rejections.
    pub(crate) block_body: String,
    /// Exact normalized request paths excluded from IP reputation enforcement.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes excluded from IP reputation enforcement.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Emits `X-IP-Reputation-Action` response debug echo header when `true`.
    #[get(type(copy))]
    pub(crate) emit_action_header: bool,
    /// Non-blocking dry-run audit mode evaluating scores and telemetry without rejecting requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Result of looking up a single [`IpAddr`] against the compiled reputation tables.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct IpReputationLookup {
    /// Effective threat score (`0..=100`; always `0` when allowlisted).
    #[get(type(copy))]
    pub(crate) threat_score: u8,
    /// Effective category bitflags (`CATEGORY_TRUSTED_ALLOW` when allowlisted).
    #[get(type(copy))]
    pub(crate) category_flags: u8,
    /// Whether the IP matched any threat-intelligence rule or allowlist entry.
    #[get(type(copy))]
    pub(crate) matched: bool,
    /// Whether the IP matched the `O(1)` allowlist bypass.
    #[get(type(copy))]
    pub(crate) allowlisted: bool,
}

/// Per-request IP reputation evaluation summary stored in [`Context`] under [`ATTR_IP_REPUTATION_SUMMARY`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct IpReputationSummary {
    /// Canonicalized client IP address, if determined.
    #[get(type(copy))]
    pub(crate) client_ip: Option<IpAddr>,
    /// Resolved threat score in `0..=100`.
    #[get(type(copy))]
    pub(crate) threat_score: u8,
    /// Resolved category bitflags (`CATEGORY_*`).
    #[get(type(copy))]
    pub(crate) category_flags: u8,
    /// Evaluated enforcement action (`Allow`, `TagOnly`, `Challenge`, or `Block`).
    #[get(type(copy))]
    pub(crate) action: IpReputationAction,
    /// Whether the client IP bypassed threat lists via `allowlist` or `CATEGORY_TRUSTED_ALLOW`.
    #[get(type(copy))]
    pub(crate) allowlisted: bool,
    /// Whether evaluation was bypassed via disabled policy or path exclusions.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether a `Challenge`/`Block` decision was downgraded to pass-through under `monitor_only`.
    #[get(type(copy))]
    pub(crate) monitored: bool,
    /// Whether `client_ip` was peeled from a trusted forwarding header.
    #[get(type(copy))]
    pub(crate) via_proxy: bool,
}

/// Point-in-time aggregated snapshot of 32-stripe cache-line-aligned IP reputation telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct IpReputationStatsSnapshot {
    /// Total requests inspected by [`IpReputationPlugin`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests permitted directly (`Allow` without tagging).
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests tagged with `X-IP-Reputation-Score` and `X-IP-Reputation-Categories`.
    #[get(type(copy))]
    pub(crate) tagged: u64,
    /// Total requests short-circuited with a frozen `Challenge` (`429`/`403`) response.
    #[get(type(copy))]
    pub(crate) challenged: u64,
    /// Total requests short-circuited with a frozen `Block` (`403 Forbidden`) response.
    #[get(type(copy))]
    pub(crate) blocked: u64,
    /// Total requests exempted by the `O(1)` IP allowlist.
    #[get(type(copy))]
    pub(crate) allowlisted: u64,
    /// Total requests bypassed due to disabled policy or path exclusions.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total `Challenge`/`Block` matches observed non-blockingly under `monitor_only`.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total requests whose real client IP was peeled from a trusted reverse proxy header.
    #[get(type(copy))]
    pub(crate) proxy_resolved: u64,
}

/// Single 128-byte cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct IpReputationStatsStripe {
    /// Total requests inspected on this stripe.
    pub(crate) total_requests: AtomicU64,
    /// Total allowed requests on this stripe.
    pub(crate) allowed: AtomicU64,
    /// Total tagged requests on this stripe.
    pub(crate) tagged: AtomicU64,
    /// Total challenged requests on this stripe.
    pub(crate) challenged: AtomicU64,
    /// Total blocked requests on this stripe.
    pub(crate) blocked: AtomicU64,
    /// Total allowlisted requests on this stripe.
    pub(crate) allowlisted: AtomicU64,
    /// Total bypassed requests on this stripe.
    pub(crate) bypassed: AtomicU64,
    /// Total monitored dry-run hits on this stripe.
    pub(crate) monitored: AtomicU64,
    /// Total trusted-proxy IP resolutions on this stripe.
    pub(crate) proxy_resolved: AtomicU64,
}

/// 32-stripe cache-line-aligned lock-free telemetry table for [`IpReputationPlugin`].
#[derive(Debug)]
pub(crate) struct IpReputationStats {
    /// Fixed 32-stripe atomic counter array preventing cross-core false sharing.
    pub(crate) stripes: Box<[IpReputationStatsStripe; STATS_STRIPES]>,
}

/// Long-prefix (`/17..=/32`) sub-bucket attached to a DIR-16 IPv4 `/16` prefix slot.
#[derive(Clone, Debug)]
pub(crate) struct V4LongThreatBucket {
    /// Fallback `(score, flags, matched)` contributed by overlapping `/0..=/16` rules.
    pub(crate) base_packed: u32,
    /// Sorted disjoint `/17..=/32` intervals within this `/16` block.
    pub(crate) intervals: Box<[V4ThreatInterval]>,
}

/// Compiled `O(1)` DIR-16 IPv4 threat reputation table (`tbl16` + `/17..=/32` sub-buckets).
#[derive(Clone, Debug)]
pub(crate) struct V4Dir16ThreatTable {
    /// `true` when at least one IPv4 threat rule is installed.
    pub(crate) has_entries: bool,
    /// 65,536-entry `/16` direct lookup table (leaf packed value or `DIR16_INDIRECT_BIT | bucket_idx`).
    pub(crate) tbl16: Box<[u32; DIR16_TABLE_LEN]>,
    /// Compact `/17..=/32` sorted disjoint sub-buckets referenced by indirect `tbl16` entries.
    pub(crate) long_buckets: Box<[V4LongThreatBucket]>,
}

/// Compiled `O(1)` DIR-16 IPv4 boolean membership table for allowlists and trusted proxies.
#[derive(Clone, Debug)]
pub(crate) struct V4Dir16BoolTable {
    /// `true` when at least one IPv4 CIDR is installed.
    pub(crate) has_entries: bool,
    /// 65,536-entry `/16` direct lookup table (`0` = miss, `1` = full hit, `DIR16_INDIRECT_BIT | idx` = sub-bucket).
    pub(crate) tbl16: Box<[u32; DIR16_TABLE_LEN]>,
    /// Compact sorted disjoint `(start, end)` intervals for `/17..=/32` rules.
    pub(crate) long_buckets: Box<[V4BoolBucket]>,
}

/// Single disjoint IPv6 threat reputation interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct V6ThreatInterval {
    /// Inclusive IPv6 range start.
    pub(crate) start: u128,
    /// Inclusive IPv6 range end.
    pub(crate) end: u128,
    /// Merged maximum threat score (`0..=100`).
    pub(crate) score: u8,
    /// Merged bitwise OR of category flags.
    pub(crate) flags: u8,
}

/// `/8` radix CSR table of sorted disjoint IPv6 threat reputation intervals.
#[derive(Clone, Debug)]
pub(crate) struct V6ThreatRadixCsr {
    /// Bucket boundary offsets (`offsets[b]..offsets[b + 1]`).
    pub(crate) offsets: Box<[u32; CIDR_OFFSET_LEN]>,
    /// Contiguous sorted disjoint IPv6 threat intervals across all `/8` buckets.
    pub(crate) intervals: Box<[V6ThreatInterval]>,
}

/// `/8` radix CSR table of sorted disjoint IPv6 boolean membership intervals.
#[derive(Clone, Debug)]
pub(crate) struct V6CidrRadixCsr {
    /// 256-bit bitmap marking IPv6 `/8` blocks fully covered (`O(1)` bit test).
    pub(crate) full_slash8: [u64; 4],
    /// Bucket boundary offsets (`offsets[b]..offsets[b + 1]`).
    pub(crate) offsets: Box<[u32; CIDR_OFFSET_LEN]>,
    /// Contiguous sorted disjoint IPv6 intervals across all `/8` buckets.
    pub(crate) intervals: Box<[(u128, u128)]>,
}

/// Compiled dual-stack CIDR boolean membership table (`allowlist` and `trusted_proxies`).
#[derive(Clone, Debug)]
pub(crate) struct CompiledCidrMembership {
    /// `O(1)` DIR-16 IPv4 membership table.
    pub(crate) v4: V4Dir16BoolTable,
    /// Compact inline or `/8` radix CSR IPv6 membership index.
    pub(crate) v6: V6CidrIndex,
}

/// Compiled exact and segment-bounded prefix path exclusions with 256-bit mixed prefilter masks.
#[derive(Debug)]
pub(crate) struct CompiledPathExclusions {
    /// Fast flag skipping all exclusion checks when empty.
    pub(crate) has_exclusions: bool,
    /// Linear exact paths when `len <= EXACT_LINEAR_THRESHOLD`.
    pub(crate) exact_small: Box<[Box<str>]>,
    /// `XxHash3_64` exact path set when `len > EXACT_LINEAR_THRESHOLD`.
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit 2-byte mixed prefilter mask over non-root exact paths.
    pub(crate) exact_mask: [u64; 4],
    /// Minimum byte length across non-root exact paths.
    pub(crate) exact_min_len: usize,
    /// Maximum byte length across non-root exact paths.
    pub(crate) exact_max_len: usize,
    /// Whether exact `"/"` is excluded.
    pub(crate) exact_has_root: bool,
    /// Segment-bounded excluded prefixes sorted longest-first.
    pub(crate) prefixes: Box<[Box<str>]>,
    /// 256-bit 2-byte mixed prefilter mask over non-root prefixes.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum byte length across non-root prefixes.
    pub(crate) prefix_min_len: usize,
    /// Whether catch-all `"/"` prefix is excluded.
    pub(crate) prefix_has_root: bool,
}

/// Keep-alive reusable attribute slot staging a synchronous `Challenge`/`Block` action for `handle`.
pub(crate) struct PendingWireSlot {
    /// Pending short-circuit wire response action waiting to flush asynchronously.
    pub(crate) pending: Option<PendingWireAction>,
}

/// Precompiled immutable runtime backing [`IpReputationPlugin`].
#[derive(Debug)]
pub(crate) struct CompiledIpReputation {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// `O(1)` DIR-16 IPv4 threat reputation table.
    pub(crate) v4_threats: V4Dir16ThreatTable,
    /// Compact sorted disjoint IPv6 threat reputation index.
    pub(crate) v6_threats: V6ThreatIndex,
    /// `O(1)` allowlist bypass table (always overrides threat lists).
    pub(crate) allowlist: CompiledCidrMembership,
    /// Compiled trusted proxy CIDR table.
    pub(crate) trusted_proxies: CompiledCidrMembership,
    /// Maximum trusted proxy hops peeled right-to-left.
    pub(crate) max_trusted_hops: usize,
    /// Whether RFC 7239 `Forwarded` is inspected.
    pub(crate) trust_forwarded_header: bool,
    /// Whether `X-Real-IP` is inspected.
    pub(crate) trust_x_real_ip: bool,
    /// Score threshold triggering `TagOnly`.
    pub(crate) tag_score_threshold: u8,
    /// Score threshold triggering `Challenge`.
    pub(crate) challenge_score_threshold: u8,
    /// Score threshold triggering `Block`.
    pub(crate) block_score_threshold: u8,
    /// Category bitflags triggering at least `TagOnly`.
    pub(crate) tag_categories: u8,
    /// Category bitflags triggering at least `Challenge`.
    pub(crate) challenge_categories: u8,
    /// Category bitflags triggering `Block`.
    pub(crate) block_categories: u8,
    /// Challenge HTTP status code (`429` or `403`).
    pub(crate) challenge_status_code: usize,
    /// Frozen ASCII `Retry-After` seconds value for HTTP/2/HTTP/3 fallback.
    pub(crate) retry_after_str: Box<str>,
    /// Frozen `Content-Type` header for HTTP/2/HTTP/3 fallback.
    pub(crate) reject_content_type: Box<str>,
    /// Frozen `Challenge` body bytes for HTTP/2/HTTP/3 fallback.
    pub(crate) challenge_body: Box<[u8]>,
    /// Frozen `Block` body bytes for HTTP/2/HTTP/3 fallback.
    pub(crate) block_body: Box<[u8]>,
    /// Pre-frozen HTTP/1.1 `Challenge` full wire frame.
    pub(crate) wire_challenge_full: Arc<[u8]>,
    /// Pre-frozen HTTP/1.1 `Challenge` `HEAD` wire frame.
    pub(crate) wire_challenge_head: Arc<[u8]>,
    /// Pre-frozen HTTP/1.1 `Block` (`403 Forbidden`) full wire frame.
    pub(crate) wire_block_full: Arc<[u8]>,
    /// Pre-frozen HTTP/1.1 `Block` (`403 Forbidden`) `HEAD` wire frame.
    pub(crate) wire_block_head: Arc<[u8]>,
    /// Compiled exact and segment-bounded prefix path exclusions.
    pub(crate) exclusions: CompiledPathExclusions,
    /// Whether `IpReputationResponseHook` emits `X-IP-Reputation-Action`.
    pub(crate) emit_action_header: bool,
    /// Non-blocking dry-run audit mode flag.
    pub(crate) monitor_only: bool,
    /// 32-stripe cache-line-aligned atomic telemetry.
    pub(crate) stats: IpReputationStats,
}

/// Thread-safe cloneable enterprise IP reputation and threat-intelligence plugin handle.
#[derive(Clone, Debug)]
pub struct IpReputationPlugin {
    /// Shared immutable compiled runtime.
    pub(crate) inner: Arc<CompiledIpReputation>,
}

/// Opt-in request middleware evaluating IP reputation and enforcing tiered actions at priority `-164`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-164)]
pub struct IpReputationRequestHook;

/// Opt-in response middleware emitting optional `X-IP-Reputation-Action` debug echo at priority `-2`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-2)]
pub struct IpReputationResponseHook;
