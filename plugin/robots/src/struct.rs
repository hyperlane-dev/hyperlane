use super::*;

/// One RFC 9309 `User-agent` rule group containing `Allow`, `Disallow`, and optional `Crawl-delay` directives.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RobotsGroup {
    /// One or more crawler product tokens (for example `["*"]` or `["GPTBot", "ClaudeBot"]`).
    pub(crate) user_agents: Vec<String>,
    /// RFC 9309 `Allow` path patterns (may include `*` wildcards and trailing `$` end anchors).
    pub(crate) allows: Vec<String>,
    /// RFC 9309 `Disallow` path patterns (empty string `""` explicitly disallows nothing).
    pub(crate) disallows: Vec<String>,
    /// Optional non-standard `Crawl-delay` hint in seconds emitted in `/robots.txt`.
    #[get(type(copy))]
    pub(crate) crawl_delay: Option<u32>,
}

/// Host-specific `/robots.txt` and crawler enforcement override matched against the incoming `Host` header.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RobotsHostPolicy {
    /// Target hostname (case-insensitive, port ignored during matching, for example `"staging.example.com"`).
    pub(crate) host: String,
    /// Ordered RFC 9309 rule groups active for this host.
    pub(crate) groups: Vec<RobotsGroup>,
    /// Sitemap URLs advertised for this host.
    pub(crate) sitemaps: Vec<String>,
    /// Optional `Host:` directive emitted at the end of `/robots.txt`.
    pub(crate) canonical_host: Option<String>,
}

/// Compiled response policy rule emitting an `X-Robots-Tag` header for matching request paths.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RobotsTagRule {
    /// Path matching strategy (`Exact`, `Prefix`, or `Suffix`).
    #[get(type(copy))]
    pub(crate) match_kind: RobotsPathMatchKind,
    /// Path or suffix pattern matched against the incoming request path.
    pub(crate) pattern: String,
    /// Optional crawler product token scoping the header (for example `Some("googlebot")` -> `"googlebot: noindex"`).
    pub(crate) bot_name: Option<String>,
    /// Ordered list of [`RobotsDirective`] values serialized into the `X-Robots-Tag` header.
    pub(crate) directives: Vec<RobotsDirective>,
}

/// Top-level configuration compiled into an immutable [`RobotsEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RobotsConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: RobotsMode,
    /// Whether incoming requests carrying matching crawler `User-Agent` tokens are actively evaluated against `Disallow` rules.
    #[get(type(copy))]
    pub(crate) enforce_crawlers: bool,
    /// Whether `/robots.txt` (`GET` & `HEAD`) is served directly by [`RobotsRequestHook`] (default `true`).
    #[get(type(copy))]
    pub(crate) serve_robots_txt: bool,
    /// Path serving the compiled `/robots.txt` document (default `"/robots.txt"`).
    pub(crate) robots_path: String,
    /// `Cache-Control` header value emitted on `/robots.txt` responses (default `"public, max-age=3600"`).
    pub(crate) cache_control: String,
    /// Whether strong `ETag` and conditional `If-None-Match` (`304`) are enabled on `/robots.txt` (default `true`).
    #[get(type(copy))]
    pub(crate) emit_etag: bool,
    /// Ordered default RFC 9309 rule groups.
    pub(crate) groups: Vec<RobotsGroup>,
    /// Sitemap URLs appended to the default `/robots.txt` document.
    pub(crate) sitemaps: Vec<String>,
    /// Optional `Host:` directive appended to the default `/robots.txt` document.
    pub(crate) canonical_host: Option<String>,
    /// Host-specific `/robots.txt` and crawler rule overrides.
    pub(crate) host_overrides: Vec<RobotsHostPolicy>,
    /// Path-scoped `X-Robots-Tag` response header rules.
    pub(crate) tag_rules: Vec<RobotsTagRule>,
    /// Optional fallback `X-Robots-Tag` directives applied when no specific `tag_rules` entry matches.
    pub(crate) default_tag_directives: Vec<RobotsDirective>,
    /// Exact paths excluded from crawler enforcement and `X-Robots-Tag` injection.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from crawler enforcement and `X-Robots-Tag` injection.
    pub(crate) excluded_prefixes: Vec<String>,
    /// HTTP methods excluded from crawler enforcement and `X-Robots-Tag` injection.
    pub(crate) excluded_methods: Vec<Method>,
    /// Plain-text response body emitted on `403 Forbidden` crawler rejections.
    pub(crate) blocked_body: String,
}

/// Evaluation result returned by [`RobotsEngine::evaluate_crawler`] and optionally stored in [`Context`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct RobotsEvaluation {
    /// Whether the evaluated crawler is permitted to access the target path.
    #[get(type(copy))]
    pub(crate) allowed: bool,
    /// Lowercased user-agent token of the matching RFC 9309 group, if any.
    pub(crate) matched_group_agent: Option<String>,
    /// Winning RFC 9309 `Allow` or `Disallow` rule pattern, if any.
    pub(crate) matched_rule: Option<String>,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RobotsMetricsSnapshot {
    /// Total `/robots.txt` `200 OK` responses served (`GET` and `HEAD`).
    #[get(type(copy))]
    pub(crate) robots_txt_served: u64,
    /// Total `/robots.txt` `304 Not Modified` responses served.
    #[get(type(copy))]
    pub(crate) robots_txt_not_modified: u64,
    /// Total responses stamped with one or more `X-Robots-Tag` headers.
    #[get(type(copy))]
    pub(crate) x_robots_tagged: u64,
    /// Total disallowed crawler requests rejected with `403 Forbidden` in `Enforce` mode.
    #[get(type(copy))]
    pub(crate) crawlers_blocked: u64,
    /// Total disallowed crawler requests observed in `Monitor` mode.
    #[get(type(copy))]
    pub(crate) crawlers_monitored: u64,
    /// Total requests skipped due to path, prefix, or method exclusions.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Compiled RFC 9309 `Allow`/`Disallow` rule pattern sorted by longest-match specificity.
pub(crate) struct CompiledRulePattern {
    /// `true` for `Allow`, `false` for `Disallow`.
    pub(crate) allow: bool,
    /// Original normalized rule pattern string for diagnostics.
    pub(crate) raw: String,
    /// Literal byte segments split on `*` wildcards.
    pub(crate) segments: Box<[Box<[u8]>]>,
    /// `true` when pattern ends with `$` (must match end of path).
    pub(crate) anchored_end: bool,
    /// `true` when pattern contains no `*` and no `$` (enables `O(1)` prefix check).
    pub(crate) simple_prefix: bool,
    /// RFC 9309 match specificity length (raw pattern byte length).
    pub(crate) specificity: usize,
}

/// Compiled RFC 9309 user-agent rule group.
pub(crate) struct CompiledGroup {
    /// Lowercased non-wildcard user-agent tokens belonging to this group.
    pub(crate) agents_lower: Box<[Box<[u8]>]>,
    /// Canonical lowercase string forms matching `agents_lower`.
    pub(crate) agents_str: Box<[String]>,
    /// `true` when this group contains the wildcard `*` agent token.
    pub(crate) is_wildcard: bool,
    /// Compiled `Allow`/`Disallow` rules sorted descending by `(specificity, allow)`.
    pub(crate) rules: Box<[CompiledRulePattern]>,
}

/// Mutable RFC 9309 longest-match accumulator updated during single-pass crawler prefilter verification.
pub(crate) struct AgentMatchState<'a> {
    /// Longest matched crawler token byte length so far.
    pub(crate) best_len: usize,
    /// Winning matched crawler token string.
    pub(crate) best_name: Option<&'a str>,
    /// Bitmask of groups matching `best_len` when `groups.len() <= 64`.
    pub(crate) best_group_mask: u64,
    /// Whether bitmask group tracking is active (`groups.len() <= 64`).
    pub(crate) use_mask: bool,
}

/// Reference to one compiled non-wildcard crawler token inside [`CompiledPolicyDoc::groups`].
#[derive(Clone, Copy)]
pub(crate) struct CompiledAgentEntry {
    /// Owning group index inside [`CompiledPolicyDoc::groups`].
    pub(crate) group_idx: usize,
    /// Agent token index inside [`CompiledGroup::agents_lower`].
    pub(crate) agent_idx: usize,
    /// Byte length of the lowercased crawler token.
    pub(crate) len: usize,
}

/// Multi-pattern 2-byte Teddy / LUT prefilter accelerating case-insensitive crawler `User-Agent` matching.
pub(crate) struct CompiledAgentPrefilter {
    /// Exact 256-entry first-byte bucket mask indexed by `(byte | 0x20)`.
    pub(crate) first_mask: [u8; 256],
    /// Exact 256-entry second-byte bucket mask indexed by `(byte | 0x20)`.
    pub(crate) second_mask: [u8; 256],
    /// SIMD low-nibble lookup table for the first folded token byte.
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    pub(crate) b0_lo: [u8; 16],
    /// SIMD high-nibble lookup table for the first folded token byte.
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    pub(crate) b0_hi: [u8; 16],
    /// SIMD low-nibble lookup table for the second folded token byte.
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    pub(crate) b1_lo: [u8; 16],
    /// SIMD high-nibble lookup table for the second folded token byte.
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    pub(crate) b1_hi: [u8; 16],
    /// Eight candidate buckets sorted descending by token length for longest-match pruning.
    pub(crate) buckets: [Box<[CompiledAgentEntry]>; TEDDY_BUCKETS],
    /// Any single-byte non-wildcard agent tokens evaluated directly.
    pub(crate) short_entries: Box<[CompiledAgentEntry]>,
    /// `true` when at least one non-wildcard crawler token exists in this policy.
    pub(crate) has_named_agents: bool,
    /// `true` when at least one `>= 2`-byte crawler token exists in `buckets`.
    pub(crate) has_two_byte_agents: bool,
}

/// Compiled `/robots.txt` document, frozen HTTP/1.1 wire buffers, and compiled crawler rules for one host scope.
pub(crate) struct CompiledPolicyDoc {
    /// Pre-serialized `/robots.txt` UTF-8 text bytes.
    pub(crate) body: Box<[u8]>,
    /// Pre-computed strong ETag (`"<16-hex>"`).
    pub(crate) etag: String,
    /// Frozen HTTP/1.1 `200 OK` full response wire bytes (`GET`).
    pub(crate) wire_200_get: Box<[u8]>,
    /// Frozen HTTP/1.1 `200 OK` header-only wire bytes (`HEAD`).
    pub(crate) wire_200_head: Box<[u8]>,
    /// Frozen HTTP/1.1 `304 Not Modified` wire bytes.
    pub(crate) wire_304: Box<[u8]>,
    /// Compiled RFC 9309 user-agent rule groups.
    pub(crate) groups: Box<[CompiledGroup]>,
    /// Precomputed 64-bit bitmask of wildcard (`User-agent: *`) group indices when `groups.len() <= 64`.
    pub(crate) wildcard_group_mask: u64,
    /// Precomputed multi-pattern 3-byte crawler token prefilter.
    pub(crate) prefilter: CompiledAgentPrefilter,
    /// Precomputed flag indicating whether any rule in this policy can disallow a path.
    pub(crate) has_disallow_rules: bool,
}

/// Compiled `X-Robots-Tag` response rule with pre-formatted header value.
pub(crate) struct CompiledTagRule {
    /// Path matching strategy (`Exact`, `Prefix`, or `Suffix`).
    pub(crate) match_kind: RobotsPathMatchKind,
    /// Normalized path or suffix pattern.
    pub(crate) pattern: String,
    /// Pre-formatted `X-Robots-Tag` header value ready for zero-alloc emission.
    pub(crate) header_value: String,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RobotsTelemetryStripe {
    /// `/robots.txt` `200 OK` responses served.
    pub(crate) robots_txt_served: AtomicU64,
    /// `/robots.txt` `304 Not Modified` responses served.
    pub(crate) robots_txt_not_modified: AtomicU64,
    /// Responses stamped with `X-Robots-Tag`.
    pub(crate) x_robots_tagged: AtomicU64,
    /// Disallowed crawlers blocked in `Enforce` mode.
    pub(crate) crawlers_blocked: AtomicU64,
    /// Disallowed crawlers monitored in `Monitor` mode.
    pub(crate) crawlers_monitored: AtomicU64,
    /// Requests skipped due to exclusions.
    pub(crate) skipped: AtomicU64,
}

/// Shared immutable compiled state backing [`RobotsEngine`].
pub(crate) struct RobotsEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: RobotsMode,
    /// Whether active crawler enforcement/monitoring is enabled.
    pub(crate) enforce_crawlers: bool,
    /// Whether `/robots.txt` serving is enabled.
    pub(crate) serve_robots_txt: bool,
    /// Normalized path serving `/robots.txt`.
    pub(crate) robots_path: String,
    /// `Cache-Control` header value for `/robots.txt` structured responses.
    pub(crate) cache_control: String,
    /// Whether `ETag` and `If-None-Match` conditional responses are active.
    pub(crate) emit_etag: bool,
    /// Default compiled `/robots.txt` policy document.
    pub(crate) default_policy: CompiledPolicyDoc,
    /// Host-specific compiled policy overrides indexed by lowercased hostname.
    pub(crate) host_policies: Box<[CompiledPolicyDoc]>,
    /// Compact linear host-override index used when `host_policies.len() <= SMALL_HOST_OVERRIDE_LIMIT`.
    pub(crate) host_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` lowercased hostname -> index into `host_policies`.
    pub(crate) host_index: HashMapXxHash3_64<String, usize>,
    /// Compiled `X-Robots-Tag` path rules evaluated in declaration order.
    pub(crate) tag_rules: Box<[CompiledTagRule]>,
    /// 256-bit first-byte mask over non-root exact `X-Robots-Tag` rules.
    pub(crate) tag_exact_first_mask: [u64; 4],
    /// 64-bit length bitmask over exact `X-Robots-Tag` rules.
    pub(crate) tag_exact_len_mask: u64,
    /// 256-bit first-byte mask over non-root prefix `X-Robots-Tag` rules.
    pub(crate) tag_prefix_first_mask: [u64; 4],
    /// Whether any prefix `X-Robots-Tag` rule targets root `"/"`.
    pub(crate) tag_has_root_prefix: bool,
    /// Minimum non-root prefix `X-Robots-Tag` byte length.
    pub(crate) tag_min_prefix_len: usize,
    /// 256-bit last-byte mask over suffix `X-Robots-Tag` rules.
    pub(crate) tag_suffix_last_mask: [u64; 4],
    /// Minimum suffix `X-Robots-Tag` byte length.
    pub(crate) tag_min_suffix_len: usize,
    /// Optional pre-formatted fallback `X-Robots-Tag` value when no specific rule matches.
    pub(crate) default_tag_value: Option<String>,
    /// Bitmask of excluded HTTP methods for `O(1)` bit-test.
    pub(crate) excluded_methods_mask: u16,
    /// Small linear list of excluded exact paths (`<= EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_small: Box<[String]>,
    /// Hash set of excluded exact paths (`> EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length bitmask over exact excluded paths.
    pub(crate) excluded_path_len_mask: u64,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[String]>,
    /// Minimum byte length across non-root `excluded_prefixes`.
    pub(crate) min_excluded_prefix_len: usize,
    /// 256-bit prefilter mask over byte index 1 of non-root `excluded_prefixes`.
    pub(crate) excluded_prefix_byte1_mask: [u64; 4],
    /// Whether any excluded prefix equals `"/"`.
    pub(crate) has_root_excluded_prefix: bool,
    /// Precomputed flag indicating whether any exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Plain-text body bytes for `403 Forbidden` crawler rejections.
    pub(crate) blocked_body: Box<[u8]>,
    /// Frozen HTTP/1.1 `403 Forbidden` wire response bytes.
    pub(crate) wire_403: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[RobotsTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation RFC 9309 robots & `X-Robots-Tag` engine.
#[derive(Clone)]
pub struct RobotsEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<RobotsEngineInner>,
}

/// Zero-sized namespace exposing [`RobotsPlugin`] initialization, lifecycle, context access, and telemetry APIs.
pub struct RobotsPlugin;

/// Opt-in request middleware automatically registered at priority `-111` serving `/robots.txt` and enforcing crawler policies.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-111)]
pub struct RobotsRequestHook;

/// Opt-in response middleware automatically registered at priority `-63` emitting compiled `X-Robots-Tag` headers.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-63)]
pub struct RobotsResponseHook;
