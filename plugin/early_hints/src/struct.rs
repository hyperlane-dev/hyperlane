use super::*;

/// Structured RFC 8288 `Link` resource hint validated at configuration compile time.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct EarlyHintLink {
    /// Target URI or origin (for example `"/static/app.css"` or `"https://cdn.example.com"`).
    pub(crate) uri: String,
    /// RFC 8288 link relation (`preload`, `preconnect`, `modulepreload`, `dns-prefetch`).
    #[get(type(copy))]
    pub(crate) rel: EarlyHintsRel,
    /// Optional fetch destination (`as=...`) attribute.
    #[get(type(copy))]
    pub(crate) as_type: Option<EarlyHintsAs>,
    /// Optional CORS mode (`crossorigin`) attribute.
    #[get(type(copy))]
    pub(crate) crossorigin: Option<EarlyHintsCrossOrigin>,
    /// Optional priority hint (`fetchpriority=...`) attribute.
    #[get(type(copy))]
    pub(crate) fetchpriority: Option<EarlyHintsFetchPriority>,
    /// Whether to append the `; nopush` hint token.
    #[get(type(copy))]
    pub(crate) nopush: bool,
    /// Optional MIME media type (`; type="..."`).
    pub(crate) media_type: Option<String>,
    /// Optional responsive image candidate list (`; imagesrcset="..."`).
    pub(crate) imagesrcset: Option<String>,
    /// Optional responsive image sizes descriptor (`; imagesizes="..."`).
    pub(crate) imagesizes: Option<String>,
}

/// Route-scoped collection of [`EarlyHintLink`] hints attached to an exact or prefix path.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct EarlyHintsRule {
    /// Route path or segment-bounded prefix starting with `/`.
    pub(crate) path: String,
    /// Ordered list of RFC 8288 links emitted when this rule matches.
    pub(crate) links: Vec<EarlyHintLink>,
}

/// Top-level configuration for [`EarlyHintsPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct EarlyHintsConfig {
    /// Operating mode (`Enabled` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: EarlyHintsMode,
    /// Exact-match route hint rules (O(1) hash lookup).
    pub(crate) exact_rules: Vec<EarlyHintsRule>,
    /// Segment-bounded prefix route hint rules (longest-prefix trie match).
    pub(crate) prefix_rules: Vec<EarlyHintsRule>,
    /// Whether `HEAD` requests are eligible alongside `GET` (default `true`).
    #[get(type(copy))]
    pub(crate) allow_head: bool,
    /// Whether requests must advertise `text/html` in `Accept` (default `true`).
    #[get(type(copy))]
    pub(crate) require_html_accept: bool,
    /// Whether `*/*` in `Accept` satisfies `require_html_accept` (default `false`).
    #[get(type(copy))]
    pub(crate) allow_wildcard_accept: bool,
    /// Whether non-`document` `Sec-Fetch-Dest` requests are skipped (default `true`).
    #[get(type(copy))]
    pub(crate) require_document_dest: bool,
    /// Whether `X-Requested-With: XMLHttpRequest` requests are skipped (default `true`).
    #[get(type(copy))]
    pub(crate) skip_xhr: bool,
    /// Whether automated bot User-Agents are skipped (default `true`).
    #[get(type(copy))]
    pub(crate) skip_bots: bool,
    /// Custom lowercase bot User-Agent tokens (empty uses [`DEFAULT_BOT_TOKENS`]).
    pub(crate) custom_bot_tokens: Vec<String>,
    /// Whether to also inject `Link` headers onto final `2xx` responses (default `false`).
    #[get(type(copy))]
    pub(crate) inject_response_link: bool,
    /// Maximum number of links permitted per rule (default [`DEFAULT_MAX_LINKS_PER_RULE`]).
    #[get(type(copy))]
    pub(crate) max_links_per_rule: usize,
}

/// Immutable telemetry snapshot reported by [`EarlyHintsEngine::metrics`] and [`EarlyHintsPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct EarlyHintsMetricsSnapshot {
    /// Total requests that matched and emitted (or in monitor mode, evaluated) Early Hints.
    #[get(type(copy))]
    pub(crate) emitted: u64,
    /// Total requests skipped due to a disallowed HTTP method.
    #[get(type(copy))]
    pub(crate) skipped_method: u64,
    /// Total requests skipped because no exact or prefix rule matched.
    #[get(type(copy))]
    pub(crate) skipped_route: u64,
    /// Total requests skipped by `Accept`, `Sec-Fetch-Dest`, XHR, bot, HTTP/1.0, or duplicate gating.
    #[get(type(copy))]
    pub(crate) skipped_filter: u64,
    /// Total individual RFC 8288 link hints emitted across all matched requests.
    #[get(type(copy))]
    pub(crate) links_total: u64,
    /// Total responses enriched with final `Link` headers by [`EarlyHintsResponseHook`].
    #[get(type(copy))]
    pub(crate) response_links_injected: u64,
}

/// Pre-serialized frozen hint payload compiled once per route rule.
pub(crate) struct CompiledHintRule {
    /// Frozen HTTP/1.1 `103 Early Hints\r\nLink: ...\r\n\r\n` wire bytes.
    pub(crate) wire_103: Arc<[u8]>,
    /// Individual RFC 8288 `Link` header values for H2/H3/final-response injection.
    pub(crate) link_headers: Vec<String>,
    /// Bitmask bit `(1u64 << (rule_idx & 63))` used for O(1) duplicate suppression per request.
    pub(crate) rule_bit: u64,
    /// Number of links in this rule for lock-free telemetry accounting.
    pub(crate) link_count: u64,
    /// Pre-cached `Arc` carrying `rule_bit` for zero-alloc first-time attribute insertion.
    pub(crate) emitted_bit_arc: ArcAnySendSync,
    /// Pre-cached `Arc` carrying `rule_idx` for zero-alloc response/wire attribute insertion.
    pub(crate) matched_rule_arc: ArcAnySendSync,
}

/// Segment-bounded prefix trie node mapping URL path segments to compiled rule indices.
#[derive(Default)]
pub(crate) struct PrefixTrieNode {
    /// Compiled rule index if a prefix rule terminates at this segment.
    pub(crate) rule_idx: Option<usize>,
    /// Flat child transitions used when `children.len() <= PREFIX_SMALL_CHILDREN_MAX`.
    pub(crate) small_children: Vec<(Box<str>, usize)>,
    /// Child segment transitions (`segment -> child node index`).
    pub(crate) children: HashMapXxHash3_64<String, usize>,
}

/// Compiled 2-byte Teddy nibble-mask prefilter accelerating multi-token bot User-Agent scans on ARM64 NEON.
#[cfg(target_arch = "aarch64")]
pub(crate) struct BotTeddyFilter {
    /// Low-nibble bucket mask for byte 0 of each bot token.
    pub(crate) lo0: [u8; 16],
    /// High-nibble bucket mask for byte 0 of each bot token.
    pub(crate) hi0: [u8; 16],
    /// Low-nibble bucket mask for byte 1 of each bot token.
    pub(crate) lo1: [u8; 16],
    /// High-nibble bucket mask for byte 1 of each bot token.
    pub(crate) hi1: [u8; 16],
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker cores.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct EarlyHintsTelemetryStripe {
    /// Emitted Early Hints request count.
    pub(crate) emitted: AtomicU64,
    /// Method-filtered request count.
    pub(crate) skipped_method: AtomicU64,
    /// Unmatched-route request count.
    pub(crate) skipped_route: AtomicU64,
    /// Capability/predicate/duplicate-filtered request count.
    pub(crate) skipped_filter: AtomicU64,
    /// Total links emitted.
    pub(crate) links_total: AtomicU64,
    /// Total responses enriched with `Link` headers.
    pub(crate) response_links_injected: AtomicU64,
}

/// Reusable keep-alive context marker carrying a staged pending HTTP/1.1 `103` wire rule index.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PendingWireRule {
    /// Pending rule index awaiting async `103` wire flush, or `None` when consumed.
    pub(crate) rule_idx: Option<usize>,
}

/// Shared immutable compiled state backing [`EarlyHintsEngine`].
pub(crate) struct EarlyHintsEngineInner {
    /// Operating mode (`Enabled` or `Monitor`).
    pub(crate) mode: EarlyHintsMode,
    /// Compiled rule table indexed by exact map and prefix trie.
    pub(crate) rules: Vec<CompiledHintRule>,
    /// Linear small-set exact-path routes (`<= EXACT_LINEAR_THRESHOLD`) avoiding hashing.
    pub(crate) exact_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` exact-path lookup mapping normalized path -> index in `rules`.
    pub(crate) exact_map: HashMapXxHash3_64<String, usize>,
    /// 64-bit length mask over exact-path route byte lengths.
    pub(crate) exact_len_mask: u64,
    /// 256-bit prefilter mask over byte 1 of non-root exact routes.
    pub(crate) exact_first_mask: [u64; 4],
    /// Compiled rule index for exact root `"/"` route, if registered.
    pub(crate) exact_root_rule: Option<usize>,
    /// Flat arena of segment-bounded prefix trie nodes (index 0 is root).
    pub(crate) prefix_nodes: Vec<PrefixTrieNode>,
    /// 256-bit prefilter mask over byte 1 of root-level prefix trie child segments.
    pub(crate) prefix_root_first_mask: [u64; 4],
    /// Whether any prefix rule is registered (avoids trie traversal when false).
    pub(crate) has_prefixes: bool,
    /// Whether `HEAD` requests are permitted.
    pub(crate) allow_head: bool,
    /// Whether `Accept` must contain `text/html`.
    pub(crate) require_html_accept: bool,
    /// Whether `*/*` satisfies HTML `Accept` gating.
    pub(crate) allow_wildcard_accept: bool,
    /// Whether non-`document` `Sec-Fetch-Dest` requests are skipped.
    pub(crate) require_document_dest: bool,
    /// Whether `X-Requested-With: XMLHttpRequest` requests are skipped.
    pub(crate) skip_xhr: bool,
    /// Whether automated bot User-Agents are skipped.
    pub(crate) skip_bots: bool,
    /// Normalized lowercase bot substrings to match against `User-Agent`.
    pub(crate) bot_tokens: Vec<String>,
    /// Optional compiled 2-byte NEON Teddy prefilter when all bot tokens have length `>= 2`.
    #[cfg(target_arch = "aarch64")]
    pub(crate) bot_teddy: Option<BotTeddyFilter>,
    /// Whether [`EarlyHintsResponseHook`] injects `Link` headers on final `2xx` responses.
    pub(crate) inject_response_link: bool,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[EarlyHintsTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Borrowed gating request headers extracted in a single pass over compact header maps.
pub(crate) struct GatingHeaders<'a> {
    /// Borrowed `Accept` header value queue.
    pub(crate) accept: Option<&'a VecDeque<String>>,
    /// Borrowed `Sec-Fetch-Dest` header value queue.
    pub(crate) dest: Option<&'a VecDeque<String>>,
    /// Borrowed `X-Requested-With` header value queue.
    pub(crate) xhr: Option<&'a VecDeque<String>>,
    /// Borrowed `User-Agent` header value queue.
    pub(crate) ua: Option<&'a VecDeque<String>>,
}

/// Compiled zero-allocation HTTP `103 Early Hints` engine safe to share across worker threads.
#[derive(Clone)]
pub struct EarlyHintsEngine {
    /// Immutable compiled route matcher, frozen wire payloads, and striped telemetry.
    pub(crate) inner: Arc<EarlyHintsEngineInner>,
}

/// Zero-sized namespace exposing [`EarlyHintsPlugin`] lifecycle, compilation, and telemetry APIs.
pub struct EarlyHintsPlugin;

/// Automatic request middleware emitting HTTP `103 Early Hints` at priority `-71`.
#[request_middleware(-71)]
pub struct EarlyHintsRequestHook;

/// Automatic response middleware injecting fallback RFC 8288 `Link` headers at priority `-56`.
#[response_middleware(-56)]
pub struct EarlyHintsResponseHook;
