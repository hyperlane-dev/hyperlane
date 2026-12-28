use super::*;

/// Declarative exact or segment-bounded prefix URL redirect rule.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RedirectRule {
    /// Source path or segment-bounded prefix starting with `/`.
    pub(crate) source: String,
    /// Relative destination path (`/...`) or absolute `http(s)://...` URL.
    pub(crate) target: String,
    /// Optional source host scope (matched case-insensitively without default `:80`/`:443`).
    pub(crate) host: Option<String>,
    /// HTTP redirect status code (`301`/`302`/`307`/`308`).
    #[get(type(copy))]
    pub(crate) status: RedirectStatus,
    /// Whether to append the incoming request query string when `target` omits `?`.
    #[get(type(copy))]
    pub(crate) preserve_query: bool,
}

/// Top-level configuration for [`RedirectEngine`] and [`RedirectPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RedirectConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: RedirectMode,
    /// Exact-path redirect rules indexed in `O(1)` via `HashMapXxHash3_64`.
    pub(crate) exact_rules: Vec<RedirectRule>,
    /// Segment-bounded prefix redirect rules indexed in a flat prefix trie.
    pub(crate) prefix_rules: Vec<RedirectRule>,
    /// Whether plaintext HTTP requests are upgraded to `https://`.
    #[get(type(copy))]
    pub(crate) force_https: bool,
    /// Whether `X-Forwarded-Proto` and RFC 7239 `Forwarded` are trusted for HTTPS detection.
    #[get(type(copy))]
    pub(crate) trust_forwarded_proto: bool,
    /// Redirect status emitted when upgrading HTTP to HTTPS.
    #[get(type(copy))]
    pub(crate) https_redirect_status: RedirectStatus,
    /// Host canonicalization strategy (`None`, `ForceWww`, `ForceApex`, or `Fixed`).
    pub(crate) host_canonicalization: HostCanonicalization,
    /// Redirect status emitted for host canonicalization.
    #[get(type(copy))]
    pub(crate) host_redirect_status: RedirectStatus,
    /// Trailing-slash normalization policy (`Preserve`, `Strip`, or `Enforce`).
    #[get(type(copy))]
    pub(crate) trailing_slash: TrailingSlashPolicy,
    /// Redirect status emitted for trailing-slash normalization.
    #[get(type(copy))]
    pub(crate) slash_redirect_status: RedirectStatus,
    /// Whether canonicalization redirects preserve incoming query parameters (default `true`).
    #[get(type(copy))]
    pub(crate) preserve_query_on_canonical: bool,
    /// Whether arbitrary valid `http(s)://` external targets are allowed (default `false`).
    #[get(type(copy))]
    pub(crate) allow_external_targets: bool,
    /// Explicitly allowlisted external target hosts (exact or `.suffix` subdomain match).
    pub(crate) allowed_target_hosts: Vec<String>,
    /// Maximum redirect chain depth checked at compile time and via `X-Redirect-Hops`.
    #[get(type(copy))]
    pub(crate) max_redirect_chain: usize,
    /// Exact request paths excluded from all redirect and canonicalization rules.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from all redirect and canonicalization rules.
    pub(crate) excluded_prefixes: Vec<String>,
    /// Hostnames excluded from all redirect and canonicalization rules.
    pub(crate) excluded_hosts: Vec<String>,
    /// HTTP methods excluded from all redirect and canonicalization rules.
    pub(crate) excluded_methods: Vec<Method>,
}

/// Evaluation outcome produced by [`RedirectEngine::evaluate`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct RedirectDecision {
    /// Classification of the redirect rule or canonicalization that fired.
    #[get(type(copy))]
    pub(crate) reason: RedirectReason,
    /// Redirect status code when a redirect target was selected.
    #[get(type(copy))]
    pub(crate) status: Option<RedirectStatus>,
    /// Resolved `Location` header value when a redirect target was selected.
    pub(crate) location: Option<String>,
    /// `true` when the redirect is enforced (not monitor-only) and ready to short-circuit.
    #[get(type(copy))]
    pub(crate) enforced: bool,
}

/// Immutable telemetry snapshot aggregated across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RedirectMetricsSnapshot {
    /// Requests redirected (or monitored) via exact path rules.
    #[get(type(copy))]
    pub(crate) redirected_exact: u64,
    /// Requests redirected (or monitored) via segment-bounded prefix trie rules.
    #[get(type(copy))]
    pub(crate) redirected_prefix: u64,
    /// Requests redirected (or monitored) via HTTPS scheme upgrade.
    #[get(type(copy))]
    pub(crate) redirected_https: u64,
    /// Requests redirected (or monitored) via host canonicalization.
    #[get(type(copy))]
    pub(crate) redirected_host: u64,
    /// Requests redirected (or monitored) via trailing-slash normalization.
    #[get(type(copy))]
    pub(crate) redirected_slash: u64,
    /// Requests bypassed by exclusions, loop prevention, or non-matching paths.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Pre-compiled redirect rule storing frozen HTTP/1.1 wire bytes and metadata.
pub(crate) struct CompiledRedirectRule {
    /// Normalized source prefix/path (retained for suffix slicing on prefix hits).
    pub(crate) source: String,
    /// Validated destination path or absolute URL.
    pub(crate) target: String,
    /// Redirect HTTP status code.
    pub(crate) status: RedirectStatus,
    /// Whether incoming query parameters should be preserved when `target` omits `?`.
    pub(crate) preserve_query: bool,
    /// Precomputed flag indicating whether `target` already contains `?`.
    pub(crate) target_has_query: bool,
    /// Precomputed flag indicating whether `target` is an absolute `http(s)://` URL.
    pub(crate) target_is_absolute: bool,
    /// Pre-serialized frozen HTTP/1.1 `3xx` wire response for static zero-alloc hits.
    pub(crate) frozen_wire: Vec<u8>,
}

/// Segment-bounded prefix trie node mapping URL segments to compiled redirect rules.
#[derive(Default)]
pub(crate) struct PrefixTrieNode {
    /// Global prefix rule terminating at this segment, if any.
    pub(crate) global_rule: Option<usize>,
    /// Host-scoped prefix rules `(lowercased_host, rule_idx)` terminating at this segment.
    pub(crate) host_rules: Vec<(String, usize)>,
    /// Inline small child transitions (`<= 4`) avoiding `XxHash3_64` per path segment.
    pub(crate) small_children: Vec<(Box<str>, usize)>,
    /// Overflow child path segment transitions (`segment -> child node index`).
    pub(crate) children: HashMapXxHash3_64<String, usize>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RedirectTelemetryStripe {
    /// Exact rule redirect count.
    pub(crate) redirected_exact: AtomicU64,
    /// Prefix rule redirect count.
    pub(crate) redirected_prefix: AtomicU64,
    /// HTTPS upgrade redirect count.
    pub(crate) redirected_https: AtomicU64,
    /// Host canonicalization redirect count.
    pub(crate) redirected_host: AtomicU64,
    /// Trailing-slash normalization redirect count.
    pub(crate) redirected_slash: AtomicU64,
    /// Skipped/bypassed/unmatched request count.
    pub(crate) skipped: AtomicU64,
}

/// Borrowed redirect-relevant request headers extracted in a single small-map scan.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedRedirectHeaders<'a> {
    /// Borrowed last `Host` header value, if present.
    pub(crate) host: Option<&'a str>,
    /// Borrowed last `X-Redirect-Hops` header value, if present.
    pub(crate) hops: Option<&'a str>,
    /// Borrowed last `X-Forwarded-Proto` header value, if present.
    pub(crate) x_forwarded_proto: Option<&'a str>,
    /// Borrowed last `Forwarded` header value, if present.
    pub(crate) forwarded: Option<&'a str>,
}

/// Shared immutable compiled state backing [`RedirectEngine`].
pub(crate) struct RedirectEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: RedirectMode,
    /// Flat rule table indexed by exact maps and prefix trie.
    pub(crate) rules: Vec<CompiledRedirectRule>,
    /// Compact linear exact-path lookup used when global exact rules `<= SMALL_EXACT_RULE_LIMIT`.
    pub(crate) exact_global_small: Box<[(Box<str>, usize)]>,
    /// `O(1)` global exact-path lookup (`path -> rule_idx`) used when count `> SMALL_EXACT_RULE_LIMIT`.
    pub(crate) exact_global: HashMapXxHash3_64<String, usize>,
    /// `O(1)` host-scoped exact-path lookup (`lowercased_host -> (path -> rule_idx)`).
    pub(crate) exact_by_host: HashMapXxHash3_64<String, HashMapXxHash3_64<String, usize>>,
    /// Precomputed flag indicating whether any exact rule is registered.
    pub(crate) has_exact_rules: bool,
    /// 256-bit prefilter mask over byte 1 of exact rule paths.
    pub(crate) exact_first_mask: [u64; 4],
    /// 64-bit length bitmask over exact rule paths.
    pub(crate) exact_len_mask: u64,
    /// Minimum exact rule path byte length.
    pub(crate) min_exact_len: usize,
    /// Maximum exact rule path byte length.
    pub(crate) max_exact_len: usize,
    /// Whether a root `"/"` exact rule exists.
    pub(crate) has_root_exact: bool,
    /// Arena of segment-bounded prefix trie nodes (node `0` is root).
    pub(crate) prefix_nodes: Vec<PrefixTrieNode>,
    /// Whether any prefix rule is registered.
    pub(crate) has_prefixes: bool,
    /// 256-bit prefilter mask over byte 1 of non-root prefix rule paths.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Whether a root `"/"` prefix rule exists.
    pub(crate) has_root_prefix: bool,
    /// Whether HTTPS upgrades are enabled.
    pub(crate) force_https: bool,
    /// Whether `X-Forwarded-Proto` / `Forwarded` headers are trusted.
    pub(crate) trust_forwarded_proto: bool,
    /// Status emitted for HTTPS upgrades.
    pub(crate) https_redirect_status: RedirectStatus,
    /// Host canonicalization strategy (lowercased fixed host when `Fixed`).
    pub(crate) host_canonicalization: HostCanonicalization,
    /// Status emitted for host canonicalization.
    pub(crate) host_redirect_status: RedirectStatus,
    /// Trailing-slash policy.
    pub(crate) trailing_slash: TrailingSlashPolicy,
    /// Status emitted for trailing-slash normalization.
    pub(crate) slash_redirect_status: RedirectStatus,
    /// Whether canonical redirects preserve query parameters.
    pub(crate) preserve_query_on_canonical: bool,
    /// Maximum hop threshold checked against `X-Redirect-Hops`.
    pub(crate) max_redirect_chain: usize,
    /// Bitmask of excluded HTTP methods for `O(1)` bit-test.
    pub(crate) excluded_methods_mask: u16,
    /// Small list of excluded exact paths (`<= EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_small: Vec<String>,
    /// Hash set of excluded exact paths (`> EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Vec<String>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_path_first_mask: [u64; 4],
    /// Whether a root `"/"` excluded path or prefix exists.
    pub(crate) has_root_excluded_path: bool,
    /// Whether any excluded path or excluded prefix is configured.
    pub(crate) has_path_exclusions: bool,
    /// Small list of lowercased excluded hosts (`<= EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_hosts_small: Vec<String>,
    /// Hash set of lowercased excluded hosts (`> EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_hosts_set: Option<HashSetXxHash3_64<String>>,
    /// Whether any excluded host is configured.
    pub(crate) has_host_exclusions: bool,
    /// Precomputed flag indicating whether any exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Precomputed flag indicating whether any canonicalization policy is active.
    pub(crate) has_canonicalization: bool,
    /// Precomputed flag indicating whether request `Host` validation is required on non-matching paths.
    pub(crate) needs_host: bool,
    /// 32-stripe cache-line-aligned atomic telemetry array.
    pub(crate) telemetry: Box<[RedirectTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled zero-allocation URL redirect and canonicalization engine safe to share across threads.
#[derive(Clone)]
pub struct RedirectEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<RedirectEngineInner>,
}

/// Zero-sized namespace exposing [`RedirectPlugin`] compilation, lifecycle, and telemetry APIs.
pub struct RedirectPlugin;

/// Automatic request middleware enforcing URL redirects and canonicalization at priority `-97`.
#[request_middleware(-97)]
pub struct RedirectRequestHook;
