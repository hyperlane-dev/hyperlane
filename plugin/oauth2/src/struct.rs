use super::*;

/// RFC 7662 token introspection record returned by a [`TokenIntrospector`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct OAuth2IntrospectionRecord {
    /// Whether the authorization server considers this token currently active (`active`).
    #[get(type(copy))]
    pub(crate) active: bool,
    /// Subject identifier (`sub`).
    pub(crate) subject: String,
    /// OAuth 2.0 client identifier (`client_id`).
    #[get(type(clone))]
    pub(crate) client_id: Option<String>,
    /// Issuer identifier (`iss`).
    #[get(type(clone))]
    pub(crate) issuer: Option<String>,
    /// Audience list (`aud`).
    pub(crate) audiences: Vec<String>,
    /// Optional multi-tenant identifier claim.
    #[get(type(clone))]
    pub(crate) tenant: Option<String>,
    /// Granted OAuth 2.0 scope names (`scope`).
    pub(crate) scopes: Vec<String>,
    /// Optional expiration Unix timestamp in seconds (`exp`).
    #[get(type(copy))]
    pub(crate) exp: Option<u64>,
    /// Token type label (defaults to `"Bearer"`).
    pub(crate) token_type: String,
}

/// Authenticated OAuth 2.0 principal attached to [`Context`] under [`ATTR_OAUTH2_PRINCIPAL`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OAuth2Principal {
    /// Authenticated subject identifier (`sub`).
    pub(crate) subject: String,
    /// Optional OAuth 2.0 client identifier (`client_id`).
    #[get(type(clone))]
    pub(crate) client_id: Option<String>,
    /// Optional issuer (`iss`).
    #[get(type(clone))]
    pub(crate) issuer: Option<String>,
    /// Granted audiences (`aud`).
    pub(crate) audiences: Vec<String>,
    /// Optional tenant identifier.
    #[get(type(clone))]
    pub(crate) tenant: Option<String>,
    /// Granted scope list.
    pub(crate) scopes: Vec<String>,
    /// Pre-formatted space-delimited scopes string for zero-alloc header forwarding.
    pub(crate) scopes_header: String,
    /// Pre-computed 128-bit bitmask of registered scopes held by this principal.
    #[get(type(copy))]
    pub(crate) scope_mask: ScopeMask,
    /// Optional expiration Unix timestamp in seconds (`exp`).
    #[get(type(copy))]
    pub(crate) exp: Option<u64>,
    /// Token type label (`Bearer`).
    pub(crate) token_type: String,
    /// Transport location from which the token was extracted.
    #[get(type(copy))]
    pub(crate) source: TokenSource,
}

/// Route and HTTP method scope authorization rule compiled into an `O(1)` 128-bit bitmask check.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OAuth2ScopeRule {
    /// Exact request paths governed by this rule (empty imposes no exact-path filter).
    pub(crate) exact_paths: Vec<String>,
    /// Segment-bounded path prefixes governed by this rule (empty matches all paths when `exact_paths` is empty).
    pub(crate) path_prefixes: Vec<String>,
    /// Segment-bounded path prefixes excluded from this rule.
    pub(crate) exclude_prefixes: Vec<String>,
    /// Bitmask of HTTP methods matched by this rule (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) methods_mask: u16,
    /// Scope tokens required for matching requests.
    pub(crate) required_scopes: Vec<String>,
    /// Whether every required scope (`All`) or at least one (`Any`) must be granted.
    #[get(type(copy))]
    pub(crate) policy: ScopeMatchPolicy,
}

/// Declarative configuration compiled into an immutable [`OAuth2Engine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct OAuth2Config {
    /// Operating mode ([`OAuth2Mode::Enforce`] or [`OAuth2Mode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: OAuth2Mode,
    /// Protection realm emitted in `WWW-Authenticate: Bearer realm="..."`.
    pub(crate) realm: String,
    /// Whether to accept `access_token` query parameters (disabled by default per RFC 6750 security guidance).
    #[get(type(copy))]
    pub(crate) allow_query_token: bool,
    /// Whether to accept `access_token` in `application/x-www-form-urlencoded` bodies (disabled by default).
    #[get(type(copy))]
    pub(crate) allow_form_token: bool,
    /// Optional required `iss` claim value.
    #[get(type(clone))]
    pub(crate) required_issuer: Option<String>,
    /// Optional required `aud` claim entry.
    #[get(type(clone))]
    pub(crate) required_audience: Option<String>,
    /// Whether to forward `X-OAuth2-Subject`, `X-OAuth2-Scopes`, `X-OAuth2-Client-Id`, and `X-OAuth2-Tenant` request headers.
    #[get(type(copy))]
    pub(crate) forward_headers: bool,
    /// Maximum positive introspection cache TTL in seconds (clamped to token `exp` when earlier).
    #[get(type(copy))]
    pub(crate) cache_ttl_secs: u64,
    /// Negative cache TTL in seconds for invalid/inactive tokens (`0` disables negative caching).
    #[get(type(copy))]
    pub(crate) negative_cache_ttl_secs: u64,
    /// Maximum total entries retained across all 32 introspection cache shards.
    #[get(type(copy))]
    pub(crate) max_cache_entries: usize,
    /// Clock-skew leeway in seconds applied when validating token `exp`.
    #[get(type(copy))]
    pub(crate) clock_skew_secs: u64,
    /// Exact public request paths bypassed without OAuth 2.0 authentication.
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded public path prefixes bypassed without OAuth 2.0 authentication.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Ordered route/method scope authorization rules.
    pub(crate) scope_rules: Vec<OAuth2ScopeRule>,
}

/// Evaluation outcome returned by [`OAuth2Engine::authorize_request`] and [`OAuth2Engine::try_authorize_sync`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct OAuth2Outcome {
    /// Whether the request is permitted to continue (`true` in `Monitor` mode even when a rejection reason is recorded).
    #[get(type(copy))]
    pub(crate) allowed: bool,
    /// Whether the request matched an exempt public route.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Whether token introspection was satisfied from the 32-shard cache without calling the introspector.
    #[get(type(copy))]
    pub(crate) cache_hit: bool,
    /// Rejection reason when authentication or scope authorization failed.
    #[get(type(copy))]
    pub(crate) reject_reason: Option<OAuth2RejectReason>,
    /// Authenticated principal when the bearer token was validated.
    #[get(type(clone))]
    pub(crate) principal: Option<OAuth2Principal>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`OAuth2Engine::metrics`] and [`OAuth2Plugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct OAuth2MetricsSnapshot {
    /// Total requests allowed after valid OAuth 2.0 authentication and scope checks.
    #[get(type(copy))]
    pub(crate) allowed: u64,
    /// Total requests bypassed on public exempt paths.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total requests rejected with `401 Unauthorized` (or monitored as `401` in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) rejected_unauthorized: u64,
    /// Total requests rejected with `403 Forbidden` due to insufficient scope (or monitored in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) rejected_forbidden: u64,
    /// Total token lookups served directly from the 32-shard introspection cache.
    #[get(type(copy))]
    pub(crate) cache_hits: u64,
    /// Total token lookups that missed the cache and queried the [`TokenIntrospector`].
    #[get(type(copy))]
    pub(crate) cache_misses: u64,
    /// Total explicit or eviction-driven cache invalidations.
    #[get(type(copy))]
    pub(crate) cache_evictions: u64,
}

/// Built-in in-memory [`TokenIntrospector`] for testing, service-to-service static tokens, and zero-future local setups.
#[derive(Clone, Debug, Default)]
pub struct StaticTokenIntrospector {
    /// Map of opaque token string to [`OAuth2IntrospectionRecord`].
    pub(crate) tokens: HashMapXxHash3_64<String, OAuth2IntrospectionRecord>,
}

/// Stateless RFC 7636 PKCE verifier and challenge generator namespace.
pub struct PkceVerifier;

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct OAuth2TelemetryStripe {
    /// Authorized requests counter.
    pub(crate) allowed: AtomicU64,
    /// Bypassed exempt requests counter.
    pub(crate) bypassed: AtomicU64,
    /// Unauthorized (`401`) rejections counter.
    pub(crate) rejected_unauthorized: AtomicU64,
    /// Insufficient-scope (`403`) rejections counter.
    pub(crate) rejected_forbidden: AtomicU64,
    /// Introspection cache hits counter.
    pub(crate) cache_hits: AtomicU64,
    /// Introspection cache misses counter.
    pub(crate) cache_misses: AtomicU64,
    /// Introspection cache evictions/revocations counter.
    pub(crate) cache_evictions: AtomicU64,
}

/// Cached token introspection decision stored inside a [`CacheShard`].
#[derive(Clone)]
pub(crate) struct CacheEntry {
    /// Cached shared principal for an active valid token, or rejection reason for a negatively cached token.
    pub(crate) state: Result<Arc<OAuth2Principal>, OAuth2RejectReason>,
    /// Unix epoch second at which this cache entry expires.
    pub(crate) expires_at_unix: u64,
    /// Clock eviction second-chance reference bit.
    pub(crate) referenced: bool,
}

/// Cache-line-aligned introspection cache shard with bounded clock eviction.
#[repr(align(128))]
pub(crate) struct CacheShard {
    /// Concurrent shard map guarded by a read-write lock (`XxHash3_64` keyed by token string).
    pub(crate) entries: RwLock<HashMapXxHash3_64<String, CacheEntry>>,
}

/// Pre-compiled route/method scope authorization rule with a 128-bit required scope bitmask.
pub(crate) struct CompiledScopeRule {
    /// Linear table of exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exact_small: Box<[Box<str>]>,
    /// Optional `XxHash3_64` set of exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded included path prefixes.
    pub(crate) path_prefixes: Box<[Box<str>]>,
    /// 256-bit byte-1 prefilter mask over non-root included `path_prefixes`.
    pub(crate) prefix_byte1_mask: [u64; 4],
    /// Whether root `"/"` is registered in `path_prefixes`.
    pub(crate) prefix_has_root: bool,
    /// Minimum byte length among `path_prefixes` (`usize::MAX` when empty).
    pub(crate) prefix_min_len: usize,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[Box<str>]>,
    /// Fast flag indicating no exact, prefix, or exclude path filters exist.
    pub(crate) is_unrestricted_path: bool,
    /// Active HTTP method bitmask.
    pub(crate) methods_mask: u16,
    /// Pre-compiled 128-bit bitmask of required scopes.
    pub(crate) required_mask: ScopeMask,
    /// Scope matching policy (`All` or `Any`).
    pub(crate) policy: ScopeMatchPolicy,
    /// Pre-formatted space-separated required scopes for `WWW-Authenticate` `scope="..."` challenge.
    pub(crate) required_scope_header: String,
    /// Pre-serialized frozen `403 Forbidden` HTTP/1.1 wire response for this rule's required scopes.
    pub(crate) prebuilt_403_wire: Box<[u8]>,
}

/// Immutable compiled OAuth 2.0 engine state shared across worker threads via [`Arc`].
pub(crate) struct OAuth2EngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: OAuth2Mode,
    /// Configured `WWW-Authenticate` protection realm.
    pub(crate) realm: String,
    /// Whether query `access_token` extraction is enabled.
    pub(crate) allow_query_token: bool,
    /// Whether form body `access_token` extraction is enabled.
    pub(crate) allow_form_token: bool,
    /// Optional required `iss` claim.
    pub(crate) required_issuer: Option<String>,
    /// Optional required `aud` claim.
    pub(crate) required_audience: Option<String>,
    /// Whether to forward `X-OAuth2-*` identity headers into the request.
    pub(crate) forward_headers: bool,
    /// Positive cache TTL in seconds.
    pub(crate) cache_ttl_secs: u64,
    /// Negative cache TTL in seconds (`0` disables negative caching).
    pub(crate) negative_cache_ttl_secs: u64,
    /// Per-shard maximum entry budget (`>= 1`).
    pub(crate) max_entries_per_shard: usize,
    /// Clock-skew leeway in seconds.
    pub(crate) clock_skew_secs: u64,
    /// Fast flag skipping path exemption logic when no exempt exact paths or prefixes exist.
    pub(crate) has_exemptions: bool,
    /// Linear table of globally exempt exact paths when count `<= EXACT_SET_THRESHOLD`.
    pub(crate) exempt_small: Box<[Box<str>]>,
    /// Optional `XxHash3_64` set of globally exempt exact paths when count `> EXACT_SET_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 64-bit length bitmask over exempt exact path lengths (`1..=63`).
    pub(crate) exempt_exact_len_mask: u64,
    /// 256-bit byte-1 prefilter mask over non-root exempt exact paths.
    pub(crate) exempt_exact_mask: [u64; 4],
    /// Whether root `"/"` is registered in exempt exact paths.
    pub(crate) exempt_exact_has_root: bool,
    /// Minimum byte length among exempt exact paths (`usize::MAX` when empty).
    pub(crate) exempt_exact_min_len: usize,
    /// Maximum byte length among exempt exact paths.
    pub(crate) exempt_exact_max_len: usize,
    /// Normalized segment-bounded globally exempt path prefixes.
    pub(crate) exempt_prefixes: Box<[Box<str>]>,
    /// 256-bit byte-1 prefilter mask over non-root exempt prefixes.
    pub(crate) exempt_prefix_mask: [u64; 4],
    /// Whether root `"/"` is registered in exempt prefixes.
    pub(crate) exempt_prefix_has_root: bool,
    /// Minimum byte length among exempt prefixes (`usize::MAX` when empty).
    pub(crate) exempt_prefix_min_len: usize,
    /// Bitwise union of `methods_mask` across all compiled scope rules.
    pub(crate) scope_rules_method_union: u16,
    /// Registry mapping known scope names to bit indices `0..128`.
    pub(crate) scope_bits: HashMapXxHash3_64<String, u8>,
    /// Pre-compiled route/method scope authorization rules.
    pub(crate) scope_rules: Box<[CompiledScopeRule]>,
    /// Backing token introspector.
    pub(crate) introspector: Arc<dyn TokenIntrospector>,
    /// 32 cache-line-aligned introspection cache shards.
    pub(crate) shards: Box<[CacheShard; SHARD_COUNT]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[OAuth2TelemetryStripe; SHARD_COUNT]>,
    /// Pre-serialized frozen `401 Unauthorized` wire response for missing/invalid tokens.
    pub(crate) prebuilt_401_invalid_token_wire: Box<[u8]>,
    /// Pre-serialized frozen `401 Unauthorized` wire response for malformed token syntax.
    pub(crate) prebuilt_401_invalid_request_wire: Box<[u8]>,
    /// Pre-formatted `WWW-Authenticate` header value for `invalid_token`.
    pub(crate) www_auth_invalid_token: String,
    /// Pre-formatted `WWW-Authenticate` header value for `invalid_request`.
    pub(crate) www_auth_invalid_request: String,
}

/// Thread-safe cloneable handle to a compiled OAuth 2.0 & OIDC Resource Server engine.
#[derive(Clone)]
pub struct OAuth2Engine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<OAuth2EngineInner>,
}

/// Process-wide lifecycle controller for [`OAuth2Hook`].
pub struct OAuth2Plugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-96` (after tenant resolution at `-98` and before rate limiting at `-95`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-96)]
pub struct OAuth2Hook;

/// Monotonic wall-clock anchor pairing an [`Instant`] with its Unix epoch timestamp.
pub(crate) struct OAuth2ClockAnchor {
    /// Monotonic origin instant.
    pub(crate) instant: Instant,
    /// Unix epoch seconds captured at `instant`.
    pub(crate) unix_secs: u64,
}
