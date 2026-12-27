use super::*;

/// Declarative configuration compiled into an immutable 64-shard [`JwksVerifierEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct JwksVerifierConfig {
    /// Master enable toggle; when `false`, both hooks act as zero-overhead pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Bitmask of permitted JWS algorithms ([`ALG_BIT_HS256`]..[`ALG_BIT_EDDSA`]).
    #[get(type(copy))]
    pub(crate) allowed_algorithms_mask: u8,
    /// Allowed `iss` (issuer) claim values; empty disables issuer enforcement.
    pub(crate) allowed_issuers: Vec<String>,
    /// Allowed `aud` (audience) claim values; empty disables audience enforcement.
    pub(crate) allowed_audiences: Vec<String>,
    /// Required OAuth2/OIDC scopes (matched across `scope` string and `scp` array).
    pub(crate) required_scopes: Vec<String>,
    /// Required exact custom claim `(name, expected_string_value)` pairs.
    pub(crate) required_claims: Vec<(String, String)>,
    /// Require the `exp` claim to be present on every token (`true` by default).
    #[get(type(copy))]
    pub(crate) require_exp: bool,
    /// Require a non-empty `sub` claim on every token.
    #[get(type(copy))]
    pub(crate) require_subject: bool,
    /// Require a non-empty `kid` header parameter on every token (`true` by default).
    #[get(type(copy))]
    pub(crate) require_kid: bool,
    /// Allowed clock skew in seconds for `exp`, `nbf`, and `iat` checks.
    #[get(type(copy))]
    pub(crate) clock_skew_secs: u64,
    /// Optional maximum token age in seconds relative to `iat` (`0` disables max-age check).
    #[get(type(copy))]
    pub(crate) max_token_age_secs: u64,
    /// Grace window in seconds during which retired keys remain valid after rotation (`0` disables grace).
    #[get(type(copy))]
    pub(crate) rotation_grace_secs: u64,
    /// Maximum accepted raw JWT byte length.
    #[get(type(copy))]
    pub(crate) max_token_bytes: usize,
    /// Verified-token cache TTL in seconds (`0` disables verified-token caching).
    #[get(type(copy))]
    pub(crate) token_cache_ttl_secs: u64,
    /// Maximum cached verified token entries across all 64 shards.
    #[get(type(copy))]
    pub(crate) token_cache_max_entries: usize,
    /// Extract tokens from `Authorization: Bearer <token>` (`true` by default).
    #[get(type(copy))]
    pub(crate) extract_bearer_header: bool,
    /// Optional custom request header name checked for raw JWT tokens (e.g., `"x-service-jwt"`).
    pub(crate) custom_token_header: Option<String>,
    /// Optional cookie name checked inside `Cookie` headers for raw JWT tokens.
    pub(crate) token_cookie_name: Option<String>,
    /// Exact normalized request paths bypassed from JWT verification.
    pub(crate) bypass_paths: Vec<String>,
    /// Segment-bounded normalized request path prefixes bypassed from JWT verification.
    pub(crate) bypass_prefixes: Vec<String>,
    /// Bitmask of HTTP methods bypassed from JWT verification (e.g., [`METHOD_BIT_OPTIONS`]).
    #[get(type(copy))]
    pub(crate) bypass_methods_mask: u16,
    /// Emit `WWW-Authenticate: Bearer ...` on `401`/`403` rejections.
    #[get(type(copy))]
    pub(crate) emit_www_authenticate: bool,
    /// Realm string embedded in `WWW-Authenticate: Bearer realm="..."`.
    pub(crate) www_authenticate_realm: String,
    /// Emit `X-JWKS-Status` and `X-JWKS-Kid` diagnostic response headers via [`JwksVerifierResponseHook`].
    #[get(type(copy))]
    pub(crate) emit_diagnostic_headers: bool,
    /// When `true`, evaluates tokens and records telemetry/diagnostics without blocking failed requests.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
    /// Optional initial JWKS JSON document loaded during [`JwksVerifierEngine::compile`].
    pub(crate) initial_jwks_json: Option<String>,
}

/// Verified JWT claims and metadata injected into [`Context`] under [`ATTR_JWKS_CLAIMS`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct JwksVerifiedClaims {
    /// Verified JWK `kid` header parameter (empty if verified via single-key fallback without `kid`).
    pub(crate) kid: String,
    /// Verified JWS algorithm.
    #[get(type(copy))]
    pub(crate) algorithm: Option<JwksAlgorithm>,
    /// Token `sub` (subject) claim, if present.
    pub(crate) subject: Option<String>,
    /// Token `iss` (issuer) claim, if present.
    pub(crate) issuer: Option<String>,
    /// Token `aud` (audience) claim values (normalized from string or array).
    pub(crate) audiences: Vec<String>,
    /// Token `jti` (JWT ID) claim, if present.
    pub(crate) jwt_id: Option<String>,
    /// Token `exp` (expiration) UNIX epoch timestamp in seconds, if present.
    #[get(type(copy))]
    pub(crate) exp: Option<u64>,
    /// Token `nbf` (not-before) UNIX epoch timestamp in seconds, if present.
    #[get(type(copy))]
    pub(crate) nbf: Option<u64>,
    /// Token `iat` (issued-at) UNIX epoch timestamp in seconds, if present.
    #[get(type(copy))]
    pub(crate) iat: Option<u64>,
    /// Parsed OAuth2/OIDC scopes extracted from `scope` and `scp`.
    pub(crate) scopes: Vec<String>,
    /// Extracted stringified custom claims (non-standard top-level claims).
    pub(crate) custom_claims: Vec<(String, String)>,
    /// `true` when verified via a retired key within its rotation grace window.
    #[get(type(copy))]
    pub(crate) grace_key_used: bool,
    /// `true` when served from the 64-shard verified-token cache.
    #[get(type(copy))]
    pub(crate) cached_hit: bool,
}

/// Per-request verification summary injected into [`Context`] under [`ATTR_JWKS_SUMMARY`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct JwksVerifySummary {
    /// Final verification outcome for this request.
    #[get(type(copy))]
    pub(crate) outcome: JwksVerifyOutcome,
    /// Rejection reason when verification or policy checks failed.
    #[get(type(copy))]
    pub(crate) reject_reason: Option<JwksRejectReason>,
    /// Matched JWK `kid` when verified or resolved.
    pub(crate) kid: Option<String>,
    /// HTTP status code emitted when rejected (`401` or `403`), or `None` when allowed.
    #[get(type(copy))]
    pub(crate) status_code: Option<u16>,
    /// `true` when verified via a retired key within its rotation grace window.
    #[get(type(copy))]
    pub(crate) grace_key_used: bool,
    /// `true` when answered from the 64-shard verified-token cache.
    #[get(type(copy))]
    pub(crate) cached_hit: bool,
    /// `true` when evaluated in `monitor_only` dry-run mode.
    #[get(type(copy))]
    pub(crate) monitor_only: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`JwksVerifierEngine::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct JwksVerifierMetricsSnapshot {
    /// Total requests evaluated by [`JwksVerifierEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests verified cryptographically (cache miss).
    #[get(type(copy))]
    pub(crate) verified_fresh: u64,
    /// Total requests answered from the 64-shard verified-token cache.
    #[get(type(copy))]
    pub(crate) verified_cached: u64,
    /// Total requests verified using a retired key within its rotation grace window.
    #[get(type(copy))]
    pub(crate) verified_grace_key: u64,
    /// Total requests bypassed via disabled engine, manual bypass, or path/method bypass rules.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total requests rejected with `401 Unauthorized`.
    #[get(type(copy))]
    pub(crate) rejected_unauthorized: u64,
    /// Total requests rejected with `403 Forbidden`.
    #[get(type(copy))]
    pub(crate) rejected_forbidden: u64,
    /// Total failures observed without blocking under `monitor_only`.
    #[get(type(copy))]
    pub(crate) monitor_only_rejected: u64,
    /// Total attempts blocked by the `alg: none` or algorithm-confusion security guard.
    #[get(type(copy))]
    pub(crate) alg_confusion_blocked: u64,
    /// Total diagnostic response headers stamped by [`JwksVerifierResponseHook`].
    #[get(type(copy))]
    pub(crate) diagnostic_headers_emitted: u64,
    /// Live active (non-retired) key count across all 64 JWKS shards.
    #[get(type(copy))]
    pub(crate) active_keys: usize,
    /// Live retired (grace-window) key count across all 64 JWKS shards.
    #[get(type(copy))]
    pub(crate) retired_keys: usize,
    /// Live cached verified-token entry count across all 64 token-cache shards.
    #[get(type(copy))]
    pub(crate) cached_tokens: usize,
}

/// Thread-safe cloneable handle to a compiled 64-shard [`JwksVerifierEngine`].
#[derive(Clone)]
pub struct JwksVerifierEngine {
    /// Shared immutable configuration, 64-shard keyset/token caches, frozen wire frames, and 32-stripe telemetry.
    pub(crate) inner: Arc<JwksVerifierEngineInner>,
}

/// Process-wide lifecycle controller and per-request [`Context`] helpers for `hyperlane-plugin-jwks-verifier`.
pub struct JwksVerifierPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-171`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-171)]
pub struct JwksVerifierRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-78`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-78)]
pub struct JwksVerifierResponseHook;

/// One compiled JWK entry stored inside a cache-line-aligned [`JwksKeyShard`].
#[derive(Clone)]
pub(crate) struct CompiledJwkEntry {
    /// Key identifier (`kid`).
    pub(crate) kid: Box<str>,
    /// Optional explicit JWK `alg` constraint.
    pub(crate) explicit_alg: Option<JwksAlgorithm>,
    /// Compiled cryptographic verification key material.
    pub(crate) material: CompiledJwkMaterial,
    /// UNIX epoch timestamp when this key was retired (`None` = active).
    pub(crate) retired_at_secs: Option<u64>,
}

/// One cached verified-token entry stored inside a cache-line-aligned [`TokenCacheShard`].
#[derive(Clone)]
pub(crate) struct CachedTokenEntry {
    /// Full raw JWT string bytes for collision-proof verification after `XxHash3_64` lookup.
    pub(crate) token_bytes: Box<[u8]>,
    /// Verified claims snapshot returned on cache hit.
    pub(crate) claims: JwksVerifiedClaims,
    /// UNIX epoch timestamp when this cache entry expires.
    pub(crate) cache_expires_at_secs: u64,
    /// Key identifier associated with this cached token (for retirement invalidation).
    pub(crate) kid: Box<str>,
}

/// Cache-line-aligned shard of the 64-shard JWKS keyset cache.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct JwksKeyShard {
    /// Map from `kid` to compiled JWK entry.
    pub(crate) keys: RwLock<HashMap<String, CompiledJwkEntry>>,
}

/// Cache-line-aligned shard of the 64-shard verified-token cache.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct TokenCacheShard {
    /// Map from `XxHash3_64` token hash to cached entry.
    pub(crate) entries: RwLock<HashMap<u64, CachedTokenEntry>>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct JwksTelemetryStripe {
    /// Total requests evaluated.
    pub(crate) total_requests: AtomicU64,
    /// Fresh cryptographic verifications.
    pub(crate) verified_fresh: AtomicU64,
    /// Verified-token cache hits.
    pub(crate) verified_cached: AtomicU64,
    /// Grace-window retired key verifications.
    pub(crate) verified_grace_key: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// `401 Unauthorized` rejections.
    pub(crate) rejected_unauthorized: AtomicU64,
    /// `403 Forbidden` rejections.
    pub(crate) rejected_forbidden: AtomicU64,
    /// `monitor_only` non-blocking failures.
    pub(crate) monitor_only_rejected: AtomicU64,
    /// `alg: none` and key-confusion rejections.
    pub(crate) alg_confusion_blocked: AtomicU64,
    /// Diagnostic response headers stamped.
    pub(crate) diagnostic_headers_emitted: AtomicU64,
}

/// Staged deferred HTTP/1.1 rejection wire payload passed from `try_handle_sync` to `handle`.
#[derive(Clone)]
pub(crate) struct PendingWireSlot {
    /// Optional frozen HTTP/1.1 wire bytes awaiting async stream flush.
    pub(crate) wire: Option<Arc<[u8]>>,
}

/// Per-request manual bypass marker stored inside `Context` attributes.
#[derive(Clone, Copy)]
pub(crate) struct ManualBypassMarker {
    /// Whether this request explicitly opted out of JWKS verification.
    pub(crate) active: bool,
}

/// Precompiled immutable state backing [`JwksVerifierEngine`].
pub(crate) struct JwksVerifierEngineInner {
    /// Global enable toggle.
    pub(crate) enabled: bool,
    /// Permitted JWS algorithm bitmask.
    pub(crate) allowed_algorithms_mask: u8,
    /// Allowed issuers (linear slice; empty = disabled).
    pub(crate) allowed_issuers: Box<[Box<str>]>,
    /// Allowed audiences (linear slice; empty = disabled).
    pub(crate) allowed_audiences: Box<[Box<str>]>,
    /// Required OAuth2/OIDC scopes.
    pub(crate) required_scopes: Box<[Box<str>]>,
    /// Required exact custom claims `(name, value)`.
    pub(crate) required_claims: Box<[(Box<str>, Box<str>)]>,
    /// Require `exp` claim.
    pub(crate) require_exp: bool,
    /// Require non-empty `sub` claim.
    pub(crate) require_subject: bool,
    /// Require non-empty `kid` header.
    pub(crate) require_kid: bool,
    /// Clock skew tolerance in seconds.
    pub(crate) clock_skew_secs: u64,
    /// Maximum token age from `iat` in seconds (`0` = disabled).
    pub(crate) max_token_age_secs: u64,
    /// Retired key grace window in seconds (`0` = disabled).
    pub(crate) rotation_grace_secs: u64,
    /// Maximum raw JWT byte length.
    pub(crate) max_token_bytes: usize,
    /// Verified-token cache TTL in seconds (`0` = disabled).
    pub(crate) token_cache_ttl_secs: u64,
    /// Per-shard entry cap derived from `token_cache_max_entries`.
    pub(crate) token_cache_per_shard_cap: usize,
    /// Extract from `Authorization: Bearer`.
    pub(crate) extract_bearer_header: bool,
    /// Optional normalized lowercase custom token header name.
    pub(crate) custom_token_header: Option<Box<str>>,
    /// Optional cookie name for cookie token extraction.
    pub(crate) token_cookie_name: Option<Box<str>>,
    /// Small linear exact bypass paths (`<= SMALL_BYPASS_PATH_LIMIT`).
    pub(crate) bypass_exact_small: Box<[Box<str>]>,
    /// HashSet exact bypass paths (`> SMALL_BYPASS_PATH_LIMIT`).
    pub(crate) bypass_exact_set: Option<HashSet<Box<str>>>,
    /// 256-bit first-segment byte prefilter mask for exact bypass paths.
    pub(crate) bypass_exact_mask: ByteMask256,
    /// Whether root `"/"` is in exact bypass paths.
    pub(crate) bypass_exact_root: bool,
    /// Minimum exact bypass path length.
    pub(crate) bypass_exact_min_len: usize,
    /// Maximum exact bypass path length.
    pub(crate) bypass_exact_max_len: usize,
    /// Segment-bounded bypass prefixes ordered longest-first.
    pub(crate) bypass_prefixes: Box<[Box<str>]>,
    /// 256-bit first-segment byte prefilter mask for bypass prefixes.
    pub(crate) bypass_prefix_mask: ByteMask256,
    /// Whether root `"/"` is in bypass prefixes.
    pub(crate) bypass_prefix_root: bool,
    /// Minimum bypass prefix length.
    pub(crate) bypass_prefix_min_len: usize,
    /// Fast flag indicating whether any path bypass rule is configured.
    pub(crate) has_path_bypasses: bool,
    /// HTTP method bypass bitmask.
    pub(crate) bypass_methods_mask: u16,
    /// Emit `WWW-Authenticate` on `401`/`403` rejections.
    pub(crate) emit_www_authenticate: bool,
    /// Prebuilt `WWW-Authenticate` value for missing-token `401`.
    pub(crate) www_auth_missing: Box<str>,
    /// Prebuilt `WWW-Authenticate` value for invalid-token `401`.
    pub(crate) www_auth_invalid: Box<str>,
    /// Prebuilt `WWW-Authenticate` value for insufficient-scope `403`.
    pub(crate) www_auth_forbidden: Box<str>,
    /// Emit `X-JWKS-Status` and `X-JWKS-Kid` diagnostic response headers.
    pub(crate) emit_diagnostic_headers: bool,
    /// Monitor-only audit mode flag.
    pub(crate) monitor_only: bool,
    /// Frozen HTTP/1.1 `401` (missing token) full wire frame.
    pub(crate) wire_401_missing_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `401` (missing token) `HEAD` wire frame.
    pub(crate) wire_401_missing_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 `401` (invalid token) full wire frame.
    pub(crate) wire_401_invalid_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `401` (invalid token) `HEAD` wire frame.
    pub(crate) wire_401_invalid_head: Arc<[u8]>,
    /// Frozen HTTP/1.1 `403` (insufficient scope/claims) full wire frame.
    pub(crate) wire_403_full: Arc<[u8]>,
    /// Frozen HTTP/1.1 `403` (insufficient scope/claims) `HEAD` wire frame.
    pub(crate) wire_403_head: Arc<[u8]>,
    /// Pre-allocated frozen `Context` attribute slot for bypassed requests (zero per-request alloc).
    pub(crate) bypassed_summary_attr: ArcAnySendSync,
    /// 64 cache-line-aligned JWKS keyset shards.
    pub(crate) key_shards: Box<[JwksKeyShard; CACHE_SHARD_COUNT]>,
    /// 64 cache-line-aligned verified-token cache shards.
    pub(crate) token_shards: Box<[TokenCacheShard; CACHE_SHARD_COUNT]>,
    /// Live cached token counter across all 64 shards.
    pub(crate) cached_token_count: AtomicUsize,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[JwksTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Decoded Base64URL byte storage using a 2048-byte stack fast path with heap spill for oversized segments.
pub(crate) struct DecodedStackOrHeap {
    /// Stack scratch buffer used whenever decoded byte length is `<= STACK_JSON_B64_CAP`.
    pub(crate) stack: [MaybeUninit<u8>; STACK_JSON_B64_CAP],
    /// Number of initialized prefix bytes inside `stack`.
    pub(crate) stack_len: usize,
    /// Heap spill storage used only when decoded byte length exceeds `STACK_JSON_B64_CAP`.
    pub(crate) heap: Vec<u8>,
}
