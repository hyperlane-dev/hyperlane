use super::*;

/// Declarative configuration compiled into a thread-safe [`AcmeEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AcmeConfig {
    /// Operating mode ([`AcmeMode::Enforce`] or [`AcmeMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: AcmeMode,
    /// URL path prefix matched for ACME HTTP-01 challenges (normalized to end with `/`).
    pub(crate) prefix: String,
    /// Response `Content-Type` header emitted on served challenges.
    #[get(type(copy))]
    pub(crate) content_type: AcmeContentType,
    /// Optional domain allowlist restricting which `Host` values may receive challenge responses.
    pub(crate) allowed_hosts: Vec<String>,
    /// Optional RFC 8555 account JWK thumbprint enabling stateless `<token>.<thumbprint>` responses.
    pub(crate) account_thumbprint: Option<String>,
    /// When `true`, unknown/expired tokens return `404 Not Found`; when `false`, they pass through.
    #[get(type(copy))]
    pub(crate) reject_unknown_tokens: bool,
    /// When `true`, non-`GET`/`HEAD` requests under the challenge prefix return `405 Method Not Allowed`.
    #[get(type(copy))]
    pub(crate) reject_non_get_head: bool,
    /// Upper bound on concurrently stored dynamic and static challenges.
    #[get(type(copy))]
    pub(crate) max_challenges: usize,
    /// Static `(token, key_authorization)` pairs pre-registered during [`AcmeEngine::compile`].
    pub(crate) static_challenges: Vec<(String, String)>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`AcmeEngine::metrics`] and [`AcmePlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct AcmeMetricsSnapshot {
    /// Total incoming HTTP requests inspected by the ACME middleware.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests matching the configured ACME challenge path prefix.
    #[get(type(copy))]
    pub(crate) challenge_requests: u64,
    /// Total HTTP-01 challenge responses served (`200 OK`).
    #[get(type(copy))]
    pub(crate) challenges_served: u64,
    /// Total syntactically valid tokens not found in the challenge store.
    #[get(type(copy))]
    pub(crate) unknown_tokens: u64,
    /// Total matched challenge tokens whose TTL had already expired.
    #[get(type(copy))]
    pub(crate) expired_tokens: u64,
    /// Total challenge requests rejected due to invalid Base64URL token syntax.
    #[get(type(copy))]
    pub(crate) invalid_tokens: u64,
    /// Total challenge requests rejected due to disallowed HTTP method (non-`GET`/`HEAD`).
    #[get(type(copy))]
    pub(crate) method_rejected: u64,
    /// Total challenge requests rejected due to host allowlist mismatch.
    #[get(type(copy))]
    pub(crate) host_rejected: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct AcmeTelemetryStripe {
    /// Total incoming requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Challenge prefix match counter.
    pub(crate) challenge_requests: AtomicU64,
    /// Challenges served counter.
    pub(crate) challenges_served: AtomicU64,
    /// Unknown token counter.
    pub(crate) unknown_tokens: AtomicU64,
    /// Expired token counter.
    pub(crate) expired_tokens: AtomicU64,
    /// Invalid token syntax counter.
    pub(crate) invalid_tokens: AtomicU64,
    /// Non-`GET`/`HEAD` method rejection counter.
    pub(crate) method_rejected: AtomicU64,
    /// Host allowlist rejection counter.
    pub(crate) host_rejected: AtomicU64,
}

/// Precompiled host allowlist matcher switching from linear scan to `XxHash3_64` set above [`EXACT_SET_THRESHOLD`].
pub(crate) struct HostMatcher {
    /// Linear lowercase hostname slice used when `len <= EXACT_SET_THRESHOLD`.
    pub(crate) small: Box<[String]>,
    /// Optional `XxHash3_64` set used when `len > EXACT_SET_THRESHOLD`.
    pub(crate) set: Option<HashSetXxHash3_64<String>>,
}

/// Single stored ACME HTTP-01 challenge entry with pre-baked frozen HTTP/1.1 GET and HEAD wire frames.
#[derive(Clone)]
pub(crate) struct AcmeChallengeEntry {
    /// Validated RFC 8555 key authorization string (`<token>.<thumbprint>`).
    pub(crate) key_authorization: Arc<str>,
    /// Pre-baked frozen HTTP/1.1 `200 OK` GET wire response bytes.
    pub(crate) wire_get: Arc<[u8]>,
    /// Pre-baked frozen HTTP/1.1 `200 OK` HEAD wire response bytes.
    pub(crate) wire_head: Arc<[u8]>,
    /// Optional monotonic expiration deadline (`None` for permanent/static challenges).
    pub(crate) expires_at: Option<Instant>,
}

/// Keep-alive reusable attribute slot staging an ACME HTTP-01 response from `evaluate` to `write_staged_response`.
pub(crate) struct StagedAcmeSlot {
    /// Pending staged ACME response waiting to be flushed asynchronously.
    pub(crate) staged: Option<AcmeStagedResponse>,
}

/// Internal sharded storage shared by [`AcmeChallengeStore`] clones.
pub(crate) struct AcmeChallengeStoreInner {
    /// 16 sharded `RwLock` `XxHash3_64` maps minimizing write-vs-read contention and avoiding SipHash.
    pub(crate) shards:
        Box<[RwLock<HashMapXxHash3_64<String, AcmeChallengeEntry>>; CHALLENGE_SHARD_COUNT]>,
    /// Optional dynamic RFC 8555 account thumbprint for stateless `<token>.<thumbprint>` mode.
    pub(crate) thumbprint: RwLock<Option<Arc<str>>>,
    /// Lock-free flag avoiding `thumbprint.read()` on unknown tokens when no account thumbprint is set.
    pub(crate) has_thumbprint: AtomicBool,
    /// Active count of entries across all shards.
    pub(crate) count: AtomicUsize,
    /// Configured upper bound on stored challenges.
    pub(crate) max_challenges: usize,
    /// Response `Content-Type` used when pre-baking frozen HTTP/1.1 wire frames.
    pub(crate) content_type: AcmeContentType,
}

/// Thread-safe, sharded dynamic and static RFC 8555 HTTP-01 challenge store.
#[derive(Clone)]
pub struct AcmeChallengeStore {
    /// Shared sharded store state.
    pub(crate) inner: Arc<AcmeChallengeStoreInner>,
}

/// Immutable compiled ACME engine configuration plus shared store and telemetry.
pub(crate) struct AcmeEngineInner {
    /// Active operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: AcmeMode,
    /// Normalized challenge path prefix guaranteed to start and end with `/`.
    pub(crate) prefix: String,
    /// Cached second byte of `prefix` (`prefix.as_bytes()[1]`) for O(1) non-ACME fast reject.
    pub(crate) prefix_b1: u8,
    /// Response `Content-Type` header emitted on served challenges.
    pub(crate) content_type: AcmeContentType,
    /// Optional compiled host allowlist.
    pub(crate) allowed_hosts: Option<HostMatcher>,
    /// Whether unknown or expired tokens emit `404 Not Found`.
    pub(crate) reject_unknown_tokens: bool,
    /// Whether non-`GET`/`HEAD` requests under `prefix` emit `405 Method Not Allowed`.
    pub(crate) reject_non_get_head: bool,
    /// Sharded thread-safe challenge store.
    pub(crate) store: AcmeChallengeStore,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[AcmeTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation ACME HTTP-01 challenge engine.
#[derive(Clone)]
pub struct AcmeEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<AcmeEngineInner>,
}

/// Process-wide lifecycle controller for [`AcmeRequestHook`].
pub struct AcmePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-119` (runs before HSTS `-113` so HTTP-01 challenges succeed even with HTTP-to-HTTPS redirect enabled).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-119)]
pub struct AcmeRequestHook;
