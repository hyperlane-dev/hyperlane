use super::*;

/// Named RFC 9421 cryptographic key participating in the hot-rotatable key ring.
#[derive(Clone, Data, Eq, PartialEq)]
pub struct HttpSignatureKey {
    /// Unique `keyid` identifier carried in the RFC 9421 `Signature-Input` header.
    pub(crate) key_id: String,
    /// Cryptographic signature algorithm bound to this key.
    #[get(type(copy))]
    pub(crate) algorithm: HttpSignatureAlgorithm,
    /// HMAC shared secret bytes or 32-byte Ed25519 public key bytes.
    pub(crate) secret_or_public: Vec<u8>,
    /// Optional 32-byte Ed25519 private seed enabling signing in addition to verification.
    #[get(type(clone))]
    pub(crate) signing_seed: Option<Vec<u8>>,
    /// Optional Unix epoch expiration timestamp in seconds (`None` means never expires).
    #[get(type(copy))]
    pub(crate) expires_at: Option<u64>,
}

/// Optional outgoing HTTP response signing policy applied by [`HttpSignaturesResponseHook`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct ResponseSigningConfig {
    /// RFC 8941 signature dictionary label (defaults to `"sig1"`).
    pub(crate) label: String,
    /// Key ID inside the engine's key ring used to sign outgoing responses.
    pub(crate) key_id: String,
    /// Ordered RFC 9421 component identifiers covered by the response signature.
    pub(crate) covered_components: Vec<String>,
    /// Whether to include the `created=<unix_secs>` parameter on generated response signatures.
    #[get(type(copy))]
    pub(crate) include_created: bool,
    /// Optional relative lifetime in seconds used to emit `expires=<created + secs>`.
    #[get(type(copy))]
    pub(crate) expires_in_secs: Option<u64>,
    /// Whether to attach a monotonic per-response `nonce` parameter.
    #[get(type(copy))]
    pub(crate) include_nonce: bool,
}

/// Segment-bounded path override rule evaluated longest-prefix first.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HttpSignaturePathRule {
    /// Segment-bounded path prefix starting with `'/'` (for example `"/api/v1/webhooks"`).
    pub(crate) path_prefix: String,
    /// Enforcement mode override for requests matching `path_prefix`.
    #[get(type(copy))]
    pub(crate) mode: HttpSignatureMode,
    /// Required covered components override for matching paths (empty inherits global list).
    pub(crate) required_components: Vec<String>,
    /// Bypasses request signature verification completely for matching paths when `true`.
    #[get(type(copy))]
    pub(crate) bypass: bool,
}

/// Top-level configuration compiled into an [`HttpSignatureEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HttpSignatureConfig {
    /// Initial cryptographic keys loaded into the hot-rotatable key ring.
    pub(crate) keys: Vec<HttpSignatureKey>,
    /// Default enforcement mode (`Enforce`, `Monitor`, or `VerifyIfPresent`).
    #[get(type(copy))]
    pub(crate) mode: HttpSignatureMode,
    /// Optional required RFC 8941 signature label (`None` accepts any matching label).
    #[get(type(clone))]
    pub(crate) label: Option<String>,
    /// RFC 9421 components that every verified request signature must cover.
    pub(crate) required_components: Vec<String>,
    /// Maximum allowed absolute clock skew in seconds for `created`/`expires` checks.
    #[get(type(copy))]
    pub(crate) max_clock_skew_secs: u64,
    /// Maximum allowed age in seconds for `created` when `expires` is omitted.
    #[get(type(copy))]
    pub(crate) max_signature_age_secs: u64,
    /// Whether incoming request signatures must carry a `created` parameter.
    #[get(type(copy))]
    pub(crate) require_created: bool,
    /// Whether incoming request signatures must carry a `nonce` parameter enforced against replay.
    #[get(type(copy))]
    pub(crate) require_nonce: bool,
    /// Maximum total nonces tracked across all 64 replay-protection shards.
    #[get(type(copy))]
    pub(crate) max_nonces: usize,
    /// HTTP method bitmask enforced by the middleware (defaults to [`HTTP_SIG_METHOD_ANY`]).
    #[get(type(copy))]
    pub(crate) method_mask: u16,
    /// Optional segment-bounded path prefixes requiring verification (empty means all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Segment-bounded path prefixes exempt from request signature verification.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Longest-prefix-first path override rules.
    pub(crate) path_rules: Vec<HttpSignaturePathRule>,
    /// Optional outgoing response signing configuration.
    #[get(type(clone))]
    pub(crate) response_signing: Option<ResponseSigningConfig>,
}

/// Parameters controlling outgoing request signature generation via [`HttpSignatureEngine::sign_request_headers`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HttpSignatureSignParams {
    /// RFC 8941 signature dictionary label (defaults to `"sig1"`).
    pub(crate) label: String,
    /// Signing-capable key ID present in the active key ring.
    pub(crate) key_id: String,
    /// Ordered RFC 9421 component identifiers to cover (defaults to `["@method", "@path"]`).
    pub(crate) covered_components: Vec<String>,
    /// Optional `created` Unix timestamp in seconds.
    #[get(type(copy))]
    pub(crate) created: Option<u64>,
    /// Optional `expires` Unix timestamp in seconds.
    #[get(type(copy))]
    pub(crate) expires: Option<u64>,
    /// Optional anti-replay `nonce` parameter.
    #[get(type(clone))]
    pub(crate) nonce: Option<String>,
}

/// Verified RFC 9421 signature metadata attached to [`Context`] on successful request verification.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct VerifiedHttpSignature {
    /// Matched RFC 8941 signature label (for example `"sig1"`).
    pub(crate) label: String,
    /// Authenticated key ID (`keyid` parameter).
    pub(crate) key_id: String,
    /// Cryptographic algorithm verified for this request.
    #[get(type(copy))]
    pub(crate) algorithm: HttpSignatureAlgorithm,
    /// Optional `created` Unix timestamp in seconds.
    #[get(type(copy))]
    pub(crate) created: Option<u64>,
    /// Optional `expires` Unix timestamp in seconds.
    #[get(type(copy))]
    pub(crate) expires: Option<u64>,
    /// Optional `nonce` parameter verified against the replay cache.
    #[get(type(clone))]
    pub(crate) nonce: Option<String>,
    /// Ordered list of RFC 9421 component identifiers covered by the signature.
    pub(crate) covered_components: Vec<String>,
}

/// Formatted RFC 9421 `Signature-Input` and `Signature` header values produced by signing helpers.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct HttpSignatureHeaderPair {
    /// Formatted `Signature-Input` header value (for example `sig1=("@method" "@path");...`).
    pub(crate) signature_input: String,
    /// Formatted `Signature` header value (for example `sig1=:...:=:`).
    pub(crate) signature: String,
}

/// Aggregated telemetry counters across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HttpSignatureMetricsSnapshot {
    /// Total requests verified successfully.
    #[get(type(copy))]
    pub(crate) verified: u64,
    /// Total requests rejected due to missing `Signature` or `Signature-Input` headers.
    #[get(type(copy))]
    pub(crate) rejected_missing: u64,
    /// Total requests rejected due to malformed RFC 8941 / RFC 9421 headers.
    #[get(type(copy))]
    pub(crate) rejected_malformed: u64,
    /// Total requests rejected due to an unrecognized `keyid`.
    #[get(type(copy))]
    pub(crate) rejected_unknown_key: u64,
    /// Total requests rejected due to an `alg` mismatch with the key's algorithm.
    #[get(type(copy))]
    pub(crate) rejected_algorithm: u64,
    /// Total requests rejected due to an expired key, expired signature, or skewed timestamp.
    #[get(type(copy))]
    pub(crate) rejected_expired: u64,
    /// Total requests rejected due to a replayed `(keyid, nonce)` tuple.
    #[get(type(copy))]
    pub(crate) rejected_replay: u64,
    /// Total requests rejected due to a missing required or covered component.
    #[get(type(copy))]
    pub(crate) rejected_missing_component: u64,
    /// Total requests rejected due to invalid cryptographic signature bytes.
    #[get(type(copy))]
    pub(crate) rejected_signature: u64,
    /// Total requests bypassed by scope, method mask, exempt prefixes, path rules, or `VerifyIfPresent`.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Total failed requests allowed through in `Monitor` mode.
    #[get(type(copy))]
    pub(crate) monitored: u64,
    /// Total outgoing responses signed by [`HttpSignatureEngine::sign_response`].
    #[get(type(copy))]
    pub(crate) responses_signed: u64,
}

/// Monotonic wall-clock anchor avoiding per-request `SystemTime::now()` syscalls.
pub(crate) struct ClockAnchor {
    /// Monotonic instant captured once at anchor creation.
    pub(crate) instant: Instant,
    /// Unix epoch timestamp in seconds captured once at anchor creation.
    pub(crate) unix_secs: u64,
}

/// Precompiled cryptographic key material eliminating per-request key schedule initialization.
pub(crate) struct CompiledKey {
    /// Algorithm and precompiled cryptographic key material.
    pub(crate) material: CompiledKeyMaterial,
    /// Optional Unix epoch expiration timestamp in seconds.
    pub(crate) expires_at: Option<u64>,
}

/// Compiled outgoing response signing parameters.
#[derive(Clone)]
pub(crate) struct CompiledResponseSigning {
    /// RFC 8941 signature dictionary label.
    pub(crate) label: Box<str>,
    /// Key ID inside the key ring used to sign responses.
    pub(crate) key_id: Box<str>,
    /// Ordered list of RFC 9421 component identifiers to cover.
    pub(crate) covered_components: Box<[Box<str>]>,
    /// Whether to emit the `created` parameter.
    pub(crate) include_created: bool,
    /// Optional relative expiration offset in seconds.
    pub(crate) expires_in_secs: Option<u64>,
    /// Whether to emit a monotonic `nonce` parameter.
    pub(crate) include_nonce: bool,
}

/// Active response signing policy paired with its guaranteed signing-capable key material.
pub(crate) struct BoundResponseSigning {
    /// Compiled response signing policy.
    pub(crate) policy: CompiledResponseSigning,
    /// Pre-resolved signing-capable key material.
    pub(crate) signer: CompiledSigningMaterial,
}

/// Immutable frozen key-ring map swapped atomically on hot key rotation.
pub(crate) struct CompiledKeyRing {
    /// `O(1)` lookup table mapping `keyid` to precompiled key material.
    pub(crate) keys: HashMapXxHash3_64<Box<str>, CompiledKey>,
    /// Bound response signing policy and key material when outgoing response signing is configured.
    pub(crate) response_signing: Option<BoundResponseSigning>,
}

/// Thread-local cached key-ring snapshot eliminating lock acquisitions on the hot path.
pub(crate) struct ThreadKeyRingCache {
    /// Owning engine identifier.
    pub(crate) engine_id: u64,
    /// Generation number matching `HttpSignatureEngineInner::key_ring_generation`.
    pub(crate) generation: u64,
    /// Cloned `Arc` to the immutable compiled key ring.
    pub(crate) ring: Option<Arc<CompiledKeyRing>>,
}

/// Compiled segment-bounded path override rule sorted longest-prefix first.
pub(crate) struct CompiledPathRule {
    /// Normalized path prefix starting with `'/'`.
    pub(crate) prefix: Box<str>,
    /// Enforcement mode override.
    pub(crate) mode: HttpSignatureMode,
    /// Required covered components override (empty means inherit engine defaults).
    pub(crate) required_components: Box<[Box<str>]>,
    /// Bypass flag suppressing verification for matching paths.
    pub(crate) bypass: bool,
}

/// Cache-line-aligned replay-nonce shard storing `(fingerprint -> expires_at_secs)`.
#[repr(align(128))]
pub(crate) struct NonceShard {
    /// Sharded map guarded by a lightweight `Mutex`.
    pub(crate) map: Mutex<HashMapXxHash3_64<u64, u64>>,
}

/// Cache-line-aligned atomic telemetry stripe preventing cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HttpSignatureTelemetryStripe {
    /// Verified request count.
    pub(crate) verified: AtomicU64,
    /// Missing header rejection count.
    pub(crate) rejected_missing: AtomicU64,
    /// Malformed header rejection count.
    pub(crate) rejected_malformed: AtomicU64,
    /// Unknown key ID rejection count.
    pub(crate) rejected_unknown_key: AtomicU64,
    /// Algorithm mismatch rejection count.
    pub(crate) rejected_algorithm: AtomicU64,
    /// Expired or skewed timestamp rejection count.
    pub(crate) rejected_expired: AtomicU64,
    /// Replayed nonce rejection count.
    pub(crate) rejected_replay: AtomicU64,
    /// Missing component rejection count.
    pub(crate) rejected_missing_component: AtomicU64,
    /// Invalid signature rejection count.
    pub(crate) rejected_signature: AtomicU64,
    /// Bypassed request count.
    pub(crate) bypassed: AtomicU64,
    /// Monitored failure count.
    pub(crate) monitored: AtomicU64,
    /// Signed response count.
    pub(crate) responses_signed: AtomicU64,
}

/// Keep-alive reusable attribute slot storing a staged rejection reason code (`0` = none).
pub(crate) struct PendingRejectSlot {
    /// Atomic rejection reason code (`REJECT_CODE_*`).
    pub(crate) reason_code: AtomicU8,
}

/// Zero-copy parsed member of an RFC 9421 `Signature-Input` dictionary.
pub(crate) struct ParsedSignatureInput<'a> {
    /// RFC 8941 dictionary key label.
    pub(crate) label: &'a str,
    /// Raw contents inside the component inner-list parentheses `(...)`.
    pub(crate) components_raw: &'a str,
    /// Full RFC 9421 `@signature-params` value (`(<components>)<params>`).
    pub(crate) signature_params_value: &'a str,
    /// Parsed `keyid` string parameter.
    pub(crate) key_id: &'a str,
    /// Optional parsed `alg` string parameter.
    pub(crate) alg: Option<&'a str>,
    /// Optional parsed `created` integer parameter.
    pub(crate) created: Option<u64>,
    /// Optional parsed `expires` integer parameter.
    pub(crate) expires: Option<u64>,
    /// Optional parsed `nonce` string parameter.
    pub(crate) nonce: Option<&'a str>,
}

/// Shared compiled state backing [`HttpSignatureEngine`].
pub(crate) struct HttpSignatureEngineInner {
    /// Unique engine ID for thread-local key-ring cache validation.
    pub(crate) engine_id: u64,
    /// Monotonic generation incremented on every key-ring rotation.
    pub(crate) key_ring_generation: AtomicU64,
    /// Active immutable compiled key ring swapped atomically on rotation.
    pub(crate) key_ring: RwLock<Arc<CompiledKeyRing>>,
    /// Default enforcement mode.
    pub(crate) mode: HttpSignatureMode,
    /// Optional required signature label.
    pub(crate) label: Option<Box<str>>,
    /// Default required covered components.
    pub(crate) required_components: Box<[Box<str>]>,
    /// Maximum allowed absolute clock skew in seconds.
    pub(crate) max_clock_skew_secs: u64,
    /// Maximum allowed signature age in seconds when `expires` is omitted.
    pub(crate) max_signature_age_secs: u64,
    /// Whether `created` is required.
    pub(crate) require_created: bool,
    /// Whether `nonce` is required.
    pub(crate) require_nonce: bool,
    /// Maximum tracked nonces per shard before bounded eviction.
    pub(crate) max_nonces_per_shard: usize,
    /// Enforced HTTP method bitmask.
    pub(crate) method_mask: u16,
    /// Segment-bounded include prefixes (empty means all paths).
    pub(crate) include_prefixes: Box<[Box<str>]>,
    /// Segment-bounded exempt prefixes.
    pub(crate) exempt_prefixes: Box<[Box<str>]>,
    /// Longest-prefix-first compiled path override rules.
    pub(crate) path_rules: Box<[CompiledPathRule]>,
    /// Fast flag skipping all path policy scans when no rules/exemptions/includes exist.
    pub(crate) has_path_policy: bool,
    /// 256-bit first-byte-after-slash mask for `path_rules`.
    pub(crate) path_rule_first_mask: [u64; 4],
    /// Whether `path_rules` includes a root `"/"` rule.
    pub(crate) path_rule_has_root: bool,
    /// 256-bit first-byte-after-slash mask for `exempt_prefixes`.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Whether `exempt_prefixes` includes root `"/"`.
    pub(crate) exempt_has_root: bool,
    /// 256-bit first-byte-after-slash mask for `include_prefixes`.
    pub(crate) include_first_mask: [u64; 4],
    /// Whether `include_prefixes` includes root `"/"`.
    pub(crate) include_has_root: bool,
    /// Optional compiled response signing policy.
    pub(crate) response_signing: Option<CompiledResponseSigning>,
    /// 64-way cache-line-aligned replay-nonce shards.
    pub(crate) nonce_shards: Box<[NonceShard; NONCE_SHARD_COUNT]>,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[HttpSignatureTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled RFC 9421 HTTP Message Signatures engine safe to share across all worker threads.
#[derive(Clone)]
pub struct HttpSignatureEngine {
    /// Shared compiled engine state.
    pub(crate) inner: Arc<HttpSignatureEngineInner>,
}

/// Process-wide singleton facade for installing, rotating, and querying [`HttpSignatureEngine`].
#[derive(Clone, Copy, Debug, Default)]
pub struct HttpSignaturesPlugin;

/// Opt-in request middleware verifying RFC 9421 HTTP Message Signatures at priority `-61`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-61)]
pub struct HttpSignaturesRequestHook;

/// Opt-in response middleware signing outgoing HTTP responses per RFC 9421 at priority `-41`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-41)]
pub struct HttpSignaturesResponseHook;
