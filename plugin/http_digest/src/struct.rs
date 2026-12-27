use super::*;

/// Single parsed RFC 9530 digest member extracted from a `Content-Digest` or `Repr-Digest` dictionary.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct DigestEntry {
    /// Parsed supported digest algorithm (`Sha256` or `Sha512`).
    #[get(type(copy))]
    pub(crate) algorithm: DigestAlgorithm,
    /// Standard Base64 encoded digest value extracted from inside `:...:`.
    pub(crate) base64: String,
}

/// Parsed client algorithm preference weights (`0..=10`) from `Want-Content-Digest` or `Want-Repr-Digest`.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct WantDigestPreferences {
    /// Optional client preference weight for `sha-256` (`0` = explicitly unwanted, `1..=10` = priority).
    #[get(type(copy))]
    pub(crate) sha256: Option<u8>,
    /// Optional client preference weight for `sha-512` (`0` = explicitly unwanted, `1..=10` = priority).
    #[get(type(copy))]
    pub(crate) sha512: Option<u8>,
}

/// Declarative configuration compiled into an immutable [`HttpDigestEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct HttpDigestConfig {
    /// Operating mode ([`DigestMode::Enforce`] or [`DigestMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: DigestMode,
    /// Request digest requirement policy.
    pub(crate) request_policy: RequestDigestPolicy,
    /// Action applied when an incoming request fails digest verification or lacks a required digest.
    #[get(type(copy))]
    pub(crate) failure_action: DigestFailureAction,
    /// Digest header target inspected on incoming requests (`ContentDigest`, `ReprDigest`, or `Both`).
    #[get(type(copy))]
    pub(crate) verify_header: DigestFieldKind,
    /// Outgoing response signing policy.
    #[get(type(copy))]
    pub(crate) response_signing: ResponseSigningPolicy,
    /// Digest header emitted on outgoing responses (`ContentDigest`, `ReprDigest`, or `Both`).
    #[get(type(copy))]
    pub(crate) sign_header: DigestFieldKind,
    /// Minimum response body size in bytes before automatic signing applies.
    #[get(type(copy))]
    pub(crate) min_body_bytes: usize,
    /// Maximum request or response body size in bytes eligible for hashing.
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Whether response signing overwrites an already-present digest header.
    #[get(type(copy))]
    pub(crate) overwrite_existing: bool,
    /// Exact request paths bypassed without digest verification or response signing.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded request path prefixes bypassed without digest verification or response signing.
    pub(crate) exclude_prefixes: Vec<String>,
    /// HTTP methods bypassed without digest verification.
    pub(crate) exclude_methods: Vec<Method>,
}

/// Per-request verification summary attached to [`Context`] under [`ATTR_HTTP_DIGEST_REPORT`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HttpDigestReport {
    /// Final verification status (`Verified`, `Failed`, `Missing`, or `Skipped`).
    #[get(type(copy))]
    pub(crate) status: DigestVerifyStatus,
    /// Algorithm that matched when `status` is [`DigestVerifyStatus::Verified`].
    #[get(type(copy))]
    pub(crate) algorithm: Option<DigestAlgorithm>,
    /// Header kind verified when a digest header was inspected.
    #[get(type(copy))]
    pub(crate) header_kind: Option<DigestFieldKind>,
}

/// Point-in-time aggregated telemetry snapshot reported by [`HttpDigestEngine::metrics`] and [`HttpDigestPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct HttpDigestMetricsSnapshot {
    /// Total incoming requests whose digest matched the body in constant time.
    #[get(type(copy))]
    pub(crate) verified: u64,
    /// Total incoming requests whose digest failed verification or syntax parsing.
    #[get(type(copy))]
    pub(crate) failed: u64,
    /// Total incoming requests missing a required digest header.
    #[get(type(copy))]
    pub(crate) missing_rejected: u64,
    /// Total outgoing responses signed with `Content-Digest` and/or `Repr-Digest`.
    #[get(type(copy))]
    pub(crate) signed: u64,
    /// Total requests or responses skipped due to exclusions, body bounds, or existing headers.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Total verification failures observed in `Monitor` mode or action without rejecting.
    #[get(type(copy))]
    pub(crate) monitored: u64,
}

/// Thread-safe cloneable handle to a compiled RFC 9530 HTTP Digest engine.
#[derive(Clone)]
pub struct HttpDigestEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<HttpDigestEngineInner>,
}

/// Process-wide lifecycle controller for [`HttpDigestRequestHook`] and [`HttpDigestResponseHook`].
pub struct HttpDigestPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-82`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-82)]
pub struct HttpDigestRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-66`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-66)]
pub struct HttpDigestResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct HttpDigestTelemetryStripe {
    /// Verified incoming requests counter.
    pub(crate) verified: AtomicU64,
    /// Failed digest verification counter.
    pub(crate) failed: AtomicU64,
    /// Missing required digest counter.
    pub(crate) missing_rejected: AtomicU64,
    /// Signed outgoing responses counter.
    pub(crate) signed: AtomicU64,
    /// Skipped requests/responses counter.
    pub(crate) skipped: AtomicU64,
    /// Monitored failures counter.
    pub(crate) monitored: AtomicU64,
}

/// Immutable compiled HTTP Digest engine state shared across worker threads via [`Arc`].
pub(crate) struct HttpDigestEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: DigestMode,
    /// Request digest requirement policy (with normalized prefixes).
    pub(crate) request_policy: RequestDigestPolicy,
    /// Failure action (`Reject400`, `Reject401`, or `Monitor`).
    pub(crate) failure_action: DigestFailureAction,
    /// Incoming header target inspected.
    pub(crate) verify_header: DigestFieldKind,
    /// Outgoing response signing policy.
    pub(crate) response_signing: ResponseSigningPolicy,
    /// Outgoing response header target emitted.
    pub(crate) sign_header: DigestFieldKind,
    /// Minimum response body byte length for signing.
    pub(crate) min_body_bytes: usize,
    /// Maximum request/response body byte length for hashing.
    pub(crate) max_body_bytes: usize,
    /// Whether existing response digest headers are overwritten.
    pub(crate) overwrite_existing: bool,
    /// Exact excluded request paths.
    pub(crate) exclude_paths: Box<[String]>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// Fast flag skipping path exclusion checks when no path/prefix exclusions exist.
    pub(crate) has_path_exclusions: bool,
    /// 64-bit length mask over exact excluded paths.
    pub(crate) exclude_exact_len_mask: u64,
    /// 256-bit first-byte-after-slash mask over exact excluded paths.
    pub(crate) exclude_exact_first_mask: [u64; 4],
    /// Whether `"/"` is an exact excluded path.
    pub(crate) exclude_has_root_exact: bool,
    /// 256-bit first-byte-after-slash mask over non-root excluded prefixes.
    pub(crate) exclude_prefix_first_mask: [u64; 4],
    /// Whether `"/"` is an excluded prefix.
    pub(crate) exclude_has_root_prefix: bool,
    /// Excluded HTTP methods.
    pub(crate) exclude_methods: Box<[Method]>,
    /// Precomputed bitmask of excluded standard HTTP methods for `O(1)` checks.
    pub(crate) exclude_methods_mask: u16,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[HttpDigestTelemetryStripe; TELEMETRY_STRIPES]>,
}
