use super::*;

/// Top-level configuration compiled into an immutable [`RequestIdEngine`].
#[derive(Clone, Data, Debug)]
pub struct RequestIdConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: RequestIdMode,
    /// ID generation strategy used when minting new identifiers.
    pub(crate) strategy: RequestIdStrategy,
    /// Incoming header trust and sanitization policy.
    #[get(type(copy))]
    pub(crate) trust_policy: RequestIdTrustPolicy,
    /// Primary incoming request header name (default `"x-request-id"`).
    pub(crate) header_name: String,
    /// Ordered fallback incoming alias header names inspected when `header_name` is absent.
    pub(crate) fallback_headers: Vec<String>,
    /// Outgoing response header name echoed on responses (default `"x-request-id"`).
    pub(crate) response_header_name: String,
    /// Whether to echo the active request ID onto outgoing responses (default `true`).
    #[get(type(copy))]
    pub(crate) echo_response_header: bool,
    /// Whether to normalize/write the active request ID into the incoming request header (default `true`).
    #[get(type(copy))]
    pub(crate) normalize_request_header: bool,
    /// [`Context`] attribute key storing the active request ID string (default `"request_id"`).
    pub(crate) attribute_key: String,
    /// Minimum accepted length in bytes for incoming caller-supplied IDs (default `1`).
    #[get(type(copy))]
    pub(crate) min_length: usize,
    /// Maximum accepted length in bytes for incoming caller-supplied IDs (default `128`).
    #[get(type(copy))]
    pub(crate) max_length: usize,
    /// Exact paths excluded from request ID generation, validation, and echoing.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from request ID processing.
    pub(crate) excluded_prefixes: Vec<String>,
    /// HTTP methods excluded from request ID processing.
    pub(crate) excluded_methods: Vec<Method>,
    /// Plain-text response body emitted on `400 Bad Request` rejections.
    pub(crate) rejected_body: String,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RequestIdMetricsSnapshot {
    /// Total fresh request IDs generated (absent header or `AlwaysGenerate`).
    #[get(type(copy))]
    pub(crate) generated: u64,
    /// Total valid caller-supplied request IDs validated and propagated.
    #[get(type(copy))]
    pub(crate) propagated: u64,
    /// Total malformed incoming request IDs replaced under `TrustValidOrGenerate`.
    #[get(type(copy))]
    pub(crate) invalid_replaced: u64,
    /// Total malformed incoming request IDs rejected (or monitored) under `TrustValidOrReject400`.
    #[get(type(copy))]
    pub(crate) invalid_rejected: u64,
    /// Total responses stamped with the configured request ID response header.
    #[get(type(copy))]
    pub(crate) echoed: u64,
    /// Total requests bypassed due to path, prefix, or method exclusions.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Per-thread monotonic `xoroshiro128++` PRNG and UUIDv7/ULID sub-millisecond state.
pub(crate) struct RequestIdRngState {
    /// First 64-bit lane of `xoroshiro128++` PRNG state.
    pub(crate) s0: u64,
    /// Second 64-bit lane of `xoroshiro128++` PRNG state.
    pub(crate) s1: u64,
    /// Last millisecond timestamp emitted for monotonic UUIDv7 generation.
    pub(crate) uuid_last_ms: u64,
    /// Last 12-bit monotonic sequence emitted within `uuid_last_ms`.
    pub(crate) uuid_seq: u16,
    /// Last millisecond timestamp emitted for monotonic ULID generation.
    pub(crate) ulid_last_ms: u64,
    /// High 16 bits of the last 80-bit monotonic ULID random payload.
    pub(crate) ulid_rand_hi: u16,
    /// Low 64 bits of the last 80-bit monotonic ULID random payload.
    pub(crate) ulid_rand_lo: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RequestIdTelemetryStripe {
    /// Fresh IDs generated.
    pub(crate) generated: AtomicU64,
    /// Valid caller IDs propagated.
    pub(crate) propagated: AtomicU64,
    /// Invalid caller IDs replaced.
    pub(crate) invalid_replaced: AtomicU64,
    /// Invalid caller IDs rejected or monitored.
    pub(crate) invalid_rejected: AtomicU64,
    /// Responses echoed with the request ID header.
    pub(crate) echoed: AtomicU64,
    /// Excluded requests skipped.
    pub(crate) skipped: AtomicU64,
}

/// Shared immutable compiled state backing [`RequestIdEngine`].
pub(crate) struct RequestIdEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: RequestIdMode,
    /// Compiled generation strategy.
    pub(crate) strategy: RequestIdStrategy,
    /// Incoming header trust policy.
    pub(crate) trust_policy: RequestIdTrustPolicy,
    /// Lowercased primary incoming request header name.
    pub(crate) header_name_lower: String,
    /// Lowercased fallback incoming alias header names.
    pub(crate) fallback_headers_lower: Box<[String]>,
    /// Lowercased outgoing response header name.
    pub(crate) response_header_lower: String,
    /// Whether to echo the request ID header onto outgoing responses.
    pub(crate) echo_response_header: bool,
    /// Whether to normalize/write the active request ID into the incoming request header.
    pub(crate) normalize_request_header: bool,
    /// Preformatted [`Context`] attribute map key (`External("<attribute_key>")`).
    pub(crate) attribute_map_key: String,
    /// Minimum valid incoming ID byte length.
    pub(crate) min_length: usize,
    /// Maximum valid incoming ID byte length.
    pub(crate) max_length: usize,
    /// Bitmask of excluded HTTP methods for `O(1)` bit-test.
    pub(crate) excluded_methods_mask: u16,
    /// Small linear list of excluded exact paths (`<= EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_small: Box<[String]>,
    /// Hash set of excluded exact paths (`> EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_set: Option<HashSetXxHash3_64<String>>,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[String]>,
    /// 256-bit first-segment byte prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) excluded_first_mask: [u64; 4],
    /// Whether a root `"/"` entry exists in excluded paths or prefixes.
    pub(crate) has_root_excluded: bool,
    /// Precomputed flag indicating whether any exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// Plain-text body bytes for `400 Bad Request` rejections.
    pub(crate) rejected_body: Box<[u8]>,
    /// Frozen pre-serialized HTTP/1.1 `400 Bad Request` wire response bytes.
    pub(crate) wire_400: Box<[u8]>,
    /// Frozen pre-serialized HTTP/1.1 `400 Bad Request` header-only wire bytes for `HEAD`.
    pub(crate) wire_400_head: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[RequestIdTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation distributed request ID engine.
#[derive(Clone)]
pub struct RequestIdEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<RequestIdEngineInner>,
}

/// Zero-sized namespace exposing [`RequestIdPlugin`] initialization, context access, and telemetry APIs.
pub struct RequestIdPlugin;

/// Opt-in request middleware automatically registered at priority `-114` validating, generating, and propagating request IDs.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-114)]
pub struct RequestIdRequestHook;

/// Opt-in response middleware automatically registered at priority `-50` echoing the active request ID header.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-50)]
pub struct RequestIdResponseHook;
