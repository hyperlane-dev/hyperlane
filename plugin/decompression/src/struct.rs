use super::*;

/// Immutable decision metadata stored in [`Context`] under [`ATTR_DECOMPRESSION_DECISION`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct DecompressionDecisionRecord {
    /// Final decision produced by [`DecompressionEngine`].
    #[get(type(copy))]
    pub(crate) decision: DecompressionDecision,
    /// Original compressed request body size in bytes.
    #[get(type(copy))]
    pub(crate) bytes_in: usize,
    /// Decompressed request body size in bytes (or bytes decoded before abort).
    #[get(type(copy))]
    pub(crate) bytes_out: usize,
    /// Number of non-identity `Content-Encoding` layers inspected.
    #[get(type(copy))]
    pub(crate) layers: usize,
}

/// Non-blocking decompression event delivered to an optional [`DecompressionObserver`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct DecompressionEvent {
    /// Decision produced for the request.
    #[get(type(copy))]
    pub(crate) decision: DecompressionDecision,
    /// Request path observed when the event occurred.
    pub(crate) path: String,
    /// HTTP method of the request.
    pub(crate) method: Method,
    /// Original compressed body size in bytes.
    #[get(type(copy))]
    pub(crate) bytes_in: usize,
    /// Decompressed body size in bytes.
    #[get(type(copy))]
    pub(crate) bytes_out: usize,
}

/// Top-level configuration for [`DecompressionEngine`] and [`DecompressionPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct DecompressionConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: DecompressionMode,
    /// Initial state of the lock-free runtime kill-switch (`true` = armed, `false` = bypassed).
    #[get(type(copy))]
    pub(crate) initially_enabled: bool,
    /// Hard maximum decompressed body size in bytes (`>= 1`, default `16 MiB`).
    #[get(type(copy))]
    pub(crate) max_decompressed_bytes: usize,
    /// Maximum expansion ratio `decompressed / compressed` (`0` disables ratio limit, default `100`).
    #[get(type(copy))]
    pub(crate) max_expansion_ratio: u32,
    /// Output byte floor below which expansion-ratio rejection is waived for tiny payloads (default `4 KiB`).
    #[get(type(copy))]
    pub(crate) ratio_exempt_bytes: usize,
    /// Maximum number of chained `Content-Encoding` layers permitted (`1..=8`, default `3`).
    #[get(type(copy))]
    pub(crate) max_chain_depth: usize,
    /// Enable `gzip` and `x-gzip` request decompression.
    #[get(type(copy))]
    pub(crate) enable_gzip: bool,
    /// Enable `deflate` request decompression.
    #[get(type(copy))]
    pub(crate) enable_deflate: bool,
    /// Enable `br` (Brotli) request decompression.
    #[get(type(copy))]
    pub(crate) enable_brotli: bool,
    /// Enable `zstd` (Zstandard) request decompression.
    #[get(type(copy))]
    pub(crate) enable_zstd: bool,
    /// Bitmask of HTTP methods eligible for decompression (default [`METHOD_MASK_ALL`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Segment-bounded path prefixes included in decompression (empty includes all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Exact request paths excluded from decompression.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from decompression.
    pub(crate) exclude_prefixes: Vec<String>,
    /// `Content-Type` header emitted on rejection responses.
    pub(crate) error_content_type: String,
    /// Response body emitted on `413 Payload Too Large` zip-bomb rejections.
    pub(crate) zip_bomb_body: String,
    /// Response body emitted on `415 Unsupported Media Type` encoding rejections.
    pub(crate) unsupported_body: String,
    /// Response body emitted on `400 Bad Request` corrupt payload rejections.
    pub(crate) corrupt_body: String,
    /// Optional diagnostic header name stamped on rejection responses (empty disables stamping).
    pub(crate) diagnostic_header: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`DecompressionEngine::metrics`] and [`DecompressionPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct DecompressionMetricsSnapshot {
    /// Total requests successfully decompressed.
    #[get(type(copy))]
    pub(crate) decompressed: u64,
    /// Total requests rejected (or flagged in Monitor mode) due to zip-bomb limits.
    #[get(type(copy))]
    pub(crate) rejected_zip_bomb: u64,
    /// Total requests rejected (or flagged in Monitor mode) due to unsupported encodings.
    #[get(type(copy))]
    pub(crate) rejected_unsupported: u64,
    /// Total requests rejected (or flagged in Monitor mode) due to corrupt payloads or headers.
    #[get(type(copy))]
    pub(crate) rejected_corrupt: u64,
    /// Cumulative compressed input bytes processed.
    #[get(type(copy))]
    pub(crate) bytes_in: u64,
    /// Cumulative decompressed output bytes produced.
    #[get(type(copy))]
    pub(crate) bytes_out: u64,
    /// Total requests skipped (uncompressed, empty body, identity, out-of-scope, or kill-switch off).
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct DecompressionTelemetryStripe {
    /// Successful decompressions.
    pub(crate) decompressed: AtomicU64,
    /// Zip-bomb rejections.
    pub(crate) rejected_zip_bomb: AtomicU64,
    /// Unsupported encoding rejections.
    pub(crate) rejected_unsupported: AtomicU64,
    /// Corrupt payload rejections.
    pub(crate) rejected_corrupt: AtomicU64,
    /// Cumulative compressed bytes received.
    pub(crate) bytes_in: AtomicU64,
    /// Cumulative decompressed bytes produced.
    pub(crate) bytes_out: AtomicU64,
    /// Skipped requests.
    pub(crate) skipped: AtomicU64,
}

/// Shared compiled state backing [`DecompressionEngine`].
pub(crate) struct DecompressionEngineInner {
    /// Operating mode.
    pub(crate) mode: DecompressionMode,
    /// Lock-free runtime kill-switch (`true` = armed, `false` = immediate bypass).
    pub(crate) enabled: AtomicBool,
    /// Hard maximum decompressed output bytes.
    pub(crate) max_decompressed_bytes: usize,
    /// Maximum expansion ratio (`0` = disabled).
    pub(crate) max_expansion_ratio: u32,
    /// Minimum output bytes before expansion ratio applies.
    pub(crate) ratio_exempt_bytes: usize,
    /// Maximum allowed chained encoding layers.
    pub(crate) max_chain_depth: usize,
    /// Enabled codec flags (`gzip`, `deflate`, `br`, `zstd`).
    pub(crate) enable_gzip: bool,
    /// Enabled deflate codec flag.
    pub(crate) enable_deflate: bool,
    /// Enabled Brotli codec flag.
    pub(crate) enable_brotli: bool,
    /// Enabled Zstandard codec flag.
    pub(crate) enable_zstd: bool,
    /// Active HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// Segment-bounded included path prefixes.
    pub(crate) include_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root included prefixes.
    pub(crate) include_first_mask: [u64; 4],
    /// Whether a root `"/"` include prefix is configured.
    pub(crate) has_root_include: bool,
    /// Minimum byte length among configured include prefixes.
    pub(crate) include_min_len: usize,
    /// Linear small exact excluded path table.
    pub(crate) exclude_small: Box<[String]>,
    /// Optional `XxHash3_64` exact excluded path set when count exceeds [`EXCLUDE_SET_THRESHOLD`].
    pub(crate) exclude_set: Option<HashSetXxHash3_64<String>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of excluded paths and prefixes.
    pub(crate) exclude_first_mask: [u64; 4],
    /// Whether a root `"/"` exclusion exists.
    pub(crate) has_root_exclude: bool,
    /// Fast flag skipping exclusion checks when no exclusions exist.
    pub(crate) has_exclusions: bool,
    /// Validated `Content-Type` header for rejection responses.
    pub(crate) error_content_type: String,
    /// Response body for `413 Payload Too Large`.
    pub(crate) zip_bomb_body: Box<[u8]>,
    /// Response body for `415 Unsupported Media Type`.
    pub(crate) unsupported_body: Box<[u8]>,
    /// Response body for `400 Bad Request`.
    pub(crate) corrupt_body: Box<[u8]>,
    /// Optional diagnostic header name stamped on rejections.
    pub(crate) diagnostic_header: String,
    /// Frozen HTTP/1.1 `413 Payload Too Large` wire response (with body).
    pub(crate) prebuilt_413_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `413 Payload Too Large` wire response (`HEAD`-only).
    pub(crate) prebuilt_413_head_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `415 Unsupported Media Type` wire response (with body).
    pub(crate) prebuilt_415_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `415 Unsupported Media Type` wire response (`HEAD`-only).
    pub(crate) prebuilt_415_head_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` wire response (with body).
    pub(crate) prebuilt_400_wire: Box<[u8]>,
    /// Frozen HTTP/1.1 `400 Bad Request` wire response (`HEAD`-only).
    pub(crate) prebuilt_400_head_wire: Box<[u8]>,
    /// Optional non-blocking observer notified on decompression outcomes.
    pub(crate) observer: Option<Arc<dyn DecompressionObserver>>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[DecompressionTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation bypass decompression engine.
#[derive(Clone)]
pub struct DecompressionEngine {
    /// Shared compiled decompression engine state.
    pub(crate) inner: Arc<DecompressionEngineInner>,
}

/// Process-wide lifecycle controller for the opt-in [`DecompressionRequestHook`] middleware.
pub struct DecompressionPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-77`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-77)]
pub struct DecompressionRequestHook;
