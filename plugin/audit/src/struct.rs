use super::*;

/// Single tamper-evident hash-chained HTTP audit event.
#[derive(Clone, Debug, Deserialize, Eq, Getter, PartialEq, Serialize)]
pub struct AuditRecord {
    /// Monotonically increasing sequence number (`1`, `2`, ...).
    #[get(type(copy))]
    pub(crate) sequence: u64,
    /// Wall-clock UTC timestamp in milliseconds since Unix epoch.
    #[get(type(copy))]
    pub(crate) timestamp_ms: u64,
    /// HTTP method string.
    pub(crate) method: String,
    /// Request path.
    pub(crate) path: String,
    /// HTTP response status code.
    #[get(type(copy))]
    pub(crate) status_code: usize,
    /// Request processing latency in microseconds.
    #[get(type(copy))]
    pub(crate) latency_us: u64,
    /// Actor identity (from [`AuditPlugin::set_audit_actor`] or `"anonymous"`).
    pub(crate) actor: String,
    /// Semantic action label (from [`AuditPlugin::set_audit_action`] or empty).
    pub(crate) action: String,
    /// Correlation ID extracted from request headers, if present.
    pub(crate) request_id: String,
    /// Captured safe/redacted request headers.
    pub(crate) headers: Vec<(String, String)>,
    /// Previous record's `entry_hash` (or [`AUDIT_GENESIS_HASH`]).
    pub(crate) prev_hash: String,
    /// SHA-256 chain hash binding all fields and `prev_hash`.
    pub(crate) entry_hash: String,
}

/// Bounded in-memory ring-buffer [`AuditSink`] suitable for testing and recent audit queries.
#[derive(Debug)]
pub struct InMemoryAuditSink {
    /// Maximum retained records before oldest eviction.
    pub(crate) capacity: usize,
    /// Lock-free count of currently buffered records for O(1) `len`/`is_empty`.
    pub(crate) count: AtomicUsize,
    /// Guarded ring buffer of recent records.
    pub(crate) records: Mutex<VecDeque<AuditRecord>>,
}

/// Mutable sequence and previous-hash chain tip protected as one atomic critical section.
pub(crate) struct AuditChainHead {
    /// Next monotonically increasing sequence number (`1`, `2`, ...).
    pub(crate) seq: u64,
    /// Previous record's 64-byte ASCII hex SHA-256 chain hash.
    pub(crate) last_hash: [u8; 64],
}

/// Cache-line-aligned wrapper isolating mutable chain lock state from read-only plugin configuration.
#[repr(align(128))]
pub(crate) struct AlignedChainState {
    /// Short critical section guarding sequence assignment and hash chaining.
    pub(crate) inner: Mutex<AuditChainHead>,
}

/// Configuration for [`AuditPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AuditConfig {
    /// When `true`, only mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) are audited.
    #[get(type(copy))]
    pub(crate) mutations_only: bool,
    /// Optional prefix allowlist; empty audits all non-excluded paths.
    pub(crate) include_prefixes: Vec<String>,
    /// Path prefixes excluded from audit recording (for example `"/healthz"`, `"/metrics"`).
    pub(crate) exclude_prefixes: Vec<String>,
    /// Request header names copied into each [`AuditRecord`].
    pub(crate) capture_headers: Vec<String>,
    /// Sensitive header names whose values are always replaced with `[REDACTED]`.
    pub(crate) redact_headers: Vec<String>,
    /// Header name used to extract correlation request ID.
    pub(crate) request_id_header: String,
    /// Default ring-buffer capacity when initialized with [`AuditPlugin::init`].
    #[get(type(copy))]
    pub(crate) in_memory_capacity: usize,
}

/// Compiled tamper-evident audit engine backing [`AuditRequestHook`] and [`AuditResponseHook`].
pub struct AuditPlugin {
    /// Cached flag indicating whether only mutating HTTP methods are audited.
    pub(crate) mutations_only: bool,
    /// Cached flag indicating whether any include or exclude path prefix filters are configured.
    pub(crate) has_prefix_filters: bool,
    /// Cached ARMv8 hardware SHA-256 support flag avoiding per-record runtime atomic feature probes.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    pub(crate) has_sha2_hw: bool,
    /// 64-bit length bitmask over `capture_headers` names for O(1) non-match rejection during single-pass scan.
    pub(crate) capture_len_mask: u64,
    /// Normalized include prefixes.
    pub(crate) include_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root include prefixes.
    pub(crate) include_first_mask: [u64; 4],
    /// Whether a root `"/"` include prefix is configured.
    pub(crate) has_root_include: bool,
    /// Minimum byte length among configured include prefixes.
    pub(crate) include_min_len: usize,
    /// Normalized exclude prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root exclude prefixes.
    pub(crate) exclude_first_mask: [u64; 4],
    /// Whether a root `"/"` exclude prefix is configured.
    pub(crate) has_root_exclude: bool,
    /// Minimum byte length among configured exclude prefixes.
    pub(crate) exclude_min_len: usize,
    /// Pre-resolved `(lowercased_header_name, is_redacted)` capture rules.
    pub(crate) capture_headers: Box<[(String, bool)]>,
    /// Lowercased request ID header name.
    pub(crate) request_id_header_lower: String,
    /// Monotonic time anchor captured when the plugin was built.
    pub(crate) epoch_instant: Instant,
    /// Unix epoch timestamp in milliseconds corresponding to `epoch_instant`.
    pub(crate) epoch_unix_ms: u64,
    /// Cache-line-isolated hash chain tip and sequence counter.
    pub(crate) chain: AlignedChainState,
    /// Active sink receiving finalized audit events.
    pub(crate) sink: Arc<dyn AuditSink>,
    /// Optional reference to the built-in in-memory sink for direct snapshots.
    pub(crate) memory_sink: Option<Arc<InMemoryAuditSink>>,
}

/// Incremental stack-allocated FIPS 180-4 SHA-256 hasher avoiding intermediate string formatting.
pub(crate) struct AuditSha256 {
    /// Current 256-bit SHA-256 state words.
    pub(crate) state: [u32; 8],
    /// Partial 64-byte input block buffer.
    pub(crate) block: [u8; 64],
    /// Number of valid buffered bytes in `block`.
    pub(crate) block_len: usize,
    /// Total number of bytes absorbed so far.
    pub(crate) total_bytes: u64,
}

/// Monotonic wall-clock anchor avoiding per-event `SystemTime::now()` syscalls.
pub(crate) struct AuditClockAnchor {
    /// Monotonic baseline captured at first audit timestamp query.
    pub(crate) instant: Instant,
    /// Unix epoch timestamp in milliseconds captured at `instant`.
    pub(crate) unix_ms: u64,
}

/// Opt-in request middleware capturing entry timestamps for audited requests.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-118)]
pub struct AuditRequestHook;

/// Opt-in response middleware emitting hash-chained [`AuditRecord`] events to the configured sink.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(92)]
pub struct AuditResponseHook;
