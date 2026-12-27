use super::*;

/// Immutable decision metadata stored in [`Context`] under [`ATTR_TUS_DECISION`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct TusDecisionRecord {
    /// Decision produced by [`TusEngine`].
    #[get(type(copy))]
    pub(crate) decision: TusDecision,
    /// Upload session identifier when applicable (`POST`/`HEAD`/`PATCH`/`DELETE`).
    pub(crate) upload_id: String,
    /// Current byte offset after applying this operation.
    #[get(type(copy))]
    pub(crate) offset: usize,
    /// Declared total upload length, if known.
    #[get(type(copy))]
    pub(crate) total_length: Option<usize>,
    /// Number of payload bytes appended by this request.
    #[get(type(copy))]
    pub(crate) chunk_bytes: usize,
}

/// Non-blocking lifecycle event delivered to an optional [`TusObserver`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct TusEvent {
    /// Decision produced for the request.
    #[get(type(copy))]
    pub(crate) decision: TusDecision,
    /// Upload session identifier, empty for `OPTIONS` or endpoint-level rejections.
    pub(crate) upload_id: String,
    /// Request path observed when the event occurred.
    pub(crate) path: String,
    /// HTTP method of the request.
    pub(crate) method: Method,
    /// Current byte offset of the upload session.
    #[get(type(copy))]
    pub(crate) offset: usize,
    /// Declared total upload length, if known.
    #[get(type(copy))]
    pub(crate) total_length: Option<usize>,
    /// Number of payload bytes appended by this request.
    #[get(type(copy))]
    pub(crate) chunk_bytes: usize,
}

/// Read-only snapshot of an upload session returned by [`TusEngine::get_upload`] or [`TusPlugin::get_upload`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct TusUploadSnapshot {
    /// Unique upload session identifier.
    pub(crate) id: String,
    /// Current number of bytes persisted for this upload.
    #[get(type(copy))]
    pub(crate) offset: usize,
    /// Declared total upload length (`None` while deferred).
    #[get(type(copy))]
    pub(crate) length: Option<usize>,
    /// Validated `Upload-Metadata` header value, if supplied on creation.
    pub(crate) metadata: String,
    /// Decoded key-value metadata pairs parsed from `Upload-Metadata`.
    pub(crate) metadata_pairs: Vec<(String, Vec<u8>)>,
    /// UNIX epoch timestamp in seconds when this upload expires (`None` if expiration disabled).
    #[get(type(copy))]
    pub(crate) expires_at_secs: Option<u64>,
    /// Whether `offset == length` (upload complete).
    #[get(type(copy))]
    pub(crate) completed: bool,
    /// Stored upload payload bytes.
    pub(crate) data: Vec<u8>,
}

/// Top-level configuration for [`TusEngine`] and [`TusPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TusConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: TusMode,
    /// Initial state of the lock-free runtime kill-switch (`true` = armed, `false` = bypassed).
    #[get(type(copy))]
    pub(crate) initially_enabled: bool,
    /// Segment-bounded URL prefix where the TUS endpoint is mounted (default `"/files"`).
    pub(crate) endpoint_prefix: String,
    /// Hard maximum total upload size in bytes (`>= 1`, default `100 MiB`).
    #[get(type(copy))]
    pub(crate) max_upload_size: usize,
    /// Hard maximum single `PATCH` chunk size in bytes (`1..=max_upload_size`, default `16 MiB`).
    #[get(type(copy))]
    pub(crate) max_chunk_size: usize,
    /// Session expiration TTL in seconds (`0` disables expiration, default `86400`).
    #[get(type(copy))]
    pub(crate) upload_ttl_secs: u64,
    /// Maximum concurrent active upload sessions across all 32 shards (`>= 1`, default `4096`).
    #[get(type(copy))]
    pub(crate) max_active_uploads: usize,
    /// Maximum `Upload-Metadata` header byte length (default `8192`).
    #[get(type(copy))]
    pub(crate) max_metadata_bytes: usize,
    /// Enable the `creation-with-upload` extension allowing inline body on `POST`.
    #[get(type(copy))]
    pub(crate) enable_creation_with_upload: bool,
    /// Enable the `termination` extension allowing `DELETE` on upload URLs.
    #[get(type(copy))]
    pub(crate) enable_termination: bool,
    /// Enable the `checksum` extension (`sha256` and `crc32`).
    #[get(type(copy))]
    pub(crate) enable_checksum: bool,
    /// `Content-Type` header emitted on TUS error responses.
    pub(crate) error_content_type: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`TusEngine::metrics`] and [`TusPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct TusMetricsSnapshot {
    /// Total upload sessions created via `POST`.
    #[get(type(copy))]
    pub(crate) created: u64,
    /// Total `PATCH` (or `creation-with-upload`) chunks persisted.
    #[get(type(copy))]
    pub(crate) chunks_received: u64,
    /// Total uploads that reached declared total length.
    #[get(type(copy))]
    pub(crate) completed: u64,
    /// Total upload sessions terminated via `DELETE`.
    #[get(type(copy))]
    pub(crate) terminated: u64,
    /// Total expired upload sessions evicted.
    #[get(type(copy))]
    pub(crate) expired: u64,
    /// Cumulative upload payload bytes received.
    #[get(type(copy))]
    pub(crate) bytes_received: u64,
    /// Total `OPTIONS` capability responses served.
    #[get(type(copy))]
    pub(crate) options_served: u64,
    /// Total `HEAD` offset queries served.
    #[get(type(copy))]
    pub(crate) head_served: u64,
    /// Total requests rejected due to `Tus-Resumable` mismatch (`412`).
    #[get(type(copy))]
    pub(crate) rejected_version: u64,
    /// Total requests rejected due to `Upload-Offset` conflict (`409`).
    #[get(type(copy))]
    pub(crate) rejected_offset: u64,
    /// Total requests rejected due to `Upload-Checksum` mismatch (`460`).
    #[get(type(copy))]
    pub(crate) rejected_checksum: u64,
    /// Total requests rejected due to size or capacity limits (`413`/`503`).
    #[get(type(copy))]
    pub(crate) rejected_limit: u64,
    /// Total requests rejected due to malformed headers, bad media type, or bad method (`400`/`415`/`405`).
    #[get(type(copy))]
    pub(crate) rejected_bad_request: u64,
    /// Total `404 Not Found` lookups for missing or expired upload IDs.
    #[get(type(copy))]
    pub(crate) not_found: u64,
    /// Total requests skipped (non-TUS route or kill-switch off).
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Internal per-upload state stored in one [`TusSessionShard`].
pub(crate) struct TusUploadSession {
    /// Declared total upload length (`None` while deferred).
    pub(crate) length: Option<usize>,
    /// Raw validated `Upload-Metadata` string.
    pub(crate) metadata: String,
    /// Decoded metadata key/value pairs.
    pub(crate) metadata_pairs: Vec<(String, Vec<u8>)>,
    /// Optional UNIX epoch expiration timestamp in seconds.
    pub(crate) expires_at_secs: Option<u64>,
    /// Accumulated upload bytes.
    pub(crate) data: Vec<u8>,
}

/// Cache-line-aligned shard of the 32-way sharded in-memory TUS session store.
#[repr(align(128))]
pub(crate) struct TusSessionShard {
    /// Fine-grained reader/writer map of upload ID to session state.
    pub(crate) sessions: RwLock<HashMapXxHash3_64<String, TusUploadSession>>,
    /// Earliest expiration UNIX timestamp among sessions in this shard (`u64::MAX` when none), enabling O(1) sweep bypass.
    pub(crate) min_expiry_secs: AtomicU64,
}

/// Extracted single-pass headers for a TUS `POST` creation request.
#[derive(Default)]
pub(crate) struct TusPostHeaders<'a> {
    /// `Tus-Resumable` header value.
    pub(crate) tus_resumable: Option<&'a str>,
    /// `Upload-Length` header value.
    pub(crate) upload_length: Option<&'a str>,
    /// `Upload-Defer-Length` header value.
    pub(crate) upload_defer_length: Option<&'a str>,
    /// `Upload-Metadata` header value.
    pub(crate) upload_metadata: Option<&'a str>,
    /// `Content-Type` header value.
    pub(crate) content_type: Option<&'a str>,
    /// `Upload-Checksum` header value.
    pub(crate) upload_checksum: Option<&'a str>,
}

/// Extracted single-pass headers for a TUS `PATCH` chunk request.
#[derive(Default)]
pub(crate) struct TusPatchHeaders<'a> {
    /// `Tus-Resumable` header value.
    pub(crate) tus_resumable: Option<&'a str>,
    /// `Content-Type` header value.
    pub(crate) content_type: Option<&'a str>,
    /// `Upload-Offset` header value.
    pub(crate) upload_offset: Option<&'a str>,
    /// `Upload-Length` header value.
    pub(crate) upload_length: Option<&'a str>,
    /// `Upload-Checksum` header value.
    pub(crate) upload_checksum: Option<&'a str>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct TusTelemetryStripe {
    /// Created upload sessions.
    pub(crate) created: AtomicU64,
    /// Persisted upload chunks.
    pub(crate) chunks_received: AtomicU64,
    /// Completed uploads.
    pub(crate) completed: AtomicU64,
    /// Terminated upload sessions.
    pub(crate) terminated: AtomicU64,
    /// Expired upload sessions evicted.
    pub(crate) expired: AtomicU64,
    /// Cumulative payload bytes received.
    pub(crate) bytes_received: AtomicU64,
    /// `OPTIONS` capability responses served.
    pub(crate) options_served: AtomicU64,
    /// `HEAD` offset queries served.
    pub(crate) head_served: AtomicU64,
    /// `412` version rejections.
    pub(crate) rejected_version: AtomicU64,
    /// `409` offset conflict rejections.
    pub(crate) rejected_offset: AtomicU64,
    /// `460` checksum mismatch rejections.
    pub(crate) rejected_checksum: AtomicU64,
    /// `413`/`503` limit rejections.
    pub(crate) rejected_limit: AtomicU64,
    /// `400`/`415`/`405` bad request rejections.
    pub(crate) rejected_bad_request: AtomicU64,
    /// `404` missing or expired upload lookups.
    pub(crate) not_found: AtomicU64,
    /// Skipped requests.
    pub(crate) skipped: AtomicU64,
}

/// Pending TUS response queued in [`Context`] by `try_handle_sync` for emission in `handle`.
#[derive(Clone, Debug)]
pub(crate) struct TusPendingResponse {
    /// HTTP status code (`200`, `201`, `204`, `400`, `404`, `405`, `409`, `412`, `413`, `415`, `460`, `503`).
    pub(crate) status_code: usize,
    /// Optional custom reason phrase (e.g., `"Checksum Mismatch"` for `460`).
    pub(crate) reason_phrase: Option<&'static str>,
    /// Stack-allocated response headers as `(name, value)` pairs (`0..headers_len`).
    pub(crate) headers: [(&'static str, Cow<'static, str>); TUS_PENDING_MAX_HEADERS],
    /// Active count of headers stored in `headers`.
    pub(crate) headers_len: usize,
    /// Response body bytes (empty for `204`/`HEAD`/success responses).
    pub(crate) body: &'static [u8],
    /// Optional prebuilt frozen HTTP/1.1 wire bytes for zero-alloc emission.
    pub(crate) frozen_wire: Option<Arc<[u8]>>,
}

/// Keep-alive reusable attribute slot carrying a pending [`TusPendingResponse`] without cloning on consume.
#[derive(Clone)]
pub(crate) struct TusPendingSlot {
    /// Queued response taken in-place by [`TusEngine::emit_pending_response`].
    pub(crate) pending: Option<TusPendingResponse>,
}

/// Shared compiled state backing [`TusEngine`].
pub(crate) struct TusEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: TusMode,
    /// Lock-free runtime kill-switch (`true` = armed, `false` = immediate bypass).
    pub(crate) enabled: AtomicBool,
    /// Normalized endpoint prefix without trailing slash (e.g. `"/files"`).
    pub(crate) endpoint_prefix: String,
    /// Hard maximum total upload size in bytes.
    pub(crate) max_upload_size: usize,
    /// Hard maximum single chunk size in bytes.
    pub(crate) max_chunk_size: usize,
    /// Session TTL in seconds (`0` disables expiration).
    pub(crate) upload_ttl_secs: u64,
    /// Maximum concurrent active upload sessions.
    pub(crate) max_active_uploads: usize,
    /// Maximum `Upload-Metadata` header byte length.
    pub(crate) max_metadata_bytes: usize,
    /// Whether `creation-with-upload` is advertised and enabled.
    pub(crate) enable_creation_with_upload: bool,
    /// Whether `termination` (`DELETE`) is advertised and enabled.
    pub(crate) enable_termination: bool,
    /// Whether `checksum` (`sha256`, `crc32`) is advertised and enabled.
    pub(crate) enable_checksum: bool,
    /// Precomputed `Tus-Extension` header value.
    pub(crate) extensions_header: String,
    /// Precomputed `Tus-Max-Size` decimal string.
    pub(crate) max_size_header: String,
    /// Validated `Content-Type` header for error responses.
    pub(crate) error_content_type: String,
    /// Frozen HTTP/1.1 wire buffer for `OPTIONS` capability discovery (`204 No Content`).
    pub(crate) prebuilt_options_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `412 Precondition Failed` (`Tus-Resumable` mismatch).
    pub(crate) prebuilt_412_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `415 Unsupported Media Type`.
    pub(crate) prebuilt_415_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `460 Checksum Mismatch`.
    pub(crate) prebuilt_460_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `413 Payload Too Large`.
    pub(crate) prebuilt_413_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `404 Not Found`.
    pub(crate) prebuilt_404_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `400 Bad Request`.
    pub(crate) prebuilt_400_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `405 Method Not Allowed`.
    pub(crate) prebuilt_405_wire: Arc<[u8]>,
    /// Frozen HTTP/1.1 wire buffer for `503 Service Unavailable`.
    pub(crate) prebuilt_503_wire: Arc<[u8]>,
    /// Lock-free monotonic counter for unique upload ID generation.
    pub(crate) next_upload_seq: AtomicU64,
    /// Live active upload count across all 32 shards.
    pub(crate) active_uploads: AtomicUsize,
    /// 32 cache-line-aligned in-memory upload session shards.
    pub(crate) shards: Box<[TusSessionShard; SESSION_SHARD_COUNT]>,
    /// Optional non-blocking observer notified on TUS lifecycle events.
    pub(crate) observer: Option<Arc<dyn TusObserver>>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[TusTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation bypass TUS 1.0.0 engine.
#[derive(Clone)]
pub struct TusEngine {
    /// Shared compiled TUS engine state.
    pub(crate) inner: Arc<TusEngineInner>,
}

/// Process-wide lifecycle controller for the opt-in [`TusRequestHook`] middleware.
pub struct TusPlugin;

/// Opt-in request [`ServerHook`] automatically registered at priority `-75`.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-75)]
pub struct TusRequestHook;
