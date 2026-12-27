use super::*;

/// Optional semicolon-delimited metadata property attached to a [`BaggageEntry`] (`;key=value` or `;key`).
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct BaggageProperty {
    /// RFC 7230 token property key.
    pub(crate) key: String,
    /// Optional W3C `baggage-octet` property value (`None` for flag properties).
    pub(crate) value: Option<String>,
}

/// Single W3C Baggage list-member (`key=value[;prop[=pval]]*`).
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct BaggageEntry {
    /// RFC 7230 token key identifying this baggage item.
    pub(crate) key: String,
    /// W3C `baggage-octet` value (may be empty or percent-encoded).
    pub(crate) value: String,
    /// Ordered optional metadata properties associated with this item.
    pub(crate) properties: Vec<BaggageProperty>,
}

/// Per-request parsed and mutable W3C Baggage state stored in `Context` under [`BAGGAGE_ATTR`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct BaggageContext {
    /// Ordered active baggage entries retained for this request.
    pub(crate) entries: Vec<BaggageEntry>,
    /// Total incoming raw `baggage` header bytes inspected for this request.
    #[get(type(copy))]
    pub(crate) raw_bytes: usize,
    /// Whether incoming entries were truncated due to `max_members` or `max_bytes`.
    #[get(type(copy))]
    pub(crate) truncated: bool,
    /// Whether malformed or disallowed incoming members/properties were dropped during sanitization.
    #[get(type(copy))]
    pub(crate) sanitized: bool,
}

/// Declarative configuration compiled into an immutable zero-allocation [`BaggageEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct BaggageConfig {
    /// Policy applied to malformed or oversized incoming `baggage` headers.
    #[get(type(copy))]
    pub(crate) mode: BaggageMode,
    /// Maximum number of retained baggage members per request (default [`DEFAULT_MAX_MEMBERS`]).
    #[get(type(copy))]
    pub(crate) max_members: usize,
    /// Maximum cumulative byte length across incoming `baggage` headers (default [`DEFAULT_MAX_BYTES`]).
    #[get(type(copy))]
    pub(crate) max_bytes: usize,
    /// Maximum byte length permitted for any baggage key (default [`DEFAULT_MAX_KEY_LEN`]).
    #[get(type(copy))]
    pub(crate) max_key_len: usize,
    /// Maximum byte length permitted for any baggage value (default [`DEFAULT_MAX_VALUE_LEN`]).
    #[get(type(copy))]
    pub(crate) max_value_len: usize,
    /// Optional exact-match key allowlist (empty allows all keys not in `denylist`).
    pub(crate) allowlist: Vec<String>,
    /// Exact-match key denylist taking precedence over `allowlist`.
    pub(crate) denylist: Vec<String>,
    /// When `true`, drops `;prop=val` metadata properties from parsed incoming entries.
    #[get(type(copy))]
    pub(crate) strip_properties: bool,
    /// Static default entries appended when absent from the incoming request.
    pub(crate) default_entries: Vec<BaggageEntry>,
    /// When `true`, [`BaggageResponseHook`] writes the serialized baggage header onto responses.
    #[get(type(copy))]
    pub(crate) echo_response_header: bool,
    /// Header name emitted when `echo_response_header` is enabled (default [`BAGGAGE_HEADER_NAME`]).
    pub(crate) response_header_name: String,
    /// When `true`, leaves an already-present response header untouched instead of overwriting it.
    #[get(type(copy))]
    pub(crate) preserve_existing_response_header: bool,
    /// Plain-text response body emitted when [`BaggageMode::Enforce`] returns `400 Bad Request`.
    pub(crate) reject_body: String,
}

/// Point-in-time aggregated telemetry snapshot reported by [`BaggageEngine::metrics`] and [`BaggagePlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct BaggageMetricsSnapshot {
    /// Total requests observed by the baggage request middleware.
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total requests that carried at least one incoming `baggage` header.
    #[get(type(copy))]
    pub(crate) parsed_headers: u64,
    /// Total valid baggage members retained across all requests.
    #[get(type(copy))]
    pub(crate) members_parsed: u64,
    /// Total incoming members dropped by allowlist/denylist filtering.
    #[get(type(copy))]
    pub(crate) members_filtered: u64,
    /// Total requests whose incoming `baggage` header was sanitized or truncated.
    #[get(type(copy))]
    pub(crate) sanitized_headers: u64,
    /// Total requests rejected with `400 Bad Request` under [`BaggageMode::Enforce`].
    #[get(type(copy))]
    pub(crate) rejected_requests: u64,
    /// Total responses where the baggage response header was written.
    #[get(type(copy))]
    pub(crate) response_headers_written: u64,
    /// Total requests served via zero-parse or pre-baked frozen default fast paths.
    #[get(type(copy))]
    pub(crate) fast_path_hits: u64,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct BaggageTelemetryStripe {
    /// Total requests counter.
    pub(crate) total_requests: AtomicU64,
    /// Parsed incoming headers counter.
    pub(crate) parsed_headers: AtomicU64,
    /// Retained members counter.
    pub(crate) members_parsed: AtomicU64,
    /// Filtered members counter.
    pub(crate) members_filtered: AtomicU64,
    /// Sanitized/truncated headers counter.
    pub(crate) sanitized_headers: AtomicU64,
    /// Rejected requests counter.
    pub(crate) rejected_requests: AtomicU64,
    /// Response headers emitted counter.
    pub(crate) response_headers_written: AtomicU64,
    /// Zero-parse / frozen fast-path hits counter.
    pub(crate) fast_path_hits: AtomicU64,
}

/// Stack-backed 512-byte `MaybeUninit` W3C Baggage serializer spilling to heap only on oversized headers.
pub(crate) struct StackBaggageBuf {
    /// Uninitialized 512-byte inline stack storage.
    pub(crate) buf: [MaybeUninit<u8>; STACK_SERIALIZE_CAP],
    /// Number of initialized UTF-8 bytes written into `buf`.
    pub(crate) len: usize,
    /// Heap spill buffer allocated only when serialized length exceeds [`STACK_SERIALIZE_CAP`].
    pub(crate) overflow: Option<String>,
}

/// Keep-alive reusable attribute slot staging a synchronous `Enforce` rejection.
pub(crate) struct PendingBaggageReject {
    /// Atomic flag set when `try_handle_sync` deferred an `Enforce` rejection to async `handle`.
    pub(crate) pending: AtomicBool,
}

/// Immutable compiled W3C Baggage engine state shared across worker threads via [`Arc`].
pub(crate) struct BaggageEngineInner {
    /// Enforcement policy.
    pub(crate) mode: BaggageMode,
    /// Maximum retained members per request.
    pub(crate) max_members: usize,
    /// Maximum total incoming header bytes per request.
    pub(crate) max_bytes: usize,
    /// Maximum key byte length.
    pub(crate) max_key_len: usize,
    /// Maximum value byte length.
    pub(crate) max_value_len: usize,
    /// Pre-validated key allowlist.
    pub(crate) allowlist: Box<[String]>,
    /// 64-bit length mask for `allowlist` keys (`len < 64`).
    pub(crate) allow_len_mask: u64,
    /// Whether `allowlist` contains a key with `len >= 64`.
    pub(crate) allow_has_long: bool,
    /// Pre-validated key denylist.
    pub(crate) denylist: Box<[String]>,
    /// 64-bit length mask for `denylist` keys (`len < 64`).
    pub(crate) deny_len_mask: u64,
    /// Whether `denylist` contains a key with `len >= 64`.
    pub(crate) deny_has_long: bool,
    /// Whether `;prop=val` metadata is stripped on ingress.
    pub(crate) strip_properties: bool,
    /// Pre-validated static default entries.
    pub(crate) default_entries: Box<[BaggageEntry]>,
    /// Pre-baked serialized header value for `default_entries` when non-empty.
    pub(crate) frozen_default_header: Option<String>,
    /// Whether responses echo the serialized baggage header.
    pub(crate) echo_response_header: bool,
    /// Response header name (lowercase canonical token).
    pub(crate) response_header_name: String,
    /// Whether existing response headers are preserved.
    pub(crate) preserve_existing_response_header: bool,
    /// Plain-text `400 Bad Request` body for HTTP/2 and HTTP/3 fallback.
    pub(crate) reject_body: String,
    /// Pre-baked frozen HTTP/1.1 `400 Bad Request` wire bytes for zero-alloc rejection.
    pub(crate) prebuilt_reject_wire: Box<[u8]>,
    /// Pre-baked frozen HTTP/1.1 `400 Bad Request` `HEAD` wire bytes for zero-alloc rejection.
    pub(crate) prebuilt_reject_head_wire: Box<[u8]>,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[BaggageTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation W3C Baggage engine.
#[derive(Clone)]
pub struct BaggageEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<BaggageEngineInner>,
}

/// Process-wide lifecycle controller and per-request `Context` helpers for `hyperlane-plugin-baggage`.
pub struct BaggagePlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-129` (runs immediately after `TracingRequestHook` at `-130`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-129)]
pub struct BaggageRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-36` (emits serialized W3C `baggage` response header when configured).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-36)]
pub struct BaggageResponseHook;
