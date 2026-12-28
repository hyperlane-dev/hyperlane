use super::*;

/// Inclusive byte range (`start..=end`) validated against a representation length.
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct ByteRange {
    /// Inclusive first byte offset (`0 <= start <= end`).
    #[get(type(copy))]
    pub(crate) start: usize,
    /// Inclusive last byte offset (`end < total_len`).
    #[get(type(copy))]
    pub(crate) end: usize,
}

/// Top-level configuration for [`RangeEngine`] and [`RangePlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RangeConfig {
    /// Active operating mode (`Enabled` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: RangeMode,
    /// Exact paths scoped for range handling (`O(1)` hash lookup). When both `exact_paths` and `prefix_paths` are empty, all routes are eligible.
    pub(crate) exact_paths: Vec<String>,
    /// Segment-bounded prefix paths scoped for range handling.
    pub(crate) prefix_paths: Vec<String>,
    /// Bitmask of eligible HTTP methods (defaults to [`METHOD_MASK_GET_HEAD`]).
    #[get(type(copy))]
    pub(crate) allowed_methods: u16,
    /// Minimum representation body length in bytes required before applying range slicing.
    #[get(type(copy))]
    pub(crate) min_body_size: usize,
    /// Maximum number of byte ranges allowed per `Range` header (Range-DoS amplification guard).
    #[get(type(copy))]
    pub(crate) max_ranges: usize,
    /// Maximum `Range` header byte length accepted before ignoring or rejecting.
    #[get(type(copy))]
    pub(crate) max_header_bytes: usize,
    /// Whether to advertise `Accept-Ranges: bytes` on eligible `200 OK` responses.
    #[get(type(copy))]
    pub(crate) advertise_accept_ranges: bool,
    /// Deterministic boundary used when framing `multipart/byteranges` responses.
    pub(crate) boundary: String,
    /// Response body returned with HTTP `416 Range Not Satisfiable`.
    pub(crate) reject_body: String,
    /// `Content-Type` returned with HTTP `416 Range Not Satisfiable`.
    pub(crate) reject_content_type: String,
}

/// Immutable telemetry snapshot reported by [`RangeEngine::metrics`] and [`RangePlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct RangeMetricsSnapshot {
    /// Total responses inspected by the range engine.
    #[get(type(copy))]
    pub(crate) requests_total: u64,
    /// Responses served as single-range `206 Partial Content`.
    #[get(type(copy))]
    pub(crate) served_206_single: u64,
    /// Responses served as multi-range `206 Partial Content` (`multipart/byteranges`).
    #[get(type(copy))]
    pub(crate) served_206_multi: u64,
    /// Requests rejected with HTTP `416 Range Not Satisfiable` (or counted in `Monitor` mode).
    #[get(type(copy))]
    pub(crate) rejected_416: u64,
    /// Range requests bypassed to full `200 OK` due to `If-Range` validator mismatch.
    #[get(type(copy))]
    pub(crate) bypassed_if_range: u64,
    /// Responses skipped due to route/method/status/min-body-size scope or absent/ignored `Range` header.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Extracted single-pass `Range` and `If-Range` request headers.
#[derive(Default)]
pub(crate) struct RangeRequestHeaders<'a> {
    /// Raw `Range` header value, if present.
    pub(crate) range: Option<&'a str>,
    /// Raw `If-Range` header value, if present.
    pub(crate) if_range: Option<&'a str>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct RangeTelemetryStripe {
    /// Total inspected responses.
    pub(crate) requests_total: AtomicU64,
    /// Single-range `206` responses.
    pub(crate) served_206_single: AtomicU64,
    /// Multi-range `206` responses.
    pub(crate) served_206_multi: AtomicU64,
    /// Rejected `416` responses.
    pub(crate) rejected_416: AtomicU64,
    /// `If-Range` mismatch fallbacks.
    pub(crate) bypassed_if_range: AtomicU64,
    /// Skipped responses.
    pub(crate) skipped: AtomicU64,
}

/// Shared immutable state backing [`RangeEngine`].
pub(crate) struct RangeEngineInner {
    /// Active operating mode.
    pub(crate) mode: RangeMode,
    /// Whether route scoping is active (false when both `exact_paths` and `prefix_paths` are empty).
    pub(crate) has_route_scope: bool,
    /// Flat linear slice for small exact-path sets (`<= SMALL_EXACT_PATHS_LIMIT`).
    pub(crate) exact_small: Box<[Box<str>]>,
    /// `O(1)` exact-path allow set when exact paths exceed [`SMALL_EXACT_PATHS_LIMIT`].
    pub(crate) exact_paths: HashMapXxHash3_64<String, ()>,
    /// 256-bit mixed prefilter mask for exact paths.
    pub(crate) exact_mask: [u64; 4],
    /// 64-bit saturating length bitmask over exact paths (`1 << len.min(63)`).
    pub(crate) exact_len_mask: u64,
    /// Minimum byte length across non-root exact paths.
    pub(crate) exact_min_len: usize,
    /// Maximum byte length across exact paths.
    pub(crate) exact_max_len: usize,
    /// Whether exact paths contain root `"/"`.
    pub(crate) exact_has_root: bool,
    /// Flat sorted segment-bounded prefix byte slices.
    pub(crate) prefix_rules: Box<[Box<[u8]>]>,
    /// 256-bit mixed prefilter mask for prefix paths.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum byte length across non-root prefix paths.
    pub(crate) prefix_min_len: usize,
    /// Whether prefix paths contain root `"/"`.
    pub(crate) prefix_has_root: bool,
    /// Whether any prefix path was configured.
    pub(crate) has_prefixes: bool,
    /// Eligible HTTP method bitmask.
    pub(crate) allowed_methods: u16,
    /// Minimum body size threshold in bytes.
    pub(crate) min_body_size: usize,
    /// Maximum allowed byte ranges per request.
    pub(crate) max_ranges: usize,
    /// Maximum allowed `Range` header byte length.
    pub(crate) max_header_bytes: usize,
    /// Whether to advertise `Accept-Ranges: bytes`.
    pub(crate) advertise_accept_ranges: bool,
    /// Pre-formatted `multipart/byteranges; boundary=<boundary>` header value.
    pub(crate) multipart_content_type: String,
    /// Deterministic multipart boundary string.
    pub(crate) boundary: String,
    /// Prebuilt frozen HTTP/1.1 `416` wire prefix ending at `content-range: bytes */` (with body length).
    pub(crate) wire_416_full_prefix: Vec<u8>,
    /// Prebuilt frozen HTTP/1.1 `416` wire prefix for `HEAD` (no body).
    pub(crate) wire_416_head_prefix: Vec<u8>,
    /// Frozen `416` body bytes appended after `\r\n\r\n` on non-`HEAD` responses.
    pub(crate) reject_body: Vec<u8>,
    /// `Content-Type` header value for structured HTTP/2 and HTTP/3 `416` responses.
    pub(crate) reject_content_type: String,
    /// 32-stripe cache-line-aligned atomic telemetry array.
    pub(crate) telemetry: Box<[RangeTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Compiled zero-allocation-hot-path RFC 9110 HTTP Range Requests & Partial Content engine.
#[derive(Clone)]
pub struct RangeEngine {
    /// Shared immutable compiled configuration, route matcher, frozen `416` templates, and telemetry.
    pub(crate) inner: Arc<RangeEngineInner>,
}

/// Zero-sized namespace exposing [`RangePlugin`] initialization, engine access, and telemetry APIs.
pub struct RangePlugin;

/// Keep-alive reusable attribute slot staging HTTP/1.1 `416` parameters without heap allocation.
#[derive(Clone)]
pub(crate) struct RangePending416Slot {
    /// Whether an HTTP/1.1 `416` wire response is pending emission in [`RangeResponseHook::handle`].
    pub(crate) pending: bool,
    /// Total representation length formatted into `content-range: bytes */<total>`.
    pub(crate) total_len: usize,
    /// Whether the triggering request method was `HEAD` (suppressing body).
    pub(crate) is_head: bool,
}

/// Auto-registered response middleware (`order = -54`) serving RFC 9110 `206 Partial Content` and `416 Range Not Satisfiable`.
#[response_middleware(-54)]
pub struct RangeResponseHook {
    /// Deferred HTTP/1.1 `416` `(total_len, is_head)` parameters emitted directly on the stack in `handle`.
    pub(crate) reject_416: Option<(usize, bool)>,
}
