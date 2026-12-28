use super::*;

/// Per-prefix timeout override entry.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct PrefixTimeout {
    /// Segment-bounded path prefix.
    pub(crate) prefix: String,
    /// Deadline budget in milliseconds (`0` = disabled for this prefix).
    #[get(type(copy))]
    pub(crate) timeout_ms: u64,
}

/// Active request deadline metadata stored in [`Context`] under [`ATTR_REQUEST_DEADLINE`].
#[derive(Clone, Copy, Debug, Eq, Getter, PartialEq)]
pub struct RequestDeadline {
    /// Monotonic instant when the request entered [`TimeoutRequestHook`].
    #[get(type(copy))]
    pub(crate) started_at: Instant,
    /// Monotonic instant when the deadline expires.
    #[get(type(copy))]
    pub(crate) deadline: Instant,
    /// Effective deadline budget in milliseconds.
    #[get(type(copy))]
    pub(crate) budget_ms: u64,
}

/// Configuration for [`TimeoutPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct TimeoutConfig {
    /// Global fallback timeout budget in milliseconds (`0` = disabled).
    #[get(type(copy))]
    pub(crate) default_timeout_ms: u64,
    /// Longest-prefix-first per-route timeout overrides.
    pub(crate) prefix_timeouts: Vec<PrefixTimeout>,
    /// Whether an inbound client timeout header may tighten (never extend) the server budget.
    #[get(type(copy))]
    pub(crate) honor_client_header: bool,
    /// Inbound client timeout header name (default `x-request-timeout`).
    pub(crate) client_header_name: String,
    /// Whether to emit `x-timeout-remaining-ms` on normal responses.
    #[get(type(copy))]
    pub(crate) expose_remaining_header: bool,
    /// HTTP status code applied when a deadline has expired on response (default `504`).
    #[get(type(copy))]
    pub(crate) timeout_status: HttpStatus,
    /// `Content-Type` applied on timeout responses.
    pub(crate) timeout_content_type: String,
    /// Body bytes applied on timeout responses.
    pub(crate) timeout_body: Vec<u8>,
}

/// Compact 16-byte compiled prefix rule indexing into [`TimeoutPlugin::prefix_arena`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct CompiledPrefixRule {
    /// Byte offset inside [`TimeoutPlugin::prefix_arena`].
    pub(crate) offset: u32,
    /// Byte length of the normalized prefix.
    pub(crate) len: u32,
    /// Deadline budget in milliseconds (`0` = disabled for this prefix).
    pub(crate) timeout_ms: u64,
}

/// Compiled request deadline manager backing [`TimeoutRequestHook`] and [`TimeoutResponseHook`].
#[derive(Clone, Debug)]
pub struct TimeoutPlugin {
    /// Retained configuration.
    pub(crate) config: TimeoutConfig,
    /// Contiguous byte arena storing all normalized prefix strings in a single allocation.
    pub(crate) prefix_arena: Box<[u8]>,
    /// Compact 16-byte prefix timeout rules sorted longest-prefix first.
    pub(crate) prefix_rules: Box<[CompiledPrefixRule]>,
    /// 256-bit prefilter mask over byte 1 of every non-root prefix rule.
    pub(crate) prefix_first_mask: [u64; 4],
    /// Whether a root `"/"` prefix rule is present.
    pub(crate) has_root_prefix: bool,
    /// Minimum byte length across all configured prefix rules (`usize::MAX` when empty).
    pub(crate) min_prefix_len: usize,
    /// Lowercased inbound timeout header name.
    pub(crate) client_header_lower: String,
    /// Cached byte length of `client_header_lower`.
    pub(crate) client_header_len: usize,
    /// Cached global default timeout budget in milliseconds.
    pub(crate) default_timeout_ms: u64,
    /// Cached flag indicating whether inbound client timeout headers may tighten the budget.
    pub(crate) honor_client_header: bool,
    /// Cached flag indicating neither prefix rules nor client header clamping are active.
    pub(crate) no_prefix_no_client: bool,
    /// Cached flag indicating whether `x-timeout-remaining-ms` is emitted on normal responses.
    pub(crate) expose_remaining_header: bool,
}

/// Opt-in request middleware attaching a monotonic [`RequestDeadline`] to [`Context`].
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-112)]
pub struct TimeoutRequestHook;

/// Opt-in response middleware converting expired deadlines into `504 Gateway Timeout`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(82)]
pub struct TimeoutResponseHook;
