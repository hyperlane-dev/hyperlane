use super::*;

/// Configuration for [`MaintenancePlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct MaintenanceConfig {
    /// Initial operating mode on startup.
    #[get(type(copy))]
    pub(crate) initial_mode: MaintenanceMode,
    /// Exact paths always exempted (for example `"/healthz"`, `"/readyz"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded path prefixes always exempted.
    pub(crate) exempt_prefixes: Vec<String>,
    /// Optional bypass header name (lowercased internally).
    pub(crate) bypass_header: String,
    /// Optional secret bypass tokens admitted via `bypass_header`.
    pub(crate) bypass_tokens: Vec<String>,
    /// Rejection HTTP status code (default `503 Service Unavailable`).
    #[get(type(copy))]
    pub(crate) status: HttpStatus,
    /// Optional `Retry-After` header value in seconds.
    #[get(type(copy))]
    pub(crate) retry_after_secs: Option<u64>,
    /// `Content-Type` header emitted on rejected responses.
    pub(crate) content_type: String,
    /// Body bytes emitted in full maintenance mode.
    pub(crate) maintenance_body: Vec<u8>,
    /// Body bytes emitted in read-only mode.
    pub(crate) read_only_body: Vec<u8>,
}

/// Lock-free compiled maintenance gate backing [`MaintenanceHook`].
#[derive(Debug)]
pub struct MaintenancePlugin {
    /// Retained source configuration.
    pub(crate) config: MaintenanceConfig,
    /// Live atomic operating mode (`Active` / `ReadOnly` / `Maintenance`).
    pub(crate) mode: AtomicU8,
    /// Lowercased bypass header name.
    pub(crate) bypass_header_lower: String,
    /// Bypass token bytes for constant-time matching.
    pub(crate) bypass_tokens: Box<[Box<[u8]>]>,
    /// 64-bit length bitmask over bypass token byte lengths (`1..=63`).
    pub(crate) bypass_token_len_mask: u64,
    /// Minimum bypass token byte length.
    pub(crate) min_bypass_token_len: usize,
    /// Maximum bypass token byte length.
    pub(crate) max_bypass_token_len: usize,
    /// Small inline exact exempt path slice.
    pub(crate) exempt_small: Box<[Box<str>]>,
    /// Large exact exempt path hash set.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of exact exempt paths.
    pub(crate) exempt_exact_mask: [u64; 4],
    /// 64-bit length bitmask over exact exempt path byte lengths (`1..=63`).
    pub(crate) exempt_exact_len_mask: u64,
    /// Minimum exact exempt path byte length.
    pub(crate) min_exempt_len: usize,
    /// Maximum exact exempt path byte length.
    pub(crate) max_exempt_len: usize,
    /// Whether a root `"/"` exact exempt path exists.
    pub(crate) has_root_exact_exempt: bool,
    /// Normalized exempt prefixes.
    pub(crate) exempt_prefixes: Box<[Box<str>]>,
    /// 256-bit prefilter mask over byte 1 of exempt prefixes.
    pub(crate) exempt_prefix_mask: [u64; 4],
    /// Minimum exempt prefix byte length.
    pub(crate) min_exempt_prefix_len: usize,
    /// Whether a root `"/"` exempt prefix exists.
    pub(crate) has_root_prefix_exempt: bool,
    /// Fast flag skipping path exemption checks when no exemptions exist.
    pub(crate) has_exemptions: bool,
    /// Prebuilt `503` wire response for full maintenance mode.
    pub(crate) maintenance_wire: Vec<u8>,
    /// Prebuilt `503` wire response for read-only mode.
    pub(crate) read_only_wire: Vec<u8>,
}

/// Keep-alive reusable atomic attribute slot staging a synchronous rejection decision across `try_handle_sync -> handle`.
pub(crate) struct PendingMaintenanceRejectSlot {
    /// Atomic rejection tag (`0` = none, `1` = read-only, `2` = maintenance).
    pub(crate) tag: AtomicU8,
}

/// Opt-in request middleware enforcing live maintenance and read-only windows.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-109)]
pub struct MaintenanceHook;
