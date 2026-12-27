/// Default HTTP bypass header name (`x-maintenance-bypass`).
pub const DEFAULT_BYPASS_HEADER: &str = "x-maintenance-bypass";

/// Default `Content-Type` emitted for maintenance `503` responses.
pub const DEFAULT_MAINTENANCE_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default `Retry-After` header value in seconds (`120`).
pub const DEFAULT_RETRY_AFTER_SECS: u64 = 120;

/// Default JSON body emitted while in full maintenance mode.
pub const DEFAULT_MAINTENANCE_BODY: &[u8] =
    br#"{"error":"service_unavailable","message":"service is under scheduled maintenance"}"#;

/// Default JSON body emitted when a write request is blocked in read-only mode.
pub const DEFAULT_READ_ONLY_BODY: &[u8] =
    br#"{"error":"read_only_mode","message":"service is temporarily in read-only mode"}"#;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Exact exempt path count threshold switching from linear scan to hash set.
pub(crate) const EXEMPT_SET_THRESHOLD: usize = 8;

/// Encoded atomic tag for [`MaintenanceMode::Active`].
pub(crate) const MODE_TAG_ACTIVE: u8 = 0;

/// Encoded atomic tag for [`MaintenanceMode::ReadOnly`].
pub(crate) const MODE_TAG_READ_ONLY: u8 = 1;

/// Encoded atomic tag for [`MaintenanceMode::Maintenance`].
pub(crate) const MODE_TAG_MAINTENANCE: u8 = 2;

/// Root slash path constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Atomic pending rejection slot value indicating no rejection is queued.
pub(crate) const PENDING_REJECT_NONE: u8 = 0;

/// Atomic pending rejection slot value indicating read-only rejection.
pub(crate) const PENDING_REJECT_READ_ONLY: u8 = 1;

/// Atomic pending rejection slot value indicating full maintenance rejection.
pub(crate) const PENDING_REJECT_MAINTENANCE: u8 = 2;

/// Preformatted internal context attribute map key for zero-allocation rejection stashing.
pub(crate) const ATTR_MAINTENANCE_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_maintenance_reject\")";
