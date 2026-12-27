/// Default incoming request header carrying comma-separated role names.
pub const DEFAULT_RBAC_ROLES_HEADER: &str = "x-roles";

/// Default incoming request header carrying the active tenant identifier for ABAC checks.
pub const DEFAULT_RBAC_TENANT_HEADER: &str = "x-tenant-id";

/// Context attribute key holding an authenticated [`crate::RbacSubject`].
pub const ATTR_RBAC_SUBJECT: &str = "hyperlane_plugin_rbac_subject";

/// Context attribute key recording the evaluated [`crate::RbacDecision`].
pub const ATTR_RBAC_DECISION: &str = "hyperlane_plugin_rbac_decision";

/// Maximum distinct permissions representable in a fixed-width 256-bit [`crate::PermissionSet`].
pub const MAX_RBAC_PERMISSIONS: usize = 256;

/// HTTP method bitmask flag matching `GET`.
pub const METHOD_GET: u16 = 1 << 0;

/// HTTP method bitmask flag matching `POST`.
pub const METHOD_POST: u16 = 1 << 1;

/// HTTP method bitmask flag matching `PUT`.
pub const METHOD_PUT: u16 = 1 << 2;

/// HTTP method bitmask flag matching `DELETE`.
pub const METHOD_DELETE: u16 = 1 << 3;

/// HTTP method bitmask flag matching `PATCH`.
pub const METHOD_PATCH: u16 = 1 << 4;

/// HTTP method bitmask flag matching `HEAD`.
pub const METHOD_HEAD: u16 = 1 << 5;

/// HTTP method bitmask flag matching `OPTIONS`.
pub const METHOD_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask matching all seven standard HTTP methods.
pub const METHOD_ANY: u16 = METHOD_GET
    | METHOD_POST
    | METHOD_PUT
    | METHOD_DELETE
    | METHOD_PATCH
    | METHOD_HEAD
    | METHOD_OPTIONS;

/// Number of cache-line-isolated telemetry stripes (power of two).
pub(crate) const RBAC_METRIC_STRIPES: usize = 32;

/// Bitmask indexing into [`crate::RbacMetrics`] stripes.
pub(crate) const RBAC_STRIPE_MASK: usize = RBAC_METRIC_STRIPES - 1;

/// Preformatted internal attribute map key for [`ATTR_RBAC_SUBJECT`].
pub(crate) const ATTR_RBAC_SUBJECT_MAP_KEY: &str = "External(\"hyperlane_plugin_rbac_subject\")";

/// Preformatted internal attribute map key for [`ATTR_RBAC_DECISION`].
pub(crate) const ATTR_RBAC_DECISION_MAP_KEY: &str = "External(\"hyperlane_plugin_rbac_decision\")";

/// Context attribute key stashing compact rejection reason code between sync and async hooks.
pub(crate) const ATTR_RBAC_REJECT_CODE: &str = "hyperlane_plugin_rbac_reject_code";

/// Preformatted internal attribute map key for [`ATTR_RBAC_REJECT_CODE`].
pub(crate) const ATTR_RBAC_REJECT_MAP_KEY: &str = "External(\"hyperlane_plugin_rbac_reject_code\")";

/// Compact rejection code for `401 Unauthorized` (unauthenticated).
pub(crate) const REJECT_CODE_UNAUTHENTICATED: u8 = 1;

/// Compact rejection code for `403 Forbidden` (missing permission or failed ABAC check).
pub(crate) const REJECT_CODE_FORBIDDEN: u8 = 2;

/// Compact rejection code for `403 Forbidden` (explicit deny override).
pub(crate) const REJECT_CODE_EXPLICIT: u8 = 3;

/// JSON content type emitted on RBAC rejection responses.
pub(crate) const RBAC_JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Prebuilt JSON payload emitted for `401 Unauthorized` rejections.
pub(crate) const RBAC_401_BODY: &[u8] =
    b"{\"error\":\"unauthorized\",\"message\":\"missing required roles\"}";

/// Prebuilt JSON payload emitted for `403 Forbidden` rejections.
pub(crate) const RBAC_403_BODY: &[u8] =
    b"{\"error\":\"forbidden\",\"message\":\"insufficient permissions\"}";

/// Prebuilt JSON payload emitted for `403 Forbidden` explicit-deny rejections.
pub(crate) const RBAC_403_EXPLICIT_BODY: &[u8] =
    b"{\"error\":\"forbidden\",\"message\":\"explicitly denied by policy\"}";

/// Error message when distinct permissions exceed 256-bit capacity.
pub(crate) const ERR_TOO_MANY_PERMISSIONS: &str =
    "rbac permission universe exceeds 256-bit capacity";

/// Error message when a role definition carries an empty name.
pub(crate) const ERR_EMPTY_ROLE_NAME: &str = "rbac role name must not be empty";

/// Error message when a permission identifier is empty.
pub(crate) const ERR_EMPTY_PERMISSION: &str = "rbac permission name must not be empty";

/// Error message when a route policy path is empty.
pub(crate) const ERR_EMPTY_ROUTE_PATH: &str = "rbac route policy path must not be empty";

/// ASCII forward-slash byte delimiting URL path segments.
pub(crate) const SLASH_BYTE: u8 = b'/';

/// ASCII comma byte separating roles in CSV headers.
pub(crate) const COMMA_BYTE: u8 = b',';

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum role table size scanned linearly in flat cache-friendly slice without hashing.
pub(crate) const SMALL_ROLE_LINEAR_LIMIT: usize = 8;

/// Maximum exact route count scanned linearly in a flat slice without hashing.
pub(crate) const SMALL_EXACT_ROUTE_LINEAR_LIMIT: usize = 16;
