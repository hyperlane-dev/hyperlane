/// Context attribute key storing resolved [`TenantContext`].
pub const ATTR_TENANT_CONTEXT: &str = "hyperlane_plugin_tenant.context";

/// Default header inspected for tenant identification (`x-tenant-id`).
pub const DEFAULT_TENANT_HEADER: &str = "x-tenant-id";

/// Maximum accepted byte length of a tenant identifier (`64`).
pub const MAX_TENANT_ID_LEN: usize = 64;

/// Default `Content-Type` for tenant error responses.
pub const DEFAULT_TENANT_ERROR_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON body emitted when no tenant identifier is supplied (`400`).
pub const DEFAULT_MISSING_TENANT_BODY: &[u8] =
    br#"{"error":"missing_tenant","message":"tenant identifier is required"}"#;

/// Default JSON body emitted when a tenant identifier is unknown (`404`).
pub const DEFAULT_UNKNOWN_TENANT_BODY: &[u8] =
    br#"{"error":"unknown_tenant","message":"tenant does not exist"}"#;

/// Default JSON body emitted when a tenant is suspended (`403`).
pub const DEFAULT_SUSPENDED_TENANT_BODY: &[u8] =
    br#"{"error":"tenant_suspended","message":"tenant account is suspended"}"#;

/// Root slash constant.
pub(crate) const ROOT_SLASH: &str = "/";

/// Preformatted internal map key for zero-allocation lookup/update of [`TenantContext`].
pub(crate) const ATTR_TENANT_CONTEXT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_tenant.context\")";

/// Preformatted internal map key for stashing synchronous tenant rejection kind.
pub(crate) const ATTR_TENANT_REJECT_MAP_KEY: &str = "External(\"hyperlane_plugin_tenant_reject\")";

/// 256-entry branchless lookup table matching valid `[a-zA-Z0-9_-]` tenant identifier bytes.
pub(crate) const TENANT_ID_LUT: [bool; 256] = {
    let mut table: [bool; 256] = [false; 256];
    let mut b: usize = b'0' as usize;
    while b <= b'9' as usize {
        table[b] = true;
        b += 1;
    }
    let mut u: usize = b'A' as usize;
    while u <= b'Z' as usize {
        table[u] = true;
        u += 1;
    }
    let mut l: usize = b'a' as usize;
    while l <= b'z' as usize {
        table[l] = true;
        l += 1;
    }
    table[b'-' as usize] = true;
    table[b'_' as usize] = true;
    table
};
