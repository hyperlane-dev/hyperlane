use super::*;

/// Global process-wide [`TenantPlugin`] singleton.
pub(crate) static TENANT_PLUGIN: OnceLock<TenantPlugin> = OnceLock::new();

/// Static zero-allocation reject marker for missing tenant (`400 Bad Request`).
pub(crate) static TENANT_REJECT_MISSING: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for unknown tenant (`404 Not Found`).
pub(crate) static TENANT_REJECT_UNKNOWN: OnceLock<ArcAnySendSync> = OnceLock::new();

/// Static zero-allocation reject marker for suspended tenant (`403 Forbidden`).
pub(crate) static TENANT_REJECT_SUSPENDED: OnceLock<ArcAnySendSync> = OnceLock::new();
