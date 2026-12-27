use super::*;

/// Global process-wide [`TenantPlugin`] singleton.
pub(crate) static TENANT_PLUGIN: OnceLock<TenantPlugin> = OnceLock::new();
