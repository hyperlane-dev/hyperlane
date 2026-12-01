use super::*;

/// Custom tenant directory resolver for dynamic database or cache lookups.
pub trait TenantResolver: Send + Sync + 'static {
    /// Resolves `tenant_id` into a [`TenantRecord`], or `None` when unknown.
    ///
    /// # Arguments
    ///
    /// - `&str` - Syntactically validated tenant identifier.
    ///
    /// # Returns
    ///
    /// - `Option<TenantRecord>` - Resolved tenant record, if found.
    fn resolve(&self, tenant_id: &str) -> Option<TenantRecord>;
}
