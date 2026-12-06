use super::*;

/// Lifecycle status of a registered tenant.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TenantStatus {
    /// Tenant is active and allowed to serve traffic.
    #[default]
    Active,
    /// Tenant is suspended and receives `403 Forbidden`.
    Suspended,
}

/// Strategy used to extract a raw tenant identifier from an incoming request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TenantSource {
    /// Extracted from the configured HTTP request header (default `x-tenant-id`).
    Header,
    /// Extracted from the leading subdomain label before `base_domain`.
    Subdomain,
    /// Extracted from a leading path prefix segment (`/<prefix>/<tenant>/...`).
    PathPrefix,
    /// Supplied by the configured fallback default tenant.
    Default,
}

/// Resolution outcome produced by [`TenantPlugin::resolve`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TenantResolution {
    /// Path is exempt from tenant enforcement.
    Exempt,
    /// Successfully resolved to an active [`TenantContext`].
    Resolved(TenantContext),
    /// Request carried no valid tenant identifier (`400 Bad Request`).
    Missing,
    /// Extracted tenant ID was not found in the registry (`404 Not Found`).
    Unknown,
    /// Extracted tenant ID is suspended (`403 Forbidden`).
    Suspended,
}

/// Stashed synchronous tenant rejection kind passed from `try_handle_sync` to async `handle`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TenantRejectKind {
    /// Request carried no valid tenant identifier (`400 Bad Request`).
    Missing,
    /// Extracted tenant ID was not found (`404 Not Found`).
    Unknown,
    /// Extracted tenant ID is suspended (`403 Forbidden`).
    Suspended,
}

/// Internal synchronous resolution outcome produced by [`TenantPlugin::try_resolve_into_context_sync`].
pub(crate) enum SyncTenantOutcome {
    /// Path is exempt from tenant enforcement.
    Exempt,
    /// Matched a prebuilt static active [`TenantContext`] without allocation.
    Prebuilt(ArcAnySendSync),
    /// Resolved a dynamic active [`TenantContext`] via custom resolver or open mode.
    Dynamic(TenantContext),
    /// Request must be rejected asynchronously with prebuilt error wire bytes.
    Reject(TenantRejectKind),
}
