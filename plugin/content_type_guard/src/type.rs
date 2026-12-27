use super::*;

/// Result alias returned by `hyperlane-plugin-content-type-guard` compilation and lifecycle APIs.
pub type ContentTypeGuardResult<T> = Result<T, ContentTypeGuardError>;
