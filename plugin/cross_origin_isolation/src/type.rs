use super::*;

/// Result alias returned by `hyperlane-plugin-cross-origin-isolation` configuration and initialization APIs.
pub type CrossOriginIsolationResult<T> = Result<T, CrossOriginIsolationError>;
