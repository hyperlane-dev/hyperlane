use super::*;

/// Result alias returned by `hyperlane-plugin-trailing-slash` compilation and lifecycle APIs.
pub type TrailingSlashResult<T> = Result<T, TrailingSlashError>;
