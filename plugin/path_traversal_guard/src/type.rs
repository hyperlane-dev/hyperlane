use super::*;

/// Result alias returned by `hyperlane-plugin-path-traversal-guard` compilation and lifecycle APIs.
pub type PathTraversalGuardResult<T> = Result<T, PathTraversalGuardError>;
