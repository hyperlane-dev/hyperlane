use super::*;

/// Result alias returned by fallible [`FetchMetadataEngine`] and [`FetchMetadataPlugin`] operations.
pub(crate) type FetchMetadataResult<T> = Result<T, FetchMetadataError>;
