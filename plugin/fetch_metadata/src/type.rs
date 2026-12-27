use super::*;

/// Result alias returned by fallible [`FetchMetadataEngine`] and [`FetchMetadataPlugin`] operations.
pub(crate) type FetchMetadataResult<T> = Result<T, FetchMetadataError>;

/// Type alias for the small flat linear exact-path exemption slice.
pub(crate) type ExactExemptSmall = Box<[(Box<str>, u16)]>;

/// Type alias for the hash-mapped exact-path exemption table.
pub(crate) type ExactExemptMap = HashMapXxHash3_64<Box<str>, u16>;

/// Type alias for the partitioned `(small, map)` exact-path exemption pair.
pub(crate) type ExactExemptPartition = (ExactExemptSmall, ExactExemptMap);
