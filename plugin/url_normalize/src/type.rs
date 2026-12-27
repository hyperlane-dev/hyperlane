use super::*;

/// 256-bit byte membership bitmask (`4 x u64`) used as an `O(1)` byte-1 prefix prefilter.
pub(crate) type ByteBitset256 = [u64; 4];

/// Result of inspecting incoming request query parameters: `(has_unsafe_byte, needs_normalize)`.
pub(crate) type QueryInspectFlags = (bool, bool);

/// Result of normalizing a raw query string: `(normalized_query, changed)`.
pub(crate) type NormalizedRawQuery = (String, bool);

/// Result of internal request evaluation: `(outcome, optional_h1_wire)`.
pub(crate) type EvalRequestOutput = (UrlNormalizeOutcome, Option<Arc<[u8]>>);

/// Result alias for `hyperlane-plugin-url-normalize` configuration and initialization operations.
pub type UrlNormalizeResult<T> = Result<T, UrlNormalizeError>;
