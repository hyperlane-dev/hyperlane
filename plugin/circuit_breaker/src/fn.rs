use super::*;

/// Normalizes a route prefix by trimming trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw route prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Reports whether `path` matches a non-root normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Non-root normalized rule prefix bytes (`len >= 1`, not `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[inline(always)]
pub(crate) fn path_matches_non_root_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if path.len() < plen {
        return false;
    }
    if path.len() > plen && path[plen] != ASCII_SLASH {
        return false;
    }
    if path[plen - 1] != prefix[plen - 1] {
        return false;
    }
    &path[..plen] == prefix
}

/// Maps an atomic `u8` state tag back to [`CircuitState`].
///
/// # Arguments
///
/// - `u8` - Encoded state byte.
///
/// # Returns
///
/// - `CircuitState` - Decoded state enum.
#[inline]
pub(crate) fn decode_state(raw: u8) -> CircuitState {
    match raw {
        STATE_OPEN => CircuitState::Open,
        STATE_HALF_OPEN => CircuitState::HalfOpen,
        _ => CircuitState::Closed,
    }
}

/// Default failure predicate treating HTTP `5xx` status codes (`>= 500`) as circuit failures.
///
/// # Arguments
///
/// - `usize` - HTTP response status code.
///
/// # Returns
///
/// - `bool` - `true` for `5xx` server errors.
#[inline]
pub(crate) fn is_default_failure_status(status_code: usize) -> bool {
    status_code >= DEFAULT_FAILURE_STATUS_MIN
}
