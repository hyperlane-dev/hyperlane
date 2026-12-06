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

/// Returns this OS thread's round-robin stripe identifier for lock-free sharded counters.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_thread_stripe() -> usize {
    CIRCUIT_BREAKER_THREAD_STRIPE
        .try_with(|stripe: &usize| *stripe)
        .unwrap_or(0)
}

/// Stashes a rejected breaker slot index in `ctx` so `handle` sends `503` without re-evaluating.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `usize` - Rejected compiled breaker index.
#[inline(always)]
pub(crate) fn stash_rejected_slot(ctx: &mut Context, slot_idx: usize) {
    if let Some(slot) = ctx
        .get_mut_attributes()
        .get_mut(ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY)
    {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<usize>>()
        {
            *existing = Some(slot_idx);
            return;
        }
        *slot = Arc::new(Some(slot_idx));
        return;
    }
    ctx.get_mut_attributes().insert(
        ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY.to_owned(),
        Arc::new(Some(slot_idx)),
    );
}

/// Takes a stashed rejected breaker slot index from `ctx` without dropping the slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<usize>` - Rejected breaker slot index if `try_handle_sync` already short-circuited.
#[inline(always)]
pub(crate) fn take_rejected_slot(ctx: &mut Context) -> Option<usize> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    if let Some(slot) = ctx
        .get_mut_attributes()
        .get_mut(ATTR_CIRCUIT_BREAKER_REJECT_MAP_KEY)
    {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<usize>>()
        {
            return existing.take();
        }
        if let Some(existing) = slot.downcast_ref::<Option<usize>>() {
            return *existing;
        }
    }
    None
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
