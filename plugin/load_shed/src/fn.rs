use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..LOAD_SHED_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_load_shed_stripe() -> usize {
    LOAD_SHED_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Generates the next lock-free deterministic RED sample in `0..RED_BASIS_POINTS` (`0..10_000`) via Lemire fast-range multiply.
///
/// # Returns
///
/// - `u64` - Uniform pseudo-random basis-point roll with zero hardware division and zero shared RNG contention.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn next_red_roll_bp() -> u64 {
    let raw: u64 = LOAD_SHED_RED_SEQ.with(|seq: &Cell<u64>| {
        let next: u64 = seq.get().wrapping_add(SPLITMIX64_GAMMA);
        seq.set(next);
        next
    });
    let mut z: u64 = raw;
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX64_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX64_MUL2);
    z ^= z >> 31;
    ((u128::from(z) * u128::from(RED_BASIS_POINTS)) >> 64) as u64
}

/// Reads an unaligned little-endian `u64` from `slice[offset..offset + 8]`.
///
/// # Arguments
///
/// - `&[u8]` - Source byte slice with `offset + 8 <= slice.len()`.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u64` - Unaligned 8-byte word.
#[inline(always)]
pub(crate) fn read_u64_unaligned_at(slice: &[u8], offset: usize) -> u64 {
    // SAFETY: Caller guarantees `offset + 8 <= slice.len()`.
    unsafe { slice.as_ptr().add(offset).cast::<u64>().read_unaligned() }
}

/// Checks whether `path_bytes` matches `rule` stored in `arena` at a clean `'/'` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&FlatRouteRule` - Compact rule descriptor.
/// - `&[u8]` - Contiguous prefix byte arena.
///
/// # Returns
///
/// - `bool` - `true` when `path_bytes` equals the rule prefix or is nested beneath it.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn flat_rule_matches(path_bytes: &[u8], rule: &FlatRouteRule, arena: &[u8]) -> bool {
    let plen: usize = usize::from(rule.len);
    if plen == 1 {
        return !path_bytes.is_empty() && path_bytes[0] == PATH_SLASH_BYTE;
    }
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != PATH_SLASH_BYTE {
        return false;
    }
    let off: usize = rule.offset as usize;
    if plen >= 8 {
        if read_u64_unaligned_at(path_bytes, plen - 8) != rule.tail8 {
            return false;
        }
        let head_len: usize = plen - 8;
        return path_bytes[..head_len] == arena[off..off + head_len];
    }
    path_bytes[..plen] == arena[off..off + plen]
}

/// Normalizes a route prefix to start with `/` and omit trailing slashes except for `/`.
///
/// # Arguments
///
/// - `&str` - Raw route prefix string.
///
/// # Returns
///
/// - `String` - Normalized segment-bounded route prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed == PATH_SLASH {
        return PATH_SLASH.to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches(PATH_SLASH_CHAR);
    if without_trailing.starts_with(PATH_SLASH) {
        without_trailing.to_owned()
    } else {
        let mut out: String = String::with_capacity(without_trailing.len() + 1);
        out.push(PATH_SLASH_CHAR);
        out.push_str(without_trailing);
        out
    }
}

/// Prebuilds the canonical HTTP/1.1 `503 Service Unavailable` + `Retry-After` full and `HEAD` wire bytes.
///
/// # Arguments
///
/// - `&LoadShedConfig` - Active load-shedding configuration.
/// - `&str` - Preformatted decimal `Retry-After` seconds string.
///
/// # Returns
///
/// - `(Vec<u8>, Box<[u8]>)` - `(full_wire, head_wire)` HTTP/1.1 wire response bytes.
pub(crate) fn build_reject_wires(
    config: &LoadShedConfig,
    retry_after_header: &str,
) -> (Vec<u8>, Box<[u8]>) {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::ServiceUnavailable.code())
        .set_header(RETRY_AFTER, retry_after_header)
        .set_header(CONTENT_TYPE, config.get_reject_content_type())
        .set_body(config.get_reject_body().clone());
    let full: Vec<u8> = resp.build();
    let head_len: usize = full.len().saturating_sub(config.get_reject_body().len());
    let head: Box<[u8]> = full[..head_len].to_vec().into_boxed_slice();
    (full, head)
}

/// Returns whether a request at `priority` should be shed given active CoDel `drop_count`.
///
/// # Arguments
///
/// - `LoadPriority` - Classified request priority.
/// - `u32` - Active CoDel escalation drop count (`>= 1`).
///
/// # Returns
///
/// - `bool` - `true` when CoDel congestion severity reaches this priority class.
#[inline(always)]
pub(crate) fn codel_should_shed_priority(priority: LoadPriority, drop_count: u32) -> bool {
    match priority {
        LoadPriority::Background => true,
        LoadPriority::Low => drop_count >= CODEL_SHED_LOW_COUNT,
        LoadPriority::Normal => drop_count >= CODEL_SHED_NORMAL_COUNT,
        LoadPriority::High => drop_count >= CODEL_SHED_HIGH_COUNT,
        LoadPriority::Critical => drop_count >= CODEL_SHED_CRITICAL_COUNT,
    }
}

/// Computes the priority-weighted deterministic RED drop probability in basis points using a precomputed [`FastDiv64`].
///
/// # Arguments
///
/// - `usize` - Current active in-flight concurrency (`>= soft_inflight` and `< hard_inflight`).
/// - `usize` - Configured soft threshold where RED curve starts.
/// - `FastDiv64` - Precomputed fast divider for `hard_inflight - soft_inflight`.
/// - `LoadPriority` - Classified request priority.
/// - `bool` - Whether [`LoadPriority::Critical`] requests are protected.
///
/// # Returns
///
/// - `u64` - Effective drop probability in basis points (`0..=RED_BASIS_POINTS`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_red_drop_bp_fast(
    in_flight: usize,
    soft_inflight: usize,
    span_div: FastDiv64,
    priority: LoadPriority,
    protect_critical: bool,
) -> u64 {
    let excess: u64 = (in_flight - soft_inflight) as u64;
    let pressure_bp: u64 = span_div.div(excess.saturating_mul(RED_BASIS_POINTS));
    match priority {
        LoadPriority::Background => pressure_bp.saturating_mul(2).min(RED_BASIS_POINTS),
        LoadPriority::Low => (pressure_bp.saturating_mul(3) >> 1).min(RED_BASIS_POINTS),
        LoadPriority::Normal => pressure_bp,
        LoadPriority::High => pressure_bp >> 1,
        LoadPriority::Critical => {
            if protect_critical {
                0
            } else {
                pressure_bp >> 2
            }
        }
    }
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate or configured path bytes.
/// - `usize` - Minimum normalized length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[min_len - 1])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit mixed prefilter mask, minimum non-root length, and root flag over path strings.
///
/// # Arguments
///
/// - `&[&str]` - Path or prefix strings starting with `/`.
///
/// # Returns
///
/// - `([u64; 4], usize, bool)` - `(mix_mask, min_non_root_len, has_root_entry)`.
pub(crate) fn build_path_mix_mask(entries: &[&str]) -> ([u64; 4], usize, bool) {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for &entry in entries {
        let len: usize = entry.len();
        if len <= 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for &entry in entries {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() > 1 {
            let bit: usize = path_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, min_len, has_root)
}

/// Maps a byte length into its saturating 64-bit length mask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Reports whether `path` passes the 256-bit mixed prefilter mask and minimum non-root length.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit mixed prefilter mask.
/// - `usize` - Minimum normalized length across non-root entries.
/// - `bool` - Whether a root `"/"` entry is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the guarded entries.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_may_match(
    path: &str,
    mask: &[u64; 4],
    min_len: usize,
    has_root: bool,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < min_len {
        return false;
    }
    let bit: usize = path_mix_bit(bytes, min_len);
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Updates both `X-Load-Priority` and `X-Load-Shed-State` headers in a single pass on small response maps.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Canonical lowercase priority label.
/// - `&str` - Active CoDel state label (`"normal"` or `"dropping"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_load_shed_headers_fast(
    response: &mut Response,
    priority_label: &str,
    state_label: &str,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        response.set_headers_batch(&[
            (HEADER_X_LOAD_PRIORITY, priority_label),
            (HEADER_X_LOAD_SHED_STATE, state_label),
        ]);
        return;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut set_prio: bool = false;
        let mut set_state: bool = false;
        for (k, vals) in headers.iter_mut() {
            let target: Option<&str> = if k.as_str() == HEADER_X_LOAD_PRIORITY {
                set_prio = true;
                Some(priority_label)
            } else if k.as_str() == HEADER_X_LOAD_SHED_STATE {
                set_state = true;
                Some(state_label)
            } else {
                None
            };
            if let Some(val) = target {
                if let Some(slot) = vals.front_mut() {
                    if slot.as_str() != val {
                        slot.clear();
                        slot.push_str(val);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(val.to_owned());
                }
                if set_prio && set_state {
                    return;
                }
            }
        }
        if !set_prio && !set_state {
            response.set_headers_batch(&[
                (HEADER_X_LOAD_PRIORITY, priority_label),
                (HEADER_X_LOAD_SHED_STATE, state_label),
            ]);
            return;
        }
        if !set_prio {
            response.set_header(HEADER_X_LOAD_PRIORITY, priority_label);
        }
        if !set_state {
            response.set_header(HEADER_X_LOAD_SHED_STATE, state_label);
        }
        return;
    }
    upsert_response_header_fast(response, HEADER_X_LOAD_PRIORITY, priority_label);
    upsert_response_header_fast(response, HEADER_X_LOAD_SHED_STATE, state_label);
}

/// Updates an existing response header in place on small response maps, avoiding SipHash and reallocation.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Lowercased response header name.
/// - `&str` - Header value to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == name {
                if let Some(slot) = vals.front_mut() {
                    if slot.as_str() != value {
                        slot.clear();
                        slot.push_str(value);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(value.to_owned());
                }
                return;
            }
        }
    }
    response.set_header(name, value);
}

/// Borrows the first value of a request header using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_front<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_key {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.front().map(String::as_str))
}

/// Borrows a mutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Stores or reuses an active keep-alive [`ContextLoadShedSlot`] in `ctx` with zero steady-state allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&Arc<LoadShedEngineInner>` - Owning load-shedding engine inner handle.
/// - `LoadPriority` - Classified request priority.
/// - `u64` - Monotonic admission timestamp in microseconds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_context_load_shed_admitted(
    ctx: &mut Context,
    engine: &Arc<LoadShedEngineInner>,
    priority: LoadPriority,
    started_at_us: u64,
) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_LOAD_SHED_TICKET)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ContextLoadShedSlot>()
    {
        if existing.active {
            existing.release_active();
        }
        if !Arc::ptr_eq(&existing.engine, engine) {
            existing.engine = Arc::clone(engine);
        }
        existing.priority = priority;
        existing.started_at_us = started_at_us;
        existing.active = true;
        existing.rejected = false;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_LOAD_SHED_TICKET.to_owned(),
        Arc::new(ContextLoadShedSlot {
            engine: Arc::clone(engine),
            priority,
            started_at_us,
            active: true,
            rejected: false,
        }),
    );
}

/// Marks a synchronous rejection inside the keep-alive [`ContextLoadShedSlot`] on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&Arc<LoadShedEngineInner>` - Owning load-shedding engine inner handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mark_load_shed_rejected(ctx: &mut Context, engine: &Arc<LoadShedEngineInner>) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_LOAD_SHED_TICKET)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ContextLoadShedSlot>()
    {
        existing.rejected = true;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_LOAD_SHED_TICKET.to_owned(),
        Arc::new(ContextLoadShedSlot {
            engine: Arc::clone(engine),
            priority: LoadPriority::Normal,
            started_at_us: 0,
            active: false,
            rejected: true,
        }),
    );
}

/// Consumes any synchronous rejection marker previously stashed on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` already shed the request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_load_shed_rejected(ctx: &mut Context) -> bool {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_LOAD_SHED_TICKET)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ContextLoadShedSlot>()
    {
        let was_rejected: bool = existing.rejected;
        existing.rejected = false;
        return was_rejected;
    }
    false
}
