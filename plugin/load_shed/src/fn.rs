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

/// Generates the next lock-free deterministic RED sample in `0..RED_BASIS_POINTS` (`0..10_000`).
///
/// # Returns
///
/// - `u64` - Uniform pseudo-random basis-point roll with zero shared RNG contention.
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
    z % RED_BASIS_POINTS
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

/// Checks whether `path` matches `normalized_prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_prefix`].
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `normalized_prefix` or is nested beneath it.
#[inline(always)]
pub(crate) fn prefix_matches(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == PATH_SLASH {
        return path.starts_with(PATH_SLASH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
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

/// Computes the priority-weighted deterministic RED drop probability in basis points (`0..=10_000`).
///
/// # Arguments
///
/// - `usize` - Current active in-flight concurrency (`>= soft_inflight` and `< hard_inflight`).
/// - `usize` - Configured soft threshold where RED curve starts.
/// - `usize` - Configured hard threshold (`> soft_inflight`).
/// - `LoadPriority` - Classified request priority.
/// - `bool` - Whether [`LoadPriority::Critical`] requests are protected.
///
/// # Returns
///
/// - `u64` - Effective drop probability in basis points (`0..=RED_BASIS_POINTS`).
#[inline(always)]
pub(crate) fn compute_red_drop_bp(
    in_flight: usize,
    soft_inflight: usize,
    hard_inflight: usize,
    priority: LoadPriority,
    protect_critical: bool,
) -> u64 {
    let span: u64 = (hard_inflight - soft_inflight) as u64;
    let excess: u64 = (in_flight - soft_inflight) as u64;
    let pressure_bp: u64 = (excess.saturating_mul(RED_BASIS_POINTS)) / span;
    match priority {
        LoadPriority::Background => pressure_bp.saturating_mul(2).min(RED_BASIS_POINTS),
        LoadPriority::Low => (pressure_bp.saturating_mul(3) / 2).min(RED_BASIS_POINTS),
        LoadPriority::Normal => pressure_bp,
        LoadPriority::High => pressure_bp / 2,
        LoadPriority::Critical => {
            if protect_critical {
                0
            } else {
                pressure_bp / 4
            }
        }
    }
}

/// Builds a 256-bit first-segment byte prefilter mask and root flag over path strings.
///
/// # Arguments
///
/// - `&[&str]` - Path or prefix strings starting with `/`.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_entry)`.
pub(crate) fn build_path_first_mask(entries: &[&str]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for &entry in entries {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Reports whether `path` passes the 256-bit first-segment byte prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over byte 1.
/// - `bool` - Whether a root `"/"` entry is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the guarded entries.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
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
