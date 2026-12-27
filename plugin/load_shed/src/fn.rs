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
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_LOAD_SHED_TICKET)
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
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_LOAD_SHED_TICKET)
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
    if ctx.get_attributes().is_empty() {
        return false;
    }
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_LOAD_SHED_TICKET)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ContextLoadShedSlot>()
    {
        let was_rejected: bool = existing.rejected;
        existing.rejected = false;
        return was_rejected;
    }
    false
}
