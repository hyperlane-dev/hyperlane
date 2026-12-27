use super::*;

/// Normalizes a route prefix by trimming trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw prefix string.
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

/// Computes a 256-bit mixed prefilter byte for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `'/'`.
/// - `usize` - Minimum byte length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `u8` - Mixed prefilter byte index in `0..=255`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1].wrapping_mul(31).wrapping_add(bytes[2])
    } else {
        bytes[1]
    }
}

/// Sets the bit for `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Normalized prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[inline(always)]
pub(crate) fn path_matches_prefix_bytes(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if plen == 1 && prefix[0] == ASCII_SLASH {
        return true;
    }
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

/// Attempts a lock-free atomic increment of `counter` starting from `current` while keeping it `<= limit`.
///
/// # Arguments
///
/// - `&AtomicUsize` - In-flight counter.
/// - `usize` - Maximum allowed count.
/// - `usize` - Initial observed counter value.
///
/// # Returns
///
/// - `bool` - `true` when incremented; `false` when already at or above `limit`.
#[inline(always)]
pub(crate) fn try_increment_bounded_from(
    counter: &AtomicUsize,
    limit: usize,
    current: usize,
) -> bool {
    if current >= limit {
        return false;
    }
    let prev: usize = counter.fetch_add(1, Ordering::Relaxed);
    if prev < limit {
        return true;
    }
    counter.fetch_sub(1, Ordering::Relaxed);
    false
}

/// Attempts a lock-free atomic increment of `counter` while keeping it strictly `<= limit`.
///
/// # Arguments
///
/// - `&AtomicUsize` - In-flight counter.
/// - `usize` - Maximum allowed count.
///
/// # Returns
///
/// - `bool` - `true` when incremented; `false` when already at or above `limit`.
#[inline(always)]
pub(crate) fn try_increment_bounded(counter: &AtomicUsize, limit: usize) -> bool {
    let current: usize = counter.load(Ordering::Relaxed);
    try_increment_bounded_from(counter, limit, current)
}

/// Returns monotonic elapsed microseconds since `epoch` using 64-bit arithmetic.
///
/// # Arguments
///
/// - `Instant` - Limiter monotonic epoch.
///
/// # Returns
///
/// - `u64` - Elapsed microseconds.
#[inline(always)]
pub(crate) fn elapsed_micros_u64(epoch: Instant) -> u64 {
    let elapsed: Duration = epoch.elapsed();
    elapsed
        .as_secs()
        .wrapping_mul(MICROS_PER_SECOND)
        .wrapping_add(u64::from(elapsed.subsec_micros()))
}

/// Returns this thread's stripe index (`0..COUNTER_STRIPE_COUNT`) for sharded metrics.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_thread_stripe() -> usize {
    CONCURRENCY_THREAD_STRIPE.with(|stripe: &usize| *stripe)
}

/// Returns a cloned preallocated shed marker token avoiding per-shed `Arc::new`.
///
/// # Returns
///
/// - `ArcAnySendSync` - Shared static shed marker token.
#[inline(always)]
pub(crate) fn concurrency_shed_token() -> ArcAnySendSync {
    Arc::clone(CONCURRENCY_SHED_TOKEN.get_or_init(|| Arc::new(true) as ArcAnySendSync))
}

/// Acquires a recycled `Arc<ConcurrencyPermitInner>` from TLS or allocates a fresh one.
///
/// # Arguments
///
/// - `LimiterRef` - Owning limiter reference.
/// - `Option<Box<Mutex<Option<HeldSemaphorePermits>>>>` - Optional held semaphore permits.
/// - `u64` - Adaptive acquisition timestamp plus one, or `0`.
/// - `u32` - Matched prefix slot index or [`NO_PREFIX_SLOT`].
///
/// # Returns
///
/// - `ConcurrencyPermit` - Ready RAII concurrency permit.
#[inline(always)]
pub(crate) fn acquire_pooled_permit(
    limiter: LimiterRef,
    sem_permits: Option<Box<Mutex<Option<HeldSemaphorePermits>>>>,
    acquired_at_us_plus_one: u64,
    prefix_slot: u32,
) -> ConcurrencyPermit {
    let fast_recycled: Option<Arc<ConcurrencyPermitInner>> = PERMIT_INNER_FAST.with(Cell::take);
    let recycled: Option<Arc<ConcurrencyPermitInner>> = if fast_recycled.is_some() {
        fast_recycled
    } else {
        PERMIT_INNER_POOL
            .try_with(|cell: &RefCell<Vec<Arc<ConcurrencyPermitInner>>>| {
                cell.try_borrow_mut()
                    .ok()
                    .and_then(|mut v: RefMut<'_, Vec<Arc<ConcurrencyPermitInner>>>| v.pop())
            })
            .ok()
            .flatten()
    };
    if let Some(mut arc) = recycled
        && let Some(inner_mut) = Arc::get_mut(&mut arc)
    {
        inner_mut.limiter = limiter;
        inner_mut.sem_permits = sem_permits;
        inner_mut.acquired_at_us_plus_one = acquired_at_us_plus_one;
        inner_mut.prefix_slot = prefix_slot;
        *inner_mut.released.get_mut() = false;
        return ConcurrencyPermit { inner: Some(arc) };
    }
    ConcurrencyPermit {
        inner: Some(Arc::new(ConcurrencyPermitInner {
            limiter,
            sem_permits,
            acquired_at_us_plus_one,
            prefix_slot,
            released: AtomicBool::new(false),
        })),
    }
}

/// Returns a unique, already-released `Arc<ConcurrencyPermitInner>` to the TLS free list.
///
/// # Arguments
///
/// - `Arc<ConcurrencyPermitInner>` - Unique permit inner allocation to recycle.
#[inline(always)]
pub(crate) fn recycle_permit_inner(arc: Arc<ConcurrencyPermitInner>) {
    if let Ok(prev) = PERMIT_INNER_FAST
        .try_with(|slot: &Cell<Option<Arc<ConcurrencyPermitInner>>>| slot.replace(Some(arc)))
        && let Some(spilled) = prev
    {
        let _: Result<(), AccessError> =
            PERMIT_INNER_POOL.try_with(|cell: &RefCell<Vec<Arc<ConcurrencyPermitInner>>>| {
                if let Ok(mut pool) = cell.try_borrow_mut()
                    && pool.len() < PERMIT_POOL_CAP
                {
                    pool.push(spilled);
                }
            });
    }
}

/// Stashes the synchronous shed marker in `ctx`, reusing any existing map slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_concurrency_shed(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let token: ArcAnySendSync = concurrency_shed_token();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_CONCURRENCY_SHED_MAP_KEY {
                *slot = token;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_CONCURRENCY_SHED_MAP_KEY) {
        *slot = token;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_CONCURRENCY_SHED_MAP_KEY.to_owned(), token);
}

/// Inserts a concurrency permit into `ctx` reusing a pooled `(String, Arc<ConcurrencyPermit>)` slot when available.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
/// - `LimiterRef` - Owning limiter reference (`Static` on the global hook fast path).
/// - `Option<Box<Mutex<Option<HeldSemaphorePermits>>>>` - Optional held semaphore permits.
/// - `u64` - Adaptive acquisition timestamp plus one, or `0`.
/// - `u32` - Matched prefix slot index or [`NO_PREFIX_SLOT`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn insert_hook_permit(
    ctx: &mut Context,
    limiter: LimiterRef,
    sem_permits: Option<Box<Mutex<Option<HeldSemaphorePermits>>>>,
    acquired_at_us_plus_one: u64,
    prefix_slot: u32,
) {
    let fast_recycled: Option<(String, Arc<ConcurrencyPermit>)> = PERMIT_ATTR_FAST.with(Cell::take);
    let recycled: Option<(String, Arc<ConcurrencyPermit>)> = if fast_recycled.is_some() {
        fast_recycled
    } else {
        PERMIT_ATTR_POOL
            .try_with(|cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
                cell.try_borrow_mut()
                    .ok()
                    .and_then(|mut v: RefMut<'_, Vec<(String, Arc<ConcurrencyPermit>)>>| v.pop())
            })
            .ok()
            .flatten()
    };
    if let Some((key_str, mut permit_arc)) = recycled
        && let Some(permit_mut) = Arc::get_mut(&mut permit_arc)
        && let Some(ref mut inner_arc) = permit_mut.inner
        && let Some(inner_mut) = Arc::get_mut(inner_arc)
    {
        inner_mut.limiter = limiter;
        inner_mut.sem_permits = sem_permits;
        inner_mut.acquired_at_us_plus_one = acquired_at_us_plus_one;
        inner_mut.prefix_slot = prefix_slot;
        *inner_mut.released.get_mut() = false;
        ctx.get_mut_attributes()
            .insert(key_str, permit_arc as ArcAnySendSync);
        return;
    }
    let permit: ConcurrencyPermit =
        acquire_pooled_permit(limiter, sem_permits, acquired_at_us_plus_one, prefix_slot);
    ctx.get_mut_attributes().insert(
        ATTR_CONCURRENCY_PERMIT_MAP_KEY.to_owned(),
        Arc::new(permit) as ArcAnySendSync,
    );
}

/// Removes, releases, and recycles the hook permit stored in `ctx` in a single hash-map operation.
///
/// # Arguments
///
/// - `&mut Context` - Completed request/response context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn release_and_recycle_hook_permit(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return;
    }
    let removed: Option<(String, ArcAnySendSync)> = if attrs.len() == 1 {
        let matches_sole: bool = attrs
            .keys()
            .next()
            .is_some_and(|k: &String| k.as_str() == ATTR_CONCURRENCY_PERMIT_MAP_KEY);
        if matches_sole {
            attrs.drain().next()
        } else {
            None
        }
    } else {
        attrs.remove_entry(ATTR_CONCURRENCY_PERMIT_MAP_KEY)
    };
    let Some((key_str, raw_arc)) = removed else {
        return;
    };
    let Ok(mut permit_arc) = raw_arc.downcast::<ConcurrencyPermit>() else {
        return;
    };
    if let Some(permit_mut) = Arc::get_mut(&mut permit_arc)
        && let Some(ref mut inner_arc) = permit_mut.inner
        && let Some(inner_mut) = Arc::get_mut(inner_arc)
    {
        inner_mut.release_unique();
        inner_mut.limiter = LimiterRef::Empty;
        inner_mut.sem_permits = None;
        inner_mut.acquired_at_us_plus_one = 0;
        inner_mut.prefix_slot = NO_PREFIX_SLOT;
        if let Some(spilled) =
            PERMIT_ATTR_FAST.with(|slot: &Cell<Option<(String, Arc<ConcurrencyPermit>)>>| {
                slot.replace(Some((key_str, permit_arc)))
            })
        {
            let _: Result<(), AccessError> = PERMIT_ATTR_POOL.try_with(
                |cell: &RefCell<Vec<(String, Arc<ConcurrencyPermit>)>>| {
                    if let Ok(mut pool) = cell.try_borrow_mut()
                        && pool.len() < ATTR_ENTRY_POOL_CAP
                    {
                        pool.push(spilled);
                    }
                },
            );
        }
        return;
    }
    permit_arc.release();
}

/// Updates the lock-free EWMA latency starting from a preloaded `prev` value.
///
/// # Arguments
///
/// - `&AtomicU64` - EWMA latency atomic cell.
/// - `u64` - Observed request latency in microseconds.
/// - `u64` - Initial observed EWMA value.
#[inline(always)]
pub(crate) fn update_ewma_from(ewma: &AtomicU64, sample_us: u64, prev: u64) {
    let _: u64 = prev;
    let _: Result<u64, u64> = ewma.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur: u64| {
        let next: u64 = if cur == 0 {
            sample_us.max(1)
        } else {
            let decayed: u64 = cur - (cur >> EWMA_SHIFT);
            decayed.saturating_add(sample_us >> EWMA_SHIFT).max(1)
        };
        (next != cur).then_some(next)
    });
}

/// Updates the lock-free AIMD effective concurrency limit starting from a preloaded `cur_limit`.
///
/// # Arguments
///
/// - `&AtomicUsize` - Effective concurrency limit atomic cell.
/// - `usize` - Configured maximum in-flight ceiling.
/// - `AdaptiveShedConfig` - Active adaptive shedding parameters.
/// - `u64` - Observed request latency in microseconds.
/// - `usize` - Initial observed effective limit.
#[inline(always)]
pub(crate) fn update_effective_limit_from(
    effective_limit: &AtomicUsize,
    max_limit: usize,
    adaptive: AdaptiveShedConfig,
    sample_us: u64,
    cur_limit: usize,
) {
    let _: usize = cur_limit;
    let target_us: u64 = adaptive
        .get_target_latency_ms()
        .max(1)
        .saturating_mul(MICROS_PER_MS);
    let min_limit: usize = adaptive.get_min_limit().max(1).min(max_limit);
    let _: Result<usize, usize> =
        effective_limit.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur: usize| {
            let next_limit: usize = if sample_us > target_us {
                let pct: usize = adaptive.get_decrease_percent().clamp(1, 99);
                let reduced: usize = cur.saturating_mul(pct) / 100;
                reduced.max(min_limit)
            } else {
                cur.saturating_add(adaptive.get_additive_increase().max(1))
                    .min(max_limit)
            };
            (next_limit != cur).then_some(next_limit)
        });
}

/// Updates the lock-free EWMA latency and AIMD effective concurrency limit on permit release.
///
/// # Arguments
///
/// - `&ConcurrencyLimiterInner` - Shared limiter interior state.
/// - `AdaptiveShedConfig` - Active adaptive shedding parameters.
/// - `u64` - Observed request latency in microseconds.
#[inline]
pub(crate) fn record_adaptive_sample(
    inner: &ConcurrencyLimiterInner,
    adaptive: AdaptiveShedConfig,
    sample_us: u64,
) {
    update_ewma_from(&inner.ewma_latency_us.value, sample_us, 0);
    update_effective_limit_from(
        &inner.effective_limit.value,
        inner.max_in_flight,
        adaptive,
        sample_us,
        0,
    );
}
