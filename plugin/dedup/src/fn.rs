use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..DEDUP_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[inline(always)]
pub(crate) fn current_dedup_stripe() -> usize {
    DEDUP_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Computes the shard index for `key` using fast inline 8-byte word mixing.
///
/// # Arguments
///
/// - `&str` - Derived singleflight key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..DEDUP_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn dedup_shard_index(key: &str) -> usize {
    let bytes: &[u8] = key.as_bytes();
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    let mut hash: u64 = DEDUP_FNV1A_OFFSET_BASIS ^ (bytes.len() as u64);
    for chunk in chunks {
        hash = (hash ^ u64::from_ne_bytes(*chunk)).wrapping_mul(DEDUP_SHARD_MUL1);
    }
    if !rem.is_empty() {
        let mut tail: u64 = 0;
        for &b in rem {
            tail = (tail << 8) | u64::from(b);
        }
        hash = (hash ^ tail).wrapping_mul(DEDUP_SHARD_MUL2);
    }
    ((hash ^ (hash >> 32)) as usize) & DEDUP_SHARD_MASK
}

/// Acquires `shard`'s mutex while recovering transparently from any poisoned lock state.
///
/// # Arguments
///
/// - `&DedupShard` - Target singleflight shard.
///
/// # Returns
///
/// - `MutexGuard<'_, HashMapXxHash3_64<String, Arc<DedupFlight>>>` - Locked shard flight map.
#[inline(always)]
pub(crate) fn lock_shard(
    shard: &DedupShard,
) -> MutexGuard<'_, HashMapXxHash3_64<String, Arc<DedupFlight>>> {
    shard.flights.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Normalizes a bypass path prefix by trimming trailing slashes while preserving root `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix string.
///
/// # Returns
///
/// - `String` - Normalized prefix string.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches(PATH_SLASH_CHAR);
    if trimmed.is_empty() {
        PATH_SLASH.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Reports whether `path` matches `prefix` on a path segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == PATH_SLASH {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
}

/// Stores the active leader RAII guard inside `ctx` for pickup by [`DedupResponseHook`], reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `DedupLeaderGuard` - Active leader flight guard.
#[inline(always)]
pub(crate) fn put_leader_guard(ctx: &mut Context, guard: DedupLeaderGuard) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_DEDUP_LEADER_GUARD) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Mutex<Option<DedupLeaderGuard>>>()
        {
            *existing.get_mut().unwrap_or_else(PoisonError::into_inner) = Some(guard);
            return;
        }
        *slot = Arc::new(Mutex::new(Some(guard)));
        return;
    }
    let boxed: ArcAnySendSync = Arc::new(Mutex::new(Some(guard)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_LEADER_GUARD.to_owned(), boxed);
}

/// Extracts the active leader RAII guard from `ctx`, retaining the empty slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<DedupLeaderGuard>` - Leader guard owned by this request, if any.
#[inline(always)]
pub(crate) fn take_leader_guard(ctx: &mut Context) -> Option<DedupLeaderGuard> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = ctx.get_mut_attributes().get_mut(ATTR_DEDUP_LEADER_GUARD)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Mutex<Option<DedupLeaderGuard>>>()
    {
        return existing
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
    let cell: &Mutex<Option<DedupLeaderGuard>> = slot.downcast_ref()?;
    cell.lock().unwrap_or_else(PoisonError::into_inner).take()
}

/// Marks `ctx` as having bypassed singleflight coalescing so [`DedupResponseHook`] can stamp `BYPASS`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn mark_bypassed(ctx: &mut Context) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_DEDUP_BYPASSED) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(flag) = any_mut.downcast_mut::<bool>()
        {
            *flag = true;
            return;
        }
        *slot = Arc::new(true);
        return;
    }
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_BYPASSED.to_owned(), Arc::new(true));
}

/// Consumes and clears any bypass marker stashed on `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when the request was marked bypassed.
#[inline(always)]
pub(crate) fn take_bypassed(ctx: &mut Context) -> bool {
    if ctx.get_attributes().is_empty() {
        return false;
    }
    let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_DEDUP_BYPASSED) else {
        return false;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(flag) = any_mut.downcast_mut::<bool>()
    {
        let was: bool = *flag;
        *flag = false;
        return was;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_DEDUP_BYPASSED)
        .is_some()
}

/// Serializes a captured [`CoalescedResponse`] into a reusable HTTP/1.1 wire buffer.
///
/// # Arguments
///
/// - `&CoalescedResponse` - Captured leader response fields.
/// - `bool` - Whether to append `X-Dedup-Status: COALESCED`.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire response bytes ready for zero-serialization broadcast.
pub(crate) fn build_coalesced_h11_wire(resp: &CoalescedResponse, emit_header: bool) -> Vec<u8> {
    let mut wire_resp: Response = Response::default();
    wire_resp.set_status_code(resp.get_status_code());
    for (name, value) in resp.get_headers() {
        wire_resp.add_header(name, value);
    }
    if emit_header {
        wire_resp.set_header(HEADER_X_DEDUP_STATUS, DEDUP_STATUS_COALESCED);
    }
    wire_resp.set_body(resp.get_body());
    wire_resp.build()
}

/// Awaits `flight`'s single-assignment [`DedupOutcome`] without holding any mutex.
///
/// # Arguments
///
/// - `&DedupFlight` - Shared in-flight coordination cell.
///
/// # Returns
///
/// - `DedupOutcome` - Terminal outcome published by the leader.
pub(crate) async fn await_flight_outcome(flight: &DedupFlight) -> DedupOutcome {
    loop {
        let notified: Notified<'_> = flight.notify.notified();
        if let Some(outcome) = flight.outcome.get() {
            return outcome.clone();
        }
        notified.await;
    }
}
