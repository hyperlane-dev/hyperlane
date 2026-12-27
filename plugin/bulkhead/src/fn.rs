use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..BULKHEAD_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[inline(always)]
pub(crate) fn current_bulkhead_stripe() -> usize {
    BULKHEAD_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Normalizes a route prefix to always start with `/` and omit trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `String` - Normalized route prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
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

/// Reports whether `path` matches `normalized_prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_prefix`].
///
/// # Returns
///
/// - `bool` - `true` when `path` equals or is nested beneath `normalized_prefix`.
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

/// Attempts a wait-free atomic increment of `counter` while keeping the new value `<= limit`.
///
/// # Arguments
///
/// - `&AtomicUsize` - Target atomic counter.
/// - `usize` - Inclusive upper bound.
///
/// # Returns
///
/// - `Option<usize>` - New incremented value on success, or `None` when saturated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn try_cas_inc_bounded(counter: &AtomicUsize, limit: usize) -> Option<usize> {
    if counter.load(Ordering::Relaxed) >= limit {
        return None;
    }
    let prev: usize = counter.fetch_add(1, Ordering::AcqRel);
    if prev < limit {
        return Some(prev + 1);
    }
    let _: usize = counter.fetch_sub(1, Ordering::AcqRel);
    None
}

/// Computes elapsed microseconds since `epoch`, avoiding `u128` division.
///
/// # Arguments
///
/// - `Instant` - Monotonic engine epoch.
///
/// # Returns
///
/// - `u64` - Elapsed microseconds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn elapsed_micros_u64(epoch: Instant) -> u64 {
    let elapsed: Duration = epoch.elapsed();
    elapsed
        .as_secs()
        .saturating_mul(1_000_000)
        .saturating_add(u64::from(elapsed.subsec_micros()))
}

/// Formats a `usize` into decimal ASCII inside a 20-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Integer value to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized 20-byte stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal ASCII string slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(mut value: usize, dst: &mut [MaybeUninit<u8>; 20]) -> &str {
    let base: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 20;
    // SAFETY: All written bytes in `pos..20` are valid ASCII decimal digits.
    unsafe {
        while value >= 100 {
            let pair: usize = (value % 100) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(ASCII_ZERO + (value as u8));
        } else {
            let pair: usize = value * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(slice::from_raw_parts(base.add(pos).cast_const(), 20 - pos))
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

/// Borrows an immutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute slot reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Updates EWMA latency and applies AIMD adaptive concurrency adjustment on `partition`.
///
/// # Arguments
///
/// - `&CompiledPartition` - Target partition state.
/// - `BulkheadAdaptiveConfig` - Adaptive AIMD parameters.
/// - `u64` - Observed request duration in microseconds.
#[inline]
pub(crate) fn record_adaptive_latency(
    partition: &CompiledPartition,
    adaptive: BulkheadAdaptiveConfig,
    sample_us: u64,
) {
    let prev: u64 = partition.ewma_latency_us.load(Ordering::Relaxed);
    let next_ewma: u64 = if prev == 0 {
        sample_us.max(1)
    } else {
        ((prev.saturating_mul(EWMA_RETAIN_WEIGHT)).saturating_add(sample_us)) >> EWMA_SHIFT
    };
    partition
        .ewma_latency_us
        .store(next_ewma, Ordering::Relaxed);
    let target_us: u64 = adaptive
        .get_target_latency_ms()
        .saturating_mul(MICROS_PER_MS);
    let min_limit: usize = adaptive.get_min_limit();
    let max_limit: usize = adaptive.get_max_limit();
    let current: usize = partition.effective_limit.load(Ordering::Relaxed);
    let next_limit: usize = if next_ewma > target_us {
        ((current.saturating_mul(adaptive.get_decrease_percent())) / PERCENT_DENOMINATOR)
            .clamp(min_limit, max_limit)
    } else if partition.queued_waiters.load(Ordering::Relaxed) == 0 {
        current
            .saturating_add(adaptive.get_additive_increase())
            .clamp(min_limit, max_limit)
    } else {
        current
    };
    if next_limit != current {
        partition
            .effective_limit
            .store(next_limit, Ordering::Relaxed);
    }
}

/// Applies adaptive multiplicative backoff when a partition rejects a request due to saturation.
///
/// # Arguments
///
/// - `&CompiledPartition` - Saturated partition state.
#[inline]
pub(crate) fn backoff_on_rejection(partition: &CompiledPartition) {
    let Some(adaptive) = partition.adaptive else {
        return;
    };
    let current: usize = partition.effective_limit.load(Ordering::Relaxed);
    let next_limit: usize = ((current.saturating_mul(adaptive.get_decrease_percent()))
        / PERCENT_DENOMINATOR)
        .clamp(adaptive.get_min_limit(), adaptive.get_max_limit());
    if next_limit != current {
        partition
            .effective_limit
            .store(next_limit, Ordering::Relaxed);
    }
}

/// Prebuilds canonical HTTP/1.1 `503 Service Unavailable` full and `HEAD` wire responses with `Retry-After`.
///
/// # Arguments
///
/// - `&BulkheadConfig` - Active bulkhead configuration.
/// - `&str` - Preformatted `Retry-After` header value.
///
/// # Returns
///
/// - `(Vec<u8>, Box<[u8]>)` - `(full_wire, head_wire)` pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wires(
    config: &BulkheadConfig,
    retry_after: &str,
) -> (Vec<u8>, Box<[u8]>) {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::ServiceUnavailable.code())
        .set_header(CONTENT_TYPE, config.get_reject_content_type())
        .set_header(RETRY_AFTER, retry_after)
        .set_body(config.get_reject_body().clone());
    let full: Vec<u8> = resp.build();
    let head_len: usize = full.len().saturating_sub(config.get_reject_body().len());
    let head: Box<[u8]> = full[..head_len].to_vec().into_boxed_slice();
    (full, head)
}

/// Stashes a synchronous immediate rejection marker in a keep-alive reusable slot on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mark_reject_pending(ctx: &mut Context) {
    if let Some(flag) = find_attr_ref(ctx.get_attributes(), ATTR_BULKHEAD_REJECT_PENDING)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<PendingRejectFlag>())
    {
        flag.pending.store(true, Ordering::Relaxed);
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_BULKHEAD_REJECT_PENDING.to_owned(),
        Arc::new(PendingRejectFlag {
            pending: AtomicBool::new(true),
        }),
    );
}

/// Consumes a previously stashed synchronous immediate rejection marker from `ctx`, retaining the slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when an immediate rejection had been staged.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    find_attr_ref(ctx.get_attributes(), ATTR_BULKHEAD_REJECT_PENDING)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<PendingRejectFlag>())
        .is_some_and(|flag: &PendingRejectFlag| flag.pending.swap(false, Ordering::Relaxed))
}
