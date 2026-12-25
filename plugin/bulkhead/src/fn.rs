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
#[inline(always)]
pub(crate) fn try_cas_inc_bounded(counter: &AtomicUsize, limit: usize) -> Option<usize> {
    let prev: usize = counter.fetch_add(1, Ordering::AcqRel);
    if prev < limit {
        return Some(prev + 1);
    }
    let _: usize = counter.fetch_sub(1, Ordering::AcqRel);
    None
}

/// Computes elapsed microseconds since `epoch`, saturating to `u64::MAX`.
///
/// # Arguments
///
/// - `Instant` - Monotonic engine epoch.
///
/// # Returns
///
/// - `u64` - Elapsed microseconds.
#[inline(always)]
pub(crate) fn elapsed_micros_u64(epoch: Instant) -> u64 {
    let micros: u128 = epoch.elapsed().as_micros();
    u64::try_from(micros).unwrap_or(u64::MAX)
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

/// Prebuilds the canonical HTTP/1.1 `503 Service Unavailable` wire response with `Retry-After`.
///
/// # Arguments
///
/// - `&BulkheadConfig` - Active bulkhead configuration.
/// - `&str` - Preformatted `Retry-After` header value.
///
/// # Returns
///
/// - `Vec<u8>` - Pre-serialized HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(config: &BulkheadConfig, retry_after: &str) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::ServiceUnavailable.code())
        .set_header(CONTENT_TYPE, config.get_reject_content_type())
        .set_header(RETRY_AFTER, retry_after)
        .set_body(config.get_reject_body().clone());
    resp.build()
}

/// Stashes a synchronous immediate rejection marker in `ctx` for async wire flushing.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn mark_reject_pending(ctx: &mut Context) {
    let marker: ArcAnySendSync = Arc::clone(BULKHEAD_REJECT_MARKER.get_or_init(|| Arc::new(true)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_BULKHEAD_REJECT_PENDING.to_owned(), marker);
}

/// Consumes a previously stashed synchronous immediate rejection marker from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when an immediate rejection had been staged.
#[inline(always)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    ctx.get_mut_attributes()
        .remove(ATTR_BULKHEAD_REJECT_PENDING)
        .is_some()
}
