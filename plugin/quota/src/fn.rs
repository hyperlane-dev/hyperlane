use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..QUOTA_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Stripe index.
#[inline(always)]
pub(crate) fn current_quota_stripe() -> usize {
    QUOTA_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Hashes a partition key onto one of 64 cache-line-isolated quota shards using 8-byte word mixing.
///
/// # Arguments
///
/// - `&str` - Partition key string.
///
/// # Returns
///
/// - `usize` - Shard index in `0..QUOTA_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn quota_shard_idx(key: &str) -> usize {
    let bytes: &[u8] = key.as_bytes();
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    let mut hash: u64 = QUOTA_FNV_OFFSET ^ (bytes.len() as u64);
    for chunk in chunks {
        hash = (hash ^ u64::from_ne_bytes(*chunk)).wrapping_mul(QUOTA_FNV_PRIME);
    }
    if !rem.is_empty() {
        let mut tail: u64 = 0;
        for &byte in rem {
            tail = (tail << 8) | u64::from(byte);
        }
        hash = (hash ^ tail).wrapping_mul(QUOTA_FNV_PRIME);
    }
    ((hash ^ (hash >> 32)) as usize) & (QUOTA_SHARD_COUNT - 1)
}

/// Maps a Hyperlane [`Method`] onto its compact quota method bitmask.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit mask or `0` for custom methods matched only by [`QUOTA_METHOD_ANY`].
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => QUOTA_METHOD_GET,
        Method::Post => QUOTA_METHOD_POST,
        Method::Put => QUOTA_METHOD_PUT,
        Method::Delete => QUOTA_METHOD_DELETE,
        Method::Patch => QUOTA_METHOD_PATCH,
        Method::Head => QUOTA_METHOD_HEAD,
        Method::Options => QUOTA_METHOD_OPTIONS,
        _ => 0,
    }
}

/// Normalizes a route or exempt prefix to a leading `/` without trailing slashes (except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw prefix string.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return QUOTA_ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        let mut out: String = String::with_capacity(trimmed.len() + 1);
        out.push('/');
        out.push_str(trimmed);
        out
    }
}

/// Reports whether `path` matches `prefix` on an exact path or `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == QUOTA_ROOT_SLASH {
        return path.starts_with('/');
    }
    if !path.starts_with(prefix) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == QUOTA_BYTE_SLASH
}

/// Borrows the trimmed first value of a lowercased request header without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed non-empty trimmed header value, if present.
#[inline(always)]
pub(crate) fn request_header_trimmed<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let values: &VecDeque<String> = req.get_headers().get(lower_key)?;
    let first: &str = values.front()?.trim();
    if first.is_empty() { None } else { Some(first) }
}

/// Formats an unsigned 64-bit integer into an uninitialized 20-byte stack buffer without zeroing.
///
/// # Arguments
///
/// - `u64` - Integer value to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized caller-owned stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal slice inside `buf`.
#[inline(always)]
pub(crate) fn format_u64_uninit(mut value: u64, buf: &mut [MaybeUninit<u8>; 20]) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 20;
    unsafe {
        while value >= 100 {
            let pair: usize = ((value % 100) as usize) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(QUOTA_DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(QUOTA_DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(QUOTA_BYTE_ZERO + (value as u8));
        } else {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            base.add(pos).write(QUOTA_DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(QUOTA_DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(from_raw_parts(base.add(pos).cast_const(), 20 - pos))
    }
}

/// Builds a prebuilt HTTP/1.1 `429 Too Many Requests` wire response onto an uninitialized stack buffer.
///
/// # Arguments
///
/// - `u64` - Seconds to emit in `Retry-After`.
/// - `&mut [MaybeUninit<u8>; 256]` - Uninitialized stack wire buffer.
///
/// # Returns
///
/// - `&[u8]` - Complete serialized HTTP/1.1 `429` response slice.
#[inline(always)]
pub(crate) fn build_429_wire_uninit(
    retry_after_secs: u64,
    out: &mut [MaybeUninit<u8>; 256],
) -> &[u8] {
    let mut digits_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let retry_str: &[u8] = format_u64_uninit(retry_after_secs, &mut digits_buf).as_bytes();
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    let mut off: usize = 0;
    unsafe {
        copy_nonoverlapping(
            QUOTA_429_WIRE_PREFIX.as_ptr(),
            dst.add(off),
            QUOTA_429_WIRE_PREFIX.len(),
        );
        off += QUOTA_429_WIRE_PREFIX.len();
        copy_nonoverlapping(retry_str.as_ptr(), dst.add(off), retry_str.len());
        off += retry_str.len();
        copy_nonoverlapping(
            QUOTA_WIRE_DOUBLE_CRLF.as_ptr(),
            dst.add(off),
            QUOTA_WIRE_DOUBLE_CRLF.len(),
        );
        off += QUOTA_WIRE_DOUBLE_CRLF.len();
        copy_nonoverlapping(QUOTA_429_BODY.as_ptr(), dst.add(off), QUOTA_429_BODY.len());
        off += QUOTA_429_BODY.len();
        from_raw_parts(dst.cast_const(), off)
    }
}

/// Stores `decision` under [`ATTR_QUOTA_DECISION`], reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `QuotaDecision` - Evaluated quota decision.
#[inline(always)]
pub(crate) fn store_quota_decision(ctx: &mut Context, decision: QuotaDecision) {
    if let Some(slot) = ctx
        .get_mut_attributes()
        .get_mut(ATTR_QUOTA_DECISION_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<QuotaDecision>()
    {
        *existing = decision;
        return;
    }
    ctx.set_attribute(ATTR_QUOTA_DECISION, decision);
}

/// Stashes a pending quota `429` rejection in `ctx`, reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u64` - `Retry-After` seconds.
#[inline(always)]
pub(crate) fn store_quota_reject(ctx: &mut Context, retry_after_secs: u64) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_QUOTA_REJECT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<QuotaRejectSlot>()
    {
        existing.pending = true;
        existing.retry_after_secs = retry_after_secs;
        return;
    }
    ctx.set_attribute(
        ATTR_QUOTA_REJECT_RETRY_AFTER,
        QuotaRejectSlot {
            pending: true,
            retry_after_secs,
        },
    );
}

/// Consumes any pending quota `429` rejection from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u64>` - Pending `Retry-After` seconds when staged, or `None`.
#[inline(always)]
pub(crate) fn take_quota_reject(ctx: &mut Context) -> Option<u64> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = ctx
        .get_mut_attributes()
        .get_mut(ATTR_QUOTA_REJECT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<QuotaRejectSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.retry_after_secs);
    }
    None
}
