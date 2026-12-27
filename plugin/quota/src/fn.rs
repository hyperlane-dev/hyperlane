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

/// Builds a 256-bit first-segment byte prefilter mask and root flag over normalized paths/prefixes.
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
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == name {
                if let Some(slot) = vals.back_mut() {
                    slot.clear();
                    slot.push_str(value);
                } else {
                    vals.push_back(value.to_owned());
                }
                return;
            }
        }
    }
    response.set_header(name, value);
}

/// Finds an immutable attribute reference by preformatted `map_key`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Stored attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Extracts trimmed key and tier header values in one pass over the request header map.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased partition key header name.
/// - `&str` - Lowercased tier/plan header name.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>)` - Borrowed `(key_header, tier_header)` slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_key_tier_headers<'a>(
    req: &'a Request,
    key_lower: &str,
    tier_lower: &str,
) -> (Option<&'a str>, Option<&'a str>) {
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return (None, None);
    }
    let mut found_key: Option<&'a str> = None;
    let mut found_tier: Option<&'a str> = None;
    for (name, vals) in headers.iter() {
        let ns: &str = name.as_str();
        if found_key.is_none() && ns == key_lower {
            found_key = vals
                .front()
                .map(|v: &String| v.trim())
                .filter(|s: &&str| !s.is_empty());
        } else if found_tier.is_none() && ns == tier_lower {
            found_tier = vals
                .front()
                .map(|v: &String| v.trim())
                .filter(|s: &&str| !s.is_empty());
        }
    }
    (found_key, found_tier)
}

/// Looks up `tier` inside `plan_index` case-insensitively without heap allocation for short tier names.
///
/// # Arguments
///
/// - `&HashMapXxHash3_64<String, usize>` - Compiled lowercase plan index.
/// - `&str` - Trimmed incoming tier name.
/// - `usize` - Fallback default plan index.
///
/// # Returns
///
/// - `usize` - Resolved dense plan index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn lookup_plan_index_ci(
    plan_index: &HashMapXxHash3_64<String, usize>,
    tier: &str,
    default_plan_idx: usize,
) -> usize {
    if let Some(&idx) = plan_index.get(tier) {
        return idx;
    }
    let bytes: &[u8] = tier.as_bytes();
    if bytes.len() <= TIER_LOWER_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; TIER_LOWER_STACK_CAP] =
            [MaybeUninit::uninit(); TIER_LOWER_STACK_CAP];
        let mut i: usize = 0;
        while i < bytes.len() {
            stack[i].write(bytes[i].to_ascii_lowercase());
            i += 1;
        }
        // SAFETY: `0..bytes.len()` was initialized by lowercasing ASCII bytes from valid UTF-8 `tier`.
        let lower_str: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(stack.as_ptr().cast::<u8>(), bytes.len()))
        };
        return plan_index
            .get(lower_str)
            .copied()
            .unwrap_or(default_plan_idx);
    }
    plan_index
        .get(&tier.to_ascii_lowercase())
        .copied()
        .unwrap_or(default_plan_idx)
}

/// Finds a mutable attribute slot by preformatted `map_key`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter_mut() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Updates [`ATTR_QUOTA_DECISION`] (and optional response-metering attributes) in place on `ctx` without keep-alive allocations.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `QuotaEvalSummary` - Stack evaluation summary fields.
/// - `&str` - Active plan name.
/// - `Option<(&str, usize)>` - Optional `(meter_key, plan_idx)` stored when response-byte metering is enabled.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_quota_state_in_place(
    ctx: &mut Context,
    summary: QuotaEvalSummary,
    plan_name: &str,
    meter_info: Option<(&str, usize)>,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_QUOTA_DECISION_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<QuotaDecision>()
        {
            existing.outcome = summary.outcome;
            if existing.plan.as_str() != plan_name {
                existing.plan.clear();
                existing.plan.push_str(plan_name);
            }
            existing.cost = summary.cost;
            existing.limit = summary.limit;
            existing.used = summary.used;
            existing.remaining = summary.remaining;
            existing.reset_after_secs = summary.reset_after_secs;
            existing.retry_after_secs = summary.retry_after_secs;
        } else {
            *slot = Arc::new(QuotaDecision {
                outcome: summary.outcome,
                plan: plan_name.to_owned(),
                cost: summary.cost,
                limit: summary.limit,
                used: summary.used,
                remaining: summary.remaining,
                reset_after_secs: summary.reset_after_secs,
                retry_after_secs: summary.retry_after_secs,
            });
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_QUOTA_DECISION_MAP_KEY.to_owned(),
            Arc::new(QuotaDecision {
                outcome: summary.outcome,
                plan: plan_name.to_owned(),
                cost: summary.cost,
                limit: summary.limit,
                used: summary.used,
                remaining: summary.remaining,
                reset_after_secs: summary.reset_after_secs,
                retry_after_secs: summary.retry_after_secs,
            }),
        );
    }
    if let Some((mkey, pidx)) = meter_info {
        if let Some(slot) = find_attr_mut(attrs, ATTR_QUOTA_RESOLVED_KEY_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing_key) = any_mut.downcast_mut::<String>()
            {
                if existing_key.as_str() != mkey {
                    existing_key.clear();
                    existing_key.push_str(mkey);
                }
            } else {
                *slot = Arc::new(mkey.to_owned());
            }
        } else {
            let _: Option<ArcAnySendSync> = attrs.insert(
                ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(),
                Arc::new(mkey.to_owned()),
            );
        }
        if let Some(slot) = find_attr_mut(attrs, ATTR_QUOTA_PLAN_IDX_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing_idx) = any_mut.downcast_mut::<usize>()
            {
                *existing_idx = pidx;
            } else {
                *slot = Arc::new(pidx);
            }
        } else {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(pidx));
        }
    }
}

/// Stashes a pending quota `429` rejection in `ctx`, reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u64` - `Retry-After` seconds.
#[inline(always)]
pub(crate) fn store_quota_reject(ctx: &mut Context, retry_after_secs: u64) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_QUOTA_REJECT_MAP_KEY)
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
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_QUOTA_REJECT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<QuotaRejectSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.retry_after_secs);
    }
    None
}
