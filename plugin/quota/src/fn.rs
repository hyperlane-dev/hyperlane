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

/// Computes a 64-bit mixed hash over a partition key using overlapping 8-byte word loads.
///
/// # Arguments
///
/// - `&str` - Partition key string.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit key hash.
#[inline(always)]
pub(crate) fn quota_key_hash(key: &str) -> u64 {
    let bytes: &[u8] = key.as_bytes();
    let len: usize = bytes.len();
    let mut hash: u64 = QUOTA_FNV_OFFSET ^ (len as u64);
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: `idx + 8 < len` and `len - 8` stays inside `bytes`.
        unsafe {
            while idx + 8 < len {
                let word: u64 = ptr.add(idx).cast::<u64>().read_unaligned();
                hash = (hash ^ word).wrapping_mul(QUOTA_FNV_PRIME);
                idx += 8;
            }
            let tail: u64 = ptr.add(len - 8).cast::<u64>().read_unaligned();
            hash = (hash ^ tail).wrapping_mul(QUOTA_FNV_PRIME);
        }
    } else if len > 0 {
        let mut tail: u64 = 0;
        for &byte in bytes {
            tail = (tail << 8) | u64::from(byte);
        }
        hash = (hash ^ tail).wrapping_mul(QUOTA_FNV_PRIME);
    }
    let av: u64 = (hash ^ (hash >> 33)).wrapping_mul(QUOTA_FNV_PRIME);
    av ^ (av >> 32)
}

/// Hashes a partition key onto one of 64 cache-line-isolated quota shards using overlapping 8-byte word mixing.
///
/// # Arguments
///
/// - `&str` - Partition key string.
///
/// # Returns
///
/// - `usize` - Shard index in `0..QUOTA_SHARD_COUNT`.
#[cfg(test)]
#[inline(always)]
pub(crate) fn quota_shard_idx(key: &str) -> usize {
    (quota_key_hash(key) as usize) & (QUOTA_SHARD_COUNT - 1)
}

/// Maps a byte length into its saturating 64-bit length bitmask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn quota_len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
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
/// Checks length, boundary `'/'`, and last byte before full prefix slice comparison.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    let path_bytes: &[u8] = path.as_bytes();
    if plen == 1 {
        return !path_bytes.is_empty() && path_bytes[0] == QUOTA_BYTE_SLASH;
    }
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != QUOTA_BYTE_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == pb
}

/// Computes `ms.div_ceil(1000)` using branchless 32-bit reciprocal multiplication on the common path.
///
/// # Arguments
///
/// - `u64` - Remaining milliseconds.
///
/// # Returns
///
/// - `u64` - Whole seconds rounded up.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn div_ceil_1000_fast(ms: u64) -> u64 {
    if ms <= FAST_DIV1000_MAX {
        return ((ms + 999).wrapping_mul(RECIP_DIV1000_MUL)) >> RECIP_DIV1000_SHIFT;
    }
    ms.div_ceil(QUOTA_MS_PER_SEC)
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_uninit(mut value: u64, buf: &mut [MaybeUninit<u8>; 20]) -> &str {
    if value < 100 {
        return QUOTA_DEC_0_99[value as usize];
    }
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 20;
    unsafe {
        while value >= 100 {
            let q: u64 = if value <= FAST_DIV100_MAX {
                value.wrapping_mul(RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT
            } else {
                value / 100
            };
            let pair: usize = ((value - q * 100) as usize) * 2;
            value = q;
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
            .wrapping_add(usize::from(bytes[2])))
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

/// Updates all `X-Quota-*` response headers in a single pass on small maps, avoiding repeated scans and reallocations.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Preformatted `X-Quota-Limit` value.
/// - `&str` - Formatted `X-Quota-Remaining` value.
/// - `&str` - Formatted `X-Quota-Reset` value.
/// - `Option<&str>` - Optional `X-Quota-Warning` value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_quota_headers_single_pass(
    response: &mut Response,
    limit: &str,
    remaining: &str,
    reset: &str,
    warning: Option<&str>,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        match warning {
            Some(warn) => {
                response.set_headers_batch(&[
                    (HEADER_X_QUOTA_LIMIT, limit),
                    (HEADER_X_QUOTA_REMAINING, remaining),
                    (HEADER_X_QUOTA_RESET, reset),
                    (HEADER_X_QUOTA_WARNING, warn),
                ]);
            }
            None => {
                response.set_headers_batch(&[
                    (HEADER_X_QUOTA_LIMIT, limit),
                    (HEADER_X_QUOTA_REMAINING, remaining),
                    (HEADER_X_QUOTA_RESET, reset),
                ]);
            }
        }
        return;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut set_limit: bool = false;
        let mut set_rem: bool = false;
        let mut set_reset: bool = false;
        let mut set_warn: bool = warning.is_none();
        for (k, vals) in headers.iter_mut() {
            let target_val: Option<&str> = match k.len() {
                13 => {
                    if k.as_str() == HEADER_X_QUOTA_LIMIT {
                        set_limit = true;
                        Some(limit)
                    } else if k.as_str() == HEADER_X_QUOTA_RESET {
                        set_reset = true;
                        Some(reset)
                    } else {
                        None
                    }
                }
                15 => {
                    if k.as_str() == HEADER_X_QUOTA_WARNING {
                        set_warn = true;
                        warning
                    } else {
                        None
                    }
                }
                17 => {
                    if k.as_str() == HEADER_X_QUOTA_REMAINING {
                        set_rem = true;
                        Some(remaining)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(val) = target_val {
                if let Some(slot) = vals.back_mut() {
                    if slot.as_str() != val {
                        slot.clear();
                        slot.push_str(val);
                    }
                } else {
                    vals.push_back(val.to_owned());
                }
                if set_limit && set_rem && set_reset && set_warn {
                    return;
                }
            }
        }
        if !set_limit && !set_rem && !set_reset {
            match warning {
                Some(warn) if !set_warn => {
                    response.set_headers_batch(&[
                        (HEADER_X_QUOTA_LIMIT, limit),
                        (HEADER_X_QUOTA_REMAINING, remaining),
                        (HEADER_X_QUOTA_RESET, reset),
                        (HEADER_X_QUOTA_WARNING, warn),
                    ]);
                }
                _ => {
                    response.set_headers_batch(&[
                        (HEADER_X_QUOTA_LIMIT, limit),
                        (HEADER_X_QUOTA_REMAINING, remaining),
                        (HEADER_X_QUOTA_RESET, reset),
                    ]);
                }
            }
            return;
        }
        if !set_limit {
            response.set_header(HEADER_X_QUOTA_LIMIT, limit);
        }
        if !set_rem {
            response.set_header(HEADER_X_QUOTA_REMAINING, remaining);
        }
        if !set_reset {
            response.set_header(HEADER_X_QUOTA_RESET, reset);
        }
        if let Some(warn) = warning
            && !set_warn
        {
            response.set_header(HEADER_X_QUOTA_WARNING, warn);
        }
        return;
    }
    upsert_response_header_fast(response, HEADER_X_QUOTA_LIMIT, limit);
    upsert_response_header_fast(response, HEADER_X_QUOTA_REMAINING, remaining);
    upsert_response_header_fast(response, HEADER_X_QUOTA_RESET, reset);
    if let Some(warn) = warning {
        upsert_response_header_fast(response, HEADER_X_QUOTA_WARNING, warn);
    }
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
    if headers.capacity() > SMALL_MAP_SCAN_LIMIT {
        let found_key: Option<&'a str> = headers
            .get(key_lower)
            .and_then(|vals: &VecDeque<String>| vals.front())
            .map(|v: &String| v.trim())
            .filter(|s: &&str| !s.is_empty());
        let found_tier: Option<&'a str> = headers
            .get(tier_lower)
            .and_then(|vals: &VecDeque<String>| vals.front())
            .map(|v: &String| v.trim())
            .filter(|s: &&str| !s.is_empty());
        return (found_key, found_tier);
    }
    let mut found_key: Option<&'a str> = None;
    let mut found_tier: Option<&'a str> = None;
    let klen: usize = key_lower.len();
    let tlen: usize = tier_lower.len();
    for (name, vals) in headers.iter() {
        let ns: &str = name.as_str();
        let nlen: usize = ns.len();
        if found_key.is_none() && nlen == klen && ns == key_lower {
            found_key = vals
                .front()
                .map(|v: &String| v.trim())
                .filter(|s: &&str| !s.is_empty());
            if found_tier.is_some() {
                break;
            }
        } else if found_tier.is_none() && nlen == tlen && ns == tier_lower {
            found_tier = vals
                .front()
                .map(|v: &String| v.trim())
                .filter(|s: &&str| !s.is_empty());
            if found_key.is_some() {
                break;
            }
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
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT && !attrs.is_empty() {
        let mut updated_decision: bool = false;
        let mut updated_key: bool = meter_info.is_none();
        let mut updated_plan: bool = meter_info.is_none();
        for (k, slot) in attrs.iter_mut() {
            let ks: &str = k.as_str();
            if ks == ATTR_QUOTA_DECISION_MAP_KEY {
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
                updated_decision = true;
            } else if let Some((mkey, _)) = meter_info
                && ks == ATTR_QUOTA_RESOLVED_KEY_MAP_KEY
            {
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
                updated_key = true;
            } else if let Some((_, pidx)) = meter_info
                && ks == ATTR_QUOTA_PLAN_IDX_MAP_KEY
            {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing_idx) = any_mut.downcast_mut::<usize>()
                {
                    *existing_idx = pidx;
                } else {
                    *slot = Arc::new(pidx);
                }
                updated_plan = true;
            }
            if updated_decision && updated_key && updated_plan {
                return;
            }
        }
        if !updated_decision {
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
            if !updated_key {
                let _: Option<ArcAnySendSync> = attrs.insert(
                    ATTR_QUOTA_RESOLVED_KEY_MAP_KEY.to_owned(),
                    Arc::new(mkey.to_owned()),
                );
            }
            if !updated_plan {
                let _: Option<ArcAnySendSync> =
                    attrs.insert(ATTR_QUOTA_PLAN_IDX_MAP_KEY.to_owned(), Arc::new(pidx));
            }
        }
        return;
    }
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

/// Extracts `(resolved_key, plan_idx)` in a single pass over small attribute maps for response metering.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Active context attribute map.
///
/// # Returns
///
/// - `Option<(&'a str, usize)>` - Borrowed caller partition key and plan index when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_meter_attrs_single_pass<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
) -> Option<(&'a str, usize)> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut found_key: Option<&'a str> = None;
        let mut found_plan: Option<usize> = None;
        for (k, slot) in attrs.iter() {
            let ks: &str = k.as_str();
            if ks == ATTR_QUOTA_RESOLVED_KEY_MAP_KEY {
                found_key = slot.downcast_ref::<String>().map(String::as_str);
            } else if ks == ATTR_QUOTA_PLAN_IDX_MAP_KEY {
                found_plan = slot.downcast_ref::<usize>().copied();
            }
        }
        return found_key.map(|k: &'a str| (k, found_plan.unwrap_or(0)));
    }
    let key: &'a str = attrs
        .get(ATTR_QUOTA_RESOLVED_KEY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
        .map(String::as_str)?;
    let plan_idx: usize = attrs
        .get(ATTR_QUOTA_PLAN_IDX_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<usize>().copied())
        .unwrap_or(0);
    Some((key, plan_idx))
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
