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
/// - `MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>>` - Locked shard flight map.
#[inline(always)]
pub(crate) fn lock_shard(
    shard: &DedupShard,
) -> MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> {
    shard.flights.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - Path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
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
/// Checks length, boundary `'/'`, and last byte before full prefix slice comparison.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != PATH_SLASH_BYTE {
        return false;
    }
    if path_bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == pb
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

/// Builds a 256-bit mixed prefilter mask, minimum non-root length, and root-slash flag over paths/prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized path or prefix strings starting with `/`.
///
/// # Returns
///
/// - `([u64; 4], usize, bool)` - `(mix_mask, min_non_root_len, has_root_entry)`.
pub(crate) fn build_path_mix_mask(entries: &[String]) -> ([u64; 4], usize, bool) {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for entry in entries {
        let len: usize = entry.len();
        if len <= 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for entry in entries {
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

/// Checks whether `headers` contains `Authorization` or `Cookie` in a length-dispatched single pass on small maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request headers.
///
/// # Returns
///
/// - `bool` - `true` when either `Authorization` or `Cookie` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_auth_or_cookie_header(headers: &RequestHeaders) -> bool {
    if headers.is_empty() {
        return false;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for key in headers.keys() {
            match key.len() {
                6 if key.as_str() == COOKIE => return true,
                13 if key.as_str() == AUTHORIZATION => return true,
                _ => {}
            }
        }
        return false;
    }
    headers.contains_key(AUTHORIZATION) || headers.contains_key(COOKIE)
}

/// Borrows the value deque for lowercased header `lower_name`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Header value deque when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers {
            if key.as_str() == lower_name {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_name)
}

/// Borrows a mutable attribute entry from `attrs`, avoiding SipHash on small attribute maps.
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

/// Stashes a follower flight handle staged by `try_handle_sync` inside `ctx`, reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Arc<DedupFlight>` - Shared in-flight leader coordination cell to await asynchronously.
#[inline(always)]
pub(crate) fn put_pending_flight(ctx: &mut Context, flight: Arc<DedupFlight>) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_PENDING_FLIGHT) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<Arc<DedupFlight>>>()
        {
            *existing = Some(flight);
            return;
        }
        *slot = Arc::new(Some(flight));
        return;
    }
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_DEDUP_PENDING_FLIGHT.to_owned(), Arc::new(Some(flight)));
}

/// Consumes any follower flight handle staged by `try_handle_sync`, retaining the unique slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Arc<DedupFlight>>` - Staged follower flight handle, if any.
#[inline(always)]
pub(crate) fn take_pending_flight(ctx: &mut Context) -> Option<Arc<DedupFlight>> {
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_PENDING_FLIGHT)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Option<Arc<DedupFlight>>>()
    {
        return existing.take();
    }
    let cloned: Option<Arc<DedupFlight>> = slot
        .downcast_ref::<Option<Arc<DedupFlight>>>()
        .and_then(Clone::clone);
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().remove(ATTR_DEDUP_PENDING_FLIGHT);
    cloned
}

/// Stores the active leader RAII guard inside `ctx` for pickup by [`DedupResponseHook`], reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `DedupLeaderGuard` - Active leader flight guard.
#[inline(always)]
pub(crate) fn put_leader_guard(ctx: &mut Context, guard: DedupLeaderGuard) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_LEADER_GUARD) {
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
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_LEADER_GUARD)?;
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
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_BYPASSED) {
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
    let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_DEDUP_BYPASSED) else {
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

/// Formats a `usize` as ASCII decimal bytes into an uninitialized stack buffer.
///
/// # Arguments
///
/// - `usize` - Non-negative integer to format.
/// - `&mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>` - Destination stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Formatted ASCII decimal byte slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>,
) -> &[u8] {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = U64_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let q: usize = if value <= FAST_DIV100_MAX {
                ((value as u64).wrapping_mul(RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT) as usize
            } else {
                value / 100
            };
            let pair: usize = (value - q * 100) * 2;
            value = q;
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
        from_raw_parts(base.add(pos).cast_const(), U64_STACK_BUF_LEN - pos)
    }
}

/// Reports whether `name` is a non-empty valid RFC 9110 HTTP header token using 6-instruction NEON LUTs or [`TCHAR_LUT`].
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are valid `tchar`s.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_wire_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    bytes.iter().all(|&b: &u8| TCHAR_LUT[b as usize])
}

/// Reports whether `value` contains only valid RFC 9110 HTTP header field-value bytes using overlapping-tail 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header value.
///
/// # Returns
///
/// - `bool` - `true` when safe for direct HTTP/1.1 wire emission.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_wire_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) != 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Serializes a captured [`CoalescedResponse`] into a reusable HTTP/1.1 wire buffer via direct unchecked framing.
///
/// Falls back to `Response::build()`/`Response::build_head()` only for bodyless statuses,
/// compressed/chunked/event-stream responses, or invalid header syntax.
///
/// # Arguments
///
/// - `&CoalescedResponse` - Captured leader response fields.
/// - `bool` - Whether to append `X-Dedup-Status: COALESCED`.
/// - `bool` - `true` to serialize a bodyless `HEAD` response; `false` for full `GET`.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire response bytes ready for zero-serialization broadcast.
pub(crate) fn build_coalesced_h11_wire(
    resp: &CoalescedResponse,
    emit_header: bool,
    is_head: bool,
) -> Vec<u8> {
    let status: usize = resp.get_status_code();
    let is_bodyless: bool =
        (100..=199).contains(&status) || status == 204 || status == 205 || status == 304;
    let headers: &[(String, String)] = resp.get_headers();
    let mut use_fallback: bool = is_bodyless;
    let mut has_connection: bool = false;
    let mut has_content_type: bool = false;
    let mut custom_hdr_bytes: usize = 0;
    if !use_fallback {
        for (name, value) in headers {
            let nlen: usize = name.len();
            if nlen == CONTENT_LENGTH.len() && name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                continue;
            }
            if emit_header
                && nlen == HEADER_X_DEDUP_STATUS.len()
                && name.eq_ignore_ascii_case(HEADER_X_DEDUP_STATUS)
            {
                continue;
            }
            if !is_valid_wire_header_name(name) || !is_valid_wire_header_value(value) {
                use_fallback = true;
                break;
            }
            match nlen {
                10 if name.eq_ignore_ascii_case(CONNECTION) => {
                    has_connection = true;
                }
                12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
                    has_content_type = true;
                    let media: &str = value.split(';').next().unwrap_or_default().trim_ascii();
                    if media.eq_ignore_ascii_case(TEXT_EVENT_STREAM_MEDIA) {
                        use_fallback = true;
                        break;
                    }
                }
                16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                    use_fallback = true;
                    break;
                }
                17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                    use_fallback = true;
                    break;
                }
                _ => {}
            }
            custom_hdr_bytes += nlen + WIRE_COLON_SPACE.len() + value.len() + WIRE_CRLF.len();
        }
    }
    if use_fallback {
        let mut wire_resp: Response = Response::default();
        wire_resp.set_status_code(status);
        for (name, value) in headers {
            wire_resp.add_header(name, value);
        }
        if emit_header {
            wire_resp.set_header(HEADER_X_DEDUP_STATUS, DEDUP_STATUS_COALESCED);
        }
        wire_resp.set_body(resp.get_body());
        return if is_head {
            wire_resp.build_head()
        } else {
            wire_resp.build()
        };
    }
    let body: &[u8] = resp.get_body();
    let reason: &'static str = HttpStatus::phrase_ref(status);
    let mut status_buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let status_digits: &[u8] = format_usize_stack(status, &mut status_buf);
    let emit_cl: bool = !is_head || !body.is_empty();
    let mut cl_buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let cl_digits: &[u8] = if emit_cl {
        format_usize_stack(body.len(), &mut cl_buf)
    } else {
        &[]
    };
    let mut total_len: usize = WIRE_HTTP11_PREFIX.len()
        + status_digits.len()
        + 1
        + reason.len()
        + WIRE_CRLF.len()
        + custom_hdr_bytes
        + WIRE_CRLF.len();
    if !has_connection {
        total_len += WIRE_CONNECTION_KEEP_ALIVE.len();
    }
    if !has_content_type {
        total_len += WIRE_DEFAULT_CONTENT_TYPE.len();
    }
    if emit_header {
        total_len += WIRE_DEDUP_COALESCED_LINE.len();
    }
    if emit_cl {
        total_len += WIRE_CONTENT_LENGTH_PREFIX.len() + cl_digits.len() + WIRE_CRLF.len();
    }
    if !is_head {
        total_len += body.len();
    }
    let mut out: Vec<u8> = Vec::with_capacity(total_len);
    unsafe {
        let base: *mut u8 = out.as_mut_ptr();
        let mut pos: usize = 0;
        copy_nonoverlapping(
            WIRE_HTTP11_PREFIX.as_ptr(),
            base.add(pos),
            WIRE_HTTP11_PREFIX.len(),
        );
        pos += WIRE_HTTP11_PREFIX.len();
        copy_nonoverlapping(status_digits.as_ptr(), base.add(pos), status_digits.len());
        pos += status_digits.len();
        *base.add(pos) = BYTE_SPACE;
        pos += 1;
        copy_nonoverlapping(reason.as_ptr(), base.add(pos), reason.len());
        pos += reason.len();
        copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
        pos += WIRE_CRLF.len();
        for (name, value) in headers {
            if name.eq_ignore_ascii_case(CONTENT_LENGTH)
                || (emit_header && name.eq_ignore_ascii_case(HEADER_X_DEDUP_STATUS))
            {
                continue;
            }
            copy_nonoverlapping(name.as_ptr(), base.add(pos), name.len());
            pos += name.len();
            copy_nonoverlapping(
                WIRE_COLON_SPACE.as_ptr(),
                base.add(pos),
                WIRE_COLON_SPACE.len(),
            );
            pos += WIRE_COLON_SPACE.len();
            copy_nonoverlapping(value.as_ptr(), base.add(pos), value.len());
            pos += value.len();
            copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
            pos += WIRE_CRLF.len();
        }
        if !has_connection {
            copy_nonoverlapping(
                WIRE_CONNECTION_KEEP_ALIVE.as_ptr(),
                base.add(pos),
                WIRE_CONNECTION_KEEP_ALIVE.len(),
            );
            pos += WIRE_CONNECTION_KEEP_ALIVE.len();
        }
        if !has_content_type {
            copy_nonoverlapping(
                WIRE_DEFAULT_CONTENT_TYPE.as_ptr(),
                base.add(pos),
                WIRE_DEFAULT_CONTENT_TYPE.len(),
            );
            pos += WIRE_DEFAULT_CONTENT_TYPE.len();
        }
        if emit_header {
            copy_nonoverlapping(
                WIRE_DEDUP_COALESCED_LINE.as_ptr(),
                base.add(pos),
                WIRE_DEDUP_COALESCED_LINE.len(),
            );
            pos += WIRE_DEDUP_COALESCED_LINE.len();
        }
        if emit_cl {
            copy_nonoverlapping(
                WIRE_CONTENT_LENGTH_PREFIX.as_ptr(),
                base.add(pos),
                WIRE_CONTENT_LENGTH_PREFIX.len(),
            );
            pos += WIRE_CONTENT_LENGTH_PREFIX.len();
            copy_nonoverlapping(cl_digits.as_ptr(), base.add(pos), cl_digits.len());
            pos += cl_digits.len();
            copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
            pos += WIRE_CRLF.len();
        }
        copy_nonoverlapping(WIRE_CRLF.as_ptr(), base.add(pos), WIRE_CRLF.len());
        pos += WIRE_CRLF.len();
        if !is_head && !body.is_empty() {
            copy_nonoverlapping(body.as_ptr(), base.add(pos), body.len());
            pos += body.len();
        }
        out.set_len(pos);
    }
    out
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
