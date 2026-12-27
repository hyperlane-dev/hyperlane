use super::*;

/// Initializes the process-wide monotonic cache clock anchor once on the cold first-call path.
///
/// # Returns
///
/// - `CacheClockAnchor` - Initial monotonic instant paired with Unix epoch milliseconds.
#[cold]
#[inline(never)]
fn init_cache_clock_anchor() -> CacheClockAnchor {
    let unix_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur: Duration| {
            dur.as_secs()
                .wrapping_mul(MILLIS_PER_SECOND)
                .wrapping_add(u64::from(dur.subsec_millis()))
        })
        .unwrap_or(0);
    CacheClockAnchor {
        instant: Instant::now(),
        unix_ms,
    }
}

/// Returns the current Unix epoch timestamp in milliseconds via a monotonic 64-bit clock anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline(always)]
pub(crate) fn cache_now_ms() -> u64 {
    let anchor: &CacheClockAnchor = CACHE_CLOCK_ANCHOR.get_or_init(init_cache_clock_anchor);
    let elapsed: Duration = anchor.instant.elapsed();
    anchor
        .unix_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(MILLIS_PER_SECOND))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
}

/// Borrows the last value of a lowercased HTTP request header without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline(always)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let headers: &'a RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Borrows the last value of a lowercased HTTP response header without heap allocation.
///
/// # Arguments
///
/// - `&'a Response` - Outgoing HTTP response.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn response_header_back<'a>(resp: &'a Response, lower_key: &str) -> Option<&'a str> {
    let headers: &'a ResponseHeaders = resp.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Extracts `Cache-Control`, `Vary: *` flag, and `X-Cache` presence in a single pass on small response maps.
///
/// # Arguments
///
/// - `&'a Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `(Option<&'a str>, bool, bool)` - `(cache_control_val, vary_is_star, has_x_cache)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_response_cache_headers<'a>(resp: &'a Response) -> (Option<&'a str>, bool, bool) {
    let headers: &'a ResponseHeaders = resp.get_headers();
    if headers.is_empty() {
        return (None, false, false);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut cc_val: Option<&'a str> = None;
        let mut vary_star: bool = false;
        let mut has_x_cache: bool = false;
        for (k, vals) in headers.iter() {
            match k.len() {
                4 if k.as_str() == VARY => {
                    vary_star = vals
                        .back()
                        .is_some_and(|val: &String| val.trim_ascii() == "*");
                }
                7 if k.as_str() == HEADER_X_CACHE => {
                    has_x_cache = true;
                }
                13 if k.as_str() == CACHE_CONTROL => {
                    cc_val = vals.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return (cc_val, vary_star, has_x_cache);
    }
    let cc_val: Option<&'a str> = response_header_back(resp, CACHE_CONTROL);
    let vary_star: bool =
        response_header_back(resp, VARY).is_some_and(|val: &str| val.trim_ascii() == "*");
    let has_x_cache: bool = headers.contains_key(HEADER_X_CACHE);
    (cc_val, vary_star, has_x_cache)
}

/// Evaluates whether request headers require bypassing HTTP response caching in a single pass on small maps.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether authenticated (`Authorization`/`Cookie`) requests bypass caching.
///
/// # Returns
///
/// - `bool` - `true` when caching must be bypassed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn should_bypass_request_cache(req: &Request, bypass_authenticated: bool) -> bool {
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return false;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut cc_val: Option<&str> = None;
        for (k, vals) in headers.iter() {
            match k.len() {
                6 if bypass_authenticated && k.as_str() == COOKIE => {
                    return true;
                }
                13 => {
                    let name: &str = k.as_str();
                    if bypass_authenticated && name == AUTHORIZATION {
                        return true;
                    }
                    if name == CACHE_CONTROL {
                        cc_val = vals.back().map(String::as_str);
                    }
                }
                _ => {}
            }
        }
        let (ok, _): (bool, Option<u64>) = parse_cache_control(cc_val);
        return !ok;
    }
    if bypass_authenticated && (headers.contains_key(AUTHORIZATION) || headers.contains_key(COOKIE))
    {
        return true;
    }
    let (ok, _): (bool, Option<u64>) = parse_cache_control(request_header_back(req, CACHE_CONTROL));
    !ok
}

/// Formats a `u64` into a caller-provided 20-byte uninitialized stack buffer with zero heap allocations.
///
/// # Arguments
///
/// - `u64` - Integer value to format.
/// - `&mut MaybeUninit<[u8; AGE_STACK_BUF_LEN]>` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline(always)]
pub(crate) fn format_u64_stack(
    mut value: u64,
    buf: &mut MaybeUninit<[u8; AGE_STACK_BUF_LEN]>,
) -> &str {
    if value < 100 {
        return DEC_0_99[value as usize];
    }
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = AGE_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let pair: usize = ((value % 100) as usize) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(ASCII_ZERO + (value as u8));
        } else {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            AGE_STACK_BUF_LEN - pos,
        ))
    }
}

/// Computes `(shard_idx, mixed_hash)` for `key` using fast inline 8-byte word mixing with overlapping tail load.
///
/// # Arguments
///
/// - `&str` - Cache key.
///
/// # Returns
///
/// - `(usize, u64)` - `(shard_idx, 64-bit mixed hash)`.
#[inline(always)]
pub(crate) fn cache_shard_hash(key: &str) -> (usize, u64) {
    let bytes: &[u8] = key.as_bytes();
    let len: usize = bytes.len();
    let mut hash: u64 = CACHE_FNV1A_OFFSET_BASIS ^ (len as u64);
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: `idx + 8 <= len` and `len - 8` stays inside `bytes`.
        unsafe {
            while idx + 8 < len {
                let word: u64 = ptr.add(idx).cast::<u64>().read_unaligned();
                hash = (hash ^ word).wrapping_mul(CACHE_SHARD_MUL1);
                idx += 8;
            }
            let tail: u64 = ptr.add(len - 8).cast::<u64>().read_unaligned();
            hash = (hash ^ tail).wrapping_mul(CACHE_SHARD_MUL2);
        }
    } else if len > 0 {
        let mut tail: u64 = 0;
        for &b in bytes {
            tail = (tail << 8) | u64::from(b);
        }
        hash = (hash ^ tail).wrapping_mul(CACHE_SHARD_MUL2);
    }
    let av: u64 = (hash ^ (hash >> 33)).wrapping_mul(CACHE_SHARD_MUL1);
    let mixed: u64 = av ^ (av >> 32);
    let shard_idx: usize = (mixed as usize) & (CACHE_SHARD_COUNT - 1);
    (shard_idx, mixed)
}

/// Computes the shard index for `key` using fast inline 8-byte word mixing with overlapping tail load.
///
/// # Arguments
///
/// - `&str` - Cache key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..CACHE_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn cache_shard_index(key: &str) -> usize {
    cache_shard_hash(key).0
}

/// Finds the first occurrence of `BYTE_COMMA` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first comma, or `None`.
#[inline(always)]
pub(crate) fn find_comma_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let eq: uint8x16_t = vceqq_u8(chunk, vcomma);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let eq_tail: uint8x16_t = vceqq_u8(tail, vcomma);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            unsafe {
                let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcomma));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vcomma));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    let spread: u64 = SWAR_LO_ONES * u64::from(BYTE_COMMA);
    let mut idx: usize = 0;
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if has_match != 0 {
            return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if bytes[idx] == BYTE_COMMA {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Evaluates RFC 9110 §13.1.2 `If-None-Match` weak comparison against `cached_etag` with zero heap allocation.
///
/// # Arguments
///
/// - `&str` - Raw `If-None-Match` request header value.
/// - `&str` - Stored `ETag` response header value.
///
/// # Returns
///
/// - `bool` - `true` when the conditional request matches and should receive `304 Not Modified`.
#[inline]
pub(crate) fn etag_matches_if_none_match(if_none_match: &str, cached_etag: &str) -> bool {
    let target: &str = cached_etag.trim_ascii();
    let target_opaque: &str = target.strip_prefix(WEAK_ETAG_PREFIX).unwrap_or(target);
    let trimmed_all: &str = if_none_match.trim_ascii();
    if trimmed_all == IF_NONE_MATCH_WILDCARD || trimmed_all == target {
        return true;
    }
    if trimmed_all
        .strip_prefix(WEAK_ETAG_PREFIX)
        .unwrap_or(trimmed_all)
        == target_opaque
    {
        return true;
    }
    let mut rest: &[u8] = trimmed_all.as_bytes();
    loop {
        let (part, next): (&[u8], &[u8]) = match find_comma_simd(rest) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &str = unsafe { from_utf8_unchecked(part.trim_ascii()) };
        if trimmed == IF_NONE_MATCH_WILDCARD {
            return true;
        }
        let candidate_opaque: &str = trimmed.strip_prefix(WEAK_ETAG_PREFIX).unwrap_or(trimmed);
        if candidate_opaque == target_opaque {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Reports whether `name` is a valid RFC 9110 HTTP header token.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are valid `tchar`s.
#[inline(always)]
pub(crate) fn is_valid_cache_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    !bytes.is_empty() && bytes.iter().all(|&b: &u8| CACHE_TCHAR_LUT[b as usize])
}

/// Reports whether `value` contains only valid RFC 9110 HTTP header field-value bytes.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header value.
///
/// # Returns
///
/// - `bool` - `true` when safe for direct HTTP/1.1 wire emission.
#[inline(always)]
pub(crate) fn is_valid_cache_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
        let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
        let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
            if vmaxvq_u8(bad) != 0 {
                return false;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vzero: __m128i = _mm_set1_epi8(0);
        let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
        let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
        let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_low: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
            let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low);
            let bad: __m128i = _mm_or_si128(bad_low, _mm_cmpeq_epi8(chunk, vdel));
            if _mm_movemask_epi8(bad) != 0 {
                return false;
            }
            idx += 16;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Lazily builds pre-formatted HTTP/1.1 `GET`, `HEAD`, and `304 Not Modified` wire fragments directly without `Response::build()`.
///
/// # Arguments
///
/// - `&CachedValue` - Cached HTTP response value.
///
/// # Returns
///
/// - `Option<Box<CachedHttp11Wire>>` - Prebuilt wire fragments, or `None` for special framing/encoded responses.
pub(crate) fn build_cached_http11_wire(value: &CachedValue) -> Option<Box<CachedHttp11Wire>> {
    let status: usize = value.get_status_code();
    if (100..=199).contains(&status) || status == 204 || status == 205 || status == 304 {
        return None;
    }
    let headers: &[(String, String)] = value.get_headers();
    let mut has_connection: bool = false;
    let mut has_content_type: bool = false;
    let mut custom_hdr_bytes: usize = 0;
    let mut etag_opt: Option<&str> = None;
    for (name, val) in headers {
        if name.eq_ignore_ascii_case(CONTENT_ENCODING)
            || name.eq_ignore_ascii_case(TRANSFER_ENCODING)
        {
            return None;
        }
        if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            continue;
        }
        if !is_valid_cache_header_name(name) || !is_valid_cache_header_value(val) {
            return None;
        }
        if name.eq_ignore_ascii_case(CONNECTION) {
            has_connection = true;
        } else if name.eq_ignore_ascii_case(CONTENT_TYPE) {
            has_content_type = true;
            let media: &str = val.split(';').next().unwrap_or_default().trim_ascii();
            if media.eq_ignore_ascii_case(CACHE_TEXT_EVENT_STREAM) {
                return None;
            }
        } else if name.eq_ignore_ascii_case(ETAG) {
            etag_opt = Some(val.as_str());
        }
        custom_hdr_bytes +=
            name.len() + CACHE_WIRE_COLON_SPACE.len() + val.len() + CACHE_WIRE_CRLF.len();
    }
    let body: &[u8] = value.get_body();
    let reason: &'static str = HttpStatus::phrase_ref(status);
    let mut status_buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let status_digits: &[u8] = format_u64_stack(status as u64, &mut status_buf).as_bytes();
    let mut cl_buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
    let cl_digits: &[u8] = format_u64_stack(body.len() as u64, &mut cl_buf).as_bytes();
    let mut common_head_len: usize = CACHE_WIRE_HTTP11_PREFIX.len()
        + status_digits.len()
        + 1
        + reason.len()
        + CACHE_WIRE_CRLF.len()
        + custom_hdr_bytes;
    if !has_connection {
        common_head_len += CACHE_WIRE_CONNECTION_LINE.len();
    }
    if !has_content_type {
        common_head_len += CACHE_WIRE_DEFAULT_CT_LINE.len();
    }
    let get_cl_len: usize = CACHE_WIRE_CL_PREFIX.len() + cl_digits.len() + CACHE_WIRE_CRLF.len();
    let get_head_len: usize = common_head_len + get_cl_len;
    let mut without_diag: Vec<u8> =
        Vec::with_capacity(get_head_len + CACHE_WIRE_CRLF.len() + body.len());
    unsafe {
        let base: *mut u8 = without_diag.as_mut_ptr();
        let mut pos: usize = 0;
        copy_nonoverlapping(
            CACHE_WIRE_HTTP11_PREFIX.as_ptr(),
            base.add(pos),
            CACHE_WIRE_HTTP11_PREFIX.len(),
        );
        pos += CACHE_WIRE_HTTP11_PREFIX.len();
        copy_nonoverlapping(status_digits.as_ptr(), base.add(pos), status_digits.len());
        pos += status_digits.len();
        *base.add(pos) = BYTE_SPACE;
        pos += 1;
        copy_nonoverlapping(reason.as_ptr(), base.add(pos), reason.len());
        pos += reason.len();
        copy_nonoverlapping(
            CACHE_WIRE_CRLF.as_ptr(),
            base.add(pos),
            CACHE_WIRE_CRLF.len(),
        );
        pos += CACHE_WIRE_CRLF.len();
        for (name, val) in headers {
            if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
                continue;
            }
            copy_nonoverlapping(name.as_ptr(), base.add(pos), name.len());
            pos += name.len();
            copy_nonoverlapping(
                CACHE_WIRE_COLON_SPACE.as_ptr(),
                base.add(pos),
                CACHE_WIRE_COLON_SPACE.len(),
            );
            pos += CACHE_WIRE_COLON_SPACE.len();
            copy_nonoverlapping(val.as_ptr(), base.add(pos), val.len());
            pos += val.len();
            copy_nonoverlapping(
                CACHE_WIRE_CRLF.as_ptr(),
                base.add(pos),
                CACHE_WIRE_CRLF.len(),
            );
            pos += CACHE_WIRE_CRLF.len();
        }
        if !has_connection {
            copy_nonoverlapping(
                CACHE_WIRE_CONNECTION_LINE.as_ptr(),
                base.add(pos),
                CACHE_WIRE_CONNECTION_LINE.len(),
            );
            pos += CACHE_WIRE_CONNECTION_LINE.len();
        }
        if !has_content_type {
            copy_nonoverlapping(
                CACHE_WIRE_DEFAULT_CT_LINE.as_ptr(),
                base.add(pos),
                CACHE_WIRE_DEFAULT_CT_LINE.len(),
            );
            pos += CACHE_WIRE_DEFAULT_CT_LINE.len();
        }
        copy_nonoverlapping(
            CACHE_WIRE_CL_PREFIX.as_ptr(),
            base.add(pos),
            CACHE_WIRE_CL_PREFIX.len(),
        );
        pos += CACHE_WIRE_CL_PREFIX.len();
        copy_nonoverlapping(cl_digits.as_ptr(), base.add(pos), cl_digits.len());
        pos += cl_digits.len();
        copy_nonoverlapping(
            CACHE_WIRE_CRLF.as_ptr(),
            base.add(pos),
            CACHE_WIRE_CRLF.len(),
        );
        pos += CACHE_WIRE_CRLF.len();
        copy_nonoverlapping(
            CACHE_WIRE_CRLF.as_ptr(),
            base.add(pos),
            CACHE_WIRE_CRLF.len(),
        );
        pos += CACHE_WIRE_CRLF.len();
        if !body.is_empty() {
            copy_nonoverlapping(body.as_ptr(), base.add(pos), body.len());
            pos += body.len();
        }
        without_diag.set_len(pos);
    }
    let mut with_diag_prefix: Vec<u8> =
        Vec::with_capacity(get_head_len + CACHE_WIRE_DIAG_PREFIX.len());
    with_diag_prefix.extend_from_slice(&without_diag[..get_head_len]);
    with_diag_prefix.extend_from_slice(CACHE_WIRE_DIAG_PREFIX);
    let mut with_diag_suffix: Vec<u8> =
        Vec::with_capacity(CACHE_WIRE_HEADER_END.len() + body.len());
    with_diag_suffix.extend_from_slice(CACHE_WIRE_HEADER_END);
    with_diag_suffix.extend_from_slice(body);
    let head_lines_len: usize = common_head_len + CACHE_WIRE_CL_ZERO_LINE.len();
    let mut without_diag_head: Vec<u8> = Vec::with_capacity(head_lines_len + CACHE_WIRE_CRLF.len());
    without_diag_head.extend_from_slice(&without_diag[..common_head_len]);
    without_diag_head.extend_from_slice(CACHE_WIRE_CL_ZERO_LINE);
    without_diag_head.extend_from_slice(CACHE_WIRE_CRLF);
    let mut with_diag_head_prefix: Vec<u8> =
        Vec::with_capacity(head_lines_len + CACHE_WIRE_DIAG_PREFIX.len());
    with_diag_head_prefix.extend_from_slice(&without_diag_head[..head_lines_len]);
    with_diag_head_prefix.extend_from_slice(CACHE_WIRE_DIAG_PREFIX);
    let etag: Option<Box<str>>;
    let wire_304_without_diag: Box<[u8]>;
    let wire_304_with_diag_prefix: Box<[u8]>;
    if let Some(et) = etag_opt {
        let et_b: &[u8] = et.as_bytes();
        let base_len: usize = CACHE_WIRE_304_ETAG_PREFIX.len() + et_b.len() + CACHE_WIRE_CRLF.len();
        let mut w304: Vec<u8> = Vec::with_capacity(base_len + CACHE_WIRE_CRLF.len());
        w304.extend_from_slice(CACHE_WIRE_304_ETAG_PREFIX);
        w304.extend_from_slice(et_b);
        w304.extend_from_slice(CACHE_WIRE_CRLF);
        w304.extend_from_slice(CACHE_WIRE_CRLF);
        let mut w304_diag: Vec<u8> = Vec::with_capacity(base_len + CACHE_WIRE_DIAG_PREFIX.len());
        w304_diag.extend_from_slice(&w304[..base_len]);
        w304_diag.extend_from_slice(CACHE_WIRE_DIAG_PREFIX);
        etag = Some(et.into());
        wire_304_without_diag = w304.into_boxed_slice();
        wire_304_with_diag_prefix = w304_diag.into_boxed_slice();
    } else {
        etag = None;
        wire_304_without_diag = Box::from([]);
        wire_304_with_diag_prefix = Box::from([]);
    }
    Some(Box::new(CachedHttp11Wire {
        without_diag,
        with_diag_prefix,
        with_diag_suffix,
        without_diag_head,
        with_diag_head_prefix,
        etag,
        wire_304_without_diag,
        wire_304_with_diag_prefix,
    }))
}

/// Computes the approximate heap footprint in bytes of a [`CachedValue`].
///
/// # Arguments
///
/// - `&str` - Cache key.
/// - `&CachedValue` - Cached response payload and headers.
///
/// # Returns
///
/// - `usize` - Estimated memory footprint in bytes.
#[inline]
pub(crate) fn estimate_entry_bytes(key: &str, value: &CachedValue) -> usize {
    let header_bytes: usize = value
        .get_headers()
        .iter()
        .map(|(k, v): &(String, String)| k.len() + v.len())
        .sum();
    key.len() + header_bytes + value.get_body().len() + 64
}

/// Strips an ASCII case-insensitive prefix from `input` without heap allocation.
///
/// # Arguments
///
/// - `&'a str` - Source text.
/// - `&str` - Expected lowercase ASCII prefix.
///
/// # Returns
///
/// - `Option<&'a str>` - Remaining suffix when prefix matches.
#[inline(always)]
pub(crate) fn strip_prefix_ignore_ascii_case<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    if input.len() < prefix.len() {
        return None;
    }
    let (head, tail): (&'a str, &'a str) = input.split_at(prefix.len());
    if head.eq_ignore_ascii_case(prefix) {
        Some(tail)
    } else {
        None
    }
}

/// Parses an ASCII unsigned integer without allocating or invoking locale formatting.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII decimal digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed integer, or `None` when empty, non-digit, or overflowing.
#[inline(always)]
pub(crate) fn parse_u64_ascii(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - ASCII_ZERO) as u64)?;
    }
    Some(acc)
}

/// Parses `Cache-Control` directives to check whether caching is prohibited and extract optional `max-age` / `s-maxage`.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Cache-Control` header value.
///
/// # Returns
///
/// - `(bool, Option<u64>)` - `(cacheable, ttl_override_ms)`.
#[inline]
pub(crate) fn parse_cache_control(header: Option<&str>) -> (bool, Option<u64>) {
    let Some(raw) = header else {
        return (true, None);
    };
    let mut s_maxage_secs: Option<u64> = None;
    let mut max_age_secs: Option<u64> = None;
    let mut rest: &[u8] = raw.as_bytes();
    loop {
        let (part, next): (&[u8], &[u8]) = match find_comma_simd(rest) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &str = unsafe { from_utf8_unchecked(part.trim_ascii()) };
        if let Some(&first) = trimmed.as_bytes().first() {
            match first | 0x20 {
                b'n' => {
                    if trimmed.eq_ignore_ascii_case(CC_NO_STORE)
                        || trimmed.eq_ignore_ascii_case(CC_NO_CACHE)
                    {
                        return (false, None);
                    }
                }
                b'p' => {
                    if trimmed.eq_ignore_ascii_case(CC_PRIVATE) {
                        return (false, None);
                    }
                }
                b's' => {
                    if let Some(secs_str) =
                        strip_prefix_ignore_ascii_case(trimmed, CC_S_MAXAGE_PREFIX)
                        && let Some(secs) = parse_u64_ascii(secs_str.trim_ascii())
                    {
                        s_maxage_secs = Some(secs);
                    }
                }
                b'm' => {
                    if let Some(secs_str) =
                        strip_prefix_ignore_ascii_case(trimmed, CC_MAX_AGE_PREFIX)
                        && let Some(secs) = parse_u64_ascii(secs_str.trim_ascii())
                    {
                        max_age_secs = Some(secs);
                    }
                }
                _ => {}
            }
        }
        if next.is_empty() {
            break;
        }
        rest = next;
    }
    let chosen: Option<u64> = s_maxage_secs.or(max_age_secs);
    if chosen == Some(0) {
        return (false, None);
    }
    (true, chosen.map(|secs: u64| secs.saturating_mul(1_000)))
}

/// Builds a canonical HTTP cache key borrowing the path directly when no query parameters exist.
///
/// # Arguments
///
/// - `&'a Context` - Incoming HTTP request context.
///
/// # Returns
///
/// - `Cow<'a, str>` - Borrowed path or owned deterministic `path?sorted_query` key.
#[inline]
pub(crate) fn build_http_cache_key_cow<'a>(ctx: &'a Context) -> Cow<'a, str> {
    let path: &'a str = ctx.get_request().get_path();
    let querys: &'a RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return Cow::Borrowed(path);
    }
    if querys.len() == 1 {
        let mut key: String = String::new();
        for (k, vals) in querys {
            let mut query_bytes: usize = 1;
            for v in vals {
                query_bytes += k.len() + v.len() + 2;
            }
            key.reserve(path.len() + query_bytes);
            key.push_str(path);
            key.push('?');
            let mut first: bool = true;
            for v in vals {
                if !first {
                    key.push('&');
                }
                first = false;
                key.push_str(k);
                key.push('=');
                key.push_str(v);
            }
        }
        return Cow::Owned(key);
    }
    let qlen: usize = querys.len();
    if qlen <= CACHE_QUERY_STACK_SORT_CAP {
        let mut stack_pairs: [MaybeUninit<(&str, &VecDeque<String>)>; CACHE_QUERY_STACK_SORT_CAP] =
            [const { MaybeUninit::uninit() }; CACHE_QUERY_STACK_SORT_CAP];
        let mut count: usize = 0;
        let mut query_bytes: usize = 1;
        for (k, vals) in querys {
            stack_pairs[count].write((k.as_str(), vals));
            count += 1;
            for v in vals {
                query_bytes += k.len() + v.len() + 2;
            }
        }
        let pairs_slice: &mut [(&str, &VecDeque<String>)] = unsafe {
            from_raw_parts_mut(
                stack_pairs.as_mut_ptr().cast::<(&str, &VecDeque<String>)>(),
                count,
            )
        };
        let mut i: usize = 1;
        while i < count {
            let mut j: usize = i;
            while j > 0 && pairs_slice[j - 1].0 > pairs_slice[j].0 {
                pairs_slice.swap(j - 1, j);
                j -= 1;
            }
            i += 1;
        }
        let mut key: String = String::with_capacity(path.len() + query_bytes);
        key.push_str(path);
        key.push('?');
        let mut first: bool = true;
        for &(k, vals) in pairs_slice.iter() {
            for v in vals {
                if !first {
                    key.push('&');
                }
                first = false;
                key.push_str(k);
                key.push('=');
                key.push_str(v);
            }
        }
        return Cow::Owned(key);
    }
    let mut pairs: Vec<(&str, &VecDeque<String>)> = Vec::with_capacity(qlen);
    let mut query_bytes: usize = 1;
    for (k, vals) in querys {
        pairs.push((k.as_str(), vals));
        for v in vals {
            query_bytes += k.len() + v.len() + 2;
        }
    }
    pairs.sort_unstable_by(
        |a: &(&str, &VecDeque<String>), b: &(&str, &VecDeque<String>)| a.0.cmp(b.0),
    );
    let mut key: String = String::with_capacity(path.len() + query_bytes);
    key.push_str(path);
    key.push('?');
    let mut first: bool = true;
    for (k, vals) in pairs {
        for v in vals {
            if !first {
                key.push('&');
            }
            first = false;
            key.push_str(k);
            key.push('=');
            key.push_str(v);
        }
    }
    Cow::Owned(key)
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
        let key_len: usize = key.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Stashes a local cache hit into `ctx` reusing any existing unique attribute slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `StashedCacheHit` - Resolved cache entry, timestamp, and method metadata.
#[inline(always)]
pub(crate) fn stash_cache_hit(ctx: &mut Context, hit: StashedCacheHit) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_HTTP_CACHE_HIT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<StashedCacheHit>>()
        {
            *existing = Some(hit);
            return;
        }
        *slot = Arc::new(Some(hit));
        return;
    }
    ctx.get_mut_attributes()
        .insert(ATTR_HTTP_CACHE_HIT_MAP_KEY.to_owned(), Arc::new(Some(hit)));
}

/// Takes a previously stashed cache hit from `ctx` without removing or reallocating the slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<StashedCacheHit>` - Stashed cache hit if `try_handle_sync` already resolved it.
#[inline(always)]
pub(crate) fn take_stashed_cache_hit(ctx: &mut Context) -> Option<StashedCacheHit> {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_HTTP_CACHE_HIT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Option<StashedCacheHit>>()
    {
        return existing.take();
    }
    None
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

/// Stores the computed cache key in `ctx`, reusing any existing unique [`CacheKeySlot`] buffer in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Cow<'_, str>` - Computed cache key.
#[inline(always)]
pub(crate) fn put_cache_key(ctx: &mut Context, key: Cow<'_, str>) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_HTTP_CACHE_KEY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CacheKeySlot>()
        {
            if existing.key.as_str() != key.as_ref() {
                existing.key.clear();
                existing.key.push_str(&key);
            }
            existing.active = true;
            return;
        }
        *slot = Arc::new(CacheKeySlot {
            active: true,
            key: key.into_owned(),
        });
        return;
    }
    ctx.get_mut_attributes().insert(
        ATTR_HTTP_CACHE_KEY_MAP_KEY.to_owned(),
        Arc::new(CacheKeySlot {
            active: true,
            key: key.into_owned(),
        }),
    );
}

/// Takes the computed cache key from `ctx` for async stores, retaining the slot buffer when possible.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<String>` - Owned cache key if active.
#[inline(always)]
pub(crate) fn take_cache_key(ctx: &mut Context) -> Option<String> {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_HTTP_CACHE_KEY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CacheKeySlot>()
        {
            if !existing.active {
                return None;
            }
            existing.active = false;
            return Some(take(&mut existing.key));
        }
        if let Some(existing) = slot.downcast_ref::<CacheKeySlot>()
            && existing.active
        {
            return Some(existing.key.clone());
        }
    }
    None
}

/// Deactivates an active cache key slot on `ctx` and borrows its key slice, keeping heap capacity alive.
///
/// # Arguments
///
/// - `&'a mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed cache key if active after marking the slot inactive.
#[inline(always)]
pub(crate) fn deactivate_and_borrow_cache_key<'a>(ctx: &'a mut Context) -> Option<&'a str> {
    let slot: &'a mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_HTTP_CACHE_KEY_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<CacheKeySlot>()
    {
        if !existing.active {
            return None;
        }
        existing.active = false;
    } else {
        let existing: &CacheKeySlot = slot.downcast_ref::<CacheKeySlot>()?;
        if !existing.active {
            return None;
        }
    }
    slot.downcast_ref::<CacheKeySlot>()
        .map(|existing: &CacheKeySlot| existing.key.as_str())
}

/// Returns a cloned empty-checked string taken out of `Option` only if needed.
///
/// # Arguments
///
/// - `&mut String` - Buffer to drain.
///
/// # Returns
///
/// - `String` - Moved string buffer.
#[inline(always)]
pub(crate) fn take_string(buf: &mut String) -> String {
    take(buf)
}
