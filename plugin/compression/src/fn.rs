use super::*;

/// Stashes a synchronous `413`/`415` rejection in `ctx`, reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `HttpStatus` - Rejection HTTP status (`415` or `413`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_compression_reject(ctx: &mut Context, status: HttpStatus) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_COMPRESSION_REJECT_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_COMPRESSION_REJECT_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CompressionRejectSlot>()
        {
            existing.pending = true;
            existing.status = status;
            return;
        }
        *slot = Arc::new(CompressionRejectSlot {
            pending: true,
            status,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_COMPRESSION_REJECT_MAP_KEY.to_owned(),
        Arc::new(CompressionRejectSlot {
            pending: true,
            status,
        }),
    );
}

/// Consumes any staged synchronous `413`/`415` rejection from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<HttpStatus>` - Staged rejection status, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_compression_reject(ctx: &mut Context) -> Option<HttpStatus> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_COMPRESSION_REJECT_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)?
    } else {
        attrs.get_mut(ATTR_COMPRESSION_REJECT_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<CompressionRejectSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.status);
    }
    None
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target ASCII byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                if idx + 16 >= len {
                    return None;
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
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    let mut idx: usize = 0;
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays within `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if has_match != 0 {
            return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Borrows the last value of lowercased request header `lower_key` avoiding SipHash on small header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, vals) in headers {
            if key.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Formats `value` as ASCII base-10 digits into an uninitialized stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut MaybeUninit<[u8; USIZE_STACK_BUF_LEN]>,
) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = USIZE_STACK_BUF_LEN;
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
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            USIZE_STACK_BUF_LEN - pos,
        ))
    }
}

/// Checks whether a valid RFC 1952 gzip frame's trailer `ISIZE` already exceeds `max_bytes`.
///
/// For any valid gzip stream whose total decompressed length is `<= max_bytes < 2^32`, the last
/// member's `ISIZE` is bounded above by `max_bytes`, enabling O(1) `413` rejection before expansion.
///
/// # Arguments
///
/// - `&[u8]` - Compressed gzip request body bytes.
/// - `usize` - Configured maximum decompressed byte limit (`0` = unlimited).
///
/// # Returns
///
/// - `bool` - `true` when the declared gzip trailer size strictly exceeds `max_bytes`.
#[inline(always)]
pub(crate) fn gzip_trailer_exceeds_limit(body: &[u8], max_bytes: usize) -> bool {
    if max_bytes == 0 || body.len() < GZIP_MIN_FRAME_LEN {
        return false;
    }
    if body[0] != GZIP_ID1 || body[1] != GZIP_ID2 || body[2] != GZIP_METHOD_DEFLATE {
        return false;
    }
    let len: usize = body.len();
    let isize_val: usize =
        u32::from_le_bytes([body[len - 4], body[len - 3], body[len - 2], body[len - 1]]) as usize;
    isize_val > max_bytes
}

/// Reports whether an HTTP status code carries no message body.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` for `1xx`, `204`, and `304`.
#[inline(always)]
pub(crate) fn status_has_no_body(status: usize) -> bool {
    (100..200).contains(&status) || status == 204 || status == 304
}

/// Builds a bucketed first-byte and `application/*` byte-12 prefilter index over excluded MIME prefixes.
///
/// # Arguments
///
/// - `Vec<String>` - Non-empty lowercased excluded MIME prefixes.
///
/// # Returns
///
/// - `MimeFilterIndex` - Precompiled sorted prefix buckets and 256-bit masks.
pub(crate) fn build_mime_filter_index(mut prefixes: Vec<String>) -> MimeFilterIndex {
    prefixes.sort_by_key(|p: &String| p.as_bytes()[0]);
    let mut first_mask: [u64; 4] = [0u64; 4];
    let mut buckets: Box<[(u16, u16); 256]> = Box::new([(0u16, 0u16); 256]);
    let mut app_byte12_mask: [u64; 4] = [0u64; 4];
    let mut app_has_short: bool = false;
    let mut min_len: usize = usize::MAX;
    let mut idx: usize = 0;
    while idx < prefixes.len() {
        let first: u8 = prefixes[idx].as_bytes()[0];
        let start: usize = idx;
        while idx < prefixes.len() && prefixes[idx].as_bytes()[0] == first {
            let pb: &[u8] = prefixes[idx].as_bytes();
            min_len = min_len.min(pb.len());
            if first == BYTE_LOWER_A {
                if pb.len() > APPLICATION_SLASH_LEN && pb.starts_with(APPLICATION_SLASH_PREFIX) {
                    let b12: u8 = pb[APPLICATION_SLASH_LEN];
                    let b12_up: u8 = b12.to_ascii_uppercase();
                    app_byte12_mask[(b12 >> 6) as usize] |= 1u64 << (b12 & 63);
                    app_byte12_mask[(b12_up >> 6) as usize] |= 1u64 << (b12_up & 63);
                } else if pb.len() <= APPLICATION_SLASH_LEN
                    && APPLICATION_SLASH_PREFIX.starts_with(pb)
                {
                    app_has_short = true;
                }
            }
            idx += 1;
        }
        let upper: u8 = first.to_ascii_uppercase();
        first_mask[(first >> 6) as usize] |= 1u64 << (first & 63);
        first_mask[(upper >> 6) as usize] |= 1u64 << (upper & 63);
        buckets[usize::from(first)] = (start as u16, idx as u16);
        buckets[usize::from(upper)] = (start as u16, idx as u16);
    }
    MimeFilterIndex {
        prefixes: prefixes.into_boxed_slice(),
        first_mask,
        buckets,
        app_byte12_mask,
        app_has_short,
        min_len,
    }
}

/// Checks whether a `Content-Type` value matches any excluded MIME prefix case-insensitively.
///
/// Uses an `O(1)` 256-bit first-byte prefilter, an `application/*` byte-12 prefilter, and per-byte buckets.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
/// - `&[String]` - Lowercased excluded MIME prefixes sorted by first byte.
/// - `&[u64; 4]` - Precomputed 256-bit first-byte filter mask.
/// - `&[(u16, u16); 256]` - Per-byte bucket `(start, end)` ranges into `excluded_prefixes`.
/// - `&[u64; 4]` - Precomputed 256-bit byte-12 mask for `application/*` rules.
/// - `bool` - Whether a short `application/` prefix could match any `application/*` type.
/// - `usize` - Minimum byte length across all excluded prefixes.
///
/// # Returns
///
/// - `bool` - `true` when response compression should be skipped.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_mime_excluded_indexed(
    content_type: &str,
    excluded_prefixes: &[String],
    first_mask: &[u64; 4],
    buckets: &[(u16, u16); 256],
    app_byte12_mask: &[u64; 4],
    app_has_short: bool,
    min_len: usize,
) -> bool {
    let raw: &[u8] = content_type.as_bytes();
    let head: &[u8] = match find_byte_simd(raw, BYTE_SEMICOLON) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    let media_bytes: &[u8] = head.trim_ascii();
    let media_len: usize = media_bytes.len();
    if media_len < min_len {
        return false;
    }
    let first: u8 = media_bytes[0];
    if (first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) == 0 {
        return false;
    }
    if !app_has_short
        && (first | ASCII_CASE_BIT) == BYTE_LOWER_A
        && media_len > APPLICATION_SLASH_LEN
        && media_bytes[..APPLICATION_SLASH_LEN].eq_ignore_ascii_case(APPLICATION_SLASH_PREFIX)
    {
        let b12: u8 = media_bytes[APPLICATION_SLASH_LEN];
        if (app_byte12_mask[(b12 >> 6) as usize] & (1u64 << (b12 & 63))) == 0 {
            return false;
        }
    }
    let (start, end): (u16, u16) = buckets[usize::from(first)];
    for prefix in &excluded_prefixes[usize::from(start)..usize::from(end)] {
        let p_bytes: &[u8] = prefix.as_bytes();
        let p_len: usize = p_bytes.len();
        if media_len >= p_len
            && media_bytes[p_len - 1].to_ascii_lowercase() == p_bytes[p_len - 1]
            && media_bytes[..p_len].eq_ignore_ascii_case(p_bytes)
        {
            return true;
        }
    }
    false
}

/// Checks whether `raw` contains a standalone RFC 9111 `no-transform` directive using 3-byte SIMD prefiltering.
///
/// # Arguments
///
/// - `&str` - Raw `Cache-Control` header value.
///
/// # Returns
///
/// - `bool` - `true` when `no-transform` is present.
#[inline]
pub(crate) fn has_no_transform(cache_control: &str) -> bool {
    let raw: &[u8] = cache_control.as_bytes();
    let len: usize = raw.len();
    if len < NO_TRANSFORM_LEN {
        return false;
    }
    let target: &[u8] = CACHE_CONTROL_NO_TRANSFORM.as_bytes();
    if len == NO_TRANSFORM_LEN {
        return raw.eq_ignore_ascii_case(target);
    }
    let limit: usize = len - NO_TRANSFORM_LEN;
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if limit + 1 >= 16 {
        let ptr: *const u8 = raw.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; `idx + 3 + 16 <= len` holds for every vector load.
        unsafe {
            let vcase: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
            let vn: uint8x16_t = vdupq_n_u8(BYTE_LOWER_N);
            let vdash: uint8x16_t = vdupq_n_u8(BYTE_DASH);
            let vt: uint8x16_t = vdupq_n_u8(BYTE_LOWER_T);
            while idx + 16 <= limit + 1 {
                let c0: uint8x16_t = vld1q_u8(ptr.add(idx));
                let c2: uint8x16_t = vld1q_u8(ptr.add(idx + 2));
                let c3: uint8x16_t = vld1q_u8(ptr.add(idx + 3));
                let hit: uint8x16_t = vandq_u8(
                    vandq_u8(vceqq_u8(vorrq_u8(c0, vcase), vn), vceqq_u8(c2, vdash)),
                    vceqq_u8(vorrq_u8(c3, vcase), vt),
                );
                if vmaxvq_u8(hit) != 0 {
                    let mut nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    while nibbles != 0 {
                        let offset: usize = (nibbles.trailing_zeros() as usize) >> 2;
                        let pos: usize = idx + offset;
                        if is_no_transform_at(raw, pos, target) {
                            return true;
                        }
                        nibbles &= !(0xFu64 << (offset << 2));
                    }
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if limit + 1 >= 16 {
        let ptr: *const u8 = raw.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; `idx + 3 + 16 <= len` holds for every vector load.
        unsafe {
            let vcase: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
            let vn: __m128i = _mm_set1_epi8(BYTE_LOWER_N as i8);
            let vdash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
            let vt: __m128i = _mm_set1_epi8(BYTE_LOWER_T as i8);
            while idx + 16 <= limit + 1 {
                let c0: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let c2: __m128i = _mm_loadu_si128(ptr.add(idx + 2).cast::<__m128i>());
                let c3: __m128i = _mm_loadu_si128(ptr.add(idx + 3).cast::<__m128i>());
                let hit: __m128i = _mm_and_si128(
                    _mm_and_si128(
                        _mm_cmpeq_epi8(_mm_or_si128(c0, vcase), vn),
                        _mm_cmpeq_epi8(c2, vdash),
                    ),
                    _mm_cmpeq_epi8(_mm_or_si128(c3, vcase), vt),
                );
                let mut mask: i32 = _mm_movemask_epi8(hit);
                while mask != 0 {
                    let offset: usize = mask.trailing_zeros() as usize;
                    let pos: usize = idx + offset;
                    if is_no_transform_at(raw, pos, target) {
                        return true;
                    }
                    mask &= mask - 1;
                }
                idx += 16;
            }
        }
    }
    while idx <= limit {
        if (raw[idx] | ASCII_CASE_BIT) == BYTE_LOWER_N
            && raw[idx + 2] == BYTE_DASH
            && (raw[idx + 3] | ASCII_CASE_BIT) == BYTE_LOWER_T
            && is_no_transform_at(raw, idx, target)
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Verifies that `raw[pos..pos + NO_TRANSFORM_LEN]` is an isolated `no-transform` directive token.
///
/// # Arguments
///
/// - `&[u8]` - Full `Cache-Control` header bytes.
/// - `usize` - Candidate start byte offset.
/// - `&[u8]` - Canonical `"no-transform"` byte slice.
///
/// # Returns
///
/// - `bool` - `true` when the token matches and is bounded by commas or string edges with optional ASCII whitespace.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_no_transform_at(raw: &[u8], pos: usize, target: &[u8]) -> bool {
    if !raw[pos..pos + NO_TRANSFORM_LEN].eq_ignore_ascii_case(target) {
        return false;
    }
    let mut left: usize = pos;
    while left > 0 && raw[left - 1].is_ascii_whitespace() {
        left -= 1;
    }
    if left > 0 && raw[left - 1] != BYTE_COMMA {
        return false;
    }
    let mut right: usize = pos + NO_TRANSFORM_LEN;
    while right < raw.len() && raw[right].is_ascii_whitespace() {
        right += 1;
    }
    right == raw.len() || raw[right] == BYTE_COMMA
}

/// Reports whether `haystack` contains lowercase ASCII `needle` ignoring ASCII case using 16-byte SIMD first-byte scanning.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII header slice.
/// - `&[u8]` - Lowercase ASCII token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `needle` occurs inside `haystack`.
#[inline]
pub(crate) fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    let n_len: usize = needle.len();
    if n_len == 0 || haystack.len() < n_len {
        return false;
    }
    let first: u8 = needle[0];
    let limit: usize = haystack.len() - n_len;
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vcase: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
        let vfirst: uint8x16_t = vdupq_n_u8(first);
        while idx + 16 <= limit + 1 {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let eq: uint8x16_t = vceqq_u8(vorrq_u8(chunk, vcase), vfirst);
            if vmaxvq_u8(eq) != 0 {
                let mut nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                while nibbles != 0 {
                    let offset: usize = (nibbles.trailing_zeros() as usize) >> 2;
                    let pos: usize = idx + offset;
                    if haystack[pos..pos + n_len].eq_ignore_ascii_case(needle) {
                        return true;
                    }
                    nibbles &= !(0xFu64 << (offset << 2));
                }
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vcase: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
        let vfirst: __m128i = _mm_set1_epi8(first as i8);
        while idx + 16 <= limit + 1 {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mut mask: i32 =
                _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(chunk, vcase), vfirst));
            while mask != 0 {
                let offset: usize = mask.trailing_zeros() as usize;
                let pos: usize = idx + offset;
                if haystack[pos..pos + n_len].eq_ignore_ascii_case(needle) {
                    return true;
                }
                mask &= mask - 1;
            }
            idx += 16;
        }
    }
    while idx <= limit {
        if (haystack[idx] | ASCII_CASE_BIT) == first
            && haystack[idx..idx + n_len].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Negotiates the preferred [`Compress`] algorithm from a request's `Accept-Encoding` header.
///
/// Uses an O(1) fast path for canonical browser `Accept-Encoding` headers before falling back
/// to full RFC 9110 quality-value negotiation.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether Brotli is enabled.
/// - `bool` - Whether Gzip is enabled.
/// - `bool` - Whether Deflate is enabled.
///
/// # Returns
///
/// - `Option<Compress>` - Selected content coding, or `None`.
#[inline]
pub(crate) fn negotiate_response_coding(
    request: &Request,
    enable_br: bool,
    enable_gzip: bool,
    enable_deflate: bool,
) -> Option<Compress> {
    let raw: &str = find_request_header_back(request.get_headers(), ACCEPT_ENCODING)?.trim_ascii();
    match raw {
        AE_GZIP => return enable_gzip.then_some(Compress::Gzip),
        AE_BR => return enable_br.then_some(Compress::Br),
        AE_DEFLATE => return enable_deflate.then_some(Compress::Deflate),
        AE_GZIP_DEFLATE_BR
        | AE_GZIP_DEFLATE_BR_ZSTD
        | AE_BR_GZIP_DEFLATE
        | AE_ZSTD_BR_GZIP_DEFLATE
        | AE_BR_GZIP_DEFLATE_ZSTD => {
            if enable_br {
                return Some(Compress::Br);
            }
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            if enable_deflate {
                return Some(Compress::Deflate);
            }
            return None;
        }
        AE_GZIP_BR | AE_BR_GZIP => {
            if enable_br {
                return Some(Compress::Br);
            }
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            return None;
        }
        AE_GZIP_DEFLATE | AE_GZIP_DEFLATE_ZSTD => {
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            if enable_deflate {
                return Some(Compress::Deflate);
            }
            return None;
        }
        _ => {}
    }
    let negotiated: Compress = Compress::from_accept_encoding(raw)?;
    match negotiated {
        Compress::Br if enable_br => Some(Compress::Br),
        Compress::Gzip if enable_gzip => Some(Compress::Gzip),
        Compress::Deflate if enable_deflate => Some(Compress::Deflate),
        _ => {
            let raw_bytes: &[u8] = raw.as_bytes();
            if enable_gzip && contains_ascii_icase(raw_bytes, GZIP_TOKEN_BYTES) {
                Some(Compress::Gzip)
            } else if enable_deflate && contains_ascii_icase(raw_bytes, DEFLATE_TOKEN_BYTES) {
                Some(Compress::Deflate)
            } else {
                None
            }
        }
    }
}

/// Reports whether a `Vary` header value list already includes `Accept-Encoding` or `*`.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Existing `Vary` header values.
///
/// # Returns
///
/// - `bool` - `true` when `Accept-Encoding` or `*` is already present.
#[inline]
pub(crate) fn vary_vals_have_accept_encoding(slot: &VecDeque<String>) -> bool {
    slot.iter().any(|v: &String| {
        let mut rest: &[u8] = v.as_bytes();
        loop {
            let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let t: &[u8] = part.trim_ascii();
            if t == VARY_WILDCARD.as_bytes()
                || t.eq_ignore_ascii_case(VARY_ACCEPT_ENCODING.as_bytes())
            {
                return true;
            }
            if next_rest.is_empty() {
                return false;
            }
            rest = next_rest;
        }
    })
}

/// Appends `Accept-Encoding` to the `Vary` header using the pooled response header path.
///
/// # Arguments
///
/// - `&mut Response` - Mutable HTTP response.
#[inline]
pub(crate) fn ensure_vary_accept_encoding(response: &mut Response) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let slot_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let vary_len: usize = VARY.len();
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == vary_len && k.as_str() == VARY
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    if let Some(slot) = slot_opt {
        if !vary_vals_have_accept_encoding(slot) {
            slot.push_back(VARY_ACCEPT_ENCODING.to_owned());
        }
    } else {
        response.set_header(VARY, VARY_ACCEPT_ENCODING);
    }
}
