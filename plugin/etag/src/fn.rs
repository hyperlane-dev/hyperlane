use super::*;

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Delimiter byte to locate.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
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
                let eq_tail: uint8x16_t = vceqq_u8(tail, vneedle);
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
        if len >= 8 {
            let spread: u64 = SWAR_LO_ONES * u64::from(needle);
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: `len >= 8`; both unaligned 8-byte loads lie within `0..len`.
            unsafe {
                let w0: u64 = ptr.cast::<u64>().read_unaligned().to_le();
                let x0: u64 = w0 ^ spread;
                let h0: u64 = x0.wrapping_sub(SWAR_LO_ONES) & !x0 & SWAR_HI_BITS;
                if h0 != 0 {
                    return Some((h0.trailing_zeros() as usize) >> 3);
                }
                if len > 8 {
                    let tail_off: usize = len - 8;
                    let w1: u64 = ptr.add(tail_off).cast::<u64>().read_unaligned().to_le();
                    let x1: u64 = w1 ^ spread;
                    let h1: u64 = x1.wrapping_sub(SWAR_LO_ONES) & !x1 & SWAR_HI_BITS;
                    if h1 != 0 {
                        return Some(tail_off + ((h1.trailing_zeros() as usize) >> 3));
                    }
                }
                return None;
            }
        }
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
        if len >= 8 {
            let spread: u64 = SWAR_LO_ONES * u64::from(needle);
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: `len >= 8`; both unaligned 8-byte loads lie within `0..len`.
            unsafe {
                let w0: u64 = ptr.cast::<u64>().read_unaligned().to_le();
                let x0: u64 = w0 ^ spread;
                let h0: u64 = x0.wrapping_sub(SWAR_LO_ONES) & !x0 & SWAR_HI_BITS;
                if h0 != 0 {
                    return Some((h0.trailing_zeros() as usize) >> 3);
                }
                if len > 8 {
                    let tail_off: usize = len - 8;
                    let w1: u64 = ptr.add(tail_off).cast::<u64>().read_unaligned().to_le();
                    let x1: u64 = w1 ^ spread;
                    let h1: u64 = x1.wrapping_sub(SWAR_LO_ONES) & !x1 & SWAR_HI_BITS;
                    if h1 != 0 {
                        return Some(tail_off + ((h1.trailing_zeros() as usize) >> 3));
                    }
                }
                return None;
            }
        }
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: usize = len;
        let mut idx: usize = 0;
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ spread;
            let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if has_match != 0 {
                return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
        for (offset, &byte) in tail.iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
}

/// Trims leading and trailing ASCII optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    if !bytes.is_empty() && bytes[0] > BYTE_SPACE && bytes[bytes.len() - 1] > BYTE_SPACE {
        return bytes;
    }
    while let Some(&first) = bytes.first() {
        if first == BYTE_SPACE || first == BYTE_TAB {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == BYTE_SPACE || last == BYTE_TAB {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Parses one RFC 9110 entity tag from the start of `raw`, returning its quoted opaque tag and trailing bytes.
///
/// # Arguments
///
/// - `&[u8]` - Input slice positioned at the start of an entity tag (`"..."` or `W/"..."`).
///
/// # Returns
///
/// - `Option<(&[u8], &[u8])>` - `(quoted_opaque_tag, remaining_bytes)` when syntactically valid.
#[inline(always)]
pub(crate) fn parse_entity_tag_opaque(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    let tag: &[u8] = if raw.len() >= 2 && raw[0] == b'W' && raw[1] == b'/' {
        &raw[2..]
    } else {
        raw
    };
    if tag.is_empty() || tag[0] != BYTE_QUOTE {
        return None;
    }
    let body: &[u8] = &tag[1..];
    let len: usize = body.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 17 && body[16] == BYTE_QUOTE {
        let ptr: *const u8 = body.as_ptr();
        unsafe {
            let chunk: uint8x16_t = vld1q_u8(ptr);
            let is_quote: uint8x16_t = vceqq_u8(chunk, vdupq_n_u8(BYTE_QUOTE));
            let is_bad: uint8x16_t = vorrq_u8(
                vcltq_u8(chunk, vdupq_n_u8(0x21)),
                vceqq_u8(chunk, vdupq_n_u8(0x7F)),
            );
            if vmaxvq_u8(vorrq_u8(is_quote, is_bad)) == 0 {
                return Some((&tag[..18], &tag[18..]));
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 17 && body[16] == BYTE_QUOTE {
        let ptr: *const u8 = body.as_ptr();
        unsafe {
            let chunk: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
            let vzero: __m128i = _mm_set1_epi8(0);
            let is_quote: __m128i = _mm_cmpeq_epi8(chunk, _mm_set1_epi8(BYTE_QUOTE as i8));
            let is_le_space: __m128i = _mm_andnot_si128(
                _mm_cmplt_epi8(chunk, vzero),
                _mm_cmplt_epi8(chunk, _mm_set1_epi8(BYTE_AFTER_SPACE_I8)),
            );
            let is_bad: __m128i =
                _mm_or_si128(is_le_space, _mm_cmpeq_epi8(chunk, _mm_set1_epi8(0x7F)));
            if _mm_movemask_epi8(_mm_or_si128(is_quote, is_bad)) == 0 {
                return Some((&tag[..18], &tag[18..]));
            }
        }
    }
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = body.as_ptr();
        let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
        let vmin: uint8x16_t = vdupq_n_u8(0x21);
        let vdel: uint8x16_t = vdupq_n_u8(0x7F);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let is_quote: uint8x16_t = vceqq_u8(chunk, vquote);
            let is_bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vmin), vceqq_u8(chunk, vdel));
            let any_stop: uint8x16_t = vorrq_u8(is_quote, is_bad);
            if vmaxvq_u8(any_stop) == 0 {
                idx += 16;
                continue;
            }
            let nibbles: u64 = vget_lane_u64(
                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(any_stop), 4)),
                0,
            );
            let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
            if *ptr.add(pos) == BYTE_QUOTE {
                let end: usize = pos + 2;
                return Some((&tag[..end], &tag[end..]));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = body.as_ptr();
        let vzero: __m128i = _mm_set1_epi8(0);
        let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
        let vafter_space: __m128i = _mm_set1_epi8(BYTE_AFTER_SPACE_I8);
        let vdel: __m128i = _mm_set1_epi8(0x7F);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_quote: __m128i = _mm_cmpeq_epi8(chunk, vquote);
            let is_le_space: __m128i = _mm_andnot_si128(
                _mm_cmplt_epi8(chunk, vzero),
                _mm_cmplt_epi8(chunk, vafter_space),
            );
            let is_bad: __m128i = _mm_or_si128(is_le_space, _mm_cmpeq_epi8(chunk, vdel));
            let mask: i32 = _mm_movemask_epi8(_mm_or_si128(is_quote, is_bad));
            if mask == 0 {
                idx += 16;
                continue;
            }
            let pos: usize = idx + (mask.trailing_zeros() as usize);
            if *ptr.add(pos) == BYTE_QUOTE {
                let end: usize = pos + 2;
                return Some((&tag[..end], &tag[end..]));
            }
            return None;
        }
    }
    while idx < len {
        let byte: u8 = body[idx];
        if byte == BYTE_QUOTE {
            let end: usize = idx + 2;
            return Some((&tag[..end], &tag[end..]));
        }
        if byte < 0x21 || byte == 0x7F {
            return None;
        }
        idx += 1;
    }
    None
}

/// Evaluates `If-None-Match` headers on `request` against a validated quoted opaque tag slice (`"..."`).
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&[u8]` - Validated quoted opaque tag bytes (`"..."`).
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` is valid and weakly matches `current`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_if_none_match_opaque(request: &Request, current: &[u8]) -> bool {
    let values: &VecDeque<String> = match find_req_header_vals(request.get_headers(), IF_NONE_MATCH)
    {
        Some(values) => values,
        None => return false,
    };
    if values.len() == 1 {
        let trimmed: &[u8] = trim_ows(values[0].as_bytes());
        if trimmed == [BYTE_ASTERISK] || trimmed == current {
            return true;
        }
        if trimmed.len() == current.len() + 2
            && trimmed[0] == WEAK_PREFIX_BYTES[0]
            && trimmed[1] == WEAK_PREFIX_BYTES[1]
            && &trimmed[2..] == current
        {
            return true;
        }
        if find_byte_simd(trimmed, BYTE_COMMA).is_none() {
            return false;
        }
    }
    let mut matched: bool = false;
    for value in values {
        let mut remaining: &[u8] = value.as_bytes();
        while !remaining.is_empty() {
            while let Some(&first) = remaining.first() {
                if first == BYTE_SPACE || first == BYTE_TAB || first == BYTE_COMMA {
                    remaining = &remaining[1..];
                } else {
                    break;
                }
            }
            if remaining.is_empty() {
                break;
            }
            let Some((candidate, suffix)) = parse_entity_tag_opaque(remaining) else {
                return false;
            };
            if candidate == current {
                matched = true;
            }
            remaining = suffix;
            if remaining.is_empty() {
                break;
            }
            if remaining.len() >= 2 && remaining[0] == BYTE_COMMA && remaining[1] == BYTE_SPACE {
                remaining = &remaining[2..];
                continue;
            }
            while let Some(&first) = remaining.first() {
                if first == BYTE_SPACE || first == BYTE_TAB {
                    remaining = &remaining[1..];
                } else {
                    break;
                }
            }
            if remaining.is_empty() {
                break;
            }
            if remaining[0] != BYTE_COMMA {
                return false;
            }
            remaining = &remaining[1..];
        }
    }
    matched
}

/// Evaluates `If-None-Match` headers on `request` against `current_etag` using SIMD quote/comma scanning.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Current representation ETag (`"..."` or `W/"..."`).
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` is valid and weakly matches `current_etag`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_if_none_match_fast(request: &Request, current_etag: &str) -> bool {
    let current: &[u8] = match parse_entity_tag_opaque(current_etag.as_bytes()) {
        Some((opaque, [])) => opaque,
        _ => return false,
    };
    matches_if_none_match_opaque(request, current)
}

/// Encodes `digest` into 16 lowercase ASCII hex digits at `dst` using NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `u64` - 64-bit entity digest.
/// - `*mut u8` - Destination pointer with capacity for at least 16 bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn write_hex16_simd(digest: u64, dst: *mut u8) {
    let bytes: [u8; 8] = digest.to_be_bytes();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let hex_lut: uint8x16_t = vld1q_u8(HEX_DIGITS_16.as_ptr());
        let raw: uint8x8_t = vld1_u8(bytes.as_ptr());
        let hi: uint8x8_t = vshr_n_u8::<4>(raw);
        let lo: uint8x8_t = vand_u8(raw, vdup_n_u8(0x0F));
        let interleaved: uint8x16_t = vcombine_u8(vzip1_u8(hi, lo), vzip2_u8(hi, lo));
        let ascii: uint8x16_t = vqtbl1q_u8(hex_lut, interleaved);
        vst1q_u8(dst, ascii);
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let raw: __m128i = _mm_loadl_epi64(bytes.as_ptr().cast::<__m128i>());
        let v0f: __m128i = _mm_set1_epi8(0x0F);
        let hi: __m128i = _mm_and_si128(_mm_srli_epi16(raw, 4), v0f);
        let lo: __m128i = _mm_and_si128(raw, v0f);
        let nibbles: __m128i = _mm_unpacklo_epi8(hi, lo);
        let gt9: __m128i = _mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9));
        let offset: __m128i = _mm_add_epi8(
            _mm_set1_epi8(b'0' as i8),
            _mm_and_si128(gt9, _mm_set1_epi8((b'a' - b'0' - 10) as i8)),
        );
        let ascii: __m128i = _mm_add_epi8(nibbles, offset);
        _mm_storeu_si128(dst.cast::<__m128i>(), ascii);
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    unsafe {
        let lut: *const u8 = HEX_PAIR_LUT.as_ptr();
        for (i, &byte) in bytes.iter().enumerate() {
            copy_nonoverlapping(lut.add((byte as usize) * 2), dst.add(i * 2), 2);
        }
    }
}

/// Formats `digest` as a stack-allocated quoted strong ETag (`"<16 hex>"`).
///
/// # Arguments
///
/// - `u64` - 64-bit entity digest.
///
/// # Returns
///
/// - `[u8; 18]` - ASCII strong ETag bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_strong_etag_stack(digest: u64) -> [u8; 18] {
    let mut out: MaybeUninit<[u8; 18]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    // SAFETY: All 18 bytes of `out` are initialized with ASCII quotes and 16 hex digits.
    unsafe {
        ptr.write(BYTE_QUOTE);
        write_hex16_simd(digest, ptr.add(1));
        ptr.add(17).write(BYTE_QUOTE);
        out.assume_init()
    }
}

/// Formats `digest` as a stack-allocated weak ETag (`W/"<16 hex>"`).
///
/// # Arguments
///
/// - `u64` - 64-bit entity digest.
///
/// # Returns
///
/// - `[u8; 20]` - ASCII weak ETag bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_weak_etag_stack(digest: u64) -> [u8; 20] {
    let mut out: MaybeUninit<[u8; 20]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    // SAFETY: All 20 bytes of `out` are initialized with `W/"`, 16 hex digits, and `"`.
    unsafe {
        copy_nonoverlapping(WEAK_PREFIX_BYTES.as_ptr(), ptr, 2);
        ptr.add(2).write(BYTE_QUOTE);
        write_hex16_simd(digest, ptr.add(3));
        ptr.add(19).write(BYTE_QUOTE);
        out.assume_init()
    }
}

/// Finds a request header's value list using linear scan on small header maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Matching header values, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_vals<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_key {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_key)
}

/// Borrows the last value of a response header using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response headers map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_resp_header_back<'a>(
    headers: &'a ResponseHeaders,
    lower_key: &str,
) -> Option<&'a str> {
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
        .and_then(|vals: &VecDeque<String>| vals.back().map(String::as_str))
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate or configured path bytes.
/// - `usize` - Minimum normalized length across non-root prefixes (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn exempt_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit 2-byte mixed prefilter mask, minimum length, and root flag over normalized exempt prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized exempt prefixes.
///
/// # Returns
///
/// - `([u64; 4], usize, bool)` - `(mixed_mask, min_non_root_len, has_root_exempt)`.
pub(crate) fn build_exempt_mask(prefixes: &[String]) -> ([u64; 4], usize, bool) {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let len: usize = prefix.len();
        if len <= 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() > 1 {
            let bit: usize = exempt_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, min_len, has_root)
}

/// Reports whether `path` may match any configured exempt prefix using the 256-bit 2-byte mixed prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit mixed mask over non-root exempt prefixes.
/// - `usize` - Minimum normalized byte length across non-root exempt prefixes.
/// - `bool` - Whether a root `"/"` exempt prefix is configured.
///
/// # Returns
///
/// - `bool` - `true` when full prefix matching must run.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn exempt_mask_may_match(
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
    let bit: usize = exempt_mix_bit(bytes, min_len);
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Inserts a fresh `ETag` response header directly when the caller already verified no `ETag` header is present.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Formatted `ETag` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn insert_etag_header_direct(response: &mut Response, tag: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(tag.to_owned());
    let _: Option<VecDeque<String>> = response.get_mut_headers().insert(ETAG.to_owned(), vals);
}

/// Inserts or updates the `ETag` response header in place on small response maps avoiding SipHash.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Formatted `ETag` header value.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_etag_header_fast(response: &mut Response, tag: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, vals) in headers.iter_mut() {
                if k.as_str() == ETAG {
                    if let Some(slot) = vals.front_mut() {
                        if slot.as_str() != tag {
                            slot.clear();
                            slot.push_str(tag);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(tag.to_owned());
                    }
                    return;
                }
            }
        } else if let Some(vals) = headers.get_mut(ETAG) {
            if let Some(slot) = vals.front_mut() {
                if slot.as_str() != tag {
                    slot.clear();
                    slot.push_str(tag);
                }
                vals.truncate(1);
            } else {
                vals.push_back(tag.to_owned());
            }
            return;
        }
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(tag.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(ETAG.to_owned(), vals);
}

/// Stashes a synchronous `If-Match` rejection into `ctx`, reusing any existing keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_if_match_reject(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_IF_MATCH_REJECT {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_IF_MATCH_REJECT)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(state) = any_mut.downcast_mut::<IfMatchRejectSlot>()
        {
            state.rejected = true;
            return;
        }
        *slot = Arc::new(IfMatchRejectSlot { rejected: true });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MAP_KEY_IF_MATCH_REJECT.to_owned(),
        Arc::new(IfMatchRejectSlot { rejected: true }),
    );
}

/// Consumes any staged `If-Match` rejection from `ctx` without removing or reallocating the keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` staged a `412 Precondition Failed` rejection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_if_match_reject(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_IF_MATCH_REJECT {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_MAP_KEY_IF_MATCH_REJECT)
    };
    if let Some(slot) = existing_slot
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(state) = any_mut.downcast_mut::<IfMatchRejectSlot>()
        && state.rejected
    {
        state.rejected = false;
        return true;
    }
    false
}

/// Reports whether `status` carries no body (`1xx`, `204`, `304`).
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` when bodyless.
#[inline(always)]
pub(crate) fn status_has_no_body(status: usize) -> bool {
    (100..200).contains(&status) || status == 204 || status == 304
}

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < plen {
        return false;
    }
    if bytes.len() > plen && bytes[plen] != b'/' {
        return false;
    }
    if bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &bytes[..plen] == pb
}
