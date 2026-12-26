use super::*;

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Delimiter byte to locate.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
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
        }
        for (offset, &byte) in bytes[idx..].iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
        for (offset, &byte) in bytes[idx..].iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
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
        let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
        let vspace: __m128i = _mm_set1_epi8(0x20);
        let vdel: __m128i = _mm_set1_epi8(0x7F);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_quote: __m128i = _mm_cmpeq_epi8(chunk, vquote);
            let is_nonneg: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(-1));
            let is_le_space: __m128i = _mm_and_si128(
                is_nonneg,
                _mm_or_si128(_mm_cmplt_epi8(chunk, vspace), _mm_cmpeq_epi8(chunk, vspace)),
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
#[inline]
pub(crate) fn matches_if_none_match_fast(request: &Request, current_etag: &str) -> bool {
    let values: &VecDeque<String> = match request.get_headers().get(IF_NONE_MATCH) {
        Some(values) => values,
        None => return false,
    };
    let current: &[u8] = match parse_entity_tag_opaque(current_etag.as_bytes()) {
        Some((opaque, [])) => opaque,
        _ => return false,
    };
    if values.len() == 1 {
        let trimmed: &[u8] = trim_ows(values[0].as_bytes());
        if trimmed == [BYTE_ASTERISK] || trimmed == current {
            return true;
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

/// Formats `digest` as a stack-allocated quoted strong ETag (`"<16 hex>"`).
///
/// # Arguments
///
/// - `u64` - 64-bit entity digest.
///
/// # Returns
///
/// - `[u8; 18]` - ASCII strong ETag bytes.
#[inline(always)]
pub(crate) fn format_strong_etag_stack(digest: u64) -> [u8; 18] {
    let mut out: MaybeUninit<[u8; 18]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    let bytes: [u8; 8] = digest.to_be_bytes();
    unsafe {
        ptr.write(BYTE_QUOTE);
        for (i, &byte) in bytes.iter().enumerate() {
            let pair: usize = (byte as usize) * 2;
            ptr.add(1 + i * 2).write(HEX_PAIR_LUT[pair]);
            ptr.add(2 + i * 2).write(HEX_PAIR_LUT[pair + 1]);
        }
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
#[inline(always)]
pub(crate) fn format_weak_etag_stack(digest: u64) -> [u8; 20] {
    let mut out: MaybeUninit<[u8; 20]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    let bytes: [u8; 8] = digest.to_be_bytes();
    unsafe {
        ptr.write(WEAK_PREFIX_BYTES[0]);
        ptr.add(1).write(WEAK_PREFIX_BYTES[1]);
        ptr.add(2).write(BYTE_QUOTE);
        for (i, &byte) in bytes.iter().enumerate() {
            let pair: usize = (byte as usize) * 2;
            ptr.add(3 + i * 2).write(HEX_PAIR_LUT[pair]);
            ptr.add(4 + i * 2).write(HEX_PAIR_LUT[pair + 1]);
        }
        ptr.add(19).write(BYTE_QUOTE);
        out.assume_init()
    }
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
    if prefix == ROOT_SLASH {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
}
