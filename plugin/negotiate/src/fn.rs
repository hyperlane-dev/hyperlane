use super::*;

/// Reads a little-endian `u32` from `slice` starting at `offset`.
///
/// # Arguments
///
/// - `&[u8]` - Source byte slice with at least `offset + 4` bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u32` - Decoded little-endian 32-bit word.
#[inline(always)]
fn read_le_u32(slice: &[u8], offset: usize) -> u32 {
    let mut bytes: [u8; 4] = [0u8; 4];
    bytes.copy_from_slice(&slice[offset..offset + 4]);
    u32::from_le_bytes(bytes)
}

/// Applies the XXH64 avalanche finalizer used for 0..=3 byte XXH3 inputs.
///
/// # Arguments
///
/// - `u64` - Input 64-bit word.
///
/// # Returns
///
/// - `u64` - Finalized 64-bit digest.
#[inline(always)]
fn xxh64_avalanche(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(XXH3_PRIME64_2);
    h ^= h >> 29;
    h = h.wrapping_mul(XXH3_PRIME64_3);
    h ^ (h >> 32)
}

/// Applies the XXH3 `rrmxmx` avalanche finalizer used for 4..=8 byte inputs.
///
/// # Arguments
///
/// - `u64` - Input 64-bit word.
/// - `u64` - Input length in bytes.
///
/// # Returns
///
/// - `u64` - Finalized 64-bit digest.
#[inline(always)]
fn xxh3_rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^ (h >> 28)
}

/// Computes the exact 64-bit XXH3 digest of `data` without heap allocation or streaming-state initialization.
///
/// # Arguments
///
/// - `&[u8]` - Input payload bytes.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest matching `XxHash3_64`.
#[inline]
pub(crate) fn xxhash3_64_oneshot(data: &[u8]) -> u64 {
    let len: usize = data.len();
    if len <= 16 {
        if len > 8 {
            let bitflip1: u64 =
                read_le_u64(&XXH3_DEFAULT_SECRET, 24) ^ read_le_u64(&XXH3_DEFAULT_SECRET, 32);
            let bitflip2: u64 =
                read_le_u64(&XXH3_DEFAULT_SECRET, 40) ^ read_le_u64(&XXH3_DEFAULT_SECRET, 48);
            let input_lo: u64 = read_le_u64(data, 0) ^ bitflip1;
            let input_hi: u64 = read_le_u64(data, len - 8) ^ bitflip2;
            let acc: u64 = (len as u64)
                .wrapping_add(input_lo.swap_bytes())
                .wrapping_add(input_hi)
                .wrapping_add(xxh3_mul128_fold64(input_lo, input_hi));
            return xxh3_avalanche(acc);
        }
        if len >= 4 {
            let input1: u32 = read_le_u32(data, 0);
            let input2: u32 = read_le_u32(data, len - 4);
            let bitflip: u64 =
                read_le_u64(&XXH3_DEFAULT_SECRET, 8) ^ read_le_u64(&XXH3_DEFAULT_SECRET, 16);
            let input64: u64 = u64::from(input2).wrapping_add(u64::from(input1) << 32);
            return xxh3_rrmxmx(input64 ^ bitflip, len as u64);
        }
        if len > 0 {
            let c1: u32 = u32::from(data[0]);
            let c2: u32 = u32::from(data[len >> 1]);
            let c3: u32 = u32::from(data[len - 1]);
            let combined: u32 = (c1 << 16) | (c2 << 24) | c3 | ((len as u32) << 8);
            let bitflip: u64 = u64::from(
                read_le_u32(&XXH3_DEFAULT_SECRET, 0) ^ read_le_u32(&XXH3_DEFAULT_SECRET, 4),
            );
            return xxh64_avalanche(u64::from(combined) ^ bitflip);
        }
        let bitflip: u64 =
            read_le_u64(&XXH3_DEFAULT_SECRET, 56) ^ read_le_u64(&XXH3_DEFAULT_SECRET, 64);
        return xxh64_avalanche(bitflip);
    }
    if len <= XXH3_SHORT_LIMIT {
        let mut acc: u64 = (len as u64).wrapping_mul(XXH3_PRIME64_1);
        if len > 32 {
            if len > 64 {
                if len > 96 {
                    acc = acc.wrapping_add(xxh3_mix16b(&data[48..], &XXH3_DEFAULT_SECRET[96..]));
                    acc = acc
                        .wrapping_add(xxh3_mix16b(&data[len - 64..], &XXH3_DEFAULT_SECRET[112..]));
                }
                acc = acc.wrapping_add(xxh3_mix16b(&data[32..], &XXH3_DEFAULT_SECRET[64..]));
                acc = acc.wrapping_add(xxh3_mix16b(&data[len - 48..], &XXH3_DEFAULT_SECRET[80..]));
            }
            acc = acc.wrapping_add(xxh3_mix16b(&data[16..], &XXH3_DEFAULT_SECRET[32..]));
            acc = acc.wrapping_add(xxh3_mix16b(&data[len - 32..], &XXH3_DEFAULT_SECRET[48..]));
        }
        acc = acc.wrapping_add(xxh3_mix16b(data, &XXH3_DEFAULT_SECRET));
        acc = acc.wrapping_add(xxh3_mix16b(&data[len - 16..], &XXH3_DEFAULT_SECRET[16..]));
        return xxh3_avalanche(acc);
    }
    if len <= XXH3_MID_LIMIT {
        let mut acc: u64 = (len as u64).wrapping_mul(XXH3_PRIME64_1);
        let nb_rounds: usize = len / 16;
        let mut i: usize = 0;
        while i < 8 {
            acc = acc.wrapping_add(xxh3_mix16b(&data[i * 16..], &XXH3_DEFAULT_SECRET[i * 16..]));
            i += 1;
        }
        acc = xxh3_avalanche(acc);
        let mut j: usize = 8;
        while j < nb_rounds {
            acc = acc.wrapping_add(xxh3_mix16b(
                &data[j * 16..],
                &XXH3_DEFAULT_SECRET[(j - 8) * 16 + 3..],
            ));
            j += 1;
        }
        acc = acc.wrapping_add(xxh3_mix16b(&data[len - 16..], &XXH3_DEFAULT_SECRET[119..]));
        return xxh3_avalanche(acc);
    }
    xxh3_hash_long(data)
}

/// Borrows the values of a lowercased request header using length-prechecked linear scan on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased target header key.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Matching header values, if present.
#[inline(always)]
pub(crate) fn request_header_get_fast<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_HEADER_LEN_LIMIT {
        let kb: &[u8] = lower_key.as_bytes();
        let key_len: usize = kb.len();
        for (k, vals) in headers.iter() {
            if k.len() == key_len && k.as_bytes() == kb {
                return Some(vals);
            }
        }
        return None;
    }
    headers.get(lower_key)
}

/// Checks whether a status carries no body a content coding could apply to.
///
/// # Arguments
///
/// - `usize` - The status code of the response.
///
/// # Returns
///
/// - `bool` - Whether the status is bodyless.
#[inline(always)]
pub(crate) fn has_no_body(status_code: usize) -> bool {
    matches!(status_code, 100..=199)
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code()
}

/// Inspects all response headers in a single length-dispatched pass to decide compression eligibility and `Vary` action.
///
/// # Arguments
///
/// - `&Response` - The outgoing response to inspect.
///
/// # Returns
///
/// - `u8` - One of `COMPRESS_STATE_SKIP`, `COMPRESS_STATE_SET_VARY`, `COMPRESS_STATE_ADD_VARY`, or `COMPRESS_STATE_VARY_OK`.
#[inline]
pub(crate) fn inspect_response_for_compress(response: &Response) -> u8 {
    let headers: &ResponseHeaders = response.get_headers();
    if headers.is_empty() {
        return COMPRESS_STATE_SET_VARY;
    }
    let mut has_vary: bool = false;
    let mut vary_declared: bool = false;
    for (key, values) in headers {
        match key.len() {
            len if len == CONTENT_ENCODING.len() && key.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                return COMPRESS_STATE_SKIP;
            }
            len if len == CACHE_CONTROL.len() && key.eq_ignore_ascii_case(CACHE_CONTROL) => {
                if values.iter().any(|value: &String| {
                    value.len() >= CACHE_CONTROL_NO_TRANSFORM.len()
                        && value.split(COMMA).any(|directive: &str| {
                            directive
                                .trim()
                                .eq_ignore_ascii_case(CACHE_CONTROL_NO_TRANSFORM)
                        })
                }) {
                    return COMPRESS_STATE_SKIP;
                }
            }
            len if len == CONTENT_TYPE.len() && key.eq_ignore_ascii_case(CONTENT_TYPE) => {
                if values.iter().any(|value: &String| {
                    let trimmed: &str = trim_http_ows(value);
                    trimmed.len() >= TEXT_EVENT_STREAM.len()
                        && (trimmed.as_bytes()[0] | 0x20) == b't'
                        && trimmed
                            .split(MEDIA_TYPE_PARAM_DELIMITER)
                            .next()
                            .is_some_and(|media: &str| {
                                media.trim().eq_ignore_ascii_case(TEXT_EVENT_STREAM)
                            })
                }) {
                    return COMPRESS_STATE_SKIP;
                }
            }
            len if len == VARY.len() && key.eq_ignore_ascii_case(VARY) => {
                has_vary = true;
                if !vary_declared
                    && values.iter().any(|value: &String| {
                        if find_byte_simd(value.as_bytes(), BYTE_COMMA).is_none() {
                            let trimmed: &str = trim_http_ows(value);
                            return trimmed.eq_ignore_ascii_case(VARY_ACCEPT_ENCODING)
                                || trimmed == VARY_WILDCARD;
                        }
                        value.split(COMMA).any(|token: &str| {
                            let trimmed: &str = token.trim();
                            trimmed.eq_ignore_ascii_case(VARY_ACCEPT_ENCODING)
                                || trimmed == VARY_WILDCARD
                        })
                    })
                {
                    vary_declared = true;
                }
            }
            _ => {}
        }
    }
    if vary_declared {
        COMPRESS_STATE_VARY_OK
    } else if has_vary {
        COMPRESS_STATE_ADD_VARY
    } else {
        COMPRESS_STATE_SET_VARY
    }
}

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut idx: usize = 0;
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "neon")]
    #[cfg(target_endian = "little")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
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
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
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
    if idx + 8 <= len {
        let broadcast: u64 = u64::from(needle) * SWAR_ONES;
        let ptr: *const u8 = bytes.as_ptr();
        while idx + 8 <= len {
            let word: u64 = unsafe { read_unaligned(ptr.add(idx).cast::<u64>()) };
            let xored: u64 = word ^ broadcast;
            let hit: u64 = xored.wrapping_sub(SWAR_ONES) & !xored & SWAR_HIGH_BITS;
            if hit != 0 {
                #[cfg(target_endian = "little")]
                let off: usize = (hit.trailing_zeros() as usize) >> 3;
                #[cfg(not(target_endian = "little"))]
                let off: usize = (hit.leading_zeros() as usize) >> 3;
                return Some(idx + off);
            }
            idx += 8;
        }
    }
    for (offset, &byte) in bytes[idx..].iter().enumerate() {
        if byte == needle {
            return Some(idx + offset);
        }
    }
    None
}

/// Scans a semicolon-free `Accept-Encoding` token list and updates `best` in place using SIMD `,` scanning.
///
/// # Arguments
///
/// - `&str` - Semicolon-free `Accept-Encoding` header value.
/// - `&mut Option<Compress>` - Running best supported content coding.
///
/// # Returns
///
/// - `bool` - `true` when highest-priority `Compress::Br` was matched and scanning can stop immediately.
#[inline(always)]
pub(crate) fn scan_accept_encoding_tokens(value: &str, best: &mut Option<Compress>) -> bool {
    let mut rest: &[u8] = value.as_bytes();
    loop {
        let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &str = trim_http_ows(unsafe { from_utf8_unchecked(part) });
        let tb: &[u8] = trimmed.as_bytes();
        match tb.len() {
            1 if tb[0] == BYTE_STAR => {
                *best = Some(Compress::Br);
                return true;
            }
            2 if (tb[0] | 0x20) == b'b' && (tb[1] | 0x20) == b'r' => {
                *best = Some(Compress::Br);
                return true;
            }
            4 if (unsafe { read_unaligned(tb.as_ptr().cast::<u32>()) } | SWAR_LOWER_MASK)
                == SWAR_GZIP_LOWER =>
            {
                *best = Some(Compress::Gzip);
            }
            6 if trimmed.eq_ignore_ascii_case(CODING_X_GZIP) => {
                *best = Some(Compress::Gzip);
            }
            7 if best.is_none() && trimmed.eq_ignore_ascii_case(CODING_DEFLATE) => {
                *best = Some(Compress::Deflate);
            }
            _ => {}
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    false
}

/// Fast-path `Accept-Encoding` parser that avoids quality-value float parsing when no `;` is present.
///
/// # Arguments
///
/// - `&str` - Raw `Accept-Encoding` header value.
///
/// # Returns
///
/// - `Option<Compress>` - Best supported content coding, or `None`.
#[inline]
pub(crate) fn parse_accept_encoding_fast(value: &str) -> Option<Compress> {
    let trimmed: &str = trim_http_ows(value);
    match trimmed.len() {
        1 if trimmed.as_bytes()[0] == BYTE_STAR => return Some(Compress::Br),
        2 if trimmed.eq_ignore_ascii_case(CODING_BR) => return Some(Compress::Br),
        4 if trimmed.eq_ignore_ascii_case(CODING_GZIP) => return Some(Compress::Gzip),
        7 if trimmed.eq_ignore_ascii_case(CODING_DEFLATE) => return Some(Compress::Deflate),
        8 if trimmed == COMMON_AE_GZIP_BR || trimmed == COMMON_AE_BR_GZIP => {
            return Some(Compress::Br);
        }
        8 if trimmed == COMMON_AE_IDENTITY => return None,
        13 if trimmed == COMMON_AE_GZIP_DEFLATE => return Some(Compress::Gzip),
        17 if trimmed == COMMON_AE_GZIP_DEFLATE_BR || trimmed == COMMON_AE_BR_GZIP_DEFLATE => {
            return Some(Compress::Br);
        }
        23 if trimmed == COMMON_AE_GZIP_DEFLATE_BR_ZSTD => return Some(Compress::Br),
        _ => {}
    }
    if find_byte_simd(trimmed.as_bytes(), BYTE_SEMICOLON).is_some() {
        return Compress::from_accept_encoding(trimmed);
    }
    let mut best: Option<Compress> = None;
    let _: bool = scan_accept_encoding_tokens(trimmed, &mut best);
    best
}

/// Parses a list of `Accept-Encoding` values directly without copying when no quality-value parameters are present.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Values stored under the `accept-encoding` key.
///
/// # Returns
///
/// - `Option<Compress>` - Best supported content coding, or `None`.
#[inline]
pub(crate) fn parse_accept_encoding_values(values: &VecDeque<String>) -> Option<Compress> {
    if values.len() == 1 {
        return values
            .front()
            .and_then(|val: &String| parse_accept_encoding_fast(val));
    }
    if values.is_empty() {
        return None;
    }
    if !values
        .iter()
        .any(|val: &String| find_byte_simd(val.as_bytes(), BYTE_SEMICOLON).is_some())
    {
        let mut best: Option<Compress> = None;
        for val in values {
            if scan_accept_encoding_tokens(val, &mut best) {
                return best;
            }
        }
        return best;
    }
    let mut stack_buf: [MaybeUninit<u8>; STACK_ACCEPT_ENCODING_CAP] =
        [MaybeUninit::uninit(); STACK_ACCEPT_ENCODING_CAP];
    let mut pos: usize = 0;
    let mut fits: bool = true;
    for (idx, value) in values.iter().enumerate() {
        let need: usize = value.len() + usize::from(idx > 0);
        if pos + need > STACK_ACCEPT_ENCODING_CAP {
            fits = false;
            break;
        }
        if idx > 0 {
            stack_buf[pos].write(BYTE_COMMA);
            pos += 1;
        }
        for &byte in value.as_bytes() {
            stack_buf[pos].write(byte);
            pos += 1;
        }
    }
    if fits {
        let joined: &str =
            unsafe { from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), pos)) };
        return Compress::from_accept_encoding(joined);
    }
    let total_len: usize = values
        .iter()
        .map(|val: &String| val.len())
        .sum::<usize>()
        .saturating_add(values.len());
    let mut joined: String = String::with_capacity(total_len);
    for (idx, value) in values.iter().enumerate() {
        if idx > 0 {
            joined.push_str(COMMA);
        }
        joined.push_str(value);
    }
    Compress::from_accept_encoding(&joined)
}

/// Reports whether `bytes` is a syntactically valid strong RFC 9110 entity-tag (`"<etagc*>"`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate response entity-tag bytes.
///
/// # Returns
///
/// - `bool` - `true` iff `bytes` matches `parse_entity_tag` as a complete strong entity-tag.
#[inline(always)]
pub(crate) fn is_valid_strong_etag(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len < 2 || bytes[0] != BYTE_QUOTE || bytes[len - 1] != BYTE_QUOTE {
        return false;
    }
    let inner: &[u8] = &bytes[1..len - 1];
    let inner_len: usize = inner.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "neon")]
    #[cfg(target_endian = "little")]
    unsafe {
        let ptr: *const u8 = inner.as_ptr();
        let v_quote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
        let v_ctl: uint8x16_t = vdupq_n_u8(BYTE_CTL_LIMIT);
        let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
        while idx + 16 <= inner_len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let bad: uint8x16_t = vorrq_u8(
                vceqq_u8(chunk, v_quote),
                vorrq_u8(vcleq_u8(chunk, v_ctl), vceqq_u8(chunk, v_del)),
            );
            if vmaxvq_u8(bad) != 0 {
                return false;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = inner.as_ptr();
        let v_quote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
        let v_ctl: __m128i = _mm_set1_epi8(BYTE_CTL_LIMIT as i8);
        let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
        let v_neg1: __m128i = _mm_set1_epi8(-1);
        while idx + 16 <= inner_len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let nonneg: __m128i = _mm_cmpgt_epi8(chunk, v_neg1);
            let le_ctl: __m128i = _mm_and_si128(
                nonneg,
                _mm_or_si128(_mm_cmplt_epi8(chunk, v_ctl), _mm_cmpeq_epi8(chunk, v_ctl)),
            );
            let bad: __m128i = _mm_or_si128(
                _mm_cmpeq_epi8(chunk, v_quote),
                _mm_or_si128(le_ctl, _mm_cmpeq_epi8(chunk, v_del)),
            );
            if _mm_movemask_epi8(bad) != 0 {
                return false;
            }
            idx += 16;
        }
    }
    for &byte in &inner[idx..] {
        if byte == BYTE_QUOTE || byte <= BYTE_CTL_LIMIT || byte == BYTE_DEL {
            return false;
        }
    }
    true
}

/// Trims leading and trailing HTTP optional whitespace (`SP` / `HTAB`) from `value`.
///
/// # Arguments
///
/// - `&str` - Raw header field value.
///
/// # Returns
///
/// - `&str` - Subslice stripped of HTTP optional whitespace only.
#[inline(always)]
fn trim_http_ows(value: &str) -> &str {
    let bytes: &[u8] = value.as_bytes();
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &value[start..end]
}

/// Evaluates `If-None-Match` against a pre-validated strong `etag` without re-probing headers.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Values stored under the `if-none-match` request header.
/// - `&Request` - Incoming HTTP request for multi-value or weak-tag fallback.
/// - `&str` - Pre-validated strong quoted entity-tag.
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` matches `etag`.
#[inline]
pub(crate) fn matches_if_none_match_known_strong(
    values: &VecDeque<String>,
    request: &Request,
    etag: &str,
) -> bool {
    if values.len() == 1 {
        let raw: &str = values[0].as_str();
        if raw == etag {
            return true;
        }
        let trimmed: &str = trim_http_ows(raw);
        if trimmed == VARY_WILDCARD || trimmed == etag {
            return true;
        }
        let bytes: &[u8] = trimmed.as_bytes();
        if bytes.len() >= 2
            && bytes[0] == BYTE_QUOTE
            && bytes[bytes.len() - 1] == BYTE_QUOTE
            && find_byte_simd(bytes, BYTE_COMMA).is_none()
        {
            return false;
        }
    }
    request.matches_if_none_match(etag)
}

/// Evaluates `If-None-Match` against `etag` using an already-resolved `If-None-Match` header value list.
///
/// # Arguments
///
/// - `&VecDeque<String>` - Pre-resolved values stored under the `if-none-match` request header.
/// - `&Request` - Incoming HTTP request for fallback validation.
/// - `&str` - Candidate response entity-tag.
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` matches `etag`.
#[inline]
pub(crate) fn matches_if_none_match_with_values(
    values: &VecDeque<String>,
    request: &Request,
    etag: &str,
) -> bool {
    if is_valid_strong_etag(etag.as_bytes()) {
        return matches_if_none_match_known_strong(values, request, etag);
    }
    request.matches_if_none_match(etag)
}

/// Evaluates `If-None-Match` against `etag` with an `O(1)` missing-header exit and zero-alloc exact match.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Candidate response entity-tag.
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` matches `etag`.
#[cfg(test)]
#[inline]
pub(crate) fn matches_if_none_match_fast(request: &Request, etag: &str) -> bool {
    let Some(values) = request_header_get_fast(request.get_headers(), IF_NONE_MATCH) else {
        return false;
    };
    matches_if_none_match_with_values(values, request, etag)
}

/// Reads a little-endian `u64` from `slice` starting at `offset`.
///
/// # Arguments
///
/// - `&[u8]` - Source byte slice with at least `offset + 8` bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u64` - Decoded little-endian 64-bit word.
#[inline(always)]
fn read_le_u64(slice: &[u8], offset: usize) -> u64 {
    let mut bytes: [u8; 8] = [0u8; 8];
    bytes.copy_from_slice(&slice[offset..offset + 8]);
    u64::from_le_bytes(bytes)
}

/// Computes the 128-bit product of `lhs` and `rhs` folded by XOR into 64 bits.
///
/// # Arguments
///
/// - `u64` - First 64-bit factor.
/// - `u64` - Second 64-bit factor.
///
/// # Returns
///
/// - `u64` - Folded 64-bit product.
#[inline(always)]
fn xxh3_mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let prod: u128 = (lhs as u128).wrapping_mul(rhs as u128);
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// Applies the XXH3 64-bit finalization avalanche to `h`.
///
/// # Arguments
///
/// - `u64` - Input 64-bit accumulator.
///
/// # Returns
///
/// - `u64` - Avalanched 64-bit digest.
#[inline(always)]
fn xxh3_avalanche(mut h: u64) -> u64 {
    h ^= h >> 37;
    h = h.wrapping_mul(XXH3_PRIME_MX1);
    h ^ (h >> 32)
}

/// Mixes a 16-byte input chunk against a 16-byte secret window per XXH3.
///
/// # Arguments
///
/// - `&[u8]` - Input slice of at least 16 bytes.
/// - `&[u8]` - Secret slice of at least 16 bytes.
///
/// # Returns
///
/// - `u64` - Folded 64-bit mix output.
#[inline(always)]
fn xxh3_mix16b(input: &[u8], secret: &[u8]) -> u64 {
    let lo: u64 = read_le_u64(input, 0) ^ read_le_u64(secret, 0);
    let hi: u64 = read_le_u64(input, 8) ^ read_le_u64(secret, 8);
    xxh3_mul128_fold64(lo, hi)
}

/// Accumulates one 128-bit lane pair of an XXH3 64-byte stripe using ARM64 NEON intrinsics.
///
/// # Arguments
///
/// - `uint64x2_t` - Current two-lane 64-bit accumulator.
/// - `*const u8` - Pointer to 16 input bytes.
/// - `*const u8` - Pointer to 16 secret bytes.
///
/// # Returns
///
/// - `uint64x2_t` - Updated two-lane 64-bit accumulator.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "neon")]
#[cfg(target_endian = "little")]
#[inline(always)]
unsafe fn xxh3_neon_acc_pair(
    acc: uint64x2_t,
    stripe_ptr: *const u8,
    secret_ptr: *const u8,
) -> uint64x2_t {
    unsafe {
        let data_vec: uint64x2_t = vreinterpretq_u64_u8(vld1q_u8(stripe_ptr));
        let key_vec: uint64x2_t = vreinterpretq_u64_u8(vld1q_u8(secret_ptr));
        let data_key: uint32x4_t = vreinterpretq_u32_u64(veorq_u64(data_vec, key_vec));
        let data_key_lo: uint32x2_t = vmovn_u64(vreinterpretq_u64_u32(data_key));
        let data_key_hi: uint32x2_t = vshrn_n_u64::<32>(vreinterpretq_u64_u32(data_key));
        let data_swap: uint64x2_t = vextq_u64::<1>(data_vec, data_vec);
        let sum: uint64x2_t = vaddq_u64(acc, data_swap);
        vmlal_u32(sum, data_key_lo, data_key_hi)
    }
}

/// Scrambles one 128-bit lane pair of an XXH3 accumulator using ARM64 NEON intrinsics.
///
/// # Arguments
///
/// - `uint64x2_t` - Two-lane 64-bit accumulator.
/// - `*const u8` - Pointer to 16 secret tail bytes.
/// - `uint32x2_t` - Broadcast `XXH3_PRIME32_1` lane vector.
///
/// # Returns
///
/// - `uint64x2_t` - Scrambled two-lane 64-bit accumulator.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "neon")]
#[cfg(target_endian = "little")]
#[inline(always)]
unsafe fn xxh3_neon_scramble_pair(
    acc: uint64x2_t,
    secret_ptr: *const u8,
    prime: uint32x2_t,
) -> uint64x2_t {
    unsafe {
        let key_vec: uint64x2_t = vreinterpretq_u64_u8(vld1q_u8(secret_ptr));
        let mixed: uint64x2_t = veorq_u64(veorq_u64(acc, vshrq_n_u64::<47>(acc)), key_vec);
        let lo: uint32x2_t = vmovn_u64(mixed);
        let hi: uint32x2_t = vshrn_n_u64::<32>(mixed);
        let prod_hi: uint64x2_t = vshlq_n_u64::<32>(vmull_u32(hi, prime));
        vmlal_u32(prod_hi, lo, prime)
    }
}

/// Computes the exact 64-bit XXH3 digest for inputs longer than 240 bytes using register-resident ARM64 NEON.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "neon")]
#[cfg(target_endian = "little")]
#[inline(never)]
fn xxh3_hash_long_neon(data: &[u8]) -> u64 {
    let len: usize = data.len();
    let mut acc: [u64; 8] = XXH3_INIT_ACC;
    unsafe {
        let mut a0: uint64x2_t = vld1q_u64(acc.as_ptr());
        let mut a1: uint64x2_t = vld1q_u64(acc.as_ptr().add(2));
        let mut a2: uint64x2_t = vld1q_u64(acc.as_ptr().add(4));
        let mut a3: uint64x2_t = vld1q_u64(acc.as_ptr().add(6));
        let prime: uint32x2_t = vdup_n_u32(XXH3_PRIME32_1 as u32);
        let secret_ptr: *const u8 = XXH3_DEFAULT_SECRET.as_ptr();
        let data_ptr: *const u8 = data.as_ptr();
        let nb_blocks: usize = (len - 1) / 1024;
        let mut n: usize = 0;
        while n < nb_blocks {
            let block_ptr: *const u8 = data_ptr.add(n * 1024);
            let mut s: usize = 0;
            while s < 16 {
                let sp: *const u8 = block_ptr.add(s * 64);
                let kp: *const u8 = secret_ptr.add(s * 8);
                a0 = xxh3_neon_acc_pair(a0, sp, kp);
                a1 = xxh3_neon_acc_pair(a1, sp.add(16), kp.add(16));
                a2 = xxh3_neon_acc_pair(a2, sp.add(32), kp.add(32));
                a3 = xxh3_neon_acc_pair(a3, sp.add(48), kp.add(48));
                s += 1;
            }
            let tail_kp: *const u8 = secret_ptr.add(128);
            a0 = xxh3_neon_scramble_pair(a0, tail_kp, prime);
            a1 = xxh3_neon_scramble_pair(a1, tail_kp.add(16), prime);
            a2 = xxh3_neon_scramble_pair(a2, tail_kp.add(32), prime);
            a3 = xxh3_neon_scramble_pair(a3, tail_kp.add(48), prime);
            n += 1;
        }
        let last_block_start: usize = nb_blocks * 1024;
        let nb_stripes: usize = ((len - 1) - last_block_start) / 64;
        let mut s: usize = 0;
        while s < nb_stripes {
            let sp: *const u8 = data_ptr.add(last_block_start + s * 64);
            let kp: *const u8 = secret_ptr.add(s * 8);
            a0 = xxh3_neon_acc_pair(a0, sp, kp);
            a1 = xxh3_neon_acc_pair(a1, sp.add(16), kp.add(16));
            a2 = xxh3_neon_acc_pair(a2, sp.add(32), kp.add(32));
            a3 = xxh3_neon_acc_pair(a3, sp.add(48), kp.add(48));
            s += 1;
        }
        let last_sp: *const u8 = data_ptr.add(len - 64);
        let last_kp: *const u8 = secret_ptr.add(121);
        a0 = xxh3_neon_acc_pair(a0, last_sp, last_kp);
        a1 = xxh3_neon_acc_pair(a1, last_sp.add(16), last_kp.add(16));
        a2 = xxh3_neon_acc_pair(a2, last_sp.add(32), last_kp.add(32));
        a3 = xxh3_neon_acc_pair(a3, last_sp.add(48), last_kp.add(48));
        vst1q_u64(acc.as_mut_ptr(), a0);
        vst1q_u64(acc.as_mut_ptr().add(2), a1);
        vst1q_u64(acc.as_mut_ptr().add(4), a2);
        vst1q_u64(acc.as_mut_ptr().add(6), a3);
    }
    xxh3_merge_accs(&acc, (len as u64).wrapping_mul(XXH3_PRIME64_1))
}

/// Accumulates one 128-bit lane pair of an XXH3 64-byte stripe using x86_64 SSE2 intrinsics.
///
/// # Arguments
///
/// - `__m128i` - Current two-lane 64-bit accumulator.
/// - `*const u8` - Pointer to 16 input bytes.
/// - `*const u8` - Pointer to 16 secret bytes.
///
/// # Returns
///
/// - `__m128i` - Updated two-lane 64-bit accumulator.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn xxh3_sse2_acc_pair(
    acc: __m128i,
    stripe_ptr: *const u8,
    secret_ptr: *const u8,
) -> __m128i {
    unsafe {
        let data_vec: __m128i = _mm_loadu_si128(stripe_ptr.cast::<__m128i>());
        let key_vec: __m128i = _mm_loadu_si128(secret_ptr.cast::<__m128i>());
        let data_key: __m128i = _mm_xor_si128(data_vec, key_vec);
        let prod: __m128i = _mm_mul_epu32(data_key, _mm_srli_epi64(data_key, 32));
        let data_swap: __m128i = _mm_shuffle_epi32(data_vec, 0x4E);
        _mm_add_epi64(_mm_add_epi64(acc, data_swap), prod)
    }
}

/// Scrambles one 128-bit lane pair of an XXH3 accumulator using x86_64 SSE2 intrinsics.
///
/// # Arguments
///
/// - `__m128i` - Two-lane 64-bit accumulator.
/// - `*const u8` - Pointer to 16 secret tail bytes.
/// - `__m128i` - Broadcast `XXH3_PRIME32_1` lane vector.
///
/// # Returns
///
/// - `__m128i` - Scrambled two-lane 64-bit accumulator.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
unsafe fn xxh3_sse2_scramble_pair(acc: __m128i, secret_ptr: *const u8, prime: __m128i) -> __m128i {
    unsafe {
        let key_vec: __m128i = _mm_loadu_si128(secret_ptr.cast::<__m128i>());
        let mixed: __m128i = _mm_xor_si128(_mm_xor_si128(acc, _mm_srli_epi64(acc, 47)), key_vec);
        let prod_lo: __m128i = _mm_mul_epu32(mixed, prime);
        let prod_hi: __m128i = _mm_slli_epi64(_mm_mul_epu32(_mm_srli_epi64(mixed, 32), prime), 32);
        _mm_add_epi64(prod_lo, prod_hi)
    }
}

/// Computes the exact 64-bit XXH3 digest for inputs longer than 240 bytes using register-resident x86_64 SSE2.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(target_arch = "x86_64")]
#[inline(never)]
fn xxh3_hash_long_sse2(data: &[u8]) -> u64 {
    let len: usize = data.len();
    let mut acc: [u64; 8] = XXH3_INIT_ACC;
    unsafe {
        let mut a0: __m128i = _mm_loadu_si128(acc.as_ptr().cast::<__m128i>());
        let mut a1: __m128i = _mm_loadu_si128(acc.as_ptr().add(2).cast::<__m128i>());
        let mut a2: __m128i = _mm_loadu_si128(acc.as_ptr().add(4).cast::<__m128i>());
        let mut a3: __m128i = _mm_loadu_si128(acc.as_ptr().add(6).cast::<__m128i>());
        let prime: __m128i = _mm_set1_epi64x(XXH3_PRIME32_1 as i64);
        let secret_ptr: *const u8 = XXH3_DEFAULT_SECRET.as_ptr();
        let data_ptr: *const u8 = data.as_ptr();
        let nb_blocks: usize = (len - 1) / 1024;
        let mut n: usize = 0;
        while n < nb_blocks {
            let block_ptr: *const u8 = data_ptr.add(n * 1024);
            let mut s: usize = 0;
            while s < 16 {
                let sp: *const u8 = block_ptr.add(s * 64);
                let kp: *const u8 = secret_ptr.add(s * 8);
                a0 = xxh3_sse2_acc_pair(a0, sp, kp);
                a1 = xxh3_sse2_acc_pair(a1, sp.add(16), kp.add(16));
                a2 = xxh3_sse2_acc_pair(a2, sp.add(32), kp.add(32));
                a3 = xxh3_sse2_acc_pair(a3, sp.add(48), kp.add(48));
                s += 1;
            }
            let tail_kp: *const u8 = secret_ptr.add(128);
            a0 = xxh3_sse2_scramble_pair(a0, tail_kp, prime);
            a1 = xxh3_sse2_scramble_pair(a1, tail_kp.add(16), prime);
            a2 = xxh3_sse2_scramble_pair(a2, tail_kp.add(32), prime);
            a3 = xxh3_sse2_scramble_pair(a3, tail_kp.add(48), prime);
            n += 1;
        }
        let last_block_start: usize = nb_blocks * 1024;
        let nb_stripes: usize = ((len - 1) - last_block_start) / 64;
        let mut s: usize = 0;
        while s < nb_stripes {
            let sp: *const u8 = data_ptr.add(last_block_start + s * 64);
            let kp: *const u8 = secret_ptr.add(s * 8);
            a0 = xxh3_sse2_acc_pair(a0, sp, kp);
            a1 = xxh3_sse2_acc_pair(a1, sp.add(16), kp.add(16));
            a2 = xxh3_sse2_acc_pair(a2, sp.add(32), kp.add(32));
            a3 = xxh3_sse2_acc_pair(a3, sp.add(48), kp.add(48));
            s += 1;
        }
        let last_sp: *const u8 = data_ptr.add(len - 64);
        let last_kp: *const u8 = secret_ptr.add(121);
        a0 = xxh3_sse2_acc_pair(a0, last_sp, last_kp);
        a1 = xxh3_sse2_acc_pair(a1, last_sp.add(16), last_kp.add(16));
        a2 = xxh3_sse2_acc_pair(a2, last_sp.add(32), last_kp.add(32));
        a3 = xxh3_sse2_acc_pair(a3, last_sp.add(48), last_kp.add(48));
        _mm_storeu_si128(acc.as_mut_ptr().cast::<__m128i>(), a0);
        _mm_storeu_si128(acc.as_mut_ptr().add(2).cast::<__m128i>(), a1);
        _mm_storeu_si128(acc.as_mut_ptr().add(4).cast::<__m128i>(), a2);
        _mm_storeu_si128(acc.as_mut_ptr().add(6).cast::<__m128i>(), a3);
    }
    xxh3_merge_accs(&acc, (len as u64).wrapping_mul(XXH3_PRIME64_1))
}

/// Accumulates one 64-byte stripe into the 8-lane XXH3 accumulator vector using scalar arithmetic.
///
/// # Arguments
///
/// - `&mut [u64; 8]` - Eight 64-bit accumulators.
/// - `&[u8]` - 64-byte input stripe slice.
/// - `&[u8]` - 64-byte secret window slice.
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[cfg(not(target_arch = "x86_64"))]
#[inline(always)]
fn xxh3_accumulate_512_scalar(acc: &mut [u64; 8], stripe: &[u8], secret: &[u8]) {
    let (s_words, _): (&[[u8; 8]], &[u8]) = stripe[..64].as_chunks::<8>();
    let (k_words, _): (&[[u8; 8]], &[u8]) = secret[..64].as_chunks::<8>();
    let mut i: usize = 0;
    while i < 8 {
        let d: u64 = u64::from_le_bytes(s_words[i]);
        let k: u64 = d ^ u64::from_le_bytes(k_words[i]);
        acc[i ^ 1] = acc[i ^ 1].wrapping_add(d);
        acc[i] = acc[i].wrapping_add((k & 0xFFFF_FFFF).wrapping_mul(k >> 32));
        i += 1;
    }
}

/// Computes the exact 64-bit XXH3 digest for inputs longer than 240 bytes using scalar fallback.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn xxh3_hash_long_scalar(data: &[u8]) -> u64 {
    let len: usize = data.len();
    let mut acc: [u64; 8] = XXH3_INIT_ACC;
    let nb_blocks: usize = (len - 1) / 1024;
    let mut n: usize = 0;
    while n < nb_blocks {
        let block: &[u8] = &data[n * 1024..];
        let mut s: usize = 0;
        while s < 16 {
            xxh3_accumulate_512_scalar(&mut acc, &block[s * 64..], &XXH3_DEFAULT_SECRET[s * 8..]);
            s += 1;
        }
        let (k_words, _): (&[[u8; 8]], &[u8]) = XXH3_DEFAULT_SECRET[128..192].as_chunks::<8>();
        let mut i: usize = 0;
        while i < 8 {
            let v: u64 = (acc[i] ^ (acc[i] >> 47)) ^ u64::from_le_bytes(k_words[i]);
            acc[i] = v.wrapping_mul(XXH3_PRIME32_1);
            i += 1;
        }
        n += 1;
    }
    let last_block_start: usize = nb_blocks * 1024;
    let nb_stripes: usize = ((len - 1) - last_block_start) / 64;
    let mut s: usize = 0;
    while s < nb_stripes {
        xxh3_accumulate_512_scalar(
            &mut acc,
            &data[last_block_start + s * 64..],
            &XXH3_DEFAULT_SECRET[s * 8..],
        );
        s += 1;
    }
    xxh3_accumulate_512_scalar(&mut acc, &data[len - 64..], &XXH3_DEFAULT_SECRET[121..]);
    xxh3_merge_accs(&acc, (len as u64).wrapping_mul(XXH3_PRIME64_1))
}

/// Dispatches long-input XXH3 hashing to ARM64 NEON when available.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "neon")]
#[cfg(target_endian = "little")]
#[inline]
fn xxh3_hash_long(data: &[u8]) -> u64 {
    xxh3_hash_long_neon(data)
}

/// Dispatches long-input XXH3 hashing to x86_64 SSE2 when available.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(target_arch = "x86_64")]
#[inline]
fn xxh3_hash_long(data: &[u8]) -> u64 {
    xxh3_hash_long_sse2(data)
}

/// Dispatches long-input XXH3 hashing to scalar fallback when neither NEON nor x86_64 SSE2 is available.
///
/// # Arguments
///
/// - `&[u8]` - Input payload slice with `data.len() > 240`.
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest.
#[cfg(not(all(target_arch = "aarch64", target_feature = "neon")))]
#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn xxh3_hash_long(data: &[u8]) -> u64 {
    xxh3_hash_long_scalar(data)
}

/// Folds the 8-lane XXH3 accumulator vector into the final 64-bit digest.
///
/// # Arguments
///
/// - `&[u64; 8]` - Finalized 8-lane accumulators.
/// - `u64` - Initial merge accumulator (`len * PRIME64_1`).
///
/// # Returns
///
/// - `u64` - Avalanched 64-bit XXH3 digest.
#[inline(always)]
fn xxh3_merge_accs(acc: &[u64; 8], mut result: u64) -> u64 {
    let mut k: usize = 0;
    while k < 4 {
        let lo: u64 = acc[k * 2] ^ read_le_u64(&XXH3_DEFAULT_SECRET, 11 + k * 16);
        let hi: u64 = acc[k * 2 + 1] ^ read_le_u64(&XXH3_DEFAULT_SECRET, 11 + k * 16 + 8);
        result = result.wrapping_add(xxh3_mul128_fold64(lo, hi));
        k += 1;
    }
    xxh3_avalanche(result)
}
