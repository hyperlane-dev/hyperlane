use super::*;

/// Returns the current Unix timestamp in milliseconds via a monotonic 64-bit clock anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline(always)]
pub(crate) fn gateway_now_ms() -> u64 {
    let anchor: &GatewayClockAnchor = GATEWAY_CLOCK_ANCHOR.get_or_init(|| {
        let unix_ms: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| {
                dur.as_secs()
                    .wrapping_mul(MILLIS_PER_SECOND)
                    .wrapping_add(u64::from(dur.subsec_millis()))
            })
            .unwrap_or(0);
        GatewayClockAnchor {
            instant: Instant::now(),
            unix_ms,
        }
    });
    let elapsed: Duration = anchor.instant.elapsed();
    anchor
        .unix_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(MILLIS_PER_SECOND))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
}

/// Borrows the last value of a lowercased HTTP request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let headers: &'a RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = lower_key.as_bytes();
        let klen: usize = kb.len();
        for (k, values) in headers.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return values.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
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
            let eq: uint8x16_t = vceqq_u8(tail, vneedle);
            if vmaxvq_u8(eq) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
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
        return None;
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    bytes.iter().position(|b: &u8| *b == needle)
}

/// Extracts the first non-empty path segment after a leading `/` without allocating.
///
/// # Arguments
///
/// - `&str` - Incoming request path or normalized prefix.
///
/// # Returns
///
/// - `&str` - Leading segment slice, or `""` for root `"/"`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn first_path_segment(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    let start: usize = usize::from(!bytes.is_empty() && bytes[0] == ASCII_SLASH);
    let rest: &[u8] = &bytes[start..];
    if rest.is_empty() {
        return "";
    }
    let end: usize = match find_byte_simd(rest, ASCII_SLASH) {
        Some(pos) => pos,
        None => rest.len(),
    };
    &path[start..start + end]
}

/// Normalizes a route prefix so segment-boundary matching is canonical.
///
/// # Arguments
///
/// - `&str` - Raw route prefix.
///
/// # Returns
///
/// - `String` - Prefix beginning with `/` and without trailing `/` (except `"/"`).
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let with_slash: String = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    with_slash.trim_end_matches('/').to_owned()
}

/// Rewrites an incoming request path and query parameters directly onto `base_url` in one allocation.
///
/// # Arguments
///
/// - `&str` - Normalized upstream base URL (no trailing slash).
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Normalized matched prefix.
/// - `bool` - Whether to strip `prefix` from the forwarded path.
///
/// # Returns
///
/// - `String` - Complete upstream URL ready for `http-request`.
#[inline]
pub(crate) fn build_upstream_url_from_request(
    base_url: &str,
    req: &Request,
    prefix: &str,
    strip_prefix: bool,
) -> String {
    let path: &str = req.get_path();
    let forward_path: &str = if strip_prefix && prefix != "/" {
        let stripped: &str = path.strip_prefix(prefix).unwrap_or(path);
        if stripped.is_empty() { "/" } else { stripped }
    } else if path.is_empty() {
        "/"
    } else {
        path
    };
    let querys: &RequestQuerys = req.get_querys();
    if querys.is_empty() {
        let total: usize = base_url.len() + forward_path.len();
        let mut buf: Vec<u8> = Vec::with_capacity(total);
        // SAFETY: `buf` has exact capacity `total` and both inputs are valid UTF-8.
        unsafe {
            let dst: *mut u8 = buf.as_mut_ptr();
            copy_nonoverlapping(base_url.as_ptr(), dst, base_url.len());
            copy_nonoverlapping(
                forward_path.as_ptr(),
                dst.add(base_url.len()),
                forward_path.len(),
            );
            buf.set_len(total);
            return String::from_utf8_unchecked(buf);
        }
    }
    let mut query_len: usize = 0;
    for (k, vals) in querys {
        for v in vals {
            query_len += 1 + k.len() + if v.is_empty() { 0 } else { 1 + v.len() };
        }
    }
    let total: usize = base_url.len() + forward_path.len() + query_len;
    let mut buf: Vec<u8> = Vec::with_capacity(total);
    // SAFETY: `buf` has exact capacity `total` and every copied slice and ASCII delimiter is valid UTF-8.
    unsafe {
        let dst: *mut u8 = buf.as_mut_ptr();
        let mut pos: usize = 0;
        copy_nonoverlapping(base_url.as_ptr(), dst, base_url.len());
        pos += base_url.len();
        copy_nonoverlapping(forward_path.as_ptr(), dst.add(pos), forward_path.len());
        pos += forward_path.len();
        let mut first: bool = true;
        for (k, vals) in querys {
            for v in vals {
                dst.add(pos).write(if first {
                    ASCII_QUESTION
                } else {
                    ASCII_AMPERSAND
                });
                pos += 1;
                first = false;
                copy_nonoverlapping(k.as_ptr(), dst.add(pos), k.len());
                pos += k.len();
                if !v.is_empty() {
                    dst.add(pos).write(ASCII_EQUALS);
                    pos += 1;
                    copy_nonoverlapping(v.as_ptr(), dst.add(pos), v.len());
                    pos += v.len();
                }
            }
        }
        buf.set_len(pos);
        String::from_utf8_unchecked(buf)
    }
}

/// Inserts non-trivial lowercased `Connection` header tokens into `tokens` lazily.
///
/// # Arguments
///
/// - `&str` - Raw `Connection` header value.
/// - `&mut HashSet<String>` - Destination set receiving custom nominated header names.
#[inline]
pub(crate) fn collect_custom_connection_tokens(val: &str, tokens: &mut HashSet<String>) {
    let whole: &str = val.trim();
    if whole.is_empty()
        || whole.eq_ignore_ascii_case(KEEP_ALIVE)
        || whole.eq_ignore_ascii_case(HEADER_VALUE_CLOSE)
    {
        return;
    }
    let mut rest: &str = whole;
    loop {
        let (part, next_rest): (&str, &str) = match find_byte_simd(rest.as_bytes(), ASCII_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        let trimmed: &str = part.trim();
        if !trimmed.is_empty()
            && !trimmed.eq_ignore_ascii_case(KEEP_ALIVE)
            && !trimmed.eq_ignore_ascii_case(HEADER_VALUE_CLOSE)
        {
            if trimmed.as_bytes().iter().any(u8::is_ascii_uppercase) {
                tokens.insert(trimmed.to_ascii_lowercase());
            } else {
                tokens.insert(trimmed.to_owned());
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
}

/// Appends one IPv4 octet (`0..=255`) as ASCII decimal digits into `dst`, returning the updated cursor.
///
/// # Arguments
///
/// - `*mut u8` - Destination stack buffer pointer with at least 3 writable bytes from `pos`.
/// - `usize` - Current write offset.
/// - `u8` - Octet value.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline(always)]
pub(crate) unsafe fn write_ipv4_octet(dst: *mut u8, mut pos: usize, octet: u8) -> usize {
    unsafe {
        if octet >= 100 {
            dst.add(pos).write(ASCII_ZERO + (octet / 100));
            dst.add(pos + 1).write(ASCII_ZERO + ((octet / 10) % 10));
            dst.add(pos + 2).write(ASCII_ZERO + (octet % 10));
            pos += 3;
        } else if octet >= 10 {
            dst.add(pos).write(ASCII_ZERO + (octet / 10));
            dst.add(pos + 1).write(ASCII_ZERO + (octet % 10));
            pos += 2;
        } else {
            dst.add(pos).write(ASCII_ZERO + octet);
            pos += 1;
        }
    }
    pos
}

/// Extracts custom lowercased header names listed in incoming request `Connection` headers.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `HashSet<String>` - Custom nominated header names (empty without allocation on standard `keep-alive`/`close`).
#[inline]
pub(crate) fn extract_request_connection_tokens(req: &Request) -> HashSet<String> {
    let mut tokens: HashSet<String> = HashSet::new();
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return tokens;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let cb: &[u8] = CONNECTION.as_bytes();
        let clen: usize = cb.len();
        for (k, values) in headers.iter() {
            if k.len() == clen && k.as_bytes() == cb {
                for val in values {
                    collect_custom_connection_tokens(val, &mut tokens);
                }
                break;
            }
        }
        return tokens;
    }
    if let Some(values) = headers.get(CONNECTION) {
        for val in values {
            collect_custom_connection_tokens(val, &mut tokens);
        }
    }
    tokens
}

/// Extracts custom lowercased header names listed in upstream response `Connection` headers in `O(1)`.
///
/// # Arguments
///
/// - `&HashMapXxHash3_64<String, String>` - Upstream response headers (stored lowercased by `http-request`).
///
/// # Returns
///
/// - `HashSet<String>` - Custom nominated header names (empty without allocation on standard `keep-alive`/`close`).
#[inline]
pub(crate) fn extract_response_connection_tokens(
    headers: &HashMapXxHash3_64<String, String>,
) -> HashSet<String> {
    let mut tokens: HashSet<String> = HashSet::new();
    if let Some(val) = headers.get(CONNECTION) {
        collect_custom_connection_tokens(val, &mut tokens);
    }
    tokens
}
