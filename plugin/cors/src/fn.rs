use super::*;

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
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (key, values) in headers {
            if key.as_str() == lower_key {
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

/// Checks whether `haystack` ends with `suffix` using zero-allocation ASCII case-insensitive comparison.
///
/// # Arguments
///
/// - `&str` - Candidate string.
/// - `&str` - Expected suffix.
///
/// # Returns
///
/// - `bool` - `true` when `haystack` ends with `suffix` ignoring ASCII case.
#[inline(always)]
pub(crate) fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let h_bytes: &[u8] = haystack.as_bytes();
    let s_bytes: &[u8] = suffix.as_bytes();
    let h_len: usize = h_bytes.len();
    let s_len: usize = s_bytes.len();
    if h_len < s_len {
        return false;
    }
    h_bytes[h_len - s_len..].eq_ignore_ascii_case(s_bytes)
}

/// Extracts the lowercased scheme+host authority or host portion of an `Origin` URL for suffix checks.
///
/// # Arguments
///
/// - `&str` - Raw incoming `Origin` header value.
///
/// # Returns
///
/// - `&str` - Host slice without scheme or port, or empty when malformed.
#[inline]
pub(crate) fn extract_origin_host(origin: &str) -> &str {
    let trimmed: &str = origin.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    let rest: &[u8] = if let Some(after) = bytes.strip_prefix(SCHEME_HTTPS_PREFIX) {
        after
    } else if let Some(after) = bytes.strip_prefix(SCHEME_HTTP_PREFIX) {
        after
    } else {
        let Some(colon_pos) = find_byte_simd(bytes, BYTE_COLON) else {
            return "";
        };
        bytes[colon_pos + 1..].strip_prefix(b"//").unwrap_or(&[])
    };
    if rest.is_empty() {
        return "";
    }
    let auth_len: usize = find_byte_simd(rest, BYTE_SLASH).unwrap_or(rest.len());
    let auth_bytes: &[u8] = &rest[..auth_len];
    let host_bytes: &[u8] = if auth_bytes[0] == BYTE_LBRACKET {
        match find_byte_simd(auth_bytes, BYTE_RBRACKET) {
            Some(end) => &auth_bytes[..=end],
            None => return "",
        }
    } else {
        match find_byte_simd(auth_bytes, BYTE_COLON) {
            Some(port_colon) => &auth_bytes[..port_colon],
            None => auth_bytes,
        }
    };
    unsafe { from_utf8_unchecked(host_bytes) }
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 and 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[inline(always)]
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
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if hit != 0 {
            return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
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

/// Inserts or updates a response header in place on small maps to avoid SipHash and reallocation.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value to set.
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

/// Appends `token` to a response's `Vary` header if not already present (ASCII case-insensitive) using SIMD comma scanning.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Header token to add to `Vary`.
#[inline]
pub(crate) fn merge_vary_header(response: &mut Response, token: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let values_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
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
    if let Some(values) = values_opt
        && let Some(last) = values.back_mut()
    {
        let token_bytes: &[u8] = token.as_bytes();
        let mut rest: &[u8] = last.as_bytes();
        let mut already: bool = false;
        loop {
            let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, b',') {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            if part.trim_ascii().eq_ignore_ascii_case(token_bytes) {
                already = true;
                break;
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        if !already {
            last.reserve(COMMA_SPACE.len() + token.len());
            last.push_str(COMMA_SPACE);
            last.push_str(token);
        }
        return;
    }
    response.set_header(VARY, token);
}

/// Reports whether a request header token list contains any non-wildcard explicit header name.
///
/// # Arguments
///
/// - `&[String]` - Configured allowed headers.
///
/// # Returns
///
/// - `bool` - `true` when headers should be mirrored from `Access-Control-Request-Headers`.
pub(crate) fn should_mirror_request_headers(headers: &[String]) -> bool {
    headers.is_empty()
        || headers
            .iter()
            .any(|item: &String| item.trim() == CORS_WILDCARD)
}

/// Reports whether `bytes` contains any ASCII uppercase byte (`A..=Z`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII/UTF-8 byte slice.
///
/// # Returns
///
/// - `bool` - `true` when at least one byte is in `b'A'..=b'Z'`.
#[inline(always)]
pub(crate) fn has_ascii_uppercase_simd(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(ASCII_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(ASCII_UPPER_Z);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                if vmaxvq_u8(is_upper) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &b in &bytes[idx..] {
            if b.is_ascii_uppercase() {
                return true;
            }
        }
        false
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
            let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
                if _mm_movemask_epi8(is_upper) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &b in &bytes[idx..] {
            if b.is_ascii_uppercase() {
                return true;
            }
        }
        false
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        bytes.iter().any(|b: &u8| b.is_ascii_uppercase())
    }
}

/// Lowercases ASCII bytes from `bytes` into uninitialized destination memory `dst` using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Source UTF-8 byte slice.
/// - `*mut u8` - Destination buffer with capacity at least `bytes.len()`.
#[inline(always)]
pub(crate) unsafe fn lowercase_ascii_into_ptr(bytes: &[u8], dst: *mut u8) {
    let mut idx: usize = 0;
    let len: usize = bytes.len();
    let src: *const u8 = bytes.as_ptr();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let va: uint8x16_t = vdupq_n_u8(ASCII_UPPER_A);
        let vz: uint8x16_t = vdupq_n_u8(ASCII_UPPER_Z);
        let vbit: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(src.add(idx));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
            let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit));
            vst1q_u8(dst.add(idx), lowered);
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
        let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
        let vbit: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(src.add(idx).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
            let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, vbit));
            _mm_storeu_si128(dst.add(idx).cast::<__m128i>(), lowered);
            idx += 16;
        }
    }
    while idx < len {
        unsafe {
            *dst.add(idx) = (*src.add(idx)).to_ascii_lowercase();
        }
        idx += 1;
    }
}

/// Validates that `value` contains no HTTP control bytes (`CR`, `LF`, `NUL`, `DEL`, or `< 0x20` except `HTAB`) using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header value.
///
/// # Returns
///
/// - `bool` - `true` when safe to emit as an HTTP header value.
#[inline(always)]
pub(crate) fn is_valid_cors_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(ASCII_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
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
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(ASCII_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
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
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays within `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let mut bad_mask: u64 = word & SWAR_HI_BITS;
        bad_mask |= word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let xored_del: u64 = word ^ SWAR_DEL;
        bad_mask |= xored_del.wrapping_sub(SWAR_LO_ONES) & !xored_del & SWAR_HI_BITS;
        if bad_mask != 0 {
            break;
        }
        idx += 8;
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b != ASCII_TAB && (b < ASCII_SPACE || b == ASCII_DEL) {
            return false;
        }
        idx += 1;
    }
    true
}
