use super::*;

/// Returns the calling thread's telemetry stripe index (`0..VALIDATION_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[inline(always)]
pub(crate) fn current_validation_stripe() -> usize {
    VALIDATION_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Maps a standard HTTP [`Method`] to its bitmask bit, or `0` for custom unknown methods.
///
/// # Arguments
///
/// - `&Method` - HTTP method to classify.
///
/// # Returns
///
/// - `u16` - Single-bit method mask, or `0` for [`Method::Unknown`].
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => 1 << 0,
        Method::Post => 1 << 1,
        Method::Put => 1 << 2,
        Method::Delete => 1 << 3,
        Method::Patch => 1 << 4,
        Method::Head => 1 << 5,
        Method::Options => 1 << 6,
        Method::Connect => 1 << 7,
        Method::Trace => 1 << 8,
        Method::Unknown(_) => 0,
    }
}

/// Normalizes a route path to start with `/` and omit trailing slashes except for `/`.
///
/// # Arguments
///
/// - `&str` - Raw route path or prefix string.
///
/// # Returns
///
/// - `String` - Normalized route path.
pub(crate) fn normalize_route_path(raw: &str) -> String {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed == PATH_SLASH {
        return PATH_SLASH.to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches(PATH_SLASH_CHAR);
    if without_trailing.starts_with(PATH_SLASH) {
        without_trailing.to_owned()
    } else {
        let mut out: String = String::with_capacity(without_trailing.len() + 1);
        out.push(PATH_SLASH_CHAR);
        out.push_str(without_trailing);
        out
    }
}

/// Checks whether `path` matches `normalized_prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_route_path`].
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `normalized_prefix` or is nested beneath it.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_matches(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == PATH_SLASH {
        return path.starts_with(PATH_SLASH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
}

/// Validates a 36-byte RFC 4122 UUID (`8-4-4-4-12`) using 16-byte SIMD hex validation and dash position checks.
///
/// # Arguments
///
/// - `&[u8]` - Candidate UUID bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` is a valid canonical UUID.
#[inline]
pub(crate) fn is_valid_uuid(bytes: &[u8]) -> bool {
    if bytes.len() != UUID_LEN
        || bytes[8] != b'-'
        || bytes[13] != b'-'
        || bytes[18] != b'-'
        || bytes[23] != b'-'
    {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_zero: uint8x16_t = vdupq_n_u8(b'0');
        let v_nine: uint8x16_t = vdupq_n_u8(b'9');
        let v_a: uint8x16_t = vdupq_n_u8(b'a');
        let v_f: uint8x16_t = vdupq_n_u8(b'f');
        let v_dash: uint8x16_t = vdupq_n_u8(b'-');
        let v_case: uint8x16_t = vdupq_n_u8(0x20);
        let c0: uint8x16_t = vld1q_u8(ptr);
        let l0: uint8x16_t = vorrq_u8(c0, v_case);
        let ok0: uint8x16_t = vorrq_u8(
            vorrq_u8(
                vandq_u8(vcgeq_u8(c0, v_zero), vcleq_u8(c0, v_nine)),
                vandq_u8(vcgeq_u8(l0, v_a), vcleq_u8(l0, v_f)),
            ),
            vceqq_u8(c0, v_dash),
        );
        let c1: uint8x16_t = vld1q_u8(ptr.add(16));
        let l1: uint8x16_t = vorrq_u8(c1, v_case);
        let ok1: uint8x16_t = vorrq_u8(
            vorrq_u8(
                vandq_u8(vcgeq_u8(c1, v_zero), vcleq_u8(c1, v_nine)),
                vandq_u8(vcgeq_u8(l1, v_a), vcleq_u8(l1, v_f)),
            ),
            vceqq_u8(c1, v_dash),
        );
        if vminvq_u8(vandq_u8(ok0, ok1)) == 0 {
            return false;
        }
        let dash0: uint8x16_t = vceqq_u8(c0, v_dash);
        let dash1: uint8x16_t = vceqq_u8(c1, v_dash);
        let m0: u64 = vget_lane_u64(
            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(dash0), 4)),
            0,
        );
        let m1: u64 = vget_lane_u64(
            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(dash1), 4)),
            0,
        );
        if m0 != ((0xFu64 << (8 * 4)) | (0xFu64 << (13 * 4)))
            || m1 != ((0xFu64 << (2 * 4)) | (0xFu64 << (7 * 4)))
        {
            return false;
        }
        HEX_LUT[bytes[32] as usize] != 0xFF
            && HEX_LUT[bytes[33] as usize] != 0xFF
            && HEX_LUT[bytes[34] as usize] != 0xFF
            && HEX_LUT[bytes[35] as usize] != 0xFF
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_b0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
        let v_a9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
        let v_ba: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
        let v_af: __m128i = _mm_set1_epi8((b'f' + 1) as i8);
        let v_dash: __m128i = _mm_set1_epi8(b'-' as i8);
        let v_case: __m128i = _mm_set1_epi8(0x20);
        let c0: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
        let l0: __m128i = _mm_or_si128(c0, v_case);
        let ok0: __m128i = _mm_or_si128(
            _mm_or_si128(
                _mm_and_si128(_mm_cmpgt_epi8(c0, v_b0), _mm_cmplt_epi8(c0, v_a9)),
                _mm_and_si128(_mm_cmpgt_epi8(l0, v_ba), _mm_cmplt_epi8(l0, v_af)),
            ),
            _mm_cmpeq_epi8(c0, v_dash),
        );
        let c1: __m128i = _mm_loadu_si128(ptr.add(16).cast::<__m128i>());
        let l1: __m128i = _mm_or_si128(c1, v_case);
        let ok1: __m128i = _mm_or_si128(
            _mm_or_si128(
                _mm_and_si128(_mm_cmpgt_epi8(c1, v_b0), _mm_cmplt_epi8(c1, v_a9)),
                _mm_and_si128(_mm_cmpgt_epi8(l1, v_ba), _mm_cmplt_epi8(l1, v_af)),
            ),
            _mm_cmpeq_epi8(c1, v_dash),
        );
        if _mm_movemask_epi8(_mm_and_si128(ok0, ok1)) != 0xFFFF {
            return false;
        }
        let d0: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(c0, v_dash));
        let d1: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(c1, v_dash));
        if d0 != ((1 << 8) | (1 << 13)) || d1 != ((1 << 2) | (1 << 7)) {
            return false;
        }
        HEX_LUT[bytes[32] as usize] != 0xFF
            && HEX_LUT[bytes[33] as usize] != 0xFF
            && HEX_LUT[bytes[34] as usize] != 0xFF
            && HEX_LUT[bytes[35] as usize] != 0xFF
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        for (idx, &b) in bytes.iter().enumerate() {
            let is_dash_pos: bool = idx == 8 || idx == 13 || idx == 18 || idx == 23;
            if !is_dash_pos && HEX_LUT[b as usize] == 0xFF {
                return false;
            }
        }
        true
    }
}

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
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
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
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
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Scans `bytes[start..]` using 16-byte NEON/SSE2 for the first `"`, `\`, or control byte `< 0x20`,
/// simultaneously tracking whether all bytes before the stop position are pure ASCII (`< 0x80`).
///
/// # Arguments
///
/// - `&[u8]` - Full JSON input bytes.
/// - `usize` - Starting scan offset right after opening `"`.
///
/// # Returns
///
/// - `(usize, bool)` - `(stop_offset, all_ascii_guaranteed)` where `all_ascii_guaranteed == true` proves `bytes[start..stop_offset]` is valid ASCII UTF-8.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_json_string_plain_simd(bytes: &[u8], start: usize) -> (usize, bool) {
    let len: usize = bytes.len();
    let mut idx: usize = start;
    let mut high_acc: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
        let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
        let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
        let mut vhi: uint8x16_t = vdupq_n_u8(0);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let hit: uint8x16_t = vorrq_u8(
                vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs)),
                vcltq_u8(chunk, vspace),
            );
            vhi = vorrq_u8(vhi, chunk);
            if vmaxvq_u8(hit) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                    0,
                );
                let is_ascii: bool = (vmaxvq_u8(vhi) & 0x80) == 0;
                return (idx + ((nibbles.trailing_zeros() as usize) >> 2), is_ascii);
            }
            idx += 16;
        }
        high_acc |= vmaxvq_u8(vhi);
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
        let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
        let vzero: __m128i = _mm_set1_epi8(0);
        let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
        let mut vhi: __m128i = _mm_set1_epi8(0);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_ctl: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
            let hit: __m128i = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs)),
                is_ctl,
            );
            vhi = _mm_or_si128(vhi, chunk);
            let mask: i32 = _mm_movemask_epi8(hit);
            if mask != 0 {
                let is_ascii: bool = _mm_movemask_epi8(vhi) == 0;
                return (idx + (mask.trailing_zeros() as usize), is_ascii);
            }
            idx += 16;
        }
        if _mm_movemask_epi8(vhi) != 0 {
            high_acc |= 0x80;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b == BYTE_QUOTE || b == BYTE_BACKSLASH || b < BYTE_SPACE {
            return (idx, (high_acc & 0x80) == 0);
        }
        high_acc |= b;
        idx += 1;
    }
    (len, (high_acc & 0x80) == 0)
}

/// Borrows the first value of lowercased request header `lower_key`, avoiding SipHash on small header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
/// - `&str` - Pre-lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_header_front<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers {
            if k.as_str() == lower_key {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Borrows the first value of query parameter `key`, avoiding SipHash on small query maps.
///
/// # Arguments
///
/// - `&'a RequestQuerys` - Incoming HTTP query map.
/// - `&str` - Exact query parameter name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first query value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_req_query_front<'a>(querys: &'a RequestQuerys, key: &str) -> Option<&'a str> {
    if querys.is_empty() {
        return None;
    }
    if querys.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in querys {
            if k.as_str() == key {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    querys
        .get(key)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Validates a practical RFC-safe email address (`local@domain.tld`) using 16-byte SIMD `@` scanning and LUT checks.
///
/// # Arguments
///
/// - `&[u8]` - Candidate email bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` matches valid local and multi-label domain syntax.
#[inline]
pub(crate) fn is_valid_email(bytes: &[u8]) -> bool {
    let Some(at) = find_byte_simd(bytes, BYTE_AT) else {
        return false;
    };
    let local: &[u8] = &bytes[..at];
    let domain: &[u8] = &bytes[at + 1..];
    if local.is_empty() || domain.len() < 3 {
        return false;
    }
    if local[0] == b'.' || local[local.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot: bool = false;
    for &b in local {
        if !EMAIL_LOCAL_LUT[b as usize] {
            return false;
        }
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    let mut label_len: usize = 0;
    let mut dot_count: usize = 0;
    let mut prev_byte: u8 = 0;
    for &b in domain {
        if b == b'.' {
            if label_len == 0 || prev_byte == b'-' {
                return false;
            }
            dot_count += 1;
            label_len = 0;
            prev_byte = b;
        } else {
            if !EMAIL_DOMAIN_LUT[b as usize] || (label_len == 0 && b == b'-') {
                return false;
            }
            label_len += 1;
            prev_byte = b;
        }
    }
    dot_count >= 1 && label_len >= 1 && prev_byte != b'-'
}

/// Validates a strict ISO-8601 calendar date (`YYYY-MM-DD`) including leap-year bounds.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ISO date bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` is a valid calendar date.
#[inline]
pub(crate) fn is_valid_iso_date(bytes: &[u8]) -> bool {
    if bytes.len() != ISO_DATE_LEN || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let d0: u8 = bytes[0].wrapping_sub(b'0');
    let d1: u8 = bytes[1].wrapping_sub(b'0');
    let d2: u8 = bytes[2].wrapping_sub(b'0');
    let d3: u8 = bytes[3].wrapping_sub(b'0');
    let m0: u8 = bytes[5].wrapping_sub(b'0');
    let m1: u8 = bytes[6].wrapping_sub(b'0');
    let day0: u8 = bytes[8].wrapping_sub(b'0');
    let day1: u8 = bytes[9].wrapping_sub(b'0');
    let bad_digits: u8 = u8::from(d0 > 9)
        + u8::from(d1 > 9)
        + u8::from(d2 > 9)
        + u8::from(d3 > 9)
        + u8::from(m0 > 9)
        + u8::from(m1 > 9)
        + u8::from(day0 > 9)
        + u8::from(day1 > 9);
    if bad_digits != 0 {
        return false;
    }
    let year: u32 = u32::from(d0) * 1000 + u32::from(d1) * 100 + u32::from(d2) * 10 + u32::from(d3);
    let month: u32 = u32::from(m0) * 10 + u32::from(m1);
    let day: u32 = u32::from(day0) * 10 + u32::from(day1);
    let is_leap: bool =
        (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= max_day
}

/// Validates that `bytes` is non-empty and consists strictly of ASCII alphanumeric bytes using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is in `[A-Za-z0-9]` and length is positive.
#[inline(always)]
pub(crate) fn is_valid_alphanum(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_zero: uint8x16_t = vdupq_n_u8(b'0');
        let v_nine: uint8x16_t = vdupq_n_u8(b'9');
        let v_a: uint8x16_t = vdupq_n_u8(b'a');
        let v_z: uint8x16_t = vdupq_n_u8(b'z');
        let v_case: uint8x16_t = vdupq_n_u8(0x20);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let lower: uint8x16_t = vorrq_u8(chunk, v_case);
            let ok: uint8x16_t = vorrq_u8(
                vandq_u8(vcgeq_u8(chunk, v_zero), vcleq_u8(chunk, v_nine)),
                vandq_u8(vcgeq_u8(lower, v_a), vcleq_u8(lower, v_z)),
            );
            if vminvq_u8(ok) == 0 {
                return false;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_b0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
        let v_a9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
        let v_ba: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
        let v_az: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
        let v_case: __m128i = _mm_set1_epi8(0x20);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let lower: __m128i = _mm_or_si128(chunk, v_case);
            let ok: __m128i = _mm_or_si128(
                _mm_and_si128(_mm_cmpgt_epi8(chunk, v_b0), _mm_cmplt_epi8(chunk, v_a9)),
                _mm_and_si128(_mm_cmpgt_epi8(lower, v_ba), _mm_cmplt_epi8(lower, v_az)),
            );
            if _mm_movemask_epi8(ok) != 0xFFFF {
                return false;
            }
            idx += 16;
        }
    }
    bytes[idx..].iter().all(|b: &u8| ALNUM_LUT[*b as usize])
}

/// Evaluates a built-in [`StringFormat`] validator against `value`.
///
/// # Arguments
///
/// - `StringFormat` - Built-in format selector.
/// - `&str` - Candidate string slice.
///
/// # Returns
///
/// - `bool` - `true` when `value` conforms to `format`.
#[inline(always)]
pub(crate) fn matches_string_format(format: StringFormat, value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    match format {
        StringFormat::Uuid => is_valid_uuid(bytes),
        StringFormat::Email => is_valid_email(bytes),
        StringFormat::IsoDate => is_valid_iso_date(bytes),
        StringFormat::AlphaNum => is_valid_alphanum(bytes),
    }
}

/// Validates a single header or query string value against `rule`.
///
/// # Arguments
///
/// - `&ParamRule` - Validation constraints to enforce.
/// - `ValidationErrorKind` - Failure category (`Header` or `Query`).
/// - `&str` - Candidate parameter value.
///
/// # Returns
///
/// - `Result<(), ValidationFailure>` - `Ok(())` when all constraints hold.
pub(crate) fn validate_param_value(
    rule: &ParamRule,
    kind: ValidationErrorKind,
    value: &str,
) -> Result<(), ValidationFailure> {
    let bad_req: usize = HttpStatus::BadRequest.code();
    let len: usize = value.len();
    if let Some(min_len) = rule.get_min_len()
        && len < min_len
    {
        return Err(make_failure(kind, rule.get_name(), MSG_TOO_SHORT, bad_req));
    }
    if let Some(max_len) = rule.get_max_len()
        && len > max_len
    {
        return Err(make_failure(kind, rule.get_name(), MSG_TOO_LONG, bad_req));
    }
    if rule.get_ascii_only() && !value.is_ascii() {
        return Err(make_failure(kind, rule.get_name(), MSG_NON_ASCII, bad_req));
    }
    if rule.get_int_min().is_some() || rule.get_int_max().is_some() {
        let parsed: i64 = value
            .parse::<i64>()
            .map_err(|_| make_failure(kind, rule.get_name(), MSG_INVALID_INT, bad_req))?;
        if let Some(min_v) = rule.get_int_min()
            && parsed < min_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_INT_TOO_SMALL,
                bad_req,
            ));
        }
        if let Some(max_v) = rule.get_int_max()
            && parsed > max_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_INT_TOO_LARGE,
                bad_req,
            ));
        }
    }
    if rule.get_float_min().is_some() || rule.get_float_max().is_some() {
        let parsed: f64 = value
            .parse::<f64>()
            .ok()
            .filter(|v: &f64| v.is_finite())
            .ok_or_else(|| make_failure(kind, rule.get_name(), MSG_INVALID_FLOAT, bad_req))?;
        if let Some(min_v) = rule.get_float_min()
            && parsed < min_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_FLOAT_TOO_SMALL,
                bad_req,
            ));
        }
        if let Some(max_v) = rule.get_float_max()
            && parsed > max_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_FLOAT_TOO_LARGE,
                bad_req,
            ));
        }
    }
    if !rule.get_allowed_values().is_empty() && !rule.get_allowed_values().contains(value) {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_NOT_ALLOWED,
            bad_req,
        ));
    }
    if let Some(prefix) = rule.get_prefix().as_deref()
        && !value.starts_with(prefix)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_PREFIX_MISMATCH,
            bad_req,
        ));
    }
    if let Some(suffix) = rule.get_suffix().as_deref()
        && !value.ends_with(suffix)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_SUFFIX_MISMATCH,
            bad_req,
        ));
    }
    if let Some(format) = rule.get_format()
        && !matches_string_format(format, value)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_FORMAT_MISMATCH,
            bad_req,
        ));
    }
    Ok(())
}

/// Constructs a structured [`ValidationFailure`].
///
/// # Arguments
///
/// - `ValidationErrorKind` - Failure category.
/// - `&str` - Offending field or parameter name.
/// - `&str` - Human-readable failure explanation.
/// - `usize` - HTTP status code to emit.
///
/// # Returns
///
/// - `ValidationFailure` - Populated failure descriptor.
#[inline(always)]
pub(crate) fn make_failure(
    kind: ValidationErrorKind,
    field: &str,
    message: &str,
    status_code: usize,
) -> ValidationFailure {
    ValidationFailure {
        kind,
        field: field.to_owned(),
        message: message.to_owned(),
        status_code,
    }
}

/// Appends a JSON-escaped quoted string directly into `out` using 16-byte SIMD clean-span scanning.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
/// - `&str` - Raw UTF-8 text to quote and escape.
pub(crate) fn push_json_escaped_str(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    let bytes: &[u8] = text.as_bytes();
    let len: usize = bytes.len();
    let mut flush_from: usize = 0;
    let mut idx: usize = 0;
    while idx < len {
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let v_quote: uint8x16_t = vdupq_n_u8(b'"');
            let v_bs: uint8x16_t = vdupq_n_u8(b'\\');
            let v_space: uint8x16_t = vdupq_n_u8(0x20);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let esc: uint8x16_t = vorrq_u8(
                    vcltq_u8(chunk, v_space),
                    vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)),
                );
                if vmaxvq_u8(esc) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(esc), 4)),
                        0,
                    );
                    idx += (nibbles.trailing_zeros() as usize) >> 2;
                    break;
                }
                idx += 16;
            }
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let v_zero: __m128i = _mm_set1_epi8(0);
            let v_quote: __m128i = _mm_set1_epi8(b'"' as i8);
            let v_bs: __m128i = _mm_set1_epi8(b'\\' as i8);
            let v_space: __m128i = _mm_set1_epi8(0x20);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let low_mask: i32 = _mm_movemask_epi8(_mm_cmplt_epi8(chunk, v_space))
                    & !_mm_movemask_epi8(_mm_cmplt_epi8(chunk, v_zero));
                let punct_mask: i32 = _mm_movemask_epi8(_mm_or_si128(
                    _mm_cmpeq_epi8(chunk, v_quote),
                    _mm_cmpeq_epi8(chunk, v_bs),
                ));
                let mask: i32 = low_mask | punct_mask;
                if mask != 0 {
                    idx += mask.trailing_zeros() as usize;
                    break;
                }
                idx += 16;
            }
        }
        if idx >= len {
            break;
        }
        let b: u8 = bytes[idx];
        let esc: Option<&[u8]> = match b {
            b'"' => Some(ESC_QUOTE),
            b'\\' => Some(ESC_BACKSLASH),
            0x08 => Some(ESC_BS),
            0x0c => Some(ESC_FF),
            b'\n' => Some(ESC_LF),
            b'\r' => Some(ESC_CR),
            b'\t' => Some(ESC_TAB),
            _ if b < 0x20 => None,
            _ => {
                idx += 1;
                continue;
            }
        };
        if flush_from < idx {
            out.extend_from_slice(&bytes[flush_from..idx]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            out.extend_from_slice(ESC_UNICODE_PREFIX);
            out.push(HEX_DIGITS[(b >> 4) as usize]);
            out.push(HEX_DIGITS[(b & 0x0f) as usize]);
        }
        idx += 1;
        flush_from = idx;
    }
    if flush_from < len {
        out.extend_from_slice(&bytes[flush_from..]);
    }
    out.push(b'"');
}

/// Formats a `usize` decimal integer into `buf` and returns the formatted ASCII slice.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Destination uninitialized stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Formatted ASCII decimal digits.
#[inline(always)]
pub(crate) fn format_usize_uninit(mut val: usize, buf: &mut [MaybeUninit<u8>; 20]) -> &[u8] {
    let mut pos: usize = 20;
    loop {
        pos -= 1;
        buf[pos].write(b'0' + (val % 10) as u8);
        val /= 10;
        if val == 0 {
            break;
        }
    }
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), 20 - pos) }
}

/// Appends RFC 9457 `application/problem+json` body bytes directly into `out`.
///
/// # Arguments
///
/// - `&str` - Configured RFC 9457 `type` URI.
/// - `&ValidationFailure` - Validation failure details.
/// - `&mut Vec<u8>` - Destination byte buffer.
pub(crate) fn write_problem_json_into(
    type_uri: &str,
    failure: &ValidationFailure,
    out: &mut Vec<u8>,
) {
    let status: usize = failure.get_status_code();
    let title: &str = match status {
        400 => TITLE_BAD_REQUEST,
        422 => TITLE_UNPROCESSABLE_ENTITY,
        _ => TITLE_VALIDATION_FAILED,
    };
    out.extend_from_slice(JSON_TYPE_PREFIX);
    push_json_escaped_str(out, type_uri);
    out.extend_from_slice(JSON_TITLE_KEY);
    push_json_escaped_str(out, title);
    out.extend_from_slice(JSON_STATUS_KEY);
    let mut status_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let status_slice: &[u8] = format_usize_uninit(status, &mut status_buf);
    out.extend_from_slice(status_slice);
    out.extend_from_slice(JSON_DETAIL_KEY);
    push_json_escaped_str(out, failure.get_message());
    out.extend_from_slice(JSON_FIELD_KEY);
    push_json_escaped_str(out, failure.get_field());
    out.push(b'}');
}

/// Renders an RFC 9457 `application/problem+json` response payload for `failure`.
///
/// # Arguments
///
/// - `&str` - Configured RFC 9457 `type` URI.
/// - `&ValidationFailure` - Validation failure details.
///
/// # Returns
///
/// - `Vec<u8>` - UTF-8 JSON bytes ready for the HTTP response body.
#[cold]
#[inline(never)]
pub(crate) fn build_problem_json(type_uri: &str, failure: &ValidationFailure) -> Vec<u8> {
    let cap: usize = 96 + type_uri.len() + failure.get_field().len() + failure.get_message().len();
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    write_problem_json_into(type_uri, failure, &mut out);
    out
}

/// Sends an RFC 9457 `application/problem+json` HTTP/1.1 wire response directly onto `stream` using a single buffer.
///
/// # Arguments
///
/// - `&mut Stream` - Active client stream.
/// - `&str` - Configured RFC 9457 `type` URI.
/// - `&ValidationFailure` - Validation failure details.
#[cold]
#[inline(never)]
pub(crate) async fn send_problem_h11_wire(
    stream: &mut Stream,
    type_uri: &str,
    failure: &ValidationFailure,
) {
    let status: usize = failure.get_status_code();
    let cap: usize = WIRE_PROBLEM_HEADER_RESERVE
        + 96
        + type_uri.len()
        + failure.get_field().len()
        + failure.get_message().len();
    let mut wire: Vec<u8> = Vec::with_capacity(cap);
    wire.resize(WIRE_PROBLEM_HEADER_RESERVE, 0);
    write_problem_json_into(type_uri, failure, &mut wire);
    let body_len: usize = wire.len() - WIRE_PROBLEM_HEADER_RESERVE;
    let mut cl_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let cl_digits: &[u8] = format_usize_uninit(body_len, &mut cl_buf);
    let (prefix_opt, reason): (Option<&[u8]>, &str) = match status {
        400 => (Some(WIRE_PROBLEM_400_PREFIX), ""),
        422 => (Some(WIRE_PROBLEM_422_PREFIX), ""),
        _ => (None, HttpStatus::phrase_ref(status)),
    };
    let mut st_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let st_digits: &[u8] = if prefix_opt.is_none() {
        format_usize_uninit(status, &mut st_buf)
    } else {
        &[]
    };
    let head_len: usize = match prefix_opt {
        Some(prefix) => prefix.len() + cl_digits.len() + WIRE_HEADER_END.len(),
        None => {
            WIRE_HTTP11_PREFIX.len()
                + st_digits.len()
                + 1
                + reason.len()
                + WIRE_PROBLEM_HEADERS_MID.len()
                + cl_digits.len()
                + WIRE_HEADER_END.len()
        }
    };
    let start: usize = WIRE_PROBLEM_HEADER_RESERVE - head_len;
    unsafe {
        let base: *mut u8 = wire.as_mut_ptr().add(start);
        let mut pos: usize = 0;
        if let Some(prefix) = prefix_opt {
            copy_nonoverlapping(prefix.as_ptr(), base.add(pos), prefix.len());
            pos += prefix.len();
        } else {
            copy_nonoverlapping(
                WIRE_HTTP11_PREFIX.as_ptr(),
                base.add(pos),
                WIRE_HTTP11_PREFIX.len(),
            );
            pos += WIRE_HTTP11_PREFIX.len();
            copy_nonoverlapping(st_digits.as_ptr(), base.add(pos), st_digits.len());
            pos += st_digits.len();
            *base.add(pos) = b' ';
            pos += 1;
            copy_nonoverlapping(reason.as_ptr(), base.add(pos), reason.len());
            pos += reason.len();
            copy_nonoverlapping(
                WIRE_PROBLEM_HEADERS_MID.as_ptr(),
                base.add(pos),
                WIRE_PROBLEM_HEADERS_MID.len(),
            );
            pos += WIRE_PROBLEM_HEADERS_MID.len();
        }
        copy_nonoverlapping(cl_digits.as_ptr(), base.add(pos), cl_digits.len());
        pos += cl_digits.len();
        copy_nonoverlapping(
            WIRE_HEADER_END.as_ptr(),
            base.add(pos),
            WIRE_HEADER_END.len(),
        );
    }
    let _: Result<(), ResponseError> = stream.try_send(&wire[start..]).await;
}

/// Sets `byte` in a 256-bit four-word lookup bitmask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination 256-bit mask.
/// - `u8` - Byte value to insert.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup bitmask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Parses a plain RFC 8259 JSON integer token directly into `i64` without floating-point parser overhead.
///
/// # Arguments
///
/// - `&str` - Validated JSON integer token (`-?[0-9]+`).
///
/// # Returns
///
/// - `Option<i64>` - Parsed signed 64-bit integer when within `i64` bounds.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_json_i64_fast(raw: &str) -> Option<i64> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > 18 {
        return None;
    }
    let (neg, digits): (bool, &[u8]) = if bytes[0] == b'-' {
        (true, &bytes[1..])
    } else {
        (false, bytes)
    };
    let mut acc: i64 = 0;
    for &b in digits {
        acc = acc * 10 + i64::from(b - b'0');
    }
    Some(if neg { -acc } else { acc })
}

/// Finds a mutable attribute slot by key, avoiding SipHash on compact attribute maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Stashes a [`ValidationFailure`] on `ctx` across `try_handle_sync -> handle`, reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ValidationFailure` - Failure to emit in async `handle`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_validation_failure(ctx: &mut Context, failure: ValidationFailure) {
    if let Some(slot) = find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_VALIDATION_FAILURE) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Option<ValidationFailure>>()
        {
            *existing = Some(failure);
            return;
        }
        *slot = Arc::new(Some(failure));
        return;
    }
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_VALIDATION_FAILURE.to_owned(), Arc::new(Some(failure)));
}

/// Extracts a stashed [`ValidationFailure`] from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<ValidationFailure>` - Previously stashed failure, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_validation_failure(ctx: &mut Context) -> Option<ValidationFailure> {
    let slot: &mut ArcAnySendSync =
        find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_VALIDATION_FAILURE)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<Option<ValidationFailure>>()
    {
        return existing.take();
    }
    slot.downcast_ref::<Option<ValidationFailure>>()
        .and_then(Clone::clone)
}
