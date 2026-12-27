use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns the current UNIX epoch timestamp in milliseconds.
///
/// # Returns
///
/// - `u64` - Milliseconds elapsed since `1970-01-01T00:00:00Z`.
#[inline(always)]
pub(crate) fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |dur: Duration| dur.as_millis() as u64)
}

/// Validates an RFC 8941 Structured Field dictionary key (`(lcalpha / "*") *(lcalpha / DIGIT / "_" / "-" / "." / "*")`).
///
/// Uses 16-byte NEON/SSE2 SIMD with overlapping tail for keys of 16 bytes or more.
///
/// # Arguments
///
/// - `&str` - Candidate RFC 8941 dictionary key.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte conforms to RFC 8941 §3.1.2.
#[inline]
pub(crate) fn is_valid_sf_key(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let first: u8 = bytes[0];
    if !((BYTE_LOWER_A..=BYTE_LOWER_Z).contains(&first) || first == BYTE_ASTERISK) {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_SF_KEY_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_SF_KEY_HI_LUT.as_ptr());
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
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vla: __m128i = _mm_set1_epi8(SSE2_BEFORE_LOWER_A);
            let vlz: __m128i = _mm_set1_epi8(SSE2_AFTER_LOWER_Z);
            let v0: __m128i = _mm_set1_epi8(SSE2_BEFORE_ZERO);
            let v9: __m128i = _mm_set1_epi8(SSE2_AFTER_NINE);
            let vunder: __m128i = _mm_set1_epi8(BYTE_UNDERSCORE as i8);
            let vdash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
            let vdot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
            let vast: __m128i = _mm_set1_epi8(BYTE_ASTERISK as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let alpha_ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let digit_ok: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let punct_ok: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vunder), _mm_cmpeq_epi8(chunk, vdash)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vast)),
                );
                let ok: __m128i = _mm_or_si128(alpha_ok, _mm_or_si128(digit_ok, punct_ok));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    for &b in bytes {
        if !SF_KEY_CHAR_LUT[b as usize] {
            return false;
        }
    }
    true
}

/// Checks via 8-byte SWAR whether every byte in `bytes` is a safe printable URL character (`0x21..=0x7E`, excluding `"` and `\`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate URL byte slice.
///
/// # Returns
///
/// - `bool` - `true` when free of CRLF, control bytes, whitespace, quotes, and backslashes.
#[inline]
pub(crate) fn is_safe_url_bytes_swar(bytes: &[u8]) -> bool {
    let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for &block in chunks {
        let word: u64 = u64::from_ne_bytes(block);
        let non_ascii: u64 = word & SWAR_HI_BITS;
        let lt_min: u64 = word.wrapping_sub(SWAR_PRINTABLE_MIN) & !word & SWAR_HI_BITS;
        let del_xor: u64 = word ^ SWAR_DEL;
        let has_del: u64 = del_xor.wrapping_sub(SWAR_LO_ONES) & !del_xor & SWAR_HI_BITS;
        let quote_xor: u64 = word ^ SWAR_QUOTE;
        let has_quote: u64 = quote_xor.wrapping_sub(SWAR_LO_ONES) & !quote_xor & SWAR_HI_BITS;
        let bs_xor: u64 = word ^ SWAR_BACKSLASH;
        let has_bs: u64 = bs_xor.wrapping_sub(SWAR_LO_ONES) & !bs_xor & SWAR_HI_BITS;
        let mut bad: u64 = non_ascii;
        bad |= lt_min;
        bad |= has_del;
        bad |= has_quote;
        bad |= has_bs;
        if bad != 0 {
            return false;
        }
    }
    for &b in tail {
        if !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b)
            || b == BYTE_QUOTE
            || b == BYTE_BACKSLASH
        {
            return false;
        }
    }
    true
}

/// Checks via 16-byte NEON/SSE2 (with 8-byte SWAR fallback) whether every byte in `bytes` is a safe RFC 8941 URL character.
///
/// # Arguments
///
/// - `&[u8]` - Candidate URL byte slice.
///
/// # Returns
///
/// - `bool` - `true` when every byte is in `0x21..=0x7E` and neither `"` nor `\`.
#[inline]
pub(crate) fn is_safe_url_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(BYTE_PRINTABLE_MIN);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad_low: uint8x16_t = vcltq_u8(chunk, vmin);
                let bad_high: uint8x16_t = vcgeq_u8(chunk, vdel);
                let bad_q: uint8x16_t = vceqq_u8(chunk, vquote);
                let bad_bs: uint8x16_t = vceqq_u8(chunk, vbs);
                let bad_range: uint8x16_t = vorrq_u8(bad_low, bad_high);
                let bad_esc: uint8x16_t = vorrq_u8(bad_q, bad_bs);
                if vmaxvq_u8(vorrq_u8(bad_range, bad_esc)) != 0 {
                    return false;
                }
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vmin: __m128i = _mm_set1_epi8(SSE2_BEFORE_PRINTABLE_MIN);
            let vmax: __m128i = _mm_set1_epi8(SSE2_AFTER_PRINTABLE_MAX);
            let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let in_range: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vmin), _mm_cmplt_epi8(chunk, vmax));
                let bad_esc: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs));
                if _mm_movemask_epi8(in_range) != 0xFFFF || _mm_movemask_epi8(bad_esc) != 0 {
                    return false;
                }
                if idx + 16 >= len {
                    break;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
        return true;
    }
    is_safe_url_bytes_swar(bytes)
}

/// Validates a W3C Reporting API endpoint URL (`https://<non-empty-host>...`, no CRLF/CTL/quotes/whitespace).
///
/// # Arguments
///
/// - `&str` - Candidate endpoint URL.
///
/// # Returns
///
/// - `bool` - `true` when valid and safe for RFC 8941 quoted-string emission.
#[inline]
pub(crate) fn is_valid_https_endpoint_url(url: &str) -> bool {
    let Some(rest) = url.strip_prefix(HTTPS_URL_PREFIX) else {
        return false;
    };
    let rest_bytes: &[u8] = rest.as_bytes();
    if rest_bytes.is_empty() || rest_bytes[0] == BYTE_SLASH || rest_bytes[0] == BYTE_COLON {
        return false;
    }
    is_safe_url_bytes_simd(url.as_bytes())
}

/// Validates an RFC 9110 HTTP header token name for NEL `request_headers` / `response_headers` using exact 6-instruction NEON `vqtbl1q_u8` LUTs or [`HTTP_TCHAR_LUT`].
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are RFC 9110 `tchar` characters.
#[inline]
pub(crate) fn is_valid_http_token(name: &str) -> bool {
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
            let lo_lut: uint8x16_t = vld1q_u8(NEON_HTTP_TCHAR_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_HTTP_TCHAR_HI_LUT.as_ptr());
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
    for &b in bytes {
        if !HTTP_TCHAR_LUT[b as usize] {
            return false;
        }
    }
    true
}

/// Validates and normalizes a path override prefix (`/`-anchored, printable ASCII, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw path prefix string.
///
/// # Returns
///
/// - `Result<Box<str>, ReportingApiError>` - Normalized prefix or [`ReportingApiError::InvalidPathPrefix`].
pub(crate) fn normalize_path_prefix(raw: &str) -> Result<Box<str>, ReportingApiError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return Err(ReportingApiError::InvalidPathPrefix(raw.to_owned()));
    }
    for &b in bytes {
        if !(BYTE_SPACE..BYTE_DEL).contains(&b) {
            return Err(ReportingApiError::InvalidPathPrefix(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Validates and normalizes the optional built-in report ingestion endpoint path.
///
/// # Arguments
///
/// - `&str` - Raw ingestion path.
///
/// # Returns
///
/// - `Result<Box<str>, ReportingApiError>` - Normalized exact path or [`ReportingApiError::InvalidIngestPath`].
pub(crate) fn normalize_ingest_path(raw: &str) -> Result<Box<str>, ReportingApiError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() < 2 || bytes[0] != BYTE_SLASH {
        return Err(ReportingApiError::InvalidIngestPath(raw.to_owned()));
    }
    for &b in bytes {
        if !(BYTE_PRINTABLE_MIN..=BYTE_PRINTABLE_MAX).contains(&b) {
            return Err(ReportingApiError::InvalidIngestPath(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        return Err(ReportingApiError::InvalidIngestPath(raw.to_owned()));
    }
    Ok(trimmed.into())
}

/// Computes a 0..256 mixed prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum length across non-root prefixes (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary (`prefix`, `prefix/...`, or `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let pref_b: &[u8] = prefix.as_bytes();
    let plen: usize = pref_b.len();
    if plen == 1 {
        return true;
    }
    let path_b: &[u8] = path.as_bytes();
    if path_b.len() < plen {
        return false;
    }
    if path_b.len() > plen && path_b[plen] != BYTE_SLASH {
        return false;
    }
    if path_b[plen - 1] != pref_b[plen - 1] {
        return false;
    }
    &path_b[..plen] == pref_b
}

/// Extracts both `Content-Length` and `Content-Type` from `headers` in a single pass on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `IngestHeaderPair<'a>` - Borrowed `(content_length, content_type)` header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_ingest_headers<'a>(headers: &'a RequestHeaders) -> IngestHeaderPair<'a> {
    if headers.is_empty() {
        return (None, None);
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut content_length: Option<&'a str> = None;
        let mut content_type: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let ks: &str = key.as_str();
            if ks == CONTENT_LENGTH {
                content_length = vals.back().map(String::as_str);
            } else if ks == CONTENT_TYPE {
                content_type = vals.back().map(String::as_str);
            }
        }
        return (content_length, content_type);
    }
    let content_length: Option<&'a str> = headers
        .get(CONTENT_LENGTH)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let content_type: Option<&'a str> = headers
        .get(CONTENT_TYPE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    (content_length, content_type)
}

/// Parses an unsigned ASCII decimal `usize` without `str::parse` overhead.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Length` header value.
///
/// # Returns
///
/// - `Option<usize>` - Parsed byte count, or `None` if malformed or overflowing.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_usize_ascii(raw: &str) -> Option<usize> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(b'0');
        if d >= 10 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(usize::from(d))?;
    }
    Some(acc)
}

/// Overwrites the first entry of a response header deque in place without reallocating when unchanged.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target header value queue.
/// - `&str` - Frozen header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn overwrite_header_deque(vals: &mut VecDeque<String>, value: &str) {
    if let Some(first) = vals.front_mut() {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
    } else {
        vals.push_back(value.to_owned());
    }
}

/// Sets a lowercase response header in place (optionally skipping when already present) without SipHash on compact header maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name.
/// - `&str` - Frozen header value to write.
/// - `bool` - When `true`, preserves an existing header value instead of overwriting it.
///
/// # Returns
///
/// - `bool` - `true` when the header was inserted or updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(
    response: &mut Response,
    name: &str,
    value: &str,
    skip_if_present: bool,
) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = existing {
        if skip_if_present {
            return false;
        }
        overwrite_header_deque(vals, value);
        return true;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
    true
}

/// Sets `Reporting-Endpoints` and `NEL` response headers in a single pass on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `Option<&str>` - Optional frozen `Reporting-Endpoints` header value.
/// - `Option<&str>` - Optional frozen `NEL` header value.
/// - `bool` - When `true`, preserves existing header values instead of overwriting them.
///
/// # Returns
///
/// - `(bool, bool)` - `(endpoints_written, nel_written)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_reporting_headers_in_place(
    response: &mut Response,
    endpoints_hdr: Option<&str>,
    nel_hdr: Option<&str>,
    skip_if_present: bool,
) -> (bool, bool) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() > SMALL_MAP_SCAN_LIMIT {
        let ep_written: bool = match endpoints_hdr {
            Some(val) => set_response_header_in_place(
                response,
                HEADER_REPORTING_ENDPOINTS,
                val,
                skip_if_present,
            ),
            None => false,
        };
        let nel_written: bool = match nel_hdr {
            Some(val) => set_response_header_in_place(response, HEADER_NEL, val, skip_if_present),
            None => false,
        };
        return (ep_written, nel_written);
    }
    let mut ep_rem: Option<&str> = endpoints_hdr;
    let mut nel_rem: Option<&str> = nel_hdr;
    let mut ep_written: bool = false;
    let mut nel_written: bool = false;
    for (k, vals) in headers.iter_mut() {
        let ks: &str = k.as_str();
        match ks.len() {
            19 if let Some(ep_val) = ep_rem
                && ks == HEADER_REPORTING_ENDPOINTS =>
            {
                ep_rem = None;
                if !skip_if_present {
                    overwrite_header_deque(vals, ep_val);
                    ep_written = true;
                }
                if nel_rem.is_none() {
                    return (ep_written, nel_written);
                }
            }
            3 if let Some(nel_val) = nel_rem
                && ks == HEADER_NEL =>
            {
                nel_rem = None;
                if !skip_if_present {
                    overwrite_header_deque(vals, nel_val);
                    nel_written = true;
                }
                if ep_rem.is_none() {
                    return (ep_written, nel_written);
                }
            }
            _ => {}
        }
    }
    if let Some(ep_val) = ep_rem {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(ep_val.to_owned());
        let _: Option<VecDeque<String>> =
            headers.insert(HEADER_REPORTING_ENDPOINTS.to_owned(), deque);
        ep_written = true;
    }
    if let Some(nel_val) = nel_rem {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(nel_val.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_NEL.to_owned(), deque);
        nel_written = true;
    }
    (ep_written, nel_written)
}

/// Checks whether an RFC 7239 `Forwarded` header value advertises `proto=https`.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
///
/// # Returns
///
/// - `bool` - `true` when any forwarded element contains `proto=https`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn forwarded_header_is_https(fwd: &str) -> bool {
    for element in fwd.split(BYTE_COMMA as char) {
        for param in element.split(BYTE_SEMICOLON as char) {
            let trimmed: &str = param.trim();
            if trimmed.len() >= FORWARDED_PROTO_PREFIX.len()
                && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                    .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX)
            {
                let val: &str = trimmed[FORWARDED_PROTO_PREFIX.len()..]
                    .trim()
                    .trim_matches(BYTE_QUOTE as char);
                if val.eq_ignore_ascii_case(SCHEME_HTTPS) {
                    return true;
                }
            }
        }
    }
    false
}

/// Reports whether `request` arrived over a secure HTTPS context (HTTP/3 or trusted reverse-proxy headers).
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether proxy scheme headers (`X-Forwarded-Proto`, `Forwarded`, `Front-End-Https`, `X-Url-Scheme`) are trusted.
///
/// # Returns
///
/// - `bool` - `true` when the request is considered HTTPS.
#[inline]
pub(crate) fn is_https_request(request: &Request, trust_forwarded_proto: bool) -> bool {
    if request.get_version().is_http3() {
        return true;
    }
    if !trust_forwarded_proto {
        return false;
    }
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return false;
    }
    for (key, vals) in headers.iter() {
        let ks: &str = key.as_str();
        match ks.len() {
            17 if ks == HEADER_X_FORWARDED_PROTO => {
                if let Some(val) = vals.back().map(String::as_str) {
                    let first: &str = match val.split_once(BYTE_COMMA as char) {
                        Some((head, _)) => head,
                        None => val,
                    }
                    .trim();
                    if first.eq_ignore_ascii_case(SCHEME_HTTPS) {
                        return true;
                    }
                }
            }
            9 if ks == HEADER_FORWARDED => {
                if let Some(val) = vals.back().map(String::as_str)
                    && forwarded_header_is_https(val)
                {
                    return true;
                }
            }
            15 if ks == HEADER_FRONT_END_HTTPS => {
                if let Some(val) = vals.back().map(String::as_str)
                    && val.trim().eq_ignore_ascii_case(VALUE_ON)
                {
                    return true;
                }
            }
            12 if ks == HEADER_X_URL_SCHEME => {
                if let Some(val) = vals.back().map(String::as_str)
                    && val.trim().eq_ignore_ascii_case(SCHEME_HTTPS)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Validates endpoints and precompiles them into a frozen RFC 8941 `Reporting-Endpoints` header value.
///
/// # Arguments
///
/// - `&[ReportingEndpoint]` - Configured endpoints.
///
/// # Returns
///
/// - `Result<Option<Box<str>>, ReportingApiError>` - Precompiled frozen header value or validation error.
pub(crate) fn compile_endpoints_header(
    endpoints: &[ReportingEndpoint],
) -> Result<Option<Box<str>>, ReportingApiError> {
    if endpoints.is_empty() {
        return Ok(None);
    }
    let mut seen: HashSetXxHash3_64<&str> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    let mut total_cap: usize = 0;
    for ep in endpoints {
        let name: &str = ep.get_name();
        let url: &str = ep.get_url();
        if !is_valid_sf_key(name) {
            return Err(ReportingApiError::InvalidEndpointName(name.to_owned()));
        }
        if !is_valid_https_endpoint_url(url) {
            return Err(ReportingApiError::InvalidEndpointUrl(url.to_owned()));
        }
        if !seen.insert(name) {
            return Err(ReportingApiError::DuplicateEndpointName(name.to_owned()));
        }
        total_cap += name.len() + url.len() + 5;
    }
    let mut out: String = String::with_capacity(total_cap);
    for (idx, ep) in endpoints.iter().enumerate() {
        if idx > 0 {
            out.push(BYTE_COMMA as char);
            out.push(BYTE_SPACE as char);
        }
        out.push_str(ep.get_name());
        out.push('=');
        out.push(BYTE_QUOTE as char);
        out.push_str(ep.get_url());
        out.push(BYTE_QUOTE as char);
    }
    Ok(Some(out.into_boxed_str()))
}

/// Validates a [`NelConfig`] and precompiles it into a frozen JSON `NEL` header string.
///
/// # Arguments
///
/// - `&NelConfig` - NEL policy configuration.
///
/// # Returns
///
/// - `Result<Box<str>, ReportingApiError>` - Precompiled frozen JSON string or validation error.
pub(crate) fn compile_nel_header(nel: &NelConfig) -> Result<Box<str>, ReportingApiError> {
    let report_to: &str = nel.get_report_to();
    let max_age: u64 = nel.get_max_age();
    if (max_age > 0 || !report_to.is_empty()) && !is_valid_sf_key(report_to) {
        return Err(ReportingApiError::InvalidNelReportTo(report_to.to_owned()));
    }
    let success_fraction: f64 = nel.get_success_fraction();
    if !success_fraction.is_finite()
        || !(NEL_ZERO_FRACTION..=NEL_MAX_FRACTION).contains(&success_fraction)
    {
        return Err(ReportingApiError::InvalidNelFraction(
            LABEL_SUCCESS_FRACTION.to_owned(),
        ));
    }
    let failure_fraction: f64 = nel.get_failure_fraction();
    if !failure_fraction.is_finite()
        || !(NEL_ZERO_FRACTION..=NEL_MAX_FRACTION).contains(&failure_fraction)
    {
        return Err(ReportingApiError::InvalidNelFraction(
            LABEL_FAILURE_FRACTION.to_owned(),
        ));
    }
    for hdr in nel.get_request_headers() {
        if !is_valid_http_token(hdr) {
            return Err(ReportingApiError::InvalidNelHeaderName(hdr.clone()));
        }
    }
    for hdr in nel.get_response_headers() {
        if !is_valid_http_token(hdr) {
            return Err(ReportingApiError::InvalidNelHeaderName(hdr.clone()));
        }
    }
    let mut out: String = String::with_capacity(128);
    out.push('{');
    let mut need_comma: bool = false;
    if !report_to.is_empty() {
        let _: fmt::Result = write!(&mut out, "\"{NEL_KEY_REPORT_TO}\":\"{report_to}\"");
        need_comma = true;
    }
    if need_comma {
        out.push(BYTE_COMMA as char);
    }
    let _: fmt::Result = write!(&mut out, "\"{NEL_KEY_MAX_AGE}\":{max_age}");
    if max_age > 0 {
        if nel.get_include_subdomains() {
            let _: fmt::Result = write!(&mut out, ",\"{NEL_KEY_INCLUDE_SUBDOMAINS}\":true");
        }
        if success_fraction > NEL_ZERO_FRACTION {
            let _: fmt::Result = write!(
                &mut out,
                ",\"{NEL_KEY_SUCCESS_FRACTION}\":{success_fraction}"
            );
        }
        if failure_fraction < NEL_MAX_FRACTION {
            let _: fmt::Result = write!(
                &mut out,
                ",\"{NEL_KEY_FAILURE_FRACTION}\":{failure_fraction}"
            );
        }
        if !nel.get_request_headers().is_empty() {
            let _: fmt::Result = write!(&mut out, ",\"{NEL_KEY_REQUEST_HEADERS}\":[");
            for (i, hdr) in nel.get_request_headers().iter().enumerate() {
                if i > 0 {
                    out.push(BYTE_COMMA as char);
                }
                let _: fmt::Result = write!(&mut out, "\"{hdr}\"");
            }
            out.push(']');
        }
        if !nel.get_response_headers().is_empty() {
            let _: fmt::Result = write!(&mut out, ",\"{NEL_KEY_RESPONSE_HEADERS}\":[");
            for (i, hdr) in nel.get_response_headers().iter().enumerate() {
                if i > 0 {
                    out.push(BYTE_COMMA as char);
                }
                let _: fmt::Result = write!(&mut out, "\"{hdr}\"");
            }
            out.push(']');
        }
    }
    out.push('}');
    Ok(out.into_boxed_str())
}

/// Extracts the normalized media type essence (trimmed substring before `;`) from `Content-Type`.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `&str` - Trimmed MIME type without parameters.
#[inline(always)]
pub(crate) fn media_type_essence(raw: &str) -> &str {
    match raw.split_once(BYTE_SEMICOLON as char) {
        Some((essence, _)) => essence.trim(),
        None => raw.trim(),
    }
}

/// Truncates a JSON summary string cleanly on a UTF-8 character boundary up to [`MAX_BODY_SUMMARY_BYTES`].
///
/// # Arguments
///
/// - `String` - Raw serialized JSON summary.
///
/// # Returns
///
/// - `String` - Bounded valid UTF-8 summary string.
#[inline]
pub(crate) fn truncate_summary(mut raw: String) -> String {
    if raw.len() <= MAX_BODY_SUMMARY_BYTES {
        return raw;
    }
    let mut end: usize = MAX_BODY_SUMMARY_BYTES;
    while !raw.is_char_boundary(end) {
        end -= 1;
    }
    raw.truncate(end);
    raw
}

/// Parses an `application/reports+json` batch payload into one or more [`BrowserReport`] summaries.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON request body bytes.
/// - `u64` - Ingestion timestamp in UNIX milliseconds.
///
/// # Returns
///
/// - `Option<Vec<BrowserReport>>` - Non-empty parsed report batch, or `None` if invalid.
pub(crate) fn parse_reports_json_batch(
    body: &[u8],
    received_at_unix_ms: u64,
) -> Option<Vec<BrowserReport>> {
    let value: Value = from_slice(body).ok()?;
    let items: &Vec<Value> = value.as_array()?;
    if items.is_empty() {
        return None;
    }
    let mut reports: Vec<BrowserReport> = Vec::with_capacity(items.len());
    for item in items {
        let obj: &Map<String, Value> = item.as_object()?;
        let report_type_str: &str = obj.get(JSON_FIELD_TYPE)?.as_str()?;
        if report_type_str.is_empty() {
            return None;
        }
        let age_ms: u64 = obj.get(JSON_FIELD_AGE).and_then(Value::as_u64).unwrap_or(0);
        let url: String = obj
            .get(JSON_FIELD_URL)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let user_agent: Option<String> = obj
            .get(JSON_FIELD_USER_AGENT)
            .and_then(Value::as_str)
            .map(str::to_owned);
        let body_summary: String = match obj.get(JSON_FIELD_BODY) {
            Some(body_val) => truncate_summary(body_val.to_string()),
            None => String::new(),
        };
        reports.push(BrowserReport {
            age_ms,
            report_type: report_type_str.to_owned(),
            kind: BrowserReportKind::from_report_type(report_type_str),
            url,
            user_agent,
            body_summary,
            received_at_unix_ms,
        });
    }
    Some(reports)
}

/// Parses a legacy `application/csp-report` payload into a single [`BrowserReport`] summary.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON request body bytes.
/// - `u64` - Ingestion timestamp in UNIX milliseconds.
///
/// # Returns
///
/// - `Option<Vec<BrowserReport>>` - Single-element report vector, or `None` if invalid.
pub(crate) fn parse_legacy_csp_report(
    body: &[u8],
    received_at_unix_ms: u64,
) -> Option<Vec<BrowserReport>> {
    let value: Value = from_slice(body).ok()?;
    let root: &Map<String, Value> = value.as_object()?;
    let inner_val: &Value = root.get(JSON_FIELD_CSP_REPORT)?;
    let inner_obj: &Map<String, Value> = inner_val.as_object()?;
    let url: String = inner_obj
        .get(JSON_FIELD_DOCUMENT_URI)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let body_summary: String = truncate_summary(inner_val.to_string());
    Some(vec![BrowserReport {
        age_ms: 0,
        report_type: REPORT_TYPE_CSP.to_owned(),
        kind: BrowserReportKind::CspViolation,
        url,
        user_agent: None,
        body_summary,
        received_at_unix_ms,
    }])
}

/// Stashes a pending collector response kind into `ctx`, reusing any existing unique attribute slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `IngestResponseKind` - Response kind to emit in `ReportingApiRequestHook::handle`.
#[cold]
#[inline(never)]
pub(crate) fn store_pending_ingest(ctx: &mut Context, kind: IngestResponseKind) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_INGEST_KEY)
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_PENDING_INGEST_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ReportingPendingSlot>()
        {
            existing.pending = true;
            existing.kind = kind;
            return;
        }
        *slot = Arc::new(ReportingPendingSlot {
            pending: true,
            kind,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_INGEST_KEY.to_owned(),
        Arc::new(ReportingPendingSlot {
            pending: true,
            kind,
        }),
    );
}

/// Consumes any staged collector response kind from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<IngestResponseKind>` - Staged response kind when pending, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_ingest(ctx: &mut Context) -> Option<IngestResponseKind> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_INGEST_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_PENDING_INGEST_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ReportingPendingSlot>()
    {
        if !existing.pending {
            return None;
        }
        existing.pending = false;
        return Some(existing.kind);
    }
    None
}
