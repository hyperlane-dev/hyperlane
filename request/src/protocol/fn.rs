use super::*;

/// Advances past leading RFC 3986 unreserved ASCII bytes using 16-byte SIMD (NEON/SSE2) when available.
///
/// # Arguments
///
/// - `&[u8]` - Raw UTF-8 input slice.
///
/// # Returns
///
/// - `usize` - Number of leading bytes that require no percent-encoding.
#[inline(always)]
fn scan_unreserved_prefix(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            let vdot: uint8x16_t = vdupq_n_u8(b'.');
            let vtilde: uint8x16_t = vdupq_n_u8(b'~');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_punct: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder)),
                    vorrq_u8(vceqq_u8(chunk, vdot), vceqq_u8(chunk, vtilde)),
                );
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let vdot: __m128i = _mm_set1_epi8(b'.' as i8);
            let vtilde: __m128i = _mm_set1_epi8(b'~' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_punct: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vtilde)),
                );
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if !(byte.is_ascii_alphanumeric() || UNRESERVED_PUNCT_BYTES.contains(&byte)) {
            break;
        }
        pos += 1;
    }
    pos
}

/// Percent-encodes one query or form component using unreserved RFC 3986 characters.
///
/// # Arguments
///
/// - `&str` - Raw unencoded key or value text.
/// - `&mut String` - Destination string receiving percent-encoded bytes.
pub(crate) fn push_percent_encoded(input: &str, out: &mut String) {
    let bytes: &[u8] = input.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let clean: usize = scan_unreserved_prefix(&bytes[pos..]);
        if clean > 0 {
            out.push_str(&input[pos..pos + clean]);
            pos += clean;
            if pos >= len {
                break;
            }
        }
        let byte: u8 = bytes[pos];
        let encoded: [u8; 3] = [
            PERCENT_U8,
            HEX_UPPER[(byte >> 4) as usize],
            HEX_UPPER[(byte & 0x0f) as usize],
        ];
        // SAFETY: `encoded` consists solely of ASCII `'%'` and uppercase hex digits.
        out.push_str(unsafe { from_utf8_unchecked(&encoded) });
        pos += 1;
    }
}

/// Encodes one or more [`BodyPart`] entries into an RFC 7578 `multipart/form-data` body.
///
/// # Arguments
///
/// - `&[BodyPart]` - Multipart fields and file parts to serialize.
///
/// # Returns
///
/// - `(String, Vec<u8>)` - `(content_type_header_value, serialized_body_bytes)`.
pub(crate) fn encode_multipart_parts(parts: &[BodyPart]) -> (String, Vec<u8>) {
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for part in parts {
        let name_len: usize = part.try_get_name().map_or(0, String::len);
        let data_len: usize = part.try_get_data().map_or(0, <[u8]>::len);
        seed = seed.rotate_left(7) ^ (name_len as u64);
        seed = seed.wrapping_mul(0x517c_c1b7_2722_0a95) ^ (data_len as u64);
    }
    let boundary: String = format!("{MULTIPART_BOUNDARY_PREFIX}{seed:016x}");
    let estimated: usize = parts
        .iter()
        .map(|part: &BodyPart| {
            let name_len: usize = part.try_get_name().map_or(0, String::len);
            let data_len: usize = part.try_get_data().map_or(0, <[u8]>::len);
            data_len + name_len + 128
        })
        .sum::<usize>()
        + boundary.len()
        + 16;
    let mut body: Vec<u8> = Vec::with_capacity(estimated);
    for part in parts {
        let name: &str = part.try_get_name().map_or("", String::as_str);
        body.extend_from_slice(MULTIPART_DASH_BYTES);
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(HTTP_BR_BYTES);
        body.extend_from_slice(MULTIPART_DISPOSITION_PREFIX);
        for byte in name.bytes() {
            if byte == QUOTE_U8 || byte == b'\r' || byte == b'\n' {
                body.push(UNDERSCORE_U8);
            } else {
                body.push(byte);
            }
        }
        body.push(QUOTE_U8);
        if let Some(filename) = part.try_get_file_name() {
            body.extend_from_slice(MULTIPART_FILENAME_PREFIX);
            for byte in filename.bytes() {
                if byte == QUOTE_U8 || byte == b'\r' || byte == b'\n' {
                    body.push(UNDERSCORE_U8);
                } else {
                    body.push(byte);
                }
            }
            body.push(QUOTE_U8);
        }
        body.extend_from_slice(HTTP_BR_BYTES);
        if let Some(content_type) = part.try_get_content_type()
            && is_valid_header_value(content_type.as_bytes())
        {
            body.extend_from_slice(MULTIPART_CONTENT_TYPE_PREFIX);
            body.extend_from_slice(content_type.as_bytes());
            body.extend_from_slice(HTTP_BR_BYTES);
        }
        body.extend_from_slice(HTTP_BR_BYTES);
        if let Some(data) = part.try_get_data() {
            body.extend_from_slice(data);
        }
        body.extend_from_slice(HTTP_BR_BYTES);
    }
    body.extend_from_slice(MULTIPART_DASH_BYTES);
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(MULTIPART_DASH_BYTES);
    body.extend_from_slice(HTTP_BR_BYTES);
    let content_type: String = format!("multipart/form-data; boundary={boundary}");
    (content_type, body)
}

/// Formats a `usize` into ASCII decimal digits inside `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `usize` - Non-negative integer to format.
/// - `&mut [u8; 20]` - Stack scratch buffer.
///
/// # Returns
///
/// - `&[u8]` - Subslice of `buf` holding the ASCII decimal representation.
#[inline(always)]
fn format_req_usize(mut value: usize, buf: &mut [u8; 20]) -> &[u8] {
    let mut pos: usize = 20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos] = REQ_DIGITS_200[pair];
        buf[pos + 1] = REQ_DIGITS_200[pair + 1];
    }
    if value < 10 {
        pos -= 1;
        buf[pos] = ZERO_STR_U8 + (value as u8);
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos] = REQ_DIGITS_200[pair];
        buf[pos + 1] = REQ_DIGITS_200[pair + 1];
    }
    &buf[pos..]
}

/// Resolves common outgoing HTTP/2 request header names to zero-allocation static `HeaderName` handles.
///
/// # Arguments
///
/// - `&str` - Outgoing request header name (any ASCII case).
///
/// # Returns
///
/// - `Option<HeaderName>` - Static header name when matched, or `None`.
#[inline(always)]
fn try_static_req_header_name(name: &str) -> Option<HeaderName> {
    match name.len() {
        5 if name.eq_ignore_ascii_case(REQ_HDR_RANGE) => {
            Some(HeaderName::from_static(REQ_HDR_RANGE))
        }
        6 if name.eq_ignore_ascii_case(ACCEPT) => Some(HeaderName::from_static(ACCEPT)),
        6 if name.eq_ignore_ascii_case(COOKIE) => Some(HeaderName::from_static(COOKIE)),
        6 if name.eq_ignore_ascii_case(REQ_HDR_ORIGIN) => {
            Some(HeaderName::from_static(REQ_HDR_ORIGIN))
        }
        7 if name.eq_ignore_ascii_case(REQ_HDR_REFERER) => {
            Some(HeaderName::from_static(REQ_HDR_REFERER))
        }
        10 if name.eq_ignore_ascii_case(USER_AGENT) => Some(HeaderName::from_static(USER_AGENT)),
        12 if name.eq_ignore_ascii_case(CONTENT_TYPE) => {
            Some(HeaderName::from_static(CONTENT_TYPE))
        }
        12 if name.eq_ignore_ascii_case(REQ_HDR_X_REQUEST_ID) => {
            Some(HeaderName::from_static(REQ_HDR_X_REQUEST_ID))
        }
        13 if name.eq_ignore_ascii_case(HEADER_AUTHORIZATION) => {
            Some(HeaderName::from_static(HEADER_AUTHORIZATION))
        }
        13 if name.eq_ignore_ascii_case(REQ_HDR_CACHE_CONTROL) => {
            Some(HeaderName::from_static(REQ_HDR_CACHE_CONTROL))
        }
        13 if name.eq_ignore_ascii_case(REQ_HDR_IF_NONE_MATCH) => {
            Some(HeaderName::from_static(REQ_HDR_IF_NONE_MATCH))
        }
        14 if name.eq_ignore_ascii_case(CONTENT_LENGTH) => {
            Some(HeaderName::from_static(CONTENT_LENGTH))
        }
        14 if name.eq_ignore_ascii_case(REQ_HDR_CONTENT_DIGEST) => {
            Some(HeaderName::from_static(REQ_HDR_CONTENT_DIGEST))
        }
        15 if name.eq_ignore_ascii_case(REQ_HDR_ACCEPT_ENCODING) => {
            Some(HeaderName::from_static(REQ_HDR_ACCEPT_ENCODING))
        }
        15 if name.eq_ignore_ascii_case(REQ_HDR_ACCEPT_LANGUAGE) => {
            Some(HeaderName::from_static(REQ_HDR_ACCEPT_LANGUAGE))
        }
        16 if name.eq_ignore_ascii_case(RESP_KEY_CONTENT_ENCODING) => {
            Some(HeaderName::from_static(RESP_KEY_CONTENT_ENCODING))
        }
        _ => None,
    }
}

/// Parses standard lowercase ASCII `http://` or `https://` URLs directly into borrowed slices.
///
/// Falls back to `None` for IPv6 literals, userinfo, uppercase/IDNA hosts, dot-segments,
/// non-ASCII characters, or malformed inputs so `HttpUrlComponents::parse` handles every edge case.
///
/// # Arguments
///
/// - `&str` - Raw request URL string.
///
/// # Returns
///
/// - `Option<FastUrlParts<'_>>` - Borrowed URL components when the fast path applies.
pub(crate) fn parse_url_fast(url: &str) -> Option<FastUrlParts<'_>> {
    let (is_https, remainder): (bool, &str) = if let Some(rest) = url.strip_prefix(FAST_HTTP_PREFIX)
    {
        (false, rest)
    } else if let Some(rest) = url.strip_prefix(FAST_HTTPS_PREFIX) {
        (true, rest)
    } else {
        let (scheme, rest): (&str, &str) = url.split_once(SCHEME_SEPARATOR)?;
        if scheme.eq_ignore_ascii_case(HTTP_SCHEME) {
            (false, rest)
        } else if scheme.eq_ignore_ascii_case(HTTPS_LOWERCASE) {
            (true, rest)
        } else {
            return None;
        }
    };
    let auth_end: usize = remainder
        .find([URL_SLASH, URL_QUERY, URL_FRAGMENT])
        .unwrap_or(remainder.len());
    let authority: &str = &remainder[..auth_end];
    if authority.is_empty() {
        return None;
    }
    let (host, port): (&str, u16) = if let Some(colon) = authority.find(':') {
        let host_part: &str = &authority[..colon];
        let port_part: &str = &authority[colon + 1..];
        if port_part.is_empty() || !port_part.bytes().all(|b: u8| b.is_ascii_digit()) {
            return None;
        }
        let parsed_port: u16 = port_part.parse::<u16>().ok()?;
        if parsed_port == 0 {
            return None;
        }
        (host_part, parsed_port)
    } else {
        let default_port: u16 = if is_https {
            HTTPS_DEFAULT_PORT
        } else {
            HTTP_DEFAULT_PORT
        };
        (authority, default_port)
    };
    let host_bytes: &[u8] = host.as_bytes();
    if host_bytes.is_empty()
        || host_bytes[0] == POINT_U8
        || host_bytes[host_bytes.len() - 1] == POINT_U8
        || host_bytes[0] == HYPHEN_U8
        || host_bytes[host_bytes.len() - 1] == HYPHEN_U8
    {
        return None;
    }
    let mut prev: u8 = 0;
    let mut all_numeric_or_dot: bool = true;
    let mut last_label_start: usize = 0;
    let mut ipv4_dots: u8 = 0;
    let mut ipv4_val: u16 = 0;
    let mut ipv4_digits: u8 = 0;
    let mut ipv4_ok: bool = true;
    let mut saw_x_label: bool = host_bytes[0] == b'x';
    for (idx, &byte) in host_bytes.iter().enumerate() {
        let ok: bool = byte.is_ascii_lowercase()
            || byte.is_ascii_digit()
            || byte == POINT_U8
            || byte == HYPHEN_U8;
        if !ok {
            return None;
        }
        if byte == POINT_U8 {
            if prev == POINT_U8 || prev == HYPHEN_U8 {
                return None;
            }
            ipv4_dots = ipv4_dots.saturating_add(1);
            ipv4_val = 0;
            ipv4_digits = 0;
            last_label_start = idx + 1;
        } else if byte == HYPHEN_U8 {
            if prev == POINT_U8 {
                return None;
            }
            all_numeric_or_dot = false;
        } else if byte.is_ascii_digit() {
            if ipv4_digits == 1 && ipv4_val == 0 {
                ipv4_ok = false;
            }
            ipv4_val = ipv4_val
                .saturating_mul(10)
                .saturating_add(u16::from(byte - ZERO_STR_U8));
            ipv4_digits = ipv4_digits.saturating_add(1);
            if ipv4_digits > 3 || ipv4_val > 255 {
                ipv4_ok = false;
            }
        } else {
            if prev == POINT_U8 && byte == LOWER_X_U8 {
                saw_x_label = true;
            }
            all_numeric_or_dot = false;
        }
        prev = byte;
    }
    if all_numeric_or_dot {
        if !ipv4_ok || ipv4_dots != 3 {
            return None;
        }
    } else if host_bytes[last_label_start].is_ascii_digit()
        || (saw_x_label
            && host
                .split('.')
                .any(|label: &str| label.starts_with(PUNYCODE_PREFIX)))
    {
        return None;
    }
    let target: &str = remainder[auth_end..]
        .split(URL_FRAGMENT)
        .next()
        .unwrap_or_default();
    let (raw_path, query): (&str, &str) = target.split_once(URL_QUERY).unwrap_or((target, ""));
    let path: &str = if raw_path.is_empty() {
        DEFAULT_HTTP_PATH
    } else {
        let pbytes: &[u8] = raw_path.as_bytes();
        let plen: usize = pbytes.len();
        let mut ppos: usize = 0;
        #[cfg(target_arch = "aarch64")]
        if plen >= 16 {
            let ptr: *const u8 = pbytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..plen`.
            unsafe {
                let vla: uint8x16_t = vdupq_n_u8(b'a');
                let vlz: uint8x16_t = vdupq_n_u8(b'z');
                let vua: uint8x16_t = vdupq_n_u8(b'A');
                let vuz: uint8x16_t = vdupq_n_u8(b'Z');
                let v0: uint8x16_t = vdupq_n_u8(b'0');
                let v9: uint8x16_t = vdupq_n_u8(b'9');
                let vslash: uint8x16_t = vdupq_n_u8(ROOT_PATH_U8);
                let vdash: uint8x16_t = vdupq_n_u8(HYPHEN_U8);
                let vunder: uint8x16_t = vdupq_n_u8(UNDERSCORE_U8);
                while ppos + 16 <= plen {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(ppos));
                    let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                    let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                    let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                    let is_sep: uint8x16_t = vorrq_u8(
                        vceqq_u8(chunk, vslash),
                        vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder)),
                    );
                    let ok: uint8x16_t =
                        vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_sep));
                    if vminvq_u8(ok) == 0 {
                        break;
                    }
                    ppos += 16;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if plen >= 16 {
            let ptr: *const u8 = pbytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..plen`.
            unsafe {
                let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
                let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
                let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
                let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
                let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
                let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
                let vslash: __m128i = _mm_set1_epi8(ROOT_PATH_U8 as i8);
                let vdash: __m128i = _mm_set1_epi8(HYPHEN_U8 as i8);
                let vunder: __m128i = _mm_set1_epi8(UNDERSCORE_U8 as i8);
                while ppos + 16 <= plen {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(ppos).cast::<__m128i>());
                    let is_lower: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                    let is_upper: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                    let is_sep: __m128i = _mm_or_si128(
                        _mm_cmpeq_epi8(chunk, vslash),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder)),
                    );
                    let ok: __m128i = _mm_or_si128(
                        _mm_or_si128(is_lower, is_upper),
                        _mm_or_si128(is_digit, is_sep),
                    );
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        break;
                    }
                    ppos += 16;
                }
            }
        }
        let mut prev_p: u8 = if ppos > 0 { pbytes[ppos - 1] } else { 0 };
        while ppos < plen {
            let byte: u8 = pbytes[ppos];
            if !FAST_URL_PATH_LUT[usize::from(byte)] {
                return None;
            }
            if prev_p == ROOT_PATH_U8 && (byte == POINT_U8 || byte == PERCENT_U8) {
                return None;
            }
            prev_p = byte;
            ppos += 1;
        }
        raw_path
    };
    let qbytes: &[u8] = query.as_bytes();
    let qlen: usize = qbytes.len();
    let mut qpos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if qlen >= 16 {
        let ptr: *const u8 = qbytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..qlen`.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(0x21);
            let vmax: uint8x16_t = vdupq_n_u8(0x7e);
            let vquote: uint8x16_t = vdupq_n_u8(QUOTE_U8);
            let vlt: uint8x16_t = vdupq_n_u8(b'<');
            let vgt: uint8x16_t = vdupq_n_u8(b'>');
            let vbt: uint8x16_t = vdupq_n_u8(b'`');
            while qpos + 16 <= qlen {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(qpos));
                let in_range: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vmin), vcleq_u8(chunk, vmax));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vlt)),
                    vorrq_u8(vceqq_u8(chunk, vgt), vceqq_u8(chunk, vbt)),
                );
                let ok: uint8x16_t = vandq_u8(in_range, vmvnq_u8(bad));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                qpos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if qlen >= 16 {
        let ptr: *const u8 = qbytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..qlen`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(SPACE_U8 as i8);
            let vdel: __m128i = _mm_set1_epi8(0x7f);
            let vquote: __m128i = _mm_set1_epi8(QUOTE_U8 as i8);
            let vlt: __m128i = _mm_set1_epi8(b'<' as i8);
            let vgt: __m128i = _mm_set1_epi8(b'>' as i8);
            let vbt: __m128i = _mm_set1_epi8(b'`' as i8);
            while qpos + 16 <= qlen {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(qpos).cast::<__m128i>());
                let in_range: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vspace), _mm_cmplt_epi8(chunk, vdel));
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vlt)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vgt), _mm_cmpeq_epi8(chunk, vbt)),
                );
                let ok: __m128i = _mm_andnot_si128(bad, in_range);
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                qpos += 16;
            }
        }
    }
    while qpos < qlen {
        if !FAST_URL_QUERY_LUT[usize::from(qbytes[qpos])] {
            return None;
        }
        qpos += 1;
    }
    Some(FastUrlParts {
        is_https,
        host,
        port,
        path,
        query,
    })
}

/// Copies `src` into uninitialized destination memory at `base + *offset` and advances `*offset`.
///
/// # Arguments
///
/// - `*mut u8` - Base pointer of the caller-reserved destination buffer.
/// - `&mut usize` - Current byte write offset inside the destination buffer.
/// - `&[u8]` - Source byte slice to copy.
///
/// # Safety
///
/// Caller must guarantee `*offset + src.len()` does not exceed the destination allocation capacity
/// and `src` does not overlap the destination range.
#[inline(always)]
unsafe fn write_uninit_bytes(base: *mut u8, offset: &mut usize, src: &[u8]) {
    let len: usize = src.len();
    if len > 0 {
        // SAFETY: Preconditions guarantee non-overlapping in-bounds write.
        unsafe {
            ptr::copy_nonoverlapping(src.as_ptr(), base.add(*offset), len);
        }
        *offset += len;
    }
}

/// Writes one byte into uninitialized destination memory at `base + *offset` and advances `*offset`.
///
/// # Arguments
///
/// - `*mut u8` - Base pointer of the caller-reserved destination buffer.
/// - `&mut usize` - Current byte write offset inside the destination buffer.
/// - `u8` - Byte value to write.
///
/// # Safety
///
/// Caller must guarantee `*offset < capacity` of the destination buffer.
#[inline(always)]
unsafe fn write_uninit_byte(base: *mut u8, offset: &mut usize, byte: u8) {
    // SAFETY: Precondition guarantees `*offset` is strictly within capacity.
    unsafe {
        base.add(*offset).write(byte);
    }
    *offset += 1;
}

/// Validates outgoing headers and serializes an HTTP/1 request into a stack or pooled heap buffer.
///
/// # Arguments
///
/// - `&HttpRequest` - Outgoing request with headers and body.
/// - `&FastUrlParts<'_>` - Borrowed URL components for the target origin and request path.
/// - `&str` - Validated HTTP method token.
/// - `bool` - Whether the method is `HEAD`.
/// - `&str` - Validated HTTP version token.
///
/// # Returns
///
/// - `Result<WireRequestBuf, RequestError>` - Serialized wire request buffer, or a validation error.
pub(crate) fn try_build_wire_request_parts(
    request: &HttpRequest,
    target: &FastUrlParts<'_>,
    method_token: &str,
    is_head: bool,
    version: &str,
) -> Result<WireRequestBuf, RequestError> {
    let host_value: &str = target.host;
    let path: &str = target.path;
    let query: &str = target.query;
    let headers: &HashMap<String, String> = request.get_headers();
    let body_slice: &[u8] = if is_head {
        &[]
    } else {
        request.get_body().as_slice()
    };
    let mut cl_digits_buf: [u8; 20] = [0u8; 20];
    let cl_digits: &[u8] = format_req_usize(body_slice.len(), &mut cl_digits_buf);
    let mut port_digits_buf: [u8; 20] = [0u8; 20];
    let is_default_port: bool = (target.is_https && target.port == HTTPS_DEFAULT_PORT)
        || (!target.is_https && target.port == HTTP_DEFAULT_PORT);
    let port_digits: &[u8] = if is_default_port {
        &[]
    } else {
        format_req_usize(usize::from(target.port), &mut port_digits_buf)
    };
    if headers.is_empty() {
        let tail: &[u8] = if request.get_config().get_keep_alive() {
            DEFAULT_WIRE_TAIL_KEEP_ALIVE
        } else {
            DEFAULT_WIRE_TAIL_CLOSE
        };
        let needs_brackets: bool = host_value.contains(':') && !host_value.starts_with('[');
        let query_extra: usize = if query.is_empty() { 0 } else { 1 + query.len() };
        let port_extra: usize = if port_digits.is_empty() {
            0
        } else {
            1 + port_digits.len()
        };
        let bracket_extra: usize = if needs_brackets { 2 } else { 0 };
        let total_len: usize = method_token.len()
            + 1
            + path.len()
            + query_extra
            + 1
            + version.len()
            + HTTP_BR_BYTES.len()
            + HOST.len()
            + HEADER_VALUE_SEPARATOR.len()
            + bracket_extra
            + host_value.len()
            + port_extra
            + HTTP_BR_BYTES.len()
            + CONTENT_LENGTH.len()
            + HEADER_VALUE_SEPARATOR.len()
            + cl_digits.len()
            + tail.len()
            + body_slice.len();
        let mut stack_buf: [MaybeUninit<u8>; WIRE_REQUEST_STACK_CAP] =
            [const { MaybeUninit::uninit() }; WIRE_REQUEST_STACK_CAP];
        let mut heap_buf: Vec<u8> = if total_len <= WIRE_REQUEST_STACK_CAP {
            Vec::new()
        } else {
            take_client_buffer(total_len)
        };
        let base: *mut u8 = if total_len <= WIRE_REQUEST_STACK_CAP {
            stack_buf.as_mut_ptr().cast::<u8>()
        } else {
            heap_buf.as_mut_ptr()
        };
        let mut off: usize = 0;
        // SAFETY: Selected buffer has capacity `>= total_len`, matching the exact sum of every write below.
        unsafe {
            write_uninit_bytes(base, &mut off, method_token.as_bytes());
            write_uninit_byte(base, &mut off, SPACE_U8);
            write_uninit_bytes(base, &mut off, path.as_bytes());
            if !query.is_empty() {
                write_uninit_byte(base, &mut off, QUERY_U8);
                write_uninit_bytes(base, &mut off, query.as_bytes());
            }
            write_uninit_byte(base, &mut off, SPACE_U8);
            write_uninit_bytes(base, &mut off, version.as_bytes());
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
            write_uninit_bytes(base, &mut off, HOST.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            if needs_brackets {
                write_uninit_byte(base, &mut off, LBRACKET_U8);
                write_uninit_bytes(base, &mut off, host_value.as_bytes());
                write_uninit_byte(base, &mut off, RBRACKET_U8);
            } else {
                write_uninit_bytes(base, &mut off, host_value.as_bytes());
            }
            if !port_digits.is_empty() {
                write_uninit_byte(base, &mut off, COLON_U8);
                write_uninit_bytes(base, &mut off, port_digits);
            }
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
            write_uninit_bytes(base, &mut off, CONTENT_LENGTH.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, cl_digits);
            write_uninit_bytes(base, &mut off, tail);
            write_uninit_bytes(base, &mut off, body_slice);
            if total_len > WIRE_REQUEST_STACK_CAP {
                heap_buf.set_len(off);
            }
        }
        return if total_len <= WIRE_REQUEST_STACK_CAP {
            Ok(WireRequestBuf {
                stack: stack_buf,
                stack_len: off,
                heap: None,
            })
        } else {
            Ok(WireRequestBuf {
                stack: stack_buf,
                stack_len: 0,
                heap: Some(heap_buf),
            })
        };
    }
    let mut has_host: bool = false;
    let mut has_content_length: bool = false;
    let mut has_accept: bool = false;
    let mut has_user_agent: bool = false;
    let mut has_connection: bool = false;
    let mut custom_headers_len: usize = 0;
    for (name, value) in headers {
        if !is_valid_header_name(name.as_bytes()) || !is_valid_header_value(value.as_bytes()) {
            return Err(RequestError::Request(INVALID_REQUEST_HEADER.to_owned()));
        }
        match name.len() {
            4 if name.eq_ignore_ascii_case(HOST) => has_host = true,
            6 if name.eq_ignore_ascii_case(ACCEPT) => has_accept = true,
            10 if name.eq_ignore_ascii_case(USER_AGENT) => has_user_agent = true,
            10 if name.eq_ignore_ascii_case(CONNECTION) => has_connection = true,
            14 if name.eq_ignore_ascii_case(CONTENT_LENGTH) => has_content_length = true,
            _ => {}
        }
        custom_headers_len +=
            name.len() + HEADER_VALUE_SEPARATOR.len() + value.len() + HTTP_BR_BYTES.len();
    }
    let needs_brackets: bool = host_value.contains(':') && !host_value.starts_with('[');
    let query_extra: usize = if query.is_empty() { 0 } else { 1 + query.len() };
    let conn_val: &[u8] = if request.get_config().get_keep_alive() {
        KEEP_ALIVE.as_bytes()
    } else {
        CLOSE.as_bytes()
    };
    let mut total_len: usize = method_token.len()
        + 1
        + path.len()
        + query_extra
        + 1
        + version.len()
        + HTTP_BR_BYTES.len()
        + custom_headers_len
        + HTTP_BR_BYTES.len()
        + body_slice.len();
    if !has_host {
        total_len += HOST.len()
            + HEADER_VALUE_SEPARATOR.len()
            + host_value.len()
            + if needs_brackets { 2 } else { 0 }
            + if port_digits.is_empty() {
                0
            } else {
                1 + port_digits.len()
            }
            + HTTP_BR_BYTES.len();
    }
    if !has_content_length {
        total_len += CONTENT_LENGTH.len()
            + HEADER_VALUE_SEPARATOR.len()
            + cl_digits.len()
            + HTTP_BR_BYTES.len();
    }
    if !has_accept {
        total_len +=
            ACCEPT.len() + HEADER_VALUE_SEPARATOR.len() + ACCEPT_ANY.len() + HTTP_BR_BYTES.len();
    }
    if !has_user_agent {
        total_len +=
            USER_AGENT.len() + HEADER_VALUE_SEPARATOR.len() + APP_NAME.len() + HTTP_BR_BYTES.len();
    }
    if !has_connection {
        total_len +=
            CONNECTION.len() + HEADER_VALUE_SEPARATOR.len() + conn_val.len() + HTTP_BR_BYTES.len();
    }
    let mut stack_buf: [MaybeUninit<u8>; WIRE_REQUEST_STACK_CAP] =
        [const { MaybeUninit::uninit() }; WIRE_REQUEST_STACK_CAP];
    let mut heap_buf: Vec<u8> = if total_len <= WIRE_REQUEST_STACK_CAP {
        Vec::new()
    } else {
        take_client_buffer(total_len)
    };
    let base: *mut u8 = if total_len <= WIRE_REQUEST_STACK_CAP {
        stack_buf.as_mut_ptr().cast::<u8>()
    } else {
        heap_buf.as_mut_ptr()
    };
    let mut off: usize = 0;
    // SAFETY: Selected buffer has capacity `>= total_len`, matching the exact sum of every write below.
    unsafe {
        write_uninit_bytes(base, &mut off, method_token.as_bytes());
        write_uninit_byte(base, &mut off, SPACE_U8);
        write_uninit_bytes(base, &mut off, path.as_bytes());
        if !query.is_empty() {
            write_uninit_byte(base, &mut off, QUERY_U8);
            write_uninit_bytes(base, &mut off, query.as_bytes());
        }
        write_uninit_byte(base, &mut off, SPACE_U8);
        write_uninit_bytes(base, &mut off, version.as_bytes());
        write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        for (name, value) in headers {
            write_uninit_bytes(base, &mut off, name.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, value.as_bytes());
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        if !has_host {
            write_uninit_bytes(base, &mut off, HOST.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            if needs_brackets {
                write_uninit_byte(base, &mut off, LBRACKET_U8);
                write_uninit_bytes(base, &mut off, host_value.as_bytes());
                write_uninit_byte(base, &mut off, RBRACKET_U8);
            } else {
                write_uninit_bytes(base, &mut off, host_value.as_bytes());
            }
            if !port_digits.is_empty() {
                write_uninit_byte(base, &mut off, COLON_U8);
                write_uninit_bytes(base, &mut off, port_digits);
            }
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        if !has_content_length {
            write_uninit_bytes(base, &mut off, CONTENT_LENGTH.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, cl_digits);
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        if !has_accept {
            write_uninit_bytes(base, &mut off, ACCEPT.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, ACCEPT_ANY.as_bytes());
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        if !has_user_agent {
            write_uninit_bytes(base, &mut off, USER_AGENT.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, APP_NAME.as_bytes());
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        if !has_connection {
            write_uninit_bytes(base, &mut off, CONNECTION.as_bytes());
            write_uninit_bytes(base, &mut off, HEADER_VALUE_SEPARATOR);
            write_uninit_bytes(base, &mut off, conn_val);
            write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        }
        write_uninit_bytes(base, &mut off, HTTP_BR_BYTES);
        write_uninit_bytes(base, &mut off, body_slice);
        if total_len > WIRE_REQUEST_STACK_CAP {
            heap_buf.set_len(off);
        }
    }
    if total_len <= WIRE_REQUEST_STACK_CAP {
        Ok(WireRequestBuf {
            stack: stack_buf,
            stack_len: off,
            heap: None,
        })
    } else {
        Ok(WireRequestBuf {
            stack: stack_buf,
            stack_len: 0,
            heap: Some(heap_buf),
        })
    }
}

/// Serializes an HTTP/1 request directly into `out` from borrowed URL slices without extra allocations.
///
/// # Arguments
///
/// - `&HttpRequest` - Outgoing request with validated headers and body.
/// - `&FastUrlParts<'_>` - Borrowed URL components for the target origin and request path.
/// - `&str` - Validated HTTP method token.
/// - `bool` - Whether the method is `HEAD`.
/// - `&str` - Validated HTTP version token.
/// - `&mut Vec<u8>` - Destination wire buffer (cleared before writing).
#[cfg(test)]
pub(crate) fn build_wire_request_parts_into(
    request: &HttpRequest,
    target: &FastUrlParts<'_>,
    method_token: &str,
    is_head: bool,
    version: &str,
    out: &mut Vec<u8>,
) {
    out.clear();
    if let Ok(wire) = try_build_wire_request_parts(request, target, method_token, is_head, version)
    {
        out.extend_from_slice(wire.as_slice());
        wire.recycle();
    }
}

/// Reports whether the outgoing request opts out of HTTP keep-alive connection pooling.
///
/// # Arguments
///
/// - `&HttpRequest` - Request configuration and headers.
///
/// # Returns
///
/// - `bool` - `true` when `keep_alive` is disabled or a `Connection: close` header is present.
pub(crate) fn request_disables_keep_alive(request: &HttpRequest) -> bool {
    if !request.get_config().get_keep_alive() {
        return true;
    }
    for (name, value) in request.get_headers() {
        if name.eq_ignore_ascii_case(CONNECTION)
            && value
                .split(',')
                .any(|tok: &str| tok.trim().eq_ignore_ascii_case(CLOSE))
        {
            return true;
        }
    }
    false
}

/// Reports whether a [`RequestError`] is a transient transport or timeout error eligible for retry.
///
/// # Arguments
///
/// - `&RequestError` - The error returned by one request attempt.
///
/// # Returns
///
/// - `bool` - `true` for I/O resets, truncated EOFs, and timeouts; `false` for deterministic validation/framing errors.
pub(crate) fn is_retryable_error(error: &RequestError) -> bool {
    match error {
        RequestError::ReadTimeout(_) | RequestError::HttpRequestPartsInsufficient(_) => true,
        RequestError::Request(msg) => !matches!(
            msg.as_str(),
            INVALID_REQUEST_HEADER
                | INVALID_HTTP_METHOD
                | INVALID_HTTP_VERSION
                | INVALID_RESPONSE_FRAMING
                | RESPONSE_TOO_LARGE
                | TOO_MANY_INTERIM_RESPONSES
                | PROXY_AUTH_ERROR
                | PROXY_CONNECT_FAILED
                | PROXY_HEAD_TOO_LARGE
                | SOCKS5_HANDSHAKE_FAILED
                | SOCKS5_AUTH_FAILED
                | SOCKS5_CONNECT_REJECTED
                | H2_ALPN_MISMATCH
                | MISSING_REDIRECT_URL
                | REDIRECT_URL_DEAD_LOOP
                | MAX_REDIRECT_TIMES_EXCEEDED
        ),
        _ => false,
    }
}

/// Computes exponential backoff duration in milliseconds for retry attempt `attempt`.
///
/// # Arguments
///
/// - `usize` - Zero-based retry index.
///
/// # Returns
///
/// - `Duration` - Bounded exponential backoff duration.
pub(crate) fn retry_backoff_duration(attempt: usize) -> Duration {
    let shift: u32 = (attempt.min(5)) as u32;
    let ms: u64 = BASE_RETRY_BACKOFF_MS
        .saturating_mul(1u64 << shift)
        .min(MAX_RETRY_BACKOFF_MS);
    Duration::from_millis(ms)
}

/// Reports whether an HTTP request method is safe to retry automatically on transport or 5xx errors.
///
/// # Arguments
///
/// - `&Method` - The HTTP request method.
///
/// # Returns
///
/// - `bool` - `true` for RFC 9110 idempotent methods (`GET`, `HEAD`, `PUT`, `DELETE`, `OPTIONS`).
pub(crate) fn is_idempotent_method(method: &Method) -> bool {
    matches!(
        method,
        Method::Get | Method::Head | Method::Put | Method::Delete | Method::Options
    )
}

/// Reports whether an HTTP status code is transient and eligible for retry.
///
/// # Arguments
///
/// - `usize` - Response status code.
///
/// # Returns
///
/// - `bool` - `true` for `429`, `502`, `503`, `504`.
pub(crate) fn is_retryable_status(status: usize) -> bool {
    [429, 502, 503, 504].contains(&status)
}

/// Computes the retry delay for a retryable response, honoring integer `Retry-After` on `429`/`503`.
///
/// # Arguments
///
/// - `&HttpResponse` - Retryable HTTP response.
/// - `usize` - Zero-based retry attempt index.
///
/// # Returns
///
/// - `Duration` - Bounded delay duration before the next attempt.
pub(crate) fn retry_delay_for_response(resp: &HttpResponse, attempt: usize) -> Duration {
    let status: usize = resp.get_status_code();
    if (status == 429 || status == 503)
        && let Some(raw) = resp.get_header(HEADER_RETRY_AFTER)
        && let Ok(secs) = raw.trim().parse::<u64>()
    {
        let ms: u64 = secs.saturating_mul(1000).min(MAX_RETRY_AFTER_MS);
        return Duration::from_millis(ms);
    }
    retry_backoff_duration(attempt)
}

/// Executes one asynchronous HTTP/2 (`h2` ALPN over TLS or cleartext `h2c`) exchange with connection pooling.
///
/// # Arguments
///
/// - `&HttpRequest` - Outgoing request configuration, headers, and body.
/// - `H2ExchangeTarget<'_>` - Target metadata, borrowed URL components, and pool lookup key.
///
/// # Returns
///
/// - `Result<(HttpResponse, Option<Vec<u8>>), RequestError>` - Parsed HTTP/2 response and optional redirect target.
pub(crate) async fn send_h2_exchange_async(
    request: &HttpRequest,
    target: H2ExchangeTarget<'_>,
) -> Result<(HttpResponse, Option<Vec<u8>>), RequestError> {
    let mut attempted_pooled: bool = false;
    let pool_enabled: bool = !request_disables_keep_alive(request);
    loop {
        let (mut ready_sender, from_pool): (SendRequest<Bytes>, bool) = if pool_enabled
            && !attempted_pooled
            && let Some(existing) = get_h2_sender(target.lookup)
        {
            match existing.ready().await {
                Ok(ready) => (ready, true),
                Err(_) => {
                    remove_h2_sender(target.lookup);
                    attempted_pooled = true;
                    continue;
                }
            }
        } else {
            let fresh: SendRequest<Bytes> = Box::pin(establish_h2_sender(
                request,
                target.url.host,
                target.url.port,
                target.url.is_https,
            ))
            .await?;
            if pool_enabled {
                put_h2_sender(target.lookup, fresh.clone());
            }
            (fresh, false)
        };
        let exchange: Result<(HttpResponse, Option<Vec<u8>>), RequestError> =
            run_h2_request_on_sender(&mut ready_sender, request, &target).await;
        if let Err(ref err) = exchange
            && from_pool
            && is_retryable_error(err)
        {
            remove_h2_sender(target.lookup);
            if is_idempotent_method(&request.get_method()) {
                attempted_pooled = true;
                continue;
            }
        }
        return exchange;
    }
}

/// Converts an [`h2::Error`] into a [`RequestError::Request`].
///
/// # Arguments
///
/// - `h2::Error` - The HTTP/2 transport or protocol error.
///
/// # Returns
///
/// - `RequestError` - Wrapped request error carrying the formatted message.
fn map_h2_error(error: h2::Error) -> RequestError {
    RequestError::Request(error.to_string())
}

/// Establishes a new multiplexed HTTP/2 client connection with wide flow-control windows and spawns its driver.
///
/// # Arguments
///
/// - `&HttpRequest` - Request carrying proxy, TLS roots, and timeout settings.
/// - `&str` - Target host.
/// - `u16` - Target TCP port.
/// - `bool` - Whether TLS + `h2` ALPN should be negotiated.
///
/// # Returns
///
/// - `Result<SendRequest<Bytes>, RequestError>` - Ready multiplexed HTTP/2 request sender.
async fn establish_h2_sender(
    request: &HttpRequest,
    host: &str,
    port: u16,
    is_https: bool,
) -> Result<SendRequest<Bytes>, RequestError> {
    let stream: AsyncClientTransport = request.open_async_stream_h2(host, port, is_https).await?;
    let mut h2_builder: Builder = Builder::new();
    h2_builder
        .initial_window_size(H2_INITIAL_STREAM_WINDOW)
        .initial_connection_window_size(H2_INITIAL_CONN_WINDOW)
        .max_frame_size(H2_MAX_FRAME_SIZE);
    let (sender, conn): (SendRequest<Bytes>, _) =
        h2_builder.handshake(stream).await.map_err(map_h2_error)?;
    tokio::spawn(async move {
        let _: Result<(), h2::Error> = conn.await;
    });
    Ok(sender)
}

/// Formats and parses an HTTP/2 request [`Uri`] using a stack buffer for common URL lengths.
///
/// Properly brackets IPv6 literals and omits default HTTP/HTTPS ports.
///
/// # Arguments
///
/// - `&FastUrlParts<'_>` - Borrowed scheme, host, port, path, and query components.
///
/// # Returns
///
/// - `Result<Uri, RequestError>` - Valid HTTP/2 target URI.
fn build_h2_uri(url: &FastUrlParts<'_>) -> Result<Uri, RequestError> {
    let scheme: &[u8] = if url.is_https {
        HTTPS_LOWERCASE.as_bytes()
    } else {
        HTTP_SCHEME.as_bytes()
    };
    let host_bytes: &[u8] = url.host.as_bytes();
    let needs_brackets: bool = url.host.contains(':') && !url.host.starts_with('[');
    let is_default_port: bool = (url.is_https && url.port == HTTPS_DEFAULT_PORT)
        || (!url.is_https && url.port == HTTP_DEFAULT_PORT);
    let mut port_buf: [u8; 20] = [0u8; 20];
    let port_slice: &[u8] = if is_default_port {
        &[]
    } else {
        format_req_usize(usize::from(url.port), &mut port_buf)
    };
    let path_bytes: &[u8] = if url.path.is_empty() {
        DEFAULT_HTTP_PATH.as_bytes()
    } else {
        url.path.as_bytes()
    };
    let query_bytes: &[u8] = url.query.as_bytes();
    let total_len: usize = scheme.len()
        + 3
        + host_bytes.len()
        + if needs_brackets { 2 } else { 0 }
        + if port_slice.is_empty() {
            0
        } else {
            1 + port_slice.len()
        }
        + path_bytes.len()
        + if query_bytes.is_empty() {
            0
        } else {
            1 + query_bytes.len()
        };
    if total_len <= H2_URI_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; H2_URI_STACK_CAP] =
            [const { MaybeUninit::uninit() }; H2_URI_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut off: usize = 0;
        // SAFETY: `total_len <= H2_URI_STACK_CAP` equals the exact sum of every write below.
        let uri_bytes: &[u8] = unsafe {
            write_uninit_bytes(base, &mut off, scheme);
            write_uninit_bytes(base, &mut off, SCHEME_SEPARATOR_BYTES);
            if needs_brackets {
                write_uninit_byte(base, &mut off, LBRACKET_U8);
            }
            write_uninit_bytes(base, &mut off, host_bytes);
            if needs_brackets {
                write_uninit_byte(base, &mut off, RBRACKET_U8);
            }
            if !port_slice.is_empty() {
                write_uninit_byte(base, &mut off, COLON_U8);
                write_uninit_bytes(base, &mut off, port_slice);
            }
            write_uninit_bytes(base, &mut off, path_bytes);
            if !query_bytes.is_empty() {
                write_uninit_byte(base, &mut off, QUERY_U8);
                write_uninit_bytes(base, &mut off, query_bytes);
            }
            slice::from_raw_parts(base, off)
        };
        return Uri::try_from(uri_bytes)
            .map_err(|_| RequestError::InvalidUrl(HttpStatus::BadRequest));
    }
    let mut owned: Vec<u8> = take_client_buffer(total_len);
    owned.extend_from_slice(scheme);
    owned.extend_from_slice(SCHEME_SEPARATOR_BYTES);
    if needs_brackets {
        owned.push(LBRACKET_U8);
    }
    owned.extend_from_slice(host_bytes);
    if needs_brackets {
        owned.push(RBRACKET_U8);
    }
    if !port_slice.is_empty() {
        owned.push(COLON_U8);
        owned.extend_from_slice(port_slice);
    }
    owned.extend_from_slice(path_bytes);
    if !query_bytes.is_empty() {
        owned.push(QUERY_U8);
        owned.extend_from_slice(query_bytes);
    }
    let parsed: Result<Uri, RequestError> = Uri::try_from(owned.as_slice())
        .map_err(|_| RequestError::InvalidUrl(HttpStatus::BadRequest));
    return_client_buffer(owned);
    parsed
}

/// Sends an HTTP/2 request body honoring stream and connection flow-control windows for payloads > 64 KiB.
///
/// # Arguments
///
/// - `&mut SendStream<Bytes>` - Active HTTP/2 request body stream.
/// - `&[u8]` - Complete request body payload bytes.
///
/// # Returns
///
/// - `Result<(), RequestError>` - `Ok(())` once all payload bytes and `END_STREAM` are emitted.
async fn send_h2_body_flow_controlled(
    send_stream: &mut SendStream<Bytes>,
    body_bytes: &[u8],
) -> Result<(), RequestError> {
    let mut offset: usize = 0;
    let total: usize = body_bytes.len();
    while offset < total {
        let remaining: usize = total - offset;
        send_stream.reserve_capacity(remaining);
        let granted: usize =
            match poll_fn(|cx: &mut Context<'_>| send_stream.poll_capacity(cx)).await {
                Some(Ok(cap)) => cap,
                _ => return Err(RequestError::Request(H2_SEND_CAPACITY_CLOSED.to_owned())),
            };
        let take: usize = granted.min(remaining);
        let next_offset: usize = offset + take;
        let is_final: bool = next_offset == total;
        send_stream
            .send_data(
                Bytes::copy_from_slice(&body_bytes[offset..next_offset]),
                is_final,
            )
            .map_err(map_h2_error)?;
        offset = next_offset;
    }
    Ok(())
}

/// Sends one HTTP/2 request over a ready [`SendRequest<Bytes>`] and collects the bounded response.
///
/// # Arguments
///
/// - `&mut SendRequest<Bytes>` - Ready HTTP/2 client sender.
/// - `&HttpRequest` - Outgoing request.
/// - `&H2ExchangeTarget<'_>` - Target metadata and borrowed URL components.
///
/// # Returns
///
/// - `Result<(HttpResponse, Option<Vec<u8>>), RequestError>` - Parsed response and optional redirect target.
async fn run_h2_request_on_sender(
    sender: &mut SendRequest<Bytes>,
    request: &HttpRequest,
    target: &H2ExchangeTarget<'_>,
) -> Result<(HttpResponse, Option<Vec<u8>>), RequestError> {
    let method: http::Method = match target.method_token {
        GET => http::Method::GET,
        POST => http::Method::POST,
        PUT => http::Method::PUT,
        DELETE => http::Method::DELETE,
        PATCH => http::Method::PATCH,
        HEAD => http::Method::HEAD,
        OPTIONS => http::Method::OPTIONS,
        _ => http::Method::from_bytes(target.method_token.as_bytes())
            .map_err(|_| RequestError::Request(INVALID_HTTP_METHOD.to_owned()))?,
    };
    let uri: Uri = build_h2_uri(&target.url)?;
    let mut proto_req: Request<()> = Request::new(());
    *proto_req.method_mut() = method;
    *proto_req.uri_mut() = uri;
    let req_headers: &mut HeaderMap = proto_req.headers_mut();
    req_headers.reserve(request.get_headers().len() + 2);
    let mut has_accept: bool = false;
    let mut has_user_agent: bool = false;
    for (name, value) in request.get_headers() {
        let skip_hop_by_hop: bool = match name.len() {
            4 => name.eq_ignore_ascii_case(HOST),
            7 => name.eq_ignore_ascii_case(REQ_HDR_UPGRADE),
            10 => name.eq_ignore_ascii_case(CONNECTION) || name.eq_ignore_ascii_case(KEEP_ALIVE),
            17 => name.eq_ignore_ascii_case(HEADER_TRANSFER_ENCODING),
            _ => false,
        };
        if skip_hop_by_hop {
            continue;
        }
        if name.len() == 6 && name.eq_ignore_ascii_case(ACCEPT) {
            has_accept = true;
        } else if name.len() == 10 && name.eq_ignore_ascii_case(USER_AGENT) {
            has_user_agent = true;
        }
        let header_name: HeaderName = match try_static_req_header_name(name) {
            Some(static_name) => static_name,
            None => HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| RequestError::Request(INVALID_REQUEST_HEADER.to_owned()))?,
        };
        let header_value: HeaderValue = HeaderValue::from_bytes(value.as_bytes())
            .map_err(|_| RequestError::Request(INVALID_REQUEST_HEADER.to_owned()))?;
        req_headers.append(header_name, header_value);
    }
    if !has_accept {
        req_headers.append(
            HeaderName::from_static(ACCEPT),
            HeaderValue::from_static(ACCEPT_ANY),
        );
    }
    if !has_user_agent {
        req_headers.append(
            HeaderName::from_static(USER_AGENT),
            HeaderValue::from_static(APP_NAME),
        );
    }
    let body_bytes: &[u8] = if target.is_head {
        &[]
    } else {
        request.get_body().as_slice()
    };
    let end_of_stream: bool = body_bytes.is_empty();
    let (response_fut, mut send_stream) = sender
        .send_request(proto_req, end_of_stream)
        .map_err(map_h2_error)?;
    if !end_of_stream {
        send_h2_body_flow_controlled(&mut send_stream, body_bytes).await?;
    }
    let proto_resp: Response<RecvStream> = response_fut.await.map_err(map_h2_error)?;
    let status: StatusCode = proto_resp.status();
    let status_code: usize = usize::from(status.as_u16());
    let reason_phrase: String = if status == StatusCode::OK {
        "OK".to_owned()
    } else {
        status
            .canonical_reason()
            .map(str::to_owned)
            .unwrap_or_else(|| HttpStatus::phrase_ref(status_code).to_owned())
    };
    let h2_headers_len: usize = proto_resp.headers().len();
    let mut headers: HashMapXxHash3_64<String, String> = if h2_headers_len > 0 {
        HashMap::with_capacity_and_hasher(h2_headers_len, BuildHasherDefault::default())
    } else {
        HttpResponse::new_response_headers()
    };
    let is_redirect_status: bool = [301, 302, 303, 307, 308].contains(&status_code);
    let mut redirect_url: Option<Vec<u8>> = None;
    let mut content_length_hint: usize = 0;
    for (name, value) in proto_resp.headers() {
        let key_str: &str = name.as_str();
        let val_bytes: &[u8] = value.as_bytes();
        let val_cow: Cow<'_, str> = match from_utf8(val_bytes) {
            Ok(s) => Cow::Borrowed(s),
            Err(_) => String::from_utf8_lossy(val_bytes),
        };
        if is_redirect_status && key_str == LOCATION && redirect_url.is_none() {
            redirect_url = Some(val_bytes.to_vec());
        } else if key_str == CONTENT_LENGTH {
            let mut parsed: usize = 0;
            for &byte in val_bytes {
                parsed = parsed
                    .saturating_mul(10)
                    .saturating_add(usize::from(byte.wrapping_sub(ASCII_ZERO)));
            }
            content_length_hint = parsed.min(H2_MAX_PREALLOC_BODY_BYTES);
        }
        if key_str == SET_COOKIE
            && let Some(existing) = headers.get_mut(SET_COOKIE)
        {
            existing.push(SET_COOKIE_DELIMITER);
            existing.push_str(val_cow.as_ref());
        } else {
            headers.insert(key_str.to_owned(), val_cow.into_owned());
        }
    }
    let mut body: Vec<u8> = Vec::new();
    if !target.is_head {
        let mut recv_stream: RecvStream = proto_resp.into_body();
        while let Some(chunk_res) = recv_stream.data().await {
            let chunk: Bytes = chunk_res.map_err(map_h2_error)?;
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
            }
            if body.is_empty() && recv_stream.is_end_stream() {
                let release_len: usize = chunk.len();
                body = Vec::from(chunk);
                let _: Result<(), h2::Error> =
                    recv_stream.flow_control().release_capacity(release_len);
                break;
            }
            if body.is_empty() && content_length_hint > chunk.len() {
                body.reserve(content_length_hint);
            }
            body.extend_from_slice(&chunk);
            let _: Result<(), h2::Error> = recv_stream.flow_control().release_capacity(chunk.len());
        }
    }
    let response: HttpResponse = HttpResponse {
        version: HttpVersion::Http2,
        status_code,
        reason_phrase,
        headers,
        body,
    };
    Ok((response, redirect_url))
}
