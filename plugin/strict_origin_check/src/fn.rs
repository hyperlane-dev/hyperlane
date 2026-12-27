use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an incoming HTTP [`Method`] to its corresponding `METHOD_BIT_*` bitflag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Unique bitflag for standard methods or [`METHOD_BIT_OTHER`] for custom methods.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Computes the 64-bit length prefilter mask bit for `len` (clamping lengths `>= 64` into bit 63).
///
/// # Arguments
///
/// - `usize` - String byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    let shift: usize = len.min(63);
    1u64 << shift
}

/// Finds the first index of `needle` inside `bytes` using 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - Target ASCII delimiter byte.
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
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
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
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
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
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]) ^ repeat;
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
            if mask != 0 {
                return Some(idx + ((mask.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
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

/// Compares two byte slices for ASCII case-insensitive equality using 16-byte NEON/SSE2 or scalar folding.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice to compare.
/// - `&[u8]` - Second byte slice to compare.
///
/// # Returns
///
/// - `bool` - `true` when both slices have identical length and ASCII case-insensitive bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_ignore_ascii_case_simd(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let lptr: *const u8 = left.as_ptr();
        let rptr: *const u8 = right.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            let vcase: uint8x16_t = vdupq_n_u8(BYTE_ASCII_CASE_BIT);
            while idx + 16 <= len {
                let lc: uint8x16_t = vld1q_u8(lptr.add(idx));
                let rc: uint8x16_t = vld1q_u8(rptr.add(idx));
                let l_upper: uint8x16_t = vandq_u8(vcgeq_u8(lc, va), vcleq_u8(lc, vz));
                let r_upper: uint8x16_t = vandq_u8(vcgeq_u8(rc, va), vcleq_u8(rc, vz));
                let l_low: uint8x16_t = vorrq_u8(lc, vandq_u8(l_upper, vcase));
                let r_low: uint8x16_t = vorrq_u8(rc, vandq_u8(r_upper, vcase));
                if vminvq_u8(vceqq_u8(l_low, r_low)) == 0 {
                    return false;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let lptr: *const u8 = left.as_ptr();
        let rptr: *const u8 = right.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
            let vz_p1: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
            let vcase: __m128i = _mm_set1_epi8(BYTE_ASCII_CASE_BIT as i8);
            while idx + 16 <= len {
                let lc: __m128i = _mm_loadu_si128(lptr.add(idx).cast::<__m128i>());
                let rc: __m128i = _mm_loadu_si128(rptr.add(idx).cast::<__m128i>());
                let l_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(lc, va_m1), _mm_cmplt_epi8(lc, vz_p1));
                let r_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(rc, va_m1), _mm_cmplt_epi8(rc, vz_p1));
                let l_low: __m128i = _mm_or_si128(lc, _mm_and_si128(l_upper, vcase));
                let r_low: __m128i = _mm_or_si128(rc, _mm_and_si128(r_upper, vcase));
                if _mm_movemask_epi8(_mm_cmpeq_epi8(l_low, r_low)) != 0xFFFF {
                    return false;
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        if !left[idx].eq_ignore_ascii_case(&right[idx]) {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates that `bytes` consists solely of safe printable ASCII bytes (`0x20..=0x7E` or `0x21..=0x7E`).
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII byte slice.
/// - `bool` - When `true`, spaces (`0x20`) are allowed; when `false`, only `0x21..=0x7E` are allowed.
///
/// # Returns
///
/// - `bool` - `true` when every byte is within the permitted printable ASCII range.
#[inline]
pub(crate) fn is_safe_ascii_bytes(bytes: &[u8], allow_space: bool) -> bool {
    let min_byte: u8 = if allow_space {
        BYTE_SPACE
    } else {
        BYTE_PRINTABLE_MIN
    };
    bytes
        .iter()
        .all(|&b: &u8| b >= min_byte && b <= BYTE_PRINTABLE_MAX)
}

/// Parses a W3C `Sec-Fetch-Site` header value into a typed [`FetchSiteToken`].
///
/// # Arguments
///
/// - `&str` - Raw `Sec-Fetch-Site` header value.
///
/// # Returns
///
/// - `FetchSiteToken` - Parsed site classification token.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_fetch_site_token(raw: &str) -> FetchSiteToken {
    let trimmed: &[u8] = raw.as_bytes().trim_ascii();
    match trimmed.len() {
        4 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_NONE.as_bytes()) => FetchSiteToken::None,
        9 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_SAME_SITE.as_bytes()) => {
            FetchSiteToken::SameSite
        }
        10 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_CROSS_SITE.as_bytes()) => {
            FetchSiteToken::CrossSite
        }
        11 if eq_ignore_ascii_case_simd(trimmed, TOKEN_SITE_SAME_ORIGIN.as_bytes()) => {
            FetchSiteToken::SameOrigin
        }
        _ => FetchSiteToken::Unknown,
    }
}

/// Looks up the latest header value case-insensitively on large header maps (`len > 16`).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Latest header value slice, if present.
#[inline]
fn lookup_request_header_large<'a>(
    headers: &'a RequestHeaders,
    lowercase_name: &str,
) -> Option<&'a str> {
    if let Some(vals) = headers.get(lowercase_name) {
        return vals.back().map(String::as_str);
    }
    for (name, vals) in headers {
        if eq_ignore_ascii_case_simd(name.as_bytes(), lowercase_name.as_bytes()) {
            return vals.back().map(String::as_str);
        }
    }
    None
}

/// Extracts `Sec-Fetch-Site`, `Origin`, `Referer`, `Host`, `X-Forwarded-Host`, `X-Forwarded-Proto`, and `Cookie` in one pass.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `bool` - Whether `X-Forwarded-Host` and `X-Forwarded-Proto` should be extracted.
///
/// # Returns
///
/// - `ExtractedOriginHeaders<'a>` - Extracted header slice references and presence flags.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_origin_headers<'a>(
    request: &'a Request,
    trust_proxy_headers: bool,
) -> ExtractedOriginHeaders<'a> {
    let headers: &RequestHeaders = request.get_headers();
    let mut out: ExtractedOriginHeaders<'a> = ExtractedOriginHeaders::default();
    if headers.len() <= HEADER_LINEAR_SCAN_LIMIT {
        for (name, vals) in headers {
            let Some(val) = vals.back() else {
                continue;
            };
            let name_bytes: &[u8] = name.as_bytes();
            match name_bytes.len() {
                4 if eq_ignore_ascii_case_simd(name_bytes, REQ_HDR_HOST.as_bytes()) => {
                    out.host = Some(val.as_str());
                }
                6 if eq_ignore_ascii_case_simd(name_bytes, REQ_HDR_ORIGIN.as_bytes()) => {
                    out.origin = Some(val.as_str());
                }
                6 if eq_ignore_ascii_case_simd(name_bytes, REQ_HDR_COOKIE.as_bytes()) => {
                    out.has_cookie = true;
                }
                7 if eq_ignore_ascii_case_simd(name_bytes, REQ_HDR_REFERER.as_bytes()) => {
                    out.referer = Some(val.as_str());
                }
                14 if eq_ignore_ascii_case_simd(name_bytes, REQ_HDR_SEC_FETCH_SITE.as_bytes()) => {
                    out.fetch_site = Some(parse_fetch_site_token(val.as_str()));
                }
                16 if trust_proxy_headers
                    && eq_ignore_ascii_case_simd(
                        name_bytes,
                        REQ_HDR_X_FORWARDED_HOST.as_bytes(),
                    ) =>
                {
                    out.forwarded_host = Some(val.as_str());
                }
                17 if trust_proxy_headers
                    && eq_ignore_ascii_case_simd(
                        name_bytes,
                        REQ_HDR_X_FORWARDED_PROTO.as_bytes(),
                    ) =>
                {
                    out.forwarded_proto = Some(val.as_str());
                }
                _ => {}
            }
        }
    } else {
        out.origin = lookup_request_header_large(headers, REQ_HDR_ORIGIN);
        out.referer = lookup_request_header_large(headers, REQ_HDR_REFERER);
        out.host = lookup_request_header_large(headers, REQ_HDR_HOST);
        out.fetch_site = lookup_request_header_large(headers, REQ_HDR_SEC_FETCH_SITE)
            .map(parse_fetch_site_token);
        out.has_cookie = lookup_request_header_large(headers, REQ_HDR_COOKIE).is_some();
        if trust_proxy_headers {
            out.forwarded_host = lookup_request_header_large(headers, REQ_HDR_X_FORWARDED_HOST);
            out.forwarded_proto = lookup_request_header_large(headers, REQ_HDR_X_FORWARDED_PROTO);
        }
    }
    if out.host.is_none() && !request.get_host().is_empty() {
        out.host = Some(request.get_host().as_str());
    }
    out
}

/// Parses an ASCII decimal TCP port (`1..=65535`) without allocating.
///
/// # Arguments
///
/// - `&[u8]` - Decimal port digit bytes.
///
/// # Returns
///
/// - `Option<u16>` - Parsed non-zero port number, or `None` if malformed or out of range.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_port_bytes(bytes: &[u8]) -> Option<u16> {
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut val: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val * 10 + u32::from(b - b'0');
    }
    if val == 0 || val > u32::from(u16::MAX) {
        return None;
    }
    Some(val as u16)
}

/// Strips the scheme's default port (`80` for HTTP, `443` for HTTPS).
///
/// # Arguments
///
/// - `OriginScheme` - Origin scheme.
/// - `Option<u16>` - Explicit port if present.
///
/// # Returns
///
/// - `Option<u16>` - Non-default port, or `None` when default or absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_port(scheme: OriginScheme, port: Option<u16>) -> Option<u16> {
    match (scheme, port) {
        (OriginScheme::Http, Some(DEFAULT_HTTP_PORT))
        | (OriginScheme::Https, Some(DEFAULT_HTTPS_PORT)) => None,
        (_, other) => other,
    }
}

/// Parses an authority (`host` or `host:port` or `[ipv6]:port`) into `(host, optional_port)`.
///
/// # Arguments
///
/// - `&'a str` - Trimmed authority string without userinfo or path.
///
/// # Returns
///
/// - `Option<(&'a str, Option<u16>)>` - Validated host slice and optional explicit port.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_authority_host_port<'a>(authority: &'a str) -> Option<(&'a str, Option<u16>)> {
    let bytes: &[u8] = authority.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == BYTE_LBRACKET {
        let close_pos: usize = find_byte_simd(bytes, BYTE_RBRACKET)?;
        if close_pos <= 1 {
            return None;
        }
        let host: &'a str = &authority[..=close_pos];
        let tail: &[u8] = &bytes[close_pos + 1..];
        if tail.is_empty() {
            return Some((host, None));
        }
        if tail[0] != BYTE_COLON {
            return None;
        }
        let port: u16 = parse_port_bytes(&tail[1..])?;
        return Some((host, Some(port)));
    }
    let mut colon_pos: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == BYTE_COLON {
            if colon_pos.is_some() {
                return None;
            }
            colon_pos = Some(idx);
        } else if !(b.is_ascii_alphanumeric() || b == b'-' || b == BYTE_DOT || b == b'_') {
            return None;
        }
    }
    if let Some(colon) = colon_pos {
        if colon == 0 {
            return None;
        }
        let port: u16 = parse_port_bytes(&bytes[colon + 1..])?;
        return Some((&authority[..colon], Some(port)));
    }
    Some((authority, None))
}

/// Parses an `Origin` (`allow_path = false`) or `Referer` (`allow_path = true`) value into normalized `(scheme, host, non_default_port)`.
///
/// # Arguments
///
/// - `&'a str` - Raw `Origin` or `Referer` header string.
/// - `bool` - When `true`, allows trailing `/path`, `?query`, or `#fragment` as in `Referer`.
///
/// # Returns
///
/// - `Option<ParsedOriginParts<'a>>` - Parsed `(scheme, host, normalized_port)` or `None` if malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_origin_parts<'a>(
    raw: &'a str,
    allow_path: bool,
) -> Option<ParsedOriginParts<'a>> {
    let trimmed: &'a str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let (scheme, rest): (OriginScheme, &'a str) = if bytes.len() > PREFIX_HTTPS.len()
        && eq_ignore_ascii_case_simd(&bytes[..PREFIX_HTTPS.len()], PREFIX_HTTPS.as_bytes())
    {
        (OriginScheme::Https, &trimmed[PREFIX_HTTPS.len()..])
    } else if bytes.len() > PREFIX_HTTP.len()
        && eq_ignore_ascii_case_simd(&bytes[..PREFIX_HTTP.len()], PREFIX_HTTP.as_bytes())
    {
        (OriginScheme::Http, &trimmed[PREFIX_HTTP.len()..])
    } else {
        return None;
    };
    let rest_bytes: &[u8] = rest.as_bytes();
    let mut auth_end: usize = rest_bytes.len();
    for (idx, &b) in rest_bytes.iter().enumerate() {
        if b == BYTE_SLASH || b == BYTE_QUERY || b == BYTE_HASH {
            if !allow_path {
                return None;
            }
            auth_end = idx;
            break;
        }
    }
    let authority: &'a str = &rest[..auth_end];
    let (host, raw_port): (&'a str, Option<u16>) = parse_authority_host_port(authority)?;
    let port: Option<u16> = normalize_port(scheme, raw_port);
    Some((scheme, host, port))
}

/// Formats normalized lowercase origin bytes (`scheme://host[:port]`) into `dst` without heap allocation.
///
/// # Arguments
///
/// - `OriginScheme` - Normalized scheme.
/// - `&str` - Validated host slice (lowercased into `dst`).
/// - `Option<u16>` - Optional non-default TCP port.
/// - `&'a mut OriginStackBuf` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Normalized ASCII origin string backed by `dst`, or `None` if exceeding capacity.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_normalized_origin_into<'a>(
    scheme: OriginScheme,
    host: &str,
    port: Option<u16>,
    dst: &'a mut OriginStackBuf,
) -> Option<&'a str> {
    let prefix: &[u8] = match scheme {
        OriginScheme::Http => PREFIX_HTTP.as_bytes(),
        OriginScheme::Https => PREFIX_HTTPS.as_bytes(),
    };
    let mut port_digits: [u8; 5] = [0u8; 5];
    let port_len: usize = if let Some(p) = port {
        let mut rem: u16 = p;
        let mut cursor: usize = 5;
        while rem > 0 {
            cursor -= 1;
            port_digits[cursor] = b'0' + (rem % 10) as u8;
            rem /= 10;
        }
        5 - cursor
    } else {
        0
    };
    let extra_port: usize = if port_len > 0 { 1 + port_len } else { 0 };
    let total: usize = prefix.len() + host.len() + extra_port;
    if total > ORIGIN_STACK_CAP {
        return None;
    }
    let base: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `total <= ORIGIN_STACK_CAP`, all writes stay in `0..total`, and every byte is ASCII.
    unsafe {
        copy_nonoverlapping(prefix.as_ptr(), base, prefix.len());
        let mut pos: usize = prefix.len();
        for &b in host.as_bytes() {
            base.add(pos).write(b.to_ascii_lowercase());
            pos += 1;
        }
        if port_len > 0 {
            base.add(pos).write(BYTE_COLON);
            pos += 1;
            let start: usize = 5 - port_len;
            copy_nonoverlapping(port_digits.as_ptr().add(start), base.add(pos), port_len);
            pos += port_len;
        }
        let slice: &[u8] = from_raw_parts(base.cast_const(), pos);
        Some(from_utf8_unchecked(slice))
    }
}

/// Extracts the first comma-separated trimmed token from a forwarded header value.
///
/// # Arguments
///
/// - `&'a str` - Raw `X-Forwarded-Host` or `X-Forwarded-Proto` header value.
///
/// # Returns
///
/// - `&'a str` - First trimmed token slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn first_forwarded_token<'a>(raw: &'a str) -> &'a str {
    let slice: &'a str = match find_byte_simd(raw.as_bytes(), BYTE_COMMA) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    slice.trim()
}

/// Parses an `X-Forwarded-Proto` token (`http` or `https`, case-insensitive).
///
/// # Arguments
///
/// - `&str` - Trimmed forwarded proto token.
///
/// # Returns
///
/// - `Option<OriginScheme>` - Parsed scheme or `None` if invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_scheme_token(raw: &str) -> Option<OriginScheme> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() == 5 && eq_ignore_ascii_case_simd(bytes, SCHEME_HTTPS.as_bytes()) {
        return Some(OriginScheme::Https);
    }
    if bytes.len() == 4 && eq_ignore_ascii_case_simd(bytes, SCHEME_HTTP.as_bytes()) {
        return Some(OriginScheme::Http);
    }
    None
}

/// Checks whether a parsed origin matches the request's dynamic target host and scheme.
///
/// # Arguments
///
/// - `ParsedOriginParts<'_>` - Candidate `(scheme, host, normalized_port)`.
/// - `Option<&str>` - Target host authority (`X-Forwarded-Host` or `Host`).
/// - `Option<&str>` - Optional `X-Forwarded-Proto` header when trusted.
/// - `Option<OriginScheme>` - Optional configured default target scheme.
///
/// # Returns
///
/// - `bool` - `true` when scheme (if constrained), host, and default-normalized port match.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn origin_matches_target(
    candidate: ParsedOriginParts<'_>,
    target_authority_raw: Option<&str>,
    forwarded_proto: Option<&str>,
    default_scheme: Option<OriginScheme>,
) -> bool {
    let Some(target_raw) = target_authority_raw else {
        return false;
    };
    let target_trimmed: &str = target_raw.trim();
    let Some((target_host, target_raw_port)) = parse_authority_host_port(target_trimmed) else {
        return false;
    };
    let (cand_scheme, cand_host, cand_port): ParsedOriginParts<'_> = candidate;
    let required_scheme: Option<OriginScheme> = if let Some(proto_raw) = forwarded_proto {
        let token: &str = first_forwarded_token(proto_raw);
        let Some(parsed) = parse_scheme_token(token) else {
            return false;
        };
        Some(parsed)
    } else {
        default_scheme
    };
    if let Some(req_scheme) = required_scheme
        && req_scheme != cand_scheme
    {
        return false;
    }
    let norm_target_port: Option<u16> = normalize_port(cand_scheme, target_raw_port);
    cand_port == norm_target_port
        && eq_ignore_ascii_case_simd(cand_host.as_bytes(), target_host.as_bytes())
}

/// Validates and compiles a configured trusted origin entry (exact or `*.example.com` wildcard).
///
/// # Arguments
///
/// - `&str` - Raw configured trusted origin pattern.
///
/// # Returns
///
/// - `Result<(Option<Box<str>>, Option<CompiledWildcardOrigin>), StrictOriginCheckError>` - Either an exact normalized origin or a compiled wildcard rule.
pub(crate) fn compile_trusted_origin_entry(
    raw: &str,
) -> Result<(Option<Box<str>>, Option<CompiledWildcardOrigin>), StrictOriginCheckError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let (scheme, rest): (OriginScheme, &str) = if bytes.len() > PREFIX_HTTPS.len()
        && eq_ignore_ascii_case_simd(&bytes[..PREFIX_HTTPS.len()], PREFIX_HTTPS.as_bytes())
    {
        (OriginScheme::Https, &trimmed[PREFIX_HTTPS.len()..])
    } else if bytes.len() > PREFIX_HTTP.len()
        && eq_ignore_ascii_case_simd(&bytes[..PREFIX_HTTP.len()], PREFIX_HTTP.as_bytes())
    {
        (OriginScheme::Http, &trimmed[PREFIX_HTTP.len()..])
    } else {
        return Err(StrictOriginCheckError::InvalidTrustedOrigin(raw.to_owned()));
    };
    if let Some(after_star) = rest.strip_prefix(WILDCARD_HOST_PREFIX) {
        let Some((base_host, raw_port)) = parse_authority_host_port(after_star) else {
            return Err(StrictOriginCheckError::InvalidTrustedOrigin(raw.to_owned()));
        };
        if base_host.starts_with('[') || !base_host.contains('.') || base_host.starts_with('.') {
            return Err(StrictOriginCheckError::InvalidTrustedOrigin(raw.to_owned()));
        }
        let mut dot_suffix: String = String::with_capacity(1 + base_host.len());
        dot_suffix.push('.');
        dot_suffix.push_str(&base_host.to_ascii_lowercase());
        let port: Option<u16> = normalize_port(scheme, raw_port);
        return Ok((
            None,
            Some(CompiledWildcardOrigin {
                scheme,
                dot_suffix: dot_suffix.into_boxed_str(),
                port,
            }),
        ));
    }
    let Some((parsed_scheme, host, port)) = parse_origin_parts(trimmed, false) else {
        return Err(StrictOriginCheckError::InvalidTrustedOrigin(raw.to_owned()));
    };
    let mut stack: OriginStackBuf = [const { MaybeUninit::uninit() }; ORIGIN_STACK_CAP];
    let Some(norm) = format_normalized_origin_into(parsed_scheme, host, port, &mut stack) else {
        return Err(StrictOriginCheckError::InvalidTrustedOrigin(raw.to_owned()));
    };
    Ok((Some(Box::from(norm)), None))
}

/// Validates and normalizes a configured excluded path or prefix rule.
///
/// # Arguments
///
/// - `&str` - Raw path rule starting with `/`.
///
/// # Returns
///
/// - `Result<String, StrictOriginCheckError>` - Normalized path without trailing slash (except `"/"`).
pub(crate) fn normalize_path_rule(raw: &str) -> Result<String, StrictOriginCheckError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with(ROOT_PATH)
        || !is_safe_ascii_bytes(trimmed.as_bytes(), false)
        || trimmed
            .bytes()
            .any(|b: u8| b == BYTE_QUERY || b == BYTE_HASH)
    {
        return Err(StrictOriginCheckError::InvalidPathRule(raw.to_owned()));
    }
    let normalized: &str = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    };
    if normalized.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(normalized.to_owned())
}

/// Normalizes an incoming request path slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw `Request::get_path()`.
///
/// # Returns
///
/// - `&str` - Normalized path slice without trailing slash (except `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(raw: &str) -> &str {
    if raw.is_empty() {
        return ROOT_PATH;
    }
    if raw.len() == 1 {
        return raw;
    }
    let stripped: &str = raw.trim_end_matches('/');
    if stripped.is_empty() {
        ROOT_PATH
    } else {
        stripped
    }
}

/// Checks whether `path` matches segment-bounded `prefix` (exact or followed by `/`).
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized non-root prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path == prefix` or `path` starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if path.len() < prefix.len() || !path.as_bytes().starts_with(prefix.as_bytes()) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == BYTE_SLASH
}

/// Checks whether a comma-separated `Vary` header value already contains `token` or `*`.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
/// - `&[u8]` - Candidate `Vary` token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `token` is already present or `Vary` is `*`.
#[cfg(test)]
#[inline]
pub(crate) fn vary_contains_token_simd(vary_val: &[u8], token: &[u8]) -> bool {
    let mut rest: &[u8] = vary_val;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed == VARY_WILDCARD.as_bytes() || eq_ignore_ascii_case_simd(trimmed, token) {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Checks in a single pass whether a comma-separated `Vary` value already contains `*`, `Origin`, or `Sec-Fetch-Site`.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
///
/// # Returns
///
/// - `(bool, bool)` - `(has_origin_or_star, has_sec_fetch_site_or_star)`.
#[inline]
pub(crate) fn vary_has_strict_tokens_single_pass(vary_val: &[u8]) -> (bool, bool) {
    let mut has_origin: bool = false;
    let mut has_sfs: bool = false;
    let mut rest: &[u8] = vary_val;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        match trimmed.len() {
            1 if trimmed[0] == b'*' => return (true, true),
            6 if eq_ignore_ascii_case_simd(trimmed, HEADER_ORIGIN.as_bytes()) => {
                has_origin = true;
            }
            14 if eq_ignore_ascii_case_simd(trimmed, HEADER_SEC_FETCH_SITE.as_bytes()) => {
                has_sfs = true;
            }
            _ => {}
        }
        if (has_origin && has_sfs) || next.is_empty() {
            return (has_origin, has_sfs);
        }
        rest = next;
    }
}

/// Stamps or deduplicates `Vary: Origin, Sec-Fetch-Site` on `response` using a stack merge buffer and compact-map scan.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or updated.
#[inline]
pub(crate) fn merge_strict_origin_vary(response: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(DEFAULT_STRICT_ORIGIN_VARY.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
        return true;
    }
    let existing_slot: Option<&mut VecDeque<String>> =
        if headers.capacity() <= HEADER_LINEAR_SCAN_LIMIT {
            headers
                .iter_mut()
                .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == VARY)
                .map(|(_, v): (&String, &mut VecDeque<String>)| v)
        } else {
            headers.get_mut(VARY)
        };
    let Some(values) = existing_slot else {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(DEFAULT_STRICT_ORIGIN_VARY.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), deque);
        return true;
    };
    let Some(last) = values.back_mut() else {
        values.push_back(DEFAULT_STRICT_ORIGIN_VARY.to_owned());
        return true;
    };
    let existing: &[u8] = last.as_bytes();
    let trimmed_existing: &[u8] = existing.trim_ascii();
    if trimmed_existing == VARY_WILDCARD.as_bytes() {
        return false;
    }
    if trimmed_existing.is_empty() {
        last.clear();
        last.push_str(DEFAULT_STRICT_ORIGIN_VARY);
        return true;
    }
    let (has_origin, has_sfs): (bool, bool) = vary_has_strict_tokens_single_pass(existing);
    if has_origin && has_sfs {
        return false;
    }
    let mut stack_buf: VaryMergeStack = [const { MaybeUninit::uninit() }; VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
    // SAFETY: Total appended bytes for `", Origin, Sec-Fetch-Site"` is at most 24 bytes (`<= VARY_MERGE_STACK_CAP = 64`).
    unsafe {
        if !has_origin {
            copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
            stack_len += COMMA_SPACE.len();
            copy_nonoverlapping(
                HEADER_ORIGIN.as_ptr(),
                dst.add(stack_len),
                HEADER_ORIGIN.len(),
            );
            stack_len += HEADER_ORIGIN.len();
        }
        if !has_sfs {
            copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
            stack_len += COMMA_SPACE.len();
            copy_nonoverlapping(
                HEADER_SEC_FETCH_SITE.as_ptr(),
                dst.add(stack_len),
                HEADER_SEC_FETCH_SITE.len(),
            );
            stack_len += HEADER_SEC_FETCH_SITE.len();
        }
        let suffix: &str = from_utf8_unchecked(from_raw_parts(dst.cast_const(), stack_len));
        last.push_str(suffix);
    }
    true
}

/// Replaces any existing case-variant of `lowercase_name` in `headers` with `value`, avoiding SipHash and `retain` on compact lowercase maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response header map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_case_insensitive(
    headers: &mut ResponseHeaders,
    lowercase_name: &str,
    value: &str,
) {
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lowercase_name.to_owned(), deque);
        return;
    }
    let target_len: usize = lowercase_name.len();
    if headers.capacity() <= HEADER_LINEAR_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut has_mixed: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == lowercase_name {
                exact_slot = Some(v);
            } else if eq_ignore_ascii_case_simd(k.as_bytes(), lowercase_name.as_bytes()) {
                has_mixed = true;
            }
        }
        if !has_mixed {
            if let Some(vals) = exact_slot {
                if vals.len() == 1 {
                    if vals[0].as_str() != value {
                        vals[0].clear();
                        vals[0].push_str(value);
                    }
                } else {
                    vals.clear();
                    vals.push_back(value.to_owned());
                }
                return;
            }
            let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
            deque.push_back(value.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(lowercase_name.to_owned(), deque);
            return;
        }
    }
    headers.retain(|name: &String, _: &mut VecDeque<String>| {
        name.as_str() == lowercase_name
            || !eq_ignore_ascii_case_simd(name.as_bytes(), lowercase_name.as_bytes())
    });
    if let Some(vals) = headers.get_mut(lowercase_name) {
        if vals.len() == 1 {
            if vals[0].as_str() != value {
                vals[0].clear();
                vals[0].push_str(value);
            }
        } else {
            vals.clear();
            vals.push_back(value.to_owned());
        }
    } else {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lowercase_name.to_owned(), deque);
    }
}

/// Builds frozen HTTP/1.1 rejection wire bytes (full response and `HEAD` header-only frame).
///
/// # Arguments
///
/// - `usize` - HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&str` - Rejection body payload.
/// - `bool` - Whether `Vary: Origin, Sec-Fetch-Site` is included.
/// - `bool` - Whether `X-Origin-Check-Action: blocked` is included.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(full_wire_frame, head_only_wire_frame)`.
pub(crate) fn build_frozen_reject_wires(
    status: usize,
    content_type: &str,
    body: &str,
    inject_vary: bool,
    emit_action_header: bool,
) -> (Box<[u8]>, Box<[u8]>) {
    let reason: &'static str = HttpStatus::phrase_ref(status);
    let mut head: Vec<u8> = Vec::with_capacity(192);
    head.extend_from_slice(WIRE_HTTP_1_1_PREFIX.as_bytes());
    head.extend_from_slice(status.to_string().as_bytes());
    head.push(BYTE_SPACE);
    head.extend_from_slice(reason.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    head.extend_from_slice(content_type.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    head.extend_from_slice(body.len().to_string().as_bytes());
    if inject_vary {
        head.extend_from_slice(WIRE_VARY_PREFIX.as_bytes());
        head.extend_from_slice(DEFAULT_STRICT_ORIGIN_VARY.as_bytes());
    }
    if emit_action_header {
        head.extend_from_slice(WIRE_ACTION_PREFIX.as_bytes());
        head.extend_from_slice(ACTION_BLOCKED.as_bytes());
    }
    head.extend_from_slice(WIRE_KEEP_ALIVE_END.as_bytes());
    let head_wire: Box<[u8]> = head.clone().into_boxed_slice();
    head.extend_from_slice(body.as_bytes());
    (head.into_boxed_slice(), head_wire)
}

/// Finds an immutable attribute slot by preformatted `map_key`, using linear scan on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Stored attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Finds a mutable attribute slot by preformatted `map_key`, using linear scan on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, slot) in attrs.iter_mut() {
            if key.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Borrows [`StrictOriginCheckSummary`] from `ctx` without cloning any `String` fields.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&StrictOriginCheckSummary>` - Borrowed summary if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref(ctx: &Context) -> Option<&StrictOriginCheckSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_SUMMARY_MAP_KEY)
        .and_then(|val: &ArcAnySendSync| val.downcast_ref::<StrictOriginCheckSummary>())
}

/// Reads decision metadata and optionally marks `vary_injected = true` in place without cloning `StrictOriginCheckSummary`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `bool` - Whether `Vary` was injected or modified on this response.
///
/// # Returns
///
/// - `Option<(StrictOriginCheckDecision, bool)>` - `(decision, monitor_only)` when a summary slot was present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_and_mark_vary_in_place(
    ctx: &mut Context,
    vary_changed: bool,
) -> Option<(StrictOriginCheckDecision, bool)> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot: &mut ArcAnySendSync = find_attr_mut(attrs, ATTR_SUMMARY_MAP_KEY)?;
    if vary_changed {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<StrictOriginCheckSummary>()
        {
            let decision: StrictOriginCheckDecision = existing.get_decision();
            let monitor_only: bool = existing.get_monitor_only();
            let _: &mut StrictOriginCheckSummary = existing.set_vary_injected(true);
            return Some((decision, monitor_only));
        }
        let mut cloned: StrictOriginCheckSummary =
            slot.downcast_ref::<StrictOriginCheckSummary>()?.clone();
        let decision: StrictOriginCheckDecision = cloned.get_decision();
        let monitor_only: bool = cloned.get_monitor_only();
        let _: &mut StrictOriginCheckSummary = cloned.set_vary_injected(true);
        *slot = Arc::new(cloned);
        return Some((decision, monitor_only));
    }
    let existing: &StrictOriginCheckSummary = slot.downcast_ref::<StrictOriginCheckSummary>()?;
    Some((existing.get_decision(), existing.get_monitor_only()))
}

/// Stores [`StrictOriginCheckSummary`] in `ctx`, reusing an existing unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `StrictOriginCheckSummary` - Summary value to stash.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_summary_attr_reusing_slot(ctx: &mut Context, summary: StrictOriginCheckSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<StrictOriginCheckSummary>()
        {
            *existing = summary;
        } else {
            *slot = Arc::new(summary);
        }
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads a cloned [`StrictOriginCheckSummary`] from `ctx`, if present.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<StrictOriginCheckSummary>` - Cloned summary if stashed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_summary_attr(ctx: &Context) -> Option<StrictOriginCheckSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_SUMMARY_MAP_KEY)
        .and_then(|val: &ArcAnySendSync| val.downcast_ref::<StrictOriginCheckSummary>())
        .cloned()
}

/// Marks `ctx` with a zero-sized rejection marker staged by `try_handle_sync`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_reject_pending(ctx: &mut Context) {
    let marker: ArcAnySendSync =
        Arc::clone(REJECT_PENDING_ARC.get_or_init(|| Arc::new(StrictOriginRejectPending)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_REJECT_MAP_KEY.to_owned(), marker);
}

/// Consumes a staged synchronous rejection marker from `ctx`, returning whether one was present.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` previously staged a rejection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    attrs.remove(ATTR_REJECT_MAP_KEY).is_some()
}
