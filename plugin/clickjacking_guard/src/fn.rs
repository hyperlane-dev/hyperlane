use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|slot: &usize| *slot)
}

/// Marks `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Checks whether `bytes` contains any unsafe ASCII byte (`<= 0x20` or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate path, origin, or token byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control, whitespace, or DEL byte is present.
#[inline(always)]
pub(crate) fn has_unsafe_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
        let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, v_sp), vceqq_u8(chunk, v_del));
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
        let v_after_sp: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x21));
        let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let bad: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_after_sp),
                _mm_cmpeq_epi8(chunk, v_del),
            );
            if _mm_movemask_epi8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Formats `value` as ASCII decimal digits into `buf` without heap allocation.
///
/// # Arguments
///
/// - `usize` - Non-negative integer to format.
/// - `&mut [MaybeUninit<u8>; USIZE_STACK_BUF_LEN]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Initialized ASCII decimal byte slice inside `buf`.
#[inline(always)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; USIZE_STACK_BUF_LEN],
) -> &[u8] {
    let mut pos: usize = USIZE_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    unsafe {
        from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            USIZE_STACK_BUF_LEN - pos,
        )
    }
}

/// Validates and normalizes a configured path or prefix (must start with `/` and be ASCII-safe).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `ClickjackingGuardResult<String>` - Normalized path with trailing slashes trimmed except `"/"`.
pub(crate) fn normalize_config_path(raw: &str) -> ClickjackingGuardResult<String> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != BYTE_SLASH
        || has_unsafe_ascii_simd(bytes)
    {
        return Err(ClickjackingGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(ROOT_PATH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Reports whether `path` matches normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix (`"/"` or `"/seg..."` without trailing slash).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &path_bytes[..plen] == pb
}

/// Compiles normalized exact strings into either a linear small slice (`<= 8`) or `HashSetXxHash3_64`.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized exact strings.
///
/// # Returns
///
/// - `CompiledStringSet` - `(linear_small, hash_set_opt)`.
pub(crate) fn compile_string_set(mut items: Vec<String>) -> CompiledStringSet {
    items.sort_unstable();
    items.dedup();
    if items.len() <= LINEAR_SET_THRESHOLD {
        let small: Vec<Box<str>> = items.into_iter().map(String::into_boxed_str).collect();
        (small.into_boxed_slice(), None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for item in items {
            let _: bool = set.insert(item);
        }
        (Box::new([]), Some(set))
    }
}

/// Builds a 256-bit first-byte prefilter mask, root flag, and minimum length over normalized paths.
///
/// # Arguments
///
/// - `&[Box<str>]` - Normalized path entries.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) fn build_prefix_filter_meta(paths: &[Box<str>]) -> PrefixFilterMeta {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for path in paths {
        let pb: &[u8] = path.as_bytes();
        if pb.len() < min_len {
            min_len = pb.len();
        }
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root, min_len)
}

/// Validates a `report-to` CSP endpoint group token against RFC 9110 `tchar` syntax.
///
/// # Arguments
///
/// - `&str` - Candidate endpoint group token.
///
/// # Returns
///
/// - `ClickjackingGuardResult<String>` - Validated group token or [`ClickjackingGuardError::InvalidReportGroup`].
pub(crate) fn validate_report_group(raw: &str) -> ClickjackingGuardResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_REPORT_GROUP_LEN {
        return Err(ClickjackingGuardError::InvalidReportGroup(raw.to_owned()));
    }
    if !bytes.iter().all(|&b: &u8| HTTP_TCHAR_LUT[b as usize]) {
        return Err(ClickjackingGuardError::InvalidReportGroup(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Splits an authority slice (`host[:port]` or `[ipv6][:port]`) into `(host_slice, port_opt)`.
///
/// # Arguments
///
/// - `&'a str` - Raw authority substring without scheme or path.
///
/// # Returns
///
/// - `Option<(&'a str, Option<u16>)>` - Validated host slice and optional port number.
pub(crate) fn split_authority_host_port<'a>(authority: &'a str) -> Option<(&'a str, Option<u16>)> {
    let bytes: &[u8] = authority.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == BYTE_LBRACKET {
        let close_idx: usize = bytes.iter().position(|&b: &u8| b == BYTE_RBRACKET)?;
        let host: &'a str = &authority[..=close_idx];
        if close_idx <= 1 {
            return None;
        }
        let rest: &'a str = &authority[close_idx + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        let port_str: &'a str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, Some(port)));
    }
    if let Some(colon_idx) = bytes.iter().position(|&b: &u8| b == BYTE_COLON) {
        let host: &'a str = &authority[..colon_idx];
        let port_str: &'a str = &authority[colon_idx + 1..];
        if host.is_empty() || port_str.is_empty() {
            return None;
        }
        let port: u16 = port_str.parse::<u16>().ok()?;
        if port == 0 {
            return None;
        }
        return Some((host, Some(port)));
    }
    Some((authority, None))
}

/// Validates and normalizes a configured partner origin (`https://partner.example.com[:port]` or `https://*.partner.example.com`).
///
/// # Arguments
///
/// - `&str` - Raw configured origin string.
///
/// # Returns
///
/// - `ClickjackingGuardResult<NormalizedOriginEntry>` - Normalized origin rule metadata and canonical CSP token.
pub(crate) fn normalize_allowed_origin(
    raw: &str,
) -> ClickjackingGuardResult<NormalizedOriginEntry> {
    let trimmed: &str = raw.trim().trim_end_matches(ROOT_PATH);
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ORIGIN_LEN || has_unsafe_ascii_simd(bytes) {
        return Err(ClickjackingGuardError::InvalidOrigin(raw.to_owned()));
    }
    let (is_https, authority): (bool, &str) = if bytes.len() > SCHEME_HTTPS_PREFIX.len()
        && bytes[..SCHEME_HTTPS_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTPS_PREFIX.as_bytes())
    {
        (true, &trimmed[SCHEME_HTTPS_PREFIX.len()..])
    } else if bytes.len() > SCHEME_HTTP_PREFIX.len()
        && bytes[..SCHEME_HTTP_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTP_PREFIX.as_bytes())
    {
        (false, &trimmed[SCHEME_HTTP_PREFIX.len()..])
    } else {
        return Err(ClickjackingGuardError::InvalidOrigin(raw.to_owned()));
    };
    if authority.contains('/')
        || authority.contains('?')
        || authority.contains('#')
        || authority.contains('@')
    {
        return Err(ClickjackingGuardError::InvalidOrigin(raw.to_owned()));
    }
    let (raw_host, port_opt): (&str, Option<u16>) = split_authority_host_port(authority)
        .ok_or_else(|| ClickjackingGuardError::InvalidOrigin(raw.to_owned()))?;
    let (is_wildcard, host_body): (bool, &str) =
        if let Some(rest) = raw_host.strip_prefix(WILDCARD_HOST_PREFIX) {
            (true, rest)
        } else {
            (false, raw_host)
        };
    if host_body.is_empty()
        || host_body.starts_with('.')
        || host_body.ends_with('.')
        || (is_wildcard && !host_body.contains('.'))
    {
        return Err(ClickjackingGuardError::InvalidOrigin(raw.to_owned()));
    }
    if !host_body.bytes().all(|b: u8| HOST_CHAR_LUT[b as usize]) {
        return Err(ClickjackingGuardError::InvalidOrigin(raw.to_owned()));
    }
    let lower_body: String = host_body.to_ascii_lowercase();
    let default_port: u16 = if is_https {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    };
    let effective_port: Option<u16> = port_opt.filter(|&p: &u16| p != default_port);
    let scheme_prefix: &str = if is_https {
        SCHEME_HTTPS_PREFIX
    } else {
        SCHEME_HTTP_PREFIX
    };
    let mut canonical: String = String::with_capacity(trimmed.len());
    canonical.push_str(scheme_prefix);
    if is_wildcard {
        canonical.push_str(WILDCARD_HOST_PREFIX);
    }
    canonical.push_str(&lower_body);
    if let Some(p) = effective_port {
        canonical.push(':');
        let mut pbuf: [MaybeUninit<u8>; USIZE_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); USIZE_STACK_BUF_LEN];
        let pbytes: &[u8] = format_usize_stack(usize::from(p), &mut pbuf);
        let pstr: &str = unsafe { from_utf8_unchecked(pbytes) };
        canonical.push_str(pstr);
    }
    let stored_host: Box<str> = if is_wildcard {
        let mut dot_suffix: String = String::with_capacity(lower_body.len() + 1);
        dot_suffix.push('.');
        dot_suffix.push_str(&lower_body);
        dot_suffix.into_boxed_str()
    } else {
        lower_body.into_boxed_str()
    };
    Ok((
        is_https,
        stored_host,
        effective_port,
        is_wildcard,
        canonical,
    ))
}

/// Extracts `(is_https, host_slice, effective_port_opt)` from an incoming `Origin` or `Referer` header without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw `Origin` or `Referer` header value.
///
/// # Returns
///
/// - `Option<ParsedOriginParts<'a>>` - Parsed origin components, or `None` if malformed or non-HTTP(S).
#[inline]
pub(crate) fn parse_incoming_origin<'a>(raw: &'a str) -> Option<ParsedOriginParts<'a>> {
    let trimmed: &'a str = raw.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    let (is_https, after_scheme): (bool, &'a str) = if bytes.len() > SCHEME_HTTPS_PREFIX.len()
        && bytes[..SCHEME_HTTPS_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTPS_PREFIX.as_bytes())
    {
        (true, &trimmed[SCHEME_HTTPS_PREFIX.len()..])
    } else if bytes.len() > SCHEME_HTTP_PREFIX.len()
        && bytes[..SCHEME_HTTP_PREFIX.len()].eq_ignore_ascii_case(SCHEME_HTTP_PREFIX.as_bytes())
    {
        (false, &trimmed[SCHEME_HTTP_PREFIX.len()..])
    } else {
        return None;
    };
    let authority_end: usize = after_scheme
        .as_bytes()
        .iter()
        .position(|&b: &u8| b == BYTE_SLASH || b == b'?' || b == b'#')
        .unwrap_or(after_scheme.len());
    let authority: &'a str = &after_scheme[..authority_end];
    if authority.contains('@') {
        return None;
    }
    let (host, port_opt): (&'a str, Option<u16>) = split_authority_host_port(authority)?;
    let default_port: u16 = if is_https {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    };
    let effective_port: Option<u16> = port_opt.filter(|&p: &u16| p != default_port);
    Some((is_https, host, effective_port))
}

/// Checks whether an incoming `(is_https, host, port)` matches a single [`CompiledOriginRule`].
///
/// # Arguments
///
/// - `ParsedOriginParts<'_>` - Parsed incoming origin components.
/// - `&CompiledOriginRule` - Compiled allowlist entry.
///
/// # Returns
///
/// - `bool` - `true` when scheme, port, and host (exact or wildcard subdomain) match.
#[inline(always)]
pub(crate) fn origin_matches_rule(
    origin: ParsedOriginParts<'_>,
    rule: &CompiledOriginRule,
) -> bool {
    let (is_https, host, port): ParsedOriginParts<'_> = origin;
    if is_https != rule.is_https || port != rule.port {
        return false;
    }
    let pattern: &str = rule.host_pattern.as_ref();
    if !rule.is_wildcard {
        return host.len() == pattern.len() && host.eq_ignore_ascii_case(pattern);
    }
    host.len() > pattern.len()
        && host.as_bytes()[host.len() - pattern.len()..].eq_ignore_ascii_case(pattern.as_bytes())
}

/// Checks whether an incoming origin host/port matches the request `Host` header (same-origin check).
///
/// # Arguments
///
/// - `ParsedOriginParts<'_>` - Parsed incoming origin components.
/// - `&str` - Raw incoming `Host` request header value.
///
/// # Returns
///
/// - `bool` - `true` when hostname and effective port match.
#[inline(always)]
pub(crate) fn origin_matches_host(origin: ParsedOriginParts<'_>, raw_host: &str) -> bool {
    let (is_https, origin_host, origin_port): ParsedOriginParts<'_> = origin;
    let Some((req_host, req_port_raw)) = split_authority_host_port(raw_host.trim_ascii()) else {
        return false;
    };
    let default_port: u16 = if is_https {
        DEFAULT_HTTPS_PORT
    } else {
        DEFAULT_HTTP_PORT
    };
    let req_port: Option<u16> = req_port_raw.filter(|&p: &u16| p != default_port);
    origin_port == req_port
        && origin_host.len() == req_host.len()
        && origin_host.eq_ignore_ascii_case(req_host)
}

/// Reports whether `Sec-Fetch-Dest` designates a frame-embedding destination (`iframe`, `frame`, `embed`, `object`).
///
/// # Arguments
///
/// - `&str` - Raw `Sec-Fetch-Dest` header value.
///
/// # Returns
///
/// - `bool` - `true` when the request is a frame/embed destination.
#[inline(always)]
pub(crate) fn is_frame_fetch_dest(raw: &str) -> bool {
    let trimmed: &str = raw.trim_ascii();
    match trimmed.len() {
        5 => {
            trimmed.eq_ignore_ascii_case(FETCH_DEST_FRAME)
                || trimmed.eq_ignore_ascii_case(FETCH_DEST_EMBED)
        }
        6 => {
            trimmed.eq_ignore_ascii_case(FETCH_DEST_IFRAME)
                || trimmed.eq_ignore_ascii_case(FETCH_DEST_OBJECT)
        }
        _ => false,
    }
}

/// Extracts `Sec-Fetch-Dest`, `Sec-Fetch-Site`, `Origin`, `Referer`, and `Host` in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
///
/// # Returns
///
/// - `ScannedFrameHeaders<'a>` - Borrowed last values of framing-relevant headers.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_frame_headers<'a>(headers: &'a RequestHeaders) -> ScannedFrameHeaders<'a> {
    let mut out: ScannedFrameHeaders<'a> = ScannedFrameHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            match kb.len() {
                4 if kb == HOST.as_bytes() => {
                    out.host = vals.back().map(String::as_str);
                }
                6 if kb == HEADER_ORIGIN.as_bytes() => {
                    out.origin = vals.back().map(String::as_str);
                }
                7 if kb == REFERER.as_bytes() => {
                    out.referer = vals.back().map(String::as_str);
                }
                14 => {
                    if kb == HEADER_SEC_FETCH_DEST.as_bytes() {
                        out.sec_fetch_dest = vals.back().map(String::as_str);
                    } else if kb == HEADER_SEC_FETCH_SITE.as_bytes() {
                        out.sec_fetch_site = vals.back().map(String::as_str);
                    }
                }
                _ => {}
            }
        }
        return out;
    }
    out.sec_fetch_dest = headers
        .get(HEADER_SEC_FETCH_DEST)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.sec_fetch_site = headers
        .get(HEADER_SEC_FETCH_SITE)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.origin = headers
        .get(HEADER_ORIGIN)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.referer = headers
        .get(REFERER)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.host = headers
        .get(HOST)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out
}

/// Checks whether `raw_ct` represents an HTML document (`text/html` or `application/xhtml+xml`) using branchless packed `u64` matching.
///
/// # Arguments
///
/// - `&str` - Raw response `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type is `text/html` or `application/xhtml+xml`.
#[inline(always)]
pub(crate) fn is_html_content_type(raw_ct: &str) -> bool {
    let bytes: &[u8] = raw_ct.trim_ascii().as_bytes();
    let len: usize = bytes.len();
    if len >= TEXT_HTML_LEN {
        let w0: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]) | PACKED_ASCII_LOWER_MASK;
        if w0 == PACKED_TEXT_HTM
            && (bytes[8] | ASCII_LOWER_BIT) == BYTE_LOWER_L
            && (len == TEXT_HTML_LEN
                || bytes[TEXT_HTML_LEN] == BYTE_SEMICOLON
                || bytes[TEXT_HTML_LEN] == BYTE_SPACE
                || bytes[TEXT_HTML_LEN] == BYTE_TAB)
        {
            return true;
        }
        if len >= APP_XHTML_LEN && w0 == PACKED_APPLICAT {
            let w1: u64 = u64::from_le_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]) | PACKED_ASCII_LOWER_MASK;
            if w1 == PACKED_ION_XHTM
                && bytes[16..APP_XHTML_LEN].eq_ignore_ascii_case(XHTML_TAIL_BYTES)
                && (len == APP_XHTML_LEN
                    || bytes[APP_XHTML_LEN] == BYTE_SEMICOLON
                    || bytes[APP_XHTML_LEN] == BYTE_SPACE
                    || bytes[APP_XHTML_LEN] == BYTE_TAB)
            {
                return true;
            }
        }
    }
    false
}

/// Scans `headers` in a single pass for `Content-Type`, `X-Frame-Options`, and the target CSP header.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response headers map.
/// - `bool` - Whether `Content-Type` inspection is required (`html_only`).
/// - `bool` - Whether `X-Frame-Options` existence check is required.
/// - `Option<&str>` - Optional lowercase CSP header name (`content-security-policy` or report-only).
///
/// # Returns
///
/// - `ScannedResponseHeaders<'a>` - Borrowed response headers found in one pass.
#[inline(always)]
pub(crate) fn scan_response_headers_single_pass<'a>(
    headers: &'a ResponseHeaders,
    need_ct: bool,
    need_xfo: bool,
    csp_name_opt: Option<&str>,
) -> ScannedResponseHeaders<'a> {
    let mut out: ScannedResponseHeaders<'a> = ScannedResponseHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let csp_len: usize = csp_name_opt.map_or(0, str::len);
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if need_ct && klen == CONTENT_TYPE.len() && k.eq_ignore_ascii_case(CONTENT_TYPE) {
                out.content_type = vals.back().map(String::as_str);
            } else if need_xfo
                && klen == X_FRAME_OPTIONS.len()
                && k.eq_ignore_ascii_case(X_FRAME_OPTIONS)
            {
                out.has_xfo = !vals.is_empty();
            } else if let Some(csp_name) = csp_name_opt
                && klen == csp_len
                && k.eq_ignore_ascii_case(csp_name)
            {
                out.existing_csp = vals.back().map(String::as_str);
            }
        }
        return out;
    }
    if need_ct {
        out.content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
    }
    if need_xfo {
        out.has_xfo = headers
            .get(X_FRAME_OPTIONS)
            .is_some_and(|v: &VecDeque<String>| !v.is_empty());
    }
    if let Some(csp_name) = csp_name_opt {
        out.existing_csp = headers
            .get(csp_name)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
    }
    out
}

/// Inserts or replaces a lowercase response header in place, avoiding SipHash on compact maps and reusing `String` capacity.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Header value to store.
#[inline(always)]
pub(crate) fn set_response_header_in_place(response: &mut Response, lower_name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == lower_name {
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != value {
                        first.clear();
                        first.push_str(value);
                    }
                    vals.truncate(1);
                    return;
                }
                vals.push_back(value.to_owned());
                return;
            }
        }
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
        return;
    }
    if let Some(vals) = headers.get_mut(lower_name) {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Borrows the last value of response header `lower_name` without hashing on small response header maps.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg(test)]
#[inline(always)]
pub(crate) fn find_response_header_back<'a>(
    headers: &'a ResponseHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = lower_name.as_bytes();
        let nlen: usize = nb.len();
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == nlen && kb.eq_ignore_ascii_case(nb) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Locates an existing `frame-ancestors` directive span `(start, end)` inside a CSP header value.
///
/// # Arguments
///
/// - `&str` - Existing `Content-Security-Policy` header value.
///
/// # Returns
///
/// - `Option<CspDirectiveSpan>` - Byte range `(start, end)` covering the directive (excluding `;`), if present.
#[inline]
pub(crate) fn find_frame_ancestors_span(csp: &str) -> Option<CspDirectiveSpan> {
    let bytes: &[u8] = csp.as_bytes();
    let len: usize = bytes.len();
    let key_bytes: &[u8] = CSP_FRAME_ANCESTORS_KEY.as_bytes();
    let key_len: usize = key_bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let mut dir_end: usize = pos;
        while dir_end < len && bytes[dir_end] != BYTE_SEMICOLON {
            dir_end += 1;
        }
        let mut trim_start: usize = pos;
        while trim_start < dir_end && bytes[trim_start].is_ascii_whitespace() {
            trim_start += 1;
        }
        let mut trim_end: usize = dir_end;
        while trim_end > trim_start && bytes[trim_end - 1].is_ascii_whitespace() {
            trim_end -= 1;
        }
        let dlen: usize = trim_end - trim_start;
        if dlen >= key_len
            && bytes[trim_start..trim_start + key_len].eq_ignore_ascii_case(key_bytes)
            && (dlen == key_len || bytes[trim_start + key_len].is_ascii_whitespace())
        {
            return Some((trim_start, trim_end));
        }
        pos = if dir_end < len { dir_end + 1 } else { len };
    }
    None
}

/// Merges `directive` (and optional `report_to_suffix`) into `existing` CSP inside a stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `&str` - Existing `Content-Security-Policy` header value.
/// - `&str` - Frozen `frame-ancestors ...` directive string.
/// - `Option<CspDirectiveSpan>` - Existing `frame-ancestors` span when overwriting, or `None` when appending.
/// - `&'a mut [MaybeUninit<u8>; CSP_MERGE_STACK_CAP]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Merged CSP header slice when it fits within [`CSP_MERGE_STACK_CAP`].
#[inline]
pub(crate) fn merge_csp_into_stack<'a>(
    existing: &str,
    directive: &str,
    replace_span: Option<CspDirectiveSpan>,
    buf: &'a mut [MaybeUninit<u8>; CSP_MERGE_STACK_CAP],
) -> Option<&'a str> {
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    if let Some((start, end)) = replace_span {
        let prefix: &[u8] = &existing.as_bytes()[..start];
        let dir: &[u8] = directive.as_bytes();
        let suffix: &[u8] = &existing.as_bytes()[end..];
        let total: usize = prefix.len() + dir.len() + suffix.len();
        if total > CSP_MERGE_STACK_CAP {
            return None;
        }
        unsafe {
            copy_nonoverlapping(prefix.as_ptr(), dst, prefix.len());
            copy_nonoverlapping(dir.as_ptr(), dst.add(prefix.len()), dir.len());
            copy_nonoverlapping(
                suffix.as_ptr(),
                dst.add(prefix.len() + dir.len()),
                suffix.len(),
            );
            return Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)));
        }
    }
    let trimmed: &str = existing.trim_ascii_end();
    let has_trailing_semi: bool = trimmed.ends_with(';');
    let sep: &[u8] = if trimmed.is_empty() {
        &[]
    } else if has_trailing_semi {
        &[BYTE_SPACE]
    } else {
        CSP_DIR_SEP.as_bytes()
    };
    let base: &[u8] = trimmed.as_bytes();
    let dir: &[u8] = directive.as_bytes();
    let total: usize = base.len() + sep.len() + dir.len();
    if total > CSP_MERGE_STACK_CAP {
        return None;
    }
    unsafe {
        copy_nonoverlapping(base.as_ptr(), dst, base.len());
        copy_nonoverlapping(sep.as_ptr(), dst.add(base.len()), sep.len());
        copy_nonoverlapping(dir.as_ptr(), dst.add(base.len() + sep.len()), dir.len());
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)))
    }
}

/// Heap fallback for merging `directive` into an oversized existing CSP header (`> CSP_MERGE_STACK_CAP`).
///
/// # Arguments
///
/// - `&str` - Existing `Content-Security-Policy` header value.
/// - `&str` - Frozen `frame-ancestors ...` directive string.
/// - `Option<CspDirectiveSpan>` - Existing `frame-ancestors` span when overwriting, or `None` when appending.
///
/// # Returns
///
/// - `String` - Newly allocated merged CSP header value.
#[cold]
pub(crate) fn merge_csp_heap_fallback(
    existing: &str,
    directive: &str,
    replace_span: Option<CspDirectiveSpan>,
) -> String {
    if let Some((start, end)) = replace_span {
        let mut out: String =
            String::with_capacity(start + directive.len() + (existing.len() - end));
        out.push_str(&existing[..start]);
        out.push_str(directive);
        out.push_str(&existing[end..]);
        return out;
    }
    let trimmed: &str = existing.trim_ascii_end();
    let sep: &str = if trimmed.is_empty() {
        ""
    } else if trimmed.ends_with(';') {
        " "
    } else {
        CSP_DIR_SEP
    };
    let mut out: String = String::with_capacity(trimmed.len() + sep.len() + directive.len());
    out.push_str(trimmed);
    out.push_str(sep);
    out.push_str(directive);
    out
}

/// Formats `X-Clickjacking-Guard` diagnostic header value into a stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `&ClickjackingGuardSummary` - Per-request evaluation summary.
/// - `&'a mut [MaybeUninit<u8>; DIAG_HEADER_STACK_CAP]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed ASCII diagnostic header value.
#[inline]
pub(crate) fn format_diagnostic_header_stack<'a>(
    summary: &ClickjackingGuardSummary,
    buf: &'a mut [MaybeUninit<u8>; DIAG_HEADER_STACK_CAP],
) -> &'a str {
    let outcome_label: &str = match summary.get_outcome() {
        ClickjackingOutcome::Allowed => OUTCOME_LABEL_ALLOW,
        ClickjackingOutcome::HeadersApplied => OUTCOME_LABEL_PROTECTED,
        ClickjackingOutcome::BlockedRequest => OUTCOME_LABEL_BLOCK,
        ClickjackingOutcome::Monitored => OUTCOME_LABEL_MONITOR,
        ClickjackingOutcome::Bypassed => OUTCOME_LABEL_BYPASS,
    };
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let ob: &[u8] = outcome_label.as_bytes();
    unsafe {
        copy_nonoverlapping(ob.as_ptr(), dst, ob.len());
        let mut len: usize = ob.len();
        if let Some(violation) = summary.get_violation() {
            let sep: &[u8] = DIAG_REASON_SEP.as_bytes();
            let vlabel: &[u8] = match violation {
                ClickjackingViolation::FrameEmbeddingDenied => VIOLATION_LABEL_DENIED.as_bytes(),
                ClickjackingViolation::CrossSiteFrameBlocked => {
                    VIOLATION_LABEL_CROSS_SITE.as_bytes()
                }
                ClickjackingViolation::UntrustedFrameOrigin => {
                    VIOLATION_LABEL_UNTRUSTED_ORIGIN.as_bytes()
                }
            };
            copy_nonoverlapping(sep.as_ptr(), dst.add(len), sep.len());
            len += sep.len();
            copy_nonoverlapping(vlabel.as_ptr(), dst.add(len), vlabel.len());
            len += vlabel.len();
        }
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), len))
    }
}

/// Builds a frozen HTTP/1.1 `403 Forbidden` rejection wire frame (`include_body = false` for `HEAD`).
///
/// # Arguments
///
/// - `bool` - Whether to append the plain-text rejection body (`false` for `HEAD`).
///
/// # Returns
///
/// - `Box<[u8]>` - Complete pre-serialized HTTP/1.1 wire frame.
pub(crate) fn build_frozen_reject_wire(include_body: bool) -> Box<[u8]> {
    let body: &[u8] = DEFAULT_REJECT_403_BODY.as_bytes();
    let mut len_buf: [MaybeUninit<u8>; USIZE_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); USIZE_STACK_BUF_LEN];
    let len_bytes: &[u8] = format_usize_stack(body.len(), &mut len_buf);
    let mut out: Vec<u8> = Vec::with_capacity(256);
    out.extend_from_slice(WIRE_HTTP11_403_PREFIX.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_TYPE_LINE.as_bytes());
    out.extend_from_slice(DEFAULT_REJECT_CONTENT_TYPE.as_bytes());
    out.extend_from_slice(WIRE_XFO_DENY_LINE.as_bytes());
    out.extend_from_slice(WIRE_CSP_NONE_LINE.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_LENGTH_LINE.as_bytes());
    out.extend_from_slice(len_bytes);
    out.extend_from_slice(WIRE_KEEP_ALIVE_END.as_bytes());
    if include_body {
        out.extend_from_slice(body);
    }
    out.into_boxed_slice()
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline(always)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
#[inline(always)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Stores `summary` in `ctx`, reusing any uniquely owned keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Request context.
/// - `ClickjackingGuardSummary` - Per-request evaluation summary.
#[inline(always)]
pub(crate) fn store_summary(ctx: &mut Context, summary: ClickjackingGuardSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_CLICKJACKING_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ClickjackingGuardSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_CLICKJACKING_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(summary),
    );
}

/// Reads the stored [`ClickjackingGuardSummary`] from `ctx`, if present.
///
/// # Arguments
///
/// - `&Context` - Request context.
///
/// # Returns
///
/// - `Option<ClickjackingGuardSummary>` - Copied summary if present.
#[inline(always)]
pub(crate) fn load_summary(ctx: &Context) -> Option<ClickjackingGuardSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_CLICKJACKING_SUMMARY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ClickjackingGuardSummary>())
        .copied()
}

/// Stashes a synchronous request rejection marker in `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Request context.
#[inline(always)]
pub(crate) fn store_reject_pending(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_CLICKJACKING_REJECT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ClickjackingRejectPending>()
        {
            existing.pending = true;
            return;
        }
        *slot = Arc::new(ClickjackingRejectPending { pending: true });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_CLICKJACKING_REJECT_MAP_KEY.to_owned(),
        Arc::new(ClickjackingRejectPending { pending: true }),
    );
}

/// Consumes any staged synchronous rejection marker from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Request context.
///
/// # Returns
///
/// - `bool` - `true` when a synchronous rejection was staged by `try_handle_sync`.
#[inline(always)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let Some(slot) = find_attr_slot_mut(attrs, ATTR_CLICKJACKING_REJECT_MAP_KEY) else {
        return false;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ClickjackingRejectPending>()
        && existing.pending
    {
        existing.pending = false;
        return true;
    }
    false
}
