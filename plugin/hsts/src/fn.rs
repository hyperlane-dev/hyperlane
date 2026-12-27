use super::*;

/// Scans `bytes` for ASCII control characters (`<= 0x20`, including `\r`, `\n`, `\0`, `\t`, and space)
/// or `DEL` (`0x7F`) using 16-byte NEON/SSE2 SIMD (or 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Candidate host, path, or header byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any unsafe control or whitespace byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_control_or_whitespace_bytes(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        if len >= 16 {
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE_BYTE);
                let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL_BYTE);
                let mut idx: usize = 0;
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail_chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let tail_bad: uint8x16_t =
                    vorrq_u8(vcleq_u8(tail_chunk, vspace), vceqq_u8(tail_chunk, vdel));
                return vmaxvq_u8(tail_bad) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        if len >= 16 {
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE_BYTE as i8);
                let vzero: __m128i = _mm_setzero_si128();
                let vdel: __m128i = _mm_set1_epi8(ASCII_DEL_BYTE as i8);
                let mut idx: usize = 0;
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vspace), vzero);
                    let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                    if _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail_chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let le_space: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(tail_chunk, vspace), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(tail_chunk, vdel);
                return _mm_movemask_epi8(_mm_or_si128(le_space, is_del)) != 0;
            }
        }
        bytes
            .iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let low: u64 = word.wrapping_sub(SWAR_LOW_BOUND) & !word & SWAR_HI_BITS;
            let del_xored: u64 = word ^ SWAR_DEL_MASK;
            let del: u64 = del_xored.wrapping_sub(SWAR_LO_ONES) & !del_xored & SWAR_HI_BITS;
            if (low | del) != 0 {
                return true;
            }
        }
        tail.iter()
            .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
    }
}

/// Scans `bytes` for control characters strictly below ASCII space (`< 0x20`) or `DEL` (`0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value byte slice (spaces permitted).
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline(always)]
pub(crate) fn has_control_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b: &u8| b < ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
}

/// Validates and extracts the bare host portion (without optional `:port`) from a `Host` header or config entry.
///
/// Blocks CRLF/control/whitespace injection via [`has_control_or_whitespace_bytes`] and rejects
/// open-redirect authority delimiters (`/`, `\`, `@`, `?`, `#`).
///
/// # Arguments
///
/// - `&str` - Raw `Host` header value or configured hostname.
///
/// # Returns
///
/// - `Option<&str>` - Sanitized hostname slice (preserving `[ipv6]` brackets without `:port`), or `None`.
#[inline(always)]
pub(crate) fn extract_safe_host(raw: &str) -> Option<&str> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HOST_LEN || has_control_or_whitespace_bytes(bytes) {
        return None;
    }
    if bytes.iter().any(|b: &u8| FORBIDDEN_HOST_BYTES.contains(b)) {
        return None;
    }
    if bytes[0] == b'[' {
        let close: usize = raw.find(']')?;
        if close <= 1 {
            return None;
        }
        let host_part: &str = &raw[..=close];
        let rest: &str = &raw[close + 1..];
        if rest.is_empty() {
            return Some(host_part);
        }
        let port_str: &str = rest.strip_prefix(':')?;
        validate_port_str(port_str)?;
        return Some(host_part);
    }
    if let Some((host_part, port_str)) = raw.split_once(':') {
        if host_part.is_empty() || port_str.contains(':') {
            return None;
        }
        validate_port_str(port_str)?;
        return Some(host_part);
    }
    Some(raw)
}

/// Validates a non-zero decimal TCP/UDP port string (`1..=65535`).
///
/// # Arguments
///
/// - `&str` - Candidate decimal port slice.
///
/// # Returns
///
/// - `Option<u16>` - Parsed non-zero port number, or `None`.
#[inline(always)]
pub(crate) fn validate_port_str(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b: u8| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

/// Normalizes a configured host entry into lowercase without optional `:port`.
///
/// # Arguments
///
/// - `&str` - Configured host entry.
///
/// # Returns
///
/// - `Option<String>` - Validated lowercase hostname, or `None`.
pub(crate) fn normalize_config_host(raw: &str) -> Option<String> {
    let host: &str = extract_safe_host(raw)?;
    Some(host.to_ascii_lowercase())
}

/// Validates and normalizes a configured excluded path or prefix (trims trailing `/` except root `"/"`).
///
/// # Arguments
///
/// - `&str` - Configured path or prefix.
///
/// # Returns
///
/// - `Option<String>` - Validated normalized path, or `None`.
pub(crate) fn normalize_config_path(raw: &str) -> Option<String> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != b'/'
        || has_control_or_whitespace_bytes(bytes)
    {
        return None;
    }
    if raw.len() > 1 {
        let trimmed: &str = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Some(SLASH_STR.to_owned());
        }
        return Some(trimmed.to_owned());
    }
    Some(raw.to_owned())
}

/// Validates that an incoming request target path is safe to embed in an HTTPS redirect `Location` URL.
///
/// Rejects control/whitespace bytes via [`has_control_or_whitespace_bytes`], missing leading `/`,
/// and protocol-relative or backslash-prefixed open-redirect paths (`//...`, `/\...`).
///
/// # Arguments
///
/// - `&str` - Incoming request target (path + optional `?query`).
///
/// # Returns
///
/// - `bool` - `true` when safe for redirect `Location` construction.
#[inline(always)]
pub(crate) fn is_safe_redirect_target(target: &str) -> bool {
    let bytes: &[u8] = target.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_REDIRECT_LOCATION_LEN
        || bytes[0] != b'/'
        || has_control_or_whitespace_bytes(bytes)
    {
        return false;
    }
    if bytes.len() >= 2 && (bytes[1] == b'/' || bytes[1] == b'\\') {
        return false;
    }
    true
}

/// Checks whether `path` matches a normalized segment-bounded prefix.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix (no trailing `/` unless `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues at a `/` or `?` boundary.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == SLASH_STR {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')
}

/// Validates a configured RFC 7838 `Alt-Svc` header value.
///
/// # Arguments
///
/// - `&str` - Candidate `Alt-Svc` value.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_ALT_SVC_LEN`], and free of control bytes.
pub(crate) fn is_valid_alt_svc(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    !bytes.is_empty() && bytes.len() <= MAX_ALT_SVC_LEN && !has_control_bytes(bytes)
}

/// Compiles the frozen RFC 6797 `Strict-Transport-Security` header value once at engine startup.
///
/// # Arguments
///
/// - `u64` - `max-age` directive in seconds.
/// - `bool` - Whether to append `; includeSubDomains`.
/// - `bool` - Whether to append `; preload`.
///
/// # Returns
///
/// - `String` - Precompiled frozen header value.
pub(crate) fn compile_hsts_header(
    max_age_secs: u64,
    include_sub_domains: bool,
    preload: bool,
) -> String {
    let mut header: String = String::with_capacity(64);
    header.push_str(HSTS_MAX_AGE_PREFIX);
    header.push_str(&max_age_secs.to_string());
    if include_sub_domains {
        header.push_str(HSTS_INCLUDE_SUBDOMAINS_SUFFIX);
    }
    if preload {
        header.push_str(HSTS_PRELOAD_SUFFIX);
    }
    header
}

/// Compiles a normalized list of hostnames into a [`HostMatcher`], or `None` when empty.
///
/// # Arguments
///
/// - `&[String]` - Configured raw host entries.
///
/// # Returns
///
/// - `Result<Option<HostMatcher>, HstsConfigError>` - Compiled host matcher, or `InvalidHost`.
pub(crate) fn compile_host_matcher(
    raw_hosts: &[String],
) -> Result<Option<HostMatcher>, HstsConfigError> {
    if raw_hosts.is_empty() {
        return Ok(None);
    }
    let mut normalized: Vec<String> = Vec::with_capacity(raw_hosts.len());
    for raw in raw_hosts {
        let host: String = normalize_config_host(raw).ok_or(HstsConfigError::InvalidHost)?;
        if !normalized.contains(&host) {
            normalized.push(host);
        }
    }
    if normalized.len() <= EXACT_SET_THRESHOLD {
        return Ok(Some(HostMatcher {
            small: normalized.into_boxed_slice(),
            set: None,
        }));
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    for host in normalized {
        set.insert(host);
    }
    Ok(Some(HostMatcher {
        small: Box::new([]),
        set: Some(set),
    }))
}

/// Borrows a [`Context`] attribute by preformatted map key avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted external attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute in place, reusing the existing key allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `ArcAnySendSync` - Attribute value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k == map_key {
                *v = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Borrows the last value of a lowercased HTTP request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Checks whether a request header value matches `"https"` via HTTP/3, TLS context attribute,
/// or (when `trust_proxy_headers` is enabled) `X-Forwarded-Proto` / RFC 7239 `Forwarded`.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `bool` - Whether proxy forwarding headers (`X-Forwarded-Proto`, `Forwarded`) are trusted.
///
/// # Returns
///
/// - `bool` - `true` when the request arrived over HTTPS.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_request_https(ctx: &Context, trust_proxy_headers: bool) -> bool {
    if ctx.get_request().get_version().is_http3() {
        return true;
    }
    if find_attr_ref(ctx.get_attributes(), HSTS_TLS_ATTR_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<bool>())
        .copied()
        .unwrap_or(false)
    {
        return true;
    }
    if !trust_proxy_headers {
        return false;
    }
    let headers: &RequestHeaders = ctx.get_request().get_headers();
    if let Some(proto) = request_header_back(headers, X_FORWARDED_PROTO_HEADER) {
        let first: &str = proto.split(',').next().unwrap_or(proto).trim();
        return first.eq_ignore_ascii_case(SCHEME_HTTPS);
    }
    if let Some(forwarded) = request_header_back(headers, FORWARDED_HEADER) {
        for element in forwarded.split(',') {
            for param in element.split(';') {
                let trimmed: &str = param.trim();
                if trimmed.len() > FORWARDED_PROTO_PREFIX.len()
                    && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                        .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX)
                {
                    let val: &str = trimmed[FORWARDED_PROTO_PREFIX.len()..]
                        .trim()
                        .trim_matches('"');
                    return val.eq_ignore_ascii_case(SCHEME_HTTPS);
                }
            }
        }
    }
    false
}

/// Builds the full validated HTTPS redirect `Location` URL for `host_no_port`, `https_port`, and `target`.
///
/// # Arguments
///
/// - `&str` - Sanitized hostname without `:port`.
/// - `u16` - Target HTTPS port (`443` is omitted).
/// - `&str` - Sanitized request target starting with `/`.
///
/// # Returns
///
/// - `Option<String>` - Formatted `https://...` redirect URL, or `None` if it exceeds [`MAX_REDIRECT_LOCATION_LEN`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn build_redirect_location(
    host_no_port: &str,
    https_port: u16,
    target: &str,
) -> Option<String> {
    let mut port_stack: [u8; 6] = [0u8; 6];
    let port_slice: &str = if https_port == DEFAULT_HTTPS_PORT {
        ""
    } else {
        let mut p: u16 = https_port;
        let mut idx: usize = port_stack.len();
        while p > 0 {
            idx -= 1;
            port_stack[idx] = b'0' + ((p % 10) as u8);
            p /= 10;
        }
        idx -= 1;
        port_stack[idx] = b':';
        unsafe { from_utf8_unchecked(&port_stack[idx..]) }
    };
    let total_len: usize =
        HTTPS_URL_PREFIX.len() + host_no_port.len() + port_slice.len() + target.len();
    if total_len > MAX_REDIRECT_LOCATION_LEN {
        return None;
    }
    let mut url: String = String::with_capacity(total_len);
    url.push_str(HTTPS_URL_PREFIX);
    url.push_str(host_no_port);
    url.push_str(port_slice);
    url.push_str(target);
    Some(url)
}

/// Checks whether a response header map already contains `name` (ASCII case-insensitive).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Response header map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `bool` - `true` when already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_has_header_ci(headers: &ResponseHeaders, name: &str) -> bool {
    let name_len: usize = name.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for existing in headers.keys() {
            if existing.len() == name_len && existing.eq_ignore_ascii_case(name) {
                return true;
            }
        }
        return false;
    }
    if headers.contains_key(name) {
        return true;
    }
    headers
        .keys()
        .any(|existing: &String| existing.len() == name_len && existing.eq_ignore_ascii_case(name))
}

/// Returns the calling thread's telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Formats and transmits an HTTP-to-HTTPS redirect response using a stack-allocated frozen
/// HTTP/1.1 wire frame on HTTP/1.1 or standard `Response` framing on HTTP/2, HTTP/3, and HTTP/1.0.
///
/// # Arguments
///
/// - `HstsRedirectStatus` - Configured redirect status (`301` or `308`).
/// - `&str` - Validated HTTPS `Location` URL.
/// - `&mut Stream` - Active client stream.
/// - `&mut Context` - Active request context.
pub(crate) async fn send_redirect_response(
    status: HstsRedirectStatus,
    location: &str,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let version: HttpVersion = ctx.get_request().get_version().clone();
    if version.is_http1_1() {
        let prefix: &[u8] = match status {
            HstsRedirectStatus::MovedPermanently => WIRE_H1_301_PREFIX,
            HstsRedirectStatus::PermanentRedirect => WIRE_H1_308_PREFIX,
        };
        let loc_bytes: &[u8] = location.as_bytes();
        let total: usize = prefix.len() + loc_bytes.len() + WIRE_H1_REDIRECT_SUFFIX.len();
        if total <= STACK_WIRE_CAP {
            let mut stack_buf: [MaybeUninit<u8>; STACK_WIRE_CAP] =
                [MaybeUninit::uninit(); STACK_WIRE_CAP];
            let base: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
            let p_len: usize = prefix.len();
            let l_end: usize = p_len + loc_bytes.len();
            let wire: &[u8] = unsafe {
                copy_nonoverlapping(prefix.as_ptr(), base, p_len);
                copy_nonoverlapping(loc_bytes.as_ptr(), base.add(p_len), loc_bytes.len());
                copy_nonoverlapping(
                    WIRE_H1_REDIRECT_SUFFIX.as_ptr(),
                    base.add(l_end),
                    WIRE_H1_REDIRECT_SUFFIX.len(),
                );
                from_raw_parts(base, total)
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let mut heap_buf: Vec<u8> = Vec::with_capacity(total);
        heap_buf.extend_from_slice(prefix);
        heap_buf.extend_from_slice(loc_bytes);
        heap_buf.extend_from_slice(WIRE_H1_REDIRECT_SUFFIX);
        let _: Result<(), ResponseError> = stream.try_send(heap_buf).await;
        return;
    }
    let response: &mut Response = ctx.get_mut_response();
    response
        .set_version(version)
        .set_status_code(status.status_code())
        .set_header(LOCATION_HEADER, location)
        .set_header(CONTENT_LENGTH, ZERO_STR)
        .set_body(Vec::new());
    let wire: Vec<u8> = ctx.build_response();
    let _: Result<(), ResponseError> = stream.try_send(wire).await;
}

/// Extracts the request target (`path` + optional `?query`) without allocating when no query is present.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `String` - Original request target if recorded, otherwise reconstructed path + query.
pub(crate) fn resolve_request_target(ctx: &Context) -> String {
    if let Some(original) = ctx.get_request_target() {
        return original;
    }
    let path: &String = ctx.get_request().get_path();
    let querys: &RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return path.clone();
    }
    let mut out: String = String::with_capacity(path.len() + 32);
    out.push_str(path);
    let mut first: bool = true;
    for (k, values) in querys {
        let vals: &VecDeque<String> = values;
        for v in vals {
            out.push(if first { '?' } else { '&' });
            first = false;
            out.push_str(k);
            if !v.is_empty() {
                out.push('=');
                out.push_str(v);
            }
        }
    }
    out
}
