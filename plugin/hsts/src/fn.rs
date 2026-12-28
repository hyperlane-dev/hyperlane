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

/// Maps a byte length into its saturating 64-bit length bitmask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Validates and extracts the bare host portion (without optional `:port`) from a `Host` header or config entry.
///
/// Performs a single-pass LUT validation blocking CRLF/control/whitespace bytes and open-redirect
/// authority delimiters (`/`, `\`, `@`, `?`, `#`) while locating `:` or `]` on the fly.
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
    let len: usize = bytes.len();
    if len == 0 || len > MAX_HOST_LEN {
        return None;
    }
    if bytes[0] == b'[' {
        let mut close_opt: Option<usize> = None;
        let mut i: usize = 0;
        while i < len {
            let b: u8 = bytes[i];
            if UNSAFE_HOST_BYTE_LUT[b as usize] != 0 {
                return None;
            }
            if b == b']' && close_opt.is_none() {
                close_opt = Some(i);
            }
            i += 1;
        }
        let close: usize = close_opt?;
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
    let mut colon_opt: Option<usize> = None;
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if UNSAFE_HOST_BYTE_LUT[b as usize] != 0 {
            return None;
        }
        if b == b':' {
            if colon_opt.is_some() {
                return None;
            }
            colon_opt = Some(i);
        }
        i += 1;
    }
    if let Some(colon) = colon_opt {
        if colon == 0 {
            return None;
        }
        validate_port_str(&raw[colon + 1..])?;
        return Some(&raw[..colon]);
    }
    Some(raw)
}

/// Validates a non-zero decimal TCP/UDP port string (`1..=65535`) without `str::parse` overhead.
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
    let bytes: &[u8] = port_str.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(b'0');
        if d > 9 {
            return None;
        }
        acc = acc * 10 + u32::from(d);
    }
    if acc == 0 || acc > u32::from(u16::MAX) {
        return None;
    }
    Some(acc as u16)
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
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < plen {
        return false;
    }
    if bytes.len() > plen {
        let boundary: u8 = bytes[plen];
        if boundary != b'/' && boundary != b'?' {
            return false;
        }
    }
    if bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &bytes[..plen] == p_bytes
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
    let mut first_byte_mask: [u64; 4] = [0u64; 4];
    let mut len_mask: u64 = 0;
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    for raw in raw_hosts {
        let host: String = normalize_config_host(raw).ok_or(HstsConfigError::InvalidHost)?;
        if !normalized.contains(&host) {
            let hb: &[u8] = host.as_bytes();
            mask256_set(&mut first_byte_mask, hb[0]);
            len_mask |= len_bit(hb.len());
            if hb.len() < min_len {
                min_len = hb.len();
            }
            if hb.len() > max_len {
                max_len = hb.len();
            }
            normalized.push(host);
        }
    }
    if normalized.len() <= EXACT_SET_THRESHOLD {
        return Ok(Some(HostMatcher {
            small: normalized.into_boxed_slice(),
            set: None,
            first_byte_mask,
            len_mask,
            min_len,
            max_len,
        }));
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    for host in normalized {
        set.insert(host);
    }
    Ok(Some(HostMatcher {
        small: Box::new([]),
        set: Some(set),
        first_byte_mask,
        len_mask,
        min_len,
        max_len,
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
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Computes the exact byte length of the HTTPS redirect `Location` URL without allocating.
///
/// # Arguments
///
/// - `&str` - Sanitized hostname without `:port`.
/// - `u16` - Target HTTPS port (`443` is omitted).
/// - `&str` - Sanitized request target starting with `/`.
///
/// # Returns
///
/// - `usize` - Byte length of the formatted `https://...` URL.
#[inline(always)]
pub(crate) fn redirect_location_len(host_no_port: &str, https_port: u16, target: &str) -> usize {
    let port_len: usize = if https_port == DEFAULT_HTTPS_PORT {
        0
    } else if https_port < 10 {
        2
    } else if https_port < 100 {
        3
    } else if https_port < 1_000 {
        4
    } else if https_port < 10_000 {
        5
    } else {
        6
    };
    HTTPS_URL_PREFIX.len() + host_no_port.len() + port_len + target.len()
}

/// Inserts or updates a [`Context`] attribute in place, reusing the existing key allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `ArcAnySendSync` - Attribute value to store.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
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

/// Inserts or updates a [`Context`] string attribute in place, reusing both the map key and unique `Arc<String>` buffer on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `&str` - Sanitized hostname without `:port`.
/// - `u16` - Target HTTPS port.
/// - `&str` - Sanitized request target starting with `/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stage_redirect_location_reuse(
    ctx: &mut Context,
    map_key: &str,
    host_no_port: &str,
    https_port: u16,
    target: &str,
) {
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
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = map_key.len();
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.len() == key_len && k == map_key {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<String>()
        {
            existing.clear();
            existing.reserve(total_len.saturating_sub(existing.capacity()));
            existing.push_str(HTTPS_URL_PREFIX);
            existing.push_str(host_no_port);
            existing.push_str(port_slice);
            existing.push_str(target);
            return;
        }
        let mut url: String = String::with_capacity(total_len);
        url.push_str(HTTPS_URL_PREFIX);
        url.push_str(host_no_port);
        url.push_str(port_slice);
        url.push_str(target);
        *slot = Arc::new(url);
        return;
    }
    let mut url: String = String::with_capacity(total_len);
    url.push_str(HTTPS_URL_PREFIX);
    url.push_str(host_no_port);
    url.push_str(port_slice);
    url.push_str(target);
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::new(url));
}

/// Parses RFC 7239 `Forwarded` header parameters for `proto=https` on the cold proxy fallback path.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
///
/// # Returns
///
/// - `bool` - `true` when the first `proto=` directive specifies `https`.
#[cold]
#[inline(never)]
pub(crate) fn parse_forwarded_proto_https(forwarded: &str) -> bool {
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
    false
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
    if headers.is_empty() {
        return false;
    }
    let (xfp_opt, fwd_opt): (Option<&str>, Option<&str>) =
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut xfp: Option<&str> = None;
            let mut fwd: Option<&str> = None;
            for (k, vals) in headers.iter() {
                let klen: usize = k.len();
                if klen == X_FORWARDED_PROTO_HEADER.len() && k == X_FORWARDED_PROTO_HEADER {
                    xfp = vals.back().map(String::as_str);
                    break;
                }
                if klen == FORWARDED_HEADER.len() && k == FORWARDED_HEADER {
                    fwd = vals.back().map(String::as_str);
                }
            }
            (xfp, fwd)
        } else {
            let xfp: Option<&str> = headers
                .get(X_FORWARDED_PROTO_HEADER)
                .and_then(|vals: &VecDeque<String>| vals.back())
                .map(String::as_str);
            let fwd: Option<&str> = if xfp.is_none() {
                headers
                    .get(FORWARDED_HEADER)
                    .and_then(|vals: &VecDeque<String>| vals.back())
                    .map(String::as_str)
            } else {
                None
            };
            (xfp, fwd)
        };
    if let Some(proto) = xfp_opt {
        let first: &str = proto.split(',').next().unwrap_or(proto).trim();
        return first.eq_ignore_ascii_case(SCHEME_HTTPS);
    }
    if let Some(forwarded) = fwd_opt {
        return parse_forwarded_proto_https(forwarded);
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
#[cfg(test)]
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
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for existing in headers.keys() {
            if existing.eq_ignore_ascii_case(name) {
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
        .any(|existing: &String| existing.eq_ignore_ascii_case(name))
}

/// Fused single-pass upsert for `Strict-Transport-Security` and optional `Alt-Svc` on non-empty compact response maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Precompiled frozen `Strict-Transport-Security` header value.
/// - `Option<&str>` - Optional precompiled frozen `Alt-Svc` header value.
/// - `bool` - Whether an existing `Strict-Transport-Security` header skips emission.
///
/// # Returns
///
/// - `(bool, bool)` - `(hsts_emitted, alt_svc_emitted)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_hsts_response_headers(
    response: &mut Response,
    hsts_header: &str,
    alt_svc_header: Option<&str>,
    skip_if_present: bool,
) -> (bool, bool) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hsts_found: bool = false;
        let mut hsts_exact_updated: bool = false;
        let mut alt_svc_found: bool = false;
        for (existing, vals) in headers.iter_mut() {
            if existing.eq_ignore_ascii_case(HSTS_HEADER) {
                if skip_if_present {
                    return (false, false);
                }
                hsts_found = true;
                if existing.as_str() == HSTS_HEADER {
                    if let Some(first) = vals.front_mut() {
                        if first.as_str() != hsts_header {
                            first.clear();
                            first.push_str(hsts_header);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(hsts_header.to_owned());
                    }
                    hsts_exact_updated = true;
                }
            } else if alt_svc_header.is_some() && existing.eq_ignore_ascii_case(ALT_SVC_HEADER) {
                alt_svc_found = true;
            }
        }
        if !hsts_exact_updated {
            if !hsts_found
                && let Some(alt_svc) = alt_svc_header
                && !alt_svc_found
            {
                response
                    .set_headers_batch(&[(HSTS_HEADER, hsts_header), (ALT_SVC_HEADER, alt_svc)]);
                return (true, true);
            }
            response.set_header(HSTS_HEADER, hsts_header);
        }
        if let Some(alt_svc) = alt_svc_header
            && !alt_svc_found
        {
            response.set_header(ALT_SVC_HEADER, alt_svc);
            return (true, true);
        }
        return (true, false);
    }
    if skip_if_present && response_has_header_ci(headers, HSTS_HEADER) {
        return (false, false);
    }
    response.set_header(HSTS_HEADER, hsts_header);
    if let Some(alt_svc) = alt_svc_header
        && !response_has_header_ci(response.get_headers(), ALT_SVC_HEADER)
    {
        response.set_header(ALT_SVC_HEADER, alt_svc);
        return (true, true);
    }
    (true, false)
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

/// Extracts the request target (`path` + optional `?query`) for direct unit-test verification.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `String` - Original request target if recorded, otherwise reconstructed path + query.
#[cfg(test)]
pub(crate) fn resolve_request_target(ctx: &Context) -> String {
    resolve_owned_request_target(ctx).unwrap_or_else(|| ctx.get_request().get_path().clone())
}

/// Builds the serialized request target (`path?query`) only when an original target or query parameters exist.
///
/// Returns `None` when `ctx.get_request().get_path()` can be borrowed directly with zero allocation.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<String>` - Owned target string when original target or query parameters are present, otherwise `None`.
#[inline(always)]
pub(crate) fn resolve_owned_request_target(ctx: &Context) -> Option<String> {
    if let Some(original) = ctx.get_request_target() {
        return Some(original);
    }
    let querys: &RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return None;
    }
    let path: &String = ctx.get_request().get_path();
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
    Some(out)
}
