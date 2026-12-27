use super::*;

/// Returns the calling thread's cached telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Cache-line-aligned stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_index() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Checks whether `bytes` contains only safe HTTP header value characters without CR/LF/NUL.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and free of unsafe control characters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_safe_header_value(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|byte: &u8| *byte == b'\t' || (*byte >= b' ' && *byte != ASCII_DEL))
}

/// Validates and normalizes a path pattern (strips trailing slashes except `"/"`).
///
/// # Arguments
///
/// - `&str` - Candidate path rule pattern.
///
/// # Returns
///
/// - `Result<Box<str>, ReferrerPolicyError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_path_pattern(pattern: &str) -> Result<Box<str>, ReferrerPolicyError> {
    if !pattern.starts_with('/')
        || pattern.contains('?')
        || pattern.contains('#')
        || pattern
            .bytes()
            .any(|byte: u8| byte < ASCII_VCHAR_MIN || byte == ASCII_DEL)
    {
        return Err(ReferrerPolicyError::InvalidPathRule(pattern.to_owned()));
    }
    let trimmed: &str = pattern.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Reports whether `path` matches `prefix` on an exact path or segment (`/`) boundary.
///
/// # Arguments
///
/// - `&str` - Incoming normalized request path.
/// - `&str` - Normalized prefix without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    if path.len() < prefix.len() || !path.as_bytes().starts_with(prefix.as_bytes()) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/'
}

/// Converts a Hyperlane [`Method`] into its single-bit `METHOD_BIT_*` flag.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Corresponding method bitflag.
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

/// Compiles a non-empty slice of [`ReferrerPolicyDirective`]s into a frozen `Arc<str>` header value.
///
/// # Arguments
///
/// - `&[ReferrerPolicyDirective]` - Ordered directive fallback chain.
///
/// # Returns
///
/// - `Result<Arc<str>, ReferrerPolicyError>` - Precompiled frozen header string or empty error.
pub(crate) fn compile_directives(
    directives: &[ReferrerPolicyDirective],
) -> Result<Arc<str>, ReferrerPolicyError> {
    if directives.is_empty() {
        return Err(ReferrerPolicyError::EmptyDirectives);
    }
    if directives.len() == 1 {
        return Ok(Arc::from(directives[0].as_str()));
    }
    let mut cap: usize = 0;
    for (idx, directive) in directives.iter().enumerate() {
        if idx > 0 {
            cap += DIRECTIVE_SEP.len();
        }
        cap += directive.as_str().len();
    }
    let mut out: String = String::with_capacity(cap);
    for (idx, directive) in directives.iter().enumerate() {
        if idx > 0 {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(directive.as_str());
    }
    Ok(Arc::from(out))
}

/// Scans `bytes` for the first authority terminator (`/`, `?`, `#`) or forbidden byte
/// (control/space/DEL/`@`/`\`) using 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`),
/// or 8-byte SWAR fallback.
///
/// # Arguments
///
/// - `&[u8]` - Candidate authority+path slice immediately following `scheme://`.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the end of the authority segment, or `None` if an invalid byte precedes it.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_authority_end(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(ASCII_VCHAR_MIN);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
            let vslash: uint8x16_t = vdupq_n_u8(b'/');
            let vquery: uint8x16_t = vdupq_n_u8(b'?');
            let vhash: uint8x16_t = vdupq_n_u8(b'#');
            let vat: uint8x16_t = vdupq_n_u8(b'@');
            let vbslash: uint8x16_t = vdupq_n_u8(b'\\');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_or_hi: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vmin), vceqq_u8(chunk, vdel));
                let bad_auth: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vat), vceqq_u8(chunk, vbslash));
                let delims: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vslash), vceqq_u8(chunk, vquery)),
                    vceqq_u8(chunk, vhash),
                );
                let special: uint8x16_t = vorrq_u8(vorrq_u8(low_or_hi, bad_auth), delims);
                if vmaxvq_u8(special) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(special), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    let byte: u8 = bytes[pos];
                    if byte == b'/' || byte == b'?' || byte == b'#' {
                        return Some(pos);
                    }
                    return None;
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
            let vzero: __m128i = _mm_setzero_si128();
            let vbelow: __m128i = _mm_set1_epi8((ASCII_VCHAR_MIN - 1) as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
            let vslash: __m128i = _mm_set1_epi8(b'/' as i8);
            let vquery: __m128i = _mm_set1_epi8(b'?' as i8);
            let vhash: __m128i = _mm_set1_epi8(b'#' as i8);
            let vat: __m128i = _mm_set1_epi8(b'@' as i8);
            let vbslash: __m128i = _mm_set1_epi8(b'\\' as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vbelow), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad_auth: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vat), _mm_cmpeq_epi8(chunk, vbslash));
                let delims: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vslash), _mm_cmpeq_epi8(chunk, vquery)),
                    _mm_cmpeq_epi8(chunk, vhash),
                );
                let special: __m128i =
                    _mm_or_si128(_mm_or_si128(is_low, is_del), _mm_or_si128(bad_auth, delims));
                let mask: i32 = _mm_movemask_epi8(special);
                if mask != 0 {
                    let pos: usize = idx + (mask.trailing_zeros() as usize);
                    let byte: u8 = bytes[pos];
                    if byte == b'/' || byte == b'?' || byte == b'#' {
                        return Some(pos);
                    }
                    return None;
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, _): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let has_hi: u64 = word & SWAR_HI_BITS;
            let low_check: u64 =
                word.wrapping_sub(SWAR_LO_ONES * u64::from(ASCII_VCHAR_MIN)) & !word & SWAR_HI_BITS;
            let eq_slash: u64 = {
                let x: u64 = word ^ SWAR_SLASH;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_query: u64 = {
                let x: u64 = word ^ SWAR_QUERY;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_hash: u64 = {
                let x: u64 = word ^ SWAR_HASH;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_at: u64 = {
                let x: u64 = word ^ SWAR_AT;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_bslash: u64 = {
                let x: u64 = word ^ SWAR_BACKSLASH;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_del: u64 = {
                let x: u64 = word ^ SWAR_DEL;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let mut hit: u64 = has_hi;
            hit |= low_check;
            hit |= eq_slash;
            hit |= eq_query;
            hit |= eq_hash;
            hit |= eq_at;
            hit |= eq_bslash;
            hit |= eq_del;
            if hit != 0 {
                let pos: usize = idx + ((hit.trailing_zeros() as usize) >> 3);
                let byte: u8 = bytes[pos];
                if byte == b'/' || byte == b'?' || byte == b'#' {
                    return Some(pos);
                }
                return None;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == b'/' || byte == b'?' || byte == b'#' {
            return Some(idx);
        }
        if !(ASCII_VCHAR_MIN..ASCII_DEL).contains(&byte) || byte == b'@' || byte == b'\\' {
            return None;
        }
        idx += 1;
    }
    Some(len)
}

/// Splits a validated authority slice into `(host_slice, optional_port_slice)`, supporting bracketed IPv6 literals.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty authority bytes (without userinfo).
///
/// # Returns
///
/// - `Option<(&[u8], Option<&[u8]>)>` - `(host, optional_valid_port)` or `None` when malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn split_authority_host_port(authority: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    if authority.is_empty() {
        return None;
    }
    if authority[0] == b'[' {
        let close_pos: usize = authority.iter().position(|byte: &u8| *byte == b']')?;
        if close_pos <= 1 {
            return None;
        }
        let host: &[u8] = &authority[..=close_pos];
        let rest: &[u8] = &authority[close_pos + 1..];
        if rest.is_empty() {
            return Some((host, None));
        }
        if rest[0] != b':' {
            return None;
        }
        let port: &[u8] = &rest[1..];
        return validate_port_bytes(port).then_some((host, Some(port)));
    }
    if let Some(colon_pos) = authority.iter().position(|byte: &u8| *byte == b':') {
        let host: &[u8] = &authority[..colon_pos];
        let port: &[u8] = &authority[colon_pos + 1..];
        if host.is_empty() || !validate_port_bytes(port) {
            return None;
        }
        return Some((host, Some(port)));
    }
    Some((authority, None))
}

/// Validates that `port` is a non-empty decimal TCP/UDP port in `1..=65535`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII decimal port bytes.
///
/// # Returns
///
/// - `bool` - `true` when `port` parses as a non-zero `u16`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn validate_port_bytes(port: &[u8]) -> bool {
    if port.is_empty() || port.len() > 5 {
        return false;
    }
    let mut val: u32 = 0;
    for &byte in port {
        if !byte.is_ascii_digit() {
            return false;
        }
        val = val * 10 + u32::from(byte - b'0');
    }
    val >= 1 && val <= u32::from(u16::MAX)
}

/// Sets a byte bit in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to mark.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_byte_mask_bit(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn test_byte_mask_bit(mask: &[u64; 4], byte: u8) -> bool {
    (mask[usize::from(byte >> 6)] & (1u64 << (byte & 63))) != 0
}

/// Normalizes a runtime lookup path by stripping trailing slashes in `O(1)` when none exist.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `&str` - Normalized path without trailing slash (or `"/"` for root).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_lookup_path(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() {
        return ROOT_PATH;
    }
    if bytes.len() == 1 || bytes[bytes.len() - 1] != b'/' {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Finds the first value of a lowercased request header without allocating or cloning.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase ASCII target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - First value for the matching header, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_front<'a>(
    headers: &'a RequestHeaders,
    target_lower: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    headers
        .get(target_lower)
        .and_then(|values: &VecDeque<String>| values.front())
        .map(String::as_str)
}

/// Looks up a typed [`Context`] attribute reference using a preformatted map key without `format!`.
///
/// # Arguments
///
/// - `&'a Context` - Active request context.
/// - `&str` - Preformatted `Context` attributes map key.
///
/// # Returns
///
/// - `Option<&'a T>` - Borrowed attribute reference, if present with matching type.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a, T>(ctx: &'a Context, map_key: &str) -> Option<&'a T>
where
    T: Send + Sync + 'static,
{
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, val) in attrs {
            if key.as_str() == map_key {
                return val.downcast_ref::<T>();
            }
        }
        return None;
    }
    attrs
        .get(map_key)
        .and_then(|val: &ArcAnySendSync| val.downcast_ref::<T>())
}

/// Looks up a mutable [`Context`] attribute slot using a preformatted map key without `format!`.
///
/// # Arguments
///
/// - `&'a mut Context` - Active request context.
/// - `&str` - Preformatted `Context` attributes map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable slot reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    ctx: &'a mut Context,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, val) in attrs.iter_mut() {
            if key.as_str() == map_key {
                return Some(val);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Removes a [`Context`] attribute directly using its preformatted map key without `format!`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted `Context` attributes map key.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn remove_attr_by_map_key(ctx: &mut Context, map_key: &str) {
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().remove(map_key);
}

/// Formats an oversized normalized origin (`> ORIGIN_STACK_CAP`) on the heap on the cold path.
///
/// # Arguments
///
/// - `&str` - Lowercase URL scheme (`http` or `https`).
/// - `&[u8]` - Validated authority host bytes.
/// - `Option<&[u8]>` - Optional non-default port bytes.
/// - `usize` - Exact output capacity in bytes.
///
/// # Returns
///
/// - `String` - Normalized lowercase origin string.
#[cold]
#[inline(never)]
pub(crate) fn format_long_origin_cold(
    scheme: &str,
    host: &[u8],
    kept_port: Option<&[u8]>,
    total_len: usize,
) -> String {
    let mut out: String = String::with_capacity(total_len);
    out.push_str(scheme);
    out.push_str(SCHEME_SEP);
    for &byte in host {
        out.push(byte.to_ascii_lowercase() as char);
    }
    if let Some(port) = kept_port {
        out.push(':');
        // SAFETY: `port` was validated as ASCII digits by `validate_port_bytes`.
        out.push_str(unsafe { from_utf8_unchecked(port) });
    }
    out
}

/// Parses and normalizes an `http://` or `https://` URL or origin into `stack_buf` with zero heap
/// allocations when length fits within [`ORIGIN_STACK_CAP`].
///
/// # Arguments
///
/// - `&str` - Raw `Referer` header value or configured allowed origin string.
/// - `bool` - When `true`, rejects any trailing path/query/fragment beyond the origin itself.
/// - `&'a mut [MaybeUninit<u8>; ORIGIN_STACK_CAP]` - Caller-provided uninitialized stack buffer.
///
/// # Returns
///
/// - `Option<Cow<'a, str>>` - Normalized lowercase ASCII origin borrowed from `stack_buf` or heap-allocated if oversized.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_normalized_origin_into<'a>(
    raw: &str,
    require_bare_origin: bool,
    stack_buf: &'a mut [MaybeUninit<u8>; ORIGIN_STACK_CAP],
) -> Option<Cow<'a, str>> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let (scheme, after_scheme): (&'static str, &[u8]) = if bytes.len() >= 8
        && bytes[..5].eq_ignore_ascii_case(SCHEME_HTTPS.as_bytes())
        && &bytes[5..8] == SCHEME_SEP.as_bytes()
    {
        (SCHEME_HTTPS, &bytes[8..])
    } else if bytes.len() >= 7
        && bytes[..4].eq_ignore_ascii_case(SCHEME_HTTP.as_bytes())
        && &bytes[4..7] == SCHEME_SEP.as_bytes()
    {
        (SCHEME_HTTP, &bytes[7..])
    } else {
        return None;
    };
    let auth_end: usize = scan_authority_end(after_scheme)?;
    if require_bare_origin && auth_end != after_scheme.len() {
        return None;
    }
    let authority: &[u8] = &after_scheme[..auth_end];
    let (host, port_opt): (&[u8], Option<&[u8]>) = split_authority_host_port(authority)?;
    let default_port: &[u8] = if scheme == SCHEME_HTTPS {
        DEFAULT_HTTPS_PORT.as_bytes()
    } else {
        DEFAULT_HTTP_PORT.as_bytes()
    };
    let kept_port: Option<&[u8]> = port_opt.filter(|port: &&[u8]| *port != default_port);
    let total_len: usize = scheme.len()
        + SCHEME_SEP.len()
        + host.len()
        + kept_port.map_or(0, |port: &[u8]| 1 + port.len());
    if total_len <= ORIGIN_STACK_CAP {
        let mut pos: usize = 0;
        let ptr: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `total_len <= ORIGIN_STACK_CAP`, so every write stays strictly within `stack_buf`.
        unsafe {
            ptr.copy_from_nonoverlapping(scheme.as_ptr(), scheme.len());
            pos += scheme.len();
            ptr.add(pos)
                .copy_from_nonoverlapping(SCHEME_SEP.as_ptr(), SCHEME_SEP.len());
            pos += SCHEME_SEP.len();
            for &byte in host {
                ptr.add(pos).write(byte.to_ascii_lowercase());
                pos += 1;
            }
            if let Some(port) = kept_port {
                ptr.add(pos).write(b':');
                pos += 1;
                ptr.add(pos)
                    .copy_from_nonoverlapping(port.as_ptr(), port.len());
                pos += port.len();
            }
            let written: &'a [u8] = from_raw_parts(ptr.cast_const(), pos);
            return Some(Cow::Borrowed(from_utf8_unchecked(written)));
        }
    }
    Some(Cow::Owned(format_long_origin_cold(
        scheme, host, kept_port, total_len,
    )))
}

/// Parses and normalizes an `http://` or `https://` URL or origin into lowercase `scheme://host[:port]`.
///
/// Strips default ports (`:80` for `http`, `:443` for `https`), rejects userinfo (`@`), backslashes,
/// control characters, and non-HTTP(S) schemes, and formats into a stack buffer when length fits
/// within [`ORIGIN_STACK_CAP`].
///
/// # Arguments
///
/// - `&str` - Raw `Referer` header value or configured allowed origin string.
/// - `bool` - When `true`, rejects any trailing path/query/fragment beyond the origin itself.
///
/// # Returns
///
/// - `Option<String>` - Normalized lowercase ASCII origin string, or `None` if invalid.
pub(crate) fn extract_normalized_origin(raw: &str, require_bare_origin: bool) -> Option<String> {
    let mut stack_buf: [MaybeUninit<u8>; ORIGIN_STACK_CAP] =
        [MaybeUninit::uninit(); ORIGIN_STACK_CAP];
    extract_normalized_origin_into(raw, require_bare_origin, &mut stack_buf).map(Cow::into_owned)
}

/// Reports whether a normalized origin (`scheme://host[:port]`) matches a request `Host` header value.
///
/// Strips default `:80`/`:443` from `request_host` matching `origin`'s scheme before case-insensitive comparison.
///
/// # Arguments
///
/// - `&str` - Normalized lowercase origin (`scheme://host[:port]`).
/// - `&str` - Incoming request `Host` header value.
///
/// # Returns
///
/// - `bool` - `true` when the authority portion of `origin` matches `request_host`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn origin_matches_request_host(origin: &str, request_host: &str) -> bool {
    let trimmed_host: &str = request_host.trim();
    if trimmed_host.is_empty() {
        return false;
    }
    let (scheme, origin_authority): (&str, &str) = match origin.split_once(SCHEME_SEP) {
        Some(pair) => pair,
        None => return false,
    };
    if origin_authority.eq_ignore_ascii_case(trimmed_host) {
        return true;
    }
    let Some((req_host, req_port_opt)) = split_authority_host_port(trimmed_host.as_bytes()) else {
        return false;
    };
    let default_port: &[u8] = if scheme == SCHEME_HTTPS {
        DEFAULT_HTTPS_PORT.as_bytes()
    } else {
        DEFAULT_HTTP_PORT.as_bytes()
    };
    let effective_port: Option<&[u8]> = req_port_opt.filter(|port: &&[u8]| *port != default_port);
    if effective_port.is_none() {
        return origin_authority.as_bytes().eq_ignore_ascii_case(req_host);
    }
    false
}

/// Reports whether `response` already carries a `Referrer-Policy` header (case-insensitive).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Response header map.
///
/// # Returns
///
/// - `bool` - `true` when `Referrer-Policy` is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_referrer_policy_header(headers: &ResponseHeaders) -> bool {
    let target_len: usize = REFERRER_POLICY_HEADER_NAME.len();
    for (name, values) in headers {
        if name.len() == target_len
            && name.eq_ignore_ascii_case(REFERRER_POLICY_HEADER_NAME)
            && !values.is_empty()
        {
            return true;
        }
    }
    false
}

/// Reports whether `response` is a `3xx` redirect or carries an HTML/XHTML `Content-Type`.
///
/// # Arguments
///
/// - `&Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when `Referrer-Policy` should be emitted under `only_on_html_or_redirect`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_html_or_redirect_response(response: &Response) -> bool {
    let status: usize = response.get_status_code();
    if (REDIRECT_STATUS_MIN..=REDIRECT_STATUS_MAX).contains(&status) {
        return true;
    }
    let ct_len: usize = CONTENT_TYPE.len();
    for (name, values) in response.get_headers() {
        if name.len() == ct_len && name.eq_ignore_ascii_case(CONTENT_TYPE) {
            for value in values {
                let media_type: &str = value.split(';').next().unwrap_or_default().trim();
                if media_type.eq_ignore_ascii_case(MIME_TEXT_HTML)
                    || media_type.eq_ignore_ascii_case(MIME_APPLICATION_XHTML)
                {
                    return true;
                }
            }
        }
    }
    false
}

/// Builds pre-baked frozen HTTP/1.1 wire bytes for zero-allocation guard rejections.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`400..=599`).
/// - `&str` - Rejection `Content-Type` header value.
/// - `&str` - Default `Referrer-Policy` header value included on rejections.
/// - `&[u8]` - Rejection body payload bytes.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 response bytes.
pub(crate) fn build_prebuilt_reject_wire(
    status: usize,
    content_type: &str,
    referrer_policy: &str,
    body: &[u8],
) -> Box<[u8]> {
    let reason: String = HttpStatus::phrase(status);
    let head: String = format!(
        "{H11_STATUS_PREFIX}{status} {reason}{H11_CONTENT_TYPE_PREFIX}{content_type}{H11_REFERRER_POLICY_PREFIX}{referrer_policy}{H11_CONTENT_LENGTH_PREFIX}{}{H11_HEAD_END}",
        body.len()
    );
    let mut wire: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);
    wire.into_boxed_slice()
}

/// Writes or replaces `Referrer-Policy` on `response` while reusing existing map capacity.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Precompiled frozen `Referrer-Policy` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_referrer_policy_header(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let target_len: usize = REFERRER_POLICY_HEADER_NAME.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut diff_case_key: Option<String> = None;
        for (key, values) in headers.iter_mut() {
            if key.len() == target_len && key.eq_ignore_ascii_case(REFERRER_POLICY_HEADER_NAME) {
                if key.as_str() == REFERRER_POLICY_HEADER_NAME {
                    if values.len() == 1 {
                        if values[0].as_str() != value {
                            values[0].clear();
                            values[0].push_str(value);
                        }
                    } else {
                        values.clear();
                        values.push_back(value.to_owned());
                    }
                    return;
                }
                diff_case_key = Some(key.clone());
                break;
            }
        }
        if let Some(key) = diff_case_key {
            let _: Option<VecDeque<String>> = headers.remove(&key);
        }
        response.set_header(REFERRER_POLICY_HEADER_NAME, value);
        return;
    }
    if let Some(values) = headers.get_mut(REFERRER_POLICY_HEADER_NAME) {
        if values.len() == 1 {
            if values[0].as_str() != value {
                values[0].clear();
                values[0].push_str(value);
            }
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    let mut existing_key: Option<String> = None;
    for key in headers.keys() {
        if key.len() == target_len && key.eq_ignore_ascii_case(REFERRER_POLICY_HEADER_NAME) {
            existing_key = Some(key.clone());
            break;
        }
    }
    if let Some(key) = existing_key {
        let _: Option<VecDeque<String>> = headers.remove(&key);
    }
    response.set_header(REFERRER_POLICY_HEADER_NAME, value);
}

/// Updates or inserts the reusable [`ReferrerPolicyContext`] slot inside `ctx` in-place without
/// `format!`, `Arc::new`, or `String` allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Option<&str>` - Extracted inbound `Referer` origin slice.
/// - `ReferrerGuardDecision` - Guard evaluation decision for this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_request_context_str(
    ctx: &mut Context,
    inbound_origin: Option<&str>,
    decision: ReferrerGuardDecision,
) {
    if let Some(slot) = find_attr_slot_mut(ctx, ATTR_REFERRER_POLICY_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<ReferrerPolicyContext>()
    {
        match (existing.inbound_referer_origin.as_mut(), inbound_origin) {
            (Some(buf), Some(next_origin)) => {
                if buf.as_str() != next_origin {
                    buf.clear();
                    buf.push_str(next_origin);
                }
            }
            (None, Some(next_origin)) => {
                existing.inbound_referer_origin = Some(next_origin.to_owned());
            }
            (_, None) => {
                existing.inbound_referer_origin = None;
            }
        }
        existing.override_header = None;
        existing.guard_decision = decision;
        return;
    }
    let next: ReferrerPolicyContext = ReferrerPolicyContext {
        inbound_referer_origin: inbound_origin.map(str::to_owned),
        override_header: None,
        guard_decision: decision,
    };
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_REFERRER_POLICY_MAP_KEY.to_owned(), Arc::new(next));
}

/// Populates `ctx.response` with the guard rejection payload for HTTP/2, HTTP/3, or `HEAD` fallback.
///
/// # Arguments
///
/// - `&ReferrerPolicyEngineInner` - Compiled immutable engine state.
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn populate_reject_response(inner: &ReferrerPolicyEngineInner, ctx: &mut Context) {
    let response: &mut Response = ctx.get_mut_response();
    response
        .reset()
        .set_status_code(inner.reject_status)
        .set_header(CONTENT_TYPE, &*inner.reject_content_type)
        .set_header(REFERRER_POLICY_HEADER_NAME, &*inner.default_header)
        .set_body(inner.reject_body.as_ref());
}

/// Emits the guard rejection response using the frozen HTTP/1.1 wire fast path or HTTP/2/3/`HEAD` fallback.
///
/// # Arguments
///
/// - `&ReferrerPolicyEngineInner` - Compiled immutable engine state.
/// - `&mut Stream` - Active client transport stream.
/// - `&mut Context` - Active request context.
pub(crate) async fn send_guard_rejection(
    inner: &ReferrerPolicyEngineInner,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let is_head: bool = ctx.get_request().get_method().is_head();
    let can_use_frozen_h11: bool = !is_head
        && !stream.get_stream().supports_direct_response()
        && ctx.get_request().get_version().is_http1_1();
    if can_use_frozen_h11 {
        let _: Result<(), ResponseError> = stream.try_send(&inner.prebuilt_reject_wire[..]).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        return;
    }
    populate_reject_response(inner, ctx);
    let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    let _: Result<(), ResponseError> = stream.try_flush().await;
}
