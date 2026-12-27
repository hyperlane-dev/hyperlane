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

/// Checks whether `bytes` is a valid RFC 7838 ALPN protocol token (HTTP token or percent-encoded bytes).
///
/// # Arguments
///
/// - `&[u8]` - Candidate protocol identifier bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and composed exclusively of RFC 9110 `tchar` bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_protocol_id(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.iter().all(|byte: &u8| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    *byte,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

/// Validates and normalizes a path pattern (strips trailing slashes except `"/"`).
///
/// # Arguments
///
/// - `&str` - Candidate path rule pattern.
///
/// # Returns
///
/// - `Result<Box<str>, AltSvcError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_path_pattern(pattern: &str) -> Result<Box<str>, AltSvcError> {
    if !pattern.starts_with('/')
        || pattern.contains('?')
        || pattern.contains('#')
        || pattern
            .bytes()
            .any(|byte: u8| byte < ASCII_VCHAR_MIN || byte == ASCII_DEL)
    {
        return Err(AltSvcError::InvalidPathRule(pattern.to_owned()));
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

/// Scans `bytes` for any byte forbidden in an RFC 7838 authority (`host[:port]`) using
/// 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), or 8-byte SWAR fallback.
///
/// Rejects control characters, whitespace (`< 0x21`), `DEL` (`0x7F`), non-ASCII (`>= 0x80`),
/// `/`, `?`, `#`, `@`, `\`, and `"`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate authority bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is allowed inside an authority string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_authority_bytes(bytes: &[u8]) -> bool {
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
            let vquote: uint8x16_t = vdupq_n_u8(b'"');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_or_hi: uint8x16_t = vorrq_u8(
                    vcltq_u8(chunk, vmin),
                    vorrq_u8(vceqq_u8(chunk, vdel), vcltq_u8(vdel, chunk)),
                );
                let bad_a: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vslash), vceqq_u8(chunk, vquery)),
                    vceqq_u8(chunk, vhash),
                );
                let bad_b: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vat), vceqq_u8(chunk, vbslash)),
                    vceqq_u8(chunk, vquote),
                );
                let bad: uint8x16_t = vorrq_u8(low_or_hi, vorrq_u8(bad_a, bad_b));
                if vmaxvq_u8(bad) != 0 {
                    return false;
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
            let vquote: __m128i = _mm_set1_epi8(b'"' as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vbelow), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad_a: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vslash), _mm_cmpeq_epi8(chunk, vquery)),
                    _mm_cmpeq_epi8(chunk, vhash),
                );
                let bad_b: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vat), _mm_cmpeq_epi8(chunk, vbslash)),
                    _mm_cmpeq_epi8(chunk, vquote),
                );
                let bad: __m128i =
                    _mm_or_si128(_mm_or_si128(is_low, is_del), _mm_or_si128(bad_a, bad_b));
                let mask: i32 = _mm_movemask_epi8(bad) | _mm_movemask_epi8(chunk);
                if mask != 0 {
                    return false;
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
            let eq_quote: u64 = {
                let x: u64 = word ^ SWAR_QUOTE;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            let eq_del: u64 = {
                let x: u64 = word ^ SWAR_DEL;
                x.wrapping_sub(SWAR_LO_ONES) & !x & SWAR_HI_BITS
            };
            if (has_hi
                | low_check
                | eq_slash
                | eq_query
                | eq_hash
                | eq_at
                | eq_bslash
                | eq_quote
                | eq_del)
                != 0
            {
                return false;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if !(ASCII_VCHAR_MIN..ASCII_DEL).contains(&byte)
            || byte == BYTE_SLASH
            || byte == BYTE_QUERY
            || byte == BYTE_HASH
            || byte == BYTE_AT
            || byte == BYTE_BACKSLASH
            || byte == BYTE_QUOTE
        {
            return false;
        }
        idx += 1;
    }
    true
}

/// Validates a non-empty decimal TCP/UDP port in `1..=65535`.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII port digits.
///
/// # Returns
///
/// - `bool` - `true` when every byte is an ASCII digit and the numeric value is in `1..=65535`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_port(port_bytes: &[u8]) -> bool {
    if port_bytes.is_empty() || port_bytes.len() > 5 {
        return false;
    }
    let mut val: u32 = 0;
    for &byte in port_bytes {
        if !byte.is_ascii_digit() {
            return false;
        }
        val = val * 10 + u32::from(byte - b'0');
    }
    (1..=u32::from(u16::MAX)).contains(&val)
}

/// Validates an RFC 7838 authority string (`[host]:port` or `host[:port]`) using SIMD scanning.
///
/// # Arguments
///
/// - `&str` - Candidate authority string.
/// - `bool` - Whether an empty host (such as `":443"`) is allowed.
/// - `bool` - Whether an explicit `:port` suffix is mandatory.
///
/// # Returns
///
/// - `bool` - `true` when syntactically valid under RFC 7838 / RFC 3986.
pub(crate) fn validate_authority_syntax(
    raw: &str,
    allow_empty_host: bool,
    require_port: bool,
) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || !scan_authority_bytes(bytes) {
        return false;
    }
    if bytes[0] == b'[' {
        let mut close_idx: usize = 0;
        let mut idx: usize = 1;
        while idx < bytes.len() {
            let byte: u8 = bytes[idx];
            if byte == b']' {
                close_idx = idx;
                break;
            }
            if !byte.is_ascii_hexdigit() && byte != b':' && byte != b'.' {
                return false;
            }
            idx += 1;
        }
        if close_idx <= 1 {
            return false;
        }
        let tail: &[u8] = &bytes[close_idx + 1..];
        if tail.is_empty() {
            return !require_port;
        }
        return tail[0] == b':' && is_valid_port(&tail[1..]);
    }
    if bytes[0] == b':' {
        return allow_empty_host && is_valid_port(&bytes[1..]);
    }
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let byte: u8 = bytes[idx];
        if byte == b'[' || byte == b']' {
            return false;
        }
        if byte == b':' {
            return is_valid_port(&bytes[idx + 1..]);
        }
        idx += 1;
    }
    !require_port
}

/// Normalizes a validated `Alt-Used` authority (`host[:port]`) to lowercase ASCII.
///
/// # Arguments
///
/// - `&str` - Raw `Alt-Used` or allowlist authority string.
///
/// # Returns
///
/// - `Result<Box<str>, AltSvcError>` - Normalized lowercase authority or [`AltSvcError::InvalidAllowedHost`].
pub(crate) fn normalize_alt_used_host(raw: &str) -> Result<Box<str>, AltSvcError> {
    let trimmed: &str = raw.trim();
    if !validate_authority_syntax(trimmed, false, false) {
        return Err(AltSvcError::InvalidAllowedHost(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and appends one RFC 7838 [`AltSvcEntry`] into `out`.
///
/// # Arguments
///
/// - `&AltSvcEntry` - Alternative service entry to format.
/// - `&mut String` - Destination header value buffer.
///
/// # Returns
///
/// - `Result<(), AltSvcError>` - `Ok(())` on success, or validation error.
pub(crate) fn append_compiled_entry(
    entry: &AltSvcEntry,
    out: &mut String,
) -> Result<(), AltSvcError> {
    let proto: &str = entry.get_protocol_id().as_str();
    if !is_valid_protocol_id(proto.as_bytes()) {
        return Err(AltSvcError::InvalidProtocolId(proto.to_owned()));
    }
    let authority: &str = entry.get_authority().as_str();
    if !validate_authority_syntax(authority, true, true) {
        return Err(AltSvcError::InvalidAuthority(authority.to_owned()));
    }
    out.push_str(proto);
    out.push_str("=\"");
    out.push_str(authority);
    out.push('"');
    if let Some(max_age) = entry.try_get_max_age() {
        out.push_str(PARAM_MAX_AGE_PREFIX);
        out.push_str(&max_age.to_string());
    }
    if entry.get_persist() {
        out.push_str(PARAM_PERSIST);
    }
    Ok(())
}

/// Compiles an [`AltSvcDirective`] into an optional frozen `Arc<str>` header value.
///
/// # Arguments
///
/// - `&AltSvcDirective` - Directive to validate and precompile.
///
/// # Returns
///
/// - `Result<Option<Arc<str>>, AltSvcError>` - `Some(header)` for `Services`/`Clear`, `None` for `Disabled`, or error.
pub(crate) fn compile_directive(
    directive: &AltSvcDirective,
) -> Result<Option<Arc<str>>, AltSvcError> {
    match directive {
        AltSvcDirective::Disabled => Ok(None),
        AltSvcDirective::Clear => Ok(Some(Arc::from(ALT_SVC_CLEAR_VALUE))),
        AltSvcDirective::Services(entries) => {
            if entries.is_empty() {
                return Err(AltSvcError::EmptyServices);
            }
            let mut out: String = String::with_capacity(entries.len() * 32);
            for (idx, entry) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push_str(ENTRY_SEP);
                }
                append_compiled_entry(entry, &mut out)?;
            }
            Ok(Some(Arc::from(out)))
        }
    }
}

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum non-root length (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn path_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds an [`AltSvcExactFilter`] over normalized exact path patterns.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized exact path strings.
///
/// # Returns
///
/// - `AltSvcExactFilter` - Precomputed 256-bit mask and length bounds.
pub(crate) fn build_exact_filter<'a, I>(paths: I) -> AltSvcExactFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    let mut has_root: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        if bytes.len() > max_len {
            max_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = path_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    AltSvcExactFilter {
        mask,
        min_len,
        max_len,
        has_root,
    }
}

/// Checks in O(1) whether `lookup` can match any exact path guarded by `filter`.
///
/// # Arguments
///
/// - `&AltSvcExactFilter` - Compiled exact-path prefilter.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when probing the exact-path table is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_exact_filter(filter: &AltSvcExactFilter, lookup: &str) -> bool {
    let bytes: &[u8] = lookup.as_bytes();
    let len: usize = bytes.len();
    if len <= 1 {
        return filter.has_root;
    }
    if len < filter.min_len || len > filter.max_len {
        return false;
    }
    let b: usize = path_filter_bit(bytes, filter.min_len);
    (filter.mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Builds an [`AltSvcPrefixFilter`] over normalized prefix path patterns.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix strings.
///
/// # Returns
///
/// - `AltSvcPrefixFilter` - Precomputed 256-bit mask and minimum length.
pub(crate) fn build_prefix_filter<'a, I>(prefixes: I) -> AltSvcPrefixFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = path_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    AltSvcPrefixFilter {
        mask,
        min_len,
        has_root,
    }
}

/// Checks in O(1) whether `lookup` can match any prefix guarded by `filter`.
///
/// # Arguments
///
/// - `&AltSvcPrefixFilter` - Compiled prefix prefilter.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when scanning the prefix table is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_prefix_filter(filter: &AltSvcPrefixFilter, lookup: &str) -> bool {
    if filter.has_root {
        return true;
    }
    let bytes: &[u8] = lookup.as_bytes();
    if bytes.len() < filter.min_len {
        return false;
    }
    let b: usize = path_filter_bit(bytes, filter.min_len);
    (filter.mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Borrows the first value of a lowercase request header without cloning `VecDeque<String>` or hashing compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercase ASCII header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_front<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let target_len: usize = lower_name.len();
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.eq_ignore_ascii_case(lower_name) {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Borrows the stored [`AltSvcContext`] from `ctx` without cloning or SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<&AltSvcContext>` - Borrowed per-request state, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_alt_svc_ctx_ref(ctx: &Context) -> Option<&AltSvcContext> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ALT_SVC_ATTR_MAP_KEY)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ALT_SVC_ATTR_MAP_KEY)?
    };
    slot.downcast_ref::<AltSvcContext>()
}

/// Mutates or creates the per-request [`AltSvcContext`] slot in place, reusing unique keep-alive `Arc` storage.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&mut dyn FnMut(&mut AltSvcContext)` - Mutation callback applied to the reused or fresh slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mutate_alt_svc_ctx_slot(ctx: &mut Context, f: &mut dyn FnMut(&mut AltSvcContext)) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ALT_SVC_ATTR_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ALT_SVC_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<AltSvcContext>()
        {
            f(existing);
            return;
        }
        let mut next: AltSvcContext = slot
            .downcast_ref::<AltSvcContext>()
            .cloned()
            .unwrap_or_default();
        f(&mut next);
        *slot = Arc::new(next);
        return;
    }
    let mut fresh: AltSvcContext = AltSvcContext::default();
    f(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(ALT_SVC_ATTR_MAP_KEY.to_owned(), Arc::new(fresh));
}

/// Writes an ASCII-lowercased copy of `src` into `dst`, reusing existing heap capacity when present.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string slot.
/// - `&str` - Validated ASCII authority slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_opt_ascii_lower_reuse(dst: &mut Option<String>, src: &str) {
    if let Some(existing) = dst {
        existing.clear();
        existing.reserve(src.len());
        for b in src.bytes() {
            existing.push(b.to_ascii_lowercase() as char);
        }
        return;
    }
    *dst = Some(src.to_ascii_lowercase());
}

/// Stages a synchronous `Alt-Used` guard rejection in `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_alt_used_reject_slot(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ALT_USED_REJECT_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ALT_USED_REJECT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<AltUsedRejectSlot>()
        {
            existing.rejected = true;
            return;
        }
        *slot = Arc::new(AltUsedRejectSlot { rejected: true });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ALT_USED_REJECT_MAP_KEY.to_owned(),
        Arc::new(AltUsedRejectSlot { rejected: true }),
    );
}

/// Consumes any staged synchronous `Alt-Used` rejection marker from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` staged a rejection.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_alt_used_reject_slot(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return false;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let Some(found) = attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ALT_USED_REJECT_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
        else {
            return false;
        };
        found
    } else {
        let Some(found) = attrs.get_mut(ALT_USED_REJECT_MAP_KEY) else {
            return false;
        };
        found
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<AltUsedRejectSlot>()
        && existing.rejected
    {
        existing.rejected = false;
        return true;
    }
    false
}

/// Checks whether a request arrived over TLS/HTTPS (HTTP/3 or trusted forwarding headers) in a single header pass.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when the request is HTTP/3 or carries `X-Forwarded-Proto: https` / `Forwarded: proto=https`.
pub(crate) fn is_tls_request(ctx: &Context) -> bool {
    let req: &Request = ctx.get_request();
    if *req.get_version() == HttpVersion::Http3 {
        return true;
    }
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return false;
    }
    for (name, values) in headers.iter() {
        let Some(first) = values.front() else {
            continue;
        };
        match name.len() {
            17 if name.eq_ignore_ascii_case(HEADER_X_FORWARDED_PROTO) => {
                let token: &str = first.split(',').next().unwrap_or(first).trim();
                if token.eq_ignore_ascii_case(SCHEME_HTTPS) {
                    return true;
                }
            }
            9 if name.eq_ignore_ascii_case(HEADER_FORWARDED) => {
                for part in first.split([';', ',']) {
                    if part.trim().eq_ignore_ascii_case(FORWARDED_PROTO_HTTPS) {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

/// Checks whether a response already carries an `Alt-Svc` header (case-insensitively).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Current response header map.
///
/// # Returns
///
/// - `bool` - `true` when any `Alt-Svc` header entry with non-empty values exists.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_has_alt_svc(headers: &ResponseHeaders) -> bool {
    if headers.is_empty() {
        return false;
    }
    for (name, values) in headers.iter() {
        if name.len() == ALT_SVC_HEADER_NAME.len()
            && name.eq_ignore_ascii_case(ALT_SVC_HEADER_NAME)
            && !values.is_empty()
        {
            return true;
        }
    }
    false
}

/// Writes the precompiled `Alt-Svc` header value into `response` in place, reusing existing storage without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Active response to mutate.
/// - `&str` - Precompiled `Alt-Svc` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_alt_svc_header(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(ALT_SVC_HEADER_NAME.to_owned(), deque);
        return;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == ALT_SVC_HEADER_NAME {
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
        let _: Option<VecDeque<String>> = headers.insert(ALT_SVC_HEADER_NAME.to_owned(), deque);
        return;
    }
    response.set_header(ALT_SVC_HEADER_NAME, value);
}

/// Checks whether `alt_used` matches a compiled allowlist (linear scan on compact sets, zero-alloc stack lowercase on large `XxHash3_64` sets).
///
/// # Arguments
///
/// - `&str` - Validated inbound `Alt-Used` authority.
/// - `&[Box<str>]` - Small linear slice of lowercase allowed authorities.
/// - `Option<&HashSetXxHash3_64<Box<str>>>` - Optional `XxHash3_64` set for large allowlists.
///
/// # Returns
///
/// - `bool` - `true` when `alt_used` matches an allowlist entry case-insensitively.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_allowed_alt_used_fast(
    alt_used: &str,
    small: &[Box<str>],
    set_opt: Option<&HashSetXxHash3_64<Box<str>>>,
) -> bool {
    if !small.is_empty() {
        let len: usize = alt_used.len();
        for entry in small {
            if entry.len() == len && entry.eq_ignore_ascii_case(alt_used) {
                return true;
            }
        }
        return false;
    }
    let Some(allowed_set) = set_opt else {
        return false;
    };
    let bytes: &[u8] = alt_used.as_bytes();
    if bytes.len() <= AUTHORITY_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; AUTHORITY_STACK_CAP] =
            [const { MaybeUninit::uninit() }; AUTHORITY_STACK_CAP];
        for (idx, &byte) in bytes.iter().enumerate() {
            stack[idx].write(byte.to_ascii_lowercase());
        }
        // SAFETY: `alt_used` was validated as pure ASCII by `scan_authority_bytes`.
        let lower: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(stack.as_ptr().cast::<u8>(), bytes.len()))
        };
        return allowed_set.contains(lower);
    }
    let owned: String = alt_used.to_ascii_lowercase();
    allowed_set.contains(owned.as_str())
}

/// Checks whether an inbound `Alt-Used` authority matches the request `Host` header case-insensitively.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `&str` - Validated inbound `Alt-Used` authority.
///
/// # Returns
///
/// - `bool` - `true` when the request carries a non-empty `Host` equal to `alt_used` ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_request_host(ctx: &Context, alt_used: &str) -> bool {
    let host: &str = ctx.get_request().get_host().as_str().trim();
    !host.is_empty() && host.eq_ignore_ascii_case(alt_used)
}

/// Pre-bakes a frozen HTTP/1.1 rejection response frame and returns `(full_wire, head_len)`.
///
/// # Arguments
///
/// - `usize` - Rejection HTTP status code (`400..=599`).
/// - `&str` - Validated `Content-Type` header value.
/// - `&[u8]` - Rejection response body bytes.
///
/// # Returns
///
/// - `(Box<[u8]>, usize)` - Complete HTTP/1.1 wire bytes and the byte offset of the body start.
pub(crate) fn build_frozen_reject_wire(
    status: usize,
    content_type: &str,
    body: &[u8],
) -> (Box<[u8]>, usize) {
    let reason: String = HttpStatus::phrase(status);
    let head: String = format!(
        "{H11_STATUS_PREFIX}{status} {reason}{H11_CONTENT_TYPE_PREFIX}{content_type}{H11_CONTENT_LENGTH_PREFIX}{}{H11_HEAD_END}",
        body.len()
    );
    let head_len: usize = head.len();
    let mut wire: Vec<u8> = Vec::with_capacity(head_len + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);
    (wire.into_boxed_slice(), head_len)
}

/// Transmits the `Alt-Used` guard rejection response using the frozen HTTP/1.1 fast path
/// or direct HTTP/2 / HTTP/3 / `HEAD` fallback.
///
/// # Arguments
///
/// - `&AltSvcEngineInner` - Compiled immutable engine state.
/// - `&mut Stream` - Active client transport stream.
/// - `&mut Context` - Active request context.
pub(crate) async fn send_guard_rejection(
    inner: &AltSvcEngineInner,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let version: HttpVersion = ctx.get_request().get_version().clone();
    let is_head: bool = *ctx.get_request().get_method() == Method::Head;
    if (version == HttpVersion::Http1_1 || version == HttpVersion::Http1_0)
        && !stream.get_stream().supports_direct_response()
    {
        let payload: &[u8] = if is_head {
            &inner.prebuilt_reject_wire[..inner.prebuilt_reject_head_len]
        } else {
            &inner.prebuilt_reject_wire[..]
        };
        let _: Result<(), ResponseError> = stream.try_send(payload).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        return;
    }
    let response: &mut Response = ctx.get_mut_response();
    response
        .reset()
        .set_status_code(inner.reject_status)
        .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref());
    if !is_head {
        response.set_body(inner.reject_body.as_ref());
    }
    let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    let _: Result<(), ResponseError> = stream.try_flush().await;
}
