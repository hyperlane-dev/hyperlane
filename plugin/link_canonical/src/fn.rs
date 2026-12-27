use super::*;

/// Returns the current worker thread's fixed telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline]
pub(crate) fn current_stripe_index() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Inserts a byte into a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Destination 256-bit mask.
/// - `u8` - Byte value to set.
#[inline]
pub(crate) fn bitset_set(mask: &mut ByteBitset256, byte: u8) {
    let word_idx: usize = (byte >> 6) as usize;
    let bit_idx: u32 = u32::from(byte & 63);
    mask[word_idx] |= 1u64 << bit_idx;
}

/// Tests whether a byte is present in a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&ByteBitset256` - Prefilter mask to query.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the byte's bit is set.
#[inline]
pub(crate) fn bitset_contains(mask: &ByteBitset256, byte: u8) -> bool {
    let word_idx: usize = (byte >> 6) as usize;
    let bit_idx: u32 = u32::from(byte & 63);
    ((mask[word_idx] >> bit_idx) & 1) != 0
}

/// Reports whether `byte` is unsafe inside an RFC 6596 `<URI-Reference>; rel="canonical"` header target.
///
/// Unsafe bytes are control/space bytes (`<= 0x20`), DEL/non-ASCII (`>= 0x7F`), `<`, `>`, `"`, and `\`.
///
/// # Arguments
///
/// - `u8` - Byte to classify.
///
/// # Returns
///
/// - `bool` - `true` when `byte` must be sanitized or rejected.
#[inline]
pub(crate) const fn is_unsafe_link_byte(byte: u8) -> bool {
    let low_or_high: bool = byte <= BYTE_SPACE || byte >= BYTE_DEL;
    let delim: bool =
        byte == BYTE_LT || byte == BYTE_GT || byte == BYTE_QUOTE || byte == BYTE_BACKSLASH;
    low_or_high || delim
}

/// Reports whether `bytes` contains any unsafe RFC 6596 `Link` header target byte using 16-byte
/// NEON (`aarch64`), 16-byte SSE2 (`x86_64`), or 8-byte SWAR fallback scanning.
///
/// # Arguments
///
/// - `&[u8]` - Candidate URL/path/query bytes.
///
/// # Returns
///
/// - `bool` - `true` when at least one byte is unsafe for direct `Link` framing.
#[inline]
pub(crate) fn has_unsafe_link_bytes(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: NEON is mandatory on `aarch64`, and every 16-byte load stays within `0..len`.
        unsafe {
            let v_space_plus_one: uint8x16_t = vdupq_n_u8(BYTE_SPACE + 1);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let v_lt: uint8x16_t = vdupq_n_u8(BYTE_LT);
            let v_gt: uint8x16_t = vdupq_n_u8(BYTE_GT);
            let v_quote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let v_bslash: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low: uint8x16_t = vcltq_u8(chunk, v_space_plus_one);
                let high: uint8x16_t = vcgeq_u8(chunk, v_del);
                let lt_gt: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_lt), vceqq_u8(chunk, v_gt));
                let q_bs: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bslash));
                let bad: uint8x16_t = vorrq_u8(vorrq_u8(low, high), vorrq_u8(lt_gt, q_bs));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &byte in &bytes[idx..] {
            if is_unsafe_link_byte(byte) {
                return true;
            }
        }
        false
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: SSE2 is mandatory on `x86_64`, and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_space_plus_one: __m128i = _mm_set1_epi8((BYTE_SPACE + 1) as i8);
            let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let v_lt: __m128i = _mm_set1_epi8(BYTE_LT as i8);
            let v_gt: __m128i = _mm_set1_epi8(BYTE_GT as i8);
            let v_quote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let v_bslash: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let low_or_non_ascii: __m128i = _mm_cmplt_epi8(chunk, v_space_plus_one);
                let del: __m128i = _mm_cmpeq_epi8(chunk, v_del);
                let lt_gt: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lt), _mm_cmpeq_epi8(chunk, v_gt));
                let q_bs: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, v_quote),
                    _mm_cmpeq_epi8(chunk, v_bslash),
                );
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(low_or_non_ascii, del),
                    _mm_or_si128(lt_gt, q_bs),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
        for &byte in &bytes[idx..] {
            if is_unsafe_link_byte(byte) {
                return true;
            }
        }
        false
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        const LO_ONES: u64 = 0x0101_0101_0101_0101;
        const HI_BITS: u64 = 0x8080_8080_8080_8080;
        const MASK_33: u64 = 0x2121_2121_2121_2121;
        const MASK_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
        const MASK_LT: u64 = 0x3C3C_3C3C_3C3C_3C3C;
        const MASK_GT: u64 = 0x3E3E_3E3E_3E3E_3E3E;
        const MASK_QUOTE: u64 = 0x2222_2222_2222_2222;
        const MASK_BSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let mut bad: u64 = word & HI_BITS;
            bad |= word.wrapping_sub(MASK_33) & !word & HI_BITS;
            let x_del: u64 = word ^ MASK_DEL;
            bad |= x_del.wrapping_sub(LO_ONES) & !x_del & HI_BITS;
            let x_lt: u64 = word ^ MASK_LT;
            bad |= x_lt.wrapping_sub(LO_ONES) & !x_lt & HI_BITS;
            let x_gt: u64 = word ^ MASK_GT;
            bad |= x_gt.wrapping_sub(LO_ONES) & !x_gt & HI_BITS;
            let x_q: u64 = word ^ MASK_QUOTE;
            bad |= x_q.wrapping_sub(LO_ONES) & !x_q & HI_BITS;
            let x_b: u64 = word ^ MASK_BSLASH;
            bad |= x_b.wrapping_sub(LO_ONES) & !x_b & HI_BITS;
            if bad != 0 {
                return true;
            }
        }
        for &byte in tail {
            if is_unsafe_link_byte(byte) {
                return true;
            }
        }
        false
    }
}

/// Reports whether `bytes` contains CR (`\r`), LF (`\n`), or NUL (`\0`) header-injection characters.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when CR, LF, or NUL is present.
#[inline]
pub(crate) fn has_header_injection_bytes(bytes: &[u8]) -> bool {
    for &byte in bytes {
        if byte == BYTE_CR || byte == BYTE_LF || byte == BYTE_NUL {
            return true;
        }
    }
    false
}

/// Validates an HTTP host/authority value (`host[:port]` or `[ipv6][:port]`) rejecting userinfo,
/// slashes, whitespace, and unsafe header bytes.
///
/// # Arguments
///
/// - `&str` - Candidate host/authority slice.
///
/// # Returns
///
/// - `bool` - `true` when `raw` is a valid canonical host authority.
pub(crate) fn is_valid_host_authority(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || has_unsafe_link_bytes(bytes) {
        return false;
    }
    for &byte in bytes {
        if byte == BYTE_SLASH || byte == BYTE_QUERY || byte == BYTE_HASH || byte == b'@' {
            return false;
        }
    }
    true
}

/// Validates and normalizes a configured `base_origin` (`http://host[:port]` or `https://host[:port]`),
/// stripping any single trailing slash and lowercasing the scheme and host.
///
/// # Arguments
///
/// - `&str` - Raw `base_origin` value from configuration.
///
/// # Returns
///
/// - `Result<Arc<str>, LinkCanonicalError>` - Normalized canonical origin or error.
pub(crate) fn normalize_base_origin(raw: &str) -> Result<Arc<str>, LinkCanonicalError> {
    let trimmed: &str = raw.trim_end_matches(CHAR_SLASH);
    let Some((scheme, host)) = trimmed.split_once(SCHEME_SEPARATOR) else {
        return Err(LinkCanonicalError::InvalidBaseOrigin(raw.to_owned()));
    };
    let lower_scheme: &str = if scheme.eq_ignore_ascii_case(SCHEME_HTTPS) {
        SCHEME_HTTPS
    } else if scheme.eq_ignore_ascii_case(SCHEME_HTTP) {
        SCHEME_HTTP
    } else {
        return Err(LinkCanonicalError::InvalidBaseOrigin(raw.to_owned()));
    };
    if !is_valid_host_authority(host) {
        return Err(LinkCanonicalError::InvalidBaseOrigin(raw.to_owned()));
    }
    let mut out: String =
        String::with_capacity(lower_scheme.len() + SCHEME_SEPARATOR.len() + host.len());
    out.push_str(lower_scheme);
    out.push_str(SCHEME_SEPARATOR);
    out.push_str(&host.to_ascii_lowercase());
    Ok(Arc::from(out))
}

/// Validates and normalizes a configured `canonical_host` override (`host[:port]`).
///
/// # Arguments
///
/// - `&str` - Raw host override from configuration.
///
/// # Returns
///
/// - `Result<Arc<str>, LinkCanonicalError>` - Normalized lowercase host or error.
pub(crate) fn normalize_canonical_host(raw: &str) -> Result<Arc<str>, LinkCanonicalError> {
    if !is_valid_host_authority(raw) {
        return Err(LinkCanonicalError::InvalidCanonicalHost(raw.to_owned()));
    }
    Ok(Arc::from(raw.to_ascii_lowercase()))
}

/// Validates an explicit absolute canonical URL (`http://...` or `https://...`) and builds its
/// pre-frozen RFC 6596 `<url>; rel="canonical"` header string.
///
/// # Arguments
///
/// - `&str` - Candidate absolute canonical URL.
///
/// # Returns
///
/// - `Result<(Arc<str>, Arc<str>), LinkCanonicalError>` - `(canonical_url, link_header_value)` pair.
pub(crate) fn validate_explicit_canonical_url(
    raw: &str,
) -> Result<(Arc<str>, Arc<str>), LinkCanonicalError> {
    if raw.is_empty() || raw.len() > MAX_CANONICAL_URL_LEN || has_unsafe_link_bytes(raw.as_bytes())
    {
        return Err(LinkCanonicalError::InvalidExplicitUrl(raw.to_owned()));
    }
    let Some((scheme, rest)) = raw.split_once(SCHEME_SEPARATOR) else {
        return Err(LinkCanonicalError::InvalidExplicitUrl(raw.to_owned()));
    };
    if !scheme.eq_ignore_ascii_case(SCHEME_HTTPS) && !scheme.eq_ignore_ascii_case(SCHEME_HTTP) {
        return Err(LinkCanonicalError::InvalidExplicitUrl(raw.to_owned()));
    }
    let host_end: usize = rest
        .bytes()
        .position(|b: u8| b == BYTE_SLASH || b == BYTE_QUERY || b == BYTE_HASH)
        .unwrap_or(rest.len());
    let host: &str = &rest[..host_end];
    if !is_valid_host_authority(host) {
        return Err(LinkCanonicalError::InvalidExplicitUrl(raw.to_owned()));
    }
    let mut header: String = String::with_capacity(1 + raw.len() + LINK_REL_CANONICAL_SUFFIX.len());
    header.push('<');
    header.push_str(raw);
    header.push_str(LINK_REL_CANONICAL_SUFFIX);
    Ok((Arc::from(raw), Arc::from(header)))
}

/// Validates and normalizes a path exclusion or rule pattern, stripping trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path pattern supplied in configuration.
///
/// # Returns
///
/// - `Result<Box<str>, LinkCanonicalError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_path_pattern(raw: &str) -> Result<Box<str>, LinkCanonicalError> {
    if raw.is_empty() || !raw.starts_with(CHAR_SLASH) || has_unsafe_link_bytes(raw.as_bytes()) {
        return Err(LinkCanonicalError::InvalidPathRule(raw.to_owned()));
    }
    for &byte in raw.as_bytes() {
        if byte == BYTE_QUERY || byte == BYTE_HASH {
            return Err(LinkCanonicalError::InvalidPathRule(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches(CHAR_SLASH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Compiles a query-parameter allowlist or denylist into exact-match and prefix-wildcard structures.
///
/// # Arguments
///
/// - `&[String]` - Raw query parameter names or trailing-`*` prefixes.
///
/// # Returns
///
/// - `Result<CompiledParamFilter, LinkCanonicalError>` - Compiled query parameter filter or error.
pub(crate) fn compile_param_filter(
    raw_list: &[String],
) -> Result<CompiledParamFilter, LinkCanonicalError> {
    let mut exact: HashSet<Box<str>> = HashSet::new();
    let mut prefixes: Vec<Box<str>> = Vec::new();
    for item in raw_list {
        if item.is_empty() || has_unsafe_link_bytes(item.as_bytes()) {
            return Err(LinkCanonicalError::InvalidQueryParam(item.clone()));
        }
        let lowered: String = item.to_ascii_lowercase();
        if let Some(prefix) = lowered.strip_suffix(CHAR_WILDCARD) {
            if prefix.is_empty() || prefix.contains(CHAR_WILDCARD) {
                return Err(LinkCanonicalError::InvalidQueryParam(item.clone()));
            }
            prefixes.push(prefix.into());
        } else if lowered.contains(CHAR_WILDCARD) {
            return Err(LinkCanonicalError::InvalidQueryParam(item.clone()));
        } else {
            let _: bool = exact.insert(lowered.into());
        }
    }
    Ok(CompiledParamFilter {
        exact,
        prefixes: prefixes.into_boxed_slice(),
    })
}

/// Trims trailing slashes from an incoming request path without allocating (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice for rule matching.
#[inline]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let trimmed: &str = path.trim_end_matches(CHAR_SLASH);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether `path` matches a normalized non-root segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized non-root prefix without trailing slash.
///
/// # Returns
///
/// - `bool` - `true` when `path == prefix` or `path` starts with `prefix/`.
#[inline]
pub(crate) fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if p_bytes.len() < pref_bytes.len() || &p_bytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    p_bytes.len() == pref_bytes.len() || p_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Appends `bytes` into `buf`, optionally ASCII-lowercasing and percent-encoding any unsafe link bytes.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination byte buffer.
/// - `&[u8]` - Source bytes to append.
/// - `bool` - Whether to lowercase ASCII uppercase letters (`A..=Z`).
/// - `&mut bool` - Set to `true` whenever at least one unsafe byte was percent-encoded.
pub(crate) fn push_sanitized_url_bytes(
    buf: &mut Vec<u8>,
    bytes: &[u8],
    lowercase: bool,
    sanitized: &mut bool,
) {
    if !has_unsafe_link_bytes(bytes) {
        if !lowercase {
            buf.extend_from_slice(bytes);
            return;
        }
        buf.reserve(bytes.len());
        for &byte in bytes {
            buf.push(byte.to_ascii_lowercase());
        }
        return;
    }
    *sanitized = true;
    buf.reserve(bytes.len());
    for &byte in bytes {
        if is_unsafe_link_byte(byte) {
            buf.push(BYTE_PERCENT);
            buf.push(HEX_UPPER[(byte >> 4) as usize]);
            buf.push(HEX_UPPER[(byte & 0x0F) as usize]);
        } else if lowercase {
            buf.push(byte.to_ascii_lowercase());
        } else {
            buf.push(byte);
        }
    }
}

/// Resolves the canonical URL and pre-built `<url>; rel="canonical"` header from `ctx` and `policy`.
///
/// Uses a 256-byte stack buffer for the common fast path when the URL contains no unsafe bytes
/// and no query parameters, avoiding intermediate heap allocations.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `&CompiledCanonicalPolicy` - Compiled canonical policy for this request.
///
/// # Returns
///
/// - `(Option<(String, String)>, bool, bool)` - `(Some((url, link_header)), was_sanitized, rejected_unsafe)`.
pub(crate) fn build_canonical_url_and_header(
    ctx: &Context,
    policy: &CompiledCanonicalPolicy,
) -> (Option<(String, String)>, bool, bool) {
    let raw_path: &str = ctx.get_request().get_path().as_str();
    if has_header_injection_bytes(raw_path.as_bytes()) {
        return (None, true, true);
    }
    let origin_stack: Option<&str> = policy.base_origin.as_deref();
    let derived_scheme: &str = if policy.force_https {
        SCHEME_HTTPS
    } else {
        let forwarded_https: bool = ctx
            .get_request()
            .get_headers()
            .get(HEADER_X_FORWARDED_PROTO)
            .and_then(|vals: &VecDeque<String>| vals.front())
            .is_some_and(|proto: &String| proto.trim().eq_ignore_ascii_case(SCHEME_HTTPS));
        if forwarded_https {
            SCHEME_HTTPS
        } else {
            SCHEME_HTTP
        }
    };
    let derived_host_lower: String;
    let host_slice: &str = if origin_stack.is_some() {
        ""
    } else if let Some(ref host_override) = policy.canonical_host {
        host_override.as_ref()
    } else {
        let req_host: &str = ctx.get_request().get_host().trim();
        if !is_valid_host_authority(req_host) {
            let unsafe_host: bool =
                !req_host.is_empty() && has_unsafe_link_bytes(req_host.as_bytes());
            return (None, unsafe_host, true);
        }
        if req_host.bytes().any(|b: u8| b.is_ascii_uppercase()) {
            derived_host_lower = req_host.to_ascii_lowercase();
            derived_host_lower.as_str()
        } else {
            req_host
        }
    };
    let effective_path: &str = if raw_path.is_empty() {
        ROOT_PATH
    } else {
        match policy.trailing_slash_mode {
            TrailingSlashMode::Preserve => raw_path,
            TrailingSlashMode::Strip => normalize_request_path(raw_path),
            TrailingSlashMode::Append => raw_path,
        }
    };
    let need_append_slash: bool = matches!(policy.trailing_slash_mode, TrailingSlashMode::Append)
        && !effective_path.ends_with(CHAR_SLASH);
    let has_querys: bool = !ctx.get_request().get_querys().is_empty()
        && !matches!(policy.query_mode, CompiledQueryMode::StripAll);
    if !has_querys && !has_unsafe_link_bytes(effective_path.as_bytes()) {
        let origin_len: usize = match origin_stack {
            Some(origin) => origin.len(),
            None => derived_scheme.len() + SCHEME_SEPARATOR.len() + host_slice.len(),
        };
        let extra_slash: usize = usize::from(need_append_slash);
        let url_len: usize = origin_len + effective_path.len() + extra_slash;
        if url_len > MAX_CANONICAL_URL_LEN {
            return (None, true, true);
        }
        let header_len: usize = 1 + url_len + LINK_REL_CANONICAL_SUFFIX.len();
        if header_len <= SMALL_LINK_BUF_CAP {
            let mut stack: [u8; SMALL_LINK_BUF_CAP] = [0u8; SMALL_LINK_BUF_CAP];
            stack[0] = BYTE_LT;
            let mut pos: usize = 1;
            if let Some(origin) = origin_stack {
                stack[pos..pos + origin.len()].copy_from_slice(origin.as_bytes());
                pos += origin.len();
            } else {
                stack[pos..pos + derived_scheme.len()].copy_from_slice(derived_scheme.as_bytes());
                pos += derived_scheme.len();
                stack[pos..pos + SCHEME_SEPARATOR.len()]
                    .copy_from_slice(SCHEME_SEPARATOR.as_bytes());
                pos += SCHEME_SEPARATOR.len();
                stack[pos..pos + host_slice.len()].copy_from_slice(host_slice.as_bytes());
                pos += host_slice.len();
            }
            if policy.lowercase_path {
                for &byte in effective_path.as_bytes() {
                    stack[pos] = byte.to_ascii_lowercase();
                    pos += 1;
                }
            } else {
                stack[pos..pos + effective_path.len()].copy_from_slice(effective_path.as_bytes());
                pos += effective_path.len();
            }
            if need_append_slash {
                stack[pos] = BYTE_SLASH;
                pos += 1;
            }
            let url_end: usize = pos;
            stack[pos..pos + LINK_REL_CANONICAL_SUFFIX.len()]
                .copy_from_slice(LINK_REL_CANONICAL_SUFFIX.as_bytes());
            pos += LINK_REL_CANONICAL_SUFFIX.len();
            // SAFETY: Every byte written into `stack[..pos]` passed ASCII/URL safety validation.
            let url: String = unsafe { from_utf8_unchecked(&stack[1..url_end]) }.to_owned();
            // SAFETY: Every byte written into `stack[..pos]` passed ASCII/URL safety validation.
            let header: String = unsafe { from_utf8_unchecked(&stack[..pos]) }.to_owned();
            return (Some((url, header)), false, false);
        }
    }
    let mut sanitized: bool = false;
    let mut buf: Vec<u8> = Vec::with_capacity(128);
    buf.push(BYTE_LT);
    if let Some(origin) = origin_stack {
        buf.extend_from_slice(origin.as_bytes());
    } else {
        buf.extend_from_slice(derived_scheme.as_bytes());
        buf.extend_from_slice(SCHEME_SEPARATOR.as_bytes());
        buf.extend_from_slice(host_slice.as_bytes());
    }
    push_sanitized_url_bytes(
        &mut buf,
        effective_path.as_bytes(),
        policy.lowercase_path,
        &mut sanitized,
    );
    if need_append_slash {
        buf.push(BYTE_SLASH);
    }
    if has_querys {
        let mut pairs: Vec<(&str, &VecDeque<String>)> = Vec::new();
        for (key, vals) in ctx.get_request().get_querys().iter() {
            if has_header_injection_bytes(key.as_bytes()) {
                return (None, true, true);
            }
            let keep: bool = match &policy.query_mode {
                CompiledQueryMode::KeepAllowlist(filter) => filter.matches(key),
                CompiledQueryMode::StripDenylist(filter) => !filter.matches(key),
                CompiledQueryMode::PreserveAll | CompiledQueryMode::StripAll => true,
            };
            if keep {
                pairs.push((key.as_str(), vals));
            }
        }
        pairs.sort_unstable_by_key(|a: &(&str, &VecDeque<String>)| a.0);
        let mut first_param: bool = true;
        for (key, vals) in pairs {
            if vals.is_empty() {
                buf.push(if first_param {
                    CHAR_QUERY as u8
                } else {
                    CHAR_AMP as u8
                });
                first_param = false;
                push_sanitized_url_bytes(&mut buf, key.as_bytes(), false, &mut sanitized);
            } else {
                for val in vals {
                    if has_header_injection_bytes(val.as_bytes()) {
                        return (None, true, true);
                    }
                    buf.push(if first_param {
                        CHAR_QUERY as u8
                    } else {
                        CHAR_AMP as u8
                    });
                    first_param = false;
                    push_sanitized_url_bytes(&mut buf, key.as_bytes(), false, &mut sanitized);
                    buf.push(CHAR_EQ as u8);
                    push_sanitized_url_bytes(&mut buf, val.as_bytes(), false, &mut sanitized);
                }
            }
        }
    }
    let url_len: usize = buf.len() - 1;
    if url_len > MAX_CANONICAL_URL_LEN {
        return (None, true, true);
    }
    // SAFETY: Every byte written into `buf[1..]` is valid ASCII.
    let url: String = unsafe { from_utf8_unchecked(&buf[1..]) }.to_owned();
    buf.extend_from_slice(LINK_REL_CANONICAL_SUFFIX.as_bytes());
    // SAFETY: Every byte written into `buf` is valid ASCII.
    let header: String = unsafe { from_utf8_unchecked(&buf) }.to_owned();
    (Some((url, header)), sanitized, false)
}

/// Classifies a `Content-Type` header value into `0` (other/non-HTML), `1` (HTML/XHTML), or `2` (PDF/Office document).
///
/// # Arguments
///
/// - `&[u8]` - Raw `Content-Type` header value bytes.
///
/// # Returns
///
/// - `u8` - `1` for HTML/XHTML, `2` for PDF/Office documents, `0` otherwise.
#[inline]
pub(crate) fn classify_content_type(raw: &[u8]) -> u8 {
    let trimmed: &[u8] = raw.trim_ascii_start();
    let len: usize = trimmed.len();
    if len >= 9 {
        let word: u64 = u64::from_le_bytes([
            trimmed[0], trimmed[1], trimmed[2], trimmed[3], trimmed[4], trimmed[5], trimmed[6],
            trimmed[7],
        ]);
        let folded: u64 = word | PACKED_TEXT_HTM_CASE_MASK;
        if folded == PACKED_TEXT_HTM_LOWER && (trimmed[8] | 0x20) == BYTE_LOWER_L {
            if len == 9 {
                return 1;
            }
            let next: u8 = trimmed[9];
            if next == BYTE_SEMICOLON || next == BYTE_SPACE || next == BYTE_TAB {
                return 1;
            }
        }
    }
    if mime_matches_exact(trimmed, MIME_APPLICATION_XHTML_XML) {
        return 1;
    }
    if mime_matches_exact(trimmed, MIME_APPLICATION_PDF)
        || mime_matches_exact(trimmed, MIME_APPLICATION_MSWORD)
        || (len >= MIME_PREFIX_OPENXML.len()
            && trimmed[..MIME_PREFIX_OPENXML.len()].eq_ignore_ascii_case(MIME_PREFIX_OPENXML))
    {
        return 2;
    }
    0
}

/// Checks whether trimmed `raw` starts with exact case-insensitive `mime` followed by EOF, `;`, space, or tab.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed `Content-Type` bytes.
/// - `&[u8]` - Lowercase target MIME type bytes.
///
/// # Returns
///
/// - `bool` - `true` on exact media-type match.
#[inline]
fn mime_matches_exact(raw: &[u8], mime: &[u8]) -> bool {
    let len: usize = raw.len();
    let mlen: usize = mime.len();
    if len < mlen || !raw[..mlen].eq_ignore_ascii_case(mime) {
        return false;
    }
    if len == mlen {
        return true;
    }
    let next: u8 = raw[mlen];
    next == BYTE_SEMICOLON || next == BYTE_SPACE || next == BYTE_TAB
}

/// Reports whether an RFC 8288 `Link` header value already contains a `rel="canonical"` (or `rel=canonical`) link entry.
///
/// Respects `<...>` URI targets and quoted parameter strings so commas/semicolons inside URIs or titles cannot spoof detection.
///
/// # Arguments
///
/// - `&str` - Existing `Link` response header value.
///
/// # Returns
///
/// - `bool` - `true` when any link entry declares the `canonical` relation token.
pub(crate) fn link_header_has_canonical_rel(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    while idx < len {
        let start: usize = idx;
        let mut in_angle: bool = false;
        let mut in_quote: bool = false;
        while idx < len {
            let b: u8 = bytes[idx];
            if in_angle {
                if b == BYTE_GT {
                    in_angle = false;
                }
            } else if in_quote {
                if b == BYTE_QUOTE {
                    in_quote = false;
                }
            } else if b == BYTE_LT {
                in_angle = true;
            } else if b == BYTE_QUOTE {
                in_quote = true;
            } else if b == BYTE_COMMA {
                break;
            }
            idx += 1;
        }
        let entry: &str = value[start..idx].trim();
        if idx < len {
            idx += 1;
        }
        let after_target: &str = if let Some(rest) = entry.strip_prefix('<') {
            match rest.split_once('>') {
                Some((_, params)) => params,
                None => continue,
            }
        } else {
            entry
        };
        if link_params_have_canonical_rel(after_target) {
            return true;
        }
    }
    false
}

/// Scans semicolon-delimited RFC 8288 link parameters for `rel="canonical"` or `rel=canonical`.
///
/// # Arguments
///
/// - `&str` - Link parameter segment following the `<URI-Reference>` target.
///
/// # Returns
///
/// - `bool` - `true` when a `rel` parameter includes the `canonical` token.
fn link_params_have_canonical_rel(params: &str) -> bool {
    let bytes: &[u8] = params.as_bytes();
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    while idx < len {
        let start: usize = idx;
        let mut in_quote: bool = false;
        while idx < len {
            let b: u8 = bytes[idx];
            if b == BYTE_QUOTE {
                in_quote = !in_quote;
            } else if b == BYTE_SEMICOLON && !in_quote {
                break;
            }
            idx += 1;
        }
        let part: &str = params[start..idx].trim();
        if idx < len {
            idx += 1;
        }
        let Some((name, raw_val)) = part.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case(LINK_PARAM_REL) {
            continue;
        }
        let trimmed_val: &str = raw_val.trim();
        let unquoted: &str = trimmed_val
            .strip_prefix('"')
            .map(|s: &str| s.strip_suffix('"').unwrap_or(s))
            .unwrap_or(trimmed_val);
        if unquoted
            .split_ascii_whitespace()
            .any(|token: &str| token.eq_ignore_ascii_case(LINK_REL_CANONICAL))
        {
            return true;
        }
    }
    false
}

/// Inspects outbound response headers in one pass for small maps (`len <= 16`) or via direct lookups
/// for larger maps, returning `(has_link, has_canonical_rel, content_type_class)`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outbound response headers.
/// - `bool` - Whether `Content-Type` classification is required by `content_type_filter`.
/// - `bool` - Whether existing `Link` headers must be scanned for `rel="canonical"`.
///
/// # Returns
///
/// - `ResponseLinkInspection` - `(has_link, has_canonical_rel, content_type_class)`.
pub(crate) fn inspect_response_link_headers(
    headers: &ResponseHeaders,
    need_ct_check: bool,
    need_link_scan: bool,
) -> ResponseLinkInspection {
    let mut has_link: bool = false;
    let mut has_canonical: bool = false;
    let mut ct_class: u8 = 0;
    if headers.len() <= SMALL_HEADER_MAP_LIMIT {
        for (name, values) in headers.iter() {
            let Some(last) = values.back() else {
                continue;
            };
            let name_len: usize = name.len();
            if name_len == HEADER_LINK.len() && name.eq_ignore_ascii_case(HEADER_LINK) {
                has_link = true;
                if need_link_scan
                    && values
                        .iter()
                        .any(|val: &String| link_header_has_canonical_rel(val))
                {
                    has_canonical = true;
                }
                continue;
            }
            if need_ct_check
                && name_len == HEADER_CONTENT_TYPE.len()
                && name.eq_ignore_ascii_case(HEADER_CONTENT_TYPE)
            {
                ct_class = classify_content_type(last.as_bytes());
            }
        }
        return (has_link, has_canonical, ct_class);
    }
    if let Some(values) = headers.get(HEADER_LINK)
        && !values.is_empty()
    {
        has_link = true;
        if need_link_scan
            && values
                .iter()
                .any(|val: &String| link_header_has_canonical_rel(val))
        {
            has_canonical = true;
        }
    }
    if need_ct_check
        && let Some(values) = headers.get(HEADER_CONTENT_TYPE)
        && let Some(last) = values.back()
    {
        ct_class = classify_content_type(last.as_bytes());
    }
    (has_link, has_canonical, ct_class)
}

/// Inserts or replaces a response header value without reallocating the header key when already present.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value slice to store.
#[inline]
pub(crate) fn set_response_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    if let Some(values) = headers.get_mut(name) {
        if values.len() == 1 && values[0].as_str() == value {
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Appends `, <canonical_url>; rel="canonical"` onto the existing `Link` header in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers containing an existing `Link` header.
/// - `&str` - Pre-built `<canonical_url>; rel="canonical"` entry to append.
#[inline]
pub(crate) fn merge_link_header_in_place(headers: &mut ResponseHeaders, canonical_entry: &str) {
    if let Some(values) = headers.get_mut(HEADER_LINK)
        && let Some(last) = values.back_mut()
    {
        last.reserve(LINK_MERGE_SEPARATOR.len() + canonical_entry.len());
        last.push_str(LINK_MERGE_SEPARATOR);
        last.push_str(canonical_entry);
        return;
    }
    set_response_header_in_place(headers, HEADER_LINK, canonical_entry);
}

/// Stores an attribute value in `ctx`, reusing the existing keep-alive map key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `&str` - Pre-formatted external attribute map key.
/// - `ArcAnySendSync` - Attribute payload to store.
#[inline]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(map_key.to_owned(), value);
}
