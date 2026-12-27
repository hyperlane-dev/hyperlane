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

/// Maps a byte length to its 64-bit length-bitmask bit (`1..=63`, bit 0 marks `>= 64`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_mask_bit(len: usize) -> u64 {
    1u64 << len.min(63)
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
    let mut exact_first_mask: ByteBitset256 = [0u64; 4];
    let mut exact_len_mask: u64 = 0;
    let mut exact: HashSetXxHash3_64<Box<str>> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    let mut prefix_first_mask: ByteBitset256 = [0u64; 4];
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
            bitset_set(&mut prefix_first_mask, prefix.as_bytes()[0]);
            prefixes.push(prefix.into());
        } else if lowered.contains(CHAR_WILDCARD) {
            return Err(LinkCanonicalError::InvalidQueryParam(item.clone()));
        } else {
            bitset_set(&mut exact_first_mask, lowered.as_bytes()[0]);
            exact_len_mask |= len_mask_bit(lowered.len());
            let _: bool = exact.insert(lowered.into());
        }
    }
    Ok(CompiledParamFilter {
        exact_first_mask,
        exact_len_mask,
        exact,
        prefix_first_mask,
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
#[inline(always)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() {
        return ROOT_PATH;
    }
    if bytes[bytes.len() - 1] != BYTE_SLASH {
        return path;
    }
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
#[inline(always)]
pub(crate) fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = pref_bytes.len();
    if p_bytes.len() < plen {
        return false;
    }
    if p_bytes.len() > plen && p_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &p_bytes[..plen] == pref_bytes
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

/// Resolves the canonical URL and `<url>; rel="canonical"` header into `stack` or a fallback `Vec`,
/// invoking `on_ready(url_slice, header_slice)` with zero heap allocations on the common `<= 512B` path.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `&CompiledCanonicalPolicy` - Compiled canonical policy for this request.
/// - `&mut dyn FnMut(&str, &str)` - Callback receiving `(canonical_url, link_header)` slices when valid.
///
/// # Returns
///
/// - `(bool, bool, bool)` - `(built_ok, was_sanitized, rejected_unsafe)`.
pub(crate) fn build_canonical_url_and_header_with(
    ctx: &Context,
    policy: &CompiledCanonicalPolicy,
    on_ready: &mut dyn FnMut(&str, &str),
) -> (bool, bool, bool) {
    let raw_path: &str = ctx.get_request().get_path().as_str();
    let origin_stack: Option<&str> = policy.base_origin.as_deref();
    let derived_scheme: &str = if origin_stack.is_some() || policy.force_https {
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
            return (false, unsafe_host, true);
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
    let path_unsafe: bool = has_unsafe_link_bytes(effective_path.as_bytes());
    if path_unsafe && has_header_injection_bytes(raw_path.as_bytes()) {
        return (false, true, true);
    }
    let need_append_slash: bool = matches!(policy.trailing_slash_mode, TrailingSlashMode::Append)
        && !effective_path.ends_with(CHAR_SLASH);
    let has_querys: bool = !ctx.get_request().get_querys().is_empty()
        && !matches!(policy.query_mode, CompiledQueryMode::StripAll);
    if !path_unsafe {
        let mut stack: [MaybeUninit<u8>; STACK_CANONICAL_BUF_CAP] =
            [const { MaybeUninit::uninit() }; STACK_CANONICAL_BUF_CAP];
        let mut stack_ok: bool = true;
        let mut pos: usize = 1;
        stack[0].write(BYTE_LT);
        let origin_len: usize = match origin_stack {
            Some(origin) => origin.len(),
            None => derived_scheme.len() + SCHEME_SEPARATOR.len() + host_slice.len(),
        };
        let extra_slash: usize = usize::from(need_append_slash);
        let base_url_len: usize = origin_len + effective_path.len() + extra_slash;
        if base_url_len > MAX_CANONICAL_URL_LEN {
            return (false, true, true);
        }
        if pos + base_url_len + LINK_REL_CANONICAL_SUFFIX.len() <= STACK_CANONICAL_BUF_CAP {
            // SAFETY: Bounds were verified against `STACK_CANONICAL_BUF_CAP`.
            unsafe {
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                if let Some(origin) = origin_stack {
                    copy_nonoverlapping(origin.as_ptr(), dst.add(pos), origin.len());
                    pos += origin.len();
                } else {
                    copy_nonoverlapping(
                        derived_scheme.as_ptr(),
                        dst.add(pos),
                        derived_scheme.len(),
                    );
                    pos += derived_scheme.len();
                    copy_nonoverlapping(
                        SCHEME_SEPARATOR.as_ptr(),
                        dst.add(pos),
                        SCHEME_SEPARATOR.len(),
                    );
                    pos += SCHEME_SEPARATOR.len();
                    copy_nonoverlapping(host_slice.as_ptr(), dst.add(pos), host_slice.len());
                    pos += host_slice.len();
                }
                if policy.lowercase_path {
                    for &byte in effective_path.as_bytes() {
                        dst.add(pos).write(byte.to_ascii_lowercase());
                        pos += 1;
                    }
                } else {
                    copy_nonoverlapping(
                        effective_path.as_ptr(),
                        dst.add(pos),
                        effective_path.len(),
                    );
                    pos += effective_path.len();
                }
                if need_append_slash {
                    dst.add(pos).write(BYTE_SLASH);
                    pos += 1;
                }
            }
            if has_querys {
                let querys: &RequestQuerys = ctx.get_request().get_querys();
                if querys.len() <= STACK_QUERY_PAIRS_CAP {
                    let mut pairs: [MaybeUninit<(&str, &VecDeque<String>)>; STACK_QUERY_PAIRS_CAP] =
                        [const { MaybeUninit::uninit() }; STACK_QUERY_PAIRS_CAP];
                    let mut pair_count: usize = 0;
                    for (key, vals) in querys.iter() {
                        let keep: bool = match &policy.query_mode {
                            CompiledQueryMode::KeepAllowlist(filter) => filter.matches(key),
                            CompiledQueryMode::StripDenylist(filter) => !filter.matches(key),
                            CompiledQueryMode::PreserveAll | CompiledQueryMode::StripAll => true,
                        };
                        if keep {
                            pairs[pair_count].write((key.as_str(), vals));
                            pair_count += 1;
                        } else if has_header_injection_bytes(key.as_bytes()) {
                            return (false, true, true);
                        }
                    }
                    // SAFETY: `pairs[..pair_count]` were all initialized in the loop above.
                    let active_pairs: &mut [(&str, &VecDeque<String>)] = unsafe {
                        from_raw_parts_mut(
                            pairs.as_mut_ptr().cast::<(&str, &VecDeque<String>)>(),
                            pair_count,
                        )
                    };
                    if pair_count > 1 {
                        active_pairs.sort_unstable_by_key(|a: &(&str, &VecDeque<String>)| a.0);
                    }
                    let mut query_extra: usize = 0;
                    for &(key, vals) in active_pairs.iter() {
                        if has_unsafe_link_bytes(key.as_bytes()) {
                            stack_ok = false;
                            break;
                        }
                        if vals.is_empty() {
                            query_extra += 1 + key.len();
                        } else {
                            for val in vals.iter() {
                                if has_unsafe_link_bytes(val.as_bytes()) {
                                    stack_ok = false;
                                    break;
                                }
                                query_extra += 2 + key.len() + val.len();
                            }
                            if !stack_ok {
                                break;
                            }
                        }
                    }
                    if stack_ok
                        && pos + query_extra + LINK_REL_CANONICAL_SUFFIX.len()
                            <= STACK_CANONICAL_BUF_CAP
                    {
                        let mut first_param: bool = true;
                        // SAFETY: Pre-verified `pos + query_extra + LINK_REL_CANONICAL_SUFFIX.len() <= STACK_CANONICAL_BUF_CAP`.
                        unsafe {
                            let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                            for &(key, vals) in active_pairs.iter() {
                                let kb: &[u8] = key.as_bytes();
                                if vals.is_empty() {
                                    dst.add(pos).write(if first_param {
                                        CHAR_QUERY as u8
                                    } else {
                                        CHAR_AMP as u8
                                    });
                                    pos += 1;
                                    first_param = false;
                                    copy_nonoverlapping(kb.as_ptr(), dst.add(pos), kb.len());
                                    pos += kb.len();
                                } else {
                                    for val in vals.iter() {
                                        dst.add(pos).write(if first_param {
                                            CHAR_QUERY as u8
                                        } else {
                                            CHAR_AMP as u8
                                        });
                                        pos += 1;
                                        first_param = false;
                                        copy_nonoverlapping(kb.as_ptr(), dst.add(pos), kb.len());
                                        pos += kb.len();
                                        dst.add(pos).write(CHAR_EQ as u8);
                                        pos += 1;
                                        let vb: &[u8] = val.as_bytes();
                                        copy_nonoverlapping(vb.as_ptr(), dst.add(pos), vb.len());
                                        pos += vb.len();
                                    }
                                }
                            }
                        }
                    } else {
                        stack_ok = false;
                    }
                } else {
                    stack_ok = false;
                }
            }
            if stack_ok {
                let url_end: usize = pos;
                // SAFETY: `pos + LINK_REL_CANONICAL_SUFFIX.len() <= STACK_CANONICAL_BUF_CAP` and every byte written is valid ASCII.
                unsafe {
                    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                    copy_nonoverlapping(
                        LINK_REL_CANONICAL_SUFFIX.as_ptr(),
                        dst.add(pos),
                        LINK_REL_CANONICAL_SUFFIX.len(),
                    );
                    pos += LINK_REL_CANONICAL_SUFFIX.len();
                    let full_slice: &[u8] = from_raw_parts(dst.cast_const(), pos);
                    let url_slice: &str = from_utf8_unchecked(&full_slice[1..url_end]);
                    let hdr_slice: &str = from_utf8_unchecked(full_slice);
                    on_ready(url_slice, hdr_slice);
                }
                return (true, false, false);
            }
        }
    }
    build_canonical_slow_cold(
        ctx,
        policy,
        (origin_stack, derived_scheme, host_slice, effective_path),
        (need_append_slash, has_querys),
        on_ready,
    )
}

/// Cold-path heap builder for canonical URLs exceeding 512 bytes, containing unsafe bytes needing percent-encoding, or carrying >16 query params.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `&CompiledCanonicalPolicy` - Compiled canonical policy.
/// - `(Option<&str>, &str, &str, &str)` - `(origin_stack, derived_scheme, host_slice, effective_path)`.
/// - `(bool, bool)` - `(need_append_slash, has_querys)`.
/// - `&mut dyn FnMut(&str, &str)` - Callback receiving `(canonical_url, link_header)` slices.
///
/// # Returns
///
/// - `(bool, bool, bool)` - `(built_ok, was_sanitized, rejected_unsafe)`.
#[cold]
#[inline(never)]
fn build_canonical_slow_cold(
    ctx: &Context,
    policy: &CompiledCanonicalPolicy,
    parts: (Option<&str>, &str, &str, &str),
    flags: (bool, bool),
    on_ready: &mut dyn FnMut(&str, &str),
) -> (bool, bool, bool) {
    let (origin_stack, derived_scheme, host_slice, effective_path): (
        Option<&str>,
        &str,
        &str,
        &str,
    ) = parts;
    let (need_append_slash, has_querys): (bool, bool) = flags;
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
                return (false, true, true);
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
                        return (false, true, true);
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
    let url_end: usize = buf.len();
    let url_len: usize = url_end - 1;
    if url_len > MAX_CANONICAL_URL_LEN {
        return (false, true, true);
    }
    buf.extend_from_slice(LINK_REL_CANONICAL_SUFFIX.as_bytes());
    // SAFETY: Every byte written into `buf` is valid ASCII.
    unsafe {
        let url_slice: &str = from_utf8_unchecked(&buf[1..url_end]);
        let hdr_slice: &str = from_utf8_unchecked(&buf);
        on_ready(url_slice, hdr_slice);
    }
    (true, sanitized, false)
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

/// Inserts or replaces a response header value without reallocating keys or `String` capacity when already present.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value slice to store.
#[inline]
pub(crate) fn set_response_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_HEADER_MAP_LIMIT {
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == name {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(name)
    };
    if let Some(values) = existing {
        let count: usize = values.len();
        if let Some(first) = values.front_mut() {
            if count == 1 && first.as_str() == value {
                return;
            }
            first.clear();
            first.push_str(value);
            values.truncate(1);
            return;
        }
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
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_HEADER_MAP_LIMIT {
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == HEADER_LINK {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(HEADER_LINK)
    };
    if let Some(values) = existing
        && let Some(last) = values.back_mut()
    {
        last.reserve(LINK_MERGE_SEPARATOR.len() + canonical_entry.len());
        last.push_str(LINK_MERGE_SEPARATOR);
        last.push_str(canonical_entry);
        return;
    }
    set_response_header_in_place(headers, HEADER_LINK, canonical_entry);
}

/// Borrows the stashed [`LinkCanonicalSummary`] from `ctx` without cloning.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<&LinkCanonicalSummary>` - Borrowed summary reference if present.
#[inline]
pub(crate) fn get_summary_ref(ctx: &Context) -> Option<&LinkCanonicalSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_HEADER_MAP_LIMIT {
        let mut hit: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_SUMMARY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get(ATTR_MAP_KEY_SUMMARY)
    };
    found.and_then(|any: &ArcAnySendSync| any.downcast_ref::<LinkCanonicalSummary>())
}

/// Mutates the existing `Arc<LinkCanonicalSummary>` slot in place via `Arc::get_mut`, or clones on shared `Arc`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `&mut dyn FnMut(&mut LinkCanonicalSummary)` - Mutation closure invoked on the unique [`LinkCanonicalSummary`].
#[inline]
pub(crate) fn mutate_summary_slot_in_place(
    ctx: &mut Context,
    mutator: &mut dyn FnMut(&mut LinkCanonicalSummary),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_HEADER_MAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_SUMMARY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_MAP_KEY_SUMMARY)
    };
    if let Some(slot) = existing {
        if let Some(prev) = Arc::get_mut(slot)
            .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<LinkCanonicalSummary>())
        {
            mutator(prev);
            return;
        }
        let mut fresh: LinkCanonicalSummary = slot
            .downcast_ref::<LinkCanonicalSummary>()
            .cloned()
            .unwrap_or_default();
        mutator(&mut fresh);
        *slot = Arc::new(fresh);
        return;
    }
    let mut fresh: LinkCanonicalSummary = LinkCanonicalSummary::default();
    mutator(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(fresh));
}

/// Resets `summary` to fresh request evaluation metadata while preserving allocated `String` capacities.
///
/// # Arguments
///
/// - `&mut LinkCanonicalSummary` - Reusable keep-alive summary slot.
/// - `Option<&str>` - Resolved canonical URL slice.
/// - `Option<&str>` - Resolved `<url>; rel="canonical"` header slice.
/// - `LinkCanonicalSource` - Resolution source.
/// - `[bool; 4]` - Packed `[matched_rule, audit_only, bypassed, rejected_unsafe_input]` flags.
#[inline]
pub(crate) fn assign_summary_fields(
    summary: &mut LinkCanonicalSummary,
    url_opt: Option<&str>,
    hdr_opt: Option<&str>,
    source: LinkCanonicalSource,
    flags: [bool; 4],
) {
    match url_opt {
        Some(url) => {
            if let Some(existing) = summary.get_mut_canonical_url().as_mut() {
                existing.clear();
                existing.push_str(url);
            } else {
                summary.set_canonical_url(Some(url.to_owned()));
            }
        }
        None => {
            summary.set_canonical_url(None);
        }
    }
    match hdr_opt {
        Some(hdr) => {
            if let Some(existing) = summary.get_mut_link_header_value().as_mut() {
                existing.clear();
                existing.push_str(hdr);
            } else {
                summary.set_link_header_value(Some(hdr.to_owned()));
            }
        }
        None => {
            summary.set_link_header_value(None);
        }
    }
    summary.set_source(source);
    summary.set_matched_rule(flags[0]);
    summary.set_audit_only(flags[1]);
    summary.set_bypassed(flags[2]);
    summary.set_rejected_unsafe_input(flags[3]);
    summary.set_stamped(false);
    summary.set_merged_existing_link(false);
    summary.set_skipped_existing_canonical(false);
    summary.set_skipped_status(false);
    summary.set_skipped_content_type(false);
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
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_HEADER_MAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == map_key {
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
