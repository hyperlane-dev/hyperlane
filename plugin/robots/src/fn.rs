use super::*;

/// Returns the current worker thread's telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Worker-local stripe index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its single-bit exclusion flag (`METHOD_BIT_*`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == BYTE_SPACE || first == BYTE_TAB {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == BYTE_SPACE || last == BYTE_TAB {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 and 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to scan.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                if idx + 16 >= len {
                    return None;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for &block in chunks {
        let word: u64 = u64::from_le_bytes(block);
        let xored: u64 = word ^ spread;
        let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if has_match != 0 {
            return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    for (offset, &byte) in tail.iter().enumerate() {
        if byte == needle {
            return Some(idx + offset);
        }
    }
    None
}

/// Reports whether `bytes` contains any HTTP control byte (`< 0x20` except `HTAB`, or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header or directive byte slice.
///
/// # Returns
///
/// - `bool` - `true` when an illegal control byte is present.
#[inline(always)]
pub(crate) fn has_invalid_header_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_low: __m128i =
                    _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
                let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) != 0 {
                    return true;
                }
                idx += 16;
            }
            let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let is_low: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(chunk, vzero), _mm_cmplt_epi8(chunk, vspace));
            let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), is_low);
            let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
            return _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) != 0;
        }
    }
    let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for &block in chunks {
        let word: u64 = u64::from_le_bytes(block);
        let low_ctl: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let xdel: u64 = word ^ SWAR_DEL;
        let is_del: u64 = xdel.wrapping_sub(SWAR_LO_ONES) & !xdel & SWAR_HI_BITS;
        if (low_ctl | is_del) != 0 {
            for &b in &block {
                if b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL) {
                    return true;
                }
            }
        }
    }
    for &b in tail {
        if b != BYTE_TAB && (b < BYTE_SPACE || b == BYTE_DEL) {
            return true;
        }
    }
    false
}

/// Performs 16-byte NEON/SSE2 (or 8-byte SWAR) ASCII case-insensitive substring matching for crawler `User-Agent` tokens.
///
/// # Arguments
///
/// - `&[u8]` - Raw incoming `User-Agent` header bytes.
/// - `&[u8]` - Non-empty pre-lowercased ASCII crawler token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `haystack` contains `lower_needle` ignoring ASCII case.
#[inline]
pub(crate) fn contains_ascii_icase_simd(haystack: &[u8], lower_needle: &[u8]) -> bool {
    let nlen: usize = lower_needle.len();
    let hlen: usize = haystack.len();
    if nlen == 0 || nlen > hlen {
        return false;
    }
    let first: u8 = lower_needle[0];
    let first_is_alpha: bool = first.is_ascii_lowercase();
    let first_folded: u8 = if first_is_alpha {
        first | ASCII_CASE_BIT
    } else {
        first
    };
    let limit: usize = hlen - nlen;
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vtarget: uint8x16_t = vdupq_n_u8(first_folded);
        let vmask: uint8x16_t = vdupq_n_u8(if first_is_alpha { ASCII_CASE_BIT } else { 0 });
        while idx + 16 <= limit + 1 {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let folded: uint8x16_t = vorrq_u8(chunk, vmask);
            let eq: uint8x16_t = vceqq_u8(folded, vtarget);
            if vmaxvq_u8(eq) != 0 {
                let mut nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                while nibbles != 0 {
                    let off: usize = (nibbles.trailing_zeros() as usize) >> 2;
                    let cand: usize = idx + off;
                    if haystack[cand..cand + nlen].eq_ignore_ascii_case(lower_needle) {
                        return true;
                    }
                    nibbles &= !(0xFu64 << (off * 4));
                }
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vtarget: __m128i = _mm_set1_epi8(first_folded as i8);
        let vmask: __m128i = _mm_set1_epi8(if first_is_alpha {
            ASCII_CASE_BIT as i8
        } else {
            0
        });
        while idx + 16 <= limit + 1 {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let folded: __m128i = _mm_or_si128(chunk, vmask);
            let mut mask: u32 = _mm_movemask_epi8(_mm_cmpeq_epi8(folded, vtarget)) as u32;
            while mask != 0 {
                let off: usize = mask.trailing_zeros() as usize;
                let cand: usize = idx + off;
                if haystack[cand..cand + nlen].eq_ignore_ascii_case(lower_needle) {
                    return true;
                }
                mask &= mask - 1;
            }
            idx += 16;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let fold_mask: u64 = if first_is_alpha {
            SWAR_LO_ONES * u64::from(ASCII_CASE_BIT)
        } else {
            0
        };
        let spread: u64 = SWAR_LO_ONES * u64::from(first_folded);
        while idx + 8 <= limit + 1 {
            let block: [u8; 8] = [
                haystack[idx],
                haystack[idx + 1],
                haystack[idx + 2],
                haystack[idx + 3],
                haystack[idx + 4],
                haystack[idx + 5],
                haystack[idx + 6],
                haystack[idx + 7],
            ];
            let word: u64 = u64::from_le_bytes(block) | fold_mask;
            let xored: u64 = word ^ spread;
            let mut hits: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            while hits != 0 {
                let off: usize = (hits.trailing_zeros() as usize) >> 3;
                let cand: usize = idx + off;
                if haystack[cand..cand + nlen].eq_ignore_ascii_case(lower_needle) {
                    return true;
                }
                hits &= hits - 1;
            }
            idx += 8;
        }
    }
    while idx <= limit {
        let byte: u8 = haystack[idx];
        let folded: u8 = if first_is_alpha {
            byte | ASCII_CASE_BIT
        } else {
            byte
        };
        if folded == first_folded && haystack[idx..idx + nlen].eq_ignore_ascii_case(lower_needle) {
            return true;
        }
        idx += 1;
    }
    false
}

/// Formats a 64-bit digest into a strong RFC 9110 quoted ETag (`"<16 hex>"`) using `MaybeUninit`.
///
/// # Arguments
///
/// - `u64` - 64-bit `XxHash3_64` digest.
///
/// # Returns
///
/// - `String` - 18-byte quoted strong ETag string.
#[inline]
pub(crate) fn format_strong_etag(digest: u64) -> String {
    let mut out: MaybeUninit<[u8; 18]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    let bytes: [u8; 8] = digest.to_be_bytes();
    unsafe {
        ptr.write(BYTE_QUOTE);
        for (i, &byte) in bytes.iter().enumerate() {
            let pair: usize = (byte as usize) * 2;
            ptr.add(1 + i * 2).write(HEX_PAIR_LUT[pair]);
            ptr.add(2 + i * 2).write(HEX_PAIR_LUT[pair + 1]);
        }
        ptr.add(17).write(BYTE_QUOTE);
        let arr: [u8; 18] = out.assume_init();
        from_utf8_unchecked(&arr).to_owned()
    }
}

/// Computes the strong quoted `XxHash3_64` ETag for a pre-serialized `/robots.txt` document.
///
/// # Arguments
///
/// - `&[u8]` - Serialized `/robots.txt` UTF-8 bytes.
///
/// # Returns
///
/// - `String` - Strong quoted ETag string.
#[inline]
pub(crate) fn compute_robots_etag(body: &[u8]) -> String {
    let mut hasher: XxHash3_64 = XxHash3_64::with_seed(0);
    hasher.write(body);
    format_strong_etag(hasher.finish())
}

/// Evaluates an incoming `If-None-Match` header against `expected_etag` using an exact fast path and SIMD comma scanning.
///
/// # Arguments
///
/// - `&str` - Raw `If-None-Match` header value.
/// - `&str` - Expected strong quoted ETag (`"..."`).
///
/// # Returns
///
/// - `bool` - `true` when `If-None-Match` contains `*` or matches `expected_etag` (strong or weak).
#[inline]
pub(crate) fn if_none_match_matches(header_value: &str, expected_etag: &str) -> bool {
    let expected: &[u8] = expected_etag.as_bytes();
    let raw: &[u8] = header_value.as_bytes();
    if raw == expected {
        return true;
    }
    if raw.len() == expected.len() + 2
        && raw[0] == b'W'
        && raw[1] == BYTE_SLASH
        && raw[2..] == *expected
    {
        return true;
    }
    let mut rest: &[u8] = raw;
    loop {
        let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let token: &[u8] = trim_ows(part);
        if token == WILDCARD_TOKEN.as_bytes() {
            return true;
        }
        let unweak: &[u8] = if token.len() >= 2 && token[0] == b'W' && token[1] == BYTE_SLASH {
            &token[2..]
        } else {
            token
        };
        if unweak == expected {
            return true;
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    false
}

/// Normalizes a configured HTTP path, enforcing a leading `/` and zero control bytes.
///
/// # Arguments
///
/// - `&str` - Raw path string.
///
/// # Returns
///
/// - `Result<String, RobotsError>` - Normalized path (trailing slashes stripped except for `"/"`).
pub(crate) fn normalize_path(raw: &str) -> Result<String, RobotsError> {
    if has_invalid_header_byte_simd(raw.as_bytes()) {
        return Err(RobotsError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    if !trimmed.starts_with(ROOT_PATH) {
        return Err(RobotsError::InvalidPath(raw.to_owned()));
    }
    let without_trailing: &str = trimmed.trim_end_matches('/');
    if without_trailing.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(without_trailing.to_owned())
    }
}

/// Checks whether `path` matches `normalized_prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_path`].
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `normalized_prefix` or is nested beneath it.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == ROOT_PATH {
        return path.starts_with(ROOT_PATH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Normalizes a configured hostname to lowercase without whitespace, port, or control bytes.
///
/// # Arguments
///
/// - `&str` - Candidate hostname string.
///
/// # Returns
///
/// - `Result<String, RobotsError>` - Normalized lowercase hostname or validation error.
pub(crate) fn normalize_host(raw: &str) -> Result<String, RobotsError> {
    if has_invalid_header_byte_simd(raw.as_bytes()) {
        return Err(RobotsError::InvalidHost(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains(' ') {
        return Err(RobotsError::InvalidHost(raw.to_owned()));
    }
    Ok(strip_host_port(trimmed).to_ascii_lowercase())
}

/// Extracts the bare hostname portion from an HTTP `Host` header value, stripping any `:port` suffix.
///
/// # Arguments
///
/// - `&str` - Raw `Host` header value (for example `"api.example.com:8080"` or `"[::1]:8080"`).
///
/// # Returns
///
/// - `&str` - Host slice without optional `:port`.
#[inline(always)]
pub(crate) fn strip_host_port(raw_host: &str) -> &str {
    let trimmed: &str = raw_host.trim();
    if trimmed.starts_with('[') {
        match trimmed.find(']') {
            Some(end) => &trimmed[..=end],
            None => trimmed,
        }
    } else {
        match trimmed.find(':') {
            Some(colon) => &trimmed[..colon],
            None => trimmed,
        }
    }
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

/// Borrows the last value of a lowercased request header in `O(1)` time without allocating.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value slice, if present.
#[inline(always)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.len() <= SMALL_MAP_CAPACITY_LIMIT {
        let target_len: usize = lower_name.len();
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.as_str() == lower_name {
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

/// Looks up an attribute slot in `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute handle when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(ctx: &'a Context, map_key: &str) -> Option<&'a ArcAnySendSync> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_CAPACITY_LIMIT {
        let key_len: usize = map_key.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Compiles one RFC 9309 `Allow` or `Disallow` pattern into a fast matcher structure.
///
/// # Arguments
///
/// - `bool` - `true` for `Allow`, `false` for `Disallow`.
/// - `&str` - Raw rule pattern string.
///
/// # Returns
///
/// - `Result<CompiledRulePattern, RobotsError>` - Compiled non-empty rule pattern, or validation error.
pub(crate) fn compile_rule_pattern(
    allow: bool,
    raw: &str,
) -> Result<CompiledRulePattern, RobotsError> {
    if has_invalid_header_byte_simd(raw.as_bytes()) {
        return Err(RobotsError::InvalidRulePattern(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(RobotsError::InvalidRulePattern(raw.to_owned()));
    }
    if !trimmed.starts_with(ROOT_PATH) && !trimmed.starts_with(WILDCARD_TOKEN) {
        return Err(RobotsError::InvalidRulePattern(raw.to_owned()));
    }
    let bytes: &[u8] = trimmed.as_bytes();
    let anchored_end: bool = bytes.last() == Some(&BYTE_DOLLAR);
    let core: &[u8] = if anchored_end {
        &bytes[..bytes.len() - 1]
    } else {
        bytes
    };
    let has_wildcard: bool = find_byte_simd(core, BYTE_ASTERISK).is_some();
    let simple_prefix: bool = !has_wildcard && !anchored_end;
    let segments: Box<[Box<[u8]>]> = core
        .split(|&b: &u8| b == BYTE_ASTERISK)
        .map(|seg: &[u8]| seg.to_vec().into_boxed_slice())
        .collect::<Vec<Box<[u8]>>>()
        .into_boxed_slice();
    Ok(CompiledRulePattern {
        allow,
        raw: trimmed.to_owned(),
        segments,
        anchored_end,
        simple_prefix,
        specificity: trimmed.len(),
    })
}

/// Evaluates whether `path` satisfies a compiled RFC 9309 rule pattern (`*` wildcards and `$` anchor).
///
/// # Arguments
///
/// - `&CompiledRulePattern` - Pre-compiled RFC 9309 rule pattern.
/// - `&[u8]` - Incoming request path bytes.
///
/// # Returns
///
/// - `bool` - `true` when `path` matches the rule.
#[inline]
pub(crate) fn matches_rfc9309_pattern(rule: &CompiledRulePattern, path: &[u8]) -> bool {
    if rule.simple_prefix {
        return path.starts_with(&rule.segments[0]);
    }
    let first: &[u8] = &rule.segments[0];
    if !path.starts_with(first) {
        return false;
    }
    if rule.segments.len() == 1 {
        return path.len() == first.len();
    }
    let mut pos: usize = first.len();
    let last_idx: usize = rule.segments.len() - 1;
    for seg in &rule.segments[1..last_idx] {
        if seg.is_empty() {
            continue;
        }
        let Some(found) = find_subslice(&path[pos..], seg) else {
            return false;
        };
        pos += found + seg.len();
    }
    let tail: &[u8] = &rule.segments[last_idx];
    if rule.anchored_end {
        return path.len() >= pos + tail.len() && path[path.len() - tail.len()..] == *tail;
    }
    if tail.is_empty() {
        return true;
    }
    find_subslice(&path[pos..], tail).is_some()
}

/// Locates the first occurrence of non-empty `needle` inside `haystack` using SIMD first-byte scanning.
///
/// # Arguments
///
/// - `&[u8]` - Remaining path slice.
/// - `&[u8]` - Non-empty literal segment to locate.
///
/// # Returns
///
/// - `Option<usize>` - Start offset of first match inside `haystack`.
#[inline]
pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen: usize = needle.len();
    if nlen > haystack.len() {
        return None;
    }
    let first: u8 = needle[0];
    let limit: usize = haystack.len() - nlen;
    let mut pos: usize = 0;
    while pos <= limit {
        let rel: usize = find_byte_simd(&haystack[pos..=limit], first)?;
        let cand: usize = pos + rel;
        if haystack[cand..cand + nlen] == *needle {
            return Some(cand);
        }
        pos = cand + 1;
    }
    None
}

/// Formats an ordered slice of [`RobotsDirective`] values with optional bot targeting into an `X-Robots-Tag` header string.
///
/// # Arguments
///
/// - `Option<&str>` - Optional crawler product token scoping the header.
/// - `&[RobotsDirective]` - Ordered non-empty directives.
///
/// # Returns
///
/// - `Result<String, RobotsError>` - Pre-formatted `X-Robots-Tag` header value or validation error.
pub(crate) fn format_directives(
    bot_name: Option<&str>,
    directives: &[RobotsDirective],
) -> Result<String, RobotsError> {
    if directives.is_empty() {
        return Err(RobotsError::EmptyTagDirectives);
    }
    let mut out: String = String::with_capacity(64);
    if let Some(bot) = bot_name {
        if has_invalid_header_byte_simd(bot.as_bytes()) {
            return Err(RobotsError::InvalidHeaderValue(bot.to_owned()));
        }
        let trimmed: &str = bot.trim();
        if trimmed.is_empty() || trimmed.contains(':') || trimmed.contains(' ') {
            return Err(RobotsError::InvalidHeaderValue(bot.to_owned()));
        }
        out.push_str(trimmed);
        out.push_str(BOT_SCOPE_SEP);
    }
    for (idx, directive) in directives.iter().enumerate() {
        if idx > 0 {
            out.push_str(DIRECTIVE_SEP);
        }
        match directive {
            RobotsDirective::NoIndex => out.push_str(DIRECTIVE_NOINDEX),
            RobotsDirective::NoFollow => out.push_str(DIRECTIVE_NOFOLLOW),
            RobotsDirective::NoArchive => out.push_str(DIRECTIVE_NOARCHIVE),
            RobotsDirective::NoSnippet => out.push_str(DIRECTIVE_NOSNIPPET),
            RobotsDirective::NoImageIndex => out.push_str(DIRECTIVE_NOIMAGEINDEX),
            RobotsDirective::NoAi => out.push_str(DIRECTIVE_NOAI),
            RobotsDirective::NoImageAi => out.push_str(DIRECTIVE_NOIMAGEAI),
            RobotsDirective::None => out.push_str(DIRECTIVE_NONE),
            RobotsDirective::All => out.push_str(DIRECTIVE_ALL),
            RobotsDirective::MaxSnippet(limit) => {
                out.push_str(DIRECTIVE_MAX_SNIPPET_PREFIX);
                out.push_str(&limit.to_string());
            }
            RobotsDirective::UnavailableAfter(date) => {
                if has_invalid_header_byte_simd(date.as_bytes()) || date.trim().is_empty() {
                    return Err(RobotsError::InvalidHeaderValue(date.clone()));
                }
                out.push_str(DIRECTIVE_UNAVAILABLE_AFTER_PREFIX);
                out.push_str(date.trim());
            }
        }
    }
    Ok(out)
}

/// Pre-serializes a complete `/robots.txt` policy into frozen HTTP/1.1 `200`/`HEAD`/`304` wire buffers and compiled rules.
///
/// # Arguments
///
/// - `&[RobotsGroup]` - Ordered RFC 9309 rule groups.
/// - `&[String]` - Sitemap URLs.
/// - `Option<&str>` - Optional canonical `Host:` directive.
/// - `&str` - Validated `Cache-Control` header value.
/// - `bool` - Whether strong `ETag` emission is enabled.
///
/// # Returns
///
/// - `Result<CompiledPolicyDoc, RobotsError>` - Compiled policy document and frozen wire buffers.
pub(crate) fn compile_policy_doc(
    groups: &[RobotsGroup],
    sitemaps: &[String],
    canonical_host: Option<&str>,
    cache_control: &str,
    emit_etag: bool,
) -> Result<CompiledPolicyDoc, RobotsError> {
    let mut text: String = String::with_capacity(256);
    let mut compiled_groups: Vec<CompiledGroup> = Vec::with_capacity(groups.len());
    let mut has_disallow_rules: bool = false;
    for group in groups {
        if group.get_user_agents().is_empty() {
            return Err(RobotsError::EmptyUserAgent);
        }
        if !text.is_empty() {
            text.push('\n');
        }
        let mut agents_lower: Vec<Box<[u8]>> = Vec::with_capacity(group.get_user_agents().len());
        let mut agents_str: Vec<String> = Vec::with_capacity(group.get_user_agents().len());
        let mut is_wildcard: bool = false;
        for ua in group.get_user_agents() {
            if has_invalid_header_byte_simd(ua.as_bytes()) {
                return Err(RobotsError::EmptyUserAgent);
            }
            let trimmed: &str = ua.trim();
            if trimmed.is_empty() {
                return Err(RobotsError::EmptyUserAgent);
            }
            text.push_str(FIELD_USER_AGENT);
            text.push_str(trimmed);
            text.push('\n');
            if trimmed == WILDCARD_TOKEN {
                is_wildcard = true;
            } else {
                let lower: String = trimmed.to_ascii_lowercase();
                agents_lower.push(lower.as_bytes().to_vec().into_boxed_slice());
                agents_str.push(lower);
            }
        }
        let mut rules: Vec<CompiledRulePattern> =
            Vec::with_capacity(group.get_allows().len() + group.get_disallows().len());
        for allow in group.get_allows() {
            let compiled: CompiledRulePattern = compile_rule_pattern(true, allow)?;
            text.push_str(FIELD_ALLOW);
            text.push_str(&compiled.raw);
            text.push('\n');
            rules.push(compiled);
        }
        for disallow in group.get_disallows() {
            if has_invalid_header_byte_simd(disallow.as_bytes()) {
                return Err(RobotsError::InvalidRulePattern(disallow.clone()));
            }
            let trimmed: &str = disallow.trim();
            text.push_str(FIELD_DISALLOW);
            text.push_str(trimmed);
            text.push('\n');
            if !trimmed.is_empty() {
                let compiled: CompiledRulePattern = compile_rule_pattern(false, trimmed)?;
                has_disallow_rules = true;
                rules.push(compiled);
            }
        }
        if let Some(delay) = group.get_crawl_delay() {
            text.push_str(FIELD_CRAWL_DELAY);
            text.push_str(&delay.to_string());
            text.push('\n');
        }
        rules.sort_by(|a: &CompiledRulePattern, b: &CompiledRulePattern| {
            b.specificity
                .cmp(&a.specificity)
                .then_with(|| b.allow.cmp(&a.allow))
        });
        compiled_groups.push(CompiledGroup {
            agents_lower: agents_lower.into_boxed_slice(),
            agents_str: agents_str.into_boxed_slice(),
            is_wildcard,
            rules: rules.into_boxed_slice(),
        });
    }
    if !sitemaps.is_empty() && !text.is_empty() {
        text.push('\n');
    }
    for sitemap in sitemaps {
        if has_invalid_header_byte_simd(sitemap.as_bytes()) || sitemap.trim().is_empty() {
            return Err(RobotsError::InvalidSitemap(sitemap.clone()));
        }
        text.push_str(FIELD_SITEMAP);
        text.push_str(sitemap.trim());
        text.push('\n');
    }
    if let Some(host) = canonical_host {
        let norm_host: String = normalize_host(host)?;
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(FIELD_HOST);
        text.push_str(&norm_host);
        text.push('\n');
    }
    let body: Box<[u8]> = text.into_bytes().into_boxed_slice();
    let etag: String = compute_robots_etag(&body);
    let (wire_200_get, wire_200_head): (Box<[u8]>, Box<[u8]>) =
        build_200_wire(&body, cache_control, emit_etag.then_some(etag.as_str()));
    let wire_304: Box<[u8]> = build_304_wire(cache_control, emit_etag.then_some(etag.as_str()));
    let groups_box: Box<[CompiledGroup]> = compiled_groups.into_boxed_slice();
    let mut wildcard_group_mask: u64 = 0;
    if groups_box.len() <= 64 {
        for (idx, g) in groups_box.iter().enumerate() {
            if g.is_wildcard {
                wildcard_group_mask |= 1u64 << idx;
            }
        }
    }
    let prefilter: CompiledAgentPrefilter = compile_agent_prefilter(&groups_box);
    Ok(CompiledPolicyDoc {
        body,
        etag,
        wire_200_get,
        wire_200_head,
        wire_304,
        groups: groups_box,
        wildcard_group_mask,
        prefilter,
        has_disallow_rules,
    })
}

/// Pre-serializes frozen HTTP/1.1 `200 OK` full (`GET`) and header-only (`HEAD`) wire buffers for `/robots.txt`.
///
/// # Arguments
///
/// - `&[u8]` - Serialized `/robots.txt` UTF-8 bytes.
/// - `&str` - `Cache-Control` header value.
/// - `Option<&str>` - Optional strong quoted `ETag` value.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(wire_200_get, wire_200_head)`.
pub(crate) fn build_200_wire(
    body: &[u8],
    cache_control: &str,
    etag: Option<&str>,
) -> (Box<[u8]>, Box<[u8]>) {
    let mut head: Vec<u8> = Vec::with_capacity(224 + body.len());
    head.extend_from_slice(WIRE_STATUS_200.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    head.extend_from_slice(ROBOTS_CONTENT_TYPE.as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    if !cache_control.is_empty() {
        head.extend_from_slice(WIRE_CACHE_CONTROL_PREFIX.as_bytes());
        head.extend_from_slice(cache_control.as_bytes());
        head.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if let Some(etag_val) = etag {
        head.extend_from_slice(WIRE_ETAG_PREFIX.as_bytes());
        head.extend_from_slice(etag_val.as_bytes());
        head.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    head.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    head.extend_from_slice(body.len().to_string().as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    head.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    let head_only: Box<[u8]> = head.clone().into_boxed_slice();
    head.extend_from_slice(body);
    (head.into_boxed_slice(), head_only)
}

/// Pre-serializes a frozen HTTP/1.1 `304 Not Modified` wire buffer for conditional `/robots.txt` requests.
///
/// # Arguments
///
/// - `&str` - `Cache-Control` header value.
/// - `Option<&str>` - Optional strong quoted `ETag` value.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 `304 Not Modified` wire bytes.
pub(crate) fn build_304_wire(cache_control: &str, etag: Option<&str>) -> Box<[u8]> {
    let mut out: Vec<u8> = Vec::with_capacity(192);
    out.extend_from_slice(WIRE_STATUS_304.as_bytes());
    if !cache_control.is_empty() {
        out.extend_from_slice(WIRE_CACHE_CONTROL_PREFIX.as_bytes());
        out.extend_from_slice(cache_control.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if let Some(etag_val) = etag {
        out.extend_from_slice(WIRE_ETAG_PREFIX.as_bytes());
        out.extend_from_slice(etag_val.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.into_boxed_slice()
}

/// Pre-serializes a frozen HTTP/1.1 `403 Forbidden` wire buffer for disallowed automated crawlers.
///
/// # Arguments
///
/// - `&[u8]` - Plain-text rejection body bytes.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 `403 Forbidden` wire bytes.
pub(crate) fn build_403_wire(body: &[u8]) -> Box<[u8]> {
    let mut out: Vec<u8> = Vec::with_capacity(160 + body.len());
    out.extend_from_slice(WIRE_STATUS_403.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    out.extend_from_slice(BLOCKED_CONTENT_TYPE.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    out.extend_from_slice(body.len().to_string().as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    out.extend_from_slice(body);
    out.into_boxed_slice()
}

/// Builds a 2-byte Teddy / LUT multi-pattern prefilter covering all non-wildcard agents in `groups`.
///
/// # Arguments
///
/// - `&[CompiledGroup]` - Compiled RFC 9309 rule groups for one host policy.
///
/// # Returns
///
/// - `CompiledAgentPrefilter` - Ready multi-pattern crawler prefilter.
pub(crate) fn compile_agent_prefilter(groups: &[CompiledGroup]) -> CompiledAgentPrefilter {
    let mut first_mask: [u8; 256] = [0u8; 256];
    let mut second_mask: [u8; 256] = [0u8; 256];
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    let mut b0_lo: [u8; 16] = [0u8; 16];
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    let mut b0_hi: [u8; 16] = [0u8; 16];
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    let mut b1_lo: [u8; 16] = [0u8; 16];
    #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
    let mut b1_hi: [u8; 16] = [0u8; 16];
    let mut bucket_vecs: [Vec<CompiledAgentEntry>; TEDDY_BUCKETS] = from_fn(|_: usize| Vec::new());
    let mut short_entries: Vec<CompiledAgentEntry> = Vec::new();
    let mut bucket_cursor: usize = 0;
    let mut has_named_agents: bool = false;
    let mut has_two_byte_agents: bool = false;
    for (group_idx, group) in groups.iter().enumerate() {
        for (agent_idx, agent_bytes) in group.agents_lower.iter().enumerate() {
            has_named_agents = true;
            let len: usize = agent_bytes.len();
            let entry: CompiledAgentEntry = CompiledAgentEntry {
                group_idx,
                agent_idx,
                len,
            };
            if len < 2 {
                short_entries.push(entry);
                continue;
            }
            has_two_byte_agents = true;
            let bucket_idx: usize = bucket_cursor & (TEDDY_BUCKETS - 1);
            bucket_cursor += 1;
            let bit: u8 = 1u8 << bucket_idx;
            let c0: u8 = agent_bytes[0] | ASCII_CASE_BIT;
            let c1: u8 = agent_bytes[1] | ASCII_CASE_BIT;
            first_mask[c0 as usize] |= bit;
            second_mask[c1 as usize] |= bit;
            #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
            {
                b0_lo[(c0 & NIBBLE_LOW_MASK) as usize] |= bit;
                b0_hi[(c0 >> 4) as usize] |= bit;
                b1_lo[(c1 & NIBBLE_LOW_MASK) as usize] |= bit;
                b1_hi[(c1 >> 4) as usize] |= bit;
            }
            bucket_vecs[bucket_idx].push(entry);
        }
    }
    let buckets: [Box<[CompiledAgentEntry]>; TEDDY_BUCKETS] = from_fn(|i: usize| {
        let mut list: Vec<CompiledAgentEntry> = take(&mut bucket_vecs[i]);
        list.sort_by_key(|a: &CompiledAgentEntry| Reverse(a.len));
        list.into_boxed_slice()
    });
    CompiledAgentPrefilter {
        first_mask,
        second_mask,
        #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
        b0_lo,
        #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
        b0_hi,
        #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
        b1_lo,
        #[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
        b1_hi,
        buckets,
        short_entries: short_entries.into_boxed_slice(),
        has_named_agents,
        has_two_byte_agents,
    }
}

/// Verifies candidate crawler tokens inside the bit-selected buckets at byte offset `pos` of `ua_bytes`.
///
/// # Arguments
///
/// - `&'a CompiledPolicyDoc` - Active compiled policy document.
/// - `&[u8]` - Raw incoming `User-Agent` header bytes.
/// - `usize` - Candidate match start offset inside `ua_bytes`.
/// - `u8` - Non-zero 8-bit mask of candidate prefilter buckets.
/// - `&mut AgentMatchState<'a>` - Mutable RFC 9309 longest-match accumulator.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn verify_agent_buckets<'a>(
    policy: &'a CompiledPolicyDoc,
    ua_bytes: &[u8],
    pos: usize,
    mut bucket_mask: u8,
    state: &mut AgentMatchState<'a>,
) {
    let rem_len: usize = ua_bytes.len() - pos;
    while bucket_mask != 0 {
        let bucket_idx: usize = bucket_mask.trailing_zeros() as usize;
        bucket_mask &= bucket_mask - 1;
        for entry in policy.prefilter.buckets[bucket_idx].iter() {
            let alen: usize = entry.len;
            if alen < state.best_len {
                break;
            }
            if alen > rem_len {
                continue;
            }
            let group: &CompiledGroup = &policy.groups[entry.group_idx];
            let agent_bytes: &[u8] = &group.agents_lower[entry.agent_idx];
            if ua_bytes[pos..pos + alen].eq_ignore_ascii_case(agent_bytes) {
                if alen > state.best_len {
                    state.best_len = alen;
                    state.best_name = Some(group.agents_str[entry.agent_idx].as_str());
                    if state.use_mask {
                        state.best_group_mask = 1u64 << entry.group_idx;
                    }
                } else if state.use_mask {
                    state.best_group_mask |= 1u64 << entry.group_idx;
                }
            }
        }
    }
}

/// Scans 16-byte chunks of `ua_bytes` using x86_64 SSSE3 `pshufb` 2-byte Teddy filtering with overlapping tail.
///
/// # Safety
///
/// Caller must compile with `target_feature = "ssse3"` enabled.
///
/// # Arguments
///
/// - `&'a CompiledPolicyDoc` - Active compiled policy document.
/// - `&[u8]` - Raw incoming `User-Agent` bytes (`len >= 17`).
/// - `usize` - Upper exclusive index limit (`ua_bytes.len() - 1`).
/// - `&mut AgentMatchState<'a>` - Mutable RFC 9309 longest-match accumulator.
///
/// # Returns
///
/// - `usize` - Next unvisited byte offset (`limit` after overlapping tail scan).
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
#[target_feature(enable = "ssse3")]
unsafe fn scan_teddy_ssse3<'a>(
    policy: &'a CompiledPolicyDoc,
    ua_bytes: &[u8],
    limit: usize,
    state: &mut AgentMatchState<'a>,
) -> usize {
    let pre: &CompiledAgentPrefilter = &policy.prefilter;
    let ptr: *const u8 = ua_bytes.as_ptr();
    let mut idx: usize = 0;
    unsafe {
        let v_case: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
        let v_0f: __m128i = _mm_set1_epi8(NIBBLE_LOW_MASK as i8);
        let v_zero: __m128i = _mm_setzero_si128();
        let v_b0_lo: __m128i = _mm_loadu_si128(pre.b0_lo.as_ptr().cast::<__m128i>());
        let v_b0_hi: __m128i = _mm_loadu_si128(pre.b0_hi.as_ptr().cast::<__m128i>());
        let v_b1_lo: __m128i = _mm_loadu_si128(pre.b1_lo.as_ptr().cast::<__m128i>());
        let v_b1_hi: __m128i = _mm_loadu_si128(pre.b1_hi.as_ptr().cast::<__m128i>());
        while idx + 16 < limit {
            let f0: __m128i = _mm_or_si128(_mm_loadu_si128(ptr.add(idx).cast::<__m128i>()), v_case);
            let f1: __m128i =
                _mm_or_si128(_mm_loadu_si128(ptr.add(idx + 1).cast::<__m128i>()), v_case);
            let m0: __m128i = _mm_and_si128(
                _mm_shuffle_epi8(v_b0_lo, _mm_and_si128(f0, v_0f)),
                _mm_shuffle_epi8(v_b0_hi, _mm_and_si128(_mm_srli_epi16(f0, 4), v_0f)),
            );
            let m1: __m128i = _mm_and_si128(
                _mm_shuffle_epi8(v_b1_lo, _mm_and_si128(f1, v_0f)),
                _mm_shuffle_epi8(v_b1_hi, _mm_and_si128(_mm_srli_epi16(f1, 4), v_0f)),
            );
            let hit: __m128i = _mm_and_si128(m0, m1);
            let mut non_zero_mask: u32 =
                (!_mm_movemask_epi8(_mm_cmpeq_epi8(hit, v_zero)) & 0xFFFF) as u32;
            while non_zero_mask != 0 {
                let k: usize = non_zero_mask.trailing_zeros() as usize;
                non_zero_mask &= non_zero_mask - 1;
                let pos: usize = idx + k;
                let exact: u8 = pre.first_mask[(ua_bytes[pos] | ASCII_CASE_BIT) as usize]
                    & pre.second_mask[(ua_bytes[pos + 1] | ASCII_CASE_BIT) as usize];
                if exact != 0 {
                    verify_agent_buckets(policy, ua_bytes, pos, exact, state);
                }
            }
            idx += 16;
        }
        let tail_start: usize = limit - 16;
        let f0: __m128i = _mm_or_si128(
            _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>()),
            v_case,
        );
        let f1: __m128i = _mm_or_si128(
            _mm_loadu_si128(ptr.add(tail_start + 1).cast::<__m128i>()),
            v_case,
        );
        let m0: __m128i = _mm_and_si128(
            _mm_shuffle_epi8(v_b0_lo, _mm_and_si128(f0, v_0f)),
            _mm_shuffle_epi8(v_b0_hi, _mm_and_si128(_mm_srli_epi16(f0, 4), v_0f)),
        );
        let m1: __m128i = _mm_and_si128(
            _mm_shuffle_epi8(v_b1_lo, _mm_and_si128(f1, v_0f)),
            _mm_shuffle_epi8(v_b1_hi, _mm_and_si128(_mm_srli_epi16(f1, 4), v_0f)),
        );
        let hit: __m128i = _mm_and_si128(m0, m1);
        let mut non_zero_mask: u32 =
            (!_mm_movemask_epi8(_mm_cmpeq_epi8(hit, v_zero)) & 0xFFFF) as u32;
        while non_zero_mask != 0 {
            let k: usize = non_zero_mask.trailing_zeros() as usize;
            non_zero_mask &= non_zero_mask - 1;
            let pos: usize = tail_start + k;
            if pos >= idx {
                let exact: u8 = pre.first_mask[(ua_bytes[pos] | ASCII_CASE_BIT) as usize]
                    & pre.second_mask[(ua_bytes[pos + 1] | ASCII_CASE_BIT) as usize];
                if exact != 0 {
                    verify_agent_buckets(policy, ua_bytes, pos, exact, state);
                }
            }
        }
    }
    limit
}

/// Evaluates `user_agent` and `path` against `policy` returning zero-allocation borrowed agent/rule slices.
///
/// # Arguments
///
/// - `&'a CompiledPolicyDoc` - Active compiled policy document.
/// - `&str` - Raw incoming `User-Agent` header value.
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `(bool, Option<&'a str>, Option<&'a str>)` - `(allowed, matched_group_agent, matched_rule)`.
#[inline]
pub(crate) fn evaluate_policy_doc_borrowed<'a>(
    policy: &'a CompiledPolicyDoc,
    user_agent: &str,
    path: &str,
) -> (bool, Option<&'a str>, Option<&'a str>) {
    let ua_bytes: &[u8] = user_agent.as_bytes();
    let use_mask: bool = policy.groups.len() <= 64;
    let mut state: AgentMatchState<'_> = AgentMatchState {
        best_len: 0,
        best_name: None,
        best_group_mask: 0,
        use_mask,
    };
    let pre: &CompiledAgentPrefilter = &policy.prefilter;
    if pre.has_named_agents && !ua_bytes.is_empty() {
        if pre.has_two_byte_agents && ua_bytes.len() >= 2 {
            let limit: usize = ua_bytes.len() - 1;
            let mut idx: usize = 0;
            #[cfg(target_arch = "aarch64")]
            {
                if limit >= 16 {
                    let ptr: *const u8 = ua_bytes.as_ptr();
                    // SAFETY: NEON is mandatory on aarch64 and every load stays within `0..ua_bytes.len()`.
                    unsafe {
                        let v_case: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
                        let v_0f: uint8x16_t = vdupq_n_u8(NIBBLE_LOW_MASK);
                        let v_zero: uint8x16_t = vdupq_n_u8(0);
                        let v_b0_lo: uint8x16_t = vld1q_u8(pre.b0_lo.as_ptr());
                        let v_b0_hi: uint8x16_t = vld1q_u8(pre.b0_hi.as_ptr());
                        let v_b1_lo: uint8x16_t = vld1q_u8(pre.b1_lo.as_ptr());
                        let v_b1_hi: uint8x16_t = vld1q_u8(pre.b1_hi.as_ptr());
                        let mut cur: uint8x16_t = vorrq_u8(vld1q_u8(ptr), v_case);
                        while idx + 32 <= ua_bytes.len() {
                            let next: uint8x16_t = vorrq_u8(vld1q_u8(ptr.add(idx + 16)), v_case);
                            let f1: uint8x16_t = vextq_u8::<1>(cur, next);
                            let m0: uint8x16_t = vandq_u8(
                                vqtbl1q_u8(v_b0_lo, vandq_u8(cur, v_0f)),
                                vqtbl1q_u8(v_b0_hi, vshrq_n_u8::<4>(cur)),
                            );
                            let m1: uint8x16_t = vandq_u8(
                                vqtbl1q_u8(v_b1_lo, vandq_u8(f1, v_0f)),
                                vqtbl1q_u8(v_b1_hi, vshrq_n_u8::<4>(f1)),
                            );
                            let hit: uint8x16_t = vandq_u8(m0, m1);
                            if vmaxvq_u8(hit) != 0 {
                                let mask_vec: uint8x16_t = vcgtq_u8(hit, v_zero);
                                let mut nibbles: u64 = vget_lane_u64(
                                    vreinterpret_u64_u8(vshrn_n_u16(
                                        vreinterpretq_u16_u8(mask_vec),
                                        4,
                                    )),
                                    0,
                                );
                                while nibbles != 0 {
                                    let k: usize = (nibbles.trailing_zeros() as usize) >> 2;
                                    nibbles &= !(0xFu64 << (k * 4));
                                    let pos: usize = idx + k;
                                    let exact: u8 = pre.first_mask
                                        [(ua_bytes[pos] | ASCII_CASE_BIT) as usize]
                                        & pre.second_mask
                                            [(ua_bytes[pos + 1] | ASCII_CASE_BIT) as usize];
                                    if exact != 0 {
                                        verify_agent_buckets(
                                            policy, ua_bytes, pos, exact, &mut state,
                                        );
                                    }
                                }
                            }
                            cur = next;
                            idx += 16;
                        }
                        let tail_start: usize = limit - 16;
                        let f0: uint8x16_t = vorrq_u8(vld1q_u8(ptr.add(tail_start)), v_case);
                        let f1: uint8x16_t = vorrq_u8(vld1q_u8(ptr.add(tail_start + 1)), v_case);
                        let m0: uint8x16_t = vandq_u8(
                            vqtbl1q_u8(v_b0_lo, vandq_u8(f0, v_0f)),
                            vqtbl1q_u8(v_b0_hi, vshrq_n_u8::<4>(f0)),
                        );
                        let m1: uint8x16_t = vandq_u8(
                            vqtbl1q_u8(v_b1_lo, vandq_u8(f1, v_0f)),
                            vqtbl1q_u8(v_b1_hi, vshrq_n_u8::<4>(f1)),
                        );
                        let hit: uint8x16_t = vandq_u8(m0, m1);
                        if vmaxvq_u8(hit) != 0 {
                            let mask_vec: uint8x16_t = vcgtq_u8(hit, v_zero);
                            let mut nibbles: u64 = vget_lane_u64(
                                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(mask_vec), 4)),
                                0,
                            );
                            while nibbles != 0 {
                                let k: usize = (nibbles.trailing_zeros() as usize) >> 2;
                                nibbles &= !(0xFu64 << (k * 4));
                                let pos: usize = tail_start + k;
                                if pos >= idx {
                                    let exact: u8 = pre.first_mask
                                        [(ua_bytes[pos] | ASCII_CASE_BIT) as usize]
                                        & pre.second_mask
                                            [(ua_bytes[pos + 1] | ASCII_CASE_BIT) as usize];
                                    if exact != 0 {
                                        verify_agent_buckets(
                                            policy, ua_bytes, pos, exact, &mut state,
                                        );
                                    }
                                }
                            }
                        }
                        idx = limit;
                    }
                }
            }
            #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
            {
                if limit >= 16 {
                    // SAFETY: `ssse3` target feature is guaranteed enabled at compile time.
                    idx = unsafe { scan_teddy_ssse3(policy, ua_bytes, limit, &mut state) };
                }
            }
            while idx < limit {
                let m0: u8 = pre.first_mask[(ua_bytes[idx] | ASCII_CASE_BIT) as usize];
                if m0 != 0 {
                    let exact: u8 =
                        m0 & pre.second_mask[(ua_bytes[idx + 1] | ASCII_CASE_BIT) as usize];
                    if exact != 0 {
                        verify_agent_buckets(policy, ua_bytes, idx, exact, &mut state);
                    }
                }
                idx += 1;
            }
        }
        if state.best_len <= 1 && !pre.short_entries.is_empty() {
            for entry in pre.short_entries.iter() {
                let group: &CompiledGroup = &policy.groups[entry.group_idx];
                let agent_bytes: &[u8] = &group.agents_lower[entry.agent_idx];
                if contains_ascii_icase_simd(ua_bytes, agent_bytes) {
                    if state.best_len == 0 {
                        state.best_len = 1;
                        state.best_name = Some(group.agents_str[entry.agent_idx].as_str());
                        if state.use_mask {
                            state.best_group_mask = 1u64 << entry.group_idx;
                        }
                    } else if state.use_mask {
                        state.best_group_mask |= 1u64 << entry.group_idx;
                    }
                }
            }
        }
    }
    let best_agent_len: usize = state.best_len;
    let best_agent_name: Option<&'a str> = state.best_name;
    let best_group_mask: u64 = state.best_group_mask;
    let path_bytes: &[u8] = path.as_bytes();
    let mut matched_any_group: bool = false;
    let mut winning_rule: Option<&'a CompiledRulePattern> = None;
    if use_mask {
        let mut active_mask: u64 = if best_agent_len > 0 {
            best_group_mask
        } else {
            policy.wildcard_group_mask
        };
        while active_mask != 0 {
            let group_idx: usize = active_mask.trailing_zeros() as usize;
            active_mask &= active_mask - 1;
            matched_any_group = true;
            for rule in policy.groups[group_idx].rules.iter() {
                if matches_rfc9309_pattern(rule, path_bytes) {
                    let replace: bool = match winning_rule {
                        None => true,
                        Some(prev) => {
                            rule.specificity > prev.specificity
                                || (rule.specificity == prev.specificity
                                    && rule.allow
                                    && !prev.allow)
                        }
                    };
                    if replace {
                        winning_rule = Some(rule);
                    }
                    break;
                }
            }
        }
    } else {
        for group in policy.groups.iter() {
            let group_matches: bool = if best_agent_len > 0 {
                group
                    .agents_lower
                    .iter()
                    .map(Box::as_ref)
                    .any(|agent_bytes: &[u8]| {
                        agent_bytes.len() == best_agent_len
                            && contains_ascii_icase_simd(ua_bytes, agent_bytes)
                    })
            } else {
                group.is_wildcard
            };
            if !group_matches {
                continue;
            }
            matched_any_group = true;
            for rule in group.rules.iter() {
                if matches_rfc9309_pattern(rule, path_bytes) {
                    let replace: bool = match winning_rule {
                        None => true,
                        Some(prev) => {
                            rule.specificity > prev.specificity
                                || (rule.specificity == prev.specificity
                                    && rule.allow
                                    && !prev.allow)
                        }
                    };
                    if replace {
                        winning_rule = Some(rule);
                    }
                    break;
                }
            }
        }
    }
    if !matched_any_group {
        return (true, None, None);
    }
    let agent_label: &'a str = best_agent_name.unwrap_or(WILDCARD_TOKEN);
    match winning_rule {
        Some(rule) => (rule.allow, Some(agent_label), Some(rule.raw.as_str())),
        None => (true, Some(agent_label), None),
    }
}

/// Evaluates `user_agent` and `path` against a compiled [`CompiledPolicyDoc`] following RFC 9309 precedence.
///
/// Uses a single-pass 2-byte SIMD Teddy / LUT prefilter to skip non-matching crawler tokens in one scan.
///
/// # Arguments
///
/// - `&CompiledPolicyDoc` - Active compiled policy document.
/// - `&str` - Raw incoming `User-Agent` header value.
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `RobotsEvaluation` - Permission decision plus matched user-agent group and winning rule pattern.
#[inline]
pub(crate) fn evaluate_policy_doc(
    policy: &CompiledPolicyDoc,
    user_agent: &str,
    path: &str,
) -> RobotsEvaluation {
    let (allowed, agent, rule): (bool, Option<&str>, Option<&str>) =
        evaluate_policy_doc_borrowed(policy, user_agent, path);
    RobotsEvaluation {
        allowed,
        matched_group_agent: agent.map(str::to_owned),
        matched_rule: rule.map(str::to_owned),
    }
}

/// Evaluates whether a compiled [`CompiledTagRule`] matches `path` using a pre-normalized exact path slice.
///
/// # Arguments
///
/// - `&CompiledTagRule` - Pre-compiled `X-Robots-Tag` rule.
/// - `&str` - Incoming request path.
/// - `&str` - Pre-normalized request path without trailing slashes (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when the rule applies to `path`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_tag_rule(rule: &CompiledTagRule, path: &str, normalized: &str) -> bool {
    match rule.match_kind {
        RobotsPathMatchKind::Exact => normalized == rule.pattern,
        RobotsPathMatchKind::Prefix => path_matches_prefix(path, &rule.pattern),
        RobotsPathMatchKind::Suffix => path.ends_with(&rule.pattern),
    }
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_CAPACITY_LIMIT {
        let key_len: usize = map_key.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == map_key {
                *slot = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Updates an `Option<String>` in place from `value`, reusing existing heap capacity when present.
///
/// # Arguments
///
/// - `&mut Option<String>` - Existing optional string field.
/// - `Option<&str>` - Desired slice value.
#[inline(always)]
fn update_opt_string_reuse(dst: &mut Option<String>, src: Option<&str>) {
    match (dst.as_mut(), src) {
        (Some(buf), Some(s)) => {
            if buf.as_str() != s {
                buf.clear();
                buf.push_str(s);
            }
        }
        (None, Some(s)) => {
            *dst = Some(s.to_owned());
        }
        (_, None) => {
            *dst = None;
        }
    }
}

/// Updates both the [`RobotsEvaluation`] and [`RobotsDecision`] slots inside `ctx` in a single pass,
/// reusing `String` heap capacity and skipping atomic `Arc` refcount traffic when the decision is unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `bool` - Whether the crawler request is allowed.
/// - `Option<&str>` - Borrowed matched user-agent group label.
/// - `Option<&str>` - Borrowed winning RFC 9309 rule pattern.
/// - `RobotsDecision` - Classification outcome to record.
#[inline]
pub(crate) fn set_eval_and_decision_reusing_slot(
    ctx: &mut Context,
    allowed: bool,
    agent: Option<&str>,
    rule: Option<&str>,
    decision: RobotsDecision,
) {
    let dec_ref: &'static ArcAnySendSync = decision_slot_ref(decision);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_CAPACITY_LIMIT {
        let eval_len: usize = ROBOTS_EVALUATION_MAP_KEY.len();
        let dec_len: usize = ROBOTS_DECISION_MAP_KEY.len();
        let mut found_eval: bool = false;
        let mut found_dec: bool = false;
        for (k, slot) in attrs.iter_mut() {
            let klen: usize = k.len();
            if klen == eval_len && k.as_str() == ROBOTS_EVALUATION_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<RobotsEvaluation>()
                {
                    existing.allowed = allowed;
                    update_opt_string_reuse(&mut existing.matched_group_agent, agent);
                    update_opt_string_reuse(&mut existing.matched_rule, rule);
                } else {
                    *slot = Arc::new(RobotsEvaluation {
                        allowed,
                        matched_group_agent: agent.map(str::to_owned),
                        matched_rule: rule.map(str::to_owned),
                    });
                }
                found_eval = true;
                if found_dec {
                    return;
                }
            } else if klen == dec_len && k.as_str() == ROBOTS_DECISION_MAP_KEY {
                if !Arc::ptr_eq(slot, dec_ref) {
                    *slot = Arc::clone(dec_ref);
                }
                found_dec = true;
                if found_eval {
                    return;
                }
            }
        }
        if !found_eval {
            let _: Option<ArcAnySendSync> = attrs.insert(
                ROBOTS_EVALUATION_MAP_KEY.to_owned(),
                Arc::new(RobotsEvaluation {
                    allowed,
                    matched_group_agent: agent.map(str::to_owned),
                    matched_rule: rule.map(str::to_owned),
                }),
            );
        }
        if !found_dec {
            let _: Option<ArcAnySendSync> =
                attrs.insert(ROBOTS_DECISION_MAP_KEY.to_owned(), Arc::clone(dec_ref));
        }
        return;
    }
    if let Some(slot) = attrs.get_mut(ROBOTS_EVALUATION_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<RobotsEvaluation>()
        {
            existing.allowed = allowed;
            update_opt_string_reuse(&mut existing.matched_group_agent, agent);
            update_opt_string_reuse(&mut existing.matched_rule, rule);
        } else {
            *slot = Arc::new(RobotsEvaluation {
                allowed,
                matched_group_agent: agent.map(str::to_owned),
                matched_rule: rule.map(str::to_owned),
            });
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(
            ROBOTS_EVALUATION_MAP_KEY.to_owned(),
            Arc::new(RobotsEvaluation {
                allowed,
                matched_group_agent: agent.map(str::to_owned),
                matched_rule: rule.map(str::to_owned),
            }),
        );
    }
    if let Some(slot) = attrs.get_mut(ROBOTS_DECISION_MAP_KEY) {
        if !Arc::ptr_eq(slot, dec_ref) {
            *slot = Arc::clone(dec_ref);
        }
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ROBOTS_DECISION_MAP_KEY.to_owned(), Arc::clone(dec_ref));
    }
}

/// Returns a reference to the pre-allocated static [`ArcAnySendSync`] slot for `decision`.
///
/// # Arguments
///
/// - `RobotsDecision` - Decision variant.
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Borrowed static decision handle.
#[inline(always)]
pub(crate) fn decision_slot_ref(decision: RobotsDecision) -> &'static ArcAnySendSync {
    let cell: &'static OnceLock<ArcAnySendSync> = match decision {
        RobotsDecision::Allowed => &DECISION_SLOT_ALLOWED,
        RobotsDecision::Skipped => &DECISION_SLOT_SKIPPED,
        RobotsDecision::Blocked => &DECISION_SLOT_BLOCKED,
        RobotsDecision::Monitored => &DECISION_SLOT_MONITORED,
        RobotsDecision::ServedRobotsTxt => &DECISION_SLOT_SERVED_TXT,
        RobotsDecision::ServedNotModified => &DECISION_SLOT_SERVED_304,
    };
    cell.get_or_init(|| Arc::new(decision))
}

/// Stores a [`RobotsDecision`] inside `ctx` skipping atomic refcount traffic when the slot is already identical.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RobotsDecision` - Classification outcome to record.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_decision_attr_reusing_slot(ctx: &mut Context, decision: RobotsDecision) {
    let marker: &'static ArcAnySendSync = decision_slot_ref(decision);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.len() <= SMALL_MAP_CAPACITY_LIMIT {
        let key_len: usize = ROBOTS_DECISION_MAP_KEY.len();
        for (k, slot) in attrs.iter_mut() {
            if k.len() == key_len && k.as_str() == ROBOTS_DECISION_MAP_KEY {
                if !Arc::ptr_eq(slot, marker) {
                    *slot = Arc::clone(marker);
                }
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ROBOTS_DECISION_MAP_KEY) {
        if !Arc::ptr_eq(slot, marker) {
            *slot = Arc::clone(marker);
        }
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ROBOTS_DECISION_MAP_KEY.to_owned(), Arc::clone(marker));
}

/// Appends an `X-Robots-Tag` header value onto `response`, reusing existing key/deque on small header maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Pre-formatted `X-Robots-Tag` header value.
#[inline]
pub(crate) fn add_robots_tag_header_reuse(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() {
        let existing: Option<&mut VecDeque<String>> = if headers.len() <= SMALL_MAP_CAPACITY_LIMIT {
            let key_len: usize = HEADER_X_ROBOTS_TAG.len();
            let mut found: Option<&mut VecDeque<String>> = None;
            for (k, vals) in headers.iter_mut() {
                if k.len() == key_len && k.as_str() == HEADER_X_ROBOTS_TAG {
                    found = Some(vals);
                    break;
                }
            }
            found
        } else {
            headers.get_mut(HEADER_X_ROBOTS_TAG)
        };
        if let Some(vals) = existing {
            vals.push_back(value.to_owned());
            return;
        }
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(HEADER_X_ROBOTS_TAG.to_owned(), vals);
}

/// Stashes a pending HTTP/1.1 wire action inside `ctx` for async [`RobotsRequestHook::handle`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PendingWireAction` - Wire action to flush asynchronously.
#[inline(always)]
pub(crate) fn stash_pending_action(ctx: &mut Context, action: PendingWireAction) {
    set_context_attr_reusing_slot(ctx, PENDING_ACTION_MAP_KEY, Arc::new(action));
}

/// Extracts and removes any pending HTTP/1.1 wire action stashed inside `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<PendingWireAction>` - Stashed action if present.
#[inline(always)]
pub(crate) fn take_pending_action(ctx: &mut Context) -> Option<PendingWireAction> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let raw: ArcAnySendSync = ctx.get_mut_attributes().remove(PENDING_ACTION_MAP_KEY)?;
    raw.downcast_ref::<PendingWireAction>().copied()
}

/// Builds a [`RobotsGroup`] for a curated [`RobotsAiPreset`].
///
/// # Arguments
///
/// - `RobotsAiPreset` - Selected AI crawler governance preset.
///
/// # Returns
///
/// - `RobotsGroup` - Expanded RFC 9309 rule group.
pub(crate) fn group_for_ai_preset(preset: RobotsAiPreset) -> RobotsGroup {
    match preset {
        RobotsAiPreset::BlockAllAiCrawlers => RobotsGroup {
            user_agents: AI_ALL_CRAWLER_AGENTS
                .iter()
                .map(|&ua: &&str| ua.to_owned())
                .collect(),
            allows: Vec::new(),
            disallows: vec![ROOT_PATH.to_owned()],
            crawl_delay: None,
        },
        RobotsAiPreset::BlockTrainingCrawlers => RobotsGroup {
            user_agents: AI_TRAINING_CRAWLER_AGENTS
                .iter()
                .map(|&ua: &&str| ua.to_owned())
                .collect(),
            allows: Vec::new(),
            disallows: vec![ROOT_PATH.to_owned()],
            crawl_delay: None,
        },
        RobotsAiPreset::AllowAll => RobotsGroup {
            user_agents: vec![WILDCARD_TOKEN.to_owned()],
            allows: vec![ROOT_PATH.to_owned()],
            disallows: Vec::new(),
            crawl_delay: None,
        },
    }
}
