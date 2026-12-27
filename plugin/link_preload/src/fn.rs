use super::*;

/// Returns the calling thread's telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Stripe index assigned to the current thread.
#[inline(always)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Checks whether `bytes` contains forbidden URI characters (`<= 0x20`, `0x7F`, `<`, or `>`) using overlapping-tail 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw URI target bytes to validate.
///
/// # Returns
///
/// - `bool` - `true` when any unsafe byte is detected.
#[inline(always)]
pub(crate) fn has_unsafe_uri_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vlt: uint8x16_t = vdupq_n_u8(BYTE_LT);
            let vgt: uint8x16_t = vdupq_n_u8(BYTE_GT);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let m1: uint8x16_t = vorrq_u8(vcleq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                let m2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vlt), vceqq_u8(chunk, vgt));
                if vmaxvq_u8(vorrq_u8(m1, m2)) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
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
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let vzero: __m128i = _mm_set1_epi8(0);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vlt: __m128i = _mm_set1_epi8(BYTE_LT as i8);
            let vgt: __m128i = _mm_set1_epi8(BYTE_GT as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_ctl_or_sp: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(chunk, vspace), _mm_cmpeq_epi8(chunk, vspace));
                let is_non_neg_ctl: __m128i = _mm_or_si128(
                    _mm_cmplt_epi8(chunk, vzero),
                    _mm_or_si128(is_ctl_or_sp, _mm_cmpeq_epi8(chunk, vdel)),
                );
                let is_angle: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vlt), _mm_cmpeq_epi8(chunk, vgt));
                if _mm_movemask_epi8(_mm_or_si128(is_non_neg_ctl, is_angle)) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let r_lt: u64 = u64::from_ne_bytes([BYTE_LT; 8]);
        let r_gt: u64 = u64::from_ne_bytes([BYTE_GT; 8]);
        let r_del: u64 = u64::from_ne_bytes([BYTE_DEL; 8]);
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
            ]);
            let xlt: u64 = word ^ r_lt;
            let xgt: u64 = word ^ r_gt;
            let xdel: u64 = word ^ r_del;
            let has_special: u64 = ((xlt.wrapping_sub(SWAR_LO_ONES) & !xlt)
                | (xgt.wrapping_sub(SWAR_LO_ONES) & !xgt)
                | (xdel.wrapping_sub(SWAR_LO_ONES) & !xdel))
                & SWAR_HI_BITS;
            if has_special != 0 || (word & SWAR_HI_BITS) != 0 {
                return true;
            }
            let sub: u64 = word.wrapping_sub(u64::from_ne_bytes([BYTE_SPACE + 1; 8]));
            if (sub & !word & SWAR_HI_BITS) != 0 {
                return true;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte <= BYTE_SPACE || byte == BYTE_DEL || byte == BYTE_LT || byte == BYTE_GT {
            return true;
        }
        idx += 1;
    }
    false
}

/// Checks whether `bytes` contains forbidden quoted-parameter characters (`< 0x20`, `0x7F`, `"`, or `\`) using overlapping-tail 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Raw parameter value bytes to validate.
///
/// # Returns
///
/// - `bool` - `true` when any unsafe byte is detected.
#[inline(always)]
pub(crate) fn has_unsafe_param_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vctl: uint8x16_t = vdupq_n_u8(BYTE_CTL_LIMIT);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let m1: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vctl), vceqq_u8(chunk, vdel));
                let m2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vbs));
                if vmaxvq_u8(vorrq_u8(m1, m2)) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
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
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vctl: __m128i = _mm_set1_epi8(BYTE_CTL_LIMIT as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let vzero: __m128i = _mm_set1_epi8(0);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_ctl: __m128i = _mm_or_si128(
                    _mm_cmplt_epi8(chunk, vzero),
                    _mm_or_si128(_mm_cmplt_epi8(chunk, vctl), _mm_cmpeq_epi8(chunk, vdel)),
                );
                let is_esc: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vbs));
                if _mm_movemask_epi8(_mm_or_si128(is_ctl, is_esc)) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let mut idx: usize = 0;
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let r_quote: u64 = u64::from_ne_bytes([BYTE_QUOTE; 8]);
        let r_bs: u64 = u64::from_ne_bytes([BYTE_BACKSLASH; 8]);
        let r_del: u64 = u64::from_ne_bytes([BYTE_DEL; 8]);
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
            ]);
            let xq: u64 = word ^ r_quote;
            let xb: u64 = word ^ r_bs;
            let xd: u64 = word ^ r_del;
            let has_special: u64 = ((xq.wrapping_sub(SWAR_LO_ONES) & !xq)
                | (xb.wrapping_sub(SWAR_LO_ONES) & !xb)
                | (xd.wrapping_sub(SWAR_LO_ONES) & !xd))
                & SWAR_HI_BITS;
            if has_special != 0 || (word & SWAR_HI_BITS) != 0 {
                return true;
            }
            let sub: u64 = word.wrapping_sub(u64::from_ne_bytes([BYTE_CTL_LIMIT; 8]));
            if (sub & !word & SWAR_HI_BITS) != 0 {
                return true;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte < BYTE_CTL_LIMIT || byte == BYTE_DEL || byte == BYTE_QUOTE || byte == BYTE_BACKSLASH
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Validates an RFC 8288 URI target string using SIMD scanning.
///
/// # Arguments
///
/// - `&str` - Candidate URI reference.
///
/// # Returns
///
/// - `Result<(), LinkPreloadError>` - `Ok(())` when non-empty and safe.
#[inline(always)]
pub(crate) fn validate_link_uri(uri: &str) -> Result<(), LinkPreloadError> {
    if uri.is_empty() || has_unsafe_uri_bytes(uri.as_bytes()) {
        return Err(LinkPreloadError::InvalidUri(uri.to_owned()));
    }
    Ok(())
}

/// Validates a custom RFC 8288 relation token or extension URI.
///
/// # Arguments
///
/// - `&str` - Candidate relation string.
///
/// # Returns
///
/// - `Result<bool, LinkPreloadError>` - `Ok(needs_quotes)` when valid, or an error.
pub(crate) fn validate_link_relation(rel: &str) -> Result<bool, LinkPreloadError> {
    if rel.is_empty() || has_unsafe_uri_bytes(rel.as_bytes()) {
        return Err(LinkPreloadError::InvalidRelation(rel.to_owned()));
    }
    let mut needs_quotes: bool = false;
    for &byte in rel.as_bytes() {
        let is_reg_char: bool = (BYTE_LOWER_A..=BYTE_LOWER_Z).contains(&byte)
            || (BYTE_DIGIT_0..=BYTE_DIGIT_9).contains(&byte)
            || byte == BYTE_HYPHEN
            || byte == BYTE_DOT;
        if is_reg_char {
            continue;
        }
        let is_ext_char: bool = (BYTE_UPPER_A..=BYTE_UPPER_Z).contains(&byte)
            || byte == BYTE_UNDERSCORE
            || byte == BYTE_COLON
            || byte == BYTE_SLASH;
        if is_ext_char {
            needs_quotes = true;
            continue;
        }
        return Err(LinkPreloadError::InvalidRelation(rel.to_owned()));
    }
    Ok(needs_quotes)
}

/// Validates a quoted Link parameter (`type`, `media`, `integrity`).
///
/// # Arguments
///
/// - `&str` - Candidate parameter value.
///
/// # Returns
///
/// - `Result<(), LinkPreloadError>` - `Ok(())` when non-empty and safe.
#[inline(always)]
pub(crate) fn validate_quoted_param(value: &str) -> Result<(), LinkPreloadError> {
    if value.is_empty() || has_unsafe_param_bytes(value.as_bytes()) {
        return Err(LinkPreloadError::InvalidParameter(value.to_owned()));
    }
    Ok(())
}

/// Validates a BCP 47 `hreflang` token parameter using exact 6-instruction NEON `vqtbl1q_u8` LUTs or scalar fallback.
///
/// # Arguments
///
/// - `&str` - Candidate language tag.
///
/// # Returns
///
/// - `Result<(), LinkPreloadError>` - `Ok(())` when non-empty and strictly alphanumeric/hyphen.
#[inline(always)]
pub(crate) fn validate_hreflang(value: &str) -> Result<(), LinkPreloadError> {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return Err(LinkPreloadError::InvalidParameter(value.to_owned()));
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_HREFLANG_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_HREFLANG_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return Err(LinkPreloadError::InvalidParameter(value.to_owned()));
                }
                if idx + 16 >= len {
                    return Ok(());
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    for &byte in bytes {
        let valid: bool = (BYTE_LOWER_A..=BYTE_LOWER_Z).contains(&byte)
            || (BYTE_UPPER_A..=BYTE_UPPER_Z).contains(&byte)
            || (BYTE_DIGIT_0..=BYTE_DIGIT_9).contains(&byte)
            || byte == BYTE_HYPHEN;
        if !valid {
            return Err(LinkPreloadError::InvalidParameter(value.to_owned()));
        }
    }
    Ok(())
}

/// Builds a 256-bit second-byte prefilter mask (`prefix[1]`), minimum prefix length, and root-prefix flag over normalized `/`-anchored prefixes.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix strings.
///
/// # Returns
///
/// - `SecondBytePrefixFilter` - `(mask, min_prefix_len, has_root_prefix)`.
pub(crate) fn build_second_byte_prefix_filter<'a, I>(prefixes: I) -> SecondBytePrefixFilter
where
    I: IntoIterator<Item = &'a str>,
{
    let mut mask: [u64; 4] = [0u64; 4];
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        let b: usize = usize::from(bytes[1]);
        mask[b >> 6] |= 1u64 << (b & 63);
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
    }
    (mask, min_len, has_root)
}

/// Checks in O(1) whether `lookup` can possibly match a prefix table guarded by a second-byte prefilter.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit mask of valid second bytes (`prefix[1]`).
/// - `usize` - Minimum length across non-root prefixes.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `&str` - Normalized request path starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when scanning the prefix table is required.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_second_byte_prefix_filter(
    mask: &[u64; 4],
    min_len: usize,
    has_root: bool,
    lookup: &str,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = lookup.as_bytes();
    if bytes.len() < min_len {
        return false;
    }
    let b: usize = usize::from(bytes[1]);
    (mask[b >> 6] & (1u64 << (b & 63))) != 0
}

/// Normalizes a path pattern by validating its leading slash and stripping trailing slashes (except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix pattern.
///
/// # Returns
///
/// - `Result<Box<str>, LinkPreloadError>` - Normalized path pattern or a validation error.
pub(crate) fn normalize_path_pattern(raw: &str) -> Result<Box<str>, LinkPreloadError> {
    if raw.is_empty() || raw.as_bytes()[0] != BYTE_SLASH || has_unsafe_uri_bytes(raw.as_bytes()) {
        return Err(LinkPreloadError::InvalidPathRule(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        return Ok(Box::from(&raw[..1]));
    }
    Ok(Box::from(trimmed))
}

/// Checks whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Request path starting with `/`.
/// - `&str` - Normalized prefix (without trailing `/` unless `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or continues with `/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix.len() == 1 {
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    let rest: &[u8] = &path.as_bytes()[prefix.len()..];
    rest.is_empty() || rest[0] == BYTE_SLASH
}

/// Checks whether a response `Content-Type` value represents HTML or XHTML.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type is `text/html` or `application/xhtml+xml`.
#[inline(always)]
pub(crate) fn is_html_content_type(content_type: &str) -> bool {
    let bytes: &[u8] = content_type.as_bytes();
    if bytes.len() >= 9 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        if (word | SWAR_ASCII_LOWER_MASK) == SWAR_TEXT_HTML_8B
            && (bytes[8] | 0x20) == b'l'
            && (bytes.len() == 9
                || bytes[9] == BYTE_SEMI
                || bytes[9] == BYTE_SPACE
                || bytes[9] == b'\t')
        {
            return true;
        }
    }
    let media_type: &str = match content_type.find(BYTE_SEMI as char) {
        Some(idx) => content_type[..idx].trim(),
        None => content_type.trim(),
    };
    media_type.eq_ignore_ascii_case(MIME_TEXT_HTML)
        || media_type.eq_ignore_ascii_case(MIME_APPLICATION_XHTML)
}

/// Parses an incoming RFC 8288 `Link` header value into validated [`ParsedIncomingLink`] entries.
///
/// Rejects entries with unsafe URI or control bytes and reports the rejected count.
///
/// # Arguments
///
/// - `&str` - Raw incoming `Link` header value.
///
/// # Returns
///
/// - `(Vec<ParsedIncomingLink>, u64)` - Tuple of `(valid_links, rejected_count)`.
pub(crate) fn parse_incoming_link_header(raw: &str) -> (Vec<ParsedIncomingLink>, u64) {
    let mut parsed: Vec<ParsedIncomingLink> = Vec::new();
    let mut rejected: u64 = 0;
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len && parsed.len() < MAX_INCOMING_LINKS {
        while pos < len && (bytes[pos] == BYTE_SPACE || bytes[pos] == BYTE_COMMA) {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] != BYTE_LT {
            rejected += 1;
            let mut next_comma: usize = pos;
            while next_comma < len && bytes[next_comma] != BYTE_COMMA {
                next_comma += 1;
            }
            pos = next_comma + 1;
            continue;
        }
        let uri_start: usize = pos + 1;
        let mut gt_pos: usize = uri_start;
        while gt_pos < len && bytes[gt_pos] != BYTE_GT {
            gt_pos += 1;
        }
        if gt_pos >= len {
            rejected += 1;
            break;
        }
        let uri_str: &str = raw[uri_start..gt_pos].trim();
        let params_start: usize = gt_pos + 1;
        let mut cursor: usize = params_start;
        let mut in_quotes: bool = false;
        while cursor < len {
            let b: u8 = bytes[cursor];
            if b == BYTE_QUOTE {
                in_quotes = !in_quotes;
            } else if b == BYTE_COMMA && !in_quotes {
                break;
            }
            cursor += 1;
        }
        let params_str: &str = raw[params_start..cursor].trim();
        pos = cursor + 1;
        if uri_str.is_empty()
            || has_unsafe_uri_bytes(uri_str.as_bytes())
            || params_str
                .as_bytes()
                .iter()
                .any(|b: &u8| *b < BYTE_CTL_LIMIT || *b == BYTE_DEL)
        {
            rejected += 1;
            continue;
        }
        let mut rel_val: Option<String> = None;
        for part in params_str.split(BYTE_SEMI as char) {
            let trimmed: &str = part.trim();
            if let Some((key, val)) = trimmed.split_once(BYTE_EQ as char)
                && key.trim().eq_ignore_ascii_case(KEY_REL)
            {
                let unquoted: &str = val.trim().trim_matches(BYTE_QUOTE as char);
                if !unquoted.is_empty() {
                    rel_val = Some(unquoted.to_owned());
                    break;
                }
            }
        }
        parsed.push(ParsedIncomingLink {
            uri: uri_str.to_owned(),
            rel: rel_val,
            raw_params: params_str.to_owned(),
        });
    }
    (parsed, rejected)
}

/// Splits an existing RFC 8288 `Link` header value on top-level commas outside `<...>` and `"..."`.
///
/// # Arguments
///
/// - `&str` - Existing `Link` header string.
///
/// # Returns
///
/// - `Vec<&str>` - Trimmed non-empty RFC 8288 link entries.
#[cfg(test)]
pub(crate) fn split_link_header_entries(raw: &str) -> Vec<&str> {
    let mut entries: Vec<&str> = Vec::new();
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut start: usize = 0;
    let mut in_angles: bool = false;
    let mut in_quotes: bool = false;
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b == BYTE_LT && !in_quotes {
            in_angles = true;
        } else if b == BYTE_GT && !in_quotes {
            in_angles = false;
        } else if b == BYTE_QUOTE && !in_angles {
            in_quotes = !in_quotes;
        } else if b == BYTE_COMMA && !in_angles && !in_quotes {
            let seg: &str = raw[start..idx].trim();
            if !seg.is_empty() {
                entries.push(seg);
            }
            start = idx + 1;
        }
        idx += 1;
    }
    let tail: &str = raw[start..].trim();
    if !tail.is_empty() {
        entries.push(tail);
    }
    entries
}

/// Borrows the first value of lowercased request header `lower_name` without allocating.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first header value when present.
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
        for (key, vals) in headers.iter() {
            if key.len() == target_len && key.as_str() == lower_name {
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

/// Extracts both `Link` (`Link`/`link`) and `Content-Type` (`content-type`/`Content-Type`) response headers in a single pass on compact maps.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response header map.
///
/// # Returns
///
/// - `ResponseLinkCtPair<'a>` - Borrowed `(existing_link, content_type)` header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_response_link_and_ct<'a>(
    headers: &'a ResponseHeaders,
) -> ResponseLinkCtPair<'a> {
    if headers.is_empty() {
        return (None, None);
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut link_primary: Option<&'a str> = None;
        let mut link_alt: Option<&'a str> = None;
        let mut ct_primary: Option<&'a str> = None;
        let mut ct_alt: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let ks: &str = key.as_str();
            let klen: usize = ks.len();
            if klen == HEADER_LINK.len() {
                if ks == HEADER_LINK {
                    link_primary = vals.front().map(String::as_str);
                } else if ks == HEADER_LINK_LOWER {
                    link_alt = vals.front().map(String::as_str);
                }
            } else if klen == CONTENT_TYPE.len() {
                if ks == CONTENT_TYPE {
                    ct_primary = vals.front().map(String::as_str);
                } else if ks == HEADER_CONTENT_TYPE_TITLE {
                    ct_alt = vals.front().map(String::as_str);
                }
            }
        }
        return (link_primary.or(link_alt), ct_primary.or(ct_alt));
    }
    let link_val: Option<&'a str> = headers
        .get(HEADER_LINK)
        .or_else(|| headers.get(HEADER_LINK_LOWER))
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str);
    let ct_val: Option<&'a str> = headers
        .get(CONTENT_TYPE)
        .or_else(|| headers.get(HEADER_CONTENT_TYPE_TITLE))
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str);
    (link_val, ct_val)
}

/// Sets the `Link` response header in place, reusing existing storage without SipHash on compact header maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Serialized `Link` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_link_header_in_place(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_LINK.to_owned(), deque);
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == HEADER_LINK)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(HEADER_LINK)
    };
    if let Some(vals) = existing
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    let _: &mut Response = response.set_header(HEADER_LINK, value);
}

/// Finds an immutable attribute reference by preformatted `map_key`, avoiding SipHash on small maps.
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

/// Stores parsed incoming links in `ctx`, reusing any unique keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Vec<ParsedIncomingLink>` - Parsed incoming links to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_incoming_links_slot(ctx: &mut Context, parsed: Vec<ParsedIncomingLink>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_INCOMING_LINKS_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_INCOMING_LINKS_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Vec<ParsedIncomingLink>>()
        {
            *existing = parsed;
            return;
        }
        *slot = Arc::new(parsed);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_INCOMING_LINKS_MAP_KEY.to_owned(), Arc::new(parsed));
}

/// Pushes `cand` into the inline stack buffer or heap vector when not yet present and below `max_links`.
///
/// # Arguments
///
/// - `&'a str` - Candidate RFC 8288 link fragment.
/// - `usize` - Maximum number of emitted link entries.
/// - `bool` - Whether `inline_buf` is used instead of `heap_merged`.
/// - `&mut [&'a str; MERGE_INLINE_CAP]` - Inline stack slice buffer.
/// - `&mut usize` - Current count of entries in `inline_buf`.
/// - `&mut Vec<&'a str>` - Overflow vector used when `max_links > MERGE_INLINE_CAP`.
///
/// # Returns
///
/// - `bool` - `true` when `cand` was newly appended.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn push_unique_link<'a>(
    cand: &'a str,
    max_links: usize,
    use_inline: bool,
    inline_buf: &mut [&'a str; MERGE_INLINE_CAP],
    inline_len: &mut usize,
    heap_merged: &mut Vec<&'a str>,
) -> bool {
    if use_inline {
        if *inline_len >= max_links || inline_buf[..*inline_len].contains(&cand) {
            return false;
        }
        inline_buf[*inline_len] = cand;
        *inline_len += 1;
        return true;
    }
    if heap_merged.len() >= max_links || heap_merged.contains(&cand) {
        return false;
    }
    heap_merged.push(cand);
    true
}

/// Appends `formatted` into `ctx`'s dynamic link slot in place, reusing unique `Arc<Vec<String>>` storage.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `String` - Validated RFC 8288 formatted link entry.
///
/// # Returns
///
/// - `bool` - `true` when newly inserted, or `false` when already queued.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_dynamic_link_in_place(ctx: &mut Context, formatted: String) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_DYNAMIC_LINKS_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_DYNAMIC_LINKS_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<Vec<String>>()
        {
            if existing
                .iter()
                .any(|item: &String| item.as_str() == formatted.as_str())
            {
                return false;
            }
            existing.push(formatted);
            return true;
        }
        let mut cloned: Vec<String> = slot
            .downcast_ref::<Vec<String>>()
            .cloned()
            .unwrap_or_default();
        if cloned
            .iter()
            .any(|item: &String| item.as_str() == formatted.as_str())
        {
            return false;
        }
        cloned.push(formatted);
        *slot = Arc::new(cloned);
        return true;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_DYNAMIC_LINKS_MAP_KEY.to_owned(),
        Arc::new(vec![formatted]),
    );
    true
}

/// Cold-outlined helper merging existing, static, and dynamic `Link` fragments with zero intermediate `String`/`Vec` clones.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
/// - `Option<&CompiledLinkSet>` - Eligible precompiled static link set, if any.
/// - `bool` - Whether an existing response `Link` header must be merged.
/// - `usize` - Maximum number of emitted link entries.
/// - `&LinkPreloadTelemetryStripe` - Calling thread's telemetry stripe.
#[cold]
#[inline(never)]
pub(crate) fn merge_and_emit_links_cold(
    ctx: &mut Context,
    static_allowed: Option<&CompiledLinkSet>,
    has_existing_merge: bool,
    max_links: usize,
    stripe: &LinkPreloadTelemetryStripe,
) {
    let mut stack_out: [MaybeUninit<u8>; MERGE_STACK_BUF_CAP] =
        [const { MaybeUninit::uninit() }; MERGE_STACK_BUF_CAP];
    let mut stack_len: usize = 0;
    let mut heap_out: Option<String> = None;
    let (added_static, added_dynamic): (u64, u64) = {
        let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
        let (existing_link_ref, _): ResponseLinkCtPair<'_> =
            inspect_response_link_and_ct(resp_headers);
        let dynamic_links_ref: Option<&Vec<String>> =
            find_attr_ref(ctx.get_attributes(), ATTR_DYNAMIC_LINKS_MAP_KEY)
                .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<Vec<String>>())
                .filter(|v: &&Vec<String>| !v.is_empty());
        let mut inline_buf: [&str; MERGE_INLINE_CAP] = [""; MERGE_INLINE_CAP];
        let mut inline_len: usize = 0;
        let mut heap_merged: Vec<&str> = Vec::new();
        let use_inline: bool = max_links <= MERGE_INLINE_CAP;
        let existing_to_merge: Option<&str> = if has_existing_merge {
            existing_link_ref
        } else {
            None
        };
        if let Some(existing_str) = existing_to_merge {
            let bytes: &[u8] = existing_str.as_bytes();
            let len: usize = bytes.len();
            let mut start: usize = 0;
            let mut in_angles: bool = false;
            let mut in_quotes: bool = false;
            let mut idx: usize = 0;
            while idx < len {
                let b: u8 = bytes[idx];
                if b == BYTE_LT && !in_quotes {
                    in_angles = true;
                } else if b == BYTE_GT && !in_quotes {
                    in_angles = false;
                } else if b == BYTE_QUOTE && !in_angles {
                    in_quotes = !in_quotes;
                } else if b == BYTE_COMMA && !in_angles && !in_quotes {
                    let seg: &str = existing_str[start..idx].trim();
                    if !seg.is_empty() {
                        let _: bool = push_unique_link(
                            seg,
                            max_links,
                            use_inline,
                            &mut inline_buf,
                            &mut inline_len,
                            &mut heap_merged,
                        );
                    }
                    start = idx + 1;
                }
                idx += 1;
            }
            let tail: &str = existing_str[start..].trim();
            if !tail.is_empty() {
                let _: bool = push_unique_link(
                    tail,
                    max_links,
                    use_inline,
                    &mut inline_buf,
                    &mut inline_len,
                    &mut heap_merged,
                );
            }
        }
        let mut added_s: u64 = 0;
        if let Some(set) = static_allowed {
            for item in set.entries.iter() {
                if push_unique_link(
                    item.as_ref(),
                    max_links,
                    use_inline,
                    &mut inline_buf,
                    &mut inline_len,
                    &mut heap_merged,
                ) {
                    added_s += 1;
                }
            }
        }
        let mut added_d: u64 = 0;
        if let Some(dyn_list) = dynamic_links_ref {
            for item in dyn_list.iter() {
                if push_unique_link(
                    item.as_str(),
                    max_links,
                    use_inline,
                    &mut inline_buf,
                    &mut inline_len,
                    &mut heap_merged,
                ) {
                    added_d += 1;
                }
            }
        }
        if added_s > 0 || added_d > 0 {
            let merged_slice: &[&str] = if use_inline {
                &inline_buf[..inline_len]
            } else {
                heap_merged.as_slice()
            };
            let sep_bytes: &[u8] = LINK_SEPARATOR.as_bytes();
            let mut total_len: usize = 0;
            for (idx, frag) in merged_slice.iter().enumerate() {
                if idx > 0 {
                    total_len += sep_bytes.len();
                }
                total_len += frag.len();
            }
            if total_len <= MERGE_STACK_BUF_CAP {
                let base: *mut u8 = stack_out.as_mut_ptr().cast::<u8>();
                // SAFETY: `total_len <= MERGE_STACK_BUF_CAP`; every copied slice is valid UTF-8.
                unsafe {
                    for (idx, frag) in merged_slice.iter().enumerate() {
                        if idx > 0 {
                            ptr::copy_nonoverlapping(
                                sep_bytes.as_ptr(),
                                base.add(stack_len),
                                sep_bytes.len(),
                            );
                            stack_len += sep_bytes.len();
                        }
                        let fb: &[u8] = frag.as_bytes();
                        ptr::copy_nonoverlapping(fb.as_ptr(), base.add(stack_len), fb.len());
                        stack_len += fb.len();
                    }
                }
            } else {
                let mut buf: String = String::with_capacity(total_len);
                for (idx, frag) in merged_slice.iter().enumerate() {
                    if idx > 0 {
                        buf.push_str(LINK_SEPARATOR);
                    }
                    buf.push_str(frag);
                }
                heap_out = Some(buf);
            }
        }
        (added_s, added_d)
    };
    if added_static == 0 && added_dynamic == 0 {
        return;
    }
    if let Some(ref heap_str) = heap_out {
        set_link_header_in_place(ctx.get_mut_response(), heap_str.as_str());
    } else {
        // SAFETY: `stack_out[..stack_len]` was initialized with valid UTF-8 slices above.
        let joined: &str = unsafe {
            from_utf8_unchecked(slice::from_raw_parts(
                stack_out.as_ptr().cast::<u8>(),
                stack_len,
            ))
        };
        set_link_header_in_place(ctx.get_mut_response(), joined);
    }
    stripe.responses_enriched.fetch_add(1, Ordering::Relaxed);
    if added_static > 0 {
        stripe
            .static_links_emitted
            .fetch_add(added_static, Ordering::Relaxed);
    }
    if added_dynamic > 0 {
        stripe
            .dynamic_links_emitted
            .fetch_add(added_dynamic, Ordering::Relaxed);
    }
    if has_existing_merge {
        stripe.merged_existing.fetch_add(1, Ordering::Relaxed);
    }
}

/// Cold-outlined helper parsing and storing an incoming RFC 8288 `Link` header on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&LinkPreloadTelemetryStripe` - Calling thread's telemetry stripe.
#[cold]
#[inline(never)]
pub(crate) fn parse_and_store_incoming_link_cold(
    ctx: &mut Context,
    stripe: &LinkPreloadTelemetryStripe,
) {
    let Some(raw_header) =
        find_request_header_front(ctx.get_request().get_headers(), HEADER_LINK_LOWER)
    else {
        return;
    };
    let (parsed, rejected): (Vec<ParsedIncomingLink>, u64) = parse_incoming_link_header(raw_header);
    if rejected > 0 {
        stripe
            .sanitized_rejected
            .fetch_add(rejected, Ordering::Relaxed);
    }
    if !parsed.is_empty() {
        put_incoming_links_slot(ctx, parsed);
    }
}
