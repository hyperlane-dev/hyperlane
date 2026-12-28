use super::*;

/// Returns the calling thread's dedicated cache-line-aligned telemetry stripe.
///
/// # Arguments
///
/// - `&[I18nTelemetryStripe; TELEMETRY_STRIPE_COUNT]` - Engine telemetry stripe table.
///
/// # Returns
///
/// - `&I18nTelemetryStripe` - Active worker telemetry stripe.
#[inline(always)]
pub(crate) fn current_telemetry_stripe(
    stripes: &[I18nTelemetryStripe; TELEMETRY_STRIPE_COUNT],
) -> &I18nTelemetryStripe {
    let idx: usize = TELEMETRY_STRIPE_IDX.with(|slot: &usize| *slot);
    &stripes[idx]
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Header byte slice to scan.
/// - `u8` - Delimiter byte to locate (for example `,`, `;`, or `=`).
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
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
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let eq_tail: uint8x16_t = vceqq_u8(tail, vneedle);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: usize = len;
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
}

/// Reports whether `bytes` contains either `,` or `;` in a single 16-byte SIMD pass.
///
/// # Arguments
///
/// - `&[u8]` - Input `Accept-Language` header bytes.
///
/// # Returns
///
/// - `bool` - `true` when `,` or `;` appears in `bytes`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_comma_or_semi_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                if vmaxvq_u8(vorrq_u8(vceqq_u8(c, vcomma), vceqq_u8(c, vsemi))) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            return vmaxvq_u8(vorrq_u8(vceqq_u8(tail, vcomma), vceqq_u8(tail, vsemi))) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(c, vcomma), _mm_cmpeq_epi8(c, vsemi));
                if _mm_movemask_epi8(hit) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let hit: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(tail, vcomma), _mm_cmpeq_epi8(tail, vsemi));
            return _mm_movemask_epi8(hit) != 0;
        }
    }
    bytes
        .iter()
        .any(|&b: &u8| b == BYTE_COMMA || b == BYTE_SEMICOLON)
}

/// Trims leading and trailing ASCII OWS (`' '` and `'\t'`) from a byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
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

/// Parses an RFC 9110 §12.4.2 quality value into a fixed-point `u16` in `0..=1000` with zero float math.
///
/// # Arguments
///
/// - `&[u8]` - Raw quality value bytes (for example `b"0.85"` or `b"1.000"`).
///
/// # Returns
///
/// - `Option<u16>` - Fixed-point quality score in `0..=1000`, or `None` when malformed.
#[inline(always)]
pub(crate) fn parse_qvalue(raw: &[u8]) -> Option<u16> {
    let bytes: &[u8] = trim_ows(raw);
    match bytes.first().copied()? {
        BYTE_ONE => {
            if bytes.len() == 1 {
                return Some(MAX_QUALITY_VALUE);
            }
            if bytes[1] != BYTE_DOT || bytes.len() > 5 {
                return None;
            }
            for &digit in &bytes[2..] {
                if digit != BYTE_ZERO {
                    return None;
                }
            }
            Some(MAX_QUALITY_VALUE)
        }
        BYTE_ZERO => {
            if bytes.len() == 1 {
                return Some(ZERO_QUALITY_VALUE);
            }
            if bytes[1] != BYTE_DOT || bytes.len() > 5 {
                return None;
            }
            let mut score: u16 = 0;
            let mut scale: u16 = 100;
            for &digit in &bytes[2..] {
                if !digit.is_ascii_digit() {
                    return None;
                }
                score += u16::from(digit - BYTE_ZERO) * scale;
                scale /= 10;
            }
            Some(score)
        }
        _ => None,
    }
}

/// Splits one `Accept-Language` member into its language range and fixed-point `q` weight (`0..=1000`).
///
/// # Arguments
///
/// - `&[u8]` - One comma-separated `Accept-Language` item (for example `b"zh-Hans-CN; q=0.9"`).
///
/// # Returns
///
/// - `Result<(&[u8], u16), ()>` - `(language_range, q_value)` or `Err(())` when malformed.
#[inline(always)]
pub(crate) fn parse_weighted_language(item: &[u8]) -> Result<(&[u8], u16), ()> {
    let trimmed: &[u8] = trim_ows(item);
    let Some(semi) = find_byte_simd(trimmed, BYTE_SEMICOLON) else {
        return Ok((trimmed, MAX_QUALITY_VALUE));
    };
    let range: &[u8] = trim_ows(&trimmed[..semi]);
    let mut rest: &[u8] = &trimmed[semi + 1..];
    let mut q_val: u16 = MAX_QUALITY_VALUE;
    loop {
        let (param, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let param: &[u8] = trim_ows(param);
        if let Some(eq) = find_byte_simd(param, BYTE_EQUALS) {
            let key: &[u8] = trim_ows(&param[..eq]);
            if key.len() == 1 && (key[0] == BYTE_LOWER_Q || key[0] == BYTE_UPPER_Q) {
                q_val = parse_qvalue(&param[eq + 1..]).ok_or(())?;
                break;
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    Ok((range, q_val))
}

/// Reports whether a lowercased primary language or script subtag uses right-to-left writing direction.
///
/// # Arguments
///
/// - `&str` - Lowercased primary language subtag.
/// - `Option<&str>` - Optional lowercased script subtag.
///
/// # Returns
///
/// - `LocaleDirection` - [`LocaleDirection::Rtl`] or [`LocaleDirection::Ltr`].
#[inline(always)]
pub(crate) fn detect_locale_direction(
    language: &str,
    script_lower: Option<&str>,
) -> LocaleDirection {
    if let Some(script) = script_lower
        && RTL_SCRIPTS.contains(&script)
    {
        return LocaleDirection::Rtl;
    }
    if RTL_LANGUAGES.contains(&language) {
        LocaleDirection::Rtl
    } else {
        LocaleDirection::Ltr
    }
}

/// Validates and parses a BCP-47 locale tag into canonical subtags (language, optional script, optional region).
///
/// Accepts `-` or `_` subtag separators and normalizes casing per RFC 5646 (`ll`, `ll-Ssss`, `ll-RR`, `ll-Ssss-RR`).
///
/// # Arguments
///
/// - `&str` - Candidate BCP-47 locale tag.
///
/// # Returns
///
/// - `Result<ParsedBcp47, I18nError>` - Normalized subcomponents or [`I18nError::InvalidLocaleTag`].
pub(crate) fn parse_bcp47_tag(raw: &str) -> Result<ParsedBcp47, I18nError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_BCP47_TAG_BYTES {
        return Err(I18nError::InvalidLocaleTag(raw.to_owned()));
    }
    let mut norm_buf: [u8; MAX_BCP47_TAG_BYTES] = [0u8; MAX_BCP47_TAG_BYTES];
    let mut spans: [(usize, usize); MAX_BCP47_SUBTAGS] = [(0, 0); MAX_BCP47_SUBTAGS];
    let mut span_count: usize = 0;
    let mut seg_start: usize = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        let mapped: u8 = BCP47_NORM_LUT[usize::from(byte)];
        if mapped == 0 {
            return Err(I18nError::InvalidLocaleTag(raw.to_owned()));
        }
        if mapped == BCP47_SEP_SENTINEL {
            let seg_len: usize = idx - seg_start;
            if seg_len == 0 || seg_len > 8 {
                return Err(I18nError::InvalidLocaleTag(raw.to_owned()));
            }
            spans[span_count] = (seg_start, idx);
            span_count += 1;
            norm_buf[idx] = BYTE_HYPHEN;
            seg_start = idx + 1;
        } else {
            norm_buf[idx] = mapped;
        }
    }
    let last_len: usize = len - seg_start;
    if last_len == 0 || last_len > 8 {
        return Err(I18nError::InvalidLocaleTag(raw.to_owned()));
    }
    spans[span_count] = (seg_start, len);
    span_count += 1;
    // SAFETY: Every written byte in `norm_buf[..len]` is ASCII alphanumeric or `'-'`.
    let lower_str: &str = unsafe { from_utf8_unchecked(&norm_buf[..len]) };
    let (l0, l1): (usize, usize) = spans[0];
    let lang_slice: &str = &lower_str[l0..l1];
    let lang_is_alpha: bool = lang_slice.as_bytes().iter().all(u8::is_ascii_alphabetic);
    if !(2..=3).contains(&lang_slice.len()) || !lang_is_alpha {
        return Err(I18nError::InvalidLocaleTag(raw.to_owned()));
    }
    let language: String = lang_slice.to_owned();
    let mut idx: usize = 1;
    let mut script_lower: Option<&str> = None;
    let mut script: Option<String> = None;
    if idx < span_count {
        let (s0, s1): (usize, usize) = spans[idx];
        let seg: &str = &lower_str[s0..s1];
        if seg.len() == 4 && seg.bytes().all(|b: u8| b.is_ascii_alphabetic()) {
            let sb: &[u8] = seg.as_bytes();
            let title_bytes: [u8; 4] = [sb[0].to_ascii_uppercase(), sb[1], sb[2], sb[3]];
            // SAFETY: All 4 bytes are ASCII letters.
            let title: String = unsafe { from_utf8_unchecked(&title_bytes) }.to_owned();
            script_lower = Some(seg);
            script = Some(title);
            idx += 1;
        }
    }
    let mut region_lower: Option<&str> = None;
    let mut region: Option<String> = None;
    if idx < span_count {
        let (r0, r1): (usize, usize) = spans[idx];
        let seg: &str = &lower_str[r0..r1];
        let is_alpha2: bool = seg.len() == 2 && seg.bytes().all(|b: u8| b.is_ascii_alphabetic());
        let is_num3: bool = seg.len() == 3 && seg.bytes().all(|b: u8| b.is_ascii_digit());
        if is_alpha2 || is_num3 {
            region_lower = Some(seg);
            region = Some(seg.to_ascii_uppercase());
            idx += 1;
        }
    }
    let mut canonical: String = String::with_capacity(len);
    canonical.push_str(lang_slice);
    if let Some(ref s) = script {
        canonical.push('-');
        canonical.push_str(s);
    }
    if let Some(ref r) = region {
        canonical.push('-');
        canonical.push_str(r);
    }
    while idx < span_count {
        let (e0, e1): (usize, usize) = spans[idx];
        canonical.push('-');
        canonical.push_str(&lower_str[e0..e1]);
        idx += 1;
    }
    let lower: String = lower_str.to_owned();
    let lang_script_key: Option<String> = script_lower.map(|s: &str| {
        let mut out: String = String::with_capacity(lang_slice.len() + 1 + s.len());
        out.push_str(lang_slice);
        out.push('-');
        out.push_str(s);
        out
    });
    let lang_region_key: Option<String> = region_lower.map(|r: &str| {
        let mut out: String = String::with_capacity(lang_slice.len() + 1 + r.len());
        out.push_str(lang_slice);
        out.push('-');
        out.push_str(r);
        out
    });
    let direction: LocaleDirection = detect_locale_direction(lang_slice, script_lower);
    Ok(ParsedBcp47 {
        canonical,
        lower,
        language,
        script,
        region,
        lang_script_key,
        lang_region_key,
        direction,
    })
}

/// Normalizes a candidate BCP-47 tag into a caller-provided stack buffer (lowercased, `_` -> `-`) with zero heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed raw client language range bytes.
/// - `&'a mut MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]>` - Stack destination buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Normalized lowercased tag slice, or `None` when empty, oversized, or containing non-BCP47 bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_tag_stack<'a>(
    raw: &[u8],
    buf: &'a mut MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]>,
) -> Option<&'a str> {
    let trimmed: &[u8] = trim_ows(raw);
    let len: usize = trimmed.len();
    if len == 0 || len > MAX_BCP47_TAG_BYTES {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut prev_sep: bool = true;
    // SAFETY: `len <= MAX_BCP47_TAG_BYTES` and every non-zero LUT output is valid ASCII.
    unsafe {
        let mut idx: usize = 0;
        while idx < len {
            let mapped: u8 = BCP47_NORM_LUT[usize::from(*trimmed.get_unchecked(idx))];
            if mapped == 0 {
                return None;
            }
            if mapped == BCP47_SEP_SENTINEL {
                if prev_sep {
                    return None;
                }
                dst.add(idx).write(BYTE_HYPHEN);
                prev_sep = true;
            } else {
                dst.add(idx).write(mapped);
                prev_sep = false;
            }
            idx += 1;
        }
        if prev_sep {
            return None;
        }
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), len)))
    }
}

/// Splits a normalized lowercased BCP-47 tag into `(language, script_end, region_slice)` without allocating.
///
/// # Arguments
///
/// - `&str` - Normalized lowercased BCP-47 tag using `-` separators.
///
/// # Returns
///
/// - `(&str, Option<&str>, Option<&str>)` - `(language, opt_script, opt_region)`.
#[inline(always)]
pub(crate) fn split_normalized_subtags(tag: &str) -> (&str, Option<&str>, Option<&str>) {
    let mut iter: Split<'_, char> = tag.split('-');
    let lang: &str = iter.next().unwrap_or_default();
    let second: Option<&str> = iter.next();
    let third: Option<&str> = iter.next();
    match second {
        None => (lang, None, None),
        Some(s2) => {
            if s2.len() == 4 && s2.bytes().all(|b: u8| b.is_ascii_alphabetic()) {
                let reg: Option<&str> = third.filter(|s3: &&str| {
                    (s3.len() == 2 && s3.bytes().all(|b: u8| b.is_ascii_alphabetic()))
                        || (s3.len() == 3 && s3.bytes().all(|b: u8| b.is_ascii_digit()))
                });
                (lang, Some(s2), reg)
            } else if (s2.len() == 2 && s2.bytes().all(|b: u8| b.is_ascii_alphabetic()))
                || (s2.len() == 3 && s2.bytes().all(|b: u8| b.is_ascii_digit()))
            {
                (lang, None, Some(s2))
            } else {
                (lang, None, None)
            }
        }
    }
}

/// Joins `a`, `-`, and `b` into a stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `&str` - First subtag (`a.len() + 1 + b.len() <= MAX_BCP47_TAG_BYTES`).
/// - `&str` - Second subtag.
/// - `&'a mut MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]>` - Stack destination buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed `"a-b"` slice inside `buf`.
#[inline(always)]
pub(crate) fn join_pair_stack<'a>(
    a: &str,
    b: &str,
    buf: &'a mut MaybeUninit<[u8; MAX_BCP47_TAG_BYTES]>,
) -> &'a str {
    let total: usize = a.len() + 1 + b.len();
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        dst.copy_from_nonoverlapping(a.as_ptr(), a.len());
        dst.add(a.len()).write(BYTE_HYPHEN);
        dst.add(a.len() + 1)
            .copy_from_nonoverlapping(b.as_ptr(), b.len());
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), total))
    }
}

/// Validates an RFC 9110 HTTP header token name (non-empty printable token characters only).
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid HTTP token character.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|&b: &u8| b.is_ascii_alphanumeric() || HTTP_TOKEN_EXTRA_BYTES.contains(&b))
}

/// Validates a query parameter or cookie name (non-empty RFC 6265 token characters).
///
/// # Arguments
///
/// - `&str` - Candidate parameter or cookie name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and valid.
pub(crate) fn is_valid_param_name(name: &str) -> bool {
    is_valid_header_name(name)
}

/// Validates and normalizes an excluded route path or prefix (leading `/`, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, I18nError>` - Normalized route path or [`I18nError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, I18nError> {
    let bytes: &[u8] = raw.as_bytes();
    let has_ctl: bool = bytes.iter().any(|&b: &u8| b < 0x20 || b == 0x7F);
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_ctl {
        return Err(I18nError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(ROOT_PATH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Reports whether `path` matches `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix (without trailing `/` except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Maps an HTTP [`Method`] to its [`METHOD_BIT_*`](crate) bit flag.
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
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Borrows the last value of lowercase header `name` inside `headers` without allocating or hashing on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map (lowercase keys).
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn last_header_value<'a>(headers: &'a RequestHeaders, name: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == name {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Extracts the value of cookie `target_name` directly from a raw `Cookie` header using SIMD `;` scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` request header value.
/// - `&str` - Target cookie name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed trimmed cookie value when found.
#[inline]
pub(crate) fn find_cookie_value<'a>(raw_cookie: &'a str, target_name: &str) -> Option<&'a str> {
    let bytes: &[u8] = raw_cookie.as_bytes();
    let target: &[u8] = target_name.as_bytes();
    let target_len: usize = target.len();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let pair_end: usize = match find_byte_simd(&bytes[pos..], BYTE_SEMICOLON) {
            Some(rel) => pos + rel,
            None => len,
        };
        let pair: &[u8] = trim_ows(&bytes[pos..pair_end]);
        if let Some(eq_rel) = find_byte_simd(pair, BYTE_EQUALS) {
            let name: &[u8] = trim_ows(&pair[..eq_rel]);
            if name.len() == target_len && name == target {
                let val: &[u8] = trim_ows(&pair[eq_rel + 1..]);
                if !val.is_empty() && !val.iter().any(|&b: &u8| b < 0x20 || b == 0x7F) {
                    let offset: usize = (val.as_ptr() as usize) - (bytes.as_ptr() as usize);
                    return Some(&raw_cookie[offset..offset + val.len()]);
                }
            }
        }
        pos = if pair_end < len { pair_end + 1 } else { len };
    }
    None
}

/// Inserts or replaces a single lowercase request header on `request`, reusing keep-alive map/string slots without hashing on compact maps.
///
/// # Arguments
///
/// - `&mut Request` - Mutable Hyperlane request.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header(request: &mut Request, lower_name: &str, value: &str) {
    let headers: &mut RequestHeaders = request.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_name)
    };
    if let Some(vals) = existing_opt {
        if vals.len() == 1 {
            let first: &mut String = &mut vals[0];
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        vals.clear();
        vals.push_back(value.to_owned());
        return;
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), values);
}

/// Fused single-pass emitter for `Content-Language` and `Vary: Accept-Language` on compact response maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing Hyperlane response.
/// - `Option<&str>` - Resolved BCP-47 locale tag when `set_content_language` is enabled.
/// - `bool` - Whether `Vary: Accept-Language` should be merged.
///
/// # Returns
///
/// - `bool` - `true` when at least one response header was inserted or updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn apply_i18n_response_headers(
    response: &mut Response,
    content_language: Option<&str>,
    inject_vary: bool,
) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        match (content_language, inject_vary) {
            (Some(tag), true) => {
                response.set_headers_batch(&[
                    (CONTENT_LANGUAGE, tag),
                    (VARY, VARY_ACCEPT_LANGUAGE_TOKEN),
                ]);
                return true;
            }
            (Some(tag), false) => {
                response.set_header(CONTENT_LANGUAGE, tag);
                return true;
            }
            (None, true) => {
                response.set_header(VARY, VARY_ACCEPT_LANGUAGE_TOKEN);
                return true;
            }
            (None, false) => return false,
        }
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut has_cl: bool = content_language.is_none();
        let mut vary_handled: bool = !inject_vary;
        let mut vary_modified: bool = false;
        for (k, vals) in headers.iter_mut() {
            if !has_cl && k.as_str() == CONTENT_LANGUAGE {
                has_cl = true;
            } else if !vary_handled && k.as_str() == VARY {
                vary_handled = true;
                if let Some(current) = vals.back_mut() {
                    let trimmed: &str = current.trim();
                    if trimmed.is_empty() {
                        current.clear();
                        current.push_str(VARY_ACCEPT_LANGUAGE_TOKEN);
                        vals.truncate(1);
                        vary_modified = true;
                    } else {
                        let already_present: bool = trimmed.split(',').any(|token: &str| {
                            let tok: &str = token.trim();
                            tok == WILDCARD_TOKEN
                                || tok.eq_ignore_ascii_case(VARY_ACCEPT_LANGUAGE_TOKEN)
                        });
                        if !already_present {
                            if trimmed.len() == current.len() {
                                current.push_str(VARY_SEPARATOR);
                                current.push_str(VARY_ACCEPT_LANGUAGE_TOKEN);
                            } else {
                                let merged_len: usize = trimmed.len()
                                    + VARY_SEPARATOR.len()
                                    + VARY_ACCEPT_LANGUAGE_TOKEN.len();
                                let mut merged: String = String::with_capacity(merged_len);
                                merged.push_str(trimmed);
                                merged.push_str(VARY_SEPARATOR);
                                merged.push_str(VARY_ACCEPT_LANGUAGE_TOKEN);
                                *current = merged;
                            }
                            if vals.len() > 1 {
                                let last: String = vals.pop_back().unwrap_or_default();
                                vals.clear();
                                vals.push_back(last);
                            }
                            vary_modified = true;
                        }
                    }
                } else {
                    vals.push_back(VARY_ACCEPT_LANGUAGE_TOKEN.to_owned());
                    vary_modified = true;
                }
            }
        }
        let need_cl: bool = !has_cl;
        let need_vary: bool = !vary_handled;
        if let (true, Some(tag), true) = (need_cl, content_language, need_vary) {
            response
                .set_headers_batch(&[(CONTENT_LANGUAGE, tag), (VARY, VARY_ACCEPT_LANGUAGE_TOKEN)]);
            return true;
        }
        let mut modified: bool = vary_modified;
        if let (true, Some(tag)) = (need_cl, content_language) {
            response.set_header(CONTENT_LANGUAGE, tag);
            modified = true;
        }
        if need_vary {
            response.set_header(VARY, VARY_ACCEPT_LANGUAGE_TOKEN);
            modified = true;
        }
        return modified;
    }
    let mut modified: bool = false;
    if let Some(tag) = content_language
        && !response.get_headers().contains_key(CONTENT_LANGUAGE)
    {
        response.set_header(CONTENT_LANGUAGE, tag);
        modified = true;
    }
    if inject_vary && merge_vary_accept_language(response) {
        modified = true;
    }
    modified
}

/// Merges `Accept-Language` into the response `Vary` header without allocating on no-ops or short headers.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing Hyperlane response.
///
/// # Returns
///
/// - `bool` - `true` when the `Vary` header was inserted or updated.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_vary_accept_language(response: &mut Response) -> bool {
    let mut stack: [MaybeUninit<u8>; VARY_STACK_MERGE_CAP] =
        [const { MaybeUninit::uninit() }; VARY_STACK_MERGE_CAP];
    let action: Option<Result<usize, String>> = response
        .get_headers()
        .get(VARY)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(|current: &String| {
            let trimmed: &str = current.trim();
            if trimmed.is_empty() {
                return Ok(usize::MAX);
            }
            for token in trimmed.split(',') {
                let tok: &str = token.trim();
                if tok == WILDCARD_TOKEN || tok.eq_ignore_ascii_case(VARY_ACCEPT_LANGUAGE_TOKEN) {
                    return Ok(0);
                }
            }
            let merged_len: usize =
                trimmed.len() + VARY_SEPARATOR.len() + VARY_ACCEPT_LANGUAGE_TOKEN.len();
            if merged_len <= VARY_STACK_MERGE_CAP {
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                // SAFETY: `merged_len <= VARY_STACK_MERGE_CAP` and all fragments are valid UTF-8.
                unsafe {
                    copy_nonoverlapping(trimmed.as_ptr(), dst, trimmed.len());
                    copy_nonoverlapping(
                        VARY_SEPARATOR.as_ptr(),
                        dst.add(trimmed.len()),
                        VARY_SEPARATOR.len(),
                    );
                    copy_nonoverlapping(
                        VARY_ACCEPT_LANGUAGE_TOKEN.as_ptr(),
                        dst.add(trimmed.len() + VARY_SEPARATOR.len()),
                        VARY_ACCEPT_LANGUAGE_TOKEN.len(),
                    );
                }
                return Ok(merged_len);
            }
            let mut merged: String = String::with_capacity(merged_len);
            merged.push_str(trimmed);
            merged.push_str(VARY_SEPARATOR);
            merged.push_str(VARY_ACCEPT_LANGUAGE_TOKEN);
            Err(merged)
        });
    match action {
        None | Some(Ok(usize::MAX)) => {
            response.set_header(VARY, VARY_ACCEPT_LANGUAGE_TOKEN);
            true
        }
        Some(Ok(0)) => false,
        Some(Ok(stack_len)) => {
            // SAFETY: First `stack_len` bytes of `stack` were initialized with valid UTF-8 above.
            let merged_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack.as_ptr().cast::<u8>(), stack_len))
            };
            response.set_header(VARY, merged_str);
            true
        }
        Some(Err(heap_merged)) => {
            response.set_header(VARY, heap_merged);
            true
        }
    }
}

/// Substitutes `{key}` placeholders inside `template` using `(key, value)` pairs in a single scan.
///
/// # Arguments
///
/// - `&str` - Message template string.
/// - `&[(&str, &str)]` - Named placeholder substitutions.
///
/// # Returns
///
/// - `String` - Rendered localized message string.
pub(crate) fn format_template_args(template: &str, args: &[(&str, &str)]) -> String {
    if args.is_empty() || find_byte_simd(template.as_bytes(), BYTE_OPEN_BRACE).is_none() {
        return template.to_owned();
    }
    let bytes: &[u8] = template.as_bytes();
    let len: usize = bytes.len();
    let mut out: String = String::with_capacity(len);
    let mut pos: usize = 0;
    while pos < len {
        let Some(open_rel) = find_byte_simd(&bytes[pos..], BYTE_OPEN_BRACE) else {
            out.push_str(&template[pos..]);
            break;
        };
        let open_idx: usize = pos + open_rel;
        out.push_str(&template[pos..open_idx]);
        let after_open: usize = open_idx + 1;
        if let Some(close_rel) = find_byte_simd(&bytes[after_open..], BYTE_CLOSE_BRACE) {
            let close_idx: usize = after_open + close_rel;
            let key: &str = &template[after_open..close_idx];
            if let Some((_, val)) = args.iter().find(|(k, _): &&(&str, &str)| *k == key) {
                out.push_str(val);
            } else {
                out.push_str(&template[open_idx..=close_idx]);
            }
            pos = close_idx + 1;
        } else {
            out.push_str(&template[open_idx..]);
            break;
        }
    }
    out
}

/// Stores a shared `Arc<ResolvedLocale>` inside `ctx` attributes under [`ATTR_I18N_LOCALE`], reusing any keep-alive key slot without hashing on compact maps.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `ArcAnySendSync` - Shared resolved locale attribute value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_resolved_locale_arc(ctx: &mut Context, val: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_I18N_LOCALE)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_I18N_LOCALE)
    };
    if let Some(slot) = slot_opt {
        if !Arc::ptr_eq(slot, &val) {
            *slot = val;
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(ATTR_I18N_LOCALE.to_owned(), val);
    }
}

/// Copies the resolved locale's canonical BCP-47 tag into a stack buffer with zero `Arc` refcount churn and zero SipHash on compact maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
/// - `&'a mut [MaybeUninit<u8>; MAX_BCP47_TAG_BYTES]` - Uninitialized stack buffer receiving the tag bytes.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed canonical locale tag slice when [`ResolvedLocale`] is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_resolved_locale_tag_stack<'a>(
    ctx: &Context,
    buf: &'a mut [MaybeUninit<u8>; MAX_BCP47_TAG_BYTES],
) -> Option<&'a str> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_I18N_LOCALE)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ATTR_I18N_LOCALE)?
    };
    let resolved: &ResolvedLocale = slot.downcast_ref::<ResolvedLocale>()?;
    let bytes: &[u8] = resolved.get_tag().as_bytes();
    let len: usize = bytes.len();
    // SAFETY: Compiled canonical BCP-47 tags are strictly `<= MAX_BCP47_TAG_BYTES` and valid UTF-8.
    unsafe {
        copy_nonoverlapping(bytes.as_ptr(), buf.as_mut_ptr().cast::<u8>(), len);
        Some(from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().cast::<u8>(),
            len,
        )))
    }
}

/// Reads the previously stored [`ResolvedLocale`] from `ctx` attributes without hashing on compact maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<ResolvedLocale>` - Cloned resolved locale, if present.
#[inline(always)]
pub(crate) fn read_resolved_locale(ctx: &Context) -> Option<ResolvedLocale> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_I18N_LOCALE)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ATTR_I18N_LOCALE)?
    };
    slot.downcast_ref::<ResolvedLocale>().cloned()
}

/// Marks `byte` inside a 256-bit four-word prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word prefilter mask.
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

/// Maps a byte length into its saturating 64-bit length mask bit (`0..=63`).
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
