use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Sets the bit corresponding to `byte` in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to index.
#[inline(always)]
pub(crate) fn set_mask_bit(mask: &mut [u64; 4], byte: u8) {
    let word: usize = (byte >> 6) as usize;
    let bit: u32 = (byte & 63) as u32;
    mask[word] |= 1u64 << bit;
}

/// Tests whether `byte` is present in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - Compiled 256-bit mask.
/// - `u8` - Candidate byte to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask_contains(mask: &[u64; 4], byte: u8) -> bool {
    let word: usize = (byte >> 6) as usize;
    let bit: u32 = (byte & 63) as u32;
    (mask[word] & (1u64 << bit)) != 0
}

/// Finds the first offset of `needle_a` or `needle_b` inside `bytes` using NEON, SSE2, or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - First target byte.
/// - `u8` - Second target byte.
///
/// # Returns
///
/// - `Option<usize>` - Zero-based offset of the first matching byte, if present.
#[inline(always)]
pub(crate) fn find_either_byte_simd(bytes: &[u8], needle_a: u8, needle_b: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut index: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(needle_a);
            let vb: uint8x16_t = vdupq_n_u8(needle_b);
            while index + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(index));
                let eq: uint8x16_t = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(index + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                index += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let va: __m128i = _mm_set1_epi8(needle_a as i8);
            let vb: __m128i = _mm_set1_epi8(needle_b as i8);
            while index + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                let eq: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb));
                let mask: i32 = _mm_movemask_epi8(eq);
                if mask != 0 {
                    return Some(index + (mask.trailing_zeros() as usize));
                }
                index += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mask_a: u64 = u64::from_ne_bytes([needle_a; 8]);
        let mask_b: u64 = u64::from_ne_bytes([needle_b; 8]);
        let lo_ones: u64 = 0x0101_0101_0101_0101u64;
        let hi_bits: u64 = 0x8080_8080_8080_8080u64;
        while index + 8 <= len {
            let mut block: [u8; 8] = [0u8; 8];
            block.copy_from_slice(&bytes[index..index + 8]);
            let word: u64 = u64::from_le_bytes(block);
            let xa: u64 = word ^ mask_a;
            let xb: u64 = word ^ mask_b;
            let ma: u64 = xa.wrapping_sub(lo_ones) & !xa & hi_bits;
            let mb: u64 = xb.wrapping_sub(lo_ones) & !xb & hi_bits;
            let combined: u64 = ma | mb;
            if combined != 0 {
                return Some(index + ((combined.trailing_zeros() as usize) >> 3));
            }
            index += 8;
        }
    }
    while index < len {
        let byte: u8 = bytes[index];
        if byte == needle_a || byte == needle_b {
            return Some(index);
        }
        index += 1;
    }
    None
}

/// Reports whether `bytes` contains any ASCII control character (`< 0x20` or `0x7F`) using NEON, SSE2, or SWAR.
///
/// Used to guard redirect `Location` headers and cookie values against CRLF response-splitting attacks.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header or URL byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline(always)]
pub(crate) fn contains_ctl_or_crlf_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut index: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(0x7F);
            while index + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(index));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                index += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vzero_m1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7F);
            while index + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                let is_low_ctl: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(chunk, vzero_m1),
                    _mm_cmplt_epi8(chunk, vspace),
                );
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                let bad: __m128i = _mm_or_si128(is_low_ctl, is_del);
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                index += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while index + 8 <= len {
            let mut block: [u8; 8] = [0u8; 8];
            block.copy_from_slice(&bytes[index..index + 8]);
            for byte in block {
                if byte < 0x20 || byte == 0x7F {
                    return true;
                }
            }
            index += 8;
        }
    }
    while index < len {
        let byte: u8 = bytes[index];
        if byte < 0x20 || byte == 0x7F {
            return true;
        }
        index += 1;
    }
    false
}

/// Checks whether `haystack` contains lowercase ASCII `needle_lower` case-insensitively using SIMD first-byte jumps.
///
/// # Arguments
///
/// - `&[u8]` - Raw request header bytes (e.g. `User-Agent`).
/// - `&[u8]` - Non-empty lowercase ASCII needle.
///
/// # Returns
///
/// - `bool` - `true` when `needle_lower` appears anywhere in `haystack`.
#[inline(always)]
pub(crate) fn contains_ascii_ci_simd(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen: usize = needle_lower.len();
    if nlen == 0 || haystack.len() < nlen {
        return false;
    }
    let first_lo: u8 = needle_lower[0];
    let first_hi: u8 = first_lo.to_ascii_uppercase();
    let max_start: usize = haystack.len() - nlen;
    let mut pos: usize = 0;
    while pos <= max_start {
        let Some(rel) = find_either_byte_simd(&haystack[pos..=max_start], first_lo, first_hi)
        else {
            return false;
        };
        let start: usize = pos + rel;
        if haystack[start..start + nlen].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        pos = start + 1;
    }
    false
}

/// Validates and lowercases a BCP 47 language tag into a fixed stack buffer without heap allocation.
///
/// Accepts `primary[-subtag]*` where `primary` is 2..=8 ASCII letters and each subsequent subtag
/// is 1..=8 ASCII alphanumerics. Returns `(total_len, primary_len, script_end_opt)` where
/// `script_end_opt` records the byte end of `primary-script` when the second subtag is a 4-letter
/// ISO 15924 script code (e.g. `zh-hans-cn` -> `(10, 2, Some(7))`).
///
/// # Arguments
///
/// - `&str` - Candidate BCP 47 language tag.
/// - `&mut [u8; MAX_BCP47_TAG_LEN]` - Stack output buffer receiving lowercase bytes.
///
/// # Returns
///
/// - `Option<(usize, usize, Option<usize>)>` - `(total_len, primary_len, script_end)` when valid.
pub(crate) fn normalize_bcp47_tag(
    raw: &str,
    out: &mut [u8; MAX_BCP47_TAG_LEN],
) -> Option<(usize, usize, Option<usize>)> {
    let bytes: &[u8] = raw.trim().as_bytes();
    let len: usize = bytes.len();
    if !(2..=MAX_BCP47_TAG_LEN).contains(&len) {
        return None;
    }
    let mut subtag_index: usize = 0;
    let mut subtag_len: usize = 0;
    let mut subtag_all_alpha: bool = true;
    let mut primary_len: usize = 0;
    let mut script_end: Option<usize> = None;
    for (idx, &byte) in bytes.iter().enumerate() {
        if byte == b'-' {
            if subtag_len == 0 || (subtag_index == 0 && (subtag_len < 2 || !subtag_all_alpha)) {
                return None;
            }
            if subtag_index == 0 {
                primary_len = idx;
            } else if subtag_index == 1 && subtag_len == 4 && subtag_all_alpha {
                script_end = Some(idx);
            }
            out[idx] = b'-';
            subtag_index += 1;
            subtag_len = 0;
            subtag_all_alpha = true;
        } else if byte.is_ascii_alphanumeric() {
            subtag_len += 1;
            if subtag_len > 8 {
                return None;
            }
            if !byte.is_ascii_alphabetic() {
                subtag_all_alpha = false;
            }
            out[idx] = byte.to_ascii_lowercase();
        } else {
            return None;
        }
    }
    if subtag_len == 0 || (subtag_index == 0 && !subtag_all_alpha) {
        return None;
    }
    if subtag_index == 0 {
        primary_len = len;
    } else if subtag_index == 1 && subtag_len == 4 && subtag_all_alpha {
        script_end = Some(len);
    }
    Some((len, primary_len, script_end))
}

/// Parses an RFC 9110 §12.4.2 quality value (`0`, `1`, `0.d`, `0.dd`, `0.ddd`, `1.0..1.000`) into fixed-point `0..=1000`.
///
/// # Arguments
///
/// - `&str` - Raw quality parameter value after `q=`.
///
/// # Returns
///
/// - `Option<u16>` - Fixed-point quality in `0..=1000`, or `None` if malformed.
pub(crate) fn parse_quality_milli(raw: &str) -> Option<u16> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() || bytes.len() > 5 {
        return None;
    }
    match bytes[0] {
        b'1' => {
            if bytes.len() == 1 {
                return Some(QUALITY_MAX);
            }
            if bytes[1] != b'.' || bytes.len() == 2 {
                return None;
            }
            for &b in &bytes[2..] {
                if b != b'0' {
                    return None;
                }
            }
            Some(QUALITY_MAX)
        }
        b'0' => {
            if bytes.len() == 1 {
                return Some(0);
            }
            if bytes[1] != b'.' || bytes.len() == 2 {
                return None;
            }
            let mut acc: u16 = 0;
            let mut weight: u16 = 100;
            for &b in &bytes[2..] {
                if !b.is_ascii_digit() {
                    return None;
                }
                acc += u16::from(b - b'0') * weight;
                weight /= 10;
            }
            Some(acc)
        }
        _ => None,
    }
}

/// Parses optional `;q=...` parameters attached to an `Accept-Language` language range.
///
/// # Arguments
///
/// - `&str` - Parameter suffix slice after the first `;`.
///
/// # Returns
///
/// - `Option<u16>` - Parsed quality in `0..=1000`, `Some(1000)` when no `q` parameter exists, or `None` on invalid `q`.
pub(crate) fn parse_range_quality(params: &str) -> Option<u16> {
    let mut remaining: &str = params;
    while !remaining.is_empty() {
        let bytes: &[u8] = remaining.as_bytes();
        let split_at: usize = find_either_byte_simd(bytes, b';', b';').unwrap_or(bytes.len());
        let part: &str = remaining[..split_at].trim();
        remaining = if split_at < bytes.len() {
            &remaining[split_at + 1..]
        } else {
            ""
        };
        if part.is_empty() {
            continue;
        }
        let pbytes: &[u8] = part.as_bytes();
        let Some(eq_idx) = find_either_byte_simd(pbytes, b'=', b'=') else {
            continue;
        };
        let key: &str = part[..eq_idx].trim();
        if key.len() == 1 && (key.as_bytes()[0] == b'q' || key.as_bytes()[0] == b'Q') {
            return parse_quality_milli(&part[eq_idx + 1..]);
        }
    }
    Some(QUALITY_MAX)
}

/// Resolves a normalized lowercase BCP 47 tag against compiled supported locales using exact, script, and primary fallback.
///
/// # Arguments
///
/// - `&str` - Lowercase normalized tag.
/// - `usize` - Byte length of the primary subtag.
/// - `Option<usize>` - Byte end of `primary-script` when present.
/// - `&[CompiledLocaleEntry]` - Supported compiled locales in preference order.
///
/// # Returns
///
/// - `Option<(usize, AcceptLanguageMatchSource, u8)>` - `(locale_idx, match_source, specificity_rank)`.
pub(crate) fn match_locale_tag(
    lower_tag: &str,
    primary_len: usize,
    script_end: Option<usize>,
    locales: &[CompiledLocaleEntry],
) -> Option<(usize, AcceptLanguageMatchSource, u8)> {
    for (idx, entry) in locales.iter().enumerate() {
        if entry.lower == lower_tag {
            return Some((idx, AcceptLanguageMatchSource::AcceptLanguageExact, 3));
        }
    }
    if let Some(s_end) = script_end {
        let script_prefix: &str = &lower_tag[..s_end];
        for (idx, entry) in locales.iter().enumerate() {
            if entry.lower == script_prefix
                || entry
                    .primary_script
                    .as_deref()
                    .is_some_and(|ps: &str| ps == script_prefix)
            {
                return Some((
                    idx,
                    AcceptLanguageMatchSource::AcceptLanguageScriptFallback,
                    2,
                ));
            }
        }
    }
    let primary: &str = &lower_tag[..primary_len];
    for (idx, entry) in locales.iter().enumerate() {
        if entry.lower == primary {
            return Some((
                idx,
                AcceptLanguageMatchSource::AcceptLanguagePrimaryFallback,
                1,
            ));
        }
    }
    for (idx, entry) in locales.iter().enumerate() {
        if entry.primary == primary {
            return Some((
                idx,
                AcceptLanguageMatchSource::AcceptLanguagePrimaryFallback,
                1,
            ));
        }
    }
    None
}

/// Negotiates the best supported locale from a raw RFC 9110 `Accept-Language` header value.
///
/// Uses fixed-point `u16` quality tie-breaking (`q=0..=1000`), specificity ranking
/// (`Exact > ScriptFallback > PrimaryFallback > Wildcard`), explicit `q=0` exclusion tracking,
/// and deterministic position ordering with zero heap allocations.
///
/// # Arguments
///
/// - `&str` - Raw `Accept-Language` header string.
/// - `&[CompiledLocaleEntry]` - Compiled supported locales.
/// - `usize` - Index of the default locale used for wildcard `*`.
///
/// # Returns
///
/// - `Option<NegotiatedLocaleMatch>` - Best matched `(locale_idx, source, quality_milli)` or `None`.
pub(crate) fn negotiate_accept_language(
    header: &str,
    locales: &[CompiledLocaleEntry],
    default_idx: usize,
) -> Option<NegotiatedLocaleMatch> {
    let mut best: Option<(usize, AcceptLanguageMatchSource, u16, u8)> = None;
    let mut wildcard_q: Option<u16> = None;
    let mut excluded_mask: [u64; 4] = [0u64; 4];
    let mut tag_buf: [u8; MAX_BCP47_TAG_LEN] = [0u8; MAX_BCP47_TAG_LEN];
    let mut remaining: &str = header;
    while !remaining.is_empty() {
        let bytes: &[u8] = remaining.as_bytes();
        let comma_at: usize = find_either_byte_simd(bytes, b',', b',').unwrap_or(bytes.len());
        let item: &str = remaining[..comma_at].trim();
        remaining = if comma_at < bytes.len() {
            &remaining[comma_at + 1..]
        } else {
            ""
        };
        if item.is_empty() {
            continue;
        }
        let item_bytes: &[u8] = item.as_bytes();
        let semi_at: usize =
            find_either_byte_simd(item_bytes, b';', b';').unwrap_or(item_bytes.len());
        let raw_tag: &str = item[..semi_at].trim();
        let quality: u16 = if semi_at < item_bytes.len() {
            let Some(q) = parse_range_quality(&item[semi_at + 1..]) else {
                continue;
            };
            q
        } else {
            QUALITY_MAX
        };
        if raw_tag == "*" {
            if quality > 0 && wildcard_q.is_none_or(|prev: u16| quality > prev) {
                wildcard_q = Some(quality);
            }
            continue;
        }
        let Some((norm_len, primary_len, script_end)) = normalize_bcp47_tag(raw_tag, &mut tag_buf)
        else {
            continue;
        };
        // SAFETY: `normalize_bcp47_tag` writes only ASCII alphanumeric and `'-'` bytes into `tag_buf[..norm_len]`.
        let lower_tag: &str = unsafe { from_utf8_unchecked(&tag_buf[..norm_len]) };
        let Some((locale_idx, source, specificity)) =
            match_locale_tag(lower_tag, primary_len, script_end, locales)
        else {
            continue;
        };
        if quality == 0 {
            set_mask_bit(&mut excluded_mask, locale_idx as u8);
            continue;
        }
        let is_better: bool = match best {
            None => true,
            Some((_, _, best_q, best_spec)) => {
                quality > best_q || (quality == best_q && specificity > best_spec)
            }
        };
        if is_better {
            best = Some((locale_idx, source, quality, specificity));
        }
    }
    if let Some((idx, source, q, _)) = best {
        return Some((idx, source, q));
    }
    if let Some(wq) = wildcard_q {
        if !mask_contains(&excluded_mask, default_idx as u8) {
            return Some((
                default_idx,
                AcceptLanguageMatchSource::AcceptLanguageWildcard,
                wq,
            ));
        }
        for idx in 0..locales.len() {
            if !mask_contains(&excluded_mask, idx as u8) {
                return Some((idx, AcceptLanguageMatchSource::AcceptLanguageWildcard, wq));
            }
        }
    }
    None
}

/// Resolves an explicit override tag (from query parameter or cookie) against supported locales.
///
/// # Arguments
///
/// - `&str` - Raw override locale tag value.
/// - `&[CompiledLocaleEntry]` - Compiled supported locales.
///
/// # Returns
///
/// - `Option<usize>` - Matched locale index when valid and supported.
pub(crate) fn match_explicit_override_locale(
    raw_value: &str,
    locales: &[CompiledLocaleEntry],
) -> Option<usize> {
    let mut tag_buf: [u8; MAX_BCP47_TAG_LEN] = [0u8; MAX_BCP47_TAG_LEN];
    let (norm_len, primary_len, script_end): (usize, usize, Option<usize>) =
        normalize_bcp47_tag(raw_value, &mut tag_buf)?;
    // SAFETY: `normalize_bcp47_tag` writes only ASCII alphanumeric and `'-'` bytes into `tag_buf[..norm_len]`.
    let lower_tag: &str = unsafe { from_utf8_unchecked(&tag_buf[..norm_len]) };
    match_locale_tag(lower_tag, primary_len, script_end, locales)
        .map(|(idx, _, _): (usize, AcceptLanguageMatchSource, u8)| idx)
}

/// Extracts the value of cookie `name` from a raw `Cookie` header using SIMD `;` / `=` scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` header value.
/// - `&str` - Target cookie name.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed cookie value if present.
pub(crate) fn extract_cookie_value<'a>(cookie_header: &'a str, name: &str) -> Option<&'a str> {
    let mut remaining: &'a str = cookie_header;
    while !remaining.is_empty() {
        let bytes: &[u8] = remaining.as_bytes();
        let semi_at: usize = find_either_byte_simd(bytes, b';', b';').unwrap_or(bytes.len());
        let pair: &'a str = remaining[..semi_at].trim();
        remaining = if semi_at < bytes.len() {
            &remaining[semi_at + 1..]
        } else {
            ""
        };
        if pair.is_empty() {
            continue;
        }
        let pbytes: &[u8] = pair.as_bytes();
        let Some(eq_idx) = find_either_byte_simd(pbytes, b'=', b'=') else {
            continue;
        };
        let key: &str = pair[..eq_idx].trim();
        if key == name {
            return Some(pair[eq_idx + 1..].trim());
        }
    }
    None
}

/// Extracts the raw query string slice from `ctx` (`original_target` if available, else request query map fallback).
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<String>` - Raw query string without leading `?`, if any parameters are present.
pub(crate) fn extract_request_query_string(ctx: &Context) -> Option<String> {
    if let Some(target) = ctx.get_request_target() {
        let bytes: &[u8] = target.as_bytes();
        if let Some(q_idx) = find_either_byte_simd(bytes, b'?', b'?') {
            let query: &str = &target[q_idx + 1..];
            if !query.is_empty() {
                return Some(query.to_owned());
            }
        }
        return None;
    }
    let querys: &RequestHeaders = ctx.get_request().get_querys();
    if querys.is_empty() {
        return None;
    }
    let mut pairs: Vec<(&str, &str)> = Vec::new();
    for (key, vals) in querys {
        if vals.is_empty() {
            pairs.push((key.as_str(), ""));
        } else {
            for val in vals {
                pairs.push((key.as_str(), val.as_str()));
            }
        }
    }
    pairs.sort_unstable();
    let mut out: String = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(k);
        if !v.is_empty() {
            out.push('=');
            out.push_str(v);
        }
    }
    Some(out)
}

/// Extracts the first value for `param_name` from a raw query string using SIMD `&`/`=` scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw query string without leading `?`.
/// - `&str` - Target parameter key.
///
/// # Returns
///
/// - `Option<&'a str>` - Matched parameter value slice if present.
pub(crate) fn extract_query_param_value<'a>(query: &'a str, param_name: &str) -> Option<&'a str> {
    let mut remaining: &'a str = query;
    while !remaining.is_empty() {
        let bytes: &[u8] = remaining.as_bytes();
        let amp_at: usize = find_either_byte_simd(bytes, b'&', b'&').unwrap_or(bytes.len());
        let pair: &'a str = &remaining[..amp_at];
        remaining = if amp_at < bytes.len() {
            &remaining[amp_at + 1..]
        } else {
            ""
        };
        if pair.is_empty() {
            continue;
        }
        let pbytes: &[u8] = pair.as_bytes();
        let Some(eq_idx) = find_either_byte_simd(pbytes, b'=', b'=') else {
            continue;
        };
        if &pair[..eq_idx] == param_name {
            return Some(&pair[eq_idx + 1..]);
        }
    }
    None
}

/// Removes all occurrences of `strip_key` from `query` while preserving all other parameters in order.
///
/// # Arguments
///
/// - `&str` - Original raw query string without leading `?`.
/// - `&str` - Parameter name to remove.
///
/// # Returns
///
/// - `String` - Filtered query string (empty when no other parameters remain).
pub(crate) fn strip_query_param(query: &str, strip_key: &str) -> String {
    let mut out: String = String::with_capacity(query.len());
    let mut remaining: &str = query;
    while !remaining.is_empty() {
        let bytes: &[u8] = remaining.as_bytes();
        let amp_at: usize = find_either_byte_simd(bytes, b'&', b'&').unwrap_or(bytes.len());
        let pair: &str = &remaining[..amp_at];
        remaining = if amp_at < bytes.len() {
            &remaining[amp_at + 1..]
        } else {
            ""
        };
        if pair.is_empty() {
            continue;
        }
        let pbytes: &[u8] = pair.as_bytes();
        let key: &str = match find_either_byte_simd(pbytes, b'=', b'=') {
            Some(eq_idx) => &pair[..eq_idx],
            None => pair,
        };
        if key == strip_key {
            continue;
        }
        if !out.is_empty() {
            out.push('&');
        }
        out.push_str(pair);
    }
    out
}

/// Checks whether a request path matches an excluded segment-bounded prefix or static file extension.
///
/// Uses 256-bit first-byte and last-byte prefilter bitmasks for `O(1)` fast rejection.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&CompiledExclusionTable` - Compiled exclusion rules and prefilter masks.
///
/// # Returns
///
/// - `bool` - `true` when the path must bypass language redirect.
pub(crate) fn is_path_excluded(path: &str, exclusions: &CompiledExclusionTable) -> bool {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if path == ROOT_PATH && exclusions.has_root_path {
        return true;
    }
    if bytes.len() >= 2 && bytes[0] == b'/' {
        let first_after_slash: u8 = bytes[1].to_ascii_lowercase();
        if mask_contains(&exclusions.path_first_byte_mask, first_after_slash) {
            for prefix in exclusions.paths.iter() {
                let plen: usize = prefix.len();
                if bytes.len() >= plen
                    && bytes[..plen].eq_ignore_ascii_case(prefix.as_bytes())
                    && (bytes.len() == plen || bytes[plen] == b'/')
                {
                    return true;
                }
            }
        }
    }
    let last_lower: u8 = bytes[bytes.len() - 1].to_ascii_lowercase();
    if mask_contains(&exclusions.ext_last_byte_mask, last_lower) {
        for ext in exclusions.extensions.iter() {
            let elen: usize = ext.len();
            if bytes.len() > elen
                && bytes[bytes.len() - elen..].eq_ignore_ascii_case(ext.as_bytes())
            {
                return true;
            }
        }
    }
    false
}

/// Checks whether a `User-Agent` header matches any configured bot or crawler substring.
///
/// # Arguments
///
/// - `&str` - Raw `User-Agent` header value.
/// - `&[String]` - Lowercase bot/crawler substrings.
///
/// # Returns
///
/// - `bool` - `true` when a bot token matched.
pub(crate) fn is_bot_user_agent(user_agent: &str, bot_tokens: &[String]) -> bool {
    let ua_bytes: &[u8] = user_agent.as_bytes();
    for token in bot_tokens {
        if contains_ascii_ci_simd(ua_bytes, token.as_bytes()) {
            return true;
        }
    }
    false
}

/// Detects whether `path` already starts with a supported locale prefix (`/<slug>` or `/<slug>/...`).
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&[CompiledLocaleEntry]` - Compiled supported locales.
/// - `&[u64; 4]` - 256-bit prefilter mask of locale first bytes.
///
/// # Returns
///
/// - `Option<usize>` - Matched supported locale index when already localized.
pub(crate) fn detect_path_prefix_locale(
    path: &str,
    locales: &[CompiledLocaleEntry],
    first_byte_mask: &[u64; 4],
) -> Option<usize> {
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < 3 || bytes[0] != b'/' {
        return None;
    }
    let first_lower: u8 = bytes[1].to_ascii_lowercase();
    if !mask_contains(first_byte_mask, first_lower) {
        return None;
    }
    let rest: &[u8] = &bytes[1..];
    let seg_end: usize = find_either_byte_simd(rest, b'/', b'/').unwrap_or(rest.len());
    let first_seg: &[u8] = &rest[..seg_end];
    for (idx, entry) in locales.iter().enumerate() {
        if first_seg.len() == entry.lower.len()
            && first_seg.eq_ignore_ascii_case(entry.lower.as_bytes())
        {
            return Some(idx);
        }
    }
    None
}

/// Detects whether `host` already carries a supported locale subdomain (`<slug>.<base_domain>`).
///
/// # Arguments
///
/// - `&str` - Request `Host` header value (with optional `:port`).
/// - `&str` - Configured lowercase base domain.
/// - `&[CompiledLocaleEntry]` - Compiled supported locales.
/// - `&[u64; 4]` - 256-bit prefilter mask of locale first bytes.
///
/// # Returns
///
/// - `Option<usize>` - Matched supported locale index when already localized.
pub(crate) fn detect_subdomain_locale(
    host: &str,
    base_domain: &str,
    locales: &[CompiledLocaleEntry],
    first_byte_mask: &[u64; 4],
) -> Option<usize> {
    let host_bytes: &[u8] = host.as_bytes();
    let host_no_port: &str = match find_either_byte_simd(host_bytes, b':', b':') {
        Some(colon) => &host[..colon],
        None => host,
    };
    let expected_suffix_len: usize = base_domain.len() + 1;
    if host_no_port.len() <= expected_suffix_len {
        return None;
    }
    let label_len: usize = host_no_port.len() - expected_suffix_len;
    let hbytes: &[u8] = host_no_port.as_bytes();
    if hbytes[label_len] != b'.'
        || !hbytes[label_len + 1..].eq_ignore_ascii_case(base_domain.as_bytes())
    {
        return None;
    }
    let label: &[u8] = &hbytes[..label_len];
    let first_lower: u8 = label[0].to_ascii_lowercase();
    if !mask_contains(first_byte_mask, first_lower) {
        return None;
    }
    for (idx, entry) in locales.iter().enumerate() {
        if label.len() == entry.lower.len() && label.eq_ignore_ascii_case(entry.lower.as_bytes()) {
            return Some(idx);
        }
    }
    None
}

/// Strips the currently active locale path prefix from `path` when switching locales via explicit query override.
///
/// # Arguments
///
/// - `&'a str` - Incoming request path (e.g. `"/en/docs"` or `"/en"`).
/// - `Option<usize>` - Currently matched localized index if already localized.
/// - `&[CompiledLocaleEntry]` - Compiled supported locales.
/// - `AcceptLanguageRoutingStrategy` - Active routing strategy.
///
/// # Returns
///
/// - `&'a str` - Path without the previous locale prefix (falling back to `"/"` for bare `/<slug>`).
pub(crate) fn strip_current_locale_prefix<'a>(
    path: &'a str,
    already_localized_idx: Option<usize>,
    locales: &[CompiledLocaleEntry],
    strategy: AcceptLanguageRoutingStrategy,
) -> &'a str {
    if strategy != AcceptLanguageRoutingStrategy::PathPrefix {
        return path;
    }
    let Some(idx) = already_localized_idx else {
        return path;
    };
    let prefix_len: usize = 1 + locales[idx].lower.len();
    if path.len() <= prefix_len {
        ROOT_PATH
    } else {
        &path[prefix_len..]
    }
}

/// Constructs a safe localized redirect target URL for either `PathPrefix` or `Subdomain` strategy.
///
/// Preserves the request path and optional query string (stripping the explicit override parameter
/// when configured), and rejects any result containing ASCII control/CRLF bytes.
///
/// # Arguments
///
/// - `&AcceptLanguageRedirectEngineInner` - Compiled engine configuration.
/// - `&CompiledLocaleEntry` - Target negotiated locale entry.
/// - `&str` - Original request path.
/// - `Option<&str>` - Original raw query string without leading `?`.
/// - `bool` - Whether the locale originated from the explicit query override parameter.
///
/// # Returns
///
/// - `Option<String>` - Safe `Location` header value, or `None` if control bytes were detected.
pub(crate) fn build_redirect_location(
    inner: &AcceptLanguageRedirectEngineInner,
    target_locale: &CompiledLocaleEntry,
    path: &str,
    raw_query: Option<&str>,
    strip_query_override: bool,
) -> Option<String> {
    let normalized_path: &str = if path.is_empty() || !path.starts_with('/') {
        ROOT_PATH
    } else {
        path
    };
    let mut location: String = match inner.strategy {
        AcceptLanguageRoutingStrategy::PathPrefix => {
            let mut buf: String =
                String::with_capacity(1 + target_locale.lower.len() + normalized_path.len() + 16);
            buf.push('/');
            buf.push_str(&target_locale.lower);
            if normalized_path == ROOT_PATH {
                buf.push('/');
            } else {
                buf.push_str(normalized_path);
            }
            buf
        }
        AcceptLanguageRoutingStrategy::Subdomain => {
            let mut buf: String = String::with_capacity(
                inner.subdomain_scheme.len()
                    + SCHEME_SEPARATOR.len()
                    + target_locale.lower.len()
                    + 1
                    + inner.subdomain_base_domain.len()
                    + normalized_path.len()
                    + 16,
            );
            buf.push_str(&inner.subdomain_scheme);
            buf.push_str(SCHEME_SEPARATOR);
            buf.push_str(&target_locale.lower);
            buf.push('.');
            buf.push_str(&inner.subdomain_base_domain);
            buf.push_str(normalized_path);
            buf
        }
    };
    if inner.preserve_query_string
        && let Some(query) = raw_query
    {
        if strip_query_override {
            let cleaned: String = strip_query_param(query, &inner.query_param);
            if !cleaned.is_empty() {
                location.push('?');
                location.push_str(&cleaned);
            }
        } else {
            location.push('?');
            location.push_str(query);
        }
    }
    if contains_ctl_or_crlf_simd(location.as_bytes()) {
        return None;
    }
    Some(location)
}

/// Formats a `Set-Cookie` preference header value for the negotiated locale.
///
/// # Arguments
///
/// - `&str` - Validated cookie name.
/// - `&str` - Canonical negotiated BCP 47 locale tag.
/// - `u64` - `Max-Age` duration in seconds.
/// - `bool` - Whether to append `; Secure`.
///
/// # Returns
///
/// - `String` - Formatted `Set-Cookie` header value.
pub(crate) fn build_locale_set_cookie(
    cookie_name: &str,
    locale: &str,
    max_age_secs: u64,
    secure: bool,
) -> String {
    let mut out: String = String::with_capacity(cookie_name.len() + locale.len() + 64);
    out.push_str(cookie_name);
    out.push('=');
    out.push_str(locale);
    out.push_str(COOKIE_PATH_MAX_AGE);
    out.push_str(&max_age_secs.to_string());
    out.push_str(COOKIE_SAMESITE_LAX);
    if secure {
        out.push_str(COOKIE_SECURE_ATTR);
    }
    out
}

/// Returns the pre-frozen HTTP/1.1 redirect status line prefix for `status`.
///
/// # Arguments
///
/// - `AcceptLanguageRedirectStatus` - Configured redirect status variant.
///
/// # Returns
///
/// - `&'static [u8]` - Frozen status line plus `Location: ` prefix bytes.
#[inline(always)]
pub(crate) fn frozen_h11_redirect_prefix(status: AcceptLanguageRedirectStatus) -> &'static [u8] {
    match status {
        AcceptLanguageRedirectStatus::MovedPermanently => FROZEN_H11_301_LINE,
        AcceptLanguageRedirectStatus::Found => FROZEN_H11_302_LINE,
        AcceptLanguageRedirectStatus::TemporaryRedirect => FROZEN_H11_307_LINE,
        AcceptLanguageRedirectStatus::PermanentRedirect => FROZEN_H11_308_LINE,
    }
}

/// Builds a complete HTTP/1.1 redirect wire frame (identical for `GET` and `HEAD` with `Content-Length: 0`).
///
/// # Arguments
///
/// - `&AcceptLanguageRedirectEngineInner` - Compiled engine configuration.
/// - `&PendingRedirectPayload` - Target location, locale, and cookie persistence flag.
/// - `bool` - Whether the active HTTP/1.1 connection allows keep-alive.
///
/// # Returns
///
/// - `Vec<u8>` - Complete serialized HTTP/1.1 redirect wire frame.
pub(crate) fn build_h11_redirect_wire(
    inner: &AcceptLanguageRedirectEngineInner,
    pending: &PendingRedirectPayload,
    keep_alive: bool,
) -> Vec<u8> {
    let prefix: &[u8] = frozen_h11_redirect_prefix(inner.redirect_status);
    let vary_val: &str = if inner.enable_cookie_override {
        VARY_ACCEPT_LANG_AND_COOKIE
    } else {
        VARY_TOKEN_ACCEPT_LANGUAGE
    };
    let cookie_val: Option<String> = if pending.persist_cookie {
        Some(build_locale_set_cookie(
            &inner.cookie_name,
            &pending.locale,
            inner.cookie_max_age_secs,
            inner.cookie_secure,
        ))
    } else {
        None
    };
    let tail: &[u8] = if keep_alive {
        WIRE_REDIRECT_KEEP_ALIVE_TAIL
    } else {
        WIRE_REDIRECT_CLOSE_TAIL
    };
    let mut wire: Vec<u8> = Vec::with_capacity(
        prefix.len()
            + pending.location.len()
            + 128
            + cookie_val.as_ref().map_or(0, String::len)
            + tail.len(),
    );
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(pending.location.as_bytes());
    if inner.emit_vary {
        wire.extend_from_slice(WIRE_VARY_PREFIX);
        wire.extend_from_slice(vary_val.as_bytes());
    }
    if inner.emit_content_language {
        wire.extend_from_slice(WIRE_CONTENT_LANGUAGE_PREFIX);
        wire.extend_from_slice(pending.locale.as_bytes());
    }
    if inner.emit_diagnostic_header {
        wire.extend_from_slice(WIRE_NEGOTIATED_LANG_PREFIX);
        wire.extend_from_slice(pending.locale.as_bytes());
    }
    if let Some(cookie) = cookie_val {
        wire.extend_from_slice(WIRE_SET_COOKIE_PREFIX);
        wire.extend_from_slice(cookie.as_bytes());
    }
    wire.extend_from_slice(tail);
    wire
}

/// Merges `tokens` into the response `Vary` header case-insensitively without duplicates or mutating `Vary: *`.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&[&str]` - Canonical `Vary` tokens to merge.
pub(crate) fn merge_vary_tokens(response: &mut Response, tokens: &[&str]) {
    let mut existing_val: Option<String> = None;
    let headers: &ResponseHeaders = response.get_headers();
    for (name, vals) in headers {
        if name.eq_ignore_ascii_case(HEADER_VARY_LOWER)
            && let Some(first) = vals.front()
        {
            existing_val = Some(first.clone());
            break;
        }
    }
    let Some(current) = existing_val else {
        let joined: String = tokens.join(", ");
        let _: &mut Response = response.set_header(VARY, joined);
        return;
    };
    let mut merged: String = current.trim().to_owned();
    if merged == "*" {
        return;
    }
    for &token in tokens {
        let mut present: bool = false;
        let mut scan: &str = merged.as_str();
        while !scan.is_empty() {
            let bytes: &[u8] = scan.as_bytes();
            let comma: usize = find_either_byte_simd(bytes, b',', b',').unwrap_or(bytes.len());
            let item: &str = scan[..comma].trim();
            scan = if comma < bytes.len() {
                &scan[comma + 1..]
            } else {
                ""
            };
            if item.eq_ignore_ascii_case(token) {
                present = true;
                break;
            }
        }
        if !present {
            if !merged.is_empty() {
                merged.push_str(", ");
            }
            merged.push_str(token);
        }
    }
    let _: &mut Response = response.set_header(VARY, merged);
}

/// Finds the first header value matching `target_lower` case-insensitively from a [`Request`].
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercase header name to look up.
///
/// # Returns
///
/// - `Option<&'a str>` - First header value slice if present.
#[inline(always)]
pub(crate) fn request_header_first<'a>(
    request: &'a Request,
    target_lower: &str,
) -> Option<&'a str> {
    let headers: &RequestHeaders = request.get_headers();
    if let Some(vals) = headers.get(target_lower)
        && let Some(first) = vals.front()
    {
        return Some(first.as_str());
    }
    for (name, vals) in headers {
        if name.len() == target_lower.len()
            && name.eq_ignore_ascii_case(target_lower)
            && let Some(first) = vals.front()
        {
            return Some(first.as_str());
        }
    }
    None
}

/// Reports whether a candidate RFC 9110 token name (cookie or query param) is valid and non-empty.
///
/// # Arguments
///
/// - `&str` - Candidate identifier.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and composed of `[A-Za-z0-9_.-]`.
pub(crate) fn is_valid_token_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Reports whether a candidate subdomain base domain is syntactically valid (e.g. `example.com`).
///
/// # Arguments
///
/// - `&str` - Candidate base domain string.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, contains at least one `.`, and has valid hostname bytes.
pub(crate) fn is_valid_base_domain(domain: &str) -> bool {
    let trimmed: &str = domain.trim();
    if trimmed.is_empty()
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || !trimmed.contains('.')
    {
        return false;
    }
    trimmed
        .bytes()
        .all(|b: u8| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// Stores `summary` under [`ACCEPT_LANGUAGE_REDIRECT_ATTR`], reusing the existing keep-alive attribute slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `AcceptLanguageRedirectSummary` - Summary value to stash.
#[inline(always)]
pub(crate) fn stash_summary_reusing_slot(
    ctx: &mut Context,
    summary: AcceptLanguageRedirectSummary,
) {
    let _: &mut Context = ctx.set_attribute(ACCEPT_LANGUAGE_REDIRECT_ATTR, summary);
}

/// Validates and compiles an [`AcceptLanguageRedirectConfig`] into an immutable [`AcceptLanguageRedirectEngineInner`].
///
/// # Arguments
///
/// - `AcceptLanguageRedirectConfig` - Declarative configuration.
///
/// # Returns
///
/// - `Result<AcceptLanguageRedirectEngineInner, AcceptLanguageRedirectError>` - Compiled engine state or validation error.
pub(crate) fn compile_engine_inner(
    config: AcceptLanguageRedirectConfig,
) -> Result<AcceptLanguageRedirectEngineInner, AcceptLanguageRedirectError> {
    if config.supported_locales.is_empty() {
        return Err(AcceptLanguageRedirectError::EmptySupportedLocales);
    }
    let mut locales: Vec<CompiledLocaleEntry> = Vec::with_capacity(config.supported_locales.len());
    let mut locale_first_byte_mask: [u64; 4] = [0u64; 4];
    let mut tag_buf: [u8; MAX_BCP47_TAG_LEN] = [0u8; MAX_BCP47_TAG_LEN];
    for raw in &config.supported_locales {
        let Some((norm_len, primary_len, script_end)) = normalize_bcp47_tag(raw, &mut tag_buf)
        else {
            return Err(AcceptLanguageRedirectError::InvalidLocaleTag(raw.clone()));
        };
        // SAFETY: `normalize_bcp47_tag` writes only ASCII alphanumeric and `'-'` bytes into `tag_buf[..norm_len]`.
        let lower: String = unsafe { from_utf8_unchecked(&tag_buf[..norm_len]) }.to_owned();
        if locales
            .iter()
            .any(|existing: &CompiledLocaleEntry| existing.lower == lower)
        {
            return Err(AcceptLanguageRedirectError::DuplicateLocaleTag(raw.clone()));
        }
        set_mask_bit(&mut locale_first_byte_mask, lower.as_bytes()[0]);
        let primary: String = lower[..primary_len].to_owned();
        let primary_script: Option<String> = script_end.map(|end: usize| lower[..end].to_owned());
        locales.push(CompiledLocaleEntry {
            canonical: raw.trim().to_owned(),
            lower,
            primary,
            primary_script,
        });
    }
    let Some((def_len, _, _)) = normalize_bcp47_tag(&config.default_locale, &mut tag_buf) else {
        return Err(AcceptLanguageRedirectError::InvalidLocaleTag(
            config.default_locale.clone(),
        ));
    };
    // SAFETY: `normalize_bcp47_tag` writes only ASCII alphanumeric and `'-'` bytes into `tag_buf[..def_len]`.
    let def_lower: &str = unsafe { from_utf8_unchecked(&tag_buf[..def_len]) };
    let Some(default_idx) = locales
        .iter()
        .position(|entry: &CompiledLocaleEntry| entry.lower == def_lower)
    else {
        return Err(AcceptLanguageRedirectError::DefaultLocaleNotSupported(
            config.default_locale.clone(),
        ));
    };
    let subdomain_base_domain: String = config.subdomain_base_domain.trim().to_ascii_lowercase();
    if config.strategy == AcceptLanguageRoutingStrategy::Subdomain
        && !is_valid_base_domain(&subdomain_base_domain)
    {
        return Err(AcceptLanguageRedirectError::InvalidSubdomainBaseDomain(
            config.subdomain_base_domain.clone(),
        ));
    }
    if (config.enable_cookie_override || config.persist_cookie)
        && !is_valid_token_name(&config.cookie_name)
    {
        return Err(AcceptLanguageRedirectError::InvalidCookieName(
            config.cookie_name.clone(),
        ));
    }
    if config.enable_query_override && !is_valid_token_name(&config.query_param) {
        return Err(AcceptLanguageRedirectError::InvalidQueryParamName(
            config.query_param.clone(),
        ));
    }
    let mut paths: Vec<String> = Vec::with_capacity(config.excluded_paths.len());
    let mut path_first_byte_mask: [u64; 4] = [0u64; 4];
    let mut has_root_path: bool = false;
    for raw_path in &config.excluded_paths {
        let trimmed: &str = raw_path.trim();
        if trimmed.is_empty() || !trimmed.starts_with('/') {
            return Err(AcceptLanguageRedirectError::InvalidExcludedPath(
                raw_path.clone(),
            ));
        }
        let normalized: String = if trimmed.len() > 1 {
            trimmed.trim_end_matches('/').to_ascii_lowercase()
        } else {
            ROOT_PATH.to_owned()
        };
        if normalized == ROOT_PATH {
            has_root_path = true;
        } else {
            set_mask_bit(&mut path_first_byte_mask, normalized.as_bytes()[1]);
            paths.push(normalized);
        }
    }
    let mut extensions: Vec<String> = Vec::with_capacity(config.excluded_extensions.len());
    let mut ext_last_byte_mask: [u64; 4] = [0u64; 4];
    for raw_ext in &config.excluded_extensions {
        let trimmed: &str = raw_ext.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lowered: String = if trimmed.starts_with('.') {
            trimmed.to_ascii_lowercase()
        } else {
            let mut with_dot: String = String::with_capacity(trimmed.len() + 1);
            with_dot.push('.');
            with_dot.push_str(&trimmed.to_ascii_lowercase());
            with_dot
        };
        let last_byte: u8 = lowered.as_bytes()[lowered.len() - 1];
        set_mask_bit(&mut ext_last_byte_mask, last_byte);
        extensions.push(lowered);
    }
    let mut bot_tokens: Vec<String> = Vec::with_capacity(config.bot_tokens.len());
    for raw_bot in &config.bot_tokens {
        let trimmed: &str = raw_bot.trim();
        if !trimmed.is_empty() {
            bot_tokens.push(trimmed.to_ascii_lowercase());
        }
    }
    let subdomain_scheme: String = if config.subdomain_scheme.trim().is_empty() {
        DEFAULT_HTTPS_SCHEME.to_owned()
    } else {
        config.subdomain_scheme.trim().to_ascii_lowercase()
    };
    Ok(AcceptLanguageRedirectEngineInner {
        enabled: config.enabled,
        mode: config.mode,
        strategy: config.strategy,
        redirect_status: config.redirect_status,
        locales: locales.into_boxed_slice(),
        locale_first_byte_mask,
        default_idx,
        subdomain_base_domain,
        subdomain_scheme,
        cookie_name: config.cookie_name,
        enable_cookie_override: config.enable_cookie_override,
        persist_cookie: config.persist_cookie,
        cookie_max_age_secs: config.cookie_max_age_secs,
        cookie_secure: config.cookie_secure,
        query_param: config.query_param,
        enable_query_override: config.enable_query_override,
        strip_override_query_param: config.strip_override_query_param,
        preserve_query_string: config.preserve_query_string,
        only_safe_methods: config.only_safe_methods,
        skip_bots: config.skip_bots,
        exclusions: CompiledExclusionTable {
            paths: paths.into_boxed_slice(),
            path_first_byte_mask,
            has_root_path,
            extensions: extensions.into_boxed_slice(),
            ext_last_byte_mask,
            bot_tokens: bot_tokens.into_boxed_slice(),
        },
        emit_vary: config.emit_vary,
        emit_content_language: config.emit_content_language,
        emit_diagnostic_header: config.emit_diagnostic_header,
        telemetry: from_fn(|_: usize| AcceptLanguageRedirectTelemetryStripe::default()),
    })
}
