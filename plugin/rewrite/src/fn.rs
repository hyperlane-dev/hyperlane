use super::*;

/// Reports whether `bytes` contains only RFC 9110 valid HTTP header field-value bytes using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is valid on an HTTP/1.1 header value wire line.
#[inline]
pub(crate) fn is_valid_wire_header_value_bytes(bytes: &[u8]) -> bool {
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
                    return false;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vtab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad) == 0;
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
                    return false;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let is_low: __m128i =
                _mm_andnot_si128(_mm_cmplt_epi8(tail, vzero), _mm_cmplt_epi8(tail, vspace));
            let bad_low: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(tail, vtab), is_low);
            let is_del: __m128i = _mm_cmpeq_epi8(tail, vdel);
            return _mm_movemask_epi8(_mm_or_si128(bad_low, is_del)) == 0;
        }
    }
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word: u64 = u64::from_ne_bytes(*chunk);
        let mut mask: u64 = word & SWAR_HI_BITS;
        mask |= word.wrapping_sub(SWAR_SPACES) & SWAR_HI_BITS;
        mask |= word.wrapping_add(SWAR_LO_BITS) & SWAR_HI_BITS;
        if mask != 0 {
            for &byte in chunk {
                if !HTTP_HEADER_VALUE_VALID_LUT[byte as usize] {
                    return false;
                }
            }
        }
    }
    for &byte in rem {
        if !HTTP_HEADER_VALUE_VALID_LUT[byte as usize] {
            return false;
        }
    }
    true
}

/// Reports whether `value` contains forbidden HTTP header CR, LF, or NUL bytes using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&str` - Candidate header or redirect target string.
///
/// # Returns
///
/// - `bool` - `true` when CR (`\r`), LF (`\n`), or NUL (`\0`) is present.
#[inline]
pub(crate) fn has_unsafe_header_chars(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vnul: uint8x16_t = vdupq_n_u8(BYTE_NUL);
            let vlf: uint8x16_t = vdupq_n_u8(BYTE_LF);
            let vcr: uint8x16_t = vdupq_n_u8(BYTE_CR);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vnul), vceqq_u8(chunk, vlf)),
                    vceqq_u8(chunk, vcr),
                );
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(
                vorrq_u8(vceqq_u8(tail, vnul), vceqq_u8(tail, vlf)),
                vceqq_u8(tail, vcr),
            );
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vnul: __m128i = _mm_set1_epi8(BYTE_NUL as i8);
            let vlf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
            let vcr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vnul), _mm_cmpeq_epi8(chunk, vlf)),
                    _mm_cmpeq_epi8(chunk, vcr),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let bad: __m128i = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(tail, vnul), _mm_cmpeq_epi8(tail, vlf)),
                _mm_cmpeq_epi8(tail, vcr),
            );
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word: u64 = u64::from_ne_bytes(*chunk);
        let z0: u64 = word.wrapping_sub(SWAR_LO_BITS) & !word;
        let xlf: u64 = word ^ SWAR_LF_MASK;
        let zlf: u64 = xlf.wrapping_sub(SWAR_LO_BITS) & !xlf;
        let xcr: u64 = word ^ SWAR_CR_MASK;
        let zcr: u64 = xcr.wrapping_sub(SWAR_LO_BITS) & !xcr;
        let mut mask: u64 = z0;
        mask |= zlf;
        mask |= zcr;
        if (mask & SWAR_HI_BITS) != 0 {
            return true;
        }
    }
    for &b in rem {
        if b == BYTE_CR || b == BYTE_LF || b == BYTE_NUL {
            return true;
        }
    }
    false
}

/// Reports whether `text` contains no regular-expression metacharacters.
///
/// # Arguments
///
/// - `&str` - Candidate literal slice extracted from a regex pattern.
///
/// # Returns
///
/// - `bool` - `true` when `text` matches only itself as a literal byte sequence.
#[inline]
pub(crate) fn is_plain_regex_literal(text: &str) -> bool {
    !text.bytes().any(|b: u8| REGEX_META_LUT[b as usize])
}

/// Attempts to classify a regex rewrite rule into a regex-free literal or single-capture matcher.
///
/// # Arguments
///
/// - `&str` - Source regex pattern.
/// - `&str` - Replacement template.
///
/// # Returns
///
/// - `Option<CompiledRegexMatcher>` - Fast matcher when semantically identical to `regex::Regex::replace`.
pub(crate) fn try_compile_fast_regex(
    pattern: &str,
    replacement: &str,
) -> Option<CompiledRegexMatcher> {
    let inner: &str = pattern.strip_prefix('^')?.strip_suffix('$')?;
    if is_plain_regex_literal(inner) && !replacement.as_bytes().contains(&BYTE_DOLLAR) {
        return Some(CompiledRegexMatcher::ExactLiteral {
            needle: inner.to_owned(),
            replacement: replacement.to_owned(),
        });
    }
    let open: usize = inner.find('(')?;
    let close: usize = inner[open..].find(')')? + open;
    let prefix: &str = &inner[..open];
    let group: &str = &inner[open..=close];
    let suffix: &str = &inner[close + 1..];
    if !is_plain_regex_literal(prefix) || !is_plain_regex_literal(suffix) {
        return None;
    }
    let kind: CaptureKind = match group {
        CAP_PAT_DIGITS_RANGE => CaptureKind::Digits,
        CAP_PAT_NON_SLASH => CaptureKind::NonSlash,
        CAP_PAT_NON_EMPTY => CaptureKind::NonEmpty,
        CAP_PAT_ANY => CaptureKind::Any,
        _ => return None,
    };
    let (repl_prefix, repl_suffix): (&str, &str) =
        if let Some((before, after)) = replacement.split_once(REPL_CAP_1_BRACED) {
            (before, after)
        } else if let Some((before, after)) = replacement.split_once(REPL_CAP_1) {
            if after
                .as_bytes()
                .first()
                .is_some_and(|b: &u8| b.is_ascii_alphanumeric() || *b == BYTE_UNDERSCORE)
            {
                return None;
            }
            (before, after)
        } else {
            return None;
        };
    if repl_prefix.as_bytes().contains(&BYTE_DOLLAR)
        || repl_suffix.as_bytes().contains(&BYTE_DOLLAR)
    {
        return None;
    }
    Some(CompiledRegexMatcher::PrefixSuffixCapture {
        prefix: prefix.to_owned(),
        suffix: suffix.to_owned(),
        kind,
        repl_prefix: repl_prefix.to_owned(),
        repl_suffix: repl_suffix.to_owned(),
    })
}

/// Validates a captured byte slice against `kind` with exact `regex` semantics.
///
/// # Arguments
///
/// - `&str` - Captured slice between literal prefix and suffix.
/// - `CaptureKind` - Expected capture class.
///
/// # Returns
///
/// - `bool` - `true` when `captured` satisfies the capture rule.
#[inline]
pub(crate) fn matches_capture_kind(captured: &str, kind: CaptureKind) -> bool {
    let bytes: &[u8] = captured.as_bytes();
    match kind {
        CaptureKind::Any => !bytes.contains(&BYTE_LF),
        CaptureKind::NonEmpty => !bytes.is_empty() && !bytes.contains(&BYTE_LF),
        CaptureKind::NonSlash => !bytes.is_empty() && !bytes.contains(&BYTE_SLASH),
        CaptureKind::Digits => !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit),
    }
}

/// Evaluates a [`CompiledRegexMatcher`] against `path`, returning `Some(replaced)` on match.
///
/// # Arguments
///
/// - `&CompiledRegexMatcher` - Precompiled matcher.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `Option<String>` - Replaced path/location if matched, or `None`.
#[inline]
pub(crate) fn match_compiled_regex(matcher: &CompiledRegexMatcher, path: &str) -> Option<String> {
    match matcher {
        CompiledRegexMatcher::ExactLiteral {
            needle,
            replacement,
        } => {
            if path == needle.as_str() {
                Some(replacement.clone())
            } else {
                None
            }
        }
        CompiledRegexMatcher::PrefixSuffixCapture {
            prefix,
            suffix,
            kind,
            repl_prefix,
            repl_suffix,
        } => {
            if path.len() < prefix.len() + suffix.len() {
                return None;
            }
            let after_prefix: &str = path.strip_prefix(prefix.as_str())?;
            let captured: &str = after_prefix.strip_suffix(suffix.as_str())?;
            if !matches_capture_kind(captured, *kind) {
                return None;
            }
            let mut out: String =
                String::with_capacity(repl_prefix.len() + captured.len() + repl_suffix.len());
            out.push_str(repl_prefix);
            out.push_str(captured);
            out.push_str(repl_suffix);
            Some(out)
        }
        CompiledRegexMatcher::General {
            regex,
            replacement,
            has_expand,
        } => {
            let replaced: Cow<'_, str> = if *has_expand {
                regex.replace(path, replacement.as_str())
            } else {
                regex.replace(path, NoExpand(replacement.as_str()))
            };
            match replaced {
                Cow::Owned(s) => Some(s),
                Cow::Borrowed(_) => None,
            }
        }
    }
}

/// Computes a 256-bit mixed prefilter bit index for a `/`-anchored path (`len >= min_len >= 2`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes.
/// - `usize` - Minimum length across guarded entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Reports whether `path` passes a 256-bit mixed prefilter mask with optional short-entry bypass.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u64; 4]` - 256-bit mixed prefilter mask.
/// - `usize` - Minimum length across entries encoded in `mask`.
/// - `bool` - Whether a short (`< 2` bytes or non-`/`-anchored) rule exists.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match a rule.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_may_match(
    path: &[u8],
    mask: &[u64; 4],
    min_len: usize,
    has_short: bool,
) -> bool {
    if has_short {
        return true;
    }
    if path.len() < min_len {
        return false;
    }
    let bit: usize = path_mix_bit(path, min_len);
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Looks up a canonical lowercased request header value using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value slice if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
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

/// Detects whether the incoming request arrived over HTTPS using `X-Forwarded-Proto` or RFC 7239 `Forwarded`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers.
/// - `bool` - Whether forwarding headers are trusted.
///
/// # Returns
///
/// - `bool` - `true` when the request scheme is `https`.
#[inline]
pub(crate) fn is_request_https(headers: &RequestHeaders, trust_forwarded_proto: bool) -> bool {
    if !trust_forwarded_proto {
        return false;
    }
    if let Some(proto) = find_header_back_ref(headers, X_FORWARDED_PROTO) {
        let first: &str = proto.split(',').next().unwrap_or(proto).trim();
        return first.eq_ignore_ascii_case(SCHEME_HTTPS);
    }
    if let Some(fwd) = find_header_back_ref(headers, FORWARDED) {
        for element in fwd.split(',') {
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

/// Compares incoming `Host` header against lowercased canonical host (ignoring default `:80`/`:443` suffix).
///
/// # Arguments
///
/// - `&str` - Incoming `Host` header value.
/// - `&str` - Lowercased canonical host.
///
/// # Returns
///
/// - `bool` - `true` when incoming host matches canonical host.
#[inline]
pub(crate) fn host_matches_canonical(raw_host: &str, canonical_lower: &str) -> bool {
    let trimmed: &str = raw_host.trim();
    if trimmed.eq_ignore_ascii_case(canonical_lower) {
        return true;
    }
    let stripped: &str = trimmed
        .strip_suffix(DEFAULT_HTTP_PORT)
        .or_else(|| trimmed.strip_suffix(DEFAULT_HTTPS_PORT))
        .unwrap_or(trimmed);
    stripped.eq_ignore_ascii_case(canonical_lower)
}

/// Finds the index of the first consecutive `'/'` pair (`"//"`), or `bytes.len()` when clean, using 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate path byte slice (length `>= 2`).
///
/// # Returns
///
/// - `usize` - First index `i` where `bytes[i] == b'/' && bytes[i + 1] == b'/'`, or `bytes.len()`.
#[inline(always)]
pub(crate) fn find_first_dup_slash_simd(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        let mut prev_slash: bool = false;
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vslash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
            let vzero: uint8x16_t = vdupq_n_u8(0);
            while idx + 16 < len {
                if prev_slash && *ptr.add(idx) == BYTE_SLASH {
                    return idx - 1;
                }
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vslash);
                let shifted: uint8x16_t = vextq_u8::<1>(eq, vzero);
                let dup: uint8x16_t = vandq_u8(eq, shifted);
                if vmaxvq_u8(dup) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(dup), 4)),
                        0,
                    );
                    return idx + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                prev_slash = *ptr.add(idx + 15) == BYTE_SLASH;
                idx += 16;
            }
            if prev_slash && *ptr.add(idx) == BYTE_SLASH {
                return idx - 1;
            }
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let eq: uint8x16_t = vceqq_u8(tail, vslash);
            let shifted: uint8x16_t = vextq_u8::<1>(eq, vzero);
            let dup: uint8x16_t = vandq_u8(eq, shifted);
            if vmaxvq_u8(dup) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(dup), 4)),
                    0,
                );
                return tail_start + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            return len;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut idx: usize = 0;
        let mut prev_slash: bool = false;
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vslash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
            while idx + 16 < len {
                if prev_slash && *ptr.add(idx) == BYTE_SLASH {
                    return idx - 1;
                }
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let eq: __m128i = _mm_cmpeq_epi8(chunk, vslash);
                let shifted: __m128i = _mm_srli_si128::<1>(eq);
                let mask: i32 = _mm_movemask_epi8(_mm_and_si128(eq, shifted));
                if mask != 0 {
                    return idx + (mask.trailing_zeros() as usize);
                }
                prev_slash = *ptr.add(idx + 15) == BYTE_SLASH;
                idx += 16;
            }
            if prev_slash && *ptr.add(idx) == BYTE_SLASH {
                return idx - 1;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let eq: __m128i = _mm_cmpeq_epi8(tail, vslash);
            let shifted: __m128i = _mm_srli_si128::<1>(eq);
            let mask: i32 = _mm_movemask_epi8(_mm_and_si128(eq, shifted));
            if mask != 0 {
                return tail_start + (mask.trailing_zeros() as usize);
            }
            return len;
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: `len >= 8`, so both 8-byte unaligned loads stay within `0..len`.
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let x0: u64 = w0 ^ SWAR_SLASH_MASK;
        let eq0: u64 = x0.wrapping_sub(SWAR_LO_BITS) & !x0 & SWAR_HI_BITS;
        let dup0: u64 = eq0 & (eq0 >> 8);
        if dup0 != 0 {
            return (dup0.trailing_zeros() as usize) >> 3;
        }
        let tail_start: usize = len - 8;
        let w1: u64 = u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() });
        let x1: u64 = w1 ^ SWAR_SLASH_MASK;
        let eq1: u64 = x1.wrapping_sub(SWAR_LO_BITS) & !x1 & SWAR_HI_BITS;
        let dup1: u64 = eq1 & (eq1 >> 8);
        if dup1 != 0 {
            return tail_start + ((dup1.trailing_zeros() as usize) >> 3);
        }
        return len;
    }
    let mut j: usize = 0;
    while j + 1 < len {
        if bytes[j] == BYTE_SLASH && bytes[j + 1] == BYTE_SLASH {
            return j;
        }
        j += 1;
    }
    len
}

/// Collapses consecutive `'/'` bytes starting at known `first_dup` into a 256-byte stack buffer when possible.
///
/// # Arguments
///
/// - `&'a str` - Candidate request path containing `//` at `first_dup`.
/// - `usize` - Pre-scanned offset of the first consecutive `'/'` pair (`< path.len()`).
/// - `&'a mut [MaybeUninit<u8>; STACK_PATH_CAP]` - Stack scratch buffer for short paths.
///
/// # Returns
///
/// - `Cow<'a, str>` - Borrowed slice from `stack` when `path.len() <= STACK_PATH_CAP`, or heap `String`.
#[inline]
pub(crate) fn collapse_slashes_from_dup<'a>(
    path: &'a str,
    first_dup: usize,
    stack: &'a mut [MaybeUninit<u8>; STACK_PATH_CAP],
) -> Cow<'a, str> {
    let bytes: &[u8] = path.as_bytes();
    let len: usize = bytes.len();
    if len <= STACK_PATH_CAP {
        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut out_len: usize = first_dup + 1;
        // SAFETY: `first_dup + 1 <= len <= STACK_PATH_CAP`; UTF-8 validity is preserved when removing ASCII `'/'`.
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), dst, out_len);
            let mut prev_slash: bool = true;
            let mut i: usize = first_dup + 2;
            while i < len {
                let b: u8 = *bytes.get_unchecked(i);
                if b != BYTE_SLASH || !prev_slash {
                    dst.add(out_len).write(b);
                    out_len += 1;
                }
                prev_slash = b == BYTE_SLASH;
                i += 1;
            }
            return Cow::Borrowed(from_utf8_unchecked(from_raw_parts(
                dst.cast_const(),
                out_len,
            )));
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(len);
    out.extend_from_slice(&bytes[..=first_dup]);
    let mut prev_slash: bool = true;
    for &b in &bytes[first_dup + 2..] {
        if b == BYTE_SLASH && prev_slash {
            continue;
        }
        out.push(b);
        prev_slash = b == BYTE_SLASH;
    }
    // SAFETY: Removing duplicate ASCII `'/'` bytes from valid UTF-8 always produces valid UTF-8.
    Cow::Owned(unsafe { String::from_utf8_unchecked(out) })
}

/// Collapses consecutive `'/'` bytes into a single `'/'` using a 16-byte SIMD/SWAR clean-path scan.
///
/// # Arguments
///
/// - `&str` - Candidate request path.
///
/// # Returns
///
/// - `Cow<'_, str>` - Borrowed path when already clean, or newly collapsed path.
#[inline]
pub(crate) fn collapse_slashes(path: &str) -> Cow<'_, str> {
    let bytes: &[u8] = path.as_bytes();
    let len: usize = bytes.len();
    if len < 2 {
        return Cow::Borrowed(path);
    }
    let first_dup: usize = find_first_dup_slash_simd(bytes);
    if first_dup == len {
        return Cow::Borrowed(path);
    }
    let mut out: String = String::with_capacity(len);
    out.push_str(&path[..=first_dup]);
    let mut cursor: usize = first_dup + 2;
    while cursor < len {
        while cursor < len && bytes[cursor] == BYTE_SLASH {
            cursor += 1;
        }
        let seg_start: usize = cursor;
        while cursor < len && bytes[cursor] != BYTE_SLASH {
            cursor += 1;
        }
        if cursor > seg_start {
            out.push_str(&path[seg_start..cursor]);
        }
        if cursor < len {
            out.push('/');
            cursor += 1;
        }
    }
    Cow::Owned(out)
}

/// Applies [`TrailingSlashMode`] without allocating in `Strip` mode when borrowing the source path.
///
/// # Arguments
///
/// - `Cow<'a, str>` - Path after optional duplicate-slash collapsing.
/// - `TrailingSlashMode` - Desired trailing-slash policy.
///
/// # Returns
///
/// - `(Cow<'a, str>, bool)` - Normalized path and whether trailing-slash normalization modified it.
#[inline]
pub(crate) fn normalize_trailing_slash_borrowed<'a>(
    path: Cow<'a, str>,
    mode: TrailingSlashMode,
) -> (Cow<'a, str>, bool) {
    let raw: &str = path.as_ref();
    if raw.len() <= 1 {
        return (path, false);
    }
    match mode {
        TrailingSlashMode::Keep => (path, false),
        TrailingSlashMode::Strip => {
            if !raw.ends_with('/') {
                return (path, false);
            }
            match path {
                Cow::Borrowed(s) => (Cow::Borrowed(&s[..s.len() - 1]), true),
                Cow::Owned(mut s) => {
                    let _: Option<char> = s.pop();
                    (Cow::Owned(s), true)
                }
            }
        }
        TrailingSlashMode::Enforce => {
            if raw.ends_with('/') {
                return (path, false);
            }
            match path {
                Cow::Borrowed(s) => {
                    let mut out: String = String::with_capacity(s.len() + 1);
                    out.push_str(s);
                    out.push('/');
                    (Cow::Owned(out), true)
                }
                Cow::Owned(mut s) => {
                    s.push('/');
                    (Cow::Owned(s), true)
                }
            }
        }
    }
}

/// Normalizes a prefix rule path by trimming trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw prefix path.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_rule_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    trimmed.trim_end_matches('/').to_owned()
}

/// Checks whether `path` matches `prefix` on a segment boundary and returns the remaining suffix.
///
/// # Arguments
///
/// - `&'a str` - Incoming request path.
/// - `&str` - Normalized rule prefix.
///
/// # Returns
///
/// - `Option<&'a str>` - Remaining path suffix (`""` or starting with `'/'`), or `None` on mismatch.
#[inline]
pub(crate) fn strip_prefix_segment<'a>(path: &'a str, prefix: &str) -> Option<&'a str> {
    if prefix == "/" {
        return Some(path);
    }
    if path.len() < prefix.len() {
        return None;
    }
    let rest: &'a str = path.strip_prefix(prefix)?;
    if rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH {
        Some(rest)
    } else {
        None
    }
}

/// Joins a replacement prefix `to` with the remaining segment suffix `rest`.
///
/// # Arguments
///
/// - `&str` - Replacement prefix (may be empty for pure prefix stripping).
/// - `&str` - Remaining suffix from [`strip_prefix_segment`].
///
/// # Returns
///
/// - `String` - Rewritten path starting with `'/'` (or absolute URL when `to` has a scheme).
#[inline]
pub(crate) fn join_prefix_replacement(to: &str, rest: &str) -> String {
    if to.is_empty() {
        if rest.is_empty() {
            return "/".to_owned();
        }
        return rest.to_owned();
    }
    let mut out: String = String::with_capacity(to.len() + rest.len());
    out.push_str(to);
    out.push_str(rest);
    out
}

/// Computes the exact query suffix byte length needed when preserving request query parameters.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `bool` - Whether query preservation is enabled.
/// - `bool` - Whether the base location already contains `'?'`.
///
/// # Returns
///
/// - `usize` - Total bytes required for the leading `'?'` and query parameters, or `0`.
#[inline]
pub(crate) fn query_suffix_len_from_ctx(
    ctx: &Context,
    preserve_query: bool,
    target_has_query: bool,
) -> usize {
    if !preserve_query || target_has_query {
        return 0;
    }
    if let Some(raw_target) = ctx.get_request_target()
        && let Some((_, q)) = raw_target.split_once('?')
        && !q.is_empty()
    {
        return q.len() + 1;
    }
    let querys: &RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return 0;
    }
    let mut total: usize = 0;
    for (k, vals) in querys {
        for v in vals {
            total += 1 + k.len();
            if !v.is_empty() {
                total += 1 + v.len();
            }
        }
    }
    total
}

/// Allocates `base` plus any preserved request query parameters in a single allocation.
///
/// # Arguments
///
/// - `&str` - Base redirect location.
/// - `&Context` - Active request context.
/// - `bool` - Whether query preservation is enabled.
/// - `bool` - Whether `base` is already known to contain `'?'`.
///
/// # Returns
///
/// - `String` - Complete redirect location.
#[inline]
pub(crate) fn clone_with_query_from_ctx(
    base: &str,
    ctx: &Context,
    preserve_query: bool,
    target_has_query: bool,
) -> String {
    let q_len: usize = query_suffix_len_from_ctx(ctx, preserve_query, target_has_query);
    let mut out: String = String::with_capacity(base.len() + q_len);
    out.push_str(base);
    if q_len > 0 {
        append_query_from_ctx(&mut out, ctx, preserve_query, target_has_query);
    }
    out
}

/// Appends the original request query string directly onto `target` with exact pre-reservation.
///
/// # Arguments
///
/// - `&mut String` - Base redirect location buffer.
/// - `&Context` - Active request context.
/// - `bool` - Whether query preservation is enabled.
/// - `bool` - Whether `target` is already known to contain `'?'`.
#[inline]
pub(crate) fn append_query_from_ctx(
    target: &mut String,
    ctx: &Context,
    preserve_query: bool,
    target_has_query: bool,
) {
    if !preserve_query || target_has_query {
        return;
    }
    if let Some(raw_target) = ctx.get_request_target()
        && let Some((_, q)) = raw_target.split_once('?')
        && !q.is_empty()
    {
        target.reserve(q.len() + 1);
        target.push('?');
        target.push_str(q);
        return;
    }
    let querys: &RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return;
    }
    let mut extra: usize = 0;
    for (k, vals) in querys {
        for v in vals {
            extra += 1 + k.len();
            if !v.is_empty() {
                extra += 1 + v.len();
            }
        }
    }
    target.reserve(extra);
    let mut first: bool = true;
    for (k, vals) in querys {
        for v in vals {
            target.push(if first { '?' } else { '&' });
            first = false;
            target.push_str(k);
            if !v.is_empty() {
                target.push('=');
                target.push_str(v);
            }
        }
    }
}

/// Appends the original request query string directly onto a raw byte stack buffer.
///
/// # Arguments
///
/// - `&mut [u8]` - Destination stack byte buffer.
/// - `usize` - Current write offset inside `buf`.
/// - `&Context` - Active request context.
/// - `bool` - Whether query preservation is enabled.
/// - `bool` - Whether the location prefix already contains `'?'`.
///
/// # Returns
///
/// - `Option<usize>` - Updated offset on success, or `None` on stack overflow.
#[inline]
pub(crate) fn write_query_bytes_from_ctx(
    buf: &mut [u8],
    mut pos: usize,
    ctx: &Context,
    preserve_query: bool,
    target_has_query: bool,
) -> Option<usize> {
    if !preserve_query || target_has_query {
        return Some(pos);
    }
    if let Some(raw_target) = ctx.get_request_target()
        && let Some((_, q)) = raw_target.split_once('?')
        && !q.is_empty()
    {
        let qb: &[u8] = q.as_bytes();
        if pos + 1 + qb.len() > buf.len() {
            return None;
        }
        buf[pos] = BYTE_QUESTION;
        pos += 1;
        buf[pos..pos + qb.len()].copy_from_slice(qb);
        return Some(pos + qb.len());
    }
    let querys: &RequestQuerys = ctx.get_request().get_querys();
    if querys.is_empty() {
        return Some(pos);
    }
    let mut first: bool = true;
    for (k, vals) in querys {
        let kb: &[u8] = k.as_bytes();
        for v in vals {
            let vb: &[u8] = v.as_bytes();
            let extra: usize = 1 + kb.len() + if vb.is_empty() { 0 } else { 1 + vb.len() };
            if pos + extra > buf.len() {
                return None;
            }
            buf[pos] = if first { BYTE_QUESTION } else { BYTE_AMP };
            first = false;
            pos += 1;
            buf[pos..pos + kb.len()].copy_from_slice(kb);
            pos += kb.len();
            if !vb.is_empty() {
                buf[pos] = BYTE_EQ;
                pos += 1;
                buf[pos..pos + vb.len()].copy_from_slice(vb);
                pos += vb.len();
            }
        }
    }
    Some(pos)
}

/// Returns the prebuilt HTTP/1.1 wire prefix for `status` up to the `Location` value.
///
/// # Arguments
///
/// - `RedirectStatus` - Redirect status variant.
///
/// # Returns
///
/// - `&'static [u8]` - Static HTTP/1.1 header prefix bytes.
#[inline(always)]
pub(crate) fn redirect_wire_prefix(status: RedirectStatus) -> &'static [u8] {
    match status {
        RedirectStatus::MovedPermanently301 => WIRE_301_PREFIX,
        RedirectStatus::Found302 => WIRE_302_PREFIX,
        RedirectStatus::Temporary307 => WIRE_307_PREFIX,
        RedirectStatus::Permanent308 => WIRE_308_PREFIX,
    }
}

/// Stores the pre-rewrite request path attribute in-place, returning any previous `String` buffer for reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `String` - Original request path prior to rewrite.
///
/// # Returns
///
/// - `Option<String>` - Recycled previous attribute `String` buffer when updated in-place.
#[inline]
pub(crate) fn store_original_path_attr(ctx: &mut Context, original: String) -> Option<String> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = ATTR_ORIGINAL_PATH_MAP_KEY.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == key_len && k.as_str() == ATTR_ORIGINAL_PATH_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_ORIGINAL_PATH_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<String>()
        {
            return Some(mem::replace(existing, original));
        }
        *slot = Arc::new(original);
        return None;
    }
    attrs.insert(ATTR_ORIGINAL_PATH_MAP_KEY.to_owned(), Arc::new(original));
    None
}

/// Applies an internal path rewrite using a builder closure against the original path,
/// recycling the existing attribute `String` buffer in one map lookup with zero heap allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `F` - Closure writing the rewritten path into `dst` given `&old_path`.
#[inline]
pub(crate) fn apply_internal_rewrite_with<F>(ctx: &mut Context, build: F)
where
    F: FnOnce(&str, &mut String),
{
    let old_path: String = mem::take(ctx.get_mut_request().get_mut_path());
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = ATTR_ORIGINAL_PATH_MAP_KEY.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == key_len && k.as_str() == ATTR_ORIGINAL_PATH_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_ORIGINAL_PATH_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<String>()
        {
            let mut next_path: String = mem::replace(existing, old_path);
            next_path.clear();
            build(existing.as_str(), &mut next_path);
            ctx.get_mut_request().set_path(next_path);
            return;
        }
        let mut next_path: String = String::with_capacity(old_path.len());
        build(old_path.as_str(), &mut next_path);
        *slot = Arc::new(old_path);
        ctx.get_mut_request().set_path(next_path);
        return;
    }
    let mut next_path: String = String::with_capacity(old_path.len());
    build(old_path.as_str(), &mut next_path);
    attrs.insert(ATTR_ORIGINAL_PATH_MAP_KEY.to_owned(), Arc::new(old_path));
    ctx.get_mut_request().set_path(next_path);
}

/// Applies an internal path rewrite while recycling the previous path and attribute buffers without extra clones.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - New rewritten request path.
#[inline]
pub(crate) fn apply_internal_rewrite_copy(ctx: &mut Context, target: &str) {
    let old_path: String = mem::take(ctx.get_mut_request().get_mut_path());
    let next_path: String = if let Some(mut recycled) = store_original_path_attr(ctx, old_path) {
        recycled.clear();
        recycled.push_str(target);
        recycled
    } else {
        target.to_owned()
    };
    ctx.get_mut_request().set_path(next_path);
}

/// Extracts the first non-empty path segment after a leading `'/'` for `O(1)` prefix indexing.
///
/// # Arguments
///
/// - `&'a str` - Path string.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed first segment (`"api"` for `"/api/v1"`), or `None` for `"/"` / non-slash paths.
#[inline(always)]
pub(crate) fn first_path_segment<'a>(path: &'a str) -> Option<&'a str> {
    let rest: &'a str = path.strip_prefix('/')?;
    if rest.is_empty() {
        return None;
    }
    match rest.as_bytes().iter().position(|b: &u8| *b == BYTE_SLASH) {
        Some(pos) if pos > 0 => Some(&rest[..pos]),
        Some(_) => None,
        None => Some(rest),
    }
}

/// Prebuilds a static HTTP/1.1 redirect wire buffer for an exact redirect target when header-safe.
///
/// # Arguments
///
/// - `RedirectStatus` - Redirect HTTP status code.
/// - `&str` - Static redirect destination.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Complete HTTP/1.1 redirect wire bytes if valid.
pub(crate) fn build_exact_redirect_wire(status: RedirectStatus, location: &str) -> Option<Vec<u8>> {
    let loc_bytes: &[u8] = location.as_bytes();
    if !is_valid_wire_header_value_bytes(loc_bytes) {
        return None;
    }
    let prefix: &[u8] = redirect_wire_prefix(status);
    let mut wire: Vec<u8> =
        Vec::with_capacity(prefix.len() + loc_bytes.len() + WIRE_HEADER_END.len());
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(loc_bytes);
    wire.extend_from_slice(WIRE_HEADER_END);
    Some(wire)
}

/// Reports whether `ctx` has any query string parameters to append for a redirect.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `bool` - Whether query preservation is enabled.
/// - `bool` - Whether the base redirect location already contains `'?'`.
///
/// # Returns
///
/// - `bool` - `true` when query bytes must be appended to the redirect `Location`.
#[inline(always)]
pub(crate) fn has_query_to_append(
    ctx: &Context,
    preserve_query: bool,
    target_has_query: bool,
) -> bool {
    if !preserve_query || target_has_query {
        return false;
    }
    if let Some(raw_target) = ctx.get_request_target()
        && let Some((_, q)) = raw_target.split_once('?')
        && !q.is_empty()
    {
        return true;
    }
    !ctx.get_request().get_querys().is_empty()
}

/// Stashes a prepared [`PendingRedirect`] in `ctx`, reusing any existing keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PendingRedirect` - Prepared redirect wire or prebuilt index.
#[inline(always)]
pub(crate) fn stash_pending_redirect(ctx: &mut Context, pending: PendingRedirect) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_REWRITE_REDIRECT_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_REWRITE_REDIRECT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(holder) = any_mut.downcast_mut::<PendingRedirectSlot>()
        {
            holder.pending = Some(pending);
            return;
        }
        *slot = Arc::new(PendingRedirectSlot {
            pending: Some(pending),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_REWRITE_REDIRECT_MAP_KEY.to_owned(),
        Arc::new(PendingRedirectSlot {
            pending: Some(pending),
        }),
    );
}

/// Consumes any [`PendingRedirect`] stashed by `RewriteHook::try_handle_sync` without dropping the keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<PendingRedirect>` - Stashed redirect ready to send, if present.
#[inline(always)]
pub(crate) fn take_pending_redirect(ctx: &mut Context) -> Option<PendingRedirect> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_REWRITE_REDIRECT_MAP_KEY
            })
            .map(|(_, slot): (&String, &mut ArcAnySendSync)| slot)
    } else {
        attrs.get_mut(ATTR_REWRITE_REDIRECT_MAP_KEY)
    };
    let slot: &mut ArcAnySendSync = existing_slot?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(holder) = any_mut.downcast_mut::<PendingRedirectSlot>()
    {
        return holder.pending.take();
    }
    slot.downcast_ref::<PendingRedirectSlot>()
        .and_then(|holder: &PendingRedirectSlot| holder.pending.clone())
}

/// Applies an internal path rewrite moving `target` directly into the request without cloning.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `String` - Owned rewritten request path.
#[inline]
pub(crate) fn apply_internal_rewrite_owned(ctx: &mut Context, target: String) {
    let old_path: String = mem::replace(ctx.get_mut_request().get_mut_path(), target);
    let _: Option<String> = store_original_path_attr(ctx, old_path);
}
