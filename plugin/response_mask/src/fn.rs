use super::*;

/// Returns the calling thread's stable cache-line-isolated telemetry stripe index in `0..STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Per-thread telemetry stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Formats a `u32` integer into ASCII decimal digits inside a stack buffer without heap allocation.
///
/// # Arguments
///
/// - `u32` - Integer value to format.
/// - `&'a mut DecimalStackBuf` - Uninitialized stack scratch buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed ASCII decimal string slice backed by `buf` or `DIGITS_200`.
#[inline]
pub(crate) fn format_u32_decimal<'a>(value: u32, buf: &'a mut DecimalStackBuf) -> &'a str {
    let val: usize = value as usize;
    if val < 10 {
        let idx: usize = val * 2 + 1;
        // SAFETY: Every byte in `DIGITS_200` is an ASCII digit.
        return unsafe { from_utf8_unchecked(&DIGITS_200[idx..idx + 1]) };
    }
    if val < 100 {
        let pair: usize = val * 2;
        // SAFETY: Every byte in `DIGITS_200` is an ASCII digit.
        return unsafe { from_utf8_unchecked(&DIGITS_200[pair..pair + 2]) };
    }
    let mut cursor: usize = DECIMAL_STACK_CAP;
    let mut rem: usize = val;
    while rem >= 100 {
        let pair: usize = (rem % 100) * 2;
        rem /= 100;
        cursor -= 2;
        buf[cursor].write(DIGITS_200[pair]);
        buf[cursor + 1].write(DIGITS_200[pair + 1]);
    }
    if rem < 10 {
        cursor -= 1;
        buf[cursor].write(b'0' + (rem as u8));
    } else {
        let pair: usize = rem * 2;
        cursor -= 2;
        buf[cursor].write(DIGITS_200[pair]);
        buf[cursor + 1].write(DIGITS_200[pair + 1]);
    }
    let len: usize = DECIMAL_STACK_CAP - cursor;
    // SAFETY: Every byte in `buf[cursor..DECIMAL_STACK_CAP]` was initialized with ASCII digits.
    let slice: &'a [u8] = unsafe { from_raw_parts(buf.as_ptr().add(cursor).cast::<u8>(), len) };
    // SAFETY: Every byte in `slice` is an ASCII digit.
    unsafe { from_utf8_unchecked(slice) }
}

/// Computes the 64-bit length mask bit for a string length (`bit 0` marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - Byte length of the key or path.
///
/// # Returns
///
/// - `u64` - Single-bit mask in `1u64 << (0..64)`.
#[inline]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Reports whether a byte is a valid RFC 9110 HTTP header token byte.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when `byte` is an ASCII alphanumeric or allowed token punctuation byte.
#[inline]
pub(crate) fn is_header_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || HEADER_TOKEN_PUNCT.contains(&byte)
}

/// Validates and normalizes an exclusion path or prefix.
///
/// # Arguments
///
/// - `&str` - Raw configured path rule.
///
/// # Returns
///
/// - `Result<String, ResponseMaskError>` - Normalized path without trailing slash (except `"/"`), or error.
pub(crate) fn normalize_path_rule(raw: &str) -> Result<String, ResponseMaskError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(ResponseMaskError::InvalidPathRule(raw.to_owned()));
    }
    for &byte in bytes {
        if byte <= 0x20 || byte == 0x7f || byte == b'?' || byte == b'#' {
            return Err(ResponseMaskError::InvalidPathRule(raw.to_owned()));
        }
    }
    let trimmed: &str = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    if trimmed.is_empty() {
        return Ok("/".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes a MIME content-type prefix or `+suffix` rule to ASCII lowercase.
///
/// # Arguments
///
/// - `&str` - Raw configured content-type rule.
///
/// # Returns
///
/// - `Result<String, ResponseMaskError>` - Normalized lowercase MIME rule, or error.
pub(crate) fn normalize_content_type_rule(raw: &str) -> Result<String, ResponseMaskError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(ResponseMaskError::InvalidContentType(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        if byte <= 0x20 || byte >= 0x7f || byte == b';' {
            return Err(ResponseMaskError::InvalidContentType(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates and normalizes a sensitive HTTP header name to ASCII lowercase.
///
/// # Arguments
///
/// - `&str` - Raw configured HTTP header name.
///
/// # Returns
///
/// - `Result<String, ResponseMaskError>` - Normalized lowercase header name, or error.
pub(crate) fn normalize_header_name(raw: &str) -> Result<String, ResponseMaskError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(is_header_token_byte) {
        return Err(ResponseMaskError::InvalidHeaderName(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates and normalizes a sensitive JSON field name to ASCII lowercase.
///
/// # Arguments
///
/// - `&str` - Raw configured JSON property key.
///
/// # Returns
///
/// - `Result<String, ResponseMaskError>` - Normalized lowercase JSON key, or error.
pub(crate) fn normalize_json_field_name(raw: &str) -> Result<String, ResponseMaskError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(ResponseMaskError::InvalidJsonField(raw.to_owned()));
    }
    for &byte in trimmed.as_bytes() {
        if byte < 0x20 || byte == 0x7f || byte == b'"' || byte == b'\\' {
            return Err(ResponseMaskError::InvalidJsonField(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates a configured redaction replacement placeholder string.
///
/// # Arguments
///
/// - `&str` - Raw replacement text.
///
/// # Returns
///
/// - `Result<String, ResponseMaskError>` - Validated replacement string, or error.
pub(crate) fn validate_replacement(raw: &str) -> Result<String, ResponseMaskError> {
    if raw.is_empty() {
        return Err(ResponseMaskError::InvalidReplacement(raw.to_owned()));
    }
    for &byte in raw.as_bytes() {
        if byte < 0x20 || byte == 0x7f || byte == b'"' || byte == b'\\' {
            return Err(ResponseMaskError::InvalidReplacement(raw.to_owned()));
        }
    }
    Ok(raw.to_owned())
}

/// Checks whether a normalized request `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Request path (starting with `/`).
/// - `&str` - Normalized prefix (without trailing `/` unless `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues with `'/'`.
#[inline]
pub(crate) fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < prefix_bytes.len() {
        return false;
    }
    if &path_bytes[..prefix_bytes.len()] != prefix_bytes {
        return false;
    }
    path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == b'/'
}

/// Checks whether `haystack` starts with lowercase ASCII `prefix_lower` case-insensitively.
///
/// # Arguments
///
/// - `&[u8]` - Candidate MIME media type bytes.
/// - `&[u8]` - Pre-lowercased ASCII prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when the leading bytes match case-insensitively.
#[inline]
pub(crate) fn starts_with_ignore_ascii_case(haystack: &[u8], prefix_lower: &[u8]) -> bool {
    if haystack.len() < prefix_lower.len() {
        return false;
    }
    let mut idx: usize = 0;
    while idx < prefix_lower.len() {
        if haystack[idx].to_ascii_lowercase() != prefix_lower[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Checks whether `haystack` ends with lowercase ASCII `suffix_lower` case-insensitively.
///
/// # Arguments
///
/// - `&[u8]` - Candidate MIME media type bytes.
/// - `&[u8]` - Pre-lowercased ASCII suffix bytes.
///
/// # Returns
///
/// - `bool` - `true` when the trailing bytes match case-insensitively.
#[inline]
pub(crate) fn ends_with_ignore_ascii_case(haystack: &[u8], suffix_lower: &[u8]) -> bool {
    if haystack.len() < suffix_lower.len() {
        return false;
    }
    let offset: usize = haystack.len() - suffix_lower.len();
    let mut idx: usize = 0;
    while idx < suffix_lower.len() {
        if haystack[offset + idx].to_ascii_lowercase() != suffix_lower[idx] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Checks whether a response media type matches a configured lowercase MIME prefix or `+suffix` rule.
///
/// # Arguments
///
/// - `&str` - Trimmed media type slice before `;` parameters.
/// - `&str` - Normalized lowercase MIME rule.
///
/// # Returns
///
/// - `bool` - `true` when the media type matches the rule.
#[inline]
pub(crate) fn content_type_matches_rule(media_type: &str, rule_lower: &str) -> bool {
    let media_bytes: &[u8] = media_type.as_bytes();
    let rule_bytes: &[u8] = rule_lower.as_bytes();
    if rule_bytes[0] == b'+' {
        ends_with_ignore_ascii_case(media_bytes, rule_bytes)
    } else {
        starts_with_ignore_ascii_case(media_bytes, rule_bytes)
    }
}

/// Extracts the trimmed MIME media type (before any `;` parameter) from response headers.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outbound HTTP response header map.
///
/// # Returns
///
/// - `Option<&str>` - Extracted media type slice, or `None` when `Content-Type` is absent or empty.
#[cfg(test)]
#[inline]
pub(crate) fn extract_response_media_type(headers: &ResponseHeaders) -> Option<&str> {
    for (name, values) in headers {
        if name.len() == CONTENT_TYPE.len() && name.eq_ignore_ascii_case(CONTENT_TYPE) {
            let last: &String = values.back()?;
            let head: &str = last.split(';').next().unwrap_or(last.as_str()).trim();
            if head.is_empty() {
                return None;
            }
            return Some(head);
        }
    }
    None
}

/// Reports whether response headers carry a non-`identity` `Content-Encoding` indicating compression.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outbound HTTP response header map.
///
/// # Returns
///
/// - `bool` - `true` when a compressed encoding (such as `gzip`, `br`, `deflate`, `zstd`) is present.
#[cfg(test)]
#[inline]
pub(crate) fn is_compressed_response(headers: &ResponseHeaders) -> bool {
    for (name, values) in headers {
        if name.len() == CONTENT_ENCODING.len() && name.eq_ignore_ascii_case(CONTENT_ENCODING) {
            for raw in values {
                for token in raw.split(',') {
                    let trimmed: &str = token.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(IDENTITY_ENCODING) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Reports whether a single byte matches any enabled detector trigger bit in `flags`.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when `byte` can start or participate in an enabled detector pattern.
#[inline]
pub(crate) fn byte_is_trigger(byte: u8, flags: u8) -> bool {
    if (flags & TRIGGER_DIGITS) != 0 && byte.is_ascii_digit() {
        return true;
    }
    if (flags & TRIGGER_AT) != 0 && byte == b'@' {
        return true;
    }
    if (flags & TRIGGER_JWT_E) != 0 && byte == b'e' {
        return true;
    }
    (flags & TRIGGER_QUOTE) != 0 && byte == b'"'
}

/// Checks whether a 64-bit word contains any byte equal to `needle` via branchless SWAR arithmetic.
///
/// # Arguments
///
/// - `u64` - Eight packed input bytes.
/// - `u8` - Target byte value.
///
/// # Returns
///
/// - `bool` - `true` when at least one lane equals `needle`.
#[inline]
pub(crate) fn swar_has_byte(word: u64, needle: u8) -> bool {
    let repeat: u64 = u64::from_ne_bytes([needle; 8]);
    let xored: u64 = word ^ repeat;
    let lo_ones: u64 = 0x0101_0101_0101_0101u64;
    let hi_bits: u64 = 0x8080_8080_8080_8080u64;
    (xored.wrapping_sub(lo_ones) & !xored & hi_bits) != 0
}

/// Checks whether a 64-bit word contains any ASCII digit `'0'..='9'` via branchless SWAR arithmetic.
///
/// # Arguments
///
/// - `u64` - Eight packed input bytes.
///
/// # Returns
///
/// - `bool` - `true` when at least one byte lies in `b'0'..=b'9'`.
#[inline]
pub(crate) fn swar_has_digit(word: u64) -> bool {
    let hi_bits: u64 = 0x8080_8080_8080_8080u64;
    let low_only: u64 = word & !hi_bits;
    let ge_zero: u64 = low_only.wrapping_add(0x5050_5050_5050_5050u64);
    let gt_nine: u64 = low_only.wrapping_add(0x4646_4646_4646_4646u64);
    let in_range: u64 = (ge_zero & !gt_nine) & !word & hi_bits;
    in_range != 0
}

/// Portable 64-bit SWAR trigger prefilter scanning `bytes` for any enabled detector trigger byte.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when at least one trigger byte is present.
#[cfg(test)]
pub(crate) fn contains_any_trigger_swar(bytes: &[u8], flags: u8) -> bool {
    let len: usize = bytes.len();
    let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
    let check_at: bool = (flags & TRIGGER_AT) != 0;
    let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
    let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
    let mut idx: usize = 0;
    while idx + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]);
        if (check_digits && swar_has_digit(word))
            || (check_at && swar_has_byte(word, b'@'))
            || (check_e && swar_has_byte(word, b'e'))
            || (check_quote && swar_has_byte(word, b'"'))
        {
            return true;
        }
        idx += 8;
    }
    while idx < len {
        if byte_is_trigger(bytes[idx], flags) {
            return true;
        }
        idx += 1;
    }
    false
}

/// ARM64 16-byte NEON trigger prefilter scanning `bytes` for any enabled detector trigger byte.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice (`len >= 16`).
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when at least one trigger byte is present.
#[cfg(all(test, target_arch = "aarch64"))]
pub(crate) fn contains_any_trigger_neon(bytes: &[u8], flags: u8) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
    let check_at: bool = (flags & TRIGGER_AT) != 0;
    let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
    let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
    let mut idx: usize = 0;
    // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
    unsafe {
        let v0: uint8x16_t = vdupq_n_u8(b'0');
        let v9: uint8x16_t = vdupq_n_u8(b'9');
        let vat: uint8x16_t = vdupq_n_u8(b'@');
        let ve: uint8x16_t = vdupq_n_u8(b'e');
        let vq: uint8x16_t = vdupq_n_u8(b'"');
        let vzero: uint8x16_t = vdupq_n_u8(0);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let mut hit: uint8x16_t = vzero;
            if check_digits {
                hit = vorrq_u8(hit, vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9)));
            }
            if check_at {
                hit = vorrq_u8(hit, vceqq_u8(chunk, vat));
            }
            if check_e {
                hit = vorrq_u8(hit, vceqq_u8(chunk, ve));
            }
            if check_quote {
                hit = vorrq_u8(hit, vceqq_u8(chunk, vq));
            }
            if vmaxvq_u8(hit) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        if byte_is_trigger(bytes[idx], flags) {
            return true;
        }
        idx += 1;
    }
    false
}

/// Reports whether the active x86_64 CPU supports SSSE3 (`pshufb`) via CPUID leaf 1.
///
/// # Returns
///
/// - `bool` - `true` when SSSE3 is available.
#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(crate) fn x86_supports_ssse3() -> bool {
    (__cpuid(1).ecx & CPUID_ECX_SSSE3_BIT) != 0
}

/// x86_64 16-byte SSE2 trigger prefilter scanning `bytes` for any enabled detector trigger byte.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when at least one trigger byte is present.
#[cfg(all(test, target_arch = "x86_64"))]
pub(crate) fn contains_any_trigger_sse2(bytes: &[u8], flags: u8) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
    let check_at: bool = (flags & TRIGGER_AT) != 0;
    let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
    let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
    let mut idx: usize = 0;
    // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
    unsafe {
        let v0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
        let v9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
        let vat: __m128i = _mm_set1_epi8(b'@' as i8);
        let ve: __m128i = _mm_set1_epi8(b'e' as i8);
        let vq: __m128i = _mm_set1_epi8(b'"' as i8);
        let vzero: __m128i = _mm_set1_epi8(0);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mut hit: __m128i = vzero;
            if check_digits {
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0_m1), _mm_cmplt_epi8(chunk, v9_p1));
                hit = _mm_or_si128(hit, is_digit);
            }
            if check_at {
                hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, vat));
            }
            if check_e {
                hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, ve));
            }
            if check_quote {
                hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, vq));
            }
            if _mm_movemask_epi8(hit) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        if byte_is_trigger(bytes[idx], flags) {
            return true;
        }
        idx += 1;
    }
    false
}

/// x86_64 16-byte SSSE3 nibble-lookup trigger prefilter scanning `bytes` using `pshufb`.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when at least one trigger byte is present.
///
/// # Safety
///
/// Caller must guarantee the CPU supports SSSE3 (`x86_supports_ssse3()`).
#[cfg(all(test, target_arch = "x86_64"))]
#[target_feature(enable = "ssse3")]
pub(crate) unsafe fn contains_any_trigger_ssse3(bytes: &[u8], flags: u8) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
    let check_at: bool = (flags & TRIGGER_AT) != 0;
    let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
    let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
    let d_bit: i8 = if check_digits { 0x01 } else { 0 };
    let at_bit: i8 = if check_at { 0x02 } else { 0 };
    let e_bit: i8 = if check_e { 0x04 } else { 0 };
    let q_bit: i8 = if check_quote { 0x08 } else { 0 };
    let lo_lut: __m128i = _mm_setr_epi8(
        d_bit | at_bit,
        d_bit,
        d_bit | q_bit,
        d_bit,
        d_bit,
        d_bit | e_bit,
        d_bit,
        d_bit,
        d_bit,
        d_bit,
        0,
        0,
        0,
        0,
        0,
        0,
    );
    let hi_lut: __m128i = _mm_setr_epi8(
        0, 0, q_bit, d_bit, at_bit, 0, e_bit, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    );
    let v0f: __m128i = _mm_set1_epi8(0x0f);
    let vzero: __m128i = _mm_set1_epi8(0);
    let mut idx: usize = 0;
    while idx + 16 <= len {
        // SAFETY: `idx + 16 <= len` guarantees valid 16-byte unaligned load.
        let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(idx).cast::<__m128i>()) };
        let lo_nib: __m128i = _mm_and_si128(chunk, v0f);
        let hi_nib: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), v0f);
        let lo_mask: __m128i = _mm_shuffle_epi8(lo_lut, lo_nib);
        let hi_mask: __m128i = _mm_shuffle_epi8(hi_lut, hi_nib);
        let matched: __m128i = _mm_and_si128(lo_mask, hi_mask);
        if _mm_movemask_epi8(_mm_cmpeq_epi8(matched, vzero)) != 0xFFFF {
            return true;
        }
        idx += 16;
    }
    while idx < len {
        if byte_is_trigger(bytes[idx], flags) {
            return true;
        }
        idx += 1;
    }
    false
}

/// Dispatches x86_64 trigger prefiltering between SSSE3 (`pshufb`) and mandatory SSE2.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
/// - `bool` - Whether SSSE3 is available on the host CPU.
///
/// # Returns
///
/// - `bool` - `true` when at least one trigger byte is present.
#[cfg(all(test, target_arch = "x86_64"))]
#[inline]
pub(crate) fn contains_any_trigger_x86(bytes: &[u8], flags: u8, use_ssse3: bool) -> bool {
    if use_ssse3 {
        // SAFETY: Caller verified `x86_supports_ssse3()` before setting `use_ssse3`.
        unsafe { contains_any_trigger_ssse3(bytes, flags) }
    } else {
        contains_any_trigger_sse2(bytes, flags)
    }
}

/// Zero-copy SIMD/SWAR prefilter checking whether `bytes` contains any enabled PII/secret trigger byte.
///
/// # Arguments
///
/// - `&[u8]` - Response body payload slice.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `bool` - `true` when full linear scanning is required, `false` for instant zero-copy pass-through.
#[cfg(test)]
#[inline]
pub(crate) fn contains_any_trigger(bytes: &[u8], flags: u8) -> bool {
    if flags == 0 || bytes.is_empty() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            return contains_any_trigger_neon(bytes, flags);
        }
        contains_any_trigger_swar(bytes, flags)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if bytes.len() >= 16 {
            return contains_any_trigger_x86(bytes, flags, x86_supports_ssse3());
        }
        contains_any_trigger_swar(bytes, flags)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        contains_any_trigger_swar(bytes, flags)
    }
}

/// Finds the offset of the next enabled PII/secret trigger byte inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Remaining response body slice to scan.
/// - `u8` - Bitmask of active `TRIGGER_*` flags.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first trigger byte, or `None` when the slice is clean.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_next_trigger_simd(bytes: &[u8], flags: u8) -> Option<usize> {
    let len: usize = bytes.len();
    if flags == 0 || len == 0 {
        return None;
    }
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let d_bit: u8 = if (flags & TRIGGER_DIGITS) != 0 {
            0x01
        } else {
            0
        };
        let at_bit: u8 = if (flags & TRIGGER_AT) != 0 { 0x02 } else { 0 };
        let e_bit: u8 = if (flags & TRIGGER_JWT_E) != 0 {
            0x04
        } else {
            0
        };
        let q_bit: u8 = if (flags & TRIGGER_QUOTE) != 0 {
            0x08
        } else {
            0
        };
        let lo_arr: [u8; 16] = [
            d_bit | at_bit,
            d_bit,
            d_bit | q_bit,
            d_bit,
            d_bit,
            d_bit | e_bit,
            d_bit,
            d_bit,
            d_bit,
            d_bit,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let hi_arr: [u8; 16] = [
            0, 0, q_bit, d_bit, at_bit, 0, e_bit, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(lo_arr.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(hi_arr.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let vzero: uint8x16_t = vdupq_n_u8(0);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(chunk));
                let hit: uint8x16_t = vandq_u8(lo, hi);
                if vmaxvq_u8(hit) != 0 {
                    let nonzero: uint8x16_t = vcgeq_u8(hit, vdupq_n_u8(1));
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(nonzero), 4)),
                        0,
                    );
                    let _: uint8x16_t = vzero;
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
        let check_at: bool = (flags & TRIGGER_AT) != 0;
        let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
        let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vat: __m128i = _mm_set1_epi8(b'@' as i8);
            let ve: __m128i = _mm_set1_epi8(b'e' as i8);
            let vq: __m128i = _mm_set1_epi8(b'"' as i8);
            let vzero: __m128i = _mm_set1_epi8(0);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mut hit: __m128i = vzero;
                if check_digits {
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0_m1), _mm_cmplt_epi8(chunk, v9_p1));
                    hit = _mm_or_si128(hit, is_digit);
                }
                if check_at {
                    hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, vat));
                }
                if check_e {
                    hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, ve));
                }
                if check_quote {
                    hit = _mm_or_si128(hit, _mm_cmpeq_epi8(chunk, vq));
                }
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    let check_digits: bool = (flags & TRIGGER_DIGITS) != 0;
    let check_at: bool = (flags & TRIGGER_AT) != 0;
    let check_e: bool = (flags & TRIGGER_JWT_E) != 0;
    let check_quote: bool = (flags & TRIGGER_QUOTE) != 0;
    while idx + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[idx],
            bytes[idx + 1],
            bytes[idx + 2],
            bytes[idx + 3],
            bytes[idx + 4],
            bytes[idx + 5],
            bytes[idx + 6],
            bytes[idx + 7],
        ]);
        if (check_digits && swar_has_digit(word))
            || (check_at && swar_has_byte(word, b'@'))
            || (check_e && swar_has_byte(word, b'e'))
            || (check_quote && swar_has_byte(word, b'"'))
        {
            break;
        }
        idx += 8;
    }
    while idx < len {
        if byte_is_trigger(bytes[idx], flags) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Validates a slice of decimal digits (`0..=9`) using the ISO/IEC 7812 Luhn check-digit algorithm.
///
/// # Arguments
///
/// - `&[u8]` - Slice of numeric digit values (`0..=9`, length `13..=19`).
///
/// # Returns
///
/// - `bool` - `true` when the sequence is non-zero and satisfies Luhn mod-10 checksum.
#[inline]
pub(crate) fn verify_luhn_digits(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut any_nonzero: bool = false;
    let mut double_next: bool = false;
    let mut idx: usize = digits.len();
    while idx > 0 {
        idx -= 1;
        let digit: u8 = digits[idx];
        if digit != 0 {
            any_nonzero = true;
        }
        let mut add: u8 = digit;
        if double_next {
            add *= 2;
            if add > 9 {
                add -= 9;
            }
        }
        sum += u32::from(add);
        double_next = !double_next;
    }
    any_nonzero && sum.is_multiple_of(10)
}

/// Attempts to match a boundary-checked, Luhn-verified credit card PAN starting at `bytes[start]`.
///
/// # Arguments
///
/// - `&[u8]` - Response body bytes.
/// - `usize` - Candidate start index where `bytes[start]` is an ASCII digit.
///
/// # Returns
///
/// - `Option<(usize, usize)>` - `(end_offset, digit_count)` when a valid PAN is matched.
#[inline]
pub(crate) fn try_match_pan(bytes: &[u8], start: usize) -> Option<(usize, usize)> {
    if start > 0 && bytes[start - 1].is_ascii_digit() {
        return None;
    }
    let len: usize = bytes.len();
    let mut digits: PanDigitBuf = [0u8; PAN_MAX_DIGITS];
    let mut digit_count: usize = 0;
    let mut pos: usize = start;
    let mut last_digit_end: usize = start;
    let mut prev_was_sep: bool = false;
    while pos < len {
        let byte: u8 = bytes[pos];
        if byte.is_ascii_digit() {
            if digit_count == PAN_MAX_DIGITS {
                return None;
            }
            digits[digit_count] = byte - b'0';
            digit_count += 1;
            pos += 1;
            last_digit_end = pos;
            prev_was_sep = false;
        } else if (byte == b'-' || byte == b' ') && !prev_was_sep {
            prev_was_sep = true;
            pos += 1;
        } else {
            break;
        }
    }
    if digit_count < PAN_MIN_DIGITS {
        return None;
    }
    if !verify_luhn_digits(&digits[..digit_count]) {
        return None;
    }
    Some((last_digit_end, digit_count))
}

/// Appends the masked representation of a matched credit card PAN (`bytes[start..end]`) into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Matched PAN slice preserving `-` or space separators.
/// - `usize` - Total count of ASCII digits inside `pan_slice`.
/// - `bool` - Whether to preserve the last four digits.
/// - `&mut Vec<u8>` - Destination redacted output buffer.
#[inline]
pub(crate) fn write_masked_pan(
    pan_slice: &[u8],
    digit_count: usize,
    preserve_last4: bool,
    out: &mut Vec<u8>,
) {
    let mask_limit: usize = if preserve_last4 {
        digit_count - LAST4_DIGITS
    } else {
        digit_count
    };
    let mut seen_digits: usize = 0;
    for &byte in pan_slice {
        if byte.is_ascii_digit() {
            if seen_digits < mask_limit {
                out.push(b'*');
            } else {
                out.push(byte);
            }
            seen_digits += 1;
        } else {
            out.push(byte);
        }
    }
}

/// Attempts to match a boundary-checked US Social Security Number (`XXX-XX-XXXX`) at `bytes[start]`.
///
/// # Arguments
///
/// - `&[u8]` - Response body bytes.
/// - `usize` - Candidate start index where `bytes[start]` is an ASCII digit.
///
/// # Returns
///
/// - `bool` - `true` when `bytes[start..start + 11]` is a valid formatted SSN.
#[inline]
pub(crate) fn try_match_ssn(bytes: &[u8], start: usize) -> bool {
    if start > 0 && bytes[start - 1].is_ascii_digit() {
        return false;
    }
    let end: usize = start + SSN_BYTE_LEN;
    if end > bytes.len() {
        return false;
    }
    if end < bytes.len() && bytes[end].is_ascii_digit() {
        return false;
    }
    let s: &[u8] = &bytes[start..end];
    if s[3] != b'-' || s[6] != b'-' {
        return false;
    }
    for idx in [0usize, 1, 2, 4, 5, 7, 8, 9, 10] {
        if !s[idx].is_ascii_digit() {
            return false;
        }
    }
    let area: u16 =
        u16::from(s[0] - b'0') * 100 + u16::from(s[1] - b'0') * 10 + u16::from(s[2] - b'0');
    let group: u16 = u16::from(s[4] - b'0') * 10 + u16::from(s[5] - b'0');
    let serial: u16 = u16::from(s[7] - b'0') * 1000
        + u16::from(s[8] - b'0') * 100
        + u16::from(s[9] - b'0') * 10
        + u16::from(s[10] - b'0');
    area != 0 && area != 666 && area < 900 && group != 0 && serial != 0
}

/// Reports whether a byte is valid inside an email local part.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` for ASCII alphanumerics and `._%+-`.
#[inline]
pub(crate) fn is_email_local_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || EMAIL_LOCAL_PUNCT.contains(&byte)
}

/// Reports whether a byte is valid inside an email domain label.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` for ASCII alphanumerics, `.`, or `-`.
#[inline]
pub(crate) fn is_email_domain_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-'
}

/// Attempts to match an email address centered at `bytes[at_pos] == b'@'`.
///
/// # Arguments
///
/// - `&[u8]` - Response body bytes.
/// - `usize` - Index of `'@'`.
/// - `usize` - Minimum start boundary preventing overlap with already-emitted redactions.
///
/// # Returns
///
/// - `Option<(usize, usize)>` - `(local_start, domain_end)` offsets when valid.
#[inline]
pub(crate) fn try_match_email(bytes: &[u8], at_pos: usize, floor: usize) -> Option<(usize, usize)> {
    let mut local_start: usize = at_pos;
    while local_start > floor && is_email_local_byte(bytes[local_start - 1]) {
        local_start -= 1;
    }
    if local_start == at_pos {
        return None;
    }
    if bytes[local_start] == b'.' || bytes[at_pos - 1] == b'.' {
        return None;
    }
    let len: usize = bytes.len();
    let domain_start: usize = at_pos + 1;
    let mut domain_end: usize = domain_start;
    let mut dot_count: usize = 0;
    let mut last_dot: usize = domain_start;
    let mut label_len: usize = 0;
    while domain_end < len && is_email_domain_byte(bytes[domain_end]) {
        let byte: u8 = bytes[domain_end];
        if byte == b'.' {
            if label_len == 0
                || bytes[domain_end - 1] == b'-'
                || domain_end + 1 >= len
                || !bytes[domain_end + 1].is_ascii_alphanumeric()
            {
                break;
            }
            dot_count += 1;
            last_dot = domain_end;
            label_len = 0;
        } else {
            if label_len == 0 && byte == b'-' {
                return None;
            }
            label_len += 1;
        }
        domain_end += 1;
    }
    if dot_count == 0 || last_dot + 3 > domain_end {
        return None;
    }
    let tld: &[u8] = &bytes[last_dot + 1..domain_end];
    if !tld.iter().all(|b: &u8| b.is_ascii_alphabetic()) {
        return None;
    }
    Some((local_start, domain_end))
}

/// Reports whether a byte is a valid Base64URL character inside a compact JWT segment.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` for `[A-Za-z0-9_-]`.
#[inline]
pub(crate) fn is_jwt_segment_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'
}

/// Attempts to match a three-segment compact JWT bearer token (`eyJ...eyJ...sig`) at `bytes[start]`.
///
/// # Arguments
///
/// - `&[u8]` - Response body bytes.
/// - `usize` - Candidate start index where `bytes[start] == b'e'`.
///
/// # Returns
///
/// - `Option<usize>` - Exclusive end offset of the JWT token when matched.
#[inline]
pub(crate) fn try_match_jwt(bytes: &[u8], start: usize) -> Option<usize> {
    if start > 0 && is_jwt_segment_byte(bytes[start - 1]) {
        return None;
    }
    let rest: &[u8] = &bytes[start..];
    if !rest.starts_with(JWT_PREFIX_BYTES) {
        return None;
    }
    let mut pos: usize = start + JWT_PREFIX_BYTES.len();
    let len: usize = bytes.len();
    while pos < len && is_jwt_segment_byte(bytes[pos]) {
        pos += 1;
    }
    if pos - start < JWT_MIN_SEGMENT_LEN || pos >= len || bytes[pos] != b'.' {
        return None;
    }
    pos += 1;
    let seg2_start: usize = pos;
    if !bytes[seg2_start..].starts_with(JWT_PREFIX_BYTES) {
        return None;
    }
    pos += JWT_PREFIX_BYTES.len();
    while pos < len && is_jwt_segment_byte(bytes[pos]) {
        pos += 1;
    }
    if pos - seg2_start < JWT_MIN_SEGMENT_LEN || pos >= len || bytes[pos] != b'.' {
        return None;
    }
    pos += 1;
    let seg3_start: usize = pos;
    while pos < len && is_jwt_segment_byte(bytes[pos]) {
        pos += 1;
    }
    if pos - seg3_start < JWT_MIN_SEGMENT_LEN {
        return None;
    }
    Some(pos)
}

/// Reports whether a byte is JSON insignificant whitespace (` `, `\t`, `\r`, `\n`).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` for RFC 8259 whitespace bytes.
#[inline]
pub(crate) fn is_json_ws(byte: u8) -> bool {
    byte == b' ' || byte == b'\t' || byte == b'\r' || byte == b'\n'
}

/// Attempts to match a sensitive JSON `"key" : "value"` pair starting at the opening quote `quote_pos`.
///
/// # Arguments
///
/// - `&[u8]` - Response body bytes.
/// - `usize` - Index of opening `'"'` before the JSON property key.
/// - `&JsonFieldMatcher` - Compiled case-insensitive sensitive key matcher.
///
/// # Returns
///
/// - `Option<(usize, usize)>` - `(value_content_start, value_content_end)` inside the value quotes.
#[inline]
pub(crate) fn try_match_json_field_value(
    bytes: &[u8],
    quote_pos: usize,
    matcher: &JsonFieldMatcher,
) -> Option<(usize, usize)> {
    let len: usize = bytes.len();
    let key_start: usize = quote_pos + 1;
    let mut pos: usize = key_start;
    while pos < len {
        let byte: u8 = bytes[pos];
        if byte == b'"' {
            break;
        }
        if byte < 0x20 || byte == b'\\' {
            return None;
        }
        pos += 1;
    }
    if pos >= len || pos == key_start {
        return None;
    }
    let key_bytes: &[u8] = &bytes[key_start..pos];
    if !matcher.matches(key_bytes) {
        return None;
    }
    pos += 1;
    while pos < len && is_json_ws(bytes[pos]) {
        pos += 1;
    }
    if pos >= len || bytes[pos] != b':' {
        return None;
    }
    pos += 1;
    while pos < len && is_json_ws(bytes[pos]) {
        pos += 1;
    }
    if pos >= len || bytes[pos] != b'"' {
        return None;
    }
    let val_start: usize = pos + 1;
    pos = val_start;
    while pos < len {
        let byte: u8 = bytes[pos];
        if byte == b'\\' {
            pos += 2;
            continue;
        }
        if byte == b'"' {
            return Some((val_start, pos));
        }
        pos += 1;
    }
    None
}

/// Scans `body` in a single linear pass, counting PII/secret findings and lazily constructing a masked copy when `mutate` is `true`.
///
/// Guarantees zero heap allocations when no findings match or when `mutate` is `false` (`monitor_only`).
///
/// # Arguments
///
/// - `&[u8]` - Outbound response body bytes.
/// - `&ResponseMaskEngineInner` - Compiled detector configuration and matchers.
/// - `bool` - When `true`, allocates and returns the redacted body bytes on the first match.
///
/// # Returns
///
/// - `(BodyScanCounts, Option<Vec<u8>>)` - Finding counts by category and optional mutated body.
pub(crate) fn scan_and_mask_body(
    body: &[u8],
    inner: &ResponseMaskEngineInner,
    mutate: bool,
) -> (BodyScanCounts, Option<Vec<u8>>) {
    let mut counts: BodyScanCounts = BodyScanCounts::default();
    let flags: u8 = inner.trigger_flags;
    let len: usize = body.len();
    let mut out: Option<Vec<u8>> = None;
    let mut last_copy: usize = 0;
    let mut pos: usize = 0;
    let placeholder_bytes: &[u8] = inner.redaction_placeholder.as_bytes();
    while let Some(rel) = find_next_trigger_simd(&body[pos..], flags) {
        pos += rel;
        let byte: u8 = body[pos];
        if byte == b'"'
            && let Some((val_start, val_end)) =
                try_match_json_field_value(body, pos, &inner.json_fields)
        {
            counts.json_field = counts.json_field.saturating_add(1);
            if mutate {
                let buf: &mut Vec<u8> = out.get_or_insert_with(|| Vec::with_capacity(len));
                buf.extend_from_slice(&body[last_copy..val_start]);
                buf.extend_from_slice(placeholder_bytes);
                last_copy = val_end;
            }
            pos = val_end + 1;
            continue;
        }
        if byte == b'e'
            && let Some(jwt_end) = try_match_jwt(body, pos)
        {
            counts.jwt = counts.jwt.saturating_add(1);
            if mutate {
                let buf: &mut Vec<u8> = out.get_or_insert_with(|| Vec::with_capacity(len));
                buf.extend_from_slice(&body[last_copy..pos]);
                buf.extend_from_slice(DEFAULT_JWT_PLACEHOLDER.as_bytes());
                last_copy = jwt_end;
            }
            pos = jwt_end;
            continue;
        }
        if byte == b'@'
            && let Some((local_start, domain_end)) = try_match_email(body, pos, last_copy)
        {
            counts.email = counts.email.saturating_add(1);
            if mutate {
                let buf: &mut Vec<u8> = out.get_or_insert_with(|| Vec::with_capacity(len));
                buf.extend_from_slice(&body[last_copy..local_start]);
                if pos - local_start > 1 {
                    buf.push(body[local_start]);
                }
                buf.extend_from_slice(EMAIL_MASK_STARS);
                buf.extend_from_slice(&body[pos..domain_end]);
                last_copy = domain_end;
            }
            pos = domain_end;
            continue;
        }
        if byte.is_ascii_digit() {
            if inner.mask_ssn && try_match_ssn(body, pos) {
                let ssn_end: usize = pos + SSN_BYTE_LEN;
                counts.ssn = counts.ssn.saturating_add(1);
                if mutate {
                    let buf: &mut Vec<u8> = out.get_or_insert_with(|| Vec::with_capacity(len));
                    buf.extend_from_slice(&body[last_copy..pos]);
                    if inner.preserve_ssn_last4 {
                        buf.extend_from_slice(SSN_MASK_PREFIX);
                        buf.extend_from_slice(&body[pos + 7..ssn_end]);
                    } else {
                        buf.extend_from_slice(SSN_MASK_FULL);
                    }
                    last_copy = ssn_end;
                }
                pos = ssn_end;
                continue;
            }
            if inner.mask_credit_cards
                && let Some((pan_end, digit_count)) = try_match_pan(body, pos)
            {
                counts.pan = counts.pan.saturating_add(1);
                if mutate {
                    let buf: &mut Vec<u8> = out.get_or_insert_with(|| Vec::with_capacity(len));
                    buf.extend_from_slice(&body[last_copy..pos]);
                    write_masked_pan(
                        &body[pos..pan_end],
                        digit_count,
                        inner.preserve_pan_last4,
                        buf,
                    );
                    last_copy = pan_end;
                }
                pos = pan_end;
                continue;
            }
        }
        pos += 1;
    }
    if let Some(ref mut buf) = out {
        buf.extend_from_slice(&body[last_copy..]);
    }
    (counts, out)
}

/// Evaluates sensitive headers, compression encoding, and MIME eligibility in a single pass over response headers.
///
/// # Arguments
///
/// - `&mut Response` - Outbound HTTP response whose headers are inspected.
/// - `&ResponseMaskEngineInner` - Compiled header, compression, and MIME policies.
/// - `bool` - When `true`, mutates matching sensitive headers; when `false` (`monitor_only`), only counts matches.
///
/// # Returns
///
/// - `(u32, bool, bool)` - `(header_redactions, is_compressed, mime_eligible)`.
pub(crate) fn process_response_headers_single_pass(
    response: &mut Response,
    inner: &ResponseMaskEngineInner,
    mutate: bool,
) -> (u32, bool, bool) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        return (0, false, inner.target_content_types.is_empty());
    }
    let check_sensitive: bool = !inner.sensitive_headers.is_empty();
    let check_compressed: bool = inner.skip_compressed_responses;
    let placeholder: &str = inner.redaction_placeholder.as_ref();
    let mut matched_count: u32 = 0;
    let mut is_compressed: bool = false;
    let mut mime_seen: bool = false;
    let mut mime_eligible: bool = inner.target_content_types.is_empty();
    let mut keys_to_strip: Vec<String> = Vec::new();
    for (name, values) in headers.iter_mut() {
        let ns: &str = name.as_str();
        let nlen: usize = ns.len();
        if check_compressed
            && !is_compressed
            && nlen == CONTENT_ENCODING.len()
            && ns.eq_ignore_ascii_case(CONTENT_ENCODING)
        {
            for raw in values.iter() {
                for token in raw.split(',') {
                    let trimmed: &str = token.trim();
                    if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(IDENTITY_ENCODING) {
                        is_compressed = true;
                        break;
                    }
                }
                if is_compressed {
                    break;
                }
            }
        }
        if !mime_seen
            && nlen == CONTENT_TYPE.len()
            && ns.eq_ignore_ascii_case(CONTENT_TYPE)
            && let Some(last) = values.back()
        {
            let head: &str = last.split(';').next().unwrap_or(last.as_str()).trim();
            if !head.is_empty() {
                mime_seen = true;
                mime_eligible = inner.matches_media_type(head);
            }
        }
        if check_sensitive && !values.is_empty() && inner.is_sensitive_header(ns) {
            matched_count = matched_count.saturating_add(values.len() as u32);
            if mutate {
                match inner.header_action {
                    MaskHeaderAction::Redact => {
                        for val in values.iter_mut() {
                            val.clear();
                            val.push_str(placeholder);
                        }
                    }
                    MaskHeaderAction::Strip => {
                        keys_to_strip.push(name.clone());
                    }
                }
            }
        }
    }
    if mutate && !keys_to_strip.is_empty() {
        for key in keys_to_strip {
            let _: Option<VecDeque<String>> = headers.remove(&key);
        }
    }
    (matched_count, is_compressed, mime_eligible)
}

/// Inserts or updates a lowercase response header in place avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outbound response header map.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = existing {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Reads `(is_bypassed, is_excluded_path)` from `ctx` attributes in a single compact-map pass.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `(bool, bool)` - `(is_bypassed, summary_is_excluded_path)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_context_flags(ctx: &Context) -> (bool, bool) {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return (false, false);
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut bypassed: bool = false;
        let mut excluded: bool = false;
        for (k, v) in attrs.iter() {
            let ks: &str = k.as_str();
            if ks == ATTR_BYPASS_MAP_KEY {
                bypassed = v.downcast_ref::<bool>().copied().unwrap_or(false);
            } else if ks == ATTR_SUMMARY_MAP_KEY {
                excluded = v.downcast_ref::<ResponseMaskSummary>().is_some_and(
                    |s: &ResponseMaskSummary| {
                        s.get_decision() == ResponseMaskDecision::AllowExcludedPath
                    },
                );
            }
        }
        return (bypassed, excluded);
    }
    let bypassed: bool = attrs
        .get(ATTR_BYPASS_MAP_KEY)
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<bool>().copied())
        .unwrap_or(false);
    let excluded: bool = attrs
        .get(ATTR_SUMMARY_MAP_KEY)
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<ResponseMaskSummary>())
        .is_some_and(|s: &ResponseMaskSummary| {
            s.get_decision() == ResponseMaskDecision::AllowExcludedPath
        });
    (bypassed, excluded)
}

/// Inserts or updates a [`ResponseMaskSummary`] in [`Context`] reusing the existing keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ResponseMaskSummary` - Populated summary snapshot for the current request.
#[inline]
pub(crate) fn store_summary(ctx: &mut Context, summary: ResponseMaskSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ResponseMaskSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}
