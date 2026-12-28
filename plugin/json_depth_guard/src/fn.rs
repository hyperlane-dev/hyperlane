use super::*;

/// Returns the calling worker thread's cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPES`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Inserts `byte` into a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut ByteMask256` - Destination 256-bit prefilter mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_insert(mask: &mut ByteMask256, byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Reports whether `byte` is present in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&ByteMask256` - Prefilter bitset.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &ByteMask256, byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Maps a byte length to its 64-bit length-bitmask bit (`1..=63`, bit `0` marks `>= 64`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    let shift: u32 = if len >= 64 { 0 } else { len as u32 };
    1u64 << shift
}

/// Validates and normalizes a configured path rule or exclusion (leading `/`, no control bytes, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw path pattern from configuration.
///
/// # Returns
///
/// - `Result<String, JsonDepthGuardError>` - Normalized path string or [`JsonDepthGuardError::InvalidPath`].
pub(crate) fn normalize_config_path(raw: &str) -> Result<String, JsonDepthGuardError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(JsonDepthGuardError::InvalidPath(raw.to_owned()));
    }
    for &byte in bytes {
        if byte < 0x21 || byte == 0x7F {
            return Err(JsonDepthGuardError::InvalidPath(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Normalizes an incoming request path in place by borrowing without trailing `/` (except `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Borrowed normalized path slice.
#[inline(always)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() > 1 && bytes[bytes.len() - 1] == b'/' {
        let trimmed: &str = path.trim_end_matches('/');
        if trimmed.is_empty() {
            return ROOT_PATH;
        }
        return trimmed;
    }
    path
}

/// Tests whether normalized `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or descends beneath `prefix` on a `/` boundary.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let pb: &[u8] = path.as_bytes();
    let rb: &[u8] = prefix.as_bytes();
    let rlen: usize = rb.len();
    if pb.len() < rlen || &pb[..rlen] != rb {
        return false;
    }
    pb.len() == rlen || pb[rlen] == b'/'
}

/// Reports whether `status` is one of the allowed HTTP rejection codes (`400`, `413`, or `422`).
///
/// # Arguments
///
/// - `usize` - Candidate HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` when permitted.
#[inline(always)]
pub(crate) fn is_allowed_reject_status(status: usize) -> bool {
    status == STATUS_BAD_REQUEST
        || status == STATUS_PAYLOAD_TOO_LARGE
        || status == STATUS_UNPROCESSABLE_ENTITY
}

/// Returns the HTTP/1.1 reason phrase for a validated rejection status code.
///
/// # Arguments
///
/// - `usize` - Validated status code (`400`, `413`, or `422`).
///
/// # Returns
///
/// - `&'static str` - Canonical HTTP/1.1 reason phrase.
#[inline(always)]
pub(crate) fn status_reason_phrase(status: usize) -> &'static str {
    if status == STATUS_PAYLOAD_TOO_LARGE {
        return REASON_PAYLOAD_TOO_LARGE;
    }
    if status == STATUS_UNPROCESSABLE_ENTITY {
        return REASON_UNPROCESSABLE_ENTITY;
    }
    REASON_BAD_REQUEST
}

/// Maps a [`JsonDepthViolation`] to its dense table index (`0..VIOLATION_VARIANT_COUNT`).
///
/// # Arguments
///
/// - `JsonDepthViolation` - Violation variant.
///
/// # Returns
///
/// - `usize` - Dense index in `0..VIOLATION_VARIANT_COUNT`.
#[inline(always)]
pub(crate) fn violation_index(violation: JsonDepthViolation) -> usize {
    match violation {
        JsonDepthViolation::MaxDepthExceeded => 0,
        JsonDepthViolation::MaxKeysPerObjectExceeded => 1,
        JsonDepthViolation::MaxTotalKeysExceeded => 2,
        JsonDepthViolation::MaxArrayItemsExceeded => 3,
        JsonDepthViolation::MaxStringBytesExceeded => 4,
        JsonDepthViolation::MaxPayloadBytesExceeded => 5,
        JsonDepthViolation::DuplicateKeyDetected => 6,
        JsonDepthViolation::InvalidControlChar => 7,
        JsonDepthViolation::InvalidEscapeSequence => 8,
        JsonDepthViolation::MalformedSyntax => 9,
    }
}

/// Maps a dense table index (`0..VIOLATION_VARIANT_COUNT`) back to its [`JsonDepthViolation`].
///
/// # Arguments
///
/// - `usize` - Dense table index.
///
/// # Returns
///
/// - `JsonDepthViolation` - Corresponding violation variant.
#[inline]
pub(crate) fn violation_from_index(idx: usize) -> JsonDepthViolation {
    match idx {
        0 => JsonDepthViolation::MaxDepthExceeded,
        1 => JsonDepthViolation::MaxKeysPerObjectExceeded,
        2 => JsonDepthViolation::MaxTotalKeysExceeded,
        3 => JsonDepthViolation::MaxArrayItemsExceeded,
        4 => JsonDepthViolation::MaxStringBytesExceeded,
        5 => JsonDepthViolation::MaxPayloadBytesExceeded,
        6 => JsonDepthViolation::DuplicateKeyDetected,
        7 => JsonDepthViolation::InvalidControlChar,
        8 => JsonDepthViolation::InvalidEscapeSequence,
        _ => JsonDepthViolation::MalformedSyntax,
    }
}

/// Returns the static JSON error body for a [`JsonDepthViolation`].
///
/// # Arguments
///
/// - `JsonDepthViolation` - Violation variant.
///
/// # Returns
///
/// - `&'static str` - Preformatted JSON error body.
#[inline(always)]
pub(crate) fn violation_body(violation: JsonDepthViolation) -> &'static str {
    match violation {
        JsonDepthViolation::MaxDepthExceeded => BODY_MAX_DEPTH,
        JsonDepthViolation::MaxKeysPerObjectExceeded => BODY_MAX_KEYS_PER_OBJECT,
        JsonDepthViolation::MaxTotalKeysExceeded => BODY_MAX_TOTAL_KEYS,
        JsonDepthViolation::MaxArrayItemsExceeded => BODY_MAX_ARRAY_ITEMS,
        JsonDepthViolation::MaxStringBytesExceeded => BODY_MAX_STRING_BYTES,
        JsonDepthViolation::MaxPayloadBytesExceeded => BODY_MAX_PAYLOAD_BYTES,
        JsonDepthViolation::DuplicateKeyDetected => BODY_DUPLICATE_KEY,
        JsonDepthViolation::InvalidControlChar => BODY_INVALID_CONTROL_CHAR,
        JsonDepthViolation::InvalidEscapeSequence => BODY_INVALID_ESCAPE,
        JsonDepthViolation::MalformedSyntax => BODY_MALFORMED_SYNTAX,
    }
}

/// Selects the configured HTTP status code for `violation`.
///
/// # Arguments
///
/// - `JsonDepthViolation` - Detected violation.
/// - `usize` - Configured structural/budget `reject_status_code`.
/// - `usize` - Configured `too_large_status_code`.
/// - `usize` - Configured `malformed_status_code`.
///
/// # Returns
///
/// - `usize` - HTTP status code (`400`, `413`, or `422`).
#[inline(always)]
pub(crate) fn violation_status_code(
    violation: JsonDepthViolation,
    reject_status: usize,
    too_large_status: usize,
    malformed_status: usize,
) -> usize {
    match violation {
        JsonDepthViolation::MaxPayloadBytesExceeded => too_large_status,
        JsonDepthViolation::InvalidControlChar
        | JsonDepthViolation::InvalidEscapeSequence
        | JsonDepthViolation::MalformedSyntax => malformed_status,
        JsonDepthViolation::MaxDepthExceeded
        | JsonDepthViolation::MaxKeysPerObjectExceeded
        | JsonDepthViolation::MaxTotalKeysExceeded
        | JsonDepthViolation::MaxArrayItemsExceeded
        | JsonDepthViolation::MaxStringBytesExceeded
        | JsonDepthViolation::DuplicateKeyDetected => reject_status,
    }
}

/// Returns the static diagnostic header label for a [`JsonDepthDecision`].
///
/// # Arguments
///
/// - `JsonDepthDecision` - Final guard decision.
///
/// # Returns
///
/// - `&'static str` - Lowercase ASCII decision label.
#[inline(always)]
pub(crate) fn decision_label(decision: JsonDepthDecision) -> &'static str {
    match decision {
        JsonDepthDecision::Allow => DECISION_LABEL_ALLOW,
        JsonDepthDecision::Skipped => DECISION_LABEL_SKIP,
        JsonDepthDecision::Bypassed => DECISION_LABEL_BYPASS,
        JsonDepthDecision::Blocked => DECISION_LABEL_BLOCK,
        JsonDepthDecision::Monitored => DECISION_LABEL_MONITOR,
    }
}

/// Formats an unsigned `usize` decimal integer into `buf` without heap allocation.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut DecimalStackBuf` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string slice.
#[inline(always)]
pub(crate) fn format_usize_stack(mut val: usize, buf: &mut DecimalStackBuf) -> &str {
    let mut pos: usize = DECIMAL_STACK_CAP;
    loop {
        pos -= 1;
        let digit: u8 = b'0' + ((val % 10) as u8);
        buf[pos].write(digit);
        val /= 10;
        if val == 0 {
            break;
        }
    }
    let ptr: *const u8 = buf.as_ptr().cast::<u8>();
    // SAFETY: `buf[pos..DECIMAL_STACK_CAP]` contains exclusively ASCII digit bytes `'0'..='9'`.
    unsafe { from_utf8_unchecked(from_raw_parts(ptr.add(pos), DECIMAL_STACK_CAP - pos)) }
}

/// Builds a frozen HTTP/1.1 `(full, head)` wire-frame pair for one rejection status and body.
///
/// # Arguments
///
/// - `usize` - Validated HTTP rejection status code (`400`, `413`, or `422`).
/// - `&str` - Preformatted JSON error body.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire_bytes, head_wire_bytes)`.
pub(crate) fn build_frozen_wire_pair(status: usize, body: &str) -> FrozenWirePair {
    let mut status_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let status_str: &str = format_usize_stack(status, &mut status_buf);
    let mut len_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
    let len_str: &str = format_usize_stack(body.len(), &mut len_buf);
    let reason: &str = status_reason_phrase(status);
    let mut head: Vec<u8> = Vec::with_capacity(128 + body.len());
    head.extend_from_slice(WIRE_HTTP11_PREFIX.as_bytes());
    head.extend_from_slice(status_str.as_bytes());
    head.push(b' ');
    head.extend_from_slice(reason.as_bytes());
    head.extend_from_slice(WIRE_CT_HEADER.as_bytes());
    head.extend_from_slice(len_str.as_bytes());
    head.extend_from_slice(WIRE_CRLF_END.as_bytes());
    let head_box: Box<[u8]> = head.clone().into_boxed_slice();
    head.extend_from_slice(body.as_bytes());
    (head.into_boxed_slice(), head_box)
}

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - First byte offset matching `needle`, or `None`.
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
            // SAFETY: SSE2 is mandatory on `x86_64`; every 16-byte load stays within `0..len`.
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
        find_byte_swar(bytes, needle)
    }
}

/// Portable 8-byte SWAR fallback locating `needle` inside `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - First byte offset matching `needle`, or `None`.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
#[inline]
pub(crate) fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    let mut idx: usize = 0;
    let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for &block in chunks {
        let word: u64 = u64::from_le_bytes(block);
        let xored: u64 = word ^ spread;
        let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if hit != 0 {
            return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    for (off, &byte) in tail.iter().enumerate() {
        if byte == needle {
            return Some(idx + off);
        }
    }
    None
}

/// Scans `bytes[start..]` for the next JSON string special byte (`"`, `\`, or control byte `< 0x20`)
/// using 16-byte NEON/SSE2 or 8-byte SWAR vectorization.
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload byte slice.
/// - `usize` - Starting byte offset inside the string literal.
///
/// # Returns
///
/// - `usize` - Byte offset of the first special byte, or `bytes.len()` when none exists.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_string_special_simd(bytes: &[u8], start: usize) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = start;
    #[cfg(target_arch = "aarch64")]
    {
        if len - idx >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; all 16-byte loads stay within `0..len`.
            unsafe {
                let v_quote: uint8x16_t = vdupq_n_u8(b'"');
                let v_bs: uint8x16_t = vdupq_n_u8(b'\\');
                let v_space: uint8x16_t = vdupq_n_u8(0x20);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let special: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)),
                        vcltq_u8(chunk, v_space),
                    );
                    if vmaxvq_u8(special) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(special), 4)),
                            0,
                        );
                        return idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len - idx >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; all 16-byte loads stay within `0..len`.
            unsafe {
                let v_quote: __m128i = _mm_set1_epi8(b'"' as i8);
                let v_bs: __m128i = _mm_set1_epi8(b'\\' as i8);
                let v_neg1: __m128i = _mm_set1_epi8(-1);
                let v_space: __m128i = _mm_set1_epi8(0x20);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let eq_qb: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_quote), _mm_cmpeq_epi8(chunk, v_bs));
                    let ctl: __m128i = _mm_and_si128(
                        _mm_cmplt_epi8(v_neg1, chunk),
                        _mm_cmplt_epi8(chunk, v_space),
                    );
                    let mask: i32 = _mm_movemask_epi8(_mm_or_si128(eq_qb, ctl));
                    if mask != 0 {
                        return idx + (mask.trailing_zeros() as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        return scan_string_special_swar(bytes, idx);
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b == b'"' || b == b'\\' || b < 0x20 {
            return idx;
        }
        idx += 1;
    }
    len
}

/// Portable 8-byte SWAR scanner locating `"`, `\`, or `< 0x20` inside `bytes[start..]`.
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First special byte offset, or `bytes.len()`.
#[cfg(any(test, not(any(target_arch = "aarch64", target_arch = "x86_64"))))]
#[inline]
pub(crate) fn scan_string_special_swar(bytes: &[u8], start: usize) -> usize {
    let mut idx: usize = start;
    let slice: &[u8] = &bytes[start..];
    let (chunks, tail): (&[[u8; 8]], &[u8]) = slice.as_chunks::<8>();
    for &block in chunks {
        let w: u64 = u64::from_le_bytes(block);
        let q_xor: u64 = w ^ SWAR_QUOTE;
        let q_hit: u64 = q_xor.wrapping_sub(SWAR_LO_ONES) & !q_xor & SWAR_HI_BITS;
        let b_xor: u64 = w ^ SWAR_BACKSLASH;
        let b_hit: u64 = b_xor.wrapping_sub(SWAR_LO_ONES) & !b_xor & SWAR_HI_BITS;
        let ctl_hit: u64 = w.wrapping_sub(SWAR_SPACE_20) & !w & SWAR_HI_BITS;
        let any: u64 = (q_hit | b_hit) | ctl_hit;
        if any != 0 {
            return idx + ((any.trailing_zeros() as usize) >> 3);
        }
        idx += 8;
    }
    for (off, &byte) in tail.iter().enumerate() {
        if byte == b'"' || byte == b'\\' || byte < 0x20 {
            return idx + off;
        }
    }
    bytes.len()
}

/// Skips RFC 8259 JSON insignificant whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) from `start`.
///
/// # Arguments
///
/// - `&[u8]` - JSON payload bytes.
/// - `usize` - Starting offset.
///
/// # Returns
///
/// - `usize` - First non-whitespace offset, or `bytes.len()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    let len: usize = bytes.len();
    if idx < len && bytes[idx] > b' ' {
        return idx;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len - idx >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let v_sp: uint8x16_t = vdupq_n_u8(b' ');
                let v_tb: uint8x16_t = vdupq_n_u8(b'\t');
                let v_cr: uint8x16_t = vdupq_n_u8(b'\r');
                let v_lf: uint8x16_t = vdupq_n_u8(b'\n');
                while idx + 16 <= len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let ws: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(c, v_sp), vceqq_u8(c, v_tb)),
                        vorrq_u8(vceqq_u8(c, v_cr), vceqq_u8(c, v_lf)),
                    );
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(ws), 4)),
                        0,
                    );
                    let non_ws: u64 = !nibbles;
                    if non_ws != 0 {
                        return idx + ((non_ws.trailing_zeros() as usize) >> 2);
                    }
                    idx += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len - idx >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every 16-byte load stays within `0..len`.
            unsafe {
                let v_sp: __m128i = _mm_set1_epi8(b' ' as i8);
                let v_tb: __m128i = _mm_set1_epi8(b'\t' as i8);
                let v_cr: __m128i = _mm_set1_epi8(b'\r' as i8);
                let v_lf: __m128i = _mm_set1_epi8(b'\n' as i8);
                while idx + 16 <= len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let ws: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(c, v_sp), _mm_cmpeq_epi8(c, v_tb)),
                        _mm_or_si128(_mm_cmpeq_epi8(c, v_cr), _mm_cmpeq_epi8(c, v_lf)),
                    );
                    let mask: u32 = (_mm_movemask_epi8(ws) as u32) & 0xFFFF;
                    let non_ws: u32 = (!mask) & 0xFFFF;
                    if non_ws != 0 {
                        return idx + (non_ws.trailing_zeros() as usize);
                    }
                    idx += 16;
                }
            }
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
            idx += 1;
        } else {
            break;
        }
    }
    idx
}

/// Reports whether a `Content-Type` header value denotes JSON (`application/json`, `text/json`, or `*/*+json`).
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type is JSON or carries the RFC 6838 `+json` structured syntax suffix.
#[inline]
pub(crate) fn is_json_content_type(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    let media_raw: &[u8] = match find_byte_simd(bytes, b';') {
        Some(pos) => &bytes[..pos],
        None => bytes,
    };
    let media: &[u8] = media_raw.trim_ascii();
    if media.eq_ignore_ascii_case(MIME_APPLICATION_JSON)
        || media.eq_ignore_ascii_case(MIME_TEXT_JSON)
    {
        return true;
    }
    let mlen: usize = media.len();
    if mlen > SUFFIX_PLUS_JSON.len() + 2
        && media[mlen - SUFFIX_PLUS_JSON.len()..].eq_ignore_ascii_case(SUFFIX_PLUS_JSON)
    {
        return find_byte_simd(&media[..mlen - SUFFIX_PLUS_JSON.len()], b'/')
            .is_some_and(|slash: usize| slash > 0 && slash + 1 < mlen - SUFFIX_PLUS_JSON.len());
    }
    false
}

/// Borrows the last `Content-Type` header value on `request` without allocating or small-map SipHash.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_content_type(request: &Request) -> Option<&str> {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.len() == CONTENT_TYPE.len() && k.eq_ignore_ascii_case(CONTENT_TYPE) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Decodes an ASCII hex digit (`0-9`, `a-f`, `A-F`) into its 4-bit nibble value.
///
/// # Arguments
///
/// - `u8` - Candidate ASCII hex byte.
///
/// # Returns
///
/// - `Option<u16>` - Value in `0..=15`, or `None` if not hexadecimal.
#[inline(always)]
pub(crate) fn decode_hex_nibble(byte: u8) -> Option<u16> {
    if byte.is_ascii_digit() {
        return Some(u16::from(byte - b'0'));
    }
    let lower: u8 = byte | 0x20;
    if (b'a'..=b'f').contains(&lower) {
        return Some(u16::from(lower - b'a' + 10));
    }
    None
}

/// Parses a 4-hex-digit `\uXXXX` code unit starting at `bytes[pos]`.
///
/// # Arguments
///
/// - `&[u8]` - Input payload bytes.
/// - `usize` - Offset of the first hex digit immediately following `\u`.
///
/// # Returns
///
/// - `Option<u16>` - Parsed 16-bit code unit, or `None` if truncated or non-hex.
#[inline(always)]
pub(crate) fn parse_hex4(bytes: &[u8], pos: usize) -> Option<u16> {
    if pos + 4 > bytes.len() {
        return None;
    }
    let h0: u16 = decode_hex_nibble(bytes[pos])?;
    let h1: u16 = decode_hex_nibble(bytes[pos + 1])?;
    let h2: u16 = decode_hex_nibble(bytes[pos + 2])?;
    let h3: u16 = decode_hex_nibble(bytes[pos + 3])?;
    Some((h0 << 12) | (h1 << 8) | (h2 << 4) | h3)
}

/// Unescapes a validated JSON key slice containing backslashes into a stack buffer or heap fallback.
///
/// # Arguments
///
/// - `&[u8]` - Validated raw key slice (between opening and closing quotes).
/// - `&'a mut [MaybeUninit<u8>; KEY_UNESCAPE_STACK_CAP]` - Stack scratch buffer.
/// - `&'a mut Option<Vec<u8>>` - Lazy heap fallback for escaped keys longer than `KEY_UNESCAPE_STACK_CAP`.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed decoded key bytes.
fn decode_escaped_key<'a>(
    raw: &[u8],
    stack: &'a mut [MaybeUninit<u8>; KEY_UNESCAPE_STACK_CAP],
    heap: &'a mut Option<Vec<u8>>,
) -> &'a [u8] {
    let mut out_len: usize = 0;
    let mut idx: usize = 0;
    let mut tmp: [u8; 4] = [0u8; 4];
    while idx < raw.len() {
        let b: u8 = raw[idx];
        let emit: &[u8] = if b != b'\\' {
            idx += 1;
            tmp[0] = b;
            &tmp[..1]
        } else {
            idx += 1;
            let esc: u8 = raw[idx];
            idx += 1;
            match esc {
                b'"' => {
                    tmp[0] = b'"';
                    &tmp[..1]
                }
                b'\\' => {
                    tmp[0] = b'\\';
                    &tmp[..1]
                }
                b'/' => {
                    tmp[0] = b'/';
                    &tmp[..1]
                }
                b'b' => {
                    tmp[0] = 0x08;
                    &tmp[..1]
                }
                b'f' => {
                    tmp[0] = 0x0C;
                    &tmp[..1]
                }
                b'n' => {
                    tmp[0] = b'\n';
                    &tmp[..1]
                }
                b'r' => {
                    tmp[0] = b'\r';
                    &tmp[..1]
                }
                b't' => {
                    tmp[0] = b'\t';
                    &tmp[..1]
                }
                _ => {
                    let unit: u16 = parse_hex4(raw, idx).unwrap_or(0);
                    idx += 4;
                    let ch: char = char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}');
                    ch.encode_utf8(&mut tmp).as_bytes()
                }
            }
        };
        if let Some(vec) = heap.as_mut() {
            vec.extend_from_slice(emit);
        } else if out_len + emit.len() <= KEY_UNESCAPE_STACK_CAP {
            let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            // SAFETY: `out_len + emit.len() <= KEY_UNESCAPE_STACK_CAP`.
            unsafe {
                copy_nonoverlapping(emit.as_ptr(), dst.add(out_len), emit.len());
            }
            out_len += emit.len();
        } else {
            let mut vec: Vec<u8> = Vec::with_capacity(out_len + raw.len());
            // SAFETY: `0..out_len` bytes of `stack` were initialized above.
            let prefix: &[u8] = unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), out_len) };
            vec.extend_from_slice(prefix);
            vec.extend_from_slice(emit);
            *heap = Some(vec);
        }
    }
    if let Some(vec) = heap.as_deref() {
        return vec;
    }
    // SAFETY: `0..out_len` bytes of `stack` were initialized above.
    unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), out_len) }
}

/// Checks whether a candidate object key collides with an existing key in `[base..total_len]` and records it.
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload bytes.
/// - `(usize, usize, bool)` - `(raw_start, raw_end, has_escape)` key span.
/// - `usize` - Starting index of the current object's keys in the arena.
/// - `&mut [DupKeyRecord; DUP_KEY_STACK_CAP]` - Fixed stack arena for active keys.
/// - `&mut Option<Vec<DupKeyRecord>>` - Lazy overflow arena beyond `DUP_KEY_STACK_CAP`.
/// - `&mut usize` - Total active key records across the current container stack.
///
/// # Returns
///
/// - `bool` - `true` when a duplicate key was detected in the current object.
pub(crate) fn check_and_record_dup_key(
    payload: &[u8],
    key_span: (usize, usize, bool),
    base: usize,
    stack_arena: &mut [DupKeyRecord; DUP_KEY_STACK_CAP],
    overflow_arena: &mut Option<Vec<DupKeyRecord>>,
    total_len: &mut usize,
) -> bool {
    let (start, end, has_escape): (usize, usize, bool) = key_span;
    let raw_key: &[u8] = &payload[start..end];
    let mut cur_stack: [MaybeUninit<u8>; KEY_UNESCAPE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; KEY_UNESCAPE_STACK_CAP];
    let mut cur_heap: Option<Vec<u8>> = None;
    let decoded_cur: &[u8] = if has_escape {
        decode_escaped_key(raw_key, &mut cur_stack, &mut cur_heap)
    } else {
        raw_key
    };
    let hash: u64 = XxHash3_64::oneshot(decoded_cur);
    let mut idx: usize = base;
    while idx < *total_len {
        let rec: DupKeyRecord = if idx < DUP_KEY_STACK_CAP {
            stack_arena[idx]
        } else {
            overflow_arena
                .as_ref()
                .map_or(DupKeyRecord::default(), |v: &Vec<DupKeyRecord>| {
                    v[idx - DUP_KEY_STACK_CAP]
                })
        };
        if rec.hash == hash {
            let prev_raw: &[u8] = &payload[rec.start..rec.end];
            if !rec.has_escape {
                if prev_raw == decoded_cur {
                    return true;
                }
            } else {
                let mut prev_stack: [MaybeUninit<u8>; KEY_UNESCAPE_STACK_CAP] =
                    [const { MaybeUninit::uninit() }; KEY_UNESCAPE_STACK_CAP];
                let mut prev_heap: Option<Vec<u8>> = None;
                let prev_dec: &[u8] = decode_escaped_key(prev_raw, &mut prev_stack, &mut prev_heap);
                if prev_dec == decoded_cur {
                    return true;
                }
            }
        }
        idx += 1;
    }
    let entry: DupKeyRecord = DupKeyRecord {
        hash,
        start,
        end,
        has_escape,
    };
    if *total_len < DUP_KEY_STACK_CAP {
        stack_arena[*total_len] = entry;
    } else {
        let vec: &mut Vec<DupKeyRecord> =
            overflow_arena.get_or_insert_with(|| Vec::with_capacity(64));
        let over_idx: usize = *total_len - DUP_KEY_STACK_CAP;
        if over_idx < vec.len() {
            vec[over_idx] = entry;
        } else {
            vec.push(entry);
        }
    }
    *total_len += 1;
    false
}

/// Scans one RFC 8259 JSON string literal starting at the opening `"` byte (`bytes[pos] == b'"'`).
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload bytes.
/// - `usize` - Offset of the opening `"` byte.
/// - `usize` - Configured `max_string_bytes` (`0` disables string length capping).
/// - `bool` - Whether strict RFC 8259 escape and control-char validation is active.
///
/// # Returns
///
/// - `Result<(usize, usize, bool), JsonDepthViolation>` - `(next_pos, content_byte_len, has_escape)` or violation.
#[inline]
pub(crate) fn scan_json_string(
    bytes: &[u8],
    open_quote: usize,
    max_string_bytes: usize,
    strict_syntax: bool,
) -> Result<(usize, usize, bool), JsonDepthViolation> {
    let content_start: usize = open_quote + 1;
    let mut cur: usize = content_start;
    let mut has_escape: bool = false;
    loop {
        let hit: usize = scan_string_special_simd(bytes, cur);
        if hit >= bytes.len() {
            return Err(JsonDepthViolation::MalformedSyntax);
        }
        let b: u8 = bytes[hit];
        if b == b'"' {
            let content_len: usize = hit - content_start;
            if max_string_bytes > 0 && content_len > max_string_bytes {
                return Err(JsonDepthViolation::MaxStringBytesExceeded);
            }
            return Ok((hit + 1, content_len, has_escape));
        }
        if b < 0x20 {
            if strict_syntax {
                return Err(JsonDepthViolation::InvalidControlChar);
            }
            cur = hit + 1;
            continue;
        }
        has_escape = true;
        if hit + 1 >= bytes.len() {
            return Err(JsonDepthViolation::InvalidEscapeSequence);
        }
        let esc: u8 = bytes[hit + 1];
        match esc {
            b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                cur = hit + 2;
            }
            b'u' => {
                if strict_syntax && parse_hex4(bytes, hit + 2).is_none() {
                    return Err(JsonDepthViolation::InvalidEscapeSequence);
                }
                if hit + 6 > bytes.len() {
                    return Err(JsonDepthViolation::InvalidEscapeSequence);
                }
                cur = hit + 6;
            }
            _ => {
                if strict_syntax {
                    return Err(JsonDepthViolation::InvalidEscapeSequence);
                }
                cur = hit + 2;
            }
        }
    }
}

/// Scans one RFC 8259 JSON number literal starting at `bytes[start]`.
///
/// # Arguments
///
/// - `&[u8]` - Full JSON payload bytes.
/// - `usize` - Starting byte offset (`b'-'` or `b'0'..=b'9'`).
///
/// # Returns
///
/// - `Result<usize, JsonDepthViolation>` - Next byte offset after the number, or [`JsonDepthViolation::MalformedSyntax`].
#[inline]
pub(crate) fn scan_json_number(bytes: &[u8], start: usize) -> Result<usize, JsonDepthViolation> {
    let len: usize = bytes.len();
    let mut idx: usize = start;
    if bytes[idx] == b'-' {
        idx += 1;
        if idx >= len {
            return Err(JsonDepthViolation::MalformedSyntax);
        }
    }
    if bytes[idx] == b'0' {
        idx += 1;
        if idx < len && bytes[idx].is_ascii_digit() {
            return Err(JsonDepthViolation::MalformedSyntax);
        }
    } else if (b'1'..=b'9').contains(&bytes[idx]) {
        idx += 1;
        while idx < len && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    } else {
        return Err(JsonDepthViolation::MalformedSyntax);
    }
    if idx < len && bytes[idx] == b'.' {
        idx += 1;
        if idx >= len || !bytes[idx].is_ascii_digit() {
            return Err(JsonDepthViolation::MalformedSyntax);
        }
        while idx < len && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    if idx < len && (bytes[idx] == b'e' || bytes[idx] == b'E') {
        idx += 1;
        if idx < len && (bytes[idx] == b'+' || bytes[idx] == b'-') {
            idx += 1;
        }
        if idx >= len || !bytes[idx].is_ascii_digit() {
            return Err(JsonDepthViolation::MalformedSyntax);
        }
        while idx < len && bytes[idx].is_ascii_digit() {
            idx += 1;
        }
    }
    Ok(idx)
}

/// Computes the next [`ParserExpect`] state after completing any JSON value at nesting `depth`.
///
/// # Arguments
///
/// - `usize` - Current container nesting depth.
/// - `&[u64; 4]` - 32-byte container-kind bitset (`1` = Object, `0` = Array).
///
/// # Returns
///
/// - `ParserExpect` - Next parser expectation.
#[inline(always)]
fn expect_after_value(depth: usize, container_is_obj: &[u64; 4]) -> ParserExpect {
    if depth == 0 {
        return ParserExpect::EndOfInput;
    }
    let top: usize = depth - 1;
    let is_obj: bool = ((container_is_obj[top >> 6] >> (top & 63)) & 1) != 0;
    if is_obj {
        ParserExpect::ObjectCommaOrEnd
    } else {
        ParserExpect::ArrayCommaOrEnd
    }
}

/// Executes a single-pass stack-only zero-DOM RFC 8259 JSON structural and DoS scan over `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON payload bytes.
/// - `JsonDepthLimits` - Active structural, key/array/string/payload, duplicate-key, and syntax limits.
///
/// # Returns
///
/// - `JsonScanMetrics` - Observed structural metrics and first detected violation, if any.
pub(crate) fn scan_json_payload(bytes: &[u8], limits: JsonDepthLimits) -> JsonScanMetrics {
    let mut metrics: JsonScanMetrics = JsonScanMetrics {
        payload_bytes: bytes.len(),
        ..JsonScanMetrics::default()
    };
    if bytes.len() > limits.max_payload_bytes {
        metrics.violation = Some(JsonDepthViolation::MaxPayloadBytesExceeded);
        return metrics;
    }
    let max_depth_limit: usize = usize::from(limits.max_depth);
    let mut container_is_obj: [u64; 4] = [0u64; 4];
    let mut level_counts: [u32; MAX_SUPPORTED_JSON_DEPTH as usize] =
        [0u32; MAX_SUPPORTED_JSON_DEPTH as usize];
    let mut dup_bases: [usize; MAX_SUPPORTED_JSON_DEPTH as usize] =
        [0usize; MAX_SUPPORTED_JSON_DEPTH as usize];
    let mut dup_stack: [DupKeyRecord; DUP_KEY_STACK_CAP] =
        [DupKeyRecord::default(); DUP_KEY_STACK_CAP];
    let mut dup_overflow: Option<Vec<DupKeyRecord>> = None;
    let mut dup_total_len: usize = 0;
    let mut depth: usize = 0;
    let mut expect: ParserExpect = ParserExpect::Value;
    let mut idx: usize = skip_json_ws(bytes, 0);
    let len: usize = bytes.len();
    if idx >= len {
        metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
        return metrics;
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        match expect {
            ParserExpect::Value | ParserExpect::ArrayValueOrEnd => {
                if expect == ParserExpect::ArrayValueOrEnd && byte == b']' {
                    depth -= 1;
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = expect_after_value(depth, &container_is_obj);
                    continue;
                }
                if depth > 0 {
                    let top: usize = depth - 1;
                    let is_obj: bool = ((container_is_obj[top >> 6] >> (top & 63)) & 1) != 0;
                    if !is_obj {
                        let next_items: u32 = level_counts[top].saturating_add(1);
                        level_counts[top] = next_items;
                        if next_items > metrics.max_array_items_seen {
                            metrics.max_array_items_seen = next_items;
                        }
                        if limits.max_array_items > 0 && next_items > limits.max_array_items {
                            metrics.violation = Some(JsonDepthViolation::MaxArrayItemsExceeded);
                            return metrics;
                        }
                    }
                }
                match byte {
                    b'{' => {
                        let next_depth: usize = depth + 1;
                        if next_depth > max_depth_limit {
                            metrics.violation = Some(JsonDepthViolation::MaxDepthExceeded);
                            return metrics;
                        }
                        container_is_obj[depth >> 6] |= 1u64 << (depth & 63);
                        level_counts[depth] = 0;
                        if limits.reject_duplicate_keys {
                            dup_bases[depth] = dup_total_len;
                        }
                        depth = next_depth;
                        if (depth as u16) > metrics.max_depth_seen {
                            metrics.max_depth_seen = depth as u16;
                        }
                        idx = skip_json_ws(bytes, idx + 1);
                        expect = ParserExpect::ObjectKeyOrEnd;
                    }
                    b'[' => {
                        let next_depth: usize = depth + 1;
                        if next_depth > max_depth_limit {
                            metrics.violation = Some(JsonDepthViolation::MaxDepthExceeded);
                            return metrics;
                        }
                        container_is_obj[depth >> 6] &= !(1u64 << (depth & 63));
                        level_counts[depth] = 0;
                        depth = next_depth;
                        if (depth as u16) > metrics.max_depth_seen {
                            metrics.max_depth_seen = depth as u16;
                        }
                        idx = skip_json_ws(bytes, idx + 1);
                        expect = ParserExpect::ArrayValueOrEnd;
                    }
                    b'"' => {
                        let (next_idx, str_len, _): (usize, usize, bool) = match scan_json_string(
                            bytes,
                            idx,
                            limits.max_string_bytes,
                            limits.strict_syntax,
                        ) {
                            Ok(res) => res,
                            Err(viol) => {
                                metrics.violation = Some(viol);
                                return metrics;
                            }
                        };
                        if str_len > metrics.max_string_bytes_seen {
                            metrics.max_string_bytes_seen = str_len;
                        }
                        idx = skip_json_ws(bytes, next_idx);
                        expect = expect_after_value(depth, &container_is_obj);
                    }
                    b't' => {
                        if idx + 4 > len || &bytes[idx + 1..idx + 4] != LITERAL_RUE {
                            metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                            return metrics;
                        }
                        idx = skip_json_ws(bytes, idx + 4);
                        expect = expect_after_value(depth, &container_is_obj);
                    }
                    b'f' => {
                        if idx + 5 > len || &bytes[idx + 1..idx + 5] != LITERAL_ALSE {
                            metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                            return metrics;
                        }
                        idx = skip_json_ws(bytes, idx + 5);
                        expect = expect_after_value(depth, &container_is_obj);
                    }
                    b'n' => {
                        if idx + 4 > len || &bytes[idx + 1..idx + 4] != LITERAL_ULL {
                            metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                            return metrics;
                        }
                        idx = skip_json_ws(bytes, idx + 4);
                        expect = expect_after_value(depth, &container_is_obj);
                    }
                    b'-' | b'0'..=b'9' => {
                        let next_idx: usize = match scan_json_number(bytes, idx) {
                            Ok(pos) => pos,
                            Err(viol) => {
                                metrics.violation = Some(viol);
                                return metrics;
                            }
                        };
                        idx = skip_json_ws(bytes, next_idx);
                        expect = expect_after_value(depth, &container_is_obj);
                    }
                    _ => {
                        metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                        return metrics;
                    }
                }
            }
            ParserExpect::ObjectKeyOrEnd | ParserExpect::ObjectKey => {
                if expect == ParserExpect::ObjectKeyOrEnd && byte == b'}' {
                    depth -= 1;
                    if limits.reject_duplicate_keys {
                        dup_total_len = dup_bases[depth];
                    }
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = expect_after_value(depth, &container_is_obj);
                    continue;
                }
                if byte != b'"' {
                    metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                    return metrics;
                }
                let key_start: usize = idx + 1;
                let (next_idx, str_len, has_escape): (usize, usize, bool) = match scan_json_string(
                    bytes,
                    idx,
                    limits.max_string_bytes,
                    limits.strict_syntax,
                ) {
                    Ok(res) => res,
                    Err(viol) => {
                        metrics.violation = Some(viol);
                        return metrics;
                    }
                };
                if str_len > metrics.max_string_bytes_seen {
                    metrics.max_string_bytes_seen = str_len;
                }
                let top: usize = depth - 1;
                let next_obj_keys: u32 = level_counts[top].saturating_add(1);
                level_counts[top] = next_obj_keys;
                if next_obj_keys > metrics.max_object_keys_seen {
                    metrics.max_object_keys_seen = next_obj_keys;
                }
                if limits.max_keys_per_object > 0 && next_obj_keys > limits.max_keys_per_object {
                    metrics.violation = Some(JsonDepthViolation::MaxKeysPerObjectExceeded);
                    return metrics;
                }
                let next_total: u32 = metrics.total_keys.saturating_add(1);
                metrics.total_keys = next_total;
                if limits.max_total_keys > 0 && next_total > limits.max_total_keys {
                    metrics.violation = Some(JsonDepthViolation::MaxTotalKeysExceeded);
                    return metrics;
                }
                if limits.reject_duplicate_keys
                    && check_and_record_dup_key(
                        bytes,
                        (key_start, key_start + str_len, has_escape),
                        dup_bases[top],
                        &mut dup_stack,
                        &mut dup_overflow,
                        &mut dup_total_len,
                    )
                {
                    metrics.violation = Some(JsonDepthViolation::DuplicateKeyDetected);
                    return metrics;
                }
                idx = skip_json_ws(bytes, next_idx);
                expect = ParserExpect::ObjectColon;
            }
            ParserExpect::ObjectColon => {
                if byte != b':' {
                    metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                    return metrics;
                }
                idx = skip_json_ws(bytes, idx + 1);
                expect = ParserExpect::Value;
            }
            ParserExpect::ObjectCommaOrEnd => {
                if byte == b',' {
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = ParserExpect::ObjectKey;
                } else if byte == b'}' {
                    depth -= 1;
                    if limits.reject_duplicate_keys {
                        dup_total_len = dup_bases[depth];
                    }
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = expect_after_value(depth, &container_is_obj);
                } else {
                    metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                    return metrics;
                }
            }
            ParserExpect::ArrayCommaOrEnd => {
                if byte == b',' {
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = ParserExpect::Value;
                } else if byte == b']' {
                    depth -= 1;
                    idx = skip_json_ws(bytes, idx + 1);
                    expect = expect_after_value(depth, &container_is_obj);
                } else {
                    metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                    return metrics;
                }
            }
            ParserExpect::EndOfInput => {
                metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
                return metrics;
            }
        }
    }
    if expect != ParserExpect::EndOfInput {
        metrics.violation = Some(JsonDepthViolation::MalformedSyntax);
    }
    metrics
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline(always)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Reads the stored [`JsonDepthGuardSummary`] from `ctx` without allocating or small-map SipHash.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<JsonDepthGuardSummary>` - Copied summary if present.
#[inline(always)]
pub(crate) fn load_summary(ctx: &Context) -> Option<JsonDepthGuardSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot_ref: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)
    };
    slot_ref
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<JsonDepthGuardSummary>())
        .copied()
}

/// Stores a pre-allocated [`JsonDepthGuardSummary`] reference on `ctx`, skipping atomic refcount churn when unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&ArcAnySendSync` - Pre-allocated shared summary slot reference.
#[inline(always)]
pub(crate) fn store_summary_ref(ctx: &mut Context, value: &ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::clone(value));
}

/// Stores `summary` on `ctx`, mutating any uniquely owned keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `JsonDepthGuardSummary` - Per-request evaluation summary.
#[inline(always)]
pub(crate) fn store_summary(ctx: &mut Context, summary: JsonDepthGuardSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<JsonDepthGuardSummary>()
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

/// Writes `X-Json-Guard-Depth` and `X-Json-Guard-Decision` response headers in a single pass or batch.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Decimal depth string slice.
/// - `&str` - Static decision label slice.
#[inline]
pub(crate) fn write_guard_response_headers(response: &mut Response, depth: &str, decision: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        headers.reserve(2);
        let mut dq0: VecDeque<String> = VecDeque::with_capacity(1);
        dq0.push_back(depth.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_X_JSON_GUARD_DEPTH.to_owned(), dq0);
        let mut dq1: VecDeque<String> = VecDeque::with_capacity(1);
        dq1.push_back(decision.to_owned());
        let _: Option<VecDeque<String>> =
            headers.insert(HEADER_X_JSON_GUARD_DECISION.to_owned(), dq1);
        return;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found_mask: u8 = 0;
        for (k, vals) in headers.iter_mut() {
            let ks: &str = k.as_str();
            if ks == HEADER_X_JSON_GUARD_DEPTH {
                found_mask |= 1;
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != depth {
                        first.clear();
                        first.push_str(depth);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(depth.to_owned());
                }
            } else if ks == HEADER_X_JSON_GUARD_DECISION {
                found_mask |= 2;
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != decision {
                        first.clear();
                        first.push_str(decision);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(decision.to_owned());
                }
            }
        }
        if (found_mask & 1) == 0 {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(depth.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_X_JSON_GUARD_DEPTH.to_owned(), dq);
        }
        if (found_mask & 2) == 0 {
            let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
            dq.push_back(decision.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_X_JSON_GUARD_DECISION.to_owned(), dq);
        }
        return;
    }
    let _: &mut Response = response.set_header(HEADER_X_JSON_GUARD_DEPTH, depth);
    let _: &mut Response = response.set_header(HEADER_X_JSON_GUARD_DECISION, decision);
}
