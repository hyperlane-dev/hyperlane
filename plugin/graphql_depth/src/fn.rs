use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPES`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    GRAPHQL_DEPTH_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Inserts `byte` into a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut ByteMask256` - Destination 256-bit mask.
/// - `u8` - Byte value to record.
#[inline(always)]
pub(crate) fn mask256_insert(mask: &mut ByteMask256, byte: u8) {
    let lane: usize = usize::from(byte >> 6);
    let shift: u32 = u32::from(byte & 63);
    mask[lane] |= 1u64 << shift;
}

/// Reports whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&ByteMask256` - 256-bit prefilter mask.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &ByteMask256, byte: u8) -> bool {
    let lane: usize = usize::from(byte >> 6);
    let shift: u32 = u32::from(byte & 63);
    ((mask[lane] >> shift) & 1) != 0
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
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    let shift: u32 = if len >= 64 { 0 } else { len as u32 };
    1u64 << shift
}

/// Validates and normalizes an endpoint path or prefix (leading `/`, no control bytes, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Candidate endpoint path or prefix.
///
/// # Returns
///
/// - `Result<String, GraphQlDepthError>` - Normalized path or [`GraphQlDepthError::InvalidPath`].
pub(crate) fn normalize_endpoint_path(raw: &str) -> Result<String, GraphQlDepthError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != b'/' {
        return Err(GraphQlDepthError::InvalidPath(raw.to_owned()));
    }
    let mut idx: usize = 0;
    while idx < bytes.len() {
        let b: u8 = bytes[idx];
        if b < 0x21 || b == 0x7F {
            return Err(GraphQlDepthError::InvalidPath(raw.to_owned()));
        }
        idx += 1;
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::from("/"));
    }
    Ok(trimmed.to_owned())
}

/// Validates that `name` is a non-empty GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`).
///
/// # Arguments
///
/// - `&str` - Candidate GraphQL field name.
///
/// # Returns
///
/// - `bool` - `true` when `name` is a valid GraphQL identifier.
#[inline]
pub(crate) fn is_valid_graphql_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || !GQL_NAME_START_LUT[bytes[0] as usize] {
        return false;
    }
    let mut idx: usize = 1;
    while idx < bytes.len() {
        if !GQL_NAME_CONT_LUT[bytes[idx] as usize] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Reports whether `status` is one of the allowed HTTP rejection status codes (`400`, `413`, `429`).
///
/// # Arguments
///
/// - `usize` - Candidate HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` when supported.
#[inline]
pub(crate) fn is_allowed_reject_status(status: usize) -> bool {
    status == 400 || status == 413 || status == 429
}

/// Returns the HTTP/1.1 reason phrase for a validated rejection status code.
///
/// # Arguments
///
/// - `usize` - Validated rejection status code (`400`, `413`, or `429`).
///
/// # Returns
///
/// - `&'static str` - Canonical HTTP/1.1 reason phrase.
#[inline]
pub(crate) fn reject_status_reason(status: usize) -> &'static str {
    if status == 413 {
        return REASON_PAYLOAD_TOO_LARGE;
    }
    if status == 429 {
        return REASON_TOO_MANY_REQUESTS;
    }
    REASON_BAD_REQUEST
}

/// Maps a [`GraphQlDepthViolation`] to its dense array index (`0..VIOLATION_VARIANT_COUNT`).
///
/// # Arguments
///
/// - `GraphQlDepthViolation` - Violation variant.
///
/// # Returns
///
/// - `usize` - Dense index in `0..VIOLATION_VARIANT_COUNT`.
#[inline(always)]
pub(crate) fn violation_index(violation: GraphQlDepthViolation) -> usize {
    match violation {
        GraphQlDepthViolation::MaxDepthExceeded => 0,
        GraphQlDepthViolation::MaxComplexityExceeded => 1,
        GraphQlDepthViolation::MaxAliasesExceeded => 2,
        GraphQlDepthViolation::MaxDirectivesExceeded => 3,
        GraphQlDepthViolation::MaxRootFieldsExceeded => 4,
        GraphQlDepthViolation::MaxTotalFieldsExceeded => 5,
        GraphQlDepthViolation::MaxBatchOperationsExceeded => 6,
        GraphQlDepthViolation::IntrospectionBlocked => 7,
        GraphQlDepthViolation::MaxTokensExceeded => 8,
        GraphQlDepthViolation::MaxQueryBytesExceeded => 9,
        GraphQlDepthViolation::CyclicFragmentDetected => 10,
        GraphQlDepthViolation::MalformedQuery => 11,
    }
}

/// Returns the precomputed GraphQL JSON error body for a [`GraphQlDepthViolation`].
///
/// # Arguments
///
/// - `GraphQlDepthViolation` - Violation variant.
///
/// # Returns
///
/// - `&'static str` - GraphQL-spec-compliant JSON error envelope.
#[inline(always)]
pub(crate) fn violation_body(violation: GraphQlDepthViolation) -> &'static str {
    match violation {
        GraphQlDepthViolation::MaxDepthExceeded => BODY_DEPTH_LIMIT,
        GraphQlDepthViolation::MaxComplexityExceeded => BODY_COMPLEXITY_LIMIT,
        GraphQlDepthViolation::MaxAliasesExceeded => BODY_ALIAS_LIMIT,
        GraphQlDepthViolation::MaxDirectivesExceeded => BODY_DIRECTIVE_LIMIT,
        GraphQlDepthViolation::MaxRootFieldsExceeded => BODY_ROOT_FIELD_LIMIT,
        GraphQlDepthViolation::MaxTotalFieldsExceeded => BODY_TOTAL_FIELD_LIMIT,
        GraphQlDepthViolation::MaxBatchOperationsExceeded => BODY_BATCH_LIMIT,
        GraphQlDepthViolation::IntrospectionBlocked => BODY_INTROSPECTION_BLOCKED,
        GraphQlDepthViolation::MaxTokensExceeded => BODY_TOKEN_LIMIT,
        GraphQlDepthViolation::MaxQueryBytesExceeded => BODY_QUERY_TOO_LARGE,
        GraphQlDepthViolation::CyclicFragmentDetected => BODY_CYCLIC_FRAGMENT,
        GraphQlDepthViolation::MalformedQuery => BODY_MALFORMED_QUERY,
    }
}

/// Returns the [`GraphQlDepthViolation`] corresponding to a dense table index (`0..VIOLATION_VARIANT_COUNT`).
///
/// # Arguments
///
/// - `usize` - Dense table index.
///
/// # Returns
///
/// - `GraphQlDepthViolation` - Corresponding violation variant.
#[inline]
pub(crate) fn violation_from_index(idx: usize) -> GraphQlDepthViolation {
    match idx {
        0 => GraphQlDepthViolation::MaxDepthExceeded,
        1 => GraphQlDepthViolation::MaxComplexityExceeded,
        2 => GraphQlDepthViolation::MaxAliasesExceeded,
        3 => GraphQlDepthViolation::MaxDirectivesExceeded,
        4 => GraphQlDepthViolation::MaxRootFieldsExceeded,
        5 => GraphQlDepthViolation::MaxTotalFieldsExceeded,
        6 => GraphQlDepthViolation::MaxBatchOperationsExceeded,
        7 => GraphQlDepthViolation::IntrospectionBlocked,
        8 => GraphQlDepthViolation::MaxTokensExceeded,
        9 => GraphQlDepthViolation::MaxQueryBytesExceeded,
        10 => GraphQlDepthViolation::CyclicFragmentDetected,
        _ => GraphQlDepthViolation::MalformedQuery,
    }
}

/// Builds a pre-frozen HTTP/1.1 rejection wire frame (full body or `HEAD` headers-only).
///
/// # Arguments
///
/// - `usize` - HTTP status code (`400`, `413`, or `429`).
/// - `&str` - GraphQL JSON error body.
/// - `bool` - When `true`, omits the body bytes for `HEAD` responses while keeping `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable HTTP/1.1 wire frame.
pub(crate) fn build_frozen_wire_frame(status: usize, body: &str, head_only: bool) -> Box<[u8]> {
    let reason: &str = reject_status_reason(status);
    let mut frame: String = String::with_capacity(128 + body.len());
    let _: fmt::Result = fmt::write(
        &mut frame,
        format_args!(
            "HTTP/1.1 {status} {reason}\r\ncontent-type: {CONTENT_TYPE_GRAPHQL_JSON}\r\ncontent-length: {}\r\n\r\n",
            body.len()
        ),
    );
    if !head_only {
        frame.push_str(body);
    }
    frame.into_bytes().into_boxed_slice()
}

/// Reports whether normalized `path` matches segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized segment prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[inline(always)]
pub(crate) fn path_matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pbytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = pref_bytes.len();
    if pbytes.len() < plen {
        return false;
    }
    if pbytes.len() > plen && pbytes[plen] != b'/' {
        return false;
    }
    &pbytes[..plen] == pref_bytes
}

/// Formats `value` as ASCII decimal into `buf` with zero heap allocations.
///
/// # Arguments
///
/// - `u32` - Integer value to format.
/// - `&mut U32StackBuf` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Valid UTF-8 decimal string slice inside `buf`.
#[inline]
pub(crate) fn format_u32_stack(mut value: u32, buf: &mut U32StackBuf) -> &str {
    let mut pos: usize = U32_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(b'0' + (value as u8));
    }
    let len: usize = U32_STACK_BUF_LEN - pos;
    // SAFETY: Every byte in `pos..U32_STACK_BUF_LEN` was initialized with ASCII digits `0..=9`.
    unsafe {
        let slice: &[u8] = from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), len);
        from_utf8_unchecked(slice)
    }
}

/// Reports whether `b` is a GraphQL ignored whitespace or comma byte (`' '`, `'\t'`, `'\r'`, `'\n'`, `','`).
///
/// # Arguments
///
/// - `u8` - Input byte.
///
/// # Returns
///
/// - `bool` - `true` when `b` is ignored whitespace or comma.
#[inline(always)]
pub(crate) fn is_gql_ws_or_comma(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' || b == b','
}

/// Reports whether `b` is JSON whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
///
/// # Arguments
///
/// - `u8` - Input byte.
///
/// # Returns
///
/// - `bool` - `true` when `b` is JSON whitespace.
#[inline(always)]
pub(crate) fn is_json_ws(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == b'\n'
}

/// Advances `pos` past contiguous GraphQL whitespace and comma bytes using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First offset at or after `pos` that is not whitespace or comma, or `bytes.len()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn skip_gql_ws_simd(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    if pos >= len || !is_gql_ws_or_comma(bytes[pos]) {
        return pos;
    }
    pos += 1;
    if pos >= len || !is_gql_ws_or_comma(bytes[pos]) {
        return pos;
    }
    pos += 1;
    #[cfg(target_arch = "aarch64")]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let lo_lut: uint8x16_t = vld1q_u8(GQL_WS_LO_LUT.as_ptr());
                let hi_lut: uint8x16_t = vld1q_u8(GQL_WS_HI_LUT.as_ptr());
                let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
                let v_zero: uint8x16_t = vdupq_n_u8(0);
                while pos + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                    let ok: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f)),
                        vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(chunk)),
                    );
                    if vminvq_u8(ok) == 0 {
                        let not_ws: uint8x16_t = vceqq_u8(ok, v_zero);
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_ws), 4)),
                            0,
                        );
                        return pos + ((nibbles.trailing_zeros() as usize) >> 2);
                    }
                    pos += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSSE3 is enabled at compile time and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let lo_lut: __m128i = _mm_loadu_si128(GQL_WS_LO_LUT.as_ptr().cast::<__m128i>());
                let hi_lut: __m128i = _mm_loadu_si128(GQL_WS_HI_LUT.as_ptr().cast::<__m128i>());
                let mask_0f: __m128i = _mm_set1_epi8(0x0F);
                let v_zero: __m128i = _mm_set1_epi8(0);
                while pos + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let lo: __m128i = _mm_and_si128(chunk, mask_0f);
                    let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), mask_0f);
                    let ok: __m128i =
                        _mm_and_si128(_mm_shuffle_epi8(lo_lut, lo), _mm_shuffle_epi8(hi_lut, hi));
                    let not_ws_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero));
                    if not_ws_mask != 0 {
                        return pos + (not_ws_mask.trailing_zeros() as usize);
                    }
                    pos += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let vsp: __m128i = _mm_set1_epi8(b' ' as i8);
                let vtb: __m128i = _mm_set1_epi8(b'\t' as i8);
                let vcr: __m128i = _mm_set1_epi8(b'\r' as i8);
                let vlf: __m128i = _mm_set1_epi8(b'\n' as i8);
                let vcm: __m128i = _mm_set1_epi8(b',' as i8);
                while pos + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let m1: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vsp), _mm_cmpeq_epi8(chunk, vtb));
                    let m2: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vcr), _mm_cmpeq_epi8(chunk, vlf));
                    let ws: __m128i =
                        _mm_or_si128(_mm_or_si128(m1, m2), _mm_cmpeq_epi8(chunk, vcm));
                    let mask: i32 = _mm_movemask_epi8(ws);
                    if mask != 0xFFFF {
                        let non_ws: u32 = (!mask) as u32;
                        return pos + (non_ws.trailing_zeros() as usize);
                    }
                    pos += 16;
                }
            }
        }
    }
    while pos < len && is_gql_ws_or_comma(bytes[pos]) {
        pos += 1;
    }
    pos
}

/// Finds the first offset of `b'\n'` at or after `pos` using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - Offset of `b'\n'`, or `bytes.len()` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_newline_simd(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let vlf: uint8x16_t = vdupq_n_u8(b'\n');
                while pos + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                    let eq: uint8x16_t = vceqq_u8(chunk, vlf);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        return pos + ((nibbles.trailing_zeros() as usize) >> 2);
                    }
                    pos += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let vlf: __m128i = _mm_set1_epi8(b'\n' as i8);
                while pos + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vlf));
                    if mask != 0 {
                        return pos + (mask.trailing_zeros() as usize);
                    }
                    pos += 16;
                }
            }
        }
    }
    while pos < len && bytes[pos] != b'\n' {
        pos += 1;
    }
    pos
}

/// Finds the first offset of `b'"'` or `b'\\'` at or after `pos` using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - Offset of the first quote or backslash, or `bytes.len()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_quote_or_backslash_simd(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let vqt: uint8x16_t = vdupq_n_u8(b'"');
                let vbs: uint8x16_t = vdupq_n_u8(b'\\');
                while pos + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                    let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vqt), vceqq_u8(chunk, vbs));
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return pos + ((nibbles.trailing_zeros() as usize) >> 2);
                    }
                    pos += 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if pos + 16 <= len {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and `pos + 16 <= len` keeps every load in bounds.
            unsafe {
                let vqt: __m128i = _mm_set1_epi8(b'"' as i8);
                let vbs: __m128i = _mm_set1_epi8(b'\\' as i8);
                while pos + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vqt), _mm_cmpeq_epi8(chunk, vbs));
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return pos + (mask.trailing_zeros() as usize);
                    }
                    pos += 16;
                }
            }
        }
    }
    while pos < len {
        let b: u8 = bytes[pos];
        if b == b'"' || b == b'\\' {
            return pos;
        }
        pos += 1;
    }
    len
}

/// Skips GraphQL ignored tokens (whitespace, commas, and `# ...` comments).
///
/// # Arguments
///
/// - `&[u8]` - GraphQL query bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - Offset of the next significant GraphQL byte, or `bytes.len()`.
#[inline]
pub(crate) fn skip_gql_ignored(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    loop {
        pos = skip_gql_ws_simd(bytes, pos);
        if pos < len && bytes[pos] == b'#' {
            pos = find_newline_simd(bytes, pos + 1);
            continue;
        }
        return pos;
    }
}

/// Scans past a GraphQL single-line (`"..."`) or block (`"""..."""`) string literal.
///
/// # Arguments
///
/// - `&[u8]` - GraphQL query bytes.
/// - `usize` - Offset of the opening `'"'`.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset immediately after the closing quote(s), or `None` if unterminated.
pub(crate) fn skip_gql_string(bytes: &[u8], start: usize) -> Option<usize> {
    let len: usize = bytes.len();
    if bytes[start..].starts_with(b"\"\"\"") {
        let mut pos: usize = start + 3;
        while pos < len {
            let next: usize = find_quote_or_backslash_simd(bytes, pos);
            if next >= len {
                return None;
            }
            if bytes[next] == b'\\' {
                if bytes[next..].starts_with(b"\\\"\"\"") {
                    pos = next + 4;
                } else {
                    pos = next + 1;
                }
            } else if bytes[next..].starts_with(b"\"\"\"") {
                return Some(next + 3);
            } else {
                pos = next + 1;
            }
        }
        return None;
    }
    let mut pos: usize = start + 1;
    loop {
        let next: usize = find_quote_or_backslash_simd(bytes, pos);
        if next >= len {
            return None;
        }
        if bytes[next] == b'\\' {
            if next + 1 >= len {
                return None;
            }
            pos = next + 2;
        } else {
            return Some(next + 1);
        }
    }
}

/// Scans a GraphQL identifier starting at `start` (`GQL_NAME_START_LUT[bytes[start]] == true`).
///
/// # Arguments
///
/// - `&[u8]` - GraphQL query bytes.
/// - `usize` - Start offset of the identifier.
///
/// # Returns
///
/// - `usize` - End offset immediately after the identifier.
#[inline(always)]
pub(crate) fn scan_gql_name_end(bytes: &[u8], start: usize) -> usize {
    let len: usize = bytes.len();
    let mut pos: usize = start + 1;
    while pos < len && GQL_NAME_CONT_LUT[bytes[pos] as usize] {
        pos += 1;
    }
    pos
}

/// Scans a GraphQL numeric literal starting at `start`.
///
/// # Arguments
///
/// - `&[u8]` - GraphQL query bytes.
/// - `usize` - Start offset of the numeric literal.
///
/// # Returns
///
/// - `usize` - End offset immediately after the number.
#[inline]
pub(crate) fn scan_gql_number_end(bytes: &[u8], start: usize) -> usize {
    let len: usize = bytes.len();
    let mut pos: usize = start + 1;
    while pos < len {
        let b: u8 = bytes[pos];
        let is_num_char: bool =
            b.is_ascii_digit() || b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-';
        if !is_num_char {
            break;
        }
        pos += 1;
    }
    pos
}

/// Reports whether `field_name` is a blocked GraphQL introspection field under the active policy.
///
/// # Arguments
///
/// - `&[u8]` - Field name bytes.
/// - `bool` - Whether `allow_typename` permits `__typename`.
///
/// # Returns
///
/// - `bool` - `true` when `field_name` is a disallowed introspection field.
#[inline(always)]
pub(crate) fn is_blocked_introspection_field(field_name: &[u8], allow_typename: bool) -> bool {
    if !field_name.starts_with(b"__") {
        return false;
    }
    if field_name == INTROSPECTION_SCHEMA || field_name == INTROSPECTION_TYPE {
        return true;
    }
    !allow_typename && field_name == INTROSPECTION_TYPENAME
}

/// Resolves a named fragment entry and all its transitive fragment spreads using stack-only cycle detection.
///
/// # Arguments
///
/// - `usize` - Target fragment index in `0..frag_count`.
/// - `&[u8]` - Raw GraphQL query bytes for comparing fragment names.
/// - `&[StackFragmentEntry]` - Recorded fragment entries.
/// - `&[StackFragmentSpread]` - Recorded fragment spreads.
/// - `&mut [ResolvedFragmentMetrics]` - Memoization cache per fragment.
/// - `&mut u32` - Bitmask of fragments currently on the active DFS stack (cycle detection).
/// - `&mut u32` - Bitmask of fragments already fully resolved.
///
/// # Returns
///
/// - `Result<ResolvedFragmentMetrics, ()>` - Resolved fragment metrics, or `Err(())` if a cycle is detected.
pub(crate) fn resolve_fragment_recursive(
    frag_idx: usize,
    bytes: &[u8],
    frags: &[StackFragmentEntry],
    spreads: &[StackFragmentSpread],
    cache: &mut [ResolvedFragmentMetrics],
    visiting_mask: &mut u32,
    resolved_mask: &mut u32,
) -> Result<ResolvedFragmentMetrics, ()> {
    let bit: u32 = 1u32 << (frag_idx as u32);
    if (*visiting_mask & bit) != 0 {
        return Err(());
    }
    if (*resolved_mask & bit) != 0 {
        return Ok(cache[frag_idx]);
    }
    *visiting_mask |= bit;
    let entry: StackFragmentEntry = frags[frag_idx];
    let mut best_depth: u16 = entry.own_max_depth;
    let mut total_complexity: u32 = entry.own_complexity;
    let mut total_aliases: u16 = entry.own_aliases;
    let mut total_directives: u16 = entry.own_directives;
    let mut total_fields: u32 = entry.own_total_fields;
    let mut introspection: bool = entry.own_introspection;
    let mut sidx: usize = 0;
    while sidx < spreads.len() {
        let spread: StackFragmentSpread = spreads[sidx];
        if usize::from(spread.owner_frag) == frag_idx {
            let spread_name: &[u8] = &bytes[spread.name_start..spread.name_start + spread.name_len];
            let mut target: Option<usize> = None;
            let mut fidx: usize = 0;
            while fidx < frags.len() {
                let cand: StackFragmentEntry = frags[fidx];
                if cand.name_len == spread.name_len
                    && &bytes[cand.name_start..cand.name_start + cand.name_len] == spread_name
                {
                    target = Some(fidx);
                    break;
                }
                fidx += 1;
            }
            if let Some(tidx) = target {
                let sub: ResolvedFragmentMetrics = resolve_fragment_recursive(
                    tidx,
                    bytes,
                    frags,
                    spreads,
                    cache,
                    visiting_mask,
                    resolved_mask,
                )?;
                let spread_depth: u16 = spread.depth_at_spread.saturating_add(sub.max_depth);
                if spread_depth > best_depth {
                    best_depth = spread_depth;
                }
                total_complexity = total_complexity.saturating_add(sub.complexity);
                total_aliases = total_aliases.saturating_add(sub.aliases);
                total_directives = total_directives.saturating_add(sub.directives);
                total_fields = total_fields.saturating_add(sub.total_fields);
                if sub.introspection {
                    introspection = true;
                }
            }
        }
        sidx += 1;
    }
    *visiting_mask &= !bit;
    let resolved: ResolvedFragmentMetrics = ResolvedFragmentMetrics {
        max_depth: best_depth,
        complexity: total_complexity,
        aliases: total_aliases,
        directives: total_directives,
        total_fields,
        introspection,
    };
    cache[frag_idx] = resolved;
    *resolved_mask |= bit;
    Ok(resolved)
}

/// Checks cumulative metrics against engine thresholds and returns the first violation if any.
///
/// # Arguments
///
/// - `&GraphQlDepthEngineInner` - Compiled policy limits.
/// - `&GraphQlQueryMetrics` - Current query metrics.
///
/// # Returns
///
/// - `Option<GraphQlDepthViolation>` - First exceeded limit, or `None` when compliant.
#[inline]
pub(crate) fn check_metrics_limits(
    inner: &GraphQlDepthEngineInner,
    metrics: &GraphQlQueryMetrics,
) -> Option<GraphQlDepthViolation> {
    if metrics.get_cyclic_fragment() {
        return Some(GraphQlDepthViolation::CyclicFragmentDetected);
    }
    if inner.block_introspection && metrics.get_introspection_detected() {
        return Some(GraphQlDepthViolation::IntrospectionBlocked);
    }
    if metrics.get_max_depth() > inner.max_depth {
        return Some(GraphQlDepthViolation::MaxDepthExceeded);
    }
    if metrics.get_aliases() > inner.max_aliases {
        return Some(GraphQlDepthViolation::MaxAliasesExceeded);
    }
    if metrics.get_directives() > inner.max_directives {
        return Some(GraphQlDepthViolation::MaxDirectivesExceeded);
    }
    if metrics.get_root_fields() > inner.max_root_fields {
        return Some(GraphQlDepthViolation::MaxRootFieldsExceeded);
    }
    if metrics.get_total_fields() > inner.max_total_fields {
        return Some(GraphQlDepthViolation::MaxTotalFieldsExceeded);
    }
    if metrics.get_complexity() > inner.max_complexity {
        return Some(GraphQlDepthViolation::MaxComplexityExceeded);
    }
    None
}

/// Analyzes one raw GraphQL document in a single zero-allocation streaming pass.
///
/// # Arguments
///
/// - `&GraphQlDepthEngineInner` - Compiled policy limits and field weights.
/// - `&[u8]` - Raw UTF-8 GraphQL query document bytes.
///
/// # Returns
///
/// - `GraphQlQueryMetrics` - Observed structural metrics and first policy violation, if any.
pub(crate) fn analyze_graphql_document(
    inner: &GraphQlDepthEngineInner,
    raw_bytes: &[u8],
) -> GraphQlQueryMetrics {
    let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
        batch_operations: 1,
        query_bytes: raw_bytes.len().min(u32::MAX as usize) as u32,
        ..GraphQlQueryMetrics::default()
    };
    if raw_bytes.len() > inner.max_query_bytes {
        metrics.set_violation(Some(GraphQlDepthViolation::MaxQueryBytesExceeded));
        return metrics;
    }
    let bytes: &[u8] = raw_bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw_bytes);
    let len: usize = bytes.len();
    let mut pos: usize = skip_gql_ignored(bytes, 0);
    if pos >= len {
        if inner.reject_malformed {
            metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return metrics;
    }
    let mut frame_depth: [MaybeUninit<u16>; MAX_SELECTION_STACK] =
        [const { MaybeUninit::uninit() }; MAX_SELECTION_STACK];
    let mut stack_len: usize = 0;
    let mut paren_depth: u16 = 0;
    let mut bracket_depth: u16 = 0;
    let mut input_obj_depth: u16 = 0;
    let mut next_brace_is_inline_frag: bool = false;
    let mut expecting_frag_name: bool = false;
    let mut skip_next_ident: bool = false;
    let mut cur_frag_idx: Option<usize> = None;
    let mut frags: [MaybeUninit<StackFragmentEntry>; MAX_STACK_FRAGMENTS] =
        [const { MaybeUninit::uninit() }; MAX_STACK_FRAGMENTS];
    let mut frag_count: usize = 0;
    let mut spreads: [MaybeUninit<StackFragmentSpread>; MAX_STACK_SPREADS] =
        [const { MaybeUninit::uninit() }; MAX_STACK_SPREADS];
    let mut spread_count: usize = 0;
    let mut token_count: u32 = 0;
    let mut op_max_depth: u16 = 0;
    let mut op_complexity: u32 = 0;
    let mut op_aliases: u16 = 0;
    let mut op_directives: u16 = 0;
    let mut op_root_fields: u16 = 0;
    let mut op_total_fields: u32 = 0;
    let mut op_introspection: bool = false;
    let mut saw_selection_set: bool = false;
    let mut malformed: bool = false;
    while pos < len {
        token_count = token_count.saturating_add(1);
        if token_count > inner.max_tokens {
            metrics.set_token_count(token_count);
            metrics.set_violation(Some(GraphQlDepthViolation::MaxTokensExceeded));
            return metrics;
        }
        let b: u8 = bytes[pos];
        if b == b'"' {
            match skip_gql_string(bytes, pos) {
                Some(next_pos) => {
                    pos = skip_gql_ignored(bytes, next_pos);
                }
                None => {
                    malformed = true;
                    break;
                }
            }
            continue;
        }
        if b == b'(' {
            paren_depth = paren_depth.saturating_add(1);
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b')' {
            if paren_depth == 0 {
                malformed = true;
                break;
            }
            paren_depth -= 1;
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b'[' {
            bracket_depth = bracket_depth.saturating_add(1);
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b']' {
            if bracket_depth == 0 {
                malformed = true;
                break;
            }
            bracket_depth -= 1;
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b'{' {
            if paren_depth > 0 || bracket_depth > 0 {
                input_obj_depth = input_obj_depth.saturating_add(1);
                pos = skip_gql_ignored(bytes, pos + 1);
                continue;
            }
            saw_selection_set = true;
            let new_depth: u16 = if stack_len == 0 {
                0
            } else if next_brace_is_inline_frag {
                // SAFETY: `stack_len > 0` guarantees `frame_depth[stack_len - 1]` was initialized on push.
                unsafe { frame_depth[stack_len - 1].assume_init() }
            } else {
                // SAFETY: `stack_len > 0` guarantees `frame_depth[stack_len - 1]` was initialized on push.
                unsafe { frame_depth[stack_len - 1].assume_init() }.saturating_add(1)
            };
            next_brace_is_inline_frag = false;
            skip_next_ident = false;
            if stack_len >= MAX_SELECTION_STACK {
                let overflow_depth: u16 = new_depth.saturating_add(1);
                metrics.set_max_depth(overflow_depth.max(op_max_depth));
                metrics.set_token_count(token_count);
                metrics.set_violation(Some(if overflow_depth > inner.max_depth {
                    GraphQlDepthViolation::MaxDepthExceeded
                } else {
                    GraphQlDepthViolation::MalformedQuery
                }));
                return metrics;
            }
            frame_depth[stack_len].write(new_depth);
            stack_len += 1;
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b'}' {
            if input_obj_depth > 0 {
                input_obj_depth -= 1;
                pos = skip_gql_ignored(bytes, pos + 1);
                continue;
            }
            if stack_len == 0 {
                malformed = true;
                break;
            }
            stack_len -= 1;
            if stack_len == 0 {
                cur_frag_idx = None;
            }
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b'@' {
            if paren_depth == 0 && bracket_depth == 0 {
                if let Some(fidx) = cur_frag_idx {
                    // SAFETY: `fidx < frag_count` guarantees `frags[fidx]` was initialized.
                    let frag: &mut StackFragmentEntry = unsafe { frags[fidx].assume_init_mut() };
                    frag.own_directives = frag.own_directives.saturating_add(1);
                } else {
                    op_directives = op_directives.saturating_add(1);
                }
                skip_next_ident = true;
            }
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        if b == b'.' {
            if bytes[pos..].starts_with(b"...") {
                let after_dots: usize = skip_gql_ignored(bytes, pos + 3);
                if after_dots < len && GQL_NAME_START_LUT[bytes[after_dots] as usize] {
                    let name_end: usize = scan_gql_name_end(bytes, after_dots);
                    let spread_name: &[u8] = &bytes[after_dots..name_end];
                    if spread_name == KW_ON {
                        next_brace_is_inline_frag = true;
                        skip_next_ident = true;
                    } else if stack_len > 0 {
                        if spread_count >= MAX_STACK_SPREADS {
                            metrics.set_token_count(token_count);
                            metrics
                                .set_violation(Some(GraphQlDepthViolation::MaxComplexityExceeded));
                            return metrics;
                        }
                        let owner: u8 = match cur_frag_idx {
                            Some(fidx) => fidx as u8,
                            None => SPREAD_OWNER_OPERATION,
                        };
                        // SAFETY: `stack_len > 0` guarantees `frame_depth[stack_len - 1]` was initialized.
                        let cur_depth: u16 = unsafe { frame_depth[stack_len - 1].assume_init() };
                        spreads[spread_count].write(StackFragmentSpread {
                            owner_frag: owner,
                            depth_at_spread: cur_depth,
                            name_start: after_dots,
                            name_len: name_end - after_dots,
                        });
                        spread_count += 1;
                    }
                    pos = skip_gql_ignored(bytes, name_end);
                } else {
                    next_brace_is_inline_frag = true;
                    pos = after_dots;
                }
                continue;
            }
            malformed = true;
            break;
        }
        if GQL_NAME_START_LUT[b as usize] {
            let name_end: usize = scan_gql_name_end(bytes, pos);
            let ident: &[u8] = &bytes[pos..name_end];
            let next_pos: usize = skip_gql_ignored(bytes, name_end);
            if paren_depth > 0 || bracket_depth > 0 {
                pos = next_pos;
                continue;
            }
            if skip_next_ident {
                skip_next_ident = false;
                pos = next_pos;
                continue;
            }
            if expecting_frag_name {
                expecting_frag_name = false;
                if frag_count >= MAX_STACK_FRAGMENTS {
                    metrics.set_token_count(token_count);
                    metrics.set_violation(Some(GraphQlDepthViolation::MaxComplexityExceeded));
                    return metrics;
                }
                frags[frag_count].write(StackFragmentEntry {
                    name_start: pos,
                    name_len: name_end - pos,
                    ..StackFragmentEntry::default()
                });
                cur_frag_idx = Some(frag_count);
                frag_count += 1;
                pos = next_pos;
                continue;
            }
            if stack_len == 0 {
                if ident == KW_FRAGMENT {
                    expecting_frag_name = true;
                } else if ident == KW_ON {
                    skip_next_ident = true;
                }
                pos = next_pos;
                continue;
            }
            let mut field_slice: &[u8] = ident;
            let mut after_field: usize = next_pos;
            if next_pos < len && bytes[next_pos] == b':' {
                if let Some(fidx) = cur_frag_idx {
                    // SAFETY: `fidx < frag_count` guarantees `frags[fidx]` was initialized.
                    let frag: &mut StackFragmentEntry = unsafe { frags[fidx].assume_init_mut() };
                    frag.own_aliases = frag.own_aliases.saturating_add(1);
                } else {
                    op_aliases = op_aliases.saturating_add(1);
                }
                let real_start: usize = skip_gql_ignored(bytes, next_pos + 1);
                if real_start >= len || !GQL_NAME_START_LUT[bytes[real_start] as usize] {
                    malformed = true;
                    break;
                }
                let real_end: usize = scan_gql_name_end(bytes, real_start);
                field_slice = &bytes[real_start..real_end];
                after_field = skip_gql_ignored(bytes, real_end);
            }
            // SAFETY: `stack_len > 0` guarantees `frame_depth[stack_len - 1]` was initialized.
            let field_depth: u16 =
                unsafe { frame_depth[stack_len - 1].assume_init() }.saturating_add(1);
            let field_weight: u32 = inner.field_weights.weight_for(field_slice);
            let is_intro: bool = is_blocked_introspection_field(field_slice, inner.allow_typename);
            if let Some(fidx) = cur_frag_idx {
                // SAFETY: `fidx < frag_count` guarantees `frags[fidx]` was initialized.
                let frag: &mut StackFragmentEntry = unsafe { frags[fidx].assume_init_mut() };
                if field_depth > frag.own_max_depth {
                    frag.own_max_depth = field_depth;
                }
                frag.own_total_fields = frag.own_total_fields.saturating_add(1);
                frag.own_complexity = frag.own_complexity.saturating_add(field_weight);
                if is_intro {
                    frag.own_introspection = true;
                }
            } else {
                if field_depth > op_max_depth {
                    op_max_depth = field_depth;
                }
                if stack_len == 1 {
                    op_root_fields = op_root_fields.saturating_add(1);
                }
                op_total_fields = op_total_fields.saturating_add(1);
                op_complexity = op_complexity.saturating_add(field_weight);
                if is_intro {
                    op_introspection = true;
                }
            }
            pos = after_field;
            continue;
        }
        if b.is_ascii_digit() || b == b'-' {
            let num_end: usize = scan_gql_number_end(bytes, pos);
            pos = skip_gql_ignored(bytes, num_end);
            continue;
        }
        if b == b':' || b == b'=' || b == b'$' || b == b'!' || b == b'|' || b == b'&' {
            pos = skip_gql_ignored(bytes, pos + 1);
            continue;
        }
        malformed = true;
        break;
    }
    if stack_len != 0
        || paren_depth != 0
        || bracket_depth != 0
        || input_obj_depth != 0
        || !saw_selection_set
    {
        malformed = true;
    }
    let mut cyclic_fragment: bool = false;
    if !malformed && spread_count > 0 && frag_count > 0 {
        // SAFETY: `0..frag_count` and `0..spread_count` were fully initialized above.
        let frags_init: &[StackFragmentEntry] =
            unsafe { from_raw_parts(frags.as_ptr().cast::<StackFragmentEntry>(), frag_count) };
        let spreads_init: &[StackFragmentSpread] =
            unsafe { from_raw_parts(spreads.as_ptr().cast::<StackFragmentSpread>(), spread_count) };
        let mut cache: [MaybeUninit<ResolvedFragmentMetrics>; MAX_STACK_FRAGMENTS] =
            [const { MaybeUninit::uninit() }; MAX_STACK_FRAGMENTS];
        let mut init_cache_idx: usize = 0;
        while init_cache_idx < frag_count {
            cache[init_cache_idx].write(ResolvedFragmentMetrics::default());
            init_cache_idx += 1;
        }
        // SAFETY: `0..frag_count` entries of `cache` were just initialized.
        let cache_init: &mut [ResolvedFragmentMetrics] = unsafe {
            from_raw_parts_mut(
                cache.as_mut_ptr().cast::<ResolvedFragmentMetrics>(),
                frag_count,
            )
        };
        let mut visiting_mask: u32 = 0;
        let mut resolved_mask: u32 = 0;
        let mut sidx: usize = 0;
        while sidx < spread_count {
            let spread: StackFragmentSpread = spreads_init[sidx];
            if spread.owner_frag == SPREAD_OWNER_OPERATION {
                let spread_name: &[u8] =
                    &bytes[spread.name_start..spread.name_start + spread.name_len];
                let mut fidx: usize = 0;
                while fidx < frag_count {
                    let cand: StackFragmentEntry = frags_init[fidx];
                    if cand.name_len == spread.name_len
                        && &bytes[cand.name_start..cand.name_start + cand.name_len] == spread_name
                    {
                        match resolve_fragment_recursive(
                            fidx,
                            bytes,
                            frags_init,
                            spreads_init,
                            cache_init,
                            &mut visiting_mask,
                            &mut resolved_mask,
                        ) {
                            Ok(resolved) => {
                                let eff_depth: u16 =
                                    spread.depth_at_spread.saturating_add(resolved.max_depth);
                                if eff_depth > op_max_depth {
                                    op_max_depth = eff_depth;
                                }
                                op_complexity = op_complexity.saturating_add(resolved.complexity);
                                op_aliases = op_aliases.saturating_add(resolved.aliases);
                                op_directives = op_directives.saturating_add(resolved.directives);
                                op_total_fields =
                                    op_total_fields.saturating_add(resolved.total_fields);
                                if resolved.introspection {
                                    op_introspection = true;
                                }
                            }
                            Err(()) => {
                                cyclic_fragment = true;
                            }
                        }
                        break;
                    }
                    fidx += 1;
                }
            }
            if cyclic_fragment {
                break;
            }
            sidx += 1;
        }
    }
    metrics.set_max_depth(op_max_depth);
    metrics.set_complexity(op_complexity);
    metrics.set_aliases(op_aliases);
    metrics.set_directives(op_directives);
    metrics.set_root_fields(op_root_fields);
    metrics.set_total_fields(op_total_fields);
    metrics.set_token_count(token_count);
    metrics.set_introspection_detected(op_introspection);
    metrics.set_cyclic_fragment(cyclic_fragment);
    if malformed {
        if inner.reject_malformed {
            metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return metrics;
    }
    metrics.set_violation(check_metrics_limits(inner, &metrics));
    metrics
}

/// Skips JSON whitespace bytes starting at `pos`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `usize` - Starting offset.
///
/// # Returns
///
/// - `usize` - Offset of the first non-whitespace byte, or `bytes.len()`.
#[inline(always)]
pub(crate) fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    while pos < len && is_json_ws(bytes[pos]) {
        pos += 1;
    }
    pos
}

/// Scans a JSON string literal starting at the opening quote `'"'`, reporting end offset and escape presence.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `usize` - Offset of the opening `'"'`.
///
/// # Returns
///
/// - `Option<(usize, bool)>` - `(closing_quote_offset, has_escapes)`, or `None` if unterminated.
#[inline]
pub(crate) fn scan_json_string(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let len: usize = bytes.len();
    let mut pos: usize = start + 1;
    let mut has_escape: bool = false;
    loop {
        let next: usize = find_quote_or_backslash_simd(bytes, pos);
        if next >= len {
            return None;
        }
        if bytes[next] == b'\\' {
            if next + 1 >= len {
                return None;
            }
            has_escape = true;
            pos = next + 2;
        } else {
            return Some((next, has_escape));
        }
    }
}

/// Unescapes a JSON string interior (`raw` without surrounding quotes) into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Escaped JSON string interior bytes.
/// - `&mut Vec<u8>` - Destination byte buffer.
///
/// # Returns
///
/// - `bool` - `true` on valid escapes, `false` on malformed escape sequence.
pub(crate) fn unescape_json_into(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let old_len: usize = out.len();
    out.reserve(raw.len());
    // SAFETY: `out` has at least `raw.len()` spare bytes and unescaped output never exceeds `raw.len()`.
    let Some(written) = (unsafe { unescape_json_into_ptr(raw, out.as_mut_ptr().add(old_len)) })
    else {
        return false;
    };
    // SAFETY: `unescape_json_into_ptr` initialized `written <= raw.len()` contiguous bytes at `old_len`.
    unsafe {
        out.set_len(old_len + written);
    }
    true
}

/// Parses 4 ASCII hex digits into a `u16`.
///
/// # Arguments
///
/// - `&[u8]` - 4-byte hex slice.
///
/// # Returns
///
/// - `Option<u16>` - Parsed 16-bit integer, or `None` if any byte is non-hex.
#[inline]
pub(crate) fn parse_hex_u16(hex: &[u8]) -> Option<u16> {
    let mut val: u16 = 0;
    let mut idx: usize = 0;
    while idx < 4 {
        let digit: u16 = decode_hex_nibble(hex[idx])? as u16;
        val = (val << 4) | digit;
        idx += 1;
    }
    Some(val)
}

/// Decodes a single ASCII hex digit into `0..=15`.
///
/// # Arguments
///
/// - `u8` - ASCII character byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded nibble value or `None`.
#[inline(always)]
pub(crate) fn decode_hex_nibble(b: u8) -> Option<u8> {
    if b.is_ascii_digit() {
        return Some(b - b'0');
    }
    if (b'a'..=b'f').contains(&b) {
        return Some(b - b'a' + 10);
    }
    if (b'A'..=b'F').contains(&b) {
        return Some(b - b'A' + 10);
    }
    None
}

/// Skips one arbitrary JSON value (object, array, string, number, boolean, or null).
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `usize` - Start offset of the JSON value.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset immediately after the JSON value, or `None` if malformed.
pub(crate) fn skip_json_value(bytes: &[u8], start: usize) -> Option<usize> {
    let len: usize = bytes.len();
    let pos: usize = skip_json_ws(bytes, start);
    if pos >= len {
        return None;
    }
    let first: u8 = bytes[pos];
    if first == b'"' {
        let (end_quote, _) = scan_json_string(bytes, pos)?;
        return Some(end_quote + 1);
    }
    if first == b'{' || first == b'[' {
        let mut depth: u32 = 1;
        let mut cur: usize = pos + 1;
        while cur < len && depth > 0 {
            let b: u8 = bytes[cur];
            if b == b'"' {
                let (end_quote, _) = scan_json_string(bytes, cur)?;
                cur = end_quote + 1;
                continue;
            }
            if b == b'{' || b == b'[' {
                depth = depth.saturating_add(1);
            } else if b == b'}' || b == b']' {
                depth -= 1;
            }
            cur += 1;
        }
        if depth != 0 {
            return None;
        }
        return Some(cur);
    }
    let mut cur: usize = pos;
    while cur < len {
        let b: u8 = bytes[cur];
        if b == b',' || b == b'}' || b == b']' || is_json_ws(b) {
            break;
        }
        cur += 1;
    }
    if cur == pos {
        return None;
    }
    Some(cur)
}

/// Extracts the `"query"` string span from one JSON object starting at `'{'` and advances past `'}'`.
///
/// # Arguments
///
/// - `&[u8]` - JSON input bytes.
/// - `usize` - Offset of the opening `'{'`.
///
/// # Returns
///
/// - `Option<JsonObjectQueryResult>` - `(after_object_offset, Some((query_start, query_end, has_escape)))`, or `None` if malformed.
pub(crate) fn extract_json_object_query(
    bytes: &[u8],
    start: usize,
) -> Option<JsonObjectQueryResult> {
    let len: usize = bytes.len();
    let mut pos: usize = skip_json_ws(bytes, start + 1);
    let mut found_query: Option<JsonQuerySpan> = None;
    if pos < len && bytes[pos] == b'}' {
        return Some((pos + 1, None));
    }
    while pos < len {
        if bytes[pos] != b'"' {
            return None;
        }
        let (key_end, key_escaped) = scan_json_string(bytes, pos)?;
        let is_query_key: bool = !key_escaped && &bytes[pos + 1..key_end] == JSON_KEY_QUERY;
        pos = skip_json_ws(bytes, key_end + 1);
        if pos >= len || bytes[pos] != b':' {
            return None;
        }
        pos = skip_json_ws(bytes, pos + 1);
        if is_query_key && pos < len && bytes[pos] == b'"' {
            let (val_end, val_escaped) = scan_json_string(bytes, pos)?;
            found_query = Some((pos + 1, val_end, val_escaped));
            pos = val_end + 1;
        } else {
            pos = skip_json_value(bytes, pos)?;
        }
        pos = skip_json_ws(bytes, pos);
        if pos >= len {
            return None;
        }
        if bytes[pos] == b',' {
            pos = skip_json_ws(bytes, pos + 1);
            continue;
        }
        if bytes[pos] == b'}' {
            return Some((pos + 1, found_query));
        }
        return None;
    }
    None
}

/// Unescapes a JSON string interior directly into caller-provided `out_ptr` with capacity `>= raw.len()`.
///
/// # Safety
///
/// `out_ptr` must be valid for writes of at least `raw.len()` bytes.
///
/// # Arguments
///
/// - `&[u8]` - Escaped JSON string interior bytes.
/// - `*mut u8` - Destination raw byte pointer.
///
/// # Returns
///
/// - `Option<usize>` - Written byte count on valid escapes, or `None` on malformed escape sequence.
#[inline]
pub(crate) unsafe fn unescape_json_into_ptr(raw: &[u8], out_ptr: *mut u8) -> Option<usize> {
    let len: usize = raw.len();
    let mut pos: usize = 0;
    let mut out_len: usize = 0;
    while pos < len {
        let next: usize = find_quote_or_backslash_simd(raw, pos);
        let run: usize = next - pos;
        if run > 0 {
            // SAFETY: Caller guarantees `out_ptr` has capacity `>= raw.len()` and unescaped output never expands.
            unsafe {
                copy_nonoverlapping(raw.as_ptr().add(pos), out_ptr.add(out_len), run);
            }
            out_len += run;
        }
        if next >= len {
            break;
        }
        if raw[next] == b'\\' {
            if next + 1 >= len {
                return None;
            }
            let esc: u8 = raw[next + 1];
            let decoded_byte: u8 = match esc {
                b'"' => b'"',
                b'\\' => b'\\',
                b'/' => b'/',
                b'b' => 0x08,
                b'f' => 0x0C,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'u' => {
                    if next + 5 >= len {
                        return None;
                    }
                    let hex_slice: &[u8] = &raw[next + 2..next + 6];
                    let code_unit: u16 = parse_hex_u16(hex_slice)?;
                    if let Some(ch) = char::from_u32(u32::from(code_unit)) {
                        let mut utf8_buf: [u8; 4] = [0; 4];
                        let encoded: &[u8] = ch.encode_utf8(&mut utf8_buf).as_bytes();
                        // SAFETY: UTF-8 encoding is at most 3 bytes for BMP (`<= 6` input bytes `\uXXXX`).
                        unsafe {
                            copy_nonoverlapping(
                                encoded.as_ptr(),
                                out_ptr.add(out_len),
                                encoded.len(),
                            );
                        }
                        out_len += encoded.len();
                    } else {
                        // SAFETY: `out_len < raw.len()`.
                        unsafe {
                            out_ptr.add(out_len).write(b' ');
                        }
                        out_len += 1;
                    }
                    pos = next + 6;
                    continue;
                }
                _ => return None,
            };
            // SAFETY: `out_len < raw.len()`.
            unsafe {
                out_ptr.add(out_len).write(decoded_byte);
            }
            out_len += 1;
            pos = next + 2;
        } else {
            // SAFETY: `out_len < raw.len()`.
            unsafe {
                out_ptr.add(out_len).write(raw[next]);
            }
            out_len += 1;
            pos = next + 1;
        }
    }
    Some(out_len)
}

/// Analyzes one extracted JSON query span (zero-copy when unescaped, stack buffer when `<= 4 KiB`, heap otherwise).
///
/// # Arguments
///
/// - `&GraphQlDepthEngineInner` - Compiled policy limits.
/// - `&[u8]` - Full JSON payload bytes.
/// - `JsonQuerySpan` - `(start, end, has_escape)` query string span.
///
/// # Returns
///
/// - `GraphQlQueryMetrics` - Analyzed query metrics.
pub(crate) fn analyze_json_query_span(
    inner: &GraphQlDepthEngineInner,
    body: &[u8],
    span: JsonQuerySpan,
) -> GraphQlQueryMetrics {
    let (q_start, q_end, has_escape) = span;
    let raw_slice: &[u8] = &body[q_start..q_end];
    if !has_escape {
        return analyze_graphql_document(inner, raw_slice);
    }
    if raw_slice.len() <= QUERY_DECODE_STACK_CAP {
        let mut stack_buf: [MaybeUninit<u8>; QUERY_DECODE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; QUERY_DECODE_STACK_CAP];
        // SAFETY: `raw_slice.len() <= QUERY_DECODE_STACK_CAP`.
        let Some(out_len) =
            (unsafe { unescape_json_into_ptr(raw_slice, stack_buf.as_mut_ptr().cast::<u8>()) })
        else {
            let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
                batch_operations: 1,
                query_bytes: raw_slice.len().min(u32::MAX as usize) as u32,
                ..GraphQlQueryMetrics::default()
            };
            if inner.reject_malformed {
                metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
            }
            return metrics;
        };
        // SAFETY: `0..out_len` bytes of `stack_buf` were initialized by `unescape_json_into_ptr`.
        let unescaped: &[u8] = unsafe { from_raw_parts(stack_buf.as_ptr().cast::<u8>(), out_len) };
        return analyze_graphql_document(inner, unescaped);
    }
    let mut unescaped: Vec<u8> = Vec::with_capacity(raw_slice.len());
    if !unescape_json_into(raw_slice, &mut unescaped) {
        let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
            batch_operations: 1,
            query_bytes: raw_slice.len().min(u32::MAX as usize) as u32,
            ..GraphQlQueryMetrics::default()
        };
        if inner.reject_malformed {
            metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return metrics;
    }
    analyze_graphql_document(inner, &unescaped)
}

/// Analyzes a `POST application/json` GraphQL payload (single operation object or batch array).
///
/// # Arguments
///
/// - `&GraphQlDepthEngineInner` - Compiled policy limits.
/// - `&[u8]` - Raw HTTP JSON body bytes.
///
/// # Returns
///
/// - `GraphQlQueryMetrics` - Aggregated metrics and first policy violation, if any.
pub(crate) fn analyze_json_payload_bytes(
    inner: &GraphQlDepthEngineInner,
    body: &[u8],
) -> GraphQlQueryMetrics {
    if body.len() > inner.max_query_bytes {
        let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
            query_bytes: body.len().min(u32::MAX as usize) as u32,
            ..GraphQlQueryMetrics::default()
        };
        metrics.set_violation(Some(GraphQlDepthViolation::MaxQueryBytesExceeded));
        return metrics;
    }
    let pos: usize = skip_json_ws(body, 0);
    if pos >= body.len() {
        let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics::default();
        if inner.reject_malformed {
            metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return metrics;
    }
    if body[pos] == b'{' {
        let Some((after_obj, maybe_query)) = extract_json_object_query(body, pos) else {
            let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
                batch_operations: 1,
                query_bytes: body.len().min(u32::MAX as usize) as u32,
                ..GraphQlQueryMetrics::default()
            };
            if inner.reject_malformed {
                metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
            }
            return metrics;
        };
        let trailing: usize = skip_json_ws(body, after_obj);
        if trailing < body.len() {
            let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
                batch_operations: 1,
                query_bytes: body.len().min(u32::MAX as usize) as u32,
                ..GraphQlQueryMetrics::default()
            };
            if inner.reject_malformed {
                metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
            }
            return metrics;
        }
        let Some(span) = maybe_query else {
            return GraphQlQueryMetrics {
                batch_operations: 1,
                ..GraphQlQueryMetrics::default()
            };
        };
        return analyze_json_query_span(inner, body, span);
    }
    if body[pos] == b'[' {
        let mut cur: usize = skip_json_ws(body, pos + 1);
        let mut agg: GraphQlQueryMetrics = GraphQlQueryMetrics::default();
        let mut batch_count: u16 = 0;
        if cur < body.len() && body[cur] == b']' {
            if inner.reject_malformed {
                agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
            }
            return agg;
        }
        while cur < body.len() {
            if body[cur] != b'{' {
                if inner.reject_malformed {
                    agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
                }
                return agg;
            }
            batch_count = batch_count.saturating_add(1);
            agg.set_batch_operations(batch_count);
            if batch_count > inner.max_batch_operations {
                agg.set_violation(Some(GraphQlDepthViolation::MaxBatchOperationsExceeded));
                return agg;
            }
            let Some((after_obj, maybe_query)) = extract_json_object_query(body, cur) else {
                if inner.reject_malformed {
                    agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
                }
                return agg;
            };
            if let Some(span) = maybe_query {
                let op_metrics: GraphQlQueryMetrics = analyze_json_query_span(inner, body, span);
                if op_metrics.get_max_depth() > agg.get_max_depth() {
                    agg.set_max_depth(op_metrics.get_max_depth());
                }
                agg.set_complexity(
                    agg.get_complexity()
                        .saturating_add(op_metrics.get_complexity()),
                );
                agg.set_aliases(agg.get_aliases().saturating_add(op_metrics.get_aliases()));
                agg.set_directives(
                    agg.get_directives()
                        .saturating_add(op_metrics.get_directives()),
                );
                agg.set_root_fields(
                    agg.get_root_fields()
                        .saturating_add(op_metrics.get_root_fields()),
                );
                agg.set_total_fields(
                    agg.get_total_fields()
                        .saturating_add(op_metrics.get_total_fields()),
                );
                agg.set_token_count(
                    agg.get_token_count()
                        .saturating_add(op_metrics.get_token_count()),
                );
                agg.set_query_bytes(
                    agg.get_query_bytes()
                        .saturating_add(op_metrics.get_query_bytes()),
                );
                if op_metrics.get_introspection_detected() {
                    agg.set_introspection_detected(true);
                }
                if op_metrics.get_cyclic_fragment() {
                    agg.set_cyclic_fragment(true);
                }
                if let Some(v) = op_metrics.get_violation() {
                    agg.set_violation(Some(v));
                } else if agg.get_token_count() > inner.max_tokens {
                    agg.set_violation(Some(GraphQlDepthViolation::MaxTokensExceeded));
                } else {
                    agg.set_violation(check_metrics_limits(inner, &agg));
                }
                if agg.get_violation().is_some() {
                    return agg;
                }
            }
            cur = skip_json_ws(body, after_obj);
            if cur >= body.len() {
                if inner.reject_malformed {
                    agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
                }
                return agg;
            }
            if body[cur] == b',' {
                cur = skip_json_ws(body, cur + 1);
                continue;
            }
            if body[cur] == b']' {
                return agg;
            }
            if inner.reject_malformed {
                agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
            }
            return agg;
        }
        if inner.reject_malformed {
            agg.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return agg;
    }
    let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
        query_bytes: body.len().min(u32::MAX as usize) as u32,
        ..GraphQlQueryMetrics::default()
    };
    if inner.reject_malformed {
        metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
    }
    metrics
}

/// Percent-decodes a URL query parameter value (`+` -> space, `%XX` -> byte) into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Raw percent-encoded query parameter bytes.
/// - `&mut Vec<u8>` - Destination decoded byte buffer.
///
/// # Returns
///
/// - `bool` - `true` when decoding succeeded, `false` on malformed `%XX` escape.
pub(crate) fn percent_decode_query_into(raw: &[u8], out: &mut Vec<u8>) -> bool {
    let len: usize = raw.len();
    let mut pos: usize = 0;
    while pos < len {
        let b: u8 = raw[pos];
        if b == b'+' {
            out.push(b' ');
            pos += 1;
        } else if b == b'%' {
            if pos + 2 >= len {
                return false;
            }
            let Some(hi) = decode_hex_nibble(raw[pos + 1]) else {
                return false;
            };
            let Some(lo) = decode_hex_nibble(raw[pos + 2]) else {
                return false;
            };
            out.push((hi << 4) | lo);
            pos += 3;
        } else {
            out.push(b);
            pos += 1;
        }
    }
    true
}

/// Looks up the `Content-Type` header in `headers` using linear scan for compact maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers map.
///
/// # Returns
///
/// - `Option<&str>` - First `Content-Type` header value, if present.
#[inline]
pub(crate) fn get_content_type_fast(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in headers.iter() {
            if k.as_str() == CONTENT_TYPE {
                return v.front().map(|s: &String| s.as_str());
            }
        }
        return None;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|v: &VecDeque<String>| v.front().map(|s: &String| s.as_str()))
}

/// Classifies the GraphQL HTTP transport mode from the incoming request method and `Content-Type`.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether `GET ?query=...` inspection is enabled.
///
/// # Returns
///
/// - `Option<GraphQlTransportKind>` - Detected GraphQL transport mode, or `None` to skip.
#[inline]
pub(crate) fn detect_transport_kind(
    request: &Request,
    allow_get_queries: bool,
) -> Option<GraphQlTransportKind> {
    let method: &Method = request.get_method();
    if method.is_post() {
        let Some(ct) = get_content_type_fast(request.get_headers()) else {
            return Some(GraphQlTransportKind::PostJson);
        };
        let ctb: &[u8] = ct.as_bytes();
        if ctb.len() == 16 {
            let word: u128 = u128::from_le_bytes([
                ctb[0], ctb[1], ctb[2], ctb[3], ctb[4], ctb[5], ctb[6], ctb[7], ctb[8], ctb[9],
                ctb[10], ctb[11], ctb[12], ctb[13], ctb[14], ctb[15],
            ]);
            if (word | APP_JSON_CASE_MASK_U128) == PACKED_APP_JSON_U128 {
                return Some(GraphQlTransportKind::PostJson);
            }
        }
        let media: &str = match ct.find(';') {
            Some(semi) => ct[..semi].trim(),
            None => ct.trim(),
        };
        if media.eq_ignore_ascii_case(MIME_APPLICATION_GRAPHQL) {
            return Some(GraphQlTransportKind::PostRawGraphQl);
        }
        if media.eq_ignore_ascii_case(MIME_APPLICATION_JSON)
            || (media.len() > MIME_JSON_SUFFIX.len()
                && media[media.len() - MIME_JSON_SUFFIX.len()..]
                    .eq_ignore_ascii_case(MIME_JSON_SUFFIX))
        {
            return Some(GraphQlTransportKind::PostJson);
        }
        return None;
    }
    if allow_get_queries && (method.is_get() || method.is_head()) {
        return Some(GraphQlTransportKind::GetQueryParam);
    }
    None
}

/// Extracts the `query` parameter from `request` and analyzes it as a GraphQL document.
///
/// # Arguments
///
/// - `&GraphQlDepthEngineInner` - Compiled policy limits.
/// - `&Request` - Incoming `GET`/`HEAD` HTTP request.
///
/// # Returns
///
/// - `Option<GraphQlQueryMetrics>` - Analyzed metrics when `?query=` is present, or `None` to skip.
pub(crate) fn analyze_get_query_request(
    inner: &GraphQlDepthEngineInner,
    request: &Request,
) -> Option<GraphQlQueryMetrics> {
    let querys: &RequestQuerys = request.get_querys();
    if querys.is_empty() {
        return None;
    }
    let raw_query: &String = querys.get(URL_PARAM_QUERY).and_then(VecDeque::back)?;
    let raw_bytes: &[u8] = raw_query.as_bytes();
    if raw_bytes.len() > inner.max_query_bytes {
        let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
            batch_operations: 1,
            query_bytes: raw_bytes.len().min(u32::MAX as usize) as u32,
            ..GraphQlQueryMetrics::default()
        };
        metrics.set_violation(Some(GraphQlDepthViolation::MaxQueryBytesExceeded));
        return Some(metrics);
    }
    if !raw_bytes.contains(&b'%') && !raw_bytes.contains(&b'+') {
        return Some(analyze_graphql_document(inner, raw_bytes));
    }
    let mut decoded: Vec<u8> = Vec::with_capacity(raw_bytes.len());
    if !percent_decode_query_into(raw_bytes, &mut decoded) {
        let mut metrics: GraphQlQueryMetrics = GraphQlQueryMetrics {
            batch_operations: 1,
            query_bytes: raw_bytes.len().min(u32::MAX as usize) as u32,
            ..GraphQlQueryMetrics::default()
        };
        if inner.reject_malformed {
            metrics.set_violation(Some(GraphQlDepthViolation::MalformedQuery));
        }
        return Some(metrics);
    }
    Some(analyze_graphql_document(inner, &decoded))
}

/// Reports whether [`GRAPHQL_DEPTH_BYPASS_ATTR`] is set to `true` in `ctx`.
///
/// # Arguments
///
/// - `&Context` - Request context.
///
/// # Returns
///
/// - `bool` - `true` when the request opted out of GraphQL depth checks.
#[inline]
pub(crate) fn is_request_bypassed(ctx: &Context) -> bool {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return false;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_BYPASS_MAP_KEY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get(ATTR_BYPASS_MAP_KEY)
    };
    found
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<bool>())
        .copied()
        .unwrap_or(false)
}

/// Reads a copy of the stashed [`GraphQlDepthSummary`] from `ctx` without allocating.
///
/// # Arguments
///
/// - `&Context` - Request context.
///
/// # Returns
///
/// - `Option<GraphQlDepthSummary>` - Stashed summary if present.
#[inline]
pub(crate) fn read_summary_attr(ctx: &Context) -> Option<GraphQlDepthSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)
    };
    found
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<GraphQlDepthSummary>())
        .copied()
}

/// Stores `summary` in `ctx`, reusing the keep-alive `Arc<GraphQlDepthSummary>` slot in place whenever unique.
///
/// # Arguments
///
/// - `&mut Context` - Mutable request context.
/// - `GraphQlDepthSummary` - Summary value to stash.
#[inline]
pub(crate) fn store_summary_reusing_slot(ctx: &mut Context, summary: GraphQlDepthSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing {
        if let Some(prev) = Arc::get_mut(slot)
            .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<GraphQlDepthSummary>())
        {
            *prev = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Stores a pending rejection violation in `ctx` reusing the keep-alive [`PendingRejectSlot`].
///
/// # Arguments
///
/// - `&mut Context` - Mutable request context.
/// - `GraphQlDepthViolation` - Violation to emit asynchronously.
#[cold]
#[inline(never)]
pub(crate) fn store_pending_reject_reusing_slot(
    ctx: &mut Context,
    violation: GraphQlDepthViolation,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_REJECT_PENDING_MAP_KEY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_REJECT_PENDING_MAP_KEY)
    };
    if let Some(slot) = existing {
        if let Some(prev) = Arc::get_mut(slot)
            .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<PendingRejectSlot>())
        {
            prev.violation = Some(violation);
            return;
        }
        *slot = Arc::new(PendingRejectSlot {
            violation: Some(violation),
        });
        return;
    }
    attrs.insert(
        ATTR_REJECT_PENDING_MAP_KEY.to_owned(),
        Arc::new(PendingRejectSlot {
            violation: Some(violation),
        }),
    );
}

/// Takes and clears any pending rejection violation from `ctx` without removing the keep-alive map entry.
///
/// # Arguments
///
/// - `&mut Context` - Mutable request context.
///
/// # Returns
///
/// - `Option<GraphQlDepthViolation>` - Pending violation if set.
#[cold]
#[inline(never)]
pub(crate) fn take_pending_reject_reusing_slot(ctx: &mut Context) -> Option<GraphQlDepthViolation> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_REJECT_PENDING_MAP_KEY {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_REJECT_PENDING_MAP_KEY)
    };
    let slot: &mut ArcAnySendSync = existing?;
    if let Some(pending) = Arc::get_mut(slot)
        .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<PendingRejectSlot>())
    {
        return pending.violation.take();
    }
    let copied: Option<GraphQlDepthViolation> = slot
        .downcast_ref::<PendingRejectSlot>()
        .and_then(|p: &PendingRejectSlot| p.violation);
    *slot = Arc::new(PendingRejectSlot { violation: None });
    copied
}

/// Writes all 4 `X-GraphQL-*` diagnostic response headers in a single compact pass, avoiding redundant scans and allocations.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response headers map.
/// - `&str` - Formatted depth value.
/// - `&str` - Formatted complexity value.
/// - `&str` - Formatted alias count value.
/// - `&str` - Decision label.
#[inline]
pub(crate) fn write_depth_response_headers(
    headers: &mut ResponseHeaders,
    depth: &str,
    complexity: &str,
    aliases: &str,
    decision: &str,
) {
    let pairs: [(u8, &str, &str); 4] = [
        (1u8 << 0, HEADER_X_GRAPHQL_DEPTH, depth),
        (1u8 << 1, HEADER_X_GRAPHQL_COMPLEXITY, complexity),
        (1u8 << 2, HEADER_X_GRAPHQL_ALIASES, aliases),
        (1u8 << 3, HEADER_X_GRAPHQL_DECISION, decision),
    ];
    let mut found_mask: u8 = 0;
    if !headers.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, queue) in headers.iter_mut() {
                let ks: &str = k.as_str();
                for &(bit, name, val) in &pairs {
                    if (found_mask & bit) == 0
                        && ks.len() == name.len()
                        && ks.eq_ignore_ascii_case(name)
                    {
                        found_mask |= bit;
                        if let Some(first) = queue.front_mut() {
                            if first.as_str() != val {
                                first.clear();
                                first.push_str(val);
                            }
                            queue.truncate(1);
                        } else {
                            queue.push_back(val.to_owned());
                        }
                        break;
                    }
                }
            }
        } else {
            for &(bit, name, val) in &pairs {
                if let Some(queue) = headers.get_mut(name) {
                    found_mask |= bit;
                    if let Some(first) = queue.front_mut() {
                        if first.as_str() != val {
                            first.clear();
                            first.push_str(val);
                        }
                        queue.truncate(1);
                    } else {
                        queue.push_back(val.to_owned());
                    }
                }
            }
        }
    }
    for &(bit, name, val) in &pairs {
        if (found_mask & bit) == 0 {
            let mut queue: VecDeque<String> = VecDeque::with_capacity(1);
            queue.push_back(val.to_owned());
            headers.insert(name.to_owned(), queue);
        }
    }
}

/// Upserts a single response header value, reusing existing `String` capacity in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response headers map.
/// - `&str` - Lowercase response header name.
/// - `&str` - Header value to set.
#[inline]
pub(crate) fn upsert_response_header_fast(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.eq_ignore_ascii_case(name) {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(name)
    };
    if let Some(queue) = existing {
        if let Some(first) = queue.front_mut() {
            first.clear();
            first.push_str(value);
            queue.truncate(1);
        } else {
            queue.push_back(value.to_owned());
        }
        return;
    }
    let mut queue: VecDeque<String> = VecDeque::with_capacity(1);
    queue.push_back(value.to_owned());
    headers.insert(name.to_owned(), queue);
}

/// Returns the header string label for a [`GraphQlDepthDecision`].
///
/// # Arguments
///
/// - `GraphQlDepthDecision` - Policy decision.
///
/// # Returns
///
/// - `&'static str` - Compact lowercase decision label.
#[inline(always)]
pub(crate) fn decision_label(decision: GraphQlDepthDecision) -> &'static str {
    match decision {
        GraphQlDepthDecision::Allowed => DECISION_ALLOWED,
        GraphQlDepthDecision::Bypassed => DECISION_BYPASSED,
        GraphQlDepthDecision::Skipped => DECISION_SKIPPED,
        GraphQlDepthDecision::Blocked => DECISION_BLOCKED,
        GraphQlDepthDecision::Tagged => DECISION_TAGGED,
        GraphQlDepthDecision::Monitored => DECISION_MONITORED,
    }
}
