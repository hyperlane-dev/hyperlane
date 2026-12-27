use super::*;

/// Computes a SplitMix64 mixing step producing high-entropy 64-bit output.
///
/// # Arguments
///
/// - `u64` - Input state value.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit word.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn splitmix64_mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL2);
    z ^ (z >> 31)
}

/// Seeds a thread-local SplitMix64 state from wall clock, process ID, and monotonic thread counter.
///
/// # Returns
///
/// - `u64` - Non-zero initial PRNG seed.
pub(crate) fn seed_thread_rng() -> u64 {
    let nanos: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur: Duration| dur.as_nanos() as u64)
        .unwrap_or(0);
    let pid: u64 = u64::from(process::id());
    let tid: u64 = NEXT_RNG_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
    splitmix64_mix(nanos ^ pid.rotate_left(17) ^ tid.wrapping_mul(SPLITMIX_GAMMA))
}

/// Generates three non-zero 64-bit random words from one thread-local SplitMix64 lookup.
///
/// # Returns
///
/// - `(u64, u64, u64)` - Three non-zero pseudo-random 64-bit integers.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn next_nonzero_u64_triple() -> (u64, u64, u64) {
    THREAD_B3_RNG.with(|cell: &Cell<u64>| {
        let s1: u64 = cell.get().wrapping_add(SPLITMIX_GAMMA);
        let r1: u64 = splitmix64_mix(s1);
        let s2: u64 = s1.wrapping_add(SPLITMIX_GAMMA);
        let r2: u64 = splitmix64_mix(s2);
        let s3: u64 = s2.wrapping_add(SPLITMIX_GAMMA);
        let r3: u64 = splitmix64_mix(s3);
        cell.set(s3);
        (
            r1 | u64::from(r1 == 0),
            r2 | u64::from(r2 == 0),
            r3 | u64::from(r3 == 0),
        )
    })
}

/// Generates a non-zero 64-bit random word from the calling thread's SplitMix64 generator.
///
/// # Returns
///
/// - `u64` - Non-zero pseudo-random 64-bit integer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn next_nonzero_u64() -> u64 {
    let raw: u64 = THREAD_B3_RNG.with(|cell: &Cell<u64>| {
        let next_state: u64 = cell.get().wrapping_add(SPLITMIX_GAMMA);
        cell.set(next_state);
        splitmix64_mix(next_state)
    });
    raw | u64::from(raw == 0)
}

/// Encodes a 64-bit word as 16 lowercase hexadecimal ASCII bytes without heap allocation using 6-instruction NEON `vqtbl1q_u8` on `aarch64`.
///
/// # Arguments
///
/// - `u64` - 64-bit identifier value.
///
/// # Returns
///
/// - `[u8; 16]` - Lowercase hexadecimal ASCII byte array.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_hex_u64(value: u64) -> [u8; 16] {
    let bytes: [u8; 8] = value.to_be_bytes();
    let mut out: [u8; 16] = [0u8; 16];
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on `aarch64`; `bytes` is 8 bytes and `out`/`HEX_LOWER_LUT` are 16 bytes.
        unsafe {
            let v: uint8x8_t = vld1_u8(bytes.as_ptr());
            let hi: uint8x8_t = vshr_n_u8(v, 4);
            let lo: uint8x8_t = vand_u8(v, vdup_n_u8(0x0F));
            let nibbles: uint8x16_t = vcombine_u8(vzip1_u8(hi, lo), vzip2_u8(hi, lo));
            let lut: uint8x16_t = vld1q_u8(HEX_LOWER_LUT.as_ptr());
            let hex: uint8x16_t = vqtbl1q_u8(lut, nibbles);
            vst1q_u8(out.as_mut_ptr(), hex);
        }
        out
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: SSE2 is mandatory on `x86_64`; `bytes` is 8 bytes and `out` is 16 bytes.
        unsafe {
            let v: __m128i = _mm_loadl_epi64(bytes.as_ptr().cast::<__m128i>());
            let mask_0f: __m128i = _mm_set1_epi8(0x0F);
            let hi: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
            let lo: __m128i = _mm_and_si128(v, mask_0f);
            let nibbles: __m128i = _mm_unpacklo_epi8(hi, lo);
            let gt9: __m128i = _mm_cmpgt_epi8(nibbles, _mm_set1_epi8(9));
            let alpha_off: __m128i = _mm_and_si128(gt9, _mm_set1_epi8((b'a' - b'0' - 10) as i8));
            let ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(nibbles, _mm_set1_epi8(BYTE_ZERO as i8)),
                alpha_off,
            );
            _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), ascii);
        }
        out
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut i: usize = 0;
        while i < 8 {
            let b: u8 = bytes[i];
            out[i * 2] = HEX_LOWER_LUT[usize::from(b >> 4)];
            out[i * 2 + 1] = HEX_LOWER_LUT[usize::from(b & 0x0F)];
            i += 1;
        }
        out
    }
}

/// Encodes two 64-bit words as 32 lowercase hexadecimal ASCII bytes without heap allocation.
///
/// # Arguments
///
/// - `u64` - High 64-bit half of a 128-bit trace identifier.
/// - `u64` - Low 64-bit half of a 128-bit trace identifier.
///
/// # Returns
///
/// - `[u8; 32]` - Lowercase hexadecimal ASCII byte array.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_hex_u128(hi: u64, lo: u64) -> [u8; 32] {
    let hi_hex: [u8; 16] = encode_hex_u64(hi);
    let lo_hex: [u8; 16] = encode_hex_u64(lo);
    let mut out: [u8; 32] = [0u8; 32];
    unsafe {
        copy_nonoverlapping(hi_hex.as_ptr(), out.as_mut_ptr(), 16);
        copy_nonoverlapping(lo_hex.as_ptr(), out.as_mut_ptr().add(16), 16);
    }
    out
}

/// Validates that a 16-byte slice contains only lowercase ASCII hex (`[0-9a-f]`) and is not all `'0'` using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8; 16]` - Fixed 16-byte identifier slice.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is lowercase hex and at least one byte is non-`'0'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_nonzero_lower_hex_16(bytes: &[u8; 16]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe {
            let v: uint8x16_t = vld1q_u8(bytes.as_ptr());
            let v_zero: uint8x16_t = vdupq_n_u8(BYTE_ZERO);
            let is_digit: uint8x16_t = vcltq_u8(vsubq_u8(v, v_zero), vdupq_n_u8(10));
            let is_alpha: uint8x16_t = vcltq_u8(vsubq_u8(v, vdupq_n_u8(b'a')), vdupq_n_u8(6));
            let valid: uint8x16_t = vorrq_u8(is_digit, is_alpha);
            let all_zero: uint8x16_t = vceqq_u8(v, v_zero);
            vminvq_u8(valid) != 0 && vminvq_u8(all_zero) == 0
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            let v: __m128i = _mm_loadu_si128(bytes.as_ptr().cast::<__m128i>());
            let v_zero: __m128i = _mm_set1_epi8(BYTE_ZERO as i8);
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let d_off: __m128i = _mm_add_epi8(_mm_sub_epi8(v, v_zero), v_bias);
            let a_off: __m128i = _mm_add_epi8(_mm_sub_epi8(v, _mm_set1_epi8(b'a' as i8)), v_bias);
            let is_digit: __m128i = _mm_cmplt_epi8(d_off, _mm_set1_epi8(i8::MIN.wrapping_add(10)));
            let is_alpha: __m128i = _mm_cmplt_epi8(a_off, _mm_set1_epi8(i8::MIN.wrapping_add(6)));
            let valid_mask: i32 = _mm_movemask_epi8(_mm_or_si128(is_digit, is_alpha));
            let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(v, v_zero));
            valid_mask == 0xFFFF && zero_mask != 0xFFFF
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut nonzero: u8 = 0;
        let mut i: usize = 0;
        while i < 16 {
            let b: u8 = bytes[i];
            let ok: bool = b.wrapping_sub(BYTE_ZERO) < 10 || b.wrapping_sub(b'a') < 6;
            if !ok {
                return false;
            }
            nonzero |= b ^ BYTE_ZERO;
            i += 1;
        }
        nonzero != 0
    }
}

/// Validates that a 32-byte slice contains only lowercase ASCII hex (`[0-9a-f]`) and is not all `'0'` using 16-byte NEON/SSE2 or scalar fallback.
///
/// # Arguments
///
/// - `&[u8; 32]` - Fixed 32-byte 128-bit trace identifier slice.
///
/// # Returns
///
/// - `bool` - `true` iff every byte is lowercase hex and at least one byte is non-`'0'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_nonzero_lower_hex_32(bytes: &[u8; 32]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let v0: uint8x16_t = vld1q_u8(ptr);
            let v1: uint8x16_t = vld1q_u8(ptr.add(16));
            let v_zero: uint8x16_t = vdupq_n_u8(BYTE_ZERO);
            let v_a: uint8x16_t = vdupq_n_u8(b'a');
            let v_10: uint8x16_t = vdupq_n_u8(10);
            let v_6: uint8x16_t = vdupq_n_u8(6);
            let ok0: uint8x16_t = vorrq_u8(
                vcltq_u8(vsubq_u8(v0, v_zero), v_10),
                vcltq_u8(vsubq_u8(v0, v_a), v_6),
            );
            let ok1: uint8x16_t = vorrq_u8(
                vcltq_u8(vsubq_u8(v1, v_zero), v_10),
                vcltq_u8(vsubq_u8(v1, v_a), v_6),
            );
            let valid: uint8x16_t = vandq_u8(ok0, ok1);
            let both_zero: uint8x16_t = vandq_u8(vceqq_u8(v0, v_zero), vceqq_u8(v1, v_zero));
            vminvq_u8(valid) != 0 && vminvq_u8(both_zero) == 0
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let v0: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
            let v1: __m128i = _mm_loadu_si128(ptr.add(16).cast::<__m128i>());
            let v_zero: __m128i = _mm_set1_epi8(BYTE_ZERO as i8);
            let v_a: __m128i = _mm_set1_epi8(b'a' as i8);
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_10: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(10));
            let v_6: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(6));
            let ok0: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(v0, v_zero), v_bias), v_10),
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(v0, v_a), v_bias), v_6),
            );
            let ok1: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(v1, v_zero), v_bias), v_10),
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(v1, v_a), v_bias), v_6),
            );
            let valid_mask: i32 = _mm_movemask_epi8(ok0) & _mm_movemask_epi8(ok1);
            let zero_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(v0, v_zero))
                & _mm_movemask_epi8(_mm_cmpeq_epi8(v1, v_zero));
            valid_mask == 0xFFFF && zero_mask != 0xFFFF
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut nonzero: u8 = 0;
        let mut i: usize = 0;
        while i < 32 {
            let b: u8 = bytes[i];
            let ok: bool = b.wrapping_sub(BYTE_ZERO) < 10 || b.wrapping_sub(b'a') < 6;
            if !ok {
                return false;
            }
            nonzero |= b ^ BYTE_ZERO;
            i += 1;
        }
        nonzero != 0
    }
}

/// Validates a 16-byte or 32-byte lowercase hex trace identifier into a fixed 32-byte stack array.
///
/// # Arguments
///
/// - `&[u8]` - Raw trace identifier ASCII slice.
/// - `bool` - Left-pads valid 64-bit trace IDs with 16 `'0'` bytes to 128-bit when `true`.
///
/// # Returns
///
/// - `Option<([u8; 32], usize)>` - `(buffer, effective_len)` when valid (`16` or `32`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_trace_id_bytes(raw: &[u8], pad_to_128: bool) -> Option<([u8; 32], usize)> {
    match raw.len() {
        B3_TRACE_ID_128_LEN => {
            let arr: &[u8; 32] = unsafe { &*raw.as_ptr().cast::<[u8; 32]>() };
            if !is_valid_nonzero_lower_hex_32(arr) {
                return None;
            }
            Some((*arr, B3_TRACE_ID_128_LEN))
        }
        B3_TRACE_ID_64_LEN => {
            let arr: &[u8; 16] = unsafe { &*raw.as_ptr().cast::<[u8; 16]>() };
            if !is_valid_nonzero_lower_hex_16(arr) {
                return None;
            }
            let mut out: [u8; 32] = [BYTE_ZERO; 32];
            if pad_to_128 {
                unsafe {
                    copy_nonoverlapping(arr.as_ptr(), out.as_mut_ptr().add(16), 16);
                }
                Some((out, B3_TRACE_ID_128_LEN))
            } else {
                unsafe {
                    copy_nonoverlapping(arr.as_ptr(), out.as_mut_ptr(), 16);
                }
                Some((out, B3_TRACE_ID_64_LEN))
            }
        }
        _ => None,
    }
}

/// Validates a 16-byte lowercase hex span identifier into a fixed stack array.
///
/// # Arguments
///
/// - `&[u8]` - Raw span identifier ASCII slice.
///
/// # Returns
///
/// - `Option<[u8; 16]>` - Validated 16-byte span ID array, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_span_id_bytes(raw: &[u8]) -> Option<[u8; 16]> {
    if raw.len() != B3_SPAN_ID_LEN {
        return None;
    }
    let arr: &[u8; 16] = unsafe { &*raw.as_ptr().cast::<[u8; 16]>() };
    if !is_valid_nonzero_lower_hex_16(arr) {
        return None;
    }
    Some(*arr)
}

/// Parses a single-byte Zipkin B3 single-header sampling token (`'0'`, `'1'`, or `'d'`).
///
/// # Arguments
///
/// - `u8` - ASCII sampling indicator byte.
///
/// # Returns
///
/// - `Option<B3SampleState>` - Parsed sampling state, or `None` when invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_single_sample_byte(byte: u8) -> Option<B3SampleState> {
    match byte {
        BYTE_ZERO => Some(B3SampleState::Deny),
        BYTE_ONE => Some(B3SampleState::Accept),
        BYTE_DEBUG => Some(B3SampleState::Debug),
        _ => None,
    }
}

/// Parses a Zipkin B3 single-header value (`b3`) into stack-allocated fields or a short sampling-only state.
///
/// Accepts full single-header forms `{TraceId}-{SpanId}`, `{TraceId}-{SpanId}-{Sampled}`,
/// and `{TraceId}-{SpanId}-{Sampled}-{ParentSpanId}`, where `TraceId` is 16 or 32 lowercase hex chars.
///
/// # Arguments
///
/// - `&str` - Raw `b3` header value.
/// - `bool` - Left-pads 64-bit trace IDs to 128-bit when `true`.
///
/// # Returns
///
/// - `Option<ParsedB3Fields>` - Validated parsed B3 fields, or `None` when malformed.
pub(crate) fn parse_b3_single_full(raw: &str, pad_to_128: bool) -> Option<ParsedB3Fields> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    let len: usize = bytes.len();
    let trace_raw_len: usize = match len {
        33 | 35 | 52 => B3_TRACE_ID_64_LEN,
        49 | 51 | 68 => B3_TRACE_ID_128_LEN,
        _ => return None,
    };
    if bytes[trace_raw_len] != BYTE_DASH {
        return None;
    }
    let span_start: usize = trace_raw_len + 1;
    let span_end: usize = span_start + B3_SPAN_ID_LEN;
    let (trace_buf, trace_len): ([u8; 32], usize) =
        parse_trace_id_bytes(&bytes[..trace_raw_len], pad_to_128)?;
    let span_buf: [u8; 16] = parse_span_id_bytes(&bytes[span_start..span_end])?;
    let (sample_state, parent_buf): (B3SampleState, Option<[u8; 16]>) = if len == span_end {
        (B3SampleState::Defer, None)
    } else {
        if bytes[span_end] != BYTE_DASH {
            return None;
        }
        let state: B3SampleState = parse_single_sample_byte(bytes[span_end + 1])?;
        if len == span_end + 2 {
            (state, None)
        } else {
            if bytes[span_end + 2] != BYTE_DASH {
                return None;
            }
            let parent: [u8; 16] = parse_span_id_bytes(&bytes[span_end + 3..])?;
            (state, Some(parent))
        }
    };
    Some(ParsedB3Fields {
        trace_buf,
        trace_len,
        span_buf,
        parent_buf,
        sample_state,
        origin: B3Origin::SingleHeader,
    })
}

/// Parses a single-character sampling-only `b3` header (`"0"`, `"1"`, or `"d"`).
///
/// # Arguments
///
/// - `&str` - Raw `b3` header value.
///
/// # Returns
///
/// - `Option<B3SampleState>` - Sampling state when the trimmed header is a 1-byte B3 sampling marker.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_b3_single_short_sample(raw: &str) -> Option<B3SampleState> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    if bytes.len() == 1 {
        return parse_single_sample_byte(bytes[0]);
    }
    None
}

/// Parses Zipkin B3 multi-header `X-B3-Sampled` and `X-B3-Flags` values into a [`B3SampleState`].
///
/// Per the B3 specification, `X-B3-Flags: 1` forces [`B3SampleState::Debug`] and supersedes `X-B3-Sampled`.
///
/// # Arguments
///
/// - `Option<&str>` - Optional `X-B3-Sampled` header value (`"0"`, `"1"`, `"true"`, `"false"`).
/// - `Option<&str>` - Optional `X-B3-Flags` header value (`"1"` for debug).
///
/// # Returns
///
/// - `Option<B3SampleState>` - Parsed sampling state, or `None` when a supplied value is malformed.
pub(crate) fn parse_multi_sample_state(
    sampled: Option<&str>,
    flags: Option<&str>,
) -> Option<B3SampleState> {
    if let Some(raw_flags) = flags {
        let trimmed_flags: &str = raw_flags.trim_ascii();
        if trimmed_flags == B3_VAL_ONE {
            return Some(B3SampleState::Debug);
        }
        if trimmed_flags != B3_VAL_ZERO {
            return None;
        }
    }
    let Some(raw_sampled) = sampled else {
        return Some(B3SampleState::Defer);
    };
    let trimmed: &str = raw_sampled.trim_ascii();
    if trimmed == B3_VAL_ONE || trimmed.eq_ignore_ascii_case(B3_VAL_TRUE) {
        Some(B3SampleState::Accept)
    } else if trimmed == B3_VAL_ZERO || trimmed.eq_ignore_ascii_case(B3_VAL_FALSE) {
        Some(B3SampleState::Deny)
    } else {
        None
    }
}

/// Parses Zipkin B3 multi-header fields into stack-allocated [`ParsedB3Fields`].
///
/// # Arguments
///
/// - `Option<&str>` - Optional `X-B3-TraceId` header.
/// - `Option<&str>` - Optional `X-B3-SpanId` header.
/// - `Option<&str>` - Optional `X-B3-ParentSpanId` header.
/// - `Option<&str>` - Optional `X-B3-Sampled` header.
/// - `Option<&str>` - Optional `X-B3-Flags` header.
/// - `bool` - Left-pads valid 64-bit trace IDs to 128-bit when `true`.
///
/// # Returns
///
/// - `Option<ParsedB3Fields>` - Validated multi-header B3 fields, or `None` when incomplete or malformed.
pub(crate) fn parse_b3_multi_fields(
    trace_id: Option<&str>,
    span_id: Option<&str>,
    parent_span_id: Option<&str>,
    sampled: Option<&str>,
    flags: Option<&str>,
    pad_to_128: bool,
) -> Option<ParsedB3Fields> {
    let raw_trace: &str = trace_id?.trim_ascii();
    let raw_span: &str = span_id?.trim_ascii();
    let (trace_buf, trace_len): ([u8; 32], usize) =
        parse_trace_id_bytes(raw_trace.as_bytes(), pad_to_128)?;
    let span_buf: [u8; 16] = parse_span_id_bytes(raw_span.as_bytes())?;
    let parent_buf: Option<[u8; 16]> = match parent_span_id {
        Some(raw_parent) => Some(parse_span_id_bytes(raw_parent.trim_ascii().as_bytes())?),
        None => None,
    };
    let sample_state: B3SampleState = parse_multi_sample_state(sampled, flags)?;
    Some(ParsedB3Fields {
        trace_buf,
        trace_len,
        span_buf,
        parent_buf,
        sample_state,
        origin: B3Origin::MultiHeader,
    })
}

/// Decodes a single ASCII lowercase hexadecimal nibble into `0..=15`.
///
/// # Arguments
///
/// - `u8` - Candidate lowercase hex ASCII byte.
///
/// # Returns
///
/// - `Option<u8>` - Decoded 4-bit nibble, or `None` when not lowercase hex.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn decode_lower_hex_nibble(byte: u8) -> Option<u8> {
    let d: u8 = byte.wrapping_sub(BYTE_ZERO);
    if d < 10 {
        return Some(d);
    }
    let a: u8 = byte.wrapping_sub(b'a');
    if a < 6 {
        return Some(a + 10);
    }
    None
}

/// Parses a W3C Trace Context `traceparent` header (`00-<32hex>-<16hex>-<2hex>`) into [`ParsedB3Fields`].
///
/// # Arguments
///
/// - `&str` - Raw `traceparent` header value.
///
/// # Returns
///
/// - `Option<ParsedB3Fields>` - Bridged B3 fields with [`B3Origin::W3cBridge`], or `None` when invalid.
pub(crate) fn parse_w3c_traceparent_fields(raw: &str) -> Option<ParsedB3Fields> {
    let raw_bytes: &[u8] = raw.trim_ascii().as_bytes();
    if raw_bytes.len() != TRACEPARENT_LEN {
        return None;
    }
    let bytes: &[u8; TRACEPARENT_LEN] =
        unsafe { &*raw_bytes.as_ptr().cast::<[u8; TRACEPARENT_LEN]>() };
    if bytes[2] != BYTE_DASH || bytes[35] != BYTE_DASH || bytes[52] != BYTE_DASH {
        return None;
    }
    let ver_hi: u8 = decode_lower_hex_nibble(bytes[0])?;
    let ver_lo: u8 = decode_lower_hex_nibble(bytes[1])?;
    if ((ver_hi << 4) | ver_lo) == 0xFF {
        return None;
    }
    let _flags_hi: u8 = decode_lower_hex_nibble(bytes[53])?;
    let flags_lo: u8 = decode_lower_hex_nibble(bytes[54])?;
    let (trace_buf, trace_len): ([u8; 32], usize) = parse_trace_id_bytes(&bytes[3..35], false)?;
    let span_buf: [u8; 16] = parse_span_id_bytes(&bytes[36..52])?;
    let sample_state: B3SampleState = if (flags_lo & 0x01) != 0 {
        B3SampleState::Accept
    } else {
        B3SampleState::Deny
    };
    Some(ParsedB3Fields {
        trace_buf,
        trace_len,
        span_buf,
        parent_buf: None,
        sample_state,
        origin: B3Origin::W3cBridge,
    })
}

/// Computes a deterministic basis-point bucket (`0..10_000`) from an ASCII trace ID byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase hex trace ID slice (16 or 32 bytes).
///
/// # Returns
///
/// - `u16` - Deterministic bucket in `0..10_000`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn deterministic_bps_bucket(trace_id: &[u8]) -> u16 {
    let ptr: *const u8 = trace_id.as_ptr();
    let len: usize = trace_id.len();
    let mut hash: u64 = 0xCBF2_9CE4_8422_2325;
    if len == B3_TRACE_ID_128_LEN {
        // SAFETY: `len == 32` guarantees four unaligned 8-byte reads are in bounds.
        unsafe {
            let w0: u64 = ptr.cast::<u64>().read_unaligned();
            let w1: u64 = ptr.add(8).cast::<u64>().read_unaligned();
            let w2: u64 = ptr.add(16).cast::<u64>().read_unaligned();
            let w3: u64 = ptr.add(24).cast::<u64>().read_unaligned();
            hash =
                splitmix64_mix(w0 ^ w1.rotate_left(17) ^ w2.rotate_left(31) ^ w3.rotate_left(47));
        }
    } else if len == B3_TRACE_ID_64_LEN {
        // SAFETY: `len == 16` guarantees two unaligned 8-byte reads are in bounds.
        unsafe {
            let w0: u64 = ptr.cast::<u64>().read_unaligned();
            let w1: u64 = ptr.add(8).cast::<u64>().read_unaligned();
            hash = splitmix64_mix(w0 ^ w1.rotate_left(23));
        }
    } else {
        for &b in trace_id {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
        }
        hash = splitmix64_mix(hash);
    }
    (hash % u64::from(B3_MAX_SAMPLING_BPS)) as u16
}

/// Evaluates whether a deferred or generated trace should be sampled according to `sampling_bps`.
///
/// # Arguments
///
/// - `u16` - Sampling probability in basis points (`0..=10_000`).
/// - `bool` - Uses deterministic trace-ID hashing when `true`, thread-local SplitMix64 when `false`.
/// - `&[u8]` - Active trace ID ASCII bytes.
///
/// # Returns
///
/// - `B3SampleState` - [`B3SampleState::Accept`] or [`B3SampleState::Deny`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn decide_sampling_state(
    sampling_bps: u16,
    deterministic: bool,
    trace_id: &[u8],
) -> B3SampleState {
    if sampling_bps >= B3_MAX_SAMPLING_BPS {
        return B3SampleState::Accept;
    }
    if sampling_bps == 0 {
        return B3SampleState::Deny;
    }
    let bucket: u16 = if deterministic {
        deterministic_bps_bucket(trace_id)
    } else {
        (next_nonzero_u64() % u64::from(B3_MAX_SAMPLING_BPS)) as u16
    };
    if bucket < sampling_bps {
        B3SampleState::Accept
    } else {
        B3SampleState::Deny
    }
}

/// Formats a Zipkin B3 single header directly into an uninitialized 96-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase hex trace ID slice (`16` or `32` bytes).
/// - `&[u8]` - Lowercase hex span ID slice (`16` bytes).
/// - `B3SampleState` - Sampling decision state.
/// - `Option<&[u8]>` - Optional 16-byte lowercase hex parent span ID slice.
/// - `&'a mut [MaybeUninit<u8>; B3_SINGLE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed formatted B3 single header value inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_b3_single_stack<'a>(
    trace_id: &[u8],
    span_id: &[u8],
    sample_state: B3SampleState,
    parent_span_id: Option<&[u8]>,
    buf: &'a mut [MaybeUninit<u8>; B3_SINGLE_STACK_CAP],
) -> &'a str {
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    unsafe {
        copy_nonoverlapping(trace_id.as_ptr(), dst.add(pos), trace_id.len());
        pos += trace_id.len();
        dst.add(pos).write(BYTE_DASH);
        pos += 1;
        copy_nonoverlapping(span_id.as_ptr(), dst.add(pos), span_id.len());
        pos += span_id.len();
        let sample_byte: Option<u8> = match sample_state {
            B3SampleState::Deny => Some(BYTE_ZERO),
            B3SampleState::Accept => Some(BYTE_ONE),
            B3SampleState::Debug => Some(BYTE_DEBUG),
            B3SampleState::Defer => parent_span_id.map(|_: &[u8]| BYTE_ZERO),
        };
        if let Some(sb) = sample_byte {
            dst.add(pos).write(BYTE_DASH);
            pos += 1;
            dst.add(pos).write(sb);
            pos += 1;
            if let Some(parent) = parent_span_id {
                dst.add(pos).write(BYTE_DASH);
                pos += 1;
                copy_nonoverlapping(parent.as_ptr(), dst.add(pos), parent.len());
                pos += parent.len();
            }
        }
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos))
    }
}

/// Formats a canonical 55-byte W3C `traceparent` header directly into an uninitialized stack buffer without heap allocation.
///
/// Automatically left-pads 64-bit trace IDs with 16 `'0'` bytes to 128-bit as required by W3C Trace Context.
///
/// # Arguments
///
/// - `&[u8]` - Lowercase hex trace ID slice (`16` or `32` bytes).
/// - `&[u8]` - Lowercase hex span ID slice (`16` bytes).
/// - `bool` - Whether the trace is sampled (`Accept` or `Debug`).
/// - `&'a mut [MaybeUninit<u8>; B3_SINGLE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed 55-byte W3C `traceparent` slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_w3c_traceparent_stack<'a>(
    trace_id: &[u8],
    span_id: &[u8],
    sampled: bool,
    buf: &'a mut [MaybeUninit<u8>; B3_SINGLE_STACK_CAP],
) -> &'a str {
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let flags: &[u8; 3] = if sampled {
        W3C_FLAGS_SAMPLED
    } else {
        W3C_FLAGS_UNSAMPLED
    };
    unsafe {
        copy_nonoverlapping(W3C_VERSION_PREFIX.as_ptr(), dst, 3);
        if trace_id.len() == B3_TRACE_ID_64_LEN {
            copy_nonoverlapping(B3_ZERO_PAD_16.as_ptr(), dst.add(3), 16);
            copy_nonoverlapping(trace_id.as_ptr(), dst.add(19), 16);
        } else {
            copy_nonoverlapping(trace_id.as_ptr(), dst.add(3), 32);
        }
        dst.add(35).write(BYTE_DASH);
        copy_nonoverlapping(span_id.as_ptr(), dst.add(36), 16);
        copy_nonoverlapping(flags.as_ptr(), dst.add(52), 3);
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), TRACEPARENT_LEN))
    }
}

/// Extracts all B3 and W3C `traceparent` headers in a single pass on small request header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
/// - `bool` - Whether W3C `traceparent` extraction is enabled.
///
/// # Returns
///
/// - `ExtractedB3Headers<'a>` - Borrowed header references.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_b3_headers<'a>(
    headers: &'a RequestHeaders,
    read_traceparent: bool,
) -> ExtractedB3Headers<'a> {
    let mut out: ExtractedB3Headers<'a> = ExtractedB3Headers {
        single: None,
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        sampled: None,
        flags: None,
        traceparent: None,
    };
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in headers.iter() {
            match k.len() {
                2 if k.as_str() == B3_HEADER_SINGLE => out.single = v.back().map(String::as_str),
                10 if k.as_str() == B3_HEADER_FLAGS => out.flags = v.back().map(String::as_str),
                11 if k.as_str() == B3_HEADER_SPAN_ID => {
                    out.span_id = v.back().map(String::as_str);
                }
                11 if read_traceparent && k.as_str() == HEADER_TRACEPARENT => {
                    out.traceparent = v.back().map(String::as_str);
                }
                12 if k.as_str() == B3_HEADER_TRACE_ID => {
                    out.trace_id = v.back().map(String::as_str);
                }
                12 if k.as_str() == B3_HEADER_SAMPLED => {
                    out.sampled = v.back().map(String::as_str);
                }
                17 if k.as_str() == B3_HEADER_PARENT_SPAN_ID => {
                    out.parent_span_id = v.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return out;
    }
    out.single = headers
        .get(B3_HEADER_SINGLE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    if out.single.is_some() {
        if read_traceparent {
            out.traceparent = headers
                .get(HEADER_TRACEPARENT)
                .and_then(|vals: &VecDeque<String>| vals.back())
                .map(String::as_str);
        }
        return out;
    }
    out.trace_id = headers
        .get(B3_HEADER_TRACE_ID)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    out.span_id = headers
        .get(B3_HEADER_SPAN_ID)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    out.parent_span_id = headers
        .get(B3_HEADER_PARENT_SPAN_ID)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    out.sampled = headers
        .get(B3_HEADER_SAMPLED)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    out.flags = headers
        .get(B3_HEADER_FLAGS)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    if read_traceparent {
        out.traceparent = headers
            .get(HEADER_TRACEPARENT)
            .and_then(|vals: &VecDeque<String>| vals.back())
            .map(String::as_str);
    }
    out
}

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum non-root length (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Validates and normalizes an exempt route path or prefix (stripping trailing `/` except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, B3PropagationError>` - Normalized path or [`B3PropagationError::InvalidPath`].
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, B3PropagationError> {
    if !raw.starts_with(ROOT_PATH) {
        return Err(B3PropagationError::InvalidPath(raw.to_owned()));
    }
    for b in raw.bytes() {
        if b < 0x20 || b == 0x7F || b == b' ' {
            return Err(B3PropagationError::InvalidPath(raw.to_owned()));
        }
    }
    if raw.len() > 1 {
        let trimmed: &str = raw.trim_end_matches('/');
        if trimmed.is_empty() {
            return Ok(ROOT_PATH.to_owned());
        }
        return Ok(trimmed.to_owned());
    }
    Ok(ROOT_PATH.to_owned())
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    path_bytes[plen - 1] == p_bytes[plen - 1] && &path_bytes[..plen] == p_bytes
}

/// Builds frozen pre-serialized HTTP/1.1 `400 Bad Request` full and `HEAD` wire responses.
///
/// # Arguments
///
/// - `&str` - Plain-text error body.
///
/// # Returns
///
/// - `(Arc<[u8]>, Arc<[u8]>)` - `(full_wire, head_wire)` immutable pre-serialized HTTP/1.1 wire frames.
pub(crate) fn build_reject_wires(body: &str) -> (Arc<[u8]>, Arc<[u8]>) {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::BadRequest.code())
        .set_header(CONTENT_TYPE, TEXT_PLAIN)
        .set_body(body.as_bytes());
    let full: Vec<u8> = resp.build();
    let head_len: usize = full.len().saturating_sub(body.len());
    let head: Arc<[u8]> = Arc::from(&full[..head_len]);
    (Arc::from(full), head)
}

/// Looks up an attribute slot by key using linear scan on small maps to bypass SipHash.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in attrs.iter() {
            if k == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Looks up a mutable attribute slot by key using linear scan on small maps to bypass SipHash.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Matching mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Copies `src` into `dst`, reusing `dst`'s existing heap buffer in place when changed.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn reuse_string(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Copies optional `src` into `dst`, reusing any existing `Some(String)` heap buffer in place.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string buffer.
/// - `Option<&str>` - Source optional string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn reuse_opt_string(dst: &mut Option<String>, src: Option<&str>) {
    match src {
        Some(text) => {
            if let Some(existing) = dst {
                existing.clear();
                existing.push_str(text);
            } else {
                *dst = Some(text.to_owned());
            }
        }
        None => {
            *dst = None;
        }
    }
}

/// Stores [`B3Context`] fields into `ctx`, reusing any unique existing `Arc<B3Context>` and `String` buffers in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Trace ID slice.
/// - `&str` - Span ID slice.
/// - `Option<&str>` - Optional parent span ID slice.
/// - `B3SampleState` - Resolved sampling state.
/// - `B3Origin` - Provenance of the context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_b3_context_slices(
    ctx: &mut Context,
    trace_id: &str,
    span_id: &str,
    parent_span_id: Option<&str>,
    sample_state: B3SampleState,
    origin: B3Origin,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_B3_CONTEXT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<B3Context>()
        {
            reuse_string(&mut existing.trace_id, trace_id);
            reuse_string(&mut existing.span_id, span_id);
            reuse_opt_string(&mut existing.parent_span_id, parent_span_id);
            existing.sample_state = sample_state;
            existing.origin = origin;
            return;
        }
        *slot = Arc::new(B3Context {
            trace_id: trace_id.to_owned(),
            span_id: span_id.to_owned(),
            parent_span_id: parent_span_id.map(str::to_owned),
            sample_state,
            origin,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_B3_CONTEXT_MAP_KEY.to_owned(),
        Arc::new(B3Context {
            trace_id: trace_id.to_owned(),
            span_id: span_id.to_owned(),
            parent_span_id: parent_span_id.map(str::to_owned),
            sample_state,
            origin,
        }),
    );
}

/// Borrows the stored [`B3Context`] from `ctx` without cloning or SipHash overhead on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&B3Context>` - Borrowed B3 context, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_b3_context_ref(ctx: &Context) -> Option<&B3Context> {
    find_attr_ref(ctx.get_attributes(), ATTR_B3_CONTEXT_MAP_KEY)
        .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<B3Context>())
}

/// Marks an enforce-mode rejection in `ctx` for handoff from `try_handle_sync` to async `handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_b3_rejected(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_B3_REJECT_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<bool>()
        {
            *existing = true;
            return;
        }
        *slot = Arc::new(true);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_B3_REJECT_MAP_KEY.to_owned(), Arc::new(true));
}

/// Consumes any stashed enforce-mode rejection flag from `ctx`, keeping the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `bool` - `true` if a rejection was previously stashed by `try_handle_sync`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_b3_rejected(ctx: &mut Context) -> bool {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let Some(slot) = find_attr_slot_mut(attrs, ATTR_B3_REJECT_MAP_KEY) else {
        return false;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<bool>()
    {
        let was: bool = *existing;
        *existing = false;
        return was;
    }
    slot.downcast_ref::<bool>().copied().unwrap_or(false)
}

/// Overwrites a header value deque in place, reusing the front `String` buffer when present.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target header value deque.
/// - `&str` - New header value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn overwrite_deque_reuse(vals: &mut VecDeque<String>, value: &str) {
    vals.truncate(1);
    if let Some(first) = vals.front_mut() {
        reuse_string(first, value);
    } else {
        vals.push_back(value.to_owned());
    }
}

/// Sets a header value on `headers`, skipping duplicate scans when `skip_probe` is `true` and reusing `String` capacity otherwise.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP header map.
/// - `&str` - Header name key.
/// - `&str` - Header value to assign.
/// - `bool` - When `true`, skips probing because `headers` started empty or was already scanned.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_header_fast(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    skip_probe: bool,
) {
    if !skip_probe && !headers.is_empty() {
        let slot: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
            let nlen: usize = name.len();
            let mut found: Option<&mut VecDeque<String>> = None;
            for (k, v) in headers.iter_mut() {
                if k.len() == nlen && k.as_str() == name {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            headers.get_mut(name)
        };
        if let Some(vals) = slot {
            overwrite_deque_reuse(vals, value);
            return;
        }
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Sets a header value on `headers`, reusing any existing `String` buffer in place on keep-alive connections.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP header map.
/// - `&str` - Header name key.
/// - `&str` - Header value to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    set_header_fast(headers, name, value, false);
}

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}
