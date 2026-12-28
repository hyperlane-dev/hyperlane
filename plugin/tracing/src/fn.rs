use super::*;

/// Validates and lowercases 48 W3C `traceparent` hex bytes (32B trace ID + 16B parent span ID) in a single SIMD pass.
///
/// Handles both lowercase and uppercase hexadecimal digits without scalar fallback on `aarch64` and `x86_64`.
///
/// # Arguments
///
/// - `&[u8; TRACEPARENT_LEN]` - Full 55-byte `traceparent` buffer.
/// - `&mut [MaybeUninit<u8>; 32]` - Output buffer receiving the 32 lowercased hex trace ID bytes.
/// - `&mut [MaybeUninit<u8>; 16]` - Output buffer receiving the 16 lowercased hex parent span ID bytes.
///
/// # Returns
///
/// - `bool` - `true` when all 48 bytes are valid hex and neither trace ID nor parent span ID is all-zero.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_traceparent_hex_into(
    bytes: &[u8; TRACEPARENT_LEN],
    out_trace: &mut [MaybeUninit<u8>; 32],
    out_parent: &mut [MaybeUninit<u8>; 16],
) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let dst_t: *mut u8 = out_trace.as_mut_ptr().cast::<u8>();
        let dst_p: *mut u8 = out_parent.as_mut_ptr().cast::<u8>();
        unsafe {
            let v_0: uint8x16_t = vdupq_n_u8(BYTE_ZERO);
            let v_a: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
            let v_10: uint8x16_t = vdupq_n_u8(10);
            let v_6: uint8x16_t = vdupq_n_u8(6);
            let v_20: uint8x16_t = vdupq_n_u8(0x20);
            let t0: uint8x16_t = vld1q_u8(ptr.add(3));
            let t1: uint8x16_t = vld1q_u8(ptr.add(19));
            let p0: uint8x16_t = vld1q_u8(ptr.add(36));
            let a0: uint8x16_t = vcltq_u8(vsubq_u8(vorrq_u8(t0, v_20), v_a), v_6);
            let a1: uint8x16_t = vcltq_u8(vsubq_u8(vorrq_u8(t1, v_20), v_a), v_6);
            let a2: uint8x16_t = vcltq_u8(vsubq_u8(vorrq_u8(p0, v_20), v_a), v_6);
            let ok0: uint8x16_t = vorrq_u8(vcltq_u8(vsubq_u8(t0, v_0), v_10), a0);
            let ok1: uint8x16_t = vorrq_u8(vcltq_u8(vsubq_u8(t1, v_0), v_10), a1);
            let ok2: uint8x16_t = vorrq_u8(vcltq_u8(vsubq_u8(p0, v_0), v_10), a2);
            if vminvq_u8(vandq_u8(vandq_u8(ok0, ok1), ok2)) == 0 {
                return false;
            }
            let trace_zero: uint8x16_t = vandq_u8(vceqq_u8(t0, v_0), vceqq_u8(t1, v_0));
            let parent_zero: uint8x16_t = vceqq_u8(p0, v_0);
            if vminvq_u8(trace_zero) != 0 || vminvq_u8(parent_zero) != 0 {
                return false;
            }
            vst1q_u8(dst_t, vorrq_u8(t0, vandq_u8(a0, v_20)));
            vst1q_u8(dst_t.add(16), vorrq_u8(t1, vandq_u8(a1, v_20)));
            vst1q_u8(dst_p, vorrq_u8(p0, vandq_u8(a2, v_20)));
            true
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let dst_t: *mut u8 = out_trace.as_mut_ptr().cast::<u8>();
        let dst_p: *mut u8 = out_parent.as_mut_ptr().cast::<u8>();
        unsafe {
            let v_0: __m128i = _mm_set1_epi8(BYTE_ZERO as i8);
            let v_a: __m128i = _mm_set1_epi8(BYTE_LOWER_A as i8);
            let v_20: __m128i = _mm_set1_epi8(0x20);
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_10: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(10));
            let v_6: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(6));
            let t0: __m128i = _mm_loadu_si128(ptr.add(3).cast::<__m128i>());
            let t1: __m128i = _mm_loadu_si128(ptr.add(19).cast::<__m128i>());
            let p0: __m128i = _mm_loadu_si128(ptr.add(36).cast::<__m128i>());
            let a0: __m128i = _mm_cmplt_epi8(
                _mm_add_epi8(_mm_sub_epi8(_mm_or_si128(t0, v_20), v_a), v_bias),
                v_6,
            );
            let a1: __m128i = _mm_cmplt_epi8(
                _mm_add_epi8(_mm_sub_epi8(_mm_or_si128(t1, v_20), v_a), v_bias),
                v_6,
            );
            let a2: __m128i = _mm_cmplt_epi8(
                _mm_add_epi8(_mm_sub_epi8(_mm_or_si128(p0, v_20), v_a), v_bias),
                v_6,
            );
            let ok0: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(t0, v_0), v_bias), v_10),
                a0,
            );
            let ok1: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(t1, v_0), v_bias), v_10),
                a1,
            );
            let ok2: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(_mm_sub_epi8(p0, v_0), v_bias), v_10),
                a2,
            );
            if _mm_movemask_epi8(_mm_and_si128(_mm_and_si128(ok0, ok1), ok2)) != 0xFFFF {
                return false;
            }
            let trace_zero: __m128i =
                _mm_and_si128(_mm_cmpeq_epi8(t0, v_0), _mm_cmpeq_epi8(t1, v_0));
            let parent_zero: __m128i = _mm_cmpeq_epi8(p0, v_0);
            if _mm_movemask_epi8(trace_zero) == 0xFFFF || _mm_movemask_epi8(parent_zero) == 0xFFFF {
                return false;
            }
            _mm_storeu_si128(
                dst_t.cast::<__m128i>(),
                _mm_or_si128(t0, _mm_and_si128(a0, v_20)),
            );
            _mm_storeu_si128(
                dst_t.add(16).cast::<__m128i>(),
                _mm_or_si128(t1, _mm_and_si128(a1, v_20)),
            );
            _mm_storeu_si128(
                dst_p.cast::<__m128i>(),
                _mm_or_si128(p0, _mm_and_si128(a2, v_20)),
            );
            true
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut invalid: u8 = 0;
        let mut trace_nonzero: u8 = 0;
        let mut idx: usize = 0;
        while idx < 32 {
            let raw: u8 = bytes[3 + idx];
            let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
            invalid |= nibble;
            trace_nonzero |= nibble;
            out_trace[idx].write(raw | ((raw & 0x40) >> 1));
            idx += 1;
        }
        let mut parent_nonzero: u8 = 0;
        let mut pidx: usize = 0;
        while pidx < 16 {
            let raw: u8 = bytes[36 + pidx];
            let nibble: u8 = HEX_DECODE_TABLE[raw as usize];
            invalid |= nibble;
            parent_nonzero |= nibble;
            out_parent[pidx].write(raw | ((raw & 0x40) >> 1));
            pidx += 1;
        }
        (invalid & 0x80) == 0 && trace_nonzero != 0 && parent_nonzero != 0
    }
}

/// Applies one SplitMix64 avalanche mix step.
///
/// # Arguments
///
/// - `u64` - Input word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit word.
#[inline(always)]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Returns a process-unique entropy seed.
///
/// # Returns
///
/// - `u64` - Initialized 64-bit seed.
#[inline]
pub(crate) fn process_trace_seed() -> u64 {
    *TRACE_SEED.get_or_init(|| {
        let nanos: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_nanos())
            .unwrap_or(0);
        let pid: u64 = process::id() as u64;
        let probe: u64 = (&nanos as *const u128) as usize as u64;
        mix64((nanos as u64) ^ pid.rotate_left(29) ^ probe)
    })
}

/// Formats a 64-bit value into 16 lowercase hexadecimal ASCII bytes using NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `u64` - 64-bit word.
/// - `&mut [u8; 16]` - Fixed-size 16-byte destination buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_hex_u64(word: u64, dst: &mut [u8; 16]) {
    let bytes: [u8; 8] = word.to_be_bytes();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let raw: uint8x16_t = vcombine_u8(vld1_u8(bytes.as_ptr()), vdup_n_u8(0));
        let lut: uint8x16_t = vld1q_u8(HEX_LOWER_LUT_NEON.as_ptr());
        let mask: uint8x16_t = vdupq_n_u8(0x0F);
        let hi: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(raw));
        let lo: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(raw, mask));
        vst1q_u8(dst.as_mut_ptr(), vzip1q_u8(hi, lo));
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let raw: __m128i = _mm_loadl_epi64(bytes.as_ptr().cast::<__m128i>());
        let mask: __m128i = _mm_set1_epi8(0x0F);
        let v_zero: __m128i = _mm_set1_epi8(BYTE_ZERO as i8);
        let v_nine: __m128i = _mm_set1_epi8(9);
        let v_adj: __m128i = _mm_set1_epi8((BYTE_LOWER_A - BYTE_ZERO - 10) as i8);
        let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(raw, 4), mask);
        let lo_n: __m128i = _mm_and_si128(raw, mask);
        let hi_a: __m128i = _mm_add_epi8(
            _mm_add_epi8(hi_n, v_zero),
            _mm_and_si128(_mm_cmpgt_epi8(hi_n, v_nine), v_adj),
        );
        let lo_a: __m128i = _mm_add_epi8(
            _mm_add_epi8(lo_n, v_zero),
            _mm_and_si128(_mm_cmpgt_epi8(lo_n, v_nine), v_adj),
        );
        _mm_storeu_si128(
            dst.as_mut_ptr().cast::<__m128i>(),
            _mm_unpacklo_epi8(hi_a, lo_a),
        );
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let p0: [u8; 2] = HEX_ENCODE_PAIRS[bytes[0] as usize];
        let p1: [u8; 2] = HEX_ENCODE_PAIRS[bytes[1] as usize];
        let p2: [u8; 2] = HEX_ENCODE_PAIRS[bytes[2] as usize];
        let p3: [u8; 2] = HEX_ENCODE_PAIRS[bytes[3] as usize];
        let p4: [u8; 2] = HEX_ENCODE_PAIRS[bytes[4] as usize];
        let p5: [u8; 2] = HEX_ENCODE_PAIRS[bytes[5] as usize];
        let p6: [u8; 2] = HEX_ENCODE_PAIRS[bytes[6] as usize];
        let p7: [u8; 2] = HEX_ENCODE_PAIRS[bytes[7] as usize];
        dst[0] = p0[0];
        dst[1] = p0[1];
        dst[2] = p1[0];
        dst[3] = p1[1];
        dst[4] = p2[0];
        dst[5] = p2[1];
        dst[6] = p3[0];
        dst[7] = p3[1];
        dst[8] = p4[0];
        dst[9] = p4[1];
        dst[10] = p5[0];
        dst[11] = p5[1];
        dst[12] = p6[0];
        dst[13] = p6[1];
        dst[14] = p7[0];
        dst[15] = p7[1];
    }
}

/// Formats two 64-bit words into 32 lowercase hexadecimal ASCII bytes using NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `u64` - Upper 64-bit word.
/// - `u64` - Lower 64-bit word.
/// - `&mut [u8; 32]` - Fixed-size 32-byte destination buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_hex_u128(hi: u64, lo: u64, dst: &mut [u8; 32]) {
    #[cfg(target_arch = "aarch64")]
    {
        let bytes: [u8; 16] = ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes();
        unsafe {
            let raw: uint8x16_t = vld1q_u8(bytes.as_ptr());
            let lut: uint8x16_t = vld1q_u8(HEX_LOWER_LUT_NEON.as_ptr());
            let mask: uint8x16_t = vdupq_n_u8(0x0F);
            let hi_h: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(raw));
            let lo_h: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(raw, mask));
            let out_ptr: *mut u8 = dst.as_mut_ptr();
            vst1q_u8(out_ptr, vzip1q_u8(hi_h, lo_h));
            vst1q_u8(out_ptr.add(16), vzip2q_u8(hi_h, lo_h));
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let bytes: [u8; 16] = ((u128::from(hi) << 64) | u128::from(lo)).to_be_bytes();
        unsafe {
            let raw: __m128i = _mm_loadu_si128(bytes.as_ptr().cast::<__m128i>());
            let mask: __m128i = _mm_set1_epi8(0x0F);
            let v_zero: __m128i = _mm_set1_epi8(BYTE_ZERO as i8);
            let v_nine: __m128i = _mm_set1_epi8(9);
            let v_adj: __m128i = _mm_set1_epi8((BYTE_LOWER_A - BYTE_ZERO - 10) as i8);
            let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(raw, 4), mask);
            let lo_n: __m128i = _mm_and_si128(raw, mask);
            let hi_a: __m128i = _mm_add_epi8(
                _mm_add_epi8(hi_n, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(hi_n, v_nine), v_adj),
            );
            let lo_a: __m128i = _mm_add_epi8(
                _mm_add_epi8(lo_n, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(lo_n, v_nine), v_adj),
            );
            let out_ptr: *mut u8 = dst.as_mut_ptr();
            _mm_storeu_si128(out_ptr.cast::<__m128i>(), _mm_unpacklo_epi8(hi_a, lo_a));
            _mm_storeu_si128(
                out_ptr.add(16).cast::<__m128i>(),
                _mm_unpackhi_epi8(hi_a, lo_a),
            );
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let hi_bytes: [u8; 8] = hi.to_be_bytes();
        let lo_bytes: [u8; 8] = lo.to_be_bytes();
        let mut i: usize = 0;
        while i < 8 {
            let hp: [u8; 2] = HEX_ENCODE_PAIRS[hi_bytes[i] as usize];
            let lp: [u8; 2] = HEX_ENCODE_PAIRS[lo_bytes[i] as usize];
            dst[i * 2] = hp[0];
            dst[i * 2 + 1] = hp[1];
            dst[16 + i * 2] = lp[0];
            dst[16 + i * 2 + 1] = lp[1];
            i += 1;
        }
    }
}

/// Seeds a thread-local xoroshiro128++ generator once per thread from process entropy and an atomic thread ID.
///
/// # Returns
///
/// - `(u64, u64)` - Non-zero 128-bit initial PRNG state.
#[cold]
#[inline(never)]
pub(crate) fn seed_local_trace_rng() -> (u64, u64) {
    let seed: u64 = process_trace_seed();
    let tid: u64 = TRACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let s0: u64 = mix64(seed.wrapping_add(tid.wrapping_mul(SPLITMIX_GAMMA))) | 1;
    let s1: u64 = mix64(s0.wrapping_add(SPLITMIX_GAMMA) ^ tid.rotate_left(19));
    (s0, s1)
}

/// Advances a xoroshiro128++ state by one step and returns the next pseudorandom 64-bit word.
///
/// # Arguments
///
/// - `&mut u64` - First 64-bit state word.
/// - `&mut u64` - Second 64-bit state word.
///
/// # Returns
///
/// - `u64` - Next 64-bit pseudorandom word.
#[inline(always)]
pub(crate) fn next_rng_word(s0: &mut u64, s1: &mut u64) -> u64 {
    let res: u64 = s0.wrapping_add(*s1).rotate_left(17).wrapping_add(*s0);
    let t: u64 = *s1 ^ *s0;
    *s0 = s0.rotate_left(49) ^ t ^ (t << 21);
    *s1 = t.rotate_left(28);
    res
}

/// Generates a non-zero 128-bit W3C trace ID into a 32-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 32]` - 32-byte lowercase hex trace ID.
#[inline]
pub(crate) fn generate_trace_id_bytes() -> [u8; 32] {
    let (hi, lo): (u64, u64) = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let hi_word: u64 = next_rng_word(&mut s0, &mut s1);
        let lo_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        (hi_word, lo_word)
    });
    let mut buf: [u8; 32] = [0u8; 32];
    write_hex_u128(hi, lo, &mut buf);
    buf
}

/// Generates a non-zero 64-bit W3C span ID into a 16-byte stack ASCII lowercase hex buffer.
///
/// # Returns
///
/// - `[u8; 16]` - 16-byte lowercase hex span ID.
#[inline]
pub(crate) fn generate_span_id_bytes() -> [u8; 16] {
    let word: u64 = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let w: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        w
    });
    let mut buf: [u8; 16] = [0u8; 16];
    write_hex_u64(word, &mut buf);
    buf
}

/// Generates both a non-zero 128-bit W3C trace ID and a non-zero 64-bit span ID in one TLS access.
///
/// # Returns
///
/// - `([u8; 32], [u8; 16])` - `(trace_id_bytes, span_id_bytes)`.
#[inline]
pub(crate) fn generate_trace_and_span_id_bytes() -> ([u8; 32], [u8; 16]) {
    let (hi, lo, span): (u64, u64, u64) = LOCAL_TRACE_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_trace_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let hi_word: u64 = next_rng_word(&mut s0, &mut s1);
        let lo_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        let span_word: u64 = next_rng_word(&mut s0, &mut s1) | 1;
        cell.set((s0, s1));
        (hi_word, lo_word, span_word)
    });
    let mut trace_buf: [u8; 32] = [0u8; 32];
    write_hex_u128(hi, lo, &mut trace_buf);
    let mut span_buf: [u8; 16] = [0u8; 16];
    write_hex_u64(span, &mut span_buf);
    (trace_buf, span_buf)
}

/// Parses and lowercases a W3C `traceparent` header directly on the stack without heap allocation or bounds checks.
///
/// # Arguments
///
/// - `&str` - Raw `traceparent` header value.
///
/// # Returns
///
/// - `Option<([u8; 32], [u8; 16], bool)>` - `(trace_id_bytes, parent_span_id_bytes, sampled)`.
#[inline]
pub(crate) fn parse_traceparent_stack(header: &str) -> Option<([u8; 32], [u8; 16], bool)> {
    let raw: &[u8] = header.as_bytes();
    let trimmed: &[u8] = if raw.len() == TRACEPARENT_LEN
        && raw[0] > BYTE_SPACE
        && raw[TRACEPARENT_LEN - 1] > BYTE_SPACE
    {
        raw
    } else {
        header.trim().as_bytes()
    };
    let bytes: &[u8; TRACEPARENT_LEN] = trimmed.try_into().ok()?;
    if bytes[2] != BYTE_DASH || bytes[35] != BYTE_DASH || bytes[52] != BYTE_DASH {
        return None;
    }
    let ver_hi: u8 = HEX_DECODE_TABLE[bytes[0] as usize];
    let ver_lo: u8 = HEX_DECODE_TABLE[bytes[1] as usize];
    let flags_hi: u8 = HEX_DECODE_TABLE[bytes[53] as usize];
    let flags_lo: u8 = HEX_DECODE_TABLE[bytes[54] as usize];
    let invalid: u8 = (ver_hi | ver_lo) | (flags_hi | flags_lo);
    let version: u8 = ((ver_hi & 0x0F) << 4) | (ver_lo & 0x0F);
    if (invalid & 0x80) != 0 || version == TRACEPARENT_INVALID_VERSION {
        return None;
    }
    let mut trace_id: [MaybeUninit<u8>; 32] = [MaybeUninit::uninit(); 32];
    let mut parent_id: [MaybeUninit<u8>; 16] = [MaybeUninit::uninit(); 16];
    if !parse_traceparent_hex_into(bytes, &mut trace_id, &mut parent_id) {
        return None;
    }
    let (tid, pid): ([u8; 32], [u8; 16]) = unsafe {
        (
            trace_id.as_ptr().cast::<[u8; 32]>().read(),
            parent_id.as_ptr().cast::<[u8; 16]>().read(),
        )
    };
    Some((tid, pid, (flags_lo & 0x01) != 0))
}

/// Formats fixed-size ASCII hex trace and span identifiers into an uninitialized 55-byte W3C `traceparent` stack buffer.
///
/// # Arguments
///
/// - `&[u8; 32]` - 32-byte lowercase hex trace ID.
/// - `&[u8; 16]` - 16-byte lowercase hex span ID.
/// - `bool` - Whether the trace is sampled.
/// - `&'a mut [MaybeUninit<u8>; TRACEPARENT_LEN]` - Uninitialized destination stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed 55-character `traceparent` slice.
#[inline(always)]
pub(crate) fn format_traceparent_fixed<'a>(
    trace_id: &[u8; 32],
    span_id: &[u8; 16],
    sampled: bool,
    buf: &'a mut [MaybeUninit<u8>; TRACEPARENT_LEN],
) -> &'a str {
    let flags: &[u8] = if sampled {
        TRACE_FLAGS_SAMPLED.as_bytes()
    } else {
        TRACE_FLAGS_UNSAMPLED.as_bytes()
    };
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        ptr::copy_nonoverlapping(TRACEPARENT_VERSION.as_ptr(), dst, 2);
        dst.add(2).write(BYTE_DASH);
        ptr::copy_nonoverlapping(trace_id.as_ptr(), dst.add(3), 32);
        dst.add(35).write(BYTE_DASH);
        ptr::copy_nonoverlapping(span_id.as_ptr(), dst.add(36), 16);
        dst.add(52).write(BYTE_DASH);
        ptr::copy_nonoverlapping(flags.as_ptr(), dst.add(53), 2);
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), TRACEPARENT_LEN))
    }
}

/// Formats a canonical 55-byte W3C `traceparent` header into an uninitialized stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&[u8]` - 32-byte lowercase hex trace ID.
/// - `&[u8]` - 16-byte lowercase hex span ID.
/// - `bool` - Whether the trace is sampled.
/// - `&'a mut [MaybeUninit<u8>; TRACEPARENT_LEN]` - Uninitialized destination stack buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed 55-character `traceparent` slice when lengths match.
#[inline]
pub(crate) fn format_traceparent_stack<'a>(
    trace_id: &[u8],
    span_id: &[u8],
    sampled: bool,
    buf: &'a mut [MaybeUninit<u8>; TRACEPARENT_LEN],
) -> Option<&'a str> {
    if trace_id.len() != 32 || span_id.len() != 16 {
        return None;
    }
    let flags: &[u8] = if sampled {
        TRACE_FLAGS_SAMPLED.as_bytes()
    } else {
        TRACE_FLAGS_UNSAMPLED.as_bytes()
    };
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let slice: &'a [u8] = unsafe {
        ptr::copy_nonoverlapping(TRACEPARENT_VERSION.as_ptr(), dst, 2);
        dst.add(2).write(BYTE_DASH);
        ptr::copy_nonoverlapping(trace_id.as_ptr(), dst.add(3), 32);
        dst.add(35).write(BYTE_DASH);
        ptr::copy_nonoverlapping(span_id.as_ptr(), dst.add(36), 16);
        dst.add(52).write(BYTE_DASH);
        ptr::copy_nonoverlapping(flags.as_ptr(), dst.add(53), 2);
        from_raw_parts(dst.cast_const(), TRACEPARENT_LEN)
    };
    from_utf8(slice).ok()
}

/// Formats a `Server-Timing` header (`<label>;dur=<ms.xx>`) into an uninitialized stack buffer using a 2-digit decimal LUT.
///
/// # Arguments
///
/// - `&str` - Metric label.
/// - `u64` - Request duration in microseconds.
/// - `&'a mut [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP]` - Uninitialized stack destination buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed formatted header value when it fits on the stack.
#[inline]
pub(crate) fn format_server_timing_stack<'a>(
    label: &str,
    duration_us: u64,
    buf: &'a mut [MaybeUninit<u8>; SERVER_TIMING_STACK_CAP],
) -> Option<&'a str> {
    let centi_ms: u64 = duration_us.saturating_add(5) / 10;
    let whole_ms: u64 = centi_ms / 100;
    let frac: usize = (centi_ms - whole_ms * 100) as usize;
    let prefix: &[u8] = SERVER_TIMING_DUR_PREFIX.as_bytes();
    let frac_pair: [u8; 2] = DEC_DIGITS_LUT[frac];
    if whole_ms < 100 {
        let whole_len: usize = if whole_ms < 10 { 1 } else { 2 };
        let total: usize = label.len() + prefix.len() + whole_len + 3;
        if total > SERVER_TIMING_STACK_CAP {
            return None;
        }
        let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
        unsafe {
            let mut pos: usize = 0;
            ptr::copy_nonoverlapping(label.as_ptr(), dst, label.len());
            pos += label.len();
            ptr::copy_nonoverlapping(prefix.as_ptr(), dst.add(pos), prefix.len());
            pos += prefix.len();
            if whole_ms < 10 {
                dst.add(pos).write(BYTE_ZERO + (whole_ms as u8));
                pos += 1;
            } else {
                let pair: [u8; 2] = DEC_DIGITS_LUT[whole_ms as usize];
                dst.add(pos).write(pair[0]);
                dst.add(pos + 1).write(pair[1]);
                pos += 2;
            }
            dst.add(pos).write(BYTE_DOT);
            dst.add(pos + 1).write(frac_pair[0]);
            dst.add(pos + 2).write(frac_pair[1]);
            return Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)));
        }
    }
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut dpos: usize = digits.len();
    let mut n: u64 = whole_ms;
    while n >= 100 {
        let pair: [u8; 2] = DEC_DIGITS_LUT[(n % 100) as usize];
        dpos -= 2;
        digits[dpos].write(pair[0]);
        digits[dpos + 1].write(pair[1]);
        n /= 100;
    }
    if n >= 10 {
        let pair: [u8; 2] = DEC_DIGITS_LUT[n as usize];
        dpos -= 2;
        digits[dpos].write(pair[0]);
        digits[dpos + 1].write(pair[1]);
    } else {
        dpos -= 1;
        digits[dpos].write(BYTE_ZERO + (n as u8));
    }
    let whole_slice: &[u8] =
        unsafe { from_raw_parts(digits.as_ptr().add(dpos).cast::<u8>(), digits.len() - dpos) };
    let total: usize = label.len() + prefix.len() + whole_slice.len() + 3;
    if total > SERVER_TIMING_STACK_CAP {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    unsafe {
        let mut pos: usize = 0;
        ptr::copy_nonoverlapping(label.as_ptr(), dst.add(pos), label.len());
        pos += label.len();
        ptr::copy_nonoverlapping(prefix.as_ptr(), dst.add(pos), prefix.len());
        pos += prefix.len();
        ptr::copy_nonoverlapping(whole_slice.as_ptr(), dst.add(pos), whole_slice.len());
        pos += whole_slice.len();
        dst.add(pos).write(BYTE_DOT);
        dst.add(pos + 1).write(frac_pair[0]);
        dst.add(pos + 2).write(frac_pair[1]);
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)))
    }
}

/// Extracts `traceparent`, `tracestate`, and `x-request-id` headers in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>, Option<&'a str>)` - `(traceparent, tracestate, x_request_id)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_trace_headers<'a>(
    headers: &'a RequestHeaders,
) -> (Option<&'a str>, Option<&'a str>, Option<&'a str>) {
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut traceparent: Option<&'a str> = None;
        let mut tracestate: Option<&'a str> = None;
        let mut request_id: Option<&'a str> = None;
        for (k, v) in headers.iter() {
            match k.len() {
                11 if k == HEADER_TRACEPARENT => {
                    traceparent = v.back().map(String::as_str);
                }
                10 if k == HEADER_TRACESTATE => {
                    tracestate = v.back().map(String::as_str);
                }
                12 if k == X_REQUEST_ID => {
                    request_id = v.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return (traceparent, tracestate, request_id);
    }
    let traceparent: Option<&'a str> = headers
        .get(HEADER_TRACEPARENT)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    let tracestate: Option<&'a str> = headers
        .get(HEADER_TRACESTATE)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    let request_id: Option<&'a str> = headers
        .get(X_REQUEST_ID)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    (traceparent, tracestate, request_id)
}

/// Borrows the active [`TraceContext`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&TraceContext>` - Borrowed trace context, if present.
#[inline(always)]
pub(crate) fn find_trace_context_ref(ctx: &Context) -> Option<&TraceContext> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 3 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_TRACE_CONTEXT_MAP_KEY {
                return v.downcast_ref::<TraceContext>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_TRACE_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TraceContext>())
}

/// Retrieves both [`TraceContext`] and start `Instant` from `ctx` in a single pass on small maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `bool` - Whether the start `Instant` is required.
///
/// # Returns
///
/// - `(Option<&TraceContext>, Option<Instant>)` - Borrowed trace context and optional start timestamp.
#[inline(always)]
pub(crate) fn find_trace_attrs(
    ctx: &Context,
    need_started: bool,
) -> (Option<&TraceContext>, Option<Instant>) {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return (None, None);
    }
    if attrs.len() <= 3 && attrs.capacity() <= 16 {
        let mut trace_ctx: Option<&TraceContext> = None;
        let mut started_at: Option<Instant> = None;
        for (k, v) in attrs.iter() {
            if k == ATTR_TRACE_CONTEXT_MAP_KEY {
                trace_ctx = v.downcast_ref::<TraceContext>();
            } else if need_started && k == ATTR_TRACE_STARTED_AT_MAP_KEY {
                started_at = v.downcast_ref::<Instant>().copied();
            }
        }
        return (trace_ctx, started_at);
    }
    let trace_ctx: Option<&TraceContext> = attrs
        .get(ATTR_TRACE_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TraceContext>());
    let started_at: Option<Instant> = if need_started && trace_ctx.is_some() {
        attrs
            .get(ATTR_TRACE_STARTED_AT_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>())
            .copied()
    } else {
        None
    };
    (trace_ctx, started_at)
}

/// Checks whether `traceparent` and `x-request-id` are present on `headers` in a single pass on small maps.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing HTTP response headers.
/// - `bool` - Whether `traceparent` presence should be checked.
/// - `bool` - Whether `x-request-id` presence should be checked.
///
/// # Returns
///
/// - `(bool, bool)` - `(has_traceparent, has_request_id)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn check_resp_headers_present(
    headers: &ResponseHeaders,
    check_tp: bool,
    check_req_id: bool,
) -> (bool, bool) {
    if headers.is_empty() {
        return (false, false);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut has_tp: bool = false;
        let mut has_req: bool = false;
        for k in headers.keys() {
            if check_tp && k.as_str() == HEADER_TRACEPARENT {
                has_tp = true;
            } else if check_req_id && k.as_str() == X_REQUEST_ID {
                has_req = true;
            }
        }
        return (has_tp, has_req);
    }
    let has_tp: bool = check_tp && headers.contains_key(HEADER_TRACEPARENT);
    let has_req: bool = check_req_id && headers.contains_key(X_REQUEST_ID);
    (has_tp, has_req)
}

/// Validates that an HTTP header value contains no forbidden control bytes (`CR`, `LF`, `NUL`, `DEL`, or non-HTAB CTL) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&str` - Candidate header value slice.
///
/// # Returns
///
/// - `bool` - `true` when safe to emit on the wire.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_wire_safe_header_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let v_sp: uint8x16_t = vdupq_n_u8(0x20);
            let v_tab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let v_del: uint8x16_t = vdupq_n_u8(0x7F);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let low: uint8x16_t = vbicq_u8(vcltq_u8(chunk, v_sp), vceqq_u8(chunk, v_tab));
                if vmaxvq_u8(vorrq_u8(low, vceqq_u8(chunk, v_del))) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low: uint8x16_t = vbicq_u8(vcltq_u8(tail, v_sp), vceqq_u8(tail, v_tab));
            return vmaxvq_u8(vorrq_u8(low, vceqq_u8(tail, v_del))) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
            let v_tab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let v_del: __m128i = _mm_set1_epi8(0x7F);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let low: __m128i = _mm_andnot_si128(
                    _mm_cmpeq_epi8(chunk, v_tab),
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_lo),
                );
                if _mm_movemask_epi8(_mm_or_si128(low, _mm_cmpeq_epi8(chunk, v_del))) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let low: __m128i = _mm_andnot_si128(
                _mm_cmpeq_epi8(tail, v_tab),
                _mm_cmplt_epi8(_mm_add_epi8(tail, v_bias), v_lo),
            );
            return _mm_movemask_epi8(_mm_or_si128(low, _mm_cmpeq_epi8(tail, v_del))) == 0;
        }
    }
    bytes
        .iter()
        .all(|&b: &u8| (b >= 0x20 || b == BYTE_TAB) && b != 0x7F)
}

/// Sets `traceparent` and `x-request-id` on `headers` in a single compact-map pass with buffer reuse.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `&str` - Guaranteed wire-safe 55-char `traceparent` value.
/// - `&str` - Correlation `x-request-id` value.
/// - `bool` - `true` when `req_id` is already validated wire-safe.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_headers_pair_reuse(
    headers: &mut ResponseHeaders,
    tp_val: &str,
    req_val: &str,
    req_trusted: bool,
) {
    let write_req: bool = req_trusted || is_wire_safe_header_value(req_val);
    if headers.is_empty() {
        let mut tp_dq: VecDeque<String> = VecDeque::with_capacity(1);
        tp_dq.push_back(tp_val.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_TRACEPARENT.to_owned(), tp_dq);
        if write_req {
            let mut req_dq: VecDeque<String> = VecDeque::with_capacity(1);
            req_dq.push_back(req_val.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(X_REQUEST_ID.to_owned(), req_dq);
        }
        return;
    }
    let mut updated_tp: bool = false;
    let mut updated_req: bool = !write_req;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            match k.len() {
                11 if k.as_str() == HEADER_TRACEPARENT => {
                    vals.truncate(1);
                    if let Some(first) = vals.front_mut() {
                        reuse_string(first, tp_val);
                    } else {
                        vals.push_back(tp_val.to_owned());
                    }
                    updated_tp = true;
                }
                12 if write_req && k.as_str() == X_REQUEST_ID => {
                    vals.truncate(1);
                    if let Some(first) = vals.front_mut() {
                        reuse_string(first, req_val);
                    } else {
                        vals.push_back(req_val.to_owned());
                    }
                    updated_req = true;
                }
                _ => {}
            }
        }
    } else {
        set_resp_header_reuse_trusted(headers, HEADER_TRACEPARENT, tp_val);
        if write_req {
            set_resp_header_reuse_trusted(headers, X_REQUEST_ID, req_val);
        }
        return;
    }
    if !updated_tp {
        let mut tp_dq: VecDeque<String> = VecDeque::with_capacity(1);
        tp_dq.push_back(tp_val.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(HEADER_TRACEPARENT.to_owned(), tp_dq);
    }
    if !updated_req {
        let mut req_dq: VecDeque<String> = VecDeque::with_capacity(1);
        req_dq.push_back(req_val.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(X_REQUEST_ID.to_owned(), req_dq);
    }
}

/// Sets a pre-validated wire-safe response header reusing any existing `String` buffer in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `&str` - Header name key.
/// - `&str` - Guaranteed wire-safe header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_header_reuse_trusted(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
) {
    if !headers.is_empty() {
        let slot: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found: Option<&mut VecDeque<String>> = None;
            for (k, v) in headers.iter_mut() {
                if k.as_str() == name {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            headers.get_mut(name)
        };
        if let Some(vals) = slot {
            vals.truncate(1);
            if let Some(first) = vals.front_mut() {
                reuse_string(first, value);
                return;
            }
            vals.push_back(value.to_owned());
            return;
        }
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Sets a response header reusing any existing `String` buffer in place and bypassing SipHash on small maps.
///
/// Rejects header values containing forbidden control bytes identically to [`Response::set_header`].
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable response header map.
/// - `&str` - Header name key.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_resp_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    if !is_wire_safe_header_value(value) {
        return;
    }
    set_resp_header_reuse_trusted(headers, name, value);
}

/// Copies `src` into `dst` reusing `dst`'s existing heap allocation whenever possible.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source string slice.
#[inline(always)]
pub(crate) fn reuse_string(dst: &mut String, src: &str) {
    dst.clear();
    dst.push_str(src);
}

/// Copies `src` into `dst` reusing any existing `Some(String)` heap buffer in place.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string buffer.
/// - `Option<&str>` - Source optional string slice.
#[inline(always)]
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
