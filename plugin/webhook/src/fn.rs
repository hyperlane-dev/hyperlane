use super::*;

/// Executes 16 ARMv8 `sha2` compression rounds and schedules the next 16 message words.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state vector `(a, b, c, d)`.
/// - `&mut uint32x4_t` - Working state vector `(e, f, g, h)`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule vectors `(m0, m1, m2, m3)`.
/// - `*const u32` - Pointer to the 16 round constants for this group.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline(always)]
pub(crate) unsafe fn sha256_aarch64_rounds_16(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    msg: &mut [uint32x4_t; 4],
    k: *const u32,
) {
    unsafe {
        let t0: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k));
        let prev0: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t0);
        *efgh = vsha256h2q_u32(*efgh, prev0, t0);
        msg[0] = vsha256su1q_u32(vsha256su0q_u32(msg[0], msg[1]), msg[2], msg[3]);
        let t1: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(4)));
        let prev1: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t1);
        *efgh = vsha256h2q_u32(*efgh, prev1, t1);
        msg[1] = vsha256su1q_u32(vsha256su0q_u32(msg[1], msg[2]), msg[3], msg[0]);
        let t2: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(8)));
        let prev2: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t2);
        *efgh = vsha256h2q_u32(*efgh, prev2, t2);
        msg[2] = vsha256su1q_u32(vsha256su0q_u32(msg[2], msg[3]), msg[0], msg[1]);
        let t3: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(12)));
        let prev3: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t3);
        *efgh = vsha256h2q_u32(*efgh, prev3, t3);
        msg[3] = vsha256su1q_u32(vsha256su0q_u32(msg[3], msg[0]), msg[1], msg[2]);
    }
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using fully unrolled ARMv8 `sha2` SIMD instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline]
pub(crate) fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let ptr: *const u8 = block.as_ptr();
        let mut msg: [uint32x4_t; 4] = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48)))),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k);
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

/// Executes one register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)` where `d` receives next `e`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)` where `h` receives next `a`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `SHA256_K[i]`.
#[inline(always)]
pub(crate) fn sha256_step(
    abcd: (u32, u32, u32, &mut u32),
    efgh: (u32, u32, u32, &mut u32),
    w: u32,
    k: u32,
) {
    let (a, b, c, d): (u32, u32, u32, &mut u32) = abcd;
    let (e, f, g, h): (u32, u32, u32, &mut u32) = efgh;
    let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch: u32 = (e & f) ^ ((!e) & g);
    let t1: u32 = (*h)
        .wrapping_add(s1)
        .wrapping_add(ch)
        .wrapping_add(k)
        .wrapping_add(w);
    let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
    *d = (*d).wrapping_add(t1);
    *h = t1.wrapping_add(s0.wrapping_add(maj));
}

/// Computes one next SHA-256 message schedule word from its four predecessor words.
///
/// # Arguments
///
/// - `u32` - Word `w[t - 16]`.
/// - `u32` - Word `w[t - 15]`.
/// - `u32` - Word `w[t - 7]`.
/// - `u32` - Word `w[t - 2]`.
///
/// # Returns
///
/// - `u32` - Expanded schedule word `w[t]`.
#[inline(always)]
pub(crate) fn sha256_w_next(w0: u32, w1: u32, w9: u32, w14: u32) -> u32 {
    let s0: u32 = w1.rotate_right(7) ^ w1.rotate_right(18) ^ (w1 >> 3);
    let s1: u32 = w14.rotate_right(17) ^ w14.rotate_right(19) ^ (w14 >> 10);
    w0.wrapping_add(s0).wrapping_add(w9).wrapping_add(s1)
}

/// Expands the rolling 16-word SHA-256 message schedule in place.
///
/// # Arguments
///
/// - `&mut [u32; 16]` - Rolling 16-word message schedule window.
#[inline(always)]
pub(crate) fn sha256_expand_16(w: &mut [u32; 16]) {
    w[0] = sha256_w_next(w[0], w[1], w[9], w[14]);
    w[1] = sha256_w_next(w[1], w[2], w[10], w[15]);
    w[2] = sha256_w_next(w[2], w[3], w[11], w[0]);
    w[3] = sha256_w_next(w[3], w[4], w[12], w[1]);
    w[4] = sha256_w_next(w[4], w[5], w[13], w[2]);
    w[5] = sha256_w_next(w[5], w[6], w[14], w[3]);
    w[6] = sha256_w_next(w[6], w[7], w[15], w[4]);
    w[7] = sha256_w_next(w[7], w[8], w[0], w[5]);
    w[8] = sha256_w_next(w[8], w[9], w[1], w[6]);
    w[9] = sha256_w_next(w[9], w[10], w[2], w[7]);
    w[10] = sha256_w_next(w[10], w[11], w[3], w[8]);
    w[11] = sha256_w_next(w[11], w[12], w[4], w[9]);
    w[12] = sha256_w_next(w[12], w[13], w[5], w[10]);
    w[13] = sha256_w_next(w[13], w[14], w[6], w[11]);
    w[14] = sha256_w_next(w[14], w[15], w[7], w[12]);
    w[15] = sha256_w_next(w[15], w[0], w[8], w[13]);
}

/// Executes 16 fully unrolled register-rotating scalar SHA-256 rounds with compile-time constants.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Working registers `[a, b, c, d, e, f, g, h]`.
/// - `&[u32; 16]` - Current 16-word message schedule window.
/// - `&[u32; 16]` - 16 round constants for this block.
#[inline(always)]
pub(crate) fn sha256_rounds_16(regs: &mut [u32; 8], w: &[u32; 16], k: &[u32; 16]) {
    let mut a: u32 = regs[0];
    let mut b: u32 = regs[1];
    let mut c: u32 = regs[2];
    let mut d: u32 = regs[3];
    let mut e: u32 = regs[4];
    let mut f: u32 = regs[5];
    let mut g: u32 = regs[6];
    let mut h: u32 = regs[7];
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[0], k[0]);
    sha256_step((h, a, b, &mut c), (d, e, f, &mut g), w[1], k[1]);
    sha256_step((g, h, a, &mut b), (c, d, e, &mut f), w[2], k[2]);
    sha256_step((f, g, h, &mut a), (b, c, d, &mut e), w[3], k[3]);
    sha256_step((e, f, g, &mut h), (a, b, c, &mut d), w[4], k[4]);
    sha256_step((d, e, f, &mut g), (h, a, b, &mut c), w[5], k[5]);
    sha256_step((c, d, e, &mut f), (g, h, a, &mut b), w[6], k[6]);
    sha256_step((b, c, d, &mut e), (f, g, h, &mut a), w[7], k[7]);
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[8], k[8]);
    sha256_step((h, a, b, &mut c), (d, e, f, &mut g), w[9], k[9]);
    sha256_step((g, h, a, &mut b), (c, d, e, &mut f), w[10], k[10]);
    sha256_step((f, g, h, &mut a), (b, c, d, &mut e), w[11], k[11]);
    sha256_step((e, f, g, &mut h), (a, b, c, &mut d), w[12], k[12]);
    sha256_step((d, e, f, &mut g), (h, a, b, &mut c), w[13], k[13]);
    sha256_step((c, d, e, &mut f), (g, h, a, &mut b), w[14], k[14]);
    sha256_step((b, c, d, &mut e), (f, g, h, &mut a), w[15], k[15]);
    regs[0] = a;
    regs[1] = b;
    regs[2] = c;
    regs[3] = d;
    regs[4] = e;
    regs[5] = f;
    regs[6] = g;
    regs[7] = h;
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block using a fully unrolled 64-round scalar schedule.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline]
pub(crate) fn sha256_compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w: [u32; 16] = [
        u32::from_be_bytes([block[0], block[1], block[2], block[3]]),
        u32::from_be_bytes([block[4], block[5], block[6], block[7]]),
        u32::from_be_bytes([block[8], block[9], block[10], block[11]]),
        u32::from_be_bytes([block[12], block[13], block[14], block[15]]),
        u32::from_be_bytes([block[16], block[17], block[18], block[19]]),
        u32::from_be_bytes([block[20], block[21], block[22], block[23]]),
        u32::from_be_bytes([block[24], block[25], block[26], block[27]]),
        u32::from_be_bytes([block[28], block[29], block[30], block[31]]),
        u32::from_be_bytes([block[32], block[33], block[34], block[35]]),
        u32::from_be_bytes([block[36], block[37], block[38], block[39]]),
        u32::from_be_bytes([block[40], block[41], block[42], block[43]]),
        u32::from_be_bytes([block[44], block[45], block[46], block[47]]),
        u32::from_be_bytes([block[48], block[49], block[50], block[51]]),
        u32::from_be_bytes([block[52], block[53], block[54], block[55]]),
        u32::from_be_bytes([block[56], block[57], block[58], block[59]]),
        u32::from_be_bytes([block[60], block[61], block[62], block[63]]),
    ];
    let mut regs: [u32; 8] = *state;
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[0]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[1]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[2]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[3]);
    state[0] = state[0].wrapping_add(regs[0]);
    state[1] = state[1].wrapping_add(regs[1]);
    state[2] = state[2].wrapping_add(regs[2]);
    state[3] = state[3].wrapping_add(regs[3]);
    state[4] = state[4].wrapping_add(regs[4]);
    state[5] = state[5].wrapping_add(regs[5]);
    state[6] = state[6].wrapping_add(regs[6]);
    state[7] = state[7].wrapping_add(regs[7]);
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state`, dispatching to ARMv8 `sha2` SIMD when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let _: fn(&mut [u32; 8], &[u8; 64]) = sha256_compress_scalar;
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(target_endian = "little")]
    sha256_compress_aarch64(state, block);
    #[cfg(not(target_arch = "aarch64"))]
    sha256_compress_scalar(state, block);
    #[cfg(target_arch = "aarch64")]
    #[cfg(not(target_feature = "sha2"))]
    sha256_compress_scalar(state, block);
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(not(target_endian = "little"))]
    sha256_compress_scalar(state, block);
}

/// Converts eight big-endian SHA-256 state words into a 32-byte digest array without zero-init.
///
/// # Arguments
///
/// - `&[u32; 8]` - Final SHA-256 state words.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
#[inline(always)]
pub(crate) fn sha256_state_to_bytes(state: &[u32; 8]) -> [u8; 32] {
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    unsafe {
        ptr.cast::<[u8; 4]>().write(state[0].to_be_bytes());
        ptr.add(4).cast::<[u8; 4]>().write(state[1].to_be_bytes());
        ptr.add(8).cast::<[u8; 4]>().write(state[2].to_be_bytes());
        ptr.add(12).cast::<[u8; 4]>().write(state[3].to_be_bytes());
        ptr.add(16).cast::<[u8; 4]>().write(state[4].to_be_bytes());
        ptr.add(20).cast::<[u8; 4]>().write(state[5].to_be_bytes());
        ptr.add(24).cast::<[u8; 4]>().write(state[6].to_be_bytes());
        ptr.add(28).cast::<[u8; 4]>().write(state[7].to_be_bytes());
        out.assume_init()
    }
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut idx: usize = 0;
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vneedle: uint8x16_t = vdupq_n_u8(needle);
        while idx + 16 <= len {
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
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vneedle: __m128i = _mm_set1_epi8(needle as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
            if mask != 0 {
                return Some(idx + (mask.trailing_zeros() as usize));
            }
            idx += 16;
        }
    }
    for (offset, &byte) in bytes[idx..].iter().enumerate() {
        if byte == needle {
            return Some(idx + offset);
        }
    }
    None
}

/// Decodes one 16-byte ASCII hex chunk into 16 nibble values (`0..=15`) and a validity mask on ARM64 NEON.
///
/// # Arguments
///
/// - `uint8x16_t` - 16 ASCII hex candidate bytes.
///
/// # Returns
///
/// - `(uint8x16_t, uint8x16_t)` - `(nibbles, per_lane_valid_mask)`.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) unsafe fn decode_hex_chunk_neon(v: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
    unsafe {
        let v_zero: uint8x16_t = vdupq_n_u8(BYTE_ZERO);
        let v_nine: uint8x16_t = vdupq_n_u8(BYTE_NINE);
        let v_a: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
        let v_f: uint8x16_t = vdupq_n_u8(BYTE_LOWER_F);
        let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(v, v_zero), vcleq_u8(v, v_nine));
        let lower: uint8x16_t = vorrq_u8(v, vdupq_n_u8(0x20));
        let is_alpha: uint8x16_t = vandq_u8(vcgeq_u8(lower, v_a), vcleq_u8(lower, v_f));
        let valid: uint8x16_t = vorrq_u8(is_digit, is_alpha);
        let nib: uint8x16_t = vbslq_u8(
            is_digit,
            vsubq_u8(v, v_zero),
            vsubq_u8(lower, vdupq_n_u8(BYTE_LOWER_A - 10)),
        );
        (nib, valid)
    }
}

/// Decodes one 16-byte ASCII hex chunk into 8 packed byte lanes (in `u16` low bytes) and validity mask on x86_64 SSE2.
///
/// # Arguments
///
/// - `__m128i` - 16 ASCII hex candidate bytes.
///
/// # Returns
///
/// - `(__m128i, __m128i)` - `(packed_8_bytes_in_u16_lanes, per_lane_valid_mask)`.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub(crate) unsafe fn decode_hex_chunk_sse2(v: __m128i) -> (__m128i, __m128i) {
    unsafe {
        let is_digit: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(v, _mm_set1_epi8((BYTE_ZERO - 1) as i8)),
            _mm_cmplt_epi8(v, _mm_set1_epi8((BYTE_NINE + 1) as i8)),
        );
        let lower: __m128i = _mm_or_si128(v, _mm_set1_epi8(0x20));
        let is_alpha: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(lower, _mm_set1_epi8((BYTE_LOWER_A - 1) as i8)),
            _mm_cmplt_epi8(lower, _mm_set1_epi8((BYTE_LOWER_F + 1) as i8)),
        );
        let valid: __m128i = _mm_or_si128(is_digit, is_alpha);
        let digit_val: __m128i = _mm_sub_epi8(v, _mm_set1_epi8(BYTE_ZERO as i8));
        let alpha_val: __m128i = _mm_sub_epi8(lower, _mm_set1_epi8((BYTE_LOWER_A - 10) as i8));
        let nib: __m128i = _mm_or_si128(
            _mm_and_si128(is_digit, digit_val),
            _mm_andnot_si128(is_digit, alpha_val),
        );
        let hi: __m128i = _mm_and_si128(nib, _mm_set1_epi16(0x00FF));
        let lo: __m128i = _mm_srli_epi16(nib, 8);
        let packed16: __m128i = _mm_or_si128(_mm_slli_epi16(hi, 4), lo);
        (packed16, valid)
    }
}

/// Compresses the single padded outer HMAC-SHA256 block directly from 8 native-endian inner state words.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running outer SHA-256 hash state initialized to `opad_state`.
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline(always)]
pub(crate) fn sha256_compress_outer_words_aarch64(state: &mut [u32; 8], inner_words: &[u32; 8]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let m2_arr: [u32; 4] = [0x8000_0000, 0, 0, 0];
        let m3_arr: [u32; 4] = [0, 0, 0, 768];
        let mut msg: [uint32x4_t; 4] = [
            vld1q_u32(inner_words.as_ptr()),
            vld1q_u32(inner_words.as_ptr().add(4)),
            vld1q_u32(m2_arr.as_ptr()),
            vld1q_u32(m3_arr.as_ptr()),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k);
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

/// Compresses all 64-byte chunks of `data` followed by FIPS 180-4 padding from `init_state` into 8 state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Message bytes already absorbed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u32; 8]` - Final SHA-256 state words.
#[inline]
pub(crate) fn sha256_finish_words_from(
    mut state: [u32; 8],
    prefix_bytes: u64,
    data: &[u8],
) -> [u32; 8] {
    let total_bytes: u64 = prefix_bytes.wrapping_add(data.len() as u64);
    let bit_len: u64 = total_bytes.wrapping_mul(8);
    if data.len() < 56 {
        let mut tail0: [u8; 64] = [0u8; 64];
        tail0[..data.len()].copy_from_slice(data);
        tail0[data.len()] = 0x80;
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail0);
        return state;
    }
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut tail0: [u8; 64] = [0u8; 64];
    tail0[..rem].copy_from_slice(rem_slice);
    tail0[rem] = 0x80;
    if rem < 56 {
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail0);
    } else {
        sha256_compress(&mut state, &tail0);
        let mut tail1: [u8; 64] = [0u8; 64];
        tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &tail1);
    }
    state
}

/// Compresses all 64-byte chunks of `data` followed by FIPS 180-4 padding from `init_state`.
///
/// # Arguments
///
/// - `[u32; 8]` - Initial or precomputed SHA-256 state.
/// - `u64` - Message bytes already absorbed into `init_state`.
/// - `&[u8]` - Remaining message bytes to hash.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_finish_from(state: [u32; 8], prefix_bytes: u64, data: &[u8]) -> [u8; 32] {
    let final_words: [u32; 8] = sha256_finish_words_from(state, prefix_bytes, data);
    sha256_state_to_bytes(&final_words)
}

/// Finalizes the single-block outer HMAC-SHA256 compression directly from `opad_state` and 8 inner words.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[inline(always)]
pub(crate) fn hmac_finish_outer_words(opad_state: [u32; 8], inner_words: &[u32; 8]) -> [u8; 32] {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        let mut state: [u32; 8] = opad_state;
        sha256_compress_outer_words_aarch64(&mut state, inner_words);
        sha256_state_to_bytes(&state)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        let inner_digest: [u8; 32] = sha256_state_to_bytes(inner_words);
        hmac_finish_outer(opad_state, &inner_digest)
    }
}

/// Finalizes the single-block outer HMAC-SHA256 compression directly from `opad_state` and `inner_digest`.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u8; 32]` - 32-byte inner SHA-256 digest.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[inline(always)]
pub(crate) fn hmac_finish_outer(mut opad_state: [u32; 8], inner_digest: &[u8; 32]) -> [u8; 32] {
    let mut block: [u8; 64] = [0u8; 64];
    block[..32].copy_from_slice(inner_digest);
    block[32] = 0x80;
    block[56..64].copy_from_slice(&HMAC_OUTER_BIT_LEN_BE);
    sha256_compress(&mut opad_state, &block);
    sha256_state_to_bytes(&opad_state)
}

/// Parses an unsigned ASCII decimal integer directly from `bytes` without generic `str::parse` overhead.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII decimal digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed integer, or `None` on empty, non-digit, or overflow.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ascii_u64(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 20 {
        return None;
    }
    if bytes.len() == 10 {
        let word: u64 = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let bad: u64 = ((word.wrapping_sub(0x3030_3030_3030_3030))
            | (0x3939_3939_3939_3939u64.wrapping_sub(word)))
            & 0x8080_8080_8080_8080;
        let d8: u8 = bytes[8].wrapping_sub(BYTE_ZERO);
        let d9: u8 = bytes[9].wrapping_sub(BYTE_ZERO);
        if bad != 0 {
            return None;
        }
        if d8 > 9 || d9 > 9 {
            return None;
        }
        let d: u64 = word.wrapping_sub(0x3030_3030_3030_3030);
        let pairs: u64 = ((d & 0x00FF_00FF_00FF_00FF).wrapping_mul(10)
            + ((d >> 8) & 0x00FF_00FF_00FF_00FF))
            & 0x00FF_00FF_00FF_00FF;
        let quads: u64 = ((pairs & 0x0000_FFFF_0000_FFFF).wrapping_mul(100)
            + ((pairs >> 16) & 0x0000_FFFF_0000_FFFF))
            & 0x0000_FFFF_0000_FFFF;
        let hi8: u64 = (quads & 0xFFFF).wrapping_mul(10_000) + (quads >> 32);
        return Some(hi8 * 100 + u64::from(d8) * 10 + u64::from(d9));
    }
    let mut acc: u64 = 0;
    if bytes.len() <= 19 {
        for &b in bytes {
            let d: u8 = b.wrapping_sub(BYTE_ZERO);
            if d > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(d);
        }
        return Some(acc);
    }
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

/// Decodes 32 ASCII Base64 characters into 24 packed raw bytes directly into `dst` on ARM64 NEON.
///
/// Loads all four NEON lookup vectors once and validates both 16-byte chunks with a single `vminvq_u8`.
///
/// # Safety
///
/// - Caller must guarantee `src` is valid for 32 bytes of reads and `dst` is valid for 28 bytes of writes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 32 Base64 ASCII bytes.
/// - `*mut u8` - Destination pointer receiving 24 decoded bytes (writes 28 bytes via two overlapping 16B stores).
///
/// # Returns
///
/// - `bool` - `true` when all 32 bytes are valid Base64 characters.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn decode_base64_32_neon(src: *const u8, dst: *mut u8) -> bool {
    unsafe {
        let v0: uint8x16_t = vld1q_u8(src);
        let v1: uint8x16_t = vld1q_u8(src.add(16));
        let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
        let hi_lut: uint8x16_t = vld1q_u8(BASE64_DEC_HI_LUT_NEON.as_ptr());
        let lo_lut: uint8x16_t = vld1q_u8(BASE64_DEC_LO_LUT_NEON.as_ptr());
        let hi_nib0: uint8x16_t = vshrq_n_u8::<4>(v0);
        let lo_nib0: uint8x16_t = vandq_u8(v0, mask_0f);
        let hi_nib1: uint8x16_t = vshrq_n_u8::<4>(v1);
        let lo_nib1: uint8x16_t = vandq_u8(v1, mask_0f);
        let valid0: uint8x16_t = vandq_u8(vqtbl1q_u8(hi_lut, hi_nib0), vqtbl1q_u8(lo_lut, lo_nib0));
        let valid1: uint8x16_t = vandq_u8(vqtbl1q_u8(hi_lut, hi_nib1), vqtbl1q_u8(lo_lut, lo_nib1));
        if vminvq_u8(vminq_u8(valid0, valid1)) == 0 {
            return false;
        }
        let off_lut: uint8x16_t = vld1q_u8(BASE64_DEC_OFF_LUT_NEON.as_ptr());
        let v_slash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
        let v_253: uint8x16_t = vdupq_n_u8(253);
        let compact: uint8x16_t = vld1q_u8(BASE64_DEC_COMPACT_NEON.as_ptr());
        let val0: uint8x16_t = vaddq_u8(
            v0,
            vaddq_u8(
                vqtbl1q_u8(off_lut, hi_nib0),
                vandq_u8(vceqq_u8(v0, v_slash), v_253),
            ),
        );
        let w0: uint32x4_t = vreinterpretq_u32_u8(val0);
        let o0_0: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<2>(w0), vdupq_n_u32(0x0000_00FC)),
            vandq_u32(vshrq_n_u32::<12>(w0), vdupq_n_u32(0x0000_0003)),
        );
        let o0_1: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<4>(w0), vdupq_n_u32(0x0000_F000)),
            vandq_u32(vshrq_n_u32::<10>(w0), vdupq_n_u32(0x0000_0F00)),
        );
        let o0_2: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<6>(w0), vdupq_n_u32(0x00C0_0000)),
            vandq_u32(vshrq_n_u32::<8>(w0), vdupq_n_u32(0x003F_0000)),
        );
        let packed0: uint8x16_t = vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(o0_0, o0_1), o0_2));
        let val1: uint8x16_t = vaddq_u8(
            v1,
            vaddq_u8(
                vqtbl1q_u8(off_lut, hi_nib1),
                vandq_u8(vceqq_u8(v1, v_slash), v_253),
            ),
        );
        let w1: uint32x4_t = vreinterpretq_u32_u8(val1);
        let o1_0: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<2>(w1), vdupq_n_u32(0x0000_00FC)),
            vandq_u32(vshrq_n_u32::<12>(w1), vdupq_n_u32(0x0000_0003)),
        );
        let o1_1: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<4>(w1), vdupq_n_u32(0x0000_F000)),
            vandq_u32(vshrq_n_u32::<10>(w1), vdupq_n_u32(0x0000_0F00)),
        );
        let o1_2: uint32x4_t = vorrq_u32(
            vandq_u32(vshlq_n_u32::<6>(w1), vdupq_n_u32(0x00C0_0000)),
            vandq_u32(vshrq_n_u32::<8>(w1), vdupq_n_u32(0x003F_0000)),
        );
        let packed1: uint8x16_t = vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(o1_0, o1_1), o1_2));
        vst1q_u8(dst, vqtbl1q_u8(packed0, compact));
        vst1q_u8(dst.add(12), vqtbl1q_u8(packed1, compact));
        true
    }
}

/// Encodes 12 raw bytes into 16 RFC 4648 Base64 ASCII bytes using ARM64 NEON `vqtbl4q_u8`.
///
/// # Safety
///
/// - Caller must guarantee `src` is valid for 16 bytes of reads (only low 12 bytes are consumed) and `dst` is valid for 16 bytes of writes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to at least 16 readable source bytes.
/// - `*mut u8` - Destination pointer for 16 Base64 ASCII bytes.
/// - `uint8x16x4_t` - 64-byte Base64 alphabet table.
/// - `uint8x16_t` - Shuffle index vector [`BASE64_ENC_SHUFFLE_NEON`].
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn encode_base64_12_neon(
    src: *const u8,
    dst: *mut u8,
    alphabet: uint8x16x4_t,
    shuffle: uint8x16_t,
) {
    unsafe {
        let raw: uint8x16_t = vld1q_u8(src);
        let triples: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuffle));
        let mask6: uint32x4_t = vdupq_n_u32(0x3F);
        let i0: uint32x4_t = vandq_u32(vshrq_n_u32::<18>(triples), mask6);
        let i1: uint32x4_t = vshlq_n_u32::<8>(vandq_u32(vshrq_n_u32::<12>(triples), mask6));
        let i2: uint32x4_t = vshlq_n_u32::<16>(vandq_u32(vshrq_n_u32::<6>(triples), mask6));
        let i3: uint32x4_t = vshlq_n_u32::<24>(vandq_u32(triples, mask6));
        let indices: uint8x16_t =
            vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(i0, i1), vorrq_u32(i2, i3)));
        vst1q_u8(dst, vqtbl4q_u8(alphabet, indices));
    }
}

/// Checks whether `timestamp` lies within `±tolerance_secs` of `now_secs`.
///
/// # Arguments
///
/// - `u64` - Candidate Unix timestamp in seconds.
/// - `u64` - Current Unix timestamp in seconds.
/// - `u64` - Maximum allowed skew in seconds.
///
/// # Returns
///
/// - `bool` - `true` when within tolerance.
#[inline(always)]
pub(crate) fn is_timestamp_within_skew(timestamp: u64, now_secs: u64, tolerance_secs: u64) -> bool {
    timestamp.abs_diff(now_secs) <= tolerance_secs
}

/// Looks up a canonical lowercase header value in `O(1)` time without linear fallback scans.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value slice if present.
#[inline(always)]
pub(crate) fn find_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_name {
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

/// Extracts `signature_header`, optional `timestamp_header`, and optional `id_header` in one pass on compact header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased signature header name.
/// - `Option<&str>` - Optional lowercased timestamp header name.
/// - `Option<&str>` - Optional lowercased delivery ID header name.
///
/// # Returns
///
/// - `ExtractedWebhookHeaders<'a>` - Borrowed header slices.
#[inline]
pub(crate) fn extract_webhook_headers<'a>(
    headers: &'a RequestHeaders,
    sig_name: &str,
    ts_name: Option<&str>,
    id_name: Option<&str>,
) -> ExtractedWebhookHeaders<'a> {
    let mut out: ExtractedWebhookHeaders<'a> = ExtractedWebhookHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let sig_len: usize = sig_name.len();
        let sig_only: bool = ts_name.is_none() && id_name.is_none();
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if klen == sig_len && k.as_str() == sig_name {
                out.signature = vals.back().map(String::as_str);
                if sig_only {
                    return out;
                }
            } else if let Some(tn) = ts_name
                && klen == tn.len()
                && k.as_str() == tn
            {
                out.timestamp = vals.back().map(String::as_str);
            } else if let Some(inm) = id_name
                && klen == inm.len()
                && k.as_str() == inm
            {
                out.delivery_id = vals.back().map(String::as_str);
            }
        }
        return out;
    }
    out.signature = find_header_back_ref(headers, sig_name);
    if out.signature.is_some() {
        if let Some(tn) = ts_name {
            out.timestamp = find_header_back_ref(headers, tn);
        }
        if let Some(inm) = id_name {
            out.delivery_id = find_header_back_ref(headers, inm);
        }
    }
    out
}

/// Computes the 256-bit prefilter index mixing prefix bytes 1 and 2 (`b1 ^ b2.rotate_left(3)`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes with length `>= 3`.
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[inline]
pub(crate) fn prefix_two_byte_hash(bytes: &[u8]) -> usize {
    usize::from(bytes[1] ^ bytes[2].rotate_left(3))
}

/// Normalizes a path prefix by stripping trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Reports whether `path` matches normalized `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if path.len() < prefix.len() {
        return false;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Stores verified webhook event fields into `ctx`, reusing existing `Arc<WebhookEvent>` and inner `String` allocations in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Matched endpoint prefix.
/// - `&str` - Matched signing secret identifier.
/// - `Option<u64>` - Verified Unix epoch timestamp in seconds, if any.
/// - `Option<&str>` - Extracted delivery identifier, if any.
/// - `usize` - Verified request body byte length.
#[inline]
pub(crate) fn store_webhook_event_ref(
    ctx: &mut Context,
    endpoint_prefix: &str,
    secret_id: &str,
    timestamp: Option<u64>,
    delivery_id: Option<&str>,
    body_len: usize,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let key_len: usize = ATTR_WEBHOOK_EVENT_MAP_KEY.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == key_len && k.as_str() == ATTR_WEBHOOK_EVENT_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_WEBHOOK_EVENT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<WebhookEvent>()
        {
            if existing.endpoint_prefix.as_str() != endpoint_prefix {
                existing.endpoint_prefix.clear();
                existing.endpoint_prefix.push_str(endpoint_prefix);
            }
            if existing.secret_id.as_str() != secret_id {
                existing.secret_id.clear();
                existing.secret_id.push_str(secret_id);
            }
            existing.timestamp = timestamp;
            match delivery_id {
                Some(did) => {
                    if let Some(buf) = existing.delivery_id.as_mut() {
                        if buf.as_str() != did {
                            buf.clear();
                            buf.push_str(did);
                        }
                    } else {
                        existing.delivery_id = Some(did.to_owned());
                    }
                }
                None => {
                    existing.delivery_id = None;
                }
            }
            existing.body_len = body_len;
            existing.verified = true;
            return;
        }
        *slot = Arc::new(WebhookEvent {
            endpoint_prefix: endpoint_prefix.to_owned(),
            secret_id: secret_id.to_owned(),
            timestamp,
            delivery_id: delivery_id.map(str::to_owned),
            body_len,
            verified: true,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_WEBHOOK_EVENT_MAP_KEY.to_owned(),
        Arc::new(WebhookEvent {
            endpoint_prefix: endpoint_prefix.to_owned(),
            secret_id: secret_id.to_owned(),
            timestamp,
            delivery_id: delivery_id.map(str::to_owned),
            body_len,
            verified: true,
        }),
    );
}

/// Stores `event` in `ctx` under [`ATTR_WEBHOOK_EVENT`] reusing existing slots or pooled key buffers.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `WebhookEvent` - Verified webhook delivery metadata.
#[inline]
pub(crate) fn store_webhook_event_attr(ctx: &mut Context, event: WebhookEvent) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_WEBHOOK_EVENT_MAP_KEY
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_WEBHOOK_EVENT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<WebhookEvent>()
        {
            *existing = event;
            return;
        }
        *slot = Arc::new(event);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_WEBHOOK_EVENT_MAP_KEY.to_owned(), Arc::new(event));
}

/// Borrows the verified [`WebhookEvent`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&WebhookEvent>` - Borrowed verified event metadata when present.
#[inline(always)]
pub(crate) fn find_webhook_event_ref(ctx: &Context) -> Option<&WebhookEvent> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 2 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_WEBHOOK_EVENT_MAP_KEY {
                return v.downcast_ref::<WebhookEvent>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_WEBHOOK_EVENT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<WebhookEvent>())
}

/// Stashes a zero-allocation static reject marker in `ctx` so async `handle` skips re-running HMAC-SHA256.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `WebhookRejectReason` - Rejection classification determined synchronously.
#[inline(always)]
pub(crate) fn store_webhook_reject_reason(ctx: &mut Context, reason: WebhookRejectReason) {
    let marker: &'static ArcAnySendSync = match reason {
        WebhookRejectReason::BodyTooLarge => {
            WEBHOOK_REJECT_TOO_LARGE.get_or_init(|| Arc::new(WebhookRejectReason::BodyTooLarge))
        }
        WebhookRejectReason::ReplayDetected => {
            WEBHOOK_REJECT_REPLAY.get_or_init(|| Arc::new(WebhookRejectReason::ReplayDetected))
        }
        WebhookRejectReason::MissingSignature
        | WebhookRejectReason::MalformedSignature
        | WebhookRejectReason::MissingTimestamp
        | WebhookRejectReason::TimestampOutOfRange
        | WebhookRejectReason::InvalidSignature => {
            WEBHOOK_REJECT_UNAUTH.get_or_init(|| Arc::new(WebhookRejectReason::InvalidSignature))
        }
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty()
        && let Some(slot) = attrs.get_mut(ATTR_WEBHOOK_REJECT_MAP_KEY)
    {
        *slot = Arc::clone(marker);
        return;
    }
    attrs.insert(ATTR_WEBHOOK_REJECT_MAP_KEY.to_owned(), Arc::clone(marker));
}

/// Removes and returns any synchronous webhook rejection reason stashed in `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<WebhookRejectReason>` - Stashed rejection reason, if present.
#[inline(always)]
pub(crate) fn take_webhook_reject_reason(ctx: &mut Context) -> Option<WebhookRejectReason> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    attrs
        .remove(ATTR_WEBHOOK_REJECT_MAP_KEY)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<WebhookRejectReason>().copied())
}

/// Builds a pre-serialized static rejection HTTP wire buffer.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status code.
/// - `&[u8]` - Static plain-text body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Pre-serialized wire bytes.
pub(crate) fn build_reject_wire(status: HttpStatus, body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}
