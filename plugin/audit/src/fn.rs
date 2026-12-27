use super::*;

/// Reports whether the running `aarch64` CPU supports ARMv8 SHA-256 crypto extensions.
///
/// # Returns
///
/// - `bool` - `true` when hardware `sha2` instructions are available.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn has_aarch64_sha2() -> bool {
    is_aarch64_feature_detected!("sha2")
}

/// Executes 4 ARMv8 hardware SHA-256 rounds for message vector `m` and round constants at `k_off`.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state words `[a, b, c, d]`.
/// - `&mut uint32x4_t` - Working state words `[e, f, g, h]`.
/// - `uint32x4_t` - Four scheduled message words.
/// - `usize` - Starting index into [`SHA256_K`].
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_round4_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    m: uint32x4_t,
    k_off: usize,
) {
    unsafe {
        let k: uint32x4_t = vld1q_u32(SHA256_K.as_ptr().add(k_off));
        let wk: uint32x4_t = vaddq_u32(m, k);
        let old_abcd: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, wk);
        *efgh = vsha256h2q_u32(*efgh, old_abcd, wk);
    }
}

/// Compresses one 64-byte block into `state` using ARMv8 SHA-256 hardware instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Mutable SHA-256 state words.
/// - `&[u8; 64]` - 64-byte message block.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let mut abcd: uint32x4_t = vld1q_u32(state.as_ptr());
        let mut efgh: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let abcd_save: uint32x4_t = abcd;
        let efgh_save: uint32x4_t = efgh;
        let ptr: *const u8 = block.as_ptr();
        let mut m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let mut m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let mut m2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let mut m3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));
        sha256_round4_aarch64(&mut abcd, &mut efgh, m0, 0);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m1, 4);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m2, 8);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m3, 12);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m0, 16);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m1, 20);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m2, 24);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m3, 28);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m0, 32);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m1, 36);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m2, 40);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m3, 44);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m0, 48);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m1, 52);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m2, 56);
        sha256_round4_aarch64(&mut abcd, &mut efgh, m3, 60);
        abcd = vaddq_u32(abcd, abcd_save);
        efgh = vaddq_u32(efgh, efgh_save);
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

/// Compresses one 64-byte block into ARMv8 NEON state registers in place without memory round-trips.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state words `[a, b, c, d]`.
/// - `&mut uint32x4_t` - Working state words `[e, f, g, h]`.
/// - `&[u8; 64]` - 64-byte message block.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
pub(crate) unsafe fn sha256_compress_regs_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    block: &[u8; 64],
) {
    unsafe {
        let abcd_save: uint32x4_t = *abcd;
        let efgh_save: uint32x4_t = *efgh;
        let ptr: *const u8 = block.as_ptr();
        let mut m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let mut m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let mut m2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let mut m3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));
        sha256_round4_aarch64(abcd, efgh, m0, 0);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 4);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 8);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 12);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 16);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 20);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 24);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 28);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 32);
        m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
        sha256_round4_aarch64(abcd, efgh, m1, 36);
        m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
        sha256_round4_aarch64(abcd, efgh, m2, 40);
        m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
        sha256_round4_aarch64(abcd, efgh, m3, 44);
        m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
        sha256_round4_aarch64(abcd, efgh, m0, 48);
        sha256_round4_aarch64(abcd, efgh, m1, 52);
        sha256_round4_aarch64(abcd, efgh, m2, 56);
        sha256_round4_aarch64(abcd, efgh, m3, 60);
        *abcd = vaddq_u32(*abcd, abcd_save);
        *efgh = vaddq_u32(*efgh, efgh_save);
    }
}

/// Computes a finalized SHA-256 digest of a contiguous slice keeping state in ARMv8 NEON registers.
///
/// # Arguments
///
/// - `&[u8]` - Complete contiguous message bytes.
///
/// # Returns
///
/// - `[u32; 8]` - Finalized SHA-256 digest words.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn sha256_oneshot_aarch64(data: &[u8]) -> [u32; 8] {
    unsafe {
        let mut abcd: uint32x4_t = vld1q_u32(SHA256_H0.as_ptr());
        let mut efgh: uint32x4_t = vld1q_u32(SHA256_H0.as_ptr().add(4));
        let (chunks, rem): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
        for chunk in chunks {
            sha256_compress_regs_aarch64(&mut abcd, &mut efgh, chunk);
        }
        let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
        let mut tail: [u8; 64] = [0u8; 64];
        tail[..rem.len()].copy_from_slice(rem);
        tail[rem.len()] = 0x80;
        if rem.len() < 56 {
            tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &tail);
        } else {
            sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &tail);
            let mut last: [u8; 64] = [0u8; 64];
            last[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &last);
        }
        let mut state: [u32; 8] = [0u32; 8];
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
        state
    }
}

/// Computes a finalized SHA-256 digest of a contiguous slice using hardware or software kernel.
///
/// # Arguments
///
/// - `&[u8]` - Complete contiguous message bytes.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte lowercase hexadecimal digest.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn sha256_oneshot_aarch64_or_sw(data: &[u8], use_hw: bool) -> [u8; 64] {
    if use_hw {
        let state: [u32; 8] = unsafe { sha256_oneshot_aarch64(data) };
        sha256_state_to_hex(state)
    } else {
        let mut hasher: AuditSha256 = AuditSha256::new();
        hasher.update(data);
        hasher.finalize_hex()
    }
}

/// Formats eight SHA-256 state words into a 64-byte lowercase ASCII hex array using 16-byte SIMD.
///
/// # Arguments
///
/// - `[u32; 8]` - Finalized SHA-256 state words.
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte lowercase hexadecimal digest.
#[inline(always)]
pub(crate) fn sha256_state_to_hex(state: [u32; 8]) -> [u8; 64] {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let mut out: MaybeUninit<[u8; 64]> = MaybeUninit::uninit();
        unsafe {
            let lut: uint8x16_t = vld1q_u8(HEX_NIBBLE_LUT.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            let b0: uint8x16_t = vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(state.as_ptr())));
            let b1: uint8x16_t = vrev32q_u8(vreinterpretq_u8_u32(vld1q_u32(state.as_ptr().add(4))));
            let hi0: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(b0));
            let lo0: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(b0, mask_lo));
            let hi1: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(b1));
            let lo1: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(b1, mask_lo));
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            vst1q_u8(dst, vzip1q_u8(hi0, lo0));
            vst1q_u8(dst.add(16), vzip2q_u8(hi0, lo0));
            vst1q_u8(dst.add(32), vzip1q_u8(hi1, lo1));
            vst1q_u8(dst.add(48), vzip2q_u8(hi1, lo1));
            out.assume_init()
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut raw: [u8; 32] = [0u8; 32];
        let mut rpos: usize = 0;
        for word in state {
            let be: [u8; 4] = word.to_be_bytes();
            raw[rpos] = be[0];
            raw[rpos + 1] = be[1];
            raw[rpos + 2] = be[2];
            raw[rpos + 3] = be[3];
            rpos += 4;
        }
        let mut out: MaybeUninit<[u8; 64]> = MaybeUninit::uninit();
        unsafe {
            let mask_lo: __m128i = _mm_set1_epi8(0x0F);
            let v_nine: __m128i = _mm_set1_epi8(9);
            let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
            let v_alpha_delta: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
            let dst: *mut __m128i = out.as_mut_ptr().cast::<__m128i>();
            for half in 0..2usize {
                let bytes: __m128i = _mm_loadu_si128(raw.as_ptr().add(half * 16).cast::<__m128i>());
                let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(bytes, 4), mask_lo);
                let lo_n: __m128i = _mm_and_si128(bytes, mask_lo);
                let hi_hex: __m128i = _mm_add_epi8(
                    _mm_add_epi8(hi_n, v_zero),
                    _mm_and_si128(_mm_cmpgt_epi8(hi_n, v_nine), v_alpha_delta),
                );
                let lo_hex: __m128i = _mm_add_epi8(
                    _mm_add_epi8(lo_n, v_zero),
                    _mm_and_si128(_mm_cmpgt_epi8(lo_n, v_nine), v_alpha_delta),
                );
                _mm_storeu_si128(dst.add(half * 2), _mm_unpacklo_epi8(hi_hex, lo_hex));
                _mm_storeu_si128(dst.add(half * 2 + 1), _mm_unpackhi_epi8(hi_hex, lo_hex));
            }
            out.assume_init()
        }
    }
    #[cfg(not(any(
        all(target_arch = "aarch64", target_endian = "little"),
        target_arch = "x86_64"
    )))]
    {
        let mut out: [u8; 64] = [0u8; 64];
        let mut pos: usize = 0;
        for word in state {
            for byte in word.to_be_bytes() {
                let pair: usize = (byte as usize) * 2;
                out[pos] = HEX_PAIR_LUT[pair];
                out[pos + 1] = HEX_PAIR_LUT[pair + 1];
                pos += 2;
            }
        }
        out
    }
}

/// Executes one register-rotating SHA-256 compression step without shifting all 8 state words.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)` where `d` becomes next `e`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)` where `h` becomes next `a`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `K[i]`.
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

/// Computes one next SHA-256 message schedule word from four predecessor words.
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

/// Expands the rolling 16-word SHA-256 message schedule in place using compile-time indices.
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

/// Executes 16 unrolled SHA-256 rounds against the current 16-word schedule window.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Working registers `[a, b, c, d, e, f, g, h]`.
/// - `&[u32; 16]` - Current 16-word message schedule window.
/// - `usize` - Starting index into [`SHA256_K`] (`0`, `16`, `32`, or `48`).
#[inline(always)]
pub(crate) fn sha256_rounds_16(v: &mut [u32; 8], w: &[u32; 16], k_base: usize) {
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h]: [u32; 8] = *v;
    sha256_step((a, b, c, &mut d), (e, f, g, &mut h), w[0], SHA256_K[k_base]);
    sha256_step(
        (h, a, b, &mut c),
        (d, e, f, &mut g),
        w[1],
        SHA256_K[k_base + 1],
    );
    sha256_step(
        (g, h, a, &mut b),
        (c, d, e, &mut f),
        w[2],
        SHA256_K[k_base + 2],
    );
    sha256_step(
        (f, g, h, &mut a),
        (b, c, d, &mut e),
        w[3],
        SHA256_K[k_base + 3],
    );
    sha256_step(
        (e, f, g, &mut h),
        (a, b, c, &mut d),
        w[4],
        SHA256_K[k_base + 4],
    );
    sha256_step(
        (d, e, f, &mut g),
        (h, a, b, &mut c),
        w[5],
        SHA256_K[k_base + 5],
    );
    sha256_step(
        (c, d, e, &mut f),
        (g, h, a, &mut b),
        w[6],
        SHA256_K[k_base + 6],
    );
    sha256_step(
        (b, c, d, &mut e),
        (f, g, h, &mut a),
        w[7],
        SHA256_K[k_base + 7],
    );
    sha256_step(
        (a, b, c, &mut d),
        (e, f, g, &mut h),
        w[8],
        SHA256_K[k_base + 8],
    );
    sha256_step(
        (h, a, b, &mut c),
        (d, e, f, &mut g),
        w[9],
        SHA256_K[k_base + 9],
    );
    sha256_step(
        (g, h, a, &mut b),
        (c, d, e, &mut f),
        w[10],
        SHA256_K[k_base + 10],
    );
    sha256_step(
        (f, g, h, &mut a),
        (b, c, d, &mut e),
        w[11],
        SHA256_K[k_base + 11],
    );
    sha256_step(
        (e, f, g, &mut h),
        (a, b, c, &mut d),
        w[12],
        SHA256_K[k_base + 12],
    );
    sha256_step(
        (d, e, f, &mut g),
        (h, a, b, &mut c),
        w[13],
        SHA256_K[k_base + 13],
    );
    sha256_step(
        (c, d, e, &mut f),
        (g, h, a, &mut b),
        w[14],
        SHA256_K[k_base + 14],
    );
    sha256_step(
        (b, c, d, &mut e),
        (f, g, h, &mut a),
        w[15],
        SHA256_K[k_base + 15],
    );
    *v = [a, b, c, d, e, f, g, h];
}

/// Compresses one 64-byte SHA-256 block into `state` using the unrolled portable software kernel.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Mutable SHA-256 state words.
/// - `&[u8; 64]` - 64-byte message block.
#[inline]
pub(crate) fn sha256_compress_sw(state: &mut [u32; 8], block: &[u8; 64]) {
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
    let mut v: [u32; 8] = *state;
    sha256_rounds_16(&mut v, &w, 0);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 16);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 32);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut v, &w, 48);
    state[0] = state[0].wrapping_add(v[0]);
    state[1] = state[1].wrapping_add(v[1]);
    state[2] = state[2].wrapping_add(v[2]);
    state[3] = state[3].wrapping_add(v[3]);
    state[4] = state[4].wrapping_add(v[4]);
    state[5] = state[5].wrapping_add(v[5]);
    state[6] = state[6].wrapping_add(v[6]);
    state[7] = state[7].wrapping_add(v[7]);
}

/// Compresses one 64-byte SHA-256 block using hardware or software kernel according to `use_hw`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Mutable SHA-256 state words.
/// - `&[u8; 64]` - 64-byte message block.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions are available.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[inline(always)]
pub(crate) fn sha256_compress_aarch64_or_sw(state: &mut [u32; 8], block: &[u8; 64], use_hw: bool) {
    if use_hw {
        unsafe { sha256_compress_aarch64(state, block) };
    } else {
        sha256_compress_sw(state, block);
    }
}

/// Compresses a single 64-byte SHA-256 block into `state`, dispatching to ARMv8 hardware when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Mutable SHA-256 state words.
/// - `&[u8; 64]` - 64-byte message block.
#[inline(always)]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        sha256_compress_aarch64_or_sw(state, block, has_aarch64_sha2());
    }
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
    {
        sha256_compress_sw(state, block);
    }
}

/// Borrows the canonical HTTP method string without formatting overhead.
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
///
/// # Returns
///
/// - `&str` - Method name slice.
#[inline(always)]
pub(crate) fn method_as_str(method: &Method) -> &str {
    match method {
        Method::Get => GET,
        Method::Post => POST,
        Method::Put => PUT,
        Method::Delete => DELETE,
        Method::Patch => PATCH,
        Method::Head => HEAD,
        Method::Options => OPTIONS,
        Method::Connect => CONNECT,
        Method::Trace => TRACE,
        Method::Unknown(raw) => raw.as_str(),
    }
}

/// Formats `value` as ASCII base-10 digits into a stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [u8; U64_STACK_BUF_LEN]` - Stack scratch buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal digit slice.
#[cfg(test)]
#[inline(always)]
pub(crate) fn format_u64_bytes(mut value: u64, buf: &mut [u8; U64_STACK_BUF_LEN]) -> &[u8] {
    let mut pos: usize = U64_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if value < 10 {
        pos -= 1;
        buf[pos] = ASCII_ZERO + (value as u8);
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    &buf[pos..]
}

/// Formats `value` as ASCII base-10 digits into an uninitialized stack buffer without zero-filling.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; U64_STACK_BUF_LEN]` - Uninitialized stack scratch buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal digit slice.
#[inline(always)]
pub(crate) fn format_u64_uninit(
    mut value: u64,
    buf: &mut [MaybeUninit<u8>; U64_STACK_BUF_LEN],
) -> &[u8] {
    let mut pos: usize = U64_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(ASCII_ZERO + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), U64_STACK_BUF_LEN - pos) }
}

/// Computes the canonical 64-byte ASCII hex SHA-256 digest from header fields and pre-serialized slices using an explicit hardware flag.
///
/// # Arguments
///
/// - `u64` - Sequence number.
/// - `&[u8]` - Pre-formatted ASCII decimal Unix millisecond timestamp bytes.
/// - `&[u8; 64]` - Previous record hash ASCII bytes.
/// - `&[u8]` - Pre-serialized suffix bytes beginning with `|method|path|status_code|actor|action|request_id`.
/// - `bool` - Pre-cached ARMv8 SHA-256 hardware capability flag (ignored on non-aarch64 targets).
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte lowercase hexadecimal ASCII SHA-256 digest.
#[inline]
pub(crate) fn compute_record_hash_with_suffix_hw(
    sequence: u64,
    timestamp_bytes: &[u8],
    prev_hash: &[u8; 64],
    suffix: &[u8],
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))] use_hw: bool,
    #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))] _use_hw: bool,
) -> [u8; 64] {
    let mut num_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
    let seq_bytes: &[u8] = format_u64_uninit(sequence, &mut num_buf);
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let total_len: usize = seq_bytes.len() + 1 + timestamp_bytes.len() + 1 + 64 + suffix.len();
        if total_len <= AUDIT_FAST_MSG_STACK_CAP {
            let mut msg_stack: MaybeUninit<[u8; AUDIT_FAST_MSG_STACK_CAP]> = MaybeUninit::uninit();
            let msg_slice: &[u8] = unsafe {
                let dst: *mut u8 = msg_stack.as_mut_ptr().cast::<u8>();
                let mut off: usize = 0;
                dst.add(off)
                    .copy_from_nonoverlapping(seq_bytes.as_ptr(), seq_bytes.len());
                off += seq_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(timestamp_bytes.as_ptr(), timestamp_bytes.len());
                off += timestamp_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(prev_hash.as_ptr(), 64);
                off += 64;
                dst.add(off)
                    .copy_from_nonoverlapping(suffix.as_ptr(), suffix.len());
                from_raw_parts(dst.cast_const(), total_len)
            };
            return sha256_oneshot_aarch64_or_sw(msg_slice, use_hw);
        }
    }
    let mut hasher: AuditSha256 = AuditSha256::new();
    hasher.update(seq_bytes);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(timestamp_bytes);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(prev_hash);
    hasher.update(suffix);
    hasher.finalize_hex()
}

/// Outlined cold path assembling an oversized audit hash suffix on the heap.
///
/// # Arguments
///
/// - `usize` - Total suffix length in bytes.
/// - `(&str, &str, &[u8])` - Tuple `(method, path, status_bytes)`.
/// - `(&str, &str, &str)` - Tuple `(actor, action, request_id)`.
///
/// # Returns
///
/// - `Vec<u8>` - Heap-allocated audit hash suffix bytes.
#[cold]
#[inline(never)]
pub(crate) fn build_audit_suffix_heap(
    suffix_len: usize,
    req_part: (&str, &str, &[u8]),
    ctx_part: (&str, &str, &str),
) -> Vec<u8> {
    let (method_ref, path_ref, status_bytes): (&str, &str, &[u8]) = req_part;
    let (actor_ref, action_ref, request_id_ref): (&str, &str, &str) = ctx_part;
    let mut suffix_heap: Vec<u8> = Vec::with_capacity(suffix_len);
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(method_ref.as_bytes());
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(path_ref.as_bytes());
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(status_bytes);
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(actor_ref.as_bytes());
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(action_ref.as_bytes());
    suffix_heap.push(AUDIT_FIELD_SEP);
    suffix_heap.extend_from_slice(request_id_ref.as_bytes());
    suffix_heap
}

/// Stores a string attribute in `ctx`, reusing any uniquely owned `Arc<String>` keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted internal attribute map key.
/// - `String` - Attribute string value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_audit_string_attr(ctx: &mut Context, map_key: &str, value: String) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found: Option<&mut ArcAnySendSync> = None;
            for (k, v) in attrs.iter_mut() {
                if k.as_str() == map_key {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get_mut(map_key)
        };
        if let Some(slot) = slot_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<String>()
            {
                if existing.as_str() != value.as_str() {
                    existing.clear();
                    existing.push_str(value.as_str());
                }
                return;
            }
            *slot = Arc::new(value);
            return;
        }
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::new(value));
}

/// Marks `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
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

/// Builds a 256-bit first-byte prefilter mask, root flag, and minimum length over normalized prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized path prefixes.
///
/// # Returns
///
/// - `([u64; 4], bool, usize)` - `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) fn build_prefix_filter_meta(prefixes: &[String]) -> ([u64; 4], bool, usize) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for prefix in prefixes {
        let pb: &[u8] = prefix.as_bytes();
        if pb.len() < min_len {
            min_len = pb.len();
        }
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root, min_len)
}

/// Computes the canonical 64-byte ASCII hex SHA-256 digest for audit fields without heap allocation.
///
/// # Arguments
///
/// - `(u64, u64, usize)` - Tuple `(sequence, timestamp_ms, status_code)`.
/// - `&[u8]` - Previous record hash ASCII bytes.
/// - `(&str, &str)` - Tuple `(method, path)`.
/// - `(&str, &str, &str)` - Tuple `(actor, action, request_id)`.
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte lowercase hexadecimal ASCII SHA-256 digest.
#[inline]
pub(crate) fn compute_record_hash_bytes(
    meta: (u64, u64, usize),
    prev_hash: &[u8],
    req: (&str, &str),
    ctx_fields: (&str, &str, &str),
) -> [u8; 64] {
    let (sequence, timestamp_ms, status_code): (u64, u64, usize) = meta;
    let (method, path): (&str, &str) = req;
    let (actor, action, request_id): (&str, &str, &str) = ctx_fields;
    let mut seq_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
    let seq_bytes: &[u8] = format_u64_uninit(sequence, &mut seq_buf);
    let mut ts_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
    let ts_bytes: &[u8] = format_u64_uninit(timestamp_ms, &mut ts_buf);
    let mut st_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
    let st_bytes: &[u8] = format_u64_uninit(status_code as u64, &mut st_buf);
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let total_len: usize = 8
            + seq_bytes.len()
            + ts_bytes.len()
            + prev_hash.len()
            + method.len()
            + path.len()
            + st_bytes.len()
            + actor.len()
            + action.len()
            + request_id.len();
        if total_len <= AUDIT_FAST_MSG_STACK_CAP {
            let mut msg_stack: MaybeUninit<[u8; AUDIT_FAST_MSG_STACK_CAP]> = MaybeUninit::uninit();
            let msg_slice: &[u8] = unsafe {
                let dst: *mut u8 = msg_stack.as_mut_ptr().cast::<u8>();
                let mut off: usize = 0;
                dst.add(off)
                    .copy_from_nonoverlapping(seq_bytes.as_ptr(), seq_bytes.len());
                off += seq_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(ts_bytes.as_ptr(), ts_bytes.len());
                off += ts_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(prev_hash.as_ptr(), prev_hash.len());
                off += prev_hash.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(method.as_ptr(), method.len());
                off += method.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(path.as_ptr(), path.len());
                off += path.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(st_bytes.as_ptr(), st_bytes.len());
                off += st_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(actor.as_ptr(), actor.len());
                off += actor.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(action.as_ptr(), action.len());
                off += action.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(request_id.as_ptr(), request_id.len());
                from_raw_parts(dst.cast_const(), total_len)
            };
            return sha256_oneshot_aarch64_or_sw(msg_slice, has_aarch64_sha2());
        }
    }
    let mut hasher: AuditSha256 = AuditSha256::new();
    hasher.update(seq_bytes);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(ts_bytes);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(prev_hash);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(method.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(path.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(st_bytes);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(actor.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(action.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(request_id.as_bytes());
    hasher.finalize_hex()
}

/// Converts a `SystemTime` into Unix epoch milliseconds, saturating to `0` before the epoch.
///
/// # Arguments
///
/// - `SystemTime` - Wall-clock timestamp to convert.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline]
pub(crate) fn unix_ms_from_system_time(now: SystemTime) -> u64 {
    match now.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis() as u64,
        Err(_) => 0,
    }
}

/// Returns current Unix timestamp in milliseconds.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch.
#[inline]
pub(crate) fn current_unix_ms() -> u64 {
    let anchor: &AuditClockAnchor = AUDIT_CLOCK_ANCHOR.get_or_init(|| AuditClockAnchor {
        instant: Instant::now(),
        unix_ms: unix_ms_from_system_time(SystemTime::now()),
    });
    let elapsed: Duration = anchor.instant.elapsed();
    anchor
        .unix_ms
        .wrapping_add(elapsed.as_secs().wrapping_mul(1000))
        .wrapping_add(u64::from(elapsed.subsec_millis()))
}

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw prefix path.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 && p_bytes[0] == ASCII_SLASH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Reports whether `method` is a state-mutating HTTP method.
///
/// # Arguments
///
/// - `&Method` - HTTP method.
///
/// # Returns
///
/// - `bool` - `true` for non-safe methods (`POST`, `PUT`, `PATCH`, `DELETE`, etc.).
#[inline(always)]
pub(crate) fn is_mutating_method(method: &Method) -> bool {
    !method.is_get() && !method.is_head() && !method.is_options()
}
