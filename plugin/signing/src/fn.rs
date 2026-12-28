use super::*;

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "sha2"))))]
/// Executes one register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Registers `(a, b, c, &mut d)`.
/// - `(u32, u32, u32, &mut u32)` - Registers `(e, f, g, &mut h)`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `k[i]`.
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

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "sha2"))))]
/// Computes one next SHA-256 message schedule word from its four predecessors.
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

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "sha2"))))]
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

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "sha2"))))]
/// Executes 16 fully unrolled register-rotating scalar SHA-256 rounds.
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

#[cfg(all(target_arch = "aarch64", any(test, not(target_feature = "sha2"))))]
/// Reports whether compile-time ARMv8 hardware SHA-256 instructions are enabled.
///
/// # Returns
///
/// - `bool` - `true` when ARMv8 `sha2` instructions are enabled at compile time.
#[inline(always)]
pub(crate) fn has_aarch64_sha2() -> bool {
    #[cfg(target_feature = "sha2")]
    {
        true
    }
    #[cfg(not(target_feature = "sha2"))]
    {
        false
    }
}

/// Executes 16 ARMv8 `sha2` compression rounds and schedules the next 16 message words.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state vector `(a, b, c, d)`.
/// - `&mut uint32x4_t` - Working state vector `(e, f, g, h)`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule vectors.
/// - `*const u32` - Pointer to the 16 round constants for this group.
#[cfg(all(target_arch = "aarch64", target_endian = "little"))]
#[target_feature(enable = "sha2")]
#[inline]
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

#[cfg(all(target_arch = "aarch64", any(test, not(target_feature = "sha2"))))]
/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using ARMv8 `sha2` instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[target_feature(enable = "sha2")]
pub(crate) unsafe fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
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
        let k: *const u32 = SHA256_K_FLAT.as_ptr();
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

#[cfg(any(test, not(all(target_arch = "aarch64", target_feature = "sha2"))))]
/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using scalar arithmetic.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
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

#[cfg(all(target_arch = "aarch64", any(test, not(target_feature = "sha2"))))]
/// Dispatches one 64-byte SHA-256 block compression between ARMv8 hardware `sha2` and scalar fallback.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
/// - `bool` - Whether ARMv8 hardware SHA-256 instructions should be used.
#[inline(always)]
pub(crate) fn sha256_compress_dispatch(state: &mut [u32; 8], block: &[u8; 64], use_hw: bool) {
    if use_hw {
        unsafe { sha256_compress_aarch64(state, block) };
    } else {
        sha256_compress_sw(state, block);
    }
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state`, using compile-time ARMv8 `sha2` inline when enabled.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline(always)]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        unsafe { sha256_compress_aarch64_inline(state, block) };
    }
    #[cfg(all(target_arch = "aarch64", not(target_feature = "sha2")))]
    {
        sha256_compress_dispatch(state, block, has_aarch64_sha2());
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        sha256_compress_sw(state, block);
    }
}

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
/// Inline ARMv8 `sha2` single-block compression avoiding per-block call boundaries on `aarch64+sha2`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[inline(always)]
pub(crate) unsafe fn sha256_compress_aarch64_inline(state: &mut [u32; 8], block: &[u8; 64]) {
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
        let k: *const u32 = SHA256_K_FLAT.as_ptr();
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

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
/// Compresses the outer HMAC-SHA256 block directly from 8 native-endian inner state words on `aarch64+sha2`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running outer SHA-256 hash state initialized to `opad_state`.
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
#[inline(always)]
pub(crate) unsafe fn sha256_compress_outer_words_aarch64(
    state: &mut [u32; 8],
    inner_words: &[u32; 8],
) {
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
        let k: *const u32 = SHA256_K_FLAT.as_ptr();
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

/// Completes a SHA-256 digest over contiguous `data` starting from `state` after `prefix_bytes`, returning words.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting SHA-256 state words.
/// - `&[u8]` - Contiguous remaining message bytes.
/// - `u64` - Prefix bytes already absorbed into `state`.
///
/// # Returns
///
/// - `[u32; 8]` - Final native-endian SHA-256 state words.
#[inline]
pub(crate) fn sha256_finalize_words_contiguous(
    mut state: [u32; 8],
    data: &[u8],
    prefix_bytes: u64,
) -> [u32; 8] {
    let bit_len: u64 = prefix_bytes.wrapping_add(data.len() as u64).wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut pad: [u8; 64] = [0u8; 64];
    pad[..rem].copy_from_slice(rem_slice);
    pad[rem] = 0x80;
    if rem < 56 {
        pad[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &pad);
    } else {
        sha256_compress(&mut state, &pad);
        let mut last: [u8; 64] = [0u8; 64];
        last[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &last);
    }
    state
}

/// Finalizes the outer HMAC-SHA256 compression directly from 8 native-endian inner state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u32; 8]` - Native-endian 8-word inner SHA-256 digest.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[inline(always)]
pub(crate) fn hmac_finish_outer_words(
    mut opad_state: [u32; 8],
    inner_words: &[u32; 8],
) -> [u8; 32] {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        unsafe { sha256_compress_outer_words_aarch64(&mut opad_state, inner_words) };
        sha256_state_to_bytes(&opad_state)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        let inner_digest: [u8; 32] = sha256_state_to_bytes(inner_words);
        let mut block: [u8; 64] = [0u8; 64];
        block[..32].copy_from_slice(&inner_digest);
        block[32] = 0x80;
        block[56..64].copy_from_slice(&HMAC_OUTER_BIT_LEN_BE);
        sha256_compress(&mut opad_state, &block);
        sha256_state_to_bytes(&opad_state)
    }
}

/// Resolves a compiled HMAC-SHA256 key using the per-thread 1-entry cache for secrets `<= 64` bytes.
///
/// # Arguments
///
/// - `&[u8]` - Secret HMAC key bytes.
///
/// # Returns
///
/// - `CompiledKey` - Precomputed ipad/opad midstate pair.
#[inline]
pub(crate) fn compile_hmac_key_cached(secret: &[u8]) -> CompiledKey {
    if secret.len() <= 64 {
        return THREAD_SIGNING_KEY_CACHE.with(|cell: &RefCell<CachedSigningKey>| {
            let mut cache: RefMut<'_, CachedSigningKey> = cell.borrow_mut();
            if usize::from(cache.key_len) == secret.len()
                && cache.key_bytes[..secret.len()] == *secret
            {
                return cache.compiled;
            }
            let computed: CompiledKey = compile_hmac_key(secret, None);
            cache.key_bytes[..secret.len()].copy_from_slice(secret);
            cache.key_len = secret.len() as u8;
            cache.compiled = computed;
            computed
        });
    }
    compile_hmac_key(secret, None)
}

/// Compares two 32-byte HMAC tags in constant time inline using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8; 32]` - First 32-byte tag.
/// - `&[u8; 32]` - Second 32-byte tag.
///
/// # Returns
///
/// - `bool` - `true` when all 32 bytes match identically.
#[inline(always)]
pub(crate) fn constant_time_eq_32(left: &[u8; 32], right: &[u8; 32]) -> bool {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let x0: uint8x16_t = veorq_u8(vld1q_u8(left.as_ptr()), vld1q_u8(right.as_ptr()));
        let x1: uint8x16_t = veorq_u8(
            vld1q_u8(left.as_ptr().add(16)),
            vld1q_u8(right.as_ptr().add(16)),
        );
        vmaxvq_u8(vorrq_u8(x0, x1)) == 0
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let x0: __m128i = _mm_xor_si128(
            _mm_loadu_si128(left.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(right.as_ptr().cast::<__m128i>()),
        );
        let x1: __m128i = _mm_xor_si128(
            _mm_loadu_si128(left.as_ptr().add(16).cast::<__m128i>()),
            _mm_loadu_si128(right.as_ptr().add(16).cast::<__m128i>()),
        );
        let combined: __m128i = _mm_or_si128(x0, x1);
        _mm_movemask_epi8(_mm_cmpeq_epi8(combined, _mm_setzero_si128())) == 0xFFFF
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        constant_time_eq_bytes(left, right)
    }
}

/// Converts eight big-endian SHA-256 state words into a 32-byte digest without zero-initialization.
///
/// # Arguments
///
/// - `&[u32; 8]` - Final SHA-256 state words.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit digest.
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

/// Computes the FIPS 180-4 SHA-256 digest of `data`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let words: [u32; 8] = sha256_finalize_words_contiguous(SHA256_INIT, data, 0);
    sha256_state_to_bytes(&words)
}

/// Precomputes the ipad and opad SHA-256 midstates for an HMAC-SHA256 secret key.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `Option<u64>` - Optional Unix epoch expiration timestamp in seconds.
///
/// # Returns
///
/// - `CompiledKey` - Precomputed midstate pair ready for zero-key-hash verification.
pub(crate) fn compile_hmac_key(secret: &[u8], expires_at: Option<u64>) -> CompiledKey {
    let mut key_block: [u8; 64] = [0u8; 64];
    if secret.len() > 64 {
        let hashed: [u8; 32] = sha256_bytes(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad: [u8; 64] = [0x36; 64];
    let mut opad: [u8; 64] = [0x5c; 64];
    let mut i: usize = 0;
    while i < 64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
        i += 1;
    }
    let mut ipad_state: [u32; 8] = SHA256_INIT;
    let mut opad_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut ipad_state, &ipad);
    sha256_compress(&mut opad_state, &opad);
    CompiledKey {
        ipad_state,
        opad_state,
        expires_at,
    }
}

/// Encodes a 32-byte digest into 64 lowercase ASCII hexadecimal bytes using 16-byte SIMD and `MaybeUninit`.
///
/// # Arguments
///
/// - `&[u8; 32]` - 32-byte digest.
///
/// # Returns
///
/// - `[u8; 64]` - Lowercase ASCII hexadecimal encoding.
#[inline(always)]
pub(crate) fn encode_hex_32(digest: &[u8; 32]) -> [u8; 64] {
    let mut out: MaybeUninit<[u8; 64]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let lut: uint8x16_t = vld1q_u8(HEX_LOWER_ALPHABET.as_ptr());
        let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
        let src: *const u8 = digest.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let v0: uint8x16_t = vld1q_u8(src);
        let hi0: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v0));
        let lo0: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v0, mask_lo));
        vst1q_u8(dst, vzip1q_u8(hi0, lo0));
        vst1q_u8(dst.add(16), vzip2q_u8(hi0, lo0));
        let v1: uint8x16_t = vld1q_u8(src.add(16));
        let hi1: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v1));
        let lo1: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v1, mask_lo));
        vst1q_u8(dst.add(32), vzip1q_u8(hi1, lo1));
        vst1q_u8(dst.add(48), vzip2q_u8(hi1, lo1));
        out.assume_init()
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let v_nine: __m128i = _mm_set1_epi8(9);
        let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
        let v_alpha_off: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
        let src: *const u8 = digest.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut chunk_idx: usize = 0;
        while chunk_idx < 2 {
            let v: __m128i = _mm_loadu_si128(src.add(chunk_idx * 16).cast::<__m128i>());
            let hi_nib: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo);
            let lo_nib: __m128i = _mm_and_si128(v, mask_lo);
            let hi_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(hi_nib, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(hi_nib, v_nine), v_alpha_off),
            );
            let lo_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(lo_nib, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(lo_nib, v_nine), v_alpha_off),
            );
            let dst_off: usize = chunk_idx * 32;
            _mm_storeu_si128(
                dst.add(dst_off).cast::<__m128i>(),
                _mm_unpacklo_epi8(hi_ascii, lo_ascii),
            );
            _mm_storeu_si128(
                dst.add(dst_off + 16).cast::<__m128i>(),
                _mm_unpackhi_epi8(hi_ascii, lo_ascii),
            );
            chunk_idx += 1;
        }
        out.assume_init()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut i: usize = 0;
        while i < 32 {
            let pair: [u8; 2] = HEX_LOWER_PAIRS[digest[i] as usize];
            unsafe {
                ptr.add(i * 2).write(pair[0]);
                ptr.add(i * 2 + 1).write(pair[1]);
            }
            i += 1;
        }
        unsafe { out.assume_init() }
    }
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
#[cfg(target_arch = "aarch64")]
#[inline(always)]
unsafe fn decode_hex_chunk_neon(v: uint8x16_t) -> (uint8x16_t, uint8x16_t) {
    unsafe {
        let v_zero: uint8x16_t = vdupq_n_u8(b'0');
        let v_nine: uint8x16_t = vdupq_n_u8(b'9');
        let v_a: uint8x16_t = vdupq_n_u8(b'a');
        let v_f: uint8x16_t = vdupq_n_u8(b'f');
        let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(v, v_zero), vcleq_u8(v, v_nine));
        let lower: uint8x16_t = vorrq_u8(v, vdupq_n_u8(0x20));
        let is_alpha: uint8x16_t = vandq_u8(vcgeq_u8(lower, v_a), vcleq_u8(lower, v_f));
        let valid: uint8x16_t = vorrq_u8(is_digit, is_alpha);
        let nib: uint8x16_t = vbslq_u8(
            is_digit,
            vsubq_u8(v, v_zero),
            vsubq_u8(lower, vdupq_n_u8(b'a' - 10)),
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
unsafe fn decode_hex_chunk_sse2(v: __m128i) -> (__m128i, __m128i) {
    unsafe {
        let is_digit: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(v, _mm_set1_epi8((b'0' - 1) as i8)),
            _mm_cmplt_epi8(v, _mm_set1_epi8((b'9' + 1) as i8)),
        );
        let lower: __m128i = _mm_or_si128(v, _mm_set1_epi8(0x20));
        let is_alpha: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(lower, _mm_set1_epi8((b'a' - 1) as i8)),
            _mm_cmplt_epi8(lower, _mm_set1_epi8((b'f' + 1) as i8)),
        );
        let valid: __m128i = _mm_or_si128(is_digit, is_alpha);
        let digit_val: __m128i = _mm_sub_epi8(v, _mm_set1_epi8(b'0' as i8));
        let alpha_val: __m128i = _mm_sub_epi8(lower, _mm_set1_epi8((b'a' - 10) as i8));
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

/// Decodes a 64-character hex signature (optionally prefixed with `sha256=`) into a 32-byte array using 16-byte SIMD.
///
/// # Arguments
///
/// - `&str` - Raw signature header value.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte tag, or `None` when malformed.
#[inline]
pub(crate) fn decode_signature_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed: &str = raw.trim();
    let hex_part: &str = trimmed.strip_prefix(SIG_PREFIX_SHA256).unwrap_or(trimmed);
    let bytes: &[u8] = hex_part.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let src: *const u8 = bytes.as_ptr();
        let (n0, v0): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src));
        let (n1, v1): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(16)));
        let (n2, v2): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(32)));
        let (n3, v3): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(48)));
        let all_valid: uint8x16_t = vandq_u8(vandq_u8(v0, v1), vandq_u8(v2, v3));
        if vminvq_u8(all_valid) == 0 {
            return None;
        }
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let out0: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(vuzp1q_u8(n0, n1)), vuzp2q_u8(n0, n1));
        let out1: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(vuzp1q_u8(n2, n3)), vuzp2q_u8(n2, n3));
        vst1q_u8(dst, out0);
        vst1q_u8(dst.add(16), out1);
        Some(out.assume_init())
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let src: *const u8 = bytes.as_ptr();
        let (p0, v0): (__m128i, __m128i) =
            decode_hex_chunk_sse2(_mm_loadu_si128(src.cast::<__m128i>()));
        let (p1, v1): (__m128i, __m128i) =
            decode_hex_chunk_sse2(_mm_loadu_si128(src.add(16).cast::<__m128i>()));
        let (p2, v2): (__m128i, __m128i) =
            decode_hex_chunk_sse2(_mm_loadu_si128(src.add(32).cast::<__m128i>()));
        let (p3, v3): (__m128i, __m128i) =
            decode_hex_chunk_sse2(_mm_loadu_si128(src.add(48).cast::<__m128i>()));
        let all_valid: __m128i = _mm_and_si128(_mm_and_si128(v0, v1), _mm_and_si128(v2, v3));
        if _mm_movemask_epi8(all_valid) != 0xFFFF {
            return None;
        }
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        _mm_storeu_si128(dst.cast::<__m128i>(), _mm_packus_epi16(p0, p1));
        _mm_storeu_si128(dst.add(16).cast::<__m128i>(), _mm_packus_epi16(p2, p3));
        Some(out.assume_init())
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut i: usize = 0;
        while i < 32 {
            let hi: u8 = HEX_DECODE_LUT[bytes[i * 2] as usize];
            let lo: u8 = HEX_DECODE_LUT[bytes[i * 2 + 1] as usize];
            if (hi | lo) >= 16 {
                return None;
            }
            unsafe { ptr.add(i).write((hi << 4) | lo) };
            i += 1;
        }
        Some(unsafe { out.assume_init() })
    }
}

/// Compares two byte slices in constant time using 16-byte SIMD XOR accumulation without early exit.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and every byte match identically.
#[inline(never)]
pub(crate) fn constant_time_eq_bytes(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let pl: *const u8 = left.as_ptr();
        let pr: *const u8 = right.as_ptr();
        unsafe {
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let vl: uint8x16_t = vld1q_u8(pl.add(idx));
                let vr: uint8x16_t = vld1q_u8(pr.add(idx));
                acc = vorrq_u8(acc, veorq_u8(vl, vr));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let vl: uint8x16_t = vld1q_u8(pl.add(tail_off));
                let vr: uint8x16_t = vld1q_u8(pr.add(tail_off));
                acc = vorrq_u8(acc, veorq_u8(vl, vr));
            }
            return vmaxvq_u8(acc) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let pl: *const u8 = left.as_ptr();
        let pr: *const u8 = right.as_ptr();
        unsafe {
            let zero: __m128i = _mm_setzero_si128();
            let mut acc: __m128i = zero;
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let vl: __m128i = _mm_loadu_si128(pl.add(idx).cast::<__m128i>());
                let vr: __m128i = _mm_loadu_si128(pr.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(vl, vr));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let vl: __m128i = _mm_loadu_si128(pl.add(tail_off).cast::<__m128i>());
                let vr: __m128i = _mm_loadu_si128(pr.add(tail_off).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(vl, vr));
            }
            return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, zero)) == 0xFFFF;
        }
    }
    let (l_chunks, l_rem): (&[[u8; 8]], &[u8]) = left.as_chunks::<8>();
    let (r_chunks, r_rem): (&[[u8; 8]], &[u8]) = right.as_chunks::<8>();
    let mut diff64: u64 = 0;
    for i in 0..l_chunks.len() {
        diff64 |= u64::from_ne_bytes(l_chunks[i]) ^ u64::from_ne_bytes(r_chunks[i]);
    }
    let mut diff8: u8 = 0;
    for i in 0..l_rem.len() {
        diff8 |= l_rem[i] ^ r_rem[i];
    }
    diff64 == 0 && diff8 == 0
}

/// Feeds an ASCII-lowercased slice into `hasher` using a `MaybeUninit` stack buffer without heap allocation.
///
/// # Arguments
///
/// - `&str` - Trimmed header name slice to lowercase and hash.
/// - `&mut Sha256State` - Active streaming SHA-256 hasher.
#[inline]
pub(crate) fn feed_lowercased_ascii(text: &str, hasher: &mut Sha256State) {
    let bytes: &[u8] = text.as_bytes();
    let mut stack: [MaybeUninit<u8>; STACK_HEADER_NAME_CAP] =
        [MaybeUninit::uninit(); STACK_HEADER_NAME_CAP];
    let mut offset: usize = 0;
    while offset < bytes.len() {
        let chunk_len: usize = (bytes.len() - offset).min(STACK_HEADER_NAME_CAP);
        let mut idx: usize = 0;
        while idx < chunk_len {
            stack[idx].write(bytes[offset + idx].to_ascii_lowercase());
            idx += 1;
        }
        let lowered: &[u8] = unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), chunk_len) };
        hasher.update(lowered);
        offset += chunk_len;
    }
}

/// Returns current Unix epoch seconds using a process-wide monotonic anchor.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch without per-request `SystemTime::now()` syscalls.
#[inline]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &SigningClockAnchor = SIGNING_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_secs())
            .unwrap_or(0);
        SigningClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs())
}

/// Maps an HTTP [`Method`] to its canonical ASCII bytes without heap allocation.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `&[u8]` - Borrowed uppercase ASCII method bytes.
#[inline(always)]
pub(crate) fn method_as_bytes(method: &Method) -> &[u8] {
    match method {
        Method::Get => METHOD_BYTES_GET,
        Method::Post => METHOD_BYTES_POST,
        Method::Put => METHOD_BYTES_PUT,
        Method::Delete => METHOD_BYTES_DELETE,
        Method::Patch => METHOD_BYTES_PATCH,
        Method::Head => METHOD_BYTES_HEAD,
        Method::Options => METHOD_BYTES_OPTIONS,
        Method::Connect => METHOD_BYTES_CONNECT,
        Method::Trace => METHOD_BYTES_TRACE,
        Method::Unknown(name) => name.as_bytes(),
    }
}

/// Maps an HTTP [`Method`] to its bitmask flag in `SIGNING_METHOD_*`.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `u16` - Bitmask flag representing the method.
#[inline(always)]
pub(crate) fn method_to_mask(method: &Method) -> u16 {
    match method {
        Method::Get => SIGNING_METHOD_GET,
        Method::Post => SIGNING_METHOD_POST,
        Method::Put => SIGNING_METHOD_PUT,
        Method::Delete => SIGNING_METHOD_DELETE,
        Method::Patch => SIGNING_METHOD_PATCH,
        Method::Head => SIGNING_METHOD_HEAD,
        Method::Options => SIGNING_METHOD_OPTIONS,
        Method::Connect => SIGNING_METHOD_CONNECT,
        Method::Trace => SIGNING_METHOD_TRACE,
        Method::Unknown(_) => SIGNING_METHOD_ANY,
    }
}

/// Normalizes a path prefix by stripping trailing slashes while preserving `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized path prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == ROOT_PREFIX {
        return ROOT_PREFIX.to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        ROOT_PREFIX.to_owned()
    } else {
        stripped.to_owned()
    }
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
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PREFIX {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Returns the calling thread's dedicated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Returns a pre-allocated static [`ArcAnySendSync`] handle for `outcome` with zero allocation.
///
/// # Arguments
///
/// - `SigningOutcome` - Verification or rejection outcome.
///
/// # Returns
///
/// - `ArcAnySendSync` - Cloned static marker.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn static_outcome_arc(outcome: SigningOutcome) -> ArcAnySendSync {
    let slot: &'static OnceLock<ArcAnySendSync> = match outcome {
        SigningOutcome::Verified => &OUTCOME_VERIFIED,
        SigningOutcome::RejectedMissing => &OUTCOME_REJECTED_MISSING,
        SigningOutcome::RejectedUnknownKey => &OUTCOME_REJECTED_UNKNOWN_KEY,
        SigningOutcome::RejectedExpired => &OUTCOME_REJECTED_EXPIRED,
        SigningOutcome::RejectedReplay => &OUTCOME_REJECTED_REPLAY,
        SigningOutcome::RejectedSignature => &OUTCOME_REJECTED_SIGNATURE,
        SigningOutcome::Bypassed => &OUTCOME_BYPASSED,
    };
    Arc::clone(slot.get_or_init(|| Arc::new(outcome)))
}

/// Borrows a [`Context`] attribute by preformatted map key avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted external attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Inserts or updates a [`Context`] attribute slot in place, reusing the key allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted external attribute map key.
/// - `ArcAnySendSync` - Attribute value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k == map_key {
                *slot = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
}

/// Stores `outcome` into `ctx` under [`ATTR_SIGNING_OUTCOME_MAP_KEY`] with zero allocation on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `SigningOutcome` - Recorded signing outcome.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_outcome_attr(ctx: &mut Context, outcome: SigningOutcome) {
    set_attr_reuse(
        ctx,
        ATTR_SIGNING_OUTCOME_MAP_KEY,
        static_outcome_arc(outcome),
    );
}

/// Parses a non-empty ASCII decimal `u64` timestamp without `str::parse` error-formatting overhead.
///
/// # Arguments
///
/// - `&str` - Trimmed ASCII decimal timestamp slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed timestamp, or `None` when empty, non-digit, or overflowing.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ascii_u64(raw: &str) -> Option<u64> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    let mut acc: u64 = 0;
    if len <= 19 {
        for &b in bytes {
            let digit: u8 = b.wrapping_sub(b'0');
            if digit > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(digit);
        }
        return Some(acc);
    }
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Extracts `(key_id, timestamp, nonce, signature)` headers in a single pass for small request header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased key ID header name.
/// - `&str` - Lowercased timestamp header name.
/// - `&str` - Lowercased nonce header name.
/// - `&str` - Lowercased signature header name.
///
/// # Returns
///
/// - `ExtractedSigningHeaders<'a>` - Extracted `(key_id, timestamp, nonce, signature)` header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_signing_headers<'a>(
    headers: &'a RequestHeaders,
    key_id_header: &str,
    timestamp_header: &str,
    nonce_header: &str,
    signature_header: &str,
) -> ExtractedSigningHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut kid: Option<&'a str> = None;
        let mut ts: Option<&'a str> = None;
        let mut nonce: Option<&'a str> = None;
        let mut sig: Option<&'a str> = None;
        for (k, vals) in headers.iter() {
            let key: &str = k.as_str();
            if key == key_id_header {
                kid = vals.back().map(String::as_str);
            } else if key == timestamp_header {
                ts = vals.back().map(String::as_str);
            } else if key == nonce_header {
                nonce = vals.back().map(String::as_str);
            } else if key == signature_header {
                sig = vals.back().map(String::as_str);
            }
        }
        return (kid, ts, nonce, sig);
    }
    (
        find_header_back_ref(headers, key_id_header),
        find_header_back_ref(headers, timestamp_header),
        find_header_back_ref(headers, nonce_header),
        find_header_back_ref(headers, signature_header),
    )
}

/// Looks up a canonical lowercase header value in `O(1)` time without allocations or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last value slice if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_back_ref<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == lower_name {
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

/// Computes a 64-bit `XxHash3_64` replay fingerprint for `(key_id, nonce)` using stack-buffered single-shot hashing.
///
/// # Arguments
///
/// - `&str` - Key identifier.
/// - `&str` - Request nonce string.
///
/// # Returns
///
/// - `u64` - 64-bit fingerprint used for shard routing and replay lookup.
#[inline(always)]
pub(crate) fn nonce_fingerprint(key_id: &str, nonce: &str) -> u64 {
    let kb: &[u8] = key_id.as_bytes();
    let nb: &[u8] = nonce.as_bytes();
    let total: usize = kb.len() + 1 + nb.len();
    if total <= STACK_NONCE_FP_CAP {
        let mut stack: [MaybeUninit<u8>; STACK_NONCE_FP_CAP] =
            [const { MaybeUninit::uninit() }; STACK_NONCE_FP_CAP];
        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        unsafe {
            copy_nonoverlapping(kb.as_ptr(), dst, kb.len());
            dst.add(kb.len()).write(0u8);
            copy_nonoverlapping(nb.as_ptr(), dst.add(kb.len() + 1), nb.len());
            return XxHash3_64::oneshot(from_raw_parts(dst.cast_const(), total));
        }
    }
    let mut buf: Vec<u8> = Vec::with_capacity(total);
    buf.extend_from_slice(kb);
    buf.push(0u8);
    buf.extend_from_slice(nb);
    XxHash3_64::oneshot(&buf)
}

/// Builds a pre-serialized HTTP/1.1 `401 Unauthorized` wire buffer with `WWW-Authenticate: Signature`.
///
/// # Arguments
///
/// - `&[u8]` - Plain-text rejection body bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Complete prebuilt HTTP/1.1 response wire bytes.
pub(crate) fn build_reject_wire(body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::Unauthorized.code())
        .set_header(HEADER_WWW_AUTHENTICATE, VALUE_WWW_AUTHENTICATE)
        .set_header(CONTENT_TYPE, REJECT_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}

/// Builds a 256-bit byte-1 prefilter mask, root-slash flag, and minimum length over normalized prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized path prefixes starting with `/`.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(byte1_mask, has_root, min_len)`.
pub(crate) fn build_prefix_filter(prefixes: &[String]) -> PrefixFilterMeta {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        let len: usize = bytes.len();
        if len < min_len {
            min_len = len;
        }
        if len <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root, min_len)
}

/// Reports whether `path` passes the 256-bit byte-1 prefix prefilter.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over prefix byte 1.
/// - `bool` - Whether a root `"/"` prefix is present.
/// - `usize` - Minimum length among registered prefixes.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the prefixes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_filter_may_match(
    path: &str,
    mask: &[u64; 4],
    has_root: bool,
    min_len: usize,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= min_len && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Stores both [`SigningIdentity`] and [`SigningOutcome::Verified`] in a single attribute map pass.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Verified key identifier.
/// - `u64` - Verified request Unix timestamp in seconds.
/// - `&str` - Verified request nonce.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_verified_attrs(ctx: &mut Context, key_id: &str, timestamp: u64, nonce: &str) {
    let verified_arc: ArcAnySendSync = static_outcome_arc(SigningOutcome::Verified);
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let mut id_updated: bool = false;
    let mut out_updated: bool = false;
    if !attrs.is_empty() && attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_SIGNING_IDENTITY_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<SigningIdentity>()
                {
                    if existing.key_id.as_str() != key_id {
                        existing.key_id.clear();
                        existing.key_id.push_str(key_id);
                    }
                    existing.timestamp = timestamp;
                    if existing.nonce.as_str() != nonce {
                        existing.nonce.clear();
                        existing.nonce.push_str(nonce);
                    }
                } else {
                    *slot = Arc::new(SigningIdentity {
                        key_id: key_id.to_owned(),
                        timestamp,
                        nonce: nonce.to_owned(),
                    });
                }
                id_updated = true;
            } else if k.as_str() == ATTR_SIGNING_OUTCOME_MAP_KEY {
                if !Arc::ptr_eq(slot, &verified_arc) {
                    *slot = Arc::clone(&verified_arc);
                }
                out_updated = true;
            }
        }
    }
    if !id_updated {
        store_identity_reuse(ctx, key_id, timestamp, nonce);
    }
    if !out_updated {
        set_attr_reuse(ctx, ATTR_SIGNING_OUTCOME_MAP_KEY, verified_arc);
    }
}

/// Updates or inserts the verified [`SigningIdentity`] in `ctx`, reusing unique keep-alive `String` buffers in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Verified key identifier.
/// - `u64` - Verified request Unix timestamp in seconds.
/// - `&str` - Verified request nonce.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_identity_reuse(ctx: &mut Context, key_id: &str, timestamp: u64, nonce: &str) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.len() == ATTR_SIGNING_IDENTITY_MAP_KEY.len()
                && k.as_bytes() == ATTR_SIGNING_IDENTITY_MAP_KEY.as_bytes()
            {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_SIGNING_IDENTITY_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SigningIdentity>()
        {
            existing.key_id.clear();
            existing.key_id.push_str(key_id);
            existing.timestamp = timestamp;
            existing.nonce.clear();
            existing.nonce.push_str(nonce);
            return;
        }
        *slot = Arc::new(SigningIdentity {
            key_id: key_id.to_owned(),
            timestamp,
            nonce: nonce.to_owned(),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SIGNING_IDENTITY_MAP_KEY.to_owned(),
        Arc::new(SigningIdentity {
            key_id: key_id.to_owned(),
            timestamp,
            nonce: nonce.to_owned(),
        }),
    );
}

/// Feeds sorted query entries from `request` directly into `hasher` without heap allocation for up to 16 pairs.
///
/// # Arguments
///
/// - `&Request` - Incoming Hyperlane request.
/// - `&mut Sha256State` - Active streaming HMAC inner SHA-256 state.
pub(crate) fn feed_request_query_sorted(request: &Request, hasher: &mut Sha256State) {
    let querys: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_querys();
    if querys.is_empty() {
        return;
    }
    if querys.len() == 1 {
        for (k, vals) in querys {
            if vals.len() == 1 {
                for v in vals {
                    hasher.update(k.as_bytes());
                    hasher.update(BYTE_EQ);
                    hasher.update(v.as_bytes());
                }
                return;
            }
        }
    }
    let mut stack: [(&str, &str); STACK_QUERY_SORT_CAP] = [("", ""); STACK_QUERY_SORT_CAP];
    let mut stack_len: usize = 0;
    let mut overflow: Option<Vec<(&str, &str)>> = None;
    for (k, vals) in querys {
        for v in vals {
            let pair: (&str, &str) = (k.as_str(), v.as_str());
            if let Some(ref mut vec) = overflow {
                vec.push(pair);
            } else if stack_len < STACK_QUERY_SORT_CAP {
                stack[stack_len] = pair;
                stack_len += 1;
            } else {
                let mut vec: Vec<(&str, &str)> = Vec::with_capacity(STACK_QUERY_SORT_CAP * 2);
                vec.extend_from_slice(&stack[..stack_len]);
                vec.push(pair);
                overflow = Some(vec);
            }
        }
    }
    let pairs: &mut [(&str, &str)] = match overflow {
        Some(ref mut vec) => vec.as_mut_slice(),
        None => &mut stack[..stack_len],
    };
    pairs.sort_unstable();
    let mut first: bool = true;
    for &(k, v) in pairs.iter() {
        if !first {
            hasher.update(BYTE_AMP);
        }
        first = false;
        hasher.update(k.as_bytes());
        hasher.update(BYTE_EQ);
        hasher.update(v.as_bytes());
    }
}
