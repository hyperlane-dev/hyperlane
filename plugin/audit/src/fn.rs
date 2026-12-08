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

/// Formats eight SHA-256 state words into a 64-byte lowercase ASCII hex array.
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

/// Computes the canonical 64-byte ASCII hex SHA-256 digest from header fields and pre-serialized slices.
///
/// # Arguments
///
/// - `u64` - Sequence number.
/// - `&[u8]` - Pre-formatted ASCII decimal Unix millisecond timestamp bytes.
/// - `&[u8; 64]` - Previous record hash ASCII bytes.
/// - `&[u8]` - Pre-serialized suffix bytes beginning with `|method|path|status_code|actor|action|request_id`.
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte lowercase hexadecimal ASCII SHA-256 digest.
#[inline]
pub(crate) fn compute_record_hash_with_suffix(
    sequence: u64,
    timestamp_bytes: &[u8],
    prev_hash: &[u8; 64],
    suffix: &[u8],
) -> [u8; 64] {
    let mut num_buf: [u8; U64_STACK_BUF_LEN] = [0u8; U64_STACK_BUF_LEN];
    let seq_bytes: &[u8] = format_u64_bytes(sequence, &mut num_buf);
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        let total_len: usize = seq_bytes.len() + 1 + timestamp_bytes.len() + 1 + 64 + suffix.len();
        if total_len <= AUDIT_FAST_MSG_STACK_CAP {
            let mut msg_stack: [MaybeUninit<u8>; AUDIT_FAST_MSG_STACK_CAP] =
                [MaybeUninit::uninit(); AUDIT_FAST_MSG_STACK_CAP];
            let ptr: *mut u8 = msg_stack.as_mut_ptr().cast::<u8>();
            let msg_slice: &[u8] = unsafe {
                let mut pos: usize = 0;
                ptr.add(pos)
                    .copy_from_nonoverlapping(seq_bytes.as_ptr(), seq_bytes.len());
                pos += seq_bytes.len();
                ptr.add(pos).write(AUDIT_FIELD_SEP);
                pos += 1;
                ptr.add(pos)
                    .copy_from_nonoverlapping(timestamp_bytes.as_ptr(), timestamp_bytes.len());
                pos += timestamp_bytes.len();
                ptr.add(pos).write(AUDIT_FIELD_SEP);
                pos += 1;
                ptr.add(pos)
                    .copy_from_nonoverlapping(prev_hash.as_ptr(), 64);
                pos += 64;
                ptr.add(pos)
                    .copy_from_nonoverlapping(suffix.as_ptr(), suffix.len());
                from_raw_parts(ptr, total_len)
            };
            return sha256_oneshot_aarch64_or_sw(msg_slice, has_aarch64_sha2());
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
    let mut hasher: AuditSha256 = AuditSha256::new();
    let mut num_buf: [u8; U64_STACK_BUF_LEN] = [0u8; U64_STACK_BUF_LEN];
    hasher.update(format_u64_bytes(sequence, &mut num_buf));
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(format_u64_bytes(timestamp_ms, &mut num_buf));
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(prev_hash);
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(method.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(path.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(format_u64_bytes(status_code as u64, &mut num_buf));
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(actor.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(action.as_bytes());
    hasher.update_byte(AUDIT_FIELD_SEP);
    hasher.update(request_id.as_bytes());
    hasher.finalize_hex()
}

/// Computes the canonical hash-chain digest for an [`AuditRecord`] given its fields.
///
/// # Arguments
///
/// - `&AuditRecord` - Audit record whose `entry_hash` is computed.
///
/// # Returns
///
/// - `String` - 64-character lowercase hex SHA-256 chain hash.
pub fn compute_record_hash(record: &AuditRecord) -> String {
    let digest: [u8; 64] = compute_record_hash_bytes(
        (
            record.get_sequence(),
            record.get_timestamp_ms(),
            record.get_status_code(),
        ),
        record.get_prev_hash().as_bytes(),
        (record.get_method(), record.get_path()),
        (
            record.get_actor(),
            record.get_action(),
            record.get_request_id(),
        ),
    );
    unsafe { String::from_utf8_unchecked(digest.to_vec()) }
}

/// Verifies cryptographic hash-chain integrity across an ordered slice of [`AuditRecord`]s.
///
/// # Arguments
///
/// - `&[AuditRecord]` - Ordered slice of consecutive audit records.
///
/// # Returns
///
/// - `bool` - `true` iff every record's `entry_hash` and `prev_hash` link are cryptographically valid.
pub fn verify_audit_chain(records: &[AuditRecord]) -> bool {
    let mut expected_prev: Option<&str> = None;
    for rec in records {
        if let Some(prev) = expected_prev
            && rec.get_prev_hash().as_str() != prev
        {
            return false;
        }
        let recomputed: [u8; 64] = compute_record_hash_bytes(
            (
                rec.get_sequence(),
                rec.get_timestamp_ms(),
                rec.get_status_code(),
            ),
            rec.get_prev_hash().as_bytes(),
            (rec.get_method(), rec.get_path()),
            (rec.get_actor(), rec.get_action(), rec.get_request_id()),
        );
        if recomputed.as_slice() != rec.get_entry_hash().as_bytes() {
            return false;
        }
        expected_prev = Some(rec.get_entry_hash().as_str());
    }
    true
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
    unix_ms_from_system_time(SystemTime::now())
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

/// Attaches an authenticated actor identifier to `ctx` for audit trail attribution.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `S` - Actor/user/service identifier.
pub fn set_audit_actor<S>(ctx: &mut Context, actor: S)
where
    S: Into<String>,
{
    ctx.set_attribute(ATTR_AUDIT_ACTOR, actor.into());
}

/// Attaches a semantic action name (for example `"billing.refund"`) to `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `S` - Semantic action label.
pub fn set_audit_action<S>(ctx: &mut Context, action: S)
where
    S: Into<String>,
{
    ctx.set_attribute(ATTR_AUDIT_ACTION, action.into());
}
