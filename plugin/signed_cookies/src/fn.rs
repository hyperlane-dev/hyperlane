use super::*;

/// Executes 16 ARMv8 `sha2` compression rounds and schedules the next 16 message words.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state vector `(a, b, c, d)`.
/// - `&mut uint32x4_t` - Working state vector `(e, f, g, h)`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule vectors `(m0, m1, m2, m3)`.
/// - `*const u32` - Pointer to the 16 round constants for this quarter.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using ARMv8 `sha2` instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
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

/// Finalizes the single-block outer HMAC-SHA256 compression directly from 8 inner state words using ARMv8 `sha2`.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u32; 8]` - 8 big-endian SHA-256 state words of the inner digest.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn hmac_outer_finalize_words(
    mut opad_state: [u32; 8],
    inner_words: &[u32; 8],
) -> [u8; 32] {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(opad_state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(opad_state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let mut msg: [uint32x4_t; 4] = [
            vld1q_u32(inner_words.as_ptr()),
            vld1q_u32(inner_words.as_ptr().add(4)),
            vld1q_u32(OUTER_HMAC_PAD_WORDS.as_ptr()),
            vld1q_u32(OUTER_HMAC_TAIL_WORDS.as_ptr()),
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
        vst1q_u32(opad_state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(opad_state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
    sha256_state_to_bytes(&opad_state)
}

/// Executes one register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `(u32, u32, u32, &mut u32)` - Working registers `(a, b, c, &mut d)`.
/// - `(u32, u32, u32, &mut u32)` - Working registers `(e, f, g, &mut h)`.
/// - `u32` - Message schedule word `w[i]`.
/// - `u32` - Round constant `k[i]`.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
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

/// Computes the next SHA-256 message schedule word from its four predecessors.
///
/// # Arguments
///
/// - `u32` - Schedule word `w[t - 16]`.
/// - `u32` - Schedule word `w[t - 15]`.
/// - `u32` - Schedule word `w[t - 7]`.
/// - `u32` - Schedule word `w[t - 2]`.
///
/// # Returns
///
/// - `u32` - Expanded schedule word `w[t]`.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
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
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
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

/// Executes 16 fully unrolled register-rotating scalar SHA-256 rounds.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Working registers `[a, b, c, d, e, f, g, h]`.
/// - `&[u32; 16]` - Current 16-word message schedule window.
/// - `&[u32; 16]` - 16 round constants for this quarter.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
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

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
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

/// Finalizes the single-block outer HMAC-SHA256 compression directly from 8 inner state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Precomputed opad SHA-256 midstate (64 bytes absorbed).
/// - `&[u32; 8]` - 8 big-endian SHA-256 state words of the inner digest.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 tag.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn hmac_outer_finalize_words(
    mut opad_state: [u32; 8],
    inner_words: &[u32; 8],
) -> [u8; 32] {
    let mut w: [u32; 16] = [
        inner_words[0],
        inner_words[1],
        inner_words[2],
        inner_words[3],
        inner_words[4],
        inner_words[5],
        inner_words[6],
        inner_words[7],
        0x8000_0000,
        0,
        0,
        0,
        0,
        0,
        0,
        96 * 8,
    ];
    let mut regs: [u32; 8] = opad_state;
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[0]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[1]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[2]);
    sha256_expand_16(&mut w);
    sha256_rounds_16(&mut regs, &w, &SHA256_K_BLOCKS[3]);
    opad_state[0] = opad_state[0].wrapping_add(regs[0]);
    opad_state[1] = opad_state[1].wrapping_add(regs[1]);
    opad_state[2] = opad_state[2].wrapping_add(regs[2]);
    opad_state[3] = opad_state[3].wrapping_add(regs[3]);
    opad_state[4] = opad_state[4].wrapping_add(regs[4]);
    opad_state[5] = opad_state[5].wrapping_add(regs[5]);
    opad_state[6] = opad_state[6].wrapping_add(regs[6]);
    opad_state[7] = opad_state[7].wrapping_add(regs[7]);
    sha256_state_to_bytes(&opad_state)
}

/// Converts eight big-endian SHA-256 state words into a 32-byte digest.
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
    let mut out: [u8; 32] = [0u8; 32];
    out[0..4].copy_from_slice(&state[0].to_be_bytes());
    out[4..8].copy_from_slice(&state[1].to_be_bytes());
    out[8..12].copy_from_slice(&state[2].to_be_bytes());
    out[12..16].copy_from_slice(&state[3].to_be_bytes());
    out[16..20].copy_from_slice(&state[4].to_be_bytes());
    out[20..24].copy_from_slice(&state[5].to_be_bytes());
    out[24..28].copy_from_slice(&state[6].to_be_bytes());
    out[28..32].copy_from_slice(&state[7].to_be_bytes());
    out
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
    let mut hasher: Sha256State = Sha256State::new();
    hasher.update(data);
    sha256_state_to_bytes(&hasher.finalize_words())
}

/// Precomputes ipad and opad SHA-256 midstates for an HMAC-SHA256 signing key.
///
/// # Arguments
///
/// - `String` - Key identifier (`kid`).
/// - `&[u8]` - Raw secret key bytes.
/// - `Option<u64>` - Optional per-key maximum age override in seconds.
///
/// # Returns
///
/// - `CompiledSigningKey` - Precomputed midstate key ready for stack HMAC-SHA256 operations.
pub(crate) fn compile_signing_key(
    kid: String,
    secret: &[u8],
    max_age_secs: Option<u64>,
) -> CompiledSigningKey {
    let mut key_block: [u8; 64] = [0u8; 64];
    if secret.len() > 64 {
        let hashed: [u8; 32] = sha256_bytes(secret);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad: [u8; 64] = [0x36; 64];
    let mut opad: [u8; 64] = [0x5c; 64];
    let mut idx: usize = 0;
    while idx < 64 {
        ipad[idx] ^= key_block[idx];
        opad[idx] ^= key_block[idx];
        idx += 1;
    }
    let mut ipad_state: [u32; 8] = SHA256_INIT;
    let mut opad_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut ipad_state, &ipad);
    sha256_compress(&mut opad_state, &opad);
    let mut prefix_vec: Vec<u8> = Vec::with_capacity(ENVELOPE_V1_DOT.len() + kid.len() + 1);
    prefix_vec.extend_from_slice(ENVELOPE_V1_DOT.as_bytes());
    prefix_vec.extend_from_slice(kid.as_bytes());
    prefix_vec.push(b'.');
    CompiledSigningKey {
        kid,
        prefix_bytes: prefix_vec.into_boxed_slice(),
        ipad_state,
        opad_state,
        max_age_secs,
    }
}

/// Computes the standard RFC 4231 HMAC-SHA256 tag for `message` using `key`.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `&[u8]` - Message payload bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[cfg(test)]
pub(crate) fn hmac_sha256_raw(key: &[u8], message: &[u8]) -> [u8; 32] {
    let compiled: CompiledSigningKey = compile_signing_key(String::new(), key, None);
    let mut inner: Sha256State = Sha256State::from_midstate(compiled.ipad_state, 64);
    inner.update(message);
    let inner_words: [u32; 8] = inner.finalize_words();
    hmac_outer_finalize_words(compiled.opad_state, &inner_words)
}

/// Encodes a 32-byte HMAC-SHA256 digest into 43 unpadded Base64URL ASCII bytes inside a `MaybeUninit` stack buffer.
///
/// # Arguments
///
/// - `&[u8; 32]` - 256-bit HMAC-SHA256 tag.
/// - `&'a mut [MaybeUninit<u8>; HMAC_B64URL_LEN]` - Uninitialized 43-byte stack buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed 43-character ASCII Base64URL string slice backed by `out`.
#[inline(always)]
pub(crate) fn base64url_encode_32_into<'a>(
    tag: &[u8; 32],
    out: &'a mut [MaybeUninit<u8>; HMAC_B64URL_LEN],
) -> &'a str {
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    #[cfg(target_arch = "aarch64")]
    let (mut in_idx, mut out_idx): (usize, usize) = unsafe {
        let alpha_ptr: *const u8 = BASE64URL_ALPHABET.as_ptr();
        let alphabet: uint8x16x4_t = uint8x16x4_t(
            vld1q_u8(alpha_ptr),
            vld1q_u8(alpha_ptr.add(16)),
            vld1q_u8(alpha_ptr.add(32)),
            vld1q_u8(alpha_ptr.add(48)),
        );
        let shuffle: uint8x16_t = vld1q_u8(BASE64URL_ENC_SHUFFLE_NEON.as_ptr());
        let mask6: uint32x4_t = vdupq_n_u32(0x3F);
        let src: *const u8 = tag.as_ptr();
        let mut chunk: usize = 0;
        while chunk < 2 {
            let raw: uint8x16_t = vld1q_u8(src.add(chunk * 12));
            let triples: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuffle));
            let i0: uint32x4_t = vandq_u32(vshrq_n_u32::<18>(triples), mask6);
            let i1: uint32x4_t = vshlq_n_u32::<8>(vandq_u32(vshrq_n_u32::<12>(triples), mask6));
            let i2: uint32x4_t = vshlq_n_u32::<16>(vandq_u32(vshrq_n_u32::<6>(triples), mask6));
            let i3: uint32x4_t = vshlq_n_u32::<24>(vandq_u32(triples, mask6));
            let indices: uint8x16_t =
                vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(i0, i1), vorrq_u32(i2, i3)));
            vst1q_u8(dst.add(chunk * 16), vqtbl4q_u8(alphabet, indices));
            chunk += 1;
        }
        (24, 32)
    };
    #[cfg(target_arch = "x86_64")]
    let (mut in_idx, mut out_idx): (usize, usize) = unsafe {
        let m_a: __m128i = _mm_set1_epi32(0x0000_003F);
        let m_b0: __m128i = _mm_set1_epi32(0x0000_0003);
        let m_b1: __m128i = _mm_set1_epi32(0x0000_F000u32 as i32);
        let m_c0: __m128i = _mm_set1_epi32(0x0000_0F00);
        let m_c1: __m128i = _mm_set1_epi32(0x00C0_0000u32 as i32);
        let m_d: __m128i = _mm_set1_epi32(0x003F_0000);
        let v25: __m128i = _mm_set1_epi8(25);
        let v51: __m128i = _mm_set1_epi8(51);
        let v62: __m128i = _mm_set1_epi8(62);
        let v63: __m128i = _mm_set1_epi8(63);
        let off_base: __m128i = _mm_set1_epi8(65);
        let off_lo: __m128i = _mm_set1_epi8(6);
        let off_dig: __m128i = _mm_set1_epi8(-75);
        let off_dash: __m128i = _mm_set1_epi8(-13);
        let off_under: __m128i = _mm_set1_epi8(36);
        let src: *const u8 = tag.as_ptr();
        let mut chunk: usize = 0;
        while chunk < 2 {
            let p: *const u8 = src.add(chunk * 12);
            let w0: i32 = read_unaligned(p.cast::<i32>());
            let w1: i32 = read_unaligned(p.add(3).cast::<i32>());
            let w2: i32 = read_unaligned(p.add(6).cast::<i32>());
            let w3: i32 = read_unaligned(p.add(9).cast::<i32>());
            let v: __m128i = _mm_set_epi32(w3, w2, w1, w0);
            let va: __m128i = _mm_and_si128(_mm_srli_epi32::<2>(v), m_a);
            let vb: __m128i = _mm_or_si128(
                _mm_slli_epi32::<12>(_mm_and_si128(v, m_b0)),
                _mm_srli_epi32::<4>(_mm_and_si128(v, m_b1)),
            );
            let vc: __m128i = _mm_or_si128(
                _mm_slli_epi32::<10>(_mm_and_si128(v, m_c0)),
                _mm_srli_epi32::<6>(_mm_and_si128(v, m_c1)),
            );
            let vd: __m128i = _mm_slli_epi32::<8>(_mm_and_si128(v, m_d));
            let idx: __m128i = _mm_or_si128(_mm_or_si128(va, vb), _mm_or_si128(vc, vd));
            let mut ascii: __m128i = _mm_add_epi8(idx, off_base);
            ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v25), off_lo));
            ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v51), off_dig));
            ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v62), off_dash));
            ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v63), off_under));
            _mm_storeu_si128(dst.add(chunk * 16).cast::<__m128i>(), ascii);
            chunk += 1;
        }
        (24, 32)
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    let (mut in_idx, mut out_idx): (usize, usize) = (0, 0);
    while in_idx < 30 {
        let b0: u32 = u32::from(tag[in_idx]);
        let b1: u32 = u32::from(tag[in_idx + 1]);
        let b2: u32 = u32::from(tag[in_idx + 2]);
        let triple: u32 = (b0 << 16) | ((b1 << 8) | b2);
        out[out_idx].write(BASE64URL_ALPHABET[((triple >> 18) & 0x3f) as usize]);
        out[out_idx + 1].write(BASE64URL_ALPHABET[((triple >> 12) & 0x3f) as usize]);
        out[out_idx + 2].write(BASE64URL_ALPHABET[((triple >> 6) & 0x3f) as usize]);
        out[out_idx + 3].write(BASE64URL_ALPHABET[(triple & 0x3f) as usize]);
        in_idx += 3;
        out_idx += 4;
    }
    let rem0: u32 = u32::from(tag[30]);
    let rem1: u32 = u32::from(tag[31]);
    let pair: u32 = (rem0 << 16) | (rem1 << 8);
    out[40].write(BASE64URL_ALPHABET[((pair >> 18) & 0x3f) as usize]);
    out[41].write(BASE64URL_ALPHABET[((pair >> 12) & 0x3f) as usize]);
    out[42].write(BASE64URL_ALPHABET[((pair >> 6) & 0x3f) as usize]);
    // SAFETY: All 43 bytes were written with ASCII bytes from `BASE64URL_ALPHABET`.
    unsafe { from_utf8_unchecked(slice::from_raw_parts(dst.cast_const(), HMAC_B64URL_LEN)) }
}

/// Compares two byte slices in constant time with respect to their contents.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff both slices have identical length and identical bytes.
#[inline(always)]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let lp: *const u8 = left.as_ptr();
        let rp: *const u8 = right.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let va: uint8x16_t = vld1q_u8(lp.add(idx));
                let vb: uint8x16_t = vld1q_u8(rp.add(idx));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
                idx += 16;
            }
            let tail: usize = len - 16;
            let va: uint8x16_t = vld1q_u8(lp.add(tail));
            let vb: uint8x16_t = vld1q_u8(rp.add(tail));
            acc = vorrq_u8(acc, veorq_u8(va, vb));
            return vmaxvq_u8(acc) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let lp: *const u8 = left.as_ptr();
        let rp: *const u8 = right.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every 16-byte load stays within `0..len`.
        unsafe {
            let mut acc: __m128i = _mm_set1_epi8(0);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let va: __m128i = _mm_loadu_si128(lp.add(idx).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(rp.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                idx += 16;
            }
            let tail: usize = len - 16;
            let va: __m128i = _mm_loadu_si128(lp.add(tail).cast::<__m128i>());
            let vb: __m128i = _mm_loadu_si128(rp.add(tail).cast::<__m128i>());
            acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
            return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_set1_epi8(0))) == 0xFFFF;
        }
    }
    let (l_chunks, l_rem): (&[[u8; 8]], &[u8]) = left.as_chunks::<8>();
    let (r_chunks, r_rem): (&[[u8; 8]], &[u8]) = right.as_chunks::<8>();
    let mut diff64: u64 = 0;
    for (lc, rc) in l_chunks.iter().zip(r_chunks.iter()) {
        diff64 |= u64::from_ne_bytes(*lc) ^ u64::from_ne_bytes(*rc);
    }
    let mut diff8: u8 = 0;
    for (&lb, &rb) in l_rem.iter().zip(r_rem.iter()) {
        diff8 |= lb ^ rb;
    }
    diff64 == 0 && diff8 == 0
}

/// Returns the current Unix epoch timestamp in seconds using a process-wide monotonic anchor.
///
/// # Returns
///
/// - `u64` - Current Unix epoch seconds.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &SignedCookiesClockAnchor = CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d: Duration| d.as_secs());
        SignedCookiesClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs())
}

/// Returns the current thread's telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Formats a `u64` into ASCII decimal bytes inside a 20-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `u64` - Non-negative integer to format.
/// - `&mut [u8; 20]` - Stack scratch buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string backed by `buf`.
#[inline(always)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut [u8; 20]) -> &str {
    let mut pos: usize = 20;
    if value == 0 {
        pos -= 1;
        buf[pos] = BYTE_ASCII_ZERO;
    } else {
        while value > 0 {
            pos -= 1;
            buf[pos] = BYTE_ASCII_ZERO + (value % 10) as u8;
            value /= 10;
        }
    }
    // SAFETY: Every byte written in `pos..20` is an ASCII decimal digit (`'0'..='9'`).
    unsafe { from_utf8_unchecked(&buf[pos..]) }
}

/// Parses a non-empty strict ASCII decimal `u64` without overflow.
///
/// # Arguments
///
/// - `&[u8]` - ASCII decimal byte slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed integer, or `None` on empty input, non-digit, or overflow.
#[inline(always)]
pub(crate) fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &byte in bytes {
        let digit: u8 = byte.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Finds the first `;` or `=` byte inside `bytes` using 16-byte NEON/SSE2 (+ 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Raw RFC 6265 `Cookie` header slice.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Offset and matched delimiter (`b';'` or `b'='`), or `None`.
#[inline(always)]
pub(crate) fn find_semi_or_eq(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(b';');
            let veq: uint8x16_t = vdupq_n_u8(b'=');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vsemi), vceqq_u8(chunk, veq));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    return Some((pos, bytes[pos]));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: __m128i = _mm_set1_epi8(b';' as i8);
            let veq: __m128i = _mm_set1_epi8(b'=' as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, veq));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    let pos: usize = idx + (mask.trailing_zeros() as usize);
                    return Some((pos, bytes[pos]));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let semi_rep: u64 = u64::from_ne_bytes([b';'; 8]);
        let eq_rep: u64 = u64::from_ne_bytes([b'='; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let x_s: u64 = word ^ semi_rep;
            let x_e: u64 = word ^ eq_rep;
            let hit: u64 = (x_s.wrapping_sub(SWAR_LO_ONES) & !x_s & SWAR_HI_BITS)
                | (x_e.wrapping_sub(SWAR_LO_ONES) & !x_e & SWAR_HI_BITS);
            if hit != 0 {
                let pos: usize = idx + ((hit.trailing_zeros() as usize) >> 3);
                return Some((pos, bytes[pos]));
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == BYTE_SEMICOLON || byte == BYTE_EQUAL {
            return Some((idx, byte));
        }
        idx += 1;
    }
    None
}

/// Finds the first `;` byte inside `bytes` using 16-byte NEON/SSE2 (+ 8-byte SWAR fallback).
///
/// # Arguments
///
/// - `&[u8]` - Raw RFC 6265 `Cookie` or `Set-Cookie` slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first `;`, or `None`.
#[inline(always)]
pub(crate) fn find_semicolon(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(b';');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vsemi);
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
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: __m128i = _mm_set1_epi8(b';' as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsemi));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let semi_rep: u64 = u64::from_ne_bytes([b';'; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let x_s: u64 = word ^ semi_rep;
            let hit: u64 = x_s.wrapping_sub(SWAR_LO_ONES) & !x_s & SWAR_HI_BITS;
            if hit != 0 {
                return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == BYTE_SEMICOLON {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Validates an RFC 6265 cookie name using 16-byte NEON/SSE2 fast path plus 256-byte LUT fallback.
///
/// # Arguments
///
/// - `&str` - Candidate cookie name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid RFC 6265 token character.
#[inline(always)]
pub(crate) fn is_valid_cookie_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let hi_lut: uint8x16_t = vld1q_u8(COOKIE_NAME_HI_LUT_NEON.as_ptr());
            let lo_lut: uint8x16_t = vld1q_u8(COOKIE_NAME_LO_LUT_NEON.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            while pos + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(pos));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                pos += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz)),
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz)),
                    ),
                    _mm_or_si128(
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9)),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder)),
                    ),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        if !COOKIE_NAME_LUT[usize::from(bytes[pos])] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates an RFC 6265 cookie value using 16-byte NEON/SSE2 fast path plus 256-byte LUT fallback.
///
/// # Arguments
///
/// - `&str` - Candidate cookie value.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid RFC 6265 cookie-octet.
#[inline(always)]
pub(crate) fn is_valid_cookie_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let hi_lut: uint8x16_t = vld1q_u8(COOKIE_VAL_HI_LUT_NEON.as_ptr());
            let lo_lut: uint8x16_t = vld1q_u8(COOKIE_VAL_LO_LUT_NEON.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            while pos + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(pos));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                pos += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7f);
            let vquote: __m128i = _mm_set1_epi8(b'"' as i8);
            let vcomma: __m128i = _mm_set1_epi8(b',' as i8);
            let vsemi: __m128i = _mm_set1_epi8(b';' as i8);
            let vbslash: __m128i = _mm_set1_epi8(b'\\' as i8);
            while pos + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let in_range: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vspace), _mm_cmplt_epi8(chunk, vdel));
                let bad_sep: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcomma)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vbslash)),
                );
                let ok: __m128i = _mm_andnot_si128(bad_sep, in_range);
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                pos += 16;
            }
            let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let in_range: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, vspace), _mm_cmplt_epi8(chunk, vdel));
            let bad_sep: __m128i = _mm_or_si128(
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcomma)),
                _mm_or_si128(_mm_cmpeq_epi8(chunk, vsemi), _mm_cmpeq_epi8(chunk, vbslash)),
            );
            let ok: __m128i = _mm_andnot_si128(bad_sep, in_range);
            return _mm_movemask_epi8(ok) == 0xFFFF;
        }
    }
    while pos < len {
        if !COOKIE_VALUE_LUT[usize::from(bytes[pos])] {
            return false;
        }
        pos += 1;
    }
    true
}

/// Validates a signing key identifier (`kid`) against `[A-Za-z0-9_-]` and `1..=MAX_KEY_ID_LEN`.
///
/// # Arguments
///
/// - `&str` - Candidate key identifier.
///
/// # Returns
///
/// - `bool` - `true` when `kid` is valid.
#[inline(always)]
pub(crate) fn is_valid_kid(kid: &str) -> bool {
    let bytes: &[u8] = kid.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_KEY_ID_LEN
        && bytes.iter().all(|b: &u8| KID_CHAR_LUT[usize::from(*b)])
}

/// Checks whether `path` matches a segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&str` - Normalized path prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH_STR {
        return true;
    }
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// Normalizes a configured path prefix by stripping trailing slashes except on `"/"`.
///
/// # Arguments
///
/// - `&str` - Configured path prefix.
///
/// # Returns
///
/// - `Result<String, SignedCookiesError>` - Normalized prefix or `InvalidPath`.
pub(crate) fn normalize_route_prefix(raw: &str) -> Result<String, SignedCookiesError> {
    if !raw.starts_with('/') {
        return Err(SignedCookiesError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH_STR.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Parses a `v1.<kid>.<ts>.<value>.<sig>` signed cookie envelope into its components without allocating.
///
/// # Arguments
///
/// - `&str` - Raw signed cookie value.
///
/// # Returns
///
/// - `Option<(&str, &str, u64, &str, &str)>` - `(kid, ts_str, ts_u64, plain_value, sig_b64url)`, or `None` if malformed.
#[inline]
pub(crate) fn parse_signed_envelope(raw: &str) -> Option<(&str, &str, u64, &str, &str)> {
    let rest: &str = raw.strip_prefix(ENVELOPE_V1_DOT)?;
    let (kid, after_kid): (&str, &str) = rest.split_once('.')?;
    if !is_valid_kid(kid) {
        return None;
    }
    let (ts_str, after_ts): (&str, &str) = after_kid.split_once('.')?;
    let ts_u64: u64 = parse_u64_strict(ts_str.as_bytes())?;
    let (plain_value, sig_b64url): (&str, &str) = after_ts.rsplit_once('.')?;
    if sig_b64url.len() != HMAC_B64URL_LEN {
        return None;
    }
    Some((kid, ts_str, ts_u64, plain_value, sig_b64url))
}

/// Hardens RFC 6265bis `__Host-` and `__Secure-` attributes on a `Set-Cookie` tail without allocating when already compliant.
///
/// # Arguments
///
/// - `&str` - Cookie name.
/// - `&'a str` - Raw attribute tail (everything starting at the first `;`, or `""`).
///
/// # Returns
///
/// - `Cow<'a, str>` - Borrowed tail when already compliant, or hardened attribute tail.
pub(crate) fn harden_prefix_attrs<'a>(name: &str, attrs_tail: &'a str) -> Cow<'a, str> {
    let is_host: bool = name.starts_with(COOKIE_PREFIX_HOST);
    let is_secure: bool = is_host || name.starts_with(COOKIE_PREFIX_SECURE);
    if !is_secure {
        return Cow::Borrowed(attrs_tail);
    }
    let mut has_secure: bool = false;
    let mut has_root_path: bool = false;
    let mut needs_rewrite: bool = false;
    for segment in attrs_tail.split(';') {
        let trimmed: &str = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((attr_key, attr_val)) = trimmed.split_once('=') {
            let key_trimmed: &str = attr_key.trim();
            let val_trimmed: &str = attr_val.trim();
            if is_host && key_trimmed.eq_ignore_ascii_case(ATTR_DOMAIN_LOWER) {
                needs_rewrite = true;
            } else if key_trimmed.eq_ignore_ascii_case(ATTR_PATH_LOWER) {
                if val_trimmed == ROOT_PATH_STR {
                    has_root_path = true;
                } else if is_host {
                    needs_rewrite = true;
                }
            }
        } else if trimmed.eq_ignore_ascii_case(ATTR_SECURE_LOWER) {
            has_secure = true;
        }
    }
    if !needs_rewrite && has_secure && (!is_host || has_root_path) {
        return Cow::Borrowed(attrs_tail);
    }
    let mut rebuilt: String = String::with_capacity(attrs_tail.len() + 24);
    for segment in attrs_tail.split(';') {
        let trimmed: &str = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((attr_key, attr_val)) = trimmed.split_once('=') {
            let key_trimmed: &str = attr_key.trim();
            let val_trimmed: &str = attr_val.trim();
            if is_host && key_trimmed.eq_ignore_ascii_case(ATTR_DOMAIN_LOWER) {
                continue;
            }
            if is_host
                && key_trimmed.eq_ignore_ascii_case(ATTR_PATH_LOWER)
                && val_trimmed != ROOT_PATH_STR
            {
                continue;
            }
        }
        rebuilt.push_str(COOKIE_PAIR_SEP);
        rebuilt.push_str(trimmed);
    }
    if !has_secure {
        rebuilt.push_str(ATTR_SECURE_CANONICAL);
    }
    if is_host && !has_root_path {
        rebuilt.push_str(ATTR_PATH_ROOT_CANONICAL);
    }
    Cow::Owned(rebuilt)
}

/// Validates or hardens RFC 6265bis `__Host-` and `__Secure-` prefix invariants on a `Set-Cookie` attribute tail.
///
/// # Arguments
///
/// - `&str` - Cookie name.
/// - `&'a str` - Raw attribute tail (everything starting at the first `;`, or `""`).
/// - `PrefixEnforcement` - Configured enforcement policy.
///
/// # Returns
///
/// - `Result<Cow<'a, str>, SignedCookiesError>` - Borrowed or hardened attribute tail.
pub(crate) fn enforce_prefix_invariants<'a>(
    name: &str,
    attrs_tail: &'a str,
    policy: PrefixEnforcement,
) -> Result<Cow<'a, str>, SignedCookiesError> {
    if policy == PrefixEnforcement::Disabled {
        return Ok(Cow::Borrowed(attrs_tail));
    }
    if policy == PrefixEnforcement::AutoHarden {
        return Ok(harden_prefix_attrs(name, attrs_tail));
    }
    let is_host: bool = name.starts_with(COOKIE_PREFIX_HOST);
    let is_secure: bool = is_host || name.starts_with(COOKIE_PREFIX_SECURE);
    if !is_secure {
        return Ok(Cow::Borrowed(attrs_tail));
    }
    let mut has_secure: bool = false;
    let mut has_domain: bool = false;
    let mut has_root_path: bool = false;
    for segment in attrs_tail.split(';') {
        let trimmed: &str = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((attr_key, attr_val)) = trimmed.split_once('=') {
            let key_trimmed: &str = attr_key.trim();
            let val_trimmed: &str = attr_val.trim();
            if key_trimmed.eq_ignore_ascii_case(ATTR_DOMAIN_LOWER) {
                has_domain = true;
            } else if key_trimmed.eq_ignore_ascii_case(ATTR_PATH_LOWER)
                && val_trimmed == ROOT_PATH_STR
            {
                has_root_path = true;
            }
        } else if trimmed.eq_ignore_ascii_case(ATTR_SECURE_LOWER) {
            has_secure = true;
        }
    }
    if !has_secure || (is_host && (has_domain || !has_root_path)) {
        return Err(SignedCookiesError::PrefixInvariantViolation(
            name.to_owned(),
        ));
    }
    Ok(Cow::Borrowed(attrs_tail))
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - String byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Inserts or replaces a single lowercase request header value in place avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Target request headers map.
/// - `&str` - Lowercase header name.
/// - `String` - New header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_in_place(
    headers: &mut RequestHeaders,
    header_name: &str,
    value: String,
) {
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == header_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(header_name)
    };
    if let Some(vals) = existing {
        vals.truncate(1);
        if let Some(first) = vals.front_mut() {
            *first = value;
        } else {
            vals.push_back(value);
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value);
    let _: Option<VecDeque<String>> = headers.insert(header_name.to_owned(), deque);
}

/// Borrows the values queue for lowercase `header_name`, avoiding SipHash on compact header maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers map.
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Matching values queue if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_request_header_values<'a>(
    headers: &'a RequestHeaders,
    header_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        for (k, v) in headers.iter() {
            if k.as_str() == header_name {
                return Some(v);
            }
        }
        return None;
    }
    headers.get(header_name)
}

/// Borrows the [`SignedCookiesReport`] from `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&SignedCookiesReport>` - Borrowed verification report if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_report_ref(ctx: &Context) -> Option<&SignedCookiesReport> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_REPORT_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(ATTR_REPORT_MAP_KEY)?
    };
    slot.downcast_ref::<SignedCookiesReport>()
}

/// Stores `report` in `ctx` reusing existing keep-alive attribute slot storage and avoiding `format!`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `SignedCookiesReport` - Newly computed verification report.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_report_reusing_slot(ctx: &mut Context, report: SignedCookiesReport) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_REPORT_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_REPORT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SignedCookiesReport>()
        {
            *existing = report;
            return;
        }
        *slot = Arc::new(report);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_REPORT_MAP_KEY.to_owned(), Arc::new(report));
}
