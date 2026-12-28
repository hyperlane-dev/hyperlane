use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..CSRF_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[inline(always)]
pub(crate) fn current_csrf_stripe() -> usize {
    CSRF_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Converts eight SHA-256 state words into a 32-byte big-endian digest array.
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

/// Completes a SHA-256 digest starting from an existing midstate after `prefix_bytes`.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting SHA-256 state words.
/// - `&[u8]` - Remaining message bytes to absorb.
/// - `u64` - Number of bytes already compressed into `state`.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[inline]
pub(crate) fn sha256_finalize_from_state(
    mut state: [u32; 8],
    data: &[u8],
    prefix_bytes: u64,
) -> [u8; 32] {
    let bit_len: u64 = prefix_bytes.wrapping_add(data.len() as u64).wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut block: [u8; 64] = [0u8; 64];
    block[..rem].copy_from_slice(rem_slice);
    block[rem] = 0x80;
    if rem < 56 {
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &block);
    } else {
        sha256_compress(&mut state, &block);
        let mut last_block: [u8; 64] = [0u8; 64];
        last_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &last_block);
    }
    sha256_state_to_bytes(&state)
}

/// Finalizes a SHA-256 digest over a fixed 32-byte inner digest starting from an existing midstate.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting outer SHA-256 state words.
/// - `&[u8; 32]` - 32-byte inner digest to absorb.
/// - `u64` - Number of bytes already compressed into `state`.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit SHA-256 digest.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
#[inline(always)]
pub(crate) fn sha256_finalize_32(
    mut state: [u32; 8],
    digest: &[u8; 32],
    prefix_bytes: u64,
) -> [u8; 32] {
    let bit_len: u64 = prefix_bytes.wrapping_add(32).wrapping_mul(8);
    let mut block: [u8; 64] = [0u8; 64];
    block[..32].copy_from_slice(digest);
    block[32] = 0x80;
    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
    sha256_compress(&mut state, &block);
    sha256_state_to_bytes(&state)
}

/// Compresses 16 pre-loaded message words into NEON state registers using ARMv8 `sha2` instructions.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running hash state `[H0, H1, H2, H3]`.
/// - `&mut uint32x4_t` - Running hash state `[H4, H5, H6, H7]`.
/// - `uint32x4_t` - Message words `w[0..4]`.
/// - `uint32x4_t` - Message words `w[4..8]`.
/// - `uint32x4_t` - Message words `w[8..12]`.
/// - `uint32x4_t` - Message words `w[12..16]`.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline]
pub(crate) unsafe fn sha256_compress_regs_aarch64(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    mut m0: uint32x4_t,
    mut m1: uint32x4_t,
    mut m2: uint32x4_t,
    mut m3: uint32x4_t,
) {
    unsafe {
        let abcd0: uint32x4_t = *abcd;
        let efgh0: uint32x4_t = *efgh;
        let mut a: uint32x4_t = abcd0;
        let mut e: uint32x4_t = efgh0;
        let k: *const u32 = SHA256_K.as_ptr();
        let mut r: usize = 0;
        while r < 48 {
            let t0: uint32x4_t = vaddq_u32(m0, vld1q_u32(k.add(r)));
            let prev0: uint32x4_t = a;
            a = vsha256hq_u32(a, e, t0);
            e = vsha256h2q_u32(e, prev0, t0);
            m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
            let t1: uint32x4_t = vaddq_u32(m1, vld1q_u32(k.add(r + 4)));
            let prev1: uint32x4_t = a;
            a = vsha256hq_u32(a, e, t1);
            e = vsha256h2q_u32(e, prev1, t1);
            m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
            let t2: uint32x4_t = vaddq_u32(m2, vld1q_u32(k.add(r + 8)));
            let prev2: uint32x4_t = a;
            a = vsha256hq_u32(a, e, t2);
            e = vsha256h2q_u32(e, prev2, t2);
            m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
            let t3: uint32x4_t = vaddq_u32(m3, vld1q_u32(k.add(r + 12)));
            let prev3: uint32x4_t = a;
            a = vsha256hq_u32(a, e, t3);
            e = vsha256h2q_u32(e, prev3, t3);
            m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
            r += 16;
        }
        let t12: uint32x4_t = vaddq_u32(m0, vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = a;
        a = vsha256hq_u32(a, e, t12);
        e = vsha256h2q_u32(e, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(m1, vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = a;
        a = vsha256hq_u32(a, e, t13);
        e = vsha256h2q_u32(e, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(m2, vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = a;
        a = vsha256hq_u32(a, e, t14);
        e = vsha256h2q_u32(e, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(m3, vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = a;
        a = vsha256hq_u32(a, e, t15);
        e = vsha256h2q_u32(e, prev15, t15);
        *abcd = vaddq_u32(a, abcd0);
        *efgh = vaddq_u32(e, efgh0);
    }
}

/// Processes one 64-byte SHA-256 message block into `state` using ARMv8 `sha2` SIMD instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block array.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline]
pub(crate) fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let mut abcd: uint32x4_t = vld1q_u32(state.as_ptr());
        let mut efgh: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let ptr: *const u8 = block.as_ptr();
        let m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let m2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let m3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));
        sha256_compress_regs_aarch64(&mut abcd, &mut efgh, m0, m1, m2, m3);
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

/// Computes HMAC-SHA256 from precomputed midstates keeping inner and outer digests in ARMv8 NEON registers.
///
/// # Arguments
///
/// - `&HmacSha256Key` - Precomputed ipad and opad states.
/// - `&[u8]` - Message payload bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline]
pub(crate) fn hmac_sha256_with_key_aarch64(pre: &HmacSha256Key, data: &[u8]) -> [u8; 32] {
    unsafe {
        let mut inner_abcd: uint32x4_t = vld1q_u32(pre.ipad_state.as_ptr());
        let mut inner_efgh: uint32x4_t = vld1q_u32(pre.ipad_state.as_ptr().add(4));
        let bit_len: u64 = 64u64.wrapping_add(data.len() as u64).wrapping_mul(8);
        let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
        for block in blocks {
            let ptr: *const u8 = block.as_ptr();
            sha256_compress_regs_aarch64(
                &mut inner_abcd,
                &mut inner_efgh,
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48)))),
            );
        }
        let rem: usize = rem_slice.len();
        let mut tail: [u8; 64] = [0u8; 64];
        tail[..rem].copy_from_slice(rem_slice);
        tail[rem] = 0x80;
        if rem < 56 {
            tail[56..64].copy_from_slice(&bit_len.to_be_bytes());
            let tp: *const u8 = tail.as_ptr();
            sha256_compress_regs_aarch64(
                &mut inner_abcd,
                &mut inner_efgh,
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(16)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(32)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(48)))),
            );
        } else {
            let tp: *const u8 = tail.as_ptr();
            sha256_compress_regs_aarch64(
                &mut inner_abcd,
                &mut inner_efgh,
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(16)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(32)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp.add(48)))),
            );
            let mut tail2: [u8; 64] = [0u8; 64];
            tail2[56..64].copy_from_slice(&bit_len.to_be_bytes());
            let tp2: *const u8 = tail2.as_ptr();
            sha256_compress_regs_aarch64(
                &mut inner_abcd,
                &mut inner_efgh,
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp2))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp2.add(16)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp2.add(32)))),
                vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(tp2.add(48)))),
            );
        }
        let mut outer_abcd: uint32x4_t = vld1q_u32(pre.opad_state.as_ptr());
        let mut outer_efgh: uint32x4_t = vld1q_u32(pre.opad_state.as_ptr().add(4));
        let pad_m2: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M2.as_ptr());
        let pad_m3: uint32x4_t = vld1q_u32(HMAC_OUTER_PAD_M3.as_ptr());
        sha256_compress_regs_aarch64(
            &mut outer_abcd,
            &mut outer_efgh,
            inner_abcd,
            inner_efgh,
            pad_m2,
            pad_m3,
        );
        let mut out: [u8; 32] = [0u8; 32];
        vst1q_u8(
            out.as_mut_ptr(),
            vrev32q_u8(vreinterpretq_u8_u32(outer_abcd)),
        );
        vst1q_u8(
            out.as_mut_ptr().add(16),
            vrev32q_u8(vreinterpretq_u8_u32(outer_efgh)),
        );
        out
    }
}

/// Executes a single register-rotating scalar SHA-256 compression round.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Eight working state words `[a, b, c, d, e, f, g, h]` indexed cyclically by `base`.
/// - `usize` - Rotation offset in `0..8`.
/// - `u32` - Pre-summed round constant plus schedule word (`K[i].wrapping_add(W[i])`).
#[inline(always)]
fn sha256_round_at(s: &mut [u32; 8], base: usize, kw: u32) {
    let a: u32 = s[base & 7];
    let b: u32 = s[(base + 1) & 7];
    let c: u32 = s[(base + 2) & 7];
    let d: u32 = s[(base + 3) & 7];
    let e: u32 = s[(base + 4) & 7];
    let f: u32 = s[(base + 5) & 7];
    let g: u32 = s[(base + 6) & 7];
    let h: u32 = s[(base + 7) & 7];
    let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
    let ch: u32 = (e & f) ^ ((!e) & g);
    let temp1: u32 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(kw);
    let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
    let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
    s[(base + 3) & 7] = d.wrapping_add(temp1);
    s[(base + 7) & 7] = temp1.wrapping_add(s0.wrapping_add(maj));
}

/// Processes one 64-byte SHA-256 message block into `state` using an unrolled scalar fallback.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block array.
pub(crate) fn sha256_compress_scalar(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w: [u32; 64] = [0u32; 64];
    let (words, _): (&[[u8; 4]], &[u8]) = block.as_chunks::<4>();
    for (slot, word) in w[..16].iter_mut().zip(words.iter()) {
        *slot = u32::from_be_bytes(*word);
    }
    for i in 16..64usize {
        let w15: u32 = w[i - 15];
        let w2: u32 = w[i - 2];
        let s0: u32 = w15.rotate_right(7) ^ w15.rotate_right(18) ^ (w15 >> 3);
        let s1: u32 = w2.rotate_right(17) ^ w2.rotate_right(19) ^ (w2 >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let mut s: [u32; 8] = *state;
    let (k_chunks, _): (&[[u32; 8]], &[u32]) = SHA256_K.as_chunks::<8>();
    let (w_chunks, _): (&[[u32; 8]], &[u32]) = w.as_chunks::<8>();
    for (k, w8) in k_chunks.iter().zip(w_chunks.iter()) {
        sha256_round_at(&mut s, 0, k[0].wrapping_add(w8[0]));
        sha256_round_at(&mut s, 7, k[1].wrapping_add(w8[1]));
        sha256_round_at(&mut s, 6, k[2].wrapping_add(w8[2]));
        sha256_round_at(&mut s, 5, k[3].wrapping_add(w8[3]));
        sha256_round_at(&mut s, 4, k[4].wrapping_add(w8[4]));
        sha256_round_at(&mut s, 3, k[5].wrapping_add(w8[5]));
        sha256_round_at(&mut s, 2, k[6].wrapping_add(w8[6]));
        sha256_round_at(&mut s, 1, k[7].wrapping_add(w8[7]));
    }
    for (dst, &delta) in state.iter_mut().zip(s.iter()) {
        *dst = dst.wrapping_add(delta);
    }
}

/// Processes one 64-byte SHA-256 message block into `state`, dispatching to ARMv8 `sha2` SIMD when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block array.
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

/// Precomputes SHA-256 ipad and opad midstates for `key`.
///
/// # Arguments
///
/// - `&[u8]` - Secret HMAC key bytes.
///
/// # Returns
///
/// - `HmacSha256Key` - Precomputed inner and outer SHA-256 states.
#[inline]
pub(crate) fn precompute_hmac_sha256_key(key: &[u8]) -> HmacSha256Key {
    let mut pad: [u8; 64] = [0x36u8; 64];
    if key.len() > 64 {
        let hashed: [u8; 32] = CsrfPlugin::sha256(key);
        for (slot, &byte) in pad[..32].iter_mut().zip(hashed.iter()) {
            *slot ^= byte;
        }
    } else {
        for (slot, &byte) in pad[..key.len()].iter_mut().zip(key.iter()) {
            *slot ^= byte;
        }
    }
    let mut ipad_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut ipad_state, &pad);
    for slot in &mut pad {
        *slot ^= 0x6a;
    }
    let mut opad_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut opad_state, &pad);
    HmacSha256Key {
        ipad_state,
        opad_state,
    }
}

/// Computes the RFC 4231 HMAC-SHA256 tag of `data` using a precomputed [`HmacSha256Key`] without heap allocation.
///
/// # Arguments
///
/// - `&HmacSha256Key` - Precomputed ipad and opad states.
/// - `&[u8]` - Message payload bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
#[inline]
pub(crate) fn hmac_sha256_with_key(pre: &HmacSha256Key, data: &[u8]) -> [u8; 32] {
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        hmac_sha256_with_key_aarch64(pre, data)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        let inner_hash: [u8; 32] = sha256_finalize_from_state(pre.ipad_state, data, 64);
        sha256_finalize_32(pre.opad_state, &inner_hash, 64)
    }
}

/// Encodes a 32-byte digest into a 64-byte stack ASCII lowercase hexadecimal array using NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8; 32]` - 256-bit digest.
///
/// # Returns
///
/// - `[u8; 64]` - Lowercase ASCII hexadecimal bytes.
#[inline(always)]
pub(crate) fn encode_hex_32_stack(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out: MaybeUninit<[u8; 64]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let lut: uint8x16_t = vld1q_u8(HEX_DIGITS_LOWER.as_ptr());
        let v0f: uint8x16_t = vdupq_n_u8(0x0F);
        let src: *const u8 = bytes.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let v0: uint8x16_t = vld1q_u8(src);
        let hi0: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v0));
        let lo0: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v0, v0f));
        vst1q_u8(dst, vzip1q_u8(hi0, lo0));
        vst1q_u8(dst.add(16), vzip2q_u8(hi0, lo0));
        let v1: uint8x16_t = vld1q_u8(src.add(16));
        let hi1: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v1));
        let lo1: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v1, v0f));
        vst1q_u8(dst.add(32), vzip1q_u8(hi1, lo1));
        vst1q_u8(dst.add(48), vzip2q_u8(hi1, lo1));
        out.assume_init()
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let src: *const u8 = bytes.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let v0f: __m128i = _mm_set1_epi8(0x0F);
        let v9: __m128i = _mm_set1_epi8(9);
        let v0: __m128i = _mm_set1_epi8(BYTE_ASCII_ZERO as i8);
        let vdiff: __m128i = _mm_set1_epi8((BYTE_ASCII_LOWER_A - BYTE_ASCII_ZERO - 10) as i8);
        let mut i: usize = 0;
        while i < 4 {
            let raw: __m128i = _mm_loadl_epi64(src.add(i * 8).cast::<__m128i>());
            let hi: __m128i = _mm_and_si128(_mm_srli_epi16(raw, 4), v0f);
            let lo: __m128i = _mm_and_si128(raw, v0f);
            let nibs: __m128i = _mm_unpacklo_epi8(hi, lo);
            let gt9: __m128i = _mm_cmpgt_epi8(nibs, v9);
            let ascii: __m128i = _mm_add_epi8(nibs, _mm_add_epi8(v0, _mm_and_si128(gt9, vdiff)));
            _mm_storeu_si128(dst.add(i * 16).cast::<__m128i>(), ascii);
            i += 1;
        }
        out.assume_init()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let dst: *mut [u8; 2] = out.as_mut_ptr().cast::<[u8; 2]>();
        unsafe {
            for (idx, &byte) in bytes.iter().enumerate() {
                dst.add(idx).write(HEX_ENCODE_PAIRS[byte as usize]);
            }
            out.assume_init()
        }
    }
}

/// Decodes 16 ASCII hex characters into `(nibbles, valid_mask)` using ARM64 NEON without a horizontal stall.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 readable ASCII bytes.
///
/// # Returns
///
/// - `(uint8x16_t, uint8x16_t)` - Decoded nibble lanes and per-lane validity mask (`0xFF` valid, `0x00` invalid).
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn decode_hex_16_nibbles_neon_raw(src: *const u8) -> (uint8x16_t, uint8x16_t) {
    unsafe {
        let v: uint8x16_t = vld1q_u8(src);
        let d: uint8x16_t = vsubq_u8(v, vdupq_n_u8(BYTE_ASCII_ZERO));
        let is_digit: uint8x16_t = vcleq_u8(d, vdupq_n_u8(9));
        let lower: uint8x16_t = vorrq_u8(v, vdupq_n_u8(ASCII_CASE_BIT));
        let a: uint8x16_t = vsubq_u8(lower, vdupq_n_u8(BYTE_ASCII_LOWER_A));
        let is_alpha: uint8x16_t = vcleq_u8(a, vdupq_n_u8(5));
        let ok: uint8x16_t = vorrq_u8(is_digit, is_alpha);
        let nibbles: uint8x16_t = vbslq_u8(is_digit, d, vaddq_u8(a, vdupq_n_u8(10)));
        (nibbles, ok)
    }
}

/// Decodes 128 ASCII hex bytes (`<64-hex-mask><64-hex-masked-mac>`) and XORs them in NEON registers with 1 horizontal check.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 128 readable ASCII bytes.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Unmasked 32-byte MAC, or `None` if any byte is non-hex.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) unsafe fn decode_hex_64_pair_xor_neon(src: *const u8) -> Option<[u8; 32]> {
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    unsafe {
        let (m0, ok0): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src);
        let (m1, ok1): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(16));
        let (m2, ok2): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(32));
        let (m3, ok3): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(48));
        let (x0, ok4): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(64));
        let (x1, ok5): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(80));
        let (x2, ok6): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(96));
        let (x3, ok7): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(112));
        let ok_all: uint8x16_t = vandq_u8(
            vandq_u8(vandq_u8(ok0, ok1), vandq_u8(ok2, ok3)),
            vandq_u8(vandq_u8(ok4, ok5), vandq_u8(ok6, ok7)),
        );
        if vminvq_u8(ok_all) == 0 {
            return None;
        }
        let d0: uint8x16_t = veorq_u8(m0, x0);
        let d1: uint8x16_t = veorq_u8(m1, x1);
        let d2: uint8x16_t = veorq_u8(m2, x2);
        let d3: uint8x16_t = veorq_u8(m3, x3);
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let hi0: uint8x16_t = vuzp1q_u8(d0, d1);
        let lo0: uint8x16_t = vuzp2q_u8(d0, d1);
        vst1q_u8(dst, vorrq_u8(vshlq_n_u8::<4>(hi0), lo0));
        let hi1: uint8x16_t = vuzp1q_u8(d2, d3);
        let lo1: uint8x16_t = vuzp2q_u8(d2, d3);
        vst1q_u8(dst.add(16), vorrq_u8(vshlq_n_u8::<4>(hi1), lo1));
        Some(out.assume_init())
    }
}

/// Decodes exactly 64 ASCII hexadecimal bytes into a 32-byte stack array using SIMD or branchless LUT.
///
/// # Arguments
///
/// - `&[u8]` - 64-byte hexadecimal ASCII slice.
///
/// # Returns
///
/// - `Option<[u8; 32]>` - Decoded 32-byte array, or `None` when malformed.
#[inline]
pub(crate) fn decode_hex_32_stack(hex: &[u8]) -> Option<[u8; 32]> {
    if hex.len() != UNMASKED_MAC_HEX_LEN {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
        unsafe {
            let src: *const u8 = hex.as_ptr();
            let (n0, ok0): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src);
            let (n1, ok1): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(16));
            let (n2, ok2): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(32));
            let (n3, ok3): (uint8x16_t, uint8x16_t) = decode_hex_16_nibbles_neon_raw(src.add(48));
            let ok_all: uint8x16_t = vandq_u8(vandq_u8(ok0, ok1), vandq_u8(ok2, ok3));
            if vminvq_u8(ok_all) == 0 {
                return None;
            }
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            let hi0: uint8x16_t = vuzp1q_u8(n0, n1);
            let lo0: uint8x16_t = vuzp2q_u8(n0, n1);
            vst1q_u8(dst, vorrq_u8(vshlq_n_u8::<4>(hi0), lo0));
            let hi1: uint8x16_t = vuzp1q_u8(n2, n3);
            let lo1: uint8x16_t = vuzp2q_u8(n2, n3);
            vst1q_u8(dst.add(16), vorrq_u8(vshlq_n_u8::<4>(hi1), lo1));
            Some(out.assume_init())
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut out: [u8; 32] = [0u8; 32];
        let mut invalid: u8 = 0;
        for i in 0..32usize {
            let hi: u8 = HEX_DECODE_LUT[hex[i * 2] as usize];
            let lo: u8 = HEX_DECODE_LUT[hex[i * 2 + 1] as usize];
            invalid |= hi | lo;
            out[i] = (hi << 4) | lo;
        }
        if (invalid & HEX_DECODE_INVALID) != 0 {
            return None;
        }
        Some(out)
    }
}

/// XORs two 32-byte arrays using 4 64-bit word operations.
///
/// # Arguments
///
/// - `&[u8; 32]` - First 32-byte block.
/// - `&[u8; 32]` - Second 32-byte block.
///
/// # Returns
///
/// - `[u8; 32]` - Bytewise XOR result.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn xor_32(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out: [u8; 32] = [0u8; 32];
    let (a_chunks, _): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
    let (b_chunks, _): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
    let (o_chunks, _): (&mut [[u8; 8]], &mut [u8]) = out.as_chunks_mut::<8>();
    for ((ac, bc), oc) in a_chunks
        .iter()
        .zip(b_chunks.iter())
        .zip(o_chunks.iter_mut())
    {
        *oc = (u64::from_ne_bytes(*ac) ^ u64::from_ne_bytes(*bc)).to_ne_bytes();
    }
    out
}

/// Reports whether `bytes` contains any ASCII control byte (`<= 0x1F` or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate cookie value byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(0x20);
            let vdel: uint8x16_t = vdupq_n_u8(0x7F);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad_tail: uint8x16_t = vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad_tail) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vzero: __m128i = _mm_set1_epi8(0);
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7F);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let non_neg: __m128i = _mm_cmpgt_epi8(chunk, _mm_set1_epi8(-1));
                let lt_sp: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(chunk, vspace));
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel)),
                    _mm_cmpeq_epi8(chunk, vzero),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let non_neg: __m128i = _mm_cmpgt_epi8(tail, _mm_set1_epi8(-1));
            let lt_sp: __m128i = _mm_and_si128(non_neg, _mm_cmplt_epi8(tail, vspace));
            let bad_tail: __m128i = _mm_or_si128(
                _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel)),
                _mm_cmpeq_epi8(tail, vzero),
            );
            return _mm_movemask_epi8(bad_tail) != 0;
        }
    }
    bytes.iter().any(|&b: &u8| b <= 0x1F || b == 0x7F)
}

/// Compares two fixed 32-byte MAC blocks in constant time without a loop using 2 128-bit SIMD XORs.
///
/// # Arguments
///
/// - `&[u8; 32]` - First 32-byte MAC block.
/// - `&[u8; 32]` - Second 32-byte MAC block.
///
/// # Returns
///
/// - `bool` - `true` when all 32 bytes match.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let d0: uint8x16_t = veorq_u8(vld1q_u8(a.as_ptr()), vld1q_u8(b.as_ptr()));
        let d1: uint8x16_t = veorq_u8(vld1q_u8(a.as_ptr().add(16)), vld1q_u8(b.as_ptr().add(16)));
        vmaxvq_u8(vorrq_u8(d0, d1)) == 0
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let d0: __m128i = _mm_xor_si128(
            _mm_loadu_si128(a.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(b.as_ptr().cast::<__m128i>()),
        );
        let d1: __m128i = _mm_xor_si128(
            _mm_loadu_si128(a.as_ptr().add(16).cast::<__m128i>()),
            _mm_loadu_si128(b.as_ptr().add(16).cast::<__m128i>()),
        );
        _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d0, d1), _mm_setzero_si128())) == 0xFFFF
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        CsrfPlugin::constant_time_eq(a, b)
    }
}

/// Parses an unmasked or BREACH-masked CSRF token assuming the caller will validate the nonce separator.
///
/// # Arguments
///
/// - `&str` - Candidate CSRF token string.
///
/// # Returns
///
/// - `Option<(&str, [u8; 32])>` - `(nonce_slice, unmasked_mac)` when trailing signature hex is valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_and_unmask_token_unchecked_nonce(token: &str) -> Option<(&str, [u8; 32])> {
    let bytes: &[u8] = token.as_bytes();
    let len: usize = bytes.len();
    if len > UNMASKED_MAC_HEX_LEN + 1 && bytes[len - UNMASKED_MAC_HEX_LEN - 1] == BYTE_DOT {
        let dot_pos: usize = len - UNMASKED_MAC_HEX_LEN - 1;
        let mac: [u8; 32] = decode_hex_32_stack(&bytes[dot_pos + 1..])?;
        return Some((&token[..dot_pos], mac));
    }
    if len > MASKED_MAC_HEX_LEN + 1 && bytes[len - MASKED_MAC_HEX_LEN - 1] == BYTE_DOT {
        let dot_pos: usize = len - MASKED_MAC_HEX_LEN - 1;
        let sig_bytes: &[u8] = &bytes[dot_pos + 1..];
        #[cfg(target_arch = "aarch64")]
        {
            let unmasked: [u8; 32] = unsafe { decode_hex_64_pair_xor_neon(sig_bytes.as_ptr()) }?;
            return Some((&token[..dot_pos], unmasked));
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            let mask: [u8; 32] = decode_hex_32_stack(&sig_bytes[..UNMASKED_MAC_HEX_LEN])?;
            let masked_mac: [u8; 32] = decode_hex_32_stack(&sig_bytes[UNMASKED_MAC_HEX_LEN..])?;
            return Some((&token[..dot_pos], xor_32(&masked_mac, &mask)));
        }
    }
    None
}

/// Parses an unmasked (`<nonce>.<64-hex>`) or BREACH-masked (`<nonce>.<128-hex>`) token on the stack.
///
/// # Arguments
///
/// - `&str` - Candidate CSRF token string.
///
/// # Returns
///
/// - `Option<(&str, [u8; 32])>` - `(nonce, unmasked_mac)` when syntactically valid.
#[inline]
pub(crate) fn parse_and_unmask_token(token: &str) -> Option<(&str, [u8; 32])> {
    let (nonce, mac): (&str, [u8; 32]) = parse_and_unmask_token_unchecked_nonce(token)?;
    let nbytes: &[u8] = nonce.as_bytes();
    if find_byte_simd(nbytes, BYTE_DOT) == nbytes.len() {
        Some((nonce, mac))
    } else {
        None
    }
}

/// Maps an HTTP [`Method`] to its single-bit mask for `O(1)` safe-method classification.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Bit flag (`0` for unknown custom methods).
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Unknown(_) => 0,
    }
}

/// Reports whether `name` is a valid RFC 6265 cookie token via 256-entry LUT.
///
/// # Arguments
///
/// - `&str` - Candidate cookie name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are valid HTTP token characters.
#[inline(always)]
pub(crate) fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b: u8| COOKIE_TOKEN_LUT[b as usize])
}

/// Reports whether `value` contains only RFC 9110 valid HTTP header value bytes.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header value.
///
/// # Returns
///
/// - `bool` - `true` when safe for direct wire emission.
#[inline(always)]
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b: u8| b == BYTE_TAB || (b >= 0x20 && b != 0x7F))
}

/// Extracts the first valid cookie value matching pre-validated `target_name` directly from a raw `Cookie` header.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` request header value.
/// - `&str` - Target cookie name.
/// - `bool` - Precomputed RFC 6265 validity of `target_name`.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed cookie value when found and valid.
#[inline]
pub(crate) fn find_cookie_value<'a>(
    raw_cookie: &'a str,
    target_name: &str,
    target_valid: bool,
) -> Option<&'a str> {
    if !target_valid || raw_cookie.is_empty() {
        return None;
    }
    let bytes: &[u8] = raw_cookie.as_bytes();
    let target: &[u8] = target_name.as_bytes();
    let target_len: usize = target.len();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    let mut saw_non_ascii_boundary: bool = false;
    while pos < len {
        while pos < len && bytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        if bytes[pos] >= 0x80 {
            saw_non_ascii_boundary = true;
        }
        let pair_start: usize = pos;
        let pair_end: usize = pos + find_semicolon_simd(&bytes[pos..]);
        if pair_end - pair_start > target_len
            && &bytes[pair_start..pair_start + target_len] == target
        {
            let mut eq_pos: usize = pair_start + target_len;
            while eq_pos < pair_end && bytes[eq_pos].is_ascii_whitespace() {
                eq_pos += 1;
            }
            if eq_pos < pair_end && bytes[eq_pos] >= 0x80 {
                saw_non_ascii_boundary = true;
            }
            if eq_pos < pair_end && bytes[eq_pos] == BYTE_EQUALS {
                let mut val_start: usize = eq_pos + 1;
                while val_start < pair_end && bytes[val_start].is_ascii_whitespace() {
                    val_start += 1;
                }
                let mut val_end: usize = pair_end;
                while val_end > val_start && bytes[val_end - 1].is_ascii_whitespace() {
                    val_end -= 1;
                }
                if (val_start < val_end && bytes[val_start] >= 0x80)
                    || (val_end > val_start && bytes[val_end - 1] >= 0x80)
                {
                    saw_non_ascii_boundary = true;
                    break;
                }
                let val_bytes: &[u8] = &bytes[val_start..val_end];
                if !has_ctl_byte_simd(val_bytes) {
                    return Some(&raw_cookie[val_start..val_end]);
                }
            }
        }
        pos = if pair_end < len { pair_end + 1 } else { len };
    }
    if !saw_non_ascii_boundary {
        return None;
    }
    for part in raw_cookie.split(COOKIE_PAIR_DELIMITER) {
        let trimmed: &'a str = part.trim();
        if let Some((name, value)) = trimmed.split_once(COOKIE_KV_DELIMITER)
            && name.trim() == target_name
        {
            let value: &'a str = value.trim();
            if !value.bytes().any(|b: u8| b <= 0x1F || b == 0x7F) {
                return Some(value);
            }
        }
    }
    None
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
/// - `usize` - Offset of the first matching byte, or `bytes.len()` when absent.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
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
                return idx + ((nibbles.trailing_zeros() as usize) >> 2);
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
                return idx + (mask.trailing_zeros() as usize);
            }
            idx += 16;
        }
    }
    while idx < len && bytes[idx] != needle {
        idx += 1;
    }
    idx
}

/// Finds the first occurrence of `BYTE_SEMICOLON` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Cookie header byte slice.
///
/// # Returns
///
/// - `usize` - Offset of the first `;`, or `bytes.len()` when absent.
#[inline(always)]
pub(crate) fn find_semicolon_simd(bytes: &[u8]) -> usize {
    find_byte_simd(bytes, BYTE_SEMICOLON)
}

/// Reports whether `bytes` contains any ASCII uppercase byte (`A..=Z`) using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII/UTF-8 byte slice.
///
/// # Returns
///
/// - `bool` - `true` when at least one byte is in `b'A'..=b'Z'`.
#[inline(always)]
pub(crate) fn has_ascii_uppercase_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let va: uint8x16_t = vdupq_n_u8(BYTE_ASCII_UPPER_A);
        let vz: uint8x16_t = vdupq_n_u8(BYTE_ASCII_UPPER_Z);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
            if vmaxvq_u8(is_upper) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
        let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
            if _mm_movemask_epi8(is_upper) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        if bytes[idx].is_ascii_uppercase() {
            return true;
        }
        idx += 1;
    }
    false
}

/// Lowercases ASCII bytes from `bytes` into `dst` using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Source UTF-8 byte slice.
/// - `*mut u8` - Destination buffer with capacity at least `bytes.len()`.
#[inline(always)]
pub(crate) unsafe fn lowercase_ascii_into_ptr(bytes: &[u8], dst: *mut u8) {
    let len: usize = bytes.len();
    let src: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let va: uint8x16_t = vdupq_n_u8(BYTE_ASCII_UPPER_A);
        let vz: uint8x16_t = vdupq_n_u8(BYTE_ASCII_UPPER_Z);
        let vbit: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(src.add(idx));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
            let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit));
            vst1q_u8(dst.add(idx), lowered);
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
        let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
        let vbit: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(src.add(idx).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
            let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, vbit));
            _mm_storeu_si128(dst.add(idx).cast::<__m128i>(), lowered);
            idx += 16;
        }
    }
    while idx < len {
        unsafe {
            *dst.add(idx) = (*src.add(idx)).to_ascii_lowercase();
        }
        idx += 1;
    }
}

/// Borrows the last value of request header `lower_name` (or falls back to stack lowercasing).
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Header name (expected lowercase for `O(1)` borrowed lookup).
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(
    request: &'a Request,
    lower_name: &str,
) -> Option<&'a str> {
    let headers: &'a RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str().eq_ignore_ascii_case(lower_name) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(values) = headers.get(lower_name) {
        return values.back().map(String::as_str);
    }
    if lower_name.len() <= STACK_HEADER_NAME_LEN
        && lower_name.bytes().any(|b: u8| b.is_ascii_uppercase())
    {
        let mut stack_buf: MaybeUninit<[u8; STACK_HEADER_NAME_LEN]> = MaybeUninit::uninit();
        let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
        let lower: &str = unsafe {
            for (idx, &src) in lower_name.as_bytes().iter().enumerate() {
                dst.add(idx).write(src.to_ascii_lowercase());
            }
            from_utf8_unchecked(from_raw_parts(dst.cast_const(), lower_name.len()))
        };
        return headers
            .get(lower)
            .and_then(|values: &VecDeque<String>| values.back())
            .map(String::as_str);
    }
    None
}

/// Extracts all CSRF-relevant request headers in a single pass on small maps, eliminating repeated hashing.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Pre-lowercased configured CSRF header name.
///
/// # Returns
///
/// - `CsrfRequestHeaders<'a>` - Borrowed CSRF request header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_csrf_request_headers<'a>(
    request: &'a Request,
    token_header_lower: &str,
) -> CsrfRequestHeaders<'a> {
    let headers: &'a RequestHeaders = request.get_headers();
    let mut out: CsrfRequestHeaders<'a> = CsrfRequestHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let token_len: usize = token_header_lower.len();
        for (k, vals) in headers.iter() {
            let name: &str = k.as_str();
            let nlen: usize = name.len();
            let Some(val) = vals.back().map(String::as_str) else {
                continue;
            };
            if nlen == token_len && name == token_header_lower {
                out.token_header = Some(val);
            } else {
                match nlen {
                    4 if name == HOST => out.host = Some(val),
                    6 if name == ORIGIN => {
                        let trimmed: &str = val.trim();
                        if !trimmed.is_empty() {
                            out.origin = Some(trimmed);
                        }
                    }
                    6 if name == COOKIE => out.cookie = Some(val),
                    7 if name == REFERER => out.referer = Some(val),
                    12 if name == CONTENT_TYPE => out.content_type = Some(val),
                    14 if name == SEC_FETCH_SITE => out.sec_fetch_site = Some(val),
                    _ => {}
                }
            }
        }
        return out;
    }
    out.origin = get_request_header_back_ref(request, ORIGIN)
        .map(str::trim)
        .filter(|v: &&str| !v.is_empty());
    out.sec_fetch_site = get_request_header_back_ref(request, SEC_FETCH_SITE);
    out.referer = get_request_header_back_ref(request, REFERER);
    out.host = get_request_header_back_ref(request, HOST);
    out.cookie = get_request_header_back_ref(request, COOKIE);
    out.token_header = get_request_header_back_ref(request, token_header_lower);
    out.content_type = get_request_header_back_ref(request, CONTENT_TYPE);
    out
}

/// Builds a 256-bit first-segment byte prefilter mask and root flag over normalized exempt prefixes.
///
/// # Arguments
///
/// - `&[String]` - Normalized exempt prefixes.
///
/// # Returns
///
/// - `([u64; 4], bool)` - `(first_byte_mask, has_root_exempt)`.
pub(crate) fn build_exempt_mask(prefixes: &[String]) -> ([u64; 4], bool) {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
        } else {
            let b: u8 = bytes[1];
            mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (mask, has_root)
}

/// Reports whether `path` passes the 256-bit exempt-prefix prefilter mask.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit mask over byte 1 of non-root exempt prefixes.
/// - `bool` - Whether a root `"/"` prefix is configured.
///
/// # Returns
///
/// - `bool` - `true` when full prefix matching must run.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn exempt_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Borrows a mutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Borrows an immutable attribute slot from `attrs`, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute slot reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Extracts the `scheme://authority` origin prefix from a `Referer` header without heap allocation.
///
/// # Arguments
///
/// - `&str` - Raw `Referer` header value.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed origin slice (`scheme://host[:port]`), or `None` if malformed.
#[inline]
pub(crate) fn extract_origin_from_referer(referer: &str) -> Option<&str> {
    let trimmed: &str = referer.trim();
    let sep_idx: usize = trimmed.find(SCHEME_SEPARATOR)?;
    if sep_idx == 0 {
        return None;
    }
    let after_scheme: usize = sep_idx + SCHEME_SEPARATOR.len();
    let rest: &str = &trimmed[after_scheme..];
    let end_rel: usize = rest
        .bytes()
        .position(|b: u8| b == BYTE_SLASH || b == BYTE_QUERY_MARK || b == BYTE_FRAGMENT_HASH)
        .unwrap_or(rest.len());
    if end_rel == 0 {
        return None;
    }
    Some(&trimmed[..after_scheme + end_rel])
}

/// Reports whether `origin` (`scheme://host[:port]`) matches `host` case-insensitively without allocation.
///
/// # Arguments
///
/// - `&str` - Candidate `Origin` value (`scheme://host[:port]`).
/// - `&str` - Incoming HTTP `Host` header value.
///
/// # Returns
///
/// - `bool` - `true` when the authority portion of `origin` matches `host`.
#[inline]
pub(crate) fn origin_matches_host(origin: &str, host: &str) -> bool {
    let Some(sep_idx) = origin.find(SCHEME_SEPARATOR) else {
        return false;
    };
    let authority: &str = &origin[sep_idx + SCHEME_SEPARATOR.len()..];
    !authority.is_empty() && authority.eq_ignore_ascii_case(host.trim())
}

/// Checks whether `origin` is contained in the lowercase `trusted_origins` hash set without allocating for `<= 256` bytes.
///
/// # Arguments
///
/// - `&HashSetXxHash3_64<String>` - Precompiled lowercase trusted origin set.
/// - `&str` - Candidate trimmed origin string.
///
/// # Returns
///
/// - `bool` - `true` when `origin` is trusted.
#[inline]
pub(crate) fn is_trusted_origin(trusted_origins: &HashSetXxHash3_64<String>, origin: &str) -> bool {
    if trusted_origins.is_empty() {
        return false;
    }
    if trusted_origins.contains(origin) {
        return true;
    }
    let bytes: &[u8] = origin.as_bytes();
    if !has_ascii_uppercase_simd(bytes) {
        return false;
    }
    if bytes.len() <= STACK_LOWER_CAP {
        let mut lower: MaybeUninit<[u8; STACK_LOWER_CAP]> = MaybeUninit::uninit();
        let dst: *mut u8 = lower.as_mut_ptr().cast::<u8>();
        let lower_str: &str = unsafe {
            lowercase_ascii_into_ptr(bytes, dst);
            from_utf8_unchecked(from_raw_parts(dst.cast_const(), bytes.len()))
        };
        return trusted_origins.contains(lower_str);
    }
    trusted_origins.contains(&origin.to_ascii_lowercase())
}

/// Reports whether `path` matches any segment-bounded prefix in `prefixes`.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&[String]` - Normalized exempt prefixes.
///
/// # Returns
///
/// - `bool` - `true` when `path` is exempt.
#[inline]
pub(crate) fn is_path_exempt(path: &str, prefixes: &[String]) -> bool {
    let path_bytes: &[u8] = path.as_bytes();
    for prefix in prefixes {
        let pref_bytes: &[u8] = prefix.as_bytes();
        if path_bytes.len() >= pref_bytes.len()
            && &path_bytes[..pref_bytes.len()] == pref_bytes
            && (path_bytes.len() == pref_bytes.len()
                || pref_bytes.ends_with(&[BYTE_SLASH])
                || path_bytes[pref_bytes.len()] == BYTE_SLASH)
        {
            return true;
        }
    }
    false
}

/// Extracts `field_name` directly from an `application/x-www-form-urlencoded` body without allocation.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw request body bytes.
/// - `&str` - Target form field name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed token string when found and valid UTF-8.
#[inline]
pub(crate) fn extract_form_csrf_token<'a>(body: &'a [u8], field_name: &str) -> Option<&'a str> {
    if body.is_empty() || field_name.is_empty() || body.len() > MAX_FORM_SCAN_BYTES {
        return None;
    }
    let target: &[u8] = field_name.as_bytes();
    let target_len: usize = target.len();
    let len: usize = body.len();
    let mut pos: usize = 0;
    while pos < len {
        let end: usize = pos + find_byte_simd(&body[pos..], BYTE_AMPERSAND);
        if end - pos > target_len
            && &body[pos..pos + target_len] == target
            && body[pos + target_len] == BYTE_EQUALS
        {
            let value_bytes: &[u8] = &body[pos + target_len + 1..end];
            if !value_bytes.is_empty() {
                return from_utf8(value_bytes).ok();
            }
        }
        pos = if end < len { end + 1 } else { len };
    }
    None
}

/// Checks whether a `Content-Type` header identifies `application/x-www-form-urlencoded`.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when media type is `application/x-www-form-urlencoded`.
#[inline]
pub(crate) fn is_form_urlencoded_content_type(content_type: &str) -> bool {
    let media: &str = content_type
        .split(COOKIE_PAIR_DELIMITER)
        .next()
        .unwrap_or_default()
        .trim();
    media.eq_ignore_ascii_case(FORM_URLENCODED_PREFIX)
}

/// Builds a prebuilt HTTP/1.1 rejection wire buffer for zero-allocation hot-path error emission.
///
/// # Arguments
///
/// - `usize` - HTTP rejection status code.
/// - `&str` - Rejection `Content-Type` header value.
/// - `&[u8]` - Rejection body payload.
///
/// # Returns
///
/// - `Arc<[u8]>` - Complete prebuilt HTTP/1.1 wire response bytes.
pub(crate) fn build_prebuilt_reject_wire(
    status_code: usize,
    content_type: &str,
    body: &[u8],
) -> Arc<[u8]> {
    let reason: String = HttpStatus::phrase(status_code);
    let safe_ct: &str = if is_valid_header_value(content_type) {
        content_type
    } else {
        DEFAULT_CSRF_REJECT_CONTENT_TYPE
    };
    let head: String = format!(
        "{HTTP11_WIRE_PREFIX}{status_code} {reason}{WIRE_HEADER_CONTENT_TYPE}{safe_ct}{WIRE_HEADER_CONTENT_LENGTH}{}{WIRE_HEADER_TAIL}",
        body.len()
    );
    let mut wire: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(body);
    Arc::from(wire)
}

/// Generates a unique 32-character lowercase hex nonce derived via SHA-256 over monotonic counter and timestamp entropy.
///
/// # Arguments
///
/// - `&HmacSha256Key` - Precomputed CSRF signing key providing secret entropy mixing.
///
/// # Returns
///
/// - `String` - 32-character hexadecimal nonce string.
pub(crate) fn generate_nonce_hex(key: &HmacSha256Key) -> String {
    let seq: u64 = CSRF_TOKEN_COUNTER.fetch_add(1, Ordering::Relaxed);
    let anchor: &CsrfClockAnchor = CSRF_CLOCK_ANCHOR.get_or_init(|| {
        let unix_nanos: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d: Duration| d.as_nanos())
            .unwrap_or(0);
        CsrfClockAnchor {
            instant: Instant::now(),
            unix_nanos,
        }
    });
    let nanos: u128 = anchor
        .unix_nanos
        .wrapping_add(anchor.instant.elapsed().as_nanos());
    let mut seed: [u8; 24] = [0u8; 24];
    seed[0..8].copy_from_slice(&seq.to_le_bytes());
    seed[8..24].copy_from_slice(&nanos.to_le_bytes());
    let digest: [u8; 32] = hmac_sha256_with_key(key, &seed);
    let hex: [u8; 64] = encode_hex_32_stack(&digest);
    // SAFETY: `encode_hex_32_stack` emits only ASCII hex characters `0-9a-f`.
    let nonce_str: &str = unsafe { from_utf8_unchecked(&hex[..32]) };
    nonce_str.to_owned()
}

/// Stashes a zero-allocation marker in `ctx` indicating a synchronous CSRF rejection was staged.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
#[inline(always)]
pub(crate) fn store_csrf_reject_pending(ctx: &mut Context) {
    let marker: ArcAnySendSync =
        Arc::clone(CSRF_REJECT_MARKER.get_or_init(|| Arc::new(CsrfRejectPending)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CSRF_REJECT_PENDING.to_owned(), marker);
}

/// Removes and reports whether a synchronous CSRF rejection was staged on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` already evaluated and staged the rejection.
#[inline(always)]
pub(crate) fn take_csrf_reject_pending(ctx: &mut Context) -> bool {
    if ctx.get_attributes().is_empty() {
        return false;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_CSRF_REJECT_PENDING)
        .is_some()
}

/// Stashes a zero-allocation marker in `ctx` indicating the incoming request carried a valid CSRF cookie.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
#[inline(always)]
pub(crate) fn mark_csrf_cookie_valid(ctx: &mut Context) {
    if find_attr_ref(ctx.get_attributes(), ATTR_CSRF_COOKIE_VALID).is_some() {
        return;
    }
    let marker: ArcAnySendSync =
        Arc::clone(CSRF_COOKIE_VALID_MARKER.get_or_init(|| Arc::new(CsrfCookieValidMarker)));
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_CSRF_COOKIE_VALID.to_owned(), marker);
}

/// Reports whether the incoming request already carried a valid CSRF cookie.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when a valid CSRF cookie was already observed on the request.
#[inline(always)]
pub(crate) fn has_csrf_cookie_valid(ctx: &Context) -> bool {
    find_attr_ref(ctx.get_attributes(), ATTR_CSRF_COOKIE_VALID).is_some()
}
