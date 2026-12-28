use super::*;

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

/// Processes one 64-byte SHA-256 message block into `state` using ARMv8 `sha2` SIMD instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 hash state.
/// - `&[u8; 64]` - 512-bit input block array.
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
        let mut m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let mut m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let mut m2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32))));
        let mut m3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48))));
        let k: *const u32 = SHA256_K.as_ptr();
        let mut r: usize = 0;
        while r < 48 {
            let t0: uint32x4_t = vaddq_u32(m0, vld1q_u32(k.add(r)));
            let prev0: uint32x4_t = abcd;
            abcd = vsha256hq_u32(abcd, efgh, t0);
            efgh = vsha256h2q_u32(efgh, prev0, t0);
            m0 = vsha256su1q_u32(vsha256su0q_u32(m0, m1), m2, m3);
            let t1: uint32x4_t = vaddq_u32(m1, vld1q_u32(k.add(r + 4)));
            let prev1: uint32x4_t = abcd;
            abcd = vsha256hq_u32(abcd, efgh, t1);
            efgh = vsha256h2q_u32(efgh, prev1, t1);
            m1 = vsha256su1q_u32(vsha256su0q_u32(m1, m2), m3, m0);
            let t2: uint32x4_t = vaddq_u32(m2, vld1q_u32(k.add(r + 8)));
            let prev2: uint32x4_t = abcd;
            abcd = vsha256hq_u32(abcd, efgh, t2);
            efgh = vsha256h2q_u32(efgh, prev2, t2);
            m2 = vsha256su1q_u32(vsha256su0q_u32(m2, m3), m0, m1);
            let t3: uint32x4_t = vaddq_u32(m3, vld1q_u32(k.add(r + 12)));
            let prev3: uint32x4_t = abcd;
            abcd = vsha256hq_u32(abcd, efgh, t3);
            efgh = vsha256h2q_u32(efgh, prev3, t3);
            m3 = vsha256su1q_u32(vsha256su0q_u32(m3, m0), m1, m2);
            r += 16;
        }
        let t12: uint32x4_t = vaddq_u32(m0, vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(m1, vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(m2, vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(m3, vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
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
        let hashed: [u8; 32] = SecurityPlugin::sha256(key);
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
    let inner_hash: [u8; 32] = sha256_finalize_from_state(pre.ipad_state, data, 64);
    sha256_finalize_32(pre.opad_state, &inner_hash, 64)
}

/// Encodes a 32-byte digest into a 64-byte stack ASCII lowercase hexadecimal array using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8; 32]` - 256-bit digest.
///
/// # Returns
///
/// - `[u8; 64]` - Lowercase ASCII hexadecimal bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_hex_32_stack(bytes: &[u8; 32]) -> [u8; 64] {
    let mut out: MaybeUninit<[u8; 64]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let lut: uint8x16_t = vld1q_u8(HEX_LOWER_ALPHABET.as_ptr());
        let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
        let src: *const u8 = bytes.as_ptr();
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
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    unsafe {
        let lut: __m128i = _mm_loadu_si128(HEX_LOWER_ALPHABET.as_ptr().cast::<__m128i>());
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let src: *const u8 = bytes.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut chunk_idx: usize = 0;
        while chunk_idx < 2 {
            let v: __m128i = _mm_loadu_si128(src.add(chunk_idx * 16).cast::<__m128i>());
            let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo);
            let lo_n: __m128i = _mm_and_si128(v, mask_lo);
            let hi_a: __m128i = _mm_shuffle_epi8(lut, hi_n);
            let lo_a: __m128i = _mm_shuffle_epi8(lut, lo_n);
            _mm_storeu_si128(
                dst.add(chunk_idx * 32).cast::<__m128i>(),
                _mm_unpacklo_epi8(hi_a, lo_a),
            );
            _mm_storeu_si128(
                dst.add(chunk_idx * 32 + 16).cast::<__m128i>(),
                _mm_unpackhi_epi8(hi_a, lo_a),
            );
            chunk_idx += 1;
        }
        out.assume_init()
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    unsafe {
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
        let v_nine: __m128i = _mm_set1_epi8(9);
        let v_alpha: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
        let src: *const u8 = bytes.as_ptr();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut chunk_idx: usize = 0;
        while chunk_idx < 2 {
            let v: __m128i = _mm_loadu_si128(src.add(chunk_idx * 16).cast::<__m128i>());
            let hi_n: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo);
            let lo_n: __m128i = _mm_and_si128(v, mask_lo);
            let hi_a: __m128i = _mm_add_epi8(
                _mm_add_epi8(hi_n, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(hi_n, v_nine), v_alpha),
            );
            let lo_a: __m128i = _mm_add_epi8(
                _mm_add_epi8(lo_n, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(lo_n, v_nine), v_alpha),
            );
            _mm_storeu_si128(
                dst.add(chunk_idx * 32).cast::<__m128i>(),
                _mm_unpacklo_epi8(hi_a, lo_a),
            );
            _mm_storeu_si128(
                dst.add(chunk_idx * 32 + 16).cast::<__m128i>(),
                _mm_unpackhi_epi8(hi_a, lo_a),
            );
            chunk_idx += 1;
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

/// Finds the first occurrence of `BYTE_SEMICOLON` inside `bytes` using 16-byte NEON/SSE2 and 8-byte SWAR scanning.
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
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vsemi);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return idx + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vsemi);
            if vmaxvq_u8(eq) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                return tail_start + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            return len;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsemi));
                if mask != 0 {
                    return idx + (mask.trailing_zeros() as usize);
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vsemi));
            if mask != 0 {
                return tail_start + (mask.trailing_zeros() as usize);
            }
            return len;
        }
    }
    if len >= 8 {
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let x0: u64 = w0 ^ SWAR_SEMICOLON;
        let h0: u64 = x0.wrapping_sub(SWAR_LO_ONES) & !x0 & SWAR_HI_BITS;
        if h0 != 0 {
            return (h0.trailing_zeros() as usize) >> 3;
        }
        let tail_start: usize = len - 8;
        let w1: u64 = u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() });
        let x1: u64 = w1 ^ SWAR_SEMICOLON;
        let h1: u64 = x1.wrapping_sub(SWAR_LO_ONES) & !x1 & SWAR_HI_BITS;
        if h1 != 0 {
            return tail_start + ((h1.trailing_zeros() as usize) >> 3);
        }
        return len;
    }
    while idx < len && bytes[idx] != BYTE_SEMICOLON {
        idx += 1;
    }
    idx
}

/// Checks whether a candidate trigger byte at `bytes[i]` starts a path-traversal, backslash, or NUL sequence.
///
/// # Arguments
///
/// - `&[u8]` - Request path byte slice.
/// - `usize` - Offset of a detected `0x00`, `'\\'`, `'.'`, or `'%'` byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte initiates a forbidden sequence.
#[inline(always)]
pub(crate) fn is_traversal_trigger_at(bytes: &[u8], i: usize) -> bool {
    let len: usize = bytes.len();
    let b: u8 = bytes[i];
    if b == BYTE_BACKSLASH || b == 0 {
        return true;
    }
    if b == BYTE_DOT {
        return (i + 1 < len && bytes[i + 1] == BYTE_DOT) || is_encoded_dot_at(bytes, i + 1);
    }
    i + 2 < len
        && (is_encoded_traversal_tail(bytes, i + 1)
            || (bytes[i + 1] == BYTE_TWO
                && bytes[i + 2] == BYTE_FIVE
                && i + 4 < len
                && is_encoded_traversal_tail(bytes, i + 3)))
}

/// Verifies a stateless HMAC-SHA256 signed CSRF token using a precomputed key without heap allocation.
///
/// # Arguments
///
/// - `&HmacSha256Key` - Precomputed CSRF HMAC key states.
/// - `&str` - Candidate CSRF token (`"<nonce>.<hex_mac>"`).
///
/// # Returns
///
/// - `bool` - `true` when the token signature is valid.
#[inline]
pub(crate) fn verify_csrf_token_with_key(pre: &HmacSha256Key, token: &str) -> bool {
    let Some((nonce, provided_sig)) = token.split_once('.') else {
        return false;
    };
    if nonce.is_empty() || provided_sig.len() != 64 {
        return false;
    }
    let expected_mac: [u8; 32] = hmac_sha256_with_key(pre, nonce.as_bytes());
    let expected_sig: [u8; 64] = encode_hex_32_stack(&expected_mac);
    SecurityPlugin::constant_time_eq(provided_sig.as_bytes(), &expected_sig)
}

/// Checks whether `bytes` starts with `%2e`, `%2E`, `%252e`, or `%252E` at offset `idx`.
///
/// # Arguments
///
/// - `&[u8]` - Path byte slice.
/// - `usize` - Starting offset to check.
///
/// # Returns
///
/// - `bool` - `true` when single- or double-encoded dot starts at `idx`.
#[inline(always)]
pub(crate) fn is_encoded_dot_at(bytes: &[u8], idx: usize) -> bool {
    if idx + 2 >= bytes.len() || bytes[idx] != BYTE_PERCENT {
        return false;
    }
    let b1: u8 = bytes[idx + 1];
    let b2: u8 = bytes[idx + 2];
    if b1 == BYTE_TWO && (b2 == BYTE_LOWER_E || b2 == BYTE_UPPER_E) {
        return true;
    }
    idx + 4 < bytes.len()
        && b1 == BYTE_TWO
        && b2 == BYTE_FIVE
        && bytes[idx + 3] == BYTE_TWO
        && (bytes[idx + 4] == BYTE_LOWER_E || bytes[idx + 4] == BYTE_UPPER_E)
}

/// Checks whether two hex bytes at `idx..idx + 2` encode a NUL byte, backslash, or dot-traversal pair.
///
/// # Arguments
///
/// - `&[u8]` - Path byte slice.
/// - `usize` - Offset of the first hexadecimal digit (`idx + 1 < bytes.len()`).
///
/// # Returns
///
/// - `bool` - `true` when a suspicious percent-encoded sequence is detected.
#[inline(always)]
pub(crate) fn is_encoded_traversal_tail(bytes: &[u8], idx: usize) -> bool {
    let b1: u8 = bytes[idx];
    let b2: u8 = bytes[idx + 1];
    (b1 == BYTE_ZERO && b2 == BYTE_ZERO)
        || (b1 == BYTE_FIVE && (b2 == BYTE_LOWER_C || b2 == BYTE_UPPER_C))
        || (b1 == BYTE_TWO
            && (b2 == BYTE_LOWER_E || b2 == BYTE_UPPER_E)
            && ((idx + 2 < bytes.len() && bytes[idx + 2] == BYTE_DOT)
                || is_encoded_dot_at(bytes, idx + 2)))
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
/// - `bool` - `true` when valid for direct wire emission.
#[inline(always)]
pub(crate) fn is_valid_header_value(value: &str) -> bool {
    value
        .bytes()
        .all(|b: u8| b == BYTE_TAB || (b >= 0x20 && b != 0x7F))
}

/// Sets `byte` inside a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to mark.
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

/// Reports whether `bytes` contains any ASCII control byte (`<= 0x1F` or `0x7F`) using 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate cookie value byte slice.
///
/// # Returns
///
/// - `bool` - `true` when at least one forbidden control byte is present.
#[inline(always)]
pub(crate) fn has_ctl_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        unsafe {
            let v_ctl: uint8x16_t = vdupq_n_u8(0x1F);
            let v_del: uint8x16_t = vdupq_n_u8(0x7F);
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, v_ctl), vceqq_u8(chunk, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcleq_u8(tail, v_ctl), vceqq_u8(tail, v_del));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_sp_biased: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
            let v_del: __m128i = _mm_set1_epi8(0x7F);
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let bad: __m128i = _mm_or_si128(
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_sp_biased),
                    _mm_cmpeq_epi8(chunk, v_del),
                );
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let bad: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(tail, v_bias), v_sp_biased),
                _mm_cmpeq_epi8(tail, v_del),
            );
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    if len >= 8 {
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let ctl0: u64 = (w0 & !SWAR_HI_BITS).wrapping_sub(SWAR_SPACES) & !w0 & SWAR_HI_BITS;
        let dx0: u64 = w0 ^ SWAR_DEL;
        let del0: u64 = dx0.wrapping_sub(SWAR_LO_ONES) & !dx0 & SWAR_HI_BITS;
        if (ctl0 | del0) != 0 {
            return true;
        }
        let w1: u64 = u64::from_le(unsafe { ptr.add(len - 8).cast::<u64>().read_unaligned() });
        let ctl1: u64 = (w1 & !SWAR_HI_BITS).wrapping_sub(SWAR_SPACES) & !w1 & SWAR_HI_BITS;
        let dx1: u64 = w1 ^ SWAR_DEL;
        let del1: u64 = dx1.wrapping_sub(SWAR_LO_ONES) & !dx1 & SWAR_HI_BITS;
        return (ctl1 | del1) != 0;
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b <= 0x1F || b == 0x7F {
            return true;
        }
        idx += 1;
    }
    false
}

/// Extracts the first valid cookie value matching pre-validated `target_name` directly from a raw `Cookie` header in a single pass.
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
    while pos < len {
        let pair_start: usize = pos;
        let pair_end: usize = pos + find_semicolon_simd(&bytes[pos..]);
        let mut p: usize = pair_start;
        while p < pair_end && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if p < pair_end {
            if bytes[p] < 0x80 {
                if pair_end - p > target_len && &bytes[p..p + target_len] == target {
                    let mut eq_pos: usize = p + target_len;
                    while eq_pos < pair_end && bytes[eq_pos].is_ascii_whitespace() {
                        eq_pos += 1;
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
                        let val_str: &'a str = if val_start < val_end
                            && (bytes[val_start] >= 0x80 || bytes[val_end - 1] >= 0x80)
                        {
                            raw_cookie[val_start..val_end].trim()
                        } else {
                            &raw_cookie[val_start..val_end]
                        };
                        if !has_ctl_bytes_simd(val_str.as_bytes()) {
                            return Some(val_str);
                        }
                    } else if eq_pos < pair_end
                        && bytes[eq_pos] >= 0x80
                        && let Some((name, value)) = raw_cookie[p..pair_end]
                            .trim()
                            .split_once(COOKIE_KV_DELIMITER)
                        && name.trim() == target_name
                    {
                        let trimmed_val: &'a str = value.trim();
                        if !has_ctl_bytes_simd(trimmed_val.as_bytes()) {
                            return Some(trimmed_val);
                        }
                    }
                }
            } else if let Some((name, value)) = raw_cookie[p..pair_end]
                .trim()
                .split_once(COOKIE_KV_DELIMITER)
                && name.trim() == target_name
            {
                let trimmed_val: &'a str = value.trim();
                if !has_ctl_bytes_simd(trimmed_val.as_bytes()) {
                    return Some(trimmed_val);
                }
            }
        }
        pos = if pair_end < len { pair_end + 1 } else { len };
    }
    None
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
    let ptr: *const u8 = bytes.as_ptr();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                if vmaxvq_u8(is_upper) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, va), vcleq_u8(tail, vz));
            return vmaxvq_u8(is_upper) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
            let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
                if _mm_movemask_epi8(is_upper) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(tail, va_m1), _mm_cmplt_epi8(tail, vz_p1));
            return _mm_movemask_epi8(is_upper) != 0;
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
    if len >= 16 {
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
            let vz: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
            let vbit: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(src.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit));
                vst1q_u8(dst.add(idx), lowered);
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(src.add(tail_start));
            let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, va), vcleq_u8(tail, vz));
            let lowered: uint8x16_t = vorrq_u8(tail, vandq_u8(is_upper, vbit));
            vst1q_u8(dst.add(tail_start), lowered);
            return;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let va_m1: __m128i = _mm_set1_epi8(ASCII_BEFORE_UPPER_A);
            let vz_p1: __m128i = _mm_set1_epi8(ASCII_AFTER_UPPER_Z);
            let vbit: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(src.add(idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
                let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, vbit));
                _mm_storeu_si128(dst.add(idx).cast::<__m128i>(), lowered);
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(src.add(tail_start).cast::<__m128i>());
            let is_upper: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(tail, va_m1), _mm_cmplt_epi8(tail, vz_p1));
            let lowered: __m128i = _mm_or_si128(tail, _mm_and_si128(is_upper, vbit));
            _mm_storeu_si128(dst.add(tail_start).cast::<__m128i>(), lowered);
            return;
        }
    }
    while idx < len {
        unsafe {
            *dst.add(idx) = (*src.add(idx)).to_ascii_lowercase();
        }
        idx += 1;
    }
}

/// Builds a frozen HTTP/1.1 violation rejection wire frame embedding all compiled security headers.
///
/// # Arguments
///
/// - `&[u8]` - Preformatted HTTP/1.1 status line ending with `\r\n`.
/// - `&[(&'static str, String)]` - Precompiled security headers.
///
/// # Returns
///
/// - `Arc<[u8]>` - Complete HTTP/1.1 rejection response wire bytes.
pub(crate) fn build_frozen_reject_wire(
    status_line: &[u8],
    headers: &[(&'static str, String)],
) -> Arc<[u8]> {
    let mut cap: usize = status_line.len() + WIRE_EMPTY_BODY_TAIL.len();
    for (name, val) in headers {
        cap += name.len() + WIRE_COLON_SPACE.len() + val.len() + WIRE_CRLF.len();
    }
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    out.extend_from_slice(status_line);
    for (name, val) in headers {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(WIRE_COLON_SPACE);
        out.extend_from_slice(val.as_bytes());
        out.extend_from_slice(WIRE_CRLF);
    }
    out.extend_from_slice(WIRE_EMPTY_BODY_TAIL);
    Arc::from(out)
}

/// Stashes a staged security rejection in `ctx`, reusing any existing unique attribute slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
/// - `Option<Arc<[u8]>>` - Optional pre-baked frozen HTTP/1.1 rejection wire bytes.
#[inline(always)]
pub(crate) fn store_security_reject_pending(ctx: &mut Context, wire: Option<Arc<[u8]>>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_SECURITY_REJECT_MAP_KEY {
                found = Some(slot);
                break;
            }
        }
        found
    } else {
        attrs.get_mut(ATTR_SECURITY_REJECT_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SecurityRejectPending>()
        {
            existing.pending = true;
            existing.wire = wire;
            return;
        }
        *slot = Arc::new(SecurityRejectPending {
            pending: true,
            wire,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SECURITY_REJECT_MAP_KEY.to_owned(),
        Arc::new(SecurityRejectPending {
            pending: true,
            wire,
        }),
    );
}

/// Consumes any staged synchronous rejection from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
///
/// # Returns
///
/// - `Option<Option<Arc<[u8]>>>` - `Some(wire_opt)` when `try_handle_sync` staged a rejection.
#[inline(always)]
pub(crate) fn take_security_reject_pending(ctx: &mut Context) -> Option<Option<Arc<[u8]>>> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut ArcAnySendSync> = None;
        for (k, s) in attrs.iter_mut() {
            if k.as_str() == ATTR_SECURITY_REJECT_MAP_KEY {
                found = Some(s);
                break;
            }
        }
        found?
    } else {
        attrs.get_mut(ATTR_SECURITY_REJECT_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<SecurityRejectPending>()
    {
        if !existing.pending {
            return None;
        }
        existing.pending = false;
        return Some(existing.wire.take());
    }
    None
}

/// Extracts `Host`, CSRF header, and `Cookie` in a single pass on small request header maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `bool` - Whether `Host` header should be extracted.
/// - `bool` - Whether CSRF header and `Cookie` should be extracted.
/// - `&str` - Pre-lowercased CSRF header name.
///
/// # Returns
///
/// - `ScannedSecurityHeaders<'a>` - Borrowed last header value slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_security_headers<'a>(
    request: &'a Request,
    need_host: bool,
    need_csrf: bool,
    csrf_header_lower: &str,
) -> ScannedSecurityHeaders<'a> {
    let mut out: ScannedSecurityHeaders<'a> = ScannedSecurityHeaders::default();
    let headers: &'a RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let host_bytes: &[u8] = HOST.as_bytes();
        let cookie_bytes: &[u8] = COOKIE.as_bytes();
        let csrf_bytes: &[u8] = csrf_header_lower.as_bytes();
        let mut remaining: u8 = u8::from(need_host) + if need_csrf { 2 } else { 0 };
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            let klen: usize = kb.len();
            if need_host && klen == host_bytes.len() && kb == host_bytes {
                out.host = vals.back().map(String::as_str);
            } else if need_csrf && klen == cookie_bytes.len() && kb == cookie_bytes {
                out.cookie = vals.back().map(String::as_str);
            } else if need_csrf && klen == csrf_bytes.len() && kb == csrf_bytes {
                out.csrf_header = vals.back().map(String::as_str);
            } else {
                continue;
            }
            remaining -= 1;
            if remaining == 0 {
                break;
            }
        }
        return out;
    }
    if need_host {
        out.host = get_request_header_back_ref(request, HOST);
    }
    if need_csrf {
        out.csrf_header = get_request_header_back_ref(request, csrf_header_lower);
        out.cookie = get_request_header_back_ref(request, COOKIE);
    }
    out
}

/// Reports whether `headers` contains `name`, avoiding SipHash on small response header maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response header map.
/// - `&str` - Target header name.
///
/// # Returns
///
/// - `bool` - `true` when `name` exists in `headers`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn resp_headers_contains_key(headers: &ResponseHeaders, name: &str) -> bool {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        for k in headers.keys() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == nlen && kb == nb {
                return true;
            }
        }
        return false;
    }
    headers.contains_key(name)
}

/// Borrows the last value of request header `lower_name` (or falls back to case-insensitive stack lookup).
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(
    request: &'a Request,
    lower_name: &str,
) -> Option<&'a str> {
    if let Some(values) = request.get_headers().get(lower_name) {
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
        return request
            .get_headers()
            .get(lower)
            .and_then(|values: &VecDeque<String>| values.back())
            .map(String::as_str);
    }
    None
}

/// Reports whether `method` is a safe read-only HTTP method exempt from CSRF checks.
///
/// # Arguments
///
/// - `&Method` - Request HTTP method.
///
/// # Returns
///
/// - `bool` - `true` for `GET`, `HEAD`, `OPTIONS`, or `TRACE`.
#[inline(always)]
pub(crate) fn is_csrf_safe_method(method: &Method) -> bool {
    method.is_get() || method.is_head() || method.is_options() || method.is_trace()
}
