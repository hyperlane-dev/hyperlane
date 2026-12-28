use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Generates an initial 32-bit random nonce salt from wall-clock and monotonic entropy without external crates.
///
/// # Returns
///
/// - `[u8; 4]` - Four-byte engine nonce salt prefix.
pub(crate) fn generate_nonce_salt() -> [u8; 4] {
    let nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let addr_entropy: u64 = (&nanos as *const u128) as usize as u64;
    let mixed: u64 = (nanos as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ ((nanos >> 64) as u64).wrapping_mul(0xBF58_476D_1CE4_E5B9)
        ^ addr_entropy.rotate_left(17);
    let final_word: u32 = ((mixed ^ (mixed >> 32)) as u32).max(1);
    final_word.to_le_bytes()
}

/// Computes a 32-bit FNV-1a hash of `kid` used to pack replay-guard fingerprints.
///
/// # Arguments
///
/// - `&str` - Key identifier string.
///
/// # Returns
///
/// - `u32` - 32-bit key identifier hash.
#[inline(always)]
pub(crate) fn hash_kid_u32(kid: &str) -> u32 {
    let mut hash: u32 = 0x811C_9DC5;
    for &b in kid.as_bytes() {
        hash ^= u32::from(b);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// Packs `(kid_hash32, nonce)` into a single 128-bit replay-guard fingerprint and shard index.
///
/// # Arguments
///
/// - `u32` - Precomputed 32-bit hash of the key identifier.
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit AEAD nonce.
///
/// # Returns
///
/// - `(usize, u128)` - `(shard_index, fingerprint_u128)`.
#[inline(always)]
pub(crate) fn pack_replay_fingerprint(
    kid_hash32: u32,
    nonce: &[u8; AEAD_NONCE_LEN],
) -> (usize, u128) {
    let lo: u64 = u64::from_le_bytes([
        nonce[0], nonce[1], nonce[2], nonce[3], nonce[4], nonce[5], nonce[6], nonce[7],
    ]);
    let hi_nonce: u32 = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
    let lo_hi: u128 = u128::from(lo) | (u128::from(hi_nonce) << 64);
    let fp: u128 = lo_hi | (u128::from(kid_hash32) << 96);
    let mix: u64 = lo ^ u64::from(hi_nonce).wrapping_mul(0x9E37_79B9) ^ u64::from(kid_hash32);
    let shard: usize = ((mix ^ (mix >> 16)) as usize) & (REPLAY_SHARD_COUNT - 1);
    (shard, fp)
}

/// Finds the first occurrence of `needle` inside `haystack` using 16-byte NEON/SSE2 SIMD or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(haystack: &[u8], needle: u8) -> Option<usize> {
    let len: usize = haystack.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = haystack.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vn: uint8x16_t = vdupq_n_u8(needle);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let eq: uint8x16_t = vceqq_u8(chunk, vn);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                if i + 16 >= len {
                    return None;
                }
                i += 16;
                if i + 16 > len {
                    i = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = haystack.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned load stays within `0..len`.
        unsafe {
            let vn: __m128i = _mm_set1_epi8(needle as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vn));
                if mask != 0 {
                    return Some(i + (mask.trailing_zeros() as usize));
                }
                if i + 16 >= len {
                    return None;
                }
                i += 16;
                if i + 16 > len {
                    i = len - 16;
                }
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let splat: u64 = SWAR_LO_ONES * u64::from(needle);
        while i + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                haystack[i],
                haystack[i + 1],
                haystack[i + 2],
                haystack[i + 3],
                haystack[i + 4],
                haystack[i + 5],
                haystack[i + 6],
                haystack[i + 7],
            ]);
            let xored: u64 = word ^ splat;
            let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if hit != 0 {
                return Some(i + ((hit.trailing_zeros() as usize) >> 3));
            }
            i += 8;
        }
    }
    while i < len {
        if haystack[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Checks whether `bytes` contains any ASCII control byte (`< 0x20` or `0x7F`) using SIMD or SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate header or route byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every load stays within `0..len`.
        unsafe {
            let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut i: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, v_sp), vceqq_u8(chunk, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                if i + 16 >= len {
                    return false;
                }
                i += 16;
                if i + 16 > len {
                    i = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every load stays within `0..len`.
        unsafe {
            let v_bound: __m128i = _mm_set1_epi8((BYTE_SPACE - 1) as i8);
            let v_zero: __m128i = _mm_setzero_si128();
            let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut i: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, v_bound), v_zero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, v_del);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
                if i + 16 >= len {
                    return false;
                }
                i += 16;
                if i + 16 > len {
                    i = len - 16;
                }
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let low: u64 = word.wrapping_sub(SWAR_SPACE_BROADCAST) & !word & SWAR_HI_BITS;
            let del_x: u64 = word ^ SWAR_DEL_BROADCAST;
            let del: u64 = del_x.wrapping_sub(SWAR_LO_ONES) & !del_x & SWAR_HI_BITS;
            if (low | del) != 0 {
                return true;
            }
        }
        return tail.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL);
    }
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Applies one RFC 8439 §2.1 ChaCha20 quarter round to indices `(a, b, c, d)` of `state`.
///
/// # Arguments
///
/// - `&mut [u32; 16]` - Working 16-word ChaCha20 state matrix.
/// - `usize` - Index `a`.
/// - `usize` - Index `b`.
/// - `usize` - Index `c`.
/// - `usize` - Index `d`.
#[inline(always)]
pub(crate) fn chacha20_quarter_round(
    state: &mut [u32; 16],
    a: usize,
    b: usize,
    c: usize,
    d: usize,
) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

/// Computes a single 64-byte RFC 8439 §2.3 ChaCha20 keystream block for `(key, counter, nonce)`.
///
/// # Arguments
///
/// - `&[u8; AEAD_KEY_LEN]` - 256-bit ChaCha20 key.
/// - `u32` - 32-bit block counter (`0` for Poly1305 one-time key, `1..` for payload stream).
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit nonce.
///
/// # Returns
///
/// - `[u8; 64]` - 64-byte keystream block.
#[inline]
pub(crate) fn chacha20_block(
    key: &[u8; AEAD_KEY_LEN],
    counter: u32,
    nonce: &[u8; AEAD_NONCE_LEN],
) -> [u8; 64] {
    let mut initial: [u32; 16] = [0u32; 16];
    initial[0] = CHACHA20_CONSTANTS[0];
    initial[1] = CHACHA20_CONSTANTS[1];
    initial[2] = CHACHA20_CONSTANTS[2];
    initial[3] = CHACHA20_CONSTANTS[3];
    let mut k_idx: usize = 0;
    while k_idx < 8 {
        let base: usize = k_idx * 4;
        initial[4 + k_idx] =
            u32::from_le_bytes([key[base], key[base + 1], key[base + 2], key[base + 3]]);
        k_idx += 1;
    }
    initial[12] = counter;
    initial[13] = u32::from_le_bytes([nonce[0], nonce[1], nonce[2], nonce[3]]);
    initial[14] = u32::from_le_bytes([nonce[4], nonce[5], nonce[6], nonce[7]]);
    initial[15] = u32::from_le_bytes([nonce[8], nonce[9], nonce[10], nonce[11]]);
    let mut working: [u32; 16] = initial;
    let mut round: usize = 0;
    while round < 10 {
        chacha20_quarter_round(&mut working, 0, 4, 8, 12);
        chacha20_quarter_round(&mut working, 1, 5, 9, 13);
        chacha20_quarter_round(&mut working, 2, 6, 10, 14);
        chacha20_quarter_round(&mut working, 3, 7, 11, 15);
        chacha20_quarter_round(&mut working, 0, 5, 10, 15);
        chacha20_quarter_round(&mut working, 1, 6, 11, 12);
        chacha20_quarter_round(&mut working, 2, 7, 8, 13);
        chacha20_quarter_round(&mut working, 3, 4, 9, 14);
        round += 1;
    }
    let mut out: [u8; 64] = [0u8; 64];
    let mut w_idx: usize = 0;
    while w_idx < 16 {
        let sum: [u8; 4] = working[w_idx].wrapping_add(initial[w_idx]).to_le_bytes();
        let off: usize = w_idx * 4;
        out[off] = sum[0];
        out[off + 1] = sum[1];
        out[off + 2] = sum[2];
        out[off + 3] = sum[3];
        w_idx += 1;
    }
    out
}

/// Applies the RFC 8439 §2.4 ChaCha20 XOR keystream in place starting at `initial_counter`.
///
/// # Arguments
///
/// - `&[u8; AEAD_KEY_LEN]` - 256-bit ChaCha20 key.
/// - `u32` - Initial 32-bit block counter (`1` for RFC 8439 AEAD payloads).
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit nonce.
/// - `&mut [u8]` - Payload buffer transformed in place.
#[inline]
pub(crate) fn chacha20_apply_keystream(
    key: &[u8; AEAD_KEY_LEN],
    initial_counter: u32,
    nonce: &[u8; AEAD_NONCE_LEN],
    data: &mut [u8],
) {
    let mut counter: u32 = initial_counter;
    let mut offset: usize = 0;
    let len: usize = data.len();
    while offset < len {
        let block: [u8; 64] = chacha20_block(key, counter, nonce);
        counter = counter.wrapping_add(1);
        let take_len: usize = (len - offset).min(64);
        let mut i: usize = 0;
        while i + 8 <= take_len {
            let d_off: usize = offset + i;
            let dw: u64 = u64::from_ne_bytes([
                data[d_off],
                data[d_off + 1],
                data[d_off + 2],
                data[d_off + 3],
                data[d_off + 4],
                data[d_off + 5],
                data[d_off + 6],
                data[d_off + 7],
            ]);
            let kw: u64 = u64::from_ne_bytes([
                block[i],
                block[i + 1],
                block[i + 2],
                block[i + 3],
                block[i + 4],
                block[i + 5],
                block[i + 6],
                block[i + 7],
            ]);
            let xored: [u8; 8] = (dw ^ kw).to_ne_bytes();
            data[d_off..d_off + 8].copy_from_slice(&xored);
            i += 8;
        }
        while i < take_len {
            data[offset + i] ^= block[i];
            i += 1;
        }
        offset += take_len;
    }
}

/// Processes a single 16-byte Poly1305 block (`hibit = 1 << 24` for full blocks, `0` for padded final block).
///
/// # Arguments
///
/// - `&mut [u32; 5]` - Five 26-bit Poly1305 accumulator limbs `h`.
/// - `&[u32; 5]` - Clamped 26-bit Poly1305 `r` limbs.
/// - `&[u8; 16]` - Input 16-byte block.
/// - `u32` - High bit (`1 << 24` for full 16-byte blocks, `0` for already `0x01`-padded partial blocks).
#[inline(always)]
pub(crate) fn poly1305_absorb_block(h: &mut [u32; 5], r: &[u32; 5], block: &[u8; 16], hibit: u32) {
    let t0: u32 = u32::from_le_bytes([block[0], block[1], block[2], block[3]]);
    let t1: u32 = u32::from_le_bytes([block[3], block[4], block[5], block[6]]);
    let t2: u32 = u32::from_le_bytes([block[6], block[7], block[8], block[9]]);
    let t3: u32 = u32::from_le_bytes([block[9], block[10], block[11], block[12]]);
    let t4: u32 = u32::from_le_bytes([block[12], block[13], block[14], block[15]]);
    let h0: u64 = u64::from(h[0] + (t0 & 0x03FF_FFFF));
    let h1: u64 = u64::from(h[1] + ((t1 >> 2) & 0x03FF_FFFF));
    let h2: u64 = u64::from(h[2] + ((t2 >> 4) & 0x03FF_FFFF));
    let h3: u64 = u64::from(h[3] + ((t3 >> 6) & 0x03FF_FFFF));
    let h4: u64 = u64::from(h[4] + ((t4 >> 8) | hibit));
    let r0: u64 = u64::from(r[0]);
    let r1: u64 = u64::from(r[1]);
    let r2: u64 = u64::from(r[2]);
    let r3: u64 = u64::from(r[3]);
    let r4: u64 = u64::from(r[4]);
    let s1: u64 = r1 * 5;
    let s2: u64 = r2 * 5;
    let s3: u64 = r3 * 5;
    let s4: u64 = r4 * 5;
    let mut d0: u64 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
    let mut d1: u64 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
    let mut d2: u64 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
    let mut d3: u64 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
    let mut d4: u64 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;
    let mut c: u64 = d0 >> 26;
    h[0] = (d0 as u32) & 0x03FF_FFFF;
    d1 += c;
    c = d1 >> 26;
    h[1] = (d1 as u32) & 0x03FF_FFFF;
    d2 += c;
    c = d2 >> 26;
    h[2] = (d2 as u32) & 0x03FF_FFFF;
    d3 += c;
    c = d3 >> 26;
    h[3] = (d3 as u32) & 0x03FF_FFFF;
    d4 += c;
    c = d4 >> 26;
    h[4] = (d4 as u32) & 0x03FF_FFFF;
    d0 = u64::from(h[0]) + c * 5;
    c = d0 >> 26;
    h[0] = (d0 as u32) & 0x03FF_FFFF;
    h[1] += c as u32;
}

/// Feeds an arbitrary byte slice into streaming Poly1305 state without heap allocation.
///
/// # Arguments
///
/// - `&mut [u32; 5]` - Accumulator limbs.
/// - `&[u32; 5]` - Clamped `r` limbs.
/// - `&mut [u8; 16]` - Pending partial block buffer.
/// - `&mut usize` - Valid byte count in pending buffer (`0..16`).
/// - `&[u8]` - Input byte slice.
#[inline]
pub(crate) fn poly1305_update(
    h: &mut [u32; 5],
    r: &[u32; 5],
    buf: &mut [u8; 16],
    buf_len: &mut usize,
    mut input: &[u8],
) {
    if *buf_len > 0 {
        let need: usize = 16 - *buf_len;
        let take: usize = input.len().min(need);
        buf[*buf_len..*buf_len + take].copy_from_slice(&input[..take]);
        *buf_len += take;
        input = &input[take..];
        if *buf_len == 16 {
            poly1305_absorb_block(h, r, buf, 1 << 24);
            *buf_len = 0;
        }
    }
    while input.len() >= 16 {
        let block: [u8; 16] = [
            input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
            input[8], input[9], input[10], input[11], input[12], input[13], input[14], input[15],
        ];
        poly1305_absorb_block(h, r, &block, 1 << 24);
        input = &input[16..];
    }
    if !input.is_empty() {
        buf[..input.len()].copy_from_slice(input);
        *buf_len = input.len();
    }
}

/// Zero-pads the current streaming Poly1305 section to a 16-byte RFC 8439 AEAD boundary.
///
/// # Arguments
///
/// - `&mut [u32; 5]` - Accumulator limbs.
/// - `&[u32; 5]` - Clamped `r` limbs.
/// - `&mut [u8; 16]` - Pending partial block buffer.
/// - `&mut usize` - Valid byte count in pending buffer (`0..16`).
#[inline]
pub(crate) fn poly1305_pad16(
    h: &mut [u32; 5],
    r: &[u32; 5],
    buf: &mut [u8; 16],
    buf_len: &mut usize,
) {
    if *buf_len > 0 {
        for slot in &mut buf[*buf_len..16] {
            *slot = 0;
        }
        poly1305_absorb_block(h, r, buf, 1 << 24);
        *buf_len = 0;
    }
}

/// Computes the 16-byte RFC 8439 Poly1305 AEAD tag over segmented AAD slices and `ciphertext` with zero heap allocation.
///
/// # Arguments
///
/// - `&[u8; AEAD_KEY_LEN]` - 256-bit ChaCha20 key.
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit nonce.
/// - `&[&[u8]]` - Zero-copy AAD byte segments concatenated logically.
/// - `&[u8]` - Ciphertext bytes.
///
/// # Returns
///
/// - `[u8; AEAD_TAG_LEN]` - 128-bit Poly1305 authentication tag.
#[inline]
pub(crate) fn compute_aead_poly1305_tag(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad_parts: &[&[u8]],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let otk_block: [u8; 64] = chacha20_block(key, 0, nonce);
    let r: [u32; 5] = [
        u32::from_le_bytes([otk_block[0], otk_block[1], otk_block[2], otk_block[3]]) & 0x03FF_FFFF,
        (u32::from_le_bytes([otk_block[3], otk_block[4], otk_block[5], otk_block[6]]) >> 2)
            & 0x03FF_FF03,
        (u32::from_le_bytes([otk_block[6], otk_block[7], otk_block[8], otk_block[9]]) >> 4)
            & 0x03FF_C0FF,
        (u32::from_le_bytes([otk_block[9], otk_block[10], otk_block[11], otk_block[12]]) >> 6)
            & 0x03F0_3FFF,
        (u32::from_le_bytes([otk_block[12], otk_block[13], otk_block[14], otk_block[15]]) >> 8)
            & 0x000F_FFFF,
    ];
    let mut h: [u32; 5] = [0u32; 5];
    let mut buf: [u8; 16] = [0u8; 16];
    let mut buf_len: usize = 0;
    let mut aad_len: u64 = 0;
    for part in aad_parts {
        aad_len = aad_len.wrapping_add(part.len() as u64);
        poly1305_update(&mut h, &r, &mut buf, &mut buf_len, part);
    }
    poly1305_pad16(&mut h, &r, &mut buf, &mut buf_len);
    poly1305_update(&mut h, &r, &mut buf, &mut buf_len, ciphertext);
    poly1305_pad16(&mut h, &r, &mut buf, &mut buf_len);
    let mut lens: [u8; 16] = [0u8; 16];
    lens[0..8].copy_from_slice(&aad_len.to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_absorb_block(&mut h, &r, &lens, 1 << 24);
    let mut c: u32 = h[1] >> 26;
    h[1] &= 0x03FF_FFFF;
    h[2] += c;
    c = h[2] >> 26;
    h[2] &= 0x03FF_FFFF;
    h[3] += c;
    c = h[3] >> 26;
    h[3] &= 0x03FF_FFFF;
    h[4] += c;
    c = h[4] >> 26;
    h[4] &= 0x03FF_FFFF;
    h[0] += c * 5;
    c = h[0] >> 26;
    h[0] &= 0x03FF_FFFF;
    h[1] += c;
    let mut g0: u32 = h[0].wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03FF_FFFF;
    let mut g1: u32 = h[1].wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03FF_FFFF;
    let mut g2: u32 = h[2].wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03FF_FFFF;
    let mut g3: u32 = h[3].wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03FF_FFFF;
    let g4: u32 = h[4].wrapping_add(c).wrapping_sub(1 << 26);
    let mask: u32 = (g4 >> 31).wrapping_sub(1);
    let nmask: u32 = !mask;
    h[0] = (h[0] & nmask) | (g0 & mask);
    h[1] = (h[1] & nmask) | (g1 & mask);
    h[2] = (h[2] & nmask) | (g2 & mask);
    h[3] = (h[3] & nmask) | (g3 & mask);
    h[4] = (h[4] & nmask) | (g4 & mask);
    let f0: u64 = u64::from(h[0] | (h[1] << 26))
        + u64::from(u32::from_le_bytes([
            otk_block[16],
            otk_block[17],
            otk_block[18],
            otk_block[19],
        ]));
    let f1: u64 = u64::from((h[1] >> 6) | (h[2] << 20))
        + u64::from(u32::from_le_bytes([
            otk_block[20],
            otk_block[21],
            otk_block[22],
            otk_block[23],
        ]))
        + (f0 >> 32);
    let f2: u64 = u64::from((h[2] >> 12) | (h[3] << 14))
        + u64::from(u32::from_le_bytes([
            otk_block[24],
            otk_block[25],
            otk_block[26],
            otk_block[27],
        ]))
        + (f1 >> 32);
    let f3: u64 = u64::from((h[3] >> 18) | (h[4] << 8))
        + u64::from(u32::from_le_bytes([
            otk_block[28],
            otk_block[29],
            otk_block[30],
            otk_block[31],
        ]))
        + (f2 >> 32);
    let mut tag: [u8; AEAD_TAG_LEN] = [0u8; AEAD_TAG_LEN];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

/// Performs constant-time equality verification over two 16-byte Poly1305 authentication tags.
///
/// # Arguments
///
/// - `&[u8; AEAD_TAG_LEN]` - Expected tag.
/// - `&[u8]` - Candidate tag slice (must be 16 bytes).
///
/// # Returns
///
/// - `bool` - `true` iff both 16-byte tags match identically.
#[inline(always)]
pub(crate) fn ct_eq_tag_16(expected: &[u8; AEAD_TAG_LEN], actual: &[u8]) -> bool {
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    while i < AEAD_TAG_LEN {
        diff |= expected[i] ^ actual[i];
        i += 1;
    }
    diff == 0
}

/// Encrypts `plaintext` with RFC 8439 ChaCha20-Poly1305 returning `ciphertext || tag16`.
///
/// # Arguments
///
/// - `&[u8; AEAD_KEY_LEN]` - 256-bit key.
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit nonce.
/// - `&[&[u8]]` - Zero-copy AAD segments.
/// - `&[u8]` - Plaintext bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Authenticated `ciphertext || tag16` payload.
#[inline]
pub(crate) fn aead_seal(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad_parts: &[&[u8]],
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(plaintext.len() + AEAD_TAG_LEN);
    out.extend_from_slice(plaintext);
    chacha20_apply_keystream(key, 1, nonce, &mut out);
    let tag: [u8; AEAD_TAG_LEN] = compute_aead_poly1305_tag(key, nonce, aad_parts, &out);
    out.extend_from_slice(&tag);
    out
}

/// Authenticates and decrypts `sealed` (`ciphertext || tag16`) with RFC 8439 ChaCha20-Poly1305.
///
/// # Arguments
///
/// - `&[u8; AEAD_KEY_LEN]` - 256-bit key.
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit nonce.
/// - `&[&[u8]]` - Zero-copy AAD segments.
/// - `&[u8]` - Input `ciphertext || tag16` slice (`len >= 16`).
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Decrypted plaintext on valid tag, or `None` on authentication failure.
#[inline]
pub(crate) fn aead_open(
    key: &[u8; AEAD_KEY_LEN],
    nonce: &[u8; AEAD_NONCE_LEN],
    aad_parts: &[&[u8]],
    sealed: &[u8],
) -> Option<Vec<u8>> {
    let ct_len: usize = sealed.len() - AEAD_TAG_LEN;
    let (ct, tag_slice): (&[u8], &[u8]) = sealed.split_at(ct_len);
    let expected: [u8; AEAD_TAG_LEN] = compute_aead_poly1305_tag(key, nonce, aad_parts, ct);
    if !ct_eq_tag_16(&expected, tag_slice) {
        return None;
    }
    let mut plain: Vec<u8> = Vec::with_capacity(ct_len);
    plain.extend_from_slice(ct);
    chacha20_apply_keystream(key, 1, nonce, &mut plain);
    Some(plain)
}

/// Encodes a 12-byte nonce directly into an unpadded 16-byte RFC 4648 Base64URL stack buffer.
///
/// # Arguments
///
/// - `&[u8; AEAD_NONCE_LEN]` - 96-bit AEAD nonce.
/// - `&'a mut [MaybeUninit<u8>; NONCE_B64URL_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&'a str` - 16-character Base64URL ASCII slice.
#[inline(always)]
pub(crate) fn encode_nonce_b64url_stack<'a>(
    nonce: &[u8; AEAD_NONCE_LEN],
    buf: &'a mut [MaybeUninit<u8>; NONCE_B64URL_LEN],
) -> &'a str {
    let mut i: usize = 0;
    let mut o: usize = 0;
    while i < AEAD_NONCE_LEN {
        let b0: usize = usize::from(nonce[i]);
        let b1: usize = usize::from(nonce[i + 1]);
        let b2: usize = usize::from(nonce[i + 2]);
        buf[o].write(B64URL_ENCODE_TABLE[b0 >> 2]);
        buf[o + 1].write(B64URL_ENCODE_TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]);
        buf[o + 2].write(B64URL_ENCODE_TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)]);
        buf[o + 3].write(B64URL_ENCODE_TABLE[b2 & 0x3F]);
        i += 3;
        o += 4;
    }
    // SAFETY: All 16 bytes of `buf` were initialized from `B64URL_ENCODE_TABLE` (pure ASCII).
    unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), NONCE_B64URL_LEN)) }
}

/// Decodes a Base64URL-encoded 96-bit (12-byte) AEAD nonce header without allocating.
///
/// # Arguments
///
/// - `&str` - Trimmed Base64URL nonce header value (`16` ASCII bytes).
///
/// # Returns
///
/// - `Option<[u8; AEAD_NONCE_LEN]>` - Decoded 12-byte nonce, or `None` if malformed.
#[inline]
pub(crate) fn decode_nonce_b64url(raw: &str) -> Option<[u8; AEAD_NONCE_LEN]> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.len() != NONCE_B64URL_LEN {
        return None;
    }
    let mut out: [u8; AEAD_NONCE_LEN] = [0u8; AEAD_NONCE_LEN];
    let mut i: usize = 0;
    let mut o: usize = 0;
    while i < NONCE_B64URL_LEN {
        let v0: u8 = B64URL_DECODE_TABLE[usize::from(bytes[i])];
        let v1: u8 = B64URL_DECODE_TABLE[usize::from(bytes[i + 1])];
        let v2: u8 = B64URL_DECODE_TABLE[usize::from(bytes[i + 2])];
        let v3: u8 = B64URL_DECODE_TABLE[usize::from(bytes[i + 3])];
        let v01: u8 = v0 | v1;
        let v23: u8 = v2 | v3;
        if (v01 | v23) == B64URL_INVALID {
            return None;
        }
        out[o] = (v0 << 2) | (v1 >> 4);
        out[o + 1] = (v1 << 4) | (v2 >> 2);
        out[o + 2] = (v2 << 6) | v3;
        i += 4;
        o += 3;
    }
    Some(out)
}

/// Encodes arbitrary bytes into unpadded RFC 4648 URL-safe Base64 ASCII bytes.
///
/// # Arguments
///
/// - `&[u8]` - Raw binary bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Unpadded Base64URL ASCII bytes.
pub(crate) fn encode_b64url(input: &[u8]) -> Vec<u8> {
    let full_groups: usize = input.len() / 3;
    let rem: usize = input.len() % 3;
    let out_len: usize = full_groups * 4 + if rem == 0 { 0 } else { rem + 1 };
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut i: usize = 0;
    while i + 3 <= input.len() {
        let b0: usize = usize::from(input[i]);
        let b1: usize = usize::from(input[i + 1]);
        let b2: usize = usize::from(input[i + 2]);
        out.push(B64URL_ENCODE_TABLE[b0 >> 2]);
        out.push(B64URL_ENCODE_TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push(B64URL_ENCODE_TABLE[((b1 & 0x0F) << 2) | (b2 >> 6)]);
        out.push(B64URL_ENCODE_TABLE[b2 & 0x3F]);
        i += 3;
    }
    if rem == 1 {
        let b0: usize = usize::from(input[i]);
        out.push(B64URL_ENCODE_TABLE[b0 >> 2]);
        out.push(B64URL_ENCODE_TABLE[(b0 & 0x03) << 4]);
    } else if rem == 2 {
        let b0: usize = usize::from(input[i]);
        let b1: usize = usize::from(input[i + 1]);
        out.push(B64URL_ENCODE_TABLE[b0 >> 2]);
        out.push(B64URL_ENCODE_TABLE[((b0 & 0x03) << 4) | (b1 >> 4)]);
        out.push(B64URL_ENCODE_TABLE[(b1 & 0x0F) << 2]);
    }
    out
}

/// Decodes unpadded or `=`-padded RFC 4648 URL-safe Base64 ASCII bytes.
///
/// # Arguments
///
/// - `&[u8]` - Base64URL ASCII bytes.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Decoded binary bytes, or `None` on invalid syntax or non-canonical trailing bits.
pub(crate) fn decode_b64url(raw: &[u8]) -> Option<Vec<u8>> {
    let mut trimmed: &[u8] = raw.trim_ascii();
    while trimmed.last() == Some(&BYTE_EQUALS) {
        trimmed = &trimmed[..trimmed.len() - 1];
    }
    let rem: usize = trimmed.len() & 3;
    if rem == 1 {
        return None;
    }
    let full_groups: usize = trimmed.len() >> 2;
    let out_len: usize = full_groups * 3 + if rem == 0 { 0 } else { rem - 1 };
    let mut out: Vec<u8> = Vec::with_capacity(out_len);
    let mut i: usize = 0;
    while i + 4 <= trimmed.len() {
        let v0: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i])];
        let v1: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 1])];
        let v2: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 2])];
        let v3: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 3])];
        let v01: u8 = v0 | v1;
        let v23: u8 = v2 | v3;
        if (v01 | v23) == B64URL_INVALID {
            return None;
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
        out.push((v2 << 6) | v3);
        i += 4;
    }
    if rem == 2 {
        let v0: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i])];
        let v1: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 1])];
        let invalid: bool = (v0 | v1) == B64URL_INVALID;
        if invalid || (v1 & 0x0F) != 0 {
            return None;
        }
        out.push((v0 << 2) | (v1 >> 4));
    } else if rem == 3 {
        let v0: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i])];
        let v1: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 1])];
        let v2: u8 = B64URL_DECODE_TABLE[usize::from(trimmed[i + 2])];
        let v01: u8 = v0 | v1;
        if (v01 | v2) == B64URL_INVALID || (v2 & 0x03) != 0 {
            return None;
        }
        out.push((v0 << 2) | (v1 >> 4));
        out.push((v1 << 4) | (v2 >> 2));
    }
    Some(out)
}

/// Parses an `X-Payload-Enc` header (`v1;kid=<id>;alg=chacha20poly1305[;mode=bin|b64u]`) using SIMD semicolon scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `X-Payload-Enc` header value.
///
/// # Returns
///
/// - `Option<ParsedEnvelope<'a>>` - Borrowed `(kid, optional_wire_mode)`, or `None` if malformed.
#[inline]
pub(crate) fn parse_envelope_header<'a>(raw: &'a str) -> Option<ParsedEnvelope<'a>> {
    let mut rest: &[u8] = raw.as_bytes();
    let mut saw_v1: bool = false;
    let mut kid_opt: Option<&'a str> = None;
    let mut saw_alg: bool = false;
    let mut mode_opt: Option<PayloadWireMode> = None;
    let base_ptr: usize = raw.as_ptr() as usize;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if !trimmed.is_empty() {
            let offset: usize = (trimmed.as_ptr() as usize) - base_ptr;
            let token: &'a str = &raw[offset..offset + trimmed.len()];
            if token == PAYLOAD_ENC_VERSION_V1 {
                saw_v1 = true;
            } else if let Some(kid_val) = token.strip_prefix(ENV_KID_PREFIX) {
                let k: &'a str = kid_val.trim();
                if k.is_empty() || k.len() > MAX_KID_LEN {
                    return None;
                }
                kid_opt = Some(k);
            } else if let Some(alg_val) = token.strip_prefix(ENV_ALG_PREFIX) {
                if !alg_val
                    .trim()
                    .eq_ignore_ascii_case(PAYLOAD_ENC_ALG_CHACHA20_POLY1305)
                {
                    return None;
                }
                saw_alg = true;
            } else {
                let mode_val: &str = token.strip_prefix(ENV_MODE_PREFIX)?;
                let m: &str = mode_val.trim();
                if m.eq_ignore_ascii_case(ENV_MODE_BINARY) {
                    mode_opt = Some(PayloadWireMode::Binary);
                } else if m.eq_ignore_ascii_case(ENV_MODE_B64URL) {
                    mode_opt = Some(PayloadWireMode::Base64Url);
                } else {
                    return None;
                }
            }
        }
        if next.is_empty() {
            break;
        }
        rest = next;
    }
    if !saw_v1 || !saw_alg {
        return None;
    }
    let kid: &'a str = kid_opt?;
    Some((kid, mode_opt))
}

/// Validates an RFC 9110 HTTP header token name and returns its normalized lowercase string.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `PayloadEncryptResult<Box<str>>` - Lowercased header name or [`PayloadEncryptError::InvalidHeaderName`].
pub(crate) fn normalize_header_name(raw: &str) -> PayloadEncryptResult<Box<str>> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(PayloadEncryptError::InvalidHeaderName(raw.to_owned()));
    }
    for &b in trimmed.as_bytes() {
        if !b.is_ascii_alphanumeric() && !HTTP_TOKEN_EXTRA_BYTES.contains(&b) {
            return Err(PayloadEncryptError::InvalidHeaderName(raw.to_owned()));
        }
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates an HTTP header value rejecting empty values and control bytes.
///
/// # Arguments
///
/// - `&str` - Candidate header value.
///
/// # Returns
///
/// - `PayloadEncryptResult<Box<str>>` - Trimmed header value or [`PayloadEncryptError::InvalidHeaderValue`].
pub(crate) fn validate_header_value(raw: &str) -> PayloadEncryptResult<Box<str>> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || has_ctl_bytes_simd(raw.as_bytes()) {
        return Err(PayloadEncryptError::InvalidHeaderValue(raw.to_owned()));
    }
    Ok(trimmed.into())
}

/// Validates a key identifier (`kid`) token (`1..=64` printable non-semicolon/whitespace bytes).
///
/// # Arguments
///
/// - `&str` - Candidate key identifier.
///
/// # Returns
///
/// - `PayloadEncryptResult<Box<str>>` - Validated `kid` or error.
pub(crate) fn validate_kid(raw: &str) -> PayloadEncryptResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_KID_LEN {
        return Err(PayloadEncryptError::InvalidKid(raw.to_owned()));
    }
    for &b in bytes {
        if !b.is_ascii_alphanumeric() && b != BYTE_HYPHEN && b != BYTE_UNDERSCORE && b != BYTE_DOT {
            return Err(PayloadEncryptError::InvalidKid(raw.to_owned()));
        }
    }
    Ok(raw.into())
}

/// Validates and normalizes a `/`-anchored route path or prefix rule.
///
/// # Arguments
///
/// - `&str` - Raw route rule string.
///
/// # Returns
///
/// - `PayloadEncryptResult<Box<str>>` - Normalized path rule or [`PayloadEncryptError::InvalidRouteRule`].
pub(crate) fn normalize_route_rule(raw: &str) -> PayloadEncryptResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes_simd(bytes)
        || find_byte_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(PayloadEncryptError::InvalidRouteRule(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw HTTP request path (possibly with `?query` or trailing `/`).
///
/// # Returns
///
/// - `&'a str` - Borrowed normalized path slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path<'a>(path: &'a str) -> &'a str {
    let base: &'a str = match find_byte_simd(path.as_bytes(), BYTE_QUESTION) {
        Some(pos) => &path[..pos],
        None => path,
    };
    let bytes: &[u8] = base.as_bytes();
    if bytes.is_empty() {
        return ROOT_PATH;
    }
    if bytes.len() == 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return base;
    }
    let trimmed: &'a str = base.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes starting with `/`.
/// - `usize` - Minimum path length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[inline(always)]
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

/// Maps a byte length into its saturating 64-bit length mask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Checks whether normalized `path` matches segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized route prefix rule.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < plen {
        return false;
    }
    if bytes.len() > plen && bytes[plen] != BYTE_SLASH {
        return false;
    }
    bytes[plen - 1] == pb[plen - 1] && &bytes[..plen] == pb
}

/// Compiles exact paths and segment-bounded prefixes into a 256-bit prefiltered [`CompiledRouteSet`].
///
/// # Arguments
///
/// - `&[String]` - Configured exact paths.
/// - `&[String]` - Configured segment-bounded prefixes.
///
/// # Returns
///
/// - `PayloadEncryptResult<CompiledRouteSet>` - Compiled matcher or [`PayloadEncryptError::InvalidRouteRule`].
pub(crate) fn compile_route_set(
    raw_paths: &[String],
    raw_prefixes: &[String],
) -> PayloadEncryptResult<CompiledRouteSet> {
    let mut exacts: Vec<Box<str>> = Vec::with_capacity(raw_paths.len());
    let mut exact_min_len: usize = usize::MAX;
    let mut exact_max_len: usize = 0;
    let mut exact_has_root: bool = false;
    let mut exact_len_mask: u64 = 0;
    for raw in raw_paths {
        let norm: Box<str> = normalize_route_rule(raw)?;
        if !exacts.contains(&norm) {
            let nlen: usize = norm.len();
            if nlen == 1 {
                exact_has_root = true;
            } else {
                exact_len_mask |= len_bit(nlen);
                if nlen < exact_min_len {
                    exact_min_len = nlen;
                }
                if nlen > exact_max_len {
                    exact_max_len = nlen;
                }
            }
            exacts.push(norm);
        }
    }
    let mut exact_mask: [u64; 4] = [0u64; 4];
    for p in &exacts {
        let pb: &[u8] = p.as_bytes();
        if pb.len() >= 2 {
            let bit: usize = path_filter_bit(pb, exact_min_len);
            exact_mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    let (exact_small, exact_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
        if exacts.len() <= EXACT_SET_THRESHOLD {
            (exacts.into_boxed_slice(), None)
        } else {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in exacts {
                let _: bool = set.insert(p.into_string());
            }
            (Box::new([]), Some(set))
        };
    let mut prefixes: Vec<String> = Vec::with_capacity(raw_prefixes.len());
    let mut prefix_min_len: usize = usize::MAX;
    let mut prefix_has_root: bool = false;
    for raw in raw_prefixes {
        let norm: String = normalize_route_rule(raw)?.into_string();
        if !prefixes.contains(&norm) {
            let nlen: usize = norm.len();
            if nlen == 1 {
                prefix_has_root = true;
            } else if nlen < prefix_min_len {
                prefix_min_len = nlen;
            }
            prefixes.push(norm);
        }
    }
    prefixes.sort_by_key(|a: &String| Reverse(a.len()));
    let mut prefix_mask: [u64; 4] = [0u64; 4];
    for p in &prefixes {
        let pb: &[u8] = p.as_bytes();
        if pb.len() >= 2 {
            let bit: usize = path_filter_bit(pb, prefix_min_len);
            prefix_mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    let prefixes_boxed: Box<[Box<str>]> = prefixes
        .into_iter()
        .map(String::into_boxed_str)
        .collect::<Vec<Box<str>>>()
        .into_boxed_slice();
    let has_entries: bool =
        !exact_small.is_empty() || exact_set.is_some() || !prefixes_boxed.is_empty();
    Ok(CompiledRouteSet {
        has_entries,
        exact_small,
        exact_set,
        exact_mask,
        exact_len_mask,
        exact_min_len,
        exact_max_len,
        exact_has_root,
        prefixes: prefixes_boxed,
        prefix_mask,
        prefix_min_len,
        prefix_has_root,
    })
}

/// Evaluates whether normalized `lookup` path matches `routes` using 256-bit and 64-bit prefilters.
///
/// # Arguments
///
/// - `&CompiledRouteSet` - Compiled exact and prefix route matcher.
/// - `&str` - Normalized incoming request path.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_route_set(routes: &CompiledRouteSet, lookup: &str) -> bool {
    if !routes.has_entries {
        return false;
    }
    let bytes: &[u8] = lookup.as_bytes();
    let len: usize = bytes.len();
    if routes.exact_has_root && len == 1 && bytes[0] == BYTE_SLASH {
        return true;
    }
    if len >= routes.exact_min_len
        && len <= routes.exact_max_len
        && (routes.exact_len_mask & len_bit(len)) != 0
    {
        let bit: usize = path_filter_bit(bytes, routes.exact_min_len);
        if (routes.exact_mask[bit >> 6] & (1u64 << (bit & 63))) != 0 {
            if let Some(set) = &routes.exact_set {
                if set.contains(lookup) {
                    return true;
                }
            } else {
                for exact in routes.exact_small.iter() {
                    if exact.as_ref() == lookup {
                        return true;
                    }
                }
            }
        }
    }
    if !routes.prefixes.is_empty() {
        if routes.prefix_has_root {
            return true;
        }
        if len >= routes.prefix_min_len {
            let bit: usize = path_filter_bit(bytes, routes.prefix_min_len);
            if (routes.prefix_mask[bit >> 6] & (1u64 << (bit & 63))) != 0 {
                for prefix in routes.prefixes.iter() {
                    if matches_segment_prefix(lookup, prefix.as_ref()) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Formats a `u64` integer into an uninitialized 20-byte stack buffer without allocating.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; U64_STACK_CAP]` - Stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut [MaybeUninit<u8>; U64_STACK_CAP]) -> &str {
    let mut pos: usize = U64_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: Bytes in `pos..U64_STACK_CAP` were initialized with ASCII decimal digits above.
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            U64_STACK_CAP - pos,
        ))
    }
}

/// Builds a pre-frozen HTTP/1.1 `(full_wire, head_wire)` rejection frame pair.
///
/// # Arguments
///
/// - `&str` - HTTP/1.1 status line ending with `\r\n`.
/// - `&str` - Frozen `Content-Type` header value.
/// - `&[u8]` - Frozen response body bytes.
/// - `bool` - Whether `X-Payload-Enc-Status: rejected` is embedded in the frozen wire frame.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire, head_wire)`.
pub(crate) fn build_frozen_reject_pair(
    status_line: &str,
    content_type: &str,
    body: &[u8],
    emit_status_header: bool,
) -> FrozenWirePair {
    let mut cl_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    let cl_str: &str = format_u64_stack(body.len() as u64, &mut cl_buf);
    let mut head: Vec<u8> = Vec::with_capacity(256);
    head.extend_from_slice(status_line.as_bytes());
    head.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
    head.extend_from_slice(content_type.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    head.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    head.extend_from_slice(cl_str.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    if emit_status_header {
        head.extend_from_slice(WIRE_HDR_STATUS.as_bytes());
        head.extend_from_slice(LABEL_REJECTED.as_bytes());
        head.extend_from_slice(CRLF.as_bytes());
    }
    head.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    let mut full: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    full.extend_from_slice(&head);
    full.extend_from_slice(body);
    (Arc::from(full), Arc::from(head))
}

/// Scans `enc_header`, `nonce_header`, and optional `tenant_aad_header` in a single pass on compact maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map (lowercase keys).
/// - `&str` - Lowercased envelope header name.
/// - `&str` - Lowercased nonce header name.
/// - `Option<&str>` - Optional lowercased tenant AAD header name.
///
/// # Returns
///
/// - `ScannedEncryptHeaders<'a>` - Borrowed `(enc_val, nonce_val, tenant_val)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_encrypt_headers<'a>(
    headers: &'a RequestHeaders,
    enc_name: &str,
    nonce_name: &str,
    tenant_name: Option<&str>,
) -> ScannedEncryptHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut enc: Option<&'a str> = None;
        let mut nonce: Option<&'a str> = None;
        let mut tenant: Option<&'a str> = None;
        for (k, v) in headers.iter() {
            if k.as_str() == enc_name {
                enc = v.back().map(String::as_str);
            } else if k.as_str() == nonce_name {
                nonce = v.back().map(String::as_str);
            } else if let Some(t_name) = tenant_name
                && k.as_str() == t_name
            {
                tenant = v.back().map(String::as_str);
            }
        }
        return (enc, nonce, tenant);
    }
    let enc: Option<&'a str> = headers
        .get(enc_name)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    let nonce: Option<&'a str> = headers
        .get(nonce_name)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    let tenant: Option<&'a str> = tenant_name.and_then(|t_name: &str| {
        headers
            .get(t_name)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str)
    });
    (enc, nonce, tenant)
}

/// Inserts or updates a lowercase response header in place, reusing `String` capacity on compact maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, lower_name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_name)
    };
    if let Some(vals) = existing_opt {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Updates an existing `Content-Length` header on `headers` in place if present.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Request header map.
/// - `usize` - New body length in bytes.
#[inline]
pub(crate) fn update_request_content_length_if_present(
    headers: &mut RequestHeaders,
    new_len: usize,
) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == CONTENT_LENGTH)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(CONTENT_LENGTH)
    };
    if let Some(vals) = existing_opt {
        let mut buf: [MaybeUninit<u8>; U64_STACK_CAP] =
            [const { MaybeUninit::uninit() }; U64_STACK_CAP];
        let len_str: &str = format_u64_stack(new_len as u64, &mut buf);
        if let Some(first) = vals.front_mut() {
            first.clear();
            first.push_str(len_str);
            vals.truncate(1);
        } else {
            vals.push_back(len_str.to_owned());
        }
    }
}

/// Stores [`PayloadEncryptSummary`] in `ctx`, reusing any uniquely owned keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PayloadEncryptSummary` - Summary snapshot to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_summary_slot(ctx: &mut Context, summary: PayloadEncryptSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PayloadEncryptSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads the stored [`PayloadEncryptSummary`] from `ctx` without SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PayloadEncryptSummary>` - Cloned summary snapshot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_summary_slot(ctx: &Context) -> Option<PayloadEncryptSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)?
    };
    slot.downcast_ref::<PayloadEncryptSummary>().cloned()
}

/// Updates the stored [`PayloadEncryptSummary`] in `ctx` after outbound response encryption.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request/response context.
/// - `&str` - Active key identifier used to seal the response.
/// - `PayloadWireMode` - Wire mode used for response encoding.
/// - `usize` - Encrypted response wire byte length.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn update_summary_response_encrypted(
    ctx: &mut Context,
    active_kid: &str,
    wire_mode: PayloadWireMode,
    ciphertext_bytes: usize,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PayloadEncryptSummary>()
        {
            existing.response_encrypted = true;
            existing.response_ciphertext_bytes = ciphertext_bytes;
            existing.wire_mode = wire_mode;
            if existing.kid.is_none() {
                existing.kid = Some(active_kid.to_owned());
            }
            if !existing.request_decrypted {
                existing.decision = PayloadEncryptDecision::EncryptedResponse;
            }
            return;
        }
        let mut updated: PayloadEncryptSummary = slot
            .downcast_ref::<PayloadEncryptSummary>()
            .cloned()
            .unwrap_or_default();
        updated.response_encrypted = true;
        updated.response_ciphertext_bytes = ciphertext_bytes;
        updated.wire_mode = wire_mode;
        if updated.kid.is_none() {
            updated.kid = Some(active_kid.to_owned());
        }
        if !updated.request_decrypted {
            updated.decision = PayloadEncryptDecision::EncryptedResponse;
        }
        *slot = Arc::new(updated);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(PayloadEncryptSummary {
            decision: PayloadEncryptDecision::EncryptedResponse,
            kid: Some(active_kid.to_owned()),
            wire_mode,
            request_decrypted: false,
            used_grace_key: false,
            response_encrypted: true,
            blocked: false,
            monitored: false,
            bypassed: false,
            request_plaintext_bytes: 0,
            response_ciphertext_bytes: ciphertext_bytes,
        }),
    );
}

/// Stashes a pending synchronous rejection in `ctx` for `try_handle_sync -> handle` handoff.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingRejectKind` - Staged HTTP error classification (`400`/`401`/`413`/`422`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_pending_reject(ctx: &mut Context, kind: PendingRejectKind) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_PENDING_REJECT_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_PENDING_REJECT_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PendingRejectSlot>()
        {
            existing.pending = Some(kind);
            return;
        }
        *slot = Arc::new(PendingRejectSlot {
            pending: Some(kind),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingRejectSlot {
            pending: Some(kind),
        }),
    );
}

/// Consumes any staged [`PendingRejectKind`] from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PendingRejectKind>` - Staged rejection kind, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> Option<PendingRejectKind> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ATTR_PENDING_REJECT_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_PENDING_REJECT_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingRejectSlot>()
    {
        return existing.pending.take();
    }
    None
}

/// Converts an HTTP [`Method`] into its canonical uppercase ASCII byte slice for AAD binding.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `&[u8]` - Canonical method byte slice.
#[inline(always)]
pub(crate) fn method_aad_bytes(method: &Method) -> &[u8] {
    match method {
        Method::Get => GET.as_bytes(),
        Method::Post => POST.as_bytes(),
        Method::Put => PUT.as_bytes(),
        Method::Delete => DELETE.as_bytes(),
        Method::Patch => PATCH.as_bytes(),
        Method::Head => HEAD.as_bytes(),
        Method::Options => OPTIONS.as_bytes(),
        Method::Connect => CONNECT.as_bytes(),
        Method::Trace => TRACE.as_bytes(),
        Method::Unknown(custom) => custom.as_bytes(),
    }
}
