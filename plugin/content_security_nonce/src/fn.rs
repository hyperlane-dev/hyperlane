use super::*;

/// Returns the calling worker thread's cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPES`).
///
/// # Returns
///
/// - `usize` - Worker-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Advances a SplitMix64 mixing state for deterministic seed hardening and domain separation.
///
/// # Arguments
///
/// - `&mut u64` - Mutable 64-bit SplitMix state.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit output word.
#[inline(always)]
pub(crate) fn splitmix64_next(state: &mut u64) -> u64 {
    *state = state.wrapping_add(SPLITMIX_GAMMA);
    let mut z: u64 = *state;
    z = (z ^ (z >> 30)).wrapping_mul(SPLITMIX_MUL1);
    z = (z ^ (z >> 27)).wrapping_mul(SPLITMIX_MUL2);
    z ^ (z >> 31)
}

/// Performs one RFC 8439 §2.1 ChaCha20 quarter round in place on `state` for portable fallback targets.
///
/// # Arguments
///
/// - `&mut [u32; 16]` - 16-word ChaCha20 working matrix.
/// - `usize` - First word index `a`.
/// - `usize` - Second word index `b`.
/// - `usize` - Third word index `c`.
/// - `usize` - Fourth word index `d`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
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

/// Computes one 64-byte RFC 8439 §2.3 ChaCha20 keystream block using 4-lane NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u32; 8]` - 256-bit ChaCha20 key words.
/// - `u32` - 32-bit block counter.
/// - `&[u32; 3]` - 96-bit ChaCha20 nonce words.
///
/// # Returns
///
/// - `[u8; CHACHA_BLOCK_BYTES]` - Generated 64-byte keystream block.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn chacha20_block(
    key: &[u32; 8],
    counter: u32,
    nonce: &[u32; 3],
) -> [u8; CHACHA_BLOCK_BYTES] {
    let initial: [u32; 16] = [
        CHACHA_CONSTANTS[0],
        CHACHA_CONSTANTS[1],
        CHACHA_CONSTANTS[2],
        CHACHA_CONSTANTS[3],
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        counter,
        nonce[0],
        nonce[1],
        nonce[2],
    ];
    #[cfg(target_arch = "aarch64")]
    {
        let mut out_words: [u32; 16] = [0u32; 16];
        unsafe {
            let p: *const u32 = initial.as_ptr();
            let orig0: uint32x4_t = vld1q_u32(p);
            let orig1: uint32x4_t = vld1q_u32(p.add(4));
            let orig2: uint32x4_t = vld1q_u32(p.add(8));
            let orig3: uint32x4_t = vld1q_u32(p.add(12));
            let mut r0: uint32x4_t = orig0;
            let mut r1: uint32x4_t = orig1;
            let mut r2: uint32x4_t = orig2;
            let mut r3: uint32x4_t = orig3;
            let mut round: usize = 0;
            while round < 10 {
                r0 = vaddq_u32(r0, r1);
                r3 = veorq_u32(r3, r0);
                r3 = vorrq_u32(vshlq_n_u32::<16>(r3), vshrq_n_u32::<16>(r3));
                r2 = vaddq_u32(r2, r3);
                r1 = veorq_u32(r1, r2);
                r1 = vorrq_u32(vshlq_n_u32::<12>(r1), vshrq_n_u32::<20>(r1));
                r0 = vaddq_u32(r0, r1);
                r3 = veorq_u32(r3, r0);
                r3 = vorrq_u32(vshlq_n_u32::<8>(r3), vshrq_n_u32::<24>(r3));
                r2 = vaddq_u32(r2, r3);
                r1 = veorq_u32(r1, r2);
                r1 = vorrq_u32(vshlq_n_u32::<7>(r1), vshrq_n_u32::<25>(r1));
                r1 = vextq_u32::<1>(r1, r1);
                r2 = vextq_u32::<2>(r2, r2);
                r3 = vextq_u32::<3>(r3, r3);
                r0 = vaddq_u32(r0, r1);
                r3 = veorq_u32(r3, r0);
                r3 = vorrq_u32(vshlq_n_u32::<16>(r3), vshrq_n_u32::<16>(r3));
                r2 = vaddq_u32(r2, r3);
                r1 = veorq_u32(r1, r2);
                r1 = vorrq_u32(vshlq_n_u32::<12>(r1), vshrq_n_u32::<20>(r1));
                r0 = vaddq_u32(r0, r1);
                r3 = veorq_u32(r3, r0);
                r3 = vorrq_u32(vshlq_n_u32::<8>(r3), vshrq_n_u32::<24>(r3));
                r2 = vaddq_u32(r2, r3);
                r1 = veorq_u32(r1, r2);
                r1 = vorrq_u32(vshlq_n_u32::<7>(r1), vshrq_n_u32::<25>(r1));
                r1 = vextq_u32::<3>(r1, r1);
                r2 = vextq_u32::<2>(r2, r2);
                r3 = vextq_u32::<1>(r3, r3);
                round += 1;
            }
            let dst: *mut u32 = out_words.as_mut_ptr();
            vst1q_u32(dst, vaddq_u32(r0, orig0));
            vst1q_u32(dst.add(4), vaddq_u32(r1, orig1));
            vst1q_u32(dst.add(8), vaddq_u32(r2, orig2));
            vst1q_u32(dst.add(12), vaddq_u32(r3, orig3));
        }
        let mut out: [u8; CHACHA_BLOCK_BYTES] = [0u8; CHACHA_BLOCK_BYTES];
        unsafe {
            copy_nonoverlapping(
                out_words.as_ptr().cast::<u8>(),
                out.as_mut_ptr(),
                CHACHA_BLOCK_BYTES,
            );
        }
        out
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut out: [u8; CHACHA_BLOCK_BYTES] = [0u8; CHACHA_BLOCK_BYTES];
        unsafe {
            let p: *const __m128i = initial.as_ptr().cast::<__m128i>();
            let orig0: __m128i = _mm_loadu_si128(p);
            let orig1: __m128i = _mm_loadu_si128(p.add(1));
            let orig2: __m128i = _mm_loadu_si128(p.add(2));
            let orig3: __m128i = _mm_loadu_si128(p.add(3));
            let mut r0: __m128i = orig0;
            let mut r1: __m128i = orig1;
            let mut r2: __m128i = orig2;
            let mut r3: __m128i = orig3;
            let mut round: usize = 0;
            while round < 10 {
                r0 = _mm_add_epi32(r0, r1);
                r3 = _mm_xor_si128(r3, r0);
                r3 = _mm_or_si128(_mm_slli_epi32::<16>(r3), _mm_srli_epi32::<16>(r3));
                r2 = _mm_add_epi32(r2, r3);
                r1 = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32::<12>(r1), _mm_srli_epi32::<20>(r1));
                r0 = _mm_add_epi32(r0, r1);
                r3 = _mm_xor_si128(r3, r0);
                r3 = _mm_or_si128(_mm_slli_epi32::<8>(r3), _mm_srli_epi32::<24>(r3));
                r2 = _mm_add_epi32(r2, r3);
                r1 = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32::<7>(r1), _mm_srli_epi32::<25>(r1));
                r1 = _mm_shuffle_epi32::<0x39>(r1);
                r2 = _mm_shuffle_epi32::<0x4E>(r2);
                r3 = _mm_shuffle_epi32::<0x93>(r3);
                r0 = _mm_add_epi32(r0, r1);
                r3 = _mm_xor_si128(r3, r0);
                r3 = _mm_or_si128(_mm_slli_epi32::<16>(r3), _mm_srli_epi32::<16>(r3));
                r2 = _mm_add_epi32(r2, r3);
                r1 = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32::<12>(r1), _mm_srli_epi32::<20>(r1));
                r0 = _mm_add_epi32(r0, r1);
                r3 = _mm_xor_si128(r3, r0);
                r3 = _mm_or_si128(_mm_slli_epi32::<8>(r3), _mm_srli_epi32::<24>(r3));
                r2 = _mm_add_epi32(r2, r3);
                r1 = _mm_xor_si128(r1, r2);
                r1 = _mm_or_si128(_mm_slli_epi32::<7>(r1), _mm_srli_epi32::<25>(r1));
                r1 = _mm_shuffle_epi32::<0x93>(r1);
                r2 = _mm_shuffle_epi32::<0x4E>(r2);
                r3 = _mm_shuffle_epi32::<0x39>(r3);
                round += 1;
            }
            let dst: *mut __m128i = out.as_mut_ptr().cast::<__m128i>();
            _mm_storeu_si128(dst, _mm_add_epi32(r0, orig0));
            _mm_storeu_si128(dst.add(1), _mm_add_epi32(r1, orig1));
            _mm_storeu_si128(dst.add(2), _mm_add_epi32(r2, orig2));
            _mm_storeu_si128(dst.add(3), _mm_add_epi32(r3, orig3));
        }
        out
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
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
        let mut out: [u8; CHACHA_BLOCK_BYTES] = [0u8; CHACHA_BLOCK_BYTES];
        let mut idx: usize = 0;
        while idx < 16 {
            let word: [u8; 4] = working[idx].wrapping_add(initial[idx]).to_le_bytes();
            let base: usize = idx * 4;
            out[base] = word[0];
            out[base + 1] = word[1];
            out[base + 2] = word[2];
            out[base + 3] = word[3];
            idx += 1;
        }
        out
    }
}

/// Seeds a fresh thread-local [`ChaChaNonceRng`] from OS entropy hardened with SplitMix64 mixing.
///
/// # Returns
///
/// - `ChaChaNonceRng` - Seeded ChaCha20 CSPRNG ready to emit cryptographic nonces.
pub(crate) fn seed_chacha_nonce_rng() -> ChaChaNonceRng {
    let sys_rng: SystemRandom = SystemRandom::new();
    let mut raw: [u8; 44] = [0u8; 44];
    let _: Result<(), Unspecified> = sys_rng.fill(&mut raw);
    let seq: u64 = NONCE_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut sm: u64 = seq
        ^ u64::from_le_bytes([
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
        ]);
    let mix_a: u64 = splitmix64_next(&mut sm);
    let mix_b: u64 = splitmix64_next(&mut sm);
    let mix_a_bytes: [u8; 8] = mix_a.to_le_bytes();
    let mix_b_bytes: [u8; 8] = mix_b.to_le_bytes();
    let mut i: usize = 0;
    while i < 8 {
        raw[32 + i] ^= mix_a_bytes[i];
        raw[24 + i] ^= mix_b_bytes[i];
        i += 1;
    }
    let key: [u32; 8] = from_fn(|idx: usize| -> u32 {
        let b: usize = idx * 4;
        u32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]])
    });
    let nonce: [u32; 3] = from_fn(|idx: usize| -> u32 {
        let b: usize = 32 + idx * 4;
        u32::from_le_bytes([raw[b], raw[b + 1], raw[b + 2], raw[b + 3]])
    });
    ChaChaNonceRng {
        key,
        nonce,
        counter: 1,
        buffer: [0u8; CHACHA_BLOCK_BYTES],
        offset: CHACHA_BLOCK_BYTES,
    }
}

/// Encodes 12 raw bytes into 16 RFC 4648 §5 Base64URL ASCII bytes using ARM64 NEON `vqtbl4q_u8`.
///
/// # Arguments
///
/// - `&[u8]` - Input slice of at least `12` bytes.
/// - `&mut [u8]` - Output slice of at least `16` bytes.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_base64url_12_neon(input: &[u8], out: &mut [u8]) {
    let mut idx: [u8; 16] = [0u8; 16];
    let mut g: usize = 0;
    while g < 4 {
        let si: usize = g * 3;
        let di: usize = g * 4;
        let w: u32 =
            ((input[si] as u32) << 16) | ((input[si + 1] as u32) << 8) | (input[si + 2] as u32);
        idx[di] = ((w >> 18) & 0x3F) as u8;
        idx[di + 1] = ((w >> 12) & 0x3F) as u8;
        idx[di + 2] = ((w >> 6) & 0x3F) as u8;
        idx[di + 3] = (w & 0x3F) as u8;
        g += 1;
    }
    unsafe {
        let ap: *const u8 = BASE64URL_ALPHABET.as_ptr();
        let tbl: uint8x16x4_t = uint8x16x4_t(
            vld1q_u8(ap),
            vld1q_u8(ap.add(16)),
            vld1q_u8(ap.add(32)),
            vld1q_u8(ap.add(48)),
        );
        let mapped: uint8x16_t = vqtbl4q_u8(tbl, vld1q_u8(idx.as_ptr()));
        vst1q_u8(out.as_mut_ptr(), mapped);
    }
}

/// Encodes 12 raw bytes into 16 RFC 4648 §5 Base64URL ASCII bytes using compile-time x86_64 SSSE3.
///
/// # Arguments
///
/// - `&[u8]` - Input slice of at least `12` bytes.
/// - `&mut [u8]` - Output slice of at least `16` bytes.
#[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_base64url_12_ssse3(input: &[u8], out: &mut [u8]) {
    let mut idx: [u8; 16] = [0u8; 16];
    let mut g: usize = 0;
    while g < 4 {
        let si: usize = g * 3;
        let di: usize = g * 4;
        let w: u32 =
            ((input[si] as u32) << 16) | ((input[si + 1] as u32) << 8) | (input[si + 2] as u32);
        idx[di] = ((w >> 18) & 0x3F) as u8;
        idx[di + 1] = ((w >> 12) & 0x3F) as u8;
        idx[di + 2] = ((w >> 6) & 0x3F) as u8;
        idx[di + 3] = (w & 0x3F) as u8;
        g += 1;
    }
    let lut_bytes: [i8; 16] = [
        71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -17, 32, 65, 0, 0,
    ];
    unsafe {
        let v: __m128i = _mm_loadu_si128(idx.as_ptr().cast::<__m128i>());
        let result: __m128i = _mm_subs_epu8(v, _mm_set1_epi8(51));
        let less: __m128i = _mm_cmpgt_epi8(_mm_set1_epi8(26), v);
        let key: __m128i = _mm_or_si128(result, _mm_and_si128(less, _mm_set1_epi8(13)));
        let lut: __m128i = _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>());
        let offsets: __m128i = _mm_shuffle_epi8(lut, key);
        let encoded: __m128i = _mm_add_epi8(v, offsets);
        _mm_storeu_si128(out.as_mut_ptr().cast::<__m128i>(), encoded);
    }
}

/// Portable SWAR/LUT RFC 4648 §5 Base64URL encoder writing directly into a stack output slice.
///
/// # Arguments
///
/// - `&[u8]` - Raw cryptographic input bytes.
/// - `&mut [u8]` - Stack destination slice.
///
/// # Returns
///
/// - `usize` - Number of Base64URL ASCII bytes written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_base64url_swar(input: &[u8], out: &mut [u8]) -> usize {
    let len: usize = input.len();
    let mut i: usize = 0;
    let mut o: usize = 0;
    while i + 3 <= len {
        let w: u32 =
            ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out[o] = BASE64URL_ALPHABET[((w >> 18) & 0x3F) as usize];
        out[o + 1] = BASE64URL_ALPHABET[((w >> 12) & 0x3F) as usize];
        out[o + 2] = BASE64URL_ALPHABET[((w >> 6) & 0x3F) as usize];
        out[o + 3] = BASE64URL_ALPHABET[(w & 0x3F) as usize];
        i += 3;
        o += 4;
    }
    let rem: usize = len - i;
    if rem == 1 {
        let b0: usize = usize::from(input[i]);
        out[o] = BASE64URL_ALPHABET[b0 >> 2];
        out[o + 1] = BASE64URL_ALPHABET[(b0 & 0x03) << 4];
        out[o + 2] = BASE64_PAD;
        out[o + 3] = BASE64_PAD;
        o += 4;
    } else if rem == 2 {
        let b0: usize = usize::from(input[i]);
        let b1: usize = usize::from(input[i + 1]);
        out[o] = BASE64URL_ALPHABET[b0 >> 2];
        out[o + 1] = BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
        out[o + 2] = BASE64URL_ALPHABET[(b1 & 0x0F) << 2];
        out[o + 3] = BASE64_PAD;
        o += 4;
    }
    o
}

/// Encodes `16`, `24`, or `32` raw bytes into a stack-allocated [`ContentSecurityNonce`] using SIMD when available.
///
/// # Arguments
///
/// - `&[u8]` - Raw cryptographic bytes (`16`, `24`, or `32` bytes).
///
/// # Returns
///
/// - `ContentSecurityNonce` - Stack-allocated Base64URL nonce (`24`, `32`, or `44` bytes).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encode_base64url_stack(input: &[u8]) -> ContentSecurityNonce {
    let mut out: [u8; MAX_NONCE_B64_LEN] = [0u8; MAX_NONCE_B64_LEN];
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = input.len();
        let mut i: usize = 0;
        let mut o: usize = 0;
        while i + 12 <= len {
            encode_base64url_12_neon(&input[i..], &mut out[o..]);
            i += 12;
            o += 16;
        }
        o += encode_base64url_swar(&input[i..], &mut out[o..]);
        ContentSecurityNonce {
            bytes: out,
            len: o as u8,
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        let len: usize = input.len();
        let mut i: usize = 0;
        let mut o: usize = 0;
        while i + 12 <= len {
            encode_base64url_12_ssse3(&input[i..], &mut out[o..]);
            i += 12;
            o += 16;
        }
        o += encode_base64url_swar(&input[i..], &mut out[o..]);
        ContentSecurityNonce {
            bytes: out,
            len: o as u8,
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    #[cfg(not(all(target_arch = "x86_64", target_feature = "ssse3")))]
    {
        let written: usize = encode_base64url_swar(input, &mut out);
        ContentSecurityNonce {
            bytes: out,
            len: written as u8,
        }
    }
}

/// Generates a fresh cryptographic [`ContentSecurityNonce`] of `size` from the thread-local CSPRNG.
///
/// # Arguments
///
/// - `NonceSize` - Entropy bit length (`Bits128`, `Bits192`, or `Bits256`).
///
/// # Returns
///
/// - `ContentSecurityNonce` - Generated stack-allocated Base64URL nonce.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn generate_nonce(size: NonceSize) -> ContentSecurityNonce {
    let raw_len: usize = size.raw_len();
    let mut raw: [u8; NONCE_RAW_LEN_256] = [0u8; NONCE_RAW_LEN_256];
    THREAD_NONCE_RNG.with(|cell: &RefCell<ChaChaNonceRng>| {
        let mut rng: RefMut<'_, ChaChaNonceRng> = cell.borrow_mut();
        rng.fill_bytes(&mut raw[..raw_len]);
    });
    encode_base64url_stack(&raw[..raw_len])
}

/// Finds the first occurrence of `needle` in `bytes` using 16-byte NEON/SSE2 SIMD scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte value.
///
/// # Returns
///
/// - `Option<usize>` - First byte index of `needle`, or `None` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while pos + 16 <= len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(pos)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(pos + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while pos + 16 <= len {
                let eq: __m128i =
                    _mm_cmpeq_epi8(_mm_loadu_si128(ptr.add(pos).cast::<__m128i>()), vneedle);
                let mask: i32 = _mm_movemask_epi8(eq);
                if mask != 0 {
                    return Some(pos + (mask.trailing_zeros() as usize));
                }
                pos += 16;
            }
        }
    }
    while pos < len {
        if bytes[pos] == needle {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Checks whether a response `Content-Type` value represents HTML (`text/html`) or XHTML (`application/xhtml+xml`).
///
/// Uses 16-byte SIMD / 8-byte SWAR ASCII case-folding on the leading media-type token before parameter delimiters.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` response header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type is `text/html` or `application/xhtml+xml`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_html_content_type(raw: &str) -> bool {
    let trimmed: &[u8] = raw.trim_ascii().as_bytes();
    let end: usize = find_byte_simd(trimmed, BYTE_SEMI).unwrap_or(trimmed.len());
    let mut media: &[u8] = &trimmed[..end];
    while let Some(&last) = media.last() {
        if last.is_ascii_whitespace() {
            media = &media[..media.len() - 1];
        } else {
            break;
        }
    }
    let mlen: usize = media.len();
    if mlen == MEDIA_TYPE_TEXT_HTML.len() {
        let w: u64 = u64::from_le_bytes([
            media[0], media[1], media[2], media[3], media[4], media[5], media[6], media[7],
        ]);
        let folded: u64 = w | 0x2020_2000_2020_2020;
        let target: u64 = u64::from_le_bytes(*b"text/htm");
        return folded == target && (media[8] | 0x20) == b'l';
    }
    if mlen == MEDIA_TYPE_XHTML.len() {
        return media.eq_ignore_ascii_case(MEDIA_TYPE_XHTML);
    }
    false
}

/// Validates that `name` is a non-empty RFC 9110 HTTP token within `max_len`.
///
/// # Arguments
///
/// - `&str` - Candidate HTTP token string.
/// - `usize` - Maximum permitted byte length.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline(always)]
pub(crate) fn is_valid_http_token(name: &str, max_len: usize) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    bytes.iter().all(|&b: &u8| HTTP_TOKEN_LUT[usize::from(b)])
}

/// Validates that a CSP directive value is non-empty, bounded, and free of CTL or `;` bytes.
///
/// # Arguments
///
/// - `&str` - Candidate CSP directive value.
///
/// # Returns
///
/// - `bool` - `true` when safe for direct CSP header emission.
#[inline(always)]
pub(crate) fn is_valid_directive_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DIRECTIVE_VALUE_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b >= BYTE_SPACE && b != 0x7F && b != BYTE_SEMI)
}

/// Validates that a reporting endpoint URL is non-empty, bounded, and free of CTL, quotes, or `;`.
///
/// # Arguments
///
/// - `&str` - Candidate collector URL string.
///
/// # Returns
///
/// - `bool` - `true` when safe for `Reporting-Endpoints` or `report-uri`.
#[inline(always)]
pub(crate) fn is_valid_report_url(url: &str) -> bool {
    let bytes: &[u8] = url.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DIRECTIVE_VALUE_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b > BYTE_SPACE && b != 0x7F && b != BYTE_DQUOTE && b != BYTE_SEMI)
}

/// Validates that an HTML placeholder token is 1..=128 printable non-control ASCII bytes.
///
/// # Arguments
///
/// - `&str` - Candidate placeholder string.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline(always)]
pub(crate) fn is_valid_placeholder(placeholder: &str) -> bool {
    let bytes: &[u8] = placeholder.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PLACEHOLDER_LEN {
        return false;
    }
    bytes.iter().all(|&b: &u8| (0x21..=0x7E).contains(&b))
}

/// Validates and normalizes a `/`-anchored route path (removing trailing slashes except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, ContentSecurityNonceError>` - Normalized path or validation error.
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, ContentSecurityNonceError> {
    let trimmed: &str = raw.trim();
    let has_ctl: bool = trimmed.bytes().any(|b: u8| b < BYTE_SPACE || b == 0x7F);
    if !trimmed.starts_with('/') || has_ctl {
        return Err(ContentSecurityNonceError::InvalidPathRule(raw.to_owned()));
    }
    let clean: &str = trimmed.trim_end_matches('/');
    if clean.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(clean.to_owned())
    }
}

/// Computes a 256-bit mixed prefilter byte for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `/`.
/// - `usize` - Minimum non-root entry length (`>= 2`).
///
/// # Returns
///
/// - `u8` - Mixed bit index in `0..=255`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_byte(bytes: &[u8], min_len: usize) -> u8 {
    if min_len >= 3 {
        bytes[1].wrapping_mul(31).wrapping_add(bytes[2])
    } else {
        bytes[1]
    }
}

/// Sets `byte` in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Bit index in `0..=255`.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is set in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Bit index in `0..=255`.
///
/// # Returns
///
/// - `bool` - `true` when set.
#[inline(always)]
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[usize::from(byte >> 6)] & (1u64 << u32::from(byte & 63))) != 0
}

/// Returns the saturating 64-bit length mask bit for `len`.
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

/// Builds a 256-bit mixed prefilter mask, minimum non-root length, and root flag over normalized paths.
///
/// # Arguments
///
/// - `&[&str]` - Normalized path or prefix slices.
///
/// # Returns
///
/// - `([u64; 4], usize, bool)` - `(mix_mask, min_non_root_len, has_root)`.
pub(crate) fn build_path_filter_meta(paths: &[&str]) -> ([u64; 4], usize, bool) {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for &p in paths {
        let len: usize = p.len();
        if len <= 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for &p in paths {
        let pb: &[u8] = p.as_bytes();
        if pb.len() > 1 {
            mask256_set(&mut mask, path_mix_byte(pb, min_len));
        }
    }
    (mask, min_len, has_root)
}

/// Reports whether `path_bytes` matches `prefix_bytes` on an exact path or `/` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Normalized prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path_bytes: &[u8], prefix_bytes: &[u8]) -> bool {
    let plen: usize = prefix_bytes.len();
    if plen == 1 {
        return !path_bytes.is_empty() && path_bytes[0] == BYTE_SLASH;
    }
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    path_bytes[plen - 1] == prefix_bytes[plen - 1] && &path_bytes[..plen] == prefix_bytes
}

/// Compiles deduplicated exact excluded paths into either a small linear table or an overflow hash set.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized exact excluded paths.
///
/// # Returns
///
/// - `CompiledExcludedPaths` - `(small_slice, optional_hash_set)`.
pub(crate) fn compile_excluded_paths(mut paths: Vec<String>) -> CompiledExcludedPaths {
    paths.sort();
    paths.dedup();
    if paths.len() <= EXCLUDED_SMALL_MAX {
        let small: Box<[Box<str>]> = paths
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        return (small, None);
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    for path in paths {
        let _: bool = set.insert(path);
    }
    (Box::new([]), Some(set))
}

/// Appends a directive separator (`"; "`) to `current` when `has_directives` is already `true`.
///
/// # Arguments
///
/// - `&mut String` - Active static segment accumulator.
/// - `&mut bool` - Flag tracking whether at least one directive was emitted.
#[inline(always)]
fn push_directive_sep(current: &mut String, has_directives: &mut bool) {
    if *has_directives {
        current.push_str(CSP_DIRECTIVE_SEP);
    } else {
        *has_directives = true;
    }
}

/// Appends a static `<dir_prefix><value>` directive to `current` after validating `value`.
///
/// # Arguments
///
/// - `&mut String` - Active static segment accumulator.
/// - `&mut bool` - Flag tracking whether at least one directive was emitted.
/// - `&str` - Directive prefix ending with a space.
/// - `&Option<String>` - Optional directive value.
///
/// # Returns
///
/// - `Result<(), ContentSecurityNonceError>` - `Ok(())` or validation error.
fn push_optional_directive(
    current: &mut String,
    has_directives: &mut bool,
    prefix: &str,
    value_opt: &Option<String>,
) -> Result<(), ContentSecurityNonceError> {
    if let Some(raw) = value_opt {
        if !is_valid_directive_value(raw) {
            return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                raw.clone(),
            ));
        }
        let val: &str = raw.trim();
        if val.is_empty() {
            return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                raw.clone(),
            ));
        }
        push_directive_sep(current, has_directives);
        current.push_str(prefix);
        current.push_str(val);
    }
    Ok(())
}

/// Compiles declarative CSP directive fields from `config` into a pre-frozen segment template.
///
/// # Arguments
///
/// - `&ContentSecurityNonceConfig` - Source plugin configuration.
///
/// # Returns
///
/// - `Result<(CompiledCspTemplate, Option<Box<str>>), ContentSecurityNonceError>` - Compiled template and optional `Reporting-Endpoints` header.
pub(crate) fn compile_csp_template(
    config: &ContentSecurityNonceConfig,
) -> Result<(CompiledCspTemplate, Option<Box<str>>), ContentSecurityNonceError> {
    let mut segments: Vec<Box<[u8]>> = Vec::with_capacity(3);
    let mut current: String = String::with_capacity(256);
    let mut has_directives: bool = false;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_DEFAULT_SRC,
        config.try_get_default_src(),
    )?;
    let script_extra: Option<&str> = match config.try_get_script_src_extra() {
        Some(raw) => {
            let trimmed: &str = raw.trim();
            if !is_valid_directive_value(raw) || trimmed.is_empty() {
                return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                    raw.clone(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    match (
        config.get_nonce_in_script_src(),
        config.get_strict_dynamic(),
        script_extra,
    ) {
        (true, strict_dyn, extra_opt) => {
            push_directive_sep(&mut current, &mut has_directives);
            current.push_str(DIR_SCRIPT_SRC);
            current.push_str(CSP_NONCE_PREFIX);
            segments.push(current.into_bytes().into_boxed_slice());
            current = String::with_capacity(128);
            current.push('\'');
            if strict_dyn {
                current.push_str(CSP_STRICT_DYNAMIC);
            }
            if let Some(extra) = extra_opt {
                current.push(' ');
                current.push_str(extra);
            }
        }
        (false, true, extra_opt) => {
            push_directive_sep(&mut current, &mut has_directives);
            current.push_str(DIR_SCRIPT_SRC);
            current.push_str(CSP_STRICT_DYNAMIC.trim_start());
            if let Some(extra) = extra_opt {
                current.push(' ');
                current.push_str(extra);
            }
        }
        (false, false, Some(extra)) => {
            push_directive_sep(&mut current, &mut has_directives);
            current.push_str(DIR_SCRIPT_SRC);
            current.push_str(extra);
        }
        (false, false, None) => {}
    }
    let style_extra: Option<&str> = match config.try_get_style_src_extra() {
        Some(raw) => {
            let trimmed: &str = raw.trim();
            if !is_valid_directive_value(raw) || trimmed.is_empty() {
                return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                    raw.clone(),
                ));
            }
            Some(trimmed)
        }
        None => None,
    };
    match (config.get_nonce_in_style_src(), style_extra) {
        (true, extra_opt) => {
            push_directive_sep(&mut current, &mut has_directives);
            current.push_str(DIR_STYLE_SRC);
            current.push_str(CSP_NONCE_PREFIX);
            segments.push(current.into_bytes().into_boxed_slice());
            current = String::with_capacity(128);
            current.push('\'');
            if let Some(extra) = extra_opt {
                current.push(' ');
                current.push_str(extra);
            }
        }
        (false, Some(extra)) => {
            push_directive_sep(&mut current, &mut has_directives);
            current.push_str(DIR_STYLE_SRC);
            current.push_str(extra);
        }
        (false, None) => {}
    }
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_BASE_URI,
        config.try_get_base_uri(),
    )?;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_OBJECT_SRC,
        config.try_get_object_src(),
    )?;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_FRAME_ANCESTORS,
        config.try_get_frame_ancestors(),
    )?;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_IMG_SRC,
        config.try_get_img_src(),
    )?;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_FONT_SRC,
        config.try_get_font_src(),
    )?;
    push_optional_directive(
        &mut current,
        &mut has_directives,
        DIR_CONNECT_SRC,
        config.try_get_connect_src(),
    )?;
    if config.get_upgrade_insecure_requests() {
        push_directive_sep(&mut current, &mut has_directives);
        current.push_str(DIR_UPGRADE_INSECURE_REQUESTS);
    }
    for (dir_name, dir_val) in config.get_extra_directives() {
        let name_t: &str = dir_name.trim();
        let val_t: &str = dir_val.trim();
        if !is_valid_http_token(name_t, MAX_TOKEN_LEN) {
            return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                dir_name.clone(),
            ));
        }
        if !is_valid_directive_value(dir_val) || val_t.is_empty() {
            return Err(ContentSecurityNonceError::InvalidDirectiveValue(
                dir_val.clone(),
            ));
        }
        push_directive_sep(&mut current, &mut has_directives);
        current.push_str(name_t);
        current.push(' ');
        current.push_str(val_t);
    }
    let mut reporting_endpoints_header: Option<Box<str>> = None;
    if let Some(raw_group) = config.try_get_report_to_group() {
        let group: &str = raw_group.trim();
        if !is_valid_http_token(group, MAX_TOKEN_LEN) {
            return Err(ContentSecurityNonceError::InvalidReportEndpoint(
                raw_group.clone(),
            ));
        }
        push_directive_sep(&mut current, &mut has_directives);
        current.push_str(DIR_REPORT_TO);
        current.push_str(group);
        if let Some(raw_url) = config.try_get_report_to_url() {
            let url: &str = raw_url.trim();
            if !is_valid_report_url(url) {
                return Err(ContentSecurityNonceError::InvalidReportEndpoint(
                    raw_url.clone(),
                ));
            }
            let mut ep: String = String::with_capacity(group.len() + url.len() + 3);
            ep.push_str(group);
            ep.push_str("=\"");
            ep.push_str(url);
            ep.push('"');
            reporting_endpoints_header = Some(ep.into_boxed_str());
        }
    }
    if let Some(raw_uri) = config.try_get_report_uri() {
        let uri: &str = raw_uri.trim();
        if !is_valid_report_url(uri) {
            return Err(ContentSecurityNonceError::InvalidReportEndpoint(
                raw_uri.clone(),
            ));
        }
        push_directive_sep(&mut current, &mut has_directives);
        current.push_str(DIR_REPORT_URI);
        current.push_str(uri);
    }
    segments.push(current.into_bytes().into_boxed_slice());
    let mut static_bytes: usize = 0;
    for seg in &segments {
        static_bytes += seg.len();
    }
    let nonce_slots: usize = segments.len() - 1;
    Ok((
        CompiledCspTemplate {
            segments: segments.into_boxed_slice(),
            static_bytes,
            nonce_slots,
        },
        reporting_endpoints_header,
    ))
}

/// Renders `template` with `nonce` into `stack_buf` when it fits, or returns `None` for heap fallback.
///
/// # Arguments
///
/// - `&CompiledCspTemplate` - Pre-frozen CSP segment template.
/// - `&[u8]` - Active Base64URL nonce bytes.
/// - `&'a mut [MaybeUninit<u8>; CSP_HEADER_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed rendered CSP header value inside `stack_buf`, or `None` if too long.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn render_csp_header_stack<'a>(
    template: &CompiledCspTemplate,
    nonce_bytes: &[u8],
    stack_buf: &'a mut [MaybeUninit<u8>; CSP_HEADER_STACK_CAP],
) -> Option<&'a str> {
    let total_len: usize = template.static_bytes + template.nonce_slots * nonce_bytes.len();
    if total_len > CSP_HEADER_STACK_CAP {
        return None;
    }
    let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
    let mut off: usize = 0;
    let last_idx: usize = template.segments.len() - 1;
    unsafe {
        for (idx, seg) in template.segments.iter().enumerate() {
            let slen: usize = seg.len();
            copy_nonoverlapping(seg.as_ptr(), dst.add(off), slen);
            off += slen;
            if idx < last_idx {
                copy_nonoverlapping(nonce_bytes.as_ptr(), dst.add(off), nonce_bytes.len());
                off += nonce_bytes.len();
            }
        }
        Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), off)))
    }
}

/// Renders `template` with `nonce` into a heap-allocated `String` for oversized CSP policies.
///
/// # Arguments
///
/// - `&CompiledCspTemplate` - Pre-frozen CSP segment template.
/// - `&[u8]` - Active Base64URL nonce bytes.
///
/// # Returns
///
/// - `String` - Complete rendered CSP header string.
#[cold]
#[inline(never)]
pub(crate) fn render_csp_header_heap(template: &CompiledCspTemplate, nonce_bytes: &[u8]) -> String {
    let total_len: usize = template.static_bytes + template.nonce_slots * nonce_bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(total_len);
    let last_idx: usize = template.segments.len() - 1;
    for (idx, seg) in template.segments.iter().enumerate() {
        out.extend_from_slice(seg);
        if idx < last_idx {
            out.extend_from_slice(nonce_bytes);
        }
    }
    unsafe { String::from_utf8_unchecked(out) }
}

/// Formats `value` as ASCII decimal into an uninitialized 20-byte stack buffer.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_usize_stack(mut value: usize, buf: &mut [MaybeUninit<u8>; 20]) -> &str {
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 20;
    unsafe {
        while value >= 100 {
            let pair: usize = (value % 100) * 2;
            value /= 100;
            pos -= 2;
            dst.add(pos).write(DEC_DIGITS_LUT[pair]);
            dst.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value >= 10 {
            let pair: usize = value * 2;
            pos -= 2;
            dst.add(pos).write(DEC_DIGITS_LUT[pair]);
            dst.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        } else {
            pos -= 1;
            dst.add(pos).write(BYTE_ZERO + value as u8);
        }
        from_utf8_unchecked(from_raw_parts(dst.add(pos).cast_const(), 20 - pos))
    }
}

/// Checks whether a byte is a valid HTML tag-name delimiter (whitespace, `>`, or `/`).
///
/// # Arguments
///
/// - `u8` - Candidate delimiter byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte terminates a tag name.
#[inline(always)]
fn is_html_tag_delim(b: u8) -> bool {
    b == BYTE_GT || b == BYTE_SLASH || b.is_ascii_whitespace()
}

/// Checks whether an HTML attribute byte slice between tag name and `>` already contains a `nonce=` attribute.
///
/// # Arguments
///
/// - `&[u8]` - Attribute bytes inside an opening `<script ...>` or `<style ...>` tag.
///
/// # Returns
///
/// - `bool` - `true` when a standalone `nonce` attribute is already present.
#[inline]
pub(crate) fn html_attrs_contain_nonce(attrs: &[u8]) -> bool {
    let len: usize = attrs.len();
    let mut i: usize = 0;
    while i < len {
        while i < len && (attrs[i].is_ascii_whitespace() || attrs[i] == BYTE_SLASH) {
            i += 1;
        }
        let name_start: usize = i;
        while i < len
            && !attrs[i].is_ascii_whitespace()
            && attrs[i] != BYTE_EQ
            && attrs[i] != BYTE_SLASH
        {
            i += 1;
        }
        let name: &[u8] = &attrs[name_start..i];
        let is_nonce: bool =
            name.len() == ATTR_NONCE_NAME.len() && name.eq_ignore_ascii_case(ATTR_NONCE_NAME);
        while i < len && attrs[i].is_ascii_whitespace() {
            i += 1;
        }
        if i < len && attrs[i] == BYTE_EQ {
            if is_nonce {
                return true;
            }
            i += 1;
            while i < len && attrs[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < len && (attrs[i] == BYTE_DQUOTE || attrs[i] == BYTE_SQUOTE) {
                let quote: u8 = attrs[i];
                i += 1;
                if let Some(rel) = find_byte_simd(&attrs[i..], quote) {
                    i += rel + 1;
                } else {
                    return false;
                }
            } else {
                while i < len && !attrs[i].is_ascii_whitespace() {
                    i += 1;
                }
            }
        }
    }
    false
}

/// Finds the closing `>` of an HTML opening tag starting at `start`, respecting quoted attribute values.
///
/// # Arguments
///
/// - `&[u8]` - Complete HTML document bytes.
/// - `usize` - Offset right after the matched tag name (`<script` or `<style`).
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the matching closing `>`, or `None` if unterminated.
#[inline]
fn find_html_tag_close(body: &[u8], start: usize) -> Option<usize> {
    let len: usize = body.len();
    let mut i: usize = start;
    let mut quote: u8 = 0;
    while i < len {
        let b: u8 = body[i];
        if quote != 0 {
            if b == quote {
                quote = 0;
            }
        } else if b == BYTE_DQUOTE || b == BYTE_SQUOTE {
            quote = b;
        } else if b == BYTE_GT {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Replaces every occurrence of `placeholder` in `body` with `nonce_bytes` using SIMD first-byte scanning.
///
/// Returns `None` without allocating when `placeholder` does not appear in `body`.
///
/// # Arguments
///
/// - `&[u8]` - Input HTML body bytes.
/// - `&[u8]` - Configured placeholder byte pattern (non-empty).
/// - `&[u8]` - Active Base64URL nonce bytes.
///
/// # Returns
///
/// - `Option<(Vec<u8>, u32)>` - Rewritten bytes and replacement count, or `None` when untouched.
pub(crate) fn replace_html_placeholders(
    body: &[u8],
    placeholder: &[u8],
    nonce_bytes: &[u8],
) -> Option<(Vec<u8>, u32)> {
    let plen: usize = placeholder.len();
    let blen: usize = body.len();
    if blen < plen {
        return None;
    }
    let first_byte: u8 = placeholder[0];
    let mut search_pos: usize = 0;
    let first_hit: usize = loop {
        let rel: usize = find_byte_simd(&body[search_pos..], first_byte)?;
        let idx: usize = search_pos + rel;
        if idx + plen > blen {
            return None;
        }
        if &body[idx..idx + plen] == placeholder {
            break idx;
        }
        search_pos = idx + 1;
    };
    let extra: usize = nonce_bytes.len().saturating_sub(plen) * 4;
    let mut out: Vec<u8> = Vec::with_capacity(blen + extra);
    out.extend_from_slice(&body[..first_hit]);
    out.extend_from_slice(nonce_bytes);
    let mut count: u32 = 1;
    let mut cursor: usize = first_hit + plen;
    while cursor + plen <= blen {
        let Some(rel) = find_byte_simd(&body[cursor..], first_byte) else {
            break;
        };
        let idx: usize = cursor + rel;
        if idx + plen > blen {
            break;
        }
        if &body[idx..idx + plen] == placeholder {
            out.extend_from_slice(&body[cursor..idx]);
            out.extend_from_slice(nonce_bytes);
            count = count.saturating_add(1);
            cursor = idx + plen;
        } else {
            out.extend_from_slice(&body[cursor..idx + 1]);
            cursor = idx + 1;
        }
    }
    out.extend_from_slice(&body[cursor..]);
    Some((out, count))
}

/// Stamps ` nonce="<nonce>"` onto `<script>` and/or `<style>` opening tags lacking a `nonce` attribute.
///
/// Skips HTML comments (`<!-- ... -->`) and returns `None` without allocating when no tag requires stamping.
///
/// # Arguments
///
/// - `&[u8]` - Input HTML body bytes.
/// - `&[u8]` - Active Base64URL nonce bytes.
/// - `bool` - Whether to stamp `<script>` tags.
/// - `bool` - Whether to stamp `<style>` tags.
///
/// # Returns
///
/// - `Option<(Vec<u8>, u32)>` - Rewritten HTML bytes and stamped tag count, or `None` when untouched.
pub(crate) fn stamp_html_tags(
    body: &[u8],
    nonce_bytes: &[u8],
    inject_script: bool,
    inject_style: bool,
) -> Option<(Vec<u8>, u32)> {
    let blen: usize = body.len();
    let mut out: Option<Vec<u8>> = None;
    let mut copy_from: usize = 0;
    let mut pos: usize = 0;
    let mut stamped: u32 = 0;
    let stamp_extra: usize = HTML_NONCE_ATTR_PREFIX.len() + nonce_bytes.len() + 1;
    while pos < blen {
        let Some(rel) = find_byte_simd(&body[pos..], BYTE_LT) else {
            break;
        };
        let lt: usize = pos + rel;
        if lt + HTML_COMMENT_OPEN.len() <= blen
            && &body[lt..lt + HTML_COMMENT_OPEN.len()] == HTML_COMMENT_OPEN
        {
            let mut scan: usize = lt + HTML_COMMENT_OPEN.len();
            let mut closed: bool = false;
            while scan + HTML_COMMENT_CLOSE.len() <= blen {
                let Some(dash_rel) = find_byte_simd(&body[scan..], b'-') else {
                    break;
                };
                let dpos: usize = scan + dash_rel;
                if dpos + HTML_COMMENT_CLOSE.len() <= blen
                    && &body[dpos..dpos + HTML_COMMENT_CLOSE.len()] == HTML_COMMENT_CLOSE
                {
                    pos = dpos + HTML_COMMENT_CLOSE.len();
                    closed = true;
                    break;
                }
                scan = dpos + 1;
            }
            if !closed {
                break;
            }
            continue;
        }
        let name_start: usize = lt + 1;
        let matched_len: usize = if inject_script
            && name_start + TAG_SCRIPT.len() < blen
            && body[name_start..name_start + TAG_SCRIPT.len()].eq_ignore_ascii_case(TAG_SCRIPT)
            && is_html_tag_delim(body[name_start + TAG_SCRIPT.len()])
        {
            TAG_SCRIPT.len()
        } else if inject_style
            && name_start + TAG_STYLE.len() < blen
            && body[name_start..name_start + TAG_STYLE.len()].eq_ignore_ascii_case(TAG_STYLE)
            && is_html_tag_delim(body[name_start + TAG_STYLE.len()])
        {
            TAG_STYLE.len()
        } else {
            0
        };
        if matched_len == 0 {
            pos = name_start;
            continue;
        }
        let after_name: usize = name_start + matched_len;
        let Some(gt) = find_html_tag_close(body, after_name) else {
            break;
        };
        if !html_attrs_contain_nonce(&body[after_name..gt]) {
            let buf: &mut Vec<u8> =
                out.get_or_insert_with(|| Vec::with_capacity(blen + stamp_extra * 4));
            buf.extend_from_slice(&body[copy_from..after_name]);
            buf.extend_from_slice(HTML_NONCE_ATTR_PREFIX);
            buf.extend_from_slice(nonce_bytes);
            buf.push(BYTE_DQUOTE);
            copy_from = after_name;
            stamped = stamped.saturating_add(1);
        }
        pos = gt + 1;
    }
    let mut final_buf: Vec<u8> = out?;
    final_buf.extend_from_slice(&body[copy_from..]);
    Some((final_buf, stamped))
}

/// Performs configured streaming HTML placeholder replacement and/or `<script>`/`<style>` tag auto-nonce stamping.
///
/// # Arguments
///
/// - `&[u8]` - Original HTML response body bytes.
/// - `&[u8]` - Active Base64URL nonce bytes.
/// - `bool` - Whether placeholder replacement is enabled.
/// - `&[u8]` - Configured placeholder byte pattern.
/// - `bool` - Whether `<script>` tag stamping is enabled.
/// - `bool` - Whether `<style>` tag stamping is enabled.
///
/// # Returns
///
/// - `Option<HtmlRewriteOutput>` - `(rewritten_bytes, placeholders_replaced, tags_stamped)` when modified, or `None`.
pub(crate) fn rewrite_html_body(
    body: &[u8],
    nonce_bytes: &[u8],
    rewrite_placeholders: bool,
    placeholder: &[u8],
    inject_script: bool,
    inject_style: bool,
) -> Option<HtmlRewriteOutput> {
    let mut owned: Option<Vec<u8>> = None;
    let mut tags_stamped: u32 = 0;
    let mut placeholders_replaced: u32 = 0;
    if (inject_script || inject_style)
        && let Some((stamped_buf, count)) =
            stamp_html_tags(body, nonce_bytes, inject_script, inject_style)
    {
        owned = Some(stamped_buf);
        tags_stamped = count;
    }
    if rewrite_placeholders {
        let src: &[u8] = owned.as_deref().unwrap_or(body);
        if let Some((replaced_buf, count)) =
            replace_html_placeholders(src, placeholder, nonce_bytes)
        {
            owned = Some(replaced_buf);
            placeholders_replaced = count;
        }
    }
    owned.map(|buf: Vec<u8>| (buf, placeholders_replaced, tags_stamped))
}

/// Finds a response header value case-insensitively, avoiding SipHash on small response maps.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response headers map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_response_header_ci<'a>(
    headers: &'a ResponseHeaders,
    lower_name: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let nlen: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.len() == nlen
                && k.eq_ignore_ascii_case(lower_name)
                && let Some(last) = vals.back()
            {
                return Some(last.as_str());
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(lower_name)
        && let Some(last) = vals.back()
    {
        return Some(last.as_str());
    }
    for (k, vals) in headers.iter() {
        if k.len() == nlen
            && k.eq_ignore_ascii_case(lower_name)
            && let Some(last) = vals.back()
        {
            return Some(last.as_str());
        }
    }
    None
}

/// Updates an existing `Content-Length` header in place when present on `response`.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - New decimal byte length string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn update_content_length_if_present(response: &mut Response, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if headers.is_empty() {
        return;
    }
    let nlen: usize = CONTENT_LENGTH.len();
    for (k, vals) in headers.iter_mut() {
        if k.len() == nlen && k.eq_ignore_ascii_case(CONTENT_LENGTH) {
            vals.truncate(1);
            if let Some(first) = vals.front_mut() {
                if first.as_str() != value {
                    first.clear();
                    first.push_str(value);
                }
            } else {
                vals.push_back(value.to_owned());
            }
            return;
        }
    }
}

/// Inserts or updates a lowercase response header in place on small maps, avoiding SipHash and reallocation.
///
/// # Arguments
///
/// - `&mut Response` - Target HTTP response.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(response: &mut Response, lower_name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nlen: usize = lower_name.len();
        for (k, vals) in headers.iter_mut() {
            if k.len() == nlen && k.as_str() == lower_name {
                vals.truncate(1);
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != value {
                        first.clear();
                        first.push_str(value);
                    }
                } else {
                    vals.push_back(value.to_owned());
                }
                return;
            }
        }
    }
    response.set_header(lower_name, value);
}

/// Borrows an immutable `Context` attribute by preformatted key, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Exact preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute reference, if present.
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

/// Borrows a mutable `Context` attribute slot by preformatted key, avoiding SipHash on small maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable context attributes map.
/// - `&str` - Exact preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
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

/// Stores `nonce` in `ctx` under [`CONTENT_SECURITY_NONCE_ATTR`], reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ContentSecurityNonce` - Generated per-request CSP nonce.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_nonce_reusing_slot(ctx: &mut Context, nonce: ContentSecurityNonce) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_MAP_KEY_NONCE) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ContentSecurityNonce>()
        {
            *existing = nonce;
            return;
        }
        *slot = Arc::new(nonce);
        return;
    }
    ctx.set_attribute(CONTENT_SECURITY_NONCE_ATTR, nonce);
}

/// Stores `summary` in `ctx` under [`CONTENT_SECURITY_NONCE_SUMMARY_ATTR`], reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ContentSecurityNonceSummary` - Evaluated response summary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_reusing_slot(ctx: &mut Context, summary: ContentSecurityNonceSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, ATTR_MAP_KEY_SUMMARY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ContentSecurityNonceSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    ctx.set_attribute(CONTENT_SECURITY_NONCE_SUMMARY_ATTR, summary);
}
