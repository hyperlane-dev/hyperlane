use super::*;

/// Returns the shared immutable empty session attribute map.
///
/// # Returns
///
/// - `&'static Arc<HashMap<String, String>>` - Shared empty attribute map.
#[inline(always)]
pub(crate) fn empty_session_values() -> &'static Arc<HashMap<String, String>> {
    EMPTY_SESSION_VALUES.get_or_init(|| Arc::new(HashMap::new()))
}

/// Returns the current Unix epoch timestamp in seconds via a monotonic clock anchor.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch.
#[inline(always)]
pub(crate) fn session_now_secs() -> u64 {
    let anchor: &SessionClockAnchor = SESSION_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: u64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_secs())
            .unwrap_or(0);
        SessionClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .wrapping_add(anchor.instant.elapsed().as_secs())
}

/// Computes a fast 64-bit FxHash over `bytes` processing 8-byte chunks at a time.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - 64-bit hash digest.
#[inline(always)]
pub(crate) fn fx_hash_bytes(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0;
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for chunk in chunks {
        hash = (hash.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(FX_HASH_K);
    }
    let mut tail: &[u8] = rem;
    if tail.len() >= 4 {
        let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
        hash = (hash.rotate_left(5) ^ u64::from(word)).wrapping_mul(FX_HASH_K);
        tail = &tail[4..];
    }
    if tail.len() >= 2 {
        let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
        hash = (hash.rotate_left(5) ^ u64::from(half)).wrapping_mul(FX_HASH_K);
        tail = &tail[2..];
    }
    if let Some(&b) = tail.first() {
        hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_HASH_K);
    }
    hash
}

/// Computes the shard index for `session_id` using zero-allocation 8-byte-word FxHash.
///
/// # Arguments
///
/// - `&str` - Session identifier.
///
/// # Returns
///
/// - `usize` - Shard index in `0..SESSION_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn session_shard_index(session_id: &str) -> usize {
    let h: u64 = fx_hash_bytes(session_id.as_bytes());
    ((h ^ (h >> 32)) as usize) & (SESSION_SHARD_COUNT - 1)
}

/// Applies one SplitMix64 mixing round.
///
/// # Arguments
///
/// - `u64` - Input word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit output.
#[inline(always)]
pub(crate) fn mix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Writes a 64-bit integer as 16 lowercase hexadecimal ASCII bytes into `dst` using a 2-byte LUT.
///
/// # Arguments
///
/// - `u64` - Input 64-bit word.
/// - `&mut [u8]` - Destination slice of at least 16 bytes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[inline(always)]
pub(crate) fn write_hex_u64(word: u64, dst: &mut [u8]) {
    let bytes: [u8; 8] = word.to_be_bytes();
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

/// Seeds a per-thread xoroshiro128++ generator once from process entropy and an atomic thread ID.
///
/// # Returns
///
/// - `(u64, u64)` - Non-zero 128-bit initial PRNG state.
#[cold]
#[inline(never)]
fn seed_local_session_rng() -> (u64, u64) {
    let seed: u64 = *SESSION_SEED.get_or_init(|| {
        let nanos: u128 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|dur: Duration| dur.as_nanos())
            .unwrap_or(0);
        let pid: u64 = process::id() as u64;
        let probe: u64 = (&nanos as *const u128) as usize as u64;
        mix64((nanos as u64) ^ pid.rotate_left(23) ^ probe)
    });
    let tid: u64 = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let s0: u64 = mix64(seed.wrapping_add(tid.wrapping_mul(SPLITMIX_GAMMA))) | 1;
    let s1: u64 = mix64(s0.wrapping_add(SPLITMIX_GAMMA) ^ tid.rotate_left(31));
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
fn next_session_rng_word(s0: &mut u64, s1: &mut u64) -> u64 {
    let res: u64 = s0.wrapping_add(*s1).rotate_left(17).wrapping_add(*s0);
    let t: u64 = *s1 ^ *s0;
    *s0 = s0.rotate_left(49) ^ t ^ (t << 21);
    *s1 = t.rotate_left(28);
    res
}

/// Generates an unpredictable 128-bit lowercase hexadecimal session identifier onto a 32-byte stack buffer using SIMD.
///
/// # Returns
///
/// - `[u8; 32]` - 32 ASCII lowercase hexadecimal bytes.
#[inline]
pub(crate) fn generate_session_id_bytes() -> [u8; 32] {
    let (hi, lo): (u64, u64) = LOCAL_SESSION_RNG.with(|cell: &Cell<(u64, u64)>| {
        let (mut s0, mut s1): (u64, u64) = cell.get();
        if (s0 | s1) == 0 {
            let seeded: (u64, u64) = seed_local_session_rng();
            s0 = seeded.0;
            s1 = seeded.1;
        }
        let hi_word: u64 = next_session_rng_word(&mut s0, &mut s1);
        let lo_word: u64 = next_session_rng_word(&mut s0, &mut s1);
        cell.set((s0, s1));
        (hi_word, lo_word)
    });
    let mut raw: [u8; 16] = [0u8; 16];
    raw[0..8].copy_from_slice(&hi.to_be_bytes());
    raw[8..16].copy_from_slice(&lo.to_be_bytes());
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let lut: uint8x16_t = vld1q_u8(HEX_LOWER_ALPHABET.as_ptr());
        let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
        let v0: uint8x16_t = vld1q_u8(raw.as_ptr());
        let hi0: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v0));
        let lo0: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v0, mask_lo));
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        vst1q_u8(dst, vzip1q_u8(hi0, lo0));
        vst1q_u8(dst.add(16), vzip2q_u8(hi0, lo0));
        out.assume_init()
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let mask_lo: __m128i = _mm_set1_epi8(0x0F);
        let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
        let v_nine: __m128i = _mm_set1_epi8(9);
        let v_alpha: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
        let v: __m128i = _mm_loadu_si128(raw.as_ptr().cast::<__m128i>());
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
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        _mm_storeu_si128(dst.cast::<__m128i>(), _mm_unpacklo_epi8(hi_a, lo_a));
        _mm_storeu_si128(dst.add(16).cast::<__m128i>(), _mm_unpackhi_epi8(hi_a, lo_a));
        out.assume_init()
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut buf: [u8; 32] = [0u8; 32];
        write_hex_u64(hi, &mut buf[0..16]);
        write_hex_u64(lo, &mut buf[16..32]);
        let _: MaybeUninit<[u8; 32]> = out;
        buf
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
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_finalize_from_state(SHA256_INIT, data, 0)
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

/// Completes a SHA-256 digest starting from an existing midstate after `prefix_bytes`, returning state words.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting SHA-256 state words.
/// - `&[u8]` - Remaining message bytes to absorb.
/// - `u64` - Number of bytes already compressed into `state`.
///
/// # Returns
///
/// - `[u32; 8]` - Final native-endian SHA-256 state words.
#[inline]
pub(crate) fn sha256_finalize_words_from_state(
    mut state: [u32; 8],
    data: &[u8],
    prefix_bytes: u64,
) -> [u32; 8] {
    let bit_len: u64 = prefix_bytes.wrapping_add(data.len() as u64).wrapping_mul(8);
    if data.len() < 56 {
        let mut block: [u8; 64] = [0u8; 64];
        block[..data.len()].copy_from_slice(data);
        block[data.len()] = 0x80;
        block[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress(&mut state, &block);
        return state;
    }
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
    state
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
    state: [u32; 8],
    data: &[u8],
    prefix_bytes: u64,
) -> [u8; 32] {
    let words: [u32; 8] = sha256_finalize_words_from_state(state, data, prefix_bytes);
    sha256_state_to_bytes(&words)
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
        let mut m0: uint32x4_t = vld1q_u32(inner_words.as_ptr());
        let mut m1: uint32x4_t = vld1q_u32(inner_words.as_ptr().add(4));
        let mut m2: uint32x4_t = vld1q_u32(m2_arr.as_ptr());
        let mut m3: uint32x4_t = vld1q_u32(m3_arr.as_ptr());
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

/// Finalizes an outer HMAC-SHA256 digest over 8 native-endian inner state words from `opad_state`.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting outer SHA-256 state words (64 bytes already absorbed).
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
///
/// # Returns
///
/// - `[u8; 32]` - Final 256-bit HMAC-SHA256 digest.
#[inline(always)]
pub(crate) fn sha256_finalize_outer_words(mut state: [u32; 8], inner_words: &[u32; 8]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(target_endian = "little")]
    {
        sha256_compress_outer_words_aarch64(&mut state, inner_words);
        sha256_state_to_bytes(&state)
    }
    #[cfg(not(all(
        target_arch = "aarch64",
        target_feature = "sha2",
        target_endian = "little"
    )))]
    {
        let digest: [u8; 32] = sha256_state_to_bytes(inner_words);
        let mut block: [u8; 64] = [0u8; 64];
        block[..32].copy_from_slice(&digest);
        block[32] = 0x80;
        block[56..64].copy_from_slice(&768u64.to_be_bytes());
        sha256_compress(&mut state, &block);
        sha256_state_to_bytes(&state)
    }
}

/// Compresses one 64-byte SHA-256 block into `state` using ARMv8 `sha2` SIMD instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input 512-bit message block array.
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

/// Compresses one 64-byte SHA-256 block into `state` using an unrolled scalar fallback.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input 512-bit message block array.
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

/// Compresses one 64-byte SHA-256 block into `state`, dispatching to ARMv8 `sha2` SIMD when available.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running hash state.
/// - `&[u8; 64]` - Input 512-bit message block array.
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
        let hashed: [u8; 32] = sha256(key);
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

/// Compresses a single 32-byte inner HMAC-SHA256 message block directly from `data` without stack staging on `aarch64+sha2`.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running inner SHA-256 hash state initialized to `ipad_state`.
/// - `&[u8]` - Exactly 32-byte message slice (`total_bits = (64 + 32) * 8 = 768`).
#[cfg(target_arch = "aarch64")]
#[cfg(target_feature = "sha2")]
#[cfg(target_endian = "little")]
#[inline(always)]
pub(crate) fn sha256_compress_inner32_aarch64(state: &mut [u32; 8], data: &[u8]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let ptr: *const u8 = data.as_ptr();
        let m2_arr: [u32; 4] = [0x8000_0000, 0, 0, 0];
        let m3_arr: [u32; 4] = [0, 0, 0, 768];
        let mut m0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr)));
        let mut m1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16))));
        let mut m2: uint32x4_t = vld1q_u32(m2_arr.as_ptr());
        let mut m3: uint32x4_t = vld1q_u32(m3_arr.as_ptr());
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

/// Computes the RFC 4231 HMAC-SHA256 tag of `data` using a precomputed [`HmacSha256Key`] without allocating.
///
/// # Arguments
///
/// - `&HmacSha256Key` - Precomputed ipad and opad midstates.
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC tag.
#[inline]
pub(crate) fn hmac_sha256_with_key(pre: &HmacSha256Key, data: &[u8]) -> [u8; 32] {
    #[cfg(target_arch = "aarch64")]
    #[cfg(target_feature = "sha2")]
    #[cfg(target_endian = "little")]
    if data.len() == 32 {
        let mut inner_words: [u32; 8] = pre.ipad_state;
        sha256_compress_inner32_aarch64(&mut inner_words, data);
        return sha256_finalize_outer_words(pre.opad_state, &inner_words);
    }
    let inner_words: [u32; 8] = sha256_finalize_words_from_state(pre.ipad_state, data, 64);
    sha256_finalize_outer_words(pre.opad_state, &inner_words)
}

/// Computes the RFC 4231 HMAC-SHA256 tag of `data` under `key`.
///
/// # Arguments
///
/// - `&[u8]` - Secret key bytes.
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit HMAC tag.
#[inline]
pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    if key.len() <= 64 {
        let pre: HmacSha256Key = SESSION_HMAC_KEY_CACHE.with(|cell: &RefCell<CachedHmacKey>| {
            let mut cache: RefMut<'_, CachedHmacKey> = cell.borrow_mut();
            if usize::from(cache.key_len) == key.len() && cache.key_bytes[..key.len()] == *key {
                return cache.pre;
            }
            let computed: HmacSha256Key = precompute_hmac_sha256_key(key);
            cache.key_bytes[..key.len()].copy_from_slice(key);
            cache.key_len = key.len() as u8;
            cache.pre = computed;
            computed
        });
        return hmac_sha256_with_key(&pre, data);
    }
    let pre: HmacSha256Key = precompute_hmac_sha256_key(key);
    hmac_sha256_with_key(&pre, data)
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
    #[cfg(target_arch = "x86_64")]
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

/// Compares two byte slices in constant time using 16-byte NEON/SSE2 SIMD chunks.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and bytes are identical.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len: usize = a.len();
    if len != b.len() {
        return false;
    }
    let mut idx: usize = 0;
    let mut diff: u64 = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let pa: *const u8 = a.as_ptr();
        let pb: *const u8 = b.as_ptr();
        unsafe {
            let mut acc: uint8x16_t = vdupq_n_u8(0);
            while idx + 16 <= len {
                let va: uint8x16_t = vld1q_u8(pa.add(idx));
                let vb: uint8x16_t = vld1q_u8(pb.add(idx));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let va: uint8x16_t = vld1q_u8(pa.add(tail_off));
                let vb: uint8x16_t = vld1q_u8(pb.add(tail_off));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
            }
            return vmaxvq_u8(acc) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let pa: *const u8 = a.as_ptr();
        let pb: *const u8 = b.as_ptr();
        unsafe {
            let zero: __m128i = _mm_setzero_si128();
            let mut acc: __m128i = zero;
            while idx + 16 <= len {
                let va: __m128i = _mm_loadu_si128(pa.add(idx).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(pb.add(idx).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                idx += 16;
            }
            if idx < len {
                let tail_off: usize = len - 16;
                let va: __m128i = _mm_loadu_si128(pa.add(tail_off).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(pb.add(tail_off).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
            }
            return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, zero)) == 0xFFFF;
        }
    }
    let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a[idx..].as_chunks::<8>();
    let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b[idx..].as_chunks::<8>();
    for (ac, bc) in a_chunks.iter().zip(b_chunks.iter()) {
        diff |= u64::from_ne_bytes(*ac) ^ u64::from_ne_bytes(*bc);
    }
    for (&x, &y) in a_rem.iter().zip(b_rem.iter()) {
        diff |= (x ^ y) as u64;
    }
    diff == 0
}

/// Reports whether `name` is a valid RFC 6265 cookie token via a 256-entry lookup table.
///
/// # Arguments
///
/// - `&str` - Candidate cookie name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid token byte.
#[inline]
pub(crate) fn is_valid_cookie_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b: u8| COOKIE_TOKEN_LUT[b as usize])
}

/// Reports whether `bytes` contains any ASCII control byte (`<= 0x1F` or `0x7F`) using 16-byte SIMD.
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
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_ctl: uint8x16_t = vdupq_n_u8(0x1F);
        let v_del: uint8x16_t = vdupq_n_u8(0x7F);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, v_ctl), vceqq_u8(chunk, v_del));
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
        let v_sp_biased: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
        let v_del: __m128i = _mm_set1_epi8(0x7F);
        while idx + 16 <= len {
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
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
        while idx + 16 <= len {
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
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vsemi));
            if mask != 0 {
                return idx + (mask.trailing_zeros() as usize);
            }
            idx += 16;
        }
    }
    while idx < len && bytes[idx] != BYTE_SEMICOLON {
        idx += 1;
    }
    idx
}

/// Borrows the last `Cookie` request header value without hashing on small header maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&RequestHeaders` - Request headers map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed last `Cookie` header slice, if present.
#[inline(always)]
pub(crate) fn find_cookie_header_back(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = COOKIE.as_bytes();
        let tlen: usize = target.len();
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == tlen && kb == target {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(COOKIE)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[inline(always)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Compares two 64-byte slices in constant time inline using four 16-byte SIMD chunks.
///
/// # Arguments
///
/// - `&[u8]` - First 64-byte slice.
/// - `&[u8; 64]` - Second 64-byte array.
///
/// # Returns
///
/// - `bool` - `true` when all 64 bytes are identical.
#[inline(always)]
pub(crate) fn constant_time_eq_64(a: &[u8], b: &[u8; 64]) -> bool {
    let pa: *const u8 = a.as_ptr();
    let pb: *const u8 = b.as_ptr();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let x0: uint8x16_t = veorq_u8(vld1q_u8(pa), vld1q_u8(pb));
        let x1: uint8x16_t = veorq_u8(vld1q_u8(pa.add(16)), vld1q_u8(pb.add(16)));
        let x2: uint8x16_t = veorq_u8(vld1q_u8(pa.add(32)), vld1q_u8(pb.add(32)));
        let x3: uint8x16_t = veorq_u8(vld1q_u8(pa.add(48)), vld1q_u8(pb.add(48)));
        vmaxvq_u8(vorrq_u8(vorrq_u8(x0, x1), vorrq_u8(x2, x3))) == 0
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let x0: __m128i = _mm_xor_si128(
            _mm_loadu_si128(pa.cast::<__m128i>()),
            _mm_loadu_si128(pb.cast::<__m128i>()),
        );
        let x1: __m128i = _mm_xor_si128(
            _mm_loadu_si128(pa.add(16).cast::<__m128i>()),
            _mm_loadu_si128(pb.add(16).cast::<__m128i>()),
        );
        let x2: __m128i = _mm_xor_si128(
            _mm_loadu_si128(pa.add(32).cast::<__m128i>()),
            _mm_loadu_si128(pb.add(32).cast::<__m128i>()),
        );
        let x3: __m128i = _mm_xor_si128(
            _mm_loadu_si128(pa.add(48).cast::<__m128i>()),
            _mm_loadu_si128(pb.add(48).cast::<__m128i>()),
        );
        let acc: __m128i = _mm_or_si128(_mm_or_si128(x0, x1), _mm_or_si128(x2, x3));
        _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_setzero_si128())) == 0xFFFF
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: (*const u8, *const u8) = (pa, pb);
        constant_time_eq(a, b)
    }
}

/// Extracts the first valid cookie value matching `target_name` with pre-validated name status.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` request header value.
/// - `&str` - Cookie name to match.
/// - `bool` - Whether `target_name` has already been validated as an RFC 6265 token.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed cookie value if present and valid.
#[inline]
pub(crate) fn find_cookie_value_trusted<'a>(
    raw_cookie: &'a str,
    target_name: &str,
    valid_target_name: bool,
) -> Option<&'a str> {
    if !valid_target_name || raw_cookie.is_empty() {
        return None;
    }
    if raw_cookie.is_ascii() {
        let bytes: &[u8] = raw_cookie.as_bytes();
        let target: &[u8] = target_name.as_bytes();
        let target_len: usize = target.len();
        let target_first: u8 = target[0];
        let len: usize = bytes.len();
        let mut pos: usize = 0;
        while pos < len {
            while pos < len && bytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos >= len {
                break;
            }
            let pair_start: usize = pos;
            let pair_end: usize = pos + find_semicolon_simd(&bytes[pos..]);
            if bytes[pair_start] == target_first
                && pair_end - pair_start > target_len
                && &bytes[pair_start..pair_start + target_len] == target
            {
                let mut eq_pos: usize = pair_start + target_len;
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
                    let val_bytes: &[u8] = &bytes[val_start..val_end];
                    if !has_ctl_bytes_simd(val_bytes) {
                        return Some(&raw_cookie[val_start..val_end]);
                    }
                }
            }
            pos = if pair_end < len { pair_end + 1 } else { len };
        }
        return None;
    }
    for part in raw_cookie.split(COOKIE_PAIR_DELIMITER) {
        let trimmed: &'a str = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(COOKIE_KV_DELIMITER) {
            let name: &'a str = name.trim();
            if name != target_name {
                continue;
            }
            let value: &'a str = value.trim();
            if !value.bytes().any(|b: u8| b <= 0x1F || b == 0x7F) {
                return Some(value);
            }
        }
    }
    None
}

/// Borrows the [`SessionHandle`] stored in `ctx` without SipHash overhead on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Request context.
///
/// # Returns
///
/// - `Option<&SessionHandle>` - Borrowed session handle, if present.
#[inline(always)]
pub(crate) fn find_session_handle_ref(ctx: &Context) -> Option<&SessionHandle> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k == ATTR_SESSION_HANDLE_MAP_KEY {
                return v.downcast_ref::<SessionHandle>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_SESSION_HANDLE_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<SessionHandle>())
}

/// Reports whether `value` contains only bytes permitted inside an RFC 6265 cookie value using 16-byte SIMD.
///
/// # Arguments
///
/// - `&str` - Candidate cookie value.
///
/// # Returns
///
/// - `bool` - `true` when `CookieBuilder::try_build` would accept `value`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_set_cookie_value(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let bitset: uint8x16_t = vld1q_u8(SET_COOKIE_BAD_BITSET_128.as_ptr());
            let bit_lut: uint8x16_t = vld1q_u8(NEON_BIT_MASK_LUT.as_ptr());
            let v7: uint8x16_t = vdupq_n_u8(7);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let row: uint8x16_t = vqtbl1q_u8(bitset, vshrq_n_u8::<3>(chunk));
                let mask: uint8x16_t = vqtbl1q_u8(bit_lut, vandq_u8(chunk, v7));
                if vmaxvq_u8(vtstq_u8(row, mask)) != 0 {
                    return false;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let row: uint8x16_t = vqtbl1q_u8(bitset, vshrq_n_u8::<3>(tail));
            let mask: uint8x16_t = vqtbl1q_u8(bit_lut, vandq_u8(tail, v7));
            return vmaxvq_u8(vtstq_u8(row, mask)) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_sp_biased: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
            let v_del: __m128i = _mm_set1_epi8(0x7F);
            let v_q: __m128i = _mm_set1_epi8(b'"' as i8);
            let v_c: __m128i = _mm_set1_epi8(b',' as i8);
            let v_s: __m128i = _mm_set1_epi8(b';' as i8);
            let v_b: __m128i = _mm_set1_epi8(b'\\' as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let b1: __m128i = _mm_or_si128(
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_sp_biased),
                    _mm_cmpeq_epi8(chunk, v_del),
                );
                let b2: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_q), _mm_cmpeq_epi8(chunk, v_c));
                let b3: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_s), _mm_cmpeq_epi8(chunk, v_b));
                let bad: __m128i = _mm_or_si128(_mm_or_si128(b1, b2), b3);
                if _mm_movemask_epi8(bad) != 0 {
                    return false;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let b1: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(tail, v_bias), v_sp_biased),
                _mm_cmpeq_epi8(tail, v_del),
            );
            let b2: __m128i = _mm_or_si128(_mm_cmpeq_epi8(tail, v_q), _mm_cmpeq_epi8(tail, v_c));
            let b3: __m128i = _mm_or_si128(_mm_cmpeq_epi8(tail, v_s), _mm_cmpeq_epi8(tail, v_b));
            let bad: __m128i = _mm_or_si128(_mm_or_si128(b1, b2), b3);
            return _mm_movemask_epi8(bad) == 0;
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        if SET_COOKIE_VALUE_BAD_LUT[bytes[idx] as usize] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Verifies a signed session cookie in constant time using a precomputed key without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw cookie value (`"<id>.<hex_hmac>"`).
/// - `&HmacSha256Key` - Precomputed HMAC-SHA256 key states.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed verified session identifier, or `None`.
#[inline]
pub(crate) fn verify_session_cookie_with_key<'a>(
    cookie_value: &'a str,
    pre: &HmacSha256Key,
) -> Option<&'a str> {
    let bytes: &[u8] = cookie_value.as_bytes();
    if bytes.len() < 66 {
        return None;
    }
    let dot_pos: usize = bytes.len() - 65;
    if bytes[dot_pos] != BYTE_DOT {
        return None;
    }
    let id_bytes: &[u8] = &bytes[..dot_pos];
    if id_bytes.contains(&BYTE_DOT) {
        return None;
    }
    let expected_mac: [u8; 32] = hmac_sha256_with_key(pre, id_bytes);
    let expected_sig: [u8; 64] = encode_hex_32_stack(&expected_mac);
    if constant_time_eq_64(&bytes[dot_pos + 1..], &expected_sig) {
        Some(&cookie_value[..dot_pos])
    } else {
        None
    }
}

/// Executes a single SHA-256 compression round updating `d` and `h` in place.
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
