use super::*;

/// Returns the current worker thread's telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Stripe index.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Converts a [`SystemTime`] value into Unix epoch seconds (`0` if prior to `UNIX_EPOCH`).
///
/// # Arguments
///
/// - `SystemTime` - Wall-clock timestamp to convert.
///
/// # Returns
///
/// - `u64` - Whole seconds elapsed since `UNIX_EPOCH`.
#[inline(always)]
pub(crate) fn system_time_to_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map_or(0, |d: Duration| d.as_secs())
}

/// Returns the current Unix timestamp in whole seconds using a monotonic anchor clock.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch.
#[inline(always)]
pub(crate) fn current_unix_secs() -> u64 {
    let anchor: &StickyClockAnchor = STICKY_CLOCK_ANCHOR.get_or_init(|| StickyClockAnchor {
        instant: Instant::now(),
        unix_secs: system_time_to_secs(SystemTime::now()),
    });
    anchor
        .unix_secs
        .wrapping_add(anchor.instant.elapsed().as_secs())
}

/// Applies one SplitMix64 avalanche step to `x`.
///
/// # Arguments
///
/// - `u64` - Input state word.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit value.
#[inline(always)]
pub(crate) fn splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Computes a fast 64-bit WYHASH-style digest over `bytes` for consistent hashing.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `u64` - 64-bit hash value.
#[inline]
pub(crate) fn wyhash64(bytes: &[u8]) -> u64 {
    let mut h: u64 = WYHASH_SECRET0 ^ (bytes.len() as u64).wrapping_mul(WYHASH_SECRET1);
    let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
    for chunk in chunks {
        let word: u64 = u64::from_le_bytes(*chunk);
        let prod: u128 = u128::from(h ^ word).wrapping_mul(u128::from(WYHASH_SECRET1));
        h = (prod as u64) ^ ((prod >> 64) as u64);
    }
    if !rem.is_empty() {
        let mut tail_word: u64 = 0;
        let mut i: usize = 0;
        while i < rem.len() {
            tail_word |= u64::from(rem[i]) << (i * 8);
            i += 1;
        }
        let prod: u128 = u128::from(h ^ tail_word).wrapping_mul(u128::from(WYHASH_SECRET0));
        h = (prod as u64) ^ ((prod >> 64) as u64);
    }
    splitmix64(h)
}

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using ARMv8 hardware `sha2` instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running 256-bit SHA-256 state.
/// - `&[u8; 64]` - 64-byte input message block.
#[inline(always)]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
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

#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
/// Compresses the single padded outer HMAC-SHA256 block directly from 8 native-endian inner state words.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running outer SHA-256 state initialized to `outer_state`.
/// - `&[u32; 8]` - Eight native-endian inner SHA-256 digest words.
#[inline(always)]
pub(crate) fn sha256_compress_outer_words(state: &mut [u32; 8], inner_words: &[u32; 8]) {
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

#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
/// Compresses one 64-byte FIPS 180-4 SHA-256 message block into `state` using unrolled scalar arithmetic.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running 256-bit SHA-256 state.
/// - `&[u8; 64]` - 64-byte input message block.
#[inline]
pub(crate) fn sha256_compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w: [u32; 64] = [0u32; 64];
    let (words, _): (&[[u8; 4]], &[u8]) = block.as_chunks::<4>();
    for (slot, word) in w[..16].iter_mut().zip(words.iter()) {
        *slot = u32::from_be_bytes(*word);
    }
    let mut i: usize = 16;
    while i < 64 {
        let s0: u32 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1: u32 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
        i += 1;
    }
    let mut a: u32 = state[0];
    let mut b: u32 = state[1];
    let mut c: u32 = state[2];
    let mut d: u32 = state[3];
    let mut e: u32 = state[4];
    let mut f: u32 = state[5];
    let mut g: u32 = state[6];
    let mut h: u32 = state[7];
    let mut r: usize = 0;
    while r < 64 {
        let s1: u32 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch: u32 = (e & f) ^ ((!e) & g);
        let temp1: u32 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(SHA256_K[r])
            .wrapping_add(w[r]);
        let s0: u32 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj: u32 = (a & b) ^ (a & c) ^ (b & c);
        let temp2: u32 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
        r += 1;
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

/// Converts eight native-endian SHA-256 state words into a 32-byte big-endian digest without zero-init.
///
/// # Arguments
///
/// - `&[u32; 8]` - Final SHA-256 state words.
///
/// # Returns
///
/// - `Sha256Digest` - 32-byte big-endian digest.
#[inline(always)]
pub(crate) fn sha256_words_to_bytes(state: &[u32; 8]) -> Sha256Digest {
    let mut out: MaybeUninit<Sha256Digest> = MaybeUninit::uninit();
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

/// Finishes a SHA-256 digest starting from `state` with `prefix_bytes` already absorbed, returning words.
///
/// # Arguments
///
/// - `[u32; 8]` - Starting 256-bit SHA-256 state.
/// - `u64` - Number of message bytes already compressed into `state`.
/// - `&[u8]` - Remaining message bytes to hash and finalize.
///
/// # Returns
///
/// - `[u32; 8]` - Final native-endian SHA-256 state words.
#[inline]
pub(crate) fn sha256_finalize_words_from_state(
    mut state: [u32; 8],
    prefix_bytes: u64,
    msg: &[u8],
) -> [u32; 8] {
    let total_bits: u64 = prefix_bytes.wrapping_add(msg.len() as u64).wrapping_mul(8);
    if msg.len() < 56 {
        let mut pad: [u8; 64] = [0u8; 64];
        pad[..msg.len()].copy_from_slice(msg);
        pad[msg.len()] = 0x80;
        pad[56..64].copy_from_slice(&total_bits.to_be_bytes());
        sha256_compress(&mut state, &pad);
        return state;
    }
    let (blocks, rem): (&[[u8; 64]], &[u8]) = msg.as_chunks::<64>();
    for block in blocks {
        sha256_compress(&mut state, block);
    }
    let mut pad: [u8; 64] = [0u8; 64];
    let rem_len: usize = rem.len();
    pad[..rem_len].copy_from_slice(rem);
    pad[rem_len] = 0x80;
    if rem_len >= 56 {
        sha256_compress(&mut state, &pad);
        pad = [0u8; 64];
    }
    pad[56..64].copy_from_slice(&total_bits.to_be_bytes());
    sha256_compress(&mut state, &pad);
    state
}

/// Computes a standard FIPS 180-4 SHA-256 digest over `data`.
///
/// # Arguments
///
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `Sha256Digest` - 32-byte SHA-256 digest.
#[inline]
pub(crate) fn sha256(data: &[u8]) -> Sha256Digest {
    let words: [u32; 8] = sha256_finalize_words_from_state(SHA256_INIT, 0, data);
    sha256_words_to_bytes(&words)
}

/// Precomputes HMAC-SHA256 inner and outer SHA-256 midstates for `key`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HMAC signing key bytes.
///
/// # Returns
///
/// - `HmacSha256Midstate` - Precomputed inner and outer SHA-256 states.
pub(crate) fn build_hmac_midstate(key: &[u8]) -> HmacSha256Midstate {
    let mut key_block: [u8; 64] = [0u8; 64];
    if key.len() > 64 {
        let hashed: Sha256Digest = sha256(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad: [u8; 64] = [0u8; 64];
    let mut opad: [u8; 64] = [0u8; 64];
    let mut i: usize = 0;
    while i < 64 {
        ipad[i] = key_block[i] ^ HMAC_IPAD;
        opad[i] = key_block[i] ^ HMAC_OPAD;
        i += 1;
    }
    let mut inner_state: [u32; 8] = SHA256_INIT;
    let mut outer_state: [u32; 8] = SHA256_INIT;
    sha256_compress(&mut inner_state, &ipad);
    sha256_compress(&mut outer_state, &opad);
    HmacSha256Midstate {
        inner_state,
        outer_state,
    }
}

/// Computes HMAC-SHA256 over `msg` using a precomputed [`HmacSha256Midstate`].
///
/// # Arguments
///
/// - `&HmacSha256Midstate` - Precomputed inner/outer midstates.
/// - `&[u8]` - Payload bytes to authenticate.
///
/// # Returns
///
/// - `Sha256Digest` - 32-byte HMAC-SHA256 tag.
#[inline]
pub(crate) fn hmac_sha256_with_midstate(midstate: &HmacSha256Midstate, msg: &[u8]) -> Sha256Digest {
    let inner_words: [u32; 8] = sha256_finalize_words_from_state(midstate.inner_state, 64, msg);
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        let mut outer_state: [u32; 8] = midstate.outer_state;
        sha256_compress_outer_words(&mut outer_state, &inner_words);
        sha256_words_to_bytes(&outer_state)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        let inner_digest: Sha256Digest = sha256_words_to_bytes(&inner_words);
        let outer_words: [u32; 8] =
            sha256_finalize_words_from_state(midstate.outer_state, 64, &inner_digest);
        sha256_words_to_bytes(&outer_words)
    }
}

/// Compares two 32-byte HMAC digests in constant time using 16-byte SIMD XOR accumulation.
///
/// # Arguments
///
/// - `&Sha256Digest` - First 32-byte digest.
/// - `&Sha256Digest` - Second 32-byte digest.
///
/// # Returns
///
/// - `bool` - `true` iff all 32 bytes are identical.
#[inline(never)]
pub(crate) fn constant_time_eq_32(a: &Sha256Digest, b: &Sha256Digest) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        let diff: u8 = unsafe {
            let x0: uint8x16_t = veorq_u8(vld1q_u8(a.as_ptr()), vld1q_u8(b.as_ptr()));
            let x1: uint8x16_t =
                veorq_u8(vld1q_u8(a.as_ptr().add(16)), vld1q_u8(b.as_ptr().add(16)));
            vmaxvq_u8(vorrq_u8(x0, x1))
        };
        black_box(diff) == 0
    }
    #[cfg(target_arch = "x86_64")]
    {
        let eq_mask: i32 = unsafe {
            let x0: __m128i = _mm_xor_si128(
                _mm_loadu_si128(a.as_ptr().cast::<__m128i>()),
                _mm_loadu_si128(b.as_ptr().cast::<__m128i>()),
            );
            let x1: __m128i = _mm_xor_si128(
                _mm_loadu_si128(a.as_ptr().add(16).cast::<__m128i>()),
                _mm_loadu_si128(b.as_ptr().add(16).cast::<__m128i>()),
            );
            let combined: __m128i = _mm_or_si128(x0, x1);
            _mm_movemask_epi8(_mm_cmpeq_epi8(combined, _mm_setzero_si128()))
        };
        black_box(eq_mask) == 0xFFFF
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut acc: u64 = 0;
        let mut i: usize = 0;
        while i < 32 {
            let wa: u64 = u64::from_ne_bytes([
                a[i],
                a[i + 1],
                a[i + 2],
                a[i + 3],
                a[i + 4],
                a[i + 5],
                a[i + 6],
                a[i + 7],
            ]);
            let wb: u64 = u64::from_ne_bytes([
                b[i],
                b[i + 1],
                b[i + 2],
                b[i + 3],
                b[i + 4],
                b[i + 5],
                b[i + 6],
                b[i + 7],
            ]);
            acc |= wa ^ wb;
            i += 8;
        }
        black_box(acc) == 0
    }
}

/// Encodes a 32-byte digest into a 43-byte unpadded RFC 4648 Base64URL stack buffer using NEON SIMD on `aarch64`.
///
/// # Arguments
///
/// - `&Sha256Digest` - 32-byte input digest.
///
/// # Returns
///
/// - `HmacB64UrlBuf` - 43-byte Base64URL ASCII array.
#[inline]
pub(crate) fn encode_b64url_32(digest: &Sha256Digest) -> HmacB64UrlBuf {
    let mut out: MaybeUninit<HmacB64UrlBuf> = MaybeUninit::uninit();
    let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let src: *const u8 = digest.as_ptr();
        let shuf: uint8x16_t = vld1q_u8(B64URL_SHUFFLE_NEON.as_ptr());
        let lut_ptr: *const u8 = B64URL_ALPHABET.as_ptr();
        let tbl: uint8x16x4_t = uint8x16x4_t(
            vld1q_u8(lut_ptr),
            vld1q_u8(lut_ptr.add(16)),
            vld1q_u8(lut_ptr.add(32)),
            vld1q_u8(lut_ptr.add(48)),
        );
        let mask_a: uint32x4_t = vdupq_n_u32(0x0000_003F);
        let mask_b: uint32x4_t = vdupq_n_u32(0x0000_3F00);
        let mask_c: uint32x4_t = vdupq_n_u32(0x003F_0000);
        let mask_d: uint32x4_t = vdupq_n_u32(0x3F00_0000);
        let w0: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(src), shuf));
        let idx0: uint8x16_t = vreinterpretq_u8_u32(vorrq_u32(
            vorrq_u32(
                vandq_u32(vshrq_n_u32::<18>(w0), mask_a),
                vandq_u32(vshrq_n_u32::<4>(w0), mask_b),
            ),
            vorrq_u32(
                vandq_u32(vshlq_n_u32::<10>(w0), mask_c),
                vandq_u32(vshlq_n_u32::<24>(w0), mask_d),
            ),
        ));
        vst1q_u8(dst, vqtbl4q_u8(tbl, idx0));
        let w1: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(vld1q_u8(src.add(12)), shuf));
        let idx1: uint8x16_t = vreinterpretq_u8_u32(vorrq_u32(
            vorrq_u32(
                vandq_u32(vshrq_n_u32::<18>(w1), mask_a),
                vandq_u32(vshrq_n_u32::<4>(w1), mask_b),
            ),
            vorrq_u32(
                vandq_u32(vshlq_n_u32::<10>(w1), mask_c),
                vandq_u32(vshlq_n_u32::<24>(w1), mask_d),
            ),
        ));
        vst1q_u8(dst.add(16), vqtbl4q_u8(tbl, idx1));
        let mut i: usize = 24;
        let mut o: usize = 32;
        while i < 30 {
            let b0: usize = usize::from(digest[i]);
            let b1: usize = usize::from(digest[i + 1]);
            let b2: usize = usize::from(digest[i + 2]);
            dst.add(o).write(B64URL_ALPHABET[b0 >> 2]);
            dst.add(o + 1)
                .write(B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
            dst.add(o + 2)
                .write(B64URL_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)]);
            dst.add(o + 3).write(B64URL_ALPHABET[b2 & 0x3F]);
            i += 3;
            o += 4;
        }
        let last0: usize = usize::from(digest[30]);
        let last1: usize = usize::from(digest[31]);
        dst.add(40).write(B64URL_ALPHABET[last0 >> 2]);
        dst.add(41)
            .write(B64URL_ALPHABET[((last0 & 0x03) << 4) | (last1 >> 4)]);
        dst.add(42).write(B64URL_ALPHABET[(last1 & 0x0F) << 2]);
        out.assume_init()
    }
    #[cfg(not(target_arch = "aarch64"))]
    unsafe {
        let mut i: usize = 0;
        let mut o: usize = 0;
        while i < 30 {
            let b0: usize = usize::from(digest[i]);
            let b1: usize = usize::from(digest[i + 1]);
            let b2: usize = usize::from(digest[i + 2]);
            dst.add(o).write(B64URL_ALPHABET[b0 >> 2]);
            dst.add(o + 1)
                .write(B64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)]);
            dst.add(o + 2)
                .write(B64URL_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)]);
            dst.add(o + 3).write(B64URL_ALPHABET[b2 & 0x3F]);
            i += 3;
            o += 4;
        }
        let last0: usize = usize::from(digest[30]);
        let last1: usize = usize::from(digest[31]);
        dst.add(40).write(B64URL_ALPHABET[last0 >> 2]);
        dst.add(41)
            .write(B64URL_ALPHABET[((last0 & 0x03) << 4) | (last1 >> 4)]);
        dst.add(42).write(B64URL_ALPHABET[(last1 & 0x0F) << 2]);
        out.assume_init()
    }
}

/// Decodes a 43-byte unpadded RFC 4648 Base64URL string into a 32-byte digest.
///
/// Rejects non-canonical trailing padding bits so each digest has one unique textual encoding.
///
/// # Arguments
///
/// - `&[u8]` - Candidate 43-byte Base64URL ASCII slice.
///
/// # Returns
///
/// - `Option<Sha256Digest>` - Decoded 32-byte digest, or `None` if malformed.
#[inline]
pub(crate) fn decode_b64url_32(src: &[u8]) -> Option<Sha256Digest> {
    if src.len() != HMAC_B64URL_LEN {
        return None;
    }
    let mut out: Sha256Digest = [0u8; 32];
    let mut invalid: u8 = 0;
    let mut i: usize = 0;
    let mut o: usize = 0;
    while i < 40 {
        let c0: u8 = B64URL_DECODE_LUT[usize::from(src[i])];
        let c1: u8 = B64URL_DECODE_LUT[usize::from(src[i + 1])];
        let c2: u8 = B64URL_DECODE_LUT[usize::from(src[i + 2])];
        let c3: u8 = B64URL_DECODE_LUT[usize::from(src[i + 3])];
        invalid |= (c0 | c1) | (c2 | c3);
        out[o] = (c0 << 2) | (c1 >> 4);
        out[o + 1] = (c1 << 4) | (c2 >> 2);
        out[o + 2] = (c2 << 6) | c3;
        i += 4;
        o += 3;
    }
    let c0: u8 = B64URL_DECODE_LUT[usize::from(src[40])];
    let c1: u8 = B64URL_DECODE_LUT[usize::from(src[41])];
    let c2: u8 = B64URL_DECODE_LUT[usize::from(src[42])];
    invalid |= (c0 | c1) | c2;
    if (invalid & 0xC0) != 0 || (c2 & 0x03) != 0 {
        return None;
    }
    out[30] = (c0 << 2) | (c1 >> 4);
    out[31] = (c1 << 4) | (c2 >> 2);
    Some(out)
}

/// Formats `value` as ASCII decimal into an uninitialized 20-byte stack buffer using a 2-digit LUT.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized caller stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Initialized decimal ASCII byte slice inside `digits`.
#[inline(always)]
pub(crate) fn format_u64_uninit(mut value: u64, digits: &mut [MaybeUninit<u8>; 20]) -> &[u8] {
    let mut idx: usize = 20;
    while value > FAST_DIV100_MAX {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    while value >= 100 {
        let q: u64 = (value * RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT;
        let pair: usize = ((value - q * 100) as usize) * 2;
        value = q;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        digits[idx].write(BYTE_ZERO + (value as u8));
    }
    unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), 20 - idx) }
}

/// Parses an unsigned base-10 ASCII Unix timestamp (`1..=20` digits, no sign or whitespace).
///
/// # Arguments
///
/// - `&[u8]` - ASCII digit slice.
///
/// # Returns
///
/// - `Option<u64>` - Parsed timestamp, or `None` if empty, non-digit, or overflowing.
#[inline]
pub(crate) fn parse_u64_strict(bytes: &[u8]) -> Option<u64> {
    let len: usize = bytes.len();
    if len == 0 || len > 20 {
        return None;
    }
    let mut acc: u64 = 0;
    if len <= 19 {
        let mut i: usize = 0;
        while i < len {
            let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
            if d > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(d);
            i += 1;
        }
        return Some(acc);
    }
    let mut i: usize = 0;
    while i < len {
        let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
        i += 1;
    }
    Some(acc)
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
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_needle: uint8x16_t = unsafe { vdupq_n_u8(needle) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let eq: uint8x16_t = unsafe { vceqq_u8(chunk, v_needle) };
            if unsafe { vmaxvq_u8(eq) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_needle: __m128i = unsafe { _mm_set1_epi8(needle as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_needle)) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            i += 16;
        }
    }
    while i < len {
        if bytes[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Trims leading and trailing ASCII space and tab bytes from `slice`.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[inline(always)]
pub(crate) fn trim_ows(slice: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = slice.len();
    while start < end && (slice[start] == BYTE_SPACE || slice[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (slice[end - 1] == BYTE_SPACE || slice[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &slice[start..end]
}

/// Extracts the value of cookie `target_name` from a `Cookie` header string using SIMD `;` scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` request header value.
/// - `&[u8]` - Target cookie name bytes.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed cookie value slice when present.
#[inline]
pub(crate) fn extract_cookie_value<'a>(header: &'a str, target_name: &[u8]) -> Option<&'a str> {
    let bytes: &'a [u8] = header.as_bytes();
    let mut pos: usize = 0;
    let len: usize = bytes.len();
    let tlen: usize = target_name.len();
    while pos < len {
        let rest: &'a [u8] = &bytes[pos..];
        let seg_len: usize = find_byte_simd(rest, BYTE_SEMICOLON).unwrap_or(rest.len());
        let pair: &'a [u8] = trim_ows(&rest[..seg_len]);
        if pair.len() > tlen && pair[tlen] == BYTE_EQUALS && &pair[..tlen] == target_name {
            let val: &'a [u8] = trim_ows(&pair[tlen + 1..]);
            return Some(unsafe { from_utf8_unchecked(val) });
        }
        pos += seg_len + 1;
    }
    None
}

/// Validates that `name` is a non-empty RFC 9110 HTTP token.
///
/// # Arguments
///
/// - `&str` - Candidate header or cookie name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
pub(crate) fn is_valid_http_token(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b.is_ascii_alphanumeric() || HTTP_TOKEN_EXTRA_BYTES.contains(&b))
}

/// Validates a backend identifier (`1..=64` ASCII `[a-zA-Z0-9_-]`).
///
/// # Arguments
///
/// - `&str` - Candidate backend identifier.
///
/// # Returns
///
/// - `bool` - `true` when valid.
pub(crate) fn is_valid_backend_id(id: &str) -> bool {
    let bytes: &[u8] = id.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_BACKEND_ID_LEN {
        return false;
    }
    bytes.iter().all(|&b: &u8| BACKEND_ID_LUT[usize::from(b)])
}

/// Validates a URL path or path prefix (starts with `/`, no control bytes or semicolons).
///
/// # Arguments
///
/// - `&str` - Candidate path string.
///
/// # Returns
///
/// - `bool` - `true` when valid.
pub(crate) fn is_valid_path(path: &str) -> bool {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| (0x21..=0x7E).contains(&b) && b != BYTE_SEMICOLON)
}

/// Validates an optional cookie `Domain` attribute (printable ASCII, no whitespace or `;`).
///
/// # Arguments
///
/// - `&str` - Candidate cookie domain attribute.
///
/// # Returns
///
/// - `bool` - `true` when valid.
pub(crate) fn is_valid_cookie_domain(domain: &str) -> bool {
    let bytes: &[u8] = domain.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| (0x21..=0x7E).contains(&b) && b != BYTE_SEMICOLON)
}

/// Marks `byte` in a 256-bit four-word prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[usize::from(byte >> 6)] & (1u64 << u32::from(byte & 63))) != 0
}

/// Compiles exact excluded paths into linear small storage or `HashSetXxHash3_64` plus prefilter metadata.
///
/// # Arguments
///
/// - `&[String]` - Validated exact excluded paths.
///
/// # Returns
///
/// - `(CompiledExcludedPaths, ExactExclusionMeta)` - Storage and prefilter metadata.
pub(crate) fn compile_exact_exclusions(
    paths: &[String],
) -> (CompiledExcludedPaths, ExactExclusionMeta) {
    let mut unique: Vec<String> = paths.to_vec();
    unique.sort_unstable();
    unique.dedup();
    let mut mask: [u64; 4] = [0u64; 4];
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    for path in &unique {
        let pb: &[u8] = path.as_bytes();
        if pb.len() < min_len {
            min_len = pb.len();
        }
        if pb.len() > max_len {
            max_len = pb.len();
        }
        if pb.len() >= 2 {
            mask256_set(&mut mask, pb[1]);
        }
    }
    let storage: CompiledExcludedPaths = if unique.len() <= EXCLUDED_SMALL_MAX {
        let small: Box<[Box<str>]> = unique
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        (small, None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for p in unique {
            let _: bool = set.insert(p);
        }
        (Box::new([]), Some(set))
    };
    (storage, (mask, min_len, max_len))
}

/// Compiles normalized segment-bounded excluded path prefixes plus 256-bit prefilter metadata.
///
/// # Arguments
///
/// - `&[String]` - Validated excluded prefixes.
///
/// # Returns
///
/// - `(Box<[Box<str>]>, PrefixExclusionMeta)` - Normalized prefixes and prefilter metadata.
pub(crate) fn compile_prefix_exclusions(
    prefixes: &[String],
) -> (Box<[Box<str>]>, PrefixExclusionMeta) {
    let mut normalized: Vec<String> = prefixes
        .iter()
        .map(|raw: &String| {
            let stripped: &str = raw.trim_end_matches('/');
            if stripped.is_empty() {
                ROOT_PATH.to_owned()
            } else {
                stripped.to_owned()
            }
        })
        .collect();
    normalized.sort_unstable();
    normalized.dedup();
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for prefix in &normalized {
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
    let boxed: Box<[Box<str>]> = normalized
        .into_iter()
        .map(String::into_boxed_str)
        .collect::<Vec<Box<str>>>()
        .into_boxed_slice();
    (boxed, (mask, has_root, min_len))
}

/// Reports whether `path` matches a normalized `prefix` on a segment boundary.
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
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Builds the static `Set-Cookie` attribute suffix string compiled once from config.
///
/// # Arguments
///
/// - `&StickySessionConfig` - Validated sticky session configuration.
///
/// # Returns
///
/// - `Box<str>` - Static attribute suffix (`"; Max-Age=...; Path=...; ..."`).
pub(crate) fn build_set_cookie_attrs(config: &StickySessionConfig) -> Box<str> {
    let mut attrs: String = String::with_capacity(96);
    attrs.push_str(SET_COOKIE_MAX_AGE);
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let ttl_slice: &[u8] = format_u64_uninit(config.get_ttl_secs(), &mut digits);
    attrs.push_str(unsafe { from_utf8_unchecked(ttl_slice) });
    attrs.push_str(SET_COOKIE_PATH);
    attrs.push_str(config.get_cookie_path());
    if let Some(domain) = config.get_cookie_domain() {
        attrs.push_str(SET_COOKIE_DOMAIN);
        attrs.push_str(&domain);
    }
    if config.get_http_only() {
        attrs.push_str(SET_COOKIE_HTTP_ONLY);
    }
    if config.get_secure() {
        attrs.push_str(SET_COOKIE_SECURE);
    }
    match config.get_same_site() {
        StickySameSite::Lax => attrs.push_str(SET_COOKIE_SAMESITE_LAX),
        StickySameSite::Strict => attrs.push_str(SET_COOKIE_SAMESITE_STRICT),
        StickySameSite::None => attrs.push_str(SET_COOKIE_SAMESITE_NONE),
    }
    attrs.into_boxed_str()
}

/// Computes the deterministic Rendezvous score for `(key_hash, backend_hash, weight)`.
///
/// # Arguments
///
/// - `u64` - Client affinity hash.
/// - `u64` - Precomputed backend ID hash.
/// - `u32` - Backend relative weight (`>= 1`).
/// - `bool` - Whether all backends share equal weights.
///
/// # Returns
///
/// - `u128` - Comparable Rendezvous weight-adjusted score.
#[inline(always)]
pub(crate) fn rendezvous_score(
    key_hash: u64,
    backend_hash: u64,
    weight: u32,
    uniform_weights: bool,
) -> u128 {
    let mixed: u64 = splitmix64(key_hash ^ backend_hash);
    if uniform_weights {
        u128::from(mixed)
    } else {
        u128::from(mixed).wrapping_mul(u128::from(weight))
    }
}

/// Selects the highest-scoring eligible backend using Weighted Rendezvous hashing.
///
/// # Arguments
///
/// - `&[CompiledBackend]` - Compiled backend pool.
/// - `u64` - Client affinity hash.
/// - `bool` - Whether all backend weights are equal.
/// - `bool` - If `true`, skips draining backends (normal assignment); if `false`, accepts healthy draining backends as last resort.
///
/// # Returns
///
/// - `Option<usize>` - Selected backend index, or `None` if no eligible backend exists.
#[inline]
pub(crate) fn select_rendezvous_backend(
    backends: &[CompiledBackend],
    key_hash: u64,
    uniform_weights: bool,
    exclude_draining: bool,
) -> Option<usize> {
    let mut best_idx: Option<usize> = None;
    let mut best_score: u128 = 0;
    let mut idx: usize = 0;
    while idx < backends.len() {
        let backend: &CompiledBackend = &backends[idx];
        let flags: u8 = backend.flags.load(Ordering::Acquire);
        let healthy: bool = (flags & BACKEND_FLAG_HEALTHY) != 0;
        let draining: bool = (flags & BACKEND_FLAG_DRAINING) != 0;
        if healthy && (!exclude_draining || !draining) {
            let score: u128 =
                rendezvous_score(key_hash, backend.id_hash, backend.weight, uniform_weights);
            if best_idx.is_none() || score > best_score {
                best_idx = Some(idx);
                best_score = score;
            }
        }
        idx += 1;
    }
    best_idx
}

/// Precomputes the 256-slot steady-state consistent bucket table from initial backend health and weights.
///
/// # Arguments
///
/// - `&[CompiledBackend]` - Compiled backend pool.
/// - `bool` - Whether all backend weights are equal.
///
/// # Returns
///
/// - `SteadyBucketTable` - 256-slot bucket table paired with whether any eligible backend existed.
pub(crate) fn build_steady_buckets(
    backends: &[CompiledBackend],
    uniform_weights: bool,
) -> SteadyBucketTable {
    let mut table: Box<[u16; CONSISTENT_BUCKET_COUNT]> = Box::new([0u16; CONSISTENT_BUCKET_COUNT]);
    let mut has_any: bool = false;
    let mut slot: usize = 0;
    while slot < CONSISTENT_BUCKET_COUNT {
        let slot_hash: u64 = splitmix64((slot as u64).wrapping_mul(SPLITMIX_GAMMA));
        let chosen: Option<usize> =
            select_rendezvous_backend(backends, slot_hash, uniform_weights, true)
                .or_else(|| select_rendezvous_backend(backends, slot_hash, uniform_weights, false));
        if let Some(idx) = chosen {
            table[slot] = idx as u16;
            has_any = true;
        }
        slot += 1;
    }
    (table, has_any)
}

/// Scans `Cookie` and optional fallback affinity request headers in a single pass.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&[u8]` - Target sticky cookie name bytes.
/// - `Option<&str>` - Optional lowercased fallback affinity header name.
///
/// # Returns
///
/// - `ScannedStickyHeaders<'a>` - Borrowed cookie value and optional fallback header value.
#[inline]
pub(crate) fn scan_sticky_headers<'a>(
    req: &'a Request,
    cookie_name: &[u8],
    fallback_header: Option<&str>,
) -> ScannedStickyHeaders<'a> {
    let headers: &RequestHeaders = req.get_headers();
    let mut out: ScannedStickyHeaders<'a> = ScannedStickyHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers {
            if k.as_str() == COOKIE {
                for hdr in vals {
                    if let Some(val) = extract_cookie_value(hdr, cookie_name) {
                        out.cookie_value = Some(val);
                    }
                }
            } else if let Some(fb_key) = fallback_header
                && k.as_str() == fb_key
            {
                out.fallback_header = vals.back().map(String::as_str);
            }
        }
        return out;
    }
    if let Some(vals) = headers.get(COOKIE) {
        for hdr in vals {
            if let Some(val) = extract_cookie_value(hdr, cookie_name) {
                out.cookie_value = Some(val);
            }
        }
    }
    if let Some(fb_key) = fallback_header
        && let Some(vals) = headers.get(fb_key)
    {
        out.fallback_header = vals.back().map(String::as_str);
    }
    out
}

/// Computes a 64-bit hash of an IP address without heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - Client socket IP address.
///
/// # Returns
///
/// - `u64` - Deterministic 64-bit IP hash.
#[inline]
pub(crate) fn hash_ip_addr(ip: IpAddr) -> u64 {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            wyhash64(&octets)
        }
        IpAddr::V6(v6) => {
            let octets: [u8; 16] = v6.octets();
            wyhash64(&octets)
        }
    }
}

/// Formats `<backend_id>.<exp_unix_secs>` into a stack buffer for HMAC signing without heap allocation.
///
/// # Arguments
///
/// - `&str` - Validated backend ID (`<= 64` bytes).
/// - `u64` - Cookie expiration Unix seconds.
/// - `&'a mut [MaybeUninit<u8>; SIGN_MSG_STACK_CAP]` - Caller stack buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Initialized signing message bytes inside `buf`.
#[inline]
pub(crate) fn format_sign_message<'a>(
    backend_id: &str,
    exp_unix_secs: u64,
    buf: &'a mut [MaybeUninit<u8>; SIGN_MSG_STACK_CAP],
) -> &'a [u8] {
    let id_bytes: &[u8] = backend_id.as_bytes();
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let exp_bytes: &[u8] = format_u64_uninit(exp_unix_secs, &mut digits);
    let total: usize = id_bytes.len() + 1 + exp_bytes.len();
    unsafe {
        let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
        copy_nonoverlapping(id_bytes.as_ptr(), dst, id_bytes.len());
        dst.add(id_bytes.len()).write(BYTE_DOT);
        copy_nonoverlapping(
            exp_bytes.as_ptr(),
            dst.add(id_bytes.len() + 1),
            exp_bytes.len(),
        );
        from_raw_parts(dst.cast_const(), total)
    }
}

/// Formats a complete `Set-Cookie` header value `<name>=<backend>.<exp>.<sig><attrs>` into a single `String`.
///
/// # Arguments
///
/// - `&str` - Cookie name.
/// - `&str` - Target backend identifier.
/// - `u64` - Cookie expiration Unix epoch seconds.
/// - `&HmacSha256Midstate` - Primary HMAC-SHA256 midstate.
/// - `&str` - Prebuilt static attribute suffix.
///
/// # Returns
///
/// - `String` - Complete formatted `Set-Cookie` header value.
#[inline]
pub(crate) fn format_set_cookie_header(
    cookie_name: &str,
    backend_id: &str,
    exp_unix_secs: u64,
    primary_hmac: &HmacSha256Midstate,
    attrs: &str,
) -> String {
    let mut sign_buf: [MaybeUninit<u8>; SIGN_MSG_STACK_CAP] =
        [const { MaybeUninit::uninit() }; SIGN_MSG_STACK_CAP];
    let msg: &[u8] = format_sign_message(backend_id, exp_unix_secs, &mut sign_buf);
    let digest: Sha256Digest = hmac_sha256_with_midstate(primary_hmac, msg);
    let sig_b64: HmacB64UrlBuf = encode_b64url_32(&digest);
    let total: usize = cookie_name.len() + 1 + msg.len() + 1 + HMAC_B64URL_LEN + attrs.len();
    let mut out: Vec<u8> = Vec::with_capacity(total);
    let dst: *mut u8 = out.as_mut_ptr();
    unsafe {
        let mut off: usize = 0;
        copy_nonoverlapping(cookie_name.as_ptr(), dst.add(off), cookie_name.len());
        off += cookie_name.len();
        dst.add(off).write(BYTE_EQUALS);
        off += 1;
        copy_nonoverlapping(msg.as_ptr(), dst.add(off), msg.len());
        off += msg.len();
        dst.add(off).write(BYTE_DOT);
        off += 1;
        copy_nonoverlapping(sig_b64.as_ptr(), dst.add(off), HMAC_B64URL_LEN);
        off += HMAC_B64URL_LEN;
        copy_nonoverlapping(attrs.as_ptr(), dst.add(off), attrs.len());
        out.set_len(total);
        String::from_utf8_unchecked(out)
    }
}

/// Formats a standalone signed sticky cookie value `<backend>.<exp>.<sig>` using a stack buffer.
///
/// # Arguments
///
/// - `&str` - Target backend identifier.
/// - `u64` - Cookie expiration Unix epoch seconds.
/// - `&HmacSha256Midstate` - HMAC-SHA256 midstate.
///
/// # Returns
///
/// - `String` - Compact signed cookie value.
#[inline]
pub(crate) fn format_signed_cookie_value(
    backend_id: &str,
    exp_unix_secs: u64,
    midstate: &HmacSha256Midstate,
) -> String {
    let mut sign_buf: [MaybeUninit<u8>; SIGN_MSG_STACK_CAP] =
        [const { MaybeUninit::uninit() }; SIGN_MSG_STACK_CAP];
    let msg: &[u8] = format_sign_message(backend_id, exp_unix_secs, &mut sign_buf);
    let digest: Sha256Digest = hmac_sha256_with_midstate(midstate, msg);
    let sig_b64: HmacB64UrlBuf = encode_b64url_32(&digest);
    let total: usize = msg.len() + 1 + HMAC_B64URL_LEN;
    let mut out: String = String::with_capacity(total);
    out.push_str(unsafe { from_utf8_unchecked(msg) });
    out.push('.');
    out.push_str(unsafe { from_utf8_unchecked(&sig_b64) });
    out
}

/// Checks whether a comma-separated `Vary` header value already contains `*` or `Cookie` (case-insensitive).
///
/// # Arguments
///
/// - `&str` - Existing `Vary` header value.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` already covers `Cookie`.
#[inline]
pub(crate) fn vary_already_contains_cookie(existing: &str) -> bool {
    for token in existing.split(',') {
        let trimmed: &str = token.trim();
        if trimmed == VARY_WILDCARD || trimmed.eq_ignore_ascii_case(VARY_COOKIE_TOKEN) {
            return true;
        }
    }
    false
}

/// Merges `Cookie` into the response `Vary` header if not already present or wildcarded.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
///
/// # Returns
///
/// - `bool` - `true` when the `Vary` header was added or updated.
#[inline]
pub(crate) fn merge_vary_cookie(resp: &mut Response) -> bool {
    let headers: &mut ResponseHeaders = resp.get_mut_headers();
    if headers.is_empty() {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(VARY_COOKIE_TOKEN.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), dq);
        return true;
    }
    let Some(values) = headers.get_mut(VARY) else {
        let _: &mut Response = resp.set_header(VARY, VARY_COOKIE_TOKEN);
        return true;
    };
    let Some(last) = values.back_mut() else {
        values.push_back(VARY_COOKIE_TOKEN.to_owned());
        return true;
    };
    if vary_already_contains_cookie(last.as_str()) {
        return false;
    }
    if last.trim().is_empty() {
        last.clear();
        last.push_str(VARY_COOKIE_TOKEN);
    } else {
        last.push(BYTE_COMMA as char);
        last.push(BYTE_SPACE as char);
        last.push_str(VARY_COOKIE_TOKEN);
    }
    true
}

/// Inserts or updates a single request header key reusing existing `String` capacity on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Request` - Mutable HTTP request.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value to set.
#[inline]
pub(crate) fn set_request_header_value(req: &mut Request, key_lower: &str, value: &str) {
    let headers: &mut RequestHeaders = req.get_mut_headers();
    if let Some(vals) = headers.get_mut(key_lower) {
        if vals.len() == 1 {
            let first: &mut String = &mut vals[0];
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        vals.clear();
        vals.push_back(value.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key_lower.to_owned(), dq);
}

/// Borrows the stashed [`StickySessionSummary`] from `ctx` avoiding SipHash and key formatting on compact maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<&StickySessionSummary>` - Borrowed summary reference if present.
#[inline(always)]
pub(crate) fn find_summary_ref(ctx: &Context) -> Option<&StickySessionSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs {
            if k == ATTR_MAP_KEY_SUMMARY {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_MAP_KEY_SUMMARY)?
    };
    slot.downcast_ref::<StickySessionSummary>()
}

/// Stashes both [`StickySessionSummary`] and [`PendingStickyResponsePlan`] in a single pass with zero keep-alive allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `EvaluatedSticky` - Zero-allocation request evaluation result.
/// - `&str` - Borrowed selected backend identifier (empty when bypassed or pool exhausted).
#[inline]
pub(crate) fn stash_evaluated_in_place(ctx: &mut Context, eval: EvaluatedSticky, backend_id: &str) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let mut summary_updated: bool = false;
    let mut plan_updated: bool = false;
    if !attrs.is_empty() {
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, slot) in attrs.iter_mut() {
                if k == ATTR_MAP_KEY_SUMMARY {
                    if let Some(any_mut) = Arc::get_mut(slot)
                        && let Some(existing) = any_mut.downcast_mut::<StickySessionSummary>()
                    {
                        existing.action = eval.action;
                        existing.failover_reason = eval.failover_reason;
                        if existing.backend_id.as_str() != backend_id {
                            existing.backend_id.clear();
                            existing.backend_id.push_str(backend_id);
                        }
                        existing.expires_at_unix_secs = eval.expires_at_unix_secs;
                        existing.cookie_issued = eval.cookie_issued;
                        existing.key_rotated = eval.key_rotated;
                        existing.monitor_only = eval.monitor_only;
                    } else {
                        *slot = Arc::new(StickySessionSummary {
                            action: eval.action,
                            failover_reason: eval.failover_reason,
                            backend_id: backend_id.to_owned(),
                            expires_at_unix_secs: eval.expires_at_unix_secs,
                            cookie_issued: eval.cookie_issued,
                            key_rotated: eval.key_rotated,
                            monitor_only: eval.monitor_only,
                        });
                    }
                    summary_updated = true;
                    if plan_updated {
                        return;
                    }
                } else if k == ATTR_MAP_KEY_RESPONSE_PLAN {
                    if let Some(any_mut) = Arc::get_mut(slot)
                        && let Some(existing) = any_mut.downcast_mut::<PendingStickyResponsePlan>()
                    {
                        *existing = eval.plan;
                    } else {
                        *slot = Arc::new(eval.plan);
                    }
                    plan_updated = true;
                    if summary_updated {
                        return;
                    }
                }
            }
        } else {
            if let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_SUMMARY) {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<StickySessionSummary>()
                {
                    existing.action = eval.action;
                    existing.failover_reason = eval.failover_reason;
                    if existing.backend_id.as_str() != backend_id {
                        existing.backend_id.clear();
                        existing.backend_id.push_str(backend_id);
                    }
                    existing.expires_at_unix_secs = eval.expires_at_unix_secs;
                    existing.cookie_issued = eval.cookie_issued;
                    existing.key_rotated = eval.key_rotated;
                    existing.monitor_only = eval.monitor_only;
                } else {
                    *slot = Arc::new(StickySessionSummary {
                        action: eval.action,
                        failover_reason: eval.failover_reason,
                        backend_id: backend_id.to_owned(),
                        expires_at_unix_secs: eval.expires_at_unix_secs,
                        cookie_issued: eval.cookie_issued,
                        key_rotated: eval.key_rotated,
                        monitor_only: eval.monitor_only,
                    });
                }
                summary_updated = true;
            }
            if let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_RESPONSE_PLAN) {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<PendingStickyResponsePlan>()
                {
                    *existing = eval.plan;
                } else {
                    *slot = Arc::new(eval.plan);
                }
                plan_updated = true;
            }
        }
    }
    if !summary_updated {
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_MAP_KEY_SUMMARY.to_owned(),
            Arc::new(StickySessionSummary {
                action: eval.action,
                failover_reason: eval.failover_reason,
                backend_id: backend_id.to_owned(),
                expires_at_unix_secs: eval.expires_at_unix_secs,
                cookie_issued: eval.cookie_issued,
                key_rotated: eval.key_rotated,
                monitor_only: eval.monitor_only,
            }),
        );
    }
    if !plan_updated {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_MAP_KEY_RESPONSE_PLAN.to_owned(), Arc::new(eval.plan));
    }
}

/// Reads the stashed [`PendingStickyResponsePlan`] from `ctx` without cloning heap data.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<PendingStickyResponsePlan>` - Stashed plan if present.
#[inline]
pub(crate) fn load_response_plan(ctx: &Context) -> Option<PendingStickyResponsePlan> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs {
            if k == ATTR_MAP_KEY_RESPONSE_PLAN {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_MAP_KEY_RESPONSE_PLAN)?
    };
    slot.downcast_ref::<PendingStickyResponsePlan>().copied()
}

/// Maps [`StickySessionAction`] to its static diagnostic response header string.
///
/// # Arguments
///
/// - `StickySessionAction` - Affinity decision action.
///
/// # Returns
///
/// - `&'static str` - Static diagnostic header value.
#[inline(always)]
pub(crate) fn action_label(action: StickySessionAction) -> &'static str {
    match action {
        StickySessionAction::Pinned => ACTION_LABEL_PINNED,
        StickySessionAction::Renewed => ACTION_LABEL_RENEWED,
        StickySessionAction::Rotated => ACTION_LABEL_ROTATED,
        StickySessionAction::Assigned => ACTION_LABEL_ASSIGNED,
        StickySessionAction::Failover => ACTION_LABEL_FAILOVER,
        StickySessionAction::Bypassed => ACTION_LABEL_BYPASSED,
        StickySessionAction::NoHealthyBackend => ACTION_LABEL_NO_HEALTHY,
    }
}
