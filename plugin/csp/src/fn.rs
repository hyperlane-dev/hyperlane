use super::*;

/// Sets the bit for `byte` in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination 256-bit bitset.
/// - `u8` - Byte value to insert.
#[inline(always)]
pub(crate) fn bitset256_set(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is set in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn bitset256_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Performs one RFC 8439 §2.1 ChaCha20 quarter round in place on `state`.
///
/// # Arguments
///
/// - `&mut [u32; 16]` - 16-word ChaCha20 working state.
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
/// - `&[u32; 8]` - 256-bit ChaCha20 key in little-endian 32-bit words.
/// - `u32` - 32-bit block counter.
/// - `&[u32; 3]` - 96-bit nonce in little-endian 32-bit words.
///
/// # Returns
///
/// - `[u8; CHACHA_BLOCK_BYTES]` - Generated 64-byte keystream block.
#[inline(always)]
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
        // SAFETY: NEON is mandatory on `aarch64`; `initial` and `out_words` hold 16 `u32` elements.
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
        // SAFETY: `aarch64` macOS/Linux is little-endian; copying 64 bytes from `[u32; 16]` produces LE bytes.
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
        // SAFETY: SSE2 is mandatory on `x86_64`; `initial` and `out` hold 64 bytes.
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

/// Seeds a fresh thread-local [`ChaCha20Rng`] from OS cryptographic entropy (`ring::rand::SystemRandom`)
/// mixed with a monotonic domain-separation counter.
///
/// # Returns
///
/// - `ChaCha20Rng` - Seeded ChaCha20 CSPRNG ready to emit 128-bit nonces.
pub(crate) fn seed_chacha20_rng() -> ChaCha20Rng {
    let sys_rng: SystemRandom = SystemRandom::new();
    let mut raw: [u8; 44] = [0u8; 44];
    let _: Result<(), Unspecified> = sys_rng.fill(&mut raw);
    let seq: u64 = NONCE_SEED_COUNTER.fetch_add(1, Ordering::Relaxed);
    let seq_bytes: [u8; 8] = seq.to_le_bytes();
    let mut i: usize = 0;
    while i < 8 {
        raw[32 + i] ^= seq_bytes[i];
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
    ChaCha20Rng {
        key,
        nonce,
        counter: 1,
        buffer: [0u8; CHACHA_BLOCK_BYTES],
        offset: CHACHA_BLOCK_BYTES,
    }
}

/// Encodes 16 random bytes (128 bits) into a stack-allocated 24-byte RFC 4648 §5 Base64URL array.
///
/// # Arguments
///
/// - `&[u8; NONCE_RAW_BYTES]` - 16 raw cryptographic random bytes.
///
/// # Returns
///
/// - `[u8; CSP_NONCE_LEN]` - Fixed 24-byte ASCII Base64URL nonce.
#[inline(always)]
pub(crate) fn encode_base64url_16(input: &[u8; NONCE_RAW_BYTES]) -> [u8; CSP_NONCE_LEN] {
    #[cfg(target_arch = "aarch64")]
    {
        let mut out: MaybeUninit<[u8; CSP_NONCE_LEN]> = MaybeUninit::uninit();
        unsafe {
            let v: uint8x16_t = vld1q_u8(input.as_ptr());
            let shuf: uint8x16_t =
                vld1q_u8([1u8, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10].as_ptr());
            let paired: uint16x8_t = vreinterpretq_u16_u8(vqtbl1q_u8(v, shuf));
            let even_mask: uint16x8_t = vld1q_u16(
                [
                    0xFC00u16, 0x0FC0, 0xFC00, 0x0FC0, 0xFC00, 0x0FC0, 0xFC00, 0x0FC0,
                ]
                .as_ptr(),
            );
            let odd_mask: uint16x8_t = vld1q_u16(
                [
                    0x03F0u16, 0x003F, 0x03F0, 0x003F, 0x03F0, 0x003F, 0x03F0, 0x003F,
                ]
                .as_ptr(),
            );
            let even_shift: int16x8_t = vld1q_s16([-10i16, -6, -10, -6, -10, -6, -10, -6].as_ptr());
            let odd_shift: int16x8_t = vld1q_s16([4i16, 8, 4, 8, 4, 8, 4, 8].as_ptr());
            let even: uint8x16_t =
                vreinterpretq_u8_u16(vshlq_u16(vandq_u16(paired, even_mask), even_shift));
            let odd: uint8x16_t =
                vreinterpretq_u8_u16(vshlq_u16(vandq_u16(paired, odd_mask), odd_shift));
            let indices: uint8x16_t = vorrq_u8(even, odd);
            let lut_ptr: *const u8 = BASE64URL_ALPHABET.as_ptr();
            let lut: uint8x16x4_t = uint8x16x4_t(
                vld1q_u8(lut_ptr),
                vld1q_u8(lut_ptr.add(16)),
                vld1q_u8(lut_ptr.add(32)),
                vld1q_u8(lut_ptr.add(48)),
            );
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            vst1q_u8(dst, vqtbl4q_u8(lut, indices));
            let b12: usize = usize::from(input[12]);
            let b13: usize = usize::from(input[13]);
            let b14: usize = usize::from(input[14]);
            let b15: usize = usize::from(input[15]);
            dst.add(16).write(BASE64URL_ALPHABET[b12 >> 2]);
            dst.add(17)
                .write(BASE64URL_ALPHABET[((b12 & 0x03) << 4) | (b13 >> 4)]);
            dst.add(18)
                .write(BASE64URL_ALPHABET[((b13 & 0x0F) << 2) | (b14 >> 6)]);
            dst.add(19).write(BASE64URL_ALPHABET[b14 & 0x3F]);
            dst.add(20).write(BASE64URL_ALPHABET[b15 >> 2]);
            dst.add(21).write(BASE64URL_ALPHABET[(b15 & 0x03) << 4]);
            dst.add(22).write(BASE64_PAD);
            dst.add(23).write(BASE64_PAD);
            out.assume_init()
        }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let mut out: [u8; CSP_NONCE_LEN] = [BASE64_PAD; CSP_NONCE_LEN];
        let mut i: usize = 0;
        let mut o: usize = 0;
        while i < 15 {
            let b0: usize = usize::from(input[i]);
            let b1: usize = usize::from(input[i + 1]);
            let b2: usize = usize::from(input[i + 2]);
            out[o] = BASE64URL_ALPHABET[b0 >> 2];
            out[o + 1] = BASE64URL_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            out[o + 2] = BASE64URL_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)];
            out[o + 3] = BASE64URL_ALPHABET[b2 & 0x3F];
            i += 3;
            o += 4;
        }
        let last: usize = usize::from(input[15]);
        out[20] = BASE64URL_ALPHABET[last >> 2];
        out[21] = BASE64URL_ALPHABET[(last & 0x03) << 4];
        out
    }
}

/// Draws 16 cryptographic random bytes from the thread-local [`ChaCha20Rng`] without syscalls or heap allocation.
///
/// # Returns
///
/// - `[u8; NONCE_RAW_BYTES]` - 128 bits of cryptographic random output.
#[inline(always)]
pub(crate) fn next_nonce_bytes() -> [u8; NONCE_RAW_BYTES] {
    THREAD_NONCE_RNG.with(|cell: &RefCell<ChaCha20Rng>| -> [u8; NONCE_RAW_BYTES] {
        let mut rng: RefMut<'_, ChaCha20Rng> = cell.borrow_mut();
        rng.next_16_bytes()
    })
}

/// Validates that `value` is a non-empty RFC 9110 HTTP token within `max_len`.
///
/// # Arguments
///
/// - `&str` - Candidate token string.
/// - `usize` - Maximum permitted byte length.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline(always)]
pub(crate) fn is_valid_http_token(value: &str, max_len: usize) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    bytes.iter().all(|&b: &u8| HTTP_TOKEN_LUT[usize::from(b)])
}

/// Validates that `value` is a non-empty CSP directive value containing no control, CR/LF, or `;` bytes.
///
/// # Arguments
///
/// - `&str` - Candidate directive value.
/// - `usize` - Maximum permitted byte length.
///
/// # Returns
///
/// - `bool` - `true` when safe for direct CSP header emission.
#[inline(always)]
pub(crate) fn is_valid_directive_value(value: &str, max_len: usize) -> bool {
    let trimmed: &str = value.trim();
    if trimmed.is_empty() || trimmed.len() > max_len {
        return false;
    }
    trimmed
        .bytes()
        .all(|b: u8| b >= 0x20 && b != 0x7F && b != b';')
}

/// Validates that `url` is a non-empty reporting URL safe inside quoted `Reporting-Endpoints` members.
///
/// # Arguments
///
/// - `&str` - Candidate endpoint URL.
///
/// # Returns
///
/// - `bool` - `true` when valid and free of quotes, backslashes, and control bytes.
#[inline(always)]
pub(crate) fn is_valid_endpoint_url(url: &str) -> bool {
    let trimmed: &str = url.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENDPOINT_LEN {
        return false;
    }
    trimmed
        .bytes()
        .all(|b: u8| b > 0x20 && b != 0x7F && b != b'"' && b != b'\\')
}

/// Validates and normalizes an absolute path or prefix (must begin with `/`, no control bytes).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `Result<String, CspConfigError>` - Normalized path without trailing slash (except `"/"`).
pub(crate) fn normalize_path(raw: &str) -> Result<String, CspConfigError> {
    let bytes: &[u8] = raw.as_bytes();
    let valid_bytes: bool = bytes.iter().all(|&b: &u8| b > 0x20 && b != 0x7F);
    if bytes.is_empty() || bytes[0] != b'/' || bytes.len() > MAX_ENDPOINT_LEN || !valid_bytes {
        return Err(CspConfigError::InvalidPath);
    }
    let trimmed: &str = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    Ok(trimmed.to_owned())
}

/// Checks whether `path` matches a normalized segment-bounded `prefix` (e.g. `"/api"` matches `"/api"` and `"/api/v1"`).
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized prefix starting with `/`.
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
    if bytes.len() > plen && bytes[plen] != b'/' {
        return false;
    }
    if bytes[plen - 1] != pb[plen - 1] {
        return false;
    }
    &bytes[..plen] == pb
}

/// Appends a static directive segment into `current` with a `; ` separator when needed.
///
/// # Arguments
///
/// - `&mut String` - Active static template segment buffer.
/// - `&mut bool` - Tracks whether at least one directive has been written.
/// - `&str` - Directive name.
/// - `Option<&str>` - Optional directive value.
#[inline(always)]
fn push_directive_part(current: &mut String, has_any: &mut bool, name: &str, value: Option<&str>) {
    if *has_any {
        current.push_str(DIRECTIVE_SEPARATOR);
    }
    *has_any = true;
    current.push_str(name);
    if let Some(val) = value {
        current.push(' ');
        current.push_str(val);
    }
}

/// Appends a directive with optional `'strict-dynamic'` and optional `'nonce-<slot>'` template split.
///
/// # Arguments
///
/// - `&mut Vec<String>` - Completed static segments preceding each nonce slot.
/// - `&mut String` - Active static segment being built.
/// - `&mut bool` - Tracks whether at least one directive has been written.
/// - `&str` - Directive name (`script-src` or `style-src`).
/// - `Option<&str>` - Optional explicit source list configured by the user.
/// - `bool` - Whether `'strict-dynamic'` must be appended.
/// - `bool` - Whether a `'nonce-<slot>'` placeholder must be spliced into this directive.
///
/// # Returns
///
/// - `Result<(), CspConfigError>` - `Ok(())` when valid, or `InvalidDirective`.
fn push_nonceable_directive(
    segments: &mut Vec<String>,
    current: &mut String,
    has_any: &mut bool,
    name: &str,
    value: Option<&str>,
    strict_dynamic: bool,
    with_nonce: bool,
) -> Result<(), CspConfigError> {
    let trimmed_opt: Option<&str> = match value {
        Some(raw) => {
            if !is_valid_directive_value(raw, MAX_DIRECTIVE_LEN) {
                return Err(CspConfigError::InvalidDirective);
            }
            Some(raw.trim())
        }
        None => None,
    };
    if trimmed_opt.is_none() && !strict_dynamic && !with_nonce {
        return Ok(());
    }
    if *has_any {
        current.push_str(DIRECTIVE_SEPARATOR);
    }
    *has_any = true;
    current.push_str(name);
    if let Some(val) = trimmed_opt {
        current.push(' ');
        current.push_str(val);
    }
    if with_nonce {
        current.push(' ');
        current.push_str(NONCE_TOKEN_PREFIX);
        segments.push(take(current));
        current.push_str(NONCE_TOKEN_SUFFIX);
    }
    if strict_dynamic {
        current.push(' ');
        current.push_str(SRC_STRICT_DYNAMIC);
    }
    Ok(())
}

/// Validates and compiles a [`CspPolicy`] into a pre-split [`CompiledCspPolicy`] header template.
///
/// # Arguments
///
/// - `&CspPolicy` - Declarative CSP Level 3 policy.
///
/// # Returns
///
/// - `Result<CompiledCspPolicy, CspConfigError>` - Compiled zero-allocation template or validation error.
pub(crate) fn compile_csp_policy(policy: &CspPolicy) -> Result<CompiledCspPolicy, CspConfigError> {
    let mut segments: Vec<String> = Vec::with_capacity(3);
    let mut current: String = String::with_capacity(256);
    let mut has_any: bool = false;
    let static_pairs: [(&str, Option<&String>); 7] = [
        (DIR_DEFAULT_SRC, policy.try_get_default_src().as_ref()),
        (DIR_IMG_SRC, policy.try_get_img_src().as_ref()),
        (DIR_CONNECT_SRC, policy.try_get_connect_src().as_ref()),
        (DIR_FONT_SRC, policy.try_get_font_src().as_ref()),
        (
            DIR_FRAME_ANCESTORS,
            policy.try_get_frame_ancestors().as_ref(),
        ),
        (DIR_BASE_URI, policy.try_get_base_uri().as_ref()),
        (DIR_FORM_ACTION, policy.try_get_form_action().as_ref()),
    ];
    for (dir_name, dir_val_opt) in static_pairs {
        if let Some(raw_val) = dir_val_opt {
            if !is_valid_directive_value(raw_val, MAX_DIRECTIVE_LEN) {
                return Err(CspConfigError::InvalidDirective);
            }
            push_directive_part(&mut current, &mut has_any, dir_name, Some(raw_val.trim()));
        }
    }
    push_nonceable_directive(
        &mut segments,
        &mut current,
        &mut has_any,
        DIR_SCRIPT_SRC,
        policy.try_get_script_src().as_deref(),
        policy.get_strict_dynamic(),
        policy.get_nonce_in_script_src(),
    )?;
    push_nonceable_directive(
        &mut segments,
        &mut current,
        &mut has_any,
        DIR_STYLE_SRC,
        policy.try_get_style_src().as_deref(),
        false,
        policy.get_nonce_in_style_src(),
    )?;
    if policy.get_upgrade_insecure_requests() {
        push_directive_part(
            &mut current,
            &mut has_any,
            DIR_UPGRADE_INSECURE_REQUESTS,
            None,
        );
    }
    if let Some(group) = policy.try_get_report_to() {
        if !is_valid_http_token(group, MAX_ENDPOINT_LEN) {
            return Err(CspConfigError::InvalidDirective);
        }
        push_directive_part(&mut current, &mut has_any, DIR_REPORT_TO, Some(group));
    }
    if let Some(uri) = policy.try_get_report_uri() {
        if !is_valid_directive_value(uri, MAX_ENDPOINT_LEN) {
            return Err(CspConfigError::InvalidDirective);
        }
        push_directive_part(&mut current, &mut has_any, DIR_REPORT_URI, Some(uri.trim()));
    }
    for (extra_name, extra_val) in policy.get_extra_directives() {
        if !is_valid_http_token(extra_name, MAX_ENDPOINT_LEN) {
            return Err(CspConfigError::InvalidDirective);
        }
        let trimmed_val: &str = extra_val.trim();
        if trimmed_val.is_empty() {
            push_directive_part(&mut current, &mut has_any, extra_name, None);
        } else {
            if !is_valid_directive_value(trimmed_val, MAX_DIRECTIVE_LEN) {
                return Err(CspConfigError::InvalidDirective);
            }
            push_directive_part(&mut current, &mut has_any, extra_name, Some(trimmed_val));
        }
    }
    if !has_any {
        return Err(CspConfigError::EmptyPolicy);
    }
    segments.push(current);
    let nonce_slots: usize = segments.len() - 1;
    let static_len: usize = segments.iter().map(String::len).sum();
    let exact_capacity: usize = static_len + nonce_slots * CSP_NONCE_LEN;
    Ok(CompiledCspPolicy {
        segments: segments.into_boxed_slice(),
        exact_capacity,
        requires_nonce: nonce_slots > 0,
    })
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
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Stores `nonce` in `ctx` attributes, overwriting any existing unique `Arc<CspNonce>` slot in place with zero allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `CspNonce` - Generated cryptographic nonce.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_nonce_in_place(ctx: &mut Context, nonce: CspNonce) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == CSP_NONCE_ATTR_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(CSP_NONCE_ATTR_MAP_KEY)
    };
    if let Some(slot) = existing {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(dst) = any_mut.downcast_mut::<CspNonce>()
        {
            *dst = nonce;
            return;
        }
        *slot = Arc::new(nonce);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(CSP_NONCE_ATTR_MAP_KEY.to_owned(), Arc::new(nonce));
}

/// Inserts or updates a [`Context`] attribute in place, reusing the existing key on keep-alive connections.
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
            if k.as_str() == map_key {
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

/// Borrows the last value of a lowercased request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Writes a [`CompiledCspPolicy`] directly into `dst`, reusing its existing heap capacity.
///
/// # Arguments
///
/// - `&mut String` - Destination header value buffer.
/// - `&CompiledCspPolicy` - Precompiled policy template.
/// - `Option<CspNonce>` - Per-request nonce (generated on demand if absent).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_compiled_policy_into_string(
    dst: &mut String,
    compiled: &CompiledCspPolicy,
    nonce: Option<CspNonce>,
) {
    if !compiled.requires_nonce {
        let static_val: &str = compiled.segments[0].as_str();
        if dst.as_str() != static_val {
            dst.clear();
            dst.push_str(static_val);
        }
        return;
    }
    let nonce_val: CspNonce = nonce.unwrap_or_else(CspNonce::generate);
    let nonce_bytes: &[u8] = nonce_val.as_str().as_bytes();
    let total: usize = compiled.exact_capacity;
    // SAFETY: Every segment and Base64URL nonce byte is valid UTF-8 and total matches `exact_capacity`.
    unsafe {
        let vec: &mut Vec<u8> = dst.as_mut_vec();
        vec.clear();
        if vec.capacity() < total {
            vec.reserve(total);
        }
        let mut cursor: *mut u8 = vec.as_mut_ptr();
        if compiled.segments.len() == 2 {
            let s0: &[u8] = compiled.segments[0].as_bytes();
            let s1: &[u8] = compiled.segments[1].as_bytes();
            copy_nonoverlapping(s0.as_ptr(), cursor, s0.len());
            cursor = cursor.add(s0.len());
            copy_nonoverlapping(nonce_bytes.as_ptr(), cursor, CSP_NONCE_LEN);
            cursor = cursor.add(CSP_NONCE_LEN);
            copy_nonoverlapping(s1.as_ptr(), cursor, s1.len());
        } else {
            let last_idx: usize = compiled.segments.len() - 1;
            for (idx, seg) in compiled.segments.iter().enumerate() {
                let slen: usize = seg.len();
                copy_nonoverlapping(seg.as_ptr(), cursor, slen);
                cursor = cursor.add(slen);
                if idx < last_idx {
                    copy_nonoverlapping(nonce_bytes.as_ptr(), cursor, CSP_NONCE_LEN);
                    cursor = cursor.add(CSP_NONCE_LEN);
                }
            }
        }
        vec.set_len(total);
    }
}

/// Allocates a new `String` containing the rendered [`CompiledCspPolicy`] header value.
///
/// # Arguments
///
/// - `&CompiledCspPolicy` - Precompiled policy template.
/// - `Option<CspNonce>` - Per-request nonce (generated on demand if absent).
///
/// # Returns
///
/// - `String` - Rendered header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn build_compiled_policy_string(
    compiled: &CompiledCspPolicy,
    nonce: Option<CspNonce>,
) -> String {
    if !compiled.requires_nonce {
        return compiled.segments[0].clone();
    }
    let nonce_val: CspNonce = nonce.unwrap_or_else(CspNonce::generate);
    let nonce_bytes: &[u8] = nonce_val.as_str().as_bytes();
    let last_idx: usize = compiled.segments.len() - 1;
    let total: usize = compiled.exact_capacity;
    let mut out: Vec<u8> = Vec::with_capacity(total);
    // SAFETY: Every segment and Base64URL nonce byte is valid UTF-8 and total matches `exact_capacity`.
    unsafe {
        let mut cursor: *mut u8 = out.as_mut_ptr();
        for (idx, seg) in compiled.segments.iter().enumerate() {
            let slen: usize = seg.len();
            copy_nonoverlapping(seg.as_ptr(), cursor, slen);
            cursor = cursor.add(slen);
            if idx < last_idx {
                copy_nonoverlapping(nonce_bytes.as_ptr(), cursor, CSP_NONCE_LEN);
                cursor = cursor.add(CSP_NONCE_LEN);
            }
        }
        out.set_len(total);
        String::from_utf8_unchecked(out)
    }
}

/// Writes a [`CompiledCspPolicy`] directly into an existing header value queue in place.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing header value queue.
/// - `&CompiledCspPolicy` - Precompiled policy template.
/// - `Option<CspNonce>` - Per-request nonce (generated on demand if absent).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_compiled_policy_into_deque(
    vals: &mut VecDeque<String>,
    compiled: &CompiledCspPolicy,
    nonce: Option<CspNonce>,
) {
    if let Some(first) = vals.front_mut() {
        write_compiled_policy_into_string(first, compiled, nonce);
        vals.truncate(1);
        return;
    }
    vals.push_back(build_compiled_policy_string(compiled, nonce));
}

/// Stamps a [`CompiledCspPolicy`] onto `response` directly into existing header buffers without stack-copy overhead.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Target CSP response header name.
/// - `&CompiledCspPolicy` - Precompiled policy template.
/// - `Option<CspNonce>` - Per-request nonce (generated on demand if absent).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_compiled_policy_header(
    response: &mut Response,
    header_name: &str,
    compiled: &CompiledCspPolicy,
    nonce: Option<CspNonce>,
) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == header_name.len() && k.as_str() == header_name
            })
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(header_name)
    };
    if let Some(vals) = existing {
        write_compiled_policy_into_deque(vals, compiled, nonce);
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(build_compiled_policy_string(compiled, nonce));
    let _: Option<VecDeque<String>> = headers.insert(header_name.to_owned(), dq);
}

/// Evaluates whether a single `Content-Type` header string satisfies `filter`.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
/// - `CspContentTypeFilter` - Active `Content-Type` filter.
///
/// # Returns
///
/// - `bool` - `true` when the media type qualifies.
#[inline(always)]
pub(crate) fn matches_content_type_str(first: &str, filter: CspContentTypeFilter) -> bool {
    let bytes: &[u8] = first.as_bytes().trim_ascii_start();
    let html_len: usize = MIME_TEXT_HTML.len();
    if bytes.len() >= html_len && (bytes[0] | 0x20) == b't' {
        // SAFETY: `bytes.len() >= 9 > 8`.
        let head: u64 = unsafe { read_unaligned(bytes.as_ptr().cast::<u64>()) };
        let mismatch: u64 = ((head | CASE_FOLD_U64) ^ PACKED_TEXT_HTM)
            | u64::from(bytes[4] ^ b'/')
            | u64::from((bytes[8] | 0x20) ^ b'l');
        if mismatch == 0
            && (bytes.len() == html_len
                || bytes[html_len] == b';'
                || bytes[html_len] == b' '
                || bytes[html_len] == b'\t')
        {
            return true;
        }
    }
    let media_type: &str = first.split(';').next().map_or(first, str::trim);
    if filter == CspContentTypeFilter::HtmlOnly {
        media_type.len() == MIME_XHTML.len() && media_type.eq_ignore_ascii_case(MIME_XHTML)
    } else {
        match media_type.len() {
            13 => media_type.eq_ignore_ascii_case(MIME_IMAGE_SVG),
            15 => {
                media_type.eq_ignore_ascii_case(MIME_TEXT_JS)
                    || media_type.eq_ignore_ascii_case(MIME_APP_PDF)
            }
            21 => media_type.eq_ignore_ascii_case(MIME_XHTML),
            22 => media_type.eq_ignore_ascii_case(MIME_APP_JS),
            _ => false,
        }
    }
}

/// Checks whether a response's `Content-Type` header matches `filter` using a packed `u64` fast path for `text/html`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers.
/// - `CspContentTypeFilter` - Active `Content-Type` filter.
///
/// # Returns
///
/// - `bool` - `true` when the response qualifies for CSP header emission.
#[inline(always)]
pub(crate) fn matches_content_type(
    headers: &ResponseHeaders,
    filter: CspContentTypeFilter,
) -> bool {
    if filter == CspContentTypeFilter::All {
        return true;
    }
    let Some(values) = find_header_ignore_ascii_case(headers, CONTENT_TYPE) else {
        return false;
    };
    let Some(first) = values.front() else {
        return false;
    };
    matches_content_type_str(first.as_str(), filter)
}

/// Looks up a response header case-insensitively without allocating a lowercase key.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Response header map.
/// - `&str` - Expected lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Matching header values, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_ignore_ascii_case<'a>(
    headers: &'a ResponseHeaders,
    target_lower: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    let target_len: usize = target_lower.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (name, values) in headers {
            if name.len() == target_len && name.eq_ignore_ascii_case(target_lower) {
                return Some(values);
            }
        }
        return None;
    }
    if let Some(exact) = headers.get(target_lower) {
        return Some(exact);
    }
    for (name, values) in headers {
        if name.len() == target_len && name.eq_ignore_ascii_case(target_lower) {
            return Some(values);
        }
    }
    None
}

/// Checks whether a request `Content-Type` header is an accepted CSP violation report media type.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` for `application/csp-report`, `application/reports+json`, or `application/json`.
#[inline(always)]
pub(crate) fn is_accepted_report_content_type(raw_ct: Option<&str>) -> bool {
    let Some(ct) = raw_ct else {
        return false;
    };
    let media_type: &str = ct.split(';').next().map_or(ct, str::trim);
    media_type.eq_ignore_ascii_case(MIME_CSP_REPORT)
        || media_type.eq_ignore_ascii_case(MIME_REPORTS_JSON)
        || media_type.eq_ignore_ascii_case(MIME_JSON)
}

/// Extracts one normalized [`CspViolationReport`] from a JSON object (legacy or Reporting API format).
///
/// # Arguments
///
/// - `&Value` - JSON object containing CSP violation fields.
///
/// # Returns
///
/// - `Option<CspViolationReport>` - Normalized report when `obj` is a JSON object with at least one recognized field.
fn extract_violation_object(obj: &Value) -> Option<CspViolationReport> {
    let map: &Map<String, Value> = obj.as_object()?;
    let document_uri: String = map
        .get(JSON_KEY_DOC_URI_LEGACY)
        .or_else(|| map.get(JSON_KEY_DOC_URL_MODERN))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let effective_directive: String = map
        .get(JSON_KEY_EFFECTIVE_LEGACY)
        .or_else(|| map.get(JSON_KEY_EFFECTIVE_MODERN))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let violated_directive: String = map
        .get(JSON_KEY_VIOLATED_LEGACY)
        .and_then(Value::as_str)
        .map_or_else(|| effective_directive.clone(), str::to_owned);
    let blocked_uri: String = map
        .get(JSON_KEY_BLOCKED_LEGACY)
        .or_else(|| map.get(JSON_KEY_BLOCKED_MODERN))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let disposition: String = map
        .get(JSON_KEY_DISPOSITION)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let status_code: u16 = map
        .get(JSON_KEY_STATUS_LEGACY)
        .or_else(|| map.get(JSON_KEY_STATUS_MODERN))
        .and_then(Value::as_u64)
        .and_then(|v: u64| u16::try_from(v).ok())
        .unwrap_or(0);
    if document_uri.is_empty()
        && violated_directive.is_empty()
        && effective_directive.is_empty()
        && blocked_uri.is_empty()
    {
        return None;
    }
    Some(CspViolationReport {
        document_uri,
        violated_directive,
        effective_directive,
        blocked_uri,
        disposition,
        status_code,
    })
}

/// Parses a legacy `application/csp-report` object or W3C `application/reports+json` batch array
/// into one or more normalized [`CspViolationReport`] entries.
///
/// # Arguments
///
/// - `&[u8]` - Raw request body bytes.
///
/// # Returns
///
/// - `Option<Vec<CspViolationReport>>` - Non-empty vector of parsed violation reports, or `None` if malformed.
pub(crate) fn parse_csp_violation_reports(body: &[u8]) -> Option<Vec<CspViolationReport>> {
    if body.is_empty() {
        return None;
    }
    let root: Value = from_slice::<Value>(body).ok()?;
    match root {
        Value::Object(ref map) => {
            let inner: &Value = map.get(JSON_KEY_CSP_REPORT).unwrap_or(&root);
            let report: CspViolationReport = extract_violation_object(inner)?;
            Some(vec![report])
        }
        Value::Array(items) => {
            let mut reports: Vec<CspViolationReport> = Vec::with_capacity(items.len());
            for item in items {
                let Some(item_map) = item.as_object() else {
                    continue;
                };
                if let Some(kind) = item_map.get(JSON_KEY_TYPE).and_then(Value::as_str)
                    && kind != JSON_TYPE_CSP_VIOLATION
                {
                    continue;
                }
                let candidate: &Value = item_map.get(JSON_KEY_BODY).unwrap_or(&item);
                if let Some(report) = extract_violation_object(candidate) {
                    reports.push(report);
                }
            }
            if reports.is_empty() {
                None
            } else {
                Some(reports)
            }
        }
        _ => None,
    }
}

/// Writes the frozen HTTP/1.1 or protocol-aware HTTP/2 / HTTP/3 violation collector response.
///
/// # Arguments
///
/// - `CspViolationStatus` - Collector outcome status (`204`, `400`, `413`, or `415`).
/// - `&mut Stream` - Active client stream.
/// - `&mut Context` - Active request/response context.
pub(crate) async fn send_violation_response(
    status: CspViolationStatus,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let version: HttpVersion = ctx.get_request().get_version().clone();
    let is_h1: bool = version.is_http1_1() || version.is_http1_0();
    let is_head: bool = ctx.get_request().get_method().is_head();
    if is_h1 && !is_head {
        let wire: &'static [u8] = match status {
            CspViolationStatus::Accepted => WIRE_H1_204,
            CspViolationStatus::BadRequest => WIRE_H1_400,
            CspViolationStatus::PayloadTooLarge => WIRE_H1_413,
            CspViolationStatus::UnsupportedMediaType => WIRE_H1_415,
        };
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        return;
    }
    let (code, body): (usize, &'static [u8]) = match status {
        CspViolationStatus::Accepted => (HttpStatus::NoContent.code(), &[]),
        CspViolationStatus::BadRequest => (HttpStatus::BadRequest.code(), BODY_400),
        CspViolationStatus::PayloadTooLarge => (HttpStatus::PayloadTooLarge.code(), BODY_413),
        CspViolationStatus::UnsupportedMediaType => {
            (HttpStatus::UnsupportedMediaType.code(), BODY_415)
        }
    };
    let response: &mut Response = ctx.get_mut_response();
    response.set_version(version).set_status_code(code);
    if !body.is_empty() {
        response.set_header(CONTENT_TYPE, MIME_JSON);
        if is_head {
            response.set_header(CONTENT_LENGTH, body.len().to_string());
        } else {
            response.set_body(body);
        }
    }
    let data: Vec<u8> = ctx.build_response();
    let _: Result<(), ResponseError> = stream.try_send(data).await;
}

/// Returns the calling thread's telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|&idx: &usize| idx)
}
