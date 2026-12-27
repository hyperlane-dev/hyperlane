use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..CANARY_STATS_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_canary_stripe() -> usize {
    CANARY_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Reports whether `bytes` is a non-empty valid safe cohort token (`[A-Za-z0-9._-]`, `1..=64` bytes) using 16-byte SIMD/SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate cohort token byte slice.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within length limit, and all bytes are valid cohort token characters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_cohort_token_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 || len > MAX_COHORT_TOKEN_LEN {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let va: uint8x16_t = vdupq_n_u8(b'a');
                let vz: uint8x16_t = vdupq_n_u8(b'z');
                let v_upper_a: uint8x16_t = vdupq_n_u8(b'A');
                let v_upper_z: uint8x16_t = vdupq_n_u8(b'Z');
                let v0: uint8x16_t = vdupq_n_u8(b'0');
                let v9: uint8x16_t = vdupq_n_u8(b'9');
                let vdot: uint8x16_t = vdupq_n_u8(b'.');
                let vdash: uint8x16_t = vdupq_n_u8(b'-');
                let vunder: uint8x16_t = vdupq_n_u8(b'_');
                let mut idx: usize = 0;
                loop {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let is_lo: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                    let is_hi: uint8x16_t =
                        vandq_u8(vcgeq_u8(chunk, v_upper_a), vcleq_u8(chunk, v_upper_z));
                    let is_num: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                    let is_pun: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, vdot), vceqq_u8(chunk, vdash)),
                        vceqq_u8(chunk, vunder),
                    );
                    let ok: uint8x16_t = vorrq_u8(vorrq_u8(is_lo, is_hi), vorrq_u8(is_num, is_pun));
                    if vminvq_u8(ok) == 0 {
                        return false;
                    }
                    if idx + 16 >= len {
                        break;
                    }
                    idx += 16;
                    if idx + 16 > len {
                        idx = len - 16;
                    }
                }
                return true;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let va_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
                let vz_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
                let v_upper_a_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
                let v_upper_z_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
                let v0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
                let v9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
                let vdot: __m128i = _mm_set1_epi8(b'.' as i8);
                let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
                let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
                let mut idx: usize = 0;
                loop {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let is_lo: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, va_m1), _mm_cmplt_epi8(chunk, vz_p1));
                    let is_hi: __m128i = _mm_and_si128(
                        _mm_cmpgt_epi8(chunk, v_upper_a_m1),
                        _mm_cmplt_epi8(chunk, v_upper_z_p1),
                    );
                    let is_num: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v0_m1), _mm_cmplt_epi8(chunk, v9_p1));
                    let is_pun: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vdot), _mm_cmpeq_epi8(chunk, vdash)),
                        _mm_cmpeq_epi8(chunk, vunder),
                    );
                    let ok: __m128i =
                        _mm_or_si128(_mm_or_si128(is_lo, is_hi), _mm_or_si128(is_num, is_pun));
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        return false;
                    }
                    if idx + 16 >= len {
                        break;
                    }
                    idx += 16;
                    if idx + 16 > len {
                        idx = len - 16;
                    }
                }
                return true;
            }
        }
    }
    let mut i: usize = 0;
    while i < len {
        if !COHORT_TOKEN_LUT[bytes[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
}

/// Reports whether `name` is a valid non-empty RFC 9110 HTTP token (`tchar+`).
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header or cookie name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are valid `tchar`s.
#[inline(always)]
pub(crate) fn is_valid_http_token(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let mut i: usize = 0;
    while i < bytes.len() {
        if !HTTP_TCHAR_LUT[bytes[i] as usize] {
            return false;
        }
        i += 1;
    }
    true
}

/// Reports whether `path` is a valid sticky cookie `Path` attribute (starts with `'/'` and no control/semicolon bytes).
///
/// # Arguments
///
/// - `&str` - Candidate cookie path.
///
/// # Returns
///
/// - `bool` - `true` when safe for `Set-Cookie` emission.
#[inline(always)]
pub(crate) fn is_valid_cookie_path(path: &str) -> bool {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return false;
    }
    let mut i: usize = 0;
    while i < bytes.len() {
        let b: u8 = bytes[i];
        if b < 0x20 || b == 0x7F || b == BYTE_SEMICOLON {
            return false;
        }
        i += 1;
    }
    true
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first occurrence, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let eq_tail: uint8x16_t = vceqq_u8(tail, vneedle);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    let spread: u64 = SWAR_LO_ONES * u64::from(needle);
    let mut idx: usize = 0;
    while idx + 8 <= len {
        // SAFETY: `idx + 8 <= len` guarantees an 8-byte unaligned load stays inside `bytes`.
        let word: u64 = unsafe { bytes.as_ptr().add(idx).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ spread;
        let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
        if has_match != 0 {
            return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
        }
        idx += 8;
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Trims leading and trailing ASCII spaces and horizontal tabs from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Reads a little-endian `u32` from `slice` at `offset` via unaligned load.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u32` - Decoded little-endian 32-bit word.
#[inline(always)]
fn read_le_u32(slice: &[u8], offset: usize) -> u32 {
    debug_assert!(offset + 4 <= slice.len());
    // SAFETY: Every caller guarantees `offset + 4 <= slice.len()`.
    u32::from_le(unsafe { slice.as_ptr().add(offset).cast::<u32>().read_unaligned() })
}

/// Reads a little-endian `u64` from `slice` at `offset` via unaligned load.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `u64` - Decoded little-endian 64-bit word.
#[inline(always)]
fn read_le_u64(slice: &[u8], offset: usize) -> u64 {
    debug_assert!(offset + 8 <= slice.len());
    // SAFETY: Every caller guarantees `offset + 8 <= slice.len()`.
    u64::from_le(unsafe { slice.as_ptr().add(offset).cast::<u64>().read_unaligned() })
}

/// Computes the 128-bit product of `lhs` and `rhs` folded by XOR into 64 bits.
///
/// # Arguments
///
/// - `u64` - First 64-bit factor.
/// - `u64` - Second 64-bit factor.
///
/// # Returns
///
/// - `u64` - Folded 64-bit product.
#[inline(always)]
fn xxh3_mul128_fold64(lhs: u64, rhs: u64) -> u64 {
    let prod: u128 = u128::from(lhs).wrapping_mul(u128::from(rhs));
    (prod as u64) ^ ((prod >> 64) as u64)
}

/// Applies the XXH3 64-bit primary avalanche finalizer.
///
/// # Arguments
///
/// - `u64` - Input 64-bit accumulator.
///
/// # Returns
///
/// - `u64` - Avalanched 64-bit digest.
#[inline(always)]
fn xxh3_avalanche(mut h: u64) -> u64 {
    h ^= h >> 37;
    h = h.wrapping_mul(XXH3_PRIME_MX1);
    h ^ (h >> 32)
}

/// Applies the XXH3 `rrmxmx` finalizer used for 4..=8 byte inputs.
///
/// # Arguments
///
/// - `u64` - Input 64-bit word.
/// - `u64` - Input byte length.
///
/// # Returns
///
/// - `u64` - Finalized 64-bit digest.
#[inline(always)]
fn xxh3_rrmxmx(mut h: u64, len: u64) -> u64 {
    h ^= h.rotate_left(49) ^ h.rotate_left(24);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^= (h >> 35).wrapping_add(len);
    h = h.wrapping_mul(XXH3_PRIME_MX2);
    h ^ (h >> 28)
}

/// Mixes a 16-byte input window against a 16-byte secret window per XXH3.
///
/// # Arguments
///
/// - `&[u8]` - Input slice of at least 16 bytes.
/// - `&[u8]` - Secret slice of at least 16 bytes.
///
/// # Returns
///
/// - `u64` - Folded 64-bit mix value.
#[inline(always)]
fn xxh3_mix16b(input: &[u8], secret: &[u8]) -> u64 {
    let lo: u64 = read_le_u64(input, 0) ^ read_le_u64(secret, 0);
    let hi: u64 = read_le_u64(input, 8) ^ read_le_u64(secret, 8);
    xxh3_mul128_fold64(lo, hi)
}

/// Computes the bit-exact 64-bit XXH3 digest (seed `0`) for `1..=128` byte slices without streaming state.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty input byte slice (`1 <= len <= 128`).
///
/// # Returns
///
/// - `u64` - Bit-exact 64-bit XXH3 digest matching `XxHash3_64::default()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn xxh3_64_short_oneshot(data: &[u8]) -> u64 {
    let len: usize = data.len();
    if len <= 16 {
        if len > 8 {
            let input_lo: u64 = read_le_u64(data, 0) ^ XXH3_BITFLIP_9_16_LO;
            let input_hi: u64 = read_le_u64(data, len - 8) ^ XXH3_BITFLIP_9_16_HI;
            let acc: u64 = (len as u64)
                .wrapping_add(input_lo.swap_bytes())
                .wrapping_add(input_hi)
                .wrapping_add(xxh3_mul128_fold64(input_lo, input_hi));
            return xxh3_avalanche(acc);
        }
        if len >= 4 {
            let input1: u32 = read_le_u32(data, 0);
            let input2: u32 = read_le_u32(data, len - 4);
            let input64: u64 = u64::from(input2).wrapping_add(u64::from(input1) << 32);
            return xxh3_rrmxmx(input64 ^ XXH3_BITFLIP_4_8, len as u64);
        }
        let c1: u32 = u32::from(data[0]);
        let c2: u32 = u32::from(data[len >> 1]);
        let c3: u32 = u32::from(data[len - 1]);
        let combined: u32 = (c1 << 16) | (c2 << 24) | c3 | ((len as u32) << 8);
        let mut h: u64 = u64::from(combined) ^ XXH3_BITFLIP_1_3;
        h ^= h >> 33;
        h = h.wrapping_mul(XXH3_PRIME64_2);
        h ^= h >> 29;
        h = h.wrapping_mul(XXH3_PRIME64_3);
        return h ^ (h >> 32);
    }
    let mut acc: u64 = (len as u64).wrapping_mul(XXH3_PRIME64_1);
    if len > 32 {
        if len > 64 {
            if len > 96 {
                acc = acc.wrapping_add(xxh3_mix16b(&data[48..], &XXH3_DEFAULT_SECRET[96..]));
                acc = acc.wrapping_add(xxh3_mix16b(&data[len - 64..], &XXH3_DEFAULT_SECRET[112..]));
            }
            acc = acc.wrapping_add(xxh3_mix16b(&data[32..], &XXH3_DEFAULT_SECRET[64..]));
            acc = acc.wrapping_add(xxh3_mix16b(&data[len - 48..], &XXH3_DEFAULT_SECRET[80..]));
        }
        acc = acc.wrapping_add(xxh3_mix16b(&data[16..], &XXH3_DEFAULT_SECRET[32..]));
        acc = acc.wrapping_add(xxh3_mix16b(&data[len - 32..], &XXH3_DEFAULT_SECRET[48..]));
    }
    acc = acc.wrapping_add(xxh3_mix16b(data, &XXH3_DEFAULT_SECRET));
    acc = acc.wrapping_add(xxh3_mix16b(&data[len - 16..], &XXH3_DEFAULT_SECRET[16..]));
    xxh3_avalanche(acc)
}

/// Computes a deterministic basis-point bucket (`0..10_000`) from pre-concatenated `salt || HASH_DOMAIN_SEP` and `key`.
///
/// # Arguments
///
/// - `&[u8]` - Precomputed `salt || HASH_DOMAIN_SEP` prefix bytes.
/// - `&[u8]` - Caller identity or routing key bytes.
///
/// # Returns
///
/// - `u16` - Uniform deterministic bucket in `0..CANARY_BASIS_POINTS_MAX`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_bucket_bps_prefixed(hash_prefix: &[u8], key: &[u8]) -> u16 {
    let total: usize = hash_prefix.len() + key.len();
    let digest: u64 = if total <= XXH3_SHORT_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; XXH3_SHORT_STACK_CAP] =
            [const { MaybeUninit::uninit() }; XXH3_SHORT_STACK_CAP];
        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `total <= XXH3_SHORT_STACK_CAP` guarantees in-bounds non-overlapping writes.
        unsafe {
            copy_nonoverlapping(hash_prefix.as_ptr(), dst, hash_prefix.len());
            copy_nonoverlapping(key.as_ptr(), dst.add(hash_prefix.len()), key.len());
            xxh3_64_short_oneshot(from_raw_parts(dst, total))
        }
    } else {
        let mut hasher: XxHash3_64 = XxHash3_64::default();
        hasher.write(hash_prefix);
        hasher.write(key);
        hasher.finish()
    };
    ((u128::from(digest) * u128::from(CANARY_BASIS_POINTS_MAX)) >> 64) as u16
}

/// Formats a basis-point bucket (`0..=10_000`) into an uninitialized 5-byte stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `u16` - Bucket value in `0..=10_000`.
/// - `&mut BucketStackBuf` - Caller-owned uninitialized 5-byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_bucket_bps_stack(mut value: u16, buf: &mut BucketStackBuf) -> &str {
    if value < 100 {
        return DEC_0_99[value as usize];
    }
    let mut pos: usize = BUCKET_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    // SAFETY: `buf[pos..BUCKET_STACK_BUF_LEN]` was initialized with ASCII digits.
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            BUCKET_STACK_BUF_LEN - pos,
        ))
    }
}

/// Formats an [`IpAddr`] into an uninitialized 48-byte stack buffer for zero-allocation hashing.
///
/// # Arguments
///
/// - `IpAddr` - Direct transport peer IP address.
/// - `&mut IpStackBuf` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&[u8]` - Canonical ASCII IP representation bytes.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut IpStackBuf) -> &[u8] {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let mut pos: usize = 0;
            let mut idx: usize = 0;
            while idx < 4 {
                if idx > 0 {
                    buf[pos].write(b'.');
                    pos += 1;
                }
                let oct: u8 = octets[idx];
                if oct >= 100 {
                    buf[pos].write(BYTE_ZERO + (oct / 100));
                    let rem: usize = ((oct % 100) as usize) * 2;
                    buf[pos + 1].write(DEC_DIGITS_LUT[rem]);
                    buf[pos + 2].write(DEC_DIGITS_LUT[rem + 1]);
                    pos += 3;
                } else {
                    let s: &[u8] = DEC_0_99[oct as usize].as_bytes();
                    let mut k: usize = 0;
                    while k < s.len() {
                        buf[pos].write(s[k]);
                        pos += 1;
                        k += 1;
                    }
                }
                idx += 1;
            }
            // SAFETY: `buf[0..pos]` was initialized with ASCII IPv4 text.
            unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
        }
        IpAddr::V6(v6) => {
            let segs: [u16; 8] = v6.segments();
            let mut pos: usize = 0;
            let mut idx: usize = 0;
            while idx < 8 {
                if idx > 0 {
                    buf[pos].write(b':');
                    pos += 1;
                }
                let seg: u16 = segs[idx];
                let mut shift: u32 = 12;
                let mut started: bool = false;
                loop {
                    let nib: u8 = ((seg >> shift) & 0x0F) as u8;
                    let emit: bool = started || nib != 0;
                    if emit || shift == 0 {
                        started = true;
                        let ch: u8 = if nib < 10 {
                            BYTE_ZERO + nib
                        } else {
                            b'a' + (nib - 10)
                        };
                        buf[pos].write(ch);
                        pos += 1;
                    }
                    if shift == 0 {
                        break;
                    }
                    shift -= 4;
                }
                idx += 1;
            }
            // SAFETY: `buf[0..pos]` was initialized with canonical hex IPv6 text.
            unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
        }
    }
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `'/'`.
/// - `usize` - Minimum normalized length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit mixed prefilter mask, min/max lengths, and root flag over normalized path strings.
///
/// # Arguments
///
/// - `&[String]` - Normalized path or prefix entries starting with `'/'`.
///
/// # Returns
///
/// - `CompiledPathMask` - `(mask, min_len, max_len, has_root)`.
pub(crate) fn build_path_mix_mask(entries: &[String]) -> CompiledPathMask {
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    let mut has_root: bool = false;
    for entry in entries {
        let len: usize = entry.len();
        if len <= 1 {
            has_root = true;
        } else {
            if len < min_len {
                min_len = len;
            }
            if len > max_len {
                max_len = len;
            }
        }
    }
    let mut mask: PathMixMask = [0u64; 4];
    for entry in entries {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() > 1 {
            let bit: usize = path_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, min_len, max_len, has_root)
}

/// Reports whether `path` passes a 256-bit mixed prefilter mask and minimum non-root length.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&PathMixMask` - 256-bit mixed prefilter mask.
/// - `usize` - Minimum normalized byte length across non-root entries.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match a non-root entry.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_may_match(path: &[u8], mask: &PathMixMask, min_len: usize) -> bool {
    if path.len() < min_len {
        return false;
    }
    let bit: usize = path_mix_bit(path, min_len);
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Normalizes a path rule entry, returning `(normalized_path, is_prefix)`.
///
/// A trailing `'*'` (such as `"/api/*"` or `"/api*"` or `"/*"`) produces a segment-bounded prefix rule;
/// all other non-empty paths produce exact rules with trailing slashes normalized.
///
/// # Arguments
///
/// - `&str` - Raw configured path rule.
///
/// # Returns
///
/// - `Option<(String, bool)>` - Normalized `(path, is_prefix)`, or `None` when empty.
pub(crate) fn parse_path_rule(raw: &str) -> Option<(String, bool)> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (body, is_prefix): (&str, bool) = if let Some(stripped) = trimmed.strip_suffix('*') {
        (stripped, true)
    } else {
        (trimmed, false)
    };
    let clean: &str = body.trim_end_matches('/');
    if clean.is_empty() {
        return Some((ROOT_SLASH.to_owned(), is_prefix));
    }
    if clean.starts_with('/') {
        Some((clean.to_owned(), is_prefix))
    } else {
        let mut out: String = String::with_capacity(clean.len() + 1);
        out.push('/');
        out.push_str(clean);
        Some((out, is_prefix))
    }
}

/// Checks whether `path` matches non-root normalized `prefix` on a clean `'/'` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Non-root normalized prefix bytes (`len >= 2`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_non_root_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if path.len() < plen {
        return false;
    }
    if path.len() > plen && path[plen] != BYTE_SLASH {
        return false;
    }
    if path[plen - 1] != prefix[plen - 1] {
        return false;
    }
    &path[..plen] == prefix
}

/// Extracts override header, `Cookie` header values, and bucketing key header in a single pass on small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `Option<&str>` - Lowercased override header name when overrides are enabled.
/// - `bool` - Whether `Cookie` header lines are needed.
/// - `Option<&str>` - Lowercased bucketing key header name when header bucketing is enabled.
///
/// # Returns
///
/// - `ScannedCanaryHeaders<'a>` - `(override_val, cookie_vals, key_val)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_canary_request_headers<'a>(
    headers: &'a RequestHeaders,
    override_key: Option<&str>,
    need_cookie: bool,
    key_header: Option<&str>,
) -> ScannedCanaryHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut ov_val: Option<&'a str> = None;
        let mut ck_vals: Option<&'a VecDeque<String>> = None;
        let mut kh_val: Option<&'a str> = None;
        for (k, vals) in headers.iter() {
            if override_key == Some(k.as_str()) {
                ov_val = vals.back().map(String::as_str);
            }
            if need_cookie && k.as_str() == COOKIE {
                ck_vals = Some(vals);
            }
            if key_header == Some(k.as_str()) {
                kh_val = vals.back().map(String::as_str);
            }
        }
        return (ov_val, ck_vals, kh_val);
    }
    let ov_val: Option<&'a str> = override_key
        .and_then(|k: &str| headers.get(k))
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let ck_vals: Option<&'a VecDeque<String>> = if need_cookie {
        headers.get(COOKIE)
    } else {
        None
    };
    let kh_val: Option<&'a str> = key_header
        .and_then(|k: &str| headers.get(k))
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    (ov_val, ck_vals, kh_val)
}

/// Extracts the value of cookie `target_name` from pre-fetched `Cookie` header lines using SIMD scanning.
///
/// # Arguments
///
/// - `&'a VecDeque<String>` - Pre-fetched `Cookie` header lines.
/// - `&str` - Exact cookie name to locate.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed trimmed cookie value, if present and non-empty.
#[inline]
pub(crate) fn extract_cookie_from_vals<'a>(
    cookie_vals: &'a VecDeque<String>,
    target_name: &str,
) -> Option<&'a str> {
    let target_bytes: &[u8] = target_name.as_bytes();
    for line in cookie_vals.iter() {
        let mut rest: &[u8] = line.as_bytes();
        loop {
            let (pair, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let trimmed_pair: &[u8] = trim_ows(pair);
            if let Some(eq_pos) = find_byte_simd(trimmed_pair, BYTE_EQUALS) {
                let name: &[u8] = trim_ows(&trimmed_pair[..eq_pos]);
                if name == target_bytes {
                    let val: &[u8] = trim_ows(&trimmed_pair[eq_pos + 1..]);
                    if !val.is_empty() {
                        // SAFETY: `val` is a subslice of valid UTF-8 `line` split on ASCII bytes.
                        return Some(unsafe { from_utf8_unchecked(val) });
                    }
                }
            }
            if next.is_empty() {
                break;
            }
            rest = next;
        }
    }
    None
}

/// Replaces a single-value `VecDeque<String>` slot in place without reallocating when unchanged.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Target header value list.
/// - `&str` - Desired header value.
#[inline(always)]
fn overwrite_single_header_slot(vals: &mut VecDeque<String>, value: &str) {
    if let Some(slot) = vals.front_mut() {
        if slot.as_str() != value {
            slot.clear();
            slot.push_str(value);
        }
        vals.truncate(1);
    } else {
        vals.push_back(value.to_owned());
    }
}

/// Inserts or replaces two request headers (`k1`, `k2`) in a single scan on small header maps.
///
/// # Arguments
///
/// - `&mut Request` - Target incoming request.
/// - `&str` - First lowercased header name.
/// - `&str` - First header value.
/// - `&str` - Second lowercased header name.
/// - `&str` - Second header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_two_request_headers_fast(
    request: &mut Request,
    k1: &str,
    v1: &str,
    k2: &str,
    v2: &str,
) {
    let headers: &mut RequestHeaders = request.get_mut_headers();
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found1: bool = false;
        let mut found2: bool = false;
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == k1 {
                overwrite_single_header_slot(vals, v1);
                found1 = true;
            } else if k.as_str() == k2 {
                overwrite_single_header_slot(vals, v2);
                found2 = true;
            }
        }
        if !found1 {
            let mut q1: VecDeque<String> = VecDeque::with_capacity(1);
            q1.push_back(v1.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(k1.to_owned(), q1);
        }
        if !found2 {
            let mut q2: VecDeque<String> = VecDeque::with_capacity(1);
            q2.push_back(v2.to_owned());
            let _: Option<VecDeque<String>> = headers.insert(k2.to_owned(), q2);
        }
        return;
    }
    if let Some(vals) = headers.get_mut(k1) {
        overwrite_single_header_slot(vals, v1);
    } else {
        let mut q1: VecDeque<String> = VecDeque::with_capacity(1);
        q1.push_back(v1.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(k1.to_owned(), q1);
    }
    if let Some(vals) = headers.get_mut(k2) {
        overwrite_single_header_slot(vals, v2);
    } else {
        let mut q2: VecDeque<String> = VecDeque::with_capacity(1);
        q2.push_back(v2.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(k2.to_owned(), q2);
    }
}

/// Inserts or replaces a single request header in place avoiding reallocation when already present.
///
/// # Arguments
///
/// - `&mut Request` - Target incoming request.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_request_header_fast(request: &mut Request, lower_name: &str, value: &str) {
    let headers: &mut RequestHeaders = request.get_mut_headers();
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == lower_name {
                overwrite_single_header_slot(vals, value);
                return;
            }
        }
    } else if let Some(vals) = headers.get_mut(lower_name) {
        overwrite_single_header_slot(vals, value);
        return;
    }
    let mut queue: VecDeque<String> = VecDeque::with_capacity(1);
    queue.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), queue);
}

/// Inserts or replaces a single response header in place avoiding reallocation when already present.
///
/// # Arguments
///
/// - `&mut Response` - Target outgoing response.
/// - `&str` - Lowercased header name.
/// - `&str` - Header value to assign.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_fast(response: &mut Response, lower_name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == lower_name {
                overwrite_single_header_slot(vals, value);
                return;
            }
        }
    } else if let Some(vals) = headers.get_mut(lower_name) {
        overwrite_single_header_slot(vals, value);
        return;
    }
    response.set_header(lower_name, value);
}

/// Appends a `Set-Cookie` header value onto `response` without overwriting existing `Set-Cookie` headers.
///
/// # Arguments
///
/// - `&mut Response` - Target outgoing response.
/// - `&str` - Preformatted `Set-Cookie` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn append_set_cookie_fast(response: &mut Response, cookie_header: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            if k.as_str() == SET_COOKIE {
                vals.push_back(cookie_header.to_owned());
                return;
            }
        }
    } else if let Some(vals) = headers.get_mut(SET_COOKIE) {
        vals.push_back(cookie_header.to_owned());
        return;
    }
    response.add_header(SET_COOKIE, cookie_header);
}

/// Reports whether `vary_value` already contains `token` (case-insensitively) or `*` using SIMD comma scanning.
///
/// # Arguments
///
/// - `&str` - Existing `Vary` header value.
/// - `&str` - Candidate header token.
///
/// # Returns
///
/// - `bool` - `true` when `token` or `*` is already present.
#[inline]
pub(crate) fn vary_contains_token(vary_value: &str, token: &str) -> bool {
    let mut rest: &[u8] = vary_value.as_bytes();
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = trim_ows(part);
        if trimmed == [BYTE_STAR] {
            return true;
        }
        // SAFETY: `trimmed` is a subslice of valid UTF-8 `vary_value` split on ASCII bytes.
        let part_str: &str = unsafe { from_utf8_unchecked(trimmed) };
        if part_str.eq_ignore_ascii_case(token) {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Updates an existing `Vary` value deque in place, returning `true` when modified.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` header value deque.
/// - `&[Box<str>]` - Header names to ensure in `Vary`.
/// - `&str` - Prejoined comma-separated tokens.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or extended.
#[inline(always)]
pub(crate) fn merge_vary_slot_in_place(
    vals: &mut VecDeque<String>,
    tokens: &[Box<str>],
    prejoined: &str,
) -> bool {
    if let Some(slot) = vals.back_mut() {
        if slot.as_str() == prejoined || slot.trim_ascii() == VARY_WILDCARD {
            return false;
        }
        let mut modified: bool = false;
        for tok in tokens {
            if !vary_contains_token(slot.as_str(), tok) {
                if !slot.is_empty() {
                    slot.push_str(", ");
                }
                slot.push_str(tok);
                modified = true;
            }
        }
        return modified;
    }
    vals.push_back(prejoined.to_owned());
    true
}

/// Merges `tokens` into the response `Vary` header in place without duplicating existing entries or overriding `*`.
///
/// # Arguments
///
/// - `&mut Response` - Target outgoing response.
/// - `&[Box<str>]` - Header names to ensure in `Vary`.
/// - `&str` - Prejoined comma-separated tokens for fresh responses.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or extended.
#[inline]
pub(crate) fn merge_vary_header_fast(
    response: &mut Response,
    tokens: &[Box<str>],
    prejoined: &str,
) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_vals: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == VARY {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(VARY)
    };
    if let Some(vals) = existing_vals {
        return merge_vary_slot_in_place(vals, tokens, prejoined);
    }
    response.set_header(VARY, prejoined);
    true
}

/// Applies `Vary`, optional `Set-Cookie`, and optional trace header in a single pass on small response maps.
///
/// # Arguments
///
/// - `&mut Response` - Non-empty outgoing response with `capacity <= SMALL_MAP_CAP_LIMIT`.
/// - `bool` - Whether to merge `Vary`.
/// - `&[Box<str>]` - Tokens to ensure in `Vary`.
/// - `&str` - Prejoined `Vary` value.
/// - `Option<&str>` - Optional sticky `Set-Cookie` value to append.
/// - `Option<(&str, &str)>` - Optional `(header_name, value)` trace header to upsert.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was inserted or extended.
#[inline]
pub(crate) fn apply_response_headers_small(
    response: &mut Response,
    merge_vary: bool,
    vary_tokens: &[Box<str>],
    vary_joined: &str,
    cookie_opt: Option<&str>,
    trace_opt: Option<(&str, &str)>,
) -> bool {
    let want_vary: bool = merge_vary && !vary_tokens.is_empty();
    let mut found_vary: bool = false;
    let mut vary_modified: bool = false;
    let mut found_cookie: bool = false;
    let mut found_trace: bool = false;
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    for (k, vals) in headers.iter_mut() {
        let name: &str = k.as_str();
        if want_vary && name == VARY {
            vary_modified = merge_vary_slot_in_place(vals, vary_tokens, vary_joined);
            found_vary = true;
        } else if let Some(cookie_val) = cookie_opt
            && name == SET_COOKIE
        {
            vals.push_back(cookie_val.to_owned());
            found_cookie = true;
        } else if let Some((trace_key, trace_val)) = trace_opt
            && name == trace_key
        {
            overwrite_single_header_slot(vals, trace_val);
            found_trace = true;
        }
    }
    if want_vary && !found_vary {
        response.set_header(VARY, vary_joined);
        vary_modified = true;
    }
    if let Some(cookie_val) = cookie_opt
        && !found_cookie
    {
        response.add_header(SET_COOKIE, cookie_val);
    }
    if let Some((trace_key, trace_val)) = trace_opt
        && !found_trace
    {
        response.set_header(trace_key, trace_val);
    }
    vary_modified
}

/// Borrows a mutable attribute slot from `attrs` using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Preformatted internal attribute map key.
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

/// Borrows an immutable attribute slot from `attrs` using linear scan on small maps to avoid SipHash.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Immutable attribute slot, if present.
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

/// Updates [`CanaryHeaderSummary`] and [`CanaryResponseState`] in place on `ctx` with zero keep-alive allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Selected cohort name (empty when bypassed).
/// - `u16` - Deterministic hash bucket in `0..10_000`.
/// - `CanarySource` - Decision source.
/// - `bool` - `true` when selected via override header.
/// - `bool` - `true` when upstream routing headers were injected.
/// - `CanaryResponseState` - Compact handoff state for [`CanaryHeaderResponseHook`].
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_context_canary_slots(
    ctx: &mut Context,
    cohort: &str,
    bucket_bps: u16,
    source: CanarySource,
    overridden: bool,
    applied: bool,
    resp_state: CanaryResponseState,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let mut found_summary: bool = false;
    let mut found_state: bool = false;
    if !attrs.is_empty() && attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_CANARY_SUMMARY_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<CanaryHeaderSummary>()
                {
                    if existing.cohort.as_str() != cohort {
                        existing.cohort.clear();
                        existing.cohort.push_str(cohort);
                    }
                    existing.bucket_bps = bucket_bps;
                    existing.source = source;
                    existing.overridden = overridden;
                    existing.applied = applied;
                } else {
                    *slot = Arc::new(CanaryHeaderSummary {
                        cohort: cohort.to_owned(),
                        bucket_bps,
                        source,
                        overridden,
                        applied,
                    });
                }
                found_summary = true;
            } else if k.as_str() == ATTR_CANARY_STATE_MAP_KEY {
                if let Some(any_mut) = Arc::get_mut(slot)
                    && let Some(existing) = any_mut.downcast_mut::<CanaryResponseState>()
                {
                    *existing = resp_state;
                } else {
                    *slot = Arc::new(resp_state);
                }
                found_state = true;
            }
        }
    } else if !attrs.is_empty() {
        if let Some(slot) = attrs.get_mut(ATTR_CANARY_SUMMARY_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<CanaryHeaderSummary>()
            {
                if existing.cohort.as_str() != cohort {
                    existing.cohort.clear();
                    existing.cohort.push_str(cohort);
                }
                existing.bucket_bps = bucket_bps;
                existing.source = source;
                existing.overridden = overridden;
                existing.applied = applied;
            } else {
                *slot = Arc::new(CanaryHeaderSummary {
                    cohort: cohort.to_owned(),
                    bucket_bps,
                    source,
                    overridden,
                    applied,
                });
            }
            found_summary = true;
        }
        if let Some(slot) = attrs.get_mut(ATTR_CANARY_STATE_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<CanaryResponseState>()
            {
                *existing = resp_state;
            } else {
                *slot = Arc::new(resp_state);
            }
            found_state = true;
        }
    }
    if !found_summary {
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_CANARY_SUMMARY_MAP_KEY.to_owned(),
            Arc::new(CanaryHeaderSummary {
                cohort: cohort.to_owned(),
                bucket_bps,
                source,
                overridden,
                applied,
            }),
        );
    }
    if !found_state {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_CANARY_STATE_MAP_KEY.to_owned(), Arc::new(resp_state));
    }
}

/// Consumes the active [`CanaryResponseState`] from `ctx`, marking the keep-alive slot inactive without removal.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
///
/// # Returns
///
/// - `Option<CanaryResponseState>` - Active handoff state, or `None` when absent or already consumed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_response_state_in_place(ctx: &mut Context) -> Option<CanaryResponseState> {
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_CANARY_STATE_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<CanaryResponseState>()
        && existing.active
    {
        let out: CanaryResponseState = *existing;
        existing.active = false;
        return Some(out);
    }
    None
}

/// Formats the diagnostic `X-Canary-Trace` header (`cohort=<c>;bucket=<b>;source=<s>`) onto a stack buffer.
///
/// # Arguments
///
/// - `&str` - Selected cohort name.
/// - `u16` - Bucket basis points (`0..10_000`).
/// - `CanarySource` - Decision source.
/// - `&'a mut TraceStackBuf` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed formatted diagnostic trace string inside `buf`.
#[inline]
pub(crate) fn format_trace_header_stack<'a>(
    cohort: &str,
    bucket_bps: u16,
    source: CanarySource,
    buf: &'a mut TraceStackBuf,
) -> &'a str {
    let mut bucket_buf: BucketStackBuf = [MaybeUninit::uninit(); BUCKET_STACK_BUF_LEN];
    let bucket_str: &str = format_bucket_bps_stack(bucket_bps, &mut bucket_buf);
    let source_str: &str = source.as_str();
    let parts: [&[u8]; 6] = [
        b"cohort=",
        cohort.as_bytes(),
        b";bucket=",
        bucket_str.as_bytes(),
        b";source=",
        source_str.as_bytes(),
    ];
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    let mut p: usize = 0;
    while p < parts.len() {
        let seg: &[u8] = parts[p];
        // SAFETY: `TRACE_STACK_BUF_LEN` (128) exceeds max cohort (64) + static prefixes/bucket/source (<= 40).
        unsafe {
            copy_nonoverlapping(seg.as_ptr(), dst.add(pos), seg.len());
        }
        pos += seg.len();
        p += 1;
    }
    // SAFETY: All written segments are valid UTF-8 ASCII slices.
    unsafe { from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos)) }
}

/// Prebuilds the RFC 6265 `Set-Cookie` header value for a single sticky canary cohort.
///
/// # Arguments
///
/// - `&CanaryStickyCookieConfig` - Sticky cookie policy.
/// - `&str` - Normalized cohort name.
///
/// # Returns
///
/// - `Box<str>` - Preformatted `Set-Cookie` header value ready for zero-allocation emission.
pub(crate) fn build_sticky_cookie_header(
    sticky: &CanaryStickyCookieConfig,
    cohort: &str,
) -> Box<str> {
    if !sticky.get_enabled() {
        return Box::from("");
    }
    let mut out: String = String::with_capacity(
        sticky.get_cookie_name().len() + cohort.len() + sticky.get_path().len() + 64,
    );
    out.push_str(sticky.get_cookie_name().as_str());
    out.push('=');
    out.push_str(cohort);
    out.push_str("; Path=");
    out.push_str(sticky.get_path().as_str());
    out.push_str("; Max-Age=");
    out.push_str(&sticky.get_max_age_secs().to_string());
    if sticky.get_http_only() {
        out.push_str("; HttpOnly");
    }
    if sticky.get_secure() {
        out.push_str("; Secure");
    }
    out.push_str("; SameSite=");
    out.push_str(sticky.get_same_site().as_str());
    out.into_boxed_str()
}
