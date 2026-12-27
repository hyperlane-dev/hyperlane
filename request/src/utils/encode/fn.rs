use super::*;

/// Appends standard Base64 encoding of `input` directly into `out` using SIMD and direct pointer writes.
///
/// # Arguments
///
/// - `&[u8]` - Raw input bytes to encode.
/// - `&mut Vec<u8>` - Destination ASCII byte buffer.
pub(crate) fn base64_encode_into(input: &[u8], out: &mut Vec<u8>) {
    let len: usize = input.len();
    let encoded_len: usize = len.div_ceil(3) * 4;
    if encoded_len == 0 {
        return;
    }
    let start_len: usize = out.len();
    out.reserve(encoded_len);
    let src_ptr: *const u8 = input.as_ptr();
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    // SAFETY: `out` has spare capacity >= `encoded_len`, every SIMD read stays within `0..len`,
    // every write stays within `start_len..start_len + encoded_len`, and all bytes are ASCII.
    unsafe {
        let dst_ptr: *mut u8 = out.as_mut_ptr().add(start_len);
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let shuf: uint8x16_t = vld1q_u8(REQ_BASE64_SHUFFLE_NEON.as_ptr());
            let lut_ptr: *const u8 = CHARS.as_ptr();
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
            while in_idx + 16 <= len {
                let raw: uint8x16_t = vld1q_u8(src_ptr.add(in_idx));
                let w: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
                let a: uint32x4_t = vandq_u32(vshrq_n_u32::<10>(w), mask_a);
                let b: uint32x4_t = vandq_u32(vshlq_n_u32::<4>(w), mask_b);
                let c: uint32x4_t = vandq_u32(vshrq_n_u32::<6>(w), mask_c);
                let d: uint32x4_t = vandq_u32(vshlq_n_u32::<8>(w), mask_d);
                let indices: uint8x16_t =
                    vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(a, b), vorrq_u32(c, d)));
                vst1q_u8(dst_ptr.add(out_idx), vqtbl4q_u8(tbl, indices));
                in_idx += 12;
                out_idx += 16;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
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
            let off_plus: __m128i = _mm_set1_epi8(-15);
            let off_slash: __m128i = _mm_set1_epi8(-12);
            while in_idx + 16 <= len {
                let p: *const u8 = src_ptr.add(in_idx);
                let w0: i32 = ptr::read_unaligned(p.cast::<i32>());
                let w1: i32 = ptr::read_unaligned(p.add(3).cast::<i32>());
                let w2: i32 = ptr::read_unaligned(p.add(6).cast::<i32>());
                let w3: i32 = ptr::read_unaligned(p.add(9).cast::<i32>());
                let v: __m128i = _mm_set_epi32(w3, w2, w1, w0);
                let a: __m128i = _mm_and_si128(_mm_srli_epi32::<2>(v), m_a);
                let b: __m128i = _mm_or_si128(
                    _mm_slli_epi32::<12>(_mm_and_si128(v, m_b0)),
                    _mm_srli_epi32::<4>(_mm_and_si128(v, m_b1)),
                );
                let c: __m128i = _mm_or_si128(
                    _mm_slli_epi32::<10>(_mm_and_si128(v, m_c0)),
                    _mm_srli_epi32::<6>(_mm_and_si128(v, m_c1)),
                );
                let d: __m128i = _mm_slli_epi32::<8>(_mm_and_si128(v, m_d));
                let idx: __m128i = _mm_or_si128(_mm_or_si128(a, b), _mm_or_si128(c, d));
                let mut ascii: __m128i = _mm_add_epi8(idx, off_base);
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v25), off_lo));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v51), off_dig));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v62), off_plus));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v63), off_slash));
                _mm_storeu_si128(dst_ptr.add(out_idx).cast::<__m128i>(), ascii);
                in_idx += 12;
                out_idx += 16;
            }
        }
        while in_idx + 3 <= len {
            let b0: usize = usize::from(*src_ptr.add(in_idx));
            let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
            let b2: usize = usize::from(*src_ptr.add(in_idx + 2));
            *dst_ptr.add(out_idx) = CHARS[b0 >> 2];
            *dst_ptr.add(out_idx + 1) = CHARS[((b0 & 0b11) << 4) | (b1 >> 4)];
            *dst_ptr.add(out_idx + 2) = CHARS[((b1 & 0b1111) << 2) | (b2 >> 6)];
            *dst_ptr.add(out_idx + 3) = CHARS[b2 & 0b11_1111];
            in_idx += 3;
            out_idx += 4;
        }
        let rem: usize = len - in_idx;
        if rem == 1 {
            let b0: usize = usize::from(*src_ptr.add(in_idx));
            *dst_ptr.add(out_idx) = CHARS[b0 >> 2];
            *dst_ptr.add(out_idx + 1) = CHARS[(b0 & 0b11) << 4];
            *dst_ptr.add(out_idx + 2) = BASE64_PAD;
            *dst_ptr.add(out_idx + 3) = BASE64_PAD;
        } else if rem == 2 {
            let b0: usize = usize::from(*src_ptr.add(in_idx));
            let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
            *dst_ptr.add(out_idx) = CHARS[b0 >> 2];
            *dst_ptr.add(out_idx + 1) = CHARS[((b0 & 0b11) << 4) | (b1 >> 4)];
            *dst_ptr.add(out_idx + 2) = CHARS[(b1 & 0b1111) << 2];
            *dst_ptr.add(out_idx + 3) = BASE64_PAD;
        }
        out.set_len(start_len + encoded_len);
    }
}

/// Encodes binary data into a base64 string.
///
/// # Arguments
///
/// - `&[u8]` - The binary data to encode.
///
/// # Returns
///
/// - `String` - The base64 encoded string.
pub(crate) fn base64_encode(input: &[u8]) -> String {
    let out_len: usize = input.len().div_ceil(3) * 4;
    let mut encoded: Vec<u8> = Vec::with_capacity(out_len);
    base64_encode_into(input, &mut encoded);
    // SAFETY: Every byte written by `base64_encode_into` comes from `CHARS` or `'='`, all valid ASCII.
    unsafe { String::from_utf8_unchecked(encoded) }
}

/// Formats `<prefix><base64(username:password)>` in a single output allocation using a stack scratch buffer.
///
/// # Arguments
///
/// - `&str` - Leading authorization scheme prefix (for example `"Basic "`).
/// - `&str` - Username string.
/// - `&str` - Password string.
///
/// # Returns
///
/// - `String` - Complete Basic authorization header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_basic_auth_header(prefix: &str, username: &str, password: &str) -> String {
    let u_bytes: &[u8] = username.as_bytes();
    let p_bytes: &[u8] = password.as_bytes();
    let raw_len: usize = u_bytes.len() + 1 + p_bytes.len();
    let b64_len: usize = raw_len.div_ceil(3) * 4;
    let mut out: Vec<u8> = Vec::with_capacity(prefix.len() + b64_len);
    out.extend_from_slice(prefix.as_bytes());
    if raw_len <= BASIC_AUTH_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; BASIC_AUTH_STACK_CAP] =
            [const { MaybeUninit::uninit() }; BASIC_AUTH_STACK_CAP];
        let ptr: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `raw_len == u_bytes.len() + 1 + p_bytes.len() <= BASIC_AUTH_STACK_CAP`.
        let raw_slice: &[u8] = unsafe {
            ptr::copy_nonoverlapping(u_bytes.as_ptr(), ptr, u_bytes.len());
            ptr.add(u_bytes.len()).write(COLON_U8);
            ptr::copy_nonoverlapping(p_bytes.as_ptr(), ptr.add(u_bytes.len() + 1), p_bytes.len());
            slice::from_raw_parts(ptr.cast_const(), raw_len)
        };
        base64_encode_into(raw_slice, &mut out);
    } else {
        let mut raw: Vec<u8> = Vec::with_capacity(raw_len);
        raw.extend_from_slice(u_bytes);
        raw.push(COLON_U8);
        raw.extend_from_slice(p_bytes);
        base64_encode_into(&raw, &mut out);
    }
    // SAFETY: `prefix` is valid UTF-8 and `base64_encode_into` appends strictly ASCII bytes.
    unsafe { String::from_utf8_unchecked(out) }
}
