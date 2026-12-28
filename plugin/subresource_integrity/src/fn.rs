use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Cache-line-isolated stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_idx() -> usize {
    THREAD_STRIPE_IDX.with(|idx: &usize| *idx)
}

/// Computes the 64-bit length mask bit for `len` (bit 0 marks lengths `>= 64`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Sets the bit for `byte` inside a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut PrefilterMask256` - Destination 256-bit mask.
/// - `u8` - Byte value to mark.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut PrefilterMask256, byte: u8) {
    let idx: usize = (byte >> 6) as usize;
    mask[idx] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&PrefilterMask256` - Prefilter mask to probe.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the corresponding bit is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_contains(mask: &PrefilterMask256, byte: u8) -> bool {
    let idx: usize = (byte >> 6) as usize;
    (mask[idx] & (1u64 << (byte & 63))) != 0
}

/// Checks whether a path byte slice starts with `prefix` on a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Candidate normalized request path bytes.
/// - `&[u8]` - Compiled prefix bytes starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues with `/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix_segment(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if plen == 1 {
        return !path.is_empty() && path[0] == BYTE_SLASH;
    }
    if path.len() < plen || &path[..plen] != prefix {
        return false;
    }
    path.len() == plen || path[plen] == BYTE_SLASH
}

/// Checks whether `path` ends with ASCII case-insensitive extension `ext` (e.g. `".js"`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate request path bytes.
/// - `&[u8]` - Lowercase extension bytes starting with `.`.
///
/// # Returns
///
/// - `bool` - `true` when `path` ends with `ext` ASCII case-insensitively.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_extension_ci(path: &[u8], ext: &[u8]) -> bool {
    let elen: usize = ext.len();
    if path.len() <= elen {
        return false;
    }
    let tail: &[u8] = &path[path.len() - elen..];
    tail.eq_ignore_ascii_case(ext)
}

/// Validates an RFC 9110 HTTP header token name (non-empty ASCII token characters).
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid HTTP header name token byte.
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    for &b in bytes {
        let ok: bool = b.is_ascii_alphanumeric() || b == BYTE_HYPHEN || b == BYTE_UNDERSCORE;
        if !ok {
            return false;
        }
    }
    true
}

/// Validates a W3C Reporting API endpoint token (non-empty ASCII token characters).
///
/// # Arguments
///
/// - `&str` - Candidate endpoint name.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a valid endpoint token byte.
pub(crate) fn is_valid_endpoint_token(token: &str) -> bool {
    let bytes: &[u8] = token.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    for &b in bytes {
        let ok: bool =
            b.is_ascii_alphanumeric() || b == BYTE_HYPHEN || b == BYTE_UNDERSCORE || b == BYTE_DOT;
        if !ok {
            return false;
        }
    }
    true
}

/// Validates a single byte as a standard Base64 alphabet character (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=`).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte is valid standard Base64 or padding.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == BYTE_PLUS || b == BYTE_SLASH || b == BYTE_EQUALS
}

/// Validates that a Base64 digest slice has exact expected length, valid alphabet, and canonical padding.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Base64 payload bytes.
/// - `usize` - Expected canonical Base64 length (`44`, `64`, or `88`).
///
/// # Returns
///
/// - `bool` - `true` when length, alphabet, and trailing `=` padding match W3C SRI rules.
pub(crate) fn is_valid_sri_base64(bytes: &[u8], expected_len: usize) -> bool {
    if bytes.len() != expected_len {
        return false;
    }
    let pad_count: usize = if expected_len == SHA256_B64_LEN {
        1
    } else if expected_len == SHA512_B64_LEN {
        2
    } else {
        0
    };
    let data_len: usize = expected_len - pad_count;
    for &b in &bytes[..data_len] {
        if b == BYTE_EQUALS || !is_base64_byte(b) {
            return false;
        }
    }
    for &b in &bytes[data_len..] {
        if b != BYTE_EQUALS {
            return false;
        }
    }
    true
}

/// Performs constant-time byte-slice comparison using 16-byte NEON/SSE2 vectors with scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when both slices have identical length and contents.
#[inline]
pub(crate) fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    let len: usize = a.len();
    if len != b.len() {
        return false;
    }
    let mut off: usize = 0;
    let mut diff: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            // SAFETY: NEON is baseline on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let mut acc: uint8x16_t = vdupq_n_u8(0);
                while off + 16 <= len {
                    let va: uint8x16_t = vld1q_u8(a.as_ptr().add(off));
                    let vb: uint8x16_t = vld1q_u8(b.as_ptr().add(off));
                    acc = vorrq_u8(acc, veorq_u8(va, vb));
                    off += 16;
                }
                diff |= vmaxvq_u8(acc);
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            // SAFETY: SSE2 is baseline on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let mut acc: __m128i = _mm_set1_epi8(0);
                while off + 16 <= len {
                    let va: __m128i = _mm_loadu_si128(a.as_ptr().add(off).cast::<__m128i>());
                    let vb: __m128i = _mm_loadu_si128(b.as_ptr().add(off).cast::<__m128i>());
                    acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                    off += 16;
                }
                let zero: __m128i = _mm_set1_epi8(0);
                let eq_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(acc, zero));
                if eq_mask != 0xFFFF {
                    diff |= 1;
                }
            }
        }
    }
    while off < len {
        diff |= a[off] ^ b[off];
        off += 1;
    }
    diff == 0
}

/// Finds the first offset of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is baseline on aarch64 and every 16-byte load stays within `0..len`.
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
                let eq_tail: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vneedle);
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
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is baseline on x86_64 and every 16-byte load stays within `0..len`.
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
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: usize = len;
        let mut idx: usize = 0;
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ spread;
            let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if has_match != 0 {
                return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
        for (offset, &byte) in tail.iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
}

/// Trims leading and trailing HTTP optional whitespace (SP and HTAB).
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Compresses one 64-byte SHA-256 message block via ARMv8 hardware `sha2` intrinsics.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running 8-word SHA-256 state.
/// - `*const u8` - Pointer to 64 contiguous input bytes.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline(always)]
unsafe fn sha256_compress_aarch64(state: &mut [u32; 8], block_ptr: *const u8) {
    // SAFETY: ARMv8 `sha2` is compile-time enabled and `block_ptr` points to 64 readable bytes.
    unsafe {
        let mut s0: uint32x4_t = vld1q_u32(state.as_ptr());
        let mut s1: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let init_s0: uint32x4_t = s0;
        let init_s1: uint32x4_t = s1;
        let mut w0: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block_ptr)));
        let mut w1: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block_ptr.add(16))));
        let mut w2: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block_ptr.add(32))));
        let mut w3: uint32x4_t = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block_ptr.add(48))));
        let mut round_idx: usize = 0;
        while round_idx < 12 {
            let k: uint32x4_t = vld1q_u32(SHA256_K_BLOCKS[round_idx].as_ptr());
            let wk: uint32x4_t = vaddq_u32(w0, k);
            let t0: uint32x4_t = s0;
            s0 = vsha256hq_u32(s0, s1, wk);
            s1 = vsha256h2q_u32(s1, t0, wk);
            let next_w: uint32x4_t = vsha256su1q_u32(vsha256su0q_u32(w0, w1), w2, w3);
            w0 = w1;
            w1 = w2;
            w2 = w3;
            w3 = next_w;
            round_idx += 1;
        }
        while round_idx < 16 {
            let k: uint32x4_t = vld1q_u32(SHA256_K_BLOCKS[round_idx].as_ptr());
            let wk: uint32x4_t = vaddq_u32(w0, k);
            let t0: uint32x4_t = s0;
            s0 = vsha256hq_u32(s0, s1, wk);
            s1 = vsha256h2q_u32(s1, t0, wk);
            w0 = w1;
            w1 = w2;
            w2 = w3;
            round_idx += 1;
        }
        s0 = vaddq_u32(s0, init_s0);
        s1 = vaddq_u32(s1, init_s1);
        vst1q_u32(state.as_mut_ptr(), s0);
        vst1q_u32(state.as_mut_ptr().add(4), s1);
    }
}

/// Computes SHA-256 of `data` using compile-time ARMv8 hardware `sha2` intrinsics.
///
/// # Arguments
///
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; SHA256_LEN]` - 32-byte SHA-256 digest.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
pub(crate) fn compute_sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let mut state: [u32; 8] = SHA256_INIT_STATE;
    let len: usize = data.len();
    let full_len: usize = len & !63usize;
    let mut off: usize = 0;
    while off < full_len {
        // SAFETY: `off + 64 <= len`.
        unsafe {
            sha256_compress_aarch64(&mut state, data.as_ptr().add(off));
        }
        off += 64;
    }
    let rem: usize = len - full_len;
    let mut tail: [u8; 128] = [0u8; 128];
    if rem > 0 {
        tail[..rem].copy_from_slice(&data[full_len..]);
    }
    tail[rem] = 0x80;
    let total_blocks: usize = if rem < 56 { 1 } else { 2 };
    let bit_len_be: [u8; 8] = ((len as u64).wrapping_mul(8)).to_be_bytes();
    let bit_off: usize = total_blocks * 64 - 8;
    tail[bit_off..bit_off + 8].copy_from_slice(&bit_len_be);
    // SAFETY: `tail` holds 128 bytes and `total_blocks` is 1 or 2.
    unsafe {
        sha256_compress_aarch64(&mut state, tail.as_ptr());
        if total_blocks == 2 {
            sha256_compress_aarch64(&mut state, tail.as_ptr().add(64));
        }
    }
    let mut out: [u8; SHA256_LEN] = [0u8; SHA256_LEN];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Computes SHA-256 of `data` via `ring` when compile-time ARMv8 `sha2` is unavailable.
///
/// # Arguments
///
/// - `&[u8]` - Input message bytes.
///
/// # Returns
///
/// - `[u8; SHA256_LEN]` - 32-byte SHA-256 digest.
#[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
pub(crate) fn compute_sha256(data: &[u8]) -> [u8; SHA256_LEN] {
    let d: Digest = digest(&SHA256, data);
    let mut out: [u8; SHA256_LEN] = [0u8; SHA256_LEN];
    out.copy_from_slice(d.as_ref());
    out
}

/// Encodes `blocks` consecutive 12-byte groups into `blocks * 16` standard Base64 bytes via NEON/SSSE3/scalar.
///
/// # Arguments
///
/// - `*const u8` - Source pointer to at least `blocks * 12 + 4` readable bytes.
/// - `*mut u8` - Destination pointer to at least `blocks * 16` writable bytes.
/// - `usize` - Number of 12-to-16 byte groups to encode.
#[inline]
unsafe fn encode_base64_blocks(src_ptr: *const u8, dst_ptr: *mut u8, blocks: usize) {
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    unsafe {
        #[cfg(target_arch = "aarch64")]
        {
            let shuf: uint8x16_t = vld1q_u8(SRI_B64_SHUFFLE_NEON.as_ptr());
            let lut_ptr: *const u8 = BASE64_ALPHABET.as_ptr();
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
            let mut blk: usize = 0;
            while blk < blocks {
                let raw: uint8x16_t = vld1q_u8(src_ptr.add(in_idx));
                let rearranged: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
                let s0: uint32x4_t = vandq_u32(vshrq_n_u32(rearranged, 18), mask_a);
                let s1: uint32x4_t = vandq_u32(vshrq_n_u32(rearranged, 4), mask_b);
                let s2: uint32x4_t = vandq_u32(vshlq_n_u32(rearranged, 10), mask_c);
                let s3: uint32x4_t = vandq_u32(vshlq_n_u32(rearranged, 24), mask_d);
                let indices: uint8x16_t =
                    vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(s0, s1), vorrq_u32(s2, s3)));
                let ascii: uint8x16_t = vqtbl4q_u8(tbl, indices);
                vst1q_u8(dst_ptr.add(out_idx), ascii);
                in_idx += 12;
                out_idx += 16;
                blk += 1;
            }
        }
        #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
        {
            let shuf: __m128i = _mm_set_epi32(
                0x0909_0A0B_u32 as i32,
                0x0606_0708_u32 as i32,
                0x0303_0405_u32 as i32,
                0x0000_0102_u32 as i32,
            );
            let mask_a: __m128i = _mm_set1_epi32(0x0000_003F);
            let mask_b: __m128i = _mm_set1_epi32(0x0000_3F00);
            let mask_c: __m128i = _mm_set1_epi32(0x003F_0000);
            let mask_d: __m128i = _mm_set1_epi32(0x3F00_0000);
            let v_25: __m128i = _mm_set1_epi8(25);
            let v_51: __m128i = _mm_set1_epi8(51);
            let v_61: __m128i = _mm_set1_epi8(61);
            let v_62: __m128i = _mm_set1_epi8(62);
            let v_65: __m128i = _mm_set1_epi8(65);
            let v_6: __m128i = _mm_set1_epi8(6);
            let v_m75: __m128i = _mm_set1_epi8(-75);
            let v_m15: __m128i = _mm_set1_epi8(-15);
            let v_3: __m128i = _mm_set1_epi8(3);
            let mut blk: usize = 0;
            while blk < blocks {
                let raw: __m128i = _mm_loadu_si128(src_ptr.add(in_idx).cast::<__m128i>());
                let rearranged: __m128i = _mm_shuffle_epi8(raw, shuf);
                let s0: __m128i = _mm_and_si128(_mm_srli_epi32(rearranged, 18), mask_a);
                let s1: __m128i = _mm_and_si128(_mm_srli_epi32(rearranged, 4), mask_b);
                let s2: __m128i = _mm_and_si128(_mm_slli_epi32(rearranged, 10), mask_c);
                let s3: __m128i = _mm_and_si128(_mm_slli_epi32(rearranged, 24), mask_d);
                let idx: __m128i = _mm_or_si128(_mm_or_si128(s0, s1), _mm_or_si128(s2, s3));
                let gt25: __m128i = _mm_cmpgt_epi8(idx, v_25);
                let gt51: __m128i = _mm_cmpgt_epi8(idx, v_51);
                let gt61: __m128i = _mm_cmpgt_epi8(idx, v_61);
                let gt62: __m128i = _mm_cmpgt_epi8(idx, v_62);
                let mut off_vec: __m128i = v_65;
                off_vec = _mm_add_epi8(off_vec, _mm_and_si128(gt25, v_6));
                off_vec = _mm_add_epi8(off_vec, _mm_and_si128(gt51, v_m75));
                off_vec = _mm_add_epi8(off_vec, _mm_and_si128(gt61, v_m15));
                off_vec = _mm_add_epi8(off_vec, _mm_and_si128(gt62, v_3));
                let ascii: __m128i = _mm_add_epi8(idx, off_vec);
                _mm_storeu_si128(dst_ptr.add(out_idx).cast::<__m128i>(), ascii);
                in_idx += 12;
                out_idx += 16;
                blk += 1;
            }
        }
        #[cfg(not(any(
            target_arch = "aarch64",
            all(target_arch = "x86_64", target_feature = "ssse3")
        )))]
        {
            let mut blk: usize = 0;
            while blk < blocks {
                let mut grp: usize = 0;
                while grp < 4 {
                    let b0: usize = usize::from(*src_ptr.add(in_idx));
                    let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
                    let b2: usize = usize::from(*src_ptr.add(in_idx + 2));
                    *dst_ptr.add(out_idx) = BASE64_ALPHABET[b0 >> 2];
                    *dst_ptr.add(out_idx + 1) = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
                    *dst_ptr.add(out_idx + 2) = BASE64_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)];
                    *dst_ptr.add(out_idx + 3) = BASE64_ALPHABET[b2 & 0x3F];
                    in_idx += 3;
                    out_idx += 4;
                    grp += 1;
                }
                blk += 1;
            }
        }
    }
}

/// Encodes a raw SHA-256/384/512 digest into an uninitialized stack buffer as standard Base64.
///
/// # Arguments
///
/// - `&[u8]` - Raw cryptographic digest (`32`, `48`, or `64` bytes).
/// - `&mut [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP]` - Uninitialized stack output buffer.
/// - `usize` - Starting write offset inside `buf`.
///
/// # Returns
///
/// - `usize` - Number of Base64 bytes written (`44`, `64`, or `88`).
pub(crate) fn encode_digest_base64_stack(
    raw: &[u8],
    buf: &mut [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP],
    start: usize,
) -> usize {
    let mut padded: [u8; 68] = [0u8; 68];
    let raw_len: usize = raw.len();
    padded[..raw_len].copy_from_slice(raw);
    let blocks: usize = raw_len / 12;
    let rem_start: usize = blocks * 12;
    let base_out: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    // SAFETY: `padded` has 68 bytes (`>= blocks * 12 + 4`) and `start + out_len <= SRI_TOKEN_STACK_CAP`.
    unsafe {
        let dst_ptr: *mut u8 = base_out.add(start);
        encode_base64_blocks(padded.as_ptr(), dst_ptr, blocks);
        let mut out_pos: usize = blocks * 16;
        let mut in_pos: usize = rem_start;
        while in_pos + 3 <= raw_len {
            let b0: usize = usize::from(padded[in_pos]);
            let b1: usize = usize::from(padded[in_pos + 1]);
            let b2: usize = usize::from(padded[in_pos + 2]);
            *dst_ptr.add(out_pos) = BASE64_ALPHABET[b0 >> 2];
            *dst_ptr.add(out_pos + 1) = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            *dst_ptr.add(out_pos + 2) = BASE64_ALPHABET[((b1 & 0x0F) << 2) | (b2 >> 6)];
            *dst_ptr.add(out_pos + 3) = BASE64_ALPHABET[b2 & 0x3F];
            in_pos += 3;
            out_pos += 4;
        }
        let rem: usize = raw_len - in_pos;
        if rem == 2 {
            let b0: usize = usize::from(padded[in_pos]);
            let b1: usize = usize::from(padded[in_pos + 1]);
            *dst_ptr.add(out_pos) = BASE64_ALPHABET[b0 >> 2];
            *dst_ptr.add(out_pos + 1) = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            *dst_ptr.add(out_pos + 2) = BASE64_ALPHABET[(b1 & 0x0F) << 2];
            *dst_ptr.add(out_pos + 3) = BYTE_EQUALS;
            out_pos += 4;
        } else if rem == 1 {
            let b0: usize = usize::from(padded[in_pos]);
            *dst_ptr.add(out_pos) = BASE64_ALPHABET[b0 >> 2];
            *dst_ptr.add(out_pos + 1) = BASE64_ALPHABET[(b0 & 0x03) << 4];
            *dst_ptr.add(out_pos + 2) = BYTE_EQUALS;
            *dst_ptr.add(out_pos + 3) = BYTE_EQUALS;
            out_pos += 4;
        }
        out_pos
    }
}

/// Computes a single formatted W3C SRI token (`sha256-...`, `sha384-...`, or `sha512-...`) into `buf`.
///
/// # Arguments
///
/// - `SriAlgorithm` - Hash algorithm to compute.
/// - `&[u8]` - Payload bytes.
/// - `&'a mut [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Valid ASCII SRI token slice backed by `buf`.
pub(crate) fn format_sri_token_stack<'a>(
    alg: SriAlgorithm,
    payload: &[u8],
    buf: &'a mut [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP],
) -> &'a str {
    let prefix: &[u8] = alg.prefix().as_bytes();
    let plen: usize = prefix.len();
    // SAFETY: `plen == 7` and `SRI_TOKEN_STACK_CAP == 96`.
    unsafe {
        copy_nonoverlapping(prefix.as_ptr(), buf.as_mut_ptr().cast::<u8>(), plen);
    }
    let b64_len: usize = match alg {
        SriAlgorithm::Sha256 => {
            let raw: [u8; SHA256_LEN] = compute_sha256(payload);
            encode_digest_base64_stack(&raw, buf, plen)
        }
        SriAlgorithm::Sha384 => {
            let d: Digest = digest(&SHA384, payload);
            encode_digest_base64_stack(d.as_ref(), buf, plen)
        }
        SriAlgorithm::Sha512 => {
            let d: Digest = digest(&SHA512, payload);
            encode_digest_base64_stack(d.as_ref(), buf, plen)
        }
    };
    let total: usize = plen + b64_len;
    // SAFETY: Prefix and Base64 output bytes are strictly valid ASCII and initialized in `0..total`.
    unsafe {
        let bytes: &'a [u8] = slice::from_raw_parts(buf.as_ptr().cast::<u8>(), total);
        from_utf8_unchecked(bytes)
    }
}

/// Parses one space-delimited W3C SRI metadata token (`sha256-<b64>[?options]`).
///
/// # Arguments
///
/// - `&'a [u8]` - Single trimmed token bytes without whitespace.
///
/// # Returns
///
/// - `Option<ParsedSriToken<'a>>` - Recognized `(algorithm, base64_bytes)`, or `None` if invalid.
pub(crate) fn parse_single_sri_token<'a>(token: &'a [u8]) -> Option<ParsedSriToken<'a>> {
    let main_part: &'a [u8] = match find_byte_simd(token, BYTE_QUESTION) {
        Some(qpos) => &token[..qpos],
        None => token,
    };
    if main_part.len() <= 7 {
        return None;
    }
    let (alg, expected_len): (SriAlgorithm, usize) =
        if main_part.starts_with(PREFIX_SHA256.as_bytes()) {
            (SriAlgorithm::Sha256, SHA256_B64_LEN)
        } else if main_part.starts_with(PREFIX_SHA384.as_bytes()) {
            (SriAlgorithm::Sha384, SHA384_B64_LEN)
        } else if main_part.starts_with(PREFIX_SHA512.as_bytes()) {
            (SriAlgorithm::Sha512, SHA512_B64_LEN)
        } else {
            return None;
        };
    let b64: &'a [u8] = &main_part[7..];
    if !is_valid_sri_base64(b64, expected_len) {
        return None;
    }
    Some((alg, b64))
}

/// Validates a whitespace-separated W3C SRI integrity metadata list (`sha384-... sha512-...`).
///
/// # Arguments
///
/// - `&str` - Candidate SRI digest list string.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every whitespace-delimited token is a valid SRI token.
pub(crate) fn is_valid_sri_token_list(value: &str) -> bool {
    let mut found_any: bool = false;
    for raw_tok in value.split([' ', '\t']) {
        if raw_tok.is_empty() {
            continue;
        }
        if parse_single_sri_token(raw_tok.as_bytes()).is_none() {
            return false;
        }
        found_any = true;
    }
    found_any
}

/// Verifies a client SRI header value against optional payload bytes and optional pinned SRI token list.
///
/// # Arguments
///
/// - `&str` - Raw client SRI header value.
/// - `Option<&[u8]>` - Optional payload bytes to hash and verify against strongest matching tokens.
/// - `Option<&str>` - Optional pinned SRI token string required to match one token in constant time.
/// - `SriAlgorithm` - Minimum acceptable algorithm strength.
///
/// # Returns
///
/// - `(SriClientHeaderOutcome, Option<SriAlgorithm>)` - Verification outcome and strongest matched algorithm.
pub(crate) fn verify_sri_value(
    header: &str,
    payload: Option<&[u8]>,
    pinned: Option<&str>,
    min_alg: SriAlgorithm,
) -> (SriClientHeaderOutcome, Option<SriAlgorithm>) {
    let mut parsed_count: usize = 0;
    let mut strongest_any: Option<SriAlgorithm> = None;
    let mut strongest_allowed: Option<SriAlgorithm> = None;
    let mut tokens: [ParsedSriToken<'_>; 8] = [(SriAlgorithm::Sha256, &[]); 8];
    for raw_tok in header.split([' ', '\t']) {
        if raw_tok.is_empty() {
            continue;
        }
        let Some((alg, b64)) = parse_single_sri_token(raw_tok.as_bytes()) else {
            return (SriClientHeaderOutcome::Malformed, None);
        };
        if strongest_any.is_none_or(|cur: SriAlgorithm| alg > cur) {
            strongest_any = Some(alg);
        }
        if alg >= min_alg {
            if strongest_allowed.is_none_or(|cur: SriAlgorithm| alg > cur) {
                strongest_allowed = Some(alg);
            }
            if parsed_count < tokens.len() {
                tokens[parsed_count] = (alg, b64);
                parsed_count += 1;
            }
        }
    }
    if strongest_any.is_none() {
        return (SriClientHeaderOutcome::Malformed, None);
    }
    let Some(best_alg) = strongest_allowed else {
        return (SriClientHeaderOutcome::WeakAlgorithm, None);
    };
    if let Some(pin_str) = pinned {
        let mut pin_matched: bool = false;
        for pin_raw in pin_str.split([' ', '\t']) {
            if pin_raw.is_empty() {
                continue;
            }
            if let Some((pin_alg, pin_b64)) = parse_single_sri_token(pin_raw.as_bytes()) {
                for &(tok_alg, tok_b64) in &tokens[..parsed_count] {
                    if tok_alg == pin_alg && ct_eq_bytes(tok_b64, pin_b64) {
                        pin_matched = true;
                    }
                }
            }
        }
        if !pin_matched {
            return (SriClientHeaderOutcome::Mismatch, None);
        }
    }
    if let Some(body) = payload {
        let mut stack: [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP] =
            [const { MaybeUninit::uninit() }; SRI_TOKEN_STACK_CAP];
        let computed: &str = format_sri_token_stack(best_alg, body, &mut stack);
        let expected_b64: &[u8] = &computed.as_bytes()[7..];
        let mut body_matched: bool = false;
        for &(tok_alg, tok_b64) in &tokens[..parsed_count] {
            if tok_alg == best_alg && ct_eq_bytes(tok_b64, expected_b64) {
                body_matched = true;
            }
        }
        if !body_matched {
            return (SriClientHeaderOutcome::Mismatch, None);
        }
    }
    (SriClientHeaderOutcome::Valid, Some(best_alg))
}

/// Validates a W3C `Integrity-Policy` or `Integrity-Policy-Report-Only` structured header value.
///
/// # Arguments
///
/// - `&str` - Candidate policy header value.
///
/// # Returns
///
/// - `bool` - `true` when every comma-separated directive matches W3C Integrity-Policy syntax.
pub(crate) fn validate_integrity_policy_header(header: &str) -> bool {
    let trimmed: &[u8] = trim_ows(header.as_bytes());
    if trimmed.is_empty() {
        return false;
    }
    let mut rest: &[u8] = trimmed;
    loop {
        let (part, next): (&[u8], Option<&[u8]>) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        let item: &[u8] = trim_ows(part);
        if item.is_empty() {
            return false;
        }
        if !validate_single_policy_directive(item) {
            return false;
        }
        match next {
            Some(tail) => rest = tail,
            None => return true,
        }
    }
}

/// Validates a single `Integrity-Policy` directive (`blocked-destinations=(...)`, `sources=(...)`, or `endpoints=(...)`).
///
/// # Arguments
///
/// - `&[u8]` - Trimmed directive bytes.
///
/// # Returns
///
/// - `bool` - `true` when the directive name and parenthesized inner list are syntactically valid.
fn validate_single_policy_directive(item: &[u8]) -> bool {
    if item == DIRECTIVE_SOURCES_INLINE.as_bytes() {
        return true;
    }
    if item.last().copied() != Some(BYTE_RPAREN) {
        return false;
    }
    if item.starts_with(DIRECTIVE_BLOCKED_DESTINATIONS.as_bytes()) {
        let inner: &[u8] = trim_ows(&item[DIRECTIVE_BLOCKED_DESTINATIONS.len()..item.len() - 1]);
        if inner.is_empty() {
            return false;
        }
        // SAFETY: `item` is a subslice of a valid UTF-8 `&str` split on ASCII delimiters.
        let inner_str: &str = unsafe { from_utf8_unchecked(inner) };
        for tok in inner_str.split([' ', '\t']) {
            if tok.is_empty() {
                continue;
            }
            if tok != DEST_TOKEN_SCRIPT && tok != DEST_TOKEN_STYLE {
                return false;
            }
        }
        return true;
    }
    if item.starts_with(DIRECTIVE_ENDPOINTS.as_bytes()) {
        let inner: &[u8] = trim_ows(&item[DIRECTIVE_ENDPOINTS.len()..item.len() - 1]);
        if inner.is_empty() {
            return false;
        }
        // SAFETY: `item` is a subslice of a valid UTF-8 `&str` split on ASCII delimiters.
        let inner_str: &str = unsafe { from_utf8_unchecked(inner) };
        for tok in inner_str.split([' ', '\t']) {
            if tok.is_empty() {
                continue;
            }
            if !is_valid_endpoint_token(tok) {
                return false;
            }
        }
        return true;
    }
    false
}

/// Formats a W3C `Integrity-Policy` header string from destinations, inline flag, and endpoints.
///
/// # Arguments
///
/// - `&[SriDestination]` - Blocked subresource destinations.
/// - `bool` - Whether to include `sources=(inline)`.
/// - `&[String]` - Reporting endpoint names.
///
/// # Returns
///
/// - `Option<Arc<str>>` - Pre-compiled wire header string, or `None` when no directives are configured.
pub(crate) fn build_integrity_policy_wire(
    destinations: &[SriDestination],
    allow_inline: bool,
    endpoints: &[String],
) -> Option<Arc<str>> {
    if destinations.is_empty() && !allow_inline && endpoints.is_empty() {
        return None;
    }
    let mut out: String = String::with_capacity(96);
    if !destinations.is_empty() {
        out.push_str(DIRECTIVE_BLOCKED_DESTINATIONS);
        for (idx, dest) in destinations.iter().enumerate() {
            if idx > 0 {
                out.push(BYTE_SPACE as char);
            }
            out.push_str(dest.as_str());
        }
        out.push(BYTE_RPAREN as char);
    }
    if allow_inline {
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIRECTIVE_SOURCES_INLINE);
    }
    if !endpoints.is_empty() {
        if !out.is_empty() {
            out.push_str(DIRECTIVE_SEP);
        }
        out.push_str(DIRECTIVE_ENDPOINTS);
        for (idx, ep) in endpoints.iter().enumerate() {
            if idx > 0 {
                out.push(BYTE_SPACE as char);
            }
            out.push_str(ep);
        }
        out.push(BYTE_RPAREN as char);
    }
    Some(Arc::from(out))
}

/// Copies `src` into `dst` reusing existing `String` capacity whenever possible.
///
/// # Arguments
///
/// - `&mut String` - Destination string buffer.
/// - `&str` - Source slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_str_reusing(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Copies an optional `&str` into an `Option<String>` reusing existing buffer capacity.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string slot.
/// - `Option<&str>` - Source optional slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_opt_str_reusing(dst: &mut Option<String>, src: Option<&str>) {
    match (dst, src) {
        (Some(buf), Some(val)) => assign_str_reusing(buf, val),
        (slot, Some(val)) => *slot = Some(val.to_owned()),
        (slot, None) => *slot = None,
    }
}

/// Borrows the [`SriSummary`] stored on `ctx`, using a linear scan on compact attribute maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&'a SriSummary>` - Borrowed summary reference if recorded.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref<'a>(ctx: &'a Context) -> Option<&'a SriSummary> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &'a ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SRI_SUMMARY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(ATTR_SRI_SUMMARY)?
    };
    slot.downcast_ref::<SriSummary>()
}

/// Updates or inserts [`SriSummary`] in `ctx` in place, reusing keep-alive `Arc` and `String` slots.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&mut dyn FnMut(&mut SriSummary)` - Mutator callback updating the summary slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn with_summary_slot_mut_dyn(
    ctx: &mut Context,
    update: &mut dyn FnMut(&mut SriSummary),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SRI_SUMMARY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SRI_SUMMARY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SriSummary>()
        {
            update(existing);
            return;
        }
        let mut fresh: SriSummary = SriSummary::default();
        update(&mut fresh);
        *slot = Arc::new(fresh);
        return;
    }
    let mut fresh: SriSummary = SriSummary::default();
    update(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_SRI_SUMMARY.to_owned(), Arc::new(fresh));
}

/// Inserts or replaces an attribute value in `ctx` reusing any existing key allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Static attribute key.
/// - `ArcAnySendSync` - Value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(ctx: &mut Context, key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = attrs.get_mut(key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(key.to_owned(), value);
}

/// Sets a single response header on `ctx` in place, reusing existing `VecDeque` and `String` slots.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(ctx: &mut Context, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
    if let Some(vals) = headers.get_mut(name) {
        vals.truncate(1);
        if let Some(first) = vals.front_mut() {
            assign_str_reusing(first, value);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), vals);
}

/// Finds the first matching configured client SRI request header value using length prefiltering.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers map.
/// - `&[String]` - Configured lowercase client SRI header names.
/// - `u64` - 64-bit length prefilter bitmask of `configured`.
///
/// # Returns
///
/// - `Option<&'a str>` - Matching client SRI header value, if present.
#[inline]
pub(crate) fn find_client_sri_header<'a>(
    headers: &'a RequestHeaders,
    configured: &[String],
    len_mask: u64,
) -> Option<&'a str> {
    if headers.is_empty() || configured.is_empty() {
        return None;
    }
    for name in configured {
        if let Some(vals) = headers.get(name.as_str())
            && let Some(front) = vals.front()
        {
            return Some(front.as_str());
        }
    }
    for (k, vals) in headers {
        if (len_mask & length_mask_bit(k.len())) == 0 {
            continue;
        }
        for name in configured {
            if k.len() == name.len()
                && k.eq_ignore_ascii_case(name)
                && let Some(front) = vals.front()
            {
                return Some(front.as_str());
            }
        }
    }
    None
}
