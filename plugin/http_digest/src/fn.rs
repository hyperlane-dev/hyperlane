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

/// Maps an HTTP [`Method`] to its bitmask flag for `O(1)` method exclusion checks.
///
/// # Arguments
///
/// - `&Method` - HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit flag representing `method`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Unknown(_) => METHOD_BIT_OTHER,
    }
}

/// Records `byte` into a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination bitset.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn path_mask_insert(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Reports whether `byte` is set in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when set.
#[inline(always)]
pub(crate) fn path_mask_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Maps a path byte length to its 64-bit length bitmask bit (`1..=63`, bit 0 marks `>= 64`).
///
/// # Arguments
///
/// - `usize` - Path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn path_len_bit(len: usize) -> u64 {
    1u64 << len.min(63)
}

/// Inserts or updates the [`HttpDigestReport`] attribute in `ctx` reusing the keep-alive map key slot
/// and skipping `Arc::clone` via `Arc::ptr_eq` when the exact singleton is already stored.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&'static ArcAnySendSync` - Reference to a pre-cached shared report singleton.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_report_attr_reusing_slot(ctx: &mut Context, report: &'static ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut ArcAnySendSync> = None;
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == ATTR_MAP_KEY_REPORT {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        attrs.get_mut(ATTR_MAP_KEY_REPORT)
    };
    if let Some(slot) = existing {
        if Arc::ptr_eq(slot, report) {
            return;
        }
        *slot = Arc::clone(report);
    } else {
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_MAP_KEY_REPORT.to_owned(), Arc::clone(report));
    }
}

/// Returns a reference to the pre-cached `Arc` handle for the default skipped [`HttpDigestReport`].
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Shared report attribute singleton.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cached_report_skipped() -> &'static ArcAnySendSync {
    REPORT_ARC_SKIPPED.get_or_init(|| Arc::new(HttpDigestReport::default()))
}

/// Returns a reference to the pre-cached `Arc` handle for a missing-digest [`HttpDigestReport`].
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Shared report attribute singleton.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cached_report_missing() -> &'static ArcAnySendSync {
    REPORT_ARC_MISSING.get_or_init(|| {
        Arc::new(HttpDigestReport {
            status: DigestVerifyStatus::Missing,
            algorithm: None,
            header_kind: None,
        })
    })
}

/// Returns a reference to the pre-cached `Arc` handle for a verified [`HttpDigestReport`].
///
/// # Arguments
///
/// - `DigestAlgorithm` - Verified digest algorithm.
/// - `DigestFieldKind` - Concrete verified header (`ContentDigest` or `ReprDigest`).
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Shared report attribute singleton.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cached_report_verified(
    alg: DigestAlgorithm,
    header_kind: DigestFieldKind,
) -> &'static ArcAnySendSync {
    let slot: &'static OnceLock<ArcAnySendSync> = match (alg, header_kind) {
        (DigestAlgorithm::Sha256, DigestFieldKind::ReprDigest) => &REPORT_ARC_VERIFIED_256_RD,
        (DigestAlgorithm::Sha512, DigestFieldKind::ReprDigest) => &REPORT_ARC_VERIFIED_512_RD,
        (DigestAlgorithm::Sha512, _) => &REPORT_ARC_VERIFIED_512_CD,
        (DigestAlgorithm::Sha256, _) => &REPORT_ARC_VERIFIED_256_CD,
    };
    slot.get_or_init(|| {
        Arc::new(HttpDigestReport {
            status: DigestVerifyStatus::Verified,
            algorithm: Some(alg),
            header_kind: Some(header_kind),
        })
    })
}

/// Returns a reference to the pre-cached `Arc` handle for a failed [`HttpDigestReport`].
///
/// # Arguments
///
/// - `DigestFieldKind` - Concrete header that failed verification (`ContentDigest` or `ReprDigest`).
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Shared report attribute singleton.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cached_report_failed(header_kind: DigestFieldKind) -> &'static ArcAnySendSync {
    let slot: &'static OnceLock<ArcAnySendSync> = match header_kind {
        DigestFieldKind::ReprDigest => &REPORT_ARC_FAILED_RD,
        _ => &REPORT_ARC_FAILED_CD,
    };
    slot.get_or_init(|| {
        Arc::new(HttpDigestReport {
            status: DigestVerifyStatus::Failed,
            algorithm: None,
            header_kind: Some(header_kind),
        })
    })
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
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
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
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

/// Compares two byte slices in constant time with respect to their contents using branchless SIMD accumulation.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and every byte match identically.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    let len: usize = left.len();
    if len != right.len() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let lptr: *const u8 = left.as_ptr();
            let rptr: *const u8 = right.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
            unsafe {
                let mut acc: uint8x16_t = vdupq_n_u8(0);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let a: uint8x16_t = vld1q_u8(lptr.add(idx));
                    let b: uint8x16_t = vld1q_u8(rptr.add(idx));
                    acc = vorrq_u8(acc, veorq_u8(a, b));
                    idx += 16;
                }
                let tail_off: usize = len - 16;
                let a: uint8x16_t = vld1q_u8(lptr.add(tail_off));
                let b: uint8x16_t = vld1q_u8(rptr.add(tail_off));
                acc = vorrq_u8(acc, veorq_u8(a, b));
                return vmaxvq_u8(acc) == 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let lptr: *const u8 = left.as_ptr();
            let rptr: *const u8 = right.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let mut acc: __m128i = _mm_set1_epi8(0);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let a: __m128i = _mm_loadu_si128(lptr.add(idx).cast::<__m128i>());
                    let b: __m128i = _mm_loadu_si128(rptr.add(idx).cast::<__m128i>());
                    acc = _mm_or_si128(acc, _mm_xor_si128(a, b));
                    idx += 16;
                }
                let tail_off: usize = len - 16;
                let a: __m128i = _mm_loadu_si128(lptr.add(tail_off).cast::<__m128i>());
                let b: __m128i = _mm_loadu_si128(rptr.add(tail_off).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(a, b));
                let eq_zero: __m128i = _mm_cmpeq_epi8(acc, _mm_set1_epi8(0));
                return _mm_movemask_epi8(eq_zero) == 0xFFFF;
            }
        }
    }
    let mut diff: u8 = 0;
    let mut idx: usize = 0;
    while idx < len {
        diff |= left[idx] ^ right[idx];
        idx += 1;
    }
    diff == 0
}

/// Encodes `blocks` consecutive 12-byte groups from `src_ptr` into `blocks * 16` Base64 ASCII bytes at `dst_ptr`.
///
/// # Safety
///
/// - `src_ptr` must be valid for `blocks * 12 + 4` bytes of unaligned reads.
/// - `dst_ptr` must be valid for `blocks * 16` bytes of unaligned writes.
///
/// # Arguments
///
/// - `*const u8` - Source raw digest pointer.
/// - `*mut u8` - Destination ASCII Base64 pointer.
/// - `usize` - Number of 12-to-16 byte SIMD blocks to encode.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn base64_encode_blocks_simd(src_ptr: *const u8, dst_ptr: *mut u8, blocks: usize) {
    let mut in_idx: usize = 0;
    let mut out_idx: usize = 0;
    unsafe {
        #[cfg(target_arch = "aarch64")]
        {
            let shuf: uint8x16_t = vld1q_u8(DIGEST_B64_SHUFFLE_NEON.as_ptr());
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
            let mut b: usize = 0;
            while b < blocks {
                let raw: uint8x16_t = vld1q_u8(src_ptr.add(in_idx));
                let w: uint32x4_t = vreinterpretq_u32_u8(vqtbl1q_u8(raw, shuf));
                let va: uint32x4_t = vandq_u32(vshrq_n_u32::<10>(w), mask_a);
                let vb: uint32x4_t = vandq_u32(vshlq_n_u32::<4>(w), mask_b);
                let vc: uint32x4_t = vandq_u32(vshrq_n_u32::<6>(w), mask_c);
                let vd: uint32x4_t = vandq_u32(vshlq_n_u32::<8>(w), mask_d);
                let indices: uint8x16_t =
                    vreinterpretq_u8_u32(vorrq_u32(vorrq_u32(va, vb), vorrq_u32(vc, vd)));
                vst1q_u8(dst_ptr.add(out_idx), vqtbl4q_u8(tbl, indices));
                in_idx += 12;
                out_idx += 16;
                b += 1;
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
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
            let mut b: usize = 0;
            while b < blocks {
                let p: *const u8 = src_ptr.add(in_idx);
                let w0: i32 = read_unaligned(p.cast::<i32>());
                let w1: i32 = read_unaligned(p.add(3).cast::<i32>());
                let w2: i32 = read_unaligned(p.add(6).cast::<i32>());
                let w3: i32 = read_unaligned(p.add(9).cast::<i32>());
                let v: __m128i = _mm_set_epi32(w3, w2, w1, w0);
                let va: __m128i = _mm_and_si128(_mm_srli_epi32::<2>(v), m_a);
                let vb: __m128i = _mm_or_si128(
                    _mm_slli_epi32::<12>(_mm_and_si128(v, m_b0)),
                    _mm_srli_epi32::<4>(_mm_and_si128(v, m_b1)),
                );
                let vc: __m128i = _mm_or_si128(
                    _mm_slli_epi32::<10>(_mm_and_si128(v, m_c0)),
                    _mm_srli_epi32::<6>(_mm_and_si128(v, m_c1)),
                );
                let vd: __m128i = _mm_slli_epi32::<8>(_mm_and_si128(v, m_d));
                let idx: __m128i = _mm_or_si128(_mm_or_si128(va, vb), _mm_or_si128(vc, vd));
                let mut ascii: __m128i = _mm_add_epi8(idx, off_base);
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v25), off_lo));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpgt_epi8(idx, v51), off_dig));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v62), off_plus));
                ascii = _mm_add_epi8(ascii, _mm_and_si128(_mm_cmpeq_epi8(idx, v63), off_slash));
                _mm_storeu_si128(dst_ptr.add(out_idx).cast::<__m128i>(), ascii);
                in_idx += 12;
                out_idx += 16;
                b += 1;
            }
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let total_in: usize = blocks * 12;
            while in_idx < total_in {
                let b0: usize = usize::from(*src_ptr.add(in_idx));
                let b1: usize = usize::from(*src_ptr.add(in_idx + 1));
                let b2: usize = usize::from(*src_ptr.add(in_idx + 2));
                *dst_ptr.add(out_idx) = BASE64_ALPHABET[b0 >> 2];
                *dst_ptr.add(out_idx + 1) = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
                *dst_ptr.add(out_idx + 2) = BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
                *dst_ptr.add(out_idx + 3) = BASE64_ALPHABET[b2 & 0x3f];
                in_idx += 3;
                out_idx += 4;
            }
        }
    }
}

/// Encodes a 32-byte SHA-256 digest slice into a 44-byte padded standard Base64 stack buffer using SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw 32-byte SHA-256 digest slice.
/// - `&'a mut [MaybeUninit<u8>; SHA256_B64_LEN]` - Uninitialized 44-byte stack destination.
///
/// # Returns
///
/// - `&'a str` - Borrowed 44-byte ASCII Base64 string slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_encode_32_into<'a>(
    input: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA256_B64_LEN],
) -> &'a str {
    let dst_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `input` is a 32-byte SHA-256 digest (`2 * 12 + 4 = 28 <= 32`) and `dst` holds 44 bytes.
    unsafe {
        base64_encode_blocks_simd(input.as_ptr(), dst_ptr, 2);
        let mut in_idx: usize = 24;
        let mut out_idx: usize = 32;
        while in_idx < 30 {
            let b0: usize = usize::from(input[in_idx]);
            let b1: usize = usize::from(input[in_idx + 1]);
            let b2: usize = usize::from(input[in_idx + 2]);
            *dst_ptr.add(out_idx) = BASE64_ALPHABET[b0 >> 2];
            *dst_ptr.add(out_idx + 1) = BASE64_ALPHABET[((b0 & 0x03) << 4) | (b1 >> 4)];
            *dst_ptr.add(out_idx + 2) = BASE64_ALPHABET[((b1 & 0x0f) << 2) | (b2 >> 6)];
            *dst_ptr.add(out_idx + 3) = BASE64_ALPHABET[b2 & 0x3f];
            in_idx += 3;
            out_idx += 4;
        }
        let b30: usize = usize::from(input[30]);
        let b31: usize = usize::from(input[31]);
        *dst_ptr.add(40) = BASE64_ALPHABET[b30 >> 2];
        *dst_ptr.add(41) = BASE64_ALPHABET[((b30 & 0x03) << 4) | (b31 >> 4)];
        *dst_ptr.add(42) = BASE64_ALPHABET[(b31 & 0x0f) << 2];
        *dst_ptr.add(43) = BYTE_BASE64_PAD;
        let bytes: &[u8] = slice::from_raw_parts(dst_ptr.cast_const(), SHA256_B64_LEN);
        from_utf8_unchecked(bytes)
    }
}

/// Encodes a 64-byte SHA-512 digest slice into an 88-byte padded standard Base64 stack buffer using SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw 64-byte SHA-512 digest slice.
/// - `&'a mut [MaybeUninit<u8>; SHA512_B64_LEN]` - Uninitialized 88-byte stack destination.
///
/// # Returns
///
/// - `&'a str` - Borrowed 88-byte ASCII Base64 string slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_encode_64_into<'a>(
    input: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA512_B64_LEN],
) -> &'a str {
    let dst_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `input` is a 64-byte SHA-512 digest (`5 * 12 + 4 = 64 <= 64`) and `dst` holds 88 bytes.
    unsafe {
        base64_encode_blocks_simd(input.as_ptr(), dst_ptr, 5);
        let b60: usize = usize::from(input[60]);
        let b61: usize = usize::from(input[61]);
        let b62: usize = usize::from(input[62]);
        *dst_ptr.add(80) = BASE64_ALPHABET[b60 >> 2];
        *dst_ptr.add(81) = BASE64_ALPHABET[((b60 & 0x03) << 4) | (b61 >> 4)];
        *dst_ptr.add(82) = BASE64_ALPHABET[((b61 & 0x0f) << 2) | (b62 >> 6)];
        *dst_ptr.add(83) = BASE64_ALPHABET[b62 & 0x3f];
        let b63: usize = usize::from(input[63]);
        *dst_ptr.add(84) = BASE64_ALPHABET[b63 >> 2];
        *dst_ptr.add(85) = BASE64_ALPHABET[(b63 & 0x03) << 4];
        *dst_ptr.add(86) = BYTE_BASE64_PAD;
        *dst_ptr.add(87) = BYTE_BASE64_PAD;
        let bytes: &[u8] = slice::from_raw_parts(dst_ptr.cast_const(), SHA512_B64_LEN);
        from_utf8_unchecked(bytes)
    }
}

/// Executes 16 ARMv8 `sha2` compression rounds and schedules the next 16 message words.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Working state vector `(a, b, c, d)`.
/// - `&mut uint32x4_t` - Working state vector `(e, f, g, h)`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule vectors `(m0, m1, m2, m3)`.
/// - `*const u32` - Pointer to the 16 round constants for this group.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn sha256_aarch64_rounds_16(
    abcd: &mut uint32x4_t,
    efgh: &mut uint32x4_t,
    msg: &mut [uint32x4_t; 4],
    k: *const u32,
) {
    unsafe {
        let t0: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k));
        let prev0: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t0);
        *efgh = vsha256h2q_u32(*efgh, prev0, t0);
        msg[0] = vsha256su1q_u32(vsha256su0q_u32(msg[0], msg[1]), msg[2], msg[3]);
        let t1: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(4)));
        let prev1: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t1);
        *efgh = vsha256h2q_u32(*efgh, prev1, t1);
        msg[1] = vsha256su1q_u32(vsha256su0q_u32(msg[1], msg[2]), msg[3], msg[0]);
        let t2: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(8)));
        let prev2: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t2);
        *efgh = vsha256h2q_u32(*efgh, prev2, t2);
        msg[2] = vsha256su1q_u32(vsha256su0q_u32(msg[2], msg[3]), msg[0], msg[1]);
        let t3: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(12)));
        let prev3: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t3);
        *efgh = vsha256h2q_u32(*efgh, prev3, t3);
        msg[3] = vsha256su1q_u32(vsha256su0q_u32(msg[3], msg[0]), msg[1], msg[2]);
    }
}

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into register-resident NEON state `(abcd, efgh)` using ARMv8 `sha2` instructions.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running SHA-256 state words `a..=d`.
/// - `&mut uint32x4_t` - Running SHA-256 state words `e..=h`.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline(always)]
fn sha256_compress_regs_aarch64(abcd: &mut uint32x4_t, efgh: &mut uint32x4_t, block: &[u8; 64]) {
    // SAFETY: ARMv8 `sha2` is gated by `cfg(target_feature = "sha2")` and `block` is 64 bytes.
    unsafe {
        let abcd0: uint32x4_t = *abcd;
        let efgh0: uint32x4_t = *efgh;
        let ptr: *const u8 = block.as_ptr();
        let mut msg: [uint32x4_t; 4] = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48)))),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(abcd, efgh, &mut msg, k);
        sha256_aarch64_rounds_16(abcd, efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(abcd, efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t12);
        *efgh = vsha256h2q_u32(*efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t13);
        *efgh = vsha256h2q_u32(*efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t14);
        *efgh = vsha256h2q_u32(*efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = *abcd;
        *abcd = vsha256hq_u32(*abcd, *efgh, t15);
        *efgh = vsha256h2q_u32(*efgh, prev15, t15);
        *abcd = vaddq_u32(*abcd, abcd0);
        *efgh = vaddq_u32(*efgh, efgh0);
    }
}

/// Computes the 32-byte FIPS 180-4 SHA-256 digest of `body` directly via register-resident ARMv8 `sha2` hardware instructions.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
///
/// # Returns
///
/// - `[u8; 32]` - 256-bit SHA-256 digest.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn sha256_hash_aarch64(body: &[u8]) -> [u8; 32] {
    let bit_len: u64 = (body.len() as u64).wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = body.as_chunks::<64>();
    // SAFETY: `SHA256_INIT` has 8 `u32` words; ARMv8 `sha2` is gated by `target_feature`.
    let (mut abcd, mut efgh): (uint32x4_t, uint32x4_t) = unsafe {
        (
            vld1q_u32(SHA256_INIT.as_ptr()),
            vld1q_u32(SHA256_INIT.as_ptr().add(4)),
        )
    };
    for block in blocks {
        sha256_compress_regs_aarch64(&mut abcd, &mut efgh, block);
    }
    let rem: usize = rem_slice.len();
    let mut tail0: [u8; 64] = [0u8; 64];
    tail0[..rem].copy_from_slice(rem_slice);
    tail0[rem] = 0x80;
    if rem < 56 {
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &tail0);
    } else {
        sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &tail0);
        let mut tail1: [u8; 64] = [0u8; 64];
        tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_regs_aarch64(&mut abcd, &mut efgh, &tail1);
    }
    let mut state: [u32; 8] = [0u32; 8];
    // SAFETY: `state` holds 8 `u32` words and `out` receives 32 initialized big-endian bytes.
    unsafe {
        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
        let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
        let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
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

/// Computes SHA-256 over `body` and encodes its Base64 representation directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut [MaybeUninit<u8>; SHA256_B64_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&'a str` - 44-byte padded standard Base64 SHA-256 digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_sha256_b64_into<'a>(
    body: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA256_B64_LEN],
) -> &'a str {
    if body.is_empty() {
        return EMPTY_SHA256_B64;
    }
    #[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
    {
        let raw: [u8; 32] = sha256_hash_aarch64(body);
        base64_encode_32_into(&raw, dst)
    }
    #[cfg(not(all(target_arch = "aarch64", target_feature = "sha2")))]
    {
        let computed: Digest = digest(&SHA256, body);
        base64_encode_32_into(computed.as_ref(), dst)
    }
}

/// Computes SHA-512 over `body` and encodes its Base64 representation directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut [MaybeUninit<u8>; SHA512_B64_LEN]` - Stack output buffer.
///
/// # Returns
///
/// - `&'a str` - 88-byte padded standard Base64 SHA-512 digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_sha512_b64_into<'a>(
    body: &[u8],
    dst: &'a mut [MaybeUninit<u8>; SHA512_B64_LEN],
) -> &'a str {
    if body.is_empty() {
        return EMPTY_SHA512_B64;
    }
    let computed: Digest = digest(&SHA512, body);
    base64_encode_64_into(computed.as_ref(), dst)
}

/// Formats precomputed Base64 SHA-256 and/or SHA-512 slices into a 160-byte stack buffer without allocating.
///
/// # Arguments
///
/// - `Option<&str>` - Optional 44-byte Base64 SHA-256 slice.
/// - `Option<&str>` - Optional 88-byte Base64 SHA-512 slice.
/// - `&'a mut [MaybeUninit<u8>; DIGEST_HEADER_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Borrowed RFC 9530 dictionary header value backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_precomputed_digest_stack<'a>(
    sha256_b64: Option<&str>,
    sha512_b64: Option<&str>,
    dst: &'a mut [MaybeUninit<u8>; DIGEST_HEADER_STACK_CAP],
) -> &'a str {
    let ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    let mut off: usize = 0;
    // SAFETY: Maximum total bytes is `9+44+1 + 2 + 9+88+1 = 154 <= DIGEST_HEADER_STACK_CAP (160)`.
    unsafe {
        if let Some(b64) = sha256_b64 {
            copy_nonoverlapping(
                MEMBER_SHA256_PREFIX.as_ptr(),
                ptr.add(off),
                MEMBER_SHA256_PREFIX.len(),
            );
            off += MEMBER_SHA256_PREFIX.len();
            copy_nonoverlapping(b64.as_ptr(), ptr.add(off), b64.len());
            off += b64.len();
            ptr.add(off).write(BYTE_COLON);
            off += 1;
        }
        if let Some(b64) = sha512_b64 {
            if sha256_b64.is_some() {
                copy_nonoverlapping(
                    MEMBER_SEPARATOR.as_ptr(),
                    ptr.add(off),
                    MEMBER_SEPARATOR.len(),
                );
                off += MEMBER_SEPARATOR.len();
            }
            copy_nonoverlapping(
                MEMBER_SHA512_PREFIX.as_ptr(),
                ptr.add(off),
                MEMBER_SHA512_PREFIX.len(),
            );
            off += MEMBER_SHA512_PREFIX.len();
            copy_nonoverlapping(b64.as_ptr(), ptr.add(off), b64.len());
            off += b64.len();
            ptr.add(off).write(BYTE_COLON);
            off += 1;
        }
        from_utf8_unchecked(slice::from_raw_parts(ptr.cast_const(), off))
    }
}

/// Formats an RFC 9530 `Content-Digest` / `Repr-Digest` dictionary value for `body`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to digest.
/// - `bool` - Whether to include a `sha-256` member.
/// - `bool` - Whether to include a `sha-512` member.
///
/// # Returns
///
/// - `String` - Formatted RFC 8941 byte-sequence dictionary header value.
pub(crate) fn format_digest_header(
    body: &[u8],
    include_sha256: bool,
    include_sha512: bool,
) -> String {
    let mut b256: [MaybeUninit<u8>; SHA256_B64_LEN] =
        [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
    let mut b512: [MaybeUninit<u8>; SHA512_B64_LEN] =
        [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
    let s256: Option<&str> = if include_sha256 {
        Some(compute_sha256_b64_into(body, &mut b256))
    } else {
        None
    };
    let s512: Option<&str> = if include_sha512 {
        Some(compute_sha512_b64_into(body, &mut b512))
    } else {
        None
    };
    let mut stack: [MaybeUninit<u8>; DIGEST_HEADER_STACK_CAP] =
        [const { MaybeUninit::uninit() }; DIGEST_HEADER_STACK_CAP];
    format_precomputed_digest_stack(s256, s512, &mut stack).to_owned()
}

/// Validates whether `key` conforms to RFC 8941 Section 3.1.2 dictionary key grammar.
///
/// # Arguments
///
/// - `&str` - Candidate dictionary key token.
///
/// # Returns
///
/// - `bool` - `true` when `key` is a syntactically valid RFC 8941 key.
#[inline]
pub(crate) fn is_valid_sf_key(key: &str) -> bool {
    let bytes: &[u8] = key.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let first: u8 = bytes[0];
    if !(first.is_ascii_lowercase() || first == BYTE_SF_KEY_STAR) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b: &u8| SF_KEY_CHAR_LUT[usize::from(*b)])
}

/// Validates whether every byte in `bytes` is an ASCII standard Base64 character using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Base64 byte slice.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes lie in `[A-Za-z0-9+/=]`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_base64_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load lies within `0..len`.
            unsafe {
                let va_hi: uint8x16_t = vdupq_n_u8(BYTE_UPPER_A);
                let vz_hi: uint8x16_t = vdupq_n_u8(BYTE_UPPER_Z);
                let va_lo: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
                let vz_lo: uint8x16_t = vdupq_n_u8(BYTE_LOWER_Z);
                let v0: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_0);
                let v9: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_9);
                let vplus: uint8x16_t = vdupq_n_u8(BYTE_PLUS);
                let vslash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
                let veq: uint8x16_t = vdupq_n_u8(BYTE_BASE64_PAD);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(c, va_hi), vcleq_u8(c, vz_hi));
                    let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(c, va_lo), vcleq_u8(c, vz_lo));
                    let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(c, v0), vcleq_u8(c, v9));
                    let is_sym: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(c, vplus), vceqq_u8(c, vslash)),
                        vceqq_u8(c, veq),
                    );
                    let ok: uint8x16_t =
                        vorrq_u8(vorrq_u8(is_upper, is_lower), vorrq_u8(is_digit, is_sym));
                    if vminvq_u8(ok) == 0 {
                        return false;
                    }
                    idx += 16;
                }
                let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(c, va_hi), vcleq_u8(c, vz_hi));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(c, va_lo), vcleq_u8(c, vz_lo));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(c, v0), vcleq_u8(c, v9));
                let is_sym: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(c, vplus), vceqq_u8(c, vslash)),
                    vceqq_u8(c, veq),
                );
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_upper, is_lower), vorrq_u8(is_digit, is_sym));
                return vminvq_u8(ok) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let va_hi_m1: __m128i = _mm_set1_epi8((BYTE_UPPER_A - 1) as i8);
                let vz_hi_p1: __m128i = _mm_set1_epi8((BYTE_UPPER_Z + 1) as i8);
                let va_lo_m1: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
                let vz_lo_p1: __m128i = _mm_set1_epi8((BYTE_LOWER_Z + 1) as i8);
                let v0_m1: __m128i = _mm_set1_epi8((BYTE_DIGIT_0 - 1) as i8);
                let v9_p1: __m128i = _mm_set1_epi8((BYTE_DIGIT_9 + 1) as i8);
                let vplus: __m128i = _mm_set1_epi8(BYTE_PLUS as i8);
                let vslash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
                let veq: __m128i = _mm_set1_epi8(BYTE_BASE64_PAD as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let is_upper: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, va_hi_m1), _mm_cmplt_epi8(c, vz_hi_p1));
                    let is_lower: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, va_lo_m1), _mm_cmplt_epi8(c, vz_lo_p1));
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, v0_m1), _mm_cmplt_epi8(c, v9_p1));
                    let is_sym: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(c, vplus), _mm_cmpeq_epi8(c, vslash)),
                        _mm_cmpeq_epi8(c, veq),
                    );
                    let ok: __m128i = _mm_or_si128(
                        _mm_or_si128(is_upper, is_lower),
                        _mm_or_si128(is_digit, is_sym),
                    );
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        return false;
                    }
                    idx += 16;
                }
                let c: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(c, va_hi_m1), _mm_cmplt_epi8(c, vz_hi_p1));
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(c, va_lo_m1), _mm_cmplt_epi8(c, vz_lo_p1));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(c, v0_m1), _mm_cmplt_epi8(c, v9_p1));
                let is_sym: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(c, vplus), _mm_cmpeq_epi8(c, vslash)),
                    _mm_cmpeq_epi8(c, veq),
                );
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_upper, is_lower),
                    _mm_or_si128(is_digit, is_sym),
                );
                return _mm_movemask_epi8(ok) == 0xFFFF;
            }
        }
    }
    bytes.iter().all(|b: &u8| BASE64_CHAR_LUT[usize::from(*b)])
}

/// Parses one RFC 9530 dictionary member into an optional `(DigestAlgorithm, &str)` without heap allocation.
///
/// # Arguments
///
/// - `&str` - Single comma-delimited dictionary member slice.
///
/// # Returns
///
/// - `HttpDigestResult<Option<(DigestAlgorithm, &str)>>` - Supported `(algorithm, base64)` pair, `None` for unknown valid keys, or error.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_digest_member_borrowed(
    raw_member: &str,
) -> HttpDigestResult<Option<(DigestAlgorithm, &str)>> {
    let member: &str = raw_member.trim();
    let member_bytes: &[u8] = member.as_bytes();
    let key_val: &str = match find_byte_simd(member_bytes, BYTE_SEMICOLON) {
        Some(pos) => &member[..pos],
        None => member,
    };
    let Some(eq_pos) = find_byte_simd(key_val.as_bytes(), BYTE_EQUALS) else {
        return Err(HttpDigestError::MalformedDigest);
    };
    let key: &str = key_val[..eq_pos].trim();
    if !is_valid_sf_key(key) {
        return Err(HttpDigestError::MalformedDigest);
    }
    let val: &str = key_val[eq_pos + 1..].trim();
    let Some(inner_b64) = val
        .strip_prefix(':')
        .and_then(|s: &str| s.strip_suffix(':'))
    else {
        return Err(HttpDigestError::MalformedDigest);
    };
    if !is_valid_base64_bytes(inner_b64.as_bytes()) {
        return Err(HttpDigestError::MalformedDigest);
    }
    if let Some(alg) = DigestAlgorithm::from_token(key) {
        if inner_b64.len() != alg.base64_len() {
            return Err(HttpDigestError::MalformedDigest);
        }
        return Ok(Some((alg, inner_b64)));
    }
    Ok(None)
}

/// Verifies an RFC 9530 digest dictionary against `body` with zero heap allocations and cached hashing.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Digest` or `Repr-Digest` header value.
/// - `&[u8]` - Payload bytes to verify against.
///
/// # Returns
///
/// - `HttpDigestResult<DigestAlgorithm>` - First verified algorithm or error on syntax/digest mismatch.
pub(crate) fn verify_digest_header_zero_alloc(
    header_value: &str,
    body: &[u8],
) -> HttpDigestResult<DigestAlgorithm> {
    let trimmed_all: &str = header_value.trim();
    let trimmed_bytes: &[u8] = trimmed_all.as_bytes();
    if trimmed_bytes.is_empty() {
        return Err(HttpDigestError::MalformedDigest);
    }
    if trimmed_bytes.len() == CANONICAL_SHA256_MEMBER_LEN
        && trimmed_bytes[CANONICAL_SHA256_MEMBER_LEN - 1] == BYTE_COLON
        && trimmed_bytes.starts_with(MEMBER_SHA256_PREFIX.as_bytes())
    {
        let expected_b64: &[u8] =
            &trimmed_bytes[MEMBER_SHA256_PREFIX.len()..CANONICAL_SHA256_MEMBER_LEN - 1];
        if body.len() > LARGE_BODY_PRECHECK_THRESHOLD && !is_valid_base64_bytes(expected_b64) {
            return Err(HttpDigestError::MalformedDigest);
        }
        let mut sha256_buf: [MaybeUninit<u8>; SHA256_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
        let actual: &str = compute_sha256_b64_into(body, &mut sha256_buf);
        if constant_time_eq(actual.as_bytes(), expected_b64) {
            return Ok(DigestAlgorithm::Sha256);
        }
        return Err(HttpDigestError::MalformedDigest);
    }
    if trimmed_bytes.len() == CANONICAL_SHA512_MEMBER_LEN
        && trimmed_bytes[CANONICAL_SHA512_MEMBER_LEN - 1] == BYTE_COLON
        && trimmed_bytes.starts_with(MEMBER_SHA512_PREFIX.as_bytes())
    {
        let expected_b64: &[u8] =
            &trimmed_bytes[MEMBER_SHA512_PREFIX.len()..CANONICAL_SHA512_MEMBER_LEN - 1];
        if body.len() > LARGE_BODY_PRECHECK_THRESHOLD && !is_valid_base64_bytes(expected_b64) {
            return Err(HttpDigestError::MalformedDigest);
        }
        let mut sha512_buf: [MaybeUninit<u8>; SHA512_B64_LEN] =
            [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
        let actual: &str = compute_sha512_b64_into(body, &mut sha512_buf);
        if constant_time_eq(actual.as_bytes(), expected_b64) {
            return Ok(DigestAlgorithm::Sha512);
        }
        return Err(HttpDigestError::MalformedDigest);
    }
    let mut sha256_buf: [MaybeUninit<u8>; SHA256_B64_LEN] =
        [const { MaybeUninit::uninit() }; SHA256_B64_LEN];
    let mut sha512_buf: [MaybeUninit<u8>; SHA512_B64_LEN] =
        [const { MaybeUninit::uninit() }; SHA512_B64_LEN];
    let mut has_sha256: bool = false;
    let mut has_sha512: bool = false;
    let mut verified_alg: Option<DigestAlgorithm> = None;
    let mut member_count: usize = 0;
    let mut rest: &str = trimmed_all;
    loop {
        member_count += 1;
        if member_count > MAX_DICTIONARY_MEMBERS {
            return Err(HttpDigestError::MalformedDigest);
        }
        let (raw_member, next_rest): (&str, Option<&str>) =
            match find_byte_simd(rest.as_bytes(), BYTE_COMMA) {
                Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
                None => (rest, None),
            };
        if let Some((alg, expected_b64)) = parse_digest_member_borrowed(raw_member)? {
            let matched: bool = match alg {
                DigestAlgorithm::Sha256 => {
                    if !has_sha256 {
                        let _: &str = compute_sha256_b64_into(body, &mut sha256_buf);
                        has_sha256 = true;
                    }
                    // SAFETY: `sha256_buf` was initialized when `has_sha256` became `true`.
                    let actual: &[u8] = unsafe {
                        slice::from_raw_parts(sha256_buf.as_ptr().cast::<u8>(), SHA256_B64_LEN)
                    };
                    constant_time_eq(actual, expected_b64.as_bytes())
                }
                DigestAlgorithm::Sha512 => {
                    if !has_sha512 {
                        let _: &str = compute_sha512_b64_into(body, &mut sha512_buf);
                        has_sha512 = true;
                    }
                    // SAFETY: `sha512_buf` was initialized when `has_sha512` became `true`.
                    let actual: &[u8] = unsafe {
                        slice::from_raw_parts(sha512_buf.as_ptr().cast::<u8>(), SHA512_B64_LEN)
                    };
                    constant_time_eq(actual, expected_b64.as_bytes())
                }
            };
            if !matched {
                return Err(HttpDigestError::MalformedDigest);
            }
            if verified_alg.is_none() {
                verified_alg = Some(alg);
            }
        }
        match next_rest {
            Some(next) => rest = next,
            None => break,
        }
    }
    verified_alg.ok_or(HttpDigestError::MalformedDigest)
}

/// Parses an RFC 9530 `Content-Digest` or `Repr-Digest` structured dictionary header.
///
/// Unknown valid algorithm tokens are skipped cleanly while malformed RFC 8941 syntax
/// or wrong Base64 lengths for `sha-256`/`sha-512` return [`HttpDigestError::MalformedDigest`].
///
/// # Arguments
///
/// - `&str` - Raw `Content-Digest` or `Repr-Digest` header value.
///
/// # Returns
///
/// - `HttpDigestResult<Vec<DigestEntry>>` - Parsed supported digest entries or syntax error.
pub(crate) fn parse_digest_dictionary(header_value: &str) -> HttpDigestResult<Vec<DigestEntry>> {
    let trimmed_all: &str = header_value.trim();
    if trimmed_all.is_empty() {
        return Err(HttpDigestError::MalformedDigest);
    }
    let mut entries: Vec<DigestEntry> = Vec::new();
    let mut member_count: usize = 0;
    let mut rest: &str = trimmed_all;
    loop {
        member_count += 1;
        if member_count > MAX_DICTIONARY_MEMBERS {
            return Err(HttpDigestError::MalformedDigest);
        }
        let (raw_member, next_rest): (&str, Option<&str>) =
            match find_byte_simd(rest.as_bytes(), BYTE_COMMA) {
                Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
                None => (rest, None),
            };
        if let Some((alg, inner_b64)) = parse_digest_member_borrowed(raw_member)? {
            entries.push(DigestEntry {
                algorithm: alg,
                base64: inner_b64.to_owned(),
            });
        }
        match next_rest {
            Some(next) => rest = next,
            None => break,
        }
    }
    Ok(entries)
}

/// Parses an RFC 9530 `Want-Content-Digest` or `Want-Repr-Digest` preference header (`0..=10`) with SIMD scanning.
///
/// # Arguments
///
/// - `&str` - Raw `Want-Content-Digest` or `Want-Repr-Digest` header value.
///
/// # Returns
///
/// - `WantDigestPreferences` - Parsed algorithm weights for `sha-256` and `sha-512`.
pub(crate) fn parse_want_digest_header(header_value: &str) -> WantDigestPreferences {
    let mut prefs: WantDigestPreferences = WantDigestPreferences::default();
    let mut member_count: usize = 0;
    let mut rest: &str = header_value;
    loop {
        member_count += 1;
        if member_count > MAX_DICTIONARY_MEMBERS {
            break;
        }
        let (raw_member, next_rest): (&str, Option<&str>) =
            match find_byte_simd(rest.as_bytes(), BYTE_COMMA) {
                Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
                None => (rest, None),
            };
        let member: &str = raw_member.trim();
        let key_val: &str = match find_byte_simd(member.as_bytes(), BYTE_SEMICOLON) {
            Some(pos) => &member[..pos],
            None => member,
        };
        if let Some(eq_pos) = find_byte_simd(key_val.as_bytes(), BYTE_EQUALS) {
            let key: &str = key_val[..eq_pos].trim();
            if let Some(alg) = DigestAlgorithm::from_token(key) {
                let w_bytes: &[u8] = key_val[eq_pos + 1..].trim().as_bytes();
                let parsed_weight: Option<u8> = match w_bytes {
                    [d] if d.is_ascii_digit() => Some(*d - BYTE_DIGIT_0),
                    [b'1', b'0'] => Some(MAX_DIGEST_PREFERENCE),
                    _ => None,
                };
                if let Some(weight) = parsed_weight {
                    match alg {
                        DigestAlgorithm::Sha256 => prefs.sha256 = Some(weight),
                        DigestAlgorithm::Sha512 => prefs.sha512 = Some(weight),
                    }
                }
            }
        }
        match next_rest {
            Some(next) => rest = next,
            None => break,
        }
    }
    prefs
}

/// Inserts or replaces a response header value in place, reusing existing keep-alive key and string capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response headers map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Formatted header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_reusing_slot(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut hit: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == name {
                hit = Some(v);
                break;
            }
        }
        hit
    } else {
        headers.get_mut(name)
    };
    if let Some(queue) = existing {
        if let Some(slot) = queue.front_mut() {
            slot.clear();
            slot.push_str(value);
            queue.truncate(1);
        } else {
            queue.push_back(value.to_owned());
        }
        return;
    }
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), vals);
}

/// Merges a parsed [`WantDigestPreferences`] header into `acc` using RFC 8941 last-member-wins semantics.
///
/// # Arguments
///
/// - `&mut WantDigestPreferences` - Accumulated preference weights.
/// - `WantDigestPreferences` - Newly parsed header preference weights.
#[inline]
pub(crate) fn merge_want_preferences(acc: &mut WantDigestPreferences, next: WantDigestPreferences) {
    if next.sha256.is_some() {
        acc.sha256 = next.sha256;
    }
    if next.sha512.is_some() {
        acc.sha512 = next.sha512;
    }
}

/// Validates and normalizes a route prefix (requiring leading `/` and trimming trailing `/` except `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured route prefix.
///
/// # Returns
///
/// - `HttpDigestResult<String>` - Normalized segment-bounded route prefix.
pub(crate) fn normalize_route_prefix(raw: &str) -> HttpDigestResult<String> {
    if !raw.starts_with('/') {
        return Err(HttpDigestError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok("/".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Reports whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
/// - `&str` - Normalized prefix (either `"/"` or `"/a/b"` without trailing slash).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[inline]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        return rest.is_empty() || rest.starts_with('/');
    }
    false
}

/// Reports whether `method` is a state-mutating HTTP method (`POST`, `PUT`, `PATCH`, `DELETE`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `bool` - `true` for `POST`, `PUT`, `PATCH`, or `DELETE`.
#[inline(always)]
pub(crate) fn is_mutating_method(method: &Method) -> bool {
    matches!(
        method,
        Method::Post | Method::Put | Method::Patch | Method::Delete
    )
}
