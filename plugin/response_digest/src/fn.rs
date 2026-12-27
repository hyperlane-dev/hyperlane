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
/// - `usize` - Path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 1u64 }
}

/// Copies `src` into `dst` reusing existing `String` heap capacity whenever possible.
///
/// # Arguments
///
/// - `&mut String` - Destination `String` buffer.
/// - `&str` - Source string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_str_reusing(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Copies an optional `&str` into an `Option<String>` reusing existing `String` capacity when present.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string buffer.
/// - `Option<&str>` - Source optional string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_opt_str_reusing(dst: &mut Option<String>, src: Option<&str>) {
    match (dst, src) {
        (Some(buf), Some(val)) => assign_str_reusing(buf, val),
        (slot, Some(val)) => *slot = Some(val.to_owned()),
        (slot, None) => *slot = None,
    }
}

/// Borrows the [`ResponseDigestSummary`] attribute from `ctx` avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&'a ResponseDigestSummary>` - Borrowed summary reference if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref<'a>(ctx: &'a Context) -> Option<&'a ResponseDigestSummary> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &'a ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_MAP_KEY_SUMMARY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)?
    } else {
        attrs.get(ATTR_MAP_KEY_SUMMARY)?
    };
    slot.downcast_ref::<ResponseDigestSummary>()
}

/// Updates or inserts [`ResponseDigestSummary`] in `ctx` in place via a non-generic helper to avoid monomorphization bloat.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&mut dyn FnMut(&mut ResponseDigestSummary)` - Mutator callback invoked on the summary slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn with_summary_slot_mut_dyn(
    ctx: &mut Context,
    update: &mut dyn FnMut(&mut ResponseDigestSummary),
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_MAP_KEY_SUMMARY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_MAP_KEY_SUMMARY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ResponseDigestSummary>()
        {
            update(existing);
            return;
        }
        let mut fresh: ResponseDigestSummary = ResponseDigestSummary::default();
        update(&mut fresh);
        *slot = Arc::new(fresh);
        return;
    }
    let mut fresh: ResponseDigestSummary = ResponseDigestSummary::default();
    update(&mut fresh);
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(fresh));
}

/// Updates or inserts [`ResponseDigestSummary`] in `ctx` in place, reusing keep-alive `Arc` and `String` buffers.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `F` - Closure mutating the summary slot in place.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn with_summary_slot_mut<F>(ctx: &mut Context, mut update: F)
where
    F: FnMut(&mut ResponseDigestSummary),
{
    with_summary_slot_mut_dyn(ctx, &mut update);
}

/// Inserts or updates the [`ResponseDigestSummary`] attribute in `ctx` reusing the keep-alive key slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `ResponseDigestSummary` - Summary payload to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_summary_attr_reusing_slot(ctx: &mut Context, summary: ResponseDigestSummary) {
    with_summary_slot_mut(ctx, |slot: &mut ResponseDigestSummary| {
        *slot = summary.clone();
    });
}

/// Reads a cloned [`ResponseDigestSummary`] from `ctx` without allocating a temporary lookup key.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<ResponseDigestSummary>` - Cloned summary if previously stashed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_summary_attr(ctx: &Context) -> Option<ResponseDigestSummary> {
    find_summary_ref(ctx).cloned()
}

/// Finds the first offset of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte to locate.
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
        bytes.iter().position(|&b: &u8| b == needle)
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

/// Trims leading and trailing HTTP optional whitespace (SP and HTAB) from `bytes`.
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

/// Encodes `blocks` consecutive 12-byte digest groups into `blocks * 16` ASCII Base64 bytes via SIMD.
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

/// Encodes a 32-byte SHA-256 digest slice into a 44-byte padded Base64 stack buffer using SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw 32-byte SHA-256 digest slice.
/// - `&'a mut Sha256B64Stack` - Uninitialized 44-byte stack destination.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed 44-byte ASCII Base64 slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_encode_32_into<'a>(input: &[u8], dst: &'a mut Sha256B64Stack) -> &'a [u8] {
    let dst_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `input` is a 32-byte digest (`2 * 12 + 4 = 28 <= 32`) and `dst` holds 44 bytes.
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
        slice::from_raw_parts(dst_ptr.cast_const(), SHA256_B64_LEN)
    }
}

/// Encodes a 64-byte SHA-512 digest slice into an 88-byte padded Base64 stack buffer using SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw 64-byte SHA-512 digest slice.
/// - `&'a mut Sha512B64Stack` - Uninitialized 88-byte stack destination.
///
/// # Returns
///
/// - `&'a [u8]` - Borrowed 88-byte ASCII Base64 slice backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn base64_encode_64_into<'a>(input: &[u8], dst: &'a mut Sha512B64Stack) -> &'a [u8] {
    let dst_ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    // SAFETY: `input` is a 64-byte digest (`5 * 12 + 4 = 64 <= 64`) and `dst` holds 88 bytes.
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
        slice::from_raw_parts(dst_ptr.cast_const(), SHA512_B64_LEN)
    }
}

/// Runs 16 hardware SHA-256 rounds plus message-schedule expansion via ARMv8 `sha2` intrinsics.
///
/// # Arguments
///
/// - `&mut uint32x4_t` - Running state words `a..=d`.
/// - `&mut uint32x4_t` - Running state words `e..=h`.
/// - `&mut [uint32x4_t; 4]` - Rolling 16-word message schedule window.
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

/// Compresses one 64-byte FIPS 180-4 SHA-256 block into `state` using ARMv8 `sha2` instructions.
///
/// # Arguments
///
/// - `&mut [u32; 8]` - Running SHA-256 state words.
/// - `&[u8; 64]` - 512-bit input block.
#[cfg(all(target_arch = "aarch64", target_feature = "sha2"))]
#[inline]
fn sha256_compress_aarch64(state: &mut [u32; 8], block: &[u8; 64]) {
    unsafe {
        let abcd0: uint32x4_t = vld1q_u32(state.as_ptr());
        let efgh0: uint32x4_t = vld1q_u32(state.as_ptr().add(4));
        let mut abcd: uint32x4_t = abcd0;
        let mut efgh: uint32x4_t = efgh0;
        let ptr: *const u8 = block.as_ptr();
        let mut msg: [uint32x4_t; 4] = [
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(16)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(32)))),
            vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(ptr.add(48)))),
        ];
        let k: *const u32 = SHA256_K.as_ptr();
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k);
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(16));
        sha256_aarch64_rounds_16(&mut abcd, &mut efgh, &mut msg, k.add(32));
        let t12: uint32x4_t = vaddq_u32(msg[0], vld1q_u32(k.add(48)));
        let prev12: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t12);
        efgh = vsha256h2q_u32(efgh, prev12, t12);
        let t13: uint32x4_t = vaddq_u32(msg[1], vld1q_u32(k.add(52)));
        let prev13: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t13);
        efgh = vsha256h2q_u32(efgh, prev13, t13);
        let t14: uint32x4_t = vaddq_u32(msg[2], vld1q_u32(k.add(56)));
        let prev14: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t14);
        efgh = vsha256h2q_u32(efgh, prev14, t14);
        let t15: uint32x4_t = vaddq_u32(msg[3], vld1q_u32(k.add(60)));
        let prev15: uint32x4_t = abcd;
        abcd = vsha256hq_u32(abcd, efgh, t15);
        efgh = vsha256h2q_u32(efgh, prev15, t15);
        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

/// Computes the 32-byte FIPS 180-4 SHA-256 digest of `body` via ARMv8 `sha2` hardware instructions.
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
    let mut state: [u32; 8] = SHA256_INIT;
    let bit_len: u64 = (body.len() as u64).wrapping_mul(8);
    let (blocks, rem_slice): (&[[u8; 64]], &[u8]) = body.as_chunks::<64>();
    for block in blocks {
        sha256_compress_aarch64(&mut state, block);
    }
    let rem: usize = rem_slice.len();
    let mut tail0: [u8; 64] = [0u8; 64];
    tail0[..rem].copy_from_slice(rem_slice);
    tail0[rem] = 0x80;
    if rem < 56 {
        tail0[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_aarch64(&mut state, &tail0);
    } else {
        sha256_compress_aarch64(&mut state, &tail0);
        let mut tail1: [u8; 64] = [0u8; 64];
        tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
        sha256_compress_aarch64(&mut state, &tail1);
    }
    let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
    let ptr: *mut u8 = out.as_mut_ptr().cast::<u8>();
    // SAFETY: All 32 bytes are written via eight 4-byte big-endian state words.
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

/// Computes SHA-256 over `body` and encodes its Base64 bytes directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut Sha256B64Stack` - Uninitialized 44-byte stack destination.
///
/// # Returns
///
/// - `&'a [u8]` - 44-byte padded standard Base64 SHA-256 digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_sha256_b64_into<'a>(body: &[u8], dst: &'a mut Sha256B64Stack) -> &'a [u8] {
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

/// Computes SHA-512 over `body` and encodes its Base64 bytes directly into `dst`.
///
/// # Arguments
///
/// - `&[u8]` - Payload bytes to hash.
/// - `&'a mut Sha512B64Stack` - Uninitialized 88-byte stack destination.
///
/// # Returns
///
/// - `&'a [u8]` - 88-byte padded standard Base64 SHA-512 digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_sha512_b64_into<'a>(body: &[u8], dst: &'a mut Sha512B64Stack) -> &'a [u8] {
    let computed: Digest = digest(&SHA512, body);
    base64_encode_64_into(computed.as_ref(), dst)
}

/// Formats an RFC 9530 structured-field digest header value directly into `dst` without heap allocation.
///
/// # Arguments
///
/// - `Option<&[u8]>` - Optional 44-byte Base64 SHA-256 slice.
/// - `Option<&[u8]>` - Optional 88-byte Base64 SHA-512 slice.
/// - `&'a mut DigestHeaderStack` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a str` - Formatted ASCII structured-field dictionary string backed by `dst`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_digest_header_into<'a>(
    sha256_b64: Option<&[u8]>,
    sha512_b64: Option<&[u8]>,
    dst: &'a mut DigestHeaderStack,
) -> &'a str {
    let base: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    // SAFETY: Max output is `9 + 44 + 1 + 2 + 9 + 88 + 1 = 154 <= DIGEST_HEADER_STACK_CAP (192)`
    // and every written byte is valid ASCII.
    unsafe {
        if let Some(b64) = sha256_b64 {
            copy_nonoverlapping(PREFIX_SHA256.as_ptr(), base.add(pos), PREFIX_SHA256.len());
            pos += PREFIX_SHA256.len();
            copy_nonoverlapping(b64.as_ptr(), base.add(pos), b64.len());
            pos += b64.len();
            base.add(pos).write(BYTE_COLON);
            pos += 1;
        }
        if let Some(b64) = sha512_b64 {
            if pos > 0 {
                copy_nonoverlapping(
                    DIGEST_MEMBER_SEP.as_ptr(),
                    base.add(pos),
                    DIGEST_MEMBER_SEP.len(),
                );
                pos += DIGEST_MEMBER_SEP.len();
            }
            copy_nonoverlapping(PREFIX_SHA512.as_ptr(), base.add(pos), PREFIX_SHA512.len());
            pos += PREFIX_SHA512.len();
            copy_nonoverlapping(b64.as_ptr(), base.add(pos), b64.len());
            pos += b64.len();
            base.add(pos).write(BYTE_COLON);
            pos += 1;
        }
        let bytes: &[u8] = slice::from_raw_parts(base.cast_const(), pos);
        from_utf8_unchecked(bytes)
    }
}

/// Parses an RFC 9530 preference integer in `0..=10` from trimmed ASCII bytes.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed decimal weight bytes.
///
/// # Returns
///
/// - `Option<u8>` - Parsed weight in `0..=10`, or `None` if invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_want_weight(bytes: &[u8]) -> Option<u8> {
    if bytes.len() == 1 {
        let d: u8 = bytes[0];
        if d.is_ascii_digit() {
            return Some(d - b'0');
        }
        return None;
    }
    if bytes.len() == 2 && bytes[0] == b'1' && bytes[1] == b'0' {
        return Some(PREF_MAX_WEIGHT);
    }
    None
}

/// Parses one RFC 9530 `Want-Repr-Digest` or `Want-Content-Digest` header value into `pref`.
///
/// # Arguments
///
/// - `&str` - Raw structured-field dictionary header value.
/// - `&mut WantDigestPreference` - Destination preference updated with recognized algorithms.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_want_digest_into(raw: &str, pref: &mut WantDigestPreference) {
    let mut rest: &[u8] = raw.as_bytes();
    while !rest.is_empty() {
        let (member, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        rest = next;
        let trimmed: &[u8] = trim_ows(member);
        if trimmed.is_empty() {
            continue;
        }
        let Some(eq_pos) = find_byte_simd(trimmed, BYTE_EQUALS) else {
            continue;
        };
        let key: &[u8] = trim_ows(&trimmed[..eq_pos]);
        let after_eq: &[u8] = &trimmed[eq_pos + 1..];
        let val_part: &[u8] = match find_byte_simd(after_eq, BYTE_SEMICOLON) {
            Some(semi) => &after_eq[..semi],
            None => after_eq,
        };
        let weight_bytes: &[u8] = trim_ows(val_part);
        let Some(weight) = parse_want_weight(weight_bytes) else {
            continue;
        };
        if key == ALG_TOKEN_SHA256 {
            pref.set_sha256_weight(Some(weight));
        } else if key == ALG_TOKEN_SHA512 {
            pref.set_sha512_weight(Some(weight));
        }
    }
}

/// Parses all `Want-Repr-Digest` and `Want-Content-Digest` request header lines in one pass.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `(ParsedWantPair, bool)` - `((want_repr, want_content), saw_any_want_header)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_request_want_headers(headers: &RequestHeaders) -> (ParsedWantPair, bool) {
    let mut want_repr: WantDigestPreference = WantDigestPreference::default();
    let mut want_content: WantDigestPreference = WantDigestPreference::default();
    if headers.is_empty() {
        return ((want_repr, want_content), false);
    }
    let mut saw_any: bool = false;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (name, values) in headers.iter() {
            let ns: &str = name.as_str();
            match ns.len() {
                16 if ns == HEADER_WANT_REPR_DIGEST => {
                    for raw in values {
                        saw_any = true;
                        parse_want_digest_into(raw.as_str(), &mut want_repr);
                    }
                }
                19 if ns == HEADER_WANT_CONTENT_DIGEST => {
                    for raw in values {
                        saw_any = true;
                        parse_want_digest_into(raw.as_str(), &mut want_content);
                    }
                }
                _ => {}
            }
        }
        return ((want_repr, want_content), saw_any);
    }
    if let Some(values) = headers.get(HEADER_WANT_REPR_DIGEST) {
        for raw in values {
            saw_any = true;
            parse_want_digest_into(raw.as_str(), &mut want_repr);
        }
    }
    if let Some(values) = headers.get(HEADER_WANT_CONTENT_DIGEST) {
        for raw in values {
            saw_any = true;
            parse_want_digest_into(raw.as_str(), &mut want_content);
        }
    }
    ((want_repr, want_content), saw_any)
}

/// Resolves `(emit_sha256, emit_sha512)` for one header (`Repr-Digest` or `Content-Digest`).
///
/// # Arguments
///
/// - `&CompiledDigestPolicy` - Active compiled digest policy.
/// - `WantDigestPreference` - Parsed `Want-*` weights for this header kind.
/// - `bool` - Whether this header kind is enabled by default in the policy.
///
/// # Returns
///
/// - `AlgDecision` - `(emit_sha256, emit_sha512)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn resolve_algorithms(
    policy: &CompiledDigestPolicy,
    want: WantDigestPreference,
    default_enabled: bool,
) -> AlgDecision {
    let w256: Option<u8> = want.get_sha256_weight();
    let w512: Option<u8> = want.get_sha512_weight();
    if policy.honor_want_headers && (w256.is_some() || w512.is_some()) {
        let p256: u8 = w256.unwrap_or(0);
        let p512: u8 = w512.unwrap_or(0);
        if p256 == 0 && p512 == 0 {
            return (false, false);
        }
        if p256 > 0 && p512 > 0 {
            if policy.algorithm == ResponseDigestAlgorithm::Both {
                return (true, true);
            }
            if p512 > p256 {
                return (false, true);
            }
            if p256 > p512 {
                return (true, false);
            }
            return match policy.algorithm {
                ResponseDigestAlgorithm::Sha512 => (false, true),
                _ => (true, false),
            };
        }
        return (p256 > 0, p512 > 0);
    }
    if policy.negotiated_only || !default_enabled {
        return (false, false);
    }
    match policy.algorithm {
        ResponseDigestAlgorithm::Sha256 => (true, false),
        ResponseDigestAlgorithm::Sha512 => (false, true),
        ResponseDigestAlgorithm::Both => (true, true),
    }
}

/// Normalizes and validates a configured path pattern (`excluded_paths`, `excluded_prefixes`, or rule pattern).
///
/// # Arguments
///
/// - `&str` - Raw configured path pattern.
///
/// # Returns
///
/// - `Result<String, ResponseDigestError>` - Normalized path starting with `/` without trailing slash (except `"/"`).
pub(crate) fn normalize_path_pattern(raw: &str) -> Result<String, ResponseDigestError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed.starts_with(ROOT_PATH)
        || trimmed
            .bytes()
            .any(|b: u8| b < BYTE_SPACE || b == 0x7F || b == b'?' || b == b'#')
    {
        return Err(ResponseDigestError::InvalidPathRule(raw.to_owned()));
    }
    let normalized: &str = if trimmed.len() > 1 {
        trimmed.trim_end_matches('/')
    } else {
        trimmed
    };
    if normalized.is_empty() {
        return Ok(ROOT_PATH.to_owned());
    }
    Ok(normalized.to_owned())
}

/// Validates and normalizes a configured diagnostic rule name.
///
/// # Arguments
///
/// - `&str` - Raw rule label.
///
/// # Returns
///
/// - `Result<Arc<str>, ResponseDigestError>` - Validated header-safe rule label.
pub(crate) fn validate_rule_name(raw: &str) -> Result<Arc<str>, ResponseDigestError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_RULE_NAME_LEN {
        return Err(ResponseDigestError::InvalidRuleName(raw.to_owned()));
    }
    if trimmed.bytes().any(|b: u8| !(0x21..=0x7E).contains(&b)) {
        return Err(ResponseDigestError::InvalidRuleName(raw.to_owned()));
    }
    Ok(Arc::from(trimmed))
}

/// Validates and lowercases a `Content-Type` allowlist or exclusion entry.
///
/// # Arguments
///
/// - `&str` - Raw MIME media type or prefix (e.g. `application/json` or `text/`).
///
/// # Returns
///
/// - `Result<Arc<str>, ResponseDigestError>` - Normalized lowercase media-type entry.
pub(crate) fn normalize_content_type_entry(raw: &str) -> Result<Arc<str>, ResponseDigestError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed.contains('/')
        || trimmed
            .bytes()
            .any(|b: u8| !(0x21..=0x7E).contains(&b) || b == BYTE_SEMICOLON)
    {
        return Err(ResponseDigestError::InvalidContentType(raw.to_owned()));
    }
    Ok(Arc::from(trimmed.to_ascii_lowercase()))
}

/// Returns whether a normalized request path matches a segment-bounded prefix.
///
/// # Arguments
///
/// - `&str` - Normalized request path (no trailing slash unless `"/"`).
/// - `&str` - Normalized prefix starting with `/`.
///
/// # Returns
///
/// - `bool` - `true` when `path == prefix` or `path` starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    if path.len() < prefix.len() || !path.as_bytes().starts_with(prefix.as_bytes()) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == BYTE_SLASH
}

/// Normalizes an incoming request path slice without allocating (strips trailing slashes for non-root paths).
///
/// # Arguments
///
/// - `&str` - Incoming `Request::get_path()`.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(raw: &str) -> &str {
    if raw.is_empty() {
        return ROOT_PATH;
    }
    if raw.len() == 1 {
        return raw;
    }
    let stripped: &str = raw.trim_end_matches('/');
    if stripped.is_empty() {
        ROOT_PATH
    } else {
        stripped
    }
}

/// Checks whether a normalized lowercase MIME media type matches a configured entry (`type/sub` or `type/`).
///
/// # Arguments
///
/// - `&str` - Response MIME media type (before `;`, trimmed).
/// - `&str` - Lowercase configured allowlist or exclusion entry.
///
/// # Returns
///
/// - `bool` - `true` when `media_type` matches `entry`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn media_type_matches(media_type: &str, entry: &str) -> bool {
    if entry.ends_with('/') {
        let entry_bytes: &[u8] = entry.as_bytes();
        let mt_bytes: &[u8] = media_type.as_bytes();
        mt_bytes.len() >= entry_bytes.len()
            && mt_bytes[..entry_bytes.len()].eq_ignore_ascii_case(entry_bytes)
    } else {
        media_type.eq_ignore_ascii_case(entry)
    }
}

/// Scans `headers` in a single pass for `Content-Type`, `Repr-Digest`, and `Content-Digest`.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response header map.
///
/// # Returns
///
/// - `ResponseHeaderScan<'a>` - `(content_type, has_repr_digest, has_content_digest, has_mixed_case_digest)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn inspect_response_headers_single_pass<'a>(
    headers: &'a ResponseHeaders,
) -> ResponseHeaderScan<'a> {
    if headers.is_empty() {
        return (None, false, false, false);
    }
    let mut ct: Option<&'a str> = None;
    let mut has_repr: bool = false;
    let mut has_content: bool = false;
    let mut has_mixed_case: bool = false;
    for (name, vals) in headers.iter() {
        let ns: &str = name.as_str();
        match ns.len() {
            11 if ns.eq_ignore_ascii_case(HEADER_REPR_DIGEST) => {
                if ns != HEADER_REPR_DIGEST {
                    has_mixed_case = true;
                }
                if vals.back().is_some() {
                    has_repr = true;
                }
            }
            12 if ns.eq_ignore_ascii_case(CONTENT_TYPE) => {
                if let Some(val) = vals.back()
                    && (ct.is_none() || ns == CONTENT_TYPE)
                {
                    ct = Some(val.as_str());
                }
            }
            14 if ns.eq_ignore_ascii_case(HEADER_CONTENT_DIGEST) => {
                if ns != HEADER_CONTENT_DIGEST {
                    has_mixed_case = true;
                }
                if vals.back().is_some() {
                    has_content = true;
                }
            }
            _ => {}
        }
    }
    (ct, has_repr, has_content, has_mixed_case)
}

/// Checks whether a pre-extracted response `Content-Type` satisfies the compiled policy's allowlist and exclusions.
///
/// # Arguments
///
/// - `&CompiledDigestPolicy` - Active compiled policy.
/// - `Option<&str>` - Pre-extracted response `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the response `Content-Type` is eligible for digest stamping.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_content_type_str_eligible(
    policy: &CompiledDigestPolicy,
    raw_ct_opt: Option<&str>,
) -> bool {
    if policy.allowed_content_types.is_empty() && policy.excluded_content_types.is_empty() {
        return true;
    }
    let raw_ct: &str = raw_ct_opt.unwrap_or("");
    let raw_bytes: &[u8] = raw_ct.as_bytes();
    let cut: usize = find_byte_simd(raw_bytes, BYTE_SEMICOLON).unwrap_or(raw_bytes.len());
    let media_bytes: &[u8] = trim_ows(&raw_bytes[..cut]);
    // SAFETY: `media_bytes` is a subslice of valid UTF-8 `raw_ct` bounded by ASCII whitespace / `;`.
    let media_type: &str = unsafe { from_utf8_unchecked(media_bytes) };
    if !policy.excluded_content_types.is_empty()
        && policy
            .excluded_content_types
            .iter()
            .any(|entry: &Arc<str>| media_type_matches(media_type, entry.as_ref()))
    {
        return false;
    }
    if policy.allowed_content_types.is_empty() {
        return true;
    }
    policy
        .allowed_content_types
        .iter()
        .any(|entry: &Arc<str>| media_type_matches(media_type, entry.as_ref()))
}

/// Looks up the latest response header value case-insensitively with an O(1) lowercase fast path.
///
/// # Arguments
///
/// - `&'a ResponseHeaders` - Outgoing response header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Latest header value slice if present and non-empty.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_response_header_value<'a>(
    headers: &'a ResponseHeaders,
    lowercase_name: &str,
) -> Option<&'a str> {
    if let Some(vals) = headers.get(lowercase_name)
        && let Some(val) = vals.back()
    {
        return Some(val.as_str());
    }
    for (name, vals) in headers {
        if name.eq_ignore_ascii_case(lowercase_name)
            && let Some(val) = vals.back()
        {
            return Some(val.as_str());
        }
    }
    None
}

/// Compiles a declarative [`ResponseDigestPolicy`] into its immutable hot-path representation.
///
/// # Arguments
///
/// - `&ResponseDigestPolicy` - Declarative policy to validate and compile.
///
/// # Returns
///
/// - `Result<CompiledDigestPolicy, ResponseDigestError>` - Validated compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &ResponseDigestPolicy,
) -> Result<CompiledDigestPolicy, ResponseDigestError> {
    let min_body_bytes: usize = policy.get_min_body_bytes();
    let max_body_bytes: usize = policy.get_max_body_bytes();
    if min_body_bytes > max_body_bytes {
        return Err(ResponseDigestError::InvalidBodyBounds(
            min_body_bytes,
            max_body_bytes,
        ));
    }
    let mut status_mask: StatusMask512 = StatusMask512::default();
    for &code in policy.get_eligible_status_codes() {
        if !(STATUS_MIN..=STATUS_MAX).contains(&code) {
            return Err(ResponseDigestError::InvalidStatusCode(code));
        }
        status_mask.insert(code);
    }
    let mut allowed: Vec<Arc<str>> = Vec::with_capacity(policy.get_allowed_content_types().len());
    for entry in policy.get_allowed_content_types() {
        allowed.push(normalize_content_type_entry(entry)?);
    }
    let mut excluded: Vec<Arc<str>> = Vec::with_capacity(policy.get_excluded_content_types().len());
    for entry in policy.get_excluded_content_types() {
        excluded.push(normalize_content_type_entry(entry)?);
    }
    Ok(CompiledDigestPolicy {
        algorithm: policy.get_algorithm(),
        emit_repr_digest: policy.get_emit_repr_digest(),
        emit_content_digest: policy.get_emit_content_digest(),
        honor_want_headers: policy.get_honor_want_headers(),
        negotiated_only: policy.get_negotiated_only(),
        overwrite_existing: policy.get_overwrite_existing(),
        monitor_only: policy.get_monitor_only(),
        bypass: policy.get_bypass(),
        status_mask,
        allowed_content_types: allowed.into_boxed_slice(),
        excluded_content_types: excluded.into_boxed_slice(),
        min_body_bytes,
        max_body_bytes,
    })
}

/// Replaces any existing case-variant of `lowercase_name` in `headers` with `value` avoiding `retain` on lowercase maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response header map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
/// - `bool` - Whether a mixed-case header variant may exist in `headers`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_case_insensitive(
    headers: &mut ResponseHeaders,
    lowercase_name: &str,
    value: &str,
    check_mixed_case: bool,
) {
    if check_mixed_case {
        headers.retain(|name: &String, _: &mut VecDeque<String>| {
            name.as_str() == lowercase_name || !name.eq_ignore_ascii_case(lowercase_name)
        });
    }
    let existing: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lowercase_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lowercase_name)
    };
    if let Some(vals) = existing {
        if let Some(first) = vals.front_mut() {
            assign_str_reusing(first, value);
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lowercase_name.to_owned(), deque);
}
