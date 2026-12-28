use super::*;

/// Computes the 64-bit `FxHasher` digest of `topic` with zero heap allocations.
///
/// # Arguments
///
/// - `&str` - Topic name to hash.
///
/// # Returns
///
/// - `u64` - 64-bit topic hash.
#[inline(always)]
pub(crate) fn sse_topic_hash(topic: &str) -> u64 {
    let mut hasher: FxHasher = FxHasher::default();
    hasher.write(topic.as_bytes());
    hasher.finish()
}

/// Derives the shard index in `0..SSE_SHARD_COUNT` from an already-computed 64-bit topic hash.
///
/// # Arguments
///
/// - `u64` - Precomputed 64-bit topic hash from [`sse_topic_hash`].
///
/// # Returns
///
/// - `usize` - Shard slot in `0..SSE_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn sse_shard_index_from_hash(hash: u64) -> usize {
    (((hash >> 32) ^ hash) as usize) & (SSE_SHARD_COUNT - 1)
}

/// Computes the shard index for `topic` with zero allocations.
///
/// # Arguments
///
/// - `&str` - Topic name to hash.
///
/// # Returns
///
/// - `usize` - Shard slot in `0..SSE_SHARD_COUNT`.
#[cfg(test)]
#[inline(always)]
pub(crate) fn sse_shard_index(topic: &str) -> usize {
    sse_shard_index_from_hash(sse_topic_hash(topic))
}

/// Checks whether an 8-byte native word contains `\0`, `\n`, or `\r` via SWAR bit arithmetic.
///
/// # Arguments
///
/// - `u64` - Eight packed input bytes.
///
/// # Returns
///
/// - `bool` - `true` when any byte lane is `\0`, `\n`, or `\r`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn swar_has_forbidden_sse_byte(word: u64) -> bool {
    let z_nul: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
    let x_lf: u64 = word ^ SWAR_LF;
    let z_lf: u64 = x_lf.wrapping_sub(SWAR_LO_ONES) & !x_lf & SWAR_HI_BITS;
    let x_cr: u64 = word ^ SWAR_CR;
    let z_cr: u64 = x_cr.wrapping_sub(SWAR_LO_ONES) & !x_cr & SWAR_HI_BITS;
    ((z_nul | z_lf) | z_cr) != 0
}

/// Reports whether `bytes` contains any `\r`, `\n`, or NUL byte using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any forbidden control byte is present.
#[inline]
pub(crate) fn has_forbidden_sse_byte(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_lf: uint8x16_t = vdupq_n_u8(BYTE_LF);
                let v_cr: uint8x16_t = vdupq_n_u8(BYTE_CR);
                let v_nul: uint8x16_t = vdupq_n_u8(0);
                let mut i: usize = 0;
                while i + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, v_lf), vceqq_u8(chunk, v_cr)),
                        vceqq_u8(chunk, v_nul),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let hit_tail: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(tail, v_lf), vceqq_u8(tail, v_cr)),
                    vceqq_u8(tail, v_nul),
                );
                return vmaxvq_u8(hit_tail) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_lf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
                let v_cr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
                let v_nul: __m128i = _mm_set1_epi8(0);
                let mut i: usize = 0;
                while i + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lf), _mm_cmpeq_epi8(chunk, v_cr)),
                        _mm_cmpeq_epi8(chunk, v_nul),
                    );
                    if _mm_movemask_epi8(hit) != 0 {
                        return true;
                    }
                    i += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let hit_tail: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(tail, v_lf), _mm_cmpeq_epi8(tail, v_cr)),
                    _mm_cmpeq_epi8(tail, v_nul),
                );
                return _mm_movemask_epi8(hit_tail) != 0;
            }
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: `len >= 8` guarantees both overlapping 8-byte unaligned loads stay in bounds.
        let w0: u64 = unsafe { ptr.cast::<u64>().read_unaligned() };
        let w1: u64 = unsafe { ptr.add(len - 8).cast::<u64>().read_unaligned() };
        return swar_has_forbidden_sse_byte(w0) || swar_has_forbidden_sse_byte(w1);
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if b == BYTE_LF || b == BYTE_CR || b == 0 {
            return true;
        }
        i += 1;
    }
    false
}

/// Finds the first `\r` or `\n` offset within `bytes` using overlapping-tail 16-byte SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input payload byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first line break, or `None` if single-line.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_line_break(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_lf: uint8x16_t = vdupq_n_u8(BYTE_LF);
                let v_cr: uint8x16_t = vdupq_n_u8(BYTE_CR);
                if len <= 32 {
                    let c0: uint8x16_t = vld1q_u8(ptr);
                    let tail_start: usize = len - 16;
                    let c1: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                    let h0: uint8x16_t = vorrq_u8(vceqq_u8(c0, v_lf), vceqq_u8(c0, v_cr));
                    let h1: uint8x16_t = vorrq_u8(vceqq_u8(c1, v_lf), vceqq_u8(c1, v_cr));
                    if vmaxvq_u8(vorrq_u8(h0, h1)) != 0 {
                        if vmaxvq_u8(h0) != 0 {
                            let nibbles: u64 = vget_lane_u64(
                                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(h0), 4)),
                                0,
                            );
                            return Some((nibbles.trailing_zeros() as usize) >> 2);
                        }
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(h1), 4)),
                            0,
                        );
                        return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    return None;
                }
                let mut i: usize = 0;
                while i + 32 < len {
                    let c0: uint8x16_t = vld1q_u8(ptr.add(i));
                    let c1: uint8x16_t = vld1q_u8(ptr.add(i + 16));
                    let h0: uint8x16_t = vorrq_u8(vceqq_u8(c0, v_lf), vceqq_u8(c0, v_cr));
                    let h1: uint8x16_t = vorrq_u8(vceqq_u8(c1, v_lf), vceqq_u8(c1, v_cr));
                    if vmaxvq_u8(vorrq_u8(h0, h1)) != 0 {
                        if vmaxvq_u8(h0) != 0 {
                            let nibbles: u64 = vget_lane_u64(
                                vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(h0), 4)),
                                0,
                            );
                            return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
                        }
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(h1), 4)),
                            0,
                        );
                        return Some(i + 16 + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    i += 32;
                }
                while i + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_lf), vceqq_u8(chunk, v_cr));
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_lf), vceqq_u8(chunk, v_cr));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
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
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_lf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
                let v_cr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
                let mut i: usize = 0;
                while i + 32 < len {
                    let c0: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let c1: __m128i = _mm_loadu_si128(ptr.add(i + 16).cast::<__m128i>());
                    let h0: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(c0, v_lf), _mm_cmpeq_epi8(c0, v_cr));
                    let h1: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(c1, v_lf), _mm_cmpeq_epi8(c1, v_cr));
                    if _mm_movemask_epi8(_mm_or_si128(h0, h1)) != 0 {
                        let m0: i32 = _mm_movemask_epi8(h0);
                        if m0 != 0 {
                            return Some(i + (m0.trailing_zeros() as usize));
                        }
                        let m1: i32 = _mm_movemask_epi8(h1);
                        return Some(i + 16 + (m1.trailing_zeros() as usize));
                    }
                    i += 32;
                }
                while i + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let hit: __m128i =
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lf), _mm_cmpeq_epi8(chunk, v_cr));
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(i + (mask.trailing_zeros() as usize));
                    }
                    i += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lf), _mm_cmpeq_epi8(chunk, v_cr));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: `len >= 8` guarantees both overlapping 8-byte unaligned loads stay in bounds.
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let x_lf0: u64 = w0 ^ SWAR_LF;
        let x_cr0: u64 = w0 ^ SWAR_CR;
        let h0: u64 = (x_lf0.wrapping_sub(SWAR_LO_ONES) & !x_lf0 & SWAR_HI_BITS)
            | (x_cr0.wrapping_sub(SWAR_LO_ONES) & !x_cr0 & SWAR_HI_BITS);
        if h0 != 0 {
            return Some((h0.trailing_zeros() as usize) >> 3);
        }
        let tail_start: usize = len - 8;
        let w1: u64 = u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() });
        let x_lf1: u64 = w1 ^ SWAR_LF;
        let x_cr1: u64 = w1 ^ SWAR_CR;
        let h1: u64 = (x_lf1.wrapping_sub(SWAR_LO_ONES) & !x_lf1 & SWAR_HI_BITS)
            | (x_cr1.wrapping_sub(SWAR_LO_ONES) & !x_cr1 & SWAR_HI_BITS);
        if h1 != 0 {
            return Some(tail_start + ((h1.trailing_zeros() as usize) >> 3));
        }
        return None;
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if b == BYTE_LF || b == BYTE_CR {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Writes `prefix`, sanitized `raw`, and a trailing `'\n'` directly to uninitialized cursor `dst`.
///
/// # Safety
///
/// Caller must guarantee at least `prefix.len() + raw.len() + 1` writable bytes remain at `dst`.
///
/// # Arguments
///
/// - `*mut u8` - Destination write cursor inside a pre-reserved buffer.
/// - `&[u8]` - Static SSE field prefix bytes (for example `b"id: "`).
/// - `&str` - Raw field text to sanitize.
///
/// # Returns
///
/// - `*mut u8` - Advanced cursor immediately after the trailing `'\n'`.
#[inline(always)]
pub(crate) unsafe fn write_sse_field_raw(mut dst: *mut u8, prefix: &[u8], raw: &str) -> *mut u8 {
    unsafe {
        ptr::copy_nonoverlapping(prefix.as_ptr(), dst, prefix.len());
        dst = dst.add(prefix.len());
        let bytes: &[u8] = raw.as_bytes();
        if bytes.len() < 8 {
            for &b in bytes {
                if b != BYTE_CR && b != BYTE_LF && b != 0 {
                    *dst = b;
                    dst = dst.add(1);
                }
            }
        } else if !has_forbidden_sse_byte(bytes) {
            ptr::copy_nonoverlapping(bytes.as_ptr(), dst, bytes.len());
            dst = dst.add(bytes.len());
        } else {
            for &b in bytes {
                if b != BYTE_CR && b != BYTE_LF && b != 0 {
                    *dst = b;
                    dst = dst.add(1);
                }
            }
        }
        *dst = BYTE_LF;
        dst.add(1)
    }
}

/// Encodes multi-line SSE `data` payload lines starting from `first_lb` into `out`.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination wire buffer with header fields already written.
/// - `&[u8]` - Full raw `data` byte slice.
/// - `usize` - Byte offset of the first `\r` or `\n` in `data_bytes`.
#[cold]
pub(crate) fn encode_multiline_sse_data(out: &mut Vec<u8>, data_bytes: &[u8], first_lb: usize) {
    let data_prefix: &[u8] = SSE_FIELD_DATA.as_bytes();
    let mut cur_len: usize = out.len();
    let mut rest: &[u8] = data_bytes;
    let mut lb: usize = first_lb;
    unsafe {
        loop {
            let need: usize = data_prefix.len() + lb + 1;
            if out.capacity() - cur_len < need {
                out.reserve(need + rest.len());
            }
            let w: *mut u8 = out.as_mut_ptr().add(cur_len);
            ptr::copy_nonoverlapping(data_prefix.as_ptr(), w, data_prefix.len());
            ptr::copy_nonoverlapping(rest.as_ptr(), w.add(data_prefix.len()), lb);
            *w.add(data_prefix.len() + lb) = BYTE_LF;
            cur_len += need;
            out.set_len(cur_len);
            let advance: usize =
                if rest[lb] == BYTE_CR && lb + 1 < rest.len() && rest[lb + 1] == BYTE_LF {
                    lb + 2
                } else {
                    lb + 1
                };
            rest = &rest[advance..];
            match find_line_break(rest) {
                Some(next_lb) => lb = next_lb,
                None => {
                    let tail_need: usize = data_prefix.len() + rest.len() + SSE_DOUBLE_LF.len();
                    if out.capacity() - cur_len < tail_need {
                        out.reserve(tail_need);
                    }
                    let w: *mut u8 = out.as_mut_ptr().add(cur_len);
                    ptr::copy_nonoverlapping(data_prefix.as_ptr(), w, data_prefix.len());
                    ptr::copy_nonoverlapping(rest.as_ptr(), w.add(data_prefix.len()), rest.len());
                    ptr::copy_nonoverlapping(
                        SSE_DOUBLE_LF.as_ptr(),
                        w.add(data_prefix.len() + rest.len()),
                        SSE_DOUBLE_LF.len(),
                    );
                    out.set_len(cur_len + tail_need);
                    return;
                }
            }
        }
    }
}

/// Writes sanitized single-line SSE header bytes directly into `out`, stripping `\r`, `\n`, and NUL.
///
/// # Arguments
///
/// - `&str` - Raw field text.
/// - `&mut Vec<u8>` - Destination wire buffer.
#[inline]
pub(crate) fn write_sanitized_sse_bytes(raw: &str, out: &mut Vec<u8>) {
    let bytes: &[u8] = raw.as_bytes();
    if !has_forbidden_sse_byte(bytes) {
        out.extend_from_slice(bytes);
        return;
    }
    for &b in bytes {
        if b != BYTE_CR && b != BYTE_LF && b != 0 {
            out.push(b);
        }
    }
}

/// Writes sanitized single-line SSE bytes into uninitialized stack slice `buf` at `pos`, returning new offset.
///
/// # Arguments
///
/// - `&str` - Raw field text.
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized stack buffer.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `Option<usize>` - Updated write offset, or `None` on overflow.
#[inline]
pub(crate) fn write_sanitized_sse_slice(
    raw: &str,
    buf: &mut [MaybeUninit<u8>],
    pos: usize,
) -> Option<usize> {
    let bytes: &[u8] = raw.as_bytes();
    if !has_forbidden_sse_byte(bytes) {
        let next: usize = pos + bytes.len();
        if next > buf.len() {
            return None;
        }
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                buf.as_mut_ptr().add(pos).cast::<u8>(),
                bytes.len(),
            );
        }
        return Some(next);
    }
    let mut cur: usize = pos;
    for &b in bytes {
        if b != BYTE_CR && b != BYTE_LF && b != 0 {
            if cur >= buf.len() {
                return None;
            }
            buf[cur].write(b);
            cur += 1;
        }
    }
    Some(cur)
}

/// Writes an unsigned 64-bit decimal integer into an uninitialized 20-byte stack array, returning the initialized slice.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN]` - Destination uninitialized digit array.
///
/// # Returns
///
/// - `&[u8]` - Initialized ASCII decimal digit slice inside `digits`.
#[inline(always)]
pub(crate) fn format_u64_digits(
    mut value: u64,
    digits: &mut [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN],
) -> &[u8] {
    let mut idx: usize = U64_DECIMAL_BUF_LEN;
    while value > SSE_FAST_DIV100_MAX {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    while value >= 100 {
        let q: u64 = (value * SSE_RECIP_DIV100_MUL) >> SSE_RECIP_DIV100_SHIFT;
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
        digits[idx].write(BYTE_ZERO + value as u8);
    }
    unsafe {
        from_raw_parts(
            digits.as_ptr().add(idx).cast::<u8>(),
            U64_DECIMAL_BUF_LEN - idx,
        )
    }
}

/// Writes an unsigned 64-bit decimal integer directly into `out` without allocating.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut Vec<u8>` - Destination wire buffer.
#[inline]
pub(crate) fn write_u64_decimal(value: u64, out: &mut Vec<u8>) {
    let mut digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
    let slice: &[u8] = format_u64_digits(value, &mut digits);
    out.extend_from_slice(slice);
}

/// Writes an unsigned 64-bit decimal integer into uninitialized fixed stack slice `buf` at `pos`.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized stack buffer.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `Option<usize>` - Updated write offset, or `None` on overflow.
#[inline]
pub(crate) fn write_u64_decimal_slice(
    value: u64,
    buf: &mut [MaybeUninit<u8>],
    pos: usize,
) -> Option<usize> {
    let mut digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
    let slice: &[u8] = format_u64_digits(value, &mut digits);
    let next: usize = pos + slice.len();
    if next > buf.len() {
        return None;
    }
    unsafe {
        ptr::copy_nonoverlapping(
            slice.as_ptr(),
            buf.as_mut_ptr().add(pos).cast::<u8>(),
            slice.len(),
        );
    }
    Some(next)
}

/// Formats an unsigned 64-bit integer into a decimal `String` via a 2-digit LUT stack buffer.
///
/// # Arguments
///
/// - `u64` - Unsigned integer value.
///
/// # Returns
///
/// - `String` - Decimal string representation.
#[inline]
pub(crate) fn format_u64_string(value: u64) -> String {
    if value == 0 {
        return ZERO_STR.to_owned();
    }
    let mut digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
    let slice: &[u8] = format_u64_digits(value, &mut digits);
    unsafe { from_utf8_unchecked(slice) }.to_owned()
}

/// Parses a `Last-Event-ID` string into a numeric sequence id when valid.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Last-Event-ID` header value.
///
/// # Returns
///
/// - `Option<u64>` - Parsed sequence id, or `None` when absent or non-numeric.
#[inline]
pub(crate) fn parse_last_event_id(raw: Option<&str>) -> Option<u64> {
    let bytes: &[u8] = raw?.trim().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    if bytes.len() <= 19 {
        for &b in bytes {
            let d: u8 = b.wrapping_sub(BYTE_ZERO);
            if d > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(d);
        }
        return Some(acc);
    }
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_ZERO);
        if d > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(d))?;
    }
    Some(acc)
}

/// Takes a pooled scratch byte buffer for multi-event SSE wire coalescing.
///
/// # Returns
///
/// - `SseScratchBuf` - An empty scratch buffer returned to the worker pool on drop.
#[inline]
pub(crate) fn take_sse_coalesce_buf() -> SseScratchBuf {
    let buf: Vec<u8> = SSE_COALESCE_BUF_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
        match guard.pop() {
            Some(mut existing) => {
                existing.clear();
                existing
            }
            None => Vec::new(),
        }
    });
    SseScratchBuf { buf }
}

/// Returns a coalesce scratch buffer to the worker pool when within retention bounds.
///
/// # Arguments
///
/// - `Vec<u8>` - Scratch buffer to recycle.
#[inline]
pub(crate) fn return_sse_coalesce_buf(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > SSE_COALESCE_MAX_RETAIN {
        return;
    }
    buf.clear();
    let _: Option<()> = SSE_COALESCE_BUF_POOL
        .try_with(|pool: &RefCell<Vec<Vec<u8>>>| {
            let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
            if guard.len() < SSE_MAX_POOLED_COALESCE_BUFS {
                guard.push(buf);
            }
        })
        .ok();
}

/// Prepares SSE response headers and builds the initial response head plus optional retry hint.
///
/// Combining the HTTP head and initial reconnect comment into one buffer halves setup writes
/// and avoids retaining stack retry arrays across the long-lived streaming future.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `u64` - Optional reconnect retry hint in milliseconds (`0` omits the hint).
///
/// # Returns
///
/// - `Vec<u8>` - Complete initial wire bytes ready for a single stream write.
pub(crate) fn build_initial_sse_head(ctx: &mut Context, retry_ms: u64) -> Vec<u8> {
    SseStream::prepare(ctx);
    let mut head: Vec<u8> = ctx.get_mut_response().build_head();
    if retry_ms > 0 {
        head.reserve(SSE_RETRY_HINT_STACK_CAP);
        head.extend_from_slice(SSE_COMMENT_PREFIX.as_bytes());
        head.extend_from_slice(SSE_HEARTBEAT_COMMENT.as_bytes());
        head.push(BYTE_LF);
        head.extend_from_slice(SSE_FIELD_RETRY.as_bytes());
        write_u64_decimal(retry_ms, &mut head);
        head.push(BYTE_LF);
        head.push(BYTE_LF);
    }
    head
}

/// Awaits the next SSE streaming action using biased event-first polling over the shared heartbeat wheel.
///
/// # Arguments
///
/// - `&mut SseSubscription` - Active SSE topic subscription.
/// - `&mut Option<Receiver<u64>>` - Optional shared staggered heartbeat receiver.
///
/// # Returns
///
/// - `SseLoopAction` - Next event, heartbeat tick, or clean closure.
pub(crate) async fn next_sse_action(
    subscription: &mut SseSubscription,
    heartbeat: &mut Option<Receiver<u64>>,
) -> SseLoopAction {
    loop {
        match heartbeat {
            None => match subscription.recv_shared().await {
                Ok(shared) => return SseLoopAction::Event(shared),
                Err(SseError::Lagged(_)) => continue,
                Err(_) => return SseLoopAction::Closed,
            },
            Some(hb_rx) => {
                select! {
                    biased;
                    next = subscription.recv_shared() => match next {
                        Ok(shared) => return SseLoopAction::Event(shared),
                        Err(SseError::Lagged(_)) => continue,
                        Err(_) => return SseLoopAction::Closed,
                    },
                    tick = hb_rx.changed() => {
                        if tick.is_ok() {
                            return SseLoopAction::Heartbeat;
                        }
                    }
                }
            }
        }
    }
}

/// Attempts to reap an idle heartbeat wheel when all subscribed SSE streams have disconnected.
///
/// # Arguments
///
/// - `&Weak<SseHubInner>` - Weak handle to the owning SSE hub.
/// - `&(Id, u64)` - Runtime-scoped `(runtime_id, heartbeat_ms)` registry key.
/// - `&Arc<SseHeartbeatWheel>` - Candidate heartbeat wheel to retire.
///
/// # Returns
///
/// - `bool` - `true` when the wheel was retired and its driver task should exit.
pub(crate) fn try_reap_idle_wheel(
    hub: &Weak<SseHubInner>,
    key: &(Id, u64),
    wheel: &Arc<SseHeartbeatWheel>,
) -> bool {
    let Some(hub_arc) = hub.upgrade() else {
        wheel.alive.store(false, Ordering::Release);
        return true;
    };
    if let Ok(mut map) = hub_arc.heartbeats.lock()
        && wheel.total_receivers() == 0
    {
        wheel.alive.store(false, Ordering::Release);
        if map
            .get(key)
            .is_some_and(|cur: &Arc<SseHeartbeatWheel>| Arc::ptr_eq(cur, wheel))
        {
            let _: Option<Arc<SseHeartbeatWheel>> = map.remove(key);
        }
        return true;
    }
    false
}

/// Drives one shared staggered heartbeat wheel until every subscribed SSE stream disconnects.
///
/// # Arguments
///
/// - `Weak<SseHubInner>` - Weak handle to the owning SSE hub for automatic registry eviction.
/// - `(Id, u64)` - Runtime-scoped `(runtime_id, heartbeat_ms)` registry key.
/// - `Arc<SseHeartbeatWheel>` - Shared bucketed heartbeat wheel to advance.
/// - `Duration` - Step period between consecutive bucket notifications.
pub(crate) async fn drive_sse_heartbeat_wheel(
    hub: Weak<SseHubInner>,
    key: (Id, u64),
    wheel: Arc<SseHeartbeatWheel>,
    step: Duration,
) {
    let mut ticker: Interval = interval(step);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let _: Instant = ticker.tick().await;
    let bucket_count: usize = wheel.buckets.len();
    loop {
        let _: Instant = ticker.tick().await;
        if wheel.total_receivers() == 0 && try_reap_idle_wheel(&hub, &key, &wheel) {
            return;
        }
        let step_idx: usize = wheel.phase.fetch_add(1, Ordering::AcqRel) % bucket_count;
        wheel.buckets[step_idx].send_modify(|tick: &mut u64| {
            *tick = tick.wrapping_add(1);
        });
    }
}

/// Evicts `topic` from `hub` when `state` is still registered, has zero subscribers, and holds no replay entries.
///
/// # Arguments
///
/// - `&SseHubInner` - Owning SSE hub interior.
/// - `&str` - Topic name.
/// - `&Arc<TopicState>` - Disconnecting topic state handle.
pub(crate) fn evict_topic_if_idle(hub: &SseHubInner, topic: &str, state: &Arc<TopicState>) {
    let hash: u64 = sse_topic_hash(topic);
    let shard_idx: usize = sse_shard_index_from_hash(hash);
    if let Ok(mut write_map) = hub.shards[shard_idx].map.write()
        && let Some(current) = write_map.get(hash, topic)
        && Arc::ptr_eq(current, state)
        && current.subscribers.load(Ordering::Acquire) == 0
        && current
            .ring
            .lock()
            .is_ok_and(|ring: MutexGuard<'_, SseTopicRing>| ring.replay.is_empty())
    {
        let _: Option<Arc<TopicState>> = write_map.remove(hash, topic);
        hub.active_topics.fetch_sub(1, Ordering::AcqRel);
    }
}
