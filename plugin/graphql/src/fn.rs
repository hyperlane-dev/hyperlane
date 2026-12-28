use super::*;

/// Advances past a contiguous run of GraphQL whitespace and comma bytes using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - Index of the first non-whitespace, non-comma byte (or `src.len()`).
#[inline(always)]
pub(crate) fn skip_ws_comma_run(src: &[u8], start: usize) -> usize {
    let len: usize = src.len();
    let mut i: usize = start;
    if i >= len || GRAPHQL_TRIVIA_LUT[src[i] as usize] != 1 {
        return i;
    }
    i += 1;
    if i >= len || GRAPHQL_TRIVIA_LUT[src[i] as usize] != 1 {
        return i;
    }
    i += 1;
    #[cfg(target_arch = "aarch64")]
    if i + 16 <= len {
        let ptr: *const u8 = src.as_ptr();
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_GQL_WS_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_GQL_WS_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let v_zero: uint8x16_t = vdupq_n_u8(0);
            while i + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f)),
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(chunk)),
                );
                if vminvq_u8(ok) == 0 {
                    let not_ws: uint8x16_t = vceqq_u8(ok, v_zero);
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_ws), 4)),
                        0,
                    );
                    return i + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                i += 16;
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    if i + 16 <= len {
        let ptr: *const u8 = src.as_ptr();
        // SAFETY: SSSE3 is enabled at compile time and `i + 16 <= len` holds for every load.
        unsafe {
            let lo_lut: __m128i = _mm_loadu_si128(NEON_GQL_WS_LO_LUT.as_ptr().cast::<__m128i>());
            let hi_lut: __m128i = _mm_loadu_si128(NEON_GQL_WS_HI_LUT.as_ptr().cast::<__m128i>());
            let mask_0f: __m128i = _mm_set1_epi8(0x0F);
            let v_zero: __m128i = _mm_set1_epi8(0);
            while i + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let lo: __m128i = _mm_and_si128(chunk, mask_0f);
                let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), mask_0f);
                let ok: __m128i =
                    _mm_and_si128(_mm_shuffle_epi8(lo_lut, lo), _mm_shuffle_epi8(hi_lut, hi));
                let not_ws_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero));
                if not_ws_mask != 0 {
                    return i + (not_ws_mask.trailing_zeros() as usize);
                }
                i += 16;
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    if i + 16 <= len {
        let ptr: *const u8 = src.as_ptr();
        let v_sp: __m128i = unsafe { _mm_set1_epi8(b' ' as i8) };
        let v_tab: __m128i = unsafe { _mm_set1_epi8(b'\t' as i8) };
        let v_lf: __m128i = unsafe { _mm_set1_epi8(b'\n' as i8) };
        let v_cr: __m128i = unsafe { _mm_set1_epi8(b'\r' as i8) };
        let v_ff: __m128i = unsafe { _mm_set1_epi8(0x0C) };
        let v_comma: __m128i = unsafe { _mm_set1_epi8(b',' as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let m0: __m128i =
                unsafe { _mm_or_si128(_mm_cmpeq_epi8(chunk, v_sp), _mm_cmpeq_epi8(chunk, v_tab)) };
            let m1: __m128i =
                unsafe { _mm_or_si128(_mm_cmpeq_epi8(chunk, v_lf), _mm_cmpeq_epi8(chunk, v_cr)) };
            let m2: __m128i = unsafe {
                _mm_or_si128(_mm_cmpeq_epi8(chunk, v_ff), _mm_cmpeq_epi8(chunk, v_comma))
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m0, m1), m2)) };
            if mask != 0xFFFF {
                return i + ((!(mask as u16)).trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len && GRAPHQL_TRIVIA_LUT[src[i] as usize] == 1 {
        i += 1;
    }
    i
}

/// Finds the byte offset of the first `'\n'` in `bytes` using 16-byte SIMD, or `bytes.len()` if absent.
///
/// # Arguments
///
/// - `&[u8]` - Remaining comment bytes after `#`.
///
/// # Returns
///
/// - `usize` - Offset of the first newline byte, or `bytes.len()`.
#[inline(always)]
pub(crate) fn find_newline_offset(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_nl: uint8x16_t = unsafe { vdupq_n_u8(b'\n') };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let eq: uint8x16_t = unsafe { vceqq_u8(chunk, v_nl) };
            if unsafe { vmaxvq_u8(eq) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    )
                };
                return i + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_nl: __m128i = unsafe { _mm_set1_epi8(b'\n' as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, v_nl)) };
            if mask != 0 {
                return i + (mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        if bytes[i] == b'\n' {
            return i;
        }
        i += 1;
    }
    len
}

/// Finds the byte offset of the first `'"'` or `'\\'` in `bytes` using 16-byte SIMD, or `bytes.len()` if absent.
///
/// # Arguments
///
/// - `&[u8]` - Remaining GraphQL string literal bytes.
///
/// # Returns
///
/// - `usize` - Offset of the first delimiter or escape byte, or `bytes.len()`.
#[inline(always)]
pub(crate) fn find_quote_or_backslash(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(b'"') };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(b'\\') };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t =
                unsafe { vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)) };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return i + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: __m128i = unsafe { _mm_set1_epi8(b'"' as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(b'\\' as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(_mm_cmpeq_epi8(chunk, v_quote), _mm_cmpeq_epi8(chunk, v_bs))
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return i + (mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        let ch: u8 = bytes[i];
        if ch == b'"' || ch == b'\\' {
            return i;
        }
        i += 1;
    }
    len
}

/// Formats an unsigned 64-bit integer into `digits` without prior zero-initialization.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized stack digit buffer.
///
/// # Returns
///
/// - `&[u8]` - Initialized ASCII decimal digit slice inside `digits`.
#[inline(always)]
pub(crate) fn format_u64_uninit(mut value: u64, digits: &mut [MaybeUninit<u8>; 20]) -> &[u8] {
    let mut idx: usize = 20;
    while value > GRAPHQL_FAST_DIV100_MAX {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    while value >= 100 {
        let q: u64 = (value * GRAPHQL_RECIP_DIV100_MUL) >> GRAPHQL_RECIP_DIV100_SHIFT;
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
    unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), 20 - idx) }
}

/// Acquires a pooled GraphQL HTTP/1.1 wire buffer positioned at [`GRAPHQL_WIRE_HEADER_RESERVE`].
///
/// # Returns
///
/// - `Vec<u8>` - Reusable wire buffer ready for direct JSON payload writing.
#[inline]
pub(crate) fn take_graphql_wire_buf() -> Vec<u8> {
    let mut buf: Vec<u8> = GRAPHQL_WIRE_BUF_POOL
        .with(|pool: &RefCell<Vec<Vec<u8>>>| pool.borrow_mut().pop().unwrap_or_default());
    let needed: usize = GRAPHQL_WIRE_HEADER_RESERVE + GRAPHQL_JSON_INITIAL_CAP;
    buf.clear();
    if buf.capacity() < needed {
        buf.reserve(needed);
    }
    buf.resize(GRAPHQL_WIRE_HEADER_RESERVE, 0);
    buf
}

/// Returns a used GraphQL wire buffer to the per-thread pool when within bounds.
///
/// # Arguments
///
/// - `Vec<u8>` - Wire buffer to recycle.
#[inline]
pub(crate) fn return_graphql_wire_buf(mut buf: Vec<u8>) {
    if buf.capacity() > GRAPHQL_WIRE_POOL_MAX_CAP {
        return;
    }
    buf.clear();
    GRAPHQL_WIRE_BUF_POOL.with(|pool: &RefCell<Vec<Vec<u8>>>| {
        let mut guard: RefMut<'_, Vec<Vec<u8>>> = pool.borrow_mut();
        if guard.len() < GRAPHQL_WIRE_POOL_MAX_BUFS {
            guard.push(buf);
        }
    });
}

/// Back-fills an HTTP/1.1 GraphQL JSON header in place before the payload written at [`GRAPHQL_WIRE_HEADER_RESERVE`].
///
/// # Arguments
///
/// - `HttpStatus` - HTTP response status (`Ok`, `BadRequest`, or `MethodNotAllowed`).
/// - `&mut [u8]` - Wire buffer whose JSON body starts at [`GRAPHQL_WIRE_HEADER_RESERVE`].
///
/// # Returns
///
/// - `usize` - Start offset in `buf` of the complete HTTP/1.1 wire response.
#[inline]
pub(crate) fn finalize_graphql_http11_wire(status: HttpStatus, buf: &mut [u8]) -> usize {
    let pfx: &[u8] = match status {
        HttpStatus::Ok => WIRE_HTTP11_200_JSON_PREFIX,
        HttpStatus::BadRequest => WIRE_HTTP11_400_JSON_PREFIX,
        _ => WIRE_HTTP11_405_JSON_PREFIX,
    };
    let payload_len: usize = buf.len() - GRAPHQL_WIRE_HEADER_RESERVE;
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let len_bytes: &[u8] = format_u64_uninit(payload_len as u64, &mut digits);
    let header_len: usize = pfx.len() + len_bytes.len() + WIRE_HEADER_END.len();
    let start: usize = GRAPHQL_WIRE_HEADER_RESERVE - header_len;
    buf[start..start + pfx.len()].copy_from_slice(pfx);
    let len_start: usize = start + pfx.len();
    buf[len_start..len_start + len_bytes.len()].copy_from_slice(len_bytes);
    let end_start: usize = len_start + len_bytes.len();
    buf[end_start..GRAPHQL_WIRE_HEADER_RESERVE].copy_from_slice(WIRE_HEADER_END);
    start
}

/// Skips ASCII whitespace, commas (insignificant in GraphQL), and `# ...` comments.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor advanced past trivia.
#[inline(always)]
pub(crate) fn skip_trivia(src: &[u8], pos: &mut usize) {
    let mut i: usize = *pos;
    let len: usize = src.len();
    while i < len {
        let kind: u8 = GRAPHQL_TRIVIA_LUT[src[i] as usize];
        if kind == 1 {
            i = skip_ws_comma_run(src, i + 1);
        } else if kind == 2 {
            i += 1;
            i += find_newline_offset(&src[i..]);
        } else {
            break;
        }
    }
    *pos = i;
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) starting at the current cursor using 16-byte SIMD.
///
/// # Arguments
///
/// - `&'a [u8]` - Source query bytes positioned at the candidate identifier start.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Parsed ASCII identifier bytes, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_bytes_at<'a>(src: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start: usize = *pos;
    let len: usize = src.len();
    if start >= len || !GRAPHQL_IDENT_START_LUT[src[start] as usize] {
        return None;
    }
    let mut end: usize = start + 1;
    let short_limit: usize = len.min(start + 8);
    while end < short_limit && GRAPHQL_IDENT_CONT_LUT[src[end] as usize] {
        end += 1;
    }
    if end < short_limit || end >= len {
        *pos = end;
        return Some(&src[start..end]);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if end + 16 <= len {
            let ptr: *const u8 = src.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and `end + 16 <= len` is verified before every load.
            unsafe {
                let lo_lut: uint8x16_t = vld1q_u8(NEON_GQL_IDENT_LO_LUT.as_ptr());
                let hi_lut: uint8x16_t = vld1q_u8(NEON_GQL_IDENT_HI_LUT.as_ptr());
                let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
                let v_zero: uint8x16_t = vdupq_n_u8(0);
                while end + 16 <= len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(end));
                    let ok: uint8x16_t = vandq_u8(
                        vqtbl1q_u8(lo_lut, vandq_u8(c, mask_0f)),
                        vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    );
                    if vminvq_u8(ok) == 0 {
                        let not_ok: uint8x16_t = vceqq_u8(ok, v_zero);
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_ok), 4)),
                            0,
                        );
                        end += (nibbles.trailing_zeros() as usize) >> 2;
                        *pos = end;
                        return Some(&src[start..end]);
                    }
                    end += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    {
        if end + 16 <= len {
            let ptr: *const u8 = src.as_ptr();
            // SAFETY: SSSE3 is enabled at compile time and `end + 16 <= len` holds.
            unsafe {
                let lo_lut: __m128i =
                    _mm_loadu_si128(NEON_GQL_IDENT_LO_LUT.as_ptr().cast::<__m128i>());
                let hi_lut: __m128i =
                    _mm_loadu_si128(NEON_GQL_IDENT_HI_LUT.as_ptr().cast::<__m128i>());
                let mask_0f: __m128i = _mm_set1_epi8(0x0F);
                let v_zero: __m128i = _mm_set1_epi8(0);
                while end + 16 <= len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(end).cast::<__m128i>());
                    let lo: __m128i = _mm_and_si128(c, mask_0f);
                    let hi: __m128i = _mm_and_si128(_mm_srli_epi16(c, 4), mask_0f);
                    let ok: __m128i =
                        _mm_and_si128(_mm_shuffle_epi8(lo_lut, lo), _mm_shuffle_epi8(hi_lut, hi));
                    let not_ok_mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero));
                    if not_ok_mask != 0 {
                        end += not_ok_mask.trailing_zeros() as usize;
                        *pos = end;
                        return Some(&src[start..end]);
                    }
                    end += 16;
                }
            }
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    {
        if end + 16 <= len {
            let ptr: *const u8 = src.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and `end + 16 <= len` is verified before every load.
            unsafe {
                let v_a_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
                let v_z_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
                let v_ca_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
                let v_cz_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
                let v_0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
                let v_9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
                let v_under: __m128i = _mm_set1_epi8(b'_' as i8);
                while end + 16 <= len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(end).cast::<__m128i>());
                    let ok_lo: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, v_a_m1), _mm_cmplt_epi8(c, v_z_p1));
                    let ok_hi: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, v_ca_m1), _mm_cmplt_epi8(c, v_cz_p1));
                    let ok_dg: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(c, v_0_m1), _mm_cmplt_epi8(c, v_9_p1));
                    let ok: __m128i = _mm_or_si128(
                        _mm_or_si128(ok_lo, ok_hi),
                        _mm_or_si128(ok_dg, _mm_cmpeq_epi8(c, v_under)),
                    );
                    let mask: i32 = _mm_movemask_epi8(ok);
                    if mask != 0xFFFF {
                        end += (!(mask as u16)).trailing_zeros() as usize;
                        *pos = end;
                        return Some(&src[start..end]);
                    }
                    end += 16;
                }
            }
        }
    }
    while end < len && GRAPHQL_IDENT_CONT_LUT[src[end] as usize] {
        end += 1;
    }
    *pos = end;
    Some(&src[start..end])
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) as a zero-copy ASCII byte slice.
///
/// # Arguments
///
/// - `&'a [u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Parsed ASCII identifier bytes, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_bytes<'a>(src: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    skip_trivia(src, pos);
    parse_ident_bytes_at(src, pos)
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) into an owned `String` without skipping trivia.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes positioned at the candidate identifier start.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<String>` - Parsed identifier, if present at cursor.
#[inline(always)]
pub(crate) fn parse_ident_at(src: &[u8], pos: &mut usize) -> Option<String> {
    parse_ident_bytes_at(src, pos)
        .map(|bytes: &[u8]| unsafe { String::from_utf8_unchecked(bytes.to_vec()) })
}

/// Parses a GraphQL identifier (`[_A-Za-z][_0-9A-Za-z]*`) into an owned `String`.
///
/// # Arguments
///
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
///
/// # Returns
///
/// - `Option<String>` - Parsed identifier, if present at cursor.
#[inline]
pub(crate) fn parse_ident(src: &[u8], pos: &mut usize) -> Option<String> {
    skip_trivia(src, pos);
    parse_ident_at(src, pos)
}

/// Returns a shared immutable empty GraphQL variables map without allocating.
///
/// # Returns
///
/// - `Arc<Map<String, Value>>` - Shared empty variables map.
#[inline(always)]
pub(crate) fn empty_graphql_vars() -> Arc<Map<String, Value>> {
    Arc::clone(EMPTY_GRAPHQL_VARS.get_or_init(|| Arc::new(Map::new())))
}

/// Returns a shared immutable empty GraphQL arguments map without allocating.
///
/// # Returns
///
/// - `Arc<BTreeMap<String, Value>>` - Shared empty arguments map.
#[inline(always)]
pub(crate) fn empty_graphql_args() -> Arc<BTreeMap<String, Value>> {
    Arc::clone(EMPTY_GRAPHQL_ARGS.get_or_init(|| Arc::new(BTreeMap::new())))
}

/// Computes the AST cache shard index for `query` using `XxHash3_64`.
///
/// # Arguments
///
/// - `&str` - Raw GraphQL query string.
///
/// # Returns
///
/// - `usize` - Shard index in `0..GRAPHQL_AST_CACHE_SHARDS`.
#[inline(always)]
pub(crate) fn graphql_query_shard_index(query: &str) -> usize {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(query.as_bytes());
    (hasher.finish() as usize) & (GRAPHQL_AST_CACHE_SHARDS - 1)
}

/// Finds the byte offset of the first `'"'`, `'\\'`, or control byte (`< 0x20`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Remaining JSON string bytes after the opening quote.
///
/// # Returns
///
/// - `usize` - Offset of the first closing quote, escape, or control byte, or `bytes.len()`.
#[inline(always)]
pub(crate) fn find_json_str_special(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(b'"') };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(b'\\') };
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)),
                    vcltq_u8(chunk, v_sp),
                )
            };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return i + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: __m128i = unsafe { _mm_set1_epi8(b'"' as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(b'\\' as i8) };
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_sp_biased: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x20)) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_quote), _mm_cmpeq_epi8(chunk, v_bs)),
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_sp_biased),
                )
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return i + (mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        let ch: u8 = bytes[i];
        if ch == b'"' || ch == b'\\' || ch < 0x20 {
            return i;
        }
        i += 1;
    }
    len
}

/// Advances `pos` past RFC 8259 JSON whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`).
///
/// # Arguments
///
/// - `&[u8]` - JSON envelope bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First non-whitespace byte offset or `bytes.len()`.
#[inline(always)]
pub(crate) fn skip_json_ws(bytes: &[u8], mut pos: usize) -> usize {
    let len: usize = bytes.len();
    while pos < len {
        let ch: u8 = bytes[pos];
        if ch <= b' ' && (ch == b' ' || ch == b'\t' || ch == b'\r' || ch == b'\n') {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

/// Looks up the first `query` parameter value on a request using linear scanning on compact query maps.
///
/// # Arguments
///
/// - `&RequestQuerys` - Request query parameter map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `query` parameter value, if present.
#[inline]
pub(crate) fn find_query_param(querys: &RequestQuerys) -> Option<&str> {
    if querys.is_empty() {
        return None;
    }
    if querys.capacity() <= GRAPHQL_SMALL_QUERY_MAP_CAP {
        for (k, vals) in querys {
            if k.as_str() == QUERY_PARAM_KEY {
                return vals.front().map(String::as_str);
            }
        }
        return None;
    }
    querys
        .get(QUERY_PARAM_KEY)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .map(String::as_str)
}

/// Parses an unescaped, control-free UTF-8 JSON string literal starting at `'"'` using fused SIMD ASCII validation.
///
/// Returns `None` on escapes, control bytes, unterminated literals, or invalid UTF-8 so callers
/// fall back to `serde_json::from_slice`.
///
/// # Arguments
///
/// - `&'a [u8]` - JSON envelope bytes.
/// - `&mut usize` - Cursor positioned at the opening `'"'`.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed string contents on fast-path match.
#[inline(always)]
pub(crate) fn parse_fast_json_str<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    if *pos >= bytes.len() || bytes[*pos] != b'"' {
        return None;
    }
    let start: usize = *pos + 1;
    let slice: &'a [u8] = &bytes[start..];
    let len: usize = slice.len();
    let mut i: usize = 0;
    let mut ascii_or: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = slice.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and `i + 16 <= len` is verified on every iteration.
            unsafe {
                let v_quote: uint8x16_t = vdupq_n_u8(b'"');
                let v_bs: uint8x16_t = vdupq_n_u8(b'\\');
                let v_sp: uint8x16_t = vdupq_n_u8(0x20);
                let mut v_or: uint8x16_t = vdupq_n_u8(0);
                while i + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)),
                        vcltq_u8(chunk, v_sp),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        let rel: usize = (nibbles.trailing_zeros() as usize) >> 2;
                        let end: usize = i + rel;
                        if slice[end] != b'"' {
                            return None;
                        }
                        let mut k: usize = i;
                        while k < end {
                            ascii_or |= slice[k];
                            k += 1;
                        }
                        ascii_or |= vmaxvq_u8(v_or);
                        let text: &'a str = if ascii_or < 0x80 {
                            from_utf8_unchecked(&slice[..end])
                        } else {
                            from_utf8(&slice[..end]).ok()?
                        };
                        *pos = start + end + 1;
                        return Some(text);
                    }
                    v_or = vorrq_u8(v_or, chunk);
                    i += 16;
                }
                ascii_or |= vmaxvq_u8(v_or);
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = slice.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and `i + 16 <= len` is verified on every iteration.
            unsafe {
                let v_quote: __m128i = _mm_set1_epi8(b'"' as i8);
                let v_bs: __m128i = _mm_set1_epi8(b'\\' as i8);
                let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
                let v_sp_biased: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
                let mut v_or: __m128i = _mm_set1_epi8(0);
                while i + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_quote), _mm_cmpeq_epi8(chunk, v_bs)),
                        _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_sp_biased),
                    );
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        let rel: usize = mask.trailing_zeros() as usize;
                        let end: usize = i + rel;
                        if slice[end] != b'"' {
                            return None;
                        }
                        let mut k: usize = i;
                        while k < end {
                            ascii_or |= slice[k];
                            k += 1;
                        }
                        if _mm_movemask_epi8(v_or) != 0 {
                            ascii_or |= 0x80;
                        }
                        let text: &'a str = if ascii_or < 0x80 {
                            from_utf8_unchecked(&slice[..end])
                        } else {
                            from_utf8(&slice[..end]).ok()?
                        };
                        *pos = start + end + 1;
                        return Some(text);
                    }
                    v_or = _mm_or_si128(v_or, chunk);
                    i += 16;
                }
                if _mm_movemask_epi8(v_or) != 0 {
                    ascii_or |= 0x80;
                }
            }
        }
    }
    while i < len {
        let ch: u8 = slice[i];
        if ch == b'"' {
            let text: &'a str = if ascii_or < 0x80 {
                unsafe { from_utf8_unchecked(&slice[..i]) }
            } else {
                from_utf8(&slice[..i]).ok()?
            };
            *pos = start + i + 1;
            return Some(text);
        }
        if ch == b'\\' || ch < 0x20 {
            return None;
        }
        ascii_or |= ch;
        i += 1;
    }
    None
}

/// Parses a flat JSON scalar value (`string`, `number`, `true`, `false`, `null`) without `serde_json`.
///
/// Returns `None` for nested objects/arrays, escaped strings, or malformed literals so the caller
/// falls back cleanly to `serde_json::from_slice`.
///
/// # Arguments
///
/// - `&[u8]` - JSON envelope bytes.
/// - `&mut usize` - Cursor positioned at the start of the JSON value.
///
/// # Returns
///
/// - `Option<Value>` - Parsed scalar JSON value on fast-path match.
#[inline]
pub(crate) fn parse_fast_json_scalar(bytes: &[u8], pos: &mut usize) -> Option<Value> {
    let len: usize = bytes.len();
    if *pos >= len {
        return None;
    }
    let ch: u8 = bytes[*pos];
    if ch == b'"' {
        let s: &str = parse_fast_json_str(bytes, pos)?;
        return Some(Value::String(s.to_owned()));
    }
    if ch == b't' {
        if bytes.get(*pos..*pos + JSON_LITERAL_TRUE.len()) == Some(JSON_LITERAL_TRUE) {
            *pos += JSON_LITERAL_TRUE.len();
            return Some(Value::Bool(true));
        }
        return None;
    }
    if ch == b'f' {
        if bytes.get(*pos..*pos + JSON_LITERAL_FALSE.len()) == Some(JSON_LITERAL_FALSE) {
            *pos += JSON_LITERAL_FALSE.len();
            return Some(Value::Bool(false));
        }
        return None;
    }
    if ch == b'n' {
        if bytes.get(*pos..*pos + JSON_LITERAL_NULL.len()) == Some(JSON_LITERAL_NULL) {
            *pos += JSON_LITERAL_NULL.len();
            return Some(Value::Null);
        }
        return None;
    }
    if ch == b'-' || ch.is_ascii_digit() {
        let start: usize = *pos;
        let mut cur: usize = start;
        let neg: bool = ch == b'-';
        if neg {
            cur += 1;
            if cur >= len || !bytes[cur].is_ascii_digit() {
                return None;
            }
        }
        let int_start: usize = cur;
        let mut acc: u64 = 0;
        let mut overflow: bool = false;
        while cur < len && bytes[cur].is_ascii_digit() {
            let d: u64 = u64::from(bytes[cur] - BYTE_ZERO);
            match acc.checked_mul(10).and_then(|v: u64| v.checked_add(d)) {
                Some(next) => acc = next,
                None => overflow = true,
            }
            cur += 1;
        }
        if cur - int_start > 1 && bytes[int_start] == BYTE_ZERO {
            return None;
        }
        let is_float: bool =
            cur < len && (bytes[cur] == b'.' || bytes[cur] == b'e' || bytes[cur] == b'E');
        if !is_float && !overflow {
            *pos = cur;
            if neg {
                let signed: i64 = if acc == (i64::MAX as u64) + 1 {
                    i64::MIN
                } else if acc <= i64::MAX as u64 {
                    -(acc as i64)
                } else {
                    return None;
                };
                return Some(Value::Number(Number::from(signed)));
            }
            return Some(Value::Number(Number::from(acc)));
        }
        while cur < len {
            let b: u8 = bytes[cur];
            if b.is_ascii_digit() || b == b'.' || b == b'e' || b == b'E' || b == b'+' || b == b'-' {
                cur += 1;
            } else {
                break;
            }
        }
        let raw: &str = from_utf8(&bytes[start..cur]).ok()?;
        let parsed: f64 = raw.parse::<f64>().ok()?;
        let num: Number = Number::from_f64(parsed)?;
        *pos = cur;
        return Some(Value::Number(num));
    }
    None
}

/// Parses a flat scalar `"variables"` JSON object (`null`, `{}`, or `{"k": scalar, ...}`) without `serde_json`.
///
/// # Arguments
///
/// - `&[u8]` - JSON envelope bytes.
/// - `&mut usize` - Cursor positioned at the start of the `"variables"` value.
///
/// # Returns
///
/// - `Option<Option<Map<String, Value>>>` - `Some(None)` when empty/null, `Some(Some(map))` for flat scalars, or `None` to fall back.
#[inline]
pub(crate) fn parse_fast_json_flat_vars(
    bytes: &[u8],
    pos: &mut usize,
) -> Option<Option<Map<String, Value>>> {
    let len: usize = bytes.len();
    let mut cur: usize = *pos;
    if bytes.get(cur..cur + JSON_LITERAL_NULL.len()) == Some(JSON_LITERAL_NULL) {
        *pos = cur + JSON_LITERAL_NULL.len();
        return Some(None);
    }
    if cur >= len || bytes[cur] != b'{' {
        return None;
    }
    cur = skip_json_ws(bytes, cur + 1);
    if cur < len && bytes[cur] == b'}' {
        *pos = cur + 1;
        return Some(None);
    }
    let mut vars: Map<String, Value> = Map::new();
    loop {
        let key: &str = parse_fast_json_str(bytes, &mut cur)?;
        cur = skip_json_ws(bytes, cur);
        if cur >= len || bytes[cur] != b':' {
            return None;
        }
        cur = skip_json_ws(bytes, cur + 1);
        let val: Value = parse_fast_json_scalar(bytes, &mut cur)?;
        let _: Option<Value> = vars.insert(key.to_owned(), val);
        cur = skip_json_ws(bytes, cur);
        if cur >= len {
            return None;
        }
        if bytes[cur] == b',' {
            cur = skip_json_ws(bytes, cur + 1);
            continue;
        }
        if bytes[cur] == b'}' {
            *pos = cur + 1;
            return Some(Some(vars));
        }
        return None;
    }
}

/// Extracts a zero-copy GraphQL `query` string and optional flat scalar `variables` map from one JSON POST object starting at `*pos`.
///
/// Advances `*pos` past the closing `}` and trailing RFC 8259 whitespace when matched.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw HTTP POST request body bytes.
/// - `&mut usize` - Byte cursor positioned at or before the object's opening `{`.
///
/// # Returns
///
/// - `Option<FastGraphQlPostItem<'a>>` - Borrowed query and optional flat variables map on fast-path match.
#[inline]
pub(crate) fn try_extract_fast_graphql_post_at<'a>(
    body: &'a [u8],
    pos: &mut usize,
) -> Option<FastGraphQlPostItem<'a>> {
    let len: usize = body.len();
    let mut cur: usize = skip_json_ws(body, *pos);
    if cur >= len || body[cur] != b'{' {
        return None;
    }
    cur = skip_json_ws(body, cur + 1);
    let mut query: Option<&'a str> = None;
    let mut vars: Option<Map<String, Value>> = None;
    let mut saw_vars: bool = false;
    loop {
        let key: &'a str = parse_fast_json_str(body, &mut cur)?;
        cur = skip_json_ws(body, cur);
        if cur >= len || body[cur] != b':' {
            return None;
        }
        cur = skip_json_ws(body, cur + 1);
        match key.as_bytes() {
            JSON_KEY_QUERY => {
                if query.is_some() {
                    return None;
                }
                query = Some(parse_fast_json_str(body, &mut cur)?);
            }
            JSON_KEY_OPERATION_NAME => {
                if body.get(cur..cur + JSON_LITERAL_NULL.len()) == Some(JSON_LITERAL_NULL) {
                    cur += JSON_LITERAL_NULL.len();
                } else {
                    let _: &'a str = parse_fast_json_str(body, &mut cur)?;
                }
            }
            JSON_KEY_VARIABLES => {
                if saw_vars {
                    return None;
                }
                saw_vars = true;
                vars = parse_fast_json_flat_vars(body, &mut cur)?;
            }
            _ => return None,
        }
        cur = skip_json_ws(body, cur);
        if cur >= len {
            return None;
        }
        if body[cur] == b',' {
            cur = skip_json_ws(body, cur + 1);
            continue;
        }
        if body[cur] == b'}' {
            *pos = skip_json_ws(body, cur + 1);
            return query.map(|q: &'a str| (q, vars));
        }
        return None;
    }
}

/// Extracts a zero-copy GraphQL `query` string and optional flat scalar `variables` map from simple JSON POST envelopes without `serde_json`.
///
/// Handles `{"query":"..."}` with optional `"operationName": null|"..."` and optional
/// `"variables": null|{}|{"k": scalar, ...}` in any key order when no backslash escapes appear.
/// Returns `None` for nested variables, escaped strings, or malformed payloads so the caller falls
/// back cleanly to `serde_json::from_slice::<GraphqlRequest>`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP POST request body bytes.
///
/// # Returns
///
/// - `Option<FastGraphQlPostItem<'_>>` - Borrowed query string and optional flat variables map.
#[inline]
pub(crate) fn try_extract_fast_graphql_post(body: &[u8]) -> Option<FastGraphQlPostItem<'_>> {
    let mut pos: usize = 0;
    let extracted: FastGraphQlPostItem<'_> = try_extract_fast_graphql_post_at(body, &mut pos)?;
    if pos == body.len() {
        Some(extracted)
    } else {
        None
    }
}

/// Extracts zero-copy GraphQL `query` strings and optional flat scalar `variables` maps from a simple non-empty JSON POST batch array.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw HTTP POST request body bytes starting with optional whitespace and `[`.
///
/// # Returns
///
/// - `Option<Vec<FastGraphQlPostItem<'a>>>` - Borrowed queries and flat variable maps when every batch item qualifies.
#[inline]
pub(crate) fn try_extract_fast_graphql_batch<'a>(
    body: &'a [u8],
) -> Option<Vec<FastGraphQlPostItem<'a>>> {
    let len: usize = body.len();
    let mut pos: usize = skip_json_ws(body, 0);
    if pos >= len || body[pos] != b'[' {
        return None;
    }
    pos = skip_json_ws(body, pos + 1);
    if pos >= len || body[pos] == b']' {
        return None;
    }
    let mut items: Vec<FastGraphQlPostItem<'a>> = Vec::with_capacity(4);
    loop {
        let item: FastGraphQlPostItem<'a> = try_extract_fast_graphql_post_at(body, &mut pos)?;
        items.push(item);
        if pos >= len {
            return None;
        }
        if body[pos] == b',' {
            pos = skip_json_ws(body, pos + 1);
            continue;
        }
        if body[pos] == b']' {
            pos = skip_json_ws(body, pos + 1);
            if pos == len {
                return Some(items);
            }
            return None;
        }
        return None;
    }
}

/// Appends a JSON-quoted string directly into `out` using 16-byte NEON/SSE2 clean-span scanning.
///
/// # Arguments
///
/// - `&str` - UTF-8 string value to serialize.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_json_str_simd(text: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    let bytes: &[u8] = text.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        let rel: usize = find_json_str_special(&bytes[pos..]);
        if rel > 0 {
            out.extend_from_slice(&bytes[pos..pos + rel]);
            pos += rel;
        }
        if pos >= len {
            break;
        }
        let b: u8 = bytes[pos];
        match b {
            b'"' => out.extend_from_slice(JSON_ESC_QUOTE),
            b'\\' => out.extend_from_slice(JSON_ESC_BACKSLASH),
            0x08 => out.extend_from_slice(JSON_ESC_BS),
            0x0C => out.extend_from_slice(JSON_ESC_FF),
            b'\n' => out.extend_from_slice(JSON_ESC_LF),
            b'\r' => out.extend_from_slice(JSON_ESC_CR),
            b'\t' => out.extend_from_slice(JSON_ESC_TAB),
            _ => {
                out.extend_from_slice(JSON_ESC_UNICODE_PREFIX);
                out.push(HEX_DIGITS[(b >> 4) as usize]);
                out.push(HEX_DIGITS[(b & 0x0F) as usize]);
            }
        }
        pos += 1;
    }
    out.push(b'"');
}

/// Writes a scalar leaf JSON [`Value`] directly into `out` without `serde_json::to_writer` overhead.
///
/// # Arguments
///
/// - `&Value` - JSON value to serialize.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_json_value_fast(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Null => out.extend_from_slice(JSON_LITERAL_NULL),
        Value::Bool(true) => out.extend_from_slice(JSON_LITERAL_TRUE),
        Value::Bool(false) => out.extend_from_slice(JSON_LITERAL_FALSE),
        Value::Number(num) => {
            if let Some(u) = num.as_u64() {
                let mut buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
                let slice: &[u8] = format_u64_uninit(u, &mut buf);
                out.extend_from_slice(slice);
            } else if let Some(i) = num.as_i64() {
                out.push(b'-');
                let mag: u64 = i.unsigned_abs();
                let mut buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
                let slice: &[u8] = format_u64_uninit(mag, &mut buf);
                out.extend_from_slice(slice);
            } else {
                let _: Result<(), Error> = to_writer(&mut *out, num);
            }
        }
        Value::String(s) => write_json_str_simd(s, out),
        other => {
            let _: Result<(), Error> = to_writer(&mut *out, other);
        }
    }
}

/// Reports whether every [`CachedFieldSelection`] in `fields` has a distinct `response_key`.
///
/// # Arguments
///
/// - `&[CachedFieldSelection]` - Sibling cached field selections.
///
/// # Returns
///
/// - `bool` - `true` when all response keys are unique.
#[inline]
pub(crate) fn has_unique_response_keys(fields: &[CachedFieldSelection]) -> bool {
    let len: usize = fields.len();
    let mut i: usize = 0;
    while i < len {
        let key: &str = fields[i].response_key.as_str();
        let mut j: usize = i + 1;
        while j < len {
            if fields[j].response_key.as_str() == key {
                return false;
            }
            j += 1;
        }
        i += 1;
    }
    true
}

/// Streams a borrowed projected GraphQL [`Value`] directly into `out` without mutating or removing from JSON maps.
///
/// # Arguments
///
/// - `&Value` - Borrowed value produced by a field resolver.
/// - `&[CachedFieldSelection]` - Requested sub-field templates.
/// - `bool` - `true` when sibling sub-fields share the same schema field name.
/// - `bool` - `true` when sibling sub-fields have distinct response keys.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_projected_json_ref(
    value: &Value,
    sub_fields: &[CachedFieldSelection],
    has_duplicate_names: bool,
    has_unique_sub_keys: bool,
    out: &mut Vec<u8>,
) {
    if sub_fields.is_empty() {
        write_json_value_fast(value, out);
        return;
    }
    match value {
        Value::Object(map) if has_unique_sub_keys => {
            out.push(b'{');
            for (idx, sel) in sub_fields.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                out.extend_from_slice(&sel.key_json_prefix);
                if let Some(child) = map.get(sel.name.as_str()) {
                    write_projected_json_ref(
                        child,
                        &sel.sub_fields,
                        sel.has_duplicate_sub_names,
                        sel.has_unique_sub_response_keys,
                        out,
                    );
                } else {
                    out.extend_from_slice(GRAPHQL_VALUE_NULL);
                }
            }
            out.push(b'}');
        }
        Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_projected_json_ref(
                    item,
                    sub_fields,
                    has_duplicate_names,
                    has_unique_sub_keys,
                    out,
                );
            }
            out.push(b']');
        }
        other => {
            let projected: Value =
                project_cached_selection(other.clone(), sub_fields, has_duplicate_names);
            let _: Result<(), Error> = to_writer(&mut *out, &projected);
        }
    }
}

/// Streams a projected GraphQL [`Value`] directly into `out` without allocating intermediate JSON maps.
///
/// # Arguments
///
/// - `Value` - Value produced by a field resolver.
/// - `&[CachedFieldSelection]` - Requested sub-field templates.
/// - `bool` - `true` when sibling sub-fields share the same schema field name.
/// - `bool` - `true` when sibling sub-fields have distinct response keys.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_projected_json(
    value: Value,
    sub_fields: &[CachedFieldSelection],
    has_duplicate_names: bool,
    has_unique_sub_keys: bool,
    out: &mut Vec<u8>,
) {
    write_projected_json_ref(
        &value,
        sub_fields,
        has_duplicate_names,
        has_unique_sub_keys,
        out,
    );
}

/// Evaluates a [`CachedArgValue`] against request variables into a concrete JSON [`Value`].
///
/// # Arguments
///
/// - `&CachedArgValue` - Cached argument template node.
/// - `&Map<String, Value>` - Request variable bindings.
///
/// # Returns
///
/// - `Value` - Concrete JSON value.
#[inline]
pub(crate) fn resolve_cached_arg(val: &CachedArgValue, vars: &Map<String, Value>) -> Value {
    match val {
        CachedArgValue::Static(v) => v.clone(),
        CachedArgValue::Var(name) => vars.get(name).cloned().unwrap_or(Value::Null),
        CachedArgValue::Array(items) => Value::Array(
            items
                .iter()
                .map(|item: &CachedArgValue| resolve_cached_arg(item, vars))
                .collect(),
        ),
        CachedArgValue::Object(entries) => {
            let mut obj: Map<String, Value> = Map::with_capacity(entries.len());
            for (k, v) in entries {
                let _: Option<Value> = obj.insert(k.clone(), resolve_cached_arg(v, vars));
            }
            Value::Object(obj)
        }
    }
}

/// Parses a GraphQL value literal or `$variable` reference through a monomorphized [`GraphqlAstBuilder`].
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor.
/// - `usize` - Remaining nesting depth guard.
///
/// # Returns
///
/// - `Result<B::ArgVal, String>` - Parsed value node or syntax error.
pub(crate) fn parse_value_with<B>(
    builder: &B,
    src: &[u8],
    pos: &mut usize,
    depth_left: usize,
) -> Result<B::ArgVal, String>
where
    B: GraphqlAstBuilder,
{
    if depth_left == 0 {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() {
        return Err(ERR_UNEXPECTED_EOF_VALUE.to_owned());
    }
    let b: u8 = src[*pos];
    if b == b'$' {
        *pos += 1;
        let var_bytes: &[u8] =
            parse_ident_bytes(src, pos).ok_or_else(|| ERR_EXPECTED_VAR_NAME.to_owned())?;
        let var_name: &str = unsafe { from_utf8_unchecked(var_bytes) };
        return Ok(builder.resolve_var(var_name));
    }
    if b == b'"' {
        *pos += 1;
        let mut out: String = String::new();
        let mut seg_start: usize = *pos;
        while *pos < src.len() {
            let rel: usize = find_quote_or_backslash(&src[*pos..]);
            *pos += rel;
            if *pos >= src.len() {
                break;
            }
            let ch: u8 = src[*pos];
            if ch == b'"' {
                if seg_start < *pos
                    && let Ok(chunk) = from_utf8(&src[seg_start..*pos])
                {
                    out.push_str(chunk);
                }
                *pos += 1;
                return Ok(builder.make_static(Value::String(out)));
            }
            if seg_start < *pos
                && let Ok(chunk) = from_utf8(&src[seg_start..*pos])
            {
                out.push_str(chunk);
            }
            *pos += 1;
            if *pos < src.len() {
                let esc: u8 = src[*pos];
                *pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
                seg_start = *pos;
            }
        }
        return Err(ERR_UNTERMINATED_STRING.to_owned());
    }
    if b == b'[' {
        *pos += 1;
        let mut acc: B::ArrayAcc = builder.new_array();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b']' {
                *pos += 1;
                return Ok(builder.finish_array(acc));
            }
            let elem: B::ArgVal = parse_value_with(builder, src, pos, depth_left - 1)?;
            builder.push_array(&mut acc, elem);
        }
    }
    if b == b'{' {
        *pos += 1;
        let mut acc: B::ObjectAcc = builder.new_object();
        loop {
            skip_trivia(src, pos);
            if *pos < src.len() && src[*pos] == b'}' {
                *pos += 1;
                return Ok(builder.finish_object(acc));
            }
            let key: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_OBJ_KEY.to_owned())?;
            skip_trivia(src, pos);
            if *pos >= src.len() || src[*pos] != b':' {
                return Err(ERR_EXPECTED_OBJ_COLON.to_owned());
            }
            *pos += 1;
            let val: B::ArgVal = parse_value_with(builder, src, pos, depth_left - 1)?;
            builder.insert_object(&mut acc, key, val);
        }
    }
    if b == b'-' || b.is_ascii_digit() {
        let start: usize = *pos;
        let neg: bool = b == b'-';
        if neg {
            *pos += 1;
        }
        let digit_start: usize = *pos;
        let mut is_float: bool = false;
        let mut acc: u64 = 0;
        let mut overflow: bool = false;
        while *pos < src.len() {
            let c: u8 = src[*pos];
            let d: u8 = c.wrapping_sub(BYTE_ZERO);
            if d <= 9 {
                if !is_float && !overflow {
                    match acc
                        .checked_mul(10)
                        .and_then(|v: u64| v.checked_add(u64::from(d)))
                    {
                        Some(next) => acc = next,
                        None => overflow = true,
                    }
                }
                *pos += 1;
            } else if c == b'.' || c == b'e' || c == b'E' || c == b'+' || c == b'-' {
                is_float = true;
                *pos += 1;
            } else {
                break;
            }
        }
        if !is_float {
            if *pos == digit_start || overflow {
                return Err(ERR_INVALID_INT.to_owned());
            }
            let signed: i64 = if neg {
                if acc == (i64::MAX as u64) + 1 {
                    i64::MIN
                } else if acc <= i64::MAX as u64 {
                    -(acc as i64)
                } else {
                    return Err(ERR_INVALID_INT.to_owned());
                }
            } else if acc <= i64::MAX as u64 {
                acc as i64
            } else {
                return Err(ERR_INVALID_INT.to_owned());
            };
            return Ok(builder.make_static(Value::Number(Number::from(signed))));
        }
        let raw: &str = from_utf8(&src[start..*pos]).map_err(|_| ERR_INVALID_NUMBER.to_owned())?;
        let n: f64 = raw
            .parse::<f64>()
            .map_err(|_| ERR_INVALID_FLOAT.to_owned())?;
        let num: Number = Number::from_f64(n).ok_or_else(|| ERR_NON_FINITE_FLOAT.to_owned())?;
        return Ok(builder.make_static(Value::Number(num)));
    }
    let ident_bytes: &[u8] =
        parse_ident_bytes_at(src, pos).ok_or_else(|| ERR_UNEXPECTED_TOKEN.to_owned())?;
    let val: Value = if ident_bytes == KW_TRUE.as_bytes() {
        Value::Bool(true)
    } else if ident_bytes == KW_FALSE.as_bytes() {
        Value::Bool(false)
    } else if ident_bytes == KW_NULL.as_bytes() {
        Value::Null
    } else {
        Value::String(unsafe { String::from_utf8_unchecked(ident_bytes.to_vec()) })
    };
    Ok(builder.make_static(val))
}

/// Parses a GraphQL selection set through a monomorphized [`GraphqlAstBuilder`] enforcing depth and complexity limits.
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&[u8]` - Source query bytes.
/// - `&mut usize` - Current byte cursor positioned at `{`.
/// - `usize` - Current nesting depth (starting at `1`).
/// - `usize` - Maximum allowed nesting depth.
/// - `&mut usize` - Running total selected field counter.
/// - `usize` - Maximum allowed selected fields.
///
/// # Returns
///
/// - `Result<(Vec<B::Field>, bool), String>` - Parsed fields and whether any sibling names collide.
pub(crate) fn parse_selection_set_with<B>(
    builder: &B,
    src: &[u8],
    pos: &mut usize,
    depth: usize,
    max_depth: usize,
    field_count: &mut usize,
    max_fields: usize,
) -> Result<(Vec<B::Field>, bool), String>
where
    B: GraphqlAstBuilder,
{
    if depth > max_depth {
        return Err(ERR_DEPTH_EXCEEDED.to_owned());
    }
    skip_trivia(src, pos);
    if *pos >= src.len() || src[*pos] != b'{' {
        return Err(ERR_EXPECTED_LBRACE.to_owned());
    }
    *pos += 1;
    let mut fields: Vec<B::Field> = Vec::new();
    let mut has_duplicate_names: bool = false;
    loop {
        skip_trivia(src, pos);
        if *pos >= src.len() {
            return Err(ERR_UNCLOSED_SELECTION.to_owned());
        }
        if src[*pos] == b'}' {
            *pos += 1;
            return Ok((fields, has_duplicate_names));
        }
        *field_count += 1;
        if *field_count > max_fields {
            return Err(ERR_COMPLEXITY_EXCEEDED.to_owned());
        }
        let first_ident: String =
            parse_ident_at(src, pos).ok_or_else(|| ERR_EXPECTED_FIELD_NAME.to_owned())?;
        skip_trivia(src, pos);
        let (alias, name): (Option<String>, String) = if *pos < src.len() && src[*pos] == b':' {
            *pos += 1;
            let actual: String =
                parse_ident(src, pos).ok_or_else(|| ERR_EXPECTED_ALIAS_TARGET.to_owned())?;
            skip_trivia(src, pos);
            (Some(first_ident), actual)
        } else {
            (None, first_ident)
        };
        builder.check_duplicate_name(&fields, &name, &mut has_duplicate_names);
        let mut args_acc: B::ArgsAcc = builder.new_args();
        if *pos < src.len() && src[*pos] == b'(' {
            *pos += 1;
            loop {
                skip_trivia(src, pos);
                if *pos < src.len() && src[*pos] == b')' {
                    *pos += 1;
                    break;
                }
                let arg_name: String =
                    parse_ident_at(src, pos).ok_or_else(|| ERR_EXPECTED_ARG_NAME.to_owned())?;
                skip_trivia(src, pos);
                if *pos >= src.len() || src[*pos] != b':' {
                    return Err(ERR_EXPECTED_ARG_COLON.to_owned());
                }
                *pos += 1;
                let arg_val: B::ArgVal = parse_value_with(builder, src, pos, max_depth)?;
                builder.insert_arg(&mut args_acc, arg_name, arg_val);
            }
            skip_trivia(src, pos);
        }
        let (sub_fields, has_duplicate_sub_names): (Vec<B::Field>, bool) =
            if *pos < src.len() && src[*pos] == b'{' {
                parse_selection_set_with(
                    builder,
                    src,
                    pos,
                    depth + 1,
                    max_depth,
                    field_count,
                    max_fields,
                )?
            } else {
                (Vec::new(), false)
            };
        fields.push(builder.build_field(
            alias,
            name,
            args_acc,
            sub_fields,
            has_duplicate_sub_names,
        ));
    }
}

/// Parses a GraphQL operation header and root selection set through a monomorphized [`GraphqlAstBuilder`].
///
/// # Arguments
///
/// - `&B` - AST builder implementation.
/// - `&str` - GraphQL query document string.
/// - `usize` - Maximum nesting depth.
/// - `usize` - Maximum total field selections.
///
/// # Returns
///
/// - `Result<B::Operation, String>` - Parsed operation AST or syntax/limit error.
pub(crate) fn parse_document_with<B>(
    builder: &B,
    query: &str,
    max_depth: usize,
    max_fields: usize,
) -> Result<B::Operation, String>
where
    B: GraphqlAstBuilder,
{
    let src: &[u8] = query.as_bytes();
    let mut pos: usize = 0;
    skip_trivia(src, &mut pos);
    if pos >= src.len() {
        return Err(ERR_MISSING_QUERY.to_owned());
    }
    let mut kind: OperationKind = OperationKind::Query;
    let mut name: Option<String> = None;
    if src[pos] != b'{' {
        let kw_bytes: &[u8] =
            parse_ident_bytes_at(src, &mut pos).ok_or_else(|| ERR_EXPECTED_OPERATION.to_owned())?;
        kind = if kw_bytes == KW_QUERY.as_bytes() {
            OperationKind::Query
        } else if kw_bytes == KW_MUTATION.as_bytes() {
            OperationKind::Mutation
        } else {
            let kw: &str = unsafe { from_utf8_unchecked(kw_bytes) };
            return Err(format!("unsupported GraphQL operation keyword: {kw}"));
        };
        skip_trivia(src, &mut pos);
        if pos < src.len() && GRAPHQL_IDENT_START_LUT[src[pos] as usize] {
            name = parse_ident_at(src, &mut pos);
            skip_trivia(src, &mut pos);
        }
        if pos < src.len() && src[pos] == b'(' {
            let mut paren_depth: usize = 1;
            pos += 1;
            while pos < src.len() && paren_depth > 0 {
                if src[pos] == b'(' {
                    paren_depth += 1;
                } else if src[pos] == b')' {
                    paren_depth -= 1;
                }
                pos += 1;
            }
        }
    }
    let mut field_count: usize = 0;
    let (selections, _): (Vec<B::Field>, bool) = parse_selection_set_with(
        builder,
        src,
        &mut pos,
        1,
        max_depth.max(1),
        &mut field_count,
        max_fields.max(1),
    )?;
    Ok(builder.build_operation(kind, name, selections))
}

/// Parses a GraphQL operation document into a reusable variable-parameterized [`CachedOperation`].
///
/// # Arguments
///
/// - `&str` - GraphQL query document string.
/// - `usize` - Maximum nesting depth.
/// - `usize` - Maximum total field selections.
///
/// # Returns
///
/// - `Result<CachedOperation, String>` - Reusable operation AST or syntax/limit error.
pub(crate) fn parse_cached_graphql_document(
    query: &str,
    max_depth: usize,
    max_fields: usize,
) -> Result<CachedOperation, String> {
    parse_document_with(&CachedGraphqlBuilder, query, max_depth, max_fields)
}

/// Projects a JSON value according to cached sub-field selections, moving subtrees without cloning when names are unique.
///
/// # Arguments
///
/// - `Value` - Value produced by a field resolver.
/// - `&[CachedFieldSelection]` - Requested sub-field templates (empty returns `value` unchanged).
/// - `bool` - `true` when sibling selections reference the same field name more than once.
///
/// # Returns
///
/// - `Value` - Projected JSON value.
pub(crate) fn project_cached_selection(
    value: Value,
    sub_fields: &[CachedFieldSelection],
    has_duplicate_names: bool,
) -> Value {
    if sub_fields.is_empty() {
        return value;
    }
    match value {
        Value::Object(mut map) => {
            let mut out: Map<String, Value> = Map::with_capacity(sub_fields.len());
            for sel in sub_fields {
                let child: Value = if has_duplicate_names {
                    map.get(sel.name.as_str()).cloned().unwrap_or(Value::Null)
                } else {
                    map.remove(sel.name.as_str()).unwrap_or(Value::Null)
                };
                let projected: Value =
                    project_cached_selection(child, &sel.sub_fields, sel.has_duplicate_sub_names);
                let _: Option<Value> = out.insert(sel.response_key.clone(), projected);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item: Value| project_cached_selection(item, sub_fields, has_duplicate_names))
                .collect(),
        ),
        other => other,
    }
}
