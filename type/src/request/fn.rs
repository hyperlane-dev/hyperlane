use super::*;

/// Resolves the transfer coding of an HTTP/1.1 request.
///
/// # Arguments
///
/// - `&VecDeque<String>` - The values in wire order.
/// # Returns
///
/// - `Result<RequestFraming, RequestError>` - Chunked framing or the reason it cannot be decoded.
#[cold]
pub(super) fn parse_transfer_encoding(
    values: &VecDeque<String>,
) -> Result<RequestFraming, RequestError> {
    let invalid: RequestError = RequestError::HttpRead(HttpStatus::BadRequest);
    let mut chunked: bool = false;
    let mut unsupported: bool = false;
    for value in values {
        for item in value.split(COMMA_U8 as char) {
            let coding: &str = item.trim_matches(HTTP_HEADER_OPTIONAL_WHITESPACE);
            if coding.is_empty() {
                continue;
            }
            if chunked {
                return Err(invalid);
            }
            if coding.eq_ignore_ascii_case(CHUNKED) {
                chunked = true;
            } else if coding.bytes().all(|byte: u8| {
                byte.is_ascii_alphanumeric() || HTTP_HEADER_TOKEN_PUNCTUATION.contains(&byte)
            }) {
                unsupported = true;
            } else {
                return Err(invalid);
            }
        }
    }
    if !chunked {
        return Err(invalid);
    }
    if unsupported {
        return Err(RequestError::HttpRead(HttpStatus::NotImplemented));
    }
    Ok(RequestFraming::Chunked)
}

/// Reads one LF-terminated HTTP line with a strict upper bound to prevent unbounded memory growth.
///
/// # Arguments
///
/// - `&mut R` - The buffered reader to consume from.
/// - `&mut String` - The destination string buffer (cleared before reading).
/// - `usize` - The maximum line length in bytes (`usize::MAX` disables the cap).
/// - `RequestError` - The error returned when the line exceeds `max_len`.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - The number of bytes read (`0` on clean EOF), or a limit/UTF-8/I/O error.
pub(crate) async fn read_http_line_bounded<R>(
    reader: &mut R,
    out: &mut String,
    max_len: usize,
    overflow_error: RequestError,
) -> Result<usize, RequestError>
where
    R: AsyncBufReadExt + Unpin,
{
    out.clear();
    let available: &[u8] = reader.fill_buf().await?;
    if available.is_empty() {
        return Ok(0);
    }
    let scan_len: usize = available.len().min(max_len);
    if let Some(newline) = find_byte_swar(&available[..scan_len], BR_U8) {
        let consumed: usize = newline + 1;
        let line_bytes: &[u8] = &available[..consumed];
        let text: &str = if line_bytes.is_ascii() {
            // SAFETY: `is_ascii()` guarantees every byte is `< 0x80`, which is valid UTF-8.
            unsafe { from_utf8_unchecked(line_bytes) }
        } else {
            from_utf8(line_bytes)
                .map_err(|_| RequestError::ReadConnection(HttpStatus::BadRequest))?
        };
        out.push_str(text);
        reader.consume(consumed);
        return Ok(consumed);
    }
    if scan_len >= max_len {
        return Err(overflow_error);
    }
    let mut raw: Vec<u8> = Vec::with_capacity(scan_len.saturating_add(64));
    raw.extend_from_slice(&available[..scan_len]);
    reader.consume(scan_len);
    loop {
        let available: &[u8] = reader.fill_buf().await?;
        if available.is_empty() {
            break;
        }
        let budget: usize = max_len - raw.len();
        let scan_len: usize = available.len().min(budget);
        let newline: Option<usize> = find_byte_swar(&available[..scan_len], BR_U8);
        let consumed: usize = newline.map_or(scan_len, |index: usize| index + 1);
        raw.extend_from_slice(&available[..consumed]);
        reader.consume(consumed);
        if newline.is_some() {
            break;
        }
        if raw.len() >= max_len {
            return Err(overflow_error);
        }
    }
    let text: &str =
        from_utf8(&raw).map_err(|_| RequestError::ReadConnection(HttpStatus::BadRequest))?;
    out.push_str(text);
    Ok(raw.len())
}

/// Validates an HTTP/1.1 `Host` header value per RFC 9110 Section 7.2 (`uri-host [ ":" port ]`).
///
/// Rejects userinfo (`@`), whitespace, path/query delimiters, control characters, and
/// malformed IPv6 bracket literals or ports.
///
/// # Arguments
///
/// - `&str` - The trimmed `Host` header value.
///
/// # Returns
///
/// - `bool` - `true` when the `Host` value is syntactically valid.
#[inline(always)]
pub(crate) fn is_valid_http_host(value: &str) -> bool {
    if value.is_empty() {
        return true;
    }
    let bytes: &[u8] = value.as_bytes();
    let port_part: Option<&[u8]> = if bytes[0] == LEFT_SQUARE_BRACKET_U8 {
        let Some(close_idx) = bytes
            .iter()
            .position(|byte: &u8| *byte == RIGHT_SQUARE_BRACKET_U8)
        else {
            return false;
        };
        let literal: &[u8] = &bytes[1..close_idx];
        if literal.is_empty()
            || !literal
                .iter()
                .all(|byte: &u8| byte.is_ascii_hexdigit() || *byte == COLON_U8 || *byte == POINT_U8)
        {
            return false;
        }
        let rest: &[u8] = &bytes[close_idx + 1..];
        if rest.is_empty() {
            None
        } else if let Some(port) = rest.strip_prefix(COLON_BYTES) {
            Some(port)
        } else {
            return false;
        }
    } else {
        let len: usize = bytes.len();
        let mut idx: usize = 0;
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let v_hi: uint8x16_t = vld1q_u8(HOST_REGNAME_NIBBLE_HI.as_ptr());
                let v_lo: uint8x16_t = vld1q_u8(HOST_REGNAME_NIBBLE_LO.as_ptr());
                let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                    let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                    if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                        break;
                    }
                    idx += 16;
                }
            }
        }
        let mut colon_pos: Option<usize> = None;
        while idx < len {
            let byte: u8 = bytes[idx];
            if byte == COLON_U8 {
                if idx == 0 {
                    return false;
                }
                colon_pos = Some(idx);
                break;
            }
            if !HTTP_HOST_REG_NAME_TABLE[byte as usize] {
                return false;
            }
            idx += 1;
        }
        colon_pos.map(|c: usize| &bytes[c + 1..])
    };
    if let Some(port) = port_part {
        if port.is_empty() {
            return false;
        }
        let mut acc: u32 = 0;
        for &byte in port {
            if !byte.is_ascii_digit() {
                return false;
            }
            acc = acc * 10 + u32::from(byte - ZERO_STR_U8);
            if acc > u32::from(u16::MAX) {
                return false;
            }
        }
    }
    true
}

/// Finds the first index of `needle` inside `bytes` using 16-byte SIMD (NEON/SSE2) or SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - The byte slice to search.
/// - `u8` - The target byte value.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_swar(bytes: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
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
                let eq: uint8x16_t = vceqq_u8(tail, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
        for (offset, &byte) in bytes.iter().enumerate() {
            if byte == needle {
                return Some(offset);
            }
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    {
        let len: usize = bytes.len();
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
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
        for (offset, &byte) in bytes.iter().enumerate() {
            if byte == needle {
                return Some(offset);
            }
        }
        None
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
        let mut idx: usize = 0;
        let (chunks16, rem16): (&[[u8; 16]], &[u8]) = bytes.as_chunks::<16>();
        for block in chunks16 {
            let lo_word: u64 = u64::from_le_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]) ^ repeat;
            let lo_mask: u64 = lo_word.wrapping_sub(SWAR_LO_ONES) & !lo_word & SWAR_HI_BITS;
            if lo_mask != 0 {
                return Some(idx + ((lo_mask.trailing_zeros() as usize) >> 3));
            }
            let hi_word: u64 = u64::from_le_bytes([
                block[8], block[9], block[10], block[11], block[12], block[13], block[14],
                block[15],
            ]) ^ repeat;
            let hi_mask: u64 = hi_word.wrapping_sub(SWAR_LO_ONES) & !hi_word & SWAR_HI_BITS;
            if hi_mask != 0 {
                return Some(idx + 8 + ((hi_mask.trailing_zeros() as usize) >> 3));
            }
            idx += 16;
        }
        let (chunks8, tail): (&[[u8; 8]], &[u8]) = rem16.as_chunks::<8>();
        for &block in chunks8 {
            let word: u64 = u64::from_le_bytes(block) ^ repeat;
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
            if mask != 0 {
                return Some(idx + ((mask.trailing_zeros() as usize) >> 3));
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

/// Scans an HTTP/1.1 header line for `:`, validating RFC 9110 tchar bytes and ASCII-lowercasing into `lower_buf`.
///
/// Uses a 16-byte SIMD (NEON/SSE2) fast path for common `[A-Za-z0-9_-]` header name prefixes and
/// finishes cleanly via `HTTP_HEADER_TOKEN_LOWER_TABLE` for the separator, rare token punctuation,
/// and names longer than `STACK_HEADER_KEY_LIMIT`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP header line without line terminator.
/// - `&mut [MaybeUninit<u8>; STACK_HEADER_KEY_LIMIT]` - Stack buffer receiving lowercased key bytes.
///
/// # Returns
///
/// - `Result<(usize, bool), RequestError>` - `(colon_pos, has_upper_overflow)` or `400 Bad Request`.
#[inline(always)]
pub(crate) fn scan_header_name_lower(
    raw_line: &[u8],
    lower_buf: &mut [MaybeUninit<u8>; STACK_HEADER_KEY_LIMIT],
) -> Result<(usize, bool), RequestError> {
    let len: usize = raw_line.len();
    let mut scan_idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let simd_limit: usize = len.min(STACK_HEADER_KEY_LIMIT);
        let src_ptr: *const u8 = raw_line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: NEON is mandatory on `aarch64`; `scan_idx + 16 <= simd_limit <= len` and `<= STACK_HEADER_KEY_LIMIT`.
        unsafe {
            let va_lo: uint8x16_t = vdupq_n_u8(b'a');
            let vz_lo: uint8x16_t = vdupq_n_u8(b'z');
            let va_hi: uint8x16_t = vdupq_n_u8(b'A');
            let vz_hi: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            let vbit5: uint8x16_t = vdupq_n_u8(0x20);
            while scan_idx + 16 <= simd_limit {
                let v: uint8x16_t = vld1q_u8(src_ptr.add(scan_idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(v, va_hi), vcleq_u8(v, vz_hi));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(v, va_lo), vcleq_u8(v, vz_lo));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(v, v0), vcleq_u8(v, v9));
                let is_sep: uint8x16_t = vorrq_u8(vceqq_u8(v, vdash), vceqq_u8(v, vunder));
                let is_fast: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_upper, is_lower), vorrq_u8(is_digit, is_sep));
                let lowered: uint8x16_t = vorrq_u8(v, vandq_u8(is_upper, vbit5));
                vst1q_u8(dst_ptr.add(scan_idx), lowered);
                let not_fast: uint8x16_t = vmvnq_u8(is_fast);
                if vmaxvq_u8(not_fast) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_fast), 4)),
                        0,
                    );
                    let pos: usize = scan_idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    if raw_line[pos] == COLON_U8 {
                        if pos == 0 {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        return Ok((pos, false));
                    }
                    scan_idx = pos;
                    break;
                }
                scan_idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let simd_limit: usize = len.min(STACK_HEADER_KEY_LIMIT);
        let src_ptr: *const u8 = raw_line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: SSE2 is mandatory on `x86_64`; `scan_idx + 16 <= simd_limit <= len` and `<= STACK_HEADER_KEY_LIMIT`.
        unsafe {
            let va_lo_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vz_lo_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let va_hi_m1: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vz_hi_p1: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let vbit5: __m128i = _mm_set1_epi8(0x20);
            while scan_idx + 16 <= simd_limit {
                let v: __m128i = _mm_loadu_si128(src_ptr.add(scan_idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(v, va_hi_m1), _mm_cmplt_epi8(v, vz_hi_p1));
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(v, va_lo_m1), _mm_cmplt_epi8(v, vz_lo_p1));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(v, v0_m1), _mm_cmplt_epi8(v, v9_p1));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(v, vdash), _mm_cmpeq_epi8(v, vunder));
                let is_fast: __m128i = _mm_or_si128(
                    _mm_or_si128(is_upper, is_lower),
                    _mm_or_si128(is_digit, is_sep),
                );
                let lowered: __m128i = _mm_or_si128(v, _mm_and_si128(is_upper, vbit5));
                _mm_storeu_si128(dst_ptr.add(scan_idx).cast::<__m128i>(), lowered);
                let non_fast_mask: u32 = (!(_mm_movemask_epi8(is_fast) as u32)) & 0xFFFF;
                if non_fast_mask != 0 {
                    let pos: usize = scan_idx + (non_fast_mask.trailing_zeros() as usize);
                    if raw_line[pos] == COLON_U8 {
                        if pos == 0 {
                            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
                        }
                        return Ok((pos, false));
                    }
                    scan_idx = pos;
                    break;
                }
                scan_idx += 16;
            }
        }
    }
    let mut colon_pos: usize = len;
    let mut has_upper: bool = false;
    while scan_idx < len {
        let byte: u8 = raw_line[scan_idx];
        let lowered: u8 = HTTP_HEADER_TOKEN_LOWER_TABLE[byte as usize];
        if lowered == 0 {
            if byte == COLON_U8 {
                colon_pos = scan_idx;
                break;
            }
            return Err(RequestError::HttpRead(HttpStatus::BadRequest));
        }
        if scan_idx < STACK_HEADER_KEY_LIMIT {
            lower_buf[scan_idx].write(lowered);
        } else if lowered != byte {
            has_upper = true;
        }
        scan_idx += 1;
    }
    if colon_pos == 0 || colon_pos == len {
        return Err(RequestError::HttpRead(HttpStatus::BadRequest));
    }
    Ok((colon_pos, has_upper))
}

/// Outlined slow path validating header value bytes that contain tabs, obs-text, or forbidden controls.
///
/// # Arguments
///
/// - `&[u8]` - Remaining header value bytes starting at the first non-printable-ASCII byte.
///
/// # Returns
///
/// - `Option<bool>` - `Some(true)` if valid ASCII (with tabs), `Some(false)` if valid with obs-text, or `None` if invalid.
#[cold]
#[inline(never)]
fn validate_header_value_slow(bytes: &[u8]) -> Option<bool> {
    let mut non_ascii: u8 = 0;
    for &byte in bytes {
        if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
            return None;
        }
        non_ascii |= byte & 0x80;
    }
    Some(non_ascii == 0)
}

/// Validates an HTTP header field value slice and reports whether it is pure ASCII.
///
/// Uses a 16-byte SIMD (NEON/SSE2) printable-ASCII fast path (`0x20..=0x7E`) for long values
/// and a branchless printable-ASCII register range check for short values, falling back to
/// `HTTP_HEADER_VALUE_VALID_TABLE` for tabs or obs-text (`>= 0x80`).
///
/// # Arguments
///
/// - `&[u8]` - The raw field value bytes after the colon.
///
/// # Returns
///
/// - `Option<bool>` - `Some(true)` if valid pure ASCII, `Some(false)` if valid with non-ASCII bytes, or `None` if forbidden control bytes exist.
#[inline(always)]
pub(crate) fn validate_header_value_swar(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < 16 {
        for (idx, &byte) in bytes.iter().enumerate() {
            if byte.wrapping_sub(0x20) > 0x5E {
                return validate_header_value_slow(&bytes[idx..]);
            }
        }
        return Some(true);
    }
    let mut non_ascii: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let (chunks, tail): (&[[u8; 16]], &[u8]) = bytes.as_chunks::<16>();
        // SAFETY: NEON is mandatory on `aarch64`; every chunk pointer has 16 valid bytes.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(0x20);
            let vmax: uint8x16_t = vdupq_n_u8(0x7E);
            for block in chunks {
                let v: uint8x16_t = vld1q_u8(block.as_ptr());
                let ok: uint8x16_t = vandq_u8(vcgeq_u8(v, vmin), vcleq_u8(v, vmax));
                if vminvq_u8(ok) != 0xFF {
                    for &byte in block {
                        if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                            return None;
                        }
                        non_ascii |= byte & 0x80;
                    }
                }
            }
        }
        for &byte in tail {
            if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                return None;
            }
            non_ascii |= byte & 0x80;
        }
        Some(non_ascii == 0)
    }
    #[cfg(target_arch = "x86_64")]
    {
        let (chunks, tail): (&[[u8; 16]], &[u8]) = bytes.as_chunks::<16>();
        // SAFETY: SSE2 is mandatory on `x86_64`; every chunk pointer has 16 valid bytes.
        unsafe {
            let vmin: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7F);
            for block in chunks {
                let v: __m128i = _mm_loadu_si128(block.as_ptr().cast::<__m128i>());
                let bad: __m128i = _mm_or_si128(_mm_cmplt_epi8(v, vmin), _mm_cmpeq_epi8(v, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    for &byte in block {
                        if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                            return None;
                        }
                        non_ascii |= byte & 0x80;
                    }
                }
            }
        }
        for &byte in tail {
            if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                return None;
            }
            non_ascii |= byte & 0x80;
        }
        Some(non_ascii == 0)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let invalid_or_non_printable: u64 =
                (word | word.wrapping_sub(SWAR_SPACES) | word.wrapping_add(SWAR_LO_ONES))
                    & SWAR_HI_BITS;
            if invalid_or_non_printable != 0 {
                for byte in block {
                    if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                        return None;
                    }
                    non_ascii |= byte & 0x80;
                }
            }
        }
        for &byte in tail {
            if !HTTP_HEADER_VALUE_VALID_TABLE[byte as usize] {
                return None;
            }
            non_ascii |= byte & 0x80;
        }
        Some(non_ascii == 0)
    }
}

/// Finds the first `&` or `=` byte inside `bytes` using 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Query or form-encoded byte slice to scan.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Byte offset and matched delimiter byte (`&` or `=`), or `None`.
#[inline(always)]
pub(crate) fn find_amp_or_eq(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vamp: uint8x16_t = vdupq_n_u8(AND_U8);
            let veq: uint8x16_t = vdupq_n_u8(EQUAL_U8);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vamp), vceqq_u8(chunk, veq));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    return Some((pos, bytes[pos]));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vamp: __m128i = _mm_set1_epi8(AND_U8 as i8);
            let veq: __m128i = _mm_set1_epi8(EQUAL_U8 as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vamp), _mm_cmpeq_epi8(chunk, veq));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    let pos: usize = idx + (mask.trailing_zeros() as usize);
                    return Some((pos, bytes[pos]));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let amp_rep: u64 = u64::from_ne_bytes([AND_U8; 8]);
        let eq_rep: u64 = u64::from_ne_bytes([EQUAL_U8; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let x_amp: u64 = word ^ amp_rep;
            let x_eq: u64 = word ^ eq_rep;
            let m_amp: u64 = x_amp.wrapping_sub(SWAR_LO_ONES) & !x_amp & SWAR_HI_BITS;
            let m_eq: u64 = x_eq.wrapping_sub(SWAR_LO_ONES) & !x_eq & SWAR_HI_BITS;
            let hit: u64 = m_amp | m_eq;
            if hit != 0 {
                let pos: usize = idx + ((hit.trailing_zeros() as usize) >> 3);
                return Some((pos, bytes[pos]));
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == AND_U8 || byte == EQUAL_U8 {
            return Some((idx, byte));
        }
        idx += 1;
    }
    None
}

/// Parses one entity-tag prefix without allocating or interpreting escapes.
///
/// # Arguments
///
/// - `&[u8]` - The input beginning with a strong or weak entity-tag.
///
/// # Returns
///
/// - `Option<(&[u8], &[u8])>` - The opaque value and unconsumed suffix, or `None` for invalid syntax.
pub(super) fn parse_entity_tag(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let bytes: &[u8] = input.strip_prefix(ENTITY_TAG_WEAK_PREFIX).unwrap_or(input);
    let opaque: &[u8] = bytes.strip_prefix(&[ENTITY_TAG_QUOTE])?;
    for (index, &byte) in opaque.iter().enumerate() {
        if byte == ENTITY_TAG_QUOTE {
            return Some((&opaque[..index], &opaque[index + 1..]));
        }
        if byte <= HTTP_HEADER_CONTROL_LIMIT || byte == HTTP_HEADER_DELETE {
            return None;
        }
    }
    None
}
