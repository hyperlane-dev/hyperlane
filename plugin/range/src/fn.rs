use super::*;

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to scan.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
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
        }
        for (offset, &byte) in bytes[idx..].iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut idx: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
        for (offset, &byte) in bytes[idx..].iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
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

/// Reports whether a single byte is permitted inside an RFC 9110 `bytes=` range specifier list.
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when `byte` is `'0'..='9'`, `'-'`, `','`, `' '`, or `'\t'`.
#[inline(always)]
pub(crate) fn is_range_spec_byte(byte: u8) -> bool {
    byte.is_ascii_digit()
        || byte == BYTE_DASH
        || byte == BYTE_COMMA
        || byte == BYTE_SPACE
        || byte == BYTE_TAB
}

/// Validates that every byte in `bytes` belongs to the RFC 9110 byte-range-spec alphabet using 16-byte SIMD or scalar fallback.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice following `bytes=`.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are digits, `'-'`, `','`, `' '`, or `'\t'`.
#[inline(always)]
pub(crate) fn validate_range_spec_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let v_zero: uint8x16_t = vdupq_n_u8(b'0');
            let v_nine: uint8x16_t = vdupq_n_u8(b'9');
            let v_dash: uint8x16_t = vdupq_n_u8(b'-');
            let v_comma: uint8x16_t = vdupq_n_u8(b',');
            let v_space: uint8x16_t = vdupq_n_u8(b' ');
            let v_tab: uint8x16_t = vdupq_n_u8(b'\t');
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_digit: uint8x16_t =
                    vandq_u8(vcgeq_u8(chunk, v_zero), vcleq_u8(chunk, v_nine));
                let is_punct: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, v_dash), vceqq_u8(chunk, v_comma));
                let is_ws: uint8x16_t = vorrq_u8(vceqq_u8(chunk, v_space), vceqq_u8(chunk, v_tab));
                let ok: uint8x16_t = vorrq_u8(is_digit, vorrq_u8(is_punct, is_ws));
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let v_before_zero: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v_after_nine: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let v_dash: __m128i = _mm_set1_epi8(b'-' as i8);
            let v_comma: __m128i = _mm_set1_epi8(b',' as i8);
            let v_space: __m128i = _mm_set1_epi8(b' ' as i8);
            let v_tab: __m128i = _mm_set1_epi8(b'\t' as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_digit: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(chunk, v_before_zero),
                    _mm_cmpgt_epi8(v_after_nine, chunk),
                );
                let is_punct: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, v_dash),
                    _mm_cmpeq_epi8(chunk, v_comma),
                );
                let is_ws: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_space), _mm_cmpeq_epi8(chunk, v_tab));
                let ok: __m128i = _mm_or_si128(is_digit, _mm_or_si128(is_punct, is_ws));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    bytes.iter().copied().all(is_range_spec_byte)
}

/// Trims leading and trailing ASCII OWS (`' '` and `'\t'`) from a byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Parses a non-empty ASCII decimal integer into `usize`, rejecting non-digits or overflow.
///
/// # Arguments
///
/// - `&[u8]` - ASCII digit bytes.
///
/// # Returns
///
/// - `Option<usize>` - Parsed integer, or `None` when empty, invalid, or overflowing.
#[inline(always)]
pub(crate) fn parse_ascii_usize(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    let mut value: usize = 0;
    for &byte in bytes {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(usize::from(byte - BYTE_ZERO))?;
    }
    Some(value)
}

/// Formats `value` as ASCII decimal digits into `buf` at `pos` using a 2-digit lookup table and `MaybeUninit`.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>]` - Destination uninitialized slice with at least `pos + 20` capacity.
/// - `usize` - Starting byte offset inside `buf`.
///
/// # Returns
///
/// - `usize` - Updated write offset after the appended digits.
#[inline(always)]
pub(crate) fn write_usize_uninit(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>],
    pos: usize,
) -> usize {
    if value < 10 {
        buf[pos].write(BYTE_ZERO + value as u8);
        return pos + 1;
    }
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut idx: usize = 20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        digits[idx].write(BYTE_ZERO + value as u8);
    }
    let len: usize = 20 - idx;
    let mut off: usize = 0;
    while off < len {
        let byte: u8 = unsafe { digits[idx + off].assume_init() };
        buf[pos + off].write(byte);
        off += 1;
    }
    pos + len
}

/// Formats `value` into a `MaybeUninit` stack buffer as a borrowed ASCII `&str`.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Caller-owned uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice.
#[inline(always)]
pub(crate) fn format_usize_stack(value: usize, buf: &mut [MaybeUninit<u8>; 20]) -> &str {
    let len: usize = write_usize_uninit(value, buf, 0);
    unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), len)) }
}

/// Formats `bytes <start>-<end>/<total>` into a `MaybeUninit` stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Inclusive start byte offset.
/// - `usize` - Inclusive end byte offset.
/// - `usize` - Total representation length in bytes.
/// - `&mut [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP]` - Caller-owned uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted `Content-Range` value.
#[inline(always)]
pub(crate) fn format_content_range_stack(
    start: usize,
    end: usize,
    total: usize,
    buf: &mut [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP],
) -> &str {
    let prefix: &[u8] = CONTENT_RANGE_BYTES_PREFIX.as_bytes();
    let mut pos: usize = 0;
    while pos < prefix.len() {
        buf[pos].write(prefix[pos]);
        pos += 1;
    }
    pos = write_usize_uninit(start, buf, pos);
    buf[pos].write(BYTE_DASH);
    pos = write_usize_uninit(end, buf, pos + 1);
    buf[pos].write(BYTE_SLASH);
    pos = write_usize_uninit(total, buf, pos + 1);
    unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), pos)) }
}

/// Formats `bytes */<total>` into a `MaybeUninit` stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Total representation length in bytes.
/// - `&mut [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP]` - Caller-owned uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted unsatisfiable `Content-Range` value.
#[inline(always)]
pub(crate) fn format_unsatisfiable_range_stack(
    total: usize,
    buf: &mut [MaybeUninit<u8>; CONTENT_RANGE_STACK_CAP],
) -> &str {
    let prefix: &[u8] = CONTENT_RANGE_UNSAT_PREFIX.as_bytes();
    let mut pos: usize = 0;
    while pos < prefix.len() {
        buf[pos].write(prefix[pos]);
        pos += 1;
    }
    pos = write_usize_uninit(total, buf, pos);
    unsafe { from_utf8_unchecked(from_raw_parts(buf.as_ptr().cast::<u8>(), pos)) }
}

/// Parses an RFC 9110 §14.1.2 `Range: bytes=...` header value avoiding `Vec` allocation for single ranges.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Range` header value bytes.
/// - `usize` - Complete representation body length in bytes.
/// - `usize` - Maximum permitted number of range specs (Range-DoS guard).
/// - `usize` - Maximum permitted raw header length in bytes.
///
/// # Returns
///
/// - `ParsedRangeFast` - `Single`, `Multi`, `Unsatisfiable`, or `Ignore`.
pub(crate) fn parse_range_header_fast(
    raw: &[u8],
    total_len: usize,
    max_ranges: usize,
    max_header_bytes: usize,
) -> ParsedRangeFast {
    if raw.len() > max_header_bytes {
        return ParsedRangeFast::Ignore;
    }
    let trimmed: &[u8] = trim_ows(raw);
    if trimmed.len() <= BYTES_EQUALS_PREFIX.len()
        || !trimmed[..BYTES_EQUALS_PREFIX.len()].eq_ignore_ascii_case(BYTES_EQUALS_PREFIX)
    {
        return ParsedRangeFast::Ignore;
    }
    let spec_list: &[u8] = &trimmed[BYTES_EQUALS_PREFIX.len()..];
    if !validate_range_spec_bytes_simd(spec_list) {
        return ParsedRangeFast::Ignore;
    }
    let mut first_range: Option<ByteRange> = None;
    let mut multi: Option<Vec<ByteRange>> = None;
    let mut rest: &[u8] = spec_list;
    let mut spec_count: usize = 0;
    loop {
        let (part, next_rest, has_more): (&[u8], &[u8], bool) = match find_byte_simd(rest, b',') {
            Some(comma) => (&rest[..comma], &rest[comma + 1..], true),
            None => (rest, &[], false),
        };
        let item: &[u8] = trim_ows(part);
        if item.is_empty() {
            return ParsedRangeFast::Ignore;
        }
        spec_count += 1;
        if spec_count > max_ranges {
            return ParsedRangeFast::Ignore;
        }
        let Some(dash) = find_byte_simd(item, b'-') else {
            return ParsedRangeFast::Ignore;
        };
        let left: &[u8] = &item[..dash];
        let right: &[u8] = &item[dash + 1..];
        let resolved: Option<ByteRange> = if left.is_empty() {
            let Some(suffix_len) = parse_ascii_usize(right) else {
                return ParsedRangeFast::Ignore;
            };
            if suffix_len > 0 && total_len > 0 {
                Some(ByteRange {
                    start: total_len.saturating_sub(suffix_len),
                    end: total_len - 1,
                })
            } else {
                None
            }
        } else if right.is_empty() {
            let Some(start) = parse_ascii_usize(left) else {
                return ParsedRangeFast::Ignore;
            };
            if start < total_len {
                Some(ByteRange {
                    start,
                    end: total_len - 1,
                })
            } else {
                None
            }
        } else {
            let (Some(start), Some(end)) = (parse_ascii_usize(left), parse_ascii_usize(right))
            else {
                return ParsedRangeFast::Ignore;
            };
            if start > end {
                return ParsedRangeFast::Ignore;
            }
            if start < total_len {
                Some(ByteRange {
                    start,
                    end: end.min(total_len - 1),
                })
            } else {
                None
            }
        };
        if let Some(range) = resolved {
            if let Some(vec) = multi.as_mut() {
                vec.push(range);
            } else if let Some(first) = first_range {
                multi = Some(vec![first, range]);
            } else {
                first_range = Some(range);
            }
        }
        if !has_more {
            break;
        }
        rest = next_rest;
    }
    if let Some(vec) = multi {
        ParsedRangeFast::Multi(vec)
    } else if let Some(single) = first_range {
        ParsedRangeFast::Single(single)
    } else {
        ParsedRangeFast::Unsatisfiable
    }
}

/// Parses an RFC 9110 §14.1.2 `Range: bytes=...` header value against `total_len`.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Range` header value bytes.
/// - `usize` - Complete representation body length in bytes.
/// - `usize` - Maximum permitted number of range specs (Range-DoS guard).
/// - `usize` - Maximum permitted raw header length in bytes.
///
/// # Returns
///
/// - `ParsedRangeHeader` - `Satisfiable`, `Unsatisfiable`, or `Ignore`.
pub(crate) fn parse_range_header(
    raw: &[u8],
    total_len: usize,
    max_ranges: usize,
    max_header_bytes: usize,
) -> ParsedRangeHeader {
    match parse_range_header_fast(raw, total_len, max_ranges, max_header_bytes) {
        ParsedRangeFast::Ignore => ParsedRangeHeader::Ignore,
        ParsedRangeFast::Unsatisfiable => ParsedRangeHeader::Unsatisfiable,
        ParsedRangeFast::Single(range) => ParsedRangeHeader::Satisfiable(vec![range]),
        ParsedRangeFast::Multi(ranges) => ParsedRangeHeader::Satisfiable(ranges),
    }
}

/// Evaluates an RFC 9110 §13.1.5 `If-Range` conditional validator against response `ETag` or `Last-Modified`.
///
/// Strong ETag comparison requires both `If-Range` and response `ETag` to be quoted strong validators
/// (weak `W/` tags never match). Otherwise exact HTTP-date comparison is performed against `Last-Modified`.
///
/// # Arguments
///
/// - `&str` - Trimmed or raw `If-Range` request header value.
/// - `&Response` - Outgoing response carrying optional `ETag` and `Last-Modified` headers.
///
/// # Returns
///
/// - `bool` - `true` when the range request may proceed, or `false` to fall back to full `200 OK`.
pub(crate) fn evaluate_if_range(if_range_raw: &str, response: &Response) -> bool {
    let trimmed: &str = if_range_raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes.starts_with(WEAK_ETAG_PREFIX) || bytes.starts_with(WEAK_ETAG_PREFIX_LOWER) {
        return false;
    }
    if bytes[0] == BYTE_QUOTE {
        let Some(resp_etag) = find_response_header_ci(response, ETAG) else {
            return false;
        };
        let resp_trimmed: &str = resp_etag.trim();
        let resp_bytes: &[u8] = resp_trimmed.as_bytes();
        if resp_bytes.starts_with(WEAK_ETAG_PREFIX)
            || resp_bytes.starts_with(WEAK_ETAG_PREFIX_LOWER)
            || !resp_bytes.starts_with(BYTE_QUOTE_SLICE)
        {
            return false;
        }
        return resp_trimmed == trimmed;
    }
    let Some(last_modified) = find_response_header_ci(response, LAST_MODIFIED) else {
        return false;
    };
    last_modified.trim() == trimmed
}

/// Finds a response header's last value using ASCII case-insensitive name matching.
///
/// # Arguments
///
/// - `&'a Response` - Response to inspect.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last value of a matching non-empty header if present.
#[inline(always)]
pub(crate) fn find_response_header_ci<'a>(response: &'a Response, name: &str) -> Option<&'a str> {
    if let Some(vals) = response.get_headers().get(name)
        && let Some(last) = vals.back()
    {
        return Some(last.as_str());
    }
    for (key, vals) in response.get_headers() {
        if key.len() == name.len()
            && key.eq_ignore_ascii_case(name)
            && let Some(last) = vals.back()
        {
            return Some(last.as_str());
        }
    }
    None
}

/// Finds a request header's last value using ASCII case-insensitive name matching.
///
/// # Arguments
///
/// - `&'a Request` - Request to inspect.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Last header value if present and non-empty.
#[inline(always)]
pub(crate) fn find_request_header_ci<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(vals) = request.get_headers().get(name)
        && let Some(last) = vals.back()
    {
        return Some(last.as_str());
    }
    for (key, vals) in request.get_headers() {
        if key.len() == name.len()
            && key.eq_ignore_ascii_case(name)
            && let Some(last) = vals.back()
        {
            return Some(last.as_str());
        }
    }
    None
}

/// Removes response headers matching `name_a` or `name_b` case-insensitively in one pass.
///
/// # Arguments
///
/// - `&mut Response` - Response whose headers are updated.
/// - `&str` - First lowercase header name to remove.
/// - `&str` - Second lowercase header name to remove.
#[inline(always)]
pub(crate) fn remove_two_response_headers_ci(response: &mut Response, name_a: &str, name_b: &str) {
    response
        .get_mut_headers()
        .retain(|key: &String, _: &mut VecDeque<String>| {
            !(key.eq_ignore_ascii_case(name_a) || key.eq_ignore_ascii_case(name_b))
        });
}

/// Removes response headers matching any of three lowercase names case-insensitively in one pass.
///
/// # Arguments
///
/// - `&mut Response` - Response whose headers are updated.
/// - `&str` - First lowercase header name to remove.
/// - `&str` - Second lowercase header name to remove.
/// - `&str` - Third lowercase header name to remove.
#[inline(always)]
pub(crate) fn remove_three_response_headers_ci(
    response: &mut Response,
    name_a: &str,
    name_b: &str,
    name_c: &str,
) {
    response
        .get_mut_headers()
        .retain(|key: &String, _: &mut VecDeque<String>| {
            !(key.eq_ignore_ascii_case(name_a)
                || key.eq_ignore_ascii_case(name_b)
                || key.eq_ignore_ascii_case(name_c))
        });
}

/// Copies `src` bytes into raw pointer `dst` at `*off` and advances `*off`.
///
/// # Arguments
///
/// - `*mut u8` - Destination base pointer.
/// - `&mut usize` - Running write cursor.
/// - `&[u8]` - Source byte slice.
#[inline(always)]
pub(crate) unsafe fn write_slice_ptr(dst: *mut u8, off: &mut usize, src: &[u8]) {
    let len: usize = src.len();
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dst.add(*off), len);
    }
    *off += len;
}

/// Formats an RFC 9110 §14.6 `multipart/byteranges` payload in one pre-sized buffer via unchecked pointer writes.
///
/// # Arguments
///
/// - `&[u8]` - Full original representation body bytes.
/// - `&[ByteRange]` - Two or more satisfiable byte ranges.
/// - `&str` - Original representation `Content-Type` header value.
/// - `&str` - Deterministic multipart boundary string.
///
/// # Returns
///
/// - `Vec<u8>` - Complete framed `multipart/byteranges` body.
pub(crate) fn build_multipart_byteranges(
    body: &[u8],
    ranges: &[ByteRange],
    part_content_type: &str,
    boundary: &str,
) -> Vec<u8> {
    let total_len: usize = body.len();
    let per_part_overhead: usize = MULTIPART_DASH_PREFIX.len()
        + boundary.len()
        + WIRE_CRLF.len()
        + MULTIPART_CONTENT_TYPE_HEADER.len()
        + part_content_type.len()
        + WIRE_CRLF.len()
        + MULTIPART_CONTENT_RANGE_HEADER.len()
        + 64
        + WIRE_DOUBLE_CRLF.len()
        + WIRE_CRLF.len();
    let mut payload_bytes: usize = 0;
    for range in ranges {
        payload_bytes += range.len();
    }
    let closing_len: usize = MULTIPART_DASH_PREFIX.len()
        + boundary.len()
        + MULTIPART_DASH_PREFIX.len()
        + WIRE_CRLF.len();
    let total_cap: usize = payload_bytes + ranges.len() * per_part_overhead + closing_len;
    let mut out: Vec<u8> = Vec::with_capacity(total_cap);
    let mut num_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let total_str: &[u8] = format_usize_stack(total_len, &mut num_buf).as_bytes();
    let mut start_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut end_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let dst: *mut u8 = out.as_mut_ptr();
    let mut off: usize = 0;
    unsafe {
        for range in ranges {
            write_slice_ptr(dst, &mut off, MULTIPART_DASH_PREFIX.as_bytes());
            write_slice_ptr(dst, &mut off, boundary.as_bytes());
            write_slice_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
            write_slice_ptr(dst, &mut off, MULTIPART_CONTENT_TYPE_HEADER.as_bytes());
            write_slice_ptr(dst, &mut off, part_content_type.as_bytes());
            write_slice_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
            write_slice_ptr(dst, &mut off, MULTIPART_CONTENT_RANGE_HEADER.as_bytes());
            write_slice_ptr(
                dst,
                &mut off,
                format_usize_stack(range.get_start(), &mut start_buf).as_bytes(),
            );
            dst.add(off).write(BYTE_DASH);
            off += 1;
            write_slice_ptr(
                dst,
                &mut off,
                format_usize_stack(range.get_end(), &mut end_buf).as_bytes(),
            );
            dst.add(off).write(BYTE_SLASH);
            off += 1;
            write_slice_ptr(dst, &mut off, total_str);
            write_slice_ptr(dst, &mut off, WIRE_DOUBLE_CRLF.as_bytes());
            write_slice_ptr(dst, &mut off, &body[range.get_start()..=range.get_end()]);
            write_slice_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        }
        write_slice_ptr(dst, &mut off, MULTIPART_DASH_PREFIX.as_bytes());
        write_slice_ptr(dst, &mut off, boundary.as_bytes());
        write_slice_ptr(dst, &mut off, MULTIPART_DASH_PREFIX.as_bytes());
        write_slice_ptr(dst, &mut off, WIRE_CRLF.as_bytes());
        out.set_len(off);
    }
    out
}

/// Formats an HTTP/1.1 `416 Range Not Satisfiable` wire response directly onto an uninitialized stack buffer when it fits.
///
/// # Arguments
///
/// - `&[u8]` - Frozen HTTP/1.1 `416` header prefix ending at `content-range: bytes */`.
/// - `usize` - Representation total length.
/// - `Option<&[u8]>` - Optional response body bytes (`None` for `HEAD`).
/// - `&'a mut [MaybeUninit<u8>; WIRE_416_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Initialized wire slice when it fits within [`WIRE_416_STACK_CAP`].
#[inline]
pub(crate) fn format_416_wire_stack<'a>(
    prefix: &[u8],
    total_len: usize,
    body: Option<&[u8]>,
    buf: &'a mut [MaybeUninit<u8>; WIRE_416_STACK_CAP],
) -> Option<&'a [u8]> {
    let mut num_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let total_bytes: &[u8] = format_usize_stack(total_len, &mut num_buf).as_bytes();
    let body_len: usize = body.map_or(0, <[u8]>::len);
    let needed: usize = prefix.len() + total_bytes.len() + WIRE_DOUBLE_CRLF.len() + body_len;
    if needed > WIRE_416_STACK_CAP {
        return None;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut off: usize = 0;
    unsafe {
        write_slice_ptr(dst, &mut off, prefix);
        write_slice_ptr(dst, &mut off, total_bytes);
        write_slice_ptr(dst, &mut off, WIRE_DOUBLE_CRLF.as_bytes());
        if let Some(body_bytes) = body {
            write_slice_ptr(dst, &mut off, body_bytes);
        }
        Some(from_raw_parts(dst.cast_const(), off))
    }
}

/// Stashes HTTP/1.1 `416` framing parameters in `ctx`, reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
/// - `usize` - Total representation length.
/// - `bool` - Whether the request method is `HEAD`.
#[inline(always)]
pub(crate) fn store_pending_416(ctx: &mut Context, total_len: usize, is_head: bool) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(PENDING_416_ATTR_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RangePending416Slot>()
    {
        existing.pending = true;
        existing.total_len = total_len;
        existing.is_head = is_head;
        return;
    }
    ctx.set_attribute(
        PENDING_416_ATTR_KEY,
        RangePending416Slot {
            pending: true,
            total_len,
            is_head,
        },
    );
}

/// Consumes any staged HTTP/1.1 `416` parameters from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
///
/// # Returns
///
/// - `Option<(usize, bool)>` - Staged `(total_len, is_head)` pair when pending, or `None`.
#[inline(always)]
pub(crate) fn take_pending_416(ctx: &mut Context) -> Option<(usize, bool)> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = ctx.get_mut_attributes().get_mut(PENDING_416_ATTR_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RangePending416Slot>()
        && existing.pending
    {
        existing.pending = false;
        return Some((existing.total_len, existing.is_head));
    }
    None
}

/// Builds a frozen HTTP/1.1 `416 Range Not Satisfiable` wire prefix ending at `content-range: bytes */`.
///
/// # Arguments
///
/// - `&str` - Configured `Content-Type` for `416` responses.
/// - `usize` - Configured `416` body length in bytes.
///
/// # Returns
///
/// - `Vec<u8>` - Frozen static header prefix ready for `<total>\r\n\r\n[body]` completion.
pub(crate) fn build_frozen_416_prefix(content_type: &str, body_len: usize) -> Vec<u8> {
    let mut out: String = String::with_capacity(192);
    let _: fmt::Result = write!(
        &mut out,
        "{HTTP11_416_STATUS_LINE}{WIRE_CONTENT_TYPE_PREFIX}{content_type}{WIRE_CRLF}{WIRE_ACCEPT_RANGES_BYTES}{WIRE_CONNECTION_KEEP_ALIVE}{WIRE_CONTENT_LENGTH_PREFIX}{body_len}{WIRE_CRLF}{WIRE_CONTENT_RANGE_UNSAT_PREFIX}",
    );
    out.into_bytes()
}

/// Materializes one HTTP/1.1 `416 Range Not Satisfiable` wire response from its frozen prefix.
///
/// # Arguments
///
/// - `&[u8]` - Frozen HTTP/1.1 `416` header prefix ending at `content-range: bytes */`.
/// - `usize` - Representation total length for `bytes */<total>`.
/// - `Option<&[u8]>` - Frozen response body, or `None` for `HEAD` requests.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 `416` wire response ready for `Stream::try_send`.
pub(crate) fn build_416_wire_response(
    prefix: &[u8],
    total_len: usize,
    body: Option<&[u8]>,
) -> Vec<u8> {
    let body_len: usize = body.map_or(0, <[u8]>::len);
    let mut out: Vec<u8> =
        Vec::with_capacity(prefix.len() + 24 + WIRE_DOUBLE_CRLF.len() + body_len);
    out.extend_from_slice(prefix);
    let mut num_buf: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let total_str: &str = format_usize_stack(total_len, &mut num_buf);
    out.extend_from_slice(total_str.as_bytes());
    out.extend_from_slice(WIRE_DOUBLE_CRLF.as_bytes());
    if let Some(body_bytes) = body {
        out.extend_from_slice(body_bytes);
    }
    out
}

/// Maps an HTTP [`Method`] to its bitmask flag (`METHOD_BIT_*`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Validates and normalizes a configured route path.
///
/// # Arguments
///
/// - `&str` - Candidate route path.
///
/// # Returns
///
/// - `Result<String, RangeError>` - Normalized path without trailing slash (except `/`).
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, RangeError> {
    let has_ctrl: bool = raw.bytes().any(|b: u8| b < 0x20 || b == 0x7f);
    if !raw.starts_with('/') || has_ctrl {
        return Err(RangeError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Validates a multipart boundary per RFC 2046 §5.1.1 (`1..=70` printable ASCII token/bchars without whitespace or CTL).
///
/// # Arguments
///
/// - `&str` - Candidate boundary string.
///
/// # Returns
///
/// - `bool` - `true` when valid.
pub(crate) fn is_valid_boundary(boundary: &str) -> bool {
    if boundary.is_empty() || boundary.len() > 70 {
        return false;
    }
    boundary.bytes().all(|b: u8| {
        b.is_ascii_alphanumeric()
            || b == BYTE_DASH
            || b == BYTE_UNDERSCORE
            || b == BYTE_DOT
            || b == BYTE_PLUS
    })
}

/// Returns the current worker thread's telemetry stripe index in `0..TELEMETRY_STRIPE_COUNT`.
///
/// # Returns
///
/// - `usize` - Worker-local stripe index.
#[inline(always)]
pub(crate) fn current_stripe_index() -> usize {
    WORKER_STRIPE_IDX.with(|idx: &usize| *idx)
}
