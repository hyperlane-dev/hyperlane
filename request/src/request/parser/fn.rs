use super::*;

/// Split on a multi-byte delimiter, returning each slice. Used to split an
/// HTTP response into status line / headers / body.
/// Matches do not overlap, and an empty delimiter leaves the input unchanged.
///
/// # Arguments
///
/// - `&'a [u8]` - The buffer to split.
/// - `&'a [u8]` - The multi-byte delimiter to split on.
///
/// # Returns
///
/// - `Vec<&'a [u8]>`: The delimiter-separated slices, including any trailing remainder.
#[cfg(test)]
pub(crate) fn split_multi_byte<'a>(data: &'a [u8], delimiter: &'a [u8]) -> Vec<&'a [u8]> {
    if delimiter.is_empty() {
        return vec![data];
    }
    let mut result: Vec<&[u8]> = Vec::new();
    let mut start: usize = 0;
    while let Some(offset) = data[start..]
        .windows(delimiter.len())
        .position(|window: &[u8]| window == delimiter)
    {
        let end: usize = start + offset;
        result.push(&data[start..end]);
        start = end + delimiter.len();
    }
    if start < data.len() {
        result.push(&data[start..]);
    }
    result
}

/// Split on whitespace (space or tab).
///
/// # Arguments
///
/// - `&[u8]` - The buffer to split.
///
/// # Returns
///
/// - `Vec<&[u8]>`: The non-empty whitespace-separated slices.
#[cfg(test)]
pub(crate) fn split_whitespace(input: &[u8]) -> Vec<&[u8]> {
    let mut parts: Vec<&[u8]> = Vec::new();
    let mut start: usize = 0;
    for (i, &byte) in input.iter().enumerate() {
        if byte == SPACE_U8 || byte == TAB_U8 {
            if i > start {
                parts.push(&input[start..i]);
            }
            start = i + 1;
        }
    }
    if start < input.len() {
        parts.push(&input[start..]);
    }
    parts
}

/// Build the raw HTTP request line + headers + optional body into a single
/// `Vec<u8>` suitable for writing to the wire.
///
/// # Arguments
///
/// - `&str` - The HTTP method token.
/// - `String` - The request path, with any query string already appended.
/// - `Vec<u8>` - The wire-format header block bytes.
/// - `Option<Vec<u8>>` - The wire-format body bytes, or `None` when there is no body.
/// - `String` - The HTTP version token.
///
/// # Returns
///
/// - `Vec<u8>`: The complete request bytes, ready to write to the wire.
#[cfg(test)]
pub(crate) fn build_http_request(
    method: &str,
    path: String,
    header_bytes: Vec<u8>,
    body_bytes: Option<Vec<u8>>,
    http_version_str: String,
) -> Vec<u8> {
    let request_line_size: usize = method.len() + 1 + path.len() + 1 + http_version_str.len();
    let body_size: usize = body_bytes.as_ref().map_or(0, |b: &Vec<u8>| b.len());
    let total_size: usize = request_line_size + 2 + header_bytes.len() + 2 + body_size;
    let mut request: Vec<u8> = Vec::with_capacity(total_size);
    request.extend_from_slice(method.as_bytes());
    request.push(b' ');
    request.extend_from_slice(path.as_bytes());
    request.push(b' ');
    request.extend_from_slice(http_version_str.as_bytes());
    request.extend_from_slice(HTTP_BR_BYTES);
    request.extend_from_slice(&header_bytes);
    request.extend_from_slice(HTTP_BR_BYTES);
    if let Some(body) = body_bytes {
        request.extend_from_slice(&body);
    }
    request
}

/// Parse a chunked transfer-encoded body into the concatenated raw bytes.
///
/// Walks the `chunk-size CRLF chunk-data CRLF` sequence until it sees a
/// terminating zero-size chunk.
///
/// # Arguments
///
/// - `&[u8]` - The raw chunked body bytes.
///
/// # Returns
///
/// - `Result<Vec<u8>, RequestError>` - The complete decoded payload, or invalid or incomplete framing.
#[cfg(test)]
pub(crate) fn parse_chunked_body(body_bytes: &[u8]) -> Result<Vec<u8>, RequestError> {
    let (_, total_decoded): (usize, usize) = chunked_body_end_with_len(body_bytes)?.ok_or(
        RequestError::HttpRequestPartsInsufficient(HttpStatus::BadRequest),
    )?;
    let mut result: Vec<u8> = Vec::with_capacity(total_decoded);
    let mut pos: usize = 0;
    loop {
        let line_end: usize = find_crlf(body_bytes, pos).ok_or(
            RequestError::HttpRequestPartsInsufficient(HttpStatus::BadRequest),
        )?;
        let chunk_size: usize = parse_chunk_size(&body_bytes[pos..line_end])?;
        if chunk_size == 0 {
            break;
        }
        let data_start: usize = line_end + HTTP_BR_BYTES.len();
        let data_end: usize = data_start
            .checked_add(chunk_size)
            .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
        result.extend_from_slice(&body_bytes[data_start..data_end]);
        pos = data_end + HTTP_BR_BYTES.len();
    }
    Ok(result)
}

/// Parse a strict hexadecimal chunk size, accepting optional extensions.
///
/// RFC 9112 §7.1.1 permits bad whitespace before the extension delimiter,
/// but not after a chunk size with no extension.
///
/// # Arguments
///
/// - `&[u8]` - The complete chunk-size line without its CRLF.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - The bounded size, or an error for invalid syntax or overflow.
pub(crate) fn parse_chunk_size(line: &[u8]) -> Result<usize, RequestError> {
    if line.is_empty() {
        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
    }
    let mut size: usize = 0;
    let mut idx: usize = 0;
    let len: usize = line.len();
    while idx < len {
        let nibble: u8 = PARSER_HEX_LUT[usize::from(line[idx])];
        if nibble == PARSER_HEX_INVALID {
            break;
        }
        size = size
            .checked_mul(16)
            .and_then(|v: usize| v.checked_add(usize::from(nibble)))
            .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
        idx += 1;
    }
    if idx == 0 {
        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
    }
    if idx < len {
        let tail: &[u8] = &line[idx..];
        if !is_valid_header_value(tail) {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        }
        let after_ows: &[u8] = tail.trim_ascii_start();
        if after_ows.first() != Some(&CHUNK_EXTENSION_SEPARATOR) {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        }
    }
    if size > MAX_RESPONSE_CHUNK_SIZE {
        return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
    }
    Ok(size)
}

/// Validate chunk boundaries and locate the terminating trailer section along with total decoded bytes.
///
/// # Arguments
///
/// - `&[u8]` - The chunked bytes received so far.
///
/// # Returns
///
/// - `Result<Option<(usize, usize)>, RequestError>` - `(end_offset, decoded_len)`, incomplete input, or invalid framing.
#[cfg(test)]
pub(crate) fn chunked_body_end_with_len(
    body_bytes: &[u8],
) -> Result<Option<(usize, usize)>, RequestError> {
    let mut pos: usize = 0;
    let mut total_decoded: usize = 0;
    while pos < body_bytes.len() {
        let Some(line_end) = find_crlf(body_bytes, pos) else {
            return Ok(None);
        };
        let chunk_size: usize = parse_chunk_size(&body_bytes[pos..line_end])?;
        let data_start: usize = line_end + HTTP_BR_BYTES.len();
        if chunk_size == 0 {
            if body_bytes[data_start..].starts_with(HTTP_CARRIAGE_RETURN_LINE_FEED) {
                return Ok(Some((data_start + HTTP_BR_BYTES.len(), total_decoded)));
            }
            if let Some(trailer_end) = find_double_crlf(body_bytes, data_start) {
                let end: usize = trailer_end + HTTP_BR_BYTES.len() * 2;
                let _: Option<&[u8]> =
                    validate_header_block(&body_bytes[data_start..end], &[], false)?;
                return Ok(Some((end, total_decoded)));
            }
            if body_bytes.len().saturating_sub(data_start) > MAX_RESPONSE_HEAD_BYTES {
                return Err(RequestError::Request(RESPONSE_TOO_LARGE.to_owned()));
            }
            return Ok(None);
        }
        total_decoded = total_decoded
            .checked_add(chunk_size)
            .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
        if total_decoded > MAX_RESPONSE_BODY_BYTES {
            return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
        }
        let data_end: usize = data_start
            .checked_add(chunk_size)
            .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
        let next: usize = data_end
            .checked_add(HTTP_BR_BYTES.len())
            .ok_or(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest))?;
        if next > body_bytes.len() {
            return Ok(None);
        }
        if &body_bytes[data_end..next] != HTTP_BR_BYTES {
            return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
        }
        pos = next;
    }
    Ok(None)
}

/// Validate chunk boundaries and locate the complete terminating trailer section.
///
/// # Arguments
///
/// - `&[u8]` - The chunked bytes received so far.
///
/// # Returns
///
/// - `Result<Option<usize>, RequestError>` - The completed body end, incomplete input, or invalid framing.
#[cfg(test)]
#[inline(always)]
pub(crate) fn chunked_body_end(body_bytes: &[u8]) -> Result<Option<usize>, RequestError> {
    Ok(chunked_body_end_with_len(body_bytes)?.map(|(end, _): (usize, usize)| end))
}

/// Finds the next `\n` byte offset inside `bytes` using 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Slice to search.
///
/// # Returns
///
/// - `Option<usize>` - Relative index of the first `\n` byte, if present.
#[inline(always)]
fn find_lf_swar(bytes: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        let mut index: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vlf: uint8x16_t = vdupq_n_u8(b'\n');
            while index + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(index));
                let eq: uint8x16_t = vceqq_u8(chunk, vlf);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(index + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                index += 16;
            }
        }
        while index < len {
            if bytes[index] == b'\n' {
                return Some(index);
            }
            index += 1;
        }
        None
    }
    #[cfg(target_arch = "x86_64")]
    {
        let mut index: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vlf: __m128i = _mm_set1_epi8(b'\n' as i8);
            while index + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vlf));
                if mask != 0 {
                    return Some(index + (mask.trailing_zeros() as usize));
                }
                index += 16;
            }
        }
        while index < len {
            if bytes[index] == b'\n' {
                return Some(index);
            }
            index += 1;
        }
        None
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let len: usize = bytes.len();
        let mut index: usize = 0;
        while index + 8 <= len {
            let word: u64 = u64::from_ne_bytes([
                bytes[index],
                bytes[index + 1],
                bytes[index + 2],
                bytes[index + 3],
                bytes[index + 4],
                bytes[index + 5],
                bytes[index + 6],
                bytes[index + 7],
            ]);
            let xored: u64 = word ^ REQ_SWAR_LF_MASK;
            let has_match: u64 = xored.wrapping_sub(REQ_SWAR_LO_ONES) & !xored & REQ_SWAR_HI_BITS;
            if has_match != 0 {
                #[cfg(target_endian = "little")]
                let bit_index: usize = has_match.trailing_zeros() as usize;
                #[cfg(not(target_endian = "little"))]
                let bit_index: usize = has_match.leading_zeros() as usize;
                return Some(index + (bit_index >> 3));
            }
            index += 8;
        }
        while index < len {
            if bytes[index] == b'\n' {
                return Some(index);
            }
            index += 1;
        }
        None
    }
}

/// Locate `\r\n\r\n` (end of response headers) starting at `start`.
///
/// # Arguments
///
/// - `&[u8]` - The buffer to search.
/// - `usize` - The offset at which the search starts.
///
/// # Returns
///
/// - `Option<usize>`: The absolute offset of the terminator, or `None` when absent.
pub(crate) fn find_double_crlf(data: &[u8], start: usize) -> Option<usize> {
    let len: usize = data.len();
    if len.saturating_sub(start) < 4 {
        return None;
    }
    let mut pos: usize = start + 1;
    while pos + 2 < len {
        let rel: usize = find_lf_swar(&data[pos..len - 2])?;
        let lf_idx: usize = pos + rel;
        if data[lf_idx - 1] == b'\r' && data[lf_idx + 1] == b'\r' && data[lf_idx + 2] == b'\n' {
            return Some(lf_idx - 1);
        }
        pos = lf_idx + 1;
    }
    None
}

/// Find a byte-pattern in a haystack, ASCII-case-insensitive.
///
/// # Arguments
///
/// - `&[u8]` - The haystack to search.
/// - `&[u8]` - The byte pattern to look for.
///
/// # Returns
///
/// - `Option<usize>`: The offset of the first match, or `None` when absent.
#[cfg(test)]
pub(crate) fn find_pattern_case_insensitive(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let needle_len: usize = needle.len();
    let search_len: usize = haystack.len() - needle_len + 1;
    let first_needle_lower: u8 = needle[0].to_ascii_lowercase();
    'outer: for i in 0..search_len {
        if haystack[i].to_ascii_lowercase() != first_needle_lower {
            continue;
        }
        for j in 1..needle_len {
            if !haystack[i + j].eq_ignore_ascii_case(&needle[j]) {
                continue 'outer;
            }
        }
        return Some(i);
    }
    None
}

/// Locate the next `\r\n` after `start`.
///
/// # Arguments
///
/// - `&[u8]` - The buffer to search.
/// - `usize` - The offset at which the search starts.
///
/// # Returns
///
/// - `Option<usize>`: The absolute offset of the terminator, or `None` when absent.
pub(crate) fn find_crlf(data: &[u8], start: usize) -> Option<usize> {
    let len: usize = data.len();
    if len.saturating_sub(start) < 2 {
        return None;
    }
    let mut pos: usize = start + 1;
    while pos < len {
        let rel: usize = find_lf_swar(&data[pos..])?;
        let lf_idx: usize = pos + rel;
        if data[lf_idx - 1] == b'\r' {
            return Some(lf_idx - 1);
        }
        pos = lf_idx + 1;
    }
    None
}

/// Extract `Content-Length` from the response fields, distinguishing absence from zero.
///
/// # Arguments
///
/// - `&[u8]` - The raw response header bytes.
///
/// # Returns
///
/// - `Result<Option<usize>, RequestError>` - The declared length, absence, or invalid framing.
#[cfg(test)]
pub(crate) fn get_content_length(response_bytes: &[u8]) -> Result<Option<usize>, RequestError> {
    let value: Option<&[u8]> = response_header_value(
        response_bytes,
        &CONTENT_LENGTH_PATTERN[..CONTENT_LENGTH_PATTERN.len() - 1],
    )?;
    match value {
        Some(bytes) => {
            let length: usize = parse_decimal_bytes(bytes)?;
            if length > isize::MAX as usize {
                return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
            }
            Ok(Some(length))
        }
        None => Ok(None),
    }
}

/// Determine whether the response has exactly one supported transfer coding.
///
/// # Arguments
///
/// - `&[u8]` - The raw response headers, optionally followed by a body.
///
/// # Returns
///
/// - `Result<bool, RequestError>` - Whether chunked framing is present, or an error for unsupported coding.
#[cfg(test)]
pub(crate) fn is_chunked_encoding(headers_bytes: &[u8]) -> Result<bool, RequestError> {
    let name: &[u8] = &TRANSFER_ENCODING_PATTERN[..TRANSFER_ENCODING_PATTERN.len() - 1];
    match response_header_value(headers_bytes, name)? {
        Some(value) if value.eq_ignore_ascii_case(CHUNKED_PATTERN) => Ok(true),
        Some(_) => Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned())),
        None => Ok(false),
    }
}

/// Parse a nonempty sequence of decimal digits without truncation or overflow.
///
/// # Arguments
///
/// - `&[u8]` - The ASCII decimal digits, without surrounding whitespace.
///
/// # Returns
///
/// - `Result<usize, RequestError>` - The exact length, or an error for invalid digits or overflow.
pub(crate) fn parse_decimal_bytes(bytes: &[u8]) -> Result<usize, RequestError> {
    if bytes.is_empty() {
        return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
    }
    #[cfg(target_pointer_width = "64")]
    if bytes.len() <= FAST_DECIMAL_MAX_DIGITS {
        let mut result: usize = 0;
        for &byte in bytes {
            let digit: u8 = byte.wrapping_sub(ASCII_ZERO);
            if digit > 9 {
                return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
            }
            result = result * 10 + usize::from(digit);
        }
        return Ok(result);
    }
    let mut result: usize = 0;
    for (idx, &byte) in bytes.iter().enumerate() {
        if !(ASCII_ZERO..=ASCII_NINE).contains(&byte) {
            return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
        }
        match result
            .checked_mul(10)
            .and_then(|value: usize| value.checked_add((byte - ASCII_ZERO) as usize))
        {
            Some(next) => result = next,
            None => {
                if bytes[idx + 1..]
                    .iter()
                    .all(|rem: &u8| (ASCII_ZERO..=ASCII_NINE).contains(rem))
                {
                    return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
                }
                return Err(RequestError::InvalidContentLength(HttpStatus::BadRequest));
            }
        }
    }
    Ok(result)
}

/// Check an HTTP field name against the nonempty RFC token grammar.
///
/// # Arguments
///
/// - `&[u8]` - The field name bytes.
///
/// # Returns
///
/// - `bool` - Whether every byte is an allowed token character.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_header_name(name: &[u8]) -> bool {
    let len: usize = name.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = name.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                    return false;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(tail));
            let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(tail, v_0f));
            return vminvq_u8(vtstq_u8(hi, lo)) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = name.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(PARSER_CASE_BIT as i8);
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let mut idx: usize = 0;
            loop {
                let offset: usize = if idx + 16 < len { idx } else { len - 16 };
                let chunk: __m128i = _mm_loadu_si128(ptr.add(offset).cast::<__m128i>());
                let folded: __m128i = _mm_or_si128(chunk, v_case);
                let is_alpha: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(folded, vla), _mm_cmplt_epi8(folded, vlz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_sep));
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    let mut k: usize = 0;
                    while k < 16 {
                        if !HEADER_NAME_TOKEN_TABLE[usize::from(name[offset + k])] {
                            return false;
                        }
                        k += 1;
                    }
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
            }
        }
    }
    let mut idx: usize = 0;
    while idx + 4 <= len {
        let ok: bool = HEADER_NAME_TOKEN_TABLE[usize::from(name[idx])]
            & HEADER_NAME_TOKEN_TABLE[usize::from(name[idx + 1])]
            & HEADER_NAME_TOKEN_TABLE[usize::from(name[idx + 2])]
            & HEADER_NAME_TOKEN_TABLE[usize::from(name[idx + 3])];
        if !ok {
            return false;
        }
        idx += 4;
    }
    while idx < len {
        if !HEADER_NAME_TOKEN_TABLE[usize::from(name[idx])] {
            return false;
        }
        idx += 1;
    }
    true
}

/// Check a field value for forbidden control bytes and report whether it is pure ASCII.
///
/// Uses 16-byte SIMD (`aarch64` NEON / `x86_64` SSE2) with an 8-byte SWAR fallback for
/// printable ASCII slices (`0x20..=0x7E`).
///
/// # Arguments
///
/// - `&[u8]` - The field value bytes.
///
/// # Returns
///
/// - `Option<bool>` - `Some(true)` if valid pure ASCII, `Some(false)` if valid with non-ASCII bytes, or `None` if invalid.
#[inline(always)]
pub(crate) fn validate_header_value_ascii(value: &[u8]) -> Option<bool> {
    let len: usize = value.len();
    let mut idx: usize = 0;
    let mut high_or: u8 = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = value.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let v_space: uint8x16_t = vdupq_n_u8(0x20);
            let v_del: uint8x16_t = vdupq_n_u8(0x7f);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, v_space), vcgeq_u8(chunk, v_del));
                if vmaxvq_u8(bad) != 0 {
                    for &byte in &value[idx..idx + 16] {
                        if byte.is_ascii_control() && byte != TAB_U8 {
                            return None;
                        }
                        high_or |= byte;
                    }
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = value.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_space: __m128i = _mm_set1_epi8(0x20);
            let v_del: __m128i = _mm_set1_epi8(0x7f);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let bad: __m128i =
                    _mm_or_si128(_mm_cmpgt_epi8(v_space, chunk), _mm_cmpeq_epi8(chunk, v_del));
                if _mm_movemask_epi8(bad) != 0 {
                    for &byte in &value[idx..idx + 16] {
                        if byte.is_ascii_control() && byte != TAB_U8 {
                            return None;
                        }
                        high_or |= byte;
                    }
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while idx + 8 <= len {
            let chunk: [u8; 8] = [
                value[idx],
                value[idx + 1],
                value[idx + 2],
                value[idx + 3],
                value[idx + 4],
                value[idx + 5],
                value[idx + 6],
                value[idx + 7],
            ];
            let word: u64 = u64::from_le_bytes(chunk);
            let non_printable: u64 = (word
                | word.wrapping_sub(0x2020_2020_2020_2020)
                | word.wrapping_add(REQ_SWAR_LO_ONES))
                & REQ_SWAR_HI_BITS;
            if non_printable != 0 {
                for &byte in &chunk {
                    if byte.is_ascii_control() && byte != TAB_U8 {
                        return None;
                    }
                    high_or |= byte;
                }
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = value[idx];
        if byte.is_ascii_control() && byte != TAB_U8 {
            return None;
        }
        high_or |= byte;
        idx += 1;
    }
    Some((high_or & 0x80) == 0)
}

/// Check a field value for forbidden control bytes, permitting horizontal tabs.
///
/// Uses an 8-byte SWAR fast path for printable ASCII slices (`0x20..=0x7E`) of length `>= 8`.
///
/// # Arguments
///
/// - `&[u8]` - The field value bytes.
///
/// # Returns
///
/// - `bool` - Whether the value can be serialized as one header line.
#[inline(always)]
pub(crate) fn is_valid_header_value(value: &[u8]) -> bool {
    validate_header_value_ascii(value).is_some()
}

/// Validate every outgoing field before opening a stream or serializing headers.
///
/// # Arguments
///
/// - `&HashMap<String, String>` - The caller-provided header map, with arbitrary key casing.
///
/// # Returns
///
/// - `Result<(), RequestError>` - Success for valid fields, or an error before bytes can be sent.
pub(crate) fn validate_request_headers(
    headers: &HashMap<String, String>,
) -> Result<(), RequestError> {
    for (name, value) in headers {
        if !is_valid_header_name(name.as_bytes()) || !is_valid_header_value(value.as_bytes()) {
            return Err(RequestError::Request(INVALID_REQUEST_HEADER.to_owned()));
        }
    }
    Ok(())
}

/// Validate every header field line in `headers_bytes` and optionally extract `field_name`.
///
/// # Arguments
///
/// - `&'a [u8]` - The header or trailer block bytes.
/// - `&[u8]` - The exact field name without its colon (or empty to validate only).
/// - `bool` - Whether line 0 may be an HTTP status line starting with `HTTP/`.
///
/// # Returns
///
/// - `Result<Option<&'a [u8]>, RequestError>` - The trimmed value, absence, or framing error.
pub(crate) fn validate_header_block<'a>(
    headers_bytes: &'a [u8],
    field_name: &[u8],
    skip_status_line: bool,
) -> Result<Option<&'a [u8]>, RequestError> {
    let mut value: Option<&[u8]> = None;
    let mut pos: usize = 0;
    while pos < headers_bytes.len() {
        let end: usize = find_crlf(headers_bytes, pos).unwrap_or(headers_bytes.len());
        let line: &[u8] = &headers_bytes[pos..end];
        if line.is_empty() {
            break;
        }
        if !(skip_status_line && pos == 0 && line.starts_with(HTTP_STATUS_PREFIX)) {
            let separator: usize = line
                .iter()
                .position(|byte: &u8| *byte == COLON_U8)
                .ok_or_else(|| RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()))?;
            let name: &[u8] = &line[..separator];
            let raw_value: &[u8] = &line[separator + 1..];
            if !is_valid_header_name(name) || !is_valid_header_value(raw_value) {
                return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
            }
            if !field_name.is_empty() && name.eq_ignore_ascii_case(field_name) {
                if value.is_some() {
                    return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                }
                value = Some(raw_value.trim_ascii());
            }
        }
        if end == headers_bytes.len() {
            break;
        }
        pos = end + HTTP_BR_BYTES.len();
    }
    Ok(value)
}

/// Look up one complete field name, stopping at the header/body boundary.
///
/// # Arguments
///
/// - `&'a [u8]` - The response header block, optionally followed by body bytes.
/// - `&[u8]` - The exact field name without its colon.
///
/// # Returns
///
/// - `Result<Option<&'a [u8]>, RequestError>` - The trimmed value, absence, or invalid or duplicate fields.
#[cfg(test)]
pub(crate) fn response_header_value<'a>(
    headers_bytes: &'a [u8],
    field_name: &[u8],
) -> Result<Option<&'a [u8]>, RequestError> {
    validate_header_block(headers_bytes, field_name, true)
}

/// Parse the 3-byte ASCII status code from the response status line.
///
/// # Arguments
///
/// - `&[u8]` - The status-line bytes following the HTTP version.
///
/// # Returns
///
/// - `usize`: The status code, or `0` when the slice is not three digits.
#[inline(always)]
pub(crate) fn parse_status_code(status_bytes: &[u8]) -> usize {
    if status_bytes.len() != 3 {
        return 0;
    }
    let word: u32 = u32::from_le_bytes([
        status_bytes[0],
        status_bytes[1],
        status_bytes[2],
        ASCII_ZERO,
    ]);
    let non_digit: u32 =
        (word.wrapping_sub(0x3030_3030) | 0x3939_3939u32.wrapping_sub(word)) & 0x8080_8080;
    if non_digit != 0 {
        return 0;
    }
    usize::from(status_bytes[0] - ASCII_ZERO) * 100
        + usize::from(status_bytes[1] - ASCII_ZERO) * 10
        + usize::from(status_bytes[2] - ASCII_ZERO)
}

/// Calculate the next buffer capacity for growing the response buffer.
///
/// # Arguments
///
/// - `&[u8]` - The response bytes accumulated so far.
/// - `usize` - The number of bytes just read.
/// - `usize` - The current capacity of the response buffer.
///
/// # Returns
///
/// - `usize`: The new capacity to reserve, or `0` when no growth is needed.
pub(crate) fn calculate_buffer_capacity(
    response_bytes: &[u8],
    n: usize,
    current_capacity: usize,
) -> usize {
    let needed_cap: usize = response_bytes.len().saturating_add(n);
    if needed_cap <= current_capacity {
        return 0;
    }
    if current_capacity == 0 {
        needed_cap.max(1024)
    } else if needed_cap <= current_capacity.saturating_mul(2) {
        current_capacity.saturating_mul(2)
    } else {
        needed_cap.saturating_add(needed_cap / 2)
    }
}

/// Resolve HTTP/1 response framing from a complete field section.
///
/// For HEAD, framing fields are representation metadata (RFC 9112 §6.3).
///
/// # Arguments
///
/// - `&[u8]` - The raw response header bytes.
/// - `bool` - Whether the response answers a HEAD request.
///
/// # Returns
///
/// - `Result<Option<ResponseHeadFields>, RequestError>` - The final framing and redirect, or `None` for an interim response.
#[cfg(test)]
pub(crate) fn parse_response_headers(
    headers_bytes: &[u8],
    is_head: bool,
) -> Result<Option<ResponseHeadFields>, RequestError> {
    let status_start: usize = HTTP_STATUS_CODE_OFFSET;
    let status_code: usize = headers_bytes
        .get(status_start..status_start + 3)
        .map_or(0, parse_status_code);
    if headers_bytes
        .get(..HTTP_STATUS_PREFIX.len())
        .is_none_or(|prefix: &[u8]| {
            find_pattern_case_insensitive(prefix, HTTP_STATUS_PREFIX).is_none()
        })
        || headers_bytes.get(status_start - 1) != Some(&SPACE_U8)
        || !(100..=599).contains(&status_code)
        || !matches!(headers_bytes.get(status_start + 3), Some(b' ' | b'\r'))
    {
        return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
    }
    let is_redirect_status: bool = [301, 302, 303, 307, 308].contains(&status_code);
    let cl_name: &[u8] = &CONTENT_LENGTH_PATTERN[..CONTENT_LENGTH_PATTERN.len() - 1];
    let te_name: &[u8] = &TRANSFER_ENCODING_PATTERN[..TRANSFER_ENCODING_PATTERN.len() - 1];
    let loc_name: &[u8] = LOCATION.as_bytes();
    let mut cl_raw: Option<&[u8]> = None;
    let mut te_raw: Option<&[u8]> = None;
    let mut loc_raw: Option<&[u8]> = None;
    let mut pos: usize = 0;
    while pos < headers_bytes.len() {
        let end: usize = find_crlf(headers_bytes, pos).unwrap_or(headers_bytes.len());
        let line: &[u8] = &headers_bytes[pos..end];
        if line.is_empty() {
            break;
        }
        if !(pos == 0 && line.starts_with(HTTP_STATUS_PREFIX)) {
            let separator: usize = line
                .iter()
                .position(|byte: &u8| *byte == COLON_U8)
                .ok_or_else(|| RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()))?;
            let name: &[u8] = &line[..separator];
            let raw_value: &[u8] = &line[separator + 1..];
            if !is_valid_header_name(name) || !is_valid_header_value(raw_value) {
                return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
            }
            if !is_head && name.eq_ignore_ascii_case(cl_name) {
                if cl_raw.is_some() {
                    return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                }
                cl_raw = Some(raw_value.trim_ascii());
            } else if !is_head && name.eq_ignore_ascii_case(te_name) {
                if te_raw.is_some() {
                    return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                }
                te_raw = Some(raw_value.trim_ascii());
            } else if is_redirect_status && name.eq_ignore_ascii_case(loc_name) {
                if loc_raw.is_some() {
                    return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                }
                loc_raw = Some(raw_value.trim_ascii());
            }
        }
        if end == headers_bytes.len() {
            break;
        }
        pos = end + HTTP_BR_BYTES.len();
    }
    let framing: ResponseFraming = if is_head {
        ResponseFraming::Fixed(0)
    } else {
        let length: Option<usize> = match cl_raw {
            Some(bytes) => {
                let parsed: usize = parse_decimal_bytes(bytes)?;
                if parsed > isize::MAX as usize {
                    return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
                }
                Some(parsed)
            }
            None => None,
        };
        let chunked: bool = match te_raw {
            Some(value) if value.eq_ignore_ascii_case(CHUNKED_PATTERN) => true,
            Some(_) => return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned())),
            None => false,
        };
        match (length, chunked) {
            (Some(_), true) => {
                return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
            }
            (None, true) => ResponseFraming::Chunked,
            (Some(length), false) => {
                if length > MAX_RESPONSE_BODY_BYTES {
                    return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
                }
                ResponseFraming::Fixed(length)
            }
            (None, false) => ResponseFraming::Close,
        }
    };
    if status_code == HttpStatus::SwitchingProtocols.code()
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code()
    {
        return Ok(Some((ResponseFraming::Fixed(0), None)));
    }
    if status_code < HttpStatus::Ok.code() {
        return Ok(None);
    }
    let redirect: Option<Vec<u8>> = loc_raw.map(<[u8]>::to_vec);
    Ok(Some((framing, redirect)))
}

/// Matches common canonical Title-Case HTTP response header prefixes in `O(1)` without scanning or lowercasing.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP response header line without CRLF.
///
/// # Returns
///
/// - `Option<(&'static str, usize)>` - Canonical lowercase header name and colon offset when matched.
#[inline(always)]
pub(crate) fn match_fast_resp_header(line: &[u8]) -> Option<(&'static str, usize)> {
    match *line.first()? {
        RESP_TAG_LOWER_C => {
            if line.starts_with(RESP_HDR_CONTENT_TYPE_LOWER) {
                Some((CONTENT_TYPE, 12))
            } else if line.starts_with(RESP_HDR_CONTENT_LENGTH_LOWER) {
                Some((CONTENT_LENGTH, 14))
            } else if line.starts_with(RESP_HDR_CONNECTION_LOWER) {
                Some((CONNECTION, 10))
            } else if line.starts_with(RESP_HDR_CACHE_CONTROL_LOWER) {
                Some((REQ_HDR_CACHE_CONTROL, 13))
            } else if line.starts_with(RESP_HDR_CONTENT_ENCODING_LOWER) {
                Some((RESP_KEY_CONTENT_ENCODING, 16))
            } else {
                None
            }
        }
        RESP_TAG_UPPER_C => {
            if line.starts_with(RESP_HDR_CONTENT_TYPE) {
                Some((CONTENT_TYPE, 12))
            } else if line.starts_with(RESP_HDR_CONTENT_LENGTH) {
                Some((CONTENT_LENGTH, 14))
            } else if line.starts_with(RESP_HDR_CONNECTION) {
                Some((CONNECTION, 10))
            } else if line.starts_with(RESP_HDR_CACHE_CONTROL) {
                Some((REQ_HDR_CACHE_CONTROL, 13))
            } else if line.starts_with(RESP_HDR_CONTENT_ENCODING) {
                Some((RESP_KEY_CONTENT_ENCODING, 16))
            } else {
                None
            }
        }
        RESP_TAG_LOWER_S => {
            if line.starts_with(RESP_HDR_SERVER_LOWER) {
                Some((RESP_KEY_SERVER, 6))
            } else if line.starts_with(RESP_HDR_SET_COOKIE_LOWER) {
                Some((SET_COOKIE, 10))
            } else if line.starts_with(RESP_HDR_STS_LOWER) {
                Some((RESP_KEY_STS, 25))
            } else {
                None
            }
        }
        RESP_TAG_UPPER_S => {
            if line.starts_with(RESP_HDR_SERVER) {
                Some((RESP_KEY_SERVER, 6))
            } else if line.starts_with(RESP_HDR_SET_COOKIE) {
                Some((SET_COOKIE, 10))
            } else if line.starts_with(RESP_HDR_STS) {
                Some((RESP_KEY_STS, 25))
            } else {
                None
            }
        }
        RESP_TAG_LOWER_D if line.starts_with(RESP_HDR_DATE_LOWER) => Some((RESP_KEY_DATE, 4)),
        RESP_TAG_UPPER_D if line.starts_with(RESP_HDR_DATE) => Some((RESP_KEY_DATE, 4)),
        RESP_TAG_LOWER_T if line.starts_with(RESP_HDR_TRANSFER_ENCODING_LOWER) => {
            Some((RESP_KEY_TRANSFER_ENCODING, 17))
        }
        RESP_TAG_UPPER_T if line.starts_with(RESP_HDR_TRANSFER_ENCODING) => {
            Some((RESP_KEY_TRANSFER_ENCODING, 17))
        }
        RESP_TAG_LOWER_L => {
            if line.starts_with(RESP_HDR_LOCATION_LOWER) {
                Some((LOCATION, 8))
            } else if line.starts_with(RESP_HDR_LAST_MODIFIED_LOWER) {
                Some((RESP_KEY_LAST_MODIFIED, 13))
            } else {
                None
            }
        }
        RESP_TAG_UPPER_L => {
            if line.starts_with(RESP_HDR_LOCATION) {
                Some((LOCATION, 8))
            } else if line.starts_with(RESP_HDR_LAST_MODIFIED) {
                Some((RESP_KEY_LAST_MODIFIED, 13))
            } else {
                None
            }
        }
        RESP_TAG_LOWER_V if line.starts_with(RESP_HDR_VARY_LOWER) => Some((RESP_KEY_VARY, 4)),
        RESP_TAG_UPPER_V if line.starts_with(RESP_HDR_VARY) => Some((RESP_KEY_VARY, 4)),
        RESP_TAG_LOWER_E => {
            if line.starts_with(RESP_HDR_ETAG_LOWER) {
                Some((RESP_KEY_ETAG, 4))
            } else if line.starts_with(RESP_HDR_EXPIRES_LOWER) {
                Some((RESP_KEY_EXPIRES, 7))
            } else {
                None
            }
        }
        RESP_TAG_UPPER_E => {
            if line.starts_with(RESP_HDR_ETAG) {
                Some((RESP_KEY_ETAG, 4))
            } else if line.starts_with(RESP_HDR_EXPIRES) {
                Some((RESP_KEY_EXPIRES, 7))
            } else {
                None
            }
        }
        RESP_TAG_LOWER_X => {
            if line.starts_with(RESP_HDR_X_REQUEST_ID_LOWER) {
                Some((REQ_HDR_X_REQUEST_ID, 12))
            } else if line.starts_with(RESP_HDR_X_CONTENT_TYPE_OPTIONS_LOWER) {
                Some((RESP_KEY_X_CONTENT_TYPE_OPTIONS, 22))
            } else {
                None
            }
        }
        RESP_TAG_UPPER_X => {
            if line.starts_with(RESP_HDR_X_REQUEST_ID) {
                Some((REQ_HDR_X_REQUEST_ID, 12))
            } else if line.starts_with(RESP_HDR_X_CONTENT_TYPE_OPTIONS) {
                Some((RESP_KEY_X_CONTENT_TYPE_OPTIONS, 22))
            } else {
                None
            }
        }
        RESP_TAG_LOWER_A if line.starts_with(RESP_HDR_ACAO_LOWER) => Some((RESP_KEY_ACAO, 27)),
        RESP_TAG_UPPER_A if line.starts_with(RESP_HDR_ACAO) => Some((RESP_KEY_ACAO, 27)),
        _ => None,
    }
}

/// Scans an HTTP/1 response header line for `:`, validating RFC 9110 tchar bytes and lowercasing into `lower_buf`.
///
/// Uses a 16-byte SIMD (NEON/SSE2) fast path for `[A-Za-z0-9_-]` prefixes directly into uninitialized
/// stack memory and finishes cleanly via `HEADER_NAME_LOWER_TABLE`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP header line without line terminator.
/// - `&mut [MaybeUninit<u8>; STACK_RESP_HEADER_KEY_LIMIT]` - Stack buffer receiving lowercased key bytes.
///
/// # Returns
///
/// - `Result<(usize, bool), RequestError>` - `(separator_idx, has_upper_overflow)` or framing error.
#[inline(always)]
fn scan_resp_header_name_lower(
    line: &[u8],
    lower_buf: &mut [MaybeUninit<u8>; STACK_RESP_HEADER_KEY_LIMIT],
) -> Result<(usize, bool), RequestError> {
    let len: usize = line.len();
    let mut scan_idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let simd_limit: usize = len.min(STACK_RESP_HEADER_KEY_LIMIT);
        let src_ptr: *const u8 = line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: NEON is mandatory on `aarch64`; `scan_idx + 16 <= simd_limit <= len` and `<= STACK_RESP_HEADER_KEY_LIMIT`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let va_hi: uint8x16_t = vdupq_n_u8(b'A');
            let vz_hi: uint8x16_t = vdupq_n_u8(b'Z');
            let vbit5: uint8x16_t = vdupq_n_u8(0x20);
            while scan_idx + 16 <= simd_limit {
                let chunk: uint8x16_t = vld1q_u8(src_ptr.add(scan_idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va_hi), vcleq_u8(chunk, vz_hi));
                let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit5));
                vst1q_u8(dst_ptr.add(scan_idx), lowered);
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                let not_tchar: uint8x16_t = vmvnq_u8(vtstq_u8(hi, lo));
                if vmaxvq_u8(not_tchar) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_tchar), 4)),
                        0,
                    );
                    scan_idx += (nibbles.trailing_zeros() as usize) >> 2;
                    break;
                }
                scan_idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let simd_limit: usize = len.min(STACK_RESP_HEADER_KEY_LIMIT);
        let src_ptr: *const u8 = line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: SSE2 is mandatory on `x86_64`; `scan_idx + 16 <= simd_limit <= len` and `<= STACK_RESP_HEADER_KEY_LIMIT`.
        unsafe {
            let va_lo: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vz_lo: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let va_hi: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vz_hi: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            let vbit5: __m128i = _mm_set1_epi8(0x20);
            while scan_idx + 16 <= simd_limit {
                let chunk: __m128i = _mm_loadu_si128(src_ptr.add(scan_idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_hi), _mm_cmplt_epi8(chunk, vz_hi));
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_lo), _mm_cmplt_epi8(chunk, vz_lo));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let is_fast: __m128i = _mm_or_si128(
                    _mm_or_si128(is_upper, is_lower),
                    _mm_or_si128(is_digit, is_sep),
                );
                let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, vbit5));
                _mm_storeu_si128(dst_ptr.add(scan_idx).cast::<__m128i>(), lowered);
                let fast_mask: i32 = _mm_movemask_epi8(is_fast);
                if fast_mask != 0xFFFF {
                    scan_idx += ((!fast_mask) as u16).trailing_zeros() as usize;
                    break;
                }
                scan_idx += 16;
            }
        }
    }
    let mut has_upper: bool = false;
    while scan_idx < len {
        let byte: u8 = line[scan_idx];
        let lowered: u8 = HEADER_NAME_LOWER_TABLE[usize::from(byte)];
        if lowered == 0 {
            if byte == COLON_U8 {
                if scan_idx == 0 {
                    return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                }
                return Ok((scan_idx, has_upper));
            }
            return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
        }
        if scan_idx < STACK_RESP_HEADER_KEY_LIMIT {
            lower_buf[scan_idx].write(lowered);
        } else if lowered != byte {
            has_upper = true;
        }
        scan_idx += 1;
    }
    Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()))
}

/// Single-pass 16-byte SIMD scanner locating `:` while lowercasing ASCII header keys into `lower_buf`.
///
/// # Arguments
///
/// - `&[u8]` - Raw HTTP response header line without CRLF.
/// - `&mut [MaybeUninit<u8>; STACK_RESP_HEADER_KEY_LIMIT]` - Stack destination buffer for lowercased ASCII key bytes.
///
/// # Returns
///
/// - `Option<usize>` - Colon offset when the header key is a non-empty pure-ASCII token `<= STACK_RESP_HEADER_KEY_LIMIT` without leading/trailing whitespace, or `None` to fall back to the general path.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_from_bytes_header_key_lower(
    line: &[u8],
    lower_buf: &mut [MaybeUninit<u8>; STACK_RESP_HEADER_KEY_LIMIT],
) -> Option<usize> {
    let len: usize = line.len();
    let limit: usize = len.min(STACK_RESP_HEADER_KEY_LIMIT);
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if limit >= 16 {
        let src_ptr: *const u8 = line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: NEON is mandatory on `aarch64`; `idx + 16 <= limit <= len` and `<= STACK_RESP_HEADER_KEY_LIMIT`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(HEADER_TCHAR_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let va_hi: uint8x16_t = vdupq_n_u8(b'A');
            let vz_hi: uint8x16_t = vdupq_n_u8(b'Z');
            let vbit5: uint8x16_t = vdupq_n_u8(0x20);
            while idx + 16 <= limit {
                let chunk: uint8x16_t = vld1q_u8(src_ptr.add(idx));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va_hi), vcleq_u8(chunk, vz_hi));
                let lowered: uint8x16_t = vorrq_u8(chunk, vandq_u8(is_upper, vbit5));
                vst1q_u8(dst_ptr.add(idx), lowered);
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                let not_tchar: uint8x16_t = vmvnq_u8(vtstq_u8(hi, lo));
                if vmaxvq_u8(not_tchar) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(not_tchar), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    if line[pos] == COLON_U8 && pos > 0 && pos + 1 < len {
                        return Some(pos);
                    }
                    return None;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if limit >= 16 {
        let src_ptr: *const u8 = line.as_ptr();
        let dst_ptr: *mut u8 = lower_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: SSE2 is mandatory on `x86_64`; `idx + 16 <= limit <= len` and `<= STACK_RESP_HEADER_KEY_LIMIT`.
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(PARSER_CASE_BIT as i8);
            let va_hi: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vz_hi: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while idx + 16 <= limit {
                let chunk: __m128i = _mm_loadu_si128(src_ptr.add(idx).cast::<__m128i>());
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, va_hi), _mm_cmplt_epi8(chunk, vz_hi));
                let lowered: __m128i = _mm_or_si128(chunk, _mm_and_si128(is_upper, v_case));
                _mm_storeu_si128(dst_ptr.add(idx).cast::<__m128i>(), lowered);
                let is_alpha: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(lowered, vla), _mm_cmplt_epi8(lowered, vlz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let fast: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_sep));
                let mask: i32 = _mm_movemask_epi8(fast);
                if mask != 0xFFFF {
                    let pos: usize = idx + (((!mask) as u16).trailing_zeros() as usize);
                    if line[pos] == COLON_U8 && pos > 0 && pos + 1 < len {
                        return Some(pos);
                    }
                    return None;
                }
                idx += 16;
            }
        }
    }
    while idx < limit {
        let byte: u8 = line[idx];
        let lowered: u8 = HEADER_NAME_LOWER_TABLE[usize::from(byte)];
        if lowered == 0 {
            if byte == COLON_U8 && idx > 0 && idx + 1 < len {
                return Some(idx);
            }
            return None;
        }
        lower_buf[idx].write(lowered);
        idx += 1;
    }
    if idx < len && line[idx] == COLON_U8 && idx + 1 < len {
        return Some(idx);
    }
    None
}

/// Parses, validates, and extracts framing, keep-alive, and response headers in a single pass.
///
/// Eliminates redundant scans for header validation, `Connection` inspection, and `HttpResponse`
/// map construction on every HTTP/1 response.
///
/// # Arguments
///
/// - `&[u8]` - Raw response header block up to and including `\r\n\r\n`.
/// - `usize` - Byte length of the head block (`head_end`).
/// - `bool` - Whether this response answers a `HEAD` request.
///
/// # Returns
///
/// - `Result<Option<ParsedFinalHead>, RequestError>` - Parsed final head, or `None` for `1xx` interim responses.
pub(crate) fn parse_final_response_head(
    headers_bytes: &[u8],
    head_end: usize,
    is_head: bool,
) -> Result<Option<ParsedFinalHead>, RequestError> {
    let status_start: usize = HTTP_STATUS_CODE_OFFSET;
    let fast_ok: bool = headers_bytes.starts_with(FAST_HTTP11_200_OK_CRLF);
    let (status_code, status_line_end, is_http_1_0, version, mut pos): (
        usize,
        usize,
        bool,
        HttpVersion,
        usize,
    ) = if fast_ok {
        (
            200,
            FAST_HTTP11_200_OK_CRLF.len() - HTTP_BR_BYTES.len(),
            false,
            HttpVersion::Http1_1,
            FAST_HTTP11_200_OK_CRLF.len(),
        )
    } else {
        let code: usize = headers_bytes
            .get(status_start..status_start + 3)
            .map_or(0, parse_status_code);
        if headers_bytes
            .get(..HTTP_STATUS_PREFIX.len())
            .is_none_or(|prefix: &[u8]| !prefix.eq_ignore_ascii_case(HTTP_STATUS_PREFIX))
            || headers_bytes.get(status_start - 1) != Some(&SPACE_U8)
            || !(100..=599).contains(&code)
            || !matches!(headers_bytes.get(status_start + 3), Some(b' ' | b'\r'))
        {
            return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
        }
        let line_end: usize = find_crlf(headers_bytes, 0).unwrap_or(headers_bytes.len());
        let version_bytes: &[u8] = &headers_bytes[..status_start - 1];
        let http_1_0: bool = version_bytes == HTTP_VERSION_1_0.as_bytes();
        let parsed_version: HttpVersion = if version_bytes == HTTP_VERSION_1_1.as_bytes() {
            HttpVersion::Http1_1
        } else if http_1_0 {
            HttpVersion::Http1_0
        } else {
            from_utf8(version_bytes)
                .ok()
                .and_then(|v: &str| v.parse::<HttpVersion>().ok())
                .unwrap_or_default()
        };
        let next_pos: usize = if line_end < headers_bytes.len() {
            line_end + HTTP_BR_BYTES.len()
        } else {
            headers_bytes.len()
        };
        (code, line_end, http_1_0, parsed_version, next_pos)
    };
    let is_interim: bool = !fast_ok
        && status_code < HttpStatus::Ok.code()
        && status_code != HttpStatus::SwitchingProtocols.code();
    let is_bodyless: bool = !fast_ok
        && (status_code == HttpStatus::SwitchingProtocols.code()
            || status_code == HttpStatus::NoContent.code()
            || status_code == HttpStatus::ResetContent.code()
            || status_code == HttpStatus::NotModified.code());
    let is_redirect_status: bool = !fast_ok && [301, 302, 303, 307, 308].contains(&status_code);
    let cl_name: &[u8] = &CONTENT_LENGTH_PATTERN[..CONTENT_LENGTH_PATTERN.len() - 1];
    let te_name: &[u8] = &TRANSFER_ENCODING_PATTERN[..TRANSFER_ENCODING_PATTERN.len() - 1];
    let loc_name: &[u8] = LOCATION.as_bytes();
    let conn_name: &[u8] = CONNECTION.as_bytes();
    let mut cl_raw: Option<&[u8]> = None;
    let mut te_raw: Option<&[u8]> = None;
    let mut loc_raw: Option<&[u8]> = None;
    let mut saw_close: bool = false;
    let mut saw_keep_alive: bool = false;
    let mut headers: HashMapXxHash3_64<String, String> = if !is_interim
        && pos < headers_bytes.len()
        && !headers_bytes[pos..].starts_with(HTTP_BR_BYTES)
    {
        let initial_cap: usize = if headers_bytes.len() >= RESP_HEADER_LARGE_HEAD_THRESHOLD {
            16
        } else {
            8
        };
        HashMap::with_capacity_and_hasher(initial_cap, BuildHasherDefault::default())
    } else {
        HttpResponse::new_response_headers()
    };
    let mut lower_buf: [MaybeUninit<u8>; STACK_RESP_HEADER_KEY_LIMIT] =
        [const { MaybeUninit::uninit() }; STACK_RESP_HEADER_KEY_LIMIT];
    while pos < headers_bytes.len() {
        let end: usize = find_crlf(headers_bytes, pos).unwrap_or(headers_bytes.len());
        let line: &[u8] = &headers_bytes[pos..end];
        if line.is_empty() {
            break;
        }
        let (separator, has_upper, fast_key): (usize, bool, Option<&'static str>) =
            match match_fast_resp_header(line) {
                Some((key, colon_pos)) => (colon_pos, false, Some(key)),
                None => {
                    let (colon_pos, upper): (usize, bool) =
                        scan_resp_header_name_lower(line, &mut lower_buf)?;
                    (colon_pos, upper, None)
                }
            };
        let name: &[u8] = &line[..separator];
        let raw_value: &[u8] = &line[separator + 1..];
        let Some(is_ascii_val) = validate_header_value_ascii(raw_value) else {
            return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
        };
        let trimmed_value: &[u8] = raw_value.trim_ascii();
        if separator <= STACK_RESP_HEADER_KEY_LIMIT {
            let lower_key: &str = match fast_key {
                Some(key) => key,
                None => {
                    // SAFETY: `scan_resp_header_name_lower` initialized `0..separator` with lowercase ASCII bytes.
                    unsafe {
                        from_utf8_unchecked(slice::from_raw_parts(
                            lower_buf.as_ptr().cast::<u8>(),
                            separator,
                        ))
                    }
                }
            };
            let lower_name: &[u8] = lower_key.as_bytes();
            match separator {
                14 if !is_head && lower_name == cl_name => {
                    if cl_raw.is_some() {
                        return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                    }
                    cl_raw = Some(trimmed_value);
                }
                17 if !is_head && lower_name == te_name => {
                    if te_raw.is_some() {
                        return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                    }
                    te_raw = Some(trimmed_value);
                }
                8 if is_redirect_status && lower_name == loc_name => {
                    if loc_raw.is_some() {
                        return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
                    }
                    loc_raw = Some(trimmed_value);
                }
                10 if !is_interim && lower_name == conn_name => {
                    if trimmed_value == KEEP_ALIVE.as_bytes() {
                        saw_keep_alive = true;
                    } else if trimmed_value == CLOSE.as_bytes() {
                        saw_close = true;
                    } else {
                        for token in trimmed_value.split(|b: &u8| *b == COMMA_U8) {
                            let tok: &[u8] = token.trim_ascii();
                            if tok.eq_ignore_ascii_case(CLOSE.as_bytes()) {
                                saw_close = true;
                            } else if tok.eq_ignore_ascii_case(KEEP_ALIVE.as_bytes()) {
                                saw_keep_alive = true;
                            }
                        }
                    }
                }
                _ => {}
            }
            if !is_interim && separator + 1 < line.len() {
                let val_opt: Option<&str> = if is_ascii_val {
                    // SAFETY: `is_ascii_val` guarantees every byte in `trimmed_value` is `< 0x80`.
                    Some(unsafe { from_utf8_unchecked(trimmed_value) })
                } else {
                    from_utf8(trimmed_value).ok()
                };
                if let Some(val_str) = val_opt {
                    if separator == SET_COOKIE.len()
                        && lower_key == SET_COOKIE
                        && let Some(existing) = headers.get_mut(SET_COOKIE)
                    {
                        existing.push(SET_COOKIE_DELIMITER);
                        existing.push_str(val_str);
                    } else {
                        headers.insert(lower_key.to_owned(), val_str.to_owned());
                    }
                }
            }
        } else if !is_interim && separator + 1 < line.len() {
            let val_opt: Option<&str> = if is_ascii_val {
                // SAFETY: `is_ascii_val` guarantees every byte in `trimmed_value` is `< 0x80`.
                Some(unsafe { from_utf8_unchecked(trimmed_value) })
            } else {
                from_utf8(trimmed_value).ok()
            };
            if let Some(val_str) = val_opt {
                // SAFETY: Every byte in `name` passed `HEADER_NAME_LOWER_TABLE`, which only accepts ASCII.
                let key_str: &str = unsafe { from_utf8_unchecked(name) };
                let key_owned: String = if !has_upper {
                    key_str.to_owned()
                } else {
                    key_str.to_ascii_lowercase()
                };
                headers.insert(key_owned, val_str.to_owned());
            }
        }
        if end == headers_bytes.len() {
            break;
        }
        pos = end + HTTP_BR_BYTES.len();
    }
    let framing: ResponseFraming = if is_head {
        ResponseFraming::Fixed(0)
    } else {
        let length: Option<usize> = match cl_raw {
            Some(bytes) => {
                let parsed: usize = parse_decimal_bytes(bytes)?;
                if parsed > isize::MAX as usize {
                    return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
                }
                Some(parsed)
            }
            None => None,
        };
        let chunked: bool = match te_raw {
            Some(value) if value.eq_ignore_ascii_case(CHUNKED_PATTERN) => true,
            Some(_) => return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned())),
            None => false,
        };
        match (length, chunked) {
            (Some(_), true) => {
                return Err(RequestError::Request(INVALID_RESPONSE_FRAMING.to_owned()));
            }
            (None, true) => ResponseFraming::Chunked,
            (Some(length), false) => {
                if length > MAX_RESPONSE_BODY_BYTES {
                    return Err(RequestError::ContentLengthTooLarge(HttpStatus::BadRequest));
                }
                ResponseFraming::Fixed(length)
            }
            (None, false) => ResponseFraming::Close,
        }
    };
    if is_interim {
        return Ok(None);
    }
    let final_framing: ResponseFraming = if is_bodyless {
        ResponseFraming::Fixed(0)
    } else {
        framing
    };
    let reason_phrase: String = if fast_ok {
        REASON_OK_STR.to_owned()
    } else {
        let reason_start: usize = (status_start + 3).min(status_line_end);
        let reason_bytes: &[u8] = headers_bytes[reason_start..status_line_end].trim_ascii();
        if reason_bytes.is_empty() {
            HttpStatus::Unknown.to_string()
        } else if reason_bytes == REASON_OK_BYTES {
            REASON_OK_STR.to_owned()
        } else {
            let needs_ws_collapse: bool = reason_bytes.contains(&TAB_U8)
                || reason_bytes
                    .windows(2)
                    .any(|pair: &[u8]| pair[0] == SPACE_U8 && pair[1] == SPACE_U8);
            if !needs_ws_collapse && let Ok(reason_str) = from_utf8(reason_bytes) {
                reason_str.to_owned()
            } else {
                let mut result: String = String::with_capacity(reason_bytes.len());
                for word in reason_bytes.split(|b: &u8| *b == SPACE_U8 || *b == TAB_U8) {
                    if word.is_empty() {
                        continue;
                    }
                    if !result.is_empty() {
                        result.push(' ');
                    }
                    result.push_str(&String::from_utf8_lossy(word));
                }
                result
            }
        }
    };
    let allows_keep_alive: bool =
        final_framing != ResponseFraming::Close && !saw_close && (!is_http_1_0 || saw_keep_alive);
    let redirect_url: Option<Vec<u8>> = if is_bodyless {
        None
    } else {
        loc_raw.map(<[u8]>::to_vec)
    };
    Ok(Some(ParsedFinalHead {
        head_end,
        framing: final_framing,
        redirect_url,
        allows_keep_alive,
        version,
        status_code,
        reason_phrase,
        headers,
    }))
}

/// Finds and parses the final response head in one pass, discarding any preceding `1xx` interim heads.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Accumulated response bytes.
/// - `usize` - Earliest position where a new `\r\n\r\n` terminator could start.
/// - `bool` - Whether the response answers a `HEAD` request.
/// - `&mut usize` - Running count of `1xx` interim responses already discarded.
///
/// # Returns
///
/// - `Result<Option<ParsedFinalHead>, RequestError>` - Fully parsed final head, or `None` when more bytes are needed.
pub(crate) fn find_parsed_final_head(
    bytes: &mut Vec<u8>,
    mut search_start: usize,
    is_head: bool,
    interim_count: &mut usize,
) -> Result<Option<ParsedFinalHead>, RequestError> {
    let mut start: usize = 0;
    while let Some(position) = find_double_crlf(bytes, search_start) {
        let end: usize = position + HTTP_BR_BYTES.len() * 2;
        if end.saturating_sub(start) > MAX_RESPONSE_HEAD_BYTES {
            return Err(RequestError::Request(RESPONSE_TOO_LARGE.to_owned()));
        }
        if let Some(parsed) = parse_final_response_head(&bytes[start..end], end - start, is_head)? {
            if start != 0 {
                drop(bytes.drain(..start));
            }
            return Ok(Some(parsed));
        }
        *interim_count += 1;
        if *interim_count > MAX_INTERIM_RESPONSES {
            return Err(RequestError::Request(TOO_MANY_INTERIM_RESPONSES.to_owned()));
        }
        start = end;
        search_start = end;
    }
    if start != 0 {
        drop(bytes.drain(..start));
    }
    if bytes.len() > MAX_RESPONSE_HEAD_BYTES {
        return Err(RequestError::Request(RESPONSE_TOO_LARGE.to_owned()));
    }
    Ok(None)
}
