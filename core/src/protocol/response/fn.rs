use super::*;

/// Chooses an HTTP/1 reply version when the parser saw a request rather than an idle EOF.
///
/// # Arguments
///
/// - `&Stream` - The stream with its latest request line buffer.
/// - `&RequestError` - The failure that ended parsing.
/// # Returns
///
/// - `Option<HttpVersion>` - The response version, or no reply for an idle connection.
#[cold]
pub(crate) fn h1_error_response_version(
    stream: &Stream,
    error: &RequestError,
) -> Option<HttpVersion> {
    let line: &str = stream.get_line_buffer();
    if line.is_empty()
        && matches!(
            error,
            RequestError::HttpRequestPartsInsufficient(_) | RequestError::ReadTimeout(_)
        )
    {
        return None;
    }
    if line.split_ascii_whitespace().nth(2) == Some(HTTP_VERSION_1_0) {
        Some(HttpVersion::Http1_0)
    } else {
        Some(HttpVersion::Http1_1)
    }
}

/// Reports a request failure on the wire unless a custom hook owns the response.
///
/// # Arguments
///
/// - `&Server` - The server that owns the request error hooks.
/// - `&mut Stream` - The transport for the failed request.
/// - `&mut Context` - The original context passed unchanged to custom hooks.
/// - `&RequestError` - The failure that maps to the response status.
/// - `Option<HttpVersion>` - The protocol version, or no default reply for an idle connection.
#[cold]
pub(crate) async fn reply_to_request_error(
    server: &Server,
    stream: &mut Stream,
    ctx: &mut Context,
    error: &RequestError,
    version: Option<HttpVersion>,
) {
    if !server.get_request_error().is_empty() {
        server.handle_request_error(stream, ctx, error).await;
        return;
    }
    let Some(version) = version else { return };
    if matches!(
        error,
        RequestError::ClientDisconnected(_)
            | RequestError::ClientClosedConnection(_)
            | RequestError::ServerClosedConnection(_)
    ) {
        return;
    }
    let h1: bool = version.is_http1_0() || version.is_http1_1();
    let mut response: Response = Response::default();
    response
        .set_version(version)
        .set_status_code(error.get_http_status_code());
    if h1 {
        response.set_header(CONNECTION, CLOSE);
    }
    let data: Vec<u8> = response.build();
    if stream.try_send(data).await.is_ok() && h1 {
        let _: Result<(), ResponseError> = stream.try_flush().await;
    }
}

/// Finds the end of an HTTP/1.1 response head inside buffered bytes.
///
/// The header block is terminated by a bare line ending, so a complete head ends
/// at the first empty line. When no such line has arrived the write only extends
/// the buffer and no head is framed yet, which is what keeps a head that arrives
/// in several writes from being framed as a truncated one.
///
/// # Arguments
///
/// - `&[u8]` - The buffered response bytes.
///
/// # Returns
///
/// - `Option<usize>` - The byte offset where the body starts, when a complete
pub(crate) fn find_head_end(buffer: &[u8]) -> Option<usize> {
    let len: usize = buffer.len();
    let mut line_start: usize = 0;
    while line_start < len {
        let offset: usize = find_lf_offset(&buffer[line_start..])?;
        let lf_index: usize = line_start + offset;
        let is_blank: bool = offset == 0
            || (offset == 1 && buffer[line_start] == CR_U8)
            || (buffer[line_start] == CR_U8
                && buffer[line_start..lf_index]
                    .iter()
                    .all(|byte: &u8| *byte == CR_U8));
        if is_blank {
            return Some(lf_index + 1);
        }
        line_start = lf_index + 1;
    }
    None
}

/// Finds the offset of the next `\n` byte using 16-byte SIMD (NEON/SSE2) or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - The byte slice to search.
///
/// # Returns
///
/// - `Option<usize>` - Index of the first `\n` byte, if present.
#[inline(always)]
fn find_lf_offset(bytes: &[u8]) -> Option<usize> {
    #[cfg(target_arch = "aarch64")]
    {
        let mut index: usize = 0;
        let len: usize = bytes.len();
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vlf: uint8x16_t = vdupq_n_u8(LF_U8);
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
        for (offset, &byte) in bytes[index..].iter().enumerate() {
            if byte == LF_U8 {
                return Some(index + offset);
            }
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
            let vlf: __m128i = _mm_set1_epi8(LF_U8 as i8);
            while index + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(index).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vlf));
                if mask != 0 {
                    return Some(index + (mask.trailing_zeros() as usize));
                }
                index += 16;
            }
        }
        for (offset, &byte) in bytes[index..].iter().enumerate() {
            if byte == LF_U8 {
                return Some(index + offset);
            }
        }
        None
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let mut index: usize = 0;
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ PROTOCOL_SWAR_LF_MASK;
            let has_match: u64 =
                xored.wrapping_sub(PROTOCOL_SWAR_LO_ONES) & !xored & PROTOCOL_SWAR_HI_BITS;
            if has_match != 0 {
                return Some(index + ((has_match.trailing_zeros() as usize) >> 3));
            }
            index += 8;
        }
        for (offset, &byte) in tail.iter().enumerate() {
            if byte == LF_U8 {
                return Some(index + offset);
            }
        }
        None
    }
}

/// Finds the length of the next line, including its terminator.
///
/// # Arguments
///
/// - `&[u8]` - The bytes starting at a line boundary.
///
/// # Returns
///
/// - `Option<usize>` - The line length including its terminator, or `None` when
#[cfg(test)]
pub(crate) fn find_line_end(bytes: &[u8]) -> Option<usize> {
    find_lf_offset(bytes).map(|index: usize| index + 1)
}

/// Formats an unsigned integer into ASCII decimal bytes inside an uninitialized stack buffer using a 2-digit LUT.
///
/// Values below 100 slice directly into [`PROTOCOL_DIGITS_200`] without touching stack storage.
///
/// # Arguments
///
/// - `usize` - The unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; B_20]` - Uninitialized destination scratch buffer.
///
/// # Returns
///
/// - `&[u8]` - ASCII decimal digits slice.
#[inline(always)]
pub(crate) fn format_usize_digits(mut value: usize, buf: &mut [MaybeUninit<u8>; B_20]) -> &[u8] {
    if value < 10 {
        let idx: usize = value * 2 + 1;
        return &PROTOCOL_DIGITS_200[idx..idx + 1];
    }
    if value < 100 {
        let pair: usize = value * 2;
        return &PROTOCOL_DIGITS_200[pair..pair + 2];
    }
    let mut pos: usize = B_20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(PROTOCOL_DIGITS_200[pair]);
        buf[pos + 1].write(PROTOCOL_DIGITS_200[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(ZERO_STR_U8 + (value as u8));
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(PROTOCOL_DIGITS_200[pair]);
        buf[pos + 1].write(PROTOCOL_DIGITS_200[pair + 1]);
    }
    // SAFETY: Every element in `buf[pos..B_20]` was initialized with ASCII digits above.
    unsafe { RawCast::uninit_slice_assume_init(&buf[pos..], B_20 - pos) }
}

/// Parses a serialized response head into a status code and protocol headers.
///
/// The status line contributes the status code and each header line is decoded
/// on its own. Every line is checked: a head that is already committed to the
/// wire cannot be taken back, so dropping a line the parser does not understand
/// would ship a response that silently lost a header. A line without a
/// separator, a name that is not a valid header name, or a value carrying a byte
/// a field value cannot hold is refused instead.
///
/// A repeated header is appended rather than replaced, so a second `Set-Cookie`
/// survives the parse as its own field value.
///
/// Any HTTP version is accepted in the status line, including the HTTP/2 and
/// HTTP/3 forms the framework writes for a request that arrived on a
/// multiplexed stream. The version on the status line describes the internal
/// serialization of the response object, not the version this stream is
/// answered with, which stays the real protocol on the wire.
///
/// # Arguments
///
/// - `&[u8]` - The response head bytes, up to and including the blank line.
///
/// # Returns
///
/// - `Result<(usize, HeaderMap), ResponseError>` - The status code and the
#[cfg(test)]
pub(crate) fn parse_response_head(head: &[u8]) -> Result<(usize, HeaderMap), ResponseError> {
    let text: &str =
        from_utf8(head).map_err(|error: Utf8Error| ResponseError::Send(error.to_string()))?;
    let mut lines: Split<'_, &'static str> = text.split(CRLF);
    let status_line: &str = lines.next().unwrap_or(EMPTY_STR);
    let mut fields: SplitWhitespace<'_> = status_line.split_whitespace();
    let version: &str = fields.next().unwrap_or(EMPTY_STR);
    if !version.starts_with(HTTP_VERSION_PREFIX) {
        return Err(ResponseError::Send(MISSING_RESPONSE_VERSION.to_owned()));
    }
    let status_text: &str = fields.next().unwrap_or(EMPTY_STR);
    if status_text.is_empty() {
        return Err(ResponseError::Send(MISSING_RESPONSE_STATUS.to_owned()));
    }
    let status_code: usize = status_text
        .parse::<usize>()
        .map_err(|error: ParseIntError| ResponseError::Send(error.to_string()))?;
    let mut headers: HeaderMap = HeaderMap::new();
    for line in lines {
        let line: &str = line.trim_end_matches(LF_CHAR);
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(COLON) else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        let name: &str = name.trim();
        if name.is_empty() {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        }
        let Ok(header_name) = HeaderName::from_bytes(name.as_bytes()) else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        let Ok(header_value) = HeaderValue::from_bytes(value.trim().as_bytes()) else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        headers.append(header_name, header_value);
    }
    Ok((status_code, headers))
}

/// Reads the transfer coding a response head announces, if it announces one.
///
/// Only `chunked` can describe a body whose length the head does not carry, and
/// neither HTTP/2 nor HTTP/3 can carry it: their data frames are the framing.
/// A head that announces any coding at all is therefore rejected by the pump
/// before a single frame is emitted, rather than stripped and delivered as a
/// body the client would have to decode.
///
/// # Arguments
///
/// - `&HeaderMap` - The decoded response headers.
///
/// # Returns
///
/// - `bool` - `true` when the head carries a `transfer-encoding` field.
#[cfg(test)]
pub(crate) fn has_transfer_encoding(headers: &HeaderMap) -> bool {
    headers.contains_key(TRANSFER_ENCODING)
}

/// Reads the body length a response head announces.
///
/// A head may repeat `content-length`; every occurrence is validated the same
/// way and the values must agree, because two different lengths describe two
/// different bodies and picking one of them hides the disagreement from the
/// client. A repeated field repeating the same value is accepted rather than
/// refused — the request parser makes the same allowance, and a duplicate that
/// agrees is not a disagreement.
///
/// # Arguments
///
/// - `&HeaderMap` - The decoded response headers.
///
/// # Returns
///
/// - `Result<Option<usize>, ResponseError>` - The announced length, `None` when
#[cfg(test)]
pub(crate) fn parse_content_length(headers: &HeaderMap) -> Result<Option<usize>, ResponseError> {
    let mut announced: Option<usize> = None;
    for value in headers.get_all(CONTENT_LENGTH).iter() {
        let Ok(value) = value.to_str() else {
            return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
        };
        let length: usize = parse_ascii_length(value)
            .map_err(|error: RequestError| ResponseError::Send(error.to_string()))?;
        match announced {
            Some(previous) if previous != length => {
                return Err(ResponseError::Send(OVERFLOWING_RESPONSE_BODY.to_owned()));
            }
            _ => announced = Some(length),
        }
    }
    Ok(announced)
}

/// Collects the headers a `Connection` field nominates as hop by hop.
///
/// A `Connection` header may name further headers that are hop by hop for this
/// message only, so removing the fixed list alone would forward a header the
/// sender explicitly scoped to the connection that is no longer being
/// negotiated.
///
/// The `connection` field itself is part of the answer: forwarding it would ask
/// the next hop to honour a connection token that no longer describes anything,
/// so it is nominated along with everything it names.
///
/// # Arguments
///
/// - `&HeaderMap` - The headers to inspect.
/// - `&str` - The header name to test.
///
/// # Returns
///
/// - `bool` - Whether the `Connection` header nominates the name.
#[cfg(test)]
pub(crate) fn connection_nominates(headers: &HeaderMap, name: &str) -> bool {
    if name.eq_ignore_ascii_case(CONNECTION) {
        return true;
    }
    for value in headers.get_all(CONNECTION).iter() {
        let Ok(value) = value.to_str() else {
            continue;
        };
        for token in value.split(COMMA_STR) {
            if token.trim().eq_ignore_ascii_case(name) {
                return true;
            }
        }
    }
    false
}
