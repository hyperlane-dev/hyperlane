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

/// Builds the informational head without a body or framing fields.
///
/// # Returns
///
/// - `http::Response<()>` - The 100 Continue response head.
#[cold]
pub(crate) fn continue_response() -> http::Response<()> {
    let mut response: http::Response<()> = http::Response::new(());
    *response.status_mut() = StatusCode::CONTINUE;
    response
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

/// Builds a fast-path `200 OK` [`ParsedProtocolHead`] reusing `recycled_headers`.
///
/// # Arguments
///
/// - `usize` - Parsed content length.
/// - `&[u8]` - Original ASCII decimal digits of the content length.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map reused for parsed response headers.
///
/// # Returns
///
/// - `Option<ParsedProtocolHead>` - Prebuilt protocol head when header construction succeeds.
#[inline(always)]
fn build_fast_200_head(
    length: usize,
    digits: &[u8],
    is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Option<ParsedProtocolHead> {
    let mut response: http::Response<()> = http::Response::new(());
    *response.status_mut() = StatusCode::OK;
    let headers: &mut HeaderMap = response.headers_mut();
    if recycled_headers.capacity() > 0 {
        *headers = mem::take(recycled_headers);
        headers.clear();
    }
    if headers.capacity() < 2 {
        headers.reserve(2);
    }
    let cl_value: HeaderValue = if let Some(&static_len) = STATIC_CONTENT_LENGTHS.get(length) {
        HeaderValue::from_static(static_len)
    } else {
        HeaderValue::from_bytes(digits).ok()?
    };
    headers.append(HeaderName::from_static(CONTENT_LENGTH), cl_value);
    headers.append(
        HeaderName::from_static(CONTENT_TYPE),
        HeaderValue::from_static(STATIC_CT_HTML_UTF8),
    );
    Some(ParsedProtocolHead {
        response,
        announced_len: Some(length),
        suppress_body: is_head,
    })
}

/// Attempts to parse the default `Response::build()` 200 OK head directly from a full wire buffer
/// without scanning for the header terminator first.
///
/// # Arguments
///
/// - `&[u8]` - Candidate serialized response bytes (head + optional body).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map reused for parsed response headers.
///
/// # Returns
///
/// - `Option<(ParsedProtocolHead, usize)>` - Parsed protocol head and body start offset when matched.
#[inline(always)]
pub(crate) fn try_parse_fast_200_wire(
    bytes: &[u8],
    is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Option<(ParsedProtocolHead, usize)> {
    let (prefix_len, rest): (usize, &[u8]) =
        if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H2_200_PREFIX) {
            (FAST_PROTOCOL_H2_200_PREFIX.len(), after)
        } else if let Some(after) = bytes.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX) {
            (FAST_PROTOCOL_H11_200_PREFIX.len(), after)
        } else {
            let after: &[u8] = bytes.strip_prefix(FAST_PROTOCOL_H2_GRPC_PREFIX)?;
            return try_parse_fast_grpc_wire(after, is_head, recycled_headers);
        };
    let max_digits: usize = rest.len().min(20);
    let mut digits_len: usize = 0;
    let mut length: usize = 0;
    while digits_len < max_digits {
        let byte: u8 = rest[digits_len];
        if !byte.is_ascii_digit() {
            break;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
        digits_len += 1;
    }
    if digits_len == 0 || !rest[digits_len..].starts_with(FAST_PROTOCOL_DEFAULT_SUFFIX) {
        return None;
    }
    let digits: &[u8] = &rest[..digits_len];
    let body_start: usize = prefix_len + digits_len + FAST_PROTOCOL_DEFAULT_SUFFIX.len();
    let head: ParsedProtocolHead = build_fast_200_head(length, digits, is_head, recycled_headers)?;
    Some((head, body_start))
}

/// Parses the remainder of a fast-path HTTP/2 gRPC `200 OK` response head after [`FAST_PROTOCOL_H2_GRPC_PREFIX`].
///
/// # Arguments
///
/// - `&[u8]` - Remaining bytes starting at the decimal `content-length` digits.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map taken from the incoming request when available.
///
/// # Returns
///
/// - `Option<(ParsedProtocolHead, usize)>` - Parsed gRPC protocol head and body start offset when matched.
#[inline]
fn try_parse_fast_grpc_wire(
    after: &[u8],
    is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Option<(ParsedProtocolHead, usize)> {
    let max_digits: usize = after.len().min(20);
    let mut digits_len: usize = 0;
    let mut length: usize = 0;
    while digits_len < max_digits {
        let byte: u8 = after[digits_len];
        if !byte.is_ascii_digit() {
            break;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
        digits_len += 1;
    }
    if digits_len == 0 || !after[digits_len..].starts_with(FAST_PROTOCOL_GRPC_SUFFIX) {
        return None;
    }
    let digits: &[u8] = &after[..digits_len];
    let body_start: usize =
        FAST_PROTOCOL_H2_GRPC_PREFIX.len() + digits_len + FAST_PROTOCOL_GRPC_SUFFIX.len();
    let mut response: http::Response<()> = http::Response::new(());
    *response.status_mut() = StatusCode::OK;
    let headers: &mut HeaderMap = response.headers_mut();
    if recycled_headers.capacity() > 0 {
        *headers = mem::take(recycled_headers);
        headers.clear();
    }
    if headers.capacity() < 3 {
        headers.reserve(3);
    }
    headers.append(
        HeaderName::from_static(CONTENT_TYPE),
        HeaderValue::from_static(STATIC_CT_GRPC),
    );
    headers.append(
        HeaderName::from_static(STATIC_GRPC_STATUS_HEADER),
        HeaderValue::from_static(STATIC_GRPC_STATUS_OK),
    );
    let cl_value: HeaderValue = if let Some(&static_len) = STATIC_CONTENT_LENGTHS.get(length) {
        HeaderValue::from_static(static_len)
    } else {
        HeaderValue::from_bytes(digits).ok()?
    };
    headers.append(HeaderName::from_static(CONTENT_LENGTH), cl_value);
    Some((
        ParsedProtocolHead {
            response,
            announced_len: Some(length),
            suppress_body: is_head,
        },
        body_start,
    ))
}

/// Attempts to parse the default `Response::build()` 200 OK head layout in one slice check.
///
/// # Arguments
///
/// - `&[u8]` - Candidate serialized response head bytes.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map taken from the incoming request when available.
///
/// # Returns
///
/// - `Option<ParsedProtocolHead>` - Prebuilt protocol head when `head` matches the canonical fast layout.
#[inline(always)]
fn try_parse_fast_200_head(
    head: &[u8],
    is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Option<ParsedProtocolHead> {
    let rest: &[u8] = head
        .strip_prefix(FAST_PROTOCOL_H2_200_PREFIX)
        .or_else(|| head.strip_prefix(FAST_PROTOCOL_H11_200_PREFIX))?;
    let digits: &[u8] = rest.strip_suffix(FAST_PROTOCOL_DEFAULT_SUFFIX)?;
    if digits.is_empty() {
        return None;
    }
    let mut length: usize = 0;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        length = length
            .checked_mul(10)?
            .checked_add((byte - ZERO_STR_U8) as usize)?;
    }
    build_fast_200_head(length, digits, is_head, recycled_headers)
}

/// Formats an unsigned integer into ASCII decimal bytes inside a stack buffer using a 2-digit LUT.
///
/// # Arguments
///
/// - `usize` - The unsigned integer to format.
/// - `&mut [u8; B_20]` - Destination scratch buffer.
///
/// # Returns
///
/// - `&[u8]` - Subslice of `buf` containing the ASCII decimal digits.
#[inline(always)]
pub(crate) fn format_usize_digits(mut value: usize, buf: &mut [u8; B_20]) -> &[u8] {
    let mut pos: usize = B_20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos] = PROTOCOL_DIGITS_200[pair];
        buf[pos + 1] = PROTOCOL_DIGITS_200[pair + 1];
    }
    if value < 10 {
        pos -= 1;
        buf[pos] = ZERO_STR_U8 + (value as u8);
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos] = PROTOCOL_DIGITS_200[pair];
        buf[pos + 1] = PROTOCOL_DIGITS_200[pair + 1];
    }
    &buf[pos..]
}

/// Resolves common HTTP response header names to zero-allocation static `HeaderName` handles.
///
/// # Arguments
///
/// - `&str` - Candidate response header name (any ASCII case).
///
/// # Returns
///
/// - `Option<HeaderName>` - Prebuilt static header name when matched, or `None`.
#[inline(always)]
fn try_static_h2_header_name(name: &str) -> Option<HeaderName> {
    match name.len() {
        4 if name.eq_ignore_ascii_case(DATE) => Some(HeaderName::from_static(DATE)),
        4 if name.eq_ignore_ascii_case(ETAG) => Some(HeaderName::from_static(ETAG)),
        4 if name.eq_ignore_ascii_case(VARY) => Some(HeaderName::from_static(VARY)),
        6 if name.eq_ignore_ascii_case(SERVER) => Some(HeaderName::from_static(SERVER)),
        7 if name.eq_ignore_ascii_case(STATIC_HDR_X_CACHE) => {
            Some(HeaderName::from_static(STATIC_HDR_X_CACHE))
        }
        8 if name.eq_ignore_ascii_case(LOCATION) => Some(HeaderName::from_static(LOCATION)),
        10 if name.eq_ignore_ascii_case(SET_COOKIE) => Some(HeaderName::from_static(SET_COOKIE)),
        11 if name.eq_ignore_ascii_case(RETRY_AFTER) => Some(HeaderName::from_static(RETRY_AFTER)),
        11 if name.eq_ignore_ascii_case(STATIC_GRPC_STATUS_HEADER) => {
            Some(HeaderName::from_static(STATIC_GRPC_STATUS_HEADER))
        }
        12 if name.eq_ignore_ascii_case(STATIC_HDR_X_REQUEST_ID) => {
            Some(HeaderName::from_static(STATIC_HDR_X_REQUEST_ID))
        }
        13 if name.eq_ignore_ascii_case(CACHE_CONTROL) => {
            Some(HeaderName::from_static(CACHE_CONTROL))
        }
        13 if name.eq_ignore_ascii_case(ACCEPT_RANGES) => {
            Some(HeaderName::from_static(ACCEPT_RANGES))
        }
        15 if name.eq_ignore_ascii_case(STATIC_HDR_X_FRAME_OPTIONS) => {
            Some(HeaderName::from_static(STATIC_HDR_X_FRAME_OPTIONS))
        }
        16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
            Some(HeaderName::from_static(CONTENT_ENCODING))
        }
        22 if name.eq_ignore_ascii_case(STATIC_HDR_X_CONTENT_TYPE_OPTIONS) => {
            Some(HeaderName::from_static(STATIC_HDR_X_CONTENT_TYPE_OPTIONS))
        }
        25 if name.eq_ignore_ascii_case(STATIC_HDR_HSTS) => {
            Some(HeaderName::from_static(STATIC_HDR_HSTS))
        }
        27 if name.eq_ignore_ascii_case(ACCESS_CONTROL_ALLOW_ORIGIN) => {
            Some(HeaderName::from_static(ACCESS_CONTROL_ALLOW_ORIGIN))
        }
        _ => None,
    }
}

/// Resolves common HTTP response header values to zero-allocation static `HeaderValue` handles.
///
/// # Arguments
///
/// - `&str` - Trimmed header value string.
///
/// # Returns
///
/// - `Option<HeaderValue>` - Prebuilt static header value when matched, or `None`.
#[inline(always)]
fn try_static_h2_header_value(trimmed: &str) -> Option<HeaderValue> {
    match trimmed {
        STATIC_CT_HTML_UTF8 => Some(HeaderValue::from_static(STATIC_CT_HTML_UTF8)),
        STATIC_CT_PLAIN => Some(HeaderValue::from_static(STATIC_CT_PLAIN)),
        STATIC_CT_PLAIN_UTF8 => Some(HeaderValue::from_static(STATIC_CT_PLAIN_UTF8)),
        STATIC_CT_JSON => Some(HeaderValue::from_static(STATIC_CT_JSON)),
        STATIC_CT_GRPC => Some(HeaderValue::from_static(STATIC_CT_GRPC)),
        STATIC_CT_PROBLEM_JSON_UTF8 => Some(HeaderValue::from_static(STATIC_CT_PROBLEM_JSON_UTF8)),
        STATIC_VAL_NOSNIFF => Some(HeaderValue::from_static(STATIC_VAL_NOSNIFF)),
        STATIC_VAL_WILDCARD => Some(HeaderValue::from_static(STATIC_VAL_WILDCARD)),
        STATIC_VAL_NO_CACHE => Some(HeaderValue::from_static(STATIC_VAL_NO_CACHE)),
        STATIC_VAL_NO_STORE => Some(HeaderValue::from_static(STATIC_VAL_NO_STORE)),
        STATIC_VAL_MAX_AGE_0 => Some(HeaderValue::from_static(STATIC_VAL_MAX_AGE_0)),
        STATIC_VAL_ACCEPT_ENCODING => Some(HeaderValue::from_static(STATIC_VAL_ACCEPT_ENCODING)),
        STATIC_VAL_ORIGIN => Some(HeaderValue::from_static(STATIC_VAL_ORIGIN)),
        STATIC_VAL_BYTES => Some(HeaderValue::from_static(STATIC_VAL_BYTES)),
        STATIC_VAL_DENY => Some(HeaderValue::from_static(STATIC_VAL_DENY)),
        STATIC_VAL_SAMEORIGIN => Some(HeaderValue::from_static(STATIC_VAL_SAMEORIGIN)),
        STATIC_VAL_BR => Some(HeaderValue::from_static(STATIC_VAL_BR)),
        STATIC_VAL_GZIP => Some(HeaderValue::from_static(STATIC_VAL_GZIP)),
        STATIC_VAL_HYPERLANE => Some(HeaderValue::from_static(STATIC_VAL_HYPERLANE)),
        STATIC_GRPC_STATUS_OK => Some(HeaderValue::from_static(STATIC_GRPC_STATUS_OK)),
        _ => None,
    }
}

/// Builds an HTTP/2 protocol head directly from a framework [`Response`] without HTTP/1.1 serialization.
///
/// Returns `None` when compression, `Transfer-Encoding`, or `Connection`-nominated headers require
/// falling back to the standard serialized wire path.
///
/// # Arguments
///
/// - `&Response` - The framework response to frame.
/// - `bool` - Whether the caller invoked a head-only send (`try_send_response_head`).
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map taken from the incoming request when available.
///
/// # Returns
///
/// - `Option<Result<ParsedProtocolHead, ResponseError>>` - Direct protocol head, or `None` to fall back.
#[inline(always)]
pub(crate) fn build_h2_direct_head(
    response: &Response,
    is_head_call: bool,
    req_is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Option<Result<ParsedProtocolHead, ResponseError>> {
    let status_code: usize = response.get_status_code();
    let status: StatusCode = match u16::try_from(status_code)
        .ok()
        .and_then(|code: u16| StatusCode::from_u16(code).ok())
    {
        Some(code) => code,
        None => return Some(Err(ResponseError::Send(INVALID_RESPONSE_STATUS.to_owned()))),
    };
    let effective_is_head: bool = is_head_call || req_is_head;
    let is_bodyless: bool = (100..=199).contains(&status_code)
        || status_code == HttpStatus::NoContent.code()
        || status_code == HttpStatus::ResetContent.code()
        || status_code == HttpStatus::NotModified.code();
    let suppress_body: bool = is_bodyless_status(status_code, effective_is_head);
    let body_len: usize = response.get_body().len();
    let resp_headers: &ResponseHeaders = response.get_headers();
    if resp_headers.is_empty() {
        let mut h2_resp: http::Response<()> = http::Response::new(());
        *h2_resp.status_mut() = status;
        let headers: &mut HeaderMap = h2_resp.headers_mut();
        if recycled_headers.capacity() > 0 {
            *headers = mem::take(recycled_headers);
            headers.clear();
        }
        if headers.capacity() < 2 {
            headers.reserve(2);
        }
        let emit_cl: Option<usize> = if is_bodyless {
            if status_code == HttpStatus::ResetContent.code() {
                Some(0)
            } else {
                None
            }
        } else if !is_head_call || body_len != 0 {
            Some(body_len)
        } else {
            None
        };
        if let Some(len) = emit_cl {
            let cl_val: HeaderValue = if let Some(&static_len) = STATIC_CONTENT_LENGTHS.get(len) {
                HeaderValue::from_static(static_len)
            } else {
                HeaderValue::from(len)
            };
            headers.append(HeaderName::from_static(CONTENT_LENGTH), cl_val);
        }
        if !is_bodyless {
            headers.append(
                HeaderName::from_static(CONTENT_TYPE),
                HeaderValue::from_static(STATIC_CT_HTML_UTF8),
            );
        }
        return Some(Ok(ParsedProtocolHead {
            response: h2_resp,
            announced_len: if suppress_body { None } else { emit_cl },
            suppress_body,
        }));
    }
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        match name.len() {
            10 if name.eq_ignore_ascii_case(CONNECTION) => {
                for raw in values {
                    for token in raw.split(COMMA_U8 as char) {
                        let token: &str = token.trim();
                        if !token.is_empty()
                            && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                            && !token.eq_ignore_ascii_case(CLOSE)
                        {
                            return None;
                        }
                    }
                }
            }
            16 if name.eq_ignore_ascii_case(CONTENT_ENCODING) => {
                if values.back().is_some_and(|val: &String| {
                    !val.parse::<Compress>().unwrap_or_default().is_unknown()
                }) {
                    return None;
                }
            }
            17 if name.eq_ignore_ascii_case(TRANSFER_ENCODING) => {
                return None;
            }
            _ => {}
        }
    }
    let mut h2_resp: http::Response<()> = http::Response::new(());
    *h2_resp.status_mut() = status;
    let headers: &mut HeaderMap = h2_resp.headers_mut();
    if recycled_headers.capacity() > 0 {
        *headers = mem::take(recycled_headers);
        headers.clear();
    }
    let needed: usize = resp_headers.len() + 2;
    if headers.capacity() < needed {
        headers.reserve(needed);
    }
    let mut has_content_type: bool = false;
    let mut is_event_stream: bool = false;
    for (name, values) in resp_headers {
        if values.is_empty() {
            continue;
        }
        if name.starts_with(PSEUDO_HEADER_PREFIX) || is_hop_by_hop(name) {
            continue;
        }
        if name.len() == 14 && name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            continue;
        }
        if name.len() == 12 && name.eq_ignore_ascii_case(CONTENT_TYPE) {
            has_content_type = true;
            is_event_stream = values.back().is_some_and(|last_val: &String| {
                last_val
                    .split(SEMICOLON_U8 as char)
                    .next()
                    .unwrap_or(EMPTY_STR)
                    .trim()
                    .eq_ignore_ascii_case(TEXT_EVENT_STREAM)
            });
            for raw_val in values {
                let trimmed: &str = raw_val.trim();
                let header_value: HeaderValue = match try_static_h2_header_value(trimmed) {
                    Some(val) => val,
                    None => match HeaderValue::from_bytes(trimmed.as_bytes()) {
                        Ok(val) => val,
                        Err(_) => continue,
                    },
                };
                headers.append(HeaderName::from_static(CONTENT_TYPE), header_value);
            }
            continue;
        }
        let header_name: HeaderName = match try_static_h2_header_name(name) {
            Some(static_name) => static_name,
            None => match HeaderName::from_bytes(name.as_bytes()) {
                Ok(parsed_name) => parsed_name,
                Err(_) => continue,
            },
        };
        for raw_val in values {
            let trimmed: &str = raw_val.trim();
            let header_value: HeaderValue = match try_static_h2_header_value(trimmed) {
                Some(static_val) => static_val,
                None => match HeaderValue::from_bytes(trimmed.as_bytes()) {
                    Ok(parsed_val) => parsed_val,
                    Err(_) => continue,
                },
            };
            headers.append(header_name.clone(), header_value);
        }
    }
    if !is_bodyless && !has_content_type {
        headers.append(
            HeaderName::from_static(CONTENT_TYPE),
            HeaderValue::from_static(STATIC_CT_HTML_UTF8),
        );
    }
    let emit_cl: Option<usize> = if is_bodyless {
        if status_code == HttpStatus::ResetContent.code() {
            Some(0)
        } else {
            None
        }
    } else if is_event_stream {
        None
    } else if !is_head_call || body_len != 0 {
        Some(body_len)
    } else {
        None
    };
    if let Some(len) = emit_cl {
        let cl_val: HeaderValue = if let Some(&static_len) = STATIC_CONTENT_LENGTHS.get(len) {
            HeaderValue::from_static(static_len)
        } else {
            HeaderValue::from(len)
        };
        headers.append(HeaderName::from_static(CONTENT_LENGTH), cl_val);
    }
    Some(Ok(ParsedProtocolHead {
        response: h2_resp,
        announced_len: if suppress_body { None } else { emit_cl },
        suppress_body,
    }))
}

/// Parses, validates, and filters a serialized HTTP/1.1 response head into a
/// protocol response in a single pass.
///
/// Hop-by-hop headers and any fields nominated by `Connection` are omitted
/// directly while constructing the protocol `HeaderMap`, avoiding intermediate
/// map cloning on the hot path.
///
/// # Arguments
///
/// - `&[u8]` - The serialized response head bytes up to and including the blank line.
/// - `bool` - Whether the incoming request method was `HEAD`.
/// - `&mut HeaderMap` - Recycled header map taken from the incoming request when available.
///
/// # Returns
///
/// - `Result<ParsedProtocolHead, ResponseError>` - The ready protocol head, or
///   a framing error when the head is malformed or unsupported.
pub(crate) fn parse_protocol_response_head(
    head: &[u8],
    is_head: bool,
    recycled_headers: &mut HeaderMap,
) -> Result<ParsedProtocolHead, ResponseError> {
    if let Some(fast) = try_parse_fast_200_head(head, is_head, recycled_headers) {
        return Ok(fast);
    }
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
    let status: StatusCode = u16::try_from(status_code)
        .ok()
        .and_then(|code: u16| StatusCode::from_u16(code).ok())
        .ok_or_else(|| ResponseError::Send(INVALID_RESPONSE_STATUS.to_owned()))?;
    let mut response: http::Response<()> = http::Response::new(());
    *response.status_mut() = status;
    let headers: &mut HeaderMap = response.headers_mut();
    if recycled_headers.capacity() > 0 {
        *headers = mem::take(recycled_headers);
        headers.clear();
    }
    if headers.capacity() < 4 {
        headers.reserve(4);
    }
    let suppress_body: bool = is_bodyless_status(status_code, is_head);
    let hide_length: bool = hides_entity_length(status_code);
    let mut announced_len: Option<usize> = None;
    let mut nominated: Option<Vec<&str>> = None;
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
        let trimmed_value: &str = value.trim();
        if name.eq_ignore_ascii_case(CONNECTION) {
            if HeaderValue::from_bytes(trimmed_value.as_bytes()).is_err() {
                return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
            }
            for token in trimmed_value.split(COMMA_STR) {
                let token: &str = token.trim();
                if !token.is_empty()
                    && !token.eq_ignore_ascii_case(KEEP_ALIVE)
                    && !token.eq_ignore_ascii_case(CLOSE)
                {
                    nominated.get_or_insert_with(Vec::new).push(token);
                }
            }
            continue;
        }
        if name.eq_ignore_ascii_case(TRANSFER_ENCODING) {
            return Err(ResponseError::Send(
                UNSUPPORTED_TRANSFER_ENCODING.to_owned(),
            ));
        }
        if name.eq_ignore_ascii_case(CONTENT_TYPE) {
            let header_value: HeaderValue = match try_static_h2_header_value(trimmed_value) {
                Some(val) => val,
                None => match HeaderValue::from_bytes(trimmed_value.as_bytes()) {
                    Ok(v) => v,
                    Err(_) => {
                        return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned()));
                    }
                },
            };
            headers.append(HeaderName::from_static(CONTENT_TYPE), header_value);
            continue;
        }
        if name.eq_ignore_ascii_case(CONTENT_LENGTH) {
            let length: usize = parse_ascii_length(trimmed_value)
                .map_err(|error: RequestError| ResponseError::Send(error.to_string()))?;
            match announced_len {
                Some(previous) if previous != length => {
                    return Err(ResponseError::Send(OVERFLOWING_RESPONSE_BODY.to_owned()));
                }
                _ => announced_len = Some(length),
            }
            if hide_length {
                continue;
            }
            let header_value: HeaderValue =
                if let Some(&static_len) = STATIC_CONTENT_LENGTHS.get(length) {
                    HeaderValue::from_static(static_len)
                } else {
                    HeaderValue::from(length)
                };
            headers.append(HeaderName::from_static(CONTENT_LENGTH), header_value);
            continue;
        }
        let header_name: HeaderName = match try_static_h2_header_name(name) {
            Some(static_name) => static_name,
            None => match HeaderName::from_bytes(name.as_bytes()) {
                Ok(parsed_name) => parsed_name,
                Err(_) => return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned())),
            },
        };
        let header_value: HeaderValue = match try_static_h2_header_value(trimmed_value) {
            Some(static_val) => static_val,
            None => match HeaderValue::from_bytes(trimmed_value.as_bytes()) {
                Ok(parsed_val) => parsed_val,
                Err(_) => return Err(ResponseError::Send(MALFORMED_RESPONSE_HEADER.to_owned())),
            },
        };
        let key: &str = header_name.as_str();
        if is_hop_by_hop(key) {
            continue;
        }
        headers.append(header_name, header_value);
    }
    if let Some(tokens) = nominated {
        for token in tokens {
            if let Ok(name) = HeaderName::from_bytes(token.as_bytes()) {
                headers.remove(name);
            }
        }
    }
    Ok(ParsedProtocolHead {
        response,
        announced_len,
        suppress_body,
    })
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
