use super::*;

/// Returns a cloned preallocated rejection token for `status` without heap allocation.
///
/// # Arguments
///
/// - `HttpStatus` - Rejection HTTP status (`415` or `413`).
///
/// # Returns
///
/// - `ArcAnySendSync` - Shared static marker token.
#[inline(always)]
pub(crate) fn compression_reject_token(status: HttpStatus) -> ArcAnySendSync {
    match status {
        HttpStatus::UnsupportedMediaType => Arc::clone(
            COMPRESSION_REJECT_415_TOKEN
                .get_or_init(|| Arc::new(HttpStatus::UnsupportedMediaType) as ArcAnySendSync),
        ),
        _ => Arc::clone(
            COMPRESSION_REJECT_413_TOKEN
                .get_or_init(|| Arc::new(HttpStatus::PayloadTooLarge) as ArcAnySendSync),
        ),
    }
}

/// Formats `value` as ASCII base-10 digits into a stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [u8; USIZE_STACK_BUF_LEN]` - Stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal slice inside `buf`.
#[inline(always)]
pub(crate) fn format_usize_stack(mut value: usize, buf: &mut [u8; USIZE_STACK_BUF_LEN]) -> &str {
    let mut pos: usize = USIZE_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if value < 10 {
        pos -= 1;
        buf[pos] = ASCII_ZERO + (value as u8);
    } else {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    from_utf8(&buf[pos..]).unwrap_or_default()
}

/// Checks whether a valid RFC 1952 gzip frame's trailer `ISIZE` already exceeds `max_bytes`.
///
/// For any valid gzip stream whose total decompressed length is `<= max_bytes < 2^32`, the last
/// member's `ISIZE` is bounded above by `max_bytes`, enabling O(1) `413` rejection before expansion.
///
/// # Arguments
///
/// - `&[u8]` - Compressed gzip request body bytes.
/// - `usize` - Configured maximum decompressed byte limit (`0` = unlimited).
///
/// # Returns
///
/// - `bool` - `true` when the declared gzip trailer size strictly exceeds `max_bytes`.
#[inline(always)]
pub(crate) fn gzip_trailer_exceeds_limit(body: &[u8], max_bytes: usize) -> bool {
    if max_bytes == 0 || body.len() < GZIP_MIN_FRAME_LEN {
        return false;
    }
    if body[0] != GZIP_ID1 || body[1] != GZIP_ID2 || body[2] != GZIP_METHOD_DEFLATE {
        return false;
    }
    let len: usize = body.len();
    let isize_val: usize =
        u32::from_le_bytes([body[len - 4], body[len - 3], body[len - 2], body[len - 1]]) as usize;
    isize_val > max_bytes
}

/// Reports whether an HTTP status code carries no message body.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `bool` - `true` for `1xx`, `204`, and `304`.
#[inline(always)]
pub(crate) fn status_has_no_body(status: usize) -> bool {
    (100..200).contains(&status) || status == 204 || status == 304
}

/// Builds a 256-bit first-byte prefilter mask covering lowercased and uppercased leading bytes of `prefixes`.
///
/// # Arguments
///
/// - `&[String]` - Non-empty lowercased excluded MIME prefixes.
///
/// # Returns
///
/// - `[u64; 4]` - 256-bit first-byte lookup mask.
pub(crate) fn build_mime_first_byte_mask(prefixes: &[String]) -> [u64; 4] {
    let mut mask: [u64; 4] = [0u64; 4];
    for prefix in prefixes {
        let lower: u8 = prefix.as_bytes()[0];
        let upper: u8 = lower.to_ascii_uppercase();
        mask[(lower >> 6) as usize] |= 1u64 << (lower & 63);
        mask[(upper >> 6) as usize] |= 1u64 << (upper & 63);
    }
    mask
}

/// Checks whether a `Content-Type` value matches any excluded MIME prefix case-insensitively.
///
/// Uses an `O(1)` 256-bit first-byte prefilter to reject non-excluded media types in two instructions.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
/// - `&[String]` - Lowercased excluded MIME prefixes.
/// - `&[u64; 4]` - Precomputed 256-bit first-byte filter mask.
///
/// # Returns
///
/// - `bool` - `true` when response compression should be skipped.
#[inline]
pub(crate) fn is_mime_excluded(
    content_type: &str,
    excluded_prefixes: &[String],
    first_mask: &[u64; 4],
) -> bool {
    let media: &str = match content_type.split_once(';') {
        Some((head, _)) => head.trim_ascii(),
        None => content_type.trim_ascii(),
    };
    let media_bytes: &[u8] = media.as_bytes();
    let media_len: usize = media_bytes.len();
    if media_len == 0 {
        return false;
    }
    let first: u8 = media_bytes[0];
    if (first_mask[(first >> 6) as usize] & (1u64 << (first & 63))) == 0 {
        return false;
    }
    for prefix in excluded_prefixes {
        let p_bytes: &[u8] = prefix.as_bytes();
        let p_len: usize = p_bytes.len();
        if media_len >= p_len
            && media_bytes[p_len - 1].to_ascii_lowercase() == p_bytes[p_len - 1]
            && media_bytes[..p_len].eq_ignore_ascii_case(p_bytes)
        {
            return true;
        }
    }
    false
}

/// Checks whether a `Cache-Control` value contains the `no-transform` directive.
///
/// # Arguments
///
/// - `&str` - Raw `Cache-Control` header value.
///
/// # Returns
///
/// - `bool` - `true` when `no-transform` is present.
#[inline]
pub(crate) fn has_no_transform(cache_control: &str) -> bool {
    cache_control.split(',').any(|dir: &str| {
        dir.trim_ascii()
            .eq_ignore_ascii_case(CACHE_CONTROL_NO_TRANSFORM)
    })
}

/// Reports whether `haystack` contains lowercase ASCII `needle` ignoring ASCII case.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII header slice.
/// - `&[u8]` - Lowercase ASCII token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `needle` occurs inside `haystack`.
#[inline]
pub(crate) fn contains_ascii_icase(haystack: &[u8], needle: &[u8]) -> bool {
    let n_len: usize = needle.len();
    if n_len == 0 || haystack.len() < n_len {
        return false;
    }
    let first: u8 = needle[0];
    let limit: usize = haystack.len() - n_len;
    let mut idx: usize = 0;
    while idx <= limit {
        if haystack[idx].to_ascii_lowercase() == first
            && haystack[idx..idx + n_len].eq_ignore_ascii_case(needle)
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Negotiates the preferred [`Compress`] algorithm from a request's `Accept-Encoding` header.
///
/// Uses an O(1) fast path for canonical browser `Accept-Encoding` headers before falling back
/// to full RFC 9110 quality-value negotiation.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether Brotli is enabled.
/// - `bool` - Whether Gzip is enabled.
/// - `bool` - Whether Deflate is enabled.
///
/// # Returns
///
/// - `Option<Compress>` - Selected content coding, or `None`.
#[inline]
pub(crate) fn negotiate_response_coding(
    request: &Request,
    enable_br: bool,
    enable_gzip: bool,
    enable_deflate: bool,
) -> Option<Compress> {
    let req_headers: &RequestHeaders = request.get_headers();
    let req_len: usize = req_headers.len();
    if req_len == 0 {
        return None;
    }
    let mut values_opt: Option<&VecDeque<String>> = None;
    if req_len == 1 {
        for (key, vals) in req_headers {
            if key == ACCEPT_ENCODING {
                values_opt = Some(vals);
            }
        }
    } else {
        values_opt = req_headers.get(ACCEPT_ENCODING);
    }
    let values: &VecDeque<String> = values_opt?;
    let raw: &str = values.back()?.trim_ascii();
    match raw {
        AE_GZIP => return enable_gzip.then_some(Compress::Gzip),
        AE_BR => return enable_br.then_some(Compress::Br),
        AE_DEFLATE => return enable_deflate.then_some(Compress::Deflate),
        AE_GZIP_DEFLATE_BR | AE_GZIP_DEFLATE_BR_ZSTD | AE_BR_GZIP_DEFLATE => {
            if enable_br {
                return Some(Compress::Br);
            }
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            if enable_deflate {
                return Some(Compress::Deflate);
            }
            return None;
        }
        AE_GZIP_BR | AE_BR_GZIP => {
            if enable_br {
                return Some(Compress::Br);
            }
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            return None;
        }
        AE_GZIP_DEFLATE => {
            if enable_gzip {
                return Some(Compress::Gzip);
            }
            if enable_deflate {
                return Some(Compress::Deflate);
            }
            return None;
        }
        _ => {}
    }
    let negotiated: Compress = Compress::from_accept_encoding(raw)?;
    match negotiated {
        Compress::Br if enable_br => Some(Compress::Br),
        Compress::Gzip if enable_gzip => Some(Compress::Gzip),
        Compress::Deflate if enable_deflate => Some(Compress::Deflate),
        _ => {
            let raw_bytes: &[u8] = raw.as_bytes();
            if enable_gzip && contains_ascii_icase(raw_bytes, GZIP_TOKEN_BYTES) {
                Some(Compress::Gzip)
            } else if enable_deflate && contains_ascii_icase(raw_bytes, DEFLATE_TOKEN_BYTES) {
                Some(Compress::Deflate)
            } else {
                None
            }
        }
    }
}

/// Appends `Accept-Encoding` to the `Vary` header using the pooled response header path.
///
/// # Arguments
///
/// - `&mut Response` - Mutable HTTP response.
#[inline]
pub(crate) fn ensure_vary_accept_encoding(response: &mut Response) {
    if let Some(slot) = response.get_headers().get(VARY) {
        let already: bool = slot.iter().any(|v: &String| {
            v.split(',').any(|tok: &str| {
                let t: &str = tok.trim_ascii();
                t == VARY_WILDCARD || t.eq_ignore_ascii_case(VARY_ACCEPT_ENCODING)
            })
        });
        if !already {
            response.add_header(VARY, VARY_ACCEPT_ENCODING);
        }
    } else {
        response.set_header(VARY, VARY_ACCEPT_ENCODING);
    }
}
