use super::*;

/// Scans 16-byte SIMD and 4-byte unrolled batches for URL query or fragment validation until `stop_byte` or invalid byte.
///
/// # Arguments
///
/// - `&[u8]` - Full URL remainder bytes.
/// - `usize` - Starting index inside `bytes`.
/// - `u8` - Required bitmask flag (`URL_MASK_QUERY` or `URL_MASK_FRAGMENT`).
/// - `u8` - Optional delimiter byte that stops scanning (`HASH_U8` or `0` for none).
///
/// # Returns
///
/// - `Option<usize>` - Ending index on success, or `None` if an invalid byte was encountered.
#[inline(always)]
fn scan_url_component(bytes: &[u8], mut pos: usize, mask: u8, stop_byte: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vmin: uint8x16_t = vdupq_n_u8(0x21);
            let vmax: uint8x16_t = vdupq_n_u8(0x7e);
            let vquote: uint8x16_t = vdupq_n_u8(b'"');
            let vlt: uint8x16_t = vdupq_n_u8(b'<');
            let vgt: uint8x16_t = vdupq_n_u8(b'>');
            let vhash: uint8x16_t = vdupq_n_u8(b'#');
            let vbt: uint8x16_t = vdupq_n_u8(b'`');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let in_range: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vmin), vcleq_u8(chunk, vmax));
                let bad: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vlt)),
                    vorrq_u8(
                        vceqq_u8(chunk, vgt),
                        vorrq_u8(vceqq_u8(chunk, vhash), vceqq_u8(chunk, vbt)),
                    ),
                );
                if vminvq_u8(in_range) == 0 || vmaxvq_u8(bad) != 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(0x20);
            let vdel: __m128i = _mm_set1_epi8(0x7f);
            let vquote: __m128i = _mm_set1_epi8(b'"' as i8);
            let vlt: __m128i = _mm_set1_epi8(b'<' as i8);
            let vgt: __m128i = _mm_set1_epi8(b'>' as i8);
            let vhash: __m128i = _mm_set1_epi8(b'#' as i8);
            let vbt: __m128i = _mm_set1_epi8(b'`' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let in_range: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vspace), _mm_cmplt_epi8(chunk, vdel));
                let bad: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vlt)),
                    _mm_or_si128(
                        _mm_cmpeq_epi8(chunk, vgt),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, vhash), _mm_cmpeq_epi8(chunk, vbt)),
                    ),
                );
                if _mm_movemask_epi8(in_range) != 0xFFFF || _mm_movemask_epi8(bad) != 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    while pos + 4 <= len {
        let b0: u8 = bytes[pos];
        let b1: u8 = bytes[pos + 1];
        let b2: u8 = bytes[pos + 2];
        let b3: u8 = bytes[pos + 3];
        if (URL_FAST_CHAR_MASK[b0 as usize]
            & URL_FAST_CHAR_MASK[b1 as usize]
            & URL_FAST_CHAR_MASK[b2 as usize]
            & URL_FAST_CHAR_MASK[b3 as usize]
            & mask)
            == 0
        {
            break;
        }
        pos += 4;
    }
    while pos < len {
        let byte: u8 = bytes[pos];
        if stop_byte != 0 && byte == stop_byte {
            return Some(pos);
        }
        if (URL_FAST_CHAR_MASK[byte as usize] & mask) == 0 {
            return None;
        }
        pos += 1;
    }
    Some(pos)
}

/// Parses a standard lowercase ASCII `http://` or `https://` URL without invoking `url::Url`.
///
/// Produces results identical to `url::Url::parse` (including omitting default ports `80`/`443`
/// and normalizing an empty path to `/`), returning `None` for any complex or non-canonical URL
/// so the caller falls back to `url::Url::parse`.
///
/// # Arguments
///
/// - `&str` - Raw URL string to inspect.
///
/// # Returns
///
/// - `Option<HttpUrlComponents>` - Parsed components when the fast path applies, or `None`.
#[inline]
pub(crate) fn try_parse_fast_http_url(raw: &str) -> Option<HttpUrlComponents> {
    let (protocol, default_port, rest): (&str, u16, &str) =
        if let Some(after) = raw.strip_prefix(URL_PREFIX_HTTPS) {
            (HTTPS_LOWERCASE, URL_DEFAULT_PORT_HTTPS, after)
        } else {
            let after: &str = raw.strip_prefix(URL_PREFIX_HTTP)?;
            (HTTP_LOWERCASE, URL_DEFAULT_PORT_HTTP, after)
        };
    let bytes: &[u8] = rest.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    let mut colon_pos: Option<usize> = None;
    let mut prev: u8 = 0;
    let mut label_start: usize = 0;
    while pos < len {
        let byte: u8 = bytes[pos];
        if byte == ROOT_PATH_U8 || byte == QUERY_U8 || byte == HASH_U8 {
            break;
        }
        if byte == COLON_U8 {
            colon_pos = Some(pos);
            pos += 1;
            break;
        }
        if (URL_FAST_CHAR_MASK[byte as usize] & URL_MASK_HOST) == 0 {
            return None;
        }
        if byte == POINT_U8 {
            if pos == 0 || prev == POINT_U8 || prev == URL_HYPHEN_U8 {
                return None;
            }
            if bytes[label_start..pos].starts_with(URL_PUNYCODE_PREFIX) {
                return None;
            }
            label_start = pos + 1;
        } else if byte == URL_HYPHEN_U8 && (pos == 0 || prev == POINT_U8) {
            return None;
        }
        prev = byte;
        pos += 1;
    }
    let host_end: usize = colon_pos.unwrap_or(pos);
    if host_end == 0 || prev == POINT_U8 || prev == URL_HYPHEN_U8 {
        return None;
    }
    if bytes[label_start].is_ascii_digit()
        || bytes[label_start..host_end].starts_with(URL_PUNYCODE_PREFIX)
    {
        return None;
    }
    let port: Option<u16> = if colon_pos.is_some() {
        let port_start: usize = pos;
        let mut parsed_port: u32 = 0;
        while pos < len {
            let byte: u8 = bytes[pos];
            if byte == ROOT_PATH_U8 || byte == QUERY_U8 || byte == HASH_U8 {
                break;
            }
            if !byte.is_ascii_digit() {
                return None;
            }
            parsed_port = parsed_port * 10 + u32::from(byte - ZERO_STR_U8);
            if parsed_port > u32::from(u16::MAX) {
                return None;
            }
            pos += 1;
        }
        if pos == port_start {
            return None;
        }
        let port_u16: u16 = parsed_port as u16;
        if port_u16 == default_port {
            None
        } else {
            Some(port_u16)
        }
    } else {
        None
    };
    let path_start: usize = pos;
    #[cfg(target_arch = "aarch64")]
    if pos + 16 <= len {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vslash: uint8x16_t = vdupq_n_u8(ROOT_PATH_U8);
            let vdash: uint8x16_t = vdupq_n_u8(URL_HYPHEN_U8);
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_sep: uint8x16_t = vorrq_u8(
                    vceqq_u8(chunk, vslash),
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder)),
                );
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_sep));
                if vminvq_u8(ok) == 0 {
                    break;
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if pos + 16 <= len {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vslash: __m128i = _mm_set1_epi8(ROOT_PATH_U8 as i8);
            let vdash: __m128i = _mm_set1_epi8(URL_HYPHEN_U8 as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_sep: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, vslash),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder)),
                );
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_sep),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    break;
                }
                pos += 16;
            }
        }
    }
    let mut prev_path: u8 = if pos > path_start { bytes[pos - 1] } else { 0 };
    while pos < len {
        let byte: u8 = bytes[pos];
        if byte == QUERY_U8 || byte == HASH_U8 {
            break;
        }
        if (URL_FAST_CHAR_MASK[byte as usize] & URL_MASK_PATH) == 0 {
            return None;
        }
        if prev_path == ROOT_PATH_U8 && byte == POINT_U8 {
            return None;
        }
        prev_path = byte;
        pos += 1;
    }
    let path_end: usize = pos;
    let query: Option<&str> = if pos < len && bytes[pos] == QUERY_U8 {
        pos += 1;
        let query_start: usize = pos;
        pos = scan_url_component(bytes, pos, URL_MASK_QUERY, HASH_U8)?;
        Some(&rest[query_start..pos])
    } else {
        None
    };
    let fragment: Option<&str> = if pos < len {
        pos += 1;
        let frag_start: usize = pos;
        pos = scan_url_component(bytes, pos, URL_MASK_FRAGMENT, 0)?;
        Some(&rest[frag_start..pos])
    } else {
        None
    };
    let path_str: &str = if path_end > path_start {
        &rest[path_start..path_end]
    } else {
        DEFAULT_HTTP_PATH
    };
    Some(HttpUrlComponents {
        protocol: protocol.to_owned(),
        host: Some(rest[..host_end].to_owned()),
        port,
        path: Some(path_str.to_owned()),
        query: query.map(str::to_owned),
        fragment: fragment.map(str::to_owned),
    })
}
