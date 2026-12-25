use super::*;

/// Scans 4-byte unrolled batches for URL query or fragment validation until `stop_byte` or invalid byte.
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
    let mut prev_path: u8 = 0;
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
