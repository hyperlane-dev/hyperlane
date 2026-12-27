use super::*;

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw prefix path.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Returns a cloned preallocated rejection marker token avoiding per-reject `Arc::new`.
///
/// # Returns
///
/// - `ArcAnySendSync` - Shared static marker token.
#[inline(always)]
pub(crate) fn body_limit_reject_token() -> ArcAnySendSync {
    Arc::clone(BODY_LIMIT_REJECT_TOKEN.get_or_init(|| Arc::new(true) as ArcAnySendSync))
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = p_bytes.len();
    if plen == 1 && p_bytes[0] == ASCII_SLASH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Computes the single-bit 64-bit folded mask for `byte` (`1 << (byte & 63)`).
///
/// # Arguments
///
/// - `u8` - Byte value to map.
///
/// # Returns
///
/// - `u64` - Single-bit 64-bit mask.
#[inline(always)]
pub(crate) fn mask64_bit(byte: u8) -> u64 {
    1u64 << (byte & 63)
}

/// Borrows the last value of lowercased request header `name`, avoiding hashing on tiny maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_back<'a>(headers: &'a RequestHeaders, name: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.len() <= 2 {
        for (key, vals) in headers.iter() {
            if key.as_str() == name {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Stashes the synchronous rejection marker in `ctx`, reusing any existing map slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_body_limit_reject(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let token: ArcAnySendSync = body_limit_reject_token();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_BODY_LIMIT_REJECT_MAP_KEY {
                *slot = token;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_BODY_LIMIT_REJECT_MAP_KEY) {
        *slot = token;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_BODY_LIMIT_REJECT_MAP_KEY.to_owned(), token);
}

/// Parses an ASCII base-10 `Content-Length` header value slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Length` header value slice.
///
/// # Returns
///
/// - `Option<usize>` - Parsed declared length, if valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_content_length_str(raw: &str) -> Option<usize> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    if len <= 18 {
        let mut acc: usize = 0;
        for &b in bytes {
            let digit: u8 = b.wrapping_sub(ASCII_ZERO);
            if digit > 9 {
                return None;
            }
            acc = acc * 10 + usize::from(digit);
        }
        return Some(acc);
    }
    let mut acc: usize = 0;
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(ASCII_ZERO);
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(usize::from(digit))?;
    }
    Some(acc)
}

/// Extracts the base MIME media type (before any `;` parameter) from a raw `Content-Type` slice.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value slice.
///
/// # Returns
///
/// - `Option<&str>` - Trimmed media type slice, if non-empty.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_media_type_str(raw_ct: &str) -> Option<&str> {
    let raw: &str = raw_ct.trim_ascii();
    let media: &str = match raw.as_bytes().iter().position(|&b: &u8| b == b';') {
        Some(idx) => raw[..idx].trim_ascii(),
        None => raw,
    };
    if media.is_empty() { None } else { Some(media) }
}

/// Parses an ASCII base-10 `Content-Length` header value from `request` without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<usize>` - Parsed declared length, if present and valid.
#[cfg(test)]
pub(crate) fn parse_content_length(request: &Request) -> Option<usize> {
    let raw: &str = find_header_back(request.get_headers(), CONTENT_LENGTH)?;
    parse_content_length_str(raw)
}

/// Extracts the base MIME media type (before any `;` parameter) from `request` without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<&str>` - Trimmed media type slice, if `Content-Type` is present.
#[cfg(test)]
pub(crate) fn extract_content_type_media(request: &Request) -> Option<&str> {
    let raw: &str = find_header_back(request.get_headers(), CONTENT_TYPE)?;
    extract_media_type_str(raw)
}
