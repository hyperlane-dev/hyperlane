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

/// Parses an ASCII base-10 `Content-Length` header value without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<usize>` - Parsed declared length, if present and valid.
#[inline(always)]
pub(crate) fn parse_content_length(request: &Request) -> Option<usize> {
    if request.get_headers().is_empty() {
        return None;
    }
    let values: &VecDeque<String> = request.get_headers().get(CONTENT_LENGTH)?;
    let bytes: &[u8] = values.back()?.trim_ascii().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: usize = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc
            .checked_mul(10)?
            .checked_add((b - ASCII_ZERO) as usize)?;
    }
    Some(acc)
}

/// Extracts the base MIME media type (before any `;` parameter) without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<&str>` - Lower/raw trimmed media type slice, if `Content-Type` is present.
#[inline(always)]
pub(crate) fn extract_content_type_media(request: &Request) -> Option<&str> {
    if request.get_headers().is_empty() {
        return None;
    }
    let values: &VecDeque<String> = request.get_headers().get(CONTENT_TYPE)?;
    let raw: &str = values.back()?.trim_ascii();
    let media: &str = match raw.split_once(';') {
        Some((head, _)) => head.trim_ascii(),
        None => raw,
    };
    if media.is_empty() { None } else { Some(media) }
}
