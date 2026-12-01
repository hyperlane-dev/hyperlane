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
    if trimmed.is_empty() || trimmed == ROOT_SLASH {
        return ROOT_SLASH.to_owned();
    }
    if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    }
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
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_SLASH {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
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
#[inline]
pub(crate) fn parse_content_length(request: &Request) -> Option<usize> {
    let values: &VecDeque<String> = request.get_headers().get(CONTENT_LENGTH)?;
    let raw: &str = values.back()?.trim();
    if raw.is_empty() {
        return None;
    }
    raw.parse::<usize>().ok()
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
#[inline]
pub(crate) fn extract_content_type_media(request: &Request) -> Option<&str> {
    let values: &VecDeque<String> = request.get_headers().get(CONTENT_TYPE)?;
    let raw: &str = values.back()?.trim();
    let media: &str = match raw.split_once(';') {
        Some((head, _)) => head.trim(),
        None => raw,
    };
    if media.is_empty() { None } else { Some(media) }
}
