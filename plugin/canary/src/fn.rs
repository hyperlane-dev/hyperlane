use super::*;

/// Computes a deterministic basis-point bucket in `0..10_000` from `experiment` and `subject`.
///
/// # Arguments
///
/// - `&str` - Experiment or feature-flag name.
/// - `&str` - Sticky bucketing subject key (for example user ID or session ID).
///
/// # Returns
///
/// - `u16` - Bucket value in `0..10_000`.
#[inline(always)]
pub fn bucket_basis_points(experiment: &str, subject: &str) -> u16 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(experiment.as_bytes());
    hasher.write_u8(BUCKET_HASH_SEP);
    hasher.write(subject.as_bytes());
    let digest: u64 = hasher.finish();
    (digest % u64::from(BASIS_POINTS_MAX)) as u16
}

/// Computes a deterministic basis-point bucket using a pre-concatenated `experiment || 0xff` prefix.
///
/// # Arguments
///
/// - `&[u8]` - Precomputed `experiment.as_bytes()` followed by [`BUCKET_HASH_SEP`].
/// - `&str` - Sticky bucketing subject key.
///
/// # Returns
///
/// - `u16` - Bucket value in `0..10_000`.
#[inline(always)]
pub(crate) fn bucket_basis_points_prefixed(hash_prefix: &[u8], subject: &str) -> u16 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(hash_prefix);
    hasher.write(subject.as_bytes());
    let digest: u64 = hasher.finish();
    (digest % u64::from(BASIS_POINTS_MAX)) as u16
}

/// Extracts a cookie value by `cookie_name` from a raw `Cookie` header without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` header string.
/// - `&str` - Cookie name to look up.
///
/// # Returns
///
/// - `Option<&'a str>` - Cookie value slice when present.
#[inline]
pub(crate) fn find_cookie_slice<'a>(raw_cookie: &'a str, cookie_name: &str) -> Option<&'a str> {
    let target: &[u8] = cookie_name.as_bytes();
    for pair in raw_cookie.split(';') {
        let trimmed: &'a str = pair.trim_ascii();
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim_ascii().as_bytes() == target
        {
            return Some(v.trim_ascii());
        }
    }
    None
}

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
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

/// Ensures `header_name` is listed in the `Vary` response header using the pooled header path.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Header token to add to `Vary`.
#[inline]
pub(crate) fn merge_vary_header(response: &mut Response, header_name: &str) {
    if header_name.is_empty() {
        return;
    }
    if let Some(slot) = response.get_headers().get(VARY) {
        let present: bool = slot.iter().any(|v: &String| {
            v.split(',').any(|tok: &str| {
                let t: &str = tok.trim_ascii();
                t == "*" || t.eq_ignore_ascii_case(header_name)
            })
        });
        if !present {
            response.add_header(VARY, header_name);
        }
    } else {
        response.set_header(VARY, header_name);
    }
}
