use super::*;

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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn bucket_basis_points_prefixed(hash_prefix: &[u8], subject: &str) -> u16 {
    let subj: &[u8] = subject.as_bytes();
    let total: usize = hash_prefix.len() + subj.len();
    let digest: u64 = if total <= 128 {
        let mut stack: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
        let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        // SAFETY: `total <= 128` guarantees non-overlapping in-bounds stack writes.
        unsafe {
            copy_nonoverlapping(hash_prefix.as_ptr(), dst, hash_prefix.len());
            copy_nonoverlapping(subj.as_ptr(), dst.add(hash_prefix.len()), subj.len());
            let mut hasher: XxHash3_64 = XxHash3_64::default();
            hasher.write(slice::from_raw_parts(dst, total));
            hasher.finish()
        }
    } else {
        let mut hasher: XxHash3_64 = XxHash3_64::default();
        hasher.write(hash_prefix);
        hasher.write(subj);
        hasher.finish()
    };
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

/// Resolves either a forced override variant or the sticky bucketing subject from `request` in one pass.
///
/// Bypasses `XxHash3_64` map hashing when `request` carries a single header.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&'a str` - Pre-fetched request path used as fallback subject.
/// - `Option<&str>` - Optional lowercased override header name.
/// - `&str` - Optional lowercased sticky bucketing header name.
/// - `Option<&str>` - Optional sticky bucketing cookie name.
///
/// # Returns
///
/// - `(&'a str, bool)` - Tuple `(value, is_override)` where `is_override` is `true` for a forced override.
#[inline(always)]
pub(crate) fn resolve_canary_subject<'a>(
    request: &'a Request,
    path: &'a str,
    override_header_lower: Option<&str>,
    sticky_header_lower: &str,
    sticky_cookie_name: Option<&str>,
) -> (&'a str, bool) {
    let headers: &RequestHeaders = request.get_headers();
    let len: usize = headers.len();
    if len == 0 {
        return (path, false);
    }
    if len == 1 {
        for (key, vals) in headers {
            let Some(val) = vals.back() else {
                return (path, false);
            };
            if override_header_lower == Some(key.as_str()) {
                let trimmed: &'a str = val.trim_ascii();
                if !trimmed.is_empty() {
                    return (trimmed, true);
                }
            }
            if !sticky_header_lower.is_empty() && key == sticky_header_lower {
                return (val.trim_ascii(), false);
            }
            if let Some(cookie_name) = sticky_cookie_name
                && key == COOKIE
                && let Some(found) = find_cookie_slice(val, cookie_name)
            {
                return (found, false);
            }
        }
        return (path, false);
    }
    if let Some(ov_header) = override_header_lower
        && let Some(ov_val) = headers
            .get(ov_header)
            .and_then(|vals: &VecDeque<String>| vals.back())
    {
        let trimmed: &'a str = ov_val.trim_ascii();
        if !trimmed.is_empty() {
            return (trimmed, true);
        }
    }
    if !sticky_header_lower.is_empty()
        && let Some(val) = headers
            .get(sticky_header_lower)
            .and_then(|vals: &VecDeque<String>| vals.back())
    {
        return (val.trim_ascii(), false);
    }
    if let Some(cookie_name) = sticky_cookie_name
        && let Some(raw_cookie) = headers
            .get(COOKIE)
            .and_then(|vals: &VecDeque<String>| vals.back())
        && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
    {
        return (found, false);
    }
    (path, false)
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Sets a single-value response header in place when already present to avoid keep-alive allocations.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_reused(response: &mut Response, key: &str, value: &str) {
    if let Some(existing) = response.get_mut_headers().get_mut(key) {
        if existing.len() == 1 {
            let slot: &mut String = &mut existing[0];
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            return;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return;
    }
    response.set_header(key, value);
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
        if slot.len() == 1 && slot[0].eq_ignore_ascii_case(header_name) {
            return;
        }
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
