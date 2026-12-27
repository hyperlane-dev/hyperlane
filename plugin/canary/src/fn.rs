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

/// Marks `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Finds a mutable attribute slot by `map_key`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Borrows an attribute slot by `map_key`, bypassing SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Resolves either a forced override variant or the sticky bucketing subject from `request` in one pass.
///
/// Bypasses `XxHash3_64` map hashing on small header maps (`capacity <= SMALL_MAP_CAP_LIMIT`).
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
    if headers.is_empty() {
        return (path, false);
    }
    if headers.len() <= 2 {
        let ov_len: usize = override_header_lower.map_or(usize::MAX, str::len);
        let sticky_len: usize = if sticky_header_lower.is_empty() {
            usize::MAX
        } else {
            sticky_header_lower.len()
        };
        let cookie_len: usize = if sticky_cookie_name.is_some() {
            COOKIE.len()
        } else {
            usize::MAX
        };
        let mut sticky_found: Option<&'a str> = None;
        let mut cookie_raw: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let klen: usize = key.len();
            if klen == ov_len
                && override_header_lower == Some(key.as_str())
                && let Some(val) = vals.back()
            {
                let trimmed: &'a str = val.trim_ascii();
                if !trimmed.is_empty() {
                    return (trimmed, true);
                }
            }
            if klen == sticky_len
                && key.as_str() == sticky_header_lower
                && let Some(val) = vals.back()
            {
                sticky_found = Some(val.trim_ascii());
            }
            if klen == cookie_len
                && key.as_str() == COOKIE
                && let Some(val) = vals.back()
            {
                cookie_raw = Some(val.as_str());
            }
        }
        if let Some(found) = sticky_found {
            return (found, false);
        }
        if let (Some(cookie_name), Some(raw_cookie)) = (sticky_cookie_name, cookie_raw)
            && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
        {
            return (found, false);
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
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.len() <= 2 {
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.as_str() == key {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(key)
    };
    if let Some(existing) = existing_opt {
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
    let headers: &ResponseHeaders = response.get_headers();
    let slot_opt: Option<&VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.len() <= 2 {
        let mut found: Option<&VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            if k.as_str() == VARY {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get(VARY)
    };
    if let Some(slot) = slot_opt {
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
