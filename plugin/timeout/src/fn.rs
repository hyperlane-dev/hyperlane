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

/// Reports whether `path` matches a normalized `prefix` on a segment boundary.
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
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != b'/' {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Parses a non-empty ASCII unsigned decimal integer without `fmt`/`ParseIntError` overhead.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII digit slice (optionally starting with `+`).
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64` value when valid and within range.
#[inline(always)]
pub(crate) fn parse_ascii_u64(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = raw.strip_prefix(b"+").unwrap_or(raw);
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(b'0');
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Retrieves the active [`RequestDeadline`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<RequestDeadline>` - Active request deadline, if present.
#[inline(always)]
pub(crate) fn find_deadline_ref(ctx: &Context) -> Option<RequestDeadline> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 2 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_REQUEST_DEADLINE_MAP_KEY {
                return v.downcast_ref::<RequestDeadline>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_REQUEST_DEADLINE_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RequestDeadline>())
        .copied()
}

/// Formats `value` as ASCII decimal directly into `buf` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [u8; 20]` - Stack destination buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline(always)]
pub(crate) fn format_u64_decimal_stack(mut value: u64, buf: &mut [u8; 20]) -> &str {
    let mut pos: usize = buf.len();
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
    } else {
        pos -= 1;
        buf[pos] = b'0' + (value as u8);
    }
    unsafe { from_utf8_unchecked(&buf[pos..]) }
}
