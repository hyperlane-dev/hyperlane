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

/// Parses a client timeout header value (`"5000"`, `"500ms"`, `"5s"`) into milliseconds.
///
/// # Arguments
///
/// - `&str` - Raw header value.
///
/// # Returns
///
/// - `Option<u64>` - Parsed positive duration in milliseconds.
#[inline]
pub fn parse_timeout_header_ms(raw: &str) -> Option<u64> {
    let raw_bytes: &[u8] = raw.as_bytes();
    if !raw_bytes.is_empty()
        && raw_bytes[0].is_ascii_digit()
        && raw_bytes[raw_bytes.len() - 1].is_ascii_digit()
    {
        let mut acc: u64 = 0;
        for &b in raw_bytes {
            let digit: u8 = b.wrapping_sub(b'0');
            if digit > 9 {
                return None;
            }
            acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
        }
        return if acc == 0 { None } else { Some(acc) };
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let ms: u64 = if let Some(s) = trimmed.strip_suffix("ms") {
        parse_ascii_u64(s.trim().as_bytes())?
    } else if let Some(s) = trimmed.strip_suffix('s') {
        parse_ascii_u64(s.trim().as_bytes())?.saturating_mul(1000)
    } else {
        parse_ascii_u64(trimmed.as_bytes())?
    };
    if ms == 0 { None } else { Some(ms) }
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
    if value < 10 {
        pos -= 1;
        buf[pos] = b'0' + (value as u8);
    } else {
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
    }
    from_utf8(&buf[pos..]).unwrap_or_default()
}

/// Executes `future` bounded by the [`RequestDeadline`] attached to `ctx`.
///
/// If no deadline is attached to `ctx`, `future` runs without an extra timeout wrapper.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
/// - `F` - Async operation to bound.
///
/// # Returns
///
/// - `Result<T, TimeoutError>` - Future output or [`TimeoutError::DeadlineExceeded`].
pub async fn timeout_future<F, T>(ctx: &Context, future: F) -> Result<T, TimeoutError>
where
    F: Future<Output = T>,
{
    let Some(deadline) = RequestDeadline::from_context(ctx) else {
        return Ok(future.await);
    };
    let remaining: Duration = deadline.remaining();
    if remaining.is_zero() {
        return Err(TimeoutError::DeadlineExceeded);
    }
    timeout(remaining, future)
        .await
        .map_err(|_| TimeoutError::DeadlineExceeded)
}
