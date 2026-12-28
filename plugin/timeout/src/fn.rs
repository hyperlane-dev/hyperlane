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
        let mut out: String = String::with_capacity(trimmed.len() + 1);
        out.push('/');
        out.push_str(trimmed);
        out
    }
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum normalized length across non-root prefix rules (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[min_len - 2]).wrapping_mul(17))
            .wrapping_add(usize::from(bytes[min_len - 1])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit mixed prefilter mask, root-rule flag, and minimum non-root length over `rules`.
///
/// # Arguments
///
/// - `&[u8]` - Contiguous arena storing normalized prefix bytes.
/// - `&[CompiledPrefixRule]` - Compiled normalized prefix rules.
///
/// # Returns
///
/// - `([u64; 4], bool, usize)` - `(mix_mask, has_root_prefix, min_non_root_len)`.
pub(crate) fn build_prefix_filter(
    arena: &[u8],
    rules: &[CompiledPrefixRule],
) -> ([u64; 4], bool, usize) {
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for rule in rules {
        let len: usize = rule.len as usize;
        if len == 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for rule in rules {
        let len: usize = rule.len as usize;
        if len > 1 {
            let start: usize = rule.offset as usize;
            let bytes: &[u8] = &arena[start..start + len];
            let bit: usize = prefix_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, has_root, min_len)
}

/// Reports whether `path_bytes` matches `p_bytes` on a segment boundary without `memcmp` for `8..=16`-byte prefixes.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Normalized path prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix_bytes(path_bytes: &[u8], p_bytes: &[u8]) -> bool {
    let plen: usize = p_bytes.len();
    if plen == 1 {
        return true;
    }
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    if (8..=16).contains(&plen) {
        let pp: *const u8 = path_bytes.as_ptr();
        let qp: *const u8 = p_bytes.as_ptr();
        // SAFETY: Both slices have length `>= plen >= 8`, so offset `0` and offset `plen - 8` are in bounds.
        unsafe {
            let h_diff: u64 = pp.cast::<u64>().read_unaligned() ^ qp.cast::<u64>().read_unaligned();
            let t_diff: u64 = pp.add(plen - 8).cast::<u64>().read_unaligned()
                ^ qp.add(plen - 8).cast::<u64>().read_unaligned();
            return (h_diff | t_diff) == 0;
        }
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Parses a 4-byte ASCII decimal slice (`"0000"..="9999"`) using branchless SWAR arithmetic.
///
/// # Arguments
///
/// - `&[u8]` - Slice with at least 4 bytes.
///
/// # Returns
///
/// - `Option<u64>` - Parsed 4-digit integer, or `None` if any byte is non-digit.
#[inline(always)]
fn parse_4digits_swar(bytes: &[u8]) -> Option<u64> {
    let word: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let bad: u32 =
        ((word.wrapping_sub(0x3030_3030)) | (0x3939_3939u32.wrapping_sub(word))) & 0x8080_8080;
    if bad != 0 {
        return None;
    }
    let d: u32 = word.wrapping_sub(0x3030_3030);
    let pairs: u32 = ((d & 0x00FF_00FF).wrapping_mul(10) + ((d >> 8) & 0x00FF_00FF)) & 0x00FF_00FF;
    Some(u64::from((pairs & 0xFF) * 100 + (pairs >> 16)))
}

/// Parses 1..=5 ASCII decimal digits with straight-line branchless validation.
///
/// # Arguments
///
/// - `&[u8]` - Candidate digit slice of length 1..=5.
///
/// # Returns
///
/// - `Option<u64>` - Parsed unsigned integer, or `None` if any byte is non-digit.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_short_digits_u64(bytes: &[u8]) -> Option<u64> {
    match bytes.len() {
        1 => {
            let d0: u8 = bytes[0].wrapping_sub(BYTE_ZERO);
            if d0 > 9 { None } else { Some(u64::from(d0)) }
        }
        2 => {
            let d0: u8 = bytes[0].wrapping_sub(BYTE_ZERO);
            let d1: u8 = bytes[1].wrapping_sub(BYTE_ZERO);
            if (d0 > 9) | (d1 > 9) {
                None
            } else {
                Some(u64::from(d0) * 10 + u64::from(d1))
            }
        }
        3 => {
            let d0: u8 = bytes[0].wrapping_sub(BYTE_ZERO);
            let d1: u8 = bytes[1].wrapping_sub(BYTE_ZERO);
            let d2: u8 = bytes[2].wrapping_sub(BYTE_ZERO);
            if (d0 > 9) | (d1 > 9) | (d2 > 9) {
                None
            } else {
                Some(u64::from(d0) * 100 + u64::from(d1) * 10 + u64::from(d2))
            }
        }
        4 => parse_4digits_swar(bytes),
        5 => {
            let hi: u64 = parse_4digits_swar(bytes)?;
            let d4: u8 = bytes[4].wrapping_sub(BYTE_ZERO);
            if d4 > 9 {
                None
            } else {
                Some(hi * 10 + u64::from(d4))
            }
        }
        _ => parse_ascii_u64(bytes),
    }
}

/// Parses a non-empty ASCII unsigned decimal integer with zero `ParseIntError` overhead.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII digit slice (optionally starting with `+`).
///
/// # Returns
///
/// - `Option<u64>` - Parsed `u64` value when valid and within range.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ascii_u64(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = if !raw.is_empty() && raw[0] == BYTE_PLUS {
        &raw[1..]
    } else {
        raw
    };
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    if len <= FAST_U64_DIGITS_MAX {
        let mut acc: u64 = 0;
        for &b in bytes {
            let digit: u8 = b.wrapping_sub(BYTE_ZERO);
            if digit > 9 {
                return None;
            }
            acc = acc * 10 + u64::from(digit);
        }
        return Some(acc);
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(BYTE_ZERO);
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u64::from(digit))?;
    }
    Some(acc)
}

/// Cold-path parser for whitespace-padded, `+`-prefixed, or >18-digit client timeout headers.
///
/// # Arguments
///
/// - `&[u8]` - Raw timeout header bytes.
///
/// # Returns
///
/// - `Option<u64>` - Parsed positive duration in milliseconds.
#[cold]
#[inline(never)]
pub(crate) fn parse_timeout_header_slow(raw: &[u8]) -> Option<u64> {
    let bytes: &[u8] = raw.trim_ascii();
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    let last: u8 = bytes[len - 1];
    let ms: u64 = if last.is_ascii_digit() {
        parse_ascii_u64(bytes)?
    } else if last == BYTE_LOWER_S {
        if len >= 2 && bytes[len - 2] == BYTE_LOWER_M {
            parse_ascii_u64(bytes[..len - 2].trim_ascii())?
        } else {
            parse_ascii_u64(bytes[..len - 1].trim_ascii())?.saturating_mul(1_000)
        }
    } else {
        return None;
    };
    if ms == 0 { None } else { Some(ms) }
}

/// Single-pass parser for client timeout header values (`"5000"`, `"500ms"`, `"5s"`).
///
/// # Arguments
///
/// - `&[u8]` - Raw header value bytes.
///
/// # Returns
///
/// - `Option<u64>` - Parsed positive duration in milliseconds.
#[inline]
pub(crate) fn parse_timeout_header_bytes(raw: &[u8]) -> Option<u64> {
    let len: usize = raw.len();
    if len == 0 {
        return None;
    }
    let last: u8 = raw[len - 1];
    let ms: u64 = if last.wrapping_sub(BYTE_ZERO) <= 9 {
        match parse_short_digits_u64(raw) {
            Some(v) => v,
            None => return parse_timeout_header_slow(raw),
        }
    } else if last == BYTE_LOWER_S && len >= 2 {
        if raw[len - 2] == BYTE_LOWER_M {
            let digits: &[u8] = &raw[..len - 2];
            match parse_short_digits_u64(digits) {
                Some(v) => v,
                None => return parse_timeout_header_slow(raw),
            }
        } else {
            let digits: &[u8] = &raw[..len - 1];
            match parse_short_digits_u64(digits) {
                Some(v) => v.saturating_mul(1_000),
                None => return parse_timeout_header_slow(raw),
            }
        }
    } else {
        return parse_timeout_header_slow(raw);
    };
    if ms == 0 { None } else { Some(ms) }
}

/// Cold-path lookup of [`RequestDeadline`] on large attribute maps (`len > SMALL_MAP_CAP_LIMIT`).
///
/// # Arguments
///
/// - `&HashMap<String, ArcAnySendSync>` - Request attribute map.
///
/// # Returns
///
/// - `Option<&RequestDeadline>` - Borrowed active request deadline, if present.
#[cold]
#[inline(never)]
fn find_deadline_large_cold(attrs: &HashMap<String, ArcAnySendSync>) -> Option<&RequestDeadline> {
    attrs
        .get(ATTR_REQUEST_DEADLINE_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RequestDeadline>())
}

/// Borrows the active [`RequestDeadline`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<&RequestDeadline>` - Borrowed active request deadline, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_deadline_borrowed(ctx: &Context) -> Option<&RequestDeadline> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = ATTR_REQUEST_DEADLINE_MAP_KEY.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == ATTR_REQUEST_DEADLINE_MAP_KEY {
                return v.downcast_ref::<RequestDeadline>();
            }
        }
        return None;
    }
    find_deadline_large_cold(attrs)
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_deadline_ref(ctx: &Context) -> Option<RequestDeadline> {
    find_deadline_borrowed(ctx).copied()
}

/// Formats `value` as ASCII decimal directly into an uninitialized stack buffer using a 2-digit lookup table.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>` - Uninitialized stack destination buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_decimal_stack(
    mut value: u64,
    buf: &mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>,
) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = U64_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let q: u64 = value / 100;
            let pair: usize = ((value - q * 100) as usize) * 2;
            value = q;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value >= 10 {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        } else {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            U64_STACK_BUF_LEN - pos,
        ))
    }
}

/// Cold-path insertion or large-map update of [`RequestDeadline`] in `attrs`.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `RequestDeadline` - Request deadline to store.
#[inline(never)]
pub(crate) fn insert_deadline_cold(
    attrs: &mut HashMap<String, ArcAnySendSync>,
    deadline: RequestDeadline,
) {
    if !attrs.is_empty()
        && let Some(slot) = attrs.get_mut(ATTR_REQUEST_DEADLINE_MAP_KEY)
    {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<RequestDeadline>()
        {
            *existing = deadline;
            return;
        }
        *slot = Arc::new(deadline);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_REQUEST_DEADLINE_MAP_KEY.to_owned(), Arc::new(deadline));
}

/// Cold-path insertion or large-map update of `x-timeout-remaining-ms`.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Pure ASCII decimal milliseconds slice.
#[inline(never)]
pub(crate) fn insert_remaining_header_cold(headers: &mut ResponseHeaders, rem_str: &str) {
    if !headers.is_empty()
        && let Some(vals) = headers.get_mut(HEADER_TIMEOUT_REMAINING_MS)
        && let Some(existing) = vals.back_mut()
    {
        if existing.as_str() != rem_str {
            existing.clear();
            existing.push_str(rem_str);
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(rem_str.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(HEADER_TIMEOUT_REMAINING_MS.to_owned(), deque);
}

/// Inserts or updates `x-timeout-remaining-ms` in place with a guaranteed wire-safe ASCII decimal value.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Pure ASCII decimal milliseconds slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_remaining_header_fast(headers: &mut ResponseHeaders, rem_str: &str) {
    if !headers.is_empty() && headers.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = HEADER_TIMEOUT_REMAINING_MS.len();
        for (k, vals) in headers.iter_mut() {
            if k.len() == key_len && k.as_str() == HEADER_TIMEOUT_REMAINING_MS {
                if let Some(existing) = vals.back_mut() {
                    if existing.as_str() != rem_str {
                        existing.clear();
                        existing.push_str(rem_str);
                    }
                    return;
                }
                break;
            }
        }
    }
    insert_remaining_header_cold(headers, rem_str);
}

/// Cold-path lookup of the client timeout header on large request header maps (`len > SMALL_MAP_CAP_LIMIT`).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request headers.
/// - `&str` - Lowercased client timeout header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed header value slice when present.
#[cold]
#[inline(never)]
pub(crate) fn find_client_header_large_cold<'a>(
    headers: &'a RequestHeaders,
    target: &str,
) -> Option<&'a str> {
    headers
        .get(target)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}
