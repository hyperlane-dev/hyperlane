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
/// - `&[(String, u64)]` - Compiled normalized prefix rules.
///
/// # Returns
///
/// - `([u64; 4], bool, usize)` - `(mix_mask, has_root_prefix, min_non_root_len)`.
pub(crate) fn build_prefix_filter(rules: &[(String, u64)]) -> ([u64; 4], bool, usize) {
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for (prefix, _) in rules {
        let len: usize = prefix.len();
        if len == 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for (prefix, _) in rules {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() > 1 {
            let bit: usize = prefix_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, has_root, min_len)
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

/// Parses a non-empty ASCII unsigned decimal integer with SWAR 4-digit fast path and zero `ParseIntError` overhead.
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
    if len == 4 {
        let word: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let valid: u32 =
            ((word.wrapping_sub(0x3030_3030)) | (0x3939_3939u32.wrapping_sub(word))) & 0x8080_8080;
        if valid != 0 {
            return None;
        }
        let d: u32 = word.wrapping_sub(0x3030_3030);
        let pairs: u32 =
            ((d & 0x00FF_00FF).wrapping_mul(10) + ((d >> 8) & 0x00FF_00FF)) & 0x00FF_00FF;
        return Some(u64::from((pairs & 0xFF) * 100 + (pairs >> 16)));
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
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= SMALL_MAP_CAP_LIMIT {
        let key_len: usize = ATTR_REQUEST_DEADLINE_MAP_KEY.len();
        for (k, v) in attrs.iter() {
            if k.len() == key_len && k.as_str() == ATTR_REQUEST_DEADLINE_MAP_KEY {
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
            let q: u64 = if value <= FAST_DIV100_MAX {
                value.wrapping_mul(RECIP_DIV100_MUL) >> RECIP_DIV100_SHIFT
            } else {
                value / 100
            };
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
