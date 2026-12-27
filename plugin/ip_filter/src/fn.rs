use super::*;

/// Computes the 32-bit network mask for an IPv4 CIDR prefix length.
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=32`.
///
/// # Returns
///
/// - `u32` - High-bit prefix mask.
#[inline]
pub(crate) fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV4_MAX_PREFIX {
        u32::MAX
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix_len)
    }
}

/// Computes the 128-bit network mask for an IPv6 CIDR prefix length.
///
/// # Arguments
///
/// - `u8` - Prefix length in `0..=128`.
///
/// # Returns
///
/// - `u128` - High-bit prefix mask.
#[inline]
pub(crate) fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else if prefix_len >= IPV6_MAX_PREFIX {
        u128::MAX
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix_len)
    }
}

/// Trims leading and trailing ASCII whitespace (`' '`, `'\t'`, `'\r'`, `'\n'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[inline(always)]
pub(crate) fn trim_ascii_bytes(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &bytes[start..end]
}

/// Fast zero-allocation parser for decimal IPv4 addresses with optional `:port` suffix.
///
/// Rejects leading zeros (`"01"`) to match [`Ipv4Addr::from_str`] semantics strictly.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed ASCII token bytes.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when input is a valid `a.b.c.d` or `a.b.c.d:port`.
#[inline]
pub(crate) fn parse_ipv4_or_port_fast(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    if !(7..=21).contains(&len) {
        return None;
    }
    let mut idx: usize = 0;
    let mut octets: [u8; 4] = [0u8; 4];
    let mut part: usize = 0;
    while part < 4 {
        if idx >= len {
            return None;
        }
        let first: u8 = bytes[idx];
        if !first.is_ascii_digit() {
            return None;
        }
        let mut val: u32 = u32::from(first - ASCII_ZERO);
        idx += 1;
        if first == ASCII_ZERO {
            if idx < len && bytes[idx].is_ascii_digit() {
                return None;
            }
        } else {
            let mut digits: usize = 1;
            while idx < len && bytes[idx].is_ascii_digit() {
                digits += 1;
                if digits > 3 {
                    return None;
                }
                val = val * 10 + u32::from(bytes[idx] - ASCII_ZERO);
                idx += 1;
            }
            if val > 255 {
                return None;
            }
        }
        octets[part] = val as u8;
        if part < 3 {
            if idx >= len || bytes[idx] != ASCII_DOT {
                return None;
            }
            idx += 1;
        }
        part += 1;
    }
    if idx == len {
        return Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
    }
    if bytes[idx] != ASCII_COLON {
        return None;
    }
    idx += 1;
    if idx >= len {
        return None;
    }
    let mut port: u32 = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if !b.is_ascii_digit() {
            return None;
        }
        port = port * 10 + u32::from(b - ASCII_ZERO);
        if port > u32::from(u16::MAX) {
            return None;
        }
        idx += 1;
    }
    Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

/// Parses an already-trimmed address token byte slice from `X-Forwarded-For`, `X-Real-IP`, or RFC 7239 `Forwarded`.
///
/// Strips optional surrounding quotes, IPv6 brackets, and trailing `:port`, then canonicalizes IPv4-mapped IPv6.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed header address token bytes.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed and canonicalized IP address, or `None` when invalid/obfuscated.
#[inline]
pub(crate) fn parse_forwarded_ip_bytes(mut bytes: &[u8]) -> Option<IpAddr> {
    if !bytes.is_empty() && (bytes[0] == ASCII_QUOTE || bytes[bytes.len() - 1] == ASCII_QUOTE) {
        while !bytes.is_empty() && bytes[0] == ASCII_QUOTE {
            bytes = &bytes[1..];
        }
        while !bytes.is_empty() && bytes[bytes.len() - 1] == ASCII_QUOTE {
            bytes = &bytes[..bytes.len() - 1];
        }
        bytes = trim_ascii_bytes(bytes);
    }
    if bytes.is_empty() {
        return None;
    }
    let first: u8 = bytes[0];
    if first.is_ascii_digit()
        && let Some(v4) = parse_ipv4_or_port_fast(bytes)
    {
        return Some(IpAddr::V4(v4));
    }
    if first == ASCII_UNDERSCORE
        || (bytes.len() == FORWARDED_UNKNOWN.len()
            && bytes.eq_ignore_ascii_case(FORWARDED_UNKNOWN.as_bytes()))
    {
        return None;
    }
    let trimmed: &str = from_utf8(bytes).ok()?;
    if first == ASCII_LBRACKET {
        let after_open: &str = &trimmed[1..];
        let end_bracket: usize = after_open.find(']')?;
        let host: &str = &after_open[..end_bracket];
        return IpAddr::from_str(host).ok().map(ClientIp::canonicalize_ip);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        return Some(ClientIp::canonicalize_ip(ip));
    }
    if let Ok(sock) = SocketAddr::from_str(trimmed) {
        return Some(ClientIp::canonicalize_ip(sock.ip()));
    }
    None
}

/// Parses an individual address token from `X-Forwarded-For`, `X-Real-IP`, or RFC 7239 `Forwarded`.
///
/// Strips optional surrounding quotes, IPv6 brackets, and trailing `:port`, then canonicalizes IPv4-mapped IPv6.
///
/// # Arguments
///
/// - `&str` - Raw header address token.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed and canonicalized IP address, or `None` when invalid/obfuscated.
#[inline]
pub(crate) fn parse_forwarded_ip_token(raw: &str) -> Option<IpAddr> {
    parse_forwarded_ip_bytes(trim_ascii_bytes(raw.as_bytes()))
}

/// Extracts the `for=` value from a single RFC 7239 `Forwarded` element (semicolon-delimited parameters).
///
/// # Arguments
///
/// - `&str` - One comma-separated element of a `Forwarded` header.
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed canonicalized IP address from the `for=` directive.
#[inline]
pub(crate) fn parse_rfc7239_element_for(element: &str) -> Option<IpAddr> {
    let bytes: &[u8] = element.as_bytes();
    let len: usize = bytes.len();
    let mut start: usize = 0;
    loop {
        let mut end: usize = start;
        while end < len && bytes[end] != ASCII_SEMICOLON {
            end += 1;
        }
        let mut p_start: usize = start;
        let mut p_end: usize = end;
        while p_start < p_end && bytes[p_start].is_ascii_whitespace() {
            p_start += 1;
        }
        while p_end > p_start && bytes[p_end - 1].is_ascii_whitespace() {
            p_end -= 1;
        }
        let plen: usize = p_end - p_start;
        if plen > FORWARDED_FOR_PREFIX.len()
            && (bytes[p_start] | 0x20) == ASCII_LOWER_F
            && (bytes[p_start + 1] | 0x20) == ASCII_LOWER_O
            && (bytes[p_start + 2] | 0x20) == ASCII_LOWER_R
            && bytes[p_start + 3] == ASCII_EQUALS
        {
            return parse_forwarded_ip_bytes(trim_ascii_bytes(
                &bytes[p_start + FORWARDED_FOR_PREFIX.len()..p_end],
            ));
        }
        if end == len {
            break;
        }
        start = end + 1;
    }
    None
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

/// Looks up a request header's values slice in `O(1)` using normalized lowercase header keys.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request header map.
/// - `&str` - Canonical lowercase header name.
///
/// # Returns
///
/// - `Option<&'a VecDeque<String>>` - Borrowed header value queue if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_values<'a>(
    headers: &'a RequestHeaders,
    lower_name: &str,
) -> Option<&'a VecDeque<String>> {
    if headers.is_empty() {
        return None;
    }
    if headers.len() == 1 {
        let (key, vals): (&String, &VecDeque<String>) = headers.iter().next()?;
        if key.as_str() == lower_name {
            return Some(vals);
        }
        return None;
    }
    headers.get(lower_name)
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps.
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
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Peels trusted proxy hops right-to-left from `X-Forwarded-For` header values without allocating.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `X-Forwarded-For` header lines in wire order.
/// - `&CidrTable` - Trusted proxy CIDR table.
/// - `usize` - Maximum number of trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted IP encountered right-to-left, or the leftmost valid trusted IP.
pub(crate) fn peel_xff_right_to_left(
    values: &VecDeque<String>,
    trusted_proxies: &CidrTable,
    max_hops: usize,
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    let mut peeled: usize = 0;
    for header_val in values.iter().rev() {
        for raw_token in header_val.as_bytes().rsplit(|&b: &u8| b == ASCII_COMMA) {
            let trimmed: &[u8] = trim_ascii_bytes(raw_token);
            if trimmed.is_empty() {
                continue;
            }
            let Some(ip) = parse_forwarded_ip_bytes(trimmed) else {
                return last_valid;
            };
            last_valid = Some(ip);
            if trusted_proxies.contains_canonical(ip) && peeled < max_hops {
                peeled += 1;
                continue;
            }
            return Some(ip);
        }
    }
    last_valid
}

/// Peels trusted proxy hops right-to-left from RFC 7239 `Forwarded` header values without allocating.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `Forwarded` header lines in wire order.
/// - `&CidrTable` - Trusted proxy CIDR table.
/// - `usize` - Maximum number of trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted IP encountered right-to-left, or the leftmost valid trusted IP.
pub(crate) fn peel_forwarded_right_to_left(
    values: &VecDeque<String>,
    trusted_proxies: &CidrTable,
    max_hops: usize,
) -> Option<IpAddr> {
    let mut last_valid: Option<IpAddr> = None;
    let mut peeled: usize = 0;
    for header_val in values.iter().rev() {
        for element in header_val.rsplit(',') {
            let trimmed: &str = element.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some(ip) = parse_rfc7239_element_for(trimmed) else {
                return last_valid;
            };
            last_valid = Some(ip);
            if trusted_proxies.contains_canonical(ip) && peeled < max_hops {
                peeled += 1;
                continue;
            }
            return Some(ip);
        }
    }
    last_valid
}

/// Normalizes a path prefix by stripping trailing slashes while keeping `"/"` intact.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let stripped: &str = trimmed.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_owned()
    } else {
        stripped.to_owned()
    }
}

/// Checks whether `path` matches normalized `prefix` on a URL segment boundary.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `'/'`.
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

/// Searches a sorted disjoint IPv4 `(start, end)` interval slice for `bits`.
///
/// # Arguments
///
/// - `&[(u32, u32)]` - Sorted disjoint `(start, end)` intervals.
/// - `u32` - Candidate IPv4 address bits.
///
/// # Returns
///
/// - `bool` - `true` when `bits` lies inside one interval.
#[inline(always)]
pub(crate) fn intervals_contain_v4(slice: &[(u32, u32)], bits: u32) -> bool {
    if slice.len() <= CIDR_BUCKET_LINEAR_LIMIT {
        for &(lo, hi) in slice {
            if bits < lo {
                return false;
            }
            if bits <= hi {
                return true;
            }
        }
        return false;
    }
    let idx: usize = slice.partition_point(|&(lo, _): &(u32, u32)| lo <= bits);
    idx > 0 && bits <= slice[idx - 1].1
}

/// Searches a sorted disjoint IPv6 `(start, end)` interval slice for `bits`.
///
/// # Arguments
///
/// - `&[(u128, u128)]` - Sorted disjoint `(start, end)` intervals.
/// - `u128` - Candidate IPv6 address bits.
///
/// # Returns
///
/// - `bool` - `true` when `bits` lies inside one interval.
#[inline(always)]
pub(crate) fn intervals_contain_v6(slice: &[(u128, u128)], bits: u128) -> bool {
    if slice.len() <= CIDR_BUCKET_LINEAR_LIMIT {
        for &(lo, hi) in slice {
            if bits < lo {
                return false;
            }
            if bits <= hi {
                return true;
            }
        }
        return false;
    }
    let idx: usize = slice.partition_point(|&(lo, _): &(u128, u128)| lo <= bits);
    idx > 0 && bits <= slice[idx - 1].1
}

/// Sorts and merges overlapping or adjacent IPv4 `(start, end)` intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<(u32, u32)>` - Raw IPv4 CIDR intervals.
pub(crate) fn merge_v4_intervals(intervals: &mut Vec<(u32, u32)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_unstable();
    let mut write: usize = 0;
    for read in 1..intervals.len() {
        let (lo, hi): (u32, u32) = intervals[read];
        let cur_hi: u32 = intervals[write].1;
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                intervals[write].1 = hi;
            }
        } else {
            write += 1;
            intervals[write] = (lo, hi);
        }
    }
    intervals.truncate(write + 1);
}

/// Sorts and merges overlapping or adjacent IPv6 `(start, end)` intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<(u128, u128)>` - Raw IPv6 CIDR intervals.
pub(crate) fn merge_v6_intervals(intervals: &mut Vec<(u128, u128)>) {
    if intervals.len() <= 1 {
        return;
    }
    intervals.sort_unstable();
    let mut write: usize = 0;
    for read in 1..intervals.len() {
        let (lo, hi): (u128, u128) = intervals[read];
        let cur_hi: u128 = intervals[write].1;
        if lo <= cur_hi.saturating_add(1) {
            if hi > cur_hi {
                intervals[write].1 = hi;
            }
        } else {
            write += 1;
            intervals[write] = (lo, hi);
        }
    }
    intervals.truncate(write + 1);
}
