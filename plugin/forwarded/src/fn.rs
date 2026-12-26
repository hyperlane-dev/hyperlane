use super::*;

/// Returns the thread-local telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Stripe index assigned to the current thread.
#[inline(always)]
pub(crate) fn current_telemetry_stripe_index() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Canonicalizes an IP address by converting IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Raw IP address to canonicalize.
///
/// # Returns
///
/// - `IpAddr` - Canonicalized IPv4 or IPv6 address.
#[inline(always)]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Computes an IPv4 network bitmask for prefix length `0..=32` without shift overflow.
///
/// # Arguments
///
/// - `u8` - Validated prefix length in `0..=32`.
///
/// # Returns
///
/// - `u32` - Host-order network mask.
#[inline(always)]
pub(crate) fn ipv4_prefix_mask(prefix_len: u8) -> u32 {
    if prefix_len == 0 {
        0
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix_len)
    }
}

/// Computes an IPv6 network bitmask for prefix length `0..=128` without shift overflow.
///
/// # Arguments
///
/// - `u8` - Validated prefix length in `0..=128`.
///
/// # Returns
///
/// - `u128` - Host-order network mask.
#[inline(always)]
pub(crate) fn ipv6_prefix_mask(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix_len)
    }
}

/// Parses a CIDR string (`"10.0.0.0/8"`, `"2001:db8::/32"`) or bare IP (`"127.0.0.1"`, `"::1"`).
///
/// # Arguments
///
/// - `&str` - Raw CIDR or IP string.
///
/// # Returns
///
/// - `Result<CidrRange, ForwardedError>` - Parsed canonical [`CidrRange`], or a validation error.
pub(crate) fn parse_cidr_rule(raw: &str) -> Result<CidrRange, ForwardedError> {
    let trimmed: &str = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let parsed_ip: IpAddr = ip_part
            .trim()
            .parse::<IpAddr>()
            .map_err(|_| ForwardedError::InvalidCidr(raw.to_owned()))?;
        let prefix_len: u8 = prefix_part
            .trim()
            .parse::<u8>()
            .map_err(|_| ForwardedError::InvalidPrefixLength(raw.to_owned()))?;
        return match parsed_ip {
            IpAddr::V4(v4) => {
                if prefix_len > IPV4_MAX_PREFIX {
                    return Err(ForwardedError::InvalidPrefixLength(raw.to_owned()));
                }
                let mask: u32 = ipv4_prefix_mask(prefix_len);
                let masked: Ipv4Addr = Ipv4Addr::from(u32::from(v4) & mask);
                Ok(CidrRange {
                    network: IpAddr::V4(masked),
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                if prefix_len > IPV6_MAX_PREFIX {
                    return Err(ForwardedError::InvalidPrefixLength(raw.to_owned()));
                }
                let mask: u128 = ipv6_prefix_mask(prefix_len);
                let masked: Ipv6Addr = Ipv6Addr::from(u128::from(v6) & mask);
                Ok(CidrRange {
                    network: IpAddr::V6(masked),
                    prefix_len,
                })
            }
        };
    }
    let parsed_ip: IpAddr = trimmed
        .parse::<IpAddr>()
        .map_err(|_| ForwardedError::InvalidCidr(raw.to_owned()))?;
    match canonicalize_ip(parsed_ip) {
        IpAddr::V4(v4) => Ok(CidrRange {
            network: IpAddr::V4(v4),
            prefix_len: IPV4_MAX_PREFIX,
        }),
        IpAddr::V6(v6) => Ok(CidrRange {
            network: IpAddr::V6(v6),
            prefix_len: IPV6_MAX_PREFIX,
        }),
    }
}

/// Scans `bytes` for the next RFC 7239 structural delimiter (`,`, `;`, `"`, `\r`, or `\n`) using 16-byte SIMD (NEON/SSE2) or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Header byte slice to scan.
///
/// # Returns
///
/// - `Option<usize>` - Relative offset of the first delimiter byte, or `None`.
#[inline(always)]
pub(crate) fn find_forwarded_delim(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMI);
            let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let vcr: uint8x16_t = vdupq_n_u8(BYTE_CR);
            let vlf: uint8x16_t = vdupq_n_u8(BYTE_LF);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let m1: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vcomma), vceqq_u8(chunk, vsemi));
                let m2: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vquote), vceqq_u8(chunk, vcr));
                let hit: uint8x16_t = vorrq_u8(vorrq_u8(m1, m2), vceqq_u8(chunk, vlf));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMI as i8);
            let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let vcr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
            let vlf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let m1: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vcomma), _mm_cmpeq_epi8(chunk, vsemi));
                let m2: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vquote), _mm_cmpeq_epi8(chunk, vcr));
                let hit: __m128i = _mm_or_si128(_mm_or_si128(m1, m2), _mm_cmpeq_epi8(chunk, vlf));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let r_comma: u64 = u64::from_ne_bytes([BYTE_COMMA; 8]);
        let r_semi: u64 = u64::from_ne_bytes([BYTE_SEMI; 8]);
        let r_quote: u64 = u64::from_ne_bytes([BYTE_QUOTE; 8]);
        let r_cr: u64 = u64::from_ne_bytes([BYTE_CR; 8]);
        let r_lf: u64 = u64::from_ne_bytes([BYTE_LF; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let xc: u64 = word ^ r_comma;
            let xs: u64 = word ^ r_semi;
            let xq: u64 = word ^ r_quote;
            let xr: u64 = word ^ r_cr;
            let xn: u64 = word ^ r_lf;
            let hit: u64 = ((xc.wrapping_sub(SWAR_LO_ONES) & !xc)
                | (xs.wrapping_sub(SWAR_LO_ONES) & !xs)
                | (xq.wrapping_sub(SWAR_LO_ONES) & !xq)
                | (xr.wrapping_sub(SWAR_LO_ONES) & !xr)
                | (xn.wrapping_sub(SWAR_LO_ONES) & !xn))
                & SWAR_HI_BITS;
            if hit != 0 {
                return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == BYTE_COMMA
            || byte == BYTE_SEMI
            || byte == BYTE_QUOTE
            || byte == BYTE_CR
            || byte == BYTE_LF
        {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Checks whether `bytes` contains forbidden HTTP header control bytes (`< 0x20` other than `\t`, or `0x7F`) using 16-byte SIMD (NEON/SSE2) or scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Header value bytes to validate.
///
/// # Returns
///
/// - `bool` - `true` if any control or CRLF byte is present.
#[inline(always)]
pub(crate) fn has_invalid_header_ctl(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    break;
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let bad: __m128i =
                    _mm_or_si128(_mm_cmpgt_epi8(vspace, chunk), _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    break;
                }
                idx += 16;
            }
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if (byte < ASCII_SPACE && byte != ASCII_TAB) || byte == ASCII_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Validates and normalizes an incoming forwarding protocol scheme (`http`, `https`, `ws`, `wss`, or RFC 3986 scheme token).
///
/// # Arguments
///
/// - `&str` - Raw scheme token from `Forwarded` (`proto=`) or `X-Forwarded-Proto`.
///
/// # Returns
///
/// - `Option<String>` - Lowercased valid scheme string, or `None` when empty or invalid.
pub(crate) fn normalize_forwarded_proto(raw: &str) -> Option<String> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PROTO_BYTES {
        return None;
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_HTTPS) {
        return Some(SCHEME_HTTPS.to_owned());
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_HTTP) {
        return Some(SCHEME_HTTP.to_owned());
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_WSS) {
        return Some(SCHEME_WSS.to_owned());
    }
    if trimmed.eq_ignore_ascii_case(SCHEME_WS) {
        return Some(SCHEME_WS.to_owned());
    }
    let bytes: &[u8] = trimmed.as_bytes();
    if !bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if !bytes.iter().all(|b: &u8| {
        b.is_ascii_alphanumeric() || *b == BYTE_PLUS || *b == BYTE_DASH || *b == BYTE_DOT
    }) {
        return None;
    }
    Some(trimmed.to_ascii_lowercase())
}

/// Validates a forwarded `host` (`reg-name` or bracketed IPv6 literal with optional `:port`).
///
/// Rejects whitespace, control characters, userinfo (`@`), path separators (`/`), and out-of-range ports.
///
/// # Arguments
///
/// - `&str` - Trimmed host string.
///
/// # Returns
///
/// - `bool` - `true` when `raw` is a syntactically valid host header value.
pub(crate) fn is_valid_forwarded_host(raw: &str) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_HOST_BYTES {
        return false;
    }
    let port_part: Option<&[u8]> = if bytes[0] == BYTE_LBRACKET {
        let Some(close) = bytes.iter().position(|b: &u8| *b == BYTE_RBRACKET) else {
            return false;
        };
        let literal: &str = &raw[1..close];
        if literal.parse::<Ipv6Addr>().is_err() {
            return false;
        }
        let rest: &[u8] = &bytes[close + 1..];
        if rest.is_empty() {
            None
        } else if let Some(port) = rest.strip_prefix(BYTES_COLON_PREFIX) {
            Some(port)
        } else {
            return false;
        }
    } else {
        let mut colon_pos: Option<usize> = None;
        for (idx, &byte) in bytes.iter().enumerate() {
            if byte == BYTE_COLON {
                if idx == 0 {
                    return false;
                }
                colon_pos = Some(idx);
                break;
            }
            if !(byte.is_ascii_alphanumeric()
                || byte == BYTE_DASH
                || byte == BYTE_DOT
                || byte == BYTE_UNDERSCORE)
            {
                return false;
            }
        }
        colon_pos.map(|idx: usize| &bytes[idx + 1..])
    };
    if let Some(port_bytes) = port_part {
        if port_bytes.is_empty() || port_bytes.len() > 5 {
            return false;
        }
        let mut acc: u32 = 0;
        for &byte in port_bytes {
            if !byte.is_ascii_digit() {
                return false;
            }
            acc = acc * 10 + u32::from(byte - BYTE_DIGIT_ZERO);
        }
        if acc == 0 || acc > u32::from(u16::MAX) {
            return false;
        }
    }
    true
}

/// Parses an RFC 7239 `for` node value into a canonical [`IpAddr`].
///
/// Accepts IPv4, IPv4:port, bracketed IPv6, bracketed IPv6:port, and bare IPv6; returns `None` for
/// RFC 7239 obfuscated tokens (`_hidden`), `unknown`, or malformed inputs.
///
/// # Arguments
///
/// - `&str` - Unquoted `for` parameter value.
///
/// # Returns
///
/// - `Option<IpAddr>` - Canonical IP address, or `None`.
pub(crate) fn parse_forwarded_for_ip(raw: &str) -> Option<IpAddr> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('_') || trimmed.eq_ignore_ascii_case(TOKEN_UNKNOWN)
    {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let close: usize = rest.find(']')?;
        let ipv6_str: &str = &rest[..close];
        let tail: &str = &rest[close + 1..];
        if !tail.is_empty() {
            let port_str: &str = tail.strip_prefix(':')?;
            if !is_valid_node_port(port_str) {
                return None;
            }
        }
        let v6: Ipv6Addr = ipv6_str.parse::<Ipv6Addr>().ok()?;
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(canonicalize_ip(ip));
    }
    if let Some((host_part, port_part)) = trimmed.rsplit_once(':')
        && is_valid_node_port(port_part)
        && let Ok(v4) = host_part.parse::<Ipv4Addr>()
    {
        return Some(IpAddr::V4(v4));
    }
    None
}

/// Validates an RFC 7239 node port suffix (numeric `1..=65535` or obfuscated `_port`).
///
/// # Arguments
///
/// - `&str` - Substring after `:`.
///
/// # Returns
///
/// - `bool` - `true` when the port suffix is valid.
#[inline(always)]
fn is_valid_node_port(port: &str) -> bool {
    if port.is_empty() {
        return false;
    }
    if let Some(obf) = port.strip_prefix('_') {
        return !obf.is_empty()
            && obf.bytes().all(|b: u8| {
                b.is_ascii_alphanumeric() || b == BYTE_DOT || b == BYTE_UNDERSCORE || b == BYTE_DASH
            });
    }
    port.parse::<u16>().is_ok()
}

/// Parses a single `X-Forwarded-For` or `X-Real-IP` entry into a canonical [`IpAddr`].
///
/// # Arguments
///
/// - `&str` - Trimmed comma-separated IP token.
///
/// # Returns
///
/// - `Option<IpAddr>` - Canonical IP address, or `None` when invalid.
#[inline(always)]
pub(crate) fn parse_xff_ip(token: &str) -> Option<IpAddr> {
    let trimmed: &str = token.trim();
    if trimmed.is_empty() || trimmed.starts_with('_') {
        return None;
    }
    parse_forwarded_for_ip(trimmed)
}

/// Advances `pos` past optional HTTP whitespace (`SP` or `HTAB`).
///
/// # Arguments
///
/// - `&[u8]` - Header byte slice.
/// - `&mut usize` - Cursor offset to advance.
#[inline(always)]
fn skip_ows(bytes: &[u8], pos: &mut usize) {
    let len: usize = bytes.len();
    while *pos < len && (bytes[*pos] == ASCII_SPACE || bytes[*pos] == ASCII_TAB) {
        *pos += 1;
    }
}

/// Parses one RFC 7239 `Forwarded` header line into `out`, rejecting CTL/CRLF injection and malformed syntax.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
/// - `&mut Vec<ForwardedElement>` - Output vector appended with parsed elements in wire order.
///
/// # Returns
///
/// - `bool` - `true` when the header line is syntactically valid (and yielded at least one element).
pub(crate) fn parse_rfc7239_header_into(raw: &str, out: &mut Vec<ForwardedElement>) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || has_invalid_header_ctl(bytes) {
        return false;
    }
    let start_len: usize = out.len();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        skip_ows(bytes, &mut pos);
        if pos >= len {
            break;
        }
        if bytes[pos] == BYTE_COMMA {
            pos += 1;
            continue;
        }
        let mut elem: ForwardedElement = ForwardedElement::default();
        let mut elem_has_param: bool = false;
        loop {
            skip_ows(bytes, &mut pos);
            if pos >= len || bytes[pos] == BYTE_COMMA {
                break;
            }
            if bytes[pos] == BYTE_SEMI {
                pos += 1;
                continue;
            }
            let key_start: usize = pos;
            while pos < len
                && bytes[pos] != BYTE_EQUALS
                && bytes[pos] != BYTE_SEMI
                && bytes[pos] != BYTE_COMMA
            {
                pos += 1;
            }
            if pos >= len || bytes[pos] != BYTE_EQUALS {
                out.truncate(start_len);
                return false;
            }
            let key: &str = raw[key_start..pos].trim();
            if key.is_empty() {
                out.truncate(start_len);
                return false;
            }
            pos += 1;
            skip_ows(bytes, &mut pos);
            let val: String = if pos < len && bytes[pos] == BYTE_QUOTE {
                pos += 1;
                let mut unescaped: String = String::new();
                let mut closed: bool = false;
                while pos < len {
                    let b: u8 = bytes[pos];
                    if b == BYTE_BACKSLASH {
                        if pos + 1 >= len {
                            out.truncate(start_len);
                            return false;
                        }
                        unescaped.push(bytes[pos + 1] as char);
                        pos += 2;
                    } else if b == BYTE_QUOTE {
                        pos += 1;
                        closed = true;
                        break;
                    } else {
                        unescaped.push(b as char);
                        pos += 1;
                    }
                }
                if !closed {
                    out.truncate(start_len);
                    return false;
                }
                unescaped
            } else {
                let val_start: usize = pos;
                if let Some(rel) = find_forwarded_delim(&bytes[pos..]) {
                    let stop: usize = pos + rel;
                    if bytes[stop] == BYTE_QUOTE {
                        out.truncate(start_len);
                        return false;
                    }
                    pos = stop;
                } else {
                    pos = len;
                }
                raw[val_start..pos].trim().to_owned()
            };
            elem_has_param = true;
            if key.eq_ignore_ascii_case(PARAM_FOR) {
                elem.for_ip = parse_forwarded_for_ip(&val);
                elem.for_node = Some(val);
            } else if key.eq_ignore_ascii_case(PARAM_PROTO) {
                elem.proto = normalize_forwarded_proto(&val);
            } else if key.eq_ignore_ascii_case(PARAM_HOST) {
                if is_valid_forwarded_host(&val) {
                    elem.host = Some(val);
                }
            } else if key.eq_ignore_ascii_case(PARAM_BY) {
                elem.by_node = Some(val);
            }
            skip_ows(bytes, &mut pos);
            if pos < len && bytes[pos] == BYTE_SEMI {
                pos += 1;
                continue;
            }
            if pos < len && bytes[pos] == BYTE_COMMA {
                pos += 1;
                break;
            }
            if pos < len {
                out.truncate(start_len);
                return false;
            }
        }
        if elem_has_param {
            out.push(elem);
        }
    }
    out.len() > start_len
}

/// Maps an HTTP [`Method`] to its bitmask position for `O(1)` exclusion checks.
///
/// # Arguments
///
/// - `&Method` - HTTP method.
///
/// # Returns
///
/// - `u16` - Single-bit mask, or `0` for custom unknown methods.
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Head => METHOD_BIT_HEAD,
        Method::Options => METHOD_BIT_OPTIONS,
        Method::Connect => METHOD_BIT_CONNECT,
        Method::Trace => METHOD_BIT_TRACE,
        Method::Unknown(_) => 0,
    }
}

/// Normalizes a path prefix by stripping trailing slashes (except root `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix.
pub(crate) fn normalize_prefix(prefix: &str) -> String {
    let trimmed: &str = prefix.trim_end_matches('/');
    if trimmed.is_empty() {
        PATH_SLASH.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Checks whether `path` matches segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == PATH_SLASH {
        return true;
    }
    if !path.starts_with(prefix) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == BYTE_SLASH
}

/// Checks whether any forwarding header (`Forwarded`, `X-Forwarded-*`, `X-Real-IP`) is present in `headers`.
///
/// # Arguments
///
/// - `&RequestHeaders` - Normalized lowercase request header map.
///
/// # Returns
///
/// - `bool` - `true` if any forwarding header exists with at least one value.
#[inline]
pub(crate) fn has_any_forwarding_header(headers: &RequestHeaders) -> bool {
    for name in SPOOFABLE_HEADERS {
        if let Some(vals) = headers.get(name)
            && !vals.is_empty()
        {
            return true;
        }
    }
    false
}

/// Strips all forwarding headers from `headers` to prevent downstream middleware from trusting spoofed values.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable request header map.
#[inline]
pub(crate) fn strip_forwarding_headers(headers: &mut RequestHeaders) {
    for name in SPOOFABLE_HEADERS {
        let _: Option<VecDeque<String>> = headers.remove(name);
    }
}
