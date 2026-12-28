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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_forwarded_delim(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(BYTE_COMMA);
            let vsemi: uint8x16_t = vdupq_n_u8(BYTE_SEMI);
            let vquote: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
            let vcr: uint8x16_t = vdupq_n_u8(BYTE_CR);
            let vlf: uint8x16_t = vdupq_n_u8(BYTE_LF);
            let mut idx: usize = 0;
            while idx + 16 < len {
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
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let m1: uint8x16_t = vorrq_u8(vceqq_u8(tail, vcomma), vceqq_u8(tail, vsemi));
            let m2: uint8x16_t = vorrq_u8(vceqq_u8(tail, vquote), vceqq_u8(tail, vcr));
            let hit: uint8x16_t = vorrq_u8(vorrq_u8(m1, m2), vceqq_u8(tail, vlf));
            if vmaxvq_u8(hit) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                    0,
                );
                return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(BYTE_COMMA as i8);
            let vsemi: __m128i = _mm_set1_epi8(BYTE_SEMI as i8);
            let vquote: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
            let vcr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
            let vlf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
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
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let m1: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(tail, vcomma), _mm_cmpeq_epi8(tail, vsemi));
            let m2: __m128i = _mm_or_si128(_mm_cmpeq_epi8(tail, vquote), _mm_cmpeq_epi8(tail, vcr));
            let hit: __m128i = _mm_or_si128(_mm_or_si128(m1, m2), _mm_cmpeq_epi8(tail, vlf));
            let mask: i32 = _mm_movemask_epi8(hit);
            if mask != 0 {
                return Some(tail_start + (mask.trailing_zeros() as usize));
            }
            return None;
        }
    }
    let mut idx: usize = 0;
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

/// Checks whether `bytes` contains forbidden HTTP header control bytes (`< 0x20` other than `\t`, or `0x7F`) using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Header value bytes to validate.
///
/// # Returns
///
/// - `bool` - `true` if any control or CRLF byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_invalid_header_ctl(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(ASCII_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(ASCII_TAB);
            let vdel: uint8x16_t = vdupq_n_u8(ASCII_DEL);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vtab));
            let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(tail, vdel));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneg1: __m128i = _mm_set1_epi8(-1);
            let vspace: __m128i = _mm_set1_epi8(ASCII_SPACE as i8);
            let vtab: __m128i = _mm_set1_epi8(ASCII_TAB as i8);
            let vdel: __m128i = _mm_set1_epi8(ASCII_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, chunk), _mm_cmplt_epi8(chunk, vspace));
                let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), lt_sp);
                let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let lt_sp: __m128i =
                _mm_and_si128(_mm_cmplt_epi8(vneg1, tail), _mm_cmplt_epi8(tail, vspace));
            let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(tail, vtab), lt_sp);
            let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(tail, vdel));
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    let mut idx: usize = 0;
    while idx < len {
        let byte: u8 = bytes[idx];
        if (byte < ASCII_SPACE && byte != ASCII_TAB) || byte == ASCII_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Validates and normalizes an incoming forwarding protocol scheme without allocating for standard schemes.
///
/// # Arguments
///
/// - `&str` - Raw scheme token from `Forwarded` (`proto=`) or `X-Forwarded-Proto`.
///
/// # Returns
///
/// - `Option<Cow<'static, str>>` - Canonical lowercase scheme string, or `None` when empty or invalid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_forwarded_proto_cow(raw: &str) -> Option<Cow<'static, str>> {
    let rb: &[u8] = raw.as_bytes();
    let trimmed_bytes: &[u8] =
        if !rb.is_empty() && rb[0] > ASCII_SPACE && rb[rb.len() - 1] > ASCII_SPACE {
            rb
        } else {
            rb.trim_ascii()
        };
    let len: usize = trimmed_bytes.len();
    if len == 0 || len > MAX_PROTO_BYTES {
        return None;
    }
    if len == 5
        && (u32::from_le_bytes([
            trimmed_bytes[0],
            trimmed_bytes[1],
            trimmed_bytes[2],
            trimmed_bytes[3],
        ]) | 0x2020_2020)
            == HTTP_U32_LE
        && (trimmed_bytes[4] | 0x20) == BYTE_LOWER_S
    {
        return Some(Cow::Borrowed(SCHEME_HTTPS));
    }
    if len == 4
        && (u32::from_le_bytes([
            trimmed_bytes[0],
            trimmed_bytes[1],
            trimmed_bytes[2],
            trimmed_bytes[3],
        ]) | 0x2020_2020)
            == HTTP_U32_LE
    {
        return Some(Cow::Borrowed(SCHEME_HTTP));
    }
    if len == 3
        && (trimmed_bytes[0] | 0x20) == BYTE_LOWER_W
        && (trimmed_bytes[1] | 0x20) == BYTE_LOWER_S
        && (trimmed_bytes[2] | 0x20) == BYTE_LOWER_S
    {
        return Some(Cow::Borrowed(SCHEME_WSS));
    }
    if len == 2
        && (trimmed_bytes[0] | 0x20) == BYTE_LOWER_W
        && (trimmed_bytes[1] | 0x20) == BYTE_LOWER_S
    {
        return Some(Cow::Borrowed(SCHEME_WS));
    }
    if !trimmed_bytes[0].is_ascii_alphabetic() {
        return None;
    }
    if !trimmed_bytes.iter().all(|b: &u8| {
        b.is_ascii_alphanumeric() || *b == BYTE_PLUS || *b == BYTE_DASH || *b == BYTE_DOT
    }) {
        return None;
    }
    let trimmed: &str = unsafe { from_utf8_unchecked(trimmed_bytes) };
    Some(Cow::Owned(trimmed.to_ascii_lowercase()))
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
        let len: usize = bytes.len();
        let mut idx: usize = 0;
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
            unsafe {
                let v_hi: uint8x16_t = vld1q_u8(HOST_REGNAME_NIBBLE_HI.as_ptr());
                let v_lo: uint8x16_t = vld1q_u8(HOST_REGNAME_NIBBLE_LO.as_ptr());
                let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
                while idx + 16 <= len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                    let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                    if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                        break;
                    }
                    idx += 16;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let v_case: __m128i = _mm_set1_epi8(BYTE_CASE_BIT as i8);
                let v_a_m1: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
                let v_z_p1: __m128i = _mm_set1_epi8((BYTE_LOWER_Z + 1) as i8);
                let v_0_m1: __m128i = _mm_set1_epi8((BYTE_DIGIT_ZERO - 1) as i8);
                let v_9_p1: __m128i = _mm_set1_epi8((BYTE_DIGIT_NINE + 1) as i8);
                let v_dash: __m128i = _mm_set1_epi8(BYTE_DASH as i8);
                let v_dot: __m128i = _mm_set1_epi8(BYTE_DOT as i8);
                let v_under: __m128i = _mm_set1_epi8(BYTE_UNDERSCORE as i8);
                while idx + 16 <= len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let folded: __m128i = _mm_or_si128(chunk, v_case);
                    let is_alpha: __m128i = _mm_and_si128(
                        _mm_cmpgt_epi8(folded, v_a_m1),
                        _mm_cmplt_epi8(folded, v_z_p1),
                    );
                    let is_digit: __m128i =
                        _mm_and_si128(_mm_cmpgt_epi8(chunk, v_0_m1), _mm_cmplt_epi8(chunk, v_9_p1));
                    let is_punct: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_dash), _mm_cmpeq_epi8(chunk, v_dot)),
                        _mm_cmpeq_epi8(chunk, v_under),
                    );
                    let ok: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_punct));
                    if _mm_movemask_epi8(ok) != 0xFFFF {
                        break;
                    }
                    idx += 16;
                }
            }
        }
        let mut colon_pos: Option<usize> = None;
        while idx < len {
            let byte: u8 = bytes[idx];
            if HOST_REGNAME_LUT[byte as usize] != 0 {
                idx += 1;
                continue;
            }
            if byte == BYTE_COLON {
                if idx == 0 {
                    return false;
                }
                colon_pos = Some(idx);
                break;
            }
            return false;
        }
        colon_pos.map(|c: usize| &bytes[c + 1..])
    };
    if let Some(port_bytes) = port_part {
        if port_bytes.is_empty() || port_bytes.len() > 5 {
            return false;
        }
        let mut acc: u32 = 0;
        for &byte in port_bytes {
            let d: u8 = byte.wrapping_sub(BYTE_DIGIT_ZERO);
            if d > 9 {
                return false;
            }
            acc = acc * 10 + u32::from(d);
        }
        if acc == 0 || acc > u32::from(u16::MAX) {
            return false;
        }
    }
    true
}

/// Parses an IPv4 address (`a.b.c.d`) with optional RFC 7239 `:port` suffix in a single byte scan.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed input bytes without leading `[` or `_`.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address when syntactically valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_ipv4_with_opt_port(bytes: &[u8]) -> Option<Ipv4Addr> {
    let len: usize = bytes.len();
    let mut octets: [u8; 4] = [0u8; 4];
    let mut pos: usize = 0;
    let mut octet_idx: usize = 0;
    while octet_idx < 4 {
        let start: usize = pos;
        let mut val: u16 = 0;
        while pos < len {
            let d: u8 = bytes[pos].wrapping_sub(BYTE_DIGIT_ZERO);
            if d > 9 {
                break;
            }
            if pos > start && val == 0 {
                return None;
            }
            val = val * 10 + u16::from(d);
            if val > 255 {
                return None;
            }
            pos += 1;
        }
        if pos == start {
            return None;
        }
        octets[octet_idx] = val as u8;
        octet_idx += 1;
        if octet_idx < 4 {
            if pos >= len || bytes[pos] != BYTE_DOT {
                return None;
            }
            pos += 1;
        }
    }
    if pos == len {
        return Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
    }
    if bytes[pos] == BYTE_COLON {
        let port_str: &str = unsafe { from_utf8_unchecked(&bytes[pos + 1..]) };
        if is_valid_node_port(port_str) {
            return Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]));
        }
    }
    None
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
    let rb: &[u8] = raw.as_bytes();
    let bytes: &[u8] = if !rb.is_empty() && rb[0] > ASCII_SPACE && rb[rb.len() - 1] > ASCII_SPACE {
        rb
    } else {
        rb.trim_ascii()
    };
    if bytes.is_empty() || bytes[0] == BYTE_UNDERSCORE {
        return None;
    }
    let trimmed: &str = unsafe { from_utf8_unchecked(bytes) };
    if bytes[0] == BYTE_LBRACKET {
        let rest: &str = &trimmed[1..];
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
    if bytes[0].is_ascii_digit()
        && let Some(v4) = parse_ipv4_with_opt_port(bytes)
    {
        return Some(IpAddr::V4(v4));
    }
    if bytes.contains(&BYTE_COLON)
        && let Ok(v6) = trimmed.parse::<Ipv6Addr>()
    {
        return Some(canonicalize_ip(IpAddr::V6(v6)));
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
    let bytes: &[u8] = port.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    if bytes[0] == BYTE_UNDERSCORE {
        let obf: &[u8] = &bytes[1..];
        return !obf.is_empty() && obf.iter().all(|b: &u8| HOST_REGNAME_LUT[*b as usize] != 0);
    }
    if bytes.len() > 5 {
        return false;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        let d: u8 = b.wrapping_sub(BYTE_DIGIT_ZERO);
        if d > 9 {
            return false;
        }
        acc = acc * 10 + u32::from(d);
    }
    acc <= u32::from(u16::MAX)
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
    parse_forwarded_for_ip(token)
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

/// Records `byte` into a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination bitset.
/// - `u8` - Byte value to mark.
#[inline(always)]
pub(crate) fn byte_mask_insert(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Reports whether `byte` is set in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when set.
#[inline(always)]
pub(crate) fn byte_mask_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
}

/// Maps a path byte length to its 64-bit length bitmask bit (`1..=63`, bit 0 marks `>= 64`).
///
/// # Arguments
///
/// - `usize` - Path byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn path_len_mask_bit(len: usize) -> u64 {
    1u64 << len.min(63)
}

/// Formats an IPv4 address into a 16-byte stack buffer with zero heap allocations.
///
/// # Arguments
///
/// - `Ipv4Addr` - IPv4 address.
/// - `&mut [MaybeUninit<u8>; 16]` - Uninitialized 16-byte stack buffer.
///
/// # Returns
///
/// - `&str` - Formatted ASCII IPv4 slice inside `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_ipv4_stack(v4: Ipv4Addr, buf: &mut [MaybeUninit<u8>; 16]) -> &str {
    let octets: [u8; 4] = v4.octets();
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    // SAFETY: Each octet writes 1..=3 ASCII digits plus 3 dots (max 15 bytes <= 16).
    unsafe {
        let (d0, l0): ([u8; 3], u8) = OCTET_DEC_LUT[usize::from(octets[0])];
        copy_nonoverlapping(d0.as_ptr(), dst, usize::from(l0));
        pos += usize::from(l0);
        dst.add(pos).write(BYTE_DOT);
        pos += 1;
        let (d1, l1): ([u8; 3], u8) = OCTET_DEC_LUT[usize::from(octets[1])];
        copy_nonoverlapping(d1.as_ptr(), dst.add(pos), usize::from(l1));
        pos += usize::from(l1);
        dst.add(pos).write(BYTE_DOT);
        pos += 1;
        let (d2, l2): ([u8; 3], u8) = OCTET_DEC_LUT[usize::from(octets[2])];
        copy_nonoverlapping(d2.as_ptr(), dst.add(pos), usize::from(l2));
        pos += usize::from(l2);
        dst.add(pos).write(BYTE_DOT);
        pos += 1;
        let (d3, l3): ([u8; 3], u8) = OCTET_DEC_LUT[usize::from(octets[3])];
        copy_nonoverlapping(d3.as_ptr(), dst.add(pos), usize::from(l3));
        pos += usize::from(l3);
        from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos))
    }
}

/// Cold-path IPv6 address formatting helper keeping IPv4 hot paths compact in I-cache.
///
/// # Arguments
///
/// - `Ipv6Addr` - IPv6 address.
///
/// # Returns
///
/// - `String` - Formatted IPv6 string.
#[cold]
#[inline(never)]
pub(crate) fn format_ipv6_cold(v6: Ipv6Addr) -> String {
    v6.to_string()
}

/// Cold-path unescaping of RFC 7239 quoted-string backslash escapes.
///
/// # Arguments
///
/// - `&[u8]` - Full header bytes.
/// - `usize` - Start offset of quoted interior.
/// - `usize` - End offset of quoted interior.
///
/// # Returns
///
/// - `String` - Unescaped string value.
#[cold]
#[inline(never)]
fn unescape_rfc7239_quoted_cold(bytes: &[u8], quote_start: usize, quote_end: usize) -> String {
    let mut unescaped: String = String::with_capacity(quote_end - quote_start);
    let mut scan: usize = quote_start;
    while scan < quote_end {
        let b: u8 = bytes[scan];
        if b == BYTE_BACKSLASH {
            unescaped.push(bytes[scan + 1] as char);
            scan += 2;
        } else {
            unescaped.push(b as char);
            scan += 1;
        }
    }
    unescaped
}

/// Streams parsed zero-allocation [`ForwardedElementRef`] values from one RFC 7239 `Forwarded` header line.
///
/// # Arguments
///
/// - `&'a str` - Raw `Forwarded` header value.
/// - `bool` - When `true`, captures `for_node` and `by_node` slices; when `false`, skips unused node fields.
/// - `&mut dyn FnMut(ForwardedElementRef<'a>)` - Callback invoked once per valid parsed element in wire order.
///
/// # Returns
///
/// - `bool` - `true` when the header line is syntactically valid and yielded at least one element.
pub(crate) fn parse_rfc7239_stream<'a>(
    raw: &'a str,
    capture_nodes: bool,
    on_elem: &mut dyn FnMut(ForwardedElementRef<'a>),
) -> bool {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || has_invalid_header_ctl(bytes) {
        return false;
    }
    let mut yielded: usize = 0;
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
        let mut elem: ForwardedElementRef<'a> = ForwardedElementRef::default();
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
                return false;
            }
            let key_raw: &[u8] = &bytes[key_start..pos];
            let key_bytes: &[u8] =
                if !key_raw.is_empty() && key_raw[key_raw.len() - 1] > ASCII_SPACE {
                    key_raw
                } else {
                    key_raw.trim_ascii()
                };
            if key_bytes.is_empty() {
                return false;
            }
            pos += 1;
            skip_ows(bytes, &mut pos);
            let val: Cow<'a, str> = if pos < len && bytes[pos] == BYTE_QUOTE {
                pos += 1;
                let quote_start: usize = pos;
                let mut has_escape: bool = false;
                let mut closed: bool = false;
                while pos < len {
                    let b: u8 = bytes[pos];
                    if b == BYTE_BACKSLASH {
                        if pos + 1 >= len {
                            return false;
                        }
                        has_escape = true;
                        pos += 2;
                    } else if b == BYTE_QUOTE {
                        closed = true;
                        break;
                    } else {
                        pos += 1;
                    }
                }
                if !closed {
                    return false;
                }
                let quote_end: usize = pos;
                pos += 1;
                if !has_escape {
                    Cow::Borrowed(&raw[quote_start..quote_end])
                } else {
                    Cow::Owned(unescape_rfc7239_quoted_cold(bytes, quote_start, quote_end))
                }
            } else {
                let val_start: usize = pos;
                if let Some(rel) = find_forwarded_delim(&bytes[pos..]) {
                    let stop: usize = pos + rel;
                    if bytes[stop] == BYTE_QUOTE {
                        return false;
                    }
                    pos = stop;
                } else {
                    pos = len;
                }
                let vr: &[u8] = &bytes[val_start..pos];
                let vt: &[u8] = if !vr.is_empty() && vr[vr.len() - 1] > ASCII_SPACE {
                    vr
                } else {
                    vr.trim_ascii()
                };
                Cow::Borrowed(unsafe { from_utf8_unchecked(vt) })
            };
            elem_has_param = true;
            match key_bytes.len() {
                3 if (u32::from_le_bytes([key_bytes[0], key_bytes[1], key_bytes[2], 0])
                    | 0x0020_2020)
                    == u32::from_le_bytes(*b"for\0") =>
                {
                    elem.for_ip = parse_forwarded_for_ip(val.as_ref());
                    if capture_nodes {
                        elem.for_node = Some(val);
                    }
                }
                5 if (u32::from_le_bytes([
                    key_bytes[0],
                    key_bytes[1],
                    key_bytes[2],
                    key_bytes[3],
                ]) | 0x2020_2020)
                    == u32::from_le_bytes(*b"prot")
                    && (key_bytes[4] | 0x20) == BYTE_LOWER_O =>
                {
                    elem.proto = normalize_forwarded_proto_cow(val.as_ref());
                }
                4 if (u32::from_le_bytes([
                    key_bytes[0],
                    key_bytes[1],
                    key_bytes[2],
                    key_bytes[3],
                ]) | 0x2020_2020)
                    == u32::from_le_bytes(*b"host") =>
                {
                    if is_valid_forwarded_host(val.as_ref()) {
                        elem.host = Some(val);
                    }
                }
                2 if capture_nodes
                    && (key_bytes[0] | 0x20) == BYTE_LOWER_B
                    && (key_bytes[1] | 0x20) == BYTE_LOWER_Y =>
                {
                    elem.by_node = Some(val);
                }
                _ => {}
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
                return false;
            }
        }
        if elem_has_param {
            on_elem(elem);
            yielded += 1;
        }
    }
    yielded > 0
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
    let start_len: usize = out.len();
    let ok: bool = parse_rfc7239_stream(raw, true, &mut |elem: ForwardedElementRef<'_>| {
        out.push(ForwardedElement {
            for_node: elem.for_node.map(Cow::into_owned),
            for_ip: elem.for_ip,
            proto: elem.proto.map(Cow::into_owned),
            host: elem.host.map(Cow::into_owned),
            by_node: elem.by_node.map(Cow::into_owned),
        });
    });
    if !ok {
        out.truncate(start_len);
    }
    ok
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
    let pbytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    let plen: usize = pref_bytes.len();
    if pbytes.len() < plen {
        return false;
    }
    if pbytes.len() > plen && pbytes[plen] != BYTE_SLASH {
        return false;
    }
    &pbytes[..plen] == pref_bytes
}

/// Extracts all relevant forwarding headers in one linear pass for compact maps, or direct lookups for large maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Normalized lowercase request header map.
///
/// # Returns
///
/// - `ExtractedForwardHeaders<'a>` - Borrowed header references.
#[inline]
pub(crate) fn extract_forward_headers<'a>(
    headers: &'a RequestHeaders,
) -> ExtractedForwardHeaders<'a> {
    let mut out: ExtractedForwardHeaders<'a> = ExtractedForwardHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in headers.iter() {
            match k.len() {
                9 => {
                    if k.as_str() == HEADER_FORWARDED {
                        out.forwarded = Some(v);
                    } else if k.as_str() == HEADER_X_REAL_IP {
                        out.x_real_ip = Some(v);
                    }
                }
                15 if k.as_str() == HEADER_X_FORWARDED_FOR => {
                    out.xff = Some(v);
                }
                16 if k.as_str() == HEADER_X_FORWARDED_HOST => {
                    out.x_host = Some(v);
                }
                17 if k.as_str() == HEADER_X_FORWARDED_PROTO => {
                    out.x_proto = Some(v);
                }
                _ => {}
            }
        }
        return out;
    }
    out.forwarded = headers.get(HEADER_FORWARDED);
    out.xff = headers.get(HEADER_X_FORWARDED_FOR);
    out.x_proto = headers.get(HEADER_X_FORWARDED_PROTO);
    out.x_host = headers.get(HEADER_X_FORWARDED_HOST);
    out.x_real_ip = headers.get(HEADER_X_REAL_IP);
    out
}

/// Returns a 6-bit presence mask over [`SPOOFABLE_HEADERS`] in a single pass for compact maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Normalized lowercase request header map.
///
/// # Returns
///
/// - `u8` - Bitmask where bit `i` marks non-empty presence of `SPOOFABLE_HEADERS[i]`.
#[inline]
pub(crate) fn spoofable_header_mask(headers: &RequestHeaders) -> u8 {
    if headers.is_empty() {
        return 0;
    }
    let mut mask: u8 = 0;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in headers.iter() {
            if v.is_empty() {
                continue;
            }
            match k.len() {
                9 => {
                    if k.as_str() == HEADER_FORWARDED {
                        mask |= 1 << 0;
                    } else if k.as_str() == HEADER_X_REAL_IP {
                        mask |= 1 << 5;
                    }
                }
                15 if k.as_str() == HEADER_X_FORWARDED_FOR => {
                    mask |= 1 << 1;
                }
                16 => {
                    if k.as_str() == HEADER_X_FORWARDED_HOST {
                        mask |= 1 << 3;
                    } else if k.as_str() == HEADER_X_FORWARDED_PORT {
                        mask |= 1 << 4;
                    }
                }
                17 if k.as_str() == HEADER_X_FORWARDED_PROTO => {
                    mask |= 1 << 2;
                }
                _ => {}
            }
        }
        return mask;
    }
    let mut idx: usize = 0;
    while idx < SPOOFABLE_HEADERS.len() {
        if let Some(vals) = headers.get(SPOOFABLE_HEADERS[idx])
            && !vals.is_empty()
        {
            mask |= 1 << idx;
        }
        idx += 1;
    }
    mask
}

/// Strips only the forwarding headers marked present in `mask` from `headers`.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable request header map.
/// - `u8` - Bitmask returned by [`spoofable_header_mask`].
#[cold]
#[inline(never)]
pub(crate) fn strip_forwarding_headers_masked(headers: &mut RequestHeaders, mut mask: u8) {
    while mask != 0 {
        let bit: usize = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let _: Option<VecDeque<String>> = headers.remove(SPOOFABLE_HEADERS[bit]);
    }
}

/// Finds an attribute reference in `ctx`, avoiding SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a Context` - Active request context.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute handle if present.
#[inline]
pub(crate) fn find_attr_ref<'a>(ctx: &'a Context, map_key: &str) -> Option<&'a ArcAnySendSync> {
    let attrs: &'a HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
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

/// Reads a cloned attribute value from `ctx` using a non-generic map lookup.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `&str` - Preformatted `External("...")` map key.
///
/// # Returns
///
/// - `Option<T>` - Cloned attribute value if present and matching type `T`.
#[inline]
pub(crate) fn read_attr_cloned<T>(ctx: &Context, map_key: &str) -> Option<T>
where
    T: Clone + Send + Sync + 'static,
{
    find_attr_ref(ctx, map_key).and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<T>().cloned())
}

/// Updates an existing `Arc<String>` attribute slot in place, replacing the `Arc` only if shared or wrong type.
///
/// # Arguments
///
/// - `&mut ArcAnySendSync` - Existing attribute slot.
/// - `&str` - New string value to write.
#[inline]
pub(crate) fn update_string_slot_in_place(slot: &mut ArcAnySendSync, val: &str) {
    if let Some(prev) =
        Arc::get_mut(slot).and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<String>())
    {
        if prev.as_str() != val {
            prev.clear();
            prev.push_str(val);
        }
        return;
    }
    *slot = Arc::new(val.to_owned());
}

/// Updates an existing `Arc<ForwardedInfo>` attribute slot in place, reusing internal `String` buffers.
///
/// # Arguments
///
/// - `&mut ArcAnySendSync` - Existing attribute slot.
/// - `&ForwardedInfo` - Source attribution metadata.
#[inline]
pub(crate) fn update_info_slot_in_place(slot: &mut ArcAnySendSync, info: &ForwardedInfo) {
    let ForwardedInfo {
        client_ip: src_client_ip,
        peer_ip: src_peer_ip,
        proto: src_proto,
        host: src_host,
        source: src_source,
        hop_count: src_hop_count,
        trusted_chain_len: src_trusted_chain_len,
        spoofed: src_spoofed,
    } = info;
    if let Some(prev) = Arc::get_mut(slot)
        .and_then(|u: &mut (dyn Any + Send + Sync)| u.downcast_mut::<ForwardedInfo>())
    {
        let ForwardedInfo {
            client_ip,
            peer_ip,
            proto,
            host,
            source,
            hop_count,
            trusted_chain_len,
            spoofed,
        } = prev;
        *client_ip = *src_client_ip;
        *peer_ip = *src_peer_ip;
        match src_proto.as_deref() {
            Some(p) => {
                if let Some(existing) = proto.as_mut() {
                    if existing.as_str() != p {
                        existing.clear();
                        existing.push_str(p);
                    }
                } else {
                    *proto = Some(p.to_owned());
                }
            }
            None => {
                *proto = None;
            }
        }
        match src_host.as_deref() {
            Some(h) => {
                if let Some(existing) = host.as_mut() {
                    if existing.as_str() != h {
                        existing.clear();
                        existing.push_str(h);
                    }
                } else {
                    *host = Some(h.to_owned());
                }
            }
            None => {
                *host = None;
            }
        }
        *source = *src_source;
        *hop_count = *src_hop_count;
        *trusted_chain_len = *src_trusted_chain_len;
        *spoofed = *src_spoofed;
        return;
    }
    *slot = Arc::new(info.clone());
}

/// Stores all resolved forwarding attributes into `ctx` in a single compact-map pass with keep-alive slot reuse.
///
/// # Arguments
///
/// - `&mut Context` - Mutable request context.
/// - `&ForwardedInfo` - Resolved proxy-chain attribution metadata.
#[inline]
pub(crate) fn store_context_attributes_fast(ctx: &mut Context, info: &ForwardedInfo) {
    let ForwardedInfo {
        client_ip,
        proto,
        host,
        ..
    } = info;
    let mut ipv4_buf: [MaybeUninit<u8>; 16] = [const { MaybeUninit::uninit() }; 16];
    let ipv6_owned: Option<String> = match *client_ip {
        Some(IpAddr::V6(v6)) => Some(format_ipv6_cold(v6)),
        _ => None,
    };
    let ip_str: Option<&str> = match *client_ip {
        Some(IpAddr::V4(v4)) => Some(format_ipv4_stack(v4, &mut ipv4_buf)),
        Some(IpAddr::V6(_)) => ipv6_owned.as_deref(),
        None => None,
    };
    let proto_str: Option<&str> = proto.as_deref();
    let host_str: Option<&str> = host.as_deref();
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let mut ip_pending: Option<&str> = ip_str;
    let mut proto_pending: Option<&str> = proto_str;
    let mut host_pending: Option<&str> = host_str;
    let mut done_info: bool = false;
    if !attrs.is_empty() {
        if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, v) in attrs.iter_mut() {
                match k.len() {
                    21 if k.as_str() == ATTR_MAP_KEY_CLIENT_IP => {
                        if let Some(ip_val) = ip_pending.take() {
                            update_string_slot_in_place(v, ip_val);
                        }
                    }
                    24 if k.as_str() == ATTR_MAP_KEY_CLIENT_PROTO => {
                        if let Some(p_val) = proto_pending.take() {
                            update_string_slot_in_place(v, p_val);
                        }
                    }
                    23 if k.as_str() == ATTR_MAP_KEY_CLIENT_HOST => {
                        if let Some(h_val) = host_pending.take() {
                            update_string_slot_in_place(v, h_val);
                        }
                    }
                    26 if k.as_str() == ATTR_MAP_KEY_FORWARDED_INFO => {
                        update_info_slot_in_place(v, info);
                        done_info = true;
                    }
                    _ => {}
                }
            }
        } else {
            if let Some(ip_val) = ip_pending
                && let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_CLIENT_IP)
            {
                update_string_slot_in_place(slot, ip_val);
                ip_pending = None;
            }
            if let Some(p_val) = proto_pending
                && let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_CLIENT_PROTO)
            {
                update_string_slot_in_place(slot, p_val);
                proto_pending = None;
            }
            if let Some(h_val) = host_pending
                && let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_CLIENT_HOST)
            {
                update_string_slot_in_place(slot, h_val);
                host_pending = None;
            }
            if let Some(slot) = attrs.get_mut(ATTR_MAP_KEY_FORWARDED_INFO) {
                update_info_slot_in_place(slot, info);
                done_info = true;
            }
        }
    }
    if let Some(ip_val) = ip_pending {
        attrs.insert(
            ATTR_MAP_KEY_CLIENT_IP.to_owned(),
            Arc::new(ip_val.to_owned()),
        );
    }
    if let Some(p_val) = proto_pending {
        attrs.insert(
            ATTR_MAP_KEY_CLIENT_PROTO.to_owned(),
            Arc::new(p_val.to_owned()),
        );
    }
    if let Some(h_val) = host_pending {
        attrs.insert(
            ATTR_MAP_KEY_CLIENT_HOST.to_owned(),
            Arc::new(h_val.to_owned()),
        );
    }
    if !done_info {
        attrs.insert(
            ATTR_MAP_KEY_FORWARDED_INFO.to_owned(),
            Arc::new(info.clone()),
        );
    }
}
