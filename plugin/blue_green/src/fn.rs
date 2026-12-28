use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_blue_green_stripe() -> usize {
    BLUE_GREEN_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Inserts `byte` into a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Destination 256-bit prefilter mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn bitset256_set(mask: &mut ByteBitset256, byte: u8) {
    let lane: usize = usize::from(byte >> 6);
    let bit: u32 = u32::from(byte & 63);
    mask[lane] |= 1u64 << bit;
}

/// Tests whether `byte` is present in a 256-bit prefilter bitset.
///
/// # Arguments
///
/// - `&ByteBitset256` - 256-bit prefilter mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn bitset256_contains(mask: &ByteBitset256, byte: u8) -> bool {
    let lane: usize = usize::from(byte >> 6);
    let bit: u32 = u32::from(byte & 63);
    ((mask[lane] >> bit) & 1) != 0
}

/// Maps a byte length to its 64-bit length-bitmask bit (`1 << (len & 63)`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn len_mask_bit(len: usize) -> u64 {
    1u64 << ((len & 63) as u32)
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[inline(always)]
pub(crate) fn trim_ows(bytes: &[u8]) -> &[u8] {
    let mut start: usize = 0;
    let mut end: usize = bytes.len();
    while start < end && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    while end > start && (bytes[end - 1] == BYTE_SPACE || bytes[end - 1] == BYTE_TAB) {
        end -= 1;
    }
    &bytes[start..end]
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2, 8-byte SWAR, and scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte value.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let eq: uint8x16_t = vceqq_u8(tail, vneedle);
            if vmaxvq_u8(eq) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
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
        // SAFETY: SSE2 is baseline on x86_64 and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
            if mask != 0 {
                return Some(tail_start + (mask.trailing_zeros() as usize));
            }
            return None;
        }
    }
    let mut idx: usize = 0;
    if len >= 8 {
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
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
            let xored: u64 = word ^ spread;
            let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if hit != 0 {
                return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Parses an ASCII deployment slot token (`"blue"` or `"green"`, case-insensitive, OWS-trimmed) in O(1).
///
/// # Arguments
///
/// - `&[u8]` - Raw header or cookie value bytes.
///
/// # Returns
///
/// - `Option<DeploymentSlot>` - Parsed slot, or `None` when unrecognized.
#[inline(always)]
pub(crate) fn parse_slot_bytes(raw: &[u8]) -> Option<DeploymentSlot> {
    let bytes: &[u8] = trim_ows(raw);
    let len: usize = bytes.len();
    if len == 4 {
        let word: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if (word | CASE_FOLD_U32) == PACKED_BLUE_LE {
            return Some(DeploymentSlot::Blue);
        }
        return None;
    }
    if len == 5 {
        let word: u32 = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if (word | CASE_FOLD_U32) == PACKED_GREE_LE && (bytes[4] | 0x20) == b'n' {
            return Some(DeploymentSlot::Green);
        }
    }
    None
}

/// Extracts a named cookie's trimmed value from an HTTP `Cookie` header using SIMD/SWAR delimiter scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` header value.
/// - `&str` - Target cookie name.
///
/// # Returns
///
/// - `Option<&'a [u8]>` - Trimmed non-empty cookie value bytes, or `None`.
#[inline]
pub(crate) fn find_cookie_value_bytes<'a>(
    cookie_header: &'a str,
    target_name: &str,
) -> Option<&'a [u8]> {
    let mut rest: &'a [u8] = cookie_header.as_bytes();
    let target: &[u8] = target_name.as_bytes();
    let tlen: usize = target.len();
    while !rest.is_empty() {
        let (part, next_rest): (&'a [u8], &'a [u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        if let Some(eq_pos) = find_byte_simd(part, BYTE_EQUALS) {
            let name: &[u8] = trim_ows(&part[..eq_pos]);
            if name.len() == tlen && name == target {
                let value: &'a [u8] = trim_ows(&part[eq_pos + 1..]);
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
        rest = next_rest;
    }
    None
}

/// Performs constant-time byte-slice equality using 8-byte word XOR accumulation and tail folding.
///
/// # Arguments
///
/// - `&[u8]` - Candidate byte slice.
/// - `&[u8]` - Expected secret byte slice.
///
/// # Returns
///
/// - `bool` - `true` when lengths and all bytes match.
#[inline]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
    let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
    let mut diff_wide: u64 = 0u64;
    for (ca, cb) in a_chunks.iter().zip(b_chunks.iter()) {
        diff_wide |= u64::from_ne_bytes(*ca) ^ u64::from_ne_bytes(*cb);
    }
    let mut diff_tail: u8 = 0u8;
    for (&xa, &xb) in a_rem.iter().zip(b_rem.iter()) {
        diff_tail |= xa ^ xb;
    }
    diff_wide == 0 && diff_tail == 0
}

/// Validates an RFC 9110 HTTP header name token within [`MAX_CONFIG_STR_LEN`].
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when valid.
#[inline]
pub(crate) fn is_valid_header_name(name: &str) -> bool {
    let bytes: &[u8] = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_STR_LEN {
        return false;
    }
    bytes.iter().all(|&b: &u8| HTTP_TOKEN_LUT[usize::from(b)])
}

/// Validates a printable non-whitespace ASCII config token (pool name, cookie name, or seed).
///
/// # Arguments
///
/// - `&str` - Candidate config value.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, within [`MAX_CONFIG_STR_LEN`], and composed of `0x21..=0x7E` without `';'` or `','`.
#[inline]
pub(crate) fn is_valid_config_token(value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_STR_LEN {
        return false;
    }
    bytes
        .iter()
        .all(|&b: &u8| b > BYTE_SPACE && b < BYTE_DEL && b != BYTE_SEMICOLON && b != BYTE_COMMA)
}

/// Validates and normalizes a configured route path or prefix (leading `/`, no control bytes, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw configured route path.
///
/// # Returns
///
/// - `Result<Box<str>, BlueGreenError>` - Normalized path or [`BlueGreenError::InvalidRoutePath`].
pub(crate) fn normalize_config_path(raw: &str) -> Result<Box<str>, BlueGreenError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_CONFIG_STR_LEN || bytes[0] != BYTE_SLASH {
        return Err(BlueGreenError::InvalidRoutePath(raw.to_owned()));
    }
    if bytes
        .iter()
        .any(|b: &u8| *b <= BYTE_SPACE || *b >= BYTE_DEL)
    {
        return Err(BlueGreenError::InvalidRoutePath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path without allocating (strips trailing `'/'`, preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Normalized request path slice.
#[inline(always)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    if path.len() <= 1 {
        return path;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes[bytes.len() - 1] != BYTE_SLASH {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches normalized `prefix` on a `'/'` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix (`"/"` or `"/a/b"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let pb: &[u8] = path.as_bytes();
    let rb: &[u8] = prefix.as_bytes();
    if pb.len() < rb.len() {
        return false;
    }
    if pb.len() > rb.len() && pb[rb.len()] != BYTE_SLASH {
        return false;
    }
    &pb[..rb.len()] == rb
}

/// Canonicalizes an [`IpAddr`], unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Raw peer IP address.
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

/// Computes the inclusive IPv4 `(start, end)` host-order interval for an IPv4 CIDR prefix.
///
/// # Arguments
///
/// - `Ipv4Addr` - Network IPv4 address.
/// - `u8` - Prefix length (`0..=32`).
///
/// # Returns
///
/// - `V4Interval` - Inclusive `(start, end)` range.
#[inline(always)]
pub(crate) fn ipv4_cidr_range(addr: Ipv4Addr, prefix: u8) -> V4Interval {
    let raw: u32 = u32::from(addr);
    let mask: u32 = if prefix == 0 {
        0
    } else {
        u32::MAX << (IPV4_MAX_PREFIX - prefix)
    };
    let start: u32 = raw & mask;
    (start, start | !mask)
}

/// Computes the inclusive IPv6 `(start, end)` host-order interval for an IPv6 CIDR prefix.
///
/// # Arguments
///
/// - `Ipv6Addr` - Network IPv6 address.
/// - `u8` - Prefix length (`0..=128`).
///
/// # Returns
///
/// - `V6Interval` - Inclusive `(start, end)` range.
#[inline(always)]
pub(crate) fn ipv6_cidr_range(addr: Ipv6Addr, prefix: u8) -> V6Interval {
    let raw: u128 = u128::from(addr);
    let mask: u128 = if prefix == 0 {
        0
    } else {
        u128::MAX << (IPV6_MAX_PREFIX - prefix)
    };
    let start: u128 = raw & mask;
    (start, start | !mask)
}

/// Parses an IPv4 or IPv6 CIDR string (or bare host IP) into an inclusive range.
///
/// # Arguments
///
/// - `&str` - Raw CIDR string (e.g. `"10.0.0.0/8"`, `"127.0.0.1"`, `"fc00::/7"`).
///
/// # Returns
///
/// - `Result<ParsedCidrRange, BlueGreenError>` - Parsed IPv4/IPv6 range or validation error.
pub(crate) fn parse_cidr_range(raw: &str) -> Result<ParsedCidrRange, BlueGreenError> {
    let trimmed: &str = raw.trim();
    let (ip_str, prefix_opt): (&str, Option<&str>) = match trimmed.find('/') {
        Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
        None => (trimmed, None),
    };
    let ip: IpAddr = IpAddr::from_str(ip_str)
        .map_err(|_: AddrParseError| BlueGreenError::InvalidCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_: ParseIntError| BlueGreenError::InvalidCidr(raw.to_owned()))?,
                None => IPV4_MAX_PREFIX,
            };
            if prefix > IPV4_MAX_PREFIX {
                return Err(BlueGreenError::InvalidCidr(raw.to_owned()));
            }
            Ok(Ok(ipv4_cidr_range(v4, prefix)))
        }
        IpAddr::V6(v6) => {
            let prefix: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .map_err(|_: ParseIntError| BlueGreenError::InvalidCidr(raw.to_owned()))?,
                None => IPV6_MAX_PREFIX,
            };
            if prefix > IPV6_MAX_PREFIX {
                return Err(BlueGreenError::InvalidCidr(raw.to_owned()));
            }
            Ok(Err(ipv6_cidr_range(v6, prefix)))
        }
    }
}

/// Sorts and merges overlapping or adjacent inclusive IPv4 intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<V4Interval>` - Raw IPv4 intervals to normalize.
pub(crate) fn merge_v4_intervals(ranges: &mut Vec<V4Interval>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write: usize = 0;
    let mut read: usize = 1;
    while read < ranges.len() {
        let (next_s, next_e): V4Interval = ranges[read];
        let (_, cur_e): V4Interval = ranges[write];
        if next_s <= cur_e.saturating_add(1) {
            if next_e > cur_e {
                ranges[write].1 = next_e;
            }
        } else {
            write += 1;
            ranges[write] = (next_s, next_e);
        }
        read += 1;
    }
    ranges.truncate(write + 1);
}

/// Sorts and merges overlapping or adjacent inclusive IPv6 intervals in place.
///
/// # Arguments
///
/// - `&mut Vec<V6Interval>` - Raw IPv6 intervals to normalize.
pub(crate) fn merge_v6_intervals(ranges: &mut Vec<V6Interval>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut write: usize = 0;
    let mut read: usize = 1;
    while read < ranges.len() {
        let (next_s, next_e): V6Interval = ranges[read];
        let (_, cur_e): V6Interval = ranges[write];
        if next_s <= cur_e.saturating_add(1) {
            if next_e > cur_e {
                ranges[write].1 = next_e;
            }
        } else {
            write += 1;
            ranges[write] = (next_s, next_e);
        }
        read += 1;
    }
    ranges.truncate(write + 1);
}

/// Computes a deterministic basis-point bucket (`0..10_000`) from `seed_prefix || cohort_key`
/// using `XxHash3_64` and Lemire fast-range reduction.
///
/// # Arguments
///
/// - `&[u8]` - Pre-concatenated `<hash_seed>:` prefix bytes.
/// - `&[u8]` - Cohort key bytes.
///
/// # Returns
///
/// - `u16` - Deterministic bucket in `0..10_000`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_cohort_bucket(seed_prefix: &[u8], cohort_key: &[u8]) -> u16 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(seed_prefix);
    hasher.write(cohort_key);
    let hash: u64 = hasher.finish();
    (((u128::from(hash)) * u128::from(MAX_RAMP_BPS)) >> 64) as u16
}

/// Formats an [`IpAddr`] into a caller-supplied uninitialized stack buffer with zero heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - Canonicalized peer IP address.
/// - `&mut IpStackBuf` - Uninitialized 48-byte stack buffer.
///
/// # Returns
///
/// - `&[u8]` - Initialized ASCII IP bytes inside `buf`.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut IpStackBuf) -> &[u8] {
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            for (idx, octet) in octets.into_iter().enumerate() {
                if idx > 0 {
                    // SAFETY: Max IPv4 formatted length is 15 bytes <= `IP_STACK_CAP` (48).
                    unsafe {
                        dst.add(pos).write(b'.');
                    }
                    pos += 1;
                }
                if octet >= 100 {
                    let rem: usize = usize::from(octet - 100);
                    let hundreds: u8 = if rem >= 100 { 2 } else { 1 };
                    let low: usize = if rem >= 100 { rem - 100 } else { rem };
                    let pair: usize = low * 2;
                    // SAFETY: `pos + 3 <= 15 <= IP_STACK_CAP`.
                    unsafe {
                        dst.add(pos).write(BYTE_ZERO + hundreds);
                        dst.add(pos + 1).write(DEC_PAIR_LUT[pair]);
                        dst.add(pos + 2).write(DEC_PAIR_LUT[pair + 1]);
                    }
                    pos += 3;
                } else if octet >= 10 {
                    let pair: usize = usize::from(octet) * 2;
                    // SAFETY: `pos + 2 <= 15 <= IP_STACK_CAP`.
                    unsafe {
                        dst.add(pos).write(DEC_PAIR_LUT[pair]);
                        dst.add(pos + 1).write(DEC_PAIR_LUT[pair + 1]);
                    }
                    pos += 2;
                } else {
                    // SAFETY: `pos + 1 <= 15 <= IP_STACK_CAP`.
                    unsafe {
                        dst.add(pos).write(BYTE_ZERO + octet);
                    }
                    pos += 1;
                }
            }
        }
        IpAddr::V6(v6) => {
            let segs: [u16; 8] = v6.segments();
            for (idx, seg) in segs.into_iter().enumerate() {
                if idx > 0 {
                    // SAFETY: Fixed canonical 8x4 hex + 7 colons = 39 bytes <= `IP_STACK_CAP` (48).
                    unsafe {
                        dst.add(pos).write(BYTE_COLON);
                    }
                    pos += 1;
                }
                // SAFETY: `pos + 4 <= 39 <= IP_STACK_CAP`.
                unsafe {
                    dst.add(pos)
                        .write(HEX_LOWER_DIGITS[usize::from((seg >> 12) & 0xF)]);
                    dst.add(pos + 1)
                        .write(HEX_LOWER_DIGITS[usize::from((seg >> 8) & 0xF)]);
                    dst.add(pos + 2)
                        .write(HEX_LOWER_DIGITS[usize::from((seg >> 4) & 0xF)]);
                    dst.add(pos + 3)
                        .write(HEX_LOWER_DIGITS[usize::from(seg & 0xF)]);
                }
                pos += 4;
            }
        }
    }
    // SAFETY: `dst[..pos]` was fully initialized above.
    unsafe { from_raw_parts(dst.cast_const(), pos) }
}

/// Scans override, preview-token, `Cookie`, and cohort headers in one compact pass without hashing small maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
/// - `&BlueGreenEngineInner` - Compiled Blue/Green engine configuration.
///
/// # Returns
///
/// - `ScannedBlueGreenHeaders<'a>` - `(override_hdr, preview_token, cookie_hdr, cohort_hdr)`.
#[inline]
pub(crate) fn scan_request_headers<'a>(
    headers: &'a RequestHeaders,
    inner: &BlueGreenEngineInner,
) -> ScannedBlueGreenHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None, None);
    }
    let override_hdr: &str = inner.override_header.as_ref();
    let token_hdr: &str = inner.preview_token_header.as_ref();
    let cohort_hdr: &str = inner.cohort_header.as_ref();
    let want_cookie: bool =
        inner.accept_preview_cookie || inner.cohort_cookie.is_some() || inner.emit_sticky_cookie;
    let mut found_override: Option<&'a str> = None;
    let mut found_token: Option<&'a str> = None;
    let mut found_cookie: Option<&'a str> = None;
    let mut found_cohort: Option<&'a str> = None;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let len_mask: u64 = inner.watched_header_len_mask;
        for (k, vals) in headers.iter() {
            let klen: usize = k.len();
            if (len_mask & len_mask_bit(klen)) == 0 {
                continue;
            }
            let Some(val) = vals.back().map(String::as_str) else {
                continue;
            };
            let ks: &str = k.as_str();
            if inner.accept_override_header
                && klen == override_hdr.len()
                && ks.eq_ignore_ascii_case(override_hdr)
            {
                found_override = Some(val);
            } else if inner.preview_token.is_some()
                && klen == token_hdr.len()
                && ks.eq_ignore_ascii_case(token_hdr)
            {
                found_token = Some(val);
            } else if want_cookie && klen == COOKIE.len() && ks.eq_ignore_ascii_case(COOKIE) {
                found_cookie = Some(val);
            } else if klen == cohort_hdr.len() && ks.eq_ignore_ascii_case(cohort_hdr) {
                found_cohort = Some(val);
            }
        }
        return (found_override, found_token, found_cookie, found_cohort);
    }
    if inner.accept_override_header {
        found_override = headers
            .get(override_hdr)
            .and_then(|v: &VecDeque<String>| v.back().map(String::as_str));
    }
    if inner.preview_token.is_some() {
        found_token = headers
            .get(token_hdr)
            .and_then(|v: &VecDeque<String>| v.back().map(String::as_str));
    }
    if want_cookie {
        found_cookie = headers
            .get(COOKIE)
            .and_then(|v: &VecDeque<String>| v.back().map(String::as_str));
    }
    found_cohort = headers
        .get(cohort_hdr)
        .and_then(|v: &VecDeque<String>| v.back().map(String::as_str));
    (found_override, found_token, found_cookie, found_cohort)
}

/// Upserts two downstream headers (`target_pool_header` and `deployment_color_header`) in a single compact pass.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Mutable incoming request headers map.
/// - `&str` - Lowercase target pool header name.
/// - `&str` - Selected upstream pool name.
/// - `&str` - Lowercase deployment color header name.
/// - `&str` - Selected color string (`"blue"` or `"green"`).
#[inline]
pub(crate) fn inject_downstream_pool_headers(
    headers: &mut RequestHeaders,
    pool_header: &str,
    pool_value: &str,
    color_header: &str,
    color_value: &str,
) {
    let mut found_mask: u8 = 0;
    if !headers.is_empty() {
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            for (k, vals) in headers.iter_mut() {
                let ks: &str = k.as_str();
                let target: Option<(u8, &str)> = if ks == pool_header {
                    Some((1u8 << 0, pool_value))
                } else if ks == color_header {
                    Some((1u8 << 1, color_value))
                } else {
                    None
                };
                if let Some((bit, val)) = target {
                    found_mask |= bit;
                    if let Some(first) = vals.front_mut() {
                        if first.as_str() != val {
                            first.clear();
                            first.push_str(val);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(val.to_owned());
                    }
                }
            }
        } else {
            if let Some(vals) = headers.get_mut(pool_header) {
                found_mask |= 1u8 << 0;
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != pool_value {
                        first.clear();
                        first.push_str(pool_value);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(pool_value.to_owned());
                }
            }
            if let Some(vals) = headers.get_mut(color_header) {
                found_mask |= 1u8 << 1;
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != color_value {
                        first.clear();
                        first.push_str(color_value);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(color_value.to_owned());
                }
            }
        }
    }
    if (found_mask & (1u8 << 0)) == 0 {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(pool_value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(pool_header.to_owned(), dq);
    }
    if (found_mask & (1u8 << 1)) == 0 {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(color_value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(color_header.to_owned(), dq);
    }
}

/// Sets a single response header value in place without allocating a fresh key on overwrite.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Lowercase response header name.
/// - `&str` - Header value to write.
#[inline]
pub(crate) fn upsert_response_header_in_place(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(name)
    };
    if let Some(vals) = existing {
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
            return;
        }
        vals.push_back(value.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), dq);
}

/// Appends a precompiled `Set-Cookie` header value onto `headers` without clobbering existing cookies.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&str` - Precompiled `Set-Cookie` value string.
#[inline]
pub(crate) fn append_set_cookie_header(headers: &mut ResponseHeaders, cookie_val: &str) {
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == SET_COOKIE)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(SET_COOKIE)
    };
    if let Some(vals) = existing {
        vals.push_back(cookie_val.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(cookie_val.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(SET_COOKIE.to_owned(), dq);
}

/// Reports whether a comma-separated `Vary` header value already contains `token` (case-insensitive).
///
/// # Arguments
///
/// - `&str` - Existing `Vary` header value.
/// - `&str` - Candidate token name.
///
/// # Returns
///
/// - `bool` - `true` when `token` is already listed in `existing`.
#[inline]
pub(crate) fn vary_contains_token(existing: &str, token: &str) -> bool {
    let mut rest: &[u8] = existing.as_bytes();
    let tbytes: &[u8] = token.as_bytes();
    while !rest.is_empty() {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let item: &[u8] = trim_ows(part);
        if item.len() == tbytes.len() && item.eq_ignore_ascii_case(tbytes) {
            return true;
        }
        rest = next;
    }
    false
}

/// Merges `tokens` into `ResponseHeaders`'s `Vary` header using a 256-byte stack fast path.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers map.
/// - `&[Box<str>]` - Required `Vary` header token names.
/// - `&str` - Precomputed joined `Vary` value used when no `Vary` header exists yet.
#[inline]
pub(crate) fn merge_vary_header(headers: &mut ResponseHeaders, tokens: &[Box<str>], joined: &str) {
    if tokens.is_empty() {
        return;
    }
    let existing: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == VARY)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    let Some(vals) = existing else {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(joined.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(VARY.to_owned(), dq);
        return;
    };
    let Some(first) = vals.front_mut() else {
        vals.push_back(joined.to_owned());
        return;
    };
    let current: &str = first.trim();
    if current == VARY_WILDCARD {
        return;
    }
    if current.is_empty() {
        first.clear();
        first.push_str(joined);
        return;
    }
    let mut stack: VaryStackBuf = [const { MaybeUninit::uninit() }; VARY_STACK_CAP];
    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    let mut fits_stack: bool = current.len() <= VARY_STACK_CAP;
    if fits_stack {
        // SAFETY: `current.len() <= VARY_STACK_CAP` holds.
        unsafe {
            copy_nonoverlapping(current.as_ptr(), dst, current.len());
        }
        pos = current.len();
    }
    let mut added: bool = false;
    for tok in tokens.iter() {
        let ts: &str = tok.as_ref();
        if vary_contains_token(current, ts) {
            continue;
        }
        added = true;
        if fits_stack {
            let need: usize = VARY_SEP.len() + ts.len();
            if pos + need <= VARY_STACK_CAP {
                // SAFETY: `pos + need <= VARY_STACK_CAP` holds.
                unsafe {
                    copy_nonoverlapping(VARY_SEP.as_ptr(), dst.add(pos), VARY_SEP.len());
                    pos += VARY_SEP.len();
                    copy_nonoverlapping(ts.as_ptr(), dst.add(pos), ts.len());
                    pos += ts.len();
                }
            } else {
                fits_stack = false;
            }
        }
    }
    if !added {
        return;
    }
    if fits_stack {
        // SAFETY: All written bytes are valid UTF-8 from `current`, `VARY_SEP`, and `tokens`.
        let merged: &str = unsafe { from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos)) };
        first.clear();
        first.push_str(merged);
        return;
    }
    merge_vary_heap_fallback(first, tokens);
}

/// Outlined heap fallback for `Vary` header merging when the merged value exceeds 256 bytes.
///
/// # Arguments
///
/// - `&mut String` - Existing `Vary` header string mutated in place.
/// - `&[Box<str>]` - Required `Vary` token names.
#[cold]
#[inline(never)]
pub(crate) fn merge_vary_heap_fallback(first: &mut String, tokens: &[Box<str>]) {
    let mut out: String = String::with_capacity(first.len() + 64);
    out.push_str(first.trim());
    for tok in tokens.iter() {
        let ts: &str = tok.as_ref();
        if !vary_contains_token(&out, ts) {
            out.push_str(VARY_SEP);
            out.push_str(ts);
        }
    }
    *first = out;
}

/// Reports whether [`BLUE_GREEN_BYPASS_ATTR`] is set to `true` on `ctx`.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `bool` - `true` when the request opted out of Blue/Green routing.
#[inline]
pub(crate) fn is_request_bypassed(ctx: &Context) -> bool {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return false;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_BYPASS_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_BYPASS_MAP_KEY)
    };
    found
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<bool>())
        .copied()
        .unwrap_or(false)
}

/// Stores [`BlueGreenSummary`] in `ctx`, reusing the keep-alive `Arc` slot in place with zero allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `BlueGreenSummary` - Routing summary to record.
#[inline]
pub(crate) fn stash_summary_reusing_slot(ctx: &mut Context, summary: BlueGreenSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(dst) = any_mut.downcast_mut::<BlueGreenSummary>()
        {
            *dst = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads a copy of [`BlueGreenSummary`] from `ctx` without allocating.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<BlueGreenSummary>` - Stored summary, if present.
#[inline]
pub(crate) fn read_summary_fast(ctx: &Context) -> Option<BlueGreenSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let found: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)
    };
    found
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<BlueGreenSummary>())
        .copied()
}

/// Builds a precompiled `Set-Cookie` header value for `cookie_name=slot_label` with configured attributes.
///
/// # Arguments
///
/// - `&str` - Cookie name.
/// - `&str` - Slot label (`"blue"` or `"green"`).
/// - `bool` - Whether to append `; Secure`.
/// - `u64` - Cookie `Max-Age` in seconds (`0` omits `Max-Age`).
///
/// # Returns
///
/// - `Box<str>` - Immutable precompiled `Set-Cookie` value.
pub(crate) fn build_set_cookie_value(
    cookie_name: &str,
    slot_label: &str,
    secure: bool,
    max_age_secs: u64,
) -> Box<str> {
    let mut out: String = String::with_capacity(cookie_name.len() + slot_label.len() + 64);
    out.push_str(cookie_name);
    out.push('=');
    out.push_str(slot_label);
    out.push_str(COOKIE_ATTR_BASE);
    if secure {
        out.push_str(COOKIE_ATTR_SECURE);
    }
    if max_age_secs > 0 {
        out.push_str(COOKIE_ATTR_MAX_AGE);
        let _: fmt::Result = fmt::write(&mut out, format_args!("{max_age_secs}"));
    }
    out.into_boxed_str()
}
