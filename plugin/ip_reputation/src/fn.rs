use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index in `0..STATS_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stats_stripe() -> usize {
    THREAD_STATS_STRIPE.with(|idx: &usize| *idx)
}

/// Canonicalizes an [`IpAddr`], unwrapping IPv4-mapped IPv6 (`::ffff:a.b.c.d`) into IPv4.
///
/// # Arguments
///
/// - `IpAddr` - Raw IPv4 or IPv6 address.
///
/// # Returns
///
/// - `IpAddr` - Canonical IPv4 or IPv6 address.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 SIMD or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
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
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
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
            ]) ^ repeat;
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
            if mask != 0 {
                return Some(idx + ((mask.trailing_zeros() as usize) >> 3));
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

/// Finds the last occurrence of `needle` inside `bytes` using reverse 16-byte NEON/SSE2 SIMD or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan right-to-left.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the rightmost match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_rev_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut end: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..end`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while end >= 16 {
                let start: usize = end - 16;
                let chunk: uint8x16_t = vld1q_u8(ptr.add(start));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    let pos_in_chunk: usize = 15 - ((nibbles.leading_zeros() as usize) >> 2);
                    return Some(start + pos_in_chunk);
                }
                end = start;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..end`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while end >= 16 {
                let start: usize = end - 16;
                let chunk: __m128i = _mm_loadu_si128(ptr.add(start).cast::<__m128i>());
                let mask: u32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle)) as u32;
                if mask != 0 {
                    let pos_in_chunk: usize = 31 - (mask.leading_zeros() as usize);
                    return Some(start + pos_in_chunk);
                }
                end = start;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
        while end >= 8 {
            let start: usize = end - 8;
            let word: u64 = u64::from_le_bytes([
                bytes[start],
                bytes[start + 1],
                bytes[start + 2],
                bytes[start + 3],
                bytes[start + 4],
                bytes[start + 5],
                bytes[start + 6],
                bytes[start + 7],
            ]) ^ repeat;
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
            if mask != 0 {
                let pos_in_chunk: usize = 7 - ((mask.leading_zeros() as usize) >> 3);
                return Some(start + pos_in_chunk);
            }
            end = start;
        }
    }
    while end > 0 {
        end -= 1;
        if bytes[end] == needle {
            return Some(end);
        }
    }
    None
}

/// Checks whether `bytes` contains ASCII control bytes (`< 0x20` or `0x7F`) using overlapping-tail 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header or path bytes.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ctl_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vlow_max: __m128i = _mm_set1_epi8((BYTE_SPACE - 1) as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
                if idx + 16 >= len {
                    return false;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let _: usize = len;
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Fast zero-allocation unrolled dotted-decimal IPv4 parser rejecting leading zeros and malformed octets.
///
/// # Arguments
///
/// - `&str` - Candidate IPv4 ASCII string.
///
/// # Returns
///
/// - `Option<Ipv4Addr>` - Parsed IPv4 address, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ipv4_fast(raw: &str) -> Option<Ipv4Addr> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if !(7..=15).contains(&len) {
        return None;
    }
    let mut octets: [u8; 4] = [0u8; 4];
    let mut idx: usize = 0;
    let mut part: usize = 0;
    while part < 4 {
        if idx >= len {
            return None;
        }
        let d0: u8 = bytes[idx].wrapping_sub(BYTE_ZERO);
        if d0 > 9 {
            return None;
        }
        let mut val: u16 = u16::from(d0);
        idx += 1;
        if idx < len && bytes[idx] != BYTE_DOT {
            if d0 == 0 {
                return None;
            }
            let d1: u8 = bytes[idx].wrapping_sub(BYTE_ZERO);
            if d1 > 9 {
                return None;
            }
            val = val * 10 + u16::from(d1);
            idx += 1;
            if idx < len && bytes[idx] != BYTE_DOT {
                let d2: u8 = bytes[idx].wrapping_sub(BYTE_ZERO);
                if d2 > 9 {
                    return None;
                }
                val = val * 10 + u16::from(d2);
                if val > 255 {
                    return None;
                }
                idx += 1;
            }
        }
        octets[part] = val as u8;
        if part < 3 {
            if idx >= len || bytes[idx] != BYTE_DOT {
                return None;
            }
            idx += 1;
        }
        part += 1;
    }
    if idx != len {
        return None;
    }
    Some(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]))
}

/// Parses an IPv4 or IPv6 address (with optional `[ipv6]:port` or `ipv4:port` stripping) and canonicalizes IPv4-mapped IPv6.
///
/// # Arguments
///
/// - `&str` - Candidate IP token extracted from a header or CIDR string.
/// - `bool` - When `true`, accepts optional `:port` or `[ipv6]:port` wrappers.
///
/// # Returns
///
/// - `Option<IpAddr>` - Canonicalized IP address, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_ip_token(raw: &str, allow_port: bool) -> Option<IpAddr> {
    let mut trimmed: &str = raw.trim_ascii();
    let mut bytes: &[u8] = trimmed.as_bytes();
    if allow_port
        && bytes.len() >= 2
        && bytes[0] == BYTE_QUOTE
        && bytes[bytes.len() - 1] == BYTE_QUOTE
    {
        trimmed = trimmed[1..trimmed.len() - 1].trim_ascii();
        bytes = trimmed.as_bytes();
    }
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == BYTE_LBRACKET {
        if !allow_port {
            return None;
        }
        let close: usize = find_byte_simd(bytes, BYTE_RBRACKET)?;
        let tail: &str = &trimmed[close + 1..];
        if !tail.is_empty() {
            let port_str: &str = tail.strip_prefix(':')?;
            let _: u16 = port_str.parse::<u16>().ok()?;
        }
        let inner: &str = &trimmed[1..close];
        let v6: Ipv6Addr = inner.parse::<Ipv6Addr>().ok()?;
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    if let Some(colon) = find_byte_simd(bytes, BYTE_COLON) {
        if allow_port && find_byte_simd(&bytes[colon + 1..], BYTE_COLON).is_none() {
            let _: u16 = trimmed[colon + 1..].parse::<u16>().ok()?;
            let v4: Ipv4Addr = parse_ipv4_fast(&trimmed[..colon])?;
            return Some(IpAddr::V4(v4));
        }
        let v6: Ipv6Addr = trimmed.parse::<Ipv6Addr>().ok()?;
        return Some(canonicalize_ip(IpAddr::V6(v6)));
    }
    parse_ipv4_fast(trimmed).map(IpAddr::V4)
}

/// Parses an IPv4/IPv6 CIDR string or bare IP address into an inclusive [`ParsedCidrRange`].
///
/// # Arguments
///
/// - `&str` - Raw CIDR string (e.g. `"198.51.100.0/24"`, `"2001:db8::/32"`, `"1.2.3.4"`).
///
/// # Returns
///
/// - `IpReputationResult<ParsedCidrRange>` - Normalized inclusive IP range or [`IpReputationError::InvalidCidr`].
pub(crate) fn parse_cidr_range(raw: &str) -> IpReputationResult<ParsedCidrRange> {
    let trimmed: &str = raw.trim_ascii();
    let (addr_part, prefix_opt): (&str, Option<&str>) =
        match find_byte_simd(trimmed.as_bytes(), BYTE_SLASH) {
            Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
            None => (trimmed, None),
        };
    let ip: IpAddr = parse_ip_token(addr_part, false)
        .ok_or_else(|| IpReputationError::InvalidCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let prefix_len: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .ok()
                    .filter(|&v: &u8| v <= 32)
                    .ok_or_else(|| IpReputationError::InvalidCidr(raw.to_owned()))?,
                None => 32,
            };
            let bits: u32 = u32::from(v4);
            let mask: u32 = if prefix_len == 0 {
                0
            } else {
                u32::MAX << (32 - prefix_len)
            };
            let start: u32 = bits & mask;
            let end: u32 = start | !mask;
            Ok(ParsedCidrRange::V4(start, end, prefix_len))
        }
        IpAddr::V6(v6) => {
            let prefix_len: u8 = match prefix_opt {
                Some(p) => p
                    .parse::<u8>()
                    .ok()
                    .filter(|&v: &u8| v <= 128)
                    .ok_or_else(|| IpReputationError::InvalidCidr(raw.to_owned()))?,
                None => 128,
            };
            let bits: u128 = u128::from(v6);
            let mask: u128 = if prefix_len == 0 {
                0
            } else {
                u128::MAX << (128 - prefix_len)
            };
            let start: u128 = bits & mask;
            let end: u128 = start | !mask;
            Ok(ParsedCidrRange::V6(start, end))
        }
    }
}

/// Packs `(score, flags)` with `DIR16_MATCHED_BIT` into a direct DIR-16 leaf `u32`.
///
/// # Arguments
///
/// - `u8` - Threat score (`0..=100`).
/// - `u8` - Category bitflags.
///
/// # Returns
///
/// - `u32` - Packed DIR-16 leaf word.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn pack_v4_leaf(score: u8, flags: u8) -> u32 {
    DIR16_MATCHED_BIT + (u32::from(flags) << 8) + u32::from(score)
}

/// Merges `(score, flags)` into an existing packed DIR-16 leaf using `max(score)` and bitwise OR of flags.
///
/// # Arguments
///
/// - `u32` - Existing packed leaf (`0` when empty).
/// - `u8` - Incoming threat score.
/// - `u8` - Incoming category bitflags.
///
/// # Returns
///
/// - `u32` - Merged packed DIR-16 leaf word.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn merge_v4_leaf(existing: u32, score: u8, flags: u8) -> u32 {
    let prev_score: u8 = (existing & 0xFF) as u8;
    let prev_flags: u8 = ((existing >> 8) & 0xFF) as u8;
    let next_score: u8 = prev_score.max(score);
    let next_flags: u8 = prev_flags | flags;
    pack_v4_leaf(next_score, next_flags)
}

/// Splits overlapping IPv4 `/17..=/32` threat rules inside one `/16` block into sorted disjoint intervals.
///
/// # Arguments
///
/// - `&[V4ThreatInterval]` - Raw `/17..=/32` intervals sharing the same `/16` prefix.
/// - `u32` - Base packed leaf from overlapping `/0..=/16` rules (`0` if none).
///
/// # Returns
///
/// - `Box<[V4ThreatInterval]>` - Sorted disjoint merged intervals.
pub(crate) fn split_disjoint_v4_threats(
    raw: &[V4ThreatInterval],
    base_packed: u32,
) -> Box<[V4ThreatInterval]> {
    let mut coords: Vec<u64> = Vec::with_capacity(raw.len() * 2);
    for &(start, end, _, _) in raw {
        coords.push(u64::from(start));
        coords.push(u64::from(end) + 1);
    }
    coords.sort_unstable();
    coords.dedup();
    let base_score: u8 = (base_packed & 0xFF) as u8;
    let base_flags: u8 = ((base_packed >> 8) & 0xFF) as u8;
    let mut out: Vec<V4ThreatInterval> = Vec::with_capacity(coords.len());
    for pair in coords.windows(2) {
        let seg_start: u32 = pair[0] as u32;
        let seg_end: u32 = (pair[1] - 1) as u32;
        let mut best_score: u8 = base_score;
        let mut best_flags: u8 = base_flags;
        let mut hit: bool = false;
        for &(rs, re, sc, fl) in raw {
            if rs <= seg_start && seg_end <= re {
                hit = true;
                best_score = best_score.max(sc);
                best_flags |= fl;
            }
        }
        if !hit {
            continue;
        }
        if let Some(last) = out.last_mut()
            && u64::from(last.1) + 1 == u64::from(seg_start)
            && last.2 == best_score
            && last.3 == best_flags
        {
            last.1 = seg_end;
        } else {
            out.push((seg_start, seg_end, best_score, best_flags));
        }
    }
    out.into_boxed_slice()
}

/// Compiles IPv4 threat rules into an `O(1)` DIR-16 prefix table with compact `/17..=/32` sub-buckets.
///
/// # Arguments
///
/// - `&[(u32, u32, u8, u8, u8)]` - Slice of `(start, end, prefix_len, score, flags)`.
///
/// # Returns
///
/// - `V4Dir16ThreatTable` - Compiled DIR-16 lookup table.
pub(crate) fn compile_v4_dir16_threats(raw: &[(u32, u32, u8, u8, u8)]) -> V4Dir16ThreatTable {
    let mut tbl16: Box<[u32; DIR16_TABLE_LEN]> = Box::new([0u32; DIR16_TABLE_LEN]);
    if raw.is_empty() {
        return V4Dir16ThreatTable {
            has_entries: false,
            tbl16,
            long_buckets: Box::from([]),
        };
    }
    let mut long_by_p16: HashMap<usize, Vec<V4ThreatInterval>> = HashMap::new();
    for &(start, end, prefix_len, score, flags) in raw {
        if prefix_len <= 16 {
            let p_start: usize = (start >> 16) as usize;
            let p_end: usize = (end >> 16) as usize;
            for slot in &mut tbl16[p_start..=p_end] {
                *slot = merge_v4_leaf(*slot, score, flags);
            }
        } else {
            let p16: usize = (start >> 16) as usize;
            long_by_p16
                .entry(p16)
                .or_default()
                .push((start, end, score, flags));
        }
    }
    let mut long_keys: Vec<usize> = long_by_p16.keys().copied().collect();
    long_keys.sort_unstable();
    let mut long_buckets: Vec<V4LongThreatBucket> = Vec::with_capacity(long_keys.len());
    for p16 in long_keys {
        let entries: Vec<V4ThreatInterval> = long_by_p16.remove(&p16).unwrap_or_default();
        let base_packed: u32 = tbl16[p16];
        let intervals: Box<[V4ThreatInterval]> = split_disjoint_v4_threats(&entries, base_packed);
        let bucket_idx: usize = long_buckets.len();
        long_buckets.push(V4LongThreatBucket {
            base_packed,
            intervals,
        });
        tbl16[p16] = DIR16_INDIRECT_BIT | (bucket_idx as u32);
    }
    V4Dir16ThreatTable {
        has_entries: true,
        tbl16,
        long_buckets: long_buckets.into_boxed_slice(),
    }
}

/// Performs an `O(1)` DIR-16 IPv4 threat lookup returning `(score, flags, matched)`.
///
/// # Arguments
///
/// - `&V4Dir16ThreatTable` - Compiled DIR-16 IPv4 threat table.
/// - `u32` - Host-order IPv4 integer.
///
/// # Returns
///
/// - `(u8, u8, bool)` - `(threat_score, category_flags, matched)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn lookup_v4_dir16_threat(table: &V4Dir16ThreatTable, ip: u32) -> (u8, u8, bool) {
    if !table.has_entries {
        return (0, 0, false);
    }
    let entry: u32 = table.tbl16[(ip >> 16) as usize];
    if (entry & DIR16_INDIRECT_BIT) == 0 {
        let matched: bool = (entry & DIR16_MATCHED_BIT) != 0;
        return ((entry & 0xFF) as u8, ((entry >> 8) & 0xFF) as u8, matched);
    }
    let bucket: &V4LongThreatBucket = &table.long_buckets[(entry & !DIR16_INDIRECT_BIT) as usize];
    let intervals: &[V4ThreatInterval] = &bucket.intervals;
    if intervals.len() <= 8 {
        for &(start, end, score, flags) in intervals {
            if ip < start {
                break;
            }
            if ip <= end {
                return (score, flags, true);
            }
        }
    } else {
        let idx: usize =
            intervals.partition_point(|&(start, _, _, _): &V4ThreatInterval| start <= ip);
        if idx > 0 {
            let (_, end, score, flags): V4ThreatInterval = intervals[idx - 1];
            if ip <= end {
                return (score, flags, true);
            }
        }
    }
    let base: u32 = bucket.base_packed;
    let matched: bool = (base & DIR16_MATCHED_BIT) != 0;
    ((base & 0xFF) as u8, ((base >> 8) & 0xFF) as u8, matched)
}

/// Merges overlapping or adjacent `(start, end)` IPv4 intervals into sorted disjoint ranges.
///
/// # Arguments
///
/// - `Vec<(u32, u32)>` - Raw IPv4 ranges.
///
/// # Returns
///
/// - `Box<[(u32, u32)]>` - Sorted disjoint merged intervals.
pub(crate) fn merge_v4_bool_intervals(mut raw: Vec<(u32, u32)>) -> Box<[(u32, u32)]> {
    raw.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw.len());
    for (start, end) in raw {
        if let Some(last) = merged.last_mut()
            && u64::from(start) <= u64::from(last.1) + 1
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged.into_boxed_slice()
}

/// Compiles IPv4 boolean CIDR ranges into an `O(1)` DIR-16 membership table.
///
/// # Arguments
///
/// - `&[(u32, u32, u8)]` - Slice of `(start, end, prefix_len)`.
///
/// # Returns
///
/// - `V4Dir16BoolTable` - Compiled DIR-16 boolean table.
pub(crate) fn compile_v4_dir16_bool(raw: &[(u32, u32, u8)]) -> V4Dir16BoolTable {
    let mut tbl16: Box<[u32; DIR16_TABLE_LEN]> = Box::new([0u32; DIR16_TABLE_LEN]);
    if raw.is_empty() {
        return V4Dir16BoolTable {
            has_entries: false,
            tbl16,
            long_buckets: Box::from([]),
        };
    }
    let mut long_by_p16: HashMap<usize, Vec<(u32, u32)>> = HashMap::new();
    for &(start, end, prefix_len) in raw {
        if prefix_len <= 16 {
            let p_start: usize = (start >> 16) as usize;
            let p_end: usize = (end >> 16) as usize;
            for slot in &mut tbl16[p_start..=p_end] {
                *slot = 1;
            }
        } else {
            let p16: usize = (start >> 16) as usize;
            long_by_p16.entry(p16).or_default().push((start, end));
        }
    }
    let mut long_keys: Vec<usize> = long_by_p16.keys().copied().collect();
    long_keys.sort_unstable();
    let mut long_buckets: Vec<Box<[(u32, u32)]>> = Vec::with_capacity(long_keys.len());
    for p16 in long_keys {
        if tbl16[p16] == 1 {
            continue;
        }
        let entries: Vec<(u32, u32)> = long_by_p16.remove(&p16).unwrap_or_default();
        let merged: Box<[(u32, u32)]> = merge_v4_bool_intervals(entries);
        let bucket_idx: usize = long_buckets.len();
        long_buckets.push(merged);
        tbl16[p16] = DIR16_INDIRECT_BIT | (bucket_idx as u32);
    }
    V4Dir16BoolTable {
        has_entries: true,
        tbl16,
        long_buckets: long_buckets.into_boxed_slice(),
    }
}

/// Tests IPv4 membership in a compiled [`V4Dir16BoolTable`] in `O(1)`.
///
/// # Arguments
///
/// - `&V4Dir16BoolTable` - Compiled DIR-16 boolean table.
/// - `u32` - Host-order IPv4 integer.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches any CIDR in `table`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_v4_dir16_bool(table: &V4Dir16BoolTable, ip: u32) -> bool {
    if !table.has_entries {
        return false;
    }
    let entry: u32 = table.tbl16[(ip >> 16) as usize];
    if (entry & DIR16_INDIRECT_BIT) == 0 {
        return entry != 0;
    }
    let intervals: &[(u32, u32)] = &table.long_buckets[(entry & !DIR16_INDIRECT_BIT) as usize];
    if intervals.len() <= 8 {
        for &(start, end) in intervals {
            if ip < start {
                return false;
            }
            if ip <= end {
                return true;
            }
        }
        return false;
    }
    let idx: usize = intervals.partition_point(|&(start, _): &(u32, u32)| start <= ip);
    idx > 0 && ip <= intervals[idx - 1].1
}

/// Splits overlapping IPv6 threat intervals into sorted disjoint intervals using coordinate compression.
///
/// # Arguments
///
/// - `&[(u128, u128, u8, u8)]` - Raw IPv6 `(start, end, score, flags)` intervals.
///
/// # Returns
///
/// - `Vec<V6ThreatInterval>` - Sorted disjoint merged intervals.
pub(crate) fn split_disjoint_v6_threats(raw: &[(u128, u128, u8, u8)]) -> Vec<V6ThreatInterval> {
    let mut starts: Vec<u128> = Vec::with_capacity(raw.len() * 2);
    let mut has_max: bool = false;
    for &(s, e, _, _) in raw {
        starts.push(s);
        match e.checked_add(1) {
            Some(next) => starts.push(next),
            None => has_max = true,
        }
    }
    starts.sort_unstable();
    starts.dedup();
    let mut out: Vec<V6ThreatInterval> = Vec::with_capacity(starts.len());
    let last_idx: usize = starts.len();
    for i in 0..last_idx {
        let seg_start: u128 = starts[i];
        let seg_end: u128 = if i + 1 < last_idx {
            starts[i + 1] - 1
        } else if has_max {
            u128::MAX
        } else {
            continue;
        };
        let mut best_score: u8 = 0;
        let mut best_flags: u8 = 0;
        let mut hit: bool = false;
        for &(rs, re, sc, fl) in raw {
            if rs <= seg_start && seg_end <= re {
                hit = true;
                best_score = best_score.max(sc);
                best_flags |= fl;
            }
        }
        if !hit {
            continue;
        }
        if let Some(last) = out.last_mut()
            && last.end.checked_add(1) == Some(seg_start)
            && last.score == best_score
            && last.flags == best_flags
        {
            last.end = seg_end;
        } else {
            out.push(V6ThreatInterval {
                start: seg_start,
                end: seg_end,
                score: best_score,
                flags: best_flags,
            });
        }
    }
    out
}

/// Compiles IPv6 threat rules into an inline slice or `/8` radix CSR lookup index.
///
/// # Arguments
///
/// - `&[(u128, u128, u8, u8)]` - Raw IPv6 `(start, end, score, flags)` intervals.
///
/// # Returns
///
/// - `V6ThreatIndex` - Compiled IPv6 threat index.
pub(crate) fn compile_v6_threat_index(raw: &[(u128, u128, u8, u8)]) -> V6ThreatIndex {
    if raw.is_empty() {
        return V6ThreatIndex::Empty;
    }
    let disjoint: Vec<V6ThreatInterval> = split_disjoint_v6_threats(raw);
    if disjoint.len() <= V6_INLINE_THRESHOLD {
        return V6ThreatIndex::Inline(disjoint.into_boxed_slice());
    }
    let mut buckets: [Vec<V6ThreatInterval>; 256] = from_fn(|_: usize| Vec::new());
    for iv in disjoint {
        let b_start: usize = (iv.start >> 120) as usize;
        let b_end: usize = (iv.end >> 120) as usize;
        for (offset, bucket) in buckets[b_start..=b_end].iter_mut().enumerate() {
            let b: usize = b_start + offset;
            let bucket_lo: u128 = (b as u128) << 120;
            let bucket_hi: u128 = bucket_lo | ((1u128 << 120) - 1);
            bucket.push(V6ThreatInterval {
                start: iv.start.max(bucket_lo),
                end: iv.end.min(bucket_hi),
                score: iv.score,
                flags: iv.flags,
            });
        }
    }
    let mut offsets: Box<[u32; CIDR_OFFSET_LEN]> = Box::new([0u32; CIDR_OFFSET_LEN]);
    let mut flat: Vec<V6ThreatInterval> = Vec::new();
    for (b, list) in buckets.into_iter().enumerate() {
        offsets[b] = flat.len() as u32;
        flat.extend(list);
    }
    offsets[256] = flat.len() as u32;
    V6ThreatIndex::Radix(V6ThreatRadixCsr {
        offsets,
        intervals: flat.into_boxed_slice(),
    })
}

/// Looks up an IPv6 address inside a compiled [`V6ThreatIndex`].
///
/// # Arguments
///
/// - `&V6ThreatIndex` - Compiled IPv6 threat index.
/// - `u128` - Host-order IPv6 integer.
///
/// # Returns
///
/// - `(u8, u8, bool)` - `(threat_score, category_flags, matched)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn lookup_v6_threat(index: &V6ThreatIndex, ip: u128) -> (u8, u8, bool) {
    let slice: &[V6ThreatInterval] = match index {
        V6ThreatIndex::Empty => return (0, 0, false),
        V6ThreatIndex::Inline(items) => items,
        V6ThreatIndex::Radix(csr) => {
            let b: usize = (ip >> 120) as usize;
            let lo: usize = csr.offsets[b] as usize;
            let hi: usize = csr.offsets[b + 1] as usize;
            &csr.intervals[lo..hi]
        }
    };
    let idx: usize = slice.partition_point(|iv: &V6ThreatInterval| iv.start <= ip);
    if idx > 0 {
        let iv: V6ThreatInterval = slice[idx - 1];
        if ip <= iv.end {
            return (iv.score, iv.flags, true);
        }
    }
    (0, 0, false)
}

/// Compiles IPv6 boolean CIDR intervals into an inline slice or `/8` radix CSR membership index.
///
/// # Arguments
///
/// - `Vec<(u128, u128)>` - Raw IPv6 inclusive ranges.
///
/// # Returns
///
/// - `V6CidrIndex` - Compiled IPv6 boolean membership index.
pub(crate) fn compile_v6_bool_index(mut raw: Vec<(u128, u128)>) -> V6CidrIndex {
    if raw.is_empty() {
        return V6CidrIndex::Empty;
    }
    raw.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(raw.len());
    for (start, end) in raw {
        if let Some(last) = merged.last_mut()
            && last.1.saturating_add(1) >= start
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    if merged.len() <= V6_INLINE_THRESHOLD {
        return V6CidrIndex::Inline(merged.into_boxed_slice());
    }
    let mut full_slash8: [u64; 4] = [0u64; 4];
    let mut buckets: [Vec<(u128, u128)>; 256] = from_fn(|_: usize| Vec::new());
    for (s, e) in merged {
        let b_start: usize = (s >> 120) as usize;
        let b_end: usize = (e >> 120) as usize;
        for b in b_start..=b_end {
            let bucket_lo: u128 = (b as u128) << 120;
            let bucket_hi: u128 = bucket_lo | ((1u128 << 120) - 1);
            let cs: u128 = s.max(bucket_lo);
            let ce: u128 = e.min(bucket_hi);
            if cs == bucket_lo && ce == bucket_hi {
                full_slash8[b >> 6] |= 1u64 << (b & 63);
            } else {
                buckets[b].push((cs, ce));
            }
        }
    }
    let mut offsets: Box<[u32; CIDR_OFFSET_LEN]> = Box::new([0u32; CIDR_OFFSET_LEN]);
    let mut flat: Vec<(u128, u128)> = Vec::new();
    for (b, list) in buckets.into_iter().enumerate() {
        offsets[b] = flat.len() as u32;
        if (full_slash8[b >> 6] & (1u64 << (b & 63))) == 0 {
            flat.extend(list);
        }
    }
    offsets[256] = flat.len() as u32;
    V6CidrIndex::Radix(V6CidrRadixCsr {
        full_slash8,
        offsets,
        intervals: flat.into_boxed_slice(),
    })
}

/// Tests IPv6 membership in a compiled [`V6CidrIndex`].
///
/// # Arguments
///
/// - `&V6CidrIndex` - Compiled IPv6 boolean index.
/// - `u128` - Host-order IPv6 integer.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches any CIDR in `index`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_v6_bool(index: &V6CidrIndex, ip: u128) -> bool {
    let slice: &[(u128, u128)] = match index {
        V6CidrIndex::Empty => return false,
        V6CidrIndex::Inline(items) => items,
        V6CidrIndex::Radix(csr) => {
            let b: usize = (ip >> 120) as usize;
            if (csr.full_slash8[b >> 6] & (1u64 << (b & 63))) != 0 {
                return true;
            }
            let lo: usize = csr.offsets[b] as usize;
            let hi: usize = csr.offsets[b + 1] as usize;
            &csr.intervals[lo..hi]
        }
    };
    let idx: usize = slice.partition_point(|&(start, _): &(u128, u128)| start <= ip);
    idx > 0 && ip <= slice[idx - 1].1
}

/// Compiles a list of CIDR strings into a dual-stack [`CompiledCidrMembership`] table.
///
/// # Arguments
///
/// - `&[String]` - Raw CIDR or bare IP strings.
///
/// # Returns
///
/// - `IpReputationResult<CompiledCidrMembership>` - Compiled membership table or parse error.
pub(crate) fn compile_cidr_membership(
    raw_list: &[String],
) -> IpReputationResult<CompiledCidrMembership> {
    let mut v4_raw: Vec<(u32, u32, u8)> = Vec::new();
    let mut v6_raw: Vec<(u128, u128)> = Vec::new();
    for raw in raw_list {
        match parse_cidr_range(raw)? {
            ParsedCidrRange::V4(s, e, p) => v4_raw.push((s, e, p)),
            ParsedCidrRange::V6(s, e) => v6_raw.push((s, e)),
        }
    }
    Ok(CompiledCidrMembership {
        v4: compile_v4_dir16_bool(&v4_raw),
        v6: compile_v6_bool_index(v6_raw),
    })
}

/// Tests dual-stack membership of a canonicalized [`IpAddr`] in a [`CompiledCidrMembership`].
///
/// # Arguments
///
/// - `&CompiledCidrMembership` - Compiled dual-stack CIDR table.
/// - `IpAddr` - Canonicalized IP address.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches any configured CIDR.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn cidr_membership_contains(table: &CompiledCidrMembership, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => contains_v4_dir16_bool(&table.v4, u32::from(v4)),
        IpAddr::V6(v6) => contains_v6_bool(&table.v6, u128::from(v6)),
    }
}

/// Scans `headers` in a single pass for `X-Forwarded-For`, `Forwarded`, and `X-Real-IP`.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `bool` - Whether RFC 7239 `Forwarded` is enabled.
/// - `bool` - Whether `X-Real-IP` is enabled.
///
/// # Returns
///
/// - `ScannedProxyHeaders<'a>` - Borrowed `(x_forwarded_for, forwarded, x_real_ip)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_proxy_headers<'a>(
    headers: &'a RequestHeaders,
    trust_forwarded: bool,
    trust_x_real_ip: bool,
) -> ScannedProxyHeaders<'a> {
    if headers.is_empty() {
        return (None, None, None);
    }
    let mut xff: Option<&'a str> = None;
    let mut fwd: Option<&'a str> = None;
    let mut xri: Option<&'a str> = None;
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in headers.iter() {
            match k.len() {
                15 if k.eq_ignore_ascii_case(HEADER_X_FORWARDED_FOR) => {
                    xff = v.back().map(String::as_str);
                }
                9 if trust_forwarded && k.eq_ignore_ascii_case(HEADER_FORWARDED) => {
                    fwd = v.back().map(String::as_str);
                }
                9 if trust_x_real_ip && k.eq_ignore_ascii_case(HEADER_X_REAL_IP) => {
                    xri = v.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return (xff, fwd, xri);
    }
    xff = headers
        .get(HEADER_X_FORWARDED_FOR)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    if trust_forwarded {
        fwd = headers
            .get(HEADER_FORWARDED)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
    }
    if trust_x_real_ip {
        xri = headers
            .get(HEADER_X_REAL_IP)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str);
    }
    (xff, fwd, xri)
}

/// Peels an `X-Forwarded-For` header right-to-left using reverse SIMD comma search up to `max_hops` trusted proxies.
///
/// # Arguments
///
/// - `&str` - Raw `X-Forwarded-For` header value.
/// - `&CompiledCidrMembership` - Trusted reverse-proxy CIDR table.
/// - `usize` - Maximum trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - First untrusted client IP, or leftmost valid IP when all hops are trusted.
pub(crate) fn peel_xff_right_to_left(
    xff: &str,
    trusted_proxies: &CompiledCidrMembership,
    max_hops: usize,
) -> Option<IpAddr> {
    let mut rest: &[u8] = xff.as_bytes();
    let mut hops: usize = 0;
    loop {
        let (next_rest, part): (&[u8], &[u8]) = match find_byte_rev_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (&[], rest),
        };
        // SAFETY: `xff` is valid UTF-8 and was split only on ASCII comma bytes.
        let part_str: &str = unsafe { from_utf8_unchecked(part) };
        let candidate: IpAddr = parse_ip_token(part_str, true)?;
        if !cidr_membership_contains(trusted_proxies, candidate) || hops + 1 >= max_hops {
            return Some(candidate);
        }
        hops += 1;
        if next_rest.is_empty() {
            return Some(candidate);
        }
        rest = next_rest;
    }
}

/// Extracts the `for=` IP token from a single RFC 7239 `Forwarded` element.
///
/// # Arguments
///
/// - `&str` - Single comma-separated `Forwarded` element (e.g. `for="[2001:db8::1]:4711";proto=https`).
///
/// # Returns
///
/// - `Option<IpAddr>` - Parsed canonical client IP, or `None`.
pub(crate) fn parse_forwarded_element_ip(element: &str) -> Option<IpAddr> {
    let mut rest: &[u8] = element.as_bytes();
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed.len() > FORWARDED_FOR_PREFIX.len()
            && trimmed[..FORWARDED_FOR_PREFIX.len()]
                .eq_ignore_ascii_case(FORWARDED_FOR_PREFIX.as_bytes())
        {
            let mut val: &[u8] = trimmed[FORWARDED_FOR_PREFIX.len()..].trim_ascii();
            if val.len() >= 2 && val[0] == BYTE_QUOTE && val[val.len() - 1] == BYTE_QUOTE {
                val = &val[1..val.len() - 1];
            }
            // SAFETY: `element` is valid UTF-8 and was split only on ASCII delimiters.
            let val_str: &str = unsafe { from_utf8_unchecked(val) };
            return parse_ip_token(val_str, true);
        }
        if next.is_empty() {
            return None;
        }
        rest = next;
    }
}

/// Peels an RFC 7239 `Forwarded` header right-to-left using reverse SIMD comma search.
///
/// # Arguments
///
/// - `&str` - Raw `Forwarded` header value.
/// - `&CompiledCidrMembership` - Trusted reverse-proxy CIDR table.
/// - `usize` - Maximum trusted hops to peel.
///
/// # Returns
///
/// - `Option<IpAddr>` - Resolved client IP, or `None` when no valid `for=` IP is found.
pub(crate) fn peel_forwarded_right_to_left(
    forwarded: &str,
    trusted_proxies: &CompiledCidrMembership,
    max_hops: usize,
) -> Option<IpAddr> {
    let mut rest: &[u8] = forwarded.as_bytes();
    let mut hops: usize = 0;
    loop {
        let (next_rest, part): (&[u8], &[u8]) = match find_byte_rev_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (&[], rest),
        };
        // SAFETY: `forwarded` is valid UTF-8 and was split only on ASCII comma bytes.
        let part_str: &str = unsafe { from_utf8_unchecked(part) };
        let candidate: IpAddr = parse_forwarded_element_ip(part_str)?;
        if !cidr_membership_contains(trusted_proxies, candidate) || hops + 1 >= max_hops {
            return Some(candidate);
        }
        hops += 1;
        if next_rest.is_empty() {
            return Some(candidate);
        }
        rest = next_rest;
    }
}

/// Resolves the canonical client IP from `RemoteAddr` and trusted proxy headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`).
///
/// # Arguments
///
/// - `Option<IpAddr>` - Direct transport peer IP address.
/// - `&RequestHeaders` - Incoming request header map.
/// - `&CompiledCidrMembership` - Trusted reverse-proxy CIDR table.
/// - `usize` - Maximum trusted proxy hops to peel.
/// - `bool` - Whether RFC 7239 `Forwarded` is inspected.
/// - `bool` - Whether `X-Real-IP` is inspected.
///
/// # Returns
///
/// - `ResolvedClientIp` - `(resolved_ip, via_proxy)`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    headers: &RequestHeaders,
    trusted_proxies: &CompiledCidrMembership,
    max_hops: usize,
    trust_forwarded: bool,
    trust_x_real_ip: bool,
) -> ResolvedClientIp {
    let Some(raw_peer) = peer_ip else {
        return (None, false);
    };
    let peer: IpAddr = canonicalize_ip(raw_peer);
    if max_hops == 0 || !cidr_membership_contains(trusted_proxies, peer) {
        return (Some(peer), false);
    }
    let (xff, fwd, xri): ScannedProxyHeaders<'_> =
        scan_proxy_headers(headers, trust_forwarded, trust_x_real_ip);
    if let Some(raw_xff) = xff
        && let Some(ip) = peel_xff_right_to_left(raw_xff, trusted_proxies, max_hops)
    {
        return (Some(ip), true);
    }
    if let Some(raw_fwd) = fwd
        && let Some(ip) = peel_forwarded_right_to_left(raw_fwd, trusted_proxies, max_hops)
    {
        return (Some(ip), true);
    }
    if let Some(raw_xri) = xri
        && let Some(ip) = parse_ip_token(raw_xri, true)
    {
        return (Some(ip), true);
    }
    (Some(peer), false)
}

/// Validates and normalizes a `/`-anchored path pattern, stripping trailing slashes (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix string.
///
/// # Returns
///
/// - `IpReputationResult<Box<str>>` - Normalized path or [`IpReputationError::InvalidPath`].
pub(crate) fn normalize_path_pattern(raw: &str) -> IpReputationResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes(bytes)
        || find_byte_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(IpReputationError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&'a str` - Raw incoming HTTP request path.
///
/// # Returns
///
/// - `&'a str` - Borrowed normalized path without trailing slashes (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path<'a>(path: &'a str) -> &'a str {
    let base: &'a str = match find_byte_simd(path.as_bytes(), b'?') {
        Some(pos) => &path[..pos],
        None => path,
    };
    let bytes: &[u8] = base.as_bytes();
    if bytes.is_empty() {
        return ROOT_PATH;
    }
    if bytes.len() == 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return base;
    }
    let trimmed: &'a str = base.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Computes a 0..256 prefilter bit index for a normalized `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized path bytes.
/// - `usize` - Minimum non-root length (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn path_filter_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        (usize::from(bytes[1])
            .wrapping_mul(31)
            .wrapping_add(usize::from(bytes[2])))
            & 0xFF
    } else {
        usize::from(bytes[1])
    }
}

/// Builds 256-bit exact-path prefilter metadata `(mask, min_len, max_len, has_root)`.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized exact path strings.
///
/// # Returns
///
/// - `ExactFilterMeta` - Precomputed 256-bit mask and length bounds.
pub(crate) fn build_exact_filter<'a, I>(paths: I) -> ExactFilterMeta
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut max_len: usize = 0;
    let mut has_root: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        if bytes.len() > max_len {
            max_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = path_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    (mask, min_len, max_len, has_root)
}

/// Builds 256-bit prefix-path prefilter metadata `(mask, min_len, has_root)`.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized prefix strings.
///
/// # Returns
///
/// - `PrefixFilterMeta` - Precomputed 256-bit mask and minimum length.
pub(crate) fn build_prefix_filter<'a, I>(prefixes: I) -> PrefixFilterMeta
where
    I: IntoIterator<Item = &'a str>,
{
    let mut collected: Vec<&'a [u8]> = Vec::new();
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for prefix in prefixes {
        let bytes: &[u8] = prefix.as_bytes();
        if bytes.len() <= 1 {
            has_root = true;
            continue;
        }
        if bytes.len() < min_len {
            min_len = bytes.len();
        }
        collected.push(bytes);
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for bytes in collected {
        let b: usize = path_filter_bit(bytes, min_len);
        mask[b >> 6] |= 1u64 << (b & 63);
    }
    (mask, min_len, has_root)
}

/// Reports whether normalized `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized prefix without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or continues with `'/'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if path_bytes.len() < pref_bytes.len() || !path_bytes.starts_with(pref_bytes) {
        return false;
    }
    path_bytes.len() == pref_bytes.len() || path_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Compiles exact and segment-bounded prefix path exclusions into [`CompiledPathExclusions`].
///
/// # Arguments
///
/// - `&[String]` - Raw exact excluded paths.
/// - `&[String]` - Raw excluded path prefixes.
///
/// # Returns
///
/// - `IpReputationResult<CompiledPathExclusions>` - Compiled path exclusion matcher or error.
pub(crate) fn compile_path_exclusions(
    raw_exact: &[String],
    raw_prefixes: &[String],
) -> IpReputationResult<CompiledPathExclusions> {
    let mut exact_list: Vec<Box<str>> = Vec::with_capacity(raw_exact.len());
    for raw in raw_exact {
        let norm: Box<str> = normalize_path_pattern(raw)?;
        if !exact_list.contains(&norm) {
            exact_list.push(norm);
        }
    }
    let (exact_mask, exact_min_len, exact_max_len, exact_has_root): ExactFilterMeta =
        build_exact_filter(exact_list.iter().map(Box::as_ref));
    let (exact_small, exact_set): ExactPathPartition = if exact_list.len() <= EXACT_LINEAR_THRESHOLD
    {
        (exact_list.into_boxed_slice(), None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for item in exact_list {
            let _: bool = set.insert(item.into_string());
        }
        (Box::from([]), Some(set))
    };
    let mut prefixes: Vec<Box<str>> = Vec::with_capacity(raw_prefixes.len());
    for raw in raw_prefixes {
        let norm: Box<str> = normalize_path_pattern(raw)?;
        if !prefixes.contains(&norm) {
            prefixes.push(norm);
        }
    }
    prefixes
        .sort_by(|a: &OwnedPathStr, b: &OwnedPathStr| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    let (prefix_mask, prefix_min_len, prefix_has_root): PrefixFilterMeta =
        build_prefix_filter(prefixes.iter().map(Box::as_ref));
    let has_exclusions: bool =
        !exact_small.is_empty() || exact_set.is_some() || !prefixes.is_empty();
    Ok(CompiledPathExclusions {
        has_exclusions,
        exact_small,
        exact_set,
        exact_mask,
        exact_min_len,
        exact_max_len,
        exact_has_root,
        prefixes: prefixes.into_boxed_slice(),
        prefix_mask,
        prefix_min_len,
        prefix_has_root,
    })
}

/// Checks whether a normalized request `lookup` path matches any compiled exclusion rule.
///
/// # Arguments
///
/// - `&CompiledPathExclusions` - Compiled path exclusions.
/// - `&str` - Normalized request path.
///
/// # Returns
///
/// - `bool` - `true` when excluded.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_path_excluded(exclusions: &CompiledPathExclusions, lookup: &str) -> bool {
    if !exclusions.has_exclusions {
        return false;
    }
    let bytes: &[u8] = lookup.as_bytes();
    let len: usize = bytes.len();
    if !exclusions.exact_small.is_empty() || exclusions.exact_set.is_some() {
        let exact_possible: bool = if len <= 1 {
            exclusions.exact_has_root
        } else if len < exclusions.exact_min_len || len > exclusions.exact_max_len {
            false
        } else {
            let b: usize = path_filter_bit(bytes, exclusions.exact_min_len);
            (exclusions.exact_mask[b >> 6] & (1u64 << (b & 63))) != 0
        };
        if exact_possible {
            if let Some(ref set) = exclusions.exact_set {
                if set.contains(lookup) {
                    return true;
                }
            } else {
                for exact in exclusions.exact_small.iter() {
                    if exact.as_ref() == lookup {
                        return true;
                    }
                }
            }
        }
    }
    if !exclusions.prefixes.is_empty() {
        let pref_possible: bool = if exclusions.prefix_has_root {
            true
        } else if len < exclusions.prefix_min_len {
            false
        } else {
            let b: usize = path_filter_bit(bytes, exclusions.prefix_min_len);
            (exclusions.prefix_mask[b >> 6] & (1u64 << (b & 63))) != 0
        };
        if pref_possible {
            for prefix in exclusions.prefixes.iter() {
                if matches_segment_prefix(lookup, prefix.as_ref()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Formats a decimal `u64` into an uninitialized 20-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `u64` - Non-negative integer value.
/// - `&mut [MaybeUninit<u8>; U64_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII decimal string slice backed by `buf`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_u64_stack(mut value: u64, buf: &mut [MaybeUninit<u8>; U64_STACK_CAP]) -> &str {
    let mut pos: usize = U64_STACK_CAP;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (value as u8));
    }
    // SAFETY: All bytes in `pos..U64_STACK_CAP` were initialized with ASCII digits above.
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            U64_STACK_CAP - pos,
        ))
    }
}

/// Formats category bitflags as a comma-separated ASCII list (`"tor,proxy"` or `"none"`) on the stack.
///
/// # Arguments
///
/// - `u8` - Category bitflags (`CATEGORY_*`).
/// - `&mut [MaybeUninit<u8>; CATEGORY_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&str` - Borrowed ASCII category string slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_categories_stack(
    flags: u8,
    buf: &mut [MaybeUninit<u8>; CATEGORY_STACK_CAP],
) -> &str {
    if flags == 0 {
        return LABEL_NONE;
    }
    let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    for &(bit, label) in &CATEGORY_LABELS {
        if (flags & bit) != 0 {
            if pos > 0 {
                // SAFETY: Total length of all 8 category labels + 7 commas is 59 bytes (`<= CATEGORY_STACK_CAP`).
                unsafe {
                    dst.add(pos).write(BYTE_COMMA);
                }
                pos += 1;
            }
            let lb: &[u8] = label.as_bytes();
            // SAFETY: Destination stays strictly within `CATEGORY_STACK_CAP`.
            unsafe {
                copy_nonoverlapping(lb.as_ptr(), dst.add(pos), lb.len());
            }
            pos += lb.len();
        }
    }
    // SAFETY: `buf[..pos]` contains exclusively ASCII bytes written above.
    unsafe { from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos)) }
}

/// Builds pre-frozen HTTP/1.1 `(full_wire, head_wire)` frames for `Challenge` or `Block` rejections.
///
/// # Arguments
///
/// - `&str` - HTTP/1.1 status line ending with `\r\n`.
/// - `&str` - Frozen `Content-Type` header value.
/// - `&[u8]` - Frozen response body bytes.
/// - `Option<&str>` - Optional `Retry-After` decimal seconds string.
/// - `Option<&str>` - Optional `X-IP-Reputation-Action` diagnostic label.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire, head_wire)`.
pub(crate) fn build_frozen_wire_pair(
    status_line: &str,
    content_type: &str,
    body: &[u8],
    retry_after: Option<&str>,
    action_label: Option<&str>,
) -> FrozenWirePair {
    let mut cl_buf: [MaybeUninit<u8>; U64_STACK_CAP] =
        [const { MaybeUninit::uninit() }; U64_STACK_CAP];
    let cl_str: &str = format_u64_stack(body.len() as u64, &mut cl_buf);
    let mut head: Vec<u8> = Vec::with_capacity(256);
    head.extend_from_slice(status_line.as_bytes());
    head.extend_from_slice(WIRE_HDR_CONTENT_TYPE.as_bytes());
    head.extend_from_slice(content_type.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    head.extend_from_slice(WIRE_HDR_CONTENT_LENGTH.as_bytes());
    head.extend_from_slice(cl_str.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    if let Some(ra) = retry_after {
        head.extend_from_slice(WIRE_HDR_RETRY_AFTER.as_bytes());
        head.extend_from_slice(ra.as_bytes());
        head.extend_from_slice(CRLF.as_bytes());
    }
    if let Some(action) = action_label {
        head.extend_from_slice(WIRE_HDR_ACTION.as_bytes());
        head.extend_from_slice(action.as_bytes());
        head.extend_from_slice(CRLF.as_bytes());
    }
    head.extend_from_slice(WIRE_HDR_KEEP_ALIVE.as_bytes());
    head.extend_from_slice(CRLF.as_bytes());
    let mut full: Vec<u8> = Vec::with_capacity(head.len() + body.len());
    full.extend_from_slice(&head);
    full.extend_from_slice(body);
    (Arc::from(full), Arc::from(head))
}

/// Inserts or updates both `X-IP-Reputation-Score` and `X-IP-Reputation-Categories` in a single pass on compact request header maps.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Incoming request header map.
/// - `&str` - Formatted decimal threat score string.
/// - `&str` - Formatted comma-separated category list string.
#[cold]
#[inline(never)]
pub(crate) fn set_reputation_tag_headers(
    headers: &mut RequestHeaders,
    score_str: &str,
    cat_str: &str,
) {
    if !headers.is_empty() && headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut score_done: bool = false;
        let mut cat_done: bool = false;
        for (k, vals) in headers.iter_mut() {
            let target_val: Option<&str> = if k.as_str() == HEADER_X_IP_REPUTATION_SCORE {
                score_done = true;
                Some(score_str)
            } else if k.as_str() == HEADER_X_IP_REPUTATION_CATEGORIES {
                cat_done = true;
                Some(cat_str)
            } else {
                None
            };
            if let Some(val) = target_val {
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != val {
                        first.clear();
                        first.push_str(val);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(val.to_owned());
                }
                if score_done && cat_done {
                    return;
                }
            }
        }
        if !score_done {
            let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
            deque.push_back(score_str.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_X_IP_REPUTATION_SCORE.to_owned(), deque);
        }
        if !cat_done {
            let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
            deque.push_back(cat_str.to_owned());
            let _: Option<VecDeque<String>> =
                headers.insert(HEADER_X_IP_REPUTATION_CATEGORIES.to_owned(), deque);
        }
        return;
    }
    set_request_header_in_place(headers, HEADER_X_IP_REPUTATION_SCORE, score_str);
    set_request_header_in_place(headers, HEADER_X_IP_REPUTATION_CATEGORIES, cat_str);
}

/// Inserts or updates a lowercase request header in place, avoiding SipHash on compact maps and reusing `String` capacity.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_in_place(
    headers: &mut RequestHeaders,
    lower_name: &str,
    value: &str,
) {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_name)
    };
    if let Some(vals) = existing_opt {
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
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Inserts or updates a lowercase response header in place, avoiding SipHash on compact maps and reusing `String` capacity.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase ASCII header name.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, lower_name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == lower_name)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(lower_name)
    };
    if let Some(vals) = existing_opt {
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
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), deque);
}

/// Stores [`IpReputationSummary`] in `ctx`, reusing any uniquely owned keep-alive `Arc` slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `IpReputationSummary` - Summary snapshot to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_summary_slot(ctx: &mut Context, summary: IpReputationSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<IpReputationSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Reads the stored [`IpReputationSummary`] from `ctx` without SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<IpReputationSummary>` - Copied summary snapshot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_summary_slot(ctx: &Context) -> Option<IpReputationSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, s): (&String, &ArcAnySendSync)| s)?
    } else {
        attrs.get(ATTR_SUMMARY_MAP_KEY)?
    };
    slot.downcast_ref::<IpReputationSummary>().copied()
}

/// Stashes a pending wire short-circuit action in `ctx` for `try_handle_sync -> handle` handoff.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingWireAction` - Pending challenge or block action.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_pending_wire(ctx: &mut Context, action: PendingWireAction) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_WIRE_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ATTR_PENDING_WIRE_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PendingWireSlot>()
        {
            existing.pending = Some(action);
            return;
        }
        *slot = Arc::new(PendingWireSlot {
            pending: Some(action),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_WIRE_MAP_KEY.to_owned(),
        Arc::new(PendingWireSlot {
            pending: Some(action),
        }),
    );
}

/// Consumes any staged [`PendingWireAction`] from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<PendingWireAction>` - Pending action if previously staged by `try_handle_sync`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<PendingWireAction> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_PENDING_WIRE_MAP_KEY)
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ATTR_PENDING_WIRE_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingWireSlot>()
    {
        return existing.pending.take();
    }
    None
}
