use super::*;

/// Returns the current thread's telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Cache-line-aligned stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|&idx: &usize| idx)
}

/// Returns the current UTC Unix timestamp in seconds.
///
/// # Returns
///
/// - `u64` - Seconds since Unix epoch (`0` if system clock precedes epoch).
#[inline]
pub(crate) fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d: Duration| d.as_secs())
}

/// Computes the 64-bit length prefilter bit for `len` (saturating into bit `63` for `len >= 63`).
///
/// # Arguments
///
/// - `usize` - Candidate slice length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn length_mask_bit(len: usize) -> u64 {
    let shift: usize = if len >= 63 { 63 } else { len };
    1u64 << shift
}

/// Finds the first index of `needle` inside `haystack` using 16-byte ARM64 NEON / x86_64 SSE2 and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first occurrence of `needle`, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_delim_simd(haystack: &[u8], needle: u8) -> Option<usize> {
    let len: usize = haystack.len();
    let ptr: *const u8 = haystack.as_ptr();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                    0,
                );
                if nibbles != 0 {
                    return Some(pos + ((nibbles.trailing_zeros() >> 2) as usize));
                }
                pos += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        // SAFETY: SSE2 is mandatory on `x86_64`; every 16-byte unaligned load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let mask: u32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle)) as u32;
                if mask != 0 {
                    return Some(pos + (mask.trailing_zeros() as usize));
                }
                pos += 16;
            }
        }
    }
    let broad: u64 = SWAR_ONES.wrapping_mul(u64::from(needle));
    while pos + 8 <= len {
        // SAFETY: `pos + 8 <= len` guarantees an 8-byte unaligned read is within `haystack`.
        let word: u64 = unsafe { ptr.add(pos).cast::<u64>().read_unaligned() };
        let xored: u64 = word ^ broad;
        let zero_mask: u64 = xored.wrapping_sub(SWAR_ONES) & !xored & SWAR_HIGHS;
        if zero_mask != 0 {
            return Some(pos + ((zero_mask.trailing_zeros() >> 3) as usize));
        }
        pos += 8;
    }
    while pos < len {
        if haystack[pos] == needle {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Validates that every byte in a 64-byte slice is ASCII hexadecimal (`0-9`, `a-f`, `A-F`) using 16-byte NEON/SSE2 SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate 64-byte hexadecimal slice.
///
/// # Returns
///
/// - `bool` - `true` when all 64 bytes are valid ASCII hex characters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_all_ascii_hex_64_simd(bytes: &[u8]) -> bool {
    if bytes.len() != SHA256_HEX_LEN {
        return false;
    }
    let ptr: *const u8 = bytes.as_ptr();
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: NEON is mandatory on `aarch64` and `bytes.len() == 64` allows four 16-byte loads.
        unsafe {
            let v_0: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_0);
            let v_9: uint8x16_t = vdupq_n_u8(BYTE_DIGIT_9);
            let v_a: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
            let v_f: uint8x16_t = vdupq_n_u8(BYTE_LOWER_F);
            let v_lower_bit: uint8x16_t = vdupq_n_u8(0x20);
            let mut idx: usize = 0;
            while idx < SHA256_HEX_LEN {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_dig: uint8x16_t = vandq_u8(vcgeq_u8(c, v_0), vcleq_u8(c, v_9));
                let lowered: uint8x16_t = vorrq_u8(c, v_lower_bit);
                let is_alpha: uint8x16_t = vandq_u8(vcgeq_u8(lowered, v_a), vcleq_u8(lowered, v_f));
                let valid: uint8x16_t = vorrq_u8(is_dig, is_alpha);
                let invalid: uint8x16_t = vceqq_u8(valid, vdupq_n_u8(0));
                if vmaxvq_u8(invalid) != 0 {
                    return false;
                }
                idx += 16;
            }
            true
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: SSE2 is mandatory on `x86_64` and `bytes.len() == 64` allows four 16-byte unaligned loads.
        unsafe {
            let v_0_m1: __m128i = _mm_set1_epi8((BYTE_DIGIT_0 - 1) as i8);
            let v_9_p1: __m128i = _mm_set1_epi8((BYTE_DIGIT_9 + 1) as i8);
            let v_a_m1: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
            let v_f_p1: __m128i = _mm_set1_epi8((BYTE_LOWER_F + 1) as i8);
            let v_lower_bit: __m128i = _mm_set1_epi8(0x20);
            let mut idx: usize = 0;
            while idx < SHA256_HEX_LEN {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let is_dig: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(c, v_0_m1), _mm_cmplt_epi8(c, v_9_p1));
                let lowered: __m128i = _mm_or_si128(c, v_lower_bit);
                let is_alpha: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(lowered, v_a_m1),
                    _mm_cmplt_epi8(lowered, v_f_p1),
                );
                let valid: __m128i = _mm_or_si128(is_dig, is_alpha);
                if _mm_movemask_epi8(valid) != 0xFFFF {
                    return false;
                }
                idx += 16;
            }
            true
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: *const u8 = ptr;
        bytes
            .iter()
            .all(|&b: &u8| HEX_DECODE_LUT[usize::from(b)] != 0xFF)
    }
}

/// Decodes a SHA-256 fingerprint string (optional `sha256=`/`sha-256=`/`sha256:` prefix, raw 64-char hex or colon-separated 95-char hex) into `[u8; 32]`.
///
/// # Arguments
///
/// - `&str` - Candidate fingerprint text.
///
/// # Returns
///
/// - `Option<[u8; SHA256_BYTES]>` - Decoded 32-byte SHA-256 digest, or `None` when invalid.
#[inline]
pub(crate) fn decode_sha256_hex_simd(raw: &str) -> Option<[u8; SHA256_BYTES]> {
    let trimmed: &str = raw.trim().trim_matches('"');
    let stripped: &str = if trimmed.len() > 7
        && (trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"sha256=")
            || trimmed.as_bytes()[..7].eq_ignore_ascii_case(b"sha256:"))
    {
        &trimmed[7..]
    } else if trimmed.len() > 8
        && (trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"sha-256=")
            || trimmed.as_bytes()[..8].eq_ignore_ascii_case(b"sha-256:"))
    {
        &trimmed[8..]
    } else {
        trimmed
    };
    let bytes: &[u8] = stripped.as_bytes();
    let mut out: [u8; SHA256_BYTES] = [0u8; SHA256_BYTES];
    if bytes.len() == SHA256_HEX_LEN {
        if !is_all_ascii_hex_64_simd(bytes) {
            return None;
        }
        let mut i: usize = 0;
        while i < SHA256_BYTES {
            let hi: u8 = HEX_DECODE_LUT[usize::from(bytes[i * 2])];
            let lo: u8 = HEX_DECODE_LUT[usize::from(bytes[i * 2 + 1])];
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        return Some(out);
    }
    if bytes.len() == SHA256_COLON_HEX_LEN {
        let mut i: usize = 0;
        while i < SHA256_BYTES {
            let base: usize = i * 3;
            let hi: u8 = HEX_DECODE_LUT[usize::from(bytes[base])];
            let lo: u8 = HEX_DECODE_LUT[usize::from(bytes[base + 1])];
            if hi == 0xFF || lo == 0xFF {
                return None;
            }
            if i + 1 < SHA256_BYTES && bytes[base + 2] != BYTE_COLON {
                return None;
            }
            out[i] = (hi << 4) | lo;
            i += 1;
        }
        return Some(out);
    }
    None
}

/// Encodes a 32-byte SHA-256 fingerprint into a canonical lowercase 64-character hexadecimal string.
///
/// # Arguments
///
/// - `&[u8; SHA256_BYTES]` - Binary SHA-256 fingerprint.
/// - `&mut String` - Reusable destination buffer overwritten in place.
#[inline]
pub(crate) fn encode_sha256_hex_into(digest: &[u8; SHA256_BYTES], dst: &mut String) {
    dst.clear();
    let mut buf: [u8; SHA256_HEX_LEN] = [0u8; SHA256_HEX_LEN];
    let mut i: usize = 0;
    while i < SHA256_BYTES {
        let b: u8 = digest[i];
        buf[i * 2] = HEX_LOWER_LUT[usize::from(b >> 4)];
        buf[i * 2 + 1] = HEX_LOWER_LUT[usize::from(b & 0x0F)];
        i += 1;
    }
    // SAFETY: `HEX_LOWER_LUT` contains exclusively ASCII hexadecimal bytes.
    let hex_str: &str = unsafe { from_utf8_unchecked(&buf) };
    dst.push_str(hex_str);
}

/// Reports whether `bytes` contains any ASCII control byte (`< 0x20` or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline]
pub(crate) fn has_ctl_bytes(bytes: &[u8]) -> bool {
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Validates and normalizes a `/`-anchored path or prefix pattern (stripping trailing slashes while preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path rule.
///
/// # Returns
///
/// - `MtlsGuardResult<String>` - Normalized path string or [`MtlsGuardError::InvalidPath`].
pub(crate) fn normalize_path_rule(raw: &str) -> MtlsGuardResult<String> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes(bytes)
        || find_delim_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(MtlsGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw incoming request path.
///
/// # Returns
///
/// - `&str` - Borrowed normalized path without trailing slashes (preserving `"/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(raw: &str) -> &str {
    if raw.len() <= 1 {
        return raw;
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Checks segment-bounded prefix matching (`path == prefix` or `path[prefix.len()] == '/'`).
///
/// # Arguments
///
/// - `&[u8]` - Normalized incoming request path bytes.
/// - `&[u8]` - Normalized prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when `path` matches `prefix` on a segment boundary.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &[u8], prefix: &[u8]) -> bool {
    let plen: usize = prefix.len();
    if path.len() < plen {
        return false;
    }
    if path[plen - 1] != prefix[plen - 1] {
        return false;
    }
    if &path[..plen] != prefix {
        return false;
    }
    path.len() == plen || path[plen] == BYTE_SLASH
}

/// Validates and compiles a SPIFFE URI allow/prefix rule (`spiffe://<trust-domain>` or `spiffe://<trust-domain>/<workload-path>` with optional trailing `/*` or `/`).
///
/// # Arguments
///
/// - `&str` - Raw SPIFFE rule string.
///
/// # Returns
///
/// - `MtlsGuardResult<CompiledSpiffeRule>` - Compiled SPIFFE rule or [`MtlsGuardError::InvalidSpiffeRule`].
pub(crate) fn compile_spiffe_rule(raw: &str) -> MtlsGuardResult<CompiledSpiffeRule> {
    let trimmed: &str = raw.trim();
    if trimmed.len() <= SPIFFE_SCHEME_PREFIX.len()
        || has_ctl_bytes(trimmed.as_bytes())
        || find_delim_simd(trimmed.as_bytes(), BYTE_SPACE).is_some()
        || !trimmed.as_bytes()[..SPIFFE_SCHEME_PREFIX.len()]
            .eq_ignore_ascii_case(SPIFFE_SCHEME_PREFIX.as_bytes())
    {
        return Err(MtlsGuardError::InvalidSpiffeRule(raw.to_owned()));
    }
    let after_scheme: &str = &trimmed[SPIFFE_SCHEME_PREFIX.len()..];
    let mut is_prefix: bool = false;
    let body: &str = if let Some(stripped) = after_scheme.strip_suffix("/*") {
        is_prefix = true;
        stripped
    } else if let Some(stripped) = after_scheme.strip_suffix('/') {
        is_prefix = true;
        stripped
    } else {
        after_scheme
    };
    let domain_part: &str = match find_delim_simd(body.as_bytes(), BYTE_SLASH) {
        Some(slash_idx) => &body[..slash_idx],
        None => {
            is_prefix = true;
            body
        }
    };
    if domain_part.is_empty() {
        return Err(MtlsGuardError::InvalidSpiffeRule(raw.to_owned()));
    }
    let mut normalized: String = String::with_capacity(SPIFFE_SCHEME_PREFIX.len() + body.len());
    normalized.push_str(SPIFFE_SCHEME_PREFIX);
    normalized.push_str(&body.to_ascii_lowercase());
    Ok(CompiledSpiffeRule {
        normalized: normalized.into_boxed_str(),
        is_prefix,
    })
}

/// Checks whether a candidate `spiffe_uri` satisfies a [`CompiledSpiffeRule`] with segment boundaries.
///
/// # Arguments
///
/// - `&str` - Candidate SPIFFE URI extracted from a client certificate.
/// - `&CompiledSpiffeRule` - Compiled SPIFFE allow/prefix rule.
///
/// # Returns
///
/// - `bool` - `true` when `spiffe_uri` matches the rule.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_spiffe_rule(spiffe_uri: &str, rule: &CompiledSpiffeRule) -> bool {
    let cand: &[u8] = spiffe_uri.as_bytes();
    let pat: &[u8] = rule.normalized.as_bytes();
    let plen: usize = pat.len();
    if cand.len() < plen {
        return false;
    }
    if !rule.is_prefix {
        return cand.len() == plen && cand.eq_ignore_ascii_case(pat);
    }
    if !cand[..plen].eq_ignore_ascii_case(pat) {
        return false;
    }
    cand.len() == plen || cand[plen] == BYTE_SLASH
}

/// Parses a single IPv4 or IPv6 CIDR/host rule into an IPv4 or IPv6 inclusive range.
///
/// # Arguments
///
/// - `&str` - Raw CIDR string (for example `"10.0.0.0/8"`, `"127.0.0.1"`, `"fd00::/8"`).
///
/// # Returns
///
/// - `MtlsGuardResult<(Option<Ipv4Range>, Option<Ipv6Range>)>` - Parsed IPv4 or IPv6 range, or [`MtlsGuardError::InvalidCidr`].
pub(crate) fn parse_cidr_rule(
    raw: &str,
) -> MtlsGuardResult<(Option<Ipv4Range>, Option<Ipv6Range>)> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(MtlsGuardError::InvalidCidr(raw.to_owned()));
    }
    let (ip_str, prefix_opt): (&str, Option<&str>) =
        match find_delim_simd(trimmed.as_bytes(), BYTE_SLASH) {
            Some(pos) => (&trimmed[..pos], Some(&trimmed[pos + 1..])),
            None => (trimmed, None),
        };
    let ip: IpAddr = ip_str
        .parse::<IpAddr>()
        .map_err(|_: AddrParseError| MtlsGuardError::InvalidCidr(raw.to_owned()))?;
    match ip {
        IpAddr::V4(v4) => {
            let bits: u32 = match prefix_opt {
                Some(p) => p
                    .parse::<u32>()
                    .map_err(|_: ParseIntError| MtlsGuardError::InvalidCidr(raw.to_owned()))?,
                None => 32,
            };
            if bits > 32 {
                return Err(MtlsGuardError::InvalidCidr(raw.to_owned()));
            }
            let addr: u32 = u32::from(v4);
            let mask: u32 = if bits == 0 {
                0
            } else {
                u32::MAX << (32 - bits)
            };
            let start: u32 = addr & mask;
            let end: u32 = start | !mask;
            Ok((Some((start, end)), None))
        }
        IpAddr::V6(v6) => {
            let bits: u32 = match prefix_opt {
                Some(p) => p
                    .parse::<u32>()
                    .map_err(|_: ParseIntError| MtlsGuardError::InvalidCidr(raw.to_owned()))?,
                None => 128,
            };
            if bits > 128 {
                return Err(MtlsGuardError::InvalidCidr(raw.to_owned()));
            }
            let addr: u128 = u128::from(v6);
            let mask: u128 = if bits == 0 {
                0
            } else {
                u128::MAX << (128 - bits)
            };
            let start: u128 = addr & mask;
            let end: u128 = start | !mask;
            Ok((None, Some((start, end))))
        }
    }
}

/// Merges overlapping or adjacent inclusive IPv4 ranges into sorted disjoint intervals.
///
/// # Arguments
///
/// - `Vec<Ipv4Range>` - Raw IPv4 ranges.
///
/// # Returns
///
/// - `Vec<Ipv4Range>` - Sorted merged disjoint IPv4 ranges.
pub(crate) fn merge_ipv4_ranges(mut ranges: Vec<Ipv4Range>) -> Vec<Ipv4Range> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<Ipv4Range> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged
}

/// Merges overlapping or adjacent inclusive IPv6 ranges into sorted disjoint intervals.
///
/// # Arguments
///
/// - `Vec<Ipv6Range>` - Raw IPv6 ranges.
///
/// # Returns
///
/// - `Vec<Ipv6Range>` - Sorted merged disjoint IPv6 ranges.
pub(crate) fn merge_ipv6_ranges(mut ranges: Vec<Ipv6Range>) -> Vec<Ipv6Range> {
    if ranges.len() <= 1 {
        return ranges;
    }
    ranges.sort_unstable();
    let mut merged: Vec<Ipv6Range> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        if let Some(last) = merged.last_mut()
            && start <= last.1.saturating_add(1)
        {
            if end > last.1 {
                last.1 = end;
            }
        } else {
            merged.push((start, end));
        }
    }
    merged
}

/// Compiles trusted-proxy CIDR strings into an O(1) DIR-16 IPv4 table and binary-search IPv6 range list.
///
/// # Arguments
///
/// - `&[String]` - Configured trusted-proxy CIDR strings.
///
/// # Returns
///
/// - `MtlsGuardResult<CompiledProxyCidrs>` - Compiled CIDR matcher or [`MtlsGuardError::InvalidCidr`].
pub(crate) fn compile_proxy_cidrs(cidrs: &[String]) -> MtlsGuardResult<CompiledProxyCidrs> {
    if cidrs.is_empty() {
        return Ok(CompiledProxyCidrs {
            has_rules: false,
            ipv4_dir16: None,
            ipv4_fine: Box::from([]),
            ipv6_ranges: Box::from([]),
        });
    }
    let mut v4_raw: Vec<Ipv4Range> = Vec::new();
    let mut v6_raw: Vec<Ipv6Range> = Vec::new();
    for raw in cidrs {
        let (v4_opt, v6_opt): (Option<Ipv4Range>, Option<Ipv6Range>) = parse_cidr_rule(raw)?;
        if let Some(r4) = v4_opt {
            v4_raw.push(r4);
        }
        if let Some(r6) = v6_opt {
            v6_raw.push(r6);
        }
    }
    let v4_merged: Vec<Ipv4Range> = merge_ipv4_ranges(v4_raw);
    let v6_merged: Vec<Ipv6Range> = merge_ipv6_ranges(v6_raw);
    let (ipv4_dir16, ipv4_fine): (Option<Ipv4Dir16Table>, Box<[Ipv4Range]>) =
        if v4_merged.is_empty() {
            (None, Box::from([]))
        } else {
            let mut table: Ipv4Dir16Table = Box::new([DIR16_NONE; DIR16_TABLE_LEN]);
            let mut fine: Vec<Ipv4Range> = Vec::new();
            for &(start, end) in &v4_merged {
                let first_hi: usize = (start >> 16) as usize;
                let last_hi: usize = (end >> 16) as usize;
                let mut hi: usize = first_hi;
                while hi <= last_hi {
                    let block_start: u32 = (hi as u32) << 16;
                    let block_end: u32 = block_start | 0xFFFF;
                    if start <= block_start && end >= block_end {
                        table[hi] = DIR16_FULL;
                    } else if table[hi] == DIR16_NONE {
                        table[hi] = DIR16_FINE;
                    }
                    hi += 1;
                }
                if (start & 0xFFFF) != 0 || (end & 0xFFFF) != 0xFFFF {
                    fine.push((start, end));
                }
            }
            (Some(table), fine.into_boxed_slice())
        };
    Ok(CompiledProxyCidrs {
        has_rules: true,
        ipv4_dir16,
        ipv4_fine,
        ipv6_ranges: v6_merged.into_boxed_slice(),
    })
}

/// Checks whether a peer [`IpAddr`] (including IPv4-mapped IPv6 `::ffff:a.b.c.d`) belongs to a compiled CIDR table.
///
/// # Arguments
///
/// - `&CompiledProxyCidrs` - Compiled DIR-16 IPv4 and binary-search IPv6 matcher.
/// - `IpAddr` - Candidate peer IP address.
///
/// # Returns
///
/// - `bool` - `true` when `ip` matches any configured trusted-proxy CIDR.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn proxy_cidr_contains(cidrs: &CompiledProxyCidrs, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            if let Some(table) = cidrs.ipv4_dir16.as_ref() {
                let addr: u32 = u32::from(v4);
                let tag: u8 = table[(addr >> 16) as usize];
                if tag == DIR16_FULL {
                    return true;
                }
                if tag == DIR16_FINE {
                    let idx: usize = cidrs
                        .ipv4_fine
                        .partition_point(|&(start, _): &Ipv4Range| start <= addr);
                    return idx > 0 && addr <= cidrs.ipv4_fine[idx - 1].1;
                }
            }
            false
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped()
                && let Some(table) = cidrs.ipv4_dir16.as_ref()
            {
                let addr: u32 = u32::from(v4);
                let tag: u8 = table[(addr >> 16) as usize];
                if tag == DIR16_FULL {
                    return true;
                }
                if tag == DIR16_FINE {
                    let idx: usize = cidrs
                        .ipv4_fine
                        .partition_point(|&(start, _): &Ipv4Range| start <= addr);
                    if idx > 0 && addr <= cidrs.ipv4_fine[idx - 1].1 {
                        return true;
                    }
                }
            }
            if !cidrs.ipv6_ranges.is_empty() {
                let addr: u128 = u128::from(v6);
                let idx: usize = cidrs
                    .ipv6_ranges
                    .partition_point(|&(start, _): &Ipv6Range| start <= addr);
                return idx > 0 && addr <= cidrs.ipv6_ranges[idx - 1].1;
            }
            false
        }
    }
}

/// Parses a single Envoy/Istio `X-Forwarded-Client-Cert` (`XFCC`) header element without heap allocation.
///
/// # Arguments
///
/// - `&str` - Raw `X-Forwarded-Client-Cert` header value.
///
/// # Returns
///
/// - `ParsedXfcc<'_>` - Borrowed fields extracted from the first XFCC element.
#[inline]
pub(crate) fn parse_xfcc_header(raw: &str) -> ParsedXfcc<'_> {
    let mut out: ParsedXfcc<'_> = ParsedXfcc::default();
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    while pos < len {
        while pos < len
            && (bytes[pos] == BYTE_SPACE || bytes[pos] == BYTE_TAB || bytes[pos] == BYTE_SEMICOLON)
        {
            pos += 1;
        }
        if pos >= len || bytes[pos] == BYTE_COMMA {
            break;
        }
        let key_start: usize = pos;
        let eq_rel: Option<usize> = find_delim_simd(&bytes[pos..], BYTE_EQUALS);
        let Some(rel) = eq_rel else {
            out.malformed = true;
            return out;
        };
        let eq_pos: usize = pos + rel;
        let key: &str = raw[key_start..eq_pos].trim();
        if key.is_empty() {
            out.malformed = true;
            return out;
        }
        pos = eq_pos + 1;
        let val: &str;
        if pos < len && bytes[pos] == BYTE_QUOTE {
            pos += 1;
            let val_start: usize = pos;
            let mut closed: bool = false;
            while pos < len {
                if bytes[pos] == BYTE_BACKSLASH && pos + 1 < len {
                    pos += 2;
                    continue;
                }
                if bytes[pos] == BYTE_QUOTE {
                    closed = true;
                    break;
                }
                pos += 1;
            }
            if !closed {
                out.malformed = true;
                return out;
            }
            val = &raw[val_start..pos];
            pos += 1;
            while pos < len && (bytes[pos] == BYTE_SPACE || bytes[pos] == BYTE_TAB) {
                pos += 1;
            }
            if pos < len && bytes[pos] == BYTE_SEMICOLON {
                pos += 1;
            } else if pos < len && bytes[pos] == BYTE_COMMA {
                // Element boundary reached after quoted value; stop at first hop.
                let klen: usize = key.len();
                assign_xfcc_field(&mut out, key, klen, val);
                break;
            } else if pos < len {
                out.malformed = true;
                return out;
            }
        } else {
            let val_start: usize = pos;
            let mut hit_comma: bool = false;
            while pos < len {
                let b: u8 = bytes[pos];
                if b == BYTE_SEMICOLON {
                    break;
                }
                if b == BYTE_COMMA {
                    hit_comma = true;
                    break;
                }
                pos += 1;
            }
            val = raw[val_start..pos].trim();
            if pos < len && bytes[pos] == BYTE_SEMICOLON {
                pos += 1;
            }
            let klen: usize = key.len();
            assign_xfcc_field(&mut out, key, klen, val);
            if hit_comma {
                break;
            }
            continue;
        }
        let klen: usize = key.len();
        assign_xfcc_field(&mut out, key, klen, val);
    }
    out
}

/// Assigns a single parsed XFCC key-value pair onto [`ParsedXfcc`] using length-switched case-insensitive matching.
///
/// # Arguments
///
/// - `&mut ParsedXfcc<'a>` - Accumulator being populated.
/// - `&str` - Key token.
/// - `usize` - Key byte length.
/// - `&'a str` - Borrowed value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_xfcc_field<'a>(
    out: &mut ParsedXfcc<'a>,
    key: &str,
    klen: usize,
    val: &'a str,
) {
    if val.is_empty() {
        return;
    }
    match klen {
        2 if key.eq_ignore_ascii_case("By") && out.by.is_none() => {
            out.by = Some(val);
        }
        3 if key.eq_ignore_ascii_case("URI") && out.uri.is_none() => {
            out.uri = Some(val);
        }
        3 if key.eq_ignore_ascii_case("DNS") && out.dns.is_none() => {
            out.dns = Some(val);
        }
        4 if key.eq_ignore_ascii_case("Hash") && out.hash.is_none() => {
            out.hash = Some(val);
        }
        4 if key.eq_ignore_ascii_case("Cert") && out.cert.is_none() => {
            out.cert = Some(val);
        }
        7 if key.eq_ignore_ascii_case("Subject") && out.subject.is_none() => {
            out.subject = Some(val);
        }
        _ => {}
    }
}

/// Extracts a named attribute (`CN` or `OU`) from an RFC 2253 comma-separated or OpenSSL slash-separated Distinguished Name without allocating.
///
/// # Arguments
///
/// - `&str` - Raw Distinguished Name string (for example `"CN=payments-api,OU=core,O=Acme"` or `"/CN=payments-api/OU=core"`).
/// - `&str` - Uppercase attribute key to locate (for example `"CN"` or `"OU"`).
///
/// # Returns
///
/// - `Option<&str>` - Borrowed attribute value slice, or `None` when absent.
#[inline]
pub(crate) fn extract_dn_attribute<'a>(dn: &'a str, target_key: &str) -> Option<&'a str> {
    let trimmed: &'a str = dn.trim();
    if trimmed.is_empty() {
        return None;
    }
    let delim: u8 = if trimmed.as_bytes()[0] == BYTE_SLASH {
        BYTE_SLASH
    } else {
        BYTE_COMMA
    };
    let mut rest: &'a str = if delim == BYTE_SLASH {
        &trimmed[1..]
    } else {
        trimmed
    };
    let tlen: usize = target_key.len();
    loop {
        let (part, next): (&'a str, &'a str) = match find_delim_simd(rest.as_bytes(), delim) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        let entry: &'a str = part.trim();
        if let Some(eq_pos) = find_delim_simd(entry.as_bytes(), BYTE_EQUALS) {
            let k: &str = entry[..eq_pos].trim();
            if k.len() == tlen && k.eq_ignore_ascii_case(target_key) {
                let v: &'a str = entry[eq_pos + 1..].trim();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
        if next.is_empty() {
            return None;
        }
        rest = next;
    }
}

/// Converts a UTC civil date (`year`, `month 1..=12`, `day 1..=31`) into days since `1970-01-01` using Howard Hinnant's O(1) algorithm.
///
/// # Arguments
///
/// - `i64` - Full Gregorian year (for example `2026`).
/// - `u32` - Month number (`1..=12`).
/// - `u32` - Day of month (`1..=31`).
///
/// # Returns
///
/// - `Option<i64>` - Signed days since Unix epoch, or `None` if date components are out of range.
#[inline]
pub(crate) fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let y: i64 = year - i64::from(month <= 2);
    let era: i64 = if y >= 0 { y } else { y - 399 } / 400;
    let yoe: i64 = y - era * 400;
    let m: i64 = i64::from(month);
    let d: i64 = i64::from(day);
    let doy: i64 = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe: i64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Parses a 3-letter English month abbreviation (`Jan`..`Dec`) case-insensitively into `1..=12`.
///
/// # Arguments
///
/// - `&str` - 3-byte ASCII month token.
///
/// # Returns
///
/// - `Option<u32>` - Month index `1..=12`, or `None`.
#[inline]
pub(crate) fn parse_month_abbr(tok: &str) -> Option<u32> {
    if tok.len() != 3 {
        return None;
    }
    if tok.eq_ignore_ascii_case("Jan") {
        Some(1)
    } else if tok.eq_ignore_ascii_case("Feb") {
        Some(2)
    } else if tok.eq_ignore_ascii_case("Mar") {
        Some(3)
    } else if tok.eq_ignore_ascii_case("Apr") {
        Some(4)
    } else if tok.eq_ignore_ascii_case("May") {
        Some(5)
    } else if tok.eq_ignore_ascii_case("Jun") {
        Some(6)
    } else if tok.eq_ignore_ascii_case("Jul") {
        Some(7)
    } else if tok.eq_ignore_ascii_case("Aug") {
        Some(8)
    } else if tok.eq_ignore_ascii_case("Sep") {
        Some(9)
    } else if tok.eq_ignore_ascii_case("Oct") {
        Some(10)
    } else if tok.eq_ignore_ascii_case("Nov") {
        Some(11)
    } else if tok.eq_ignore_ascii_case("Dec") {
        Some(12)
    } else {
        None
    }
}

/// Parses `HH:MM:SS` into total seconds since midnight (`0..=86399`).
///
/// # Arguments
///
/// - `&str` - Time slice formatted as `HH:MM:SS`.
///
/// # Returns
///
/// - `Option<u64>` - Seconds since midnight, or `None` when malformed.
#[inline]
pub(crate) fn parse_hms_seconds(hms: &str) -> Option<u64> {
    let b: &[u8] = hms.as_bytes();
    if b.len() != 8 || b[2] != BYTE_COLON || b[5] != BYTE_COLON {
        return None;
    }
    let hh: u64 = hms[0..2].parse::<u64>().ok()?;
    let mm: u64 = hms[3..5].parse::<u64>().ok()?;
    let ss: u64 = hms[6..8].parse::<u64>().ok()?;
    if hh > 23 {
        return None;
    }
    if mm > 59 {
        return None;
    }
    if ss > 59 {
        return None;
    }
    Some(hh * 3600 + mm * 60 + ss)
}

/// Parses a certificate expiration timestamp from `X-SSL-Client-Not-After` (Unix epoch seconds, IMF-fixdate `"Sun, 06 Nov 2099 08:49:37 GMT"`, or OpenSSL `"Nov  6 08:49:37 2099 GMT"`).
///
/// # Arguments
///
/// - `&str` - Raw `X-SSL-Client-Not-After` header value.
///
/// # Returns
///
/// - `Option<u64>` - UTC Unix timestamp in seconds, or `None` if malformed.
#[inline]
pub(crate) fn parse_cert_not_after_unix(raw: &str) -> Option<u64> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.bytes().all(|b: u8| b.is_ascii_digit()) {
        return trimmed.parse::<u64>().ok();
    }
    // IMF-fixdate: "Sun, 06 Nov 2099 08:49:37 GMT"
    if let Some(comma_pos) = find_delim_simd(trimmed.as_bytes(), BYTE_COMMA) {
        let rest: &str = trimmed[comma_pos + 1..].trim();
        let mut parts: SplitAsciiWhitespace<'_> = rest.split_ascii_whitespace();
        let day_s: &str = parts.next()?;
        let mon_s: &str = parts.next()?;
        let year_s: &str = parts.next()?;
        let hms_s: &str = parts.next()?;
        let tz_s: &str = parts.next()?;
        if !tz_s.eq_ignore_ascii_case("GMT") || parts.next().is_some() {
            return None;
        }
        let day: u32 = day_s.parse::<u32>().ok()?;
        let mon: u32 = parse_month_abbr(mon_s)?;
        let year: i64 = year_s.parse::<i64>().ok()?;
        let hms: u64 = parse_hms_seconds(hms_s)?;
        let days: i64 = days_from_civil(year, mon, day)?;
        if days < 0 {
            return None;
        }
        return Some((days as u64) * 86_400 + hms);
    }
    // OpenSSL format: "Nov  6 08:49:37 2099 GMT"
    let mut parts: SplitAsciiWhitespace<'_> = trimmed.split_ascii_whitespace();
    let mon_s: &str = parts.next()?;
    let day_s: &str = parts.next()?;
    let hms_s: &str = parts.next()?;
    let year_s: &str = parts.next()?;
    let tz_s: &str = parts.next()?;
    if !tz_s.eq_ignore_ascii_case("GMT") || parts.next().is_some() {
        return None;
    }
    let mon: u32 = parse_month_abbr(mon_s)?;
    let day: u32 = day_s.parse::<u32>().ok()?;
    let hms: u64 = parse_hms_seconds(hms_s)?;
    let year: i64 = year_s.parse::<i64>().ok()?;
    let days: i64 = days_from_civil(year, mon, day)?;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + hms)
}

/// Performs a single zero-allocation pass over `headers` extracting all Envoy XFCC and Nginx SSL client-cert headers.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `ExtractedCertHeaders<'_>` - Borrowed header values and presence indicator.
#[inline]
pub(crate) fn extract_cert_headers_single_pass(
    headers: &RequestHeaders,
) -> ExtractedCertHeaders<'_> {
    let mut out: ExtractedCertHeaders<'_> = ExtractedCertHeaders::default();
    if headers.is_empty() {
        return out;
    }
    for (name, values) in headers.iter() {
        let Some(val) = values.back() else {
            continue;
        };
        let nlen: usize = name.len();
        let ns: &str = name.as_str();
        match nlen {
            17 if ns.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_S_DN) => {
                out.ssl_subject_dn = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            17 if ns.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_I_DN) => {
                out.ssl_issuer_dn = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            19 if ns.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_VERIFY) => {
                out.ssl_verify = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            22 if ns.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_NOT_AFTER) => {
                out.ssl_not_after = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            23 if ns.eq_ignore_ascii_case(HEADER_X_FORWARDED_CLIENT_CERT) => {
                out.xfcc = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            24 if ns.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_FINGERPRINT) => {
                out.ssl_fingerprint = Some(val.as_str());
                out.has_any_cert_header = true;
            }
            _ => {}
        }
    }
    out
}

/// Checks whether a header name matches any recognized client-cert header case-insensitively.
///
/// # Arguments
///
/// - `&str` - Candidate header name.
///
/// # Returns
///
/// - `bool` - `true` when `name` is a client-cert header subject to anti-spoofing stripping.
#[inline]
pub(crate) fn is_client_cert_header_name(name: &str) -> bool {
    match name.len() {
        17 => {
            name.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_S_DN)
                || name.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_I_DN)
        }
        19 => name.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_VERIFY),
        22 => name.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_NOT_AFTER),
        23 => name.eq_ignore_ascii_case(HEADER_X_FORWARDED_CLIENT_CERT),
        24 => name.eq_ignore_ascii_case(HEADER_X_SSL_CLIENT_FINGERPRINT),
        _ => false,
    }
}

/// Strips all forwarded client-cert headers from `request` to prevent downstream spoofing.
///
/// # Arguments
///
/// - `&mut Request` - Mutable incoming HTTP request.
#[inline]
pub(crate) fn strip_client_cert_headers_in_place(request: &mut Request) {
    request
        .get_mut_headers()
        .retain(|k: &String, _: &mut VecDeque<String>| !is_client_cert_header_name(k.as_str()));
}

/// Sets or updates a lowercase request header in place avoiding SipHash probing on compact header maps.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Incoming request headers map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_request_header_in_place(
    headers: &mut RequestHeaders,
    lower_name: &str,
    value: &str,
) {
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut has_ci: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == lower_name {
                exact_slot = Some(v);
                break;
            }
            if k.eq_ignore_ascii_case(lower_name) {
                has_ci = true;
            }
        }
        if let Some(vals) = exact_slot {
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
        if has_ci {
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
            });
        }
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), dq);
        return;
    }
    if let Some(vals) = headers.get_mut(lower_name)
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    headers.retain(|k: &String, _: &mut VecDeque<String>| {
        !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
    });
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), dq);
}

/// Sets or updates a lowercase response header in place avoiding SipHash probing on compact header maps.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response headers map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(
    headers: &mut ResponseHeaders,
    lower_name: &str,
    value: &str,
) {
    if headers.is_empty() {
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), dq);
        return;
    }
    let target_len: usize = lower_name.len();
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let mut exact_slot: Option<&mut VecDeque<String>> = None;
        let mut has_ci: bool = false;
        for (k, v) in headers.iter_mut() {
            if k.len() != target_len {
                continue;
            }
            if k.as_str() == lower_name {
                exact_slot = Some(v);
                break;
            }
            if k.eq_ignore_ascii_case(lower_name) {
                has_ci = true;
            }
        }
        if let Some(vals) = exact_slot {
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
        if has_ci {
            headers.retain(|k: &String, _: &mut VecDeque<String>| {
                !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
            });
        }
        let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
        dq.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), dq);
        return;
    }
    if let Some(vals) = headers.get_mut(lower_name)
        && let Some(first) = vals.front_mut()
    {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    headers.retain(|k: &String, _: &mut VecDeque<String>| {
        !(k.len() == target_len && k.eq_ignore_ascii_case(lower_name))
    });
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_name.to_owned(), dq);
}

/// Borrows an attribute from `attrs` using linear scan on compact maps and `get` on large maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Attribute key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Borrowed attribute value if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Borrows a mutable attribute slot from `attrs` using linear scan on compact maps and `get_mut` on large maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attributes map.
/// - `&str` - Attribute key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (k, v) in attrs.iter_mut() {
            if k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Copies a string slice into a reusable `String` buffer without allocating when capacity is sufficient.
///
/// # Arguments
///
/// - `&mut String` - Destination buffer.
/// - `&str` - Source text.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn overwrite_string_in_place(dst: &mut String, src: &str) {
    if dst.as_str() != src {
        dst.clear();
        dst.push_str(src);
    }
}

/// Stores or updates [`MtlsGuardSummary`] inside `ctx`, reusing any unique keep-alive `Arc` and `String` buffers in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `SummaryUpdate<'_>` - Borrowed evaluation metadata to write into the summary slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_reusing_slot(ctx: &mut Context, update: SummaryUpdate<'_>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_SUMMARY_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<MtlsGuardSummary>()
        {
            existing.decision = update.decision;
            existing.cert_source = update.cert_source;
            existing.blocked = update.blocked;
            existing.monitor_only = update.monitor_only;
            existing.enforced = update.enforced;
            existing.spoof_stripped = update.spoof_stripped;
            overwrite_string_in_place(&mut existing.matched_route, update.matched_route);
            match update.fingerprint {
                Some(fp) => encode_sha256_hex_into(fp, &mut existing.fingerprint_hex),
                None => existing.fingerprint_hex.clear(),
            }
            overwrite_string_in_place(&mut existing.spiffe_id, update.spiffe_id);
            overwrite_string_in_place(&mut existing.subject_cn, update.subject_cn);
            overwrite_string_in_place(&mut existing.subject_ou, update.subject_ou);
            overwrite_string_in_place(&mut existing.issuer_dn, update.issuer_dn);
            overwrite_string_in_place(&mut existing.dns_san, update.dns_san);
            return;
        }
        let mut fp_hex: String = String::new();
        if let Some(fp) = update.fingerprint {
            encode_sha256_hex_into(fp, &mut fp_hex);
        }
        *slot = Arc::new(MtlsGuardSummary {
            decision: update.decision,
            cert_source: update.cert_source,
            blocked: update.blocked,
            monitor_only: update.monitor_only,
            enforced: update.enforced,
            spoof_stripped: update.spoof_stripped,
            matched_route: update.matched_route.to_owned(),
            fingerprint_hex: fp_hex,
            spiffe_id: update.spiffe_id.to_owned(),
            subject_cn: update.subject_cn.to_owned(),
            subject_ou: update.subject_ou.to_owned(),
            issuer_dn: update.issuer_dn.to_owned(),
            dns_san: update.dns_san.to_owned(),
        });
        return;
    }
    let mut fp_hex: String = String::new();
    if let Some(fp) = update.fingerprint {
        encode_sha256_hex_into(fp, &mut fp_hex);
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(MtlsGuardSummary {
            decision: update.decision,
            cert_source: update.cert_source,
            blocked: update.blocked,
            monitor_only: update.monitor_only,
            enforced: update.enforced,
            spoof_stripped: update.spoof_stripped,
            matched_route: update.matched_route.to_owned(),
            fingerprint_hex: fp_hex,
            spiffe_id: update.spiffe_id.to_owned(),
            subject_cn: update.subject_cn.to_owned(),
            subject_ou: update.subject_ou.to_owned(),
            issuer_dn: update.issuer_dn.to_owned(),
            dns_san: update.dns_san.to_owned(),
        }),
    );
}

/// Borrows [`MtlsGuardSummary`] from `ctx` without cloning any `String` fields.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&MtlsGuardSummary>` - Borrowed summary if recorded on `ctx`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_summary_ref(ctx: &Context) -> Option<&MtlsGuardSummary> {
    find_attr_ref(ctx.get_attributes(), ATTR_SUMMARY_MAP_KEY)
        .and_then(|val: &ArcAnySendSync| val.downcast_ref::<MtlsGuardSummary>())
}

/// Records a pending async rejection kind (`1 = 401`, `2 = 403`) on `ctx`, reusing any unique slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `u8` - Pending reject kind (`REJECT_KIND_UNAUTHENTICATED` or `REJECT_KIND_FORBIDDEN`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_reject_pending(ctx: &mut Context, kind: u8) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_mut(attrs, ATTR_REJECT_PENDING_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(flag) = any_mut.downcast_mut::<u8>()
        {
            *flag = kind;
            return;
        }
        *slot = Arc::new(kind);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_REJECT_PENDING_KEY.to_owned(), Arc::new(kind));
}

/// Consumes any pending async rejection kind from `ctx`, resetting the reusable slot to `0`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `u8` - Pending reject kind (`0` when none, `1` for unauthenticated, `2` for forbidden).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_reject_pending(ctx: &mut Context) -> u8 {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let Some(slot) = find_attr_mut(attrs, ATTR_REJECT_PENDING_KEY) else {
        return REJECT_KIND_NONE;
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(flag) = any_mut.downcast_mut::<u8>()
    {
        let current: u8 = *flag;
        *flag = REJECT_KIND_NONE;
        return current;
    }
    if let Some(&val) = slot.downcast_ref::<u8>() {
        *slot = Arc::new(REJECT_KIND_NONE);
        return val;
    }
    REJECT_KIND_NONE
}

/// Maps common HTTP 4xx/5xx status codes to canonical RFC 9110 reason phrases.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `&'static str` - Reason phrase literal.
#[inline]
pub(crate) fn reason_phrase_for_status(code: usize) -> &'static str {
    match code {
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        421 => "Misdirected Request",
        495 => "SSL Certificate Error",
        496 => "SSL Certificate Required",
        _ => "Error",
    }
}

/// Pre-freezes an HTTP/1.1 rejection wire frame (full body or `HEAD`-only) at engine compilation time.
///
/// # Arguments
///
/// - `usize` - HTTP rejection status code.
/// - `&str` - Validated `Content-Type` header value.
/// - `&str` - Rejection body string.
/// - `bool` - Whether to include `X-Mtls-Status: blocked`.
/// - `bool` - When `true`, omits the body bytes for HTTP `HEAD` responses while keeping `Content-Length`.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 wire bytes.
pub(crate) fn build_reject_wire(
    status_code: usize,
    content_type: &str,
    body: &str,
    emit_status_header: bool,
    head_only: bool,
) -> Box<[u8]> {
    let reason: &str = reason_phrase_for_status(status_code);
    let mut wire: String = String::with_capacity(128 + content_type.len() + body.len());
    wire.push_str(WIRE_HTTP_1_1_PREFIX);
    wire.push_str(&status_code.to_string());
    wire.push(' ');
    wire.push_str(reason);
    wire.push_str(WIRE_CONTENT_TYPE_PREFIX);
    wire.push_str(content_type);
    wire.push_str(WIRE_CONTENT_LENGTH_PREFIX);
    wire.push_str(&body.len().to_string());
    if emit_status_header {
        wire.push_str(WIRE_STATUS_HEADER_PREFIX);
        wire.push_str(STATUS_LABEL_BLOCKED);
    }
    wire.push_str(WIRE_CRLF_CRLF);
    if !head_only {
        wire.push_str(body);
    }
    wire.into_bytes().into_boxed_slice()
}

/// Validates and lowercases a list of identity strings (CN, OU, Issuer DN, or DNS SAN) and computes their 64-bit length mask.
///
/// # Arguments
///
/// - `&[String]` - Raw configured identity strings.
///
/// # Returns
///
/// - `MtlsGuardResult<(u64, Box<[Box<str>]>)>` - Length bitmask and deduplicated lowercased patterns.
pub(crate) fn compile_identity_list(
    raw_list: &[String],
) -> MtlsGuardResult<(u64, Box<[Box<str>]>)> {
    let mut mask: u64 = 0;
    let mut items: Vec<Box<str>> = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let trimmed: &str = raw.trim();
        if trimmed.is_empty() || has_ctl_bytes(trimmed.as_bytes()) {
            return Err(MtlsGuardError::InvalidIdentityRule(raw.clone()));
        }
        let lower: Box<str> = trimmed.to_ascii_lowercase().into_boxed_str();
        if !items.contains(&lower) {
            mask |= length_mask_bit(lower.len());
            items.push(lower);
        }
    }
    Ok((mask, items.into_boxed_slice()))
}

/// Validates and compiles a sorted deduplicated list of SHA-256 certificate fingerprints.
///
/// # Arguments
///
/// - `&[String]` - Raw configured fingerprint hex strings.
///
/// # Returns
///
/// - `MtlsGuardResult<Box<[[u8; SHA256_BYTES]]>>` - Sorted deduplicated binary fingerprints.
pub(crate) fn compile_fingerprint_list(
    raw_list: &[String],
) -> MtlsGuardResult<Box<[[u8; SHA256_BYTES]]>> {
    let mut out: Vec<[u8; SHA256_BYTES]> = Vec::with_capacity(raw_list.len());
    for raw in raw_list {
        let parsed: [u8; SHA256_BYTES] = decode_sha256_hex_simd(raw)
            .ok_or_else(|| MtlsGuardError::InvalidFingerprint(raw.clone()))?;
        out.push(parsed);
    }
    out.sort_unstable();
    out.dedup();
    Ok(out.into_boxed_slice())
}

/// Checks whether a candidate string matches any lowercased entry in `allowed` using a 64-bit length prefilter.
///
/// # Arguments
///
/// - `&str` - Candidate extracted identity value.
/// - `u64` - Precomputed 64-bit length bitmask.
/// - `&[Box<str>]` - Lowercased allowlist entries.
///
/// # Returns
///
/// - `bool` - `true` when `candidate` matches case-insensitively.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_identity_list(candidate: &str, len_mask: u64, allowed: &[Box<str>]) -> bool {
    let clen: usize = candidate.len();
    if (len_mask & length_mask_bit(clen)) == 0 {
        return false;
    }
    for pat in allowed {
        if pat.len() == clen && candidate.eq_ignore_ascii_case(pat.as_ref()) {
            return true;
        }
    }
    false
}
