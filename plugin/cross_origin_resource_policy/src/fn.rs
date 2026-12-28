use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Computes the 64-bit length bitmask bit for `len` (returns `0` when `len >= 64`).
///
/// # Arguments
///
/// - `usize` - Candidate byte length.
///
/// # Returns
///
/// - `u64` - Single bit mask or `0`.
#[inline(always)]
pub(crate) fn len_bit(len: usize) -> u64 {
    if len < 64 { 1u64 << len } else { 0 }
}

/// Sets `byte` inside a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Precomputed 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[(byte >> 6) as usize] >> (byte & 63)) & 1) != 0
}

/// Scans `bytes` for forbidden HTTP header control or non-ASCII bytes (`< 0x20` or `>= 0x7F`) using 16-byte NEON/SSE2 SIMD and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any forbidden control or non-ASCII byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_invalid_header_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let ptr: *const u8 = bytes.as_ptr();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        unsafe {
            let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut i: usize = 0;
            while i + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(i));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(c, v_sp), vcgeq_u8(c, v_del));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let bad: uint8x16_t = vorrq_u8(vcltq_u8(tail, v_sp), vcgeq_u8(tail, v_del));
            return vmaxvq_u8(bad) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
            let v_lo: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_SPACE as i8));
            let v_hi: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x7E));
            let mut i: usize = 0;
            while i + 16 < len {
                let c: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let biased: __m128i = _mm_add_epi8(c, v_bias);
                let bad: __m128i =
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                i += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let biased: __m128i = _mm_add_epi8(tail, v_bias);
            let bad: __m128i =
                _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi));
            return _mm_movemask_epi8(bad) != 0;
        }
    }
    if len >= 8 {
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let bad0: u64 = (w0 & SWAR_HI_BITS)
            | (w0.wrapping_sub(SWAR_SPACES) & !w0 & SWAR_HI_BITS)
            | ((w0 ^ SWAR_DEL).wrapping_sub(SWAR_LO_ONES) & !(w0 ^ SWAR_DEL) & SWAR_HI_BITS);
        if bad0 != 0 || len == 8 {
            return bad0 != 0;
        }
        let w1: u64 = u64::from_le(unsafe { ptr.add(len - 8).cast::<u64>().read_unaligned() });
        let bad1: u64 = (w1 & SWAR_HI_BITS)
            | (w1.wrapping_sub(SWAR_SPACES) & !w1 & SWAR_HI_BITS)
            | ((w1 ^ SWAR_DEL).wrapping_sub(SWAR_LO_ONES) & !(w1 ^ SWAR_DEL) & SWAR_HI_BITS);
        return bad1 != 0;
    }
    bytes
        .iter()
        .any(|&b: &u8| !(BYTE_SPACE..BYTE_DEL).contains(&b))
}

/// Validates that every byte in non-empty `bytes` belongs to `[A-Za-z0-9._:/-\[\]]` using 16-byte NEON/SSSE3 nibble LUTs or scalar LUT.
///
/// # Arguments
///
/// - `&[u8]` - Candidate host, origin, or fetch token byte slice.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are valid origin/host characters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_host_or_origin_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let hi_lut: uint8x16_t = vld1q_u8(HOST_HI_LUT_SIMD.as_ptr());
            let lo_lut: uint8x16_t = vld1q_u8(HOST_LO_LUT_SIMD.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                    vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                idx += 16;
            }
            let c: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(hi_lut, vshrq_n_u8::<4>(c)),
                vqtbl1q_u8(lo_lut, vandq_u8(c, mask_lo)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let hi_lut: __m128i = _mm_loadu_si128(HOST_HI_LUT_SIMD.as_ptr().cast::<__m128i>());
            let lo_lut: __m128i = _mm_loadu_si128(HOST_LO_LUT_SIMD.as_ptr().cast::<__m128i>());
            let mask_lo: __m128i = _mm_set1_epi8(0x0F);
            let v_zero: __m128i = _mm_setzero_si128();
            let v_msb: __m128i = _mm_set1_epi8(i8::MIN);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hi_n: __m128i = _mm_or_si128(
                    _mm_and_si128(_mm_srli_epi16(c, 4), mask_lo),
                    _mm_and_si128(c, v_msb),
                );
                let ok: __m128i = _mm_and_si128(
                    _mm_shuffle_epi8(hi_lut, hi_n),
                    _mm_shuffle_epi8(lo_lut, _mm_and_si128(c, mask_lo)),
                );
                if _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero)) != 0 {
                    return false;
                }
                idx += 16;
            }
            let c: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let hi_n: __m128i = _mm_or_si128(
                _mm_and_si128(_mm_srli_epi16(c, 4), mask_lo),
                _mm_and_si128(c, v_msb),
            );
            let ok: __m128i = _mm_and_si128(
                _mm_shuffle_epi8(hi_lut, hi_n),
                _mm_shuffle_epi8(lo_lut, _mm_and_si128(c, mask_lo)),
            );
            return _mm_movemask_epi8(_mm_cmpeq_epi8(ok, v_zero)) == 0;
        }
    }
    bytes.iter().all(|&b: &u8| HOST_BYTE_LUT[b as usize])
}

/// Compares `raw` against a pre-lowercased ASCII slice `lower_expected` case-insensitively using 16-byte NEON/SSE2 and 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate mixed-case ASCII/UTF-8 bytes.
/// - `&[u8]` - Pre-lowercased ASCII expected bytes.
///
/// # Returns
///
/// - `bool` - `true` when lengths match and every byte equals `lower_expected` ignoring ASCII case.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_ascii_icase_lower_simd(raw: &[u8], lower_expected: &[u8]) -> bool {
    let len: usize = raw.len();
    if len != lower_expected.len() {
        return false;
    }
    let ap: *const u8 = raw.as_ptr();
    let bp: *const u8 = lower_expected.as_ptr();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        unsafe {
            let v_case: uint8x16_t = vdupq_n_u8(ASCII_CASE_BIT);
            let v_a: uint8x16_t = vdupq_n_u8(BYTE_LOWER_A);
            let v_z: uint8x16_t = vdupq_n_u8(BYTE_LOWER_Z);
            let mut i: usize = 0;
            while i + 16 < len {
                let a: uint8x16_t = vld1q_u8(ap.add(i));
                let b: uint8x16_t = vld1q_u8(bp.add(i));
                let is_alpha: uint8x16_t = vandq_u8(vcgeq_u8(b, v_a), vcleq_u8(b, v_z));
                let folded_a: uint8x16_t = vorrq_u8(a, vandq_u8(is_alpha, v_case));
                if vmaxvq_u8(veorq_u8(folded_a, b)) != 0 {
                    return false;
                }
                i += 16;
            }
            let tail: usize = len - 16;
            let a: uint8x16_t = vld1q_u8(ap.add(tail));
            let b: uint8x16_t = vld1q_u8(bp.add(tail));
            let is_alpha: uint8x16_t = vandq_u8(vcgeq_u8(b, v_a), vcleq_u8(b, v_z));
            let folded_a: uint8x16_t = vorrq_u8(a, vandq_u8(is_alpha, v_case));
            return vmaxvq_u8(veorq_u8(folded_a, b)) == 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(ASCII_CASE_BIT as i8);
            let v_am1: __m128i = _mm_set1_epi8((BYTE_LOWER_A - 1) as i8);
            let v_zp1: __m128i = _mm_set1_epi8((BYTE_LOWER_Z + 1) as i8);
            let mut i: usize = 0;
            while i + 16 < len {
                let a: __m128i = _mm_loadu_si128(ap.add(i).cast::<__m128i>());
                let b: __m128i = _mm_loadu_si128(bp.add(i).cast::<__m128i>());
                let is_alpha: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(b, v_am1), _mm_cmplt_epi8(b, v_zp1));
                let folded_a: __m128i = _mm_or_si128(a, _mm_and_si128(is_alpha, v_case));
                if _mm_movemask_epi8(_mm_cmpeq_epi8(folded_a, b)) != 0xFFFF {
                    return false;
                }
                i += 16;
            }
            let tail: usize = len - 16;
            let a: __m128i = _mm_loadu_si128(ap.add(tail).cast::<__m128i>());
            let b: __m128i = _mm_loadu_si128(bp.add(tail).cast::<__m128i>());
            let is_alpha: __m128i =
                _mm_and_si128(_mm_cmpgt_epi8(b, v_am1), _mm_cmplt_epi8(b, v_zp1));
            let folded_a: __m128i = _mm_or_si128(a, _mm_and_si128(is_alpha, v_case));
            return _mm_movemask_epi8(_mm_cmpeq_epi8(folded_a, b)) == 0xFFFF;
        }
    }
    if len >= 8 {
        let a0: u64 = u64::from_le(unsafe { ap.cast::<u64>().read_unaligned() });
        let b0: u64 = u64::from_le(unsafe { bp.cast::<u64>().read_unaligned() });
        let diff0: u64 = a0 ^ b0;
        if (diff0 & !SWAR_CASE_BIT) != 0 {
            return false;
        }
        if diff0 != 0 && !raw[..8].eq_ignore_ascii_case(&lower_expected[..8]) {
            return false;
        }
        if len == 8 {
            return true;
        }
        let tail: usize = len - 8;
        let a1: u64 = u64::from_le(unsafe { ap.add(tail).cast::<u64>().read_unaligned() });
        let b1: u64 = u64::from_le(unsafe { bp.add(tail).cast::<u64>().read_unaligned() });
        let diff1: u64 = a1 ^ b1;
        if (diff1 & !SWAR_CASE_BIT) != 0 {
            return false;
        }
        return diff1 == 0 || raw[tail..].eq_ignore_ascii_case(&lower_expected[tail..]);
    }
    raw.eq_ignore_ascii_case(lower_expected)
}

/// Validates and normalizes an exact path or segment-bounded prefix starting with `'/'`.
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix.
///
/// # Returns
///
/// - `Result<Box<str>, CorpError>` - Normalized path without trailing `'/'` (except `"/"`).
pub(crate) fn normalize_path(raw: &str) -> Result<Box<str>, CorpError> {
    if has_invalid_header_bytes_simd(raw.as_bytes()) {
        return Err(CorpError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return Err(CorpError::InvalidPath(raw.to_owned()));
    }
    if trimmed.len() > 1 {
        let stripped: &str = trimmed.trim_end_matches('/');
        if stripped.is_empty() {
            return Ok(ROOT_PATH.into());
        }
        return Ok(stripped.into());
    }
    Ok(ROOT_PATH.into())
}

/// Validates and normalizes a trusted origin string (`"https://host[:port]"` or `"http://host[:port]"`).
///
/// # Arguments
///
/// - `&str` - Raw configured trusted origin.
///
/// # Returns
///
/// - `Result<Box<str>, CorpError>` - Lowercased canonical origin without trailing `'/'` or default port.
pub(crate) fn normalize_trusted_origin(raw: &str) -> Result<Box<str>, CorpError> {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty()
        || trimmed.len() > MAX_ORIGIN_LEN
        || !is_valid_host_or_origin_bytes_simd(trimmed.as_bytes())
    {
        return Err(CorpError::InvalidOrigin(raw.to_owned()));
    }
    let lower: String = trimmed.to_ascii_lowercase();
    let (scheme, rest): (&str, &str) = if let Some(r) = lower.strip_prefix(SCHEME_HTTPS) {
        (SCHEME_HTTPS, r)
    } else if let Some(r) = lower.strip_prefix(SCHEME_HTTP) {
        (SCHEME_HTTP, r)
    } else {
        return Err(CorpError::InvalidOrigin(raw.to_owned()));
    };
    if rest.contains('/') {
        return Err(CorpError::InvalidOrigin(raw.to_owned()));
    }
    let normalized_host: &str = strip_default_port(rest, scheme == SCHEME_HTTPS);
    if normalized_host.is_empty() {
        return Err(CorpError::InvalidOrigin(raw.to_owned()));
    }
    let mut out: String = String::with_capacity(scheme.len() + normalized_host.len());
    out.push_str(scheme);
    out.push_str(normalized_host);
    Ok(out.into_boxed_str())
}

/// Validates and normalizes a trusted site/host suffix (`"example.com"` or `".example.com"`).
///
/// # Arguments
///
/// - `&str` - Raw configured trusted site hostname.
///
/// # Returns
///
/// - `Result<Box<str>, CorpError>` - Lowercased hostname without leading dot.
pub(crate) fn normalize_trusted_site(raw: &str) -> Result<Box<str>, CorpError> {
    let trimmed: &str = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > MAX_ORIGIN_LEN
        || trimmed.contains('/')
        || trimmed.contains(':')
        || !is_valid_host_or_origin_bytes_simd(trimmed.as_bytes())
    {
        return Err(CorpError::InvalidSite(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and normalizes a `Sec-Fetch-Mode` or `Sec-Fetch-Dest` token.
///
/// # Arguments
///
/// - `&str` - Raw configured token string.
///
/// # Returns
///
/// - `Result<Box<str>, CorpError>` - Lowercased token string.
pub(crate) fn normalize_fetch_token(raw: &str) -> Result<Box<str>, CorpError> {
    if has_invalid_header_bytes_simd(raw.as_bytes()) {
        return Err(CorpError::InvalidToken(raw.to_owned()));
    }
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !is_valid_host_or_origin_bytes_simd(trimmed.as_bytes())
    {
        return Err(CorpError::InvalidToken(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Strips default `:443` (when HTTPS) or `:80` (when HTTP) suffix from an authority slice.
///
/// # Arguments
///
/// - `&str` - Lowercased authority (`host` or `host:port`).
/// - `bool` - `true` for HTTPS (`:443`), `false` for HTTP (`:80`).
///
/// # Returns
///
/// - `&str` - Authority with default port stripped.
#[inline(always)]
pub(crate) fn strip_default_port(authority: &str, is_https: bool) -> &str {
    let default_port: &str = if is_https { PORT_HTTPS } else { PORT_HTTP };
    authority.strip_suffix(default_port).unwrap_or(authority)
}

/// Extracts hostname without port from an authority slice (handling IPv6 `[::1]:8080` brackets).
///
/// # Arguments
///
/// - `&str` - Authority string (`host` or `host:port`).
///
/// # Returns
///
/// - `&str` - Hostname portion without port.
#[inline(always)]
pub(crate) fn authority_host_only(authority: &str) -> &str {
    let bytes: &[u8] = authority.as_bytes();
    if bytes.first() == Some(&b'[') {
        if let Some(end) = bytes.iter().position(|&b: &u8| b == b']') {
            return &authority[..=end];
        }
        return authority;
    }
    match bytes.iter().position(|&b: &u8| b == BYTE_COLON) {
        Some(idx) => &authority[..idx],
        None => authority,
    }
}

/// Extracts the registrable site (eTLD+1) suffix of a hostname for Fetch `same-site` checks.
///
/// # Arguments
///
/// - `&'a str` - Hostname without port (for example `"cdn.app.example.co.uk"`).
///
/// # Returns
///
/// - `&'a str` - Registrable site slice (`"example.co.uk"`), or the full hostname for IP/single-label hosts.
#[inline]
pub(crate) fn registrable_site<'a>(host: &'a str) -> &'a str {
    let trimmed: &'a str = host.trim_end_matches('.');
    let bytes: &[u8] = trimmed.as_bytes();
    let is_numeric_host: bool = bytes
        .iter()
        .all(|&b: &u8| b.is_ascii_digit() || b == BYTE_DOT);
    if bytes.is_empty() || bytes[0] == b'[' || is_numeric_host {
        return trimmed;
    }
    let Some(last_dot) = bytes.iter().rposition(|&b: &u8| b == BYTE_DOT) else {
        return trimmed;
    };
    let Some(prev_dot) = bytes[..last_dot].iter().rposition(|&b: &u8| b == BYTE_DOT) else {
        return trimmed;
    };
    let last_two: &str = &trimmed[prev_dot + 1..];
    if MULTI_PART_PUBLIC_SUFFIXES
        .iter()
        .any(|&sfx: &&str| eq_ascii_icase_lower_simd(last_two.as_bytes(), sfx.as_bytes()))
    {
        match bytes[..prev_dot].iter().rposition(|&b: &u8| b == BYTE_DOT) {
            Some(third_dot) => &trimmed[third_dot + 1..],
            None => trimmed,
        }
    } else {
        last_two
    }
}

/// Parses a `Sec-Fetch-Site` header value case-insensitively into a [`SecFetchSite`] variant.
///
/// # Arguments
///
/// - `&str` - Raw `Sec-Fetch-Site` header value.
///
/// # Returns
///
/// - `SecFetchSite` - Parsed Fetch Metadata site relationship or `Invalid`.
#[inline(always)]
pub(crate) fn parse_sec_fetch_site(raw: &str) -> SecFetchSite {
    let trimmed: &str = raw.trim_ascii();
    let b: &[u8] = trimmed.as_bytes();
    match b.len() {
        4 if eq_ascii_icase_lower_simd(b, SITE_NONE.as_bytes()) => SecFetchSite::None,
        9 if eq_ascii_icase_lower_simd(b, CORP_SAME_SITE.as_bytes()) => SecFetchSite::SameSite,
        10 if eq_ascii_icase_lower_simd(b, SITE_CROSS_SITE.as_bytes()) => SecFetchSite::CrossSite,
        11 if eq_ascii_icase_lower_simd(b, CORP_SAME_ORIGIN.as_bytes()) => SecFetchSite::SameOrigin,
        _ => SecFetchSite::Invalid,
    }
}

/// Extracts `(is_https, authority)` from an `Origin` or `Referer` URL without heap allocation.
///
/// # Arguments
///
/// - `&'a str` - Raw `Origin` or `Referer` value.
/// - `bool` - `true` when parsing `Referer` (path allowed), `false` when parsing `Origin` (authority only).
///
/// # Returns
///
/// - `Option<(bool, &'a str)>` - Parsed `(is_https, authority)` or `None` when malformed.
#[inline]
pub(crate) fn parse_origin_or_referer_authority<'a>(
    raw: &'a str,
    allow_path: bool,
) -> Option<(bool, &'a str)> {
    let trimmed: &'a str = raw.trim_ascii();
    if trimmed.len() < 8 {
        return None;
    }
    let bytes: &[u8] = trimmed.as_bytes();
    let (is_https, rest): (bool, &'a str) = if bytes.len() > SCHEME_HTTPS.len()
        && eq_ascii_icase_lower_simd(&bytes[..SCHEME_HTTPS.len()], SCHEME_HTTPS.as_bytes())
    {
        (true, &trimmed[SCHEME_HTTPS.len()..])
    } else if eq_ascii_icase_lower_simd(&bytes[..SCHEME_HTTP.len()], SCHEME_HTTP.as_bytes()) {
        (false, &trimmed[SCHEME_HTTP.len()..])
    } else {
        return None;
    };
    let authority: &'a str = match rest.as_bytes().iter().position(|&b: &u8| b == BYTE_SLASH) {
        Some(slash_idx) if allow_path => &rest[..slash_idx],
        Some(_) => return None,
        None => rest,
    };
    if authority.is_empty() || !is_valid_host_or_origin_bytes_simd(authority.as_bytes()) {
        return None;
    }
    Some((is_https, authority))
}

/// Reports whether `path` matches a normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or begins with `prefix/`.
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
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Normalizes an incoming request path's trailing slash without allocating.
///
/// # Arguments
///
/// - `&'a str` - Incoming request path.
///
/// # Returns
///
/// - `&'a str` - Borrowed path without trailing `'/'` (preserving `"/"`).
#[inline(always)]
pub(crate) fn trim_trailing_slash<'a>(path: &'a str) -> &'a str {
    let b: &[u8] = path.as_bytes();
    if b.len() > 1 && b[b.len() - 1] == BYTE_SLASH {
        let trimmed: &'a str = path.trim_end_matches('/');
        if trimmed.is_empty() {
            ROOT_PATH
        } else {
            trimmed
        }
    } else {
        path
    }
}

/// Extracts all CORP-relevant request headers in a single pass on small header maps (`cap <= 16`).
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request headers.
///
/// # Returns
///
/// - `ScannedCorpHeaders<'a>` - Borrowed slices for `Sec-Fetch-*`, `Origin`, `Referer`, and `Host`.
#[inline]
pub(crate) fn scan_corp_headers<'a>(headers: &'a RequestHeaders) -> ScannedCorpHeaders<'a> {
    let mut out: ScannedCorpHeaders<'a> = ScannedCorpHeaders::default();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            match kb.len() {
                4 if kb == HOST.as_bytes() => out.host = vals.back().map(String::as_str),
                6 if kb == ORIGIN.as_bytes() => out.origin = vals.back().map(String::as_str),
                7 if kb == REFERER.as_bytes() => out.referer = vals.back().map(String::as_str),
                14 if kb == HEADER_SEC_FETCH_SITE.as_bytes() => {
                    out.sec_fetch_site = vals.back().map(String::as_str);
                }
                14 if kb == HEADER_SEC_FETCH_MODE.as_bytes() => {
                    out.sec_fetch_mode = vals.back().map(String::as_str);
                }
                14 if kb == HEADER_SEC_FETCH_DEST.as_bytes() => {
                    out.sec_fetch_dest = vals.back().map(String::as_str);
                }
                _ => {}
            }
        }
        return out;
    }
    out.host = headers
        .get(HOST)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.origin = headers
        .get(ORIGIN)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.referer = headers
        .get(REFERER)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.sec_fetch_site = headers
        .get(HEADER_SEC_FETCH_SITE)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.sec_fetch_mode = headers
        .get(HEADER_SEC_FETCH_MODE)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out.sec_fetch_dest = headers
        .get(HEADER_SEC_FETCH_DEST)
        .and_then(|v: &VecDeque<String>| v.back())
        .map(String::as_str);
    out
}

/// Builds a frozen HTTP/1.1 `403` or `400` full or `HEAD` rejection wire frame embedding CORP and `Vary` headers.
///
/// # Arguments
///
/// - `&[u8]` - HTTP/1.1 status line ending with `\r\n`.
/// - `CorpDirective` - Active `Cross-Origin-Resource-Policy` directive.
/// - `bool` - Whether `Vary: Origin, Sec-Fetch-Site` is emitted.
/// - `&str` - Rejection `Content-Type`.
/// - `&[u8]` - Rejection body payload.
/// - `bool` - `true` to omit body bytes for `HEAD` responses while retaining `Content-Length`.
///
/// # Returns
///
/// - `Arc<[u8]>` - Complete pre-serialized HTTP/1.1 wire frame.
pub(crate) fn build_frozen_corp_wire(
    status_line: &[u8],
    directive: CorpDirective,
    manage_vary: bool,
    content_type: &str,
    body: &[u8],
    is_head: bool,
) -> Arc<[u8]> {
    let dir_bytes: &[u8] = directive.as_str().as_bytes();
    let len_str: String = body.len().to_string();
    let mut out: Vec<u8> = Vec::with_capacity(256 + body.len());
    out.extend_from_slice(status_line);
    out.extend_from_slice(WIRE_HDR_CORP);
    out.extend_from_slice(dir_bytes);
    out.extend_from_slice(WIRE_CRLF);
    if manage_vary {
        out.extend_from_slice(WIRE_HDR_VARY);
        out.extend_from_slice(DEFAULT_VARY_VALUE.as_bytes());
        out.extend_from_slice(WIRE_CRLF);
    }
    out.extend_from_slice(WIRE_HDR_CONTENT_TYPE);
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(WIRE_CRLF);
    out.extend_from_slice(WIRE_HDR_CONTENT_LEN);
    out.extend_from_slice(len_str.as_bytes());
    out.extend_from_slice(WIRE_CRLF);
    out.extend_from_slice(WIRE_HDR_KEEP_ALIVE);
    out.extend_from_slice(WIRE_CRLF);
    if !is_head {
        out.extend_from_slice(body);
    }
    Arc::from(out)
}

/// Borrows the per-request [`CorpSummary`] stored in `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&CorpSummary>` - Borrowed summary reference if present.
#[inline]
pub(crate) fn find_corp_summary_ref(ctx: &Context) -> Option<&CorpSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = ATTR_CORP_SUMMARY_MAP_KEY.as_bytes();
        let tlen: usize = target.len();
        for (k, arc) in attrs.iter() {
            if k.len() == tlen && k.as_bytes() == target {
                return arc.downcast_ref::<CorpSummary>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_CORP_SUMMARY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CorpSummary>())
}

/// Upserts `summary` inside `ctx`, reusing the keep-alive attribute slot in place with zero heap allocation.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `CorpSummary` - Per-request evaluation summary to store.
#[inline]
pub(crate) fn upsert_corp_summary(ctx: &mut Context, summary: CorpSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = ATTR_CORP_SUMMARY_MAP_KEY.as_bytes();
        let tlen: usize = target.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == tlen && k.as_bytes() == target
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_CORP_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<CorpSummary>()
        {
            *existing = summary;
            return;
        }
        *slot = Arc::new(summary);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_CORP_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Stashes a staged async [`PendingWireKind`] inside `ctx`, reusing the keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `PendingWireKind` - Staged wire action to flush in async `handle`.
#[inline]
pub(crate) fn stash_pending_wire(ctx: &mut Context, kind: PendingWireKind) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = ATTR_CORP_PENDING_MAP_KEY.as_bytes();
        let tlen: usize = target.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == tlen && k.as_bytes() == target
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_CORP_PENDING_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<PendingCorpSlot>()
        {
            existing.kind = kind;
            return;
        }
        *slot = Arc::new(PendingCorpSlot { kind });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_CORP_PENDING_MAP_KEY.to_owned(),
        Arc::new(PendingCorpSlot { kind }),
    );
}

/// Consumes any staged [`PendingWireKind`] from `ctx`, resetting the slot to `PendingWireKind::None` for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `PendingWireKind` - Staged pending wire action or `PendingWireKind::None`.
#[inline]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> PendingWireKind {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return PendingWireKind::None;
    }
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target: &[u8] = ATTR_CORP_PENDING_MAP_KEY.as_bytes();
        let tlen: usize = target.len();
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.len() == tlen && k.as_bytes() == target
            })
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_CORP_PENDING_MAP_KEY)
    };
    if let Some(slot) = slot_opt
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingCorpSlot>()
    {
        let kind: PendingWireKind = existing.kind;
        existing.kind = PendingWireKind::None;
        return kind;
    }
    PendingWireKind::None
}

/// Checks whether a comma-separated `Vary` header value already contains `token` (case-insensitive) or `*`.
///
/// # Arguments
///
/// - `&str` - Existing `Vary` header value.
///
/// # Returns
///
/// - `(bool, bool, bool)` - `(has_wildcard, has_origin, has_sec_fetch_site)`.
#[inline]
pub(crate) fn inspect_vary_tokens(raw: &str) -> (bool, bool, bool) {
    let mut has_wild: bool = false;
    let mut has_origin: bool = false;
    let mut has_site: bool = false;
    for part in raw.split(BYTE_COMMA as char) {
        let tok: &str = part.trim_ascii();
        let tb: &[u8] = tok.as_bytes();
        if tok == VARY_WILDCARD {
            has_wild = true;
            break;
        } else if tb.len() == ORIGIN.len() && eq_ascii_icase_lower_simd(tb, ORIGIN.as_bytes()) {
            has_origin = true;
        } else if tb.len() == HEADER_SEC_FETCH_SITE.len()
            && eq_ascii_icase_lower_simd(tb, HEADER_SEC_FETCH_SITE.as_bytes())
        {
            has_site = true;
        }
    }
    (has_wild, has_origin, has_site)
}

/// Stamps `Cross-Origin-Resource-Policy` and optionally merges `Vary: Origin, Sec-Fetch-Site` onto `response` in a single small-map pass.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `CorpDirective` - Directive to emit.
/// - `bool` - Preserve pre-existing CORP header when `true`.
/// - `bool` - Merge `Origin` and `Sec-Fetch-Site` into `Vary` when `true`.
///
/// # Returns
///
/// - `(bool, bool)` - `(corp_header_emitted, vary_header_updated)`.
#[inline]
pub(crate) fn stamp_corp_and_vary_headers(
    response: &mut Response,
    directive: CorpDirective,
    skip_if_present: bool,
    manage_vary: bool,
) -> (bool, bool) {
    let dir_str: &str = directive.as_str();
    if response.get_headers().is_empty() {
        if manage_vary {
            response.set_headers_batch(&[
                (CROSS_ORIGIN_RESOURCE_POLICY, dir_str),
                (VARY, DEFAULT_VARY_VALUE),
            ]);
            return (true, true);
        }
        response.set_header(CROSS_ORIGIN_RESOURCE_POLICY, dir_str);
        return (true, false);
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let corp_bytes: &[u8] = CROSS_ORIGIN_RESOURCE_POLICY.as_bytes();
    let vary_bytes: &[u8] = VARY.as_bytes();
    let mut corp_seen: bool = false;
    let mut corp_emitted: bool = false;
    let mut vary_seen: bool = !manage_vary;
    let mut vary_updated: bool = false;
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter_mut() {
            let kb: &[u8] = k.as_bytes();
            let klen: usize = kb.len();
            if !corp_seen && klen == corp_bytes.len() && kb == corp_bytes {
                corp_seen = true;
                if !skip_if_present || vals.is_empty() {
                    if let Some(first) = vals.front_mut() {
                        if first.as_str() != dir_str {
                            first.clear();
                            first.push_str(dir_str);
                        }
                        vals.truncate(1);
                    } else {
                        vals.push_back(dir_str.to_owned());
                    }
                    corp_emitted = true;
                }
                if vary_seen {
                    break;
                }
            } else if !vary_seen && klen == vary_bytes.len() && kb == vary_bytes {
                vary_seen = true;
                vary_updated = merge_vary_deque(vals);
                if corp_seen {
                    break;
                }
            }
        }
    } else {
        if let Some(vals) = headers.get_mut(CROSS_ORIGIN_RESOURCE_POLICY) {
            corp_seen = true;
            if !skip_if_present || vals.is_empty() {
                if let Some(first) = vals.front_mut() {
                    if first.as_str() != dir_str {
                        first.clear();
                        first.push_str(dir_str);
                    }
                    vals.truncate(1);
                } else {
                    vals.push_back(dir_str.to_owned());
                }
                corp_emitted = true;
            }
        }
        if manage_vary && let Some(vals) = headers.get_mut(VARY) {
            vary_seen = true;
            vary_updated = merge_vary_deque(vals);
        }
    }
    if !corp_seen {
        response.set_header(CROSS_ORIGIN_RESOURCE_POLICY, dir_str);
        corp_emitted = true;
    }
    if !vary_seen {
        response.set_header(VARY, DEFAULT_VARY_VALUE);
        vary_updated = true;
    }
    (corp_emitted, vary_updated)
}

/// Merges `Origin` and `Sec-Fetch-Site` tokens into an existing `Vary` header `VecDeque` in place.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` response header values.
///
/// # Returns
///
/// - `bool` - `true` when at least one token was added.
#[inline]
fn merge_vary_deque(vals: &mut VecDeque<String>) -> bool {
    let Some(last) = vals.back_mut() else {
        vals.push_back(DEFAULT_VARY_VALUE.to_owned());
        return true;
    };
    let trimmed_empty: bool = last
        .as_bytes()
        .iter()
        .all(|&b: &u8| b == BYTE_SPACE || b == BYTE_TAB);
    if trimmed_empty {
        last.clear();
        last.push_str(DEFAULT_VARY_VALUE);
        return true;
    }
    let (has_wild, has_origin, has_site): (bool, bool, bool) = inspect_vary_tokens(last.as_str());
    if has_wild || (has_origin && has_site) {
        return false;
    }
    if !has_origin {
        last.push_str(COMMA_SPACE);
        last.push_str(VARY_TOKEN_ORIGIN);
    }
    if !has_site {
        last.push_str(COMMA_SPACE);
        last.push_str(VARY_TOKEN_SEC_FETCH_SITE);
    }
    true
}
