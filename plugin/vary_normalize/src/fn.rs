use super::*;

/// Returns the calling thread's cached telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Cache-line-aligned stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_index() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Returns the first byte index in `bytes` matching either `d1` or `d2` (or `bytes.len()` if absent),
/// accelerated via 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input ASCII header byte slice.
/// - `u8` - Primary delimiter byte (e.g. `b','`).
/// - `u8` - Secondary delimiter byte (e.g. `b';'`).
///
/// # Returns
///
/// - `usize` - Index of first matching delimiter, or `bytes.len()`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_delim_simd(bytes: &[u8], d1: u8, d2: u8) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vd1: uint8x16_t = vdupq_n_u8(d1);
            let vd2: uint8x16_t = vdupq_n_u8(d2);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vd1), vceqq_u8(chunk, vd2));
                if vmaxvq_u8(hit) != 0 {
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
            let vd1: __m128i = _mm_set1_epi8(d1 as i8);
            let vd2: __m128i = _mm_set1_epi8(d2 as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vd1), _mm_cmpeq_epi8(chunk, vd2));
                if _mm_movemask_epi8(hit) != 0 {
                    break;
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let b1: u64 = SWAR_LO_ONES * u64::from(d1);
        let b2: u64 = SWAR_LO_ONES * u64::from(d2);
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
            let x1: u64 = word ^ b1;
            let h1: u64 = x1.wrapping_sub(SWAR_LO_ONES) & !x1 & SWAR_HI_BITS;
            let x2: u64 = word ^ b2;
            let h2: u64 = x2.wrapping_sub(SWAR_LO_ONES) & !x2 & SWAR_HI_BITS;
            if (h1 | h2) != 0 {
                break;
            }
            idx += 8;
        }
    }
    while idx < len {
        let byte: u8 = bytes[idx];
        if byte == d1 || byte == d2 {
            return idx;
        }
        idx += 1;
    }
    len
}

/// Reports whether `bytes` contains any ASCII uppercase byte (`'A'..='Z'`) using
/// 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ASCII byte slice.
///
/// # Returns
///
/// - `bool` - `true` if at least one byte is in `b'A'..=b'Z'`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_ascii_upper_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let va: uint8x16_t = vdupq_n_u8(b'A');
            let vz: uint8x16_t = vdupq_n_u8(b'Z');
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, va), vcleq_u8(chunk, vz));
                if vmaxvq_u8(upper) != 0 {
                    return true;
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
            let vbelow_a: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vabove_z: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let ge_a: __m128i = _mm_cmpgt_epi8(chunk, vbelow_a);
                let le_z: __m128i = _mm_cmpgt_epi8(vabove_z, chunk);
                if _mm_movemask_epi8(_mm_and_si128(ge_a, le_z)) != 0 {
                    return true;
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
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
            let ascii_only: u64 = !word & SWAR_HI_BITS;
            let ge_a: u64 = word.wrapping_add(SWAR_UPPER_LOW_ADJ) & SWAR_HI_BITS;
            let gt_z: u64 = word.wrapping_add(SWAR_UPPER_HIGH_ADJ) & SWAR_HI_BITS;
            if (ascii_only & ge_a & !gt_z) != 0 {
                return true;
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx].is_ascii_uppercase() {
            return true;
        }
        idx += 1;
    }
    false
}

/// Reports whether `byte` is a valid RFC 9110 HTTP token byte (`tchar`).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when `byte` is allowed in an HTTP header name or token.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_http_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || byte == b'-'
        || byte == b'_'
        || byte == b'.'
        || byte == b'!'
        || byte == b'#'
        || byte == b'$'
        || byte == b'%'
        || byte == b'&'
        || byte == b'\''
        || byte == b'*'
        || byte == b'+'
        || byte == b'^'
        || byte == b'`'
        || byte == b'|'
        || byte == b'~'
}

/// Validates and normalizes an HTTP header/token name to lowercase ASCII.
///
/// # Arguments
///
/// - `&str` - Candidate header name or `Vary` token.
///
/// # Returns
///
/// - `Result<Box<str>, VaryNormalizeError>` - Lowercase token or [`VaryNormalizeError::InvalidHeaderName`].
pub(crate) fn normalize_header_token(raw: &str) -> Result<Box<str>, VaryNormalizeError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(is_http_token_byte) {
        return Err(VaryNormalizeError::InvalidHeaderName(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and normalizes a BCP 47 language tag (ASCII alphanumeric + `-`, e.g. `en`, `zh-hans`) to lowercase.
///
/// # Arguments
///
/// - `&str` - Candidate language tag.
///
/// # Returns
///
/// - `Result<Box<str>, VaryNormalizeError>` - Lowercase language tag or [`VaryNormalizeError::InvalidLanguageTag`].
pub(crate) fn normalize_language_tag(raw: &str) -> Result<Box<str>, VaryNormalizeError> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty()
        || bytes.len() > LANG_STACK_CAP
        || !bytes[0].is_ascii_alphabetic()
        || bytes[bytes.len() - 1] == b'-'
        || bytes
            .iter()
            .any(|b: &u8| !b.is_ascii_alphanumeric() && *b != b'-')
    {
        return Err(VaryNormalizeError::InvalidLanguageTag(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase().into_boxed_str())
}

/// Validates and normalizes a path pattern (strips trailing slashes except `"/"`).
///
/// # Arguments
///
/// - `&str` - Candidate path rule pattern.
///
/// # Returns
///
/// - `Result<Box<str>, VaryNormalizeError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_path_pattern(pattern: &str) -> Result<Box<str>, VaryNormalizeError> {
    if !pattern.starts_with('/')
        || pattern.contains('?')
        || pattern.contains('#')
        || pattern
            .bytes()
            .any(|byte: u8| byte < ASCII_VCHAR_MIN || byte == ASCII_DEL)
    {
        return Err(VaryNormalizeError::InvalidPathRule(pattern.to_owned()));
    }
    let trimmed: &str = pattern.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Reports whether `path` matches `prefix` on an exact path or segment (`/`) boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized prefix without trailing slash (except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    if path.len() < prefix.len() || !path.as_bytes().starts_with(prefix.as_bytes()) {
        return false;
    }
    path.len() == prefix.len() || path.as_bytes()[prefix.len()] == b'/'
}

/// Maps a known encoding token name to its bitmask flag.
///
/// # Arguments
///
/// - `&str` - Candidate encoding name (case-insensitive).
///
/// # Returns
///
/// - `Option<u8>` - Bitmask flag (`ENC_BIT_*`), or `None` if unknown.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encoding_name_to_bit(name: &str) -> Option<u8> {
    if name.eq_ignore_ascii_case(ENCODING_BR) {
        Some(ENC_BIT_BR)
    } else if name.eq_ignore_ascii_case(ENCODING_ZSTD) {
        Some(ENC_BIT_ZSTD)
    } else if name.eq_ignore_ascii_case(ENCODING_GZIP) || name.eq_ignore_ascii_case(ENCODING_X_GZIP)
    {
        Some(ENC_BIT_GZIP)
    } else if name.eq_ignore_ascii_case(ENCODING_DEFLATE) {
        Some(ENC_BIT_DEFLATE)
    } else if name.eq_ignore_ascii_case(ENCODING_IDENTITY) {
        Some(ENC_BIT_IDENTITY)
    } else {
        None
    }
}

/// Maps a single encoding bit flag back to its canonical lowercase token string.
///
/// # Arguments
///
/// - `u8` - Single `ENC_BIT_*` flag.
///
/// # Returns
///
/// - `&'static str` - Canonical encoding string.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn encoding_bit_to_name(bit: u8) -> &'static str {
    if bit == ENC_BIT_BR {
        ENCODING_BR
    } else if bit == ENC_BIT_ZSTD {
        ENCODING_ZSTD
    } else if bit == ENC_BIT_GZIP {
        ENCODING_GZIP
    } else {
        ENCODING_DEFLATE
    }
}

/// Compiles a configured `encoding_priority` list into deduplicated fixed-order bit flags.
///
/// # Arguments
///
/// - `&[String]` - Configured encoding preference list (empty uses default `[br, zstd, gzip, deflate]`).
///
/// # Returns
///
/// - `Result<CompiledEncodingOrder, VaryNormalizeError>` - Compiled order tuple or validation error.
pub(crate) fn compile_encoding_priority(
    list: &[String],
) -> Result<CompiledEncodingOrder, VaryNormalizeError> {
    if list.is_empty() {
        return Ok((
            DEFAULT_ENCODING_ORDER,
            ENCODING_PRIORITY_SLOTS,
            ENC_ALL_COMPRESSED,
            true,
        ));
    }
    let mut order: [u8; ENCODING_PRIORITY_SLOTS] = [0; ENCODING_PRIORITY_SLOTS];
    let mut len: usize = 0;
    let mut mask: u8 = 0;
    for raw in list {
        let trimmed: &str = raw.trim();
        let Some(bit) = encoding_name_to_bit(trimmed) else {
            return Err(VaryNormalizeError::InvalidEncodingPriority(raw.to_owned()));
        };
        if bit == ENC_BIT_IDENTITY {
            return Err(VaryNormalizeError::InvalidEncodingPriority(raw.to_owned()));
        }
        if (mask & bit) == 0 {
            mask |= bit;
            order[len] = bit;
            len += 1;
        }
    }
    let is_default: bool = len == ENCODING_PRIORITY_SLOTS && order == DEFAULT_ENCODING_ORDER;
    Ok((order, len, mask, is_default))
}

/// Parses an RFC 9110 `qvalue` (`0`..=`1` with up to 3 decimal digits) into milli-units (`0..=1000`).
///
/// Returns `None` on malformed weight strings.
///
/// # Arguments
///
/// - `&str` - Raw q-value token (e.g. `"0.8"`, `"1"`, `"0.000"`).
///
/// # Returns
///
/// - `Option<u16>` - Weight in `0..=1000`, or `None` if syntactically invalid.
pub(crate) fn parse_qvalue_millis(raw: &str) -> Option<u16> {
    let bytes: &[u8] = raw.trim().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes[0] == b'1' {
        if bytes.len() == 1 {
            return Some(1000);
        }
        if bytes[1] != b'.' || bytes.len() > 5 {
            return None;
        }
        if bytes[2..].iter().all(|b: &u8| *b == b'0') {
            return Some(1000);
        }
        return None;
    }
    if bytes[0] != b'0' {
        return None;
    }
    if bytes.len() == 1 {
        return Some(0);
    }
    if bytes[1] != b'.' || bytes.len() > 5 {
        return None;
    }
    let frac: &[u8] = &bytes[2..];
    let mut val: u16 = 0;
    let mut mult: u16 = 100;
    for &b in frac {
        if !b.is_ascii_digit() {
            return None;
        }
        val += u16::from(b - b'0') * mult;
        mult /= 10;
    }
    Some(val)
}

/// Extracts the q-value (`0..=1000`) from an HTTP parameter tail after the first `;`.
///
/// Defaults to `1000` when no `q=` parameter is present; treats invalid `q=` as `0`.
///
/// # Arguments
///
/// - `&str` - Semicolon-separated parameter tail (without the leading item token).
///
/// # Returns
///
/// - `u16` - Parsed weight in `0..=1000`.
pub(crate) fn extract_qvalue_millis(params: &str) -> u16 {
    let mut rest: &str = params;
    while !rest.is_empty() {
        let bytes: &[u8] = rest.as_bytes();
        let sep: usize = find_delim_simd(bytes, b';', b';');
        let part: &str = rest[..sep].trim();
        let pb: &[u8] = part.as_bytes();
        if pb.len() >= 2 && (pb[0] == b'q' || pb[0] == b'Q') && pb[1] == b'=' {
            return parse_qvalue_millis(&part[2..]).unwrap_or(0);
        }
        if sep >= rest.len() {
            break;
        }
        rest = &rest[sep + 1..];
    }
    1000
}

/// Parses an inbound `Accept-Encoding` header value into accepted and excluded bitmasks.
///
/// # Arguments
///
/// - `&str` - Raw `Accept-Encoding` header value.
///
/// # Returns
///
/// - `ParsedEncodingMasks` - `(accepted_mask, excluded_mask, wildcard_accepted, wildcard_excluded)`.
pub(crate) fn parse_accept_encoding_masks(raw: &str) -> ParsedEncodingMasks {
    let mut accepted: u8 = 0;
    let mut excluded: u8 = 0;
    let mut wildcard_accepted: bool = false;
    let mut wildcard_excluded: bool = false;
    let mut rest: &str = raw;
    while !rest.is_empty() {
        let bytes: &[u8] = rest.as_bytes();
        let comma: usize = find_delim_simd(bytes, b',', b',');
        let item: &str = rest[..comma].trim();
        if !item.is_empty() {
            let semi: usize = find_delim_simd(item.as_bytes(), b';', b';');
            let token: &str = item[..semi].trim();
            let q: u16 = if semi < item.len() {
                extract_qvalue_millis(&item[semi + 1..])
            } else {
                1000
            };
            if token == VARY_WILDCARD {
                if q > 0 {
                    wildcard_accepted = true;
                } else {
                    wildcard_excluded = true;
                }
            } else if let Some(bit) = encoding_name_to_bit(token) {
                if q > 0 {
                    accepted |= bit;
                } else {
                    excluded |= bit;
                }
            }
        }
        if comma >= rest.len() {
            break;
        }
        rest = &rest[comma + 1..];
    }
    (accepted, excluded, wildcard_accepted, wildcard_excluded)
}

/// Resolves a default-order compressed encoding bitmask to a frozen static string when common.
///
/// # Arguments
///
/// - `u8` - Non-zero bitmask of accepted compressed encodings (`ENC_BIT_*`).
///
/// # Returns
///
/// - `Option<&'static str>` - Frozen static string for common combinations, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn static_default_encoding_list(mask: u8) -> Option<&'static str> {
    if mask == ENC_BIT_BR {
        Some(ENCODING_BR)
    } else if mask == ENC_BIT_ZSTD {
        Some(ENCODING_ZSTD)
    } else if mask == ENC_BIT_GZIP {
        Some(ENCODING_GZIP)
    } else if mask == ENC_BIT_DEFLATE {
        Some(ENCODING_DEFLATE)
    } else if mask == (ENC_BIT_BR | ENC_BIT_GZIP) {
        Some(STATIC_AE_BR_GZIP)
    } else if mask == ((ENC_BIT_BR | ENC_BIT_ZSTD) | ENC_BIT_GZIP) {
        Some(STATIC_AE_BR_ZSTD_GZIP)
    } else if mask == ((ENC_BIT_BR | ENC_BIT_GZIP) | ENC_BIT_DEFLATE) {
        Some(STATIC_AE_BR_GZIP_DEFLATE)
    } else if mask == ENC_ALL_COMPRESSED {
        Some(STATIC_AE_BR_ZSTD_GZIP_DEFLATE)
    } else if mask == (ENC_BIT_GZIP | ENC_BIT_DEFLATE) {
        Some(STATIC_AE_GZIP_DEFLATE)
    } else if mask == (ENC_BIT_ZSTD | ENC_BIT_GZIP) {
        Some(STATIC_AE_ZSTD_GZIP)
    } else {
        None
    }
}

/// Normalizes an inbound `Accept-Encoding` header value according to `inner`.
///
/// # Arguments
///
/// - `&VaryNormalizeEngineInner` - Compiled immutable engine configuration.
/// - `&str` - Raw inbound `Accept-Encoding` header value.
///
/// # Returns
///
/// - `VaryEmittedValue` - Canonical normalized `Accept-Encoding` header string.
pub(crate) fn normalize_accept_encoding_value(
    inner: &VaryNormalizeEngineInner,
    raw: &str,
) -> VaryEmittedValue {
    let (accepted, excluded, wildcard_accepted, _wildcard_excluded): ParsedEncodingMasks =
        parse_accept_encoding_masks(raw);
    let mut effective: u8 = accepted & inner.encoding_supported_mask;
    if wildcard_accepted {
        effective |= inner.encoding_supported_mask & !excluded;
    }
    effective &= !excluded;
    if effective == 0 {
        return VaryEmittedValue::Static(ENCODING_IDENTITY);
    }
    if inner.accept_encoding_mode == AcceptEncodingMode::BestSingle {
        for &bit in inner.encoding_order.iter().take(inner.encoding_order_len) {
            if (effective & bit) != 0 {
                return VaryEmittedValue::Static(encoding_bit_to_name(bit));
            }
        }
    }
    if inner.encoding_is_default_order
        && let Some(frozen) = static_default_encoding_list(effective)
    {
        return VaryEmittedValue::Static(frozen);
    }
    let mut out: String = String::with_capacity(24);
    for &bit in inner.encoding_order.iter().take(inner.encoding_order_len) {
        if (effective & bit) != 0 {
            if !out.is_empty() {
                out.push_str(TOKEN_SEP);
            }
            out.push_str(encoding_bit_to_name(bit));
        }
    }
    VaryEmittedValue::Owned(out)
}

/// Extracts the primary language subtag (before the first `-`) from a lowercase language tag.
///
/// # Arguments
///
/// - `&str` - Lowercase BCP 47 language tag (e.g. `"en-us"`).
///
/// # Returns
///
/// - `&str` - Primary subtag (e.g. `"en"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn primary_language_subtag(tag: &str) -> &str {
    match tag.find('-') {
        Some(pos) => &tag[..pos],
        None => tag,
    }
}

/// Validates a candidate `Accept-Language` tag and copies its lowercase form into `stack`.
///
/// # Arguments
///
/// - `&str` - Raw candidate language tag.
/// - `&'a mut [u8; LANG_STACK_CAP]` - Stack buffer for lowercase normalization.
///
/// # Returns
///
/// - `Option<&'a str>` - Validated lowercase tag slice, or `None` if invalid.
pub(crate) fn lowercase_valid_lang_stack<'a>(
    raw: &str,
    stack: &'a mut [u8; LANG_STACK_CAP],
) -> Option<&'a str> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > LANG_STACK_CAP
        || !bytes[0].is_ascii_alphabetic()
        || bytes[bytes.len() - 1] == b'-'
    {
        return None;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_alphanumeric() && b != b'-' {
            return None;
        }
        stack[idx] = b.to_ascii_lowercase();
    }
    // SAFETY: Every byte was verified ASCII alphanumeric or `-`.
    Some(unsafe { from_utf8_unchecked(&stack[..bytes.len()]) })
}

/// Normalizes an inbound `Accept-Language` header value according to `inner`.
///
/// # Arguments
///
/// - `&VaryNormalizeEngineInner` - Compiled immutable engine configuration.
/// - `&str` - Raw inbound `Accept-Language` header value.
///
/// # Returns
///
/// - `Option<String>` - Canonical normalized language tag, or `None` if no match and no fallback.
pub(crate) fn normalize_accept_language_value(
    inner: &VaryNormalizeEngineInner,
    raw: &str,
) -> Option<String> {
    let mut best_q: u16 = 0;
    let mut best_tag: Option<String> = None;
    let mut wildcard_q: u16 = 0;
    let mut rest: &str = raw;
    let mut stack: [u8; LANG_STACK_CAP] = [0u8; LANG_STACK_CAP];
    while !rest.is_empty() {
        let bytes: &[u8] = rest.as_bytes();
        let comma: usize = find_delim_simd(bytes, b',', b',');
        let item: &str = rest[..comma].trim();
        if !item.is_empty() {
            let semi: usize = find_delim_simd(item.as_bytes(), b';', b';');
            let token: &str = item[..semi].trim();
            let q: u16 = if semi < item.len() {
                extract_qvalue_millis(&item[semi + 1..])
            } else {
                1000
            };
            if q > 0 {
                if token == VARY_WILDCARD {
                    if q > wildcard_q {
                        wildcard_q = q;
                    }
                } else if let Some(lower) = lowercase_valid_lang_stack(token, &mut stack) {
                    let primary: &str = primary_language_subtag(lower);
                    let candidate: Option<&str> = match inner.accept_language_mode {
                        AcceptLanguageMode::PrimaryTag => Some(primary),
                        AcceptLanguageMode::Allowlist => {
                            let mut found: Option<&str> = None;
                            for allowed in inner.allowed_languages.iter() {
                                if allowed.as_ref() == lower {
                                    found = Some(allowed.as_ref());
                                    break;
                                }
                            }
                            if found.is_none() {
                                for allowed in inner.allowed_languages.iter() {
                                    if primary_language_subtag(allowed.as_ref()) == primary {
                                        found = Some(allowed.as_ref());
                                        break;
                                    }
                                }
                            }
                            found
                        }
                        AcceptLanguageMode::Disabled => None,
                    };
                    if let Some(matched) = candidate
                        && q > best_q
                    {
                        best_q = q;
                        best_tag = Some(matched.to_owned());
                    }
                }
            }
        }
        if comma >= rest.len() {
            break;
        }
        rest = &rest[comma + 1..];
    }
    if best_tag.is_some() {
        return best_tag;
    }
    if wildcard_q > 0
        && inner.accept_language_mode == AcceptLanguageMode::Allowlist
        && let Some(first) = inner.allowed_languages.first()
    {
        return Some(first.as_ref().to_owned());
    }
    inner.fallback_language.as_deref().map(str::to_owned)
}

/// Reports whether `haystack` contains `needle` as a contiguous byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Lowercased byte slice to search.
/// - `&[u8]` - Lowercase pattern slice.
///
/// # Returns
///
/// - `bool` - `true` when `needle` occurs inside `haystack`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len()
        && haystack
            .windows(needle.len())
            .any(|window: &[u8]| window == needle)
}

/// Classifies an inbound `User-Agent` string into a bounded [`DeviceClass`] without heap allocation
/// for typical user agents (`<= 256` bytes).
///
/// # Arguments
///
/// - `&str` - Raw inbound `User-Agent` header value.
///
/// # Returns
///
/// - `DeviceClass` - Classified coarse device bucket (`Bot`, `Tablet`, `Mobile`, or `Desktop`).
pub(crate) fn classify_user_agent(ua: &str) -> DeviceClass {
    let bytes: &[u8] = ua.as_bytes();
    if bytes.is_empty() {
        return DeviceClass::Desktop;
    }
    let mut stack: [u8; UA_STACK_CAP] = [0u8; UA_STACK_CAP];
    let mut heap_lower: Vec<u8> = Vec::new();
    let lower: &[u8] = if !has_ascii_upper_simd(bytes) {
        bytes
    } else if bytes.len() <= UA_STACK_CAP {
        for (idx, &b) in bytes.iter().enumerate() {
            stack[idx] = b.to_ascii_lowercase();
        }
        &stack[..bytes.len()]
    } else {
        heap_lower.reserve(bytes.len());
        for &b in bytes {
            heap_lower.push(b.to_ascii_lowercase());
        }
        heap_lower.as_slice()
    };
    for &pat in BOT_PATTERNS {
        if contains_bytes(lower, pat) {
            return DeviceClass::Bot;
        }
    }
    for &pat in TABLET_PATTERNS {
        if contains_bytes(lower, pat) {
            return DeviceClass::Tablet;
        }
    }
    let has_mobile: bool = MOBILE_PATTERNS
        .iter()
        .any(|pat: &&[u8]| contains_bytes(lower, pat));
    if contains_bytes(lower, ANDROID_PATTERN) {
        if has_mobile {
            return DeviceClass::Mobile;
        }
        return DeviceClass::Tablet;
    }
    if has_mobile {
        return DeviceClass::Mobile;
    }
    DeviceClass::Desktop
}

/// Replaces a single-value request header in place, skipping mutation when already equal.
///
/// # Arguments
///
/// - `&mut RequestHeaders` - Request header map to update.
/// - `&str` - Lowercase header key.
/// - `&str` - Canonical replacement header value.
pub(crate) fn set_request_header_in_place(headers: &mut RequestHeaders, key: &str, value: &str) {
    if let Some(existing) = headers.get_mut(key) {
        if existing.len() == 1 && existing[0].as_str() == value {
            return;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key.to_owned(), deque);
}

/// Formats a lowercase HTTP header token into canonical HTTP Title-Case (e.g. `accept-encoding` -> `Accept-Encoding`).
///
/// # Arguments
///
/// - `&str` - Lowercase header token.
/// - `&mut String` - Destination string buffer.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn push_title_case_token(lower: &str, out: &mut String) {
    let mut cap_next: bool = true;
    for byte in lower.bytes() {
        if cap_next {
            out.push(byte.to_ascii_uppercase() as char);
            cap_next = false;
        } else {
            out.push(byte as char);
            if byte == b'-' {
                cap_next = true;
            }
        }
    }
}

/// Resolves common 1-, 2-, or 3-token sorted lowercase `Vary` sets to frozen static strings.
///
/// # Arguments
///
/// - `&[&str]` - Sorted deduplicated lowercase `Vary` tokens.
/// - `VaryCaseStyle` - Target output casing style.
///
/// # Returns
///
/// - `Option<&'static str>` - Frozen static string on fast-path match, or `None`.
pub(crate) fn match_static_vary_fast(
    tokens: &[&str],
    style: VaryCaseStyle,
) -> Option<&'static str> {
    let is_title: bool = style == VaryCaseStyle::CanonicalTitle;
    match tokens.len() {
        1 => {
            let t0: &str = tokens[0];
            if t0 == TOKEN_ACCEPT_ENCODING {
                Some(if is_title {
                    STATIC_VARY_TITLE_AE
                } else {
                    TOKEN_ACCEPT_ENCODING
                })
            } else if t0 == TOKEN_ACCEPT_LANGUAGE {
                Some(if is_title {
                    STATIC_VARY_TITLE_AL
                } else {
                    TOKEN_ACCEPT_LANGUAGE
                })
            } else if t0 == TOKEN_ORIGIN {
                Some(if is_title {
                    STATIC_VARY_TITLE_ORIGIN
                } else {
                    TOKEN_ORIGIN
                })
            } else {
                None
            }
        }
        2 => {
            let t0: &str = tokens[0];
            let t1: &str = tokens[1];
            if t0 == TOKEN_ACCEPT_ENCODING && t1 == TOKEN_ACCEPT_LANGUAGE {
                Some(if is_title {
                    STATIC_VARY_TITLE_AE_AL
                } else {
                    STATIC_VARY_LOWER_AE_AL
                })
            } else if t0 == TOKEN_ACCEPT_ENCODING && t1 == TOKEN_ORIGIN {
                Some(if is_title {
                    STATIC_VARY_TITLE_AE_ORIGIN
                } else {
                    STATIC_VARY_LOWER_AE_ORIGIN
                })
            } else if t0 == TOKEN_ACCEPT_LANGUAGE && t1 == TOKEN_ORIGIN {
                Some(if is_title {
                    STATIC_VARY_TITLE_AL_ORIGIN
                } else {
                    STATIC_VARY_LOWER_AL_ORIGIN
                })
            } else {
                None
            }
        }
        3 => {
            if tokens[0] == TOKEN_ACCEPT_ENCODING
                && tokens[1] == TOKEN_ACCEPT_LANGUAGE
                && tokens[2] == TOKEN_ORIGIN
            {
                Some(if is_title {
                    STATIC_VARY_TITLE_AE_AL_ORIGIN
                } else {
                    STATIC_VARY_LOWER_AE_AL_ORIGIN
                })
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Inserts a lowercase token into the stack-backed deduplicated token table, spilling to `heap` if full.
///
/// # Arguments
///
/// - `&str` - Validated lowercase token.
/// - `&mut [u8; VARY_STACK_BYTES]` - Contiguous stack byte arena.
/// - `&mut usize` - Active byte length inside the stack arena.
/// - `&mut [(usize, usize); VARY_STACK_TOKENS]` - `(start, end)` token spans in the stack arena.
/// - `&mut usize` - Active count of tokens in the stack span table.
/// - `&mut Option<Vec<String>>` - Overflow vector allocated only when stack capacity is exceeded.
///
/// # Returns
///
/// - `bool` - `true` if inserted as a new unique token, `false` if already present.
pub(crate) fn insert_unique_vary_token(
    lower: &str,
    arena: &mut [u8; VARY_STACK_BYTES],
    arena_len: &mut usize,
    spans: &mut [(usize, usize); VARY_STACK_TOKENS],
    span_len: &mut usize,
    heap: &mut Option<Vec<String>>,
) -> bool {
    if let Some(vec) = heap.as_mut() {
        if vec
            .iter()
            .any(|existing: &String| existing.as_str() == lower)
        {
            return false;
        }
        vec.push(lower.to_owned());
        return true;
    }
    let target: &[u8] = lower.as_bytes();
    for &(start, end) in spans.iter().take(*span_len) {
        if &arena[start..end] == target {
            return false;
        }
    }
    if *span_len < VARY_STACK_TOKENS && *arena_len + target.len() <= VARY_STACK_BYTES {
        let start: usize = *arena_len;
        let end: usize = start + target.len();
        arena[start..end].copy_from_slice(target);
        *arena_len = end;
        spans[*span_len] = (start, end);
        *span_len += 1;
        return true;
    }
    let mut spilled: Vec<String> = Vec::with_capacity(*span_len + 4);
    for &(start, end) in spans.iter().take(*span_len) {
        // SAFETY: Every byte stored in `arena[start..end]` passed `is_http_token_byte` (pure ASCII).
        let s: &str = unsafe { from_utf8_unchecked(&arena[start..end]) };
        spilled.push(s.to_owned());
    }
    spilled.push(lower.to_owned());
    *heap = Some(spilled);
    true
}

/// Normalizes all existing `Vary` response headers, configured strip/append rules, and dynamic extras.
///
/// # Arguments
///
/// - `&VaryNormalizeEngineInner` - Compiled immutable engine configuration.
/// - `&ResponseHeaders` - Current response headers map.
/// - `&[String]` - Optional extra lowercase `Vary` tokens requested dynamically via `Context`.
///
/// # Returns
///
/// - `VaryNormalizeOutcome` - Emitted header value and telemetry deltas.
pub(crate) fn normalize_response_vary_headers(
    inner: &VaryNormalizeEngineInner,
    headers: &ResponseHeaders,
    dynamic_extras: &[String],
) -> VaryNormalizeOutcome {
    let mut arena: [u8; VARY_STACK_BYTES] = [0u8; VARY_STACK_BYTES];
    let mut arena_len: usize = 0;
    let mut spans: [(usize, usize); VARY_STACK_TOKENS] = [(0, 0); VARY_STACK_TOKENS];
    let mut span_len: usize = 0;
    let mut heap: Option<Vec<String>> = None;
    let mut has_wildcard: bool = false;
    let mut stripped_count: u64 = 0;
    let mut appended_count: u64 = 0;
    let mut tmp_lower: [u8; LANG_STACK_CAP] = [0u8; LANG_STACK_CAP];
    let mut tmp_heap: String = String::new();
    for (name, values) in headers.iter() {
        if name.len() != VARY_HEADER_NAME.len() || !name.eq_ignore_ascii_case(VARY_HEADER_NAME) {
            continue;
        }
        for raw_val in values.iter() {
            let mut rest: &str = raw_val.as_str();
            while !rest.is_empty() {
                let comma: usize = find_delim_simd(rest.as_bytes(), b',', b',');
                let token: &str = rest[..comma].trim();
                if token == VARY_WILDCARD {
                    has_wildcard = true;
                } else if !token.is_empty() && token.bytes().all(is_http_token_byte) {
                    let tb: &[u8] = token.as_bytes();
                    let lower: &str = if !has_ascii_upper_simd(tb) {
                        token
                    } else if tb.len() <= LANG_STACK_CAP {
                        for (idx, &b) in tb.iter().enumerate() {
                            tmp_lower[idx] = b.to_ascii_lowercase();
                        }
                        // SAFETY: Every byte passed `is_http_token_byte` (pure ASCII).
                        unsafe { from_utf8_unchecked(&tmp_lower[..tb.len()]) }
                    } else {
                        tmp_heap.clear();
                        tmp_heap.push_str(token);
                        tmp_heap.make_ascii_lowercase();
                        tmp_heap.as_str()
                    };
                    if inner.strip_vary_tokens.contains(lower) {
                        stripped_count += 1;
                    } else {
                        let _: bool = insert_unique_vary_token(
                            lower,
                            &mut arena,
                            &mut arena_len,
                            &mut spans,
                            &mut span_len,
                            &mut heap,
                        );
                    }
                }
                if comma >= rest.len() {
                    break;
                }
                rest = &rest[comma + 1..];
            }
        }
    }
    if has_wildcard {
        return (
            Some(VaryEmittedValue::Static(VARY_WILDCARD)),
            true,
            stripped_count,
            0,
            true,
        );
    }
    for req_tok in inner.append_vary_tokens.iter() {
        if insert_unique_vary_token(
            req_tok.as_ref(),
            &mut arena,
            &mut arena_len,
            &mut spans,
            &mut span_len,
            &mut heap,
        ) {
            appended_count += 1;
        }
    }
    for extra in dynamic_extras {
        if extra == VARY_WILDCARD {
            return (
                Some(VaryEmittedValue::Static(VARY_WILDCARD)),
                true,
                stripped_count,
                appended_count,
                true,
            );
        }
        if !inner.strip_vary_tokens.contains(extra.as_str())
            && insert_unique_vary_token(
                extra.as_str(),
                &mut arena,
                &mut arena_len,
                &mut spans,
                &mut span_len,
                &mut heap,
            )
        {
            appended_count += 1;
        }
    }
    if let Some(mut spilled) = heap {
        spilled.sort_unstable();
        let mut out: String = String::with_capacity(spilled.len() * 16);
        for (idx, tok) in spilled.iter().enumerate() {
            if idx > 0 {
                out.push_str(TOKEN_SEP);
            }
            if inner.vary_case_style == VaryCaseStyle::CanonicalTitle {
                push_title_case_token(tok.as_str(), &mut out);
            } else {
                out.push_str(tok.as_str());
            }
        }
        return (
            Some(VaryEmittedValue::Owned(out)),
            false,
            stripped_count,
            appended_count,
            false,
        );
    }
    if span_len == 0 {
        return (None, false, stripped_count, appended_count, false);
    }
    let mut slices: [&str; VARY_STACK_TOKENS] = [""; VARY_STACK_TOKENS];
    for (idx, &(start, end)) in spans.iter().take(span_len).enumerate() {
        // SAFETY: Every byte stored in `arena[start..end]` passed `is_http_token_byte` (pure ASCII).
        slices[idx] = unsafe { from_utf8_unchecked(&arena[start..end]) };
    }
    let active: &mut [&str] = &mut slices[..span_len];
    active.sort_unstable();
    if let Some(frozen) = match_static_vary_fast(active, inner.vary_case_style) {
        return (
            Some(VaryEmittedValue::Static(frozen)),
            false,
            stripped_count,
            appended_count,
            true,
        );
    }
    let mut out: String = String::with_capacity(arena_len + span_len * 2);
    for (idx, &tok) in active.iter().enumerate() {
        if idx > 0 {
            out.push_str(TOKEN_SEP);
        }
        if inner.vary_case_style == VaryCaseStyle::CanonicalTitle {
            push_title_case_token(tok, &mut out);
        } else {
            out.push_str(tok);
        }
    }
    (
        Some(VaryEmittedValue::Owned(out)),
        false,
        stripped_count,
        appended_count,
        false,
    )
}

/// Removes all case-insensitive `Vary` entries from `response` and optionally writes the canonical value.
///
/// # Arguments
///
/// - `&mut Response` - Outbound response to mutate.
/// - `Option<&str>` - Canonical `Vary` value to set, or `None` to leave removed.
pub(crate) fn replace_response_vary(response: &mut Response, value: Option<&str>) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let mut non_canonical_keys: Vec<String> = Vec::new();
    for key in headers.keys() {
        if key.len() == VARY_HEADER_NAME.len()
            && key.eq_ignore_ascii_case(VARY_HEADER_NAME)
            && key.as_str() != VARY_HEADER_NAME
        {
            non_canonical_keys.push(key.clone());
        }
    }
    for key in non_canonical_keys {
        let _: Option<VecDeque<String>> = headers.remove(&key);
    }
    match value {
        Some(val) => {
            response.set_header(VARY_HEADER_NAME, val);
        }
        None => {
            let _: Option<VecDeque<String>> = response.get_mut_headers().remove(VARY_HEADER_NAME);
        }
    }
}
