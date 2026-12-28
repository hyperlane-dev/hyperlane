use super::*;

/// Sets the bit corresponding to `byte` in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether the bit corresponding to `byte` is set in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - 256-bit mask.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask256_has(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Borrows the last value of lowercase request header `key` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(request: &'a Request, key: &str) -> Option<&'a str> {
    request
        .get_headers()
        .get(key)
        .and_then(VecDeque::back)
        .map(String::as_str)
}

/// Extracts all requested negotiation headers in a single pass on small header maps.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `u8` - Active `VARY_BIT_*` bitmask for the matched profile.
///
/// # Returns
///
/// - `ScannedNegHeaders<'a>` - Borrowed negotiation header slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_neg_headers<'a>(request: &'a Request, vary_mask: u8) -> ScannedNegHeaders<'a> {
    let mut out: ScannedNegHeaders<'a> = ScannedNegHeaders::default();
    let headers: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_headers();
    if headers.is_empty() {
        return out;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (name, vals) in headers.iter() {
            match name.len() {
                6 if (vary_mask & VARY_BIT_ACCEPT) != 0 && name.as_str() == ACCEPT => {
                    out.accept = vals.back().map(String::as_str);
                }
                14 if (vary_mask & VARY_BIT_ACCEPT_CHARSET) != 0
                    && name.as_str() == ACCEPT_CHARSET =>
                {
                    out.accept_charset = vals.back().map(String::as_str);
                }
                15 => {
                    if (vary_mask & VARY_BIT_ACCEPT_LANGUAGE) != 0
                        && name.as_str() == ACCEPT_LANGUAGE
                    {
                        out.accept_language = vals.back().map(String::as_str);
                    } else if (vary_mask & VARY_BIT_ACCEPT_ENCODING) != 0
                        && name.as_str() == ACCEPT_ENCODING
                    {
                        out.accept_encoding = vals.back().map(String::as_str);
                    }
                }
                _ => {}
            }
        }
        return out;
    }
    if (vary_mask & VARY_BIT_ACCEPT) != 0 {
        out.accept = request_header_back(request, ACCEPT);
    }
    if (vary_mask & VARY_BIT_ACCEPT_LANGUAGE) != 0 {
        out.accept_language = request_header_back(request, ACCEPT_LANGUAGE);
    }
    if (vary_mask & VARY_BIT_ACCEPT_ENCODING) != 0 {
        out.accept_encoding = request_header_back(request, ACCEPT_ENCODING);
    }
    if (vary_mask & VARY_BIT_ACCEPT_CHARSET) != 0 {
        out.accept_charset = request_header_back(request, ACCEPT_CHARSET);
    }
    out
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

/// Updates an `Option<String>` field in place from `src`, avoiding heap allocations when capacity suffices.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string slot.
/// - `Option<&str>` - Desired value slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn assign_opt_str(dst: &mut Option<String>, src: Option<&str>) {
    match (dst, src) {
        (Some(existing), Some(val)) => {
            if existing.as_str() != val {
                existing.clear();
                existing.push_str(val);
            }
        }
        (slot, Some(val)) => {
            *slot = Some(val.to_owned());
        }
        (slot, None) => {
            *slot = None;
        }
    }
}

/// Stores an [`ArcAnySendSync`] attribute reference inside `ctx`, skipping atomic refcount churn when unchanged.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `&ArcAnySendSync` - Shared attribute payload reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reusing_slot_ref(ctx: &mut Context, map_key: &str, value: &ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, map_key) {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
    }
}

/// Inserts or updates a [`Context`] attribute slot reusing the existing key on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Shared attribute payload.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reusing_slot(ctx: &mut Context, map_key: &str, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, map_key) {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Writes a [`NegotiationResult`] into `ctx`, mutating any unique existing keep-alive `Arc` in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&NegotiationDraft<'_>` - Borrowed negotiated dimension selections.
/// - `&CompiledProfile` - Matched profile metadata.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_negotiation_result_reusing_slot(
    ctx: &mut Context,
    draft: &NegotiationDraft<'_>,
    profile: &CompiledProfile,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = find_attr_slot_mut(attrs, NEGOTIATION_ATTR_MAP_KEY) {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<NegotiationResult>()
        {
            assign_opt_str(&mut existing.media_type, draft.media_type);
            existing.media_quality = draft.media_quality;
            assign_opt_str(&mut existing.language, draft.language);
            existing.language_quality = draft.language_quality;
            assign_opt_str(&mut existing.encoding, draft.encoding);
            existing.encoding_quality = draft.encoding_quality;
            assign_opt_str(&mut existing.charset, draft.charset);
            existing.charset_quality = draft.charset_quality;
            existing.vary_mask = profile.vary_mask;
            existing.used_fallback = draft.used_fallback;
            assign_opt_str(&mut existing.vary_header, profile.vary_header.as_deref());
            existing.set_content_type = profile.set_content_type;
            existing.set_content_language = profile.set_content_language;
            return;
        }
        *slot = Arc::new(NegotiationResult {
            media_type: draft.media_type.map(str::to_owned),
            media_quality: draft.media_quality,
            language: draft.language.map(str::to_owned),
            language_quality: draft.language_quality,
            encoding: draft.encoding.map(str::to_owned),
            encoding_quality: draft.encoding_quality,
            charset: draft.charset.map(str::to_owned),
            charset_quality: draft.charset_quality,
            vary_mask: profile.vary_mask,
            used_fallback: draft.used_fallback,
            vary_header: profile.vary_header.clone(),
            set_content_type: profile.set_content_type,
            set_content_language: profile.set_content_language,
        });
        return;
    }
    let result: NegotiationResult = NegotiationResult {
        media_type: draft.media_type.map(str::to_owned),
        media_quality: draft.media_quality,
        language: draft.language.map(str::to_owned),
        language_quality: draft.language_quality,
        encoding: draft.encoding.map(str::to_owned),
        encoding_quality: draft.encoding_quality,
        charset: draft.charset.map(str::to_owned),
        charset_quality: draft.charset_quality,
        vary_mask: profile.vary_mask,
        used_fallback: draft.used_fallback,
        vary_header: profile.vary_header.clone(),
        set_content_type: profile.set_content_type,
        set_content_language: profile.set_content_language,
    };
    let _: Option<ArcAnySendSync> =
        attrs.insert(NEGOTIATION_ATTR_MAP_KEY.to_owned(), Arc::new(result));
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte NEON/SSE2 or 8-byte SWAR scanning.
///
/// # Arguments
///
/// - `&[u8]` - Header byte slice to scan.
/// - `u8` - Delimiter byte to locate (for example `,` or `;`).
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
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
                let eq_tail: uint8x16_t = vceqq_u8(tail, vneedle);
                if vmaxvq_u8(eq_tail) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq_tail), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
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
        bytes.iter().position(|&b: &u8| b == needle)
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let _: usize = len;
        let mut idx: usize = 0;
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let xored: u64 = word ^ spread;
            let has_match: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if has_match != 0 {
                return Some(idx + ((has_match.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
        for (offset, &byte) in tail.iter().enumerate() {
            if byte == needle {
                return Some(idx + offset);
            }
        }
        None
    }
}

/// Trims leading and trailing ASCII OWS (`' '` and `'\t'`) from a byte slice.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    let len: usize = bytes.len();
    if len == 0 {
        return bytes;
    }
    if bytes[0] > b' ' && bytes[len - 1] > b' ' {
        return bytes;
    }
    while let Some(&first) = bytes.first() {
        if first == b' ' || first == b'\t' {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == b' ' || last == b'\t' {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Parses an RFC 9110 §12.4.2 quality value into a fixed-point `u16` in `0..=1000`.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed quality value bytes (for example `b"0.85"` or `b"1.000"`).
///
/// # Returns
///
/// - `Option<u16>` - Parsed fixed-point quality score, or `None` if malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_qvalue(raw: &[u8]) -> Option<u16> {
    let bytes: &[u8] = trim_ows(raw);
    let len: usize = bytes.len();
    if len == 0 || len > 5 {
        return None;
    }
    match bytes[0] {
        BYTE_ASCII_ZERO => match len {
            1 => Some(ZERO_QUALITY_VALUE),
            2 => {
                if bytes[1] == BYTE_ASCII_DOT {
                    Some(ZERO_QUALITY_VALUE)
                } else {
                    None
                }
            }
            3 => {
                if bytes[1] != BYTE_ASCII_DOT {
                    return None;
                }
                let d0: u8 = bytes[2].wrapping_sub(BYTE_ASCII_ZERO);
                if d0 > 9 {
                    return None;
                }
                Some(u16::from(d0) * 100)
            }
            4 => {
                if bytes[1] != BYTE_ASCII_DOT {
                    return None;
                }
                let d0: u8 = bytes[2].wrapping_sub(BYTE_ASCII_ZERO);
                let d1: u8 = bytes[3].wrapping_sub(BYTE_ASCII_ZERO);
                if d0 > 9 || d1 > 9 {
                    return None;
                }
                Some(u16::from(d0) * 100 + u16::from(d1) * 10)
            }
            _ => {
                if bytes[1] != BYTE_ASCII_DOT {
                    return None;
                }
                let d0: u8 = bytes[2].wrapping_sub(BYTE_ASCII_ZERO);
                let d1: u8 = bytes[3].wrapping_sub(BYTE_ASCII_ZERO);
                let d2: u8 = bytes[4].wrapping_sub(BYTE_ASCII_ZERO);
                if d0.max(d1).max(d2) > 9 {
                    return None;
                }
                Some(u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2))
            }
        },
        BYTE_ASCII_ONE => {
            if len == 1 {
                return Some(MAX_QUALITY_VALUE);
            }
            if bytes[1] != BYTE_ASCII_DOT {
                return None;
            }
            for &digit in &bytes[2..] {
                if digit != BYTE_ASCII_ZERO {
                    return None;
                }
            }
            Some(MAX_QUALITY_VALUE)
        }
        _ => None,
    }
}

/// Splits an item into its primary token and fixed-point quality factor using SIMD `;` scanning.
///
/// # Arguments
///
/// - `&[u8]` - One comma-separated header member (for example `b"application/json; q=0.9"`).
///
/// # Returns
///
/// - `Result<(&[u8], u16), ()>` - `(primary_token, q_value)` or `Err(())` when a `q` parameter is invalid.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_weighted_token(item: &[u8]) -> Result<(&[u8], u16), ()> {
    let trimmed: &[u8] = trim_ows(item);
    let Some(semi) = find_byte_simd(trimmed, b';') else {
        return Ok((trimmed, MAX_QUALITY_VALUE));
    };
    let primary: &[u8] = trim_ows(&trimmed[..semi]);
    let q_val: u16 = parse_q_params(&trimmed[semi + 1..])?;
    Ok((primary, q_val))
}

/// Maps an HTTP [`Method`] to its bitmask flag (`METHOD_BIT_*`).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_BIT_GET,
        Method::Head => METHOD_BIT_HEAD,
        Method::Post => METHOD_BIT_POST,
        Method::Put => METHOD_BIT_PUT,
        Method::Patch => METHOD_BIT_PATCH,
        Method::Delete => METHOD_BIT_DELETE,
        Method::Options => METHOD_BIT_OPTIONS,
        _ => METHOD_BIT_OTHER,
    }
}

/// Validates and normalizes a route path for exact or prefix matching.
///
/// # Arguments
///
/// - `&str` - Candidate route path.
///
/// # Returns
///
/// - `Result<String, NegotiationError>` - Normalized path without trailing slash (except `/`).
pub(crate) fn normalize_route_path(raw: &str) -> Result<String, NegotiationError> {
    let has_ctrl: bool = raw.bytes().any(|b: u8| b < 0x20 || b == 0x7f);
    if !raw.starts_with('/') || has_ctrl {
        return Err(NegotiationError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Validates an HTTP token string (non-empty ASCII token characters without control bytes).
///
/// # Arguments
///
/// - `&str` - Candidate token string.
///
/// # Returns
///
/// - `bool` - `true` when every byte is a legal HTTP token character.
#[inline(always)]
pub(crate) fn is_valid_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b: u8| HTTP_TOKEN_TABLE[usize::from(b)])
}

/// Validates and parses an offered media type (`type/subtype`).
///
/// # Arguments
///
/// - `&str` - Candidate offered media type.
///
/// # Returns
///
/// - `Result<CompiledMediaOffer, NegotiationError>` - Pre-parsed lowercase offer or error.
pub(crate) fn compile_media_offer(raw: &str) -> Result<CompiledMediaOffer, NegotiationError> {
    let trimmed: &str = raw.trim();
    let Some((kind, subtype)) = trimmed.split_once('/') else {
        return Err(NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::MediaType,
            value: raw.to_owned(),
        });
    };
    if !is_valid_token(kind)
        || !is_valid_token(subtype)
        || kind == WILDCARD_TOKEN
        || subtype == WILDCARD_TOKEN
    {
        return Err(NegotiationError::InvalidOffer {
            dimension: NegotiationDimension::MediaType,
            value: raw.to_owned(),
        });
    }
    let lower_kind: String = kind.to_ascii_lowercase();
    let lower_subtype: String = subtype.to_ascii_lowercase();
    let slash_pos: usize = lower_kind.len();
    let canonical: String = format!("{lower_kind}/{lower_subtype}");
    Ok(CompiledMediaOffer {
        canonical,
        kind: lower_kind,
        subtype: lower_subtype,
        slash_pos,
    })
}

/// Validates and compiles a single BCP-47 language, encoding, or charset offer.
///
/// # Arguments
///
/// - `NegotiationDimension` - Dimension for error diagnostics.
/// - `&str` - Candidate offer string.
///
/// # Returns
///
/// - `Result<CompiledTokenOffer, NegotiationError>` - Pre-parsed offer or error.
pub(crate) fn compile_token_offer(
    dimension: NegotiationDimension,
    raw: &str,
) -> Result<CompiledTokenOffer, NegotiationError> {
    let trimmed: &str = raw.trim();
    if !is_valid_token(trimmed) || trimmed == WILDCARD_TOKEN {
        return Err(NegotiationError::InvalidOffer {
            dimension,
            value: raw.to_owned(),
        });
    }
    let lower: String = trimmed.to_ascii_lowercase();
    let subtag_count: u8 = (lower
        .as_bytes()
        .iter()
        .filter(|b: &&u8| **b == BYTE_ASCII_DASH)
        .count()
        + 1)
    .min(120) as u8;
    Ok(CompiledTokenOffer {
        canonical: trimmed.to_owned(),
        lower,
        subtag_count,
    })
}

/// Formats a `VARY_BIT_*` bitmask into a canonical comma-space-separated `Vary` header value.
///
/// # Arguments
///
/// - `u8` - Bitmask of active negotiation dimensions.
///
/// # Returns
///
/// - `String` - Formatted `Vary` value.
pub(crate) fn format_vary_mask(mask: u8) -> String {
    let mut out: String = String::with_capacity(64);
    let pairs: [(u8, &str); 4] = [
        (VARY_BIT_ACCEPT, VARY_NAME_ACCEPT),
        (VARY_BIT_ACCEPT_LANGUAGE, VARY_NAME_ACCEPT_LANGUAGE),
        (VARY_BIT_ACCEPT_ENCODING, VARY_NAME_ACCEPT_ENCODING),
        (VARY_BIT_ACCEPT_CHARSET, VARY_NAME_ACCEPT_CHARSET),
    ];
    for (bit, name) in pairs {
        if (mask & bit) != 0 {
            if !out.is_empty() {
                out.push_str(VARY_SEP);
            }
            out.push_str(name);
        }
    }
    out
}

/// Pre-serializes frozen HTTP/1.1 `406 Not Acceptable` wire bytes (full body and `HEAD` variants).
///
/// # Arguments
///
/// - `&str` - `Content-Type` header value.
/// - `Option<&str>` - Optional `Vary` header value.
/// - `&[u8]` - Response body bytes.
///
/// # Returns
///
/// - `(Vec<u8>, Vec<u8>)` - `(full_wire, head_wire)`.
pub(crate) fn build_406_wire(
    content_type: &str,
    vary: Option<&str>,
    body: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let mut head: Vec<u8> = Vec::with_capacity(192 + body.len());
    head.extend_from_slice(HTTP11_406_STATUS_LINE.as_bytes());
    head.extend_from_slice(WIRE_CONTENT_TYPE_PREFIX.as_bytes());
    head.extend_from_slice(content_type.as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(vary_val) = vary {
        head.extend_from_slice(WIRE_VARY_PREFIX.as_bytes());
        head.extend_from_slice(vary_val.as_bytes());
        head.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    head.extend_from_slice(WIRE_CONTENT_LENGTH_PREFIX.as_bytes());
    head.extend_from_slice(body.len().to_string().as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    head.extend_from_slice(WIRE_CONNECTION_KEEP_ALIVE.as_bytes());
    head.extend_from_slice(WIRE_CRLF.as_bytes());
    let head_only: Vec<u8> = head.clone();
    head.extend_from_slice(body);
    (head, head_only)
}

/// Reports whether `bytes` contains either `,` or `;` in a single 16-byte SIMD pass.
///
/// # Arguments
///
/// - `&[u8]` - Input header bytes.
///
/// # Returns
///
/// - `bool` - `true` when `,` or `;` appears in `bytes`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_comma_or_semi_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(b',');
            let vsemi: uint8x16_t = vdupq_n_u8(b';');
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                if vmaxvq_u8(vorrq_u8(vceqq_u8(c, vcomma), vceqq_u8(c, vsemi))) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            return vmaxvq_u8(vorrq_u8(vceqq_u8(tail, vcomma), vceqq_u8(tail, vsemi))) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(b',' as i8);
            let vsemi: __m128i = _mm_set1_epi8(b';' as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(c, vcomma), _mm_cmpeq_epi8(c, vsemi));
                if _mm_movemask_epi8(hit) != 0 {
                    return true;
                }
                idx += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let hit: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(tail, vcomma), _mm_cmpeq_epi8(tail, vsemi));
            return _mm_movemask_epi8(hit) != 0;
        }
    }
    bytes.iter().any(|&b: &u8| b == b',' || b == b';')
}

/// Scans `bytes` for the first `,` or `;` delimiter in a single overlapping-tail 16-byte SIMD pass.
///
/// # Arguments
///
/// - `&[u8]` - Remaining negotiation header bytes.
///
/// # Returns
///
/// - `Option<(usize, bool)>` - `(offset, is_comma)` where `is_comma` is `true` for `,` and `false` for `;`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn find_comma_or_semi_simd(bytes: &[u8]) -> Option<(usize, bool)> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: uint8x16_t = vdupq_n_u8(b',');
            let vsemi: uint8x16_t = vdupq_n_u8(b';');
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(vceqq_u8(chunk, vcomma), vceqq_u8(chunk, vsemi));
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    let pos: usize = idx + ((nibbles.trailing_zeros() as usize) >> 2);
                    return Some((pos, bytes[pos] == b','));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let hit: uint8x16_t = vorrq_u8(vceqq_u8(tail, vcomma), vceqq_u8(tail, vsemi));
            if vmaxvq_u8(hit) != 0 {
                let nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                    0,
                );
                let pos: usize = tail_start + ((nibbles.trailing_zeros() as usize) >> 2);
                return Some((pos, bytes[pos] == b','));
            }
            return None;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vcomma: __m128i = _mm_set1_epi8(b',' as i8);
            let vsemi: __m128i = _mm_set1_epi8(b';' as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vcomma), _mm_cmpeq_epi8(chunk, vsemi));
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    let pos: usize = idx + (mask.trailing_zeros() as usize);
                    return Some((pos, bytes[pos] == b','));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let hit: __m128i =
                _mm_or_si128(_mm_cmpeq_epi8(tail, vcomma), _mm_cmpeq_epi8(tail, vsemi));
            let mask: i32 = _mm_movemask_epi8(hit);
            if mask != 0 {
                let pos: usize = tail_start + (mask.trailing_zeros() as usize);
                return Some((pos, bytes[pos] == b','));
            }
            return None;
        }
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b',' {
            return Some((idx, true));
        }
        if b == b';' {
            return Some((idx, false));
        }
    }
    None
}

/// Parses quality parameters from `rest` (bytes strictly after the first `;`) and returns fixed-point `q`.
///
/// # Arguments
///
/// - `&[u8]` - Remaining parameter bytes after `;` up to the item boundary.
///
/// # Returns
///
/// - `Result<u16, ()>` - Parsed quality value (`0..=1000`), or `Err(())` when malformed.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn parse_q_params(mut rest: &[u8]) -> Result<u16, ()> {
    let mut q_val: u16 = MAX_QUALITY_VALUE;
    loop {
        let (param, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, b';') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let param: &[u8] = trim_ows(param);
        if let Some(eq) = find_byte_simd(param, BYTE_ASCII_EQ) {
            let key: &[u8] = trim_ows(&param[..eq]);
            if key.len() == 1 && (key[0] == BYTE_ASCII_Q_LOWER || key[0] == BYTE_ASCII_Q_UPPER) {
                q_val = parse_qvalue(&param[eq + 1..]).ok_or(())?;
                break;
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    Ok(q_val)
}

/// Consumes one comma-separated weighted member from `rest` in a single SIMD pass over `,` and `;`.
///
/// # Arguments
///
/// - `&[u8]` - Remaining header bytes.
///
/// # Returns
///
/// - `Result<(&[u8], u16, &[u8]), ()>` - `(primary, q, next_rest)` where `primary` is empty for empty members, or `Err(())`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn next_weighted_member(rest: &[u8]) -> Result<(&[u8], u16, &[u8]), ()> {
    match find_comma_or_semi_simd(rest) {
        None => Ok((trim_ows(rest), MAX_QUALITY_VALUE, &[])),
        Some((pos, true)) => Ok((trim_ows(&rest[..pos]), MAX_QUALITY_VALUE, &rest[pos + 1..])),
        Some((semi_pos, false)) => {
            let primary: &[u8] = trim_ows(&rest[..semi_pos]);
            let after_semi: &[u8] = &rest[semi_pos + 1..];
            let (param_slice, next_rest): (&[u8], &[u8]) = match find_byte_simd(after_semi, b',') {
                Some(cpos) => (&after_semi[..cpos], &after_semi[cpos + 1..]),
                None => (after_semi, &[]),
            };
            let q: u16 = parse_q_params(param_slice)?;
            Ok((primary, q, next_rest))
        }
    }
}

/// Computes RFC 9110 media-range specificity from pre-split `(req_kind, req_sub)` tokens.
///
/// # Arguments
///
/// - `&[u8]` - Full client media range token.
/// - `&[u8]` - Type portion before `/`.
/// - `&[u8]` - Subtype portion after `/`.
/// - `&CompiledMediaOffer` - Server offered media type.
///
/// # Returns
///
/// - `u8` - Match specificity (`0..=3`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn match_media_split_specificity(
    range: &[u8],
    req_kind: &[u8],
    req_sub: &[u8],
    offer: &CompiledMediaOffer,
) -> u8 {
    let canonical_bytes: &[u8] = offer.canonical.as_bytes();
    if range == canonical_bytes {
        return 3;
    }
    let kind_bytes: &[u8] = offer.kind.as_bytes();
    if req_kind.len() != kind_bytes.len()
        || (req_kind != kind_bytes && !req_kind.eq_ignore_ascii_case(kind_bytes))
    {
        return 0;
    }
    if req_sub == WILDCARD_TOKEN.as_bytes() {
        return 2;
    }
    let sub_bytes: &[u8] = offer.subtype.as_bytes();
    if req_sub.len() == sub_bytes.len() && req_sub.eq_ignore_ascii_case(sub_bytes) {
        return 3;
    }
    0
}

/// Computes RFC 9110 media-range specificity (`3` exact, `2` `type/*`, `1` `*/*`, `0` no match).
///
/// # Arguments
///
/// - `&[u8]` - Client media range token (for example `b"application/*"`).
/// - `&CompiledMediaOffer` - Server offered media type.
///
/// # Returns
///
/// - `u8` - Match specificity (`0..=3`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn match_media_specificity(range: &[u8], offer: &CompiledMediaOffer) -> u8 {
    let canonical_bytes: &[u8] = offer.canonical.as_bytes();
    if range == canonical_bytes {
        return 3;
    }
    if range == WILDCARD_MEDIA_TYPE.as_bytes() || range == WILDCARD_TOKEN.as_bytes() {
        return 1;
    }
    if range.len() == canonical_bytes.len()
        && range[offer.slash_pos] == b'/'
        && range.eq_ignore_ascii_case(canonical_bytes)
    {
        return 3;
    }
    let Some(slash) = find_byte_simd(range, b'/') else {
        return 0;
    };
    match_media_split_specificity(range, &range[..slash], &range[slash + 1..], offer)
}

/// Negotiates the best media type from `Accept` against `offers` with zero heap allocation.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Accept` header value, if present.
/// - `&[CompiledMediaOffer]` - Server-ordered media offers.
/// - `usize` - Maximum comma-separated tokens parsed.
/// - `usize` - Maximum header byte length accepted.
///
/// # Returns
///
/// - `Result<Option<(usize, u16)>, ()>` - `Ok(Some((offer_idx, q)))`, `Ok(None)` on `406`, or `Err(())` on invalid header.
pub(crate) fn negotiate_media(
    header: Option<&str>,
    offers: &[CompiledMediaOffer],
    max_tokens: usize,
    max_bytes: usize,
) -> Result<Option<(usize, u16)>, ()> {
    let Some(raw_str) = header else {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    };
    let raw: &[u8] = trim_ows(raw_str.as_bytes());
    if raw.is_empty() {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if raw.len() > max_bytes {
        return Err(());
    }
    if !offers.is_empty() && raw == offers[0].canonical.as_bytes() {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if !has_comma_or_semi_simd(raw) {
        let mut best: Option<(usize, u8)> = None;
        for (idx, offer) in offers.iter().enumerate() {
            let spec: u8 = match_media_specificity(raw, offer);
            if spec > 0 && best.is_none_or(|(_, cur_spec): (usize, u8)| spec > cur_spec) {
                best = Some((idx, spec));
            }
        }
        return Ok(best.map(|(idx, _): (usize, u8)| (idx, MAX_QUALITY_VALUE)));
    }
    let mut best_q: [u16; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut best_spec: [u8; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut rest: &[u8] = raw;
    let mut tokens: usize = 0;
    loop {
        let (range, q, next_rest): (&[u8], u16, &[u8]) = next_weighted_member(rest)?;
        if !range.is_empty() {
            tokens += 1;
            if tokens > max_tokens {
                return Err(());
            }
            if range == WILDCARD_MEDIA_TYPE.as_bytes() || range == WILDCARD_TOKEN.as_bytes() {
                for idx in 0..offers.len() {
                    if 1 > best_spec[idx] || (best_spec[idx] == 1 && q > best_q[idx]) {
                        best_spec[idx] = 1;
                        best_q[idx] = q;
                    }
                }
            } else if let Some(slash) = find_byte_simd(range, b'/') {
                let req_kind: &[u8] = &range[..slash];
                let req_sub: &[u8] = &range[slash + 1..];
                for (idx, offer) in offers.iter().enumerate() {
                    let spec: u8 = match_media_split_specificity(range, req_kind, req_sub, offer);
                    if spec > best_spec[idx]
                        || (spec > 0 && spec == best_spec[idx] && q > best_q[idx])
                    {
                        best_spec[idx] = spec;
                        best_q[idx] = q;
                    }
                }
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    let mut chosen: Option<(usize, u16, u8)> = None;
    for idx in 0..offers.len() {
        let q: u16 = best_q[idx];
        let spec: u8 = best_spec[idx];
        if q == 0 {
            continue;
        }
        let replace: bool = match chosen {
            None => true,
            Some((_, cur_q, cur_spec)) => q > cur_q || (q == cur_q && spec > cur_spec),
        };
        if replace {
            chosen = Some((idx, q, spec));
        }
    }
    Ok(chosen.map(|(idx, q, _): (usize, u16, u8)| (idx, q)))
}

/// Computes BCP-47 language match specificity (`0` no match, `1` `*`, higher = deeper prefix/exact match).
///
/// # Arguments
///
/// - `&[u8]` - Client language range token (for example `b"en-US"` or `b"zh-Hans"`).
/// - `&CompiledTokenOffer` - Pre-compiled offered language tag with precomputed `subtag_count`.
///
/// # Returns
///
/// - `u8` - Match specificity.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn match_language_specificity(range: &[u8], offer: &CompiledTokenOffer) -> u8 {
    let offer_bytes: &[u8] = offer.lower.as_bytes();
    if range == offer_bytes || range.eq_ignore_ascii_case(offer_bytes) {
        return offer.subtag_count * 2 + 2;
    }
    if range == WILDCARD_TOKEN.as_bytes() {
        return 1;
    }
    if offer_bytes.len() > range.len()
        && offer_bytes[range.len()] == BYTE_ASCII_DASH
        && offer_bytes[..range.len()].eq_ignore_ascii_case(range)
    {
        let subtags: usize = range
            .iter()
            .filter(|b: &&u8| **b == BYTE_ASCII_DASH)
            .count()
            + 1;
        return (subtags.min(120) as u8) * 2;
    }
    if range.len() > offer_bytes.len()
        && range[offer_bytes.len()] == BYTE_ASCII_DASH
        && range[..offer_bytes.len()].eq_ignore_ascii_case(offer_bytes)
    {
        return offer.subtag_count * 2;
    }
    0
}

/// Negotiates the best BCP-47 language from `Accept-Language` against `offers` with zero heap allocation.
///
/// # Arguments
///
/// - `Option<&str>` - Raw `Accept-Language` header value, if present.
/// - `&[CompiledTokenOffer]` - Server-ordered language offers.
/// - `usize` - Maximum comma-separated tokens parsed.
/// - `usize` - Maximum header byte length accepted.
///
/// # Returns
///
/// - `Result<Option<(usize, u16)>, ()>` - `Ok(Some((offer_idx, q)))`, `Ok(None)` on `406`, or `Err(())` on invalid header.
pub(crate) fn negotiate_language(
    header: Option<&str>,
    offers: &[CompiledTokenOffer],
    max_tokens: usize,
    max_bytes: usize,
) -> Result<Option<(usize, u16)>, ()> {
    let Some(raw_str) = header else {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    };
    let raw: &[u8] = trim_ows(raw_str.as_bytes());
    if raw.is_empty() {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if raw.len() > max_bytes {
        return Err(());
    }
    if !offers.is_empty() && raw == offers[0].lower.as_bytes() {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if !has_comma_or_semi_simd(raw) {
        let mut best: Option<(usize, u8)> = None;
        for (idx, offer) in offers.iter().enumerate() {
            let spec: u8 = match_language_specificity(raw, offer);
            if spec > 0 && best.is_none_or(|(_, cur_spec): (usize, u8)| spec > cur_spec) {
                best = Some((idx, spec));
            }
        }
        return Ok(best.map(|(idx, _): (usize, u8)| (idx, MAX_QUALITY_VALUE)));
    }
    let mut best_q: [u16; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut best_spec: [u8; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut rest: &[u8] = raw;
    let mut tokens: usize = 0;
    loop {
        let (range, q, next_rest): (&[u8], u16, &[u8]) = next_weighted_member(rest)?;
        if !range.is_empty() {
            tokens += 1;
            if tokens > max_tokens {
                return Err(());
            }
            for (idx, offer) in offers.iter().enumerate() {
                let spec: u8 = match_language_specificity(range, offer);
                if spec > best_spec[idx] || (spec > 0 && spec == best_spec[idx] && q > best_q[idx])
                {
                    best_spec[idx] = spec;
                    best_q[idx] = q;
                }
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    let mut chosen: Option<(usize, u16, u8)> = None;
    for idx in 0..offers.len() {
        let q: u16 = best_q[idx];
        let spec: u8 = best_spec[idx];
        if q == 0 {
            continue;
        }
        let replace: bool = match chosen {
            None => true,
            Some((_, cur_q, cur_spec)) => q > cur_q || (q == cur_q && spec > cur_spec),
        };
        if replace {
            chosen = Some((idx, q, spec));
        }
    }
    Ok(chosen.map(|(idx, q, _): (usize, u16, u8)| (idx, q)))
}

/// Negotiates `Accept-Encoding` or `Accept-Charset` against `offers` with precomputed identity index.
///
/// When `identity_offer_idx` is `Some(idx)` (`Accept-Encoding`), RFC 9110 §12.5.3 keeps
/// `identity` acceptable unless explicitly rejected with `identity;q=0` or `*;q=0`.
///
/// # Arguments
///
/// - `Option<&str>` - Raw header value, if present.
/// - `&[CompiledTokenOffer]` - Server-ordered token offers.
/// - `usize` - Maximum comma-separated tokens parsed.
/// - `usize` - Maximum header byte length accepted.
/// - `bool` - Whether implicit `identity` acceptability applies (`true` for `Accept-Encoding`).
/// - `Option<usize>` - Precomputed offer index of `"identity"`, if present.
///
/// # Returns
///
/// - `Result<Option<(usize, u16)>, ()>` - `Ok(Some((offer_idx, q)))`, `Ok(None)` on `406`, or `Err(())` on invalid header.
pub(crate) fn negotiate_token_with_identity(
    header: Option<&str>,
    offers: &[CompiledTokenOffer],
    max_tokens: usize,
    max_bytes: usize,
    allow_implicit_identity: bool,
    identity_offer_idx: Option<usize>,
) -> Result<Option<(usize, u16)>, ()> {
    let Some(raw_str) = header else {
        if allow_implicit_identity && let Some(id_idx) = identity_offer_idx {
            return Ok(Some((id_idx, MAX_QUALITY_VALUE)));
        }
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    };
    let raw: &[u8] = trim_ows(raw_str.as_bytes());
    if raw.is_empty() {
        if allow_implicit_identity {
            return Ok(identity_offer_idx.map(|idx: usize| (idx, MAX_QUALITY_VALUE)));
        }
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if raw.len() > max_bytes {
        return Err(());
    }
    if !offers.is_empty() && raw == offers[0].lower.as_bytes() {
        return Ok(Some((0, MAX_QUALITY_VALUE)));
    }
    if !has_comma_or_semi_simd(raw) {
        if raw == WILDCARD_TOKEN.as_bytes() {
            return Ok(Some((0, MAX_QUALITY_VALUE)));
        }
        for (idx, offer) in offers.iter().enumerate() {
            let ob: &[u8] = offer.lower.as_bytes();
            if raw == ob || raw.eq_ignore_ascii_case(ob) {
                return Ok(Some((idx, MAX_QUALITY_VALUE)));
            }
        }
        if allow_implicit_identity && let Some(id_idx) = identity_offer_idx {
            return Ok(Some((id_idx, 1)));
        }
        return Ok(None);
    }
    if find_byte_simd(raw, b';').is_none() {
        let mut best_exact: usize = usize::MAX;
        let mut saw_wildcard: bool = false;
        let mut tokens: usize = 0;
        let can_early_exit: bool = raw.len() < max_tokens.saturating_mul(2);
        let mut rest: &[u8] = raw;
        loop {
            let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, b',') {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let token: &[u8] = trim_ows(part);
            if !token.is_empty() {
                tokens += 1;
                if tokens > max_tokens {
                    return Err(());
                }
                if token == WILDCARD_TOKEN.as_bytes() {
                    saw_wildcard = true;
                } else {
                    let limit: usize = best_exact.min(offers.len());
                    for (idx, offer) in offers[..limit].iter().enumerate() {
                        let ob: &[u8] = offer.lower.as_bytes();
                        if token == ob || token.eq_ignore_ascii_case(ob) {
                            best_exact = idx;
                            break;
                        }
                    }
                    if best_exact == 0 && can_early_exit {
                        return Ok(Some((0, MAX_QUALITY_VALUE)));
                    }
                }
            }
            if next_rest.is_empty() {
                break;
            }
            rest = next_rest;
        }
        if best_exact != usize::MAX {
            return Ok(Some((best_exact, MAX_QUALITY_VALUE)));
        }
        if saw_wildcard && !offers.is_empty() {
            return Ok(Some((0, MAX_QUALITY_VALUE)));
        }
        if allow_implicit_identity && let Some(id_idx) = identity_offer_idx {
            return Ok(Some((id_idx, 1)));
        }
        return Ok(None);
    }
    let mut best_q: [u16; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut best_spec: [u8; MAX_OFFERS_PER_DIMENSION] = [0; MAX_OFFERS_PER_DIMENSION];
    let mut rest: &[u8] = raw;
    let mut tokens: usize = 0;
    loop {
        let (token, q, next_rest): (&[u8], u16, &[u8]) = next_weighted_member(rest)?;
        if !token.is_empty() {
            tokens += 1;
            if tokens > max_tokens {
                return Err(());
            }
            for (idx, offer) in offers.iter().enumerate() {
                let ob: &[u8] = offer.lower.as_bytes();
                let spec: u8 = if token == ob || token.eq_ignore_ascii_case(ob) {
                    2
                } else if token == WILDCARD_TOKEN.as_bytes() {
                    1
                } else {
                    0
                };
                if spec > best_spec[idx] || (spec > 0 && spec == best_spec[idx] && q > best_q[idx])
                {
                    best_spec[idx] = spec;
                    best_q[idx] = q;
                }
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    let mut chosen: Option<(usize, u16, u8)> = None;
    for idx in 0..offers.len() {
        let q: u16 = best_q[idx];
        let spec: u8 = best_spec[idx];
        if q == 0 {
            continue;
        }
        let replace: bool = match chosen {
            None => true,
            Some((_, cur_q, cur_spec)) => q > cur_q || (q == cur_q && spec > cur_spec),
        };
        if replace {
            chosen = Some((idx, q, spec));
        }
    }
    if chosen.is_none()
        && allow_implicit_identity
        && let Some(id_idx) = identity_offer_idx
        && best_spec[id_idx] == 0
    {
        return Ok(Some((id_idx, 1)));
    }
    Ok(chosen.map(|(idx, q, _): (usize, u16, u8)| (idx, q)))
}

/// Negotiates `Accept-Encoding` or `Accept-Charset` against `offers` (test helper wrapper).
///
/// # Arguments
///
/// - `Option<&str>` - Raw header value, if present.
/// - `&[CompiledTokenOffer]` - Server-ordered token offers.
/// - `usize` - Maximum comma-separated tokens parsed.
/// - `usize` - Maximum header byte length accepted.
/// - `bool` - Whether implicit `identity` acceptability applies (`true` for `Accept-Encoding`).
///
/// # Returns
///
/// - `Result<Option<(usize, u16)>, ()>` - `Ok(Some((offer_idx, q)))`, `Ok(None)` on `406`, or `Err(())` on invalid header.
#[cfg(test)]
pub(crate) fn negotiate_token(
    header: Option<&str>,
    offers: &[CompiledTokenOffer],
    max_tokens: usize,
    max_bytes: usize,
    allow_implicit_identity: bool,
) -> Result<Option<(usize, u16)>, ()> {
    let identity_idx: Option<usize> = if allow_implicit_identity {
        offers
            .iter()
            .position(|o: &CompiledTokenOffer| o.lower == ENCODING_IDENTITY)
    } else {
        None
    };
    negotiate_token_with_identity(
        header,
        offers,
        max_tokens,
        max_bytes,
        allow_implicit_identity,
        identity_idx,
    )
}

/// Inserts a normalized prefix profile into the segment-bounded prefix trie.
///
/// # Arguments
///
/// - `&mut Vec<PrefixTrieNode>` - Trie node arena.
/// - `&str` - Normalized prefix path starting with `/`.
/// - `usize` - Compiled profile index.
pub(crate) fn insert_prefix_trie(nodes: &mut Vec<PrefixTrieNode>, path: &str, profile_idx: usize) {
    let mut cur: usize = 0;
    for seg in path.split('/').filter(|s: &&str| !s.is_empty()) {
        let next_idx: Option<usize> = nodes[cur].children.get(seg).copied();
        if let Some(child) = next_idx {
            cur = child;
        } else {
            let child: usize = nodes.len();
            nodes.push(PrefixTrieNode::default());
            nodes[cur].children.insert(seg.to_owned(), child);
            if nodes[cur].children.len() <= PREFIX_SMALL_CHILDREN_MAX {
                nodes[cur].small_children.push((Box::from(seg), child));
            } else {
                nodes[cur].small_children.clear();
            }
            cur = child;
        }
    }
    nodes[cur].profile_idx = Some(profile_idx);
}

/// Resolves the longest segment-bounded prefix match in `nodes` for `path`.
///
/// # Arguments
///
/// - `&[PrefixTrieNode]` - Compiled prefix trie arena.
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `Option<usize>` - Matched profile index, if any.
#[inline(always)]
pub(crate) fn lookup_prefix_trie(nodes: &[PrefixTrieNode], path: &str) -> Option<usize> {
    let mut cur: usize = 0;
    let mut best: Option<usize> = nodes[0].profile_idx;
    for seg in path.split('/').filter(|s: &&str| !s.is_empty()) {
        let node: &PrefixTrieNode = &nodes[cur];
        let next_child: Option<usize> = if !node.small_children.is_empty() {
            let sb: &[u8] = seg.as_bytes();
            let slen: usize = sb.len();
            let mut found: Option<usize> = None;
            for (k, child_idx) in &node.small_children {
                let kb: &[u8] = k.as_bytes();
                if kb.len() == slen && kb == sb {
                    found = Some(*child_idx);
                    break;
                }
            }
            found
        } else {
            node.children.get(seg).copied()
        };
        let Some(child) = next_child else {
            break;
        };
        cur = child;
        if let Some(idx) = nodes[cur].profile_idx {
            best = Some(idx);
        }
    }
    best
}

/// Merges `vary_mask` header names into an existing `Vary` value queue in place using single-pass SIMD comma scanning.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` header value queue.
/// - `u8` - Bitmask of negotiated headers (`VARY_BIT_*`).
/// - `&str` - Pre-formatted `Vary` header value used when the queue is empty.
#[inline]
pub(crate) fn merge_vary_deque_in_place(
    vals: &mut VecDeque<String>,
    vary_mask: u8,
    prebuilt: &str,
) {
    let Some(existing) = vals.back_mut() else {
        vals.push_back(prebuilt.to_owned());
        return;
    };
    let mut present_mask: u8 = 0;
    let mut rest: &[u8] = existing.as_bytes();
    loop {
        let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, b',') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let tok: &[u8] = trim_ows(part);
        if tok == WILDCARD_TOKEN.as_bytes() {
            return;
        }
        if tok.eq_ignore_ascii_case(VARY_NAME_ACCEPT.as_bytes()) {
            present_mask |= VARY_BIT_ACCEPT;
        } else if tok.eq_ignore_ascii_case(VARY_NAME_ACCEPT_LANGUAGE.as_bytes()) {
            present_mask |= VARY_BIT_ACCEPT_LANGUAGE;
        } else if tok.eq_ignore_ascii_case(VARY_NAME_ACCEPT_ENCODING.as_bytes()) {
            present_mask |= VARY_BIT_ACCEPT_ENCODING;
        } else if tok.eq_ignore_ascii_case(VARY_NAME_ACCEPT_CHARSET.as_bytes()) {
            present_mask |= VARY_BIT_ACCEPT_CHARSET;
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    let missing_mask: u8 = vary_mask & !present_mask;
    if missing_mask == 0 {
        return;
    }
    if present_mask == 0 && !existing.is_empty() && !prebuilt.is_empty() {
        existing.reserve(VARY_SEP.len() + prebuilt.len());
        existing.push_str(VARY_SEP);
        existing.push_str(prebuilt);
        return;
    }
    let pairs: [(u8, &str); 4] = [
        (VARY_BIT_ACCEPT, VARY_NAME_ACCEPT),
        (VARY_BIT_ACCEPT_LANGUAGE, VARY_NAME_ACCEPT_LANGUAGE),
        (VARY_BIT_ACCEPT_ENCODING, VARY_NAME_ACCEPT_ENCODING),
        (VARY_BIT_ACCEPT_CHARSET, VARY_NAME_ACCEPT_CHARSET),
    ];
    for (bit, name) in pairs {
        if (missing_mask & bit) != 0 {
            if !existing.is_empty() {
                existing.push_str(VARY_SEP);
            }
            existing.push_str(name);
        }
    }
}

/// Merges `vary_mask` header names into an existing `Response`'s `Vary` header in place using single-pass SIMD comma scanning.
///
/// # Arguments
///
/// - `&mut Response` - Response being finalized.
/// - `u8` - Bitmask of negotiated headers (`VARY_BIT_*`).
/// - `&str` - Pre-formatted `Vary` header value used when no prior `Vary` exists.
pub(crate) fn merge_response_vary(response: &mut Response, vary_mask: u8, prebuilt: &str) {
    if response.get_headers().is_empty() {
        response.set_header(VARY, prebuilt);
        return;
    }
    let Some(vals) = response.get_mut_headers().get_mut(VARY) else {
        response.set_header(VARY, prebuilt);
        return;
    };
    merge_vary_deque_in_place(vals, vary_mask, prebuilt);
}

/// Returns the current worker thread's cache-line-isolated telemetry stripe index.
///
/// # Returns
///
/// - `usize` - Stripe index in `0..TELEMETRY_STRIPE_COUNT`.
#[inline(always)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx)
}
