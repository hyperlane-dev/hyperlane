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
        format!("/{trimmed}")
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Incoming request path bytes.
/// - `&[u8]` - Normalized path prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix_bytes(path_bytes: &[u8], p_bytes: &[u8]) -> bool {
    let plen: usize = p_bytes.len();
    if plen == 1 && p_bytes[0] == ASCII_SLASH {
        return true;
    }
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

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    path_matches_prefix_bytes(path.as_bytes(), prefix.as_bytes())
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask64_bit(byte: u8) -> u64 {
    1u64 << (byte & 63)
}

/// Fast ASCII-trim helper skipping slice scanning when first and last bytes are non-whitespace.
///
/// # Arguments
///
/// - `&[u8]` - Raw ASCII header value bytes.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ascii_fast(bytes: &[u8]) -> &[u8] {
    let len: usize = bytes.len();
    if len == 0 {
        return bytes;
    }
    if bytes[0] > ASCII_SPACE && bytes[len - 1] > ASCII_SPACE {
        return bytes;
    }
    bytes.trim_ascii()
}

/// Compares `input` against an already-lowercased ASCII `lower_target` ignoring ASCII case.
///
/// # Arguments
///
/// - `&[u8]` - Candidate prefix slice of length `lower_target.len()`.
/// - `&[u8]` - Pre-lowercased ASCII target slice.
///
/// # Returns
///
/// - `bool` - `true` when case-insensitively equal.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn eq_ignore_ascii_case_lower(input: &[u8], lower_target: &[u8]) -> bool {
    if input == lower_target {
        return true;
    }
    input.eq_ignore_ascii_case(lower_target)
}

/// Scans `bytes` for the first ASCII semicolon `;` using 16-byte NEON/SSE2 or scalar fallback.
///
/// # Arguments
///
/// - `&[u8]` - Input header bytes.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first `;`, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_semi_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: uint8x16_t = vdupq_n_u8(ASCII_SEMI);
            while pos + 16 < len {
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(pos)), vsemi);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(pos + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                pos += 16;
            }
            let tail_start: usize = len - 16;
            let eq_tail: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vsemi);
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
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vsemi: __m128i = _mm_set1_epi8(ASCII_SEMI as i8);
            while pos + 16 < len {
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                    _mm_loadu_si128(ptr.add(pos).cast::<__m128i>()),
                    vsemi,
                ));
                if mask != 0 {
                    return Some(pos + (mask.trailing_zeros() as usize));
                }
                pos += 16;
            }
            let tail_start: usize = len - 16;
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>()),
                vsemi,
            ));
            if mask != 0 {
                return Some(tail_start + (mask.trailing_zeros() as usize));
            }
            return None;
        }
    }
    while pos < len {
        if bytes[pos] == ASCII_SEMI {
            return Some(pos);
        }
        pos += 1;
    }
    None
}

/// Borrows the last value of lowercased request header `name`, avoiding hashing on tiny maps.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `&str` - Lowercase target header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_header_back<'a>(headers: &'a RequestHeaders, name: &str) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    if headers.len() <= 2 {
        for (key, vals) in headers.iter() {
            if key.as_str() == name {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(name)
        .and_then(VecDeque::back)
        .map(String::as_str)
}

/// Extracts both `content-type` and `content-length` in a single pass when `headers.len() <= 2`.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Request headers map.
/// - `bool` - Whether `content-length` is also required.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>)` - Borrowed `(content_type, content_length)` last values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_ct_and_cl<'a>(
    headers: &'a RequestHeaders,
    need_cl: bool,
) -> (Option<&'a str>, Option<&'a str>) {
    if headers.is_empty() {
        return (None, None);
    }
    if headers.len() <= 2 {
        let mut ct: Option<&'a str> = None;
        let mut cl: Option<&'a str> = None;
        for (key, vals) in headers.iter() {
            let k: &str = key.as_str();
            if k == CONTENT_TYPE {
                ct = vals.back().map(String::as_str);
            } else if need_cl && k == CONTENT_LENGTH {
                cl = vals.back().map(String::as_str);
            }
        }
        return (ct, cl);
    }
    let ct: Option<&'a str> = headers
        .get(CONTENT_TYPE)
        .and_then(VecDeque::back)
        .map(String::as_str);
    let cl: Option<&'a str> = if need_cl {
        headers
            .get(CONTENT_LENGTH)
            .and_then(VecDeque::back)
            .map(String::as_str)
    } else {
        None
    };
    (ct, cl)
}

/// Outlined cold path inserting a reusable synchronous rejection flag slot on first rejection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes map.
#[cold]
#[inline(never)]
pub(crate) fn insert_body_limit_reject_slot(attrs: &mut HashMap<String, ArcAnySendSync>) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_BODY_LIMIT_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingBodyLimitReject {
            pending: AtomicBool::new(true),
        }),
    );
}

/// Stashes the synchronous rejection flag in `ctx`, reusing any existing keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_body_limit_reject(ctx: &mut Context) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| {
                k.as_str() == ATTR_BODY_LIMIT_REJECT_MAP_KEY
            })
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_BODY_LIMIT_REJECT_MAP_KEY)
    };
    if let Some(existing) = slot_opt
        && let Some(flag) = existing.downcast_ref::<PendingBodyLimitReject>()
    {
        flag.pending.store(true, Ordering::Relaxed);
        return;
    }
    insert_body_limit_reject_slot(attrs);
}

/// Consumes any staged synchronous rejection flag from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&Context` - Incoming request context.
///
/// # Returns
///
/// - `bool` - `true` when a synchronous rejection was pending.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_body_limit_reject(ctx: &Context) -> bool {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return false;
    }
    let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| {
                k.as_str() == ATTR_BODY_LIMIT_REJECT_MAP_KEY
            })
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_BODY_LIMIT_REJECT_MAP_KEY)
    };
    slot_opt
        .and_then(|v: &ArcAnySendSync| v.downcast_ref::<PendingBodyLimitReject>())
        .is_some_and(|flag: &PendingBodyLimitReject| flag.pending.swap(false, Ordering::Relaxed))
}

/// Parses an ASCII base-10 `Content-Length` header value slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Length` header value slice.
///
/// # Returns
///
/// - `Option<usize>` - Parsed declared length, if valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn parse_content_length_str(raw: &str) -> Option<usize> {
    let bytes: &[u8] = trim_ascii_fast(raw.as_bytes());
    let len: usize = bytes.len();
    if len == 0 {
        return None;
    }
    if len <= 18 {
        let mut acc: usize = 0;
        for &b in bytes {
            let digit: u8 = b.wrapping_sub(ASCII_ZERO);
            if digit > 9 {
                return None;
            }
            acc = acc * 10 + usize::from(digit);
        }
        return Some(acc);
    }
    let mut acc: usize = 0;
    for &b in bytes {
        let digit: u8 = b.wrapping_sub(ASCII_ZERO);
        if digit > 9 {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(usize::from(digit))?;
    }
    Some(acc)
}

/// Extracts the base MIME media type (before any `;` parameter) from a raw `Content-Type` slice.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value slice.
///
/// # Returns
///
/// - `Option<&str>` - Trimmed media type slice, if non-empty.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_media_type_str(raw_ct: &str) -> Option<&str> {
    let raw: &str = raw_ct.trim_ascii();
    let media: &str = match find_semi_simd(raw.as_bytes()) {
        Some(idx) => raw[..idx].trim_ascii(),
        None => raw,
    };
    if media.is_empty() { None } else { Some(media) }
}

/// Parses an ASCII base-10 `Content-Length` header value from `request` without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<usize>` - Parsed declared length, if present and valid.
#[cfg(test)]
pub(crate) fn parse_content_length(request: &Request) -> Option<usize> {
    let raw: &str = find_header_back(request.get_headers(), CONTENT_LENGTH)?;
    parse_content_length_str(raw)
}

/// Extracts the base MIME media type (before any `;` parameter) from `request` without allocating.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
///
/// # Returns
///
/// - `Option<&str>` - Trimmed media type slice, if `Content-Type` is present.
#[cfg(test)]
pub(crate) fn extract_content_type_media(request: &Request) -> Option<&str> {
    let raw: &str = find_header_back(request.get_headers(), CONTENT_TYPE)?;
    extract_media_type_str(raw)
}
