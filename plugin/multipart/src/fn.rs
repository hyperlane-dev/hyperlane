use super::*;

/// Finds the first index of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to scan.
/// - `u8` - Delimiter byte to locate.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of first match, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let mut idx: usize = 0;
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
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
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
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
    if idx + 8 <= len {
        let broadcast: u64 = u64::from(needle) * SWAR_ONES;
        let ptr: *const u8 = bytes.as_ptr();
        while idx + 8 <= len {
            let word: u64 = unsafe { read_unaligned(ptr.add(idx).cast::<u64>()) };
            let xored: u64 = word ^ broadcast;
            let hit: u64 = xored.wrapping_sub(SWAR_ONES) & !xored & SWAR_HIGH_BITS;
            if hit != 0 {
                #[cfg(target_endian = "little")]
                let off: usize = (hit.trailing_zeros() as usize) >> 3;
                #[cfg(not(target_endian = "little"))]
                let off: usize = (hit.leading_zeros() as usize) >> 3;
                return Some(idx + off);
            }
            idx += 8;
        }
    }
    for (offset, &byte) in bytes[idx..].iter().enumerate() {
        if byte == needle {
            return Some(idx + offset);
        }
    }
    None
}

/// Locates the first occurrence of `needle` inside `haystack` using 16-byte two-byte SIMD filtering.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to search.
/// - `&[u8]` - Boundary delimiter pattern (`needle.len() >= 2`).
///
/// # Returns
///
/// - `Option<usize>` - Start offset of first match.
#[inline]
pub(crate) fn find_boundary_simd(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen: usize = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return None;
    }
    let last: usize = nlen - 1;
    let first_byte: u8 = needle[0];
    let last_byte: u8 = needle[last];
    let limit: usize = haystack.len() - nlen;
    let mut i: usize = 0;
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vfirst: uint8x16_t = vdupq_n_u8(first_byte);
        let vlast: uint8x16_t = vdupq_n_u8(last_byte);
        while i + 16 <= limit + 1 {
            let c_first: uint8x16_t = vld1q_u8(ptr.add(i));
            let c_last: uint8x16_t = vld1q_u8(ptr.add(i + last));
            let both: uint8x16_t = vandq_u8(vceqq_u8(c_first, vfirst), vceqq_u8(c_last, vlast));
            if vmaxvq_u8(both) != 0 {
                let mut nibbles: u64 = vget_lane_u64(
                    vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(both), 4)),
                    0,
                );
                while nibbles != 0 {
                    let off: usize = (nibbles.trailing_zeros() as usize) >> 2;
                    let cand: usize = i + off;
                    if haystack[cand + 1..cand + last] == needle[1..last] {
                        return Some(cand);
                    }
                    nibbles &= !(0xFu64 << (off * 4));
                }
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = haystack.as_ptr();
        let vfirst: __m128i = _mm_set1_epi8(first_byte as i8);
        let vlast: __m128i = _mm_set1_epi8(last_byte as i8);
        while i + 16 <= limit + 1 {
            let c_first: __m128i = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
            let c_last: __m128i = _mm_loadu_si128(ptr.add(i + last).cast::<__m128i>());
            let both: __m128i = _mm_and_si128(
                _mm_cmpeq_epi8(c_first, vfirst),
                _mm_cmpeq_epi8(c_last, vlast),
            );
            let mut mask: u32 = _mm_movemask_epi8(both) as u32;
            while mask != 0 {
                let off: usize = mask.trailing_zeros() as usize;
                let cand: usize = i + off;
                if haystack[cand..cand + nlen] == *needle {
                    return Some(cand);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
    }
    while i <= limit {
        if haystack[i + last] == last_byte
            && haystack[i] == first_byte
            && haystack[i + 1..i + last] == needle[1..last]
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Locates the first `\r\n\r\n` header terminator inside `haystack` using 16-byte SIMD `'\n'` scanning.
///
/// # Arguments
///
/// - `&[u8]` - Part slice to search.
///
/// # Returns
///
/// - `Option<usize>` - Start offset of `\r\n\r\n`, if present.
#[inline]
pub(crate) fn find_crlf_crlf(haystack: &[u8]) -> Option<usize> {
    let len: usize = haystack.len();
    if len < CRLF_CRLF.len() {
        return None;
    }
    let ptr: *const u8 = haystack.as_ptr();
    let mut pos: usize = 3;
    while pos < len {
        let rel: usize = find_byte_simd(&haystack[pos..], BYTE_LF)?;
        let lf: usize = pos + rel;
        let word: u32 = unsafe { read_unaligned(ptr.add(lf - 3).cast::<u32>()) };
        if word == CRLF_CRLF_U32 {
            return Some(lf - 3);
        }
        pos = lf + 1;
    }
    None
}

/// Looks up the last `Content-Type` header value using linear scanning on compact header maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request header map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` header value, if present.
#[inline]
pub(crate) fn find_content_type_header(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let ctb: &[u8] = CONTENT_TYPE.as_bytes();
        let ctlen: usize = ctb.len();
        for (k, vals) in headers {
            if k.len() == ctlen && k.as_bytes() == ctb {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(CONTENT_TYPE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Extracts borrowed `name` and optional `filename` parameters from a `Content-Disposition` header value using SIMD `;` scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Content-Disposition` header value.
///
/// # Returns
///
/// - `(&'a str, Option<&'a str>)` - Borrowed `(field_name, optional_filename)`.
#[inline]
pub(crate) fn parse_content_disposition<'a>(value: &'a str) -> (&'a str, Option<&'a str>) {
    let bytes: &[u8] = value.as_bytes();
    let Some(first_semi) = find_byte_simd(bytes, b';') else {
        return ("", None);
    };
    let mut name: &'a str = "";
    let mut filename: Option<&'a str> = None;
    let mut rest: &'a [u8] = &bytes[first_semi + 1..];
    loop {
        let (part_bytes, next_rest): (&'a [u8], &'a [u8]) = match find_byte_simd(rest, b';') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let p: &'a str = unsafe { from_utf8_unchecked(part_bytes) }.trim();
        if let Some(eq_pos) = find_byte_simd(p.as_bytes(), b'=') {
            let key: &'a str = p[..eq_pos].trim();
            let v_trim: &'a str = p[eq_pos + 1..].trim();
            let raw_val: &'a str = v_trim
                .strip_prefix('"')
                .and_then(|s: &'a str| s.strip_suffix('"'))
                .unwrap_or(v_trim);
            if key.eq_ignore_ascii_case(PARAM_NAME) {
                name = raw_val;
            } else if key.eq_ignore_ascii_case(PARAM_FILENAME) {
                filename = Some(raw_val);
            }
        }
        if next_rest.is_empty() {
            break;
        }
        rest = next_rest;
    }
    (name, filename)
}

/// Checks whether a `Content-Type` header value begins with `multipart/form-data`.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the header declares `multipart/form-data`.
#[inline(always)]
pub(crate) fn is_multipart_content_type(ct: &str) -> bool {
    let trimmed: &[u8] = ct.trim_ascii().as_bytes();
    trimmed.len() >= MULTIPART_FORM_DATA_PREFIX.len()
        && (trimmed[0] | 0x20) == b'm'
        && trimmed[..MULTIPART_FORM_DATA_PREFIX.len()]
            .eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX.as_bytes())
}

/// Maps a [`MultipartError`] to its compact wire rejection code.
///
/// # Arguments
///
/// - `MultipartError` - Validation or parsing failure.
///
/// # Returns
///
/// - `u8` - Compact rejection code (`400`, `413`, or `415` wire selector).
#[inline(always)]
pub(crate) fn reject_code_for_error(err: MultipartError) -> u8 {
    match err {
        MultipartError::TotalTooLarge
        | MultipartError::TooManyParts
        | MultipartError::TooManyFiles
        | MultipartError::FileTooLarge
        | MultipartError::FieldTooLarge => REJECT_CODE_TOO_LARGE,
        MultipartError::DisallowedMime => REJECT_CODE_DISALLOWED_MIME,
        MultipartError::MissingBoundary | MultipartError::MalformedBody => REJECT_CODE_BAD_REQUEST,
    }
}

/// Inserts a fresh [`ParsedMultipart`] attribute entry on the first upload of a connection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `ParsedMultipart` - Parsed multipart form payload.
#[cold]
#[inline(never)]
fn insert_parsed_multipart(attrs: &mut HashMap<String, ArcAnySendSync>, form: ParsedMultipart) {
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_PARSED_MULTIPART_MAP_KEY.to_owned(), Arc::new(form));
}

/// Stores the validated [`ParsedMultipart`] form directly under its preformatted attribute map key, reusing keep-alive slots.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ParsedMultipart` - Parsed form payload.
#[inline(always)]
pub(crate) fn put_parsed_multipart(ctx: &mut Context, form: ParsedMultipart) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            let kb: &[u8] = ATTR_PARSED_MULTIPART_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&mut ArcAnySendSync> = None;
            for (k, v) in attrs.iter_mut() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get_mut(ATTR_PARSED_MULTIPART_MAP_KEY)
        };
        if let Some(slot) = slot_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<ParsedMultipart>()
            {
                *existing = form;
                return;
            }
            *slot = Arc::new(form);
            return;
        }
    }
    insert_parsed_multipart(attrs, form);
}

/// Inserts a fresh keep-alive atomic rejection slot on the first rejected multipart request of a connection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `u8` - Compact rejection code.
#[cold]
#[inline(never)]
fn insert_multipart_reject_slot(attrs: &mut HashMap<String, ArcAnySendSync>, code: u8) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_MULTIPART_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingMultipartRejectSlot {
            code: AtomicU8::new(code),
        }),
    );
}

/// Stashes a compact rejection code in `ctx` reusing an atomic keep-alive slot so `MultipartHook::handle` skips re-parsing on errors.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Compact rejection code from [`reject_code_for_error`].
#[inline(always)]
pub(crate) fn stash_multipart_reject(ctx: &mut Context, code: u8) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            let kb: &[u8] = ATTR_MULTIPART_REJECT_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&ArcAnySendSync> = None;
            for (k, v) in attrs.iter() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get(ATTR_MULTIPART_REJECT_MAP_KEY)
        };
        if let Some(slot) = slot_opt
            && let Some(existing) = slot.downcast_ref::<PendingMultipartRejectSlot>()
        {
            existing.code.store(code, Ordering::Relaxed);
            return;
        }
    }
    insert_multipart_reject_slot(attrs, code);
}

/// Consumes any stashed rejection code placed by `MultipartHook::try_handle_sync`, retaining the keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u8>` - Stashed rejection code, if present.
#[inline(always)]
pub(crate) fn take_multipart_reject(ctx: &mut Context) -> Option<u8> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let kb: &[u8] = ATTR_MULTIPART_REJECT_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_MULTIPART_REJECT_MAP_KEY)?
    };
    let existing: &PendingMultipartRejectSlot =
        slot.downcast_ref::<PendingMultipartRejectSlot>()?;
    let code: u8 = existing.code.swap(REJECT_CODE_NONE, Ordering::Relaxed);
    (code != REJECT_CODE_NONE).then_some(code)
}

/// Builds a pre-serialized HTTP error wire buffer.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code.
/// - `&[u8]` - JSON error payload.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes.
pub(crate) fn build_error_wire(status: HttpStatus, body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, DEFAULT_ERROR_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}
