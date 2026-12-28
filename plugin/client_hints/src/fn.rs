use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Validates that `token` is a non-empty RFC 9110 HTTP header token using exact 6-instruction NEON `vqtbl1q_u8` LUTs or [`TCHAR_LUT`].
///
/// # Arguments
///
/// - `&str` - Candidate HTTP header token name.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and every byte is a valid RFC 9110 `tchar`.
#[inline]
pub(crate) fn is_valid_hint_token(token: &str) -> bool {
    let bytes: &[u8] = token.as_bytes();
    let len: usize = bytes.len();
    if len == 0 {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let lo_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_LO_LUT.as_ptr());
            let hi_lut: uint8x16_t = vld1q_u8(NEON_TCHAR_HI_LUT.as_ptr());
            let mask_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut idx: usize = 0;
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let lo: uint8x16_t = vqtbl1q_u8(lo_lut, vandq_u8(chunk, mask_0f));
                let hi: uint8x16_t = vqtbl1q_u8(hi_lut, vshrq_n_u8(chunk, 4));
                if vminvq_u8(vandq_u8(lo, hi)) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    for &b in bytes {
        if !TCHAR_LUT[b as usize] {
            return false;
        }
    }
    true
}

/// Validates and normalizes a path override prefix (`/`-anchored, printable ASCII, trimmed trailing `/`).
///
/// # Arguments
///
/// - `&str` - Raw path prefix string.
///
/// # Returns
///
/// - `Result<Box<str>, ClientHintsError>` - Normalized prefix or [`ClientHintsError::InvalidPathPrefix`].
pub(crate) fn normalize_path_prefix(raw: &str) -> Result<Box<str>, ClientHintsError> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH {
        return Err(ClientHintsError::InvalidPathPrefix(raw.to_owned()));
    }
    for &b in bytes {
        if !(BYTE_SPACE..BYTE_DEL).contains(&b) {
            return Err(ClientHintsError::InvalidPathPrefix(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary (`prefix` or `prefix/...`, or `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when `path` matches `prefix` on a segment boundary.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_b: &[u8] = path.as_bytes();
    let pref_b: &[u8] = prefix.as_bytes();
    if path_b.len() < pref_b.len() || &path_b[..pref_b.len()] != pref_b {
        return false;
    }
    path_b.len() == pref_b.len() || path_b[pref_b.len()] == BYTE_SLASH
}

/// Formats a `u64` into an uninitialized 20-byte stack buffer using [`DEC_DIGITS_LUT`].
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>` - Destination uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline]
pub(crate) fn format_u64_stack(
    mut value: u64,
    buf: &mut MaybeUninit<[u8; U64_STACK_BUF_LEN]>,
) -> &str {
    let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
    let mut pos: usize = U64_STACK_BUF_LEN;
    unsafe {
        while value >= 100 {
            let pair: usize = ((value % 100) as usize) * 2;
            value /= 100;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        if value < 10 {
            pos -= 1;
            base.add(pos).write(BYTE_ZERO + (value as u8));
        } else {
            let pair: usize = (value as usize) * 2;
            pos -= 2;
            base.add(pos).write(DEC_DIGITS_LUT[pair]);
            base.add(pos + 1).write(DEC_DIGITS_LUT[pair + 1]);
        }
        from_utf8_unchecked(from_raw_parts(
            base.add(pos).cast_const(),
            U64_STACK_BUF_LEN - pos,
        ))
    }
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 SIMD scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte value.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first matching byte, or `None`.
#[inline(always)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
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
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Unquotes an RFC 8941 Structured-Field string literal (`"macOS"` -> `macOS`) without allocation.
///
/// # Arguments
///
/// - `&'a str` - Raw header value slice.
///
/// # Returns
///
/// - `&'a str` - Trimmed unquoted slice.
#[inline(always)]
pub(crate) fn unquote_sf_string<'a>(raw: &'a str) -> &'a str {
    let trimmed: &'a str = raw.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0] == BYTE_QUOTE && bytes[bytes.len() - 1] == BYTE_QUOTE {
        &trimmed[1..bytes.len() - 1]
    } else {
        trimmed
    }
}

/// Parses an RFC 8941 Structured-Field boolean (`?1`, `?0`, `true`, `false`) without allocation.
///
/// # Arguments
///
/// - `&str` - Raw header value.
///
/// # Returns
///
/// - `Option<bool>` - Parsed boolean value, or `None` when unrecognized.
#[inline(always)]
pub(crate) fn parse_sf_bool(raw: &str) -> Option<bool> {
    let trimmed: &str = raw.trim_ascii();
    if trimmed == SF_BOOL_TRUE || trimmed.eq_ignore_ascii_case(LITERAL_TRUE) {
        Some(true)
    } else if trimmed == SF_BOOL_FALSE || trimmed.eq_ignore_ascii_case(LITERAL_FALSE) {
        Some(false)
    } else {
        None
    }
}

/// Parses an unsigned ASCII integer (`u32`) without heap allocation or locale overhead.
///
/// # Arguments
///
/// - `&str` - Raw header value.
///
/// # Returns
///
/// - `Option<u32>` - Parsed integer, or `None` when empty, non-digit, or overflowing.
#[inline]
pub(crate) fn parse_u32_ascii(raw: &str) -> Option<u32> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - BYTE_ZERO))?;
    }
    Some(acc)
}

/// Parses a non-negative ASCII decimal number (`f32`) such as `DPR`, `Device-Memory`, or `Downlink` without allocation.
///
/// # Arguments
///
/// - `&str` - Raw header value.
///
/// # Returns
///
/// - `Option<f32>` - Parsed finite non-negative `f32`, or `None` when malformed.
#[inline]
pub(crate) fn parse_f32_ascii(raw: &str) -> Option<f32> {
    let bytes: &[u8] = raw.trim_ascii().as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut int_part: u64 = 0;
    let mut frac_part: u64 = 0;
    let mut frac_scale: f64 = 1.0;
    let mut frac_digits: u32 = 0;
    let mut saw_dot: bool = false;
    let mut saw_digit: bool = false;
    for &b in bytes {
        if b.is_ascii_digit() {
            saw_digit = true;
            let digit: u64 = u64::from(b - BYTE_ZERO);
            if !saw_dot {
                int_part = int_part.checked_mul(10)?.checked_add(digit)?;
            } else if frac_digits < MAX_FRAC_DIGITS {
                frac_part = frac_part * 10 + digit;
                frac_scale *= 10.0;
                frac_digits += 1;
            }
        } else if b == BYTE_DOT && !saw_dot {
            saw_dot = true;
        } else {
            return None;
        }
    }
    if !saw_digit {
        return None;
    }
    Some(((int_part as f64) + (frac_part as f64) / frac_scale) as f32)
}

/// Parses `Sec-CH-Prefers-Color-Scheme` header values (`light`, `dark`, `no-preference`).
///
/// # Arguments
///
/// - `&str` - Raw header value (quoted or unquoted).
///
/// # Returns
///
/// - `Option<ColorSchemePreference>` - Parsed color scheme preference, or `None`.
#[inline]
pub(crate) fn parse_color_scheme(raw: &str) -> Option<ColorSchemePreference> {
    let val: &str = unquote_sf_string(raw);
    if val.eq_ignore_ascii_case(COLOR_LIGHT) {
        Some(ColorSchemePreference::Light)
    } else if val.eq_ignore_ascii_case(COLOR_DARK) {
        Some(ColorSchemePreference::Dark)
    } else if val.eq_ignore_ascii_case(PREF_NO_PREFERENCE) {
        Some(ColorSchemePreference::NoPreference)
    } else {
        None
    }
}

/// Parses `Sec-CH-Prefers-Reduced-Motion` header values (`reduce`, `no-preference`).
///
/// # Arguments
///
/// - `&str` - Raw header value (quoted or unquoted).
///
/// # Returns
///
/// - `Option<ReducedMotionPreference>` - Parsed reduced-motion preference, or `None`.
#[inline]
pub(crate) fn parse_reduced_motion(raw: &str) -> Option<ReducedMotionPreference> {
    let val: &str = unquote_sf_string(raw);
    if val.eq_ignore_ascii_case(MOTION_REDUCE) {
        Some(ReducedMotionPreference::Reduce)
    } else if val.eq_ignore_ascii_case(PREF_NO_PREFERENCE) {
        Some(ReducedMotionPreference::NoPreference)
    } else {
        None
    }
}

/// Detects whether `request` arrived over HTTPS using HTTP/3 or a single-pass scan of trusted reverse-proxy scheme headers.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `bool` - Whether `X-Forwarded-Proto`, `Forwarded`, `Front-End-Https`, and `X-Url-Scheme` are trusted.
///
/// # Returns
///
/// - `bool` - `true` when the request is considered a secure HTTPS context.
#[inline]
pub(crate) fn is_request_https(request: &Request, trust_forwarded_proto: bool) -> bool {
    if request.get_version().is_http3() {
        return true;
    }
    if !trust_forwarded_proto {
        return false;
    }
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return false;
    }
    for (key, vals) in headers.iter() {
        let Some(val) = vals.back().map(String::as_str) else {
            continue;
        };
        match key.len() {
            17 if key.as_str() == HEADER_X_FORWARDED_PROTO => {
                let first: &str = match find_byte_simd(val.as_bytes(), BYTE_COMMA) {
                    Some(pos) => &val[..pos],
                    None => val,
                };
                if first.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS) {
                    return true;
                }
            }
            12 if key.as_str() == HEADER_X_URL_SCHEME => {
                if val.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS) {
                    return true;
                }
            }
            15 if key.as_str() == HEADER_FRONT_END_HTTPS => {
                if val.trim_ascii().eq_ignore_ascii_case(VALUE_ON) {
                    return true;
                }
            }
            9 if key.as_str() == HEADER_FORWARDED => {
                let first_hop: &str = match find_byte_simd(val.as_bytes(), BYTE_COMMA) {
                    Some(pos) => &val[..pos],
                    None => val,
                };
                let mut rest: &[u8] = first_hop.as_bytes();
                loop {
                    let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_SEMICOLON) {
                        Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                        None => (rest, &[]),
                    };
                    let trimmed: &[u8] = part.trim_ascii();
                    if trimmed.len() >= FORWARDED_PROTO_PREFIX.len()
                        && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                            .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX.as_bytes())
                    {
                        let val_bytes: &[u8] = &trimmed[FORWARDED_PROTO_PREFIX.len()..];
                        let val_str: &str = unsafe { from_utf8_unchecked(val_bytes) };
                        if unquote_sf_string(val_str).eq_ignore_ascii_case(SCHEME_HTTPS) {
                            return true;
                        }
                    }
                    if next.is_empty() {
                        break;
                    }
                    rest = next;
                }
            }
            _ => {}
        }
    }
    false
}

/// Checks whether `headers` contains `key`, avoiding SipHash on compact response maps.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing HTTP response header map.
/// - `&str` - Lowercase header name to check.
///
/// # Returns
///
/// - `bool` - `true` when `key` is already present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_contains_key_compact(headers: &ResponseHeaders, key: &str) -> bool {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for k in headers.keys() {
            if k.as_str() == key {
                return true;
            }
        }
        return false;
    }
    headers.contains_key(key)
}

/// Sets a response header in place, reusing existing storage without SipHash on compact header maps.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Lowercase header name.
/// - `&str` - Header value to set.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_response_header_in_place(response: &mut Response, name: &str, value: &str) {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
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
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Checks whether `vary_val` already contains `token` (ASCII case-insensitive) or `*` using 16-byte SIMD comma scanning.
///
/// # Arguments
///
/// - `&[u8]` - Existing `Vary` header value bytes.
/// - `&[u8]` - Candidate header token bytes.
///
/// # Returns
///
/// - `bool` - `true` when `token` is already listed or `Vary` contains `*`.
#[inline]
pub(crate) fn vary_contains_token_simd(vary_val: &[u8], token: &[u8]) -> bool {
    let mut rest: &[u8] = vary_val;
    loop {
        let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, &[]),
        };
        let trimmed: &[u8] = part.trim_ascii();
        if trimmed == VARY_WILDCARD.as_bytes() || trimmed.eq_ignore_ascii_case(token) {
            return true;
        }
        if next.is_empty() {
            return false;
        }
        rest = next;
    }
}

/// Updates `slot` in place with `val`, reusing any existing `String` heap allocation.
///
/// # Arguments
///
/// - `&mut Option<String>` - Destination optional string slot.
/// - `&str` - Replacement text.
#[inline(always)]
pub(crate) fn assign_opt_str_reuse(slot: &mut Option<String>, val: &str) {
    if let Some(existing) = slot.as_mut() {
        if existing.as_str() != val {
            existing.clear();
            existing.push_str(val);
        }
    } else {
        *slot = Some(val.to_owned());
    }
}

/// Overwrites an existing `VecDeque<String>` header value slot in place without reallocating when unchanged.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing response header value queue.
/// - `&str` - Replacement header value.
#[inline(always)]
pub(crate) fn write_deque_in_place(vals: &mut VecDeque<String>, value: &str) {
    if let Some(first) = vals.front_mut() {
        if first.as_str() != value {
            first.clear();
            first.push_str(value);
        }
        vals.truncate(1);
        return;
    }
    vals.push_back(value.to_owned());
}

/// Merges `vary_tokens` into an existing `Vary` value queue in a single SIMD pass (`O(N + K)`).
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing `Vary` header values.
/// - `&str` - Pre-joined frozen `Vary` value used when the existing value is empty.
/// - `&[Box<str>]` - Deduplicated individual `Vary` tokens.
///
/// # Returns
///
/// - `bool` - `true` when `Vary` was modified.
#[inline]
pub(crate) fn merge_vary_values_single_pass(
    values: &mut VecDeque<String>,
    vary_joined: &str,
    vary_tokens: &[Box<str>],
) -> bool {
    let Some(last) = values.back_mut() else {
        values.push_back(vary_joined.to_owned());
        return true;
    };
    let existing: &[u8] = last.as_bytes();
    let trimmed_all: &[u8] = existing.trim_ascii();
    if trimmed_all == VARY_WILDCARD.as_bytes() {
        return false;
    }
    if trimmed_all.is_empty() {
        last.clear();
        last.push_str(vary_joined);
        return true;
    }
    let tok_count: usize = vary_tokens.len();
    let use_bitmask: bool = tok_count <= 64;
    let mut seen_mask: u64 = 0;
    if use_bitmask {
        let mut rest: &[u8] = existing;
        loop {
            let (part, next): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let trimmed: &[u8] = part.trim_ascii();
            if trimmed == VARY_WILDCARD.as_bytes() {
                return false;
            }
            for (i, token) in vary_tokens.iter().enumerate() {
                let bit: u64 = 1u64 << i;
                if (seen_mask & bit) == 0 && trimmed.eq_ignore_ascii_case(token.as_bytes()) {
                    seen_mask |= bit;
                    break;
                }
            }
            if next.is_empty() {
                break;
            }
            rest = next;
        }
        let all_mask: u64 = if tok_count == 64 {
            u64::MAX
        } else {
            (1u64 << tok_count) - 1
        };
        if seen_mask == all_mask {
            return false;
        }
        let mut add_len: usize = 0;
        for (i, token) in vary_tokens.iter().enumerate() {
            if ((seen_mask >> i) & 1) == 0 {
                add_len += COMMA_SPACE.len() + token.len();
            }
        }
        last.reserve(add_len);
        for (i, token) in vary_tokens.iter().enumerate() {
            if ((seen_mask >> i) & 1) == 0 {
                last.push_str(COMMA_SPACE);
                last.push_str(token);
            }
        }
        return true;
    }
    let mut stack_buf: [MaybeUninit<u8>; VARY_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut overflow: Option<String> = None;
    let mut appended_any: bool = false;
    for token in vary_tokens.iter() {
        if vary_contains_token_simd(existing, token.as_bytes()) {
            continue;
        }
        let tok_bytes: &[u8] = token.as_bytes();
        appended_any = true;
        let needed: usize = COMMA_SPACE.len() + tok_bytes.len();
        if let Some(ref mut heap) = overflow {
            heap.push_str(COMMA_SPACE);
            heap.push_str(token);
        } else if stack_len + needed <= VARY_MERGE_STACK_CAP {
            unsafe {
                let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(COMMA_SPACE.as_ptr(), dst.add(stack_len), COMMA_SPACE.len());
                stack_len += COMMA_SPACE.len();
                copy_nonoverlapping(tok_bytes.as_ptr(), dst.add(stack_len), tok_bytes.len());
                stack_len += tok_bytes.len();
            }
        } else {
            let mut heap: String = String::with_capacity(stack_len + needed + 64);
            let existing_stack: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len))
            };
            heap.push_str(existing_stack);
            heap.push_str(COMMA_SPACE);
            heap.push_str(token);
            overflow = Some(heap);
        }
    }
    if !appended_any {
        return false;
    }
    if let Some(heap) = overflow {
        last.push_str(&heap);
    } else {
        let suffix: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(stack_buf.as_ptr().cast::<u8>(), stack_len))
        };
        last.push_str(suffix);
    }
    true
}

/// Deduplicates and merges `vary_tokens` into `response`'s `Vary` header using a stack `MaybeUninit` buffer.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&str` - Pre-joined frozen `Vary` value used when no existing `Vary` header is present.
/// - `&[Box<str>]` - Deduplicated individual `Vary` tokens for incremental merging.
///
/// # Returns
///
/// - `bool` - `true` when the `Vary` header was inserted or modified.
#[inline]
pub(crate) fn merge_vary_tokens(
    response: &mut Response,
    vary_joined: &str,
    vary_tokens: &[Box<str>],
) -> bool {
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let existing_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| k.as_str() == VARY)
            .map(|(_, v): (&String, &mut VecDeque<String>)| v)
    } else {
        headers.get_mut(VARY)
    };
    let Some(values) = existing_opt else {
        response.set_header(VARY, vary_joined);
        return true;
    };
    merge_vary_values_single_pass(values, vary_joined, vary_tokens)
}

/// Validates and deduplicates `hints` (preserving order, case-insensitively) into frozen comma-separated header text and token slice.
///
/// # Arguments
///
/// - `&[ClientHint]` - Primary hints list.
/// - `&[ClientHint]` - Additional hints (for example `Critical-CH`) merged into the list.
///
/// # Returns
///
/// - `Result<CompiledHintList, ClientHintsError>` - Pre-joined header string and unique token list.
pub(crate) fn compile_hint_list(
    primary: &[ClientHint],
    extra: &[ClientHint],
) -> Result<CompiledHintList, ClientHintsError> {
    let mut unique: Vec<Box<str>> = Vec::with_capacity(primary.len() + extra.len());
    for hint in primary.iter().chain(extra.iter()) {
        let name: &str = hint.as_header_name();
        if !is_valid_hint_token(name) {
            return Err(ClientHintsError::InvalidHintName(name.to_owned()));
        }
        if !unique
            .iter()
            .map(Box::as_ref)
            .any(|existing: &str| existing.eq_ignore_ascii_case(name))
        {
            unique.push(name.into());
        }
    }
    if unique.is_empty() {
        return Ok((None, Box::from([])));
    }
    let total_len: usize = unique
        .iter()
        .map(Box::as_ref)
        .map(|s: &str| s.len())
        .sum::<usize>()
        + (unique.len() - 1) * COMMA_SPACE.len();
    let mut joined: String = String::with_capacity(total_len);
    for (idx, token) in unique.iter().enumerate() {
        if idx > 0 {
            joined.push_str(COMMA_SPACE);
        }
        joined.push_str(token);
    }
    Ok((Some(joined.into_boxed_str()), unique.into_boxed_slice()))
}

/// Compiles a set of accept/critical/vary hints and lifetime into a frozen [`CompiledHintPolicy`].
///
/// # Arguments
///
/// - `bool` - Whether this policy bypasses all response mutations.
/// - `&[ClientHint]` - Configured `Accept-CH` hints.
/// - `&[ClientHint]` - Configured `Critical-CH` hints.
/// - `&[ClientHint]` - Explicit `Vary` hints (empty derives from `accept_ch` + `critical_ch`).
/// - `Option<u64>` - Optional `Accept-CH-Lifetime` seconds.
///
/// # Returns
///
/// - `Result<CompiledHintPolicy, ClientHintsError>` - Frozen compiled policy or validation error.
pub(crate) fn compile_hint_policy(
    bypass: bool,
    accept_ch: &[ClientHint],
    critical_ch: &[ClientHint],
    vary_hints: &[ClientHint],
    lifetime_secs: Option<u64>,
) -> Result<CompiledHintPolicy, ClientHintsError> {
    if bypass {
        return Ok(CompiledHintPolicy {
            bypass: true,
            accept_ch_header: None,
            critical_ch_header: None,
            lifetime_header: None,
            vary_joined: None,
            vary_tokens: Box::from([]),
        });
    }
    let (critical_ch_header, _): CompiledHintList = compile_hint_list(critical_ch, &[])?;
    let (accept_ch_header, accept_tokens): CompiledHintList =
        compile_hint_list(accept_ch, critical_ch)?;
    let (vary_joined, vary_tokens): CompiledHintList = if vary_hints.is_empty() {
        (accept_ch_header.clone(), accept_tokens)
    } else {
        compile_hint_list(vary_hints, &[])?
    };
    let lifetime_header: Option<Box<str>> = lifetime_secs.map(|secs: u64| {
        let mut buf: MaybeUninit<[u8; U64_STACK_BUF_LEN]> = MaybeUninit::uninit();
        format_u64_stack(secs, &mut buf).into()
    });
    Ok(CompiledHintPolicy {
        bypass: false,
        accept_ch_header,
        critical_ch_header,
        lifetime_header,
        vary_joined,
        vary_tokens,
    })
}

/// Constructs an empty uninitialized [`StackClientHints`] accumulator on the stack.
///
/// # Returns
///
/// - `StackClientHints` - Empty zero-allocation hint accumulator.
#[inline(always)]
pub(crate) fn new_stack_client_hints() -> StackClientHints {
    StackClientHints {
        str_buf: [const { MaybeUninit::uninit() }; 128],
        str_len: 0,
        str_overflow: None,
        ua: None,
        mobile: None,
        platform: None,
        platform_version: None,
        arch: None,
        bitness: None,
        model: None,
        full_version_list: None,
        prefers_color_scheme: None,
        prefers_reduced_motion: None,
        dpr: None,
        width: None,
        viewport_width: None,
        device_memory_gb: None,
        save_data: false,
        rtt_ms: None,
        downlink_mbps: None,
        ect: None,
        hint_count: 0,
    }
}

/// Appends a UTF-8 hint string into `hints`'s stack arena, spilling lazily only above `256` bytes.
///
/// # Arguments
///
/// - `&mut StackClientHints` - Target hint accumulator.
/// - `&str` - Non-empty UTF-8 slice to record.
///
/// # Returns
///
/// - `(usize, usize)` - `(start, len)` span inside the arena.
#[inline(always)]
pub(crate) fn push_stack_hint_str(hints: &mut StackClientHints, val: &str) -> (usize, usize) {
    let bytes: &[u8] = val.as_bytes();
    let add: usize = bytes.len();
    if let Some(vec) = hints.str_overflow.as_mut() {
        let start: usize = vec.len();
        vec.extend_from_slice(bytes);
        return (start, add);
    }
    let start: usize = hints.str_len;
    if start + add <= 128 {
        let dst: *mut u8 = hints.str_buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `start + add <= 128` and `bytes` does not overlap `str_buf`.
        unsafe {
            copy_nonoverlapping(bytes.as_ptr(), dst.add(start), add);
        }
        hints.str_len = start + add;
        return (start, add);
    }
    let mut vec: Vec<u8> = Vec::with_capacity(start + add + 64);
    // SAFETY: `0..start` bytes in `str_buf` were initialized previously.
    let prefix: &[u8] = unsafe { from_raw_parts(hints.str_buf.as_ptr().cast::<u8>(), start) };
    vec.extend_from_slice(prefix);
    vec.extend_from_slice(bytes);
    hints.str_overflow = Some(vec);
    (start, add)
}

/// Copies stack-accumulated hints into `target`, reusing existing `String` heap capacities in place.
///
/// # Arguments
///
/// - `&mut ClientHintsSnapshot` - Destination snapshot updated in place.
/// - `&StackClientHints` - Single-pass parsed hint accumulator.
#[inline(always)]
pub(crate) fn copy_stack_into_snapshot(target: &mut ClientHintsSnapshot, src: &StackClientHints) {
    let arena: &[u8] = match src.str_overflow.as_deref() {
        Some(vec) => vec,
        // SAFETY: `0..src.str_len` bytes of `str_buf` contain valid UTF-8 written by `push_stack_hint_str`.
        None => unsafe { from_raw_parts(src.str_buf.as_ptr().cast::<u8>(), src.str_len) },
    };
    match src.ua {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.ua, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.ua = None,
    }
    target.mobile = src.mobile;
    match src.platform {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.platform, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.platform = None,
    }
    match src.platform_version {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.platform_version, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.platform_version = None,
    }
    match src.arch {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.arch, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.arch = None,
    }
    match src.bitness {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.bitness, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.bitness = None,
    }
    match src.model {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.model, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.model = None,
    }
    match src.full_version_list {
        Some((s, l)) => {
            // SAFETY: Every span was written from a valid `&str` in `push_stack_hint_str`.
            assign_opt_str_reuse(&mut target.full_version_list, unsafe {
                from_utf8_unchecked(&arena[s..s + l])
            });
        }
        None => target.full_version_list = None,
    }
    target.prefers_color_scheme = src.prefers_color_scheme;
    target.prefers_reduced_motion = src.prefers_reduced_motion;
    target.dpr = src.dpr;
    target.width = src.width;
    target.viewport_width = src.viewport_width;
    target.device_memory_gb = src.device_memory_gb;
    target.save_data = src.save_data;
    target.rtt_ms = src.rtt_ms;
    target.downlink_mbps = src.downlink_mbps;
    target.ect = src.ect;
    target.hint_count = src.hint_count;
}

/// Writes `parsed` into `ctx`'s keep-alive snapshot slot in a single map lookup with zero sentinel traffic.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&StackClientHints` - Single-pass parsed hint accumulator.
/// - `bool` - When `true`, creates a new map entry if absent; when `false`, only clears an existing keep-alive slot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_stack_snapshot_in_place(
    ctx: &mut Context,
    parsed: &StackClientHints,
    insert_if_missing: bool,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SNAPSHOT_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SNAPSHOT_MAP_KEY)
    };
    if let Some(slot) = existing_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ClientHintsSnapshot>()
        {
            copy_stack_into_snapshot(existing, parsed);
            return;
        }
        let mut fresh: ClientHintsSnapshot = ClientHintsSnapshot::default();
        copy_stack_into_snapshot(&mut fresh, parsed);
        *slot = Arc::new(fresh);
        return;
    }
    if insert_if_missing {
        let mut fresh: ClientHintsSnapshot = ClientHintsSnapshot::default();
        copy_stack_into_snapshot(&mut fresh, parsed);
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(fresh));
    }
}

/// Stores an existing [`ArcAnySendSync`] snapshot slot inside `ctx`, reusing the key when present.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ArcAnySendSync` - Snapshot attribute handle.
#[cfg(test)]
pub(crate) fn put_snapshot_attr_arc(ctx: &mut Context, value: ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == ATTR_SNAPSHOT_MAP_KEY {
                *slot = value;
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(ATTR_SNAPSHOT_MAP_KEY) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), value);
}

/// Stores `snapshot` in `ctx` attributes under [`ATTR_CLIENT_HINTS_SNAPSHOT`], reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ClientHintsSnapshot` - Parsed incoming client hints snapshot.
#[cfg(test)]
pub(crate) fn put_snapshot_attr(ctx: &mut Context, snapshot: ClientHintsSnapshot) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SNAPSHOT_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SNAPSHOT_MAP_KEY)
    };
    if let Some(slot) = existing_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<ClientHintsSnapshot>()
        {
            *existing = snapshot;
            return;
        }
        *slot = Arc::new(snapshot);
        return;
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_SNAPSHOT_MAP_KEY.to_owned(), Arc::new(snapshot));
}

/// Reads a cloned [`ClientHintsSnapshot`] from `ctx` attributes without mutating the map or small-map SipHash.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<ClientHintsSnapshot>` - Cloned snapshot if stored on this request.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_snapshot_attr(ctx: &Context) -> Option<ClientHintsSnapshot> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, raw) in attrs.iter() {
            if k == ATTR_SNAPSHOT_MAP_KEY {
                return raw.downcast_ref::<ClientHintsSnapshot>().cloned();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_SNAPSHOT_MAP_KEY)
        .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<ClientHintsSnapshot>())
        .cloned()
}
