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

/// Validates that `token` is a non-empty RFC 9110 HTTP header token using [`TCHAR_LUT`].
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
    if bytes.is_empty() {
        return false;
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

/// Borrows the last header value for a lowercase request header key without allocation.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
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

/// Detects whether `request` arrived over HTTPS using HTTP/3 or trusted reverse-proxy scheme headers.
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
    if let Some(proto) = request_header_back(headers, HEADER_X_FORWARDED_PROTO) {
        let first: &str = match find_byte_simd(proto.as_bytes(), BYTE_COMMA) {
            Some(pos) => &proto[..pos],
            None => proto,
        };
        if first.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS) {
            return true;
        }
    }
    if let Some(scheme) = request_header_back(headers, HEADER_X_URL_SCHEME)
        && scheme.trim_ascii().eq_ignore_ascii_case(SCHEME_HTTPS)
    {
        return true;
    }
    if let Some(fe_https) = request_header_back(headers, HEADER_FRONT_END_HTTPS)
        && fe_https.trim_ascii().eq_ignore_ascii_case(VALUE_ON)
    {
        return true;
    }
    if let Some(forwarded) = request_header_back(headers, HEADER_FORWARDED) {
        let first_hop: &str = match find_byte_simd(forwarded.as_bytes(), BYTE_COMMA) {
            Some(pos) => &forwarded[..pos],
            None => forwarded,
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
    false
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
    let Some(last) = values.back_mut() else {
        values.push_back(vary_joined.to_owned());
        return true;
    };
    let existing: &[u8] = last.as_bytes();
    if existing.trim_ascii() == VARY_WILDCARD.as_bytes() {
        return false;
    }
    if existing.trim_ascii().is_empty() {
        last.clear();
        last.push_str(vary_joined);
        return true;
    }
    let mut stack_buf: [MaybeUninit<u8>; VARY_MERGE_STACK_CAP] =
        [MaybeUninit::uninit(); VARY_MERGE_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut overflow: Option<String> = None;
    let mut appended_any: bool = false;
    for token in vary_tokens {
        let tok_bytes: &[u8] = token.as_bytes();
        if vary_contains_token_simd(existing, tok_bytes) {
            continue;
        }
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
    let (accept_ch_header, accept_tokens): CompiledHintList =
        compile_hint_list(accept_ch, critical_ch)?;
    let (critical_ch_header, _): CompiledHintList = compile_hint_list(critical_ch, &[])?;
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

/// Stores `snapshot` in `ctx` attributes under [`ATTR_CLIENT_HINTS_SNAPSHOT`], reusing any existing unique slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ClientHintsSnapshot` - Parsed incoming client hints snapshot.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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
