use super::*;

/// Returns the fixed telemetry stripe index (`0..32`) assigned to the current worker thread.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_index() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Reports whether a byte is an illegal HTTP cookie control byte (`< 0x20` except HTAB, or `0x7F`).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` when the byte is an illegal control character.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_cookie_ctl_byte(byte: u8) -> bool {
    (byte < BYTE_SPACE && byte != BYTE_TAB) || byte == BYTE_DEL
}

/// Scans `bytes` for the first `;`, `=`, or illegal CTL byte using 16-byte NEON vectors on `aarch64`.
///
/// # Arguments
///
/// - `&[u8]` - Inbound `Cookie` header slice.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Offset and matching byte, or `None` when none appear.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_cookie_delim_or_ctl(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut off: usize = 0;
    if len >= 16 {
        // SAFETY: NEON intrinsics are architecturally guaranteed on `aarch64` targets.
        unsafe {
            let v_semi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
            let v_eq: uint8x16_t = vdupq_n_u8(BYTE_EQUALS);
            let v_space: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let v_tab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            while off + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(bytes.as_ptr().add(off));
                let eq_semi: uint8x16_t = vceqq_u8(chunk, v_semi);
                let eq_eq: uint8x16_t = vceqq_u8(chunk, v_eq);
                let lt_space: uint8x16_t = vcltq_u8(chunk, v_space);
                let eq_tab: uint8x16_t = vceqq_u8(chunk, v_tab);
                let ctl_lo: uint8x16_t = vandq_u8(lt_space, vmvnq_u8(eq_tab));
                let eq_del: uint8x16_t = vceqq_u8(chunk, v_del);
                let delim: uint8x16_t = vorrq_u8(eq_semi, eq_eq);
                let ctl: uint8x16_t = vorrq_u8(ctl_lo, eq_del);
                let hit: uint8x16_t = vorrq_u8(delim, ctl);
                if vmaxvq_u8(hit) != 0 {
                    let mut idx: usize = off;
                    loop {
                        let b: u8 = bytes[idx];
                        if b == BYTE_SEMICOLON || b == BYTE_EQUALS || is_cookie_ctl_byte(b) {
                            return Some((idx, b));
                        }
                        idx += 1;
                    }
                }
                off += 16;
            }
        }
    }
    while off < len {
        let b: u8 = bytes[off];
        if b == BYTE_SEMICOLON || b == BYTE_EQUALS || is_cookie_ctl_byte(b) {
            return Some((off, b));
        }
        off += 1;
    }
    None
}

/// Scans `bytes` for the first `;`, `=`, or illegal CTL byte using 16-byte SSE2 vectors on `x86_64`.
///
/// # Arguments
///
/// - `&[u8]` - Inbound `Cookie` header slice.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Offset and matching byte, or `None` when none appear.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_cookie_delim_or_ctl(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut off: usize = 0;
    if len >= 16 {
        // SAFETY: SSE2 intrinsics are baseline on every `x86_64` CPU.
        unsafe {
            let v_semi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
            let v_eq: __m128i = _mm_set1_epi8(BYTE_EQUALS as i8);
            let v_space: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
            let v_neg_one: __m128i = _mm_set1_epi8(-1);
            let v_tab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            while off + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(bytes.as_ptr().add(off).cast::<__m128i>());
                let eq_semi: __m128i = _mm_cmpeq_epi8(chunk, v_semi);
                let eq_eq: __m128i = _mm_cmpeq_epi8(chunk, v_eq);
                let lt_space: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(v_space, chunk),
                    _mm_cmpgt_epi8(chunk, v_neg_one),
                );
                let eq_tab: __m128i = _mm_cmpeq_epi8(chunk, v_tab);
                let ctl_lo: __m128i = _mm_andnot_si128(eq_tab, lt_space);
                let eq_del: __m128i = _mm_cmpeq_epi8(chunk, v_del);
                let delim: __m128i = _mm_or_si128(eq_semi, eq_eq);
                let ctl: __m128i = _mm_or_si128(ctl_lo, eq_del);
                let mask: u32 = _mm_movemask_epi8(_mm_or_si128(delim, ctl)) as u32;
                if mask != 0 {
                    let hit_idx: usize = off + mask.trailing_zeros() as usize;
                    return Some((hit_idx, bytes[hit_idx]));
                }
                off += 16;
            }
        }
    }
    while off < len {
        let b: u8 = bytes[off];
        if b == BYTE_SEMICOLON || b == BYTE_EQUALS || is_cookie_ctl_byte(b) {
            return Some((off, b));
        }
        off += 1;
    }
    None
}

/// Scans `bytes` for the first `;`, `=`, or illegal CTL byte using 8-byte SWAR on other architectures.
///
/// # Arguments
///
/// - `&[u8]` - Inbound `Cookie` header slice.
///
/// # Returns
///
/// - `Option<(usize, u8)>` - Offset and matching byte, or `None` when none appear.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_cookie_delim_or_ctl(bytes: &[u8]) -> Option<(usize, u8)> {
    let len: usize = bytes.len();
    let mut off: usize = 0;
    while off + 8 <= len {
        let word: u64 = u64::from_ne_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ]);
        let x_semi: u64 = word ^ SWAR_SEMICOLON;
        let has_semi: u64 = x_semi.wrapping_sub(SWAR_LO_ONES) & !x_semi & SWAR_HI_BITS;
        let x_eq: u64 = word ^ SWAR_EQUALS;
        let has_eq: u64 = x_eq.wrapping_sub(SWAR_LO_ONES) & !x_eq & SWAR_HI_BITS;
        let has_lt_space: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
        let x_del: u64 = word ^ SWAR_DEL;
        let has_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
        if ((has_semi | has_eq) | (has_lt_space | has_del)) != 0 {
            let mut idx: usize = off;
            let end: usize = off + 8;
            while idx < end {
                let b: u8 = bytes[idx];
                if b == BYTE_SEMICOLON || b == BYTE_EQUALS || is_cookie_ctl_byte(b) {
                    return Some((idx, b));
                }
                idx += 1;
            }
        }
        off += 8;
    }
    while off < len {
        let b: u8 = bytes[off];
        if b == BYTE_SEMICOLON || b == BYTE_EQUALS || is_cookie_ctl_byte(b) {
            return Some((off, b));
        }
        off += 1;
    }
    None
}

/// Validates and normalizes a path rule pattern (must start with `/`, no whitespace/CTL/query/fragment).
///
/// # Arguments
///
/// - `&str` - Raw path rule pattern.
///
/// # Returns
///
/// - `Result<Box<str>, CookiePrefixError>` - Normalized path pattern without trailing slash (except `"/"`).
pub(crate) fn normalize_path_pattern(raw: &str) -> Result<Box<str>, CookiePrefixError> {
    if raw.is_empty() || !raw.starts_with(ROOT_PATH) {
        return Err(CookiePrefixError::InvalidPathRule(raw.to_owned()));
    }
    for byte in raw.bytes() {
        if !(BYTE_VCHAR_MIN..BYTE_DEL).contains(&byte) || byte == b'?' || byte == b'#' {
            return Err(CookiePrefixError::InvalidPathRule(raw.to_owned()));
        }
    }
    let trimmed: &str = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    let normalized: &str = if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    };
    Ok(Box::from(normalized))
}

/// Reports whether `path` matches a segment-bounded `prefix` rule.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Compiled prefix pattern without trailing slash (except `"/"`).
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
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
}

/// Strips optional leading/trailing ASCII OWS (space and horizontal tab) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Input slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Classifies whether a cookie name carries the RFC 6265bis `__Host-` or `__Secure-` prefix.
///
/// Matches prefixes ASCII case-insensitively per RFC 6265bis §5.6 to prevent case-confusion bypasses.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed cookie name bytes.
///
/// # Returns
///
/// - `CookiePrefixKind` - Detected prefix kind.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn classify_cookie_prefix(name: &[u8]) -> CookiePrefixKind {
    if name.len() >= COOKIE_PREFIX_HOST.len() && name[0] == b'_' && name[1] == b'_' {
        if name[..COOKIE_PREFIX_HOST.len()].eq_ignore_ascii_case(COOKIE_PREFIX_HOST.as_bytes()) {
            return CookiePrefixKind::Host;
        }
        if name.len() >= COOKIE_PREFIX_SECURE.len()
            && name[..COOKIE_PREFIX_SECURE.len()]
                .eq_ignore_ascii_case(COOKIE_PREFIX_SECURE.as_bytes())
        {
            return CookiePrefixKind::Secure;
        }
    }
    CookiePrefixKind::None
}

/// Reports whether every byte of `name` is a valid RFC 6265 / RFC 9110 cookie-name token byte.
///
/// # Arguments
///
/// - `&[u8]` - Candidate cookie name bytes.
///
/// # Returns
///
/// - `bool` - `true` when non-empty and all bytes are legal token characters.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_cookie_name(name: &[u8]) -> bool {
    if name.is_empty() {
        return false;
    }
    for &b in name {
        if COOKIE_NAME_LUT[b as usize] == 0 {
            return false;
        }
    }
    true
}

/// Detects whether a request arrived over HTTPS based on configuration, HTTP/3, or forwarded headers.
///
/// # Arguments
///
/// - `&Context` - Active request context.
/// - `bool` - Whether all requests on this server are assumed to use direct TLS termination.
/// - `bool` - Whether `X-Forwarded-Proto` and RFC 7239 `Forwarded` headers are trusted.
///
/// # Returns
///
/// - `bool` - `true` when the transport is classified as secure HTTPS.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn detect_secure_transport(
    ctx: &Context,
    assume_secure_transport: bool,
    trust_forwarded_proto: bool,
) -> bool {
    if assume_secure_transport {
        return true;
    }
    if *ctx.get_request().get_version() == HttpVersion::Http3 {
        return true;
    }
    if !trust_forwarded_proto {
        return false;
    }
    let headers: &RequestHeaders = ctx.get_request().get_headers();
    if let Some(vals) = headers.get(X_FORWARDED_PROTO_HEADER) {
        for raw in vals {
            let first_proto: &str = match raw.find(BYTE_COMMA as char) {
                Some(pos) => raw[..pos].trim(),
                None => raw.trim(),
            };
            if first_proto.eq_ignore_ascii_case(SCHEME_HTTPS) {
                return true;
            }
        }
    }
    if let Some(vals) = headers.get(FORWARDED_HEADER) {
        for raw in vals {
            for element in raw.split(BYTE_COMMA as char) {
                for param in element.split(BYTE_SEMICOLON as char) {
                    let trimmed: &str = param.trim();
                    if trimmed.len() >= FORWARDED_PROTO_PREFIX.len()
                        && trimmed[..FORWARDED_PROTO_PREFIX.len()]
                            .eq_ignore_ascii_case(FORWARDED_PROTO_PREFIX)
                    {
                        let val: &str = trimmed[FORWARDED_PROTO_PREFIX.len()..]
                            .trim()
                            .trim_matches(BYTE_QUOTE as char);
                        if val.eq_ignore_ascii_case(SCHEME_HTTPS) {
                            return true;
                        }
                    }
                }
            }
        }
    }
    false
}

/// Inserts or overwrites a typed value inside `ctx`'s attribute map while reusing an existing key slot.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `&str` - Preformatted attribute map key (`External("...")`).
/// - `ArcAnySendSync` - Type-erased value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync, _> = ctx.get_mut_attributes();
    if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Scans one inbound `Cookie` header value with the SIMD/SWAR delimiter+CTL scanner.
///
/// # Arguments
///
/// - `&str` - Raw inbound `Cookie` header value.
/// - `bool` - Whether the request transport is secure HTTPS.
/// - `InboundPrefixAction` - Effective action for insecure `__Host-`/`__Secure-` cookies.
/// - `MalformedCookieAction` - Effective action for malformed syntax or CTL bytes.
///
/// # Returns
///
/// - `CookieHeaderScanResult` - Counts, last violation, whether stripping occurred, and optional rebuilt header.
pub(crate) fn scan_inbound_cookie_header(
    raw: &str,
    is_secure: bool,
    prefix_action: InboundPrefixAction,
    malformed_action: MalformedCookieAction,
) -> CookieHeaderScanResult {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    let mut host_seen: u32 = 0;
    let mut secure_seen: u32 = 0;
    let mut insecure_violations: u32 = 0;
    let mut malformed_violations: u32 = 0;
    let mut last_violation: Option<CookiePrefixViolationKind> = None;
    let mut any_stripped: bool = false;
    let mut stack_buf: [u8; COOKIE_STRIP_STACK_CAP] = [0u8; COOKIE_STRIP_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut heap_buf: Option<Vec<u8>> = None;
    let mut kept_pairs: [(usize, usize); 32] = [(0, 0); 32];
    let mut kept_count: usize = 0;
    let mut overflow_kept: Option<Vec<(usize, usize)>> = None;
    let need_strip_prefix: bool = !is_secure && prefix_action == InboundPrefixAction::Strip;
    let need_strip_malformed: bool = malformed_action == MalformedCookieAction::Strip;
    let check_malformed: bool = malformed_action != MalformedCookieAction::Disabled;
    let check_prefix: bool = prefix_action != InboundPrefixAction::Disabled;
    while pos < len {
        let pair_start: usize = pos;
        let mut eq_pos: Option<usize> = None;
        let mut has_ctl: bool = false;
        let mut pair_end: usize = len;
        let mut scan_pos: usize = pos;
        while scan_pos < len {
            let Some((rel, hit_byte)) = scan_cookie_delim_or_ctl(&bytes[scan_pos..]) else {
                break;
            };
            let abs: usize = scan_pos + rel;
            if hit_byte == BYTE_SEMICOLON {
                pair_end = abs;
                pos = abs + 1;
                break;
            }
            if hit_byte == BYTE_EQUALS {
                if eq_pos.is_none() {
                    eq_pos = Some(abs);
                }
            } else {
                has_ctl = true;
            }
            scan_pos = abs + 1;
        }
        if pair_end == len {
            pos = len;
        }
        let pair_slice: &[u8] = trim_ows(&bytes[pair_start..pair_end]);
        if pair_slice.is_empty() {
            continue;
        }
        let mut drop_pair: bool = false;
        if has_ctl && check_malformed {
            malformed_violations += 1;
            last_violation = Some(CookiePrefixViolationKind::ControlCharacter);
            if need_strip_malformed {
                drop_pair = true;
                any_stripped = true;
            }
        } else {
            let trimmed_start: usize = pair_slice.as_ptr() as usize - bytes.as_ptr() as usize;
            match eq_pos {
                None => {
                    if check_malformed {
                        malformed_violations += 1;
                        last_violation = Some(CookiePrefixViolationKind::MalformedSyntax);
                        if need_strip_malformed {
                            drop_pair = true;
                            any_stripped = true;
                        }
                    }
                }
                Some(eq_abs) => {
                    let name_bytes: &[u8] = trim_ows(&bytes[trimmed_start..eq_abs]);
                    if !is_valid_cookie_name(name_bytes) {
                        if check_malformed {
                            malformed_violations += 1;
                            last_violation = Some(CookiePrefixViolationKind::MalformedSyntax);
                            if need_strip_malformed {
                                drop_pair = true;
                                any_stripped = true;
                            }
                        }
                    } else {
                        let prefix: CookiePrefixKind = classify_cookie_prefix(name_bytes);
                        match prefix {
                            CookiePrefixKind::Host => {
                                host_seen += 1;
                                if !is_secure && check_prefix {
                                    insecure_violations += 1;
                                    last_violation =
                                        Some(CookiePrefixViolationKind::InsecureHostPrefix);
                                    if need_strip_prefix {
                                        drop_pair = true;
                                        any_stripped = true;
                                    }
                                }
                            }
                            CookiePrefixKind::Secure => {
                                secure_seen += 1;
                                if !is_secure && check_prefix {
                                    insecure_violations += 1;
                                    last_violation =
                                        Some(CookiePrefixViolationKind::InsecureSecurePrefix);
                                    if need_strip_prefix {
                                        drop_pair = true;
                                        any_stripped = true;
                                    }
                                }
                            }
                            CookiePrefixKind::None => {}
                        }
                    }
                }
            }
        }
        if !drop_pair && (need_strip_prefix || need_strip_malformed) {
            let span: (usize, usize) = (
                pair_slice.as_ptr() as usize - bytes.as_ptr() as usize,
                pair_slice.len(),
            );
            if kept_count < kept_pairs.len() {
                kept_pairs[kept_count] = span;
                kept_count += 1;
            } else {
                overflow_kept.get_or_insert_with(Vec::new).push(span);
            }
        }
    }
    let rebuilt: Option<String> = if any_stripped {
        let mut first: bool = true;
        let sep_bytes: &[u8] = ATTR_SEP.as_bytes();
        let extra_slice: &[(usize, usize)] = match overflow_kept.as_deref() {
            Some(slice) => slice,
            None => &[],
        };
        for &(start, slice_len) in kept_pairs[..kept_count].iter().chain(extra_slice.iter()) {
            let part: &[u8] = &bytes[start..start + slice_len];
            let sep_len: usize = if first { 0 } else { sep_bytes.len() };
            if let Some(vec) = heap_buf.as_mut() {
                vec.extend_from_slice(sep_bytes);
                vec.extend_from_slice(part);
            } else if stack_len + sep_len + part.len() <= COOKIE_STRIP_STACK_CAP {
                if !first {
                    stack_buf[stack_len..stack_len + sep_bytes.len()].copy_from_slice(sep_bytes);
                    stack_len += sep_bytes.len();
                }
                stack_buf[stack_len..stack_len + part.len()].copy_from_slice(part);
                stack_len += part.len();
            } else {
                let mut vec: Vec<u8> = Vec::with_capacity(stack_len + sep_len + part.len() + 64);
                vec.extend_from_slice(&stack_buf[..stack_len]);
                if !first {
                    vec.extend_from_slice(sep_bytes);
                }
                vec.extend_from_slice(part);
                heap_buf = Some(vec);
            }
            first = false;
        }
        let out: String = match heap_buf {
            Some(vec) => {
                // SAFETY: Every slice copied into `vec` came from valid UTF-8 `raw` and ASCII `ATTR_SEP`.
                unsafe { String::from_utf8_unchecked(vec) }
            }
            None => {
                // SAFETY: Every slice copied into `stack_buf` came from valid UTF-8 `raw` and ASCII `ATTR_SEP`.
                unsafe { from_utf8_unchecked(&stack_buf[..stack_len]) }.to_owned()
            }
        };
        Some(out)
    } else {
        None
    };
    (
        host_seen,
        secure_seen,
        insecure_violations,
        malformed_violations,
        last_violation,
        any_stripped,
        rebuilt,
    )
}

/// Appends `bytes` into a stack buffer, spilling to `heap` only if capacity would be exceeded.
///
/// # Arguments
///
/// - `&mut [u8; SET_COOKIE_STACK_CAP]` - Stack destination buffer.
/// - `&mut usize` - Active byte count in `stack`.
/// - `&mut Option<Vec<u8>>` - Lazy heap spillover buffer.
/// - `&[u8]` - Bytes to append.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn append_set_cookie_bytes(
    stack: &mut [u8; SET_COOKIE_STACK_CAP],
    stack_len: &mut usize,
    heap: &mut Option<Vec<u8>>,
    src: &[u8],
) {
    if let Some(vec) = heap.as_mut() {
        vec.extend_from_slice(src);
        return;
    }
    if *stack_len + src.len() <= SET_COOKIE_STACK_CAP {
        stack[*stack_len..*stack_len + src.len()].copy_from_slice(src);
        *stack_len += src.len();
        return;
    }
    let mut vec: Vec<u8> = Vec::with_capacity(*stack_len + src.len() + 128);
    vec.extend_from_slice(&stack[..*stack_len]);
    vec.extend_from_slice(src);
    *heap = Some(vec);
}

/// Evaluates and optionally hardens a single outbound `Set-Cookie` header value per RFC 6265bis.
///
/// # Arguments
///
/// - `&str` - Raw outbound `Set-Cookie` header value.
/// - `ResponsePrefixMode` - Effective enforcement mode for `__Host-` / `__Secure-` cookies.
/// - `bool` - Whether global `HttpOnly` hardening is enabled.
/// - `bool` - Whether global `Secure` hardening is enabled.
/// - `Option<CookieSameSite>` - Optional default `SameSite` attribute to inject when absent.
///
/// # Returns
///
/// - `SetCookieEvalResult` - `(decision, prefix_violated, hardening_counts)`.
pub(crate) fn evaluate_set_cookie_header(
    raw: &str,
    prefix_mode: ResponsePrefixMode,
    enforce_http_only: bool,
    enforce_secure: bool,
    default_same_site: Option<CookieSameSite>,
) -> SetCookieEvalResult {
    let (first_part, rest_attrs): (&str, &str) = match raw.find(BYTE_SEMICOLON as char) {
        Some(pos) => (&raw[..pos], &raw[pos + 1..]),
        None => (raw, ""),
    };
    let name_part: &str = match first_part.find(BYTE_EQUALS as char) {
        Some(eq) => first_part[..eq].trim(),
        None => first_part.trim(),
    };
    let prefix: CookiePrefixKind = classify_cookie_prefix(name_part.as_bytes());
    let mut has_secure: bool = false;
    let mut has_http_only: bool = false;
    let mut has_domain: bool = false;
    let mut has_path_root: bool = false;
    let mut has_non_root_path: bool = false;
    let mut has_same_site: bool = false;
    let mut has_same_site_none: bool = false;
    if !rest_attrs.is_empty() {
        for attr in rest_attrs.split(BYTE_SEMICOLON as char) {
            let trimmed: &str = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (attr_name, attr_val): (&str, Option<&str>) =
                match trimmed.find(BYTE_EQUALS as char) {
                    Some(eq) => (trimmed[..eq].trim(), Some(trimmed[eq + 1..].trim())),
                    None => (trimmed, None),
                };
            if attr_name.eq_ignore_ascii_case(KEY_SECURE) {
                has_secure = true;
            } else if attr_name.eq_ignore_ascii_case(KEY_HTTP_ONLY) {
                has_http_only = true;
            } else if attr_name.eq_ignore_ascii_case(KEY_DOMAIN) {
                has_domain = true;
            } else if attr_name.eq_ignore_ascii_case(KEY_PATH) {
                if attr_val == Some(ROOT_PATH) {
                    has_path_root = true;
                } else {
                    has_non_root_path = true;
                }
            } else if attr_name.eq_ignore_ascii_case(KEY_SAME_SITE) {
                has_same_site = true;
                if let Some(val) = attr_val
                    && val.eq_ignore_ascii_case(VAL_NONE)
                {
                    has_same_site_none = true;
                }
            }
        }
    }
    let host_violated: bool = if prefix == CookiePrefixKind::Host {
        let missing_req: bool = !has_secure || !has_path_root;
        let bad_attr: bool = has_non_root_path || has_domain;
        missing_req || bad_attr
    } else {
        false
    };
    let secure_violated: bool = prefix == CookiePrefixKind::Secure && !has_secure;
    let prefix_violated: bool = host_violated || secure_violated;
    if prefix_violated {
        match prefix_mode {
            ResponsePrefixMode::RejectStrip => {
                return (SetCookieDecision::DropHeader, true, (0, 0, 0, 0, 0));
            }
            ResponsePrefixMode::AuditOnly => {
                return (SetCookieDecision::KeepUnchanged, true, (0, 0, 0, 0, 0));
            }
            ResponsePrefixMode::AutoHarden | ResponsePrefixMode::Disabled => {}
        }
    }
    let harden_prefix: bool = prefix_violated && prefix_mode == ResponsePrefixMode::AutoHarden;
    let is_audit_only_global: bool = prefix_mode == ResponsePrefixMode::AuditOnly;
    let need_strip_domain: bool = harden_prefix && prefix == CookiePrefixKind::Host && has_domain;
    let need_fix_path: bool =
        harden_prefix && prefix == CookiePrefixKind::Host && (!has_path_root || has_non_root_path);
    let inject_same_site: Option<CookieSameSite> = if !is_audit_only_global && !has_same_site {
        default_same_site
    } else {
        None
    };
    let same_site_requires_secure: bool =
        has_same_site_none || inject_same_site == Some(CookieSameSite::None);
    let need_secure: bool = !has_secure
        && (harden_prefix
            || (!is_audit_only_global && (enforce_secure || same_site_requires_secure)));
    let need_http_only: bool = !is_audit_only_global && enforce_http_only && !has_http_only;
    if !need_strip_domain
        && !need_fix_path
        && !need_secure
        && !need_http_only
        && inject_same_site.is_none()
    {
        return (
            SetCookieDecision::KeepUnchanged,
            prefix_violated,
            (0, 0, 0, 0, 0),
        );
    }
    let mut stack: [u8; SET_COOKIE_STACK_CAP] = [0u8; SET_COOKIE_STACK_CAP];
    let mut stack_len: usize = 0;
    let mut heap: Option<Vec<u8>> = None;
    let sep_bytes: &[u8] = ATTR_SEP.as_bytes();
    append_set_cookie_bytes(
        &mut stack,
        &mut stack_len,
        &mut heap,
        first_part.trim().as_bytes(),
    );
    let mut domain_stripped_count: u64 = 0;
    let mut path_fixed_count: u64 = 0;
    let mut emitted_root_path: bool = false;
    if !rest_attrs.is_empty() {
        for attr in rest_attrs.split(BYTE_SEMICOLON as char) {
            let trimmed: &str = attr.trim();
            if trimmed.is_empty() {
                continue;
            }
            let attr_name: &str = match trimmed.find(BYTE_EQUALS as char) {
                Some(eq) => trimmed[..eq].trim(),
                None => trimmed,
            };
            if need_strip_domain && attr_name.eq_ignore_ascii_case(KEY_DOMAIN) {
                domain_stripped_count += 1;
                continue;
            }
            if need_fix_path && attr_name.eq_ignore_ascii_case(KEY_PATH) {
                if !emitted_root_path {
                    append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
                    append_set_cookie_bytes(
                        &mut stack,
                        &mut stack_len,
                        &mut heap,
                        ATTR_PATH_ROOT.as_bytes(),
                    );
                    emitted_root_path = true;
                    path_fixed_count = 1;
                }
                continue;
            }
            append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
            append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, trimmed.as_bytes());
        }
    }
    if need_fix_path && !emitted_root_path {
        append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
        append_set_cookie_bytes(
            &mut stack,
            &mut stack_len,
            &mut heap,
            ATTR_PATH_ROOT.as_bytes(),
        );
        path_fixed_count = 1;
    }
    let secure_added: u64 = if need_secure {
        append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
        append_set_cookie_bytes(
            &mut stack,
            &mut stack_len,
            &mut heap,
            ATTR_SECURE.as_bytes(),
        );
        1
    } else {
        0
    };
    let http_only_added: u64 = if need_http_only {
        append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
        append_set_cookie_bytes(
            &mut stack,
            &mut stack_len,
            &mut heap,
            ATTR_HTTP_ONLY.as_bytes(),
        );
        1
    } else {
        0
    };
    let same_site_added: u64 = if let Some(same_site) = inject_same_site {
        let token: &str = match same_site {
            CookieSameSite::Lax => ATTR_SAMESITE_LAX,
            CookieSameSite::Strict => ATTR_SAMESITE_STRICT,
            CookieSameSite::None => ATTR_SAMESITE_NONE,
        };
        append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, sep_bytes);
        append_set_cookie_bytes(&mut stack, &mut stack_len, &mut heap, token.as_bytes());
        1
    } else {
        0
    };
    let normalized: String = match heap {
        Some(vec) => {
            // SAFETY: Every appended slice came from valid UTF-8 `raw` and ASCII constants.
            unsafe { String::from_utf8_unchecked(vec) }
        }
        None => {
            // SAFETY: Every appended slice came from valid UTF-8 `raw` and ASCII constants.
            unsafe { from_utf8_unchecked(&stack[..stack_len]) }.to_owned()
        }
    };
    (
        SetCookieDecision::Replace(normalized),
        prefix_violated,
        (
            http_only_added,
            secure_added,
            same_site_added,
            domain_stripped_count,
            path_fixed_count,
        ),
    )
}

/// Populates a structured `400 Bad Request` response directly on `ctx` for HTTP/2, HTTP/3, or `HEAD`.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `&[u8]` - JSON rejection body bytes.
/// - `bool` - Whether the incoming request method is `HEAD` (suppresses response body).
pub(crate) fn populate_400_response(ctx: &mut Context, body: &[u8], is_head: bool) {
    let resp: &mut Response = ctx.get_mut_response();
    resp.set_status_code(STATUS_BAD_REQUEST);
    resp.set_header(HEADER_CONTENT_TYPE, REJECT_400_CONTENT_TYPE);
    resp.set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
    if is_head {
        resp.set_body(Vec::new());
    } else {
        resp.set_body(body);
    }
}

/// Reports whether a request is eligible for the frozen HTTP/1.1 `400 Bad Request` wire-frame fast path.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `bool` - `true` for non-`HEAD` HTTP/1.0 and HTTP/1.1 requests.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn can_emit_frozen_h1_400(ctx: &Context) -> bool {
    if ctx.get_request().get_method().is_head() {
        return false;
    }
    let version: &HttpVersion = ctx.get_request().get_version();
    *version == HttpVersion::Http1_1 || *version == HttpVersion::Http1_0
}
