use super::*;

/// Returns the calling thread's stable telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Calling thread's telemetry stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_stripe_idx() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its single-bit [`METHOD_BIT_*`] mask.
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single-bit method flag.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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

/// Checks whether `bytes` contains control bytes (`< 0x20` or `0x7F`) or backslash (`\`) using 16-byte NEON/SSE2 or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP path or query byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control byte or backslash is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_unsafe_path_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let vbs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let bad: uint8x16_t = vorrq_u8(
                        vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel)),
                        vceqq_u8(chunk, vbs),
                    );
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad_tail: uint8x16_t = vorrq_u8(
                    vorrq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vdel)),
                    vceqq_u8(tail, vbs),
                );
                return vmaxvq_u8(bad_tail) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneg1: __m128i = _mm_set1_epi8(-1);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let vbs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i =
                        _mm_and_si128(_mm_cmplt_epi8(vneg1, chunk), _mm_cmplt_epi8(chunk, vspace));
                    let bad: __m128i = _mm_or_si128(
                        _mm_or_si128(lt_sp, _mm_cmpeq_epi8(chunk, vdel)),
                        _mm_cmpeq_epi8(chunk, vbs),
                    );
                    if _mm_movemask_epi8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, tail), _mm_cmplt_epi8(tail, vspace));
                let bad_tail: __m128i = _mm_or_si128(
                    _mm_or_si128(lt_sp, _mm_cmpeq_epi8(tail, vdel)),
                    _mm_cmpeq_epi8(tail, vbs),
                );
                return _mm_movemask_epi8(bad_tail) != 0;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, tail): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for &block in chunks {
            let word: u64 = u64::from_le_bytes(block);
            let lt_sp: u64 = word.wrapping_sub(SWAR_SPACES) & !word & SWAR_HI_BITS;
            let x_del: u64 = word ^ SWAR_DEL;
            let eq_del: u64 = x_del.wrapping_sub(SWAR_LO_ONES) & !x_del & SWAR_HI_BITS;
            let x_bs: u64 = word ^ SWAR_BACKSLASH;
            let eq_bs: u64 = x_bs.wrapping_sub(SWAR_LO_ONES) & !x_bs & SWAR_HI_BITS;
            if ((lt_sp | eq_del) | eq_bs) != 0 {
                return true;
            }
        }
        return tail
            .iter()
            .any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH);
    }
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        let mut i: usize = 0;
        while i < len {
            let b: u8 = bytes[i];
            if b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_BACKSLASH {
                return true;
            }
            i += 1;
        }
        false
    }
}

/// Checks whether `bytes` contains forbidden HTTP header control bytes (`< 0x20` except `HTAB`, or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate HTTP header value byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any disallowed control byte is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_invalid_header_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
                let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
                let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let low_ctl: uint8x16_t =
                        vbicq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vtab));
                    let bad: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(chunk, vdel));
                    if vmaxvq_u8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let low_ctl: uint8x16_t = vbicq_u8(vcltq_u8(tail, vspace), vceqq_u8(tail, vtab));
                let bad_tail: uint8x16_t = vorrq_u8(low_ctl, vceqq_u8(tail, vdel));
                return vmaxvq_u8(bad_tail) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneg1: __m128i = _mm_set1_epi8(-1);
                let vspace: __m128i = _mm_set1_epi8(BYTE_SPACE as i8);
                let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
                let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let lt_sp: __m128i =
                        _mm_and_si128(_mm_cmplt_epi8(vneg1, chunk), _mm_cmplt_epi8(chunk, vspace));
                    let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(chunk, vtab), lt_sp);
                    let bad: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(chunk, vdel));
                    if _mm_movemask_epi8(bad) != 0 {
                        return true;
                    }
                    idx += 16;
                }
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i =
                    _mm_and_si128(_mm_cmplt_epi8(vneg1, tail), _mm_cmplt_epi8(tail, vspace));
                let low_ctl: __m128i = _mm_andnot_si128(_mm_cmpeq_epi8(tail, vtab), lt_sp);
                let bad_tail: __m128i = _mm_or_si128(low_ctl, _mm_cmpeq_epi8(tail, vdel));
                return _mm_movemask_epi8(bad_tail) != 0;
            }
        }
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if (b < BYTE_SPACE && b != BYTE_TAB) || b == BYTE_DEL {
            return true;
        }
        i += 1;
    }
    false
}

/// Reports whether the final path segment looks like a file with an alphanumeric extension (for example `/app.js`).
///
/// Uses a fast reverse byte scan from the end of `path`, stopping at the final `/`. Rejects root `/`,
/// trailing slashes, `.` / `..` traversal segments, dotfiles (`.env`), trailing dots (`foo.`), and
/// non-alphanumeric or oversized extensions.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty incoming HTTP path bytes.
///
/// # Returns
///
/// - `bool` - `true` when the final segment carries a file-like extension.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn has_file_extension(path: &[u8]) -> bool {
    let len: usize = path.len();
    if len <= 1 || path[len - 1] == BYTE_SLASH {
        return false;
    }
    let mut i: usize = len;
    while i > 0 {
        i -= 1;
        let b: u8 = path[i];
        if b == BYTE_SLASH {
            return false;
        }
        if b == BYTE_DOT {
            let ext_len: usize = len - i - 1;
            if ext_len == 0 || ext_len > MAX_FILE_EXTENSION_LEN {
                return false;
            }
            if i == 0 || path[i - 1] == BYTE_SLASH || path[i - 1] == BYTE_DOT {
                return false;
            }
            return true;
        }
        if !b.is_ascii_alphanumeric() {
            return false;
        }
    }
    false
}

/// Validates and normalizes an exact or prefix rule path (`/`-prefixed, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured rule path.
///
/// # Returns
///
/// - `TrailingSlashResult<Box<str>>` - Normalized path or [`TrailingSlashError::InvalidPath`].
pub(crate) fn normalize_rule_path(raw: &str) -> TrailingSlashResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_unsafe_path_byte_simd(bytes)
        || bytes.contains(&BYTE_SPACE)
    {
        return Err(TrailingSlashError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path for rule lookup without allocating.
///
/// # Arguments
///
/// - `&str` - Incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Path stripped of trailing slashes (preserving `"/"` for root).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_lookup_path(path: &str) -> &str {
    if path.len() <= 1 {
        return path;
    }
    let trimmed: &str = path.trim_end_matches('/');
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether normalized `path` matches normalized `prefix` on a `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Normalized incoming request path.
/// - `&str` - Normalized rule prefix (no trailing slash except `"/"`).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or begins with `prefix/` (or `prefix == "/"`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    let prefix_bytes: &[u8] = prefix.as_bytes();
    path_bytes.len() >= prefix_bytes.len()
        && path_bytes[..prefix_bytes.len()] == *prefix_bytes
        && (path_bytes.len() == prefix_bytes.len() || path_bytes[prefix_bytes.len()] == BYTE_SLASH)
}

/// Validates a configured `Cache-Control` redirect header value.
///
/// # Arguments
///
/// - `&str` - Candidate `Cache-Control` value.
///
/// # Returns
///
/// - `TrailingSlashResult<Box<str>>` - Trimmed validated value or [`TrailingSlashError::InvalidCacheControl`].
pub(crate) fn validate_cache_control(raw: &str) -> TrailingSlashResult<Box<str>> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_CACHE_CONTROL_LEN
        || has_invalid_header_byte_simd(trimmed.as_bytes())
    {
        return Err(TrailingSlashError::InvalidCacheControl(raw.to_owned()));
    }
    Ok(Box::from(trimmed))
}

/// Validates a configured `canonical_origin` prefix (`http://host[:port]` or `https://host[:port]`).
///
/// # Arguments
///
/// - `&str` - Candidate canonical origin URL.
///
/// # Returns
///
/// - `TrailingSlashResult<Box<str>>` - Validated origin without trailing `/` or [`TrailingSlashError::InvalidCanonicalOrigin`].
pub(crate) fn validate_canonical_origin(raw: &str) -> TrailingSlashResult<Box<str>> {
    let trimmed_ws: &str = raw.trim();
    if trimmed_ws.len() > MAX_CANONICAL_ORIGIN_LEN
        || has_unsafe_path_byte_simd(trimmed_ws.as_bytes())
    {
        return Err(TrailingSlashError::InvalidCanonicalOrigin(raw.to_owned()));
    }
    let (scheme, after_scheme): (&str, &str) = match trimmed_ws.strip_prefix(SCHEME_HTTPS_PREFIX) {
        Some(after) => (SCHEME_HTTPS_PREFIX, after),
        None => match trimmed_ws.strip_prefix(SCHEME_HTTP_PREFIX) {
            Some(after) => (SCHEME_HTTP_PREFIX, after),
            None => return Err(TrailingSlashError::InvalidCanonicalOrigin(raw.to_owned())),
        },
    };
    let rest: &str = after_scheme.trim_end_matches('/');
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains(' ')
        || rest.contains('<')
        || rest.contains('>')
    {
        return Err(TrailingSlashError::InvalidCanonicalOrigin(raw.to_owned()));
    }
    let mut out: String = String::with_capacity(scheme.len() + rest.len());
    out.push_str(scheme);
    out.push_str(rest);
    Ok(out.into_boxed_str())
}

/// Pre-serializes a frozen HTTP/1.1 `400 Bad Request` wire frame for unsafe paths.
///
/// # Arguments
///
/// - `bool` - `true` for `HEAD` (headers only), `false` for full JSON body.
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire bytes.
pub(crate) fn build_400_wire(is_head: bool) -> Arc<[u8]> {
    if is_head {
        return Arc::from(WIRE_400_HEAD);
    }
    let mut out: Vec<u8> = Vec::with_capacity(WIRE_400_HEAD.len() + REJECT_400_BODY.len());
    out.extend_from_slice(WIRE_400_HEAD);
    out.extend_from_slice(REJECT_400_BODY);
    Arc::from(out)
}

/// Evaluates an incoming path against trailing-slash mode, file-extension skipping, and open-redirect defenses.
///
/// Always preserves root `"/"` unchanged. Rejects control bytes and backslashes, blocks leading `//`
/// when `block_open_redirect` is `true`, and safely collapses leading slashes when `block_open_redirect`
/// is `false` so `Location: //host` is never emitted.
///
/// # Arguments
///
/// - `&'a str` - Incoming HTTP request path.
/// - `TrailingSlashMode` - Active trailing-slash mode (`Strip` or `Append`).
/// - `bool` - Whether file-extension paths should be skipped.
/// - `bool` - Whether leading `//` smuggling is rejected with `400` rather than collapsed.
///
/// # Returns
///
/// - `PathEvalKind<'a>` - Zero-allocation canonicalization classification.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn evaluate_path_canonical<'a>(
    path: &'a str,
    mode: TrailingSlashMode,
    skip_file_extensions: bool,
    block_open_redirect: bool,
) -> PathEvalKind<'a> {
    let bytes: &[u8] = path.as_bytes();
    if bytes.is_empty() || bytes[0] != BYTE_SLASH || has_unsafe_path_byte_simd(bytes) {
        return PathEvalKind::Unsafe;
    }
    if bytes.len() == 1 {
        return PathEvalKind::Canonical;
    }
    let mut collapsed_leading: bool = false;
    let effective: &'a str = if bytes[1] == BYTE_SLASH {
        if block_open_redirect {
            return PathEvalKind::Unsafe;
        }
        collapsed_leading = true;
        let mut start: usize = 1;
        while start + 1 < bytes.len() && bytes[start + 1] == BYTE_SLASH {
            start += 1;
        }
        &path[start..]
    } else {
        path
    };
    if effective.len() == 1 {
        return PathEvalKind::Redirect(Cow::Borrowed(ROOT_PATH));
    }
    let eff_bytes: &[u8] = effective.as_bytes();
    if skip_file_extensions && has_file_extension(eff_bytes) {
        if collapsed_leading {
            return PathEvalKind::Redirect(Cow::Borrowed(effective));
        }
        return PathEvalKind::SkippedExtension;
    }
    match mode {
        TrailingSlashMode::Strip => {
            if eff_bytes[eff_bytes.len() - 1] == BYTE_SLASH {
                PathEvalKind::Redirect(Cow::Borrowed(effective.trim_end_matches('/')))
            } else if collapsed_leading {
                PathEvalKind::Redirect(Cow::Borrowed(effective))
            } else {
                PathEvalKind::Canonical
            }
        }
        TrailingSlashMode::Append => {
            if eff_bytes[eff_bytes.len() - 1] == BYTE_SLASH {
                if eff_bytes[eff_bytes.len() - 2] == BYTE_SLASH {
                    let trimmed: &'a str = effective.trim_end_matches('/');
                    let mut owned: String = String::with_capacity(trimmed.len() + 1);
                    owned.push_str(trimmed);
                    owned.push('/');
                    return PathEvalKind::Redirect(Cow::Owned(owned));
                }
                if collapsed_leading {
                    return PathEvalKind::Redirect(Cow::Borrowed(effective));
                }
                PathEvalKind::Canonical
            } else {
                let mut owned: String = String::with_capacity(effective.len() + 1);
                owned.push_str(effective);
                owned.push('/');
                PathEvalKind::Redirect(Cow::Owned(owned))
            }
        }
        TrailingSlashMode::Disabled => PathEvalKind::Canonical,
    }
}

/// Builds a redirect `Location` combining `canonical_path` with incoming query parameters when `preserve_query` is enabled.
///
/// Returns `None` if any query key or value contains forbidden control bytes (`\r`, `\n`, `\0`, CTL) or backslash.
///
/// # Arguments
///
/// - `&str` - Canonical target path (guaranteed to start with a single `/`).
/// - `&RequestQuerys` - Incoming parsed request query map.
/// - `bool` - Whether query parameters should be preserved.
///
/// # Returns
///
/// - `Option<String>` - Safe `Location` header value, or `None` if unsafe query bytes were detected.
#[cold]
#[inline(never)]
pub(crate) fn build_redirect_location(
    canonical_path: &str,
    querys: &RequestQuerys,
    preserve_query: bool,
) -> Option<String> {
    if !preserve_query || querys.is_empty() {
        return Some(canonical_path.to_owned());
    }
    let mut extra_len: usize = 0;
    for (k, vals) in querys {
        if has_unsafe_path_byte_simd(k.as_bytes()) {
            return None;
        }
        for v in vals {
            if has_unsafe_path_byte_simd(v.as_bytes()) {
                return None;
            }
            extra_len += 1 + k.len() + if v.is_empty() { 0 } else { 1 + v.len() };
        }
    }
    let mut out: String = String::with_capacity(canonical_path.len() + extra_len);
    out.push_str(canonical_path);
    let mut first: bool = true;
    for (k, vals) in querys {
        for v in vals {
            out.push(if first {
                BYTE_QUESTION as char
            } else {
                BYTE_AMPERSAND as char
            });
            first = false;
            out.push_str(k);
            if !v.is_empty() {
                out.push(BYTE_EQUALS as char);
                out.push_str(v);
            }
        }
    }
    Some(out)
}

/// Formats an RFC 8288 canonical `Link` header value (`<[origin]canonical_path>; rel="canonical"`).
///
/// # Arguments
///
/// - `Option<&str>` - Optional validated canonical origin prefix.
/// - `&str` - Canonical normalized path.
///
/// # Returns
///
/// - `String` - Formatted `Link` header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_canonical_link(origin: Option<&str>, canonical_path: &str) -> String {
    let origin_len: usize = origin.map_or(0, str::len);
    let mut out: String =
        String::with_capacity(1 + origin_len + canonical_path.len() + CANONICAL_LINK_SUFFIX.len());
    out.push(BYTE_LT as char);
    if let Some(org) = origin {
        out.push_str(org);
    }
    out.push_str(canonical_path);
    out.push_str(CANONICAL_LINK_SUFFIX);
    out
}

/// Copies `src` into stack wire buffer `base` at `*pos` and advances `*pos`.
///
/// # Safety
///
/// Caller must ensure `*pos + src.len()` stays within the allocated buffer at `base`.
///
/// # Arguments
///
/// - `*mut u8` - Base pointer to destination buffer.
/// - `&mut usize` - Mutable write offset cursor.
/// - `&[u8]` - Source bytes to copy.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn push_wire_slice(base: *mut u8, pos: &mut usize, src: &[u8]) {
    unsafe {
        copy_nonoverlapping(src.as_ptr(), base.add(*pos), src.len());
    }
    *pos += src.len();
}

/// Writes an RFC 8288 canonical `Link` header (`<[origin]canonical_path>; rel="canonical"`)
/// directly onto `headers` using a 512-byte stack buffer fast path with zero heap allocation on keep-alive reuse.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `Option<&str>` - Optional validated canonical origin prefix.
/// - `&str` - Canonical normalized path.
/// - `bool` - When `true`, skips overwriting an existing `Link` header.
///
/// # Returns
///
/// - `bool` - `true` when the `Link` header was written.
#[inline]
pub(crate) fn write_canonical_link_header(
    headers: &mut ResponseHeaders,
    origin: Option<&str>,
    canonical_path: &str,
    skip_if_present: bool,
) -> bool {
    let origin_bytes: &[u8] = origin.map_or(&[], str::as_bytes);
    let path_bytes: &[u8] = canonical_path.as_bytes();
    let total: usize = 1 + origin_bytes.len() + path_bytes.len() + CANONICAL_LINK_SUFFIX.len();
    if total <= LINK_HEADER_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; LINK_HEADER_STACK_CAP] =
            [const { MaybeUninit::uninit() }; LINK_HEADER_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut pos: usize = 0;
        // SAFETY: `total <= LINK_HEADER_STACK_CAP` guarantees all writes stay within `stack` and all inputs are valid UTF-8.
        unsafe {
            base.write(BYTE_LT);
            pos += 1;
            if !origin_bytes.is_empty() {
                push_wire_slice(base, &mut pos, origin_bytes);
            }
            push_wire_slice(base, &mut pos, path_bytes);
            push_wire_slice(base, &mut pos, CANONICAL_LINK_SUFFIX.as_bytes());
            let slice: &str = from_utf8_unchecked(from_raw_parts(base.cast_const(), pos));
            return write_response_header(headers, HEADER_LINK, slice, skip_if_present);
        }
    }
    let link_val: String = format_canonical_link(origin, canonical_path);
    write_response_header(headers, HEADER_LINK, &link_val, skip_if_present)
}

/// Serializes an HTTP/1.1 `301`/`302`/`307`/`308` redirect wire frame using a 1024-byte stack buffer fast path.
///
/// # Arguments
///
/// - `&CompiledPolicy` - Active compiled trailing-slash policy.
/// - `Option<&str>` - Optional validated canonical origin prefix.
/// - `&str` - Validated redirect `Location` target.
/// - `&str` - Canonical path string (without query).
///
/// # Returns
///
/// - `Arc<[u8]>` - Complete HTTP/1.1 redirect wire response ready for one stream write.
#[cold]
#[inline(never)]
pub(crate) fn build_redirect_wire_h1(
    policy: &CompiledPolicy,
    canonical_origin: Option<&str>,
    location: &str,
    canonical_path: &str,
) -> Arc<[u8]> {
    let status_line: &[u8] = policy.status.status_line().as_bytes();
    let loc_bytes: &[u8] = location.as_bytes();
    let cc_bytes: Option<&[u8]> = policy.cache_control.as_deref().map(str::as_bytes);
    let origin_bytes: &[u8] = canonical_origin.map_or(&[], str::as_bytes);
    let canon_bytes: &[u8] = canonical_path.as_bytes();
    let mut total: usize =
        status_line.len() + WIRE_LOCATION_PREFIX.len() + loc_bytes.len() + WIRE_CRLF.len();
    if let Some(cc) = cc_bytes {
        total += WIRE_CACHE_CONTROL_PREFIX.len() + cc.len() + WIRE_CRLF.len();
    }
    if policy.emit_canonical_link {
        total += WIRE_LINK_OPEN_PREFIX.len()
            + origin_bytes.len()
            + canon_bytes.len()
            + CANONICAL_LINK_SUFFIX.len()
            + WIRE_CRLF.len();
    }
    if policy.emit_canonical_header {
        total += WIRE_CANONICAL_PATH_PREFIX.len() + canon_bytes.len() + WIRE_CRLF.len();
    }
    total += WIRE_REDIRECT_TAIL.len();
    if total <= REDIRECT_WIRE_STACK_CAP {
        let mut stack: [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP] =
            [MaybeUninit::uninit(); REDIRECT_WIRE_STACK_CAP];
        let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        let mut pos: usize = 0;
        // SAFETY: `total <= REDIRECT_WIRE_STACK_CAP` guarantees every write stays within `stack`.
        unsafe {
            push_wire_slice(base, &mut pos, status_line);
            push_wire_slice(base, &mut pos, WIRE_LOCATION_PREFIX.as_bytes());
            push_wire_slice(base, &mut pos, loc_bytes);
            push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            if let Some(cc) = cc_bytes {
                push_wire_slice(base, &mut pos, WIRE_CACHE_CONTROL_PREFIX.as_bytes());
                push_wire_slice(base, &mut pos, cc);
                push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            }
            if policy.emit_canonical_link {
                push_wire_slice(base, &mut pos, WIRE_LINK_OPEN_PREFIX.as_bytes());
                push_wire_slice(base, &mut pos, origin_bytes);
                push_wire_slice(base, &mut pos, canon_bytes);
                push_wire_slice(base, &mut pos, CANONICAL_LINK_SUFFIX.as_bytes());
                push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            }
            if policy.emit_canonical_header {
                push_wire_slice(base, &mut pos, WIRE_CANONICAL_PATH_PREFIX.as_bytes());
                push_wire_slice(base, &mut pos, canon_bytes);
                push_wire_slice(base, &mut pos, WIRE_CRLF.as_bytes());
            }
            push_wire_slice(base, &mut pos, WIRE_REDIRECT_TAIL.as_bytes());
            return Arc::from(from_raw_parts(base.cast_const(), pos));
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(total);
    out.extend_from_slice(status_line);
    out.extend_from_slice(WIRE_LOCATION_PREFIX.as_bytes());
    out.extend_from_slice(loc_bytes);
    out.extend_from_slice(WIRE_CRLF.as_bytes());
    if let Some(cc) = cc_bytes {
        out.extend_from_slice(WIRE_CACHE_CONTROL_PREFIX.as_bytes());
        out.extend_from_slice(cc);
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if policy.emit_canonical_link {
        out.extend_from_slice(WIRE_LINK_OPEN_PREFIX.as_bytes());
        out.extend_from_slice(origin_bytes);
        out.extend_from_slice(canon_bytes);
        out.extend_from_slice(CANONICAL_LINK_SUFFIX.as_bytes());
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    if policy.emit_canonical_header {
        out.extend_from_slice(WIRE_CANONICAL_PATH_PREFIX.as_bytes());
        out.extend_from_slice(canon_bytes);
        out.extend_from_slice(WIRE_CRLF.as_bytes());
    }
    out.extend_from_slice(WIRE_REDIRECT_TAIL.as_bytes());
    Arc::from(out)
}

/// Inserts or replaces a response header value while respecting `skip_if_present` and reusing existing slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Header value to write.
/// - `bool` - When `true`, skips writing if `name` already has a non-empty entry.
///
/// # Returns
///
/// - `bool` - `true` when the header was written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_response_header(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    skip_if_present: bool,
) -> bool {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = existing_opt {
        if skip_if_present && !existing.is_empty() {
            return false;
        }
        if let Some(slot) = existing.front_mut() {
            if slot.as_str() != value {
                slot.clear();
                slot.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return true;
    }
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
    true
}

/// Borrows an immutable attribute slot from `attrs`, bypassing SipHash on compact maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes map.
/// - `&str` - Preformatted `Context` attributes map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Matching attribute slot, if present.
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
        let kb: &[u8] = map_key.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot and skipping identical `Arc` writes.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = map_key.as_bytes();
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
        attrs.get_mut(map_key)
    };
    if let Some(slot) = slot_opt {
        if !Arc::ptr_eq(slot, &value) {
            *slot = value;
        }
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}

/// Stashes a deferred HTTP/1.1 redirect or `400` wire frame inside `ctx` for async [`TrailingSlashRequestHook::handle`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Arc<[u8]>` - Serialized HTTP/1.1 wire bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_wire(ctx: &mut Context, wire: Arc<[u8]>) {
    set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_PENDING_WIRE, Arc::new(wire));
}

/// Consumes any pending HTTP/1.1 wire frame staged by [`TrailingSlashRequestHook::try_handle_sync`].
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Staged wire bytes when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_wire(ctx: &mut Context) -> Option<Arc<[u8]>> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let raw: ArcAnySendSync = ctx.get_mut_attributes().remove(ATTR_MAP_KEY_PENDING_WIRE)?;
    raw.downcast_ref::<Arc<[u8]>>().cloned()
}

/// Constructs a pre-allocated [`TrailingSlashContextSlot`] wrapped as [`ArcAnySendSync`].
///
/// # Arguments
///
/// - `usize` - Policy slot index in `TrailingSlashEngineInner::policies`.
/// - `bool` - Whether this policy belongs to a path override rule.
/// - `TrailingSlashOutcome` - Outcome recorded in the slot.
/// - `Option<Box<str>>` - Optional canonical path string.
///
/// # Returns
///
/// - `ArcAnySendSync` - Shared context attribute slot.
fn make_context_slot(
    policy_idx: usize,
    matched_override: bool,
    outcome: TrailingSlashOutcome,
    canonical_path: Option<Box<str>>,
) -> ArcAnySendSync {
    Arc::new(TrailingSlashContextSlot {
        policy_idx,
        matched_override,
        outcome,
        redirect_status: None,
        canonical_path,
        redirect_location: None,
    })
}

/// Compiles a declarative [`TrailingSlashPolicy`] into a frozen zero-allocation [`CompiledPolicy`].
///
/// # Arguments
///
/// - `&TrailingSlashPolicy` - Source declarative policy.
/// - `usize` - Policy slot index in `TrailingSlashEngineInner::policies`.
/// - `bool` - Whether this policy belongs to a path override rule.
///
/// # Returns
///
/// - `TrailingSlashResult<CompiledPolicy>` - Compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &TrailingSlashPolicy,
    policy_idx: usize,
    matched_override: bool,
) -> TrailingSlashResult<CompiledPolicy> {
    let cache_control: Option<Box<str>> = match policy.try_get_cache_control().as_deref() {
        Some(raw) => Some(validate_cache_control(raw)?),
        None => None,
    };
    let emit_canonical_link: bool = policy.get_emit_canonical_link();
    let emit_canonical_header: bool = policy.get_emit_canonical_header();
    let pass_slot_attr: ArcAnySendSync = make_context_slot(
        policy_idx,
        matched_override,
        TrailingSlashOutcome::PassedCanonical,
        None,
    );
    let skipped_ext_slot_attr: ArcAnySendSync = make_context_slot(
        policy_idx,
        matched_override,
        TrailingSlashOutcome::SkippedFileExtension,
        None,
    );
    let disabled_slot_attr: ArcAnySendSync = make_context_slot(
        policy_idx,
        matched_override,
        TrailingSlashOutcome::SkippedDisabled,
        None,
    );
    let skipped_method_slot_attr: ArcAnySendSync = make_context_slot(
        policy_idx,
        matched_override,
        TrailingSlashOutcome::SkippedMethod,
        None,
    );
    let unsafe_slot_attr: ArcAnySendSync = make_context_slot(
        policy_idx,
        matched_override,
        TrailingSlashOutcome::RejectedUnsafePath,
        None,
    );
    Ok(CompiledPolicy {
        mode: policy.get_mode(),
        status: policy.get_status(),
        enforced_methods: policy.get_enforced_methods(),
        skip_file_extensions: policy.get_skip_file_extensions(),
        preserve_query: policy.get_preserve_query(),
        block_open_redirect: policy.get_block_open_redirect(),
        emit_canonical_link,
        emit_canonical_header,
        has_response_headers: emit_canonical_link || emit_canonical_header,
        cache_control,
        pass_slot_attr,
        skipped_ext_slot_attr,
        disabled_slot_attr,
        skipped_method_slot_attr,
        unsafe_slot_attr,
    })
}
