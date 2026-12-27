use super::*;

/// Looks up the last value for lowercase request header `name`, avoiding hashing on single-header maps.
///
/// # Arguments
///
/// - `&'a HashMapXxHash3_64<String, VecDeque<String>>` - Incoming request header map.
/// - `&str` - Lowercase header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline(always)]
pub(crate) fn find_request_header_back<'a>(
    headers: &'a HashMapXxHash3_64<String, VecDeque<String>>,
    name: &str,
) -> Option<&'a str> {
    if headers.len() == 1 && headers.capacity() <= 16 {
        let (key, vals): (&String, &VecDeque<String>) = headers.iter().next()?;
        if key.as_str() == name {
            return vals.back().map(String::as_str);
        }
        return None;
    }
    headers
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Normalizes a path prefix by ensuring a leading `/` and trimming trailing `/`.
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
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

/// Validates that every byte in `bytes` is a legal `[a-zA-Z0-9_-]` tenant identifier byte using 16-byte NEON/SSE2 overlapping-tail scanning.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty candidate tenant identifier bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is valid.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_valid_tenant_id_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let vla: uint8x16_t = vdupq_n_u8(b'a');
            let vlz: uint8x16_t = vdupq_n_u8(b'z');
            let vua: uint8x16_t = vdupq_n_u8(b'A');
            let vuz: uint8x16_t = vdupq_n_u8(b'Z');
            let v0: uint8x16_t = vdupq_n_u8(b'0');
            let v9: uint8x16_t = vdupq_n_u8(b'9');
            let vdash: uint8x16_t = vdupq_n_u8(b'-');
            let vunder: uint8x16_t = vdupq_n_u8(b'_');
            while pos + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vla), vcleq_u8(chunk, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(chunk, vua), vcleq_u8(chunk, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(chunk, v0), vcleq_u8(chunk, v9));
                let is_punct: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, vdash), vceqq_u8(chunk, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let is_lower: uint8x16_t = vandq_u8(vcgeq_u8(tail, vla), vcleq_u8(tail, vlz));
                let is_upper: uint8x16_t = vandq_u8(vcgeq_u8(tail, vua), vcleq_u8(tail, vuz));
                let is_digit: uint8x16_t = vandq_u8(vcgeq_u8(tail, v0), vcleq_u8(tail, v9));
                let is_punct: uint8x16_t = vorrq_u8(vceqq_u8(tail, vdash), vceqq_u8(tail, vunder));
                let ok: uint8x16_t =
                    vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct));
                return vminvq_u8(ok) != 0;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vla: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let vlz: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let vua: __m128i = _mm_set1_epi8((b'A' - 1) as i8);
            let vuz: __m128i = _mm_set1_epi8((b'Z' + 1) as i8);
            let v0: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v9: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let vdash: __m128i = _mm_set1_epi8(b'-' as i8);
            let vunder: __m128i = _mm_set1_epi8(b'_' as i8);
            while pos + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vla), _mm_cmplt_epi8(chunk, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, vua), _mm_cmplt_epi8(chunk, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v0), _mm_cmplt_epi8(chunk, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vdash), _mm_cmpeq_epi8(chunk, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                if _mm_movemask_epi8(ok) != 0xFFFF {
                    return false;
                }
                pos += 16;
            }
            if pos >= 16 && pos < len {
                let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let is_lower: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vla), _mm_cmplt_epi8(tail, vlz));
                let is_upper: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, vua), _mm_cmplt_epi8(tail, vuz));
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(tail, v0), _mm_cmplt_epi8(tail, v9));
                let is_punct: __m128i =
                    _mm_or_si128(_mm_cmpeq_epi8(tail, vdash), _mm_cmpeq_epi8(tail, vunder));
                let ok: __m128i = _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                );
                return _mm_movemask_epi8(ok) == 0xFFFF;
            }
        }
    }
    while pos < len {
        if !TENANT_ID_LUT[bytes[pos] as usize] {
            return false;
        }
        pos += 1;
    }
    true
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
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
    if path_bytes.len() > plen && path_bytes[plen] != b'/' {
        return false;
    }
    if path_bytes[plen - 1] != p_bytes[plen - 1] {
        return false;
    }
    &path_bytes[..plen] == p_bytes
}

/// Extracts the leading subdomain label from a `Host` header given a lowercased `.base_domain` suffix.
///
/// # Arguments
///
/// - `&'a str` - Raw `Host` header value (optionally including `:port`).
/// - `&str` - Lowercased suffix beginning with `.` (for example `".example.com"`).
///
/// # Returns
///
/// - `Option<&'a str>` - Extracted subdomain label when valid.
#[inline]
pub(crate) fn extract_subdomain<'a>(host: &'a str, dot_base_domain: &str) -> Option<&'a str> {
    let trimmed: &'a str = host.trim();
    let host_no_port: &'a str = match trimmed.split_once(':') {
        Some((h, _)) => h,
        None => trimmed,
    };
    if host_no_port.len() <= dot_base_domain.len() {
        return None;
    }
    let split_idx: usize = host_no_port.len() - dot_base_domain.len();
    if !host_no_port.as_bytes()[split_idx..].eq_ignore_ascii_case(dot_base_domain.as_bytes()) {
        return None;
    }
    let sub: &'a str = &host_no_port[..split_idx];
    if TenantPlugin::is_valid_tenant_id(sub) {
        Some(sub)
    } else {
        None
    }
}

/// Extracts the tenant segment immediately following `path_prefix` (for example `"/t/acme/orders"` -> `"acme"`).
///
/// # Arguments
///
/// - `&'a str` - Request path.
/// - `&str` - Normalized prefix (for example `"/t"`).
///
/// # Returns
///
/// - `Option<&'a str>` - Extracted tenant ID slice, if valid.
#[inline]
pub(crate) fn extract_path_tenant<'a>(path: &'a str, path_prefix: &str) -> Option<&'a str> {
    let rest: &'a str = path.strip_prefix(path_prefix)?;
    let after_slash: &'a str = rest.strip_prefix('/')?;
    let segment: &'a str = match after_slash.split_once('/') {
        Some((seg, _)) => seg,
        None => after_slash,
    };
    if TenantPlugin::is_valid_tenant_id(segment) {
        Some(segment)
    } else {
        None
    }
}

/// Builds a pre-serialized HTTP wire error response.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code.
/// - `&[u8]` - JSON error body.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire response bytes.
pub(crate) fn build_error_wire(status: HttpStatus, body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, DEFAULT_TENANT_ERROR_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}

/// Borrows the resolved [`TenantContext`] from `ctx` avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<&TenantContext>` - Borrowed resolved tenant context, if present.
#[inline(always)]
pub(crate) fn find_tenant_context_ref(ctx: &Context) -> Option<&TenantContext> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.len() <= 2 && attrs.capacity() <= 16 {
        for (k, v) in attrs.iter() {
            if k == ATTR_TENANT_CONTEXT_MAP_KEY {
                return v.downcast_ref::<TenantContext>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_TENANT_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TenantContext>())
}

/// Stashes a zero-allocation static reject marker in `ctx` so async `handle` skips re-resolution.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
/// - `TenantRejectKind` - Rejection category determined synchronously.
#[inline(always)]
pub(crate) fn store_tenant_reject(ctx: &mut Context, kind: TenantRejectKind) {
    let marker: &'static ArcAnySendSync = match kind {
        TenantRejectKind::Missing => {
            TENANT_REJECT_MISSING.get_or_init(|| Arc::new(TenantRejectKind::Missing))
        }
        TenantRejectKind::Unknown => {
            TENANT_REJECT_UNKNOWN.get_or_init(|| Arc::new(TenantRejectKind::Unknown))
        }
        TenantRejectKind::Suspended => {
            TENANT_REJECT_SUSPENDED.get_or_init(|| Arc::new(TenantRejectKind::Suspended))
        }
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty()
        && let Some(slot) = attrs.get_mut(ATTR_TENANT_REJECT_MAP_KEY)
    {
        *slot = Arc::clone(marker);
        return;
    }
    attrs.insert(ATTR_TENANT_REJECT_MAP_KEY.to_owned(), Arc::clone(marker));
}

/// Removes and returns any synchronous tenant rejection kind stashed in `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
///
/// # Returns
///
/// - `Option<TenantRejectKind>` - Stashed rejection category, if present.
#[inline(always)]
pub(crate) fn take_tenant_reject(ctx: &mut Context) -> Option<TenantRejectKind> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    attrs
        .remove(ATTR_TENANT_REJECT_MAP_KEY)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<TenantRejectKind>().copied())
}
