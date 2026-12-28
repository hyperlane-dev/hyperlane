use super::*;

/// Looks up the last value for lowercase request header `name`, using direct `XxHash3_64` lookup for multi-header maps.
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
    if headers.len() == 1 && headers.capacity() <= SMALL_MAP_CAP_LIMIT {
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

/// Validates that every byte in `bytes` is a legal `[a-zA-Z0-9_-]` tenant identifier byte using 6-instruction NEON `vqtbl1q_u8` or SSE2 overlapping-tail scanning.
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
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every load stays within `0..len`.
        unsafe {
            let vlo: uint8x16_t = vld1q_u8(TENANT_NIBBLE_LO.as_ptr());
            let vhi: uint8x16_t = vld1q_u8(TENANT_NIBBLE_HI.as_ptr());
            let v0f: uint8x16_t = vdupq_n_u8(0x0F);
            if len < 16 {
                let lo8: uint8x8_t = vld1_u8(ptr);
                let hi8: uint8x8_t = vld1_u8(ptr.add(len - 8));
                let combined: uint8x16_t = vcombine_u8(lo8, hi8);
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(vlo, vandq_u8(combined, v0f)),
                    vqtbl1q_u8(vhi, vshrq_n_u8::<4>(combined)),
                );
                return vminvq_u8(ok) != 0;
            }
            while pos + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(pos));
                let ok: uint8x16_t = vandq_u8(
                    vqtbl1q_u8(vlo, vandq_u8(chunk, v0f)),
                    vqtbl1q_u8(vhi, vshrq_n_u8::<4>(chunk)),
                );
                if vminvq_u8(ok) == 0 {
                    return false;
                }
                pos += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let ok: uint8x16_t = vandq_u8(
                vqtbl1q_u8(vlo, vandq_u8(tail, v0f)),
                vqtbl1q_u8(vhi, vshrq_n_u8::<4>(tail)),
            );
            return vminvq_u8(ok) != 0;
        }
    }
    #[cfg(all(target_arch = "x86_64", target_feature = "ssse3"))]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSSE3 is enabled at compile time; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vlo: __m128i = _mm_loadu_si128(TENANT_NIBBLE_LO.as_ptr().cast::<__m128i>());
            let vhi: __m128i = _mm_loadu_si128(TENANT_NIBBLE_HI.as_ptr().cast::<__m128i>());
            let v0f: __m128i = _mm_set1_epi8(0x0F);
            let vzero: __m128i = _mm_setzero_si128();
            while pos + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(pos).cast::<__m128i>());
                let lo: __m128i = _mm_and_si128(chunk, v0f);
                let hi: __m128i = _mm_and_si128(_mm_srli_epi16(chunk, 4), v0f);
                let ok: __m128i =
                    _mm_and_si128(_mm_shuffle_epi8(vlo, lo), _mm_shuffle_epi8(vhi, hi));
                if _mm_movemask_epi8(_mm_cmpeq_epi8(ok, vzero)) != 0 {
                    return false;
                }
                pos += 16;
            }
            let tail: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
            let lo: __m128i = _mm_and_si128(tail, v0f);
            let hi: __m128i = _mm_and_si128(_mm_srli_epi16(tail, 4), v0f);
            let ok: __m128i = _mm_and_si128(_mm_shuffle_epi8(vlo, lo), _mm_shuffle_epi8(vhi, hi));
            return _mm_movemask_epi8(_mm_cmpeq_epi8(ok, vzero)) == 0;
        }
    }
    #[cfg(all(target_arch = "x86_64", not(target_feature = "ssse3")))]
    if len >= 16 {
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
            while pos + 16 < len {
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
    while pos + 4 <= len {
        let valid: bool = TENANT_ID_LUT[bytes[pos] as usize]
            & TENANT_ID_LUT[bytes[pos + 1] as usize]
            & TENANT_ID_LUT[bytes[pos + 2] as usize]
            & TENANT_ID_LUT[bytes[pos + 3] as usize];
        if !valid {
            return false;
        }
        pos += 4;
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_subdomain<'a>(host: &'a str, dot_base_domain: &str) -> Option<&'a str> {
    let hb: &[u8] = host.as_bytes();
    let trimmed: &'a str = if !hb.is_empty() && hb[0] > b' ' && hb[hb.len() - 1] > b' ' {
        host
    } else {
        host.trim_ascii()
    };
    let host_no_port: &'a str = match trimmed.split_once(':') {
        Some((h, _)) => h,
        None => trimmed,
    };
    if host_no_port.len() <= dot_base_domain.len() {
        return None;
    }
    let split_idx: usize = host_no_port.len() - dot_base_domain.len();
    let suffix: &[u8] = &host_no_port.as_bytes()[split_idx..];
    let target: &[u8] = dot_base_domain.as_bytes();
    if suffix != target && !suffix.eq_ignore_ascii_case(target) {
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
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_tenant_context_ref(ctx: &Context) -> Option<&TenantContext> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_TENANT_CONTEXT_MAP_KEY {
                return v.downcast_ref::<TenantContext>();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_TENANT_CONTEXT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<TenantContext>())
}

/// Stashes a synchronous tenant rejection kind into a keep-alive reusable atomic slot on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
/// - `TenantRejectKind` - Rejection category determined synchronously.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_tenant_reject(ctx: &mut Context, kind: TenantRejectKind) {
    let code: u8 = match kind {
        TenantRejectKind::Missing => TENANT_REJECT_CODE_MISSING,
        TenantRejectKind::Unknown => TENANT_REJECT_CODE_UNKNOWN,
        TenantRejectKind::Suspended => TENANT_REJECT_CODE_SUSPENDED,
    };
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_TENANT_REJECT_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_TENANT_REJECT_MAP_KEY)
    };
    if let Some(existing) = slot_opt
        && let Some(slot) = existing.downcast_ref::<PendingTenantRejectSlot>()
    {
        slot.kind.store(code, Ordering::Relaxed);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_TENANT_REJECT_MAP_KEY.to_owned(),
        Arc::new(PendingTenantRejectSlot {
            kind: AtomicU8::new(code),
        }),
    );
}

/// Consumes any synchronous tenant rejection kind stashed in `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
///
/// # Returns
///
/// - `Option<TenantRejectKind>` - Stashed rejection category, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_tenant_reject(ctx: &mut Context) -> Option<TenantRejectKind> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter()
            .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_TENANT_REJECT_MAP_KEY)
            .map(|(_, v): (&String, &ArcAnySendSync)| v)
    } else {
        attrs.get(ATTR_TENANT_REJECT_MAP_KEY)
    };
    let pending: &PendingTenantRejectSlot =
        slot_opt.and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<PendingTenantRejectSlot>())?;
    match pending.kind.swap(TENANT_REJECT_NONE, Ordering::Relaxed) {
        TENANT_REJECT_CODE_MISSING => Some(TenantRejectKind::Missing),
        TENANT_REJECT_CODE_UNKNOWN => Some(TenantRejectKind::Unknown),
        TENANT_REJECT_CODE_SUSPENDED => Some(TenantRejectKind::Suspended),
        _ => None,
    }
}
