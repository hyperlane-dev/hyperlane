use super::*;

/// Returns the calling thread's dedicated telemetry stripe index.
///
/// # Returns
///
/// - `usize` - Stripe index in `0..RBAC_METRIC_STRIPES`.
#[inline(always)]
pub(crate) fn current_rbac_stripe() -> usize {
    RBAC_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Maps an HTTP [`Method`] to its bit position in [`METHOD_ANY`].
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP request method.
///
/// # Returns
///
/// - `u16` - Single method bit, or `0` for unsupported custom methods.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => METHOD_GET,
        Method::Post => METHOD_POST,
        Method::Put => METHOD_PUT,
        Method::Delete => METHOD_DELETE,
        Method::Patch => METHOD_PATCH,
        Method::Head => METHOD_HEAD,
        Method::Options => METHOD_OPTIONS,
        Method::Connect | Method::Trace | Method::Unknown(_) => 0,
    }
}

/// Normalizes a path prefix by ensuring a leading `/` and stripping trailing `/` (except root `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix string.
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    if trimmed.as_bytes()[0] == SLASH_BYTE {
        trimmed.to_owned()
    } else {
        let mut out: String = String::with_capacity(trimmed.len() + 1);
        out.push('/');
        out.push_str(trimmed);
        out
    }
}

/// Checks whether `path` matches `prefix` on a segment boundary (`"/admin"` matches `"/admin/x"` but not `"/admin2"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix` followed by `/`.
#[inline(always)]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let p_bytes: &[u8] = path.as_bytes();
    let pre_bytes: &[u8] = prefix.as_bytes();
    if p_bytes.len() < pre_bytes.len() || &p_bytes[..pre_bytes.len()] != pre_bytes {
        return false;
    }
    p_bytes.len() == pre_bytes.len() || p_bytes[pre_bytes.len()] == SLASH_BYTE
}

/// Reports whether `path` passes the 256-bit first-segment byte prefilter.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit prefilter mask over prefix byte 1.
/// - `bool` - Whether a root `"/"` prefix is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match one of the guarded prefixes.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn prefix_mask_may_match(path: &str, mask: &[u64; 4], has_root: bool) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    bytes.len() >= 2 && (mask[(bytes[1] >> 6) as usize] & (1u64 << (bytes[1] & 63))) != 0
}

/// Extracts the zero-based non-empty path segment at `target_index` without iterator or allocation overhead.
///
/// # Arguments
///
/// - `&str` - Request path (for example `"/users/alice"`).
/// - `usize` - Zero-based segment index (`0` -> `"users"`, `1` -> `"alice"`).
///
/// # Returns
///
/// - `Option<&str>` - Borrowed path segment slice, if present.
#[inline]
pub(crate) fn nth_path_segment(path: &str, target_index: usize) -> Option<&str> {
    let bytes: &[u8] = path.as_bytes();
    let len: usize = bytes.len();
    let mut pos: usize = 0;
    let mut seg_idx: usize = 0;
    while pos < len {
        while pos < len && bytes[pos] == SLASH_BYTE {
            pos += 1;
        }
        if pos >= len {
            break;
        }
        let end: usize = pos + find_byte_simd(&bytes[pos..], SLASH_BYTE);
        if seg_idx == target_index {
            return Some(unsafe { from_utf8_unchecked(&bytes[pos..end]) });
        }
        seg_idx += 1;
        pos = end + 1;
    }
    None
}

/// Computes a 256-bit mixed prefilter bit index for a non-root `/`-anchored path (`len >= min_len`).
///
/// # Arguments
///
/// - `&[u8]` - Path bytes starting with `/`.
/// - `usize` - Minimum normalized length across non-root entries (`>= 2`).
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn rbac_path_mix_bit(bytes: &[u8], min_len: usize) -> usize {
    if min_len >= 3 {
        usize::from(bytes[1].wrapping_mul(31).wrapping_add(bytes[2]))
    } else {
        usize::from(bytes[1])
    }
}

/// Builds a 256-bit mixed prefilter mask, minimum non-root length, and root flag over normalized paths.
///
/// # Arguments
///
/// - `&[&str]` - Normalized path strings starting with `/`.
///
/// # Returns
///
/// - `([u64; 4], usize, bool)` - `(mix_mask, min_non_root_len, has_root)`.
pub(crate) fn build_path_mix_mask(entries: &[&str]) -> ([u64; 4], usize, bool) {
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for &entry in entries {
        let len: usize = entry.len();
        if len <= 1 {
            has_root = true;
        } else if len < min_len {
            min_len = len;
        }
    }
    let mut mask: [u64; 4] = [0u64; 4];
    for &entry in entries {
        let bytes: &[u8] = entry.as_bytes();
        if bytes.len() > 1 {
            let bit: usize = rbac_path_mix_bit(bytes, min_len);
            mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (mask, min_len, has_root)
}

/// Tests whether `path` passes the 256-bit mixed prefilter mask and minimum non-root length.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&[u64; 4]` - 256-bit mixed prefilter mask.
/// - `usize` - Minimum normalized non-root length.
/// - `bool` - Whether a root `"/"` entry is present.
///
/// # Returns
///
/// - `bool` - `true` when `path` may match.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn path_mix_may_match(
    path: &str,
    mask: &[u64; 4],
    min_len: usize,
    has_root: bool,
) -> bool {
    if has_root {
        return true;
    }
    let bytes: &[u8] = path.as_bytes();
    if bytes.len() < min_len {
        return false;
    }
    let bit: usize = rbac_path_mix_bit(bytes, min_len);
    (mask[bit >> 6] & (1u64 << (bit & 63))) != 0
}

/// Maps a byte length into its saturating 64-bit length mask bit (`0..=63`).
///
/// # Arguments
///
/// - `usize` - Byte length.
///
/// # Returns
///
/// - `u64` - Single-bit length mask.
#[inline(always)]
pub(crate) fn rbac_len_bit(len: usize) -> u64 {
    1u64 << (len.min(63) as u32)
}

/// Borrows the last value of a lowercased request header without allocating, avoiding SipHash on small header maps.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed last header value, if present.
#[inline(always)]
pub(crate) fn request_header_trimmed<'a>(req: &'a Request, lower_name: &str) -> Option<&'a str> {
    let headers: &'a RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nlen: usize = lower_name.len();
        for (key, vals) in headers {
            if key.len() == nlen && key.as_str() == lower_name {
                return vals.back().map(|val: &String| val.trim_ascii());
            }
        }
        return None;
    }
    headers
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(|val: &String| val.trim_ascii())
}

/// Borrows the last value of a query parameter without allocating, avoiding SipHash on small query maps.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Query parameter key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed query value, if present.
#[inline(always)]
pub(crate) fn request_query_back<'a>(req: &'a Request, key: &str) -> Option<&'a str> {
    let querys: &'a RequestQuerys = req.get_querys();
    if querys.is_empty() {
        return None;
    }
    if querys.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in querys {
            if k.as_str() == key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    querys
        .get(key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Interns a trimmed permission name into `perm_ids`, enforcing the 256-bit universe cap.
///
/// # Arguments
///
/// - `&mut HashMapXxHash3_64<String, u16>` - Permission-to-bit table.
/// - `&str` - Raw permission identifier.
///
/// # Returns
///
/// - `Result<usize, RbacError>` - Assigned zero-based bit index or validation error.
pub(crate) fn intern_permission(
    perm_ids: &mut HashMapXxHash3_64<String, u16>,
    raw: &str,
) -> Result<usize, RbacError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Err(RbacError::EmptyPermission);
    }
    if let Some(&id) = perm_ids.get(trimmed) {
        return Ok(usize::from(id));
    }
    let next: usize = perm_ids.len();
    if next >= MAX_RBAC_PERMISSIONS {
        return Err(RbacError::TooManyPermissions);
    }
    perm_ids.insert(trimmed.to_owned(), next as u16);
    Ok(next)
}

/// Prebuilds a complete HTTP/1.1 JSON error response wire buffer once at compile time.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code (`401` or `403`).
/// - `&[u8]` - Static JSON response payload.
///
/// # Returns
///
/// - `Box<[u8]>` - Immutable pre-serialized HTTP/1.1 wire response.
pub(crate) fn build_error_wire(status: HttpStatus, body: &[u8]) -> Box<[u8]> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, RBAC_JSON_CONTENT_TYPE)
        .set_body(body);
    resp.build().into_boxed_slice()
}

/// Evaluates all compiled ABAC conditions for a matched route policy with zero allocations.
///
/// # Arguments
///
/// - `&[CompiledAbacCondition]` - Precompiled ABAC predicates.
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Lowercased configured tenant header name.
///
/// # Returns
///
/// - `bool` - `true` when every ABAC condition passes.
#[inline]
pub(crate) fn evaluate_abac_conditions(
    conditions: &[CompiledAbacCondition],
    req: &Request,
    tenant_header_lower: &str,
) -> bool {
    for cond in conditions {
        let ok: bool = match cond {
            CompiledAbacCondition::HeaderEquals {
                header_lower,
                expected,
            } => request_header_trimmed(req, header_lower.as_str()) == Some(expected.as_str()),
            CompiledAbacCondition::QueryEquals { key, expected } => {
                request_query_back(req, key.as_str()) == Some(expected.as_str())
            }
            CompiledAbacCondition::TenantMatches { expected } => {
                request_header_trimmed(req, tenant_header_lower) == Some(expected.as_str())
            }
            CompiledAbacCondition::PathParamMatchesHeader {
                param_index,
                header_lower,
            } => {
                let seg: Option<&str> = nth_path_segment(req.get_path(), *param_index);
                let hdr: Option<&str> = request_header_trimmed(req, header_lower.as_str());
                seg.is_some() && seg == hdr
            }
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target ASCII delimiter byte.
///
/// # Returns
///
/// - `usize` - Offset of the first `needle`, or `bytes.len()` when absent.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> usize {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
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
                    return idx + ((nibbles.trailing_zeros() as usize) >> 2);
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        unsafe {
            let ptr: *const u8 = bytes.as_ptr();
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return idx + (mask.trailing_zeros() as usize);
                }
                idx += 16;
            }
        }
    }
    while idx < len && bytes[idx] != needle {
        idx += 1;
    }
    idx
}

/// Finds the first occurrence of [`COMMA_BYTE`] inside `bytes` using 16-byte NEON/SSE2 scanning.
///
/// # Arguments
///
/// - `&[u8]` - CSV role header byte slice.
///
/// # Returns
///
/// - `usize` - Offset of the first `,`, or `bytes.len()` when absent.
#[inline(always)]
pub(crate) fn find_comma_simd(bytes: &[u8]) -> usize {
    find_byte_simd(bytes, COMMA_BYTE)
}

/// Borrows a mutable attribute entry from `attrs`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Mutable request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let klen: usize = key.len();
        for (k, v) in attrs.iter_mut() {
            if k.len() == klen && k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get_mut(key)
}

/// Borrows an immutable attribute entry from `attrs`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Request context attributes.
/// - `&str` - Preformatted internal attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute slot reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let klen: usize = key.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_str() == key {
                return Some(v);
            }
        }
        return None;
    }
    attrs.get(key)
}

/// Stores `decision` under [`ATTR_RBAC_DECISION`], reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RbacDecision` - Authorization decision.
#[inline(always)]
pub(crate) fn store_rbac_decision(ctx: &mut Context, decision: RbacDecision) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_RBAC_DECISION_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RbacDecision>()
    {
        if *existing != decision {
            *existing = decision;
        }
        return;
    }
    ctx.set_attribute(ATTR_RBAC_DECISION, decision);
}

/// Stashes a pending RBAC rejection code in `ctx`, reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Compact rejection code (`1`, `2`, or `3`).
#[inline(always)]
pub(crate) fn store_rbac_reject(ctx: &mut Context, code: u8) {
    if let Some(slot) = find_attr_mut(ctx.get_mut_attributes(), ATTR_RBAC_REJECT_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RbacRejectSlot>()
    {
        existing.pending = true;
        existing.code = code;
        return;
    }
    ctx.set_attribute(
        ATTR_RBAC_REJECT_CODE,
        RbacRejectSlot {
            pending: true,
            code,
        },
    );
}

/// Consumes any pending RBAC rejection code from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u8>` - Pending rejection code when staged, or `None`.
#[inline(always)]
pub(crate) fn take_rbac_reject(ctx: &mut Context) -> Option<u8> {
    let slot: &mut ArcAnySendSync =
        find_attr_mut(ctx.get_mut_attributes(), ATTR_RBAC_REJECT_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RbacRejectSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.code);
    }
    None
}

/// Converts a rejected [`RbacDecision`] into its compact stashed rejection code.
///
/// # Arguments
///
/// - `RbacDecision` - Evaluated denial decision.
///
/// # Returns
///
/// - `u8` - Compact rejection code (`1`, `2`, or `3`).
#[inline(always)]
pub(crate) fn reject_code_for_decision(decision: RbacDecision) -> u8 {
    match decision {
        RbacDecision::DeniedUnauthenticated => REJECT_CODE_UNAUTHENTICATED,
        RbacDecision::DeniedExplicit => REJECT_CODE_EXPLICIT,
        RbacDecision::DeniedForbidden | RbacDecision::Allowed | RbacDecision::Bypassed => {
            REJECT_CODE_FORBIDDEN
        }
    }
}
