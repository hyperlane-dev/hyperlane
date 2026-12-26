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

/// Extracts the zero-based non-empty path segment at `target_index` without allocating.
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
    path.split('/')
        .filter(|seg: &&str| !seg.is_empty())
        .nth(target_index)
}

/// Borrows the last value of a lowercased request header without allocating.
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
    if req.get_headers().is_empty() {
        return None;
    }
    req.get_headers()
        .get(lower_name)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(|val: &String| val.trim_ascii())
}

/// Borrows the last value of a query parameter without allocating.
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
    if req.get_querys().is_empty() {
        return None;
    }
    req.get_querys()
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
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vcomma: uint8x16_t = vdupq_n_u8(COMMA_BYTE);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let eq: uint8x16_t = vceqq_u8(chunk, vcomma);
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
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let vcomma: __m128i = _mm_set1_epi8(COMMA_BYTE as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vcomma));
            if mask != 0 {
                return idx + (mask.trailing_zeros() as usize);
            }
            idx += 16;
        }
    }
    while idx < len && bytes[idx] != COMMA_BYTE {
        idx += 1;
    }
    idx
}

/// Stores `decision` under [`ATTR_RBAC_DECISION`], reusing any existing unique slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RbacDecision` - Authorization decision.
#[inline(always)]
pub(crate) fn store_rbac_decision(ctx: &mut Context, decision: RbacDecision) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_RBAC_DECISION_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RbacDecision>()
    {
        *existing = decision;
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
    if let Some(slot) = ctx.get_mut_attributes().get_mut(ATTR_RBAC_REJECT_MAP_KEY)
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
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = ctx.get_mut_attributes().get_mut(ATTR_RBAC_REJECT_MAP_KEY)?;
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
