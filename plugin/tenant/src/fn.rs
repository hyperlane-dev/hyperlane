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

/// Validates that a tenant identifier is non-empty, `<= MAX_TENANT_ID_LEN`, and `[a-zA-Z0-9_-]`.
///
/// # Arguments
///
/// - `&str` - Candidate tenant ID.
///
/// # Returns
///
/// - `bool` - `true` when syntactically valid.
#[inline(always)]
pub fn is_valid_tenant_id(id: &str) -> bool {
    let bytes: &[u8] = id.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TENANT_ID_LEN {
        return false;
    }
    bytes.iter().all(|&b: &u8| TENANT_ID_LUT[b as usize])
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
#[inline]
pub(crate) fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_SLASH {
        return true;
    }
    if let Some(rest) = path.strip_prefix(prefix) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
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
    if is_valid_tenant_id(sub) {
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
    if is_valid_tenant_id(segment) {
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
