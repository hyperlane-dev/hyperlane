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

/// Validates and normalizes an exact or prefix rule path (`/`-prefixed, no trailing `/` except root).
///
/// # Arguments
///
/// - `&str` - Raw configured path string.
///
/// # Returns
///
/// - `CrossOriginIsolationResult<Box<str>>` - Normalized path or [`CrossOriginIsolationError::InvalidPath`].
pub(crate) fn normalize_rule_path(raw: &str) -> CrossOriginIsolationResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || bytes
            .iter()
            .any(|b: &u8| *b <= BYTE_SPACE || *b == BYTE_DEL)
    {
        return Err(CrossOriginIsolationError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Ok(Box::from(ROOT_PATH))
    } else {
        Ok(Box::from(trimmed))
    }
}

/// Normalizes an incoming request path for exact/prefix matching without allocating.
///
/// # Arguments
///
/// - `&str` - Raw HTTP request path.
///
/// # Returns
///
/// - `&str` - Path stripped of trailing slashes (preserving `"/"` for root).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn normalize_request_path(path: &str) -> &str {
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

/// Validates a `report-to` Reporting API endpoint token as non-empty RFC 7230 `tchar` bytes using SIMD/SWAR.
///
/// # Arguments
///
/// - `&str` - Candidate Reporting API endpoint group token.
///
/// # Returns
///
/// - `bool` - `true` when non-empty, `<= MAX_REPORT_TO_ENDPOINT_LEN`, and every byte is RFC 7230 `tchar`.
pub(crate) fn is_valid_report_to_endpoint(endpoint: &str) -> bool {
    let bytes: &[u8] = endpoint.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_REPORT_TO_ENDPOINT_LEN {
        return false;
    }
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_a: uint8x16_t = unsafe { vdupq_n_u8(b'a') };
        let v_z: uint8x16_t = unsafe { vdupq_n_u8(b'z') };
        let v_cap_a: uint8x16_t = unsafe { vdupq_n_u8(b'A') };
        let v_cap_z: uint8x16_t = unsafe { vdupq_n_u8(b'Z') };
        let v_0: uint8x16_t = unsafe { vdupq_n_u8(b'0') };
        let v_9: uint8x16_t = unsafe { vdupq_n_u8(b'9') };
        let v_dash: uint8x16_t = unsafe { vdupq_n_u8(b'-') };
        let v_under: uint8x16_t = unsafe { vdupq_n_u8(b'_') };
        let v_dot: uint8x16_t = unsafe { vdupq_n_u8(b'.') };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let is_lower: uint8x16_t =
                unsafe { vandq_u8(vcgeq_u8(chunk, v_a), vcleq_u8(chunk, v_z)) };
            let is_upper: uint8x16_t =
                unsafe { vandq_u8(vcgeq_u8(chunk, v_cap_a), vcleq_u8(chunk, v_cap_z)) };
            let is_digit: uint8x16_t =
                unsafe { vandq_u8(vcgeq_u8(chunk, v_0), vcleq_u8(chunk, v_9)) };
            let is_punct: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_dash), vceqq_u8(chunk, v_under)),
                    vceqq_u8(chunk, v_dot),
                )
            };
            let fast_ok: uint8x16_t =
                unsafe { vorrq_u8(vorrq_u8(is_lower, is_upper), vorrq_u8(is_digit, is_punct)) };
            if unsafe { vminvq_u8(fast_ok) } == 0 {
                let mut k: usize = 0;
                while k < 16 {
                    if TCHAR_LUT[bytes[i + k] as usize] == 0 {
                        return false;
                    }
                    k += 1;
                }
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_a_m1: __m128i = unsafe { _mm_set1_epi8((b'a' - 1) as i8) };
        let v_z_p1: __m128i = unsafe { _mm_set1_epi8((b'z' + 1) as i8) };
        let v_ca_m1: __m128i = unsafe { _mm_set1_epi8((b'A' - 1) as i8) };
        let v_cz_p1: __m128i = unsafe { _mm_set1_epi8((b'Z' + 1) as i8) };
        let v_0_m1: __m128i = unsafe { _mm_set1_epi8((b'0' - 1) as i8) };
        let v_9_p1: __m128i = unsafe { _mm_set1_epi8((b'9' + 1) as i8) };
        let v_dash: __m128i = unsafe { _mm_set1_epi8(b'-' as i8) };
        let v_under: __m128i = unsafe { _mm_set1_epi8(b'_' as i8) };
        let v_dot: __m128i = unsafe { _mm_set1_epi8(b'.' as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let is_lower: __m128i = unsafe {
                _mm_and_si128(_mm_cmpgt_epi8(chunk, v_a_m1), _mm_cmplt_epi8(chunk, v_z_p1))
            };
            let is_upper: __m128i = unsafe {
                _mm_and_si128(
                    _mm_cmpgt_epi8(chunk, v_ca_m1),
                    _mm_cmplt_epi8(chunk, v_cz_p1),
                )
            };
            let is_digit: __m128i = unsafe {
                _mm_and_si128(_mm_cmpgt_epi8(chunk, v_0_m1), _mm_cmplt_epi8(chunk, v_9_p1))
            };
            let is_punct: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(
                        _mm_cmpeq_epi8(chunk, v_dash),
                        _mm_cmpeq_epi8(chunk, v_under),
                    ),
                    _mm_cmpeq_epi8(chunk, v_dot),
                )
            };
            let fast_ok: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(is_lower, is_upper),
                    _mm_or_si128(is_digit, is_punct),
                )
            };
            if unsafe { _mm_movemask_epi8(fast_ok) } != 0xFFFF {
                let mut k: usize = 0;
                while k < 16 {
                    if TCHAR_LUT[bytes[i + k] as usize] == 0 {
                        return false;
                    }
                    k += 1;
                }
            }
            i += 16;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        while i + 8 <= len {
            let mut acc: u8 = 1;
            let mut k: usize = 0;
            while k < 8 {
                acc &= TCHAR_LUT[bytes[i + k] as usize];
                k += 1;
            }
            if acc == 0 {
                return false;
            }
            i += 8;
        }
    }
    while i < len {
        if TCHAR_LUT[bytes[i] as usize] == 0 {
            return false;
        }
        i += 1;
    }
    true
}

/// Formats a directive token with an optional `; report-to="<endpoint>"` suffix at compile time.
///
/// # Arguments
///
/// - `&str` - Static directive token (for example `"same-origin"`).
/// - `Option<&str>` - Optional validated Reporting API endpoint token.
///
/// # Returns
///
/// - `Box<str>` - Frozen pre-formatted header value.
pub(crate) fn format_policy_header(directive: &str, report_to: Option<&str>) -> Box<str> {
    let Some(endpoint) = report_to else {
        return Box::from(directive);
    };
    let mut out: String = String::with_capacity(
        directive.len() + REPORT_TO_PREFIX.len() + endpoint.len() + REPORT_TO_SUFFIX.len(),
    );
    out.push_str(directive);
    out.push_str(REPORT_TO_PREFIX);
    out.push_str(endpoint);
    out.push_str(REPORT_TO_SUFFIX);
    out.into_boxed_str()
}

/// Compiles a declarative [`CrossOriginIsolationPolicy`] into a frozen zero-alloc [`CompiledPolicy`].
///
/// # Arguments
///
/// - `&CrossOriginIsolationPolicy` - Source declarative policy.
/// - `usize` - Slot index inside `CrossOriginIsolationEngineInner::policies`.
/// - `bool` - Whether this policy belongs to a path override rule.
///
/// # Returns
///
/// - `CrossOriginIsolationResult<CompiledPolicy>` - Compiled policy or validation error.
pub(crate) fn compile_policy(
    policy: &CrossOriginIsolationPolicy,
    policy_idx: usize,
    matched_override: bool,
) -> CrossOriginIsolationResult<CompiledPolicy> {
    let report_to: Option<&str> = match policy.try_get_report_to().as_deref() {
        Some(raw) => {
            if !is_valid_report_to_endpoint(raw) {
                return Err(CrossOriginIsolationError::InvalidReportToEndpoint(
                    raw.to_owned(),
                ));
            }
            Some(raw)
        }
        None => None,
    };
    let coop_header: Option<Box<str>> = policy
        .get_coop()
        .map(|directive: CoopPolicy| format_policy_header(directive.as_str(), report_to));
    let coep_header: Option<Box<str>> = policy
        .get_coep()
        .map(|directive: CoepPolicy| format_policy_header(directive.as_str(), report_to));
    let corp_header: Option<Box<str>> = policy
        .get_corp()
        .map(|directive: CorpPolicy| Box::from(directive.as_str()));
    let coop_report_only_header: Option<Box<str>> = policy
        .get_coop_report_only()
        .map(|directive: CoopPolicy| format_policy_header(directive.as_str(), report_to));
    let coep_report_only_header: Option<Box<str>> = policy
        .get_coep_report_only()
        .map(|directive: CoepPolicy| format_policy_header(directive.as_str(), report_to));
    let origin_agent_cluster: bool = policy.get_origin_agent_cluster();
    let only_on_html: bool = policy.get_only_on_html();
    let is_cross_origin_isolated: bool = policy.get_coop() == Some(CoopPolicy::SameOrigin)
        && matches!(
            policy.get_coep(),
            Some(CoepPolicy::RequireCorp | CoepPolicy::Credentialless)
        );
    let has_document_headers: bool = coop_header.is_some()
        || coep_header.is_some()
        || coop_report_only_header.is_some()
        || coep_report_only_header.is_some()
        || origin_agent_cluster;
    let is_empty: bool = !has_document_headers && corp_header.is_none();
    let slot_attr: ArcAnySendSync = Arc::new(MatchedPolicySlot {
        policy_idx,
        matched_override,
    });
    Ok(CompiledPolicy {
        coop_header,
        coep_header,
        corp_header,
        coop_report_only_header,
        coep_report_only_header,
        origin_agent_cluster,
        only_on_html,
        is_cross_origin_isolated,
        has_document_headers,
        is_empty,
        slot_attr,
    })
}

/// Reports whether a `Content-Type` header value denotes an HTML or XHTML document (`text/html` or `application/xhtml+xml`).
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` response header value.
///
/// # Returns
///
/// - `bool` - `true` when the media type is `text/html` or `application/xhtml+xml`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn is_html_content_type(content_type: &str) -> bool {
    let bytes: &[u8] = content_type.as_bytes();
    let mut start: usize = 0;
    while start < bytes.len() && (bytes[start] == BYTE_SPACE || bytes[start] == BYTE_TAB) {
        start += 1;
    }
    let rest: &[u8] = &bytes[start..];
    if rest.len() >= MIME_TEXT_HTML.len()
        && rest[..MIME_TEXT_HTML.len()].eq_ignore_ascii_case(MIME_TEXT_HTML)
    {
        let next: Option<u8> = rest.get(MIME_TEXT_HTML.len()).copied();
        return matches!(next, None | Some(BYTE_SEMICOLON | BYTE_SPACE | BYTE_TAB));
    }
    if rest.len() >= MIME_XHTML.len() && rest[..MIME_XHTML.len()].eq_ignore_ascii_case(MIME_XHTML) {
        let next: Option<u8> = rest.get(MIME_XHTML.len()).copied();
        return matches!(next, None | Some(BYTE_SEMICOLON | BYTE_SPACE | BYTE_TAB));
    }
    false
}

/// Checks whether the response `Content-Type` header denotes an HTML/XHTML document without allocating.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers map.
///
/// # Returns
///
/// - `bool` - `true` when a `content-type` header is present and matches HTML/XHTML.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn response_is_html(headers: &ResponseHeaders) -> bool {
    let Some(values) = headers.get(CONTENT_TYPE) else {
        return false;
    };
    let Some(first) = values.back() else {
        return false;
    };
    is_html_content_type(first.as_str())
}

/// Inserts or updates a single response header value while respecting `skip_if_present` and reusing existing `VecDeque` capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Frozen pre-formatted header value.
/// - `bool` - When `true`, skips writing if `name` already has a non-empty entry.
/// - `&mut u64` - Increment counter for skipped-present headers.
///
/// # Returns
///
/// - `bool` - `true` when the header was written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_isolation_header(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    skip_if_present: bool,
    skipped_present: &mut u64,
) -> bool {
    if let Some(existing) = headers.get_mut(name) {
        if skip_if_present && !existing.is_empty() {
            *skipped_present += 1;
            return false;
        }
        if let Some(slot) = existing.front_mut() {
            slot.clear();
            slot.push_str(value);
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

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, reusing the existing keep-alive key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `ArcAnySendSync` - Pre-allocated attribute value handle.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = attrs.get_mut(map_key) {
        *slot = value;
    } else {
        let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), value);
    }
}
