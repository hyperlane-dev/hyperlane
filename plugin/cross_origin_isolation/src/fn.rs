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
    let len: usize = bytes.len();
    if len == 0 || bytes[0] != BYTE_SLASH {
        return Err(CrossOriginIsolationError::InvalidPath(raw.to_owned()));
    }
    #[cfg(target_arch = "aarch64")]
    let invalid: bool = if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let mut found: bool = false;
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut i: usize = 0;
            while i + 16 < len {
                let c: uint8x16_t = vld1q_u8(ptr.add(i));
                let bad: uint8x16_t = vorrq_u8(vcleq_u8(c, vspace), vceqq_u8(c, vdel));
                if vmaxvq_u8(bad) != 0 {
                    found = true;
                    break;
                }
                i += 16;
            }
            if !found {
                let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcleq_u8(tail, vspace), vceqq_u8(tail, vdel));
                found = vmaxvq_u8(bad) != 0;
            }
        }
        found
    } else {
        bytes
            .iter()
            .any(|b: &u8| *b <= BYTE_SPACE || *b == BYTE_DEL)
    };
    #[cfg(not(target_arch = "aarch64"))]
    let invalid: bool = bytes
        .iter()
        .any(|b: &u8| *b <= BYTE_SPACE || *b == BYTE_DEL);
    if invalid {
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
    let bytes: &[u8] = path.as_bytes();
    let len: usize = bytes.len();
    if len <= 1 || bytes[len - 1] != BYTE_SLASH {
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
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load stays within `0..len`.
        unsafe {
            let v_hi: uint8x16_t = vld1q_u8(TCHAR_NIBBLE_HI.as_ptr());
            let v_lo: uint8x16_t = vld1q_u8(TCHAR_NIBBLE_LO.as_ptr());
            let v_0f: uint8x16_t = vdupq_n_u8(0x0F);
            let mut i: usize = 0;
            while i + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(i));
                let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(chunk));
                let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(chunk, v_0f));
                if vminvq_u8(vtstq_u8(hi, lo)) == 0 {
                    return false;
                }
                i += 16;
            }
            let tail: uint8x16_t = vld1q_u8(ptr.add(len - 16));
            let hi: uint8x16_t = vqtbl1q_u8(v_hi, vshrq_n_u8::<4>(tail));
            let lo: uint8x16_t = vqtbl1q_u8(v_lo, vandq_u8(tail, v_0f));
            return vminvq_u8(vtstq_u8(hi, lo)) != 0;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_case: __m128i = _mm_set1_epi8(BYTE_CASE_BIT as i8);
            let v_a_m1: __m128i = _mm_set1_epi8((b'a' - 1) as i8);
            let v_z_p1: __m128i = _mm_set1_epi8((b'z' + 1) as i8);
            let v_0_m1: __m128i = _mm_set1_epi8((b'0' - 1) as i8);
            let v_9_p1: __m128i = _mm_set1_epi8((b'9' + 1) as i8);
            let v_dash: __m128i = _mm_set1_epi8(b'-' as i8);
            let v_under: __m128i = _mm_set1_epi8(b'_' as i8);
            let v_dot: __m128i = _mm_set1_epi8(b'.' as i8);
            let mut i: usize = 0;
            loop {
                let offset: usize = if i + 16 < len { i } else { len - 16 };
                let chunk: __m128i = _mm_loadu_si128(ptr.add(offset).cast::<__m128i>());
                let folded: __m128i = _mm_or_si128(chunk, v_case);
                let is_alpha: __m128i = _mm_and_si128(
                    _mm_cmpgt_epi8(folded, v_a_m1),
                    _mm_cmplt_epi8(folded, v_z_p1),
                );
                let is_digit: __m128i =
                    _mm_and_si128(_mm_cmpgt_epi8(chunk, v_0_m1), _mm_cmplt_epi8(chunk, v_9_p1));
                let is_punct: __m128i = _mm_or_si128(
                    _mm_or_si128(
                        _mm_cmpeq_epi8(chunk, v_dash),
                        _mm_cmpeq_epi8(chunk, v_under),
                    ),
                    _mm_cmpeq_epi8(chunk, v_dot),
                );
                let fast_ok: __m128i = _mm_or_si128(is_alpha, _mm_or_si128(is_digit, is_punct));
                if _mm_movemask_epi8(fast_ok) != 0xFFFF {
                    let mut k: usize = 0;
                    while k < 16 {
                        if TCHAR_LUT[bytes[offset + k] as usize] == 0 {
                            return false;
                        }
                        k += 1;
                    }
                }
                if i + 16 >= len {
                    return true;
                }
                i += 16;
            }
        }
    }
    let mut i: usize = 0;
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
    let mut all_headers_vec: Vec<(&'static str, Box<str>)> = Vec::with_capacity(6);
    if let Some(ref corp) = corp_header {
        all_headers_vec.push((HEADER_CORP, corp.clone()));
    }
    if let Some(ref coop) = coop_header {
        all_headers_vec.push((HEADER_COOP, coop.clone()));
    }
    if let Some(ref coep) = coep_header {
        all_headers_vec.push((HEADER_COEP, coep.clone()));
    }
    if origin_agent_cluster {
        all_headers_vec.push((
            HEADER_ORIGIN_AGENT_CLUSTER,
            Box::from(VALUE_ORIGIN_AGENT_CLUSTER_ENABLED),
        ));
    }
    let mut report_only_count: u64 = 0;
    if let Some(ref coop_ro) = coop_report_only_header {
        all_headers_vec.push((HEADER_COOP_REPORT_ONLY, coop_ro.clone()));
        report_only_count += 1;
    }
    if let Some(ref coep_ro) = coep_report_only_header {
        all_headers_vec.push((HEADER_COEP_REPORT_ONLY, coep_ro.clone()));
        report_only_count += 1;
    }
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
        all_headers: all_headers_vec.into_boxed_slice(),
        report_only_count,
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
    if rest.len() >= MIME_TEXT_HTML.len() {
        // SAFETY: `rest.len() >= 9 > 8`, so reading 8 bytes at `rest.as_ptr()` is in bounds.
        let head: u64 = unsafe { read_unaligned(rest.as_ptr().cast::<u64>()) };
        let mismatch: u64 = ((head | CASE_FOLD_U64) ^ PACKED_TEXT_HTM)
            | u64::from(rest[4] ^ BYTE_SLASH)
            | u64::from((rest[8] | BYTE_CASE_BIT) ^ BYTE_LOWER_L);
        if mismatch == 0 {
            return rest.len() == MIME_TEXT_HTML.len()
                || rest[MIME_TEXT_HTML.len()] == BYTE_SEMICOLON
                || rest[MIME_TEXT_HTML.len()] == BYTE_SPACE
                || rest[MIME_TEXT_HTML.len()] == BYTE_TAB;
        }
    }
    if rest.len() >= MIME_XHTML.len() && rest[..MIME_XHTML.len()].eq_ignore_ascii_case(MIME_XHTML) {
        return rest.len() == MIME_XHTML.len()
            || rest[MIME_XHTML.len()] == BYTE_SEMICOLON
            || rest[MIME_XHTML.len()] == BYTE_SPACE
            || rest[MIME_XHTML.len()] == BYTE_TAB;
    }
    false
}

/// Sets the bit for `byte` in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Destination 256-bit prefilter bitset.
/// - `u8` - Byte value to insert.
#[inline(always)]
pub(crate) fn bitset256_set(mask: &mut [u64; 4], byte: u8) {
    mask[usize::from(byte >> 6)] |= 1u64 << u32::from(byte & 63);
}

/// Tests whether `byte` is set in a 256-bit prefilter mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prefilter bitset to test.
/// - `u8` - Byte value to query.
///
/// # Returns
///
/// - `bool` - `true` when the bit is set.
#[inline(always)]
pub(crate) fn bitset256_contains(mask: &[u64; 4], byte: u8) -> bool {
    ((mask[usize::from(byte >> 6)] >> u32::from(byte & 63)) & 1) != 0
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
    let values_opt: Option<&VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        headers
            .iter()
            .find(|(k, _): &(&String, &VecDeque<String>)| {
                k.len() == CONTENT_TYPE.len() && k.as_str() == CONTENT_TYPE
            })
            .map(|(_, v): (&String, &VecDeque<String>)| v)
    } else {
        headers.get(CONTENT_TYPE)
    };
    let Some(values) = values_opt else {
        return false;
    };
    let Some(first) = values.back() else {
        return false;
    };
    is_html_content_type(first.as_str())
}

/// Updates an existing response header queue in place while respecting `skip_if_present`.
///
/// # Arguments
///
/// - `&mut VecDeque<String>` - Existing header values queue.
/// - `&str` - Frozen pre-formatted header value.
/// - `bool` - When `true`, preserves existing non-empty values.
/// - `&mut u64` - Skipped-present counter.
///
/// # Returns
///
/// - `bool` - `true` when written.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn update_isolation_deque(
    existing: &mut VecDeque<String>,
    value: &str,
    skip_if_present: bool,
    skipped_present: &mut u64,
) -> bool {
    if skip_if_present && !existing.is_empty() {
        *skipped_present += 1;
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
    true
}

/// Inserts a brand-new response header entry into `headers`.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Frozen header value.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn insert_new_header(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
    values.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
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
        return update_isolation_deque(existing, value, skip_if_present, skipped_present);
    }
    insert_new_header(headers, name, value);
    true
}

/// Reads the stored [`MatchedPolicySlot`] from `ctx` avoiding SipHash on compact attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active Hyperlane request context.
///
/// # Returns
///
/// - `Option<MatchedPolicySlot>` - Stored matched policy slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_policy_slot(ctx: &Context) -> Option<MatchedPolicySlot> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, v) in attrs.iter() {
            if k.as_str() == ATTR_MAP_KEY_DECISION {
                return v.downcast_ref::<MatchedPolicySlot>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_MAP_KEY_DECISION)
        .and_then(|any: &ArcAnySendSync| any.downcast_ref::<MatchedPolicySlot>())
        .copied()
}

/// Stores an [`ArcAnySendSync`] attribute inside `ctx`, avoiding SipHash on compact maps and
/// skipping atomic refcount churn when `Arc::ptr_eq` already matches on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane request context.
/// - `&str` - Preformatted `Context` attributes map key.
/// - `&ArcAnySendSync` - Pre-allocated attribute value handle reference.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: &ArcAnySendSync,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == map_key)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(map_key)
    };
    if let Some(slot) = existing {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}
