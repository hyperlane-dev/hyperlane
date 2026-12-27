use super::*;

/// Returns the current worker thread's fixed telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline]
pub(crate) fn current_stripe_index() -> usize {
    THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Inserts a byte into a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&mut ByteBitset256` - Destination 256-bit mask.
/// - `u8` - Byte value to set.
#[inline]
pub(crate) fn bitset_set(mask: &mut ByteBitset256, byte: u8) {
    let word_idx: usize = (byte >> 6) as usize;
    let bit_idx: u32 = u32::from(byte & 63);
    mask[word_idx] |= 1u64 << bit_idx;
}

/// Tests whether a byte is present in a 256-bit [`ByteBitset256`] prefilter mask.
///
/// # Arguments
///
/// - `&ByteBitset256` - Prefilter mask to query.
/// - `u8` - Byte value to test.
///
/// # Returns
///
/// - `bool` - `true` when the byte's bit is set.
#[inline]
pub(crate) fn bitset_contains(mask: &ByteBitset256, byte: u8) -> bool {
    let word_idx: usize = (byte >> 6) as usize;
    let bit_idx: u32 = u32::from(byte & 63);
    ((mask[word_idx] >> bit_idx) & 1) != 0
}

/// Validates and normalizes a path rule or exclusion pattern, stripping trailing slashes except `"/"`.
///
/// # Arguments
///
/// - `&str` - Raw path pattern supplied in configuration.
///
/// # Returns
///
/// - `Result<Box<str>, DnsPrefetchControlError>` - Normalized path pattern or validation error.
pub(crate) fn normalize_path_pattern(raw: &str) -> Result<Box<str>, DnsPrefetchControlError> {
    if raw.is_empty() || !raw.starts_with(CHAR_SLASH) {
        return Err(DnsPrefetchControlError::InvalidPathRule(raw.to_owned()));
    }
    let bytes: &[u8] = raw.as_bytes();
    for &byte in bytes {
        if byte <= 0x20 || byte == 0x7F || byte == BYTE_QUERY || byte == BYTE_HASH {
            return Err(DnsPrefetchControlError::InvalidPathRule(raw.to_owned()));
        }
    }
    let trimmed: &str = raw.trim_end_matches(CHAR_SLASH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Validates a diagnostic `X-Hardening-Profile` label against HTTP field-value syntax constraints.
///
/// # Arguments
///
/// - `&str` - Candidate diagnostic profile label.
///
/// # Returns
///
/// - `Result<Arc<str>, DnsPrefetchControlError>` - Validated frozen label or error.
pub(crate) fn validate_profile_label(raw: &str) -> Result<Arc<str>, DnsPrefetchControlError> {
    if raw.is_empty() {
        return Err(DnsPrefetchControlError::InvalidProfileLabel(raw.to_owned()));
    }
    for &byte in raw.as_bytes() {
        if !(0x21..=0x7E).contains(&byte) {
            return Err(DnsPrefetchControlError::InvalidProfileLabel(raw.to_owned()));
        }
    }
    Ok(Arc::from(raw))
}

/// Trims trailing slashes from an incoming request path without allocating (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Incoming request path.
///
/// # Returns
///
/// - `&str` - Normalized path slice.
#[inline]
pub(crate) fn normalize_request_path(path: &str) -> &str {
    let trimmed: &str = path.trim_end_matches(CHAR_SLASH);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Reports whether `path` matches a normalized non-root segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Normalized request path.
/// - `&str` - Normalized non-root prefix without trailing slash.
///
/// # Returns
///
/// - `bool` - `true` when `path == prefix` or `path` starts with `prefix/`.
#[inline]
pub(crate) fn segment_prefix_matches(path: &str, prefix: &str) -> bool {
    let p_bytes: &[u8] = path.as_bytes();
    let pref_bytes: &[u8] = prefix.as_bytes();
    if p_bytes.len() < pref_bytes.len() || &p_bytes[..pref_bytes.len()] != pref_bytes {
        return false;
    }
    p_bytes.len() == pref_bytes.len() || p_bytes[pref_bytes.len()] == BYTE_SLASH
}

/// Checks whether a trimmed HTTP `Content-Type` header value is `text/html` or `application/xhtml+xml`
/// using a branchless packed `u64` prefix check for `text/html`.
///
/// # Arguments
///
/// - `&[u8]` - Raw `Content-Type` header value bytes.
///
/// # Returns
///
/// - `bool` - `true` when the media type is HTML or XHTML (with optional `; charset=...` parameters).
#[inline]
pub(crate) fn is_html_content_type(raw: &[u8]) -> bool {
    let trimmed: &[u8] = raw.trim_ascii_start();
    let len: usize = trimmed.len();
    if len >= 9 {
        let word: u64 = u64::from_le_bytes([
            trimmed[0], trimmed[1], trimmed[2], trimmed[3], trimmed[4], trimmed[5], trimmed[6],
            trimmed[7],
        ]);
        let folded: u64 = word | PACKED_TEXT_HTM_CASE_MASK;
        if folded == PACKED_TEXT_HTM_LOWER && (trimmed[8] | 0x20) == BYTE_LOWER_L {
            if len == 9 {
                return true;
            }
            let next: u8 = trimmed[9];
            return next == BYTE_SEMICOLON || next == BYTE_SPACE || next == BYTE_TAB;
        }
    }
    let xhtml_len: usize = MIME_APPLICATION_XHTML_XML.len();
    if len >= xhtml_len && trimmed[..xhtml_len].eq_ignore_ascii_case(MIME_APPLICATION_XHTML_XML) {
        if len == xhtml_len {
            return true;
        }
        let next: u8 = trimmed[xhtml_len];
        return next == BYTE_SEMICOLON || next == BYTE_SPACE || next == BYTE_TAB;
    }
    false
}

/// Inspects a response header map in a single linear pass when `headers.len() <= SMALL_HEADER_MAP_LIMIT`,
/// or via direct lookups for larger maps, returning the managed header presence bitmask and HTML status.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outbound response headers.
/// - `bool` - Whether `Content-Type` must be inspected for `html_only` gating.
/// - `bool` - Whether `overwrite_existing` is disabled and existing managed headers must be detected.
///
/// # Returns
///
/// - `ResponseHeaderInspection` - `(present_mask, is_html_content_type)`.
pub(crate) fn inspect_response_headers(
    headers: &ResponseHeaders,
    need_html_check: bool,
    need_presence_check: bool,
) -> ResponseHeaderInspection {
    if !need_html_check && !need_presence_check {
        return (0, true);
    }
    let mut present: u8 = 0;
    let mut is_html: bool = false;
    if headers.len() <= SMALL_HEADER_MAP_LIMIT {
        for (name, values) in headers.iter() {
            let Some(last) = values.back() else {
                continue;
            };
            let name_len: usize = name.len();
            if need_html_check
                && name_len == HEADER_CONTENT_TYPE.len()
                && name.eq_ignore_ascii_case(HEADER_CONTENT_TYPE)
            {
                is_html = is_html_content_type(last.as_bytes());
                continue;
            }
            if !need_presence_check {
                continue;
            }
            match name_len {
                18 if name.eq_ignore_ascii_case(HEADER_X_DOWNLOAD_OPTIONS) => {
                    present |= PRESENT_DOWNLOAD_OPTIONS;
                }
                19 if name.eq_ignore_ascii_case(HEADER_X_HARDENING_PROFILE) => {
                    present |= PRESENT_HARDENING_PROFILE;
                }
                20 if name.eq_ignore_ascii_case(HEADER_ORIGIN_AGENT_CLUSTER) => {
                    present |= PRESENT_ORIGIN_AGENT_CLUSTER;
                }
                22 => {
                    if name.eq_ignore_ascii_case(HEADER_X_DNS_PREFETCH_CONTROL) {
                        present |= PRESENT_DNS_PREFETCH;
                    } else if name.eq_ignore_ascii_case(HEADER_X_CONTENT_TYPE_OPTIONS) {
                        present |= PRESENT_NOSNIFF;
                    }
                }
                33 if name.eq_ignore_ascii_case(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES) => {
                    present |= PRESENT_CROSS_DOMAIN;
                }
                _ => {}
            }
        }
        return (present, is_html);
    }
    if need_html_check
        && let Some(values) = headers.get(HEADER_CONTENT_TYPE)
        && let Some(last) = values.back()
    {
        is_html = is_html_content_type(last.as_bytes());
    }
    if need_presence_check {
        if has_non_empty_header(headers, HEADER_X_DNS_PREFETCH_CONTROL) {
            present |= PRESENT_DNS_PREFETCH;
        }
        if has_non_empty_header(headers, HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES) {
            present |= PRESENT_CROSS_DOMAIN;
        }
        if has_non_empty_header(headers, HEADER_X_DOWNLOAD_OPTIONS) {
            present |= PRESENT_DOWNLOAD_OPTIONS;
        }
        if has_non_empty_header(headers, HEADER_X_CONTENT_TYPE_OPTIONS) {
            present |= PRESENT_NOSNIFF;
        }
        if has_non_empty_header(headers, HEADER_ORIGIN_AGENT_CLUSTER) {
            present |= PRESENT_ORIGIN_AGENT_CLUSTER;
        }
        if has_non_empty_header(headers, HEADER_X_HARDENING_PROFILE) {
            present |= PRESENT_HARDENING_PROFILE;
        }
    }
    (present, is_html)
}

/// Reports whether `headers` contains at least one value for exact canonical `name`.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outbound response header map.
/// - `&str` - Lowercase canonical header name.
///
/// # Returns
///
/// - `bool` - `true` when `name` exists with a non-empty value queue.
#[inline]
fn has_non_empty_header(headers: &ResponseHeaders, name: &str) -> bool {
    headers
        .get(name)
        .is_some_and(|values: &VecDeque<String>| !values.is_empty())
}

/// Inserts or updates a response header value without allocating a fresh key when overwriting in place.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Destination response headers.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Pre-frozen header value slice.
#[inline]
pub(crate) fn set_response_header_in_place(headers: &mut ResponseHeaders, name: &str, value: &str) {
    if let Some(values) = headers.get_mut(name) {
        if values.len() == 1 && values[0].as_str() == value {
            return;
        }
        values.clear();
        values.push_back(value.to_owned());
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Stores an attribute value in `ctx`, reusing the existing keep-alive map key slot when present.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `&str` - Pre-formatted external attribute map key.
/// - `ArcAnySendSync` - Attribute payload to store.
#[inline]
pub(crate) fn set_context_attr_reusing_slot(
    ctx: &mut Context,
    map_key: &str,
    value: ArcAnySendSync,
) {
    if let Some(slot) = ctx.get_mut_attributes().get_mut(map_key) {
        *slot = value;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(map_key.to_owned(), value);
}
