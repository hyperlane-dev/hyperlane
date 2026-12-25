use super::*;

/// Returns the calling thread's telemetry stripe index (`0..VALIDATION_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated telemetry stripe index.
#[inline(always)]
pub(crate) fn current_validation_stripe() -> usize {
    VALIDATION_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Maps a standard HTTP [`Method`] to its bitmask bit, or `0` for custom unknown methods.
///
/// # Arguments
///
/// - `&Method` - HTTP method to classify.
///
/// # Returns
///
/// - `u16` - Single-bit method mask, or `0` for [`Method::Unknown`].
#[inline(always)]
pub(crate) fn method_bit(method: &Method) -> u16 {
    match method {
        Method::Get => 1 << 0,
        Method::Post => 1 << 1,
        Method::Put => 1 << 2,
        Method::Delete => 1 << 3,
        Method::Patch => 1 << 4,
        Method::Head => 1 << 5,
        Method::Options => 1 << 6,
        Method::Connect => 1 << 7,
        Method::Trace => 1 << 8,
        Method::Unknown(_) => 0,
    }
}

/// Normalizes a route path to start with `/` and omit trailing slashes except for `/`.
///
/// # Arguments
///
/// - `&str` - Raw route path or prefix string.
///
/// # Returns
///
/// - `String` - Normalized route path.
pub(crate) fn normalize_route_path(raw: &str) -> String {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed == PATH_SLASH {
        return PATH_SLASH.to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches(PATH_SLASH_CHAR);
    if without_trailing.starts_with(PATH_SLASH) {
        without_trailing.to_owned()
    } else {
        let mut out: String = String::with_capacity(without_trailing.len() + 1);
        out.push(PATH_SLASH_CHAR);
        out.push_str(without_trailing);
        out
    }
}

/// Checks whether `path` matches `normalized_prefix` at a clean `/` segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Prefix previously normalized with [`normalize_route_path`].
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `normalized_prefix` or is nested beneath it.
#[inline(always)]
pub(crate) fn prefix_matches(path: &str, normalized_prefix: &str) -> bool {
    if normalized_prefix == PATH_SLASH {
        return path.starts_with(PATH_SLASH);
    }
    let Some(rest) = path.strip_prefix(normalized_prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == PATH_SLASH_BYTE
}

/// Validates a 36-byte RFC 4122 UUID (`8-4-4-4-12`) using a branchless hex LUT.
///
/// # Arguments
///
/// - `&[u8]` - Candidate UUID bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` is a valid canonical UUID.
#[inline]
pub(crate) fn is_valid_uuid(bytes: &[u8]) -> bool {
    if bytes.len() != UUID_LEN {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        let is_dash_pos: bool = idx == 8 || idx == 13 || idx == 18 || idx == 23;
        if is_dash_pos {
            if b != b'-' {
                return false;
            }
        } else if HEX_LUT[b as usize] == 0xFF {
            return false;
        }
    }
    true
}

/// Validates a practical RFC-safe email address (`local@domain.tld`) using LUT checks.
///
/// # Arguments
///
/// - `&[u8]` - Candidate email bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` matches valid local and multi-label domain syntax.
#[inline]
pub(crate) fn is_valid_email(bytes: &[u8]) -> bool {
    let mut at_pos: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'@' {
            if at_pos.is_some() {
                return false;
            }
            at_pos = Some(idx);
        }
    }
    let Some(at) = at_pos else {
        return false;
    };
    let local: &[u8] = &bytes[..at];
    let domain: &[u8] = &bytes[at + 1..];
    if local.is_empty() || domain.len() < 3 {
        return false;
    }
    if local[0] == b'.' || local[local.len() - 1] == b'.' {
        return false;
    }
    let mut prev_dot: bool = false;
    for &b in local {
        if !EMAIL_LOCAL_LUT[b as usize] {
            return false;
        }
        if b == b'.' {
            if prev_dot {
                return false;
            }
            prev_dot = true;
        } else {
            prev_dot = false;
        }
    }
    let mut label_len: usize = 0;
    let mut dot_count: usize = 0;
    let mut prev_byte: u8 = 0;
    for &b in domain {
        if b == b'.' {
            if label_len == 0 || prev_byte == b'-' {
                return false;
            }
            dot_count += 1;
            label_len = 0;
            prev_byte = b;
        } else {
            if !EMAIL_DOMAIN_LUT[b as usize] || (label_len == 0 && b == b'-') {
                return false;
            }
            label_len += 1;
            prev_byte = b;
        }
    }
    dot_count >= 1 && label_len >= 1 && prev_byte != b'-'
}

/// Validates a strict ISO-8601 calendar date (`YYYY-MM-DD`) including leap-year bounds.
///
/// # Arguments
///
/// - `&[u8]` - Candidate ISO date bytes.
///
/// # Returns
///
/// - `bool` - `true` when `bytes` is a valid calendar date.
#[inline]
pub(crate) fn is_valid_iso_date(bytes: &[u8]) -> bool {
    if bytes.len() != ISO_DATE_LEN || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let digit_positions: [usize; 8] = [0, 1, 2, 3, 5, 6, 8, 9];
    for pos in digit_positions {
        if !bytes[pos].is_ascii_digit() {
            return false;
        }
    }
    let year: u32 = u32::from(bytes[0] - b'0') * 1000
        + u32::from(bytes[1] - b'0') * 100
        + u32::from(bytes[2] - b'0') * 10
        + u32::from(bytes[3] - b'0');
    let month: u32 = u32::from(bytes[5] - b'0') * 10 + u32::from(bytes[6] - b'0');
    let day: u32 = u32::from(bytes[8] - b'0') * 10 + u32::from(bytes[9] - b'0');
    let is_leap: bool =
        (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day: u32 = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    day >= 1 && day <= max_day
}

/// Validates that `bytes` is non-empty and consists strictly of ASCII alphanumeric bytes.
///
/// # Arguments
///
/// - `&[u8]` - Candidate bytes.
///
/// # Returns
///
/// - `bool` - `true` when every byte is in `[A-Za-z0-9]` and length is positive.
#[inline(always)]
pub(crate) fn is_valid_alphanum(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(|b: &u8| ALNUM_LUT[*b as usize])
}

/// Evaluates a built-in [`StringFormat`] validator against `value`.
///
/// # Arguments
///
/// - `StringFormat` - Built-in format selector.
/// - `&str` - Candidate string slice.
///
/// # Returns
///
/// - `bool` - `true` when `value` conforms to `format`.
#[inline(always)]
pub(crate) fn matches_string_format(format: StringFormat, value: &str) -> bool {
    let bytes: &[u8] = value.as_bytes();
    match format {
        StringFormat::Uuid => is_valid_uuid(bytes),
        StringFormat::Email => is_valid_email(bytes),
        StringFormat::IsoDate => is_valid_iso_date(bytes),
        StringFormat::AlphaNum => is_valid_alphanum(bytes),
    }
}

/// Validates a single header or query string value against `rule`.
///
/// # Arguments
///
/// - `&ParamRule` - Validation constraints to enforce.
/// - `ValidationErrorKind` - Failure category (`Header` or `Query`).
/// - `&str` - Candidate parameter value.
///
/// # Returns
///
/// - `Result<(), ValidationFailure>` - `Ok(())` when all constraints hold.
pub(crate) fn validate_param_value(
    rule: &ParamRule,
    kind: ValidationErrorKind,
    value: &str,
) -> Result<(), ValidationFailure> {
    let bad_req: usize = HttpStatus::BadRequest.code();
    let len: usize = value.len();
    if let Some(min_len) = rule.get_min_len()
        && len < min_len
    {
        return Err(make_failure(kind, rule.get_name(), MSG_TOO_SHORT, bad_req));
    }
    if let Some(max_len) = rule.get_max_len()
        && len > max_len
    {
        return Err(make_failure(kind, rule.get_name(), MSG_TOO_LONG, bad_req));
    }
    if rule.get_ascii_only() && !value.is_ascii() {
        return Err(make_failure(kind, rule.get_name(), MSG_NON_ASCII, bad_req));
    }
    if rule.get_int_min().is_some() || rule.get_int_max().is_some() {
        let parsed: i64 = value
            .parse::<i64>()
            .map_err(|_| make_failure(kind, rule.get_name(), MSG_INVALID_INT, bad_req))?;
        if let Some(min_v) = rule.get_int_min()
            && parsed < min_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_INT_TOO_SMALL,
                bad_req,
            ));
        }
        if let Some(max_v) = rule.get_int_max()
            && parsed > max_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_INT_TOO_LARGE,
                bad_req,
            ));
        }
    }
    if rule.get_float_min().is_some() || rule.get_float_max().is_some() {
        let parsed: f64 = value
            .parse::<f64>()
            .ok()
            .filter(|v: &f64| v.is_finite())
            .ok_or_else(|| make_failure(kind, rule.get_name(), MSG_INVALID_FLOAT, bad_req))?;
        if let Some(min_v) = rule.get_float_min()
            && parsed < min_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_FLOAT_TOO_SMALL,
                bad_req,
            ));
        }
        if let Some(max_v) = rule.get_float_max()
            && parsed > max_v
        {
            return Err(make_failure(
                kind,
                rule.get_name(),
                MSG_FLOAT_TOO_LARGE,
                bad_req,
            ));
        }
    }
    if !rule.get_allowed_values().is_empty() && !rule.get_allowed_values().contains(value) {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_NOT_ALLOWED,
            bad_req,
        ));
    }
    if let Some(prefix) = rule.get_prefix().as_deref()
        && !value.starts_with(prefix)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_PREFIX_MISMATCH,
            bad_req,
        ));
    }
    if let Some(suffix) = rule.get_suffix().as_deref()
        && !value.ends_with(suffix)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_SUFFIX_MISMATCH,
            bad_req,
        ));
    }
    if let Some(format) = rule.get_format()
        && !matches_string_format(format, value)
    {
        return Err(make_failure(
            kind,
            rule.get_name(),
            MSG_FORMAT_MISMATCH,
            bad_req,
        ));
    }
    Ok(())
}

/// Constructs a structured [`ValidationFailure`].
///
/// # Arguments
///
/// - `ValidationErrorKind` - Failure category.
/// - `&str` - Offending field or parameter name.
/// - `&str` - Human-readable failure explanation.
/// - `usize` - HTTP status code to emit.
///
/// # Returns
///
/// - `ValidationFailure` - Populated failure descriptor.
#[inline(always)]
pub(crate) fn make_failure(
    kind: ValidationErrorKind,
    field: &str,
    message: &str,
    status_code: usize,
) -> ValidationFailure {
    ValidationFailure {
        kind,
        field: field.to_owned(),
        message: message.to_owned(),
        status_code,
    }
}

/// Appends a JSON-escaped quoted string directly into `out`.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
/// - `&str` - Raw UTF-8 text to quote and escape.
pub(crate) fn push_json_escaped_str(out: &mut Vec<u8>, text: &str) {
    out.push(b'"');
    let bytes: &[u8] = text.as_bytes();
    let mut flush_from: usize = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        let esc: Option<&[u8]> = match b {
            b'"' => Some(ESC_QUOTE),
            b'\\' => Some(ESC_BACKSLASH),
            0x08 => Some(ESC_BS),
            0x0c => Some(ESC_FF),
            b'\n' => Some(ESC_LF),
            b'\r' => Some(ESC_CR),
            b'\t' => Some(ESC_TAB),
            _ if b < 0x20 => None,
            _ => continue,
        };
        if flush_from < idx {
            out.extend_from_slice(&bytes[flush_from..idx]);
        }
        if let Some(seq) = esc {
            out.extend_from_slice(seq);
        } else {
            out.extend_from_slice(ESC_UNICODE_PREFIX);
            out.push(HEX_DIGITS[(b >> 4) as usize]);
            out.push(HEX_DIGITS[(b & 0x0f) as usize]);
        }
        flush_from = idx + 1;
    }
    if flush_from < bytes.len() {
        out.extend_from_slice(&bytes[flush_from..]);
    }
    out.push(b'"');
}

/// Renders an RFC 9457 `application/problem+json` response payload for `failure`.
///
/// # Arguments
///
/// - `&str` - Configured RFC 9457 `type` URI.
/// - `&ValidationFailure` - Validation failure details.
///
/// # Returns
///
/// - `Vec<u8>` - UTF-8 JSON bytes ready for the HTTP response body.
pub(crate) fn build_problem_json(type_uri: &str, failure: &ValidationFailure) -> Vec<u8> {
    let status: usize = failure.get_status_code();
    let title: &str = match status {
        400 => TITLE_BAD_REQUEST,
        422 => TITLE_UNPROCESSABLE_ENTITY,
        _ => TITLE_VALIDATION_FAILED,
    };
    let cap: usize = 96 + type_uri.len() + failure.get_field().len() + failure.get_message().len();
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    out.extend_from_slice(JSON_TYPE_PREFIX);
    push_json_escaped_str(&mut out, type_uri);
    out.extend_from_slice(JSON_TITLE_KEY);
    push_json_escaped_str(&mut out, title);
    out.extend_from_slice(JSON_STATUS_KEY);
    let status_text: String = status.to_string();
    out.extend_from_slice(status_text.as_bytes());
    out.extend_from_slice(JSON_DETAIL_KEY);
    push_json_escaped_str(&mut out, failure.get_message());
    out.extend_from_slice(JSON_FIELD_KEY);
    push_json_escaped_str(&mut out, failure.get_field());
    out.push(b'}');
    out
}

/// Stashes a [`ValidationFailure`] on `ctx` across `try_handle_sync -> handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ValidationFailure` - Failure to emit in async `handle`.
#[inline(always)]
pub(crate) fn stash_validation_failure(ctx: &mut Context, failure: ValidationFailure) {
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_VALIDATION_FAILURE.to_owned(), Arc::new(failure));
}

/// Extracts and removes a stashed [`ValidationFailure`] from `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<ValidationFailure>` - Previously stashed failure, if any.
#[inline(always)]
pub(crate) fn take_validation_failure(ctx: &mut Context) -> Option<ValidationFailure> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let raw: ArcAnySendSync = ctx.get_mut_attributes().remove(ATTR_VALIDATION_FAILURE)?;
    raw.downcast_ref::<ValidationFailure>().cloned()
}
