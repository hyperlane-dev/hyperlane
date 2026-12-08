use super::*;

/// Maps an HTTP status code to its standard RFC 9110 reason phrase title.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `&'static str` - Standard title string.
#[inline]
pub fn default_title_for_status(status: usize) -> &'static str {
    match status {
        400 => TITLE_BAD_REQUEST,
        401 => TITLE_UNAUTHORIZED,
        403 => TITLE_FORBIDDEN,
        404 => TITLE_NOT_FOUND,
        405 => TITLE_METHOD_NOT_ALLOWED,
        409 => TITLE_CONFLICT,
        413 => TITLE_PAYLOAD_TOO_LARGE,
        422 => TITLE_UNPROCESSABLE_ENTITY,
        429 => TITLE_TOO_MANY_REQUESTS,
        500 => TITLE_INTERNAL_SERVER_ERROR,
        502 => TITLE_BAD_GATEWAY,
        503 => TITLE_SERVICE_UNAVAILABLE,
        504 => TITLE_GATEWAY_TIMEOUT,
        _ => DEFAULT_ERROR_TITLE,
    }
}

/// Returns a prebuilt zero-allocation RFC 9457 JSON template for standard error statuses.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `Option<&'static [u8]>` - Static JSON bytes when a standard template exists.
#[inline(always)]
pub(crate) fn default_template_for_status(status: usize) -> Option<&'static [u8]> {
    match status {
        400 => Some(TEMPLATE_400),
        401 => Some(TEMPLATE_401),
        403 => Some(TEMPLATE_403),
        404 => Some(TEMPLATE_404),
        405 => Some(TEMPLATE_405),
        409 => Some(TEMPLATE_409),
        413 => Some(TEMPLATE_413),
        422 => Some(TEMPLATE_422),
        429 => Some(TEMPLATE_429),
        500 => Some(TEMPLATE_500),
        502 => Some(TEMPLATE_502),
        503 => Some(TEMPLATE_503),
        504 => Some(TEMPLATE_504),
        _ => None,
    }
}

/// Appends decimal ASCII digits for `value` directly into `out`, fast-pathing 3-digit HTTP codes.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline(always)]
pub(crate) fn write_usize_decimal(mut value: usize, out: &mut Vec<u8>) {
    if (100..=999).contains(&value) {
        let h: u8 = (value / 100) as u8;
        let rem: usize = value % 100;
        out.push(BYTE_ZERO + h);
        out.push(BYTE_ZERO + (rem / 10) as u8);
        out.push(BYTE_ZERO + (rem % 10) as u8);
        return;
    }
    let mut digits: [u8; 20] = [0u8; 20];
    let mut pos: usize = 20;
    loop {
        pos -= 1;
        digits[pos] = BYTE_ZERO + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(&digits[pos..]);
}

/// Appends raw UTF-8 `bytes` as JSON string contents (without outer quotes), escaping only when required.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 string bytes.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline]
pub(crate) fn write_json_escaped_inner(bytes: &[u8], out: &mut Vec<u8>) {
    let mut start: usize = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        if b >= BYTE_CONTROL_LIMIT && b != BYTE_QUOTE && b != BYTE_BACKSLASH {
            continue;
        }
        if start < idx {
            out.extend_from_slice(&bytes[start..idx]);
        }
        match b {
            BYTE_QUOTE => out.extend_from_slice(ESC_QUOTE),
            BYTE_BACKSLASH => out.extend_from_slice(ESC_BACKSLASH),
            BYTE_BS => out.extend_from_slice(ESC_BS),
            BYTE_FF => out.extend_from_slice(ESC_FF),
            BYTE_LF => out.extend_from_slice(ESC_LF),
            BYTE_CR => out.extend_from_slice(ESC_CR),
            BYTE_TAB => out.extend_from_slice(ESC_TAB),
            _ => {
                out.extend_from_slice(JSON_UNICODE_PREFIX);
                out.push(JSON_HEX_DIGITS[usize::from(b >> 4)]);
                out.push(JSON_HEX_DIGITS[usize::from(b & 0x0F)]);
            }
        }
        start = idx + 1;
    }
    if start < bytes.len() {
        out.extend_from_slice(&bytes[start..]);
    }
}

/// Appends `bytes` as a quoted RFC 8259 JSON string directly into `out`.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 string bytes.
/// - `&mut Vec<u8>` - Destination JSON byte buffer.
#[inline(always)]
pub(crate) fn write_json_quoted(bytes: &[u8], out: &mut Vec<u8>) {
    out.push(BYTE_QUOTE);
    write_json_escaped_inner(bytes, out);
    out.push(BYTE_QUOTE);
}

/// Serializes RFC 9457 Problem Details JSON directly into `out` without `serde_json::to_vec` or `Value` maps.
///
/// # Arguments
///
/// - `&ProblemJsonParts<'_>` - Borrowed RFC 9457 payload parts.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline]
pub(crate) fn write_problem_json_into(parts: &ProblemJsonParts<'_>, out: &mut Vec<u8>) {
    let ProblemJsonParts {
        type_base,
        problem_type,
        title,
        status,
        detail,
        instance,
        extensions,
    } = *parts;
    let has_extensions: bool =
        extensions.is_some_and(|map: &BTreeMap<String, Value>| !map.is_empty());
    if type_base.is_none()
        && problem_type == ABOUT_BLANK_TYPE
        && detail.is_none()
        && !has_extensions
        && title == default_title_for_status(status)
        && let Some(template) = default_template_for_status(status)
    {
        if let Some(instance_bytes) = instance {
            out.reserve(template.len() + JSON_INSTANCE_KEY.len() + instance_bytes.len() + 3);
            out.extend_from_slice(&template[..template.len() - 1]);
            out.extend_from_slice(JSON_INSTANCE_KEY);
            write_json_quoted(instance_bytes, out);
            out.push(BYTE_RBRACE);
        } else {
            out.extend_from_slice(template);
        }
        return;
    }
    let type_est: usize = match type_base {
        Some(base) => base.len() + 5,
        None => problem_type.len(),
    };
    let est_len: usize = 48
        + type_est
        + title.len()
        + detail.map_or(0, |d: &[u8]| d.len() + 16)
        + instance.map_or(0, |i: &[u8]| i.len() + 18)
        + if has_extensions { 64 } else { 0 };
    out.reserve(est_len);
    if let Some(base) = type_base {
        out.extend_from_slice(JSON_TYPE_KEY);
        out.push(BYTE_QUOTE);
        write_json_escaped_inner(base.as_bytes(), out);
        out.push(BYTE_SLASH);
        write_usize_decimal(status, out);
        out.push(BYTE_QUOTE);
        out.extend_from_slice(JSON_TITLE_KEY);
    } else if problem_type == ABOUT_BLANK_TYPE {
        out.extend_from_slice(JSON_ABOUT_BLANK_PREFIX);
    } else {
        out.extend_from_slice(JSON_TYPE_KEY);
        write_json_quoted(problem_type.as_bytes(), out);
        out.extend_from_slice(JSON_TITLE_KEY);
    }
    write_json_quoted(title.as_bytes(), out);
    out.extend_from_slice(JSON_STATUS_KEY);
    write_usize_decimal(status, out);
    if let Some(detail_bytes) = detail {
        out.extend_from_slice(JSON_DETAIL_KEY);
        write_json_quoted(detail_bytes, out);
    }
    if let Some(instance_bytes) = instance {
        out.extend_from_slice(JSON_INSTANCE_KEY);
        write_json_quoted(instance_bytes, out);
    }
    if let Some(ext_map) = extensions {
        for (key, val) in ext_map {
            out.push(BYTE_COMMA);
            write_json_quoted(key.as_bytes(), out);
            out.push(BYTE_COLON);
            let _: Result<(), Error> = to_writer(&mut *out, val);
        }
    }
    out.push(BYTE_RBRACE);
}
