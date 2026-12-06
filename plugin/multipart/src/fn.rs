use super::*;

/// Extracts the `boundary` token from a `multipart/form-data; boundary=...` header value.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header string.
///
/// # Returns
///
/// - `Option<&str>` - Boundary string without surrounding quotes, if valid.
pub fn extract_boundary(content_type: &str) -> Option<&str> {
    let mut parts = content_type.split(';');
    let media: &str = parts.next()?.trim();
    if !media.eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX) {
        return None;
    }
    for param in parts {
        let p: &str = param.trim();
        if p.len() > BOUNDARY_PARAM_PREFIX.len()
            && p.as_bytes()[..BOUNDARY_PARAM_PREFIX.len()]
                .eq_ignore_ascii_case(BOUNDARY_PARAM_PREFIX.as_bytes())
        {
            let raw: &str = p[BOUNDARY_PARAM_PREFIX.len()..].trim();
            let unquoted: &str = raw
                .strip_prefix('"')
                .and_then(|s: &str| s.strip_suffix('"'))
                .unwrap_or(raw);
            if !unquoted.is_empty() && unquoted.len() <= 70 {
                return Some(unquoted);
            }
        }
    }
    None
}

/// Sanitizes an uploaded filename against directory traversal, path separators, and control bytes.
///
/// # Arguments
///
/// - `&str` - Raw `filename` parameter supplied by the client.
///
/// # Returns
///
/// - `String` - Safe basename containing only printable non-separator characters.
pub fn sanitize_filename(raw: &str) -> String {
    let leaf: &str = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(FALLBACK_FILENAME)
        .trim();
    let mut clean: String = String::with_capacity(leaf.len().min(128));
    for ch in leaf.chars().take(128) {
        if ch.is_control() || ch == ':' {
            continue;
        }
        clean.push(ch);
    }
    let trimmed: &str = clean.trim_matches('.');
    if trimmed.is_empty() {
        FALLBACK_FILENAME.to_owned()
    } else {
        trimmed.to_owned()
    }
}

/// Inspects leading magic bytes of `data` to identify common binary file formats.
///
/// # Arguments
///
/// - `&[u8]` - File content bytes.
///
/// # Returns
///
/// - `Option<&'static str>` - Detected MIME type when a known magic signature matches.
#[inline]
pub fn sniff_magic_mime(data: &[u8]) -> Option<&'static str> {
    if data.len() >= 8 && data[..8] == [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a] {
        return Some(MIME_PNG);
    }
    if data.len() >= 3 && data[..3] == [0xff, 0xd8, 0xff] {
        return Some(MIME_JPEG);
    }
    if data.len() >= 6 && (&data[..6] == b"GIF87a" || &data[..6] == b"GIF89a") {
        return Some(MIME_GIF);
    }
    if data.len() >= 12 && &data[..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        return Some(MIME_WEBP);
    }
    if data.len() >= 5 && &data[..5] == b"%PDF-" {
        return Some(MIME_PDF);
    }
    if data.len() >= 4 && data[..4] == [b'P', b'K', 0x03, 0x04] {
        return Some(MIME_ZIP);
    }
    if data.len() >= 2 && data[..2] == [0x1f, 0x8b] {
        return Some(MIME_GZIP);
    }
    None
}

/// Builds a 256-entry Boyer-Moore-Horspool bad-character skip table for `needle`.
///
/// # Arguments
///
/// - `&[u8]` - Non-empty boundary delimiter slice (`needle.len() <= 255`).
///
/// # Returns
///
/// - `[u8; BMH_TABLE_LEN]` - Per-byte jump distances for fast boundary scanning.
#[inline]
pub(crate) fn build_bmh_skip_table(needle: &[u8]) -> [u8; BMH_TABLE_LEN] {
    let nlen: usize = needle.len().min(usize::from(u8::MAX));
    let mut table: [u8; BMH_TABLE_LEN] = [nlen as u8; BMH_TABLE_LEN];
    let last: usize = nlen.saturating_sub(1);
    let mut idx: usize = 0;
    while idx < last {
        table[usize::from(needle[idx])] = (last - idx) as u8;
        idx += 1;
    }
    table
}

/// Locates the first occurrence of `needle` inside `haystack` using a prebuilt Boyer-Moore-Horspool table.
///
/// # Arguments
///
/// - `&[u8]` - Byte slice to search.
/// - `&[u8]` - Boundary delimiter pattern.
/// - `&[u8; BMH_TABLE_LEN]` - Prebuilt bad-character skip table from [`build_bmh_skip_table`].
///
/// # Returns
///
/// - `Option<usize>` - Start offset of first match.
#[inline]
pub(crate) fn find_bytes_bmh(
    haystack: &[u8],
    needle: &[u8],
    skip: &[u8; BMH_TABLE_LEN],
) -> Option<usize> {
    let nlen: usize = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return None;
    }
    let last: usize = nlen - 1;
    let last_byte: u8 = needle[last];
    let first_byte: u8 = needle[0];
    let limit: usize = haystack.len() - nlen;
    let mut i: usize = 0;
    while i <= limit {
        let tail: u8 = haystack[i + last];
        if tail == last_byte && haystack[i] == first_byte && haystack[i..i + nlen] == *needle {
            return Some(i);
        }
        i += usize::from(skip[usize::from(tail)]);
    }
    None
}

/// Locates the first `\r\n\r\n` header terminator inside `haystack` with 4-byte fast skipping.
///
/// # Arguments
///
/// - `&[u8]` - Part slice to search.
///
/// # Returns
///
/// - `Option<usize>` - Start offset of `\r\n\r\n`, if present.
#[inline]
pub(crate) fn find_crlf_crlf(haystack: &[u8]) -> Option<usize> {
    let len: usize = haystack.len();
    if len < CRLF_CRLF.len() {
        return None;
    }
    let limit: usize = len - CRLF_CRLF.len();
    let mut i: usize = 0;
    while i <= limit {
        let tail: u8 = haystack[i + 3];
        if tail == BYTE_LF {
            if haystack[i] == BYTE_CR && haystack[i + 1] == BYTE_LF && haystack[i + 2] == BYTE_CR {
                return Some(i);
            }
            i += 2;
        } else if tail == BYTE_CR {
            i += 1;
        } else {
            i += 4;
        }
    }
    None
}

/// Extracts borrowed `name` and optional `filename` parameters from a `Content-Disposition` header value.
///
/// # Arguments
///
/// - `&'a str` - Raw `Content-Disposition` header value.
///
/// # Returns
///
/// - `(&'a str, Option<&'a str>)` - Borrowed `(field_name, optional_filename)`.
#[inline]
pub(crate) fn parse_content_disposition<'a>(value: &'a str) -> (&'a str, Option<&'a str>) {
    let mut name: &'a str = "";
    let mut filename: Option<&'a str> = None;
    for part in value.split(';').skip(1) {
        let p: &'a str = part.trim();
        if let Some((k, v)) = p.split_once('=') {
            let key: &'a str = k.trim();
            let v_trim: &'a str = v.trim();
            let raw_val: &'a str = v_trim
                .strip_prefix('"')
                .and_then(|s: &'a str| s.strip_suffix('"'))
                .unwrap_or(v_trim);
            if key.eq_ignore_ascii_case(PARAM_NAME) {
                name = raw_val;
            } else if key.eq_ignore_ascii_case(PARAM_FILENAME) {
                filename = Some(raw_val);
            }
        }
    }
    (name, filename)
}

/// Checks whether a `Content-Type` header value begins with `multipart/form-data`.
///
/// # Arguments
///
/// - `&str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `bool` - `true` when the header declares `multipart/form-data`.
#[inline(always)]
pub(crate) fn is_multipart_content_type(ct: &str) -> bool {
    let trimmed: &str = ct.trim();
    trimmed.len() >= MULTIPART_FORM_DATA_PREFIX.len()
        && trimmed.as_bytes()[..MULTIPART_FORM_DATA_PREFIX.len()]
            .eq_ignore_ascii_case(MULTIPART_FORM_DATA_PREFIX.as_bytes())
}

/// Maps a [`MultipartError`] to its compact wire rejection code.
///
/// # Arguments
///
/// - `MultipartError` - Validation or parsing failure.
///
/// # Returns
///
/// - `u8` - Compact rejection code (`400`, `413`, or `415` wire selector).
#[inline(always)]
pub(crate) fn reject_code_for_error(err: MultipartError) -> u8 {
    match err {
        MultipartError::TotalTooLarge
        | MultipartError::TooManyParts
        | MultipartError::TooManyFiles
        | MultipartError::FileTooLarge
        | MultipartError::FieldTooLarge => REJECT_CODE_TOO_LARGE,
        MultipartError::DisallowedMime => REJECT_CODE_DISALLOWED_MIME,
        MultipartError::MissingBoundary | MultipartError::MalformedBody => REJECT_CODE_BAD_REQUEST,
    }
}

/// Stores the validated [`ParsedMultipart`] form directly under its preformatted attribute map key.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `ParsedMultipart` - Parsed form payload.
#[inline(always)]
pub(crate) fn put_parsed_multipart(ctx: &mut Context, form: ParsedMultipart) {
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_PARSED_MULTIPART_MAP_KEY.to_owned(), Arc::new(form));
}

/// Stashes a compact rejection code in `ctx` so `MultipartHook::handle` skips re-parsing on errors.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Compact rejection code from [`reject_code_for_error`].
#[inline(always)]
pub(crate) fn stash_multipart_reject(ctx: &mut Context, code: u8) {
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_MULTIPART_REJECT_MAP_KEY.to_owned(), Arc::new(code));
}

/// Consumes any stashed rejection code placed by `MultipartHook::try_handle_sync`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u8>` - Stashed rejection code, if present.
#[inline(always)]
pub(crate) fn take_multipart_reject(ctx: &mut Context) -> Option<u8> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_MULTIPART_REJECT_MAP_KEY)
        .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<u8>().copied())
}

/// Builds a pre-serialized HTTP error wire buffer.
///
/// # Arguments
///
/// - `HttpStatus` - HTTP status code.
/// - `&[u8]` - JSON error payload.
///
/// # Returns
///
/// - `Vec<u8>` - Complete HTTP/1.1 wire bytes.
pub(crate) fn build_error_wire(status: HttpStatus, body: &[u8]) -> Vec<u8> {
    let mut resp: Response = Response::default();
    resp.set_status_code(status.code())
        .set_header(CONTENT_TYPE, DEFAULT_ERROR_CONTENT_TYPE)
        .set_body(body);
    resp.build()
}
