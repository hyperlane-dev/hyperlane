use super::*;

/// Safely joins an untrusted relative URL path onto a canonicalized `root_dir`, rejecting traversal and dotfiles.
///
/// # Arguments
///
/// - `&Path` - Canonicalized root directory.
/// - `&str` - Raw URL relative path (after stripping mount prefix).
/// - `bool` - Whether hidden dotfiles/dotdirs (segments beginning with `.`) are permitted.
///
/// # Returns
///
/// - `Option<PathBuf>` - Validated filesystem path inside `root_dir`, or `None` on traversal/escape.
#[inline]
pub fn resolve_safe_path(
    root_dir: &Path,
    relative_url: &str,
    allow_dotfiles: bool,
) -> Option<PathBuf> {
    let (safe_rel, has_special): (Cow<'_, str>, bool) =
        validate_and_decode_relative_with_special(relative_url, allow_dotfiles)?;
    join_validated_safe_path(root_dir, safe_rel.as_ref(), has_special, allow_dotfiles)
}

/// Resolves the MIME `Content-Type` string for `path` with a zero-allocation fast table for common web assets.
///
/// # Arguments
///
/// - `&Path` - Target file path.
///
/// # Returns
///
/// - `&'static str` - Canonical MIME type (defaults to `application/octet-stream`).
#[inline]
pub fn mime_for_path(path: &Path) -> &'static str {
    let raw: &[u8] = path.as_os_str().as_encoded_bytes();
    let mut end: usize = raw.len();
    while end > 0 && raw[end - 1] == BYTE_SLASH {
        end -= 1;
    }
    let mut i: usize = end;
    let mut dot_pos: usize = end;
    while i > 0 {
        i -= 1;
        let b: u8 = raw[i];
        if b == BYTE_DOT {
            dot_pos = i;
            break;
        }
        if b == BYTE_SLASH {
            return APPLICATION_OCTET_STREAM;
        }
    }
    if dot_pos == end || dot_pos == 0 || raw[dot_pos - 1] == BYTE_SLASH {
        return APPLICATION_OCTET_STREAM;
    }
    let bytes: &[u8] = &raw[dot_pos + 1..end];
    if bytes.is_empty() {
        return APPLICATION_OCTET_STREAM;
    }
    if let Some(fast_mime) = fast_web_mime(bytes) {
        return fast_mime;
    }
    let Ok(ext_str) = from_utf8(bytes) else {
        return APPLICATION_OCTET_STREAM;
    };
    let parsed: FileExtension = if !bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
        FileExtension::parse(ext_str)
    } else if bytes.len() <= MIME_EXT_STACK_CAP {
        let mut stack_buf: [u8; MIME_EXT_STACK_CAP] = [0u8; MIME_EXT_STACK_CAP];
        for (dst, &src) in stack_buf.iter_mut().zip(bytes.iter()) {
            *dst = src.to_ascii_lowercase();
        }
        FileExtension::parse(from_utf8(&stack_buf[..bytes.len()]).unwrap_or_default())
    } else {
        FileExtension::parse(ext_str.to_ascii_lowercase())
    };
    let mime: &'static str = parsed.get_content_type();
    if mime.is_empty() {
        APPLICATION_OCTET_STREAM
    } else {
        mime
    }
}

/// Checks whether an `If-None-Match` header matches `etag` (handling `*`, comma lists, and `W/` weak prefixes).
///
/// # Arguments
///
/// - `&str` - Incoming `If-None-Match` header value.
/// - `&str` - Resource strong `ETag`.
///
/// # Returns
///
/// - `bool` - `true` when the client validator matches (`304 Not Modified`).
#[inline]
pub fn if_none_match_matches(header: &str, etag: &str) -> bool {
    let trimmed: &str = header.trim();
    if trimmed == ETAG_WILDCARD || trimmed == etag {
        return true;
    }
    trimmed.split(',').any(|token: &str| {
        let candidate: &str = token.trim();
        let normalized: &str = candidate
            .strip_prefix(WEAK_ETAG_PREFIX)
            .unwrap_or(candidate);
        normalized == etag
    })
}

/// Reports whether `byte` is HTTP optional whitespace (ASCII space or horizontal tab).
///
/// # Arguments
///
/// - `u8` - Candidate byte.
///
/// # Returns
///
/// - `bool` - `true` for `' '` or `'\t'`.
#[inline(always)]
pub(crate) fn is_range_ows(byte: u8) -> bool {
    byte == BYTE_SPACE || byte == BYTE_TAB
}

/// Parses a single RFC 9110 byte `Range` header (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
///
/// # Arguments
///
/// - `&str` - Raw `Range` header value.
/// - `usize` - Total resource length in bytes.
///
/// # Returns
///
/// - `Option<(usize, usize)>` - Inclusive `(start, end)` byte offsets, or `None` when unsatisfiable/invalid.
#[inline]
pub fn parse_byte_range(header: &str, total_len: usize) -> Option<(usize, usize)> {
    if total_len == 0 {
        return None;
    }
    let raw: &[u8] = header.as_bytes();
    let mut pos: usize = 0;
    let mut end_pos: usize = raw.len();
    while pos < end_pos && is_range_ows(raw[pos]) {
        pos += 1;
    }
    while end_pos > pos && is_range_ows(raw[end_pos - 1]) {
        end_pos -= 1;
    }
    let bytes: &[u8] = &raw[pos..end_pos];
    if bytes.len() <= RANGE_BYTES_PREFIX_BYTES.len()
        || bytes[..RANGE_BYTES_PREFIX_BYTES.len()] != *RANGE_BYTES_PREFIX_BYTES
    {
        return None;
    }
    let mut i: usize = RANGE_BYTES_PREFIX_BYTES.len();
    let len: usize = bytes.len();
    while is_range_ows(bytes[i]) {
        i += 1;
    }
    let start_begin: usize = i;
    let mut start: usize = 0;
    while i < len {
        let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
        if d < 10 {
            start = start.checked_mul(10)?.checked_add(usize::from(d))?;
            i += 1;
        } else {
            break;
        }
    }
    let has_start: bool = i > start_begin;
    while i < len && is_range_ows(bytes[i]) {
        i += 1;
    }
    if i >= len || bytes[i] != BYTE_DASH {
        return None;
    }
    i += 1;
    while i < len && is_range_ows(bytes[i]) {
        i += 1;
    }
    let end_begin: usize = i;
    let mut end_val: usize = 0;
    while i < len {
        let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
        if d < 10 {
            end_val = end_val.checked_mul(10)?.checked_add(usize::from(d))?;
            i += 1;
        } else {
            return None;
        }
    }
    let has_end: bool = i > end_begin;
    if !has_start {
        if !has_end || end_val == 0 {
            return None;
        }
        let s: usize = total_len.saturating_sub(end_val);
        return Some((s, total_len - 1));
    }
    if start >= total_len {
        return None;
    }
    let end: usize = if has_end {
        end_val.min(total_len - 1)
    } else {
        total_len - 1
    };
    if start > end {
        return None;
    }
    Some((start, end))
}

/// Resolves common web file extensions directly without allocating or touching [`FileExtension::parse`].
///
/// # Arguments
///
/// - `&[u8]` - Raw extension bytes (case-insensitive ASCII).
///
/// # Returns
///
/// - `Option<&'static str>` - Matching canonical MIME type when present in the fast table.
#[inline(always)]
pub(crate) fn fast_web_mime(bytes: &[u8]) -> Option<&'static str> {
    match bytes.len() {
        2 => {
            if (bytes[0] | 0x20) == EXT_JS[0] && (bytes[1] | 0x20) == EXT_JS[1] {
                return Some(APPLICATION_JAVASCRIPT);
            }
            None
        }
        3 => {
            let b0: u8 = bytes[0] | 0x20;
            let b1: u8 = bytes[1] | 0x20;
            let b2: u8 = bytes[2] | 0x20;
            let lower: [u8; 3] = [b0, b1, b2];
            match lower {
                EXT_CSS => Some(TEXT_CSS),
                EXT_PNG => Some(IMAGE_PNG),
                EXT_JPG => Some(IMAGE_JPEG),
                EXT_SVG => Some(IMAGE_SVG_XML),
                EXT_GIF => Some(IMAGE_GIF),
                EXT_ICO => Some(IMAGE_X_ICON),
                EXT_HTM => Some(TEXT_HTML),
                EXT_TXT => Some(TEXT_PLAIN),
                EXT_XML => Some(APPLICATION_XML),
                EXT_PDF => Some(APPLICATION_PDF),
                EXT_TTF => Some(FONT_TTF),
                EXT_OTF => Some(FONT_OTF),
                EXT_MP4 if bytes[2] == EXT_MP4[2] => Some(VIDEO_MP4),
                EXT_MP3 if bytes[2] == EXT_MP3[2] => Some(AUDIO_MPEG),
                _ => None,
            }
        }
        4 => {
            let word: u32 =
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0x2020_2020;
            match word {
                EXT_HTML_U32 => Some(TEXT_HTML),
                EXT_JSON_U32 => Some(APPLICATION_JSON),
                EXT_WASM_U32 => Some(APPLICATION_WASM),
                EXT_WEBP_U32 => Some(IMAGE_WEBP),
                EXT_JPEG_U32 => Some(IMAGE_JPEG),
                EXT_WOFF_U32 => Some(FONT_WOFF),
                EXT_WEBM_U32 => Some(VIDEO_WEBM),
                _ => None,
            }
        }
        5 => {
            let word: u32 =
                u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) | 0x2020_2020;
            if word == EXT_WOFF_U32 && bytes[4] == EXT_WOFF2[4] {
                return Some(FONT_WOFF2);
            }
            None
        }
        _ => None,
    }
}

/// Computes the 64-way cache shard index for a normalized URL key with zero allocations.
///
/// # Arguments
///
/// - `&str` - Normalized relative URL path.
///
/// # Returns
///
/// - `usize` - Shard index in `0..STATIC_CACHE_SHARDS`.
#[inline(always)]
pub(crate) fn static_cache_shard_index(key: &str) -> usize {
    let mut hasher: FxHasher = FxHasher::default();
    hasher.write(key.as_bytes());
    let h: u64 = hasher.finish();
    (((h >> 32) ^ h) as usize) & (STATIC_CACHE_SHARDS - 1)
}

/// Converts an ASCII hex digit byte into its 4-bit value via 256-entry LUT.
///
/// # Arguments
///
/// - `u8` - ASCII byte.
///
/// # Returns
///
/// - `Option<u8>` - 4-bit value `0..=15`, or `None` when not hex.
#[inline(always)]
pub(crate) fn hex_nibble(byte: u8) -> Option<u8> {
    let val: u8 = HEX_DECODE_LUT[byte as usize];
    if val < 16 { Some(val) } else { None }
}

/// Percent-decodes a URL path segment while rejecting NUL bytes (`%00`) and backslashes.
///
/// # Arguments
///
/// - `&str` - Raw URL path slice.
///
/// # Returns
///
/// - `Option<String>` - Decoded UTF-8 relative path, or `None` if malformed or contains NUL/backslash.
pub(crate) fn percent_decode_path(raw: &str) -> Option<String> {
    let bytes: &[u8] = raw.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i: usize = 0;
    while i < bytes.len() {
        let b: u8 = bytes[i];
        if b == 0 || b == BYTE_BACKSLASH {
            return None;
        }
        if b == BYTE_PERCENT {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi: u8 = hex_nibble(bytes[i + 1])?;
            let lo: u8 = hex_nibble(bytes[i + 2])?;
            let decoded: u8 = (hi << 4) | lo;
            if decoded == 0 || decoded == BYTE_BACKSLASH {
                return None;
            }
            out.push(decoded);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Validates every slash-separated segment of a decoded relative path and detects `.` or `//` components.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed relative URL path bytes without leading slashes.
/// - `bool` - Whether hidden dotfiles/dotdirs are permitted.
///
/// # Returns
///
/// - `Option<bool>` - `Some(has_special)` when safe, or `None` on traversal/disallowed dotfile.
#[inline]
pub(crate) fn scan_decoded_segments(bytes: &[u8], allow_dotfiles: bool) -> Option<bool> {
    if bytes.is_empty() {
        return Some(false);
    }
    let mut has_special: bool = false;
    let mut seg_start: usize = 0;
    let len: usize = bytes.len();
    for i in 0..=len {
        if i < len && bytes[i] != BYTE_SLASH {
            continue;
        }
        let seg: &[u8] = &bytes[seg_start..i];
        if seg.is_empty() {
            if i < len {
                has_special = true;
            }
        } else if seg.len() == 1 && seg[0] == BYTE_DOT {
            has_special = true;
        } else if (seg.len() == 2 && seg[0] == BYTE_DOT && seg[1] == BYTE_DOT)
            || (!allow_dotfiles && seg[0] == BYTE_DOT)
        {
            return None;
        }
        seg_start = i + 1;
    }
    Some(has_special)
}

/// Validates and percent-decodes `relative_url` in a single scan pass, returning `(path, has_special)`.
///
/// # Arguments
///
/// - `&'a str` - Raw relative URL path after stripping mount prefix.
/// - `bool` - Whether dotfiles are allowed.
///
/// # Returns
///
/// - `Option<(Cow<'a, str>, bool)>` - Safe normalized relative path plus flag indicating `.`/`//` segments.
#[inline]
pub(crate) fn validate_and_decode_relative_with_special<'a>(
    relative_url: &'a str,
    allow_dotfiles: bool,
) -> Option<(Cow<'a, str>, bool)> {
    let bytes: &[u8] = relative_url.as_bytes();
    let mut start: usize = 0;
    while start < bytes.len() && bytes[start] == BYTE_SLASH {
        start += 1;
    }
    let trimmed_bytes: &[u8] = &bytes[start..];
    let len: usize = trimmed_bytes.len();
    if len == 0 {
        return Some((Cow::Borrowed(&relative_url[start..]), false));
    }
    let mut has_special: bool = false;
    let mut seg_start: usize = 0;
    for i in 0..=len {
        if i < len {
            let b: u8 = trimmed_bytes[i];
            if b == 0 || b == BYTE_BACKSLASH {
                return None;
            }
            if b == BYTE_PERCENT {
                let decoded: String = percent_decode_path(relative_url)?;
                let trimmed: &str = decoded.trim_start_matches('/');
                let special: bool = scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                return Some((Cow::Owned(trimmed.to_owned()), special));
            }
            if b != BYTE_SLASH {
                continue;
            }
        }
        let seg: &[u8] = &trimmed_bytes[seg_start..i];
        if seg.is_empty() {
            if i < len {
                has_special = true;
            }
        } else if seg.len() == 1 && seg[0] == BYTE_DOT {
            has_special = true;
        } else if (seg.len() == 2 && seg[0] == BYTE_DOT && seg[1] == BYTE_DOT)
            || (!allow_dotfiles && seg[0] == BYTE_DOT)
        {
            return None;
        }
        seg_start = i + 1;
    }
    Some((Cow::Borrowed(&relative_url[start..]), has_special))
}

/// Validates and percent-decodes `relative_url` without allocating when no `%` escape is present.
///
/// # Arguments
///
/// - `&'a str` - Raw relative URL path after stripping mount prefix.
/// - `bool` - Whether dotfiles are allowed.
///
/// # Returns
///
/// - `Option<Cow<'a, str>>` - Safe normalized relative path without leading slashes, or `None` on traversal/invalid bytes.
#[inline]
pub(crate) fn validate_and_decode_relative<'a>(
    relative_url: &'a str,
    allow_dotfiles: bool,
) -> Option<Cow<'a, str>> {
    validate_and_decode_relative_with_special(relative_url, allow_dotfiles)
        .map(|(cow, _): (Cow<'a, str>, bool)| cow)
}

/// Appends lowercase hexadecimal digits for `value` into `buf` at `pos` and returns the new offset.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format in lowercase hex.
/// - `&mut [u8]` - Destination byte slice.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline]
pub(crate) fn write_hex_u64_compact(mut value: u64, buf: &mut [u8], pos: usize) -> usize {
    if value == 0 {
        buf[pos] = BYTE_ZERO;
        return pos + 1;
    }
    let mut tmp: [u8; 16] = [0u8; 16];
    let mut idx: usize = 16;
    while value > 0 {
        idx -= 1;
        tmp[idx] = HEX_DIGITS[(value & 0x0F) as usize];
        value >>= 4;
    }
    let slice: &[u8] = &tmp[idx..];
    buf[pos..pos + slice.len()].copy_from_slice(slice);
    pos + slice.len()
}

/// Computes a deterministic strong `ETag` from file byte length and modification timestamp.
///
/// # Arguments
///
/// - `u64` - File size in bytes.
/// - `u64` - Modification timestamp in milliseconds since Unix epoch.
///
/// # Returns
///
/// - `String` - Quoted strong ETag (for example `"\"400-18f123ab\""`).
#[inline]
pub(crate) fn compute_file_etag(size: u64, modified_ms: u64) -> String {
    let mut buf: [u8; ETAG_STACK_CAP] = [0u8; ETAG_STACK_CAP];
    buf[0] = BYTE_QUOTE;
    let mut pos: usize = write_hex_u64_compact(size, &mut buf, 1);
    buf[pos] = BYTE_DASH;
    pos = write_hex_u64_compact(modified_ms, &mut buf, pos + 1);
    buf[pos] = BYTE_QUOTE;
    pos += 1;
    from_utf8(&buf[..pos]).unwrap_or_default().to_owned()
}

/// Extracts modification time in milliseconds since Unix epoch from filesystem [`Metadata`].
///
/// # Arguments
///
/// - `&Metadata` - File metadata.
///
/// # Returns
///
/// - `u64` - Modification timestamp in milliseconds, or `0` if unavailable.
#[inline]
pub(crate) fn metadata_modified_ms(meta: &Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|ts: SystemTime| ts.duration_since(UNIX_EPOCH).ok())
        .map(|dur: Duration| dur.as_millis() as u64)
        .unwrap_or(0)
}

/// Appends decimal digits for `value` into `buf` at `pos` using a 2-digit lookup table.
///
/// # Arguments
///
/// - `usize` - Unsigned integer to format.
/// - `&mut [u8]` - Destination byte slice.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline]
pub(crate) fn write_usize_decimal(mut value: usize, buf: &mut [u8], pos: usize) -> usize {
    if value < 10 {
        buf[pos] = BYTE_ZERO + value as u8;
        return pos + 1;
    }
    let mut digits: [u8; 20] = [0u8; 20];
    let mut idx: usize = 20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        idx -= 2;
        digits[idx] = DEC_DIGITS_LUT[pair];
        digits[idx + 1] = DEC_DIGITS_LUT[pair + 1];
    }
    if value >= 10 {
        let pair: usize = value * 2;
        idx -= 2;
        digits[idx] = DEC_DIGITS_LUT[pair];
        digits[idx + 1] = DEC_DIGITS_LUT[pair + 1];
    } else {
        idx -= 1;
        digits[idx] = BYTE_ZERO + value as u8;
    }
    let slice: &[u8] = &digits[idx..];
    buf[pos..pos + slice.len()].copy_from_slice(slice);
    pos + slice.len()
}

/// Formats `bytes <start>-<end>/<total>` into a stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Inclusive range start offset.
/// - `usize` - Inclusive range end offset.
/// - `usize` - Total entity length in bytes.
/// - `&mut [u8; CONTENT_RANGE_STACK_CAP]` - Stack destination buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted `Content-Range` value.
#[inline]
pub(crate) fn format_content_range_stack(
    start: usize,
    end: usize,
    total: usize,
    buf: &mut [u8; CONTENT_RANGE_STACK_CAP],
) -> &str {
    let prefix: &[u8] = CONTENT_RANGE_BYTES_PREFIX.as_bytes();
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut pos: usize = write_usize_decimal(start, buf, prefix.len());
    buf[pos] = BYTE_DASH;
    pos = write_usize_decimal(end, buf, pos + 1);
    buf[pos] = BYTE_SLASH;
    pos = write_usize_decimal(total, buf, pos + 1);
    from_utf8(&buf[..pos]).unwrap_or_default()
}

/// Formats `bytes */<total>` into a stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Total entity length in bytes.
/// - `&mut [u8; CONTENT_RANGE_STACK_CAP]` - Stack destination buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted unsatisfiable `Content-Range` value.
#[inline]
pub(crate) fn format_unsatisfiable_range_stack(
    total: usize,
    buf: &mut [u8; CONTENT_RANGE_STACK_CAP],
) -> &str {
    let prefix: &[u8] = CONTENT_RANGE_UNSAT_PREFIX.as_bytes();
    buf[..prefix.len()].copy_from_slice(prefix);
    let pos: usize = write_usize_decimal(total, buf, prefix.len());
    from_utf8(&buf[..pos]).unwrap_or_default()
}

/// Parses `Accept-Encoding` into a two-bit sidecar acceptance mask (`ENCODING_MASK_BR | ENCODING_MASK_GZIP`) in one pass.
///
/// # Arguments
///
/// - `&str` - Incoming `Accept-Encoding` header value.
///
/// # Returns
///
/// - `u8` - Bitmask of accepted precompressed sidecar encodings.
#[inline]
pub(crate) fn accept_encoding_mask(accept_encoding: &str) -> u8 {
    let mut mask: u8 = 0;
    for part in accept_encoding.split(',') {
        let trimmed_part: &str = part.trim();
        if !trimmed_part.as_bytes().contains(&BYTE_SEMICOLON) {
            if trimmed_part.eq_ignore_ascii_case(ENCODING_BR) {
                mask |= ENCODING_MASK_BR;
            } else if trimmed_part.eq_ignore_ascii_case(ENCODING_GZIP) {
                mask |= ENCODING_MASK_GZIP;
            }
            if mask == (ENCODING_MASK_BR | ENCODING_MASK_GZIP) {
                break;
            }
            continue;
        }
        let mut segments: Split<'_, char> = trimmed_part.split(';');
        let coding: &str = segments.next().unwrap_or_default().trim();
        let bit: u8 = if coding.eq_ignore_ascii_case(ENCODING_BR) {
            ENCODING_MASK_BR
        } else if coding.eq_ignore_ascii_case(ENCODING_GZIP) {
            ENCODING_MASK_GZIP
        } else {
            continue;
        };
        let mut rejected: bool = false;
        for param in segments {
            let trimmed: &str = param.trim();
            if let Some(qval) = trimmed
                .strip_prefix(QUALITY_PREFIX_LOWER)
                .or_else(|| trimmed.strip_prefix(QUALITY_PREFIX_UPPER))
                && qval.trim().parse::<f32>().ok() == Some(0.0)
            {
                rejected = true;
            }
        }
        if !rejected {
            mask |= bit;
        }
    }
    mask
}

/// Borrows the last value of lowercase request header `name` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercase header key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .get_headers()
        .get(name)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Joins an already-validated normalized relative URL path onto `root_dir` without re-decoding.
///
/// # Arguments
///
/// - `&Path` - Canonicalized root directory.
/// - `&str` - Already-validated normalized relative URL path.
/// - `bool` - Whether `.` or `//` segments were detected during validation.
/// - `bool` - Whether dotfiles are permitted.
///
/// # Returns
///
/// - `Option<PathBuf>` - Validated filesystem path inside `root_dir`.
#[inline]
pub(crate) fn join_validated_safe_path(
    root_dir: &Path,
    safe_rel: &str,
    has_special: bool,
    allow_dotfiles: bool,
) -> Option<PathBuf> {
    let mut candidate: PathBuf =
        PathBuf::with_capacity(root_dir.as_os_str().len() + safe_rel.len() + 1);
    candidate.push(root_dir);
    if safe_rel.is_empty() {
        return Some(candidate);
    }
    if !has_special {
        candidate.push(safe_rel);
        return Some(candidate);
    }
    for component in Path::new(safe_rel).components() {
        match component {
            Component::Normal(seg) => {
                let seg_str: &str = seg.to_str()?;
                if !allow_dotfiles && seg_str.as_bytes()[0] == BYTE_DOT {
                    return None;
                }
                candidate.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(candidate)
}

/// Opens `disk_path` once, reads its open-descriptor metadata (`fstat`), and loads its bytes synchronously.
///
/// # Arguments
///
/// - `&Path` - Canonical file path verified inside `canonical_root`.
/// - `&'static str` - Resolved MIME content type.
/// - `Option<&'static str>` - Optional sidecar `Content-Encoding`.
///
/// # Returns
///
/// - `Option<Arc<CachedFile>>` - Loaded immutable file payload, or `None` on I/O error or non-file.
pub(crate) fn read_disk_file_sync(
    disk_path: &Path,
    content_type: &'static str,
    content_encoding: Option<&'static str>,
) -> Option<Arc<CachedFile>> {
    let mut file: File = File::open(disk_path).ok()?;
    let meta: Metadata = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified_ms: u64 = metadata_modified_ms(&meta);
    let len_hint: usize = usize::try_from(meta.len()).unwrap_or(0);
    let mut raw_bytes: Vec<u8> = Vec::with_capacity(len_hint);
    file.read_to_end(&mut raw_bytes).ok()?;
    let etag: String = compute_file_etag(raw_bytes.len() as u64, modified_ms);
    Some(Arc::new(CachedFile {
        bytes: Arc::from(raw_bytes),
        etag,
        content_type,
        content_encoding,
        wire_ok: OnceLock::new(),
        wire_head: OnceLock::new(),
        wire_304: OnceLock::new(),
    }))
}

/// Probes and loads a `.br` or `.gz` sidecar synchronously inside one blocking worker call.
///
/// # Arguments
///
/// - `&Path` - Canonicalized root directory for symlink containment verification.
/// - `&Path` - Canonical uncompressed file path.
/// - `&str` - Sidecar extension (`".br"` or `".gz"`).
/// - `&'static str` - Base MIME content type.
/// - `&'static str` - Corresponding `Content-Encoding` token.
///
/// # Returns
///
/// - `Option<Arc<CachedFile>>` - Loaded sidecar representation if present and safe.
pub(crate) fn load_sidecar_sync(
    canonical_root: &Path,
    canonical_base: &Path,
    ext: &str,
    mime: &'static str,
    encoding: &'static str,
) -> Option<Arc<CachedFile>> {
    let mut sidecar_os: OsString = canonical_base.as_os_str().to_os_string();
    sidecar_os.push(ext);
    let sidecar_path: PathBuf = PathBuf::from(sidecar_os);
    let canon_sidecar: PathBuf = canonicalize(&sidecar_path).ok()?;
    if !canon_sidecar.starts_with(canonical_root) {
        return None;
    }
    read_disk_file_sync(&canon_sidecar, mime, Some(encoding))
}

/// Resolves metadata, canonical path, file payload, and sidecars inside a single blocking worker call.
///
/// # Arguments
///
/// - `&Path` - Canonicalized root directory.
/// - `&Path` - Candidate filesystem path inside `canonical_root`.
/// - `&str` - Directory index filename.
/// - `Option<&str>` - Optional SPA fallback path relative to `canonical_root`.
/// - `bool` - Whether `.br`/`.gz` precompressed sidecars are enabled.
/// - `bool` - Whether all sidecar variants should be loaded for hot caching.
/// - `u8` - Client `Accept-Encoding` sidecar bitmask (used when uncached).
///
/// # Returns
///
/// - `Option<CachedRouteEntry>` - Loaded route entry, or `None` when not found or disallowed.
pub(crate) fn load_route_entry_sync(
    canonical_root: &Path,
    candidate: &Path,
    index_file: &str,
    spa_fallback: Option<&str>,
    serve_precompressed: bool,
    cache_all_variants: bool,
    enc_mask: u8,
) -> Option<CachedRouteEntry> {
    let resolved_base: PathBuf = match metadata(candidate) {
        Ok(meta) if meta.is_dir() => candidate.join(index_file),
        Ok(meta) if meta.is_file() => candidate.to_path_buf(),
        _ => canonical_root.join(spa_fallback?),
    };
    let canonical_base: PathBuf = canonicalize(&resolved_base).ok()?;
    if !canonical_base.starts_with(canonical_root) {
        return None;
    }
    let mime: &'static str = mime_for_path(&canonical_base);
    if !cache_all_variants {
        if serve_precompressed
            && (enc_mask & ENCODING_MASK_BR) != 0
            && let Some(br_file) = load_sidecar_sync(
                canonical_root,
                &canonical_base,
                SIDECAR_BR_EXT,
                mime,
                ENCODING_BR,
            )
        {
            return Some(CachedRouteEntry {
                raw: br_file,
                br: None,
                gz: None,
            });
        }
        if serve_precompressed
            && (enc_mask & ENCODING_MASK_GZIP) != 0
            && let Some(gz_file) = load_sidecar_sync(
                canonical_root,
                &canonical_base,
                SIDECAR_GZ_EXT,
                mime,
                ENCODING_GZIP,
            )
        {
            return Some(CachedRouteEntry {
                raw: gz_file,
                br: None,
                gz: None,
            });
        }
        let raw_file: Arc<CachedFile> = read_disk_file_sync(&canonical_base, mime, None)?;
        return Some(CachedRouteEntry {
            raw: raw_file,
            br: None,
            gz: None,
        });
    }
    let raw_file: Arc<CachedFile> = read_disk_file_sync(&canonical_base, mime, None)?;
    let br_file: Option<Arc<CachedFile>> = if serve_precompressed {
        load_sidecar_sync(
            canonical_root,
            &canonical_base,
            SIDECAR_BR_EXT,
            mime,
            ENCODING_BR,
        )
    } else {
        None
    };
    let gz_file: Option<Arc<CachedFile>> = if serve_precompressed {
        load_sidecar_sync(
            canonical_root,
            &canonical_base,
            SIDECAR_GZ_EXT,
            mime,
            ENCODING_GZIP,
        )
    } else {
        None
    };
    Some(CachedRouteEntry {
        raw: raw_file,
        br: br_file,
        gz: gz_file,
    })
}

/// Reports whether `headers` contains any static-file framing or validator header that must not be duplicated.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Pre-existing response headers seeded by earlier middleware.
///
/// # Returns
///
/// - `bool` - `true` when splicing into prebuilt static wire bytes would duplicate a header.
#[inline]
pub(crate) fn has_conflicting_static_headers(headers: &ResponseHeaders) -> bool {
    headers.keys().any(|key: &String| {
        key.eq_ignore_ascii_case(CONTENT_TYPE)
            || key.eq_ignore_ascii_case(ETAG)
            || key.eq_ignore_ascii_case(ACCEPT_RANGES)
            || key.eq_ignore_ascii_case(CACHE_CONTROL)
            || key.eq_ignore_ascii_case(CONTENT_ENCODING)
            || key.eq_ignore_ascii_case(VARY)
            || key.eq_ignore_ascii_case(CONTENT_LENGTH_LOWER)
    })
}

/// Splices non-conflicting earlier-middleware response headers directly into a prebuilt HTTP/1.1 wire buffer.
///
/// # Arguments
///
/// - `&[u8]` - Prebuilt static HTTP/1.1 wire response.
/// - `&[u8]` - Expected HTTP/1.1 status line prefix (`HTTP/1.1 200 OK\r\n` or `304`).
/// - `&ResponseHeaders` - Non-empty earlier-middleware headers to preserve.
///
/// # Returns
///
/// - `Option<Vec<u8>>` - Combined wire buffer ready for one stream write, or `None` to use fallback.
#[inline]
pub(crate) fn splice_extra_headers_into_wire(
    wire: &[u8],
    status_line: &[u8],
    extra_headers: &ResponseHeaders,
) -> Option<Vec<u8>> {
    if !wire.starts_with(status_line) || has_conflicting_static_headers(extra_headers) {
        return None;
    }
    let mut extra_bytes: usize = 0;
    for (name, values) in extra_headers.iter() {
        for value in values.iter() {
            extra_bytes +=
                name.len() + STATIC_WIRE_COLON_SPACE.len() + value.len() + STATIC_WIRE_CRLF.len();
        }
    }
    let mut out: Vec<u8> = Vec::with_capacity(wire.len() + extra_bytes);
    out.extend_from_slice(status_line);
    for (name, values) in extra_headers.iter() {
        for value in values.iter() {
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(STATIC_WIRE_COLON_SPACE);
            out.extend_from_slice(value.as_bytes());
            out.extend_from_slice(STATIC_WIRE_CRLF);
        }
    }
    out.extend_from_slice(&wire[status_line.len()..]);
    Some(out)
}
