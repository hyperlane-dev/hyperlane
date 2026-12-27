use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index in `0..TELEMETRY_STRIPES`.
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Finds the first occurrence of `needle` inside `bytes` using 16-byte NEON/SSE2 SIMD or 8-byte SWAR.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice to scan.
/// - `u8` - Target ASCII byte to locate.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first matching byte, or `None`.
#[inline]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                idx += 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let repeat: u64 = u64::from_ne_bytes([needle; 8]);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]) ^ repeat;
            let mask: u64 = word.wrapping_sub(SWAR_LO_ONES) & !word & SWAR_HI_BITS;
            if mask != 0 {
                return Some(idx + ((mask.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Checks whether `bytes` contains any ASCII control byte (`< 0x20` or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate path or rule-name bytes.
///
/// # Returns
///
/// - `bool` - `true` when any control byte is present.
#[inline]
pub(crate) fn has_ctl_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let bad: uint8x16_t = vorrq_u8(vcltq_u8(chunk, vspace), vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
            }
            return false;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vlow_max: __m128i = _mm_set1_epi8((BYTE_SPACE - 1) as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let is_del: __m128i = _mm_cmpeq_epi8(chunk, vdel);
                if _mm_movemask_epi8(_mm_or_si128(lt_sp, is_del)) != 0 {
                    return true;
                }
            }
            return false;
        }
    }
    let _: usize = len;
    bytes.iter().any(|&b: &u8| b < BYTE_SPACE || b == BYTE_DEL)
}

/// Reports whether `bytes` contains non-text binary control bytes (`< 0x20` excluding `\t`/`\n`/`\r`, or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Inspected payload prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when any binary control byte is found.
#[inline]
pub(crate) fn has_binary_control_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vspace: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
            let vtab: uint8x16_t = vdupq_n_u8(BYTE_TAB);
            let vlf: uint8x16_t = vdupq_n_u8(BYTE_LF);
            let vcr: uint8x16_t = vdupq_n_u8(BYTE_CR);
            let vdel: uint8x16_t = vdupq_n_u8(BYTE_DEL);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let ws_ok: uint8x16_t = vorrq_u8(
                    vceqq_u8(chunk, vtab),
                    vorrq_u8(vceqq_u8(chunk, vlf), vceqq_u8(chunk, vcr)),
                );
                let bad_low: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), ws_ok);
                let bad: uint8x16_t = vorrq_u8(bad_low, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(len - 16));
                let ws_ok: uint8x16_t = vorrq_u8(
                    vceqq_u8(chunk, vtab),
                    vorrq_u8(vceqq_u8(chunk, vlf), vceqq_u8(chunk, vcr)),
                );
                let bad_low: uint8x16_t = vbicq_u8(vcltq_u8(chunk, vspace), ws_ok);
                let bad: uint8x16_t = vorrq_u8(bad_low, vceqq_u8(chunk, vdel));
                if vmaxvq_u8(bad) != 0 {
                    return true;
                }
            }
            return false;
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        unsafe {
            let vlow_max: __m128i = _mm_set1_epi8((BYTE_SPACE - 1) as i8);
            let vzero: __m128i = _mm_setzero_si128();
            let vtab: __m128i = _mm_set1_epi8(BYTE_TAB as i8);
            let vlf: __m128i = _mm_set1_epi8(BYTE_LF as i8);
            let vcr: __m128i = _mm_set1_epi8(BYTE_CR as i8);
            let vdel: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
            let mut idx: usize = 0;
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let ws_ok: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, vtab),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vlf), _mm_cmpeq_epi8(chunk, vcr)),
                );
                let bad_low: __m128i = _mm_andnot_si128(ws_ok, lt_sp);
                let bad: __m128i = _mm_or_si128(bad_low, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
                idx += 16;
            }
            if idx < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(len - 16).cast::<__m128i>());
                let lt_sp: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(chunk, vlow_max), vzero);
                let ws_ok: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, vtab),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, vlf), _mm_cmpeq_epi8(chunk, vcr)),
                );
                let bad_low: __m128i = _mm_andnot_si128(ws_ok, lt_sp);
                let bad: __m128i = _mm_or_si128(bad_low, _mm_cmpeq_epi8(chunk, vdel));
                if _mm_movemask_epi8(bad) != 0 {
                    return true;
                }
            }
            return false;
        }
    }
    let _: usize = len;
    bytes.iter().any(|&b: &u8| {
        (b < BYTE_SPACE && b != BYTE_TAB && b != BYTE_LF && b != BYTE_CR) || b == BYTE_DEL
    })
}

/// Validates and normalizes a `/`-anchored path pattern, stripping trailing slashes (preserving `"/"`).
///
/// # Arguments
///
/// - `&str` - Raw configured path or prefix string.
///
/// # Returns
///
/// - `MimeSniffGuardResult<Box<str>>` - Normalized path or [`MimeSniffGuardError::InvalidPath`].
pub(crate) fn normalize_path_pattern(raw: &str) -> MimeSniffGuardResult<Box<str>> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes[0] != BYTE_SLASH
        || has_ctl_bytes(bytes)
        || find_byte_simd(bytes, BYTE_SPACE).is_some()
    {
        return Err(MimeSniffGuardError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.into())
    } else {
        Ok(trimmed.into())
    }
}

/// Normalizes an incoming request path into a borrowed slice without allocating.
///
/// # Arguments
///
/// - `&str` - Raw incoming HTTP request path.
///
/// # Returns
///
/// - `&str` - Borrowed normalized path without trailing slashes (preserving `"/"`).
#[inline]
pub(crate) fn normalize_runtime_path(raw: &str) -> &str {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.len() <= 1 || bytes[bytes.len() - 1] != BYTE_SLASH {
        return raw;
    }
    let trimmed: &str = raw.trim_end_matches(BYTE_SLASH as char);
    if trimmed.is_empty() {
        ROOT_PATH
    } else {
        trimmed
    }
}

/// Builds 256-bit first-segment-byte prefilter metadata for a collection of normalized paths.
///
/// # Arguments
///
/// - `I` - Iterator yielding normalized path byte slices.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(256-bit mask, min_non_root_len, has_root)`.
pub(crate) fn build_prefix_filter_meta<'a, I>(paths: I) -> PrefixFilterMeta
where
    I: IntoIterator<Item = &'a [u8]>,
{
    let mut mask: [u64; 4] = [0u64; 4];
    let mut min_len: usize = usize::MAX;
    let mut has_root: bool = false;
    for path in paths {
        if path.len() < 2 {
            has_root = true;
        } else {
            if path.len() < min_len {
                min_len = path.len();
            }
            let b1: usize = usize::from(path[1]);
            mask[b1 >> 6] |= 1u64 << (b1 & 63);
        }
    }
    (mask, min_len, has_root)
}

/// Evaluates whether `path_bytes` passes a 256-bit first-segment-byte prefilter.
///
/// # Arguments
///
/// - `&[u8]` - Normalized incoming request path bytes.
/// - `&[u64; 4]` - 256-bit first-segment-byte bitmask.
/// - `usize` - Minimum length across non-root entries (`usize::MAX` when none).
/// - `bool` - Whether the entry set contains root `"/"`.
///
/// # Returns
///
/// - `bool` - `true` if a match is possible; `false` guarantees no match.
#[inline]
pub(crate) fn may_match_prefix_filter(
    path_bytes: &[u8],
    mask: &[u64; 4],
    min_len: usize,
    has_root: bool,
) -> bool {
    if has_root {
        return true;
    }
    if path_bytes.len() < min_len {
        return false;
    }
    let b1: usize = usize::from(path_bytes[1]);
    (mask[b1 >> 6] & (1u64 << (b1 & 63))) != 0
}

/// Reports whether normalized `path_bytes` matches normalized `prefix_bytes` on a `/` segment boundary.
///
/// # Arguments
///
/// - `&[u8]` - Normalized incoming request path bytes.
/// - `&[u8]` - Normalized configured prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn path_matches_prefix_segment(path_bytes: &[u8], prefix_bytes: &[u8]) -> bool {
    if prefix_bytes.len() == 1 {
        return true;
    }
    let plen: usize = prefix_bytes.len();
    if path_bytes.len() < plen || path_bytes[..plen] != *prefix_bytes {
        return false;
    }
    path_bytes.len() == plen || path_bytes[plen] == BYTE_SLASH
}

/// Extracts the trimmed `type/subtype` media-type portion of a `Content-Type` header before any `;`.
///
/// # Arguments
///
/// - `&'a str` - Raw `Content-Type` header value.
///
/// # Returns
///
/// - `&'a str` - Trimmed media-type token slice.
#[inline]
pub(crate) fn extract_media_type_slice<'a>(raw: &'a str) -> &'a str {
    let bytes: &[u8] = raw.as_bytes();
    let base: &'a str = match find_byte_simd(bytes, BYTE_SEMICOLON) {
        Some(pos) => &raw[..pos],
        None => raw,
    };
    base.trim()
}

/// Checks whether `haystack` starts with lowercase ASCII pattern `needle_lower` case-insensitively.
///
/// # Arguments
///
/// - `&[u8]` - Candidate input bytes.
/// - `&[u8]` - Lowercase ASCII prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline]
pub(crate) fn starts_with_ascii_ci(haystack: &[u8], needle_lower: &[u8]) -> bool {
    let nlen: usize = needle_lower.len();
    if haystack.len() < nlen {
        return false;
    }
    haystack[..nlen].eq_ignore_ascii_case(needle_lower)
}

/// Strips an optional UTF-8 BOM and leading ASCII whitespace from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw payload prefix bytes.
///
/// # Returns
///
/// - `&[u8]` - Trimmed prefix bytes.
#[inline]
pub(crate) fn strip_bom_and_ws(mut bytes: &[u8]) -> &[u8] {
    if let Some(rest) = bytes.strip_prefix(UTF8_BOM) {
        bytes = rest;
    }
    while let Some(&first) = bytes.first() {
        if first == BYTE_SPACE || first == BYTE_TAB || first == BYTE_LF || first == BYTE_CR {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    bytes
}

/// Scans `bytes` using 16-byte SIMD/SWAR `'<'` search to detect embedded HTML/script/SVG polyglot tags.
///
/// # Arguments
///
/// - `&[u8]` - Bounded payload prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when any active HTML/script/SVG tag prefix appears inside `bytes`.
#[inline]
pub(crate) fn contains_embedded_polyglot_tag(bytes: &[u8]) -> bool {
    let mut offset: usize = 0;
    let len: usize = bytes.len();
    while offset < len {
        let Some(rel) = find_byte_simd(&bytes[offset..], BYTE_LT) else {
            return false;
        };
        let pos: usize = offset + rel;
        let tail: &[u8] = &bytes[pos..];
        for &tag in POLYGLOT_TAG_PREFIXES {
            if starts_with_ascii_ci(tail, tag) {
                return true;
            }
        }
        offset = pos + 1;
    }
    false
}

/// Checks whether a PE/DOS `MZ` prefix looks like an authentic Windows PE executable header.
///
/// # Arguments
///
/// - `&[u8]` - Bounded payload prefix bytes starting with `b"MZ"`.
///
/// # Returns
///
/// - `bool` - `true` for standard DOS stub (`MZ\x90\x00`) or valid `e_lfanew` pointing to `PE\0\0`.
#[inline]
pub(crate) fn is_pe_executable_prefix(bytes: &[u8]) -> bool {
    if bytes.starts_with(MAGIC_PE_STUB) {
        return true;
    }
    if bytes.len() >= 64 {
        let pe_off: usize =
            u32::from_le_bytes([bytes[60], bytes[61], bytes[62], bytes[63]]) as usize;
        if pe_off <= bytes.len() - MAGIC_PE_NT.len() && bytes[pe_off..].starts_with(MAGIC_PE_NT) {
            return true;
        }
    }
    false
}

/// Detects the concrete magic-byte or textual content kind from the first `max_inspect_bytes` of `data`.
///
/// Uses an O(1) first-byte dispatch table for binary signatures, BOM/whitespace-stripped markup
/// matching for HTML/SVG, and 16-byte SIMD binary-control detection for plain UTF-8 text.
///
/// # Arguments
///
/// - `&[u8]` - Raw payload bytes.
/// - `usize` - Maximum leading byte count inspected.
///
/// # Returns
///
/// - `DetectedMimeKind` - Identified content classification.
pub(crate) fn detect_magic_kind(data: &[u8], max_inspect_bytes: usize) -> DetectedMimeKind {
    if data.is_empty() || max_inspect_bytes == 0 {
        return DetectedMimeKind::Unknown;
    }
    let inspect_len: usize = data.len().min(max_inspect_bytes);
    let prefix: &[u8] = &data[..inspect_len];
    match prefix[0] {
        0x89 if prefix.starts_with(MAGIC_PNG) => {
            return DetectedMimeKind::Png;
        }
        0xFF if prefix.starts_with(MAGIC_JPEG) => {
            return DetectedMimeKind::Jpeg;
        }
        b'G' if prefix.starts_with(MAGIC_GIF89A) || prefix.starts_with(MAGIC_GIF87A) => {
            return DetectedMimeKind::Gif;
        }
        b'R' if prefix.len() >= 12
            && prefix.starts_with(MAGIC_RIFF)
            && &prefix[8..12] == MAGIC_WEBP =>
        {
            return DetectedMimeKind::Webp;
        }
        b'%' if prefix.starts_with(MAGIC_PDF) => {
            return DetectedMimeKind::Pdf;
        }
        b'P' if prefix.starts_with(MAGIC_ZIP_LOCAL)
            || prefix.starts_with(MAGIC_ZIP_EMPTY)
            || prefix.starts_with(MAGIC_ZIP_SPAN) =>
        {
            return DetectedMimeKind::Zip;
        }
        0x1F if prefix.starts_with(MAGIC_GZIP) => {
            return DetectedMimeKind::Gzip;
        }
        0x00 if prefix.starts_with(MAGIC_WASM) => {
            return DetectedMimeKind::Wasm;
        }
        0x7F if prefix.starts_with(MAGIC_ELF) => {
            return DetectedMimeKind::Elf;
        }
        0xFE if prefix.starts_with(MAGIC_MACHO_BE32) || prefix.starts_with(MAGIC_MACHO_BE64) => {
            return DetectedMimeKind::MachO;
        }
        0xCE if prefix.starts_with(MAGIC_MACHO_LE32) => {
            return DetectedMimeKind::MachO;
        }
        0xCF if prefix.starts_with(MAGIC_MACHO_LE64) => {
            return DetectedMimeKind::MachO;
        }
        0xCA if prefix.starts_with(MAGIC_MACHO_FAT) => {
            return DetectedMimeKind::MachO;
        }
        b'M' if prefix.starts_with(MAGIC_PE_DOS) && is_pe_executable_prefix(prefix) => {
            return DetectedMimeKind::PeExecutable;
        }
        _ => {}
    }
    let stripped: &[u8] = strip_bom_and_ws(prefix);
    if !stripped.is_empty() && stripped[0] == BYTE_LT {
        for &tag in HTML_TAG_PREFIXES {
            if starts_with_ascii_ci(stripped, tag) {
                return DetectedMimeKind::HtmlScript;
            }
        }
        if starts_with_ascii_ci(stripped, TAG_SVG_PREFIX) {
            return DetectedMimeKind::SvgXml;
        }
        if starts_with_ascii_ci(stripped, TAG_XML_PREFIX) {
            let mut offset: usize = TAG_XML_PREFIX.len();
            while offset < stripped.len() {
                let Some(rel) = find_byte_simd(&stripped[offset..], BYTE_LT) else {
                    break;
                };
                let pos: usize = offset + rel;
                if starts_with_ascii_ci(&stripped[pos..], TAG_SVG_PREFIX) {
                    return DetectedMimeKind::SvgXml;
                }
                offset = pos + 1;
            }
        }
    }
    if !has_binary_control_bytes_simd(prefix) && from_utf8(prefix).is_ok() {
        return DetectedMimeKind::PlainText;
    }
    DetectedMimeKind::Unknown
}

/// Reports whether a declared media type permits active HTML documents.
///
/// # Arguments
///
/// - `&str` - Trimmed declared media-type string (`type/subtype`).
///
/// # Returns
///
/// - `bool` - `true` for `text/html` or `application/xhtml+xml`.
#[inline]
pub(crate) fn is_declared_html(media_type: &str) -> bool {
    media_type.eq_ignore_ascii_case(MIME_TEXT_HTML)
        || media_type.eq_ignore_ascii_case(MIME_APPLICATION_XHTML)
}

/// Reports whether a declared media type permits SVG/XML markup.
///
/// # Arguments
///
/// - `&str` - Trimmed declared media-type string (`type/subtype`).
///
/// # Returns
///
/// - `bool` - `true` for `image/svg+xml`, `application/xml`, or `text/xml`.
#[inline]
pub(crate) fn is_declared_svg_or_xml(media_type: &str) -> bool {
    media_type.eq_ignore_ascii_case(MIME_IMAGE_SVG)
        || media_type.eq_ignore_ascii_case(MIME_APPLICATION_XML)
        || media_type.eq_ignore_ascii_case(MIME_TEXT_XML)
}

/// Maps a concrete declared image/document/archive MIME string to its expected [`DetectedMimeKind`].
///
/// # Arguments
///
/// - `&str` - Trimmed declared media-type string (`type/subtype`).
///
/// # Returns
///
/// - `Option<DetectedMimeKind>` - Expected concrete magic format, or `None` for generic/textual types.
#[inline]
pub(crate) fn expected_kind_for_declared_mime(media_type: &str) -> Option<DetectedMimeKind> {
    match media_type.len() {
        9 => {
            if media_type.eq_ignore_ascii_case(MIME_IMAGE_PNG) {
                Some(DetectedMimeKind::Png)
            } else if media_type.eq_ignore_ascii_case(MIME_IMAGE_GIF) {
                Some(DetectedMimeKind::Gif)
            } else if media_type.eq_ignore_ascii_case(MIME_IMAGE_JPG_ALIAS) {
                Some(DetectedMimeKind::Jpeg)
            } else {
                None
            }
        }
        10 => {
            if media_type.eq_ignore_ascii_case(MIME_IMAGE_JPEG) {
                Some(DetectedMimeKind::Jpeg)
            } else if media_type.eq_ignore_ascii_case(MIME_IMAGE_WEBP) {
                Some(DetectedMimeKind::Webp)
            } else {
                None
            }
        }
        15 => {
            if media_type.eq_ignore_ascii_case(MIME_APPLICATION_PDF) {
                Some(DetectedMimeKind::Pdf)
            } else if media_type.eq_ignore_ascii_case(MIME_APPLICATION_ZIP) {
                Some(DetectedMimeKind::Zip)
            } else {
                None
            }
        }
        16 => {
            if media_type.eq_ignore_ascii_case(MIME_APPLICATION_GZIP) {
                Some(DetectedMimeKind::Gzip)
            } else {
                None
            }
        }
        18 => {
            if media_type.eq_ignore_ascii_case(MIME_APPLICATION_X_GZIP) {
                Some(DetectedMimeKind::Gzip)
            } else {
                None
            }
        }
        28 => {
            if media_type.eq_ignore_ascii_case(MIME_APPLICATION_X_ZIP) {
                Some(DetectedMimeKind::Zip)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Reports whether a declared media type represents non-HTML passive media or data vulnerable to MIME confusion.
///
/// # Arguments
///
/// - `&str` - Trimmed declared media-type string (`type/subtype`).
///
/// # Returns
///
/// - `bool` - `true` for non-SVG `image/*`, `audio/*`, `video/*`, `font/*`, `application/pdf`, `application/json`, `text/plain`, or `application/octet-stream`.
#[inline]
pub(crate) fn is_declared_passive_media(media_type: &str) -> bool {
    let bytes: &[u8] = media_type.as_bytes();
    if bytes.len() < 5 {
        return false;
    }
    match bytes[0] | 0x20 {
        b'a' => {
            starts_with_ascii_ci(bytes, PREFIX_AUDIO.as_bytes())
                || (bytes.len() == MIME_APPLICATION_JSON.len()
                    && media_type.eq_ignore_ascii_case(MIME_APPLICATION_JSON))
                || (bytes.len() == MIME_APPLICATION_PDF.len()
                    && media_type.eq_ignore_ascii_case(MIME_APPLICATION_PDF))
                || (bytes.len() == MIME_OCTET_STREAM.len()
                    && media_type.eq_ignore_ascii_case(MIME_OCTET_STREAM))
        }
        b'i' => {
            starts_with_ascii_ci(bytes, PREFIX_IMAGE.as_bytes())
                && !(bytes.len() == MIME_IMAGE_SVG.len()
                    && media_type.eq_ignore_ascii_case(MIME_IMAGE_SVG))
        }
        b't' => {
            bytes.len() == MIME_TEXT_PLAIN.len() && media_type.eq_ignore_ascii_case(MIME_TEXT_PLAIN)
        }
        b'v' => starts_with_ascii_ci(bytes, PREFIX_VIDEO.as_bytes()),
        b'f' => starts_with_ascii_ci(bytes, PREFIX_FONT.as_bytes()),
        _ => false,
    }
}

/// Looks up the last `Content-Type` header value on a request using small-map linear scanning.
///
/// # Arguments
///
/// - `&RequestHeaders` - Request header map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` header value, if present.
#[inline]
pub(crate) fn find_request_content_type(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, vals) in headers.iter() {
            if key.len() == CONTENT_TYPE.len() && key.eq_ignore_ascii_case(CONTENT_TYPE) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(CONTENT_TYPE) {
        return vals.back().map(String::as_str);
    }
    for (key, vals) in headers.iter() {
        if key.len() == CONTENT_TYPE.len() && key.eq_ignore_ascii_case(CONTENT_TYPE) {
            return vals.back().map(String::as_str);
        }
    }
    None
}

/// Looks up the last `Content-Type` header value on a response using small-map linear scanning.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Response header map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed `Content-Type` header value, if present.
#[inline]
pub(crate) fn find_response_content_type(headers: &ResponseHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        for (key, vals) in headers.iter() {
            if key.len() == CONTENT_TYPE.len() && key.eq_ignore_ascii_case(CONTENT_TYPE) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(vals) = headers.get(CONTENT_TYPE) {
        return vals.back().map(String::as_str);
    }
    for (key, vals) in headers.iter() {
        if key.len() == CONTENT_TYPE.len() && key.eq_ignore_ascii_case(CONTENT_TYPE) {
            return vals.back().map(String::as_str);
        }
    }
    None
}

/// Writes or updates a response header obeying `overwrite_existing` and `skip_if_present` controls.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing response headers map.
/// - `&str` - Canonical lowercase header name.
/// - `&str` - Header value to write.
/// - `bool` - When `true`, overwrites any existing value in place.
/// - `bool` - When `true` and `overwrite_existing` is `false`, leaves any existing header untouched.
///
/// # Returns
///
/// - `bool` - `true` when the header was written or updated.
pub(crate) fn write_response_header(
    headers: &mut ResponseHeaders,
    name: &str,
    value: &str,
    overwrite_existing: bool,
    skip_if_present: bool,
) -> bool {
    if headers.is_empty() {
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
        return true;
    }
    if headers.capacity() <= SMALL_MAP_SCAN_LIMIT {
        let target_len: usize = name.len();
        let mut matched_ci_key: Option<String> = None;
        for (key, vals) in headers.iter_mut() {
            if key.len() != target_len {
                continue;
            }
            if key.as_str() == name {
                if !vals.is_empty() {
                    if !overwrite_existing && skip_if_present {
                        return false;
                    }
                    if vals.len() == 1 {
                        if vals[0].as_str() == value {
                            return false;
                        }
                        vals[0].clear();
                        vals[0].push_str(value);
                        return true;
                    }
                    vals.clear();
                    vals.push_back(value.to_owned());
                    return true;
                }
                vals.push_back(value.to_owned());
                return true;
            }
            if key.eq_ignore_ascii_case(name) && !vals.is_empty() {
                if !overwrite_existing && skip_if_present {
                    return false;
                }
                matched_ci_key = Some(key.clone());
                break;
            }
        }
        if let Some(existing_key) = matched_ci_key {
            let _: Option<VecDeque<String>> = headers.remove(&existing_key);
        }
        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
        deque.push_back(value.to_owned());
        let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
        return true;
    }
    if let Some(existing) = headers.get_mut(name)
        && !existing.is_empty()
    {
        if !overwrite_existing && skip_if_present {
            return false;
        }
        if existing.len() == 1 {
            if existing[0].as_str() == value {
                return false;
            }
            existing[0].clear();
            existing[0].push_str(value);
            return true;
        }
        existing.clear();
        existing.push_back(value.to_owned());
        return true;
    }
    let mut matched_ci: Option<String> = None;
    for (key, vals) in headers.iter() {
        if key.len() == name.len() && key.eq_ignore_ascii_case(name) && !vals.is_empty() {
            matched_ci = Some(key.clone());
            break;
        }
    }
    if let Some(existing_key) = matched_ci {
        if !overwrite_existing && skip_if_present {
            return false;
        }
        let _: Option<VecDeque<String>> = headers.remove(&existing_key);
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
    true
}

/// Writes [`MimeSniffGuardSummary`] fields into `ctx`, reusing any unique keep-alive slot and `rule_name` buffer in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `MimeSniffGuardOutcome` - Evaluated outcome.
/// - `DetectedMimeKind` - Detected content kind.
/// - `&str` - Matched rule name slice.
/// - `bool` - Whether a polyglot signature was detected.
/// - `bool` - Whether `nosniff` was stamped.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_summary_fields_reusing_slot(
    ctx: &mut Context,
    outcome: MimeSniffGuardOutcome,
    detected_kind: DetectedMimeKind,
    rule_name: &str,
    polyglot_detected: bool,
    nosniff_stamped: bool,
) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<MimeSniffGuardSummary>()
        {
            existing.outcome = outcome;
            existing.detected_kind = detected_kind;
            if existing.rule_name.as_str() != rule_name {
                existing.rule_name.clear();
                existing.rule_name.push_str(rule_name);
            }
            existing.polyglot_detected = polyglot_detected;
            existing.nosniff_stamped = nosniff_stamped;
            return;
        }
        *slot = Arc::new(MimeSniffGuardSummary {
            outcome,
            detected_kind,
            rule_name: rule_name.to_owned(),
            polyglot_detected,
            nosniff_stamped,
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(MimeSniffGuardSummary {
            outcome,
            detected_kind,
            rule_name: rule_name.to_owned(),
            polyglot_detected,
            nosniff_stamped,
        }),
    );
}

/// Fuses reading any prior request-phase summary and writing the final response summary in a single attribute scan with zero `String` clone.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `bool` - Whether a response MIME mismatch was detected.
/// - `DetectedMimeKind` - Response-phase detected MIME kind (`Unknown` when not scanned).
/// - `bool` - Whether a response-phase polyglot signature was detected.
/// - `bool` - Whether `nosniff` was stamped.
/// - `bool` - Whether `monitor_only` is active.
/// - `&str` - Matched rule name slice.
///
/// # Returns
///
/// - `MimeSniffGuardOutcome` - Final resolved outcome for optional diagnostic header emission.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn finalize_response_summary_in_place(
    ctx: &mut Context,
    response_mismatch: bool,
    resp_detected: DetectedMimeKind,
    resp_polyglot: bool,
    nosniff_written: bool,
    monitor_only: bool,
    rule_name: &str,
) -> MimeSniffGuardOutcome {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| k.as_str() == ATTR_SUMMARY_MAP_KEY)
            .map(|(_, v): (&String, &mut ArcAnySendSync)| v)
    } else {
        attrs.get_mut(ATTR_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        let prior_fields: Option<(MimeSniffGuardOutcome, DetectedMimeKind, bool)> = slot
            .downcast_ref::<MimeSniffGuardSummary>()
            .map(|p: &MimeSniffGuardSummary| (p.outcome, p.detected_kind, p.polyglot_detected));
        let (final_outcome, final_detected, final_polyglot): (
            MimeSniffGuardOutcome,
            DetectedMimeKind,
            bool,
        ) = match prior_fields {
            Some((p_out, p_kind, p_poly)) => {
                let outcome: MimeSniffGuardOutcome = if response_mismatch {
                    if monitor_only {
                        MimeSniffGuardOutcome::Monitored
                    } else {
                        MimeSniffGuardOutcome::ResponseMimeMismatch
                    }
                } else if p_out.is_rejected() || p_out == MimeSniffGuardOutcome::Monitored {
                    p_out
                } else if nosniff_written {
                    MimeSniffGuardOutcome::NosniffStamped
                } else {
                    p_out
                };
                let detected: DetectedMimeKind = if resp_detected != DetectedMimeKind::Unknown {
                    resp_detected
                } else {
                    p_kind
                };
                (outcome, detected, resp_polyglot || p_poly)
            }
            None => {
                let outcome: MimeSniffGuardOutcome = if response_mismatch {
                    if monitor_only {
                        MimeSniffGuardOutcome::Monitored
                    } else {
                        MimeSniffGuardOutcome::ResponseMimeMismatch
                    }
                } else if nosniff_written {
                    MimeSniffGuardOutcome::NosniffStamped
                } else if monitor_only {
                    MimeSniffGuardOutcome::Monitored
                } else {
                    MimeSniffGuardOutcome::Allowed
                };
                (outcome, resp_detected, resp_polyglot)
            }
        };
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<MimeSniffGuardSummary>()
        {
            existing.outcome = final_outcome;
            existing.detected_kind = final_detected;
            if existing.rule_name.as_str() != rule_name {
                existing.rule_name.clear();
                existing.rule_name.push_str(rule_name);
            }
            existing.polyglot_detected = final_polyglot;
            existing.nosniff_stamped = nosniff_written;
            return final_outcome;
        }
        *slot = Arc::new(MimeSniffGuardSummary {
            outcome: final_outcome,
            detected_kind: final_detected,
            rule_name: rule_name.to_owned(),
            polyglot_detected: final_polyglot,
            nosniff_stamped: nosniff_written,
        });
        return final_outcome;
    }
    let final_outcome: MimeSniffGuardOutcome = if response_mismatch {
        if monitor_only {
            MimeSniffGuardOutcome::Monitored
        } else {
            MimeSniffGuardOutcome::ResponseMimeMismatch
        }
    } else if nosniff_written {
        MimeSniffGuardOutcome::NosniffStamped
    } else if monitor_only {
        MimeSniffGuardOutcome::Monitored
    } else {
        MimeSniffGuardOutcome::Allowed
    };
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_SUMMARY_MAP_KEY.to_owned(),
        Arc::new(MimeSniffGuardSummary {
            outcome: final_outcome,
            detected_kind: resp_detected,
            rule_name: rule_name.to_owned(),
            polyglot_detected: resp_polyglot,
            nosniff_stamped: nosniff_written,
        }),
    );
    final_outcome
}

/// Stages a deferred HTTP/1.1 `415` wire buffer into `ctx`, reusing any unique keep-alive slot in place.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
/// - `Arc<[u8]>` - Frozen HTTP/1.1 `415` wire buffer.
pub(crate) fn store_pending_415_reusing_slot(ctx: &mut Context, wire: Arc<[u8]>) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if let Some(slot) = attrs.get_mut(ATTR_PENDING_415_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<PendingRejectSlot>()
    {
        existing.wire = Some(wire);
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_PENDING_415_MAP_KEY.to_owned(),
        Arc::new(PendingRejectSlot { wire: Some(wire) }),
    );
}

/// Consumes any staged HTTP/1.1 `415` wire buffer from `ctx`, keeping the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active Hyperlane context.
///
/// # Returns
///
/// - `Option<Arc<[u8]>>` - Deferred frozen HTTP/1.1 `415` wire buffer, if staged.
pub(crate) fn take_pending_415(ctx: &mut Context) -> Option<Arc<[u8]>> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = attrs.get_mut(ATTR_PENDING_415_MAP_KEY)?;
    let any_mut: &mut (dyn Any + Send + Sync) = Arc::get_mut(slot)?;
    let existing: &mut PendingRejectSlot = any_mut.downcast_mut::<PendingRejectSlot>()?;
    existing.wire.take()
}

/// Compiles a frozen pair of HTTP/1.1 `415 Unsupported Media Type` wire buffers `(full, head)`.
///
/// # Arguments
///
/// - `&[u8]` - Static JSON error body bytes.
///
/// # Returns
///
/// - `FrozenWirePair` - `(full_wire_bytes, head_wire_bytes)`.
pub(crate) fn build_frozen_415_pair(body: &[u8]) -> FrozenWirePair {
    let mut full_resp: Response = Response::default();
    full_resp
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(CONTENT_TYPE, REJECT_415_CONTENT_TYPE)
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF)
        .set_body(body);
    let full_wire: Arc<[u8]> = Arc::from(full_resp.build());
    let mut head_resp: Response = Response::default();
    head_resp
        .set_status_code(HttpStatus::UnsupportedMediaType.code())
        .set_header(CONTENT_TYPE, REJECT_415_CONTENT_TYPE)
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
    let head_wire: Arc<[u8]> = Arc::from(head_resp.build_head());
    (full_wire, head_wire)
}

/// Maps a [`MimeSniffGuardOutcome`] to its diagnostic `X-Mime-Sniff-Action` header value.
///
/// # Arguments
///
/// - `MimeSniffGuardOutcome` - Evaluation outcome.
///
/// # Returns
///
/// - `&'static str` - Canonical lowercase diagnostic action label.
#[inline]
pub(crate) fn action_label_for_outcome(outcome: MimeSniffGuardOutcome) -> &'static str {
    match outcome {
        MimeSniffGuardOutcome::Allowed => ACTION_ALLOWED,
        MimeSniffGuardOutcome::NosniffStamped => ACTION_NOSNIFF_STAMPED,
        MimeSniffGuardOutcome::RejectedPolyglot => ACTION_BLOCKED_POLYGLOT,
        MimeSniffGuardOutcome::RejectedExecutable => ACTION_BLOCKED_EXECUTABLE,
        MimeSniffGuardOutcome::RejectedMimeMismatch => ACTION_BLOCKED_MISMATCH,
        MimeSniffGuardOutcome::Monitored => ACTION_MONITORED,
        MimeSniffGuardOutcome::ResponseMimeMismatch => ACTION_RESPONSE_MISMATCH,
        MimeSniffGuardOutcome::Bypassed => ACTION_BYPASS,
    }
}
