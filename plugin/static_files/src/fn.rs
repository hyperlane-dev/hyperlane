use super::*;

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
            let mut packed: u32 = u32::from(bytes[0]) | 0x0020_2020;
            packed |= u32::from(bytes[1]) << 8;
            packed |= u32::from(bytes[2]) << 16;
            match packed {
                EXT_CSS_U32 => Some(TEXT_CSS),
                EXT_PNG_U32 => Some(IMAGE_PNG),
                EXT_JPG_U32 => Some(IMAGE_JPEG),
                EXT_SVG_U32 => Some(IMAGE_SVG_XML),
                EXT_GIF_U32 => Some(IMAGE_GIF),
                EXT_ICO_U32 => Some(IMAGE_X_ICON),
                EXT_HTM_U32 => Some(TEXT_HTML),
                EXT_TXT_U32 => Some(TEXT_PLAIN),
                EXT_XML_U32 => Some(APPLICATION_XML),
                EXT_PDF_U32 => Some(APPLICATION_PDF),
                EXT_TTF_U32 => Some(FONT_TTF),
                EXT_OTF_U32 => Some(FONT_OTF),
                EXT_MP4_U32 if bytes[2] == EXT_MP4[2] => Some(VIDEO_MP4),
                EXT_MP3_U32 if bytes[2] == EXT_MP3[2] => Some(AUDIO_MPEG),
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

/// Finds the first occurrence of `needle` inside `bytes` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(idx)), vneedle);
                    if vmaxvq_u8(eq) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                            0,
                        );
                        return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let eq: uint8x16_t = vceqq_u8(vld1q_u8(ptr.add(tail_start)), vneedle);
                if vmaxvq_u8(eq) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(eq), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                        _mm_loadu_si128(ptr.add(idx).cast::<__m128i>()),
                        vneedle,
                    ));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(
                    _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>()),
                    vneedle,
                ));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        // SAFETY: `len >= 8` guarantees both overlapping 8-byte unaligned loads stay within `0..len`.
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() }) ^ spread;
        let h0: u64 = w0.wrapping_sub(SWAR_LO_ONES) & !w0 & SWAR_HI_BITS;
        if h0 != 0 {
            return Some((h0.trailing_zeros() as usize) >> 3);
        }
        let tail_start: usize = len - 8;
        let w1: u64 =
            u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() }) ^ spread;
        let h1: u64 = w1.wrapping_sub(SWAR_LO_ONES) & !w1 & SWAR_HI_BITS;
        if h1 != 0 {
            return Some(tail_start + ((h1.trailing_zeros() as usize) >> 3));
        }
        return None;
    }
    let mut i: usize = 0;
    while i < len {
        if bytes[i] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Scans `bytes` for the first occurrence of `0x00`, `'\\'`, or `'%'` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw URL path bytes.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first escape or forbidden byte, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn find_percent_bs_nul_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_nul: uint8x16_t = vdupq_n_u8(0);
                let v_bs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let v_pct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, v_nul), vceqq_u8(chunk, v_bs)),
                        vceqq_u8(chunk, v_pct),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_nul), vceqq_u8(chunk, v_bs)),
                    vceqq_u8(chunk, v_pct),
                );
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_nul: __m128i = _mm_set1_epi8(0);
                let v_bs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let v_pct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_nul), _mm_cmpeq_epi8(chunk, v_bs)),
                        _mm_cmpeq_epi8(chunk, v_pct),
                    );
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let hit: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_nul), _mm_cmpeq_epi8(chunk, v_bs)),
                    _mm_cmpeq_epi8(chunk, v_pct),
                );
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    let mut i: usize = 0;
    while i < len {
        let b: u8 = bytes[i];
        if b == 0 || b == BYTE_BACKSLASH || b == BYTE_PERCENT {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Percent-decodes a URL path segment using SIMD clean-span copies while rejecting NUL bytes (`%00`) and backslashes.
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
    let len: usize = bytes.len();
    let mut out: Vec<u8> = Vec::with_capacity(len);
    let mut i: usize = 0;
    while i < len {
        let Some(rel) = find_percent_bs_nul_simd(&bytes[i..]) else {
            out.extend_from_slice(&bytes[i..]);
            break;
        };
        let pos: usize = i + rel;
        if rel > 0 {
            out.extend_from_slice(&bytes[i..pos]);
        }
        let b: u8 = bytes[pos];
        if b != BYTE_PERCENT || pos + 2 >= len {
            return None;
        }
        let hi: u8 = hex_nibble(bytes[pos + 1])?;
        let lo: u8 = hex_nibble(bytes[pos + 2])?;
        let decoded: u8 = (hi << 4) | lo;
        if decoded == 0 || decoded == BYTE_BACKSLASH {
            return None;
        }
        out.push(decoded);
        i = pos + 3;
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
    let len: usize = bytes.len();
    if len == 0 {
        return Some(false);
    }
    let mut has_special: bool = false;
    let mut seg_start: usize = 0;
    loop {
        let seg_end: usize = match find_byte_simd(&bytes[seg_start..], BYTE_SLASH) {
            Some(rel) => seg_start + rel,
            None => len,
        };
        let seg: &[u8] = &bytes[seg_start..seg_end];
        if seg.is_empty() {
            if seg_end < len {
                has_special = true;
            }
        } else if seg.len() == 1 && seg[0] == BYTE_DOT {
            has_special = true;
        } else if (seg.len() == 2 && seg[0] == BYTE_DOT && seg[1] == BYTE_DOT)
            || (!allow_dotfiles && seg[0] == BYTE_DOT)
        {
            return None;
        }
        if seg_end == len {
            break;
        }
        seg_start = seg_end + 1;
    }
    Some(has_special)
}

/// Scans `bytes` starting at `0` for the first occurrence of `0x00`, `'\\'`, `'%'`, or `'/'` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw relative URL path bytes.
///
/// # Returns
///
/// - `Option<usize>` - Byte index of the first special path delimiter or forbidden byte, or `None`.
#[inline(always)]
pub(crate) fn find_path_special_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_nul: uint8x16_t = vdupq_n_u8(0);
                let v_bs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
                let v_pct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
                let v_slash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(vceqq_u8(chunk, v_nul), vceqq_u8(chunk, v_bs)),
                        vorrq_u8(vceqq_u8(chunk, v_pct), vceqq_u8(chunk, v_slash)),
                    );
                    if vmaxvq_u8(hit) != 0 {
                        let nibbles: u64 = vget_lane_u64(
                            vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                            0,
                        );
                        return Some(idx + ((nibbles.trailing_zeros() as usize) >> 2));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_nul), vceqq_u8(chunk, v_bs)),
                    vorrq_u8(vceqq_u8(chunk, v_pct), vceqq_u8(chunk, v_slash)),
                );
                if vmaxvq_u8(hit) != 0 {
                    let nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    return Some(tail_start + ((nibbles.trailing_zeros() as usize) >> 2));
                }
                return None;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
            unsafe {
                let v_nul: __m128i = _mm_set1_epi8(0);
                let v_bs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
                let v_pct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
                let v_slash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_nul), _mm_cmpeq_epi8(chunk, v_bs)),
                        _mm_or_si128(_mm_cmpeq_epi8(chunk, v_pct), _mm_cmpeq_epi8(chunk, v_slash)),
                    );
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let chunk: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let hit: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_nul), _mm_cmpeq_epi8(chunk, v_bs)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_pct), _mm_cmpeq_epi8(chunk, v_slash)),
                );
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    if len >= 8 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: `len >= 8` guarantees both overlapping 8-byte unaligned loads stay within `0..len`.
        let w0: u64 = u64::from_le(unsafe { ptr.cast::<u64>().read_unaligned() });
        let z0: u64 = w0.wrapping_sub(SWAR_LO_ONES) & !w0 & SWAR_HI_BITS;
        let xbs0: u64 = w0 ^ SWAR_BACKSLASH;
        let hbs0: u64 = xbs0.wrapping_sub(SWAR_LO_ONES) & !xbs0 & SWAR_HI_BITS;
        let xpct0: u64 = w0 ^ SWAR_PERCENT;
        let hpct0: u64 = xpct0.wrapping_sub(SWAR_LO_ONES) & !xpct0 & SWAR_HI_BITS;
        let xsl0: u64 = w0 ^ SWAR_SLASH;
        let hsl0: u64 = xsl0.wrapping_sub(SWAR_LO_ONES) & !xsl0 & SWAR_HI_BITS;
        let hit0: u64 = (z0 | hbs0) | (hpct0 | hsl0);
        if hit0 != 0 {
            return Some((hit0.trailing_zeros() as usize) >> 3);
        }
        let tail_start: usize = len - 8;
        let w1: u64 = u64::from_le(unsafe { ptr.add(tail_start).cast::<u64>().read_unaligned() });
        let z1: u64 = w1.wrapping_sub(SWAR_LO_ONES) & !w1 & SWAR_HI_BITS;
        let xbs1: u64 = w1 ^ SWAR_BACKSLASH;
        let hbs1: u64 = xbs1.wrapping_sub(SWAR_LO_ONES) & !xbs1 & SWAR_HI_BITS;
        let xpct1: u64 = w1 ^ SWAR_PERCENT;
        let hpct1: u64 = xpct1.wrapping_sub(SWAR_LO_ONES) & !xpct1 & SWAR_HI_BITS;
        let xsl1: u64 = w1 ^ SWAR_SLASH;
        let hsl1: u64 = xsl1.wrapping_sub(SWAR_LO_ONES) & !xsl1 & SWAR_HI_BITS;
        let hit1: u64 = (z1 | hbs1) | (hpct1 | hsl1);
        if hit1 != 0 {
            return Some(tail_start + ((hit1.trailing_zeros() as usize) >> 3));
        }
        return None;
    }
    let mut idx: usize = 0;
    while idx < len {
        let b: u8 = bytes[idx];
        if b == 0 || b == BYTE_BACKSLASH || b == BYTE_PERCENT || b == BYTE_SLASH {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Validates one slash-separated path segment, updating `has_special` or returning `false` on traversal/disallowed dotfile.
///
/// # Arguments
///
/// - `&[u8]` - Segment bytes between `/` delimiters.
/// - `bool` - Whether this segment is followed by a trailing `/`.
/// - `bool` - Whether hidden dotfiles/dotdirs are permitted.
/// - `&mut bool` - Flag set when `.` or `//` components are encountered.
///
/// # Returns
///
/// - `bool` - `true` when segment is safe.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn validate_rel_segment(
    seg: &[u8],
    has_trailing_slash: bool,
    allow_dotfiles: bool,
    has_special: &mut bool,
) -> bool {
    if seg.is_empty() {
        if has_trailing_slash {
            *has_special = true;
        }
        return true;
    }
    if seg[0] == BYTE_DOT {
        if seg.len() == 1 {
            *has_special = true;
            return true;
        }
        if (seg.len() == 2 && seg[1] == BYTE_DOT) || !allow_dotfiles {
            return false;
        }
    }
    true
}

/// Validates and percent-decodes `relative_url` in a single SIMD-accelerated pass, returning `(path, has_special)`.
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
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    if len >= 16 {
        let ptr: *const u8 = trimmed_bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let v_nul: uint8x16_t = vdupq_n_u8(0);
            let v_bs: uint8x16_t = vdupq_n_u8(BYTE_BACKSLASH);
            let v_pct: uint8x16_t = vdupq_n_u8(BYTE_PERCENT);
            let v_slash: uint8x16_t = vdupq_n_u8(BYTE_SLASH);
            while idx + 16 <= len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let hit: uint8x16_t = vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_nul), vceqq_u8(chunk, v_bs)),
                    vorrq_u8(vceqq_u8(chunk, v_pct), vceqq_u8(chunk, v_slash)),
                );
                if vmaxvq_u8(hit) != 0 {
                    let mut nibbles: u64 = vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    );
                    while nibbles != 0 {
                        let lane: usize = (nibbles.trailing_zeros() as usize) >> 2;
                        let pos: usize = idx + lane;
                        let b: u8 = trimmed_bytes[pos];
                        if b == 0 || b == BYTE_BACKSLASH {
                            return None;
                        }
                        if b == BYTE_PERCENT {
                            let decoded: String = percent_decode_path(relative_url)?;
                            let trimmed: &str = decoded.trim_start_matches('/');
                            let special: bool =
                                scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                            return Some((Cow::Owned(trimmed.to_owned()), special));
                        }
                        if !validate_rel_segment(
                            &trimmed_bytes[seg_start..pos],
                            true,
                            allow_dotfiles,
                            &mut has_special,
                        ) {
                            return None;
                        }
                        seg_start = pos + 1;
                        nibbles &= !(0xFu64 << (lane << 2));
                    }
                }
                idx += 16;
            }
        }
        while idx < len {
            let b: u8 = trimmed_bytes[idx];
            if b == 0 || b == BYTE_BACKSLASH {
                return None;
            }
            if b == BYTE_PERCENT {
                let decoded: String = percent_decode_path(relative_url)?;
                let trimmed: &str = decoded.trim_start_matches('/');
                let special: bool = scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                return Some((Cow::Owned(trimmed.to_owned()), special));
            }
            if b == BYTE_SLASH {
                if !validate_rel_segment(
                    &trimmed_bytes[seg_start..idx],
                    true,
                    allow_dotfiles,
                    &mut has_special,
                ) {
                    return None;
                }
                seg_start = idx + 1;
            }
            idx += 1;
        }
        if !validate_rel_segment(
            &trimmed_bytes[seg_start..len],
            false,
            allow_dotfiles,
            &mut has_special,
        ) {
            return None;
        }
        return Some((Cow::Borrowed(&relative_url[start..]), has_special));
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = trimmed_bytes.as_ptr();
        let mut idx: usize = 0;
        // SAFETY: SSE2 is mandatory on x86_64 and every 16-byte load stays within `0..len`.
        unsafe {
            let v_nul: __m128i = _mm_set1_epi8(0);
            let v_bs: __m128i = _mm_set1_epi8(BYTE_BACKSLASH as i8);
            let v_pct: __m128i = _mm_set1_epi8(BYTE_PERCENT as i8);
            let v_slash: __m128i = _mm_set1_epi8(BYTE_SLASH as i8);
            while idx + 16 <= len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let hit: __m128i = _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_nul), _mm_cmpeq_epi8(chunk, v_bs)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_pct), _mm_cmpeq_epi8(chunk, v_slash)),
                );
                let mut mask: u32 = _mm_movemask_epi8(hit) as u32;
                while mask != 0 {
                    let lane: usize = mask.trailing_zeros() as usize;
                    let pos: usize = idx + lane;
                    let b: u8 = trimmed_bytes[pos];
                    if b == 0 || b == BYTE_BACKSLASH {
                        return None;
                    }
                    if b == BYTE_PERCENT {
                        let decoded: String = percent_decode_path(relative_url)?;
                        let trimmed: &str = decoded.trim_start_matches('/');
                        let special: bool =
                            scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                        return Some((Cow::Owned(trimmed.to_owned()), special));
                    }
                    if !validate_rel_segment(
                        &trimmed_bytes[seg_start..pos],
                        true,
                        allow_dotfiles,
                        &mut has_special,
                    ) {
                        return None;
                    }
                    seg_start = pos + 1;
                    mask &= mask - 1;
                }
                idx += 16;
            }
        }
        while idx < len {
            let b: u8 = trimmed_bytes[idx];
            if b == 0 || b == BYTE_BACKSLASH {
                return None;
            }
            if b == BYTE_PERCENT {
                let decoded: String = percent_decode_path(relative_url)?;
                let trimmed: &str = decoded.trim_start_matches('/');
                let special: bool = scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                return Some((Cow::Owned(trimmed.to_owned()), special));
            }
            if b == BYTE_SLASH {
                if !validate_rel_segment(
                    &trimmed_bytes[seg_start..idx],
                    true,
                    allow_dotfiles,
                    &mut has_special,
                ) {
                    return None;
                }
                seg_start = idx + 1;
            }
            idx += 1;
        }
        if !validate_rel_segment(
            &trimmed_bytes[seg_start..len],
            false,
            allow_dotfiles,
            &mut has_special,
        ) {
            return None;
        }
        return Some((Cow::Borrowed(&relative_url[start..]), has_special));
    }
    loop {
        let seg_end: usize = match find_path_special_simd(&trimmed_bytes[seg_start..]) {
            Some(rel) => {
                let pos: usize = seg_start + rel;
                let b: u8 = trimmed_bytes[pos];
                if b == 0 || b == BYTE_BACKSLASH {
                    return None;
                }
                if b == BYTE_PERCENT {
                    let decoded: String = percent_decode_path(relative_url)?;
                    let trimmed: &str = decoded.trim_start_matches('/');
                    let special: bool = scan_decoded_segments(trimmed.as_bytes(), allow_dotfiles)?;
                    return Some((Cow::Owned(trimmed.to_owned()), special));
                }
                pos
            }
            None => len,
        };
        if !validate_rel_segment(
            &trimmed_bytes[seg_start..seg_end],
            seg_end < len,
            allow_dotfiles,
            &mut has_special,
        ) {
            return None;
        }
        if seg_end == len {
            break;
        }
        seg_start = seg_end + 1;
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
    let mut tmp: [MaybeUninit<u8>; 16] = [MaybeUninit::uninit(); 16];
    let mut idx: usize = 16;
    while value > 0 {
        idx -= 1;
        tmp[idx].write(HEX_DIGITS[(value & 0x0F) as usize]);
        value >>= 4;
    }
    let len: usize = 16 - idx;
    let slice: &[u8] = unsafe { from_raw_parts(tmp.as_ptr().add(idx).cast::<u8>(), len) };
    buf[pos..pos + len].copy_from_slice(slice);
    pos + len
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
    unsafe { from_utf8_unchecked(&buf[..pos]) }.to_owned()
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
    let mut digits: [MaybeUninit<u8>; 20] = [MaybeUninit::uninit(); 20];
    let mut idx: usize = 20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        idx -= 2;
        digits[idx].write(DEC_DIGITS_LUT[pair]);
        digits[idx + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        idx -= 1;
        digits[idx].write(BYTE_ZERO + value as u8);
    }
    let len: usize = 20 - idx;
    let slice: &[u8] = unsafe { from_raw_parts(digits.as_ptr().add(idx).cast::<u8>(), len) };
    buf[pos..pos + len].copy_from_slice(slice);
    pos + len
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
    unsafe { from_utf8_unchecked(&buf[..pos]) }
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
    unsafe { from_utf8_unchecked(&buf[..pos]) }
}

/// Reports whether an RFC 9110 `qvalue` byte slice equals zero (`0`, `0.`, `0.0`, `0.00`, `0.000`) without float parsing.
///
/// # Arguments
///
/// - `&[u8]` - Trimmed `q=` parameter value bytes.
///
/// # Returns
///
/// - `bool` - `true` when the q-value is a valid zero weight.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn is_qvalue_zero(raw: &[u8]) -> bool {
    if raw.is_empty() || raw[0] != BYTE_ZERO {
        return false;
    }
    if raw.len() == 1 {
        return true;
    }
    if raw[1] != BYTE_DOT {
        return false;
    }
    raw[2..].iter().all(|b: &u8| *b == BYTE_ZERO)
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
    if accept_encoding == AE_COMMON_GZIP_DEFLATE_BR
        || accept_encoding == AE_COMMON_GZIP_DEFLATE_BR_ZSTD
        || accept_encoding == AE_COMMON_GZIP_BR
        || accept_encoding == AE_COMMON_BR_GZIP
    {
        return ENCODING_MASK_BR | ENCODING_MASK_GZIP;
    }
    if accept_encoding == AE_COMMON_GZIP || accept_encoding == AE_COMMON_GZIP_DEFLATE {
        return ENCODING_MASK_GZIP;
    }
    if accept_encoding == AE_COMMON_BR {
        return ENCODING_MASK_BR;
    }
    let mut mask: u8 = 0;
    for part in accept_encoding.split(',') {
        let trimmed_part: &str = part.trim();
        let part_bytes: &[u8] = trimmed_part.as_bytes();
        let semi_opt: Option<usize> = part_bytes.iter().position(|b: &u8| *b == BYTE_SEMICOLON);
        let Some(semi_pos) = semi_opt else {
            if trimmed_part.eq_ignore_ascii_case(ENCODING_BR) {
                mask |= ENCODING_MASK_BR;
            } else if trimmed_part.eq_ignore_ascii_case(ENCODING_GZIP) {
                mask |= ENCODING_MASK_GZIP;
            }
            if mask == (ENCODING_MASK_BR | ENCODING_MASK_GZIP) {
                break;
            }
            continue;
        };
        let coding: &str = trimmed_part[..semi_pos].trim();
        let bit: u8 = if coding.eq_ignore_ascii_case(ENCODING_BR) {
            ENCODING_MASK_BR
        } else if coding.eq_ignore_ascii_case(ENCODING_GZIP) {
            ENCODING_MASK_GZIP
        } else {
            continue;
        };
        let mut rejected: bool = false;
        for param in trimmed_part[semi_pos + 1..].split(';') {
            let trimmed: &str = param.trim();
            if let Some(qval) = trimmed
                .strip_prefix(QUALITY_PREFIX_LOWER)
                .or_else(|| trimmed.strip_prefix(QUALITY_PREFIX_UPPER))
                && is_qvalue_zero(qval.trim().as_bytes())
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
    let mime: &'static str = StaticFilesPlugin::mime_for_path(&canonical_base);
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

/// Inserts or updates a response header in place, reusing existing key and value `String` capacity on keep-alive.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Mutable HTTP response header map.
/// - `&str` - Canonical lowercase response header name.
/// - `&str` - Header value to set.
#[inline(always)]
pub(crate) fn set_response_header_in_place(headers: &mut ResponseHeaders, key: &str, value: &str) {
    if let Some(vals) = headers.get_mut(key) {
        if vals.len() == 1 {
            let first: &mut String = &mut vals[0];
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            return;
        }
        vals.clear();
        vals.push_back(value.to_owned());
        return;
    }
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(key.to_owned(), dq);
}

/// Extracts `Accept-Encoding`, `If-None-Match`, and `Range` using fast `XxHash3_64` lookups or length-prefiltered scan.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `bool` - Whether `Accept-Encoding` should be extracted.
///
/// # Returns
///
/// - `ScannedStaticHeaders<'a>` - Borrowed `(accept_encoding, if_none_match, range)` header slices.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn scan_static_request_headers<'a>(
    request: &'a Request,
    need_ae: bool,
) -> ScannedStaticHeaders<'a> {
    let headers: &'a RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return (None, None, None);
    }
    if headers.capacity() <= SMALL_MAP_CAPACITY_LIMIT {
        let mut ae: Option<&'a str> = None;
        let mut inm: Option<&'a str> = None;
        let mut range: Option<&'a str> = None;
        let ae_b: &[u8] = ACCEPT_ENCODING.as_bytes();
        let inm_b: &[u8] = IF_NONE_MATCH.as_bytes();
        let rng_b: &[u8] = RANGE.as_bytes();
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            let klen: usize = kb.len();
            if klen == 15 {
                if need_ae && kb == ae_b {
                    ae = vals.back().map(String::as_str);
                }
            } else if klen == 13 {
                if kb == inm_b {
                    inm = vals.back().map(String::as_str);
                }
            } else if klen == 5 && kb == rng_b {
                range = vals.back().map(String::as_str);
            }
        }
        return (ae, inm, range);
    }
    let ae: Option<&'a str> = if need_ae {
        headers
            .get(ACCEPT_ENCODING)
            .and_then(|values: &VecDeque<String>| values.back())
            .map(String::as_str)
    } else {
        None
    };
    let inm: Option<&'a str> = headers
        .get(IF_NONE_MATCH)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    let range: Option<&'a str> = headers
        .get(RANGE)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str);
    (ae, inm, range)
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
        let klen: usize = key.len();
        klen <= 16
            && ((CONFLICT_HEADER_LEN_MASK >> klen) & 1) != 0
            && (key.eq_ignore_ascii_case(CONTENT_TYPE)
                || key.eq_ignore_ascii_case(ETAG)
                || key.eq_ignore_ascii_case(ACCEPT_RANGES)
                || key.eq_ignore_ascii_case(CACHE_CONTROL)
                || key.eq_ignore_ascii_case(CONTENT_ENCODING)
                || key.eq_ignore_ascii_case(VARY)
                || key.eq_ignore_ascii_case(CONTENT_LENGTH_LOWER))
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
