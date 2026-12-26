use super::*;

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
        let h: u8 = BYTE_ZERO + (value / 100) as u8;
        let pair: usize = (value % 100) * 2;
        let buf: [u8; 3] = [h, DEC_DIGITS_LUT[pair], DEC_DIGITS_LUT[pair + 1]];
        out.extend_from_slice(&buf);
        return;
    }
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let mut pos: usize = 20;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        digits[pos].write(DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        pos -= 2;
        digits[pos].write(DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        digits[pos].write(BYTE_ZERO + value as u8);
    }
    let formatted: &[u8] =
        unsafe { slice::from_raw_parts(digits.as_ptr().add(pos).cast::<u8>(), 20 - pos) };
    out.extend_from_slice(formatted);
}

/// Finds the byte offset of the first JSON-escapable byte (`< 0x20`, `'"'`, or `'\\'`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Remaining UTF-8 input slice.
///
/// # Returns
///
/// - `usize` - Byte offset of the first byte requiring escaping, or `bytes.len()` when clean.
#[inline(always)]
pub(crate) fn find_json_escape_offset(bytes: &[u8]) -> usize {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(BYTE_QUOTE) };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(BYTE_BACKSLASH) };
        let v_ctrl: uint8x16_t = unsafe { vdupq_n_u8(BYTE_CONTROL_LIMIT) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vceqq_u8(chunk, v_quote), vceqq_u8(chunk, v_bs)),
                    vcltq_u8(chunk, v_ctrl),
                )
            };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return i + ((nibbles.trailing_zeros() as usize) >> 2);
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_quote: __m128i = unsafe { _mm_set1_epi8(BYTE_QUOTE as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(BYTE_BACKSLASH as i8) };
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_ctrl_biased: __m128i =
            unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_CONTROL_LIMIT as i8)) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_quote), _mm_cmpeq_epi8(chunk, v_bs)),
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_ctrl_biased),
                )
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return i + (mask.trailing_zeros() as usize);
            }
            i += 16;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if b < BYTE_CONTROL_LIMIT || b == BYTE_QUOTE || b == BYTE_BACKSLASH {
            return i;
        }
        i += 1;
    }
    len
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
    let len: usize = bytes.len();
    while start < len {
        let rel: usize = find_json_escape_offset(&bytes[start..]);
        let idx: usize = start + rel;
        if rel > 0 {
            out.extend_from_slice(&bytes[start..idx]);
        }
        if idx >= len {
            break;
        }
        let b: u8 = bytes[idx];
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
        && title == ProblemDetails::default_title_for_status(status)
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
