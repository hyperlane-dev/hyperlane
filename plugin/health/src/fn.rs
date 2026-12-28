use super::*;

/// Formats an unsigned 64-bit integer into `digits` without prior zero-initialization.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; 20]` - Uninitialized stack digit buffer.
///
/// # Returns
///
/// - `&[u8]` - Initialized ASCII decimal digit slice inside `digits`.
#[inline(always)]
pub(crate) fn format_u64_uninit(mut value: u64, digits: &mut [MaybeUninit<u8>; 20]) -> &[u8] {
    let mut pos: usize = 20;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        digits[pos].write(DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        digits[pos].write(DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        digits[pos].write(b'0' + (value as u8));
    }
    unsafe { from_raw_parts(digits.as_ptr().add(pos).cast::<u8>(), 20 - pos) }
}

/// Finds the first byte offset in `bytes` requiring JSON string escaping (`< 0x20`, `"` or `\`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Valid UTF-8 input slice.
///
/// # Returns
///
/// - `Option<usize>` - First byte index requiring escaping, or `None` when clean.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_json_escape_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_q: uint8x16_t = unsafe { vdupq_n_u8(b'"') };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(b'\\') };
        loop {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let hit: uint8x16_t = unsafe {
                vorrq_u8(
                    vcltq_u8(chunk, v_sp),
                    vorrq_u8(vceqq_u8(chunk, v_q), vceqq_u8(chunk, v_bs)),
                )
            };
            if unsafe { vmaxvq_u8(hit) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(hit), 4)),
                        0,
                    )
                };
                return Some(i + ((nibbles.trailing_zeros() as usize) >> 2));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x20)) };
        let v_q: __m128i = unsafe { _mm_set1_epi8(b'"' as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(b'\\' as i8) };
        loop {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let hit: __m128i = unsafe {
                _mm_or_si128(
                    _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_lo),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_q), _mm_cmpeq_epi8(chunk, v_bs)),
                )
            };
            let mask: i32 = unsafe { _mm_movemask_epi8(hit) };
            if mask != 0 {
                return Some(i + (mask.trailing_zeros() as usize));
            }
            if i + 16 >= len {
                return None;
            }
            i += 16;
            if i + 16 > len {
                i = len - 16;
            }
        }
    }
    if len >= 8 {
        let w0: u64 = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let w1: u64 = u64::from_ne_bytes([
            bytes[len - 8],
            bytes[len - 7],
            bytes[len - 6],
            bytes[len - 5],
            bytes[len - 4],
            bytes[len - 3],
            bytes[len - 2],
            bytes[len - 1],
        ]);
        let q0: u64 = w0 ^ SWAR_QUOTE;
        let bs0: u64 = w0 ^ SWAR_BACKSLASH;
        let bad0: u64 = ((w0 & SWAR_HIGH_BITS)
            | (w0.wrapping_sub(SWAR_SPACE) & !w0 & SWAR_HIGH_BITS))
            | ((q0.wrapping_sub(SWAR_ONES) & !q0 & SWAR_HIGH_BITS)
                | (bs0.wrapping_sub(SWAR_ONES) & !bs0 & SWAR_HIGH_BITS));
        let q1: u64 = w1 ^ SWAR_QUOTE;
        let bs1: u64 = w1 ^ SWAR_BACKSLASH;
        let bad1: u64 = ((w1 & SWAR_HIGH_BITS)
            | (w1.wrapping_sub(SWAR_SPACE) & !w1 & SWAR_HIGH_BITS))
            | ((q1.wrapping_sub(SWAR_ONES) & !q1 & SWAR_HIGH_BITS)
                | (bs1.wrapping_sub(SWAR_ONES) & !bs1 & SWAR_HIGH_BITS));
        if (bad0 | bad1) == 0 {
            return None;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if b < 0x20 || b == b'"' || b == b'\\' {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Computes a 2-byte mixed 256-bit prefilter index from byte 1 and the last byte of `bytes` (`len >= 2`).
///
/// # Arguments
///
/// - `&[u8]` - Probe path bytes with length `>= 2`.
///
/// # Returns
///
/// - `usize` - Bit index in `0..256`.
#[inline(always)]
pub(crate) fn probe_path_mix_bit(bytes: &[u8]) -> usize {
    (usize::from(bytes[1])
        .wrapping_mul(31)
        .wrapping_add(usize::from(bytes[bytes.len() - 1])))
        & 0xFF
}

/// Builds 64-bit length and 256-bit 2-byte mixed prefilter masks over the three health probe paths.
///
/// # Arguments
///
/// - `&HealthConfig` - Configured health, liveness, and readiness endpoint paths.
///
/// # Returns
///
/// - `(u64, bool, [u64; 4], bool)` - `(len_mask, has_long, byte1_mask, has_short)`.
pub(crate) fn build_probe_route_masks(config: &HealthConfig) -> (u64, bool, [u64; 4], bool) {
    let paths: [&str; 3] = [
        config.get_live_path().as_str(),
        config.get_ready_path().as_str(),
        config.get_health_path().as_str(),
    ];
    let mut len_mask: u64 = 0;
    let mut has_long: bool = false;
    let mut byte1_mask: [u64; 4] = [0u64; 4];
    let mut has_short: bool = false;
    for path in paths {
        let bytes: &[u8] = path.as_bytes();
        let len: usize = bytes.len();
        if len < 64 {
            len_mask |= 1u64 << len;
        } else {
            has_long = true;
        }
        if len <= 1 {
            has_short = true;
        } else {
            let bit: usize = probe_path_mix_bit(bytes);
            byte1_mask[bit >> 6] |= 1u64 << (bit & 63);
        }
    }
    (len_mask, has_long, byte1_mask, has_short)
}

/// Appends `text` as a JSON-escaped quoted string directly into `out` using 16-byte SIMD fast scanning.
///
/// # Arguments
///
/// - `&str` - Valid UTF-8 text to serialize.
/// - `&mut Vec<u8>` - Destination JSON output buffer.
#[inline]
pub(crate) fn write_json_str(text: &str, out: &mut Vec<u8>) {
    let bytes: &[u8] = text.as_bytes();
    out.push(b'"');
    let mut start: usize = 0;
    while start < bytes.len() {
        let Some(rel) = find_json_escape_simd(&bytes[start..]) else {
            out.extend_from_slice(&bytes[start..]);
            break;
        };
        let idx: usize = start + rel;
        if rel > 0 {
            out.extend_from_slice(&bytes[start..idx]);
        }
        let b: u8 = bytes[idx];
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            0x08 => out.extend_from_slice(b"\\b"),
            0x0C => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            _ => {
                out.extend_from_slice(JSON_UNICODE_PREFIX);
                out.push(HEX_DIGITS[usize::from(b >> 4)]);
                out.push(HEX_DIGITS[usize::from(b & 0x0F)]);
            }
        }
        start = idx + 1;
    }
    out.push(b'"');
}

/// Serializes a [`HealthReport`] directly into compact JSON bytes without `serde_json` overhead.
///
/// # Arguments
///
/// - `&HealthReport` - Evaluated health report.
///
/// # Returns
///
/// - `Vec<u8>` - Compact UTF-8 JSON bytes matching `serde_json::to_vec`.
#[inline]
pub(crate) fn serialize_health_report_json(report: &HealthReport) -> Vec<u8> {
    let checks: &[CheckReport] = report.get_checks();
    let prefix: &[u8] = match (report.get_status(), report.get_draining()) {
        (HealthStatus::Up, false) => JSON_REPORT_UP_FALSE,
        (HealthStatus::Up, true) => JSON_REPORT_UP_TRUE,
        (HealthStatus::Degraded, false) => JSON_REPORT_DEGRADED_FALSE,
        (HealthStatus::Degraded, true) => JSON_REPORT_DEGRADED_TRUE,
        (HealthStatus::Down, false) => JSON_REPORT_DOWN_FALSE,
        (HealthStatus::Down, true) => JSON_REPORT_DOWN_TRUE,
    };
    let mut cap: usize = prefix.len() + 2;
    for check in checks.iter() {
        let CheckReport { name, detail, .. } = check;
        cap += 48 + name.len() + detail.as_ref().map_or(0, |d: &String| d.len() + 12);
    }
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    out.extend_from_slice(prefix);
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    for (idx, check) in checks.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        let CheckReport {
            name,
            status,
            detail,
            latency_ms,
        } = check;
        out.extend_from_slice(JSON_CHECK_NAME);
        write_json_str(name.as_str(), &mut out);
        let status_bytes: &[u8] = match *status {
            HealthStatus::Up => JSON_CHECK_STATUS_UP,
            HealthStatus::Degraded => JSON_CHECK_STATUS_DEGRADED,
            HealthStatus::Down => JSON_CHECK_STATUS_DOWN,
        };
        out.extend_from_slice(status_bytes);
        if let Some(detail_str) = detail {
            out.extend_from_slice(JSON_CHECK_DETAIL);
            write_json_str(detail_str.as_str(), &mut out);
        }
        out.extend_from_slice(JSON_CHECK_LATENCY);
        let lat_bytes: &[u8] = format_u64_uninit(*latency_ms, &mut digits);
        out.extend_from_slice(lat_bytes);
        out.push(b'}');
    }
    out.extend_from_slice(b"]}");
    out
}

/// Prebuilds an owned HTTP/1.1 wire response directly from frozen status headers and `Content-Length`.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`200` or `503`).
/// - `&[u8]` - Serialized JSON response body.
///
/// # Returns
///
/// - `Vec<u8>` - Prebuilt wire bytes ready for direct `stream.try_send`.
#[inline]
pub(crate) fn build_health_http11_wire_vec(status_code: usize, json_body: &[u8]) -> Vec<u8> {
    let prefix: &[u8] = if status_code == HttpStatus::ServiceUnavailable.code() {
        WIRE_HEALTH_503_PREFIX
    } else {
        WIRE_HEALTH_200_PREFIX
    };
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let len_bytes: &[u8] = format_u64_uninit(json_body.len() as u64, &mut digits);
    let total_len: usize = prefix.len() + len_bytes.len() + WIRE_HEADER_END.len() + json_body.len();
    let mut wire: Vec<u8> = Vec::with_capacity(total_len);
    wire.extend_from_slice(prefix);
    wire.extend_from_slice(len_bytes);
    wire.extend_from_slice(WIRE_HEADER_END);
    wire.extend_from_slice(json_body);
    wire
}

/// Prebuilds a shared HTTP/1.1 wire response directly from frozen status headers and `Content-Length`.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`200` or `503`).
/// - `&[u8]` - Serialized JSON response body.
///
/// # Returns
///
/// - `Arc<[u8]>` - Prebuilt wire bytes ready for direct `stream.try_send`.
#[inline]
pub(crate) fn build_health_http11_wire(status_code: usize, json_body: &[u8]) -> Arc<[u8]> {
    Arc::from(build_health_http11_wire_vec(status_code, json_body))
}

/// Returns the frozen static HTTP/1.1 `HEAD` probe wire frame for `status_code`.
///
/// # Arguments
///
/// - `usize` - HTTP status code (`200` or `503`).
///
/// # Returns
///
/// - `&'static [u8]` - Frozen zero-allocation HTTP/1.1 `HEAD` frame.
#[inline(always)]
pub(crate) fn health_http11_head_wire(status_code: usize) -> &'static [u8] {
    if status_code == HttpStatus::ServiceUnavailable.code() {
        WIRE_HEALTH_503_HEAD
    } else {
        WIRE_HEALTH_200_HEAD
    }
}

/// Builds a [`CachedHealthSnapshot`] containing pre-serialized JSON and HTTP/1.1 GET/HEAD wire buffers.
///
/// # Arguments
///
/// - `HealthReport` - Evaluated health report.
/// - `u64` - Capture timestamp in milliseconds since [`HealthRegistry::epoch`].
///
/// # Returns
///
/// - `Arc<CachedHealthSnapshot>` - Shared immutable cached snapshot.
pub(crate) fn build_cached_snapshot(
    report: HealthReport,
    captured_ms: u64,
) -> Arc<CachedHealthSnapshot> {
    let status_code: usize = if report.get_status() == HealthStatus::Down {
        HttpStatus::ServiceUnavailable.code()
    } else {
        HttpStatus::Ok.code()
    };
    let json_vec: Vec<u8> = serialize_health_report_json(&report);
    let http11_wire: Arc<[u8]> = build_health_http11_wire(status_code, &json_vec);
    let http11_head_wire: &'static [u8] = health_http11_head_wire(status_code);
    Arc::new(CachedHealthSnapshot {
        captured_ms,
        report,
        json_bytes: Arc::from(json_vec),
        status_code,
        http11_wire,
        http11_head_wire,
    })
}

/// Sends a probe JSON response through `Context` for HTTP/2, HTTP/3, or pre-populated response headers.
///
/// # Arguments
///
/// - `&mut Stream` - Connection stream.
/// - `&mut Context` - Request context.
/// - `usize` - HTTP status code (`200` or `503`).
/// - `&[u8]` - Response body bytes (empty on `HEAD`).
#[cold]
#[inline(never)]
pub(crate) async fn send_health_response_fallback(
    stream: &mut Stream,
    ctx: &mut Context,
    status_code: usize,
    body: &[u8],
) {
    ctx.get_mut_response()
        .set_status_code(status_code)
        .set_header(CONTENT_TYPE, APPLICATION_JSON)
        .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .set_body(body);
    let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
}
