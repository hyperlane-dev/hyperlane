use super::*;

/// Borrows the last value of a lowercased HTTP request header without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header key name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let klen: usize = lower_key.len();
        for (k, v) in headers.iter() {
            if k.len() == klen && k == lower_key {
                return v.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Formats an unsigned 64-bit integer followed by `'\n'` into the tail of `buf` using 4-digit chunks without zero-initialization.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut [MaybeUninit<u8>; INT_STACK_BUF_LEN]` - Uninitialized destination stack byte buffer.
///
/// # Returns
///
/// - `usize` - Start offset in `buf` of the initialized ASCII slice ending at `INT_STACK_BUF_LEN`.
#[inline(always)]
pub(crate) fn format_u64_nl_into(
    mut value: u64,
    buf: &mut [MaybeUninit<u8>; INT_STACK_BUF_LEN],
) -> usize {
    let mut pos: usize = INT_STACK_BUF_LEN - 1;
    buf[pos].write(b'\n');
    while value >= 10_000 {
        let chunk: usize = (value % 10_000) as usize;
        value /= 10_000;
        let lo_pair: usize = (chunk % 100) * 2;
        let hi_pair: usize = (chunk / 100) * 2;
        pos -= 4;
        buf[pos].write(PROM_DEC_DIGITS_LUT[hi_pair]);
        buf[pos + 1].write(PROM_DEC_DIGITS_LUT[hi_pair + 1]);
        buf[pos + 2].write(PROM_DEC_DIGITS_LUT[lo_pair]);
        buf[pos + 3].write(PROM_DEC_DIGITS_LUT[lo_pair + 1]);
    }
    if value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(PROM_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(PROM_DEC_DIGITS_LUT[pair + 1]);
    }
    if value < 10 {
        pos -= 1;
        buf[pos].write(ASCII_ZERO + (value as u8));
    } else {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(PROM_DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(PROM_DEC_DIGITS_LUT[pair + 1]);
    }
    pos
}

/// Returns the frozen HTTP/1.1 `401 Unauthorized` wire bytes for `/metrics`.
///
/// # Returns
///
/// - `&'static [u8]` - Prebuilt HTTP/1.1 `401` wire response.
#[inline(always)]
pub(crate) fn get_metrics_401_wire() -> &'static [u8] {
    METRICS_WIRE_401.get_or_init(|| {
        let mut resp: Response = Response::default();
        resp.set_status_code(HttpStatus::Unauthorized.code())
            .set_body(&[] as &[u8]);
        resp.build().into_boxed_slice()
    })
}

/// Returns the frozen HTTP/1.1 `200 OK` header-only wire bytes for `HEAD /metrics`.
///
/// # Returns
///
/// - `&'static [u8]` - Prebuilt HTTP/1.1 `HEAD` wire response.
#[inline(always)]
pub(crate) fn get_metrics_200_head_wire() -> &'static [u8] {
    METRICS_WIRE_200_HEAD.get_or_init(|| {
        let mut resp: Response = Response::default();
        resp.set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)
            .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
            .set_body(&[] as &[u8]);
        resp.build().into_boxed_slice()
    })
}

/// Acquires a pooled Prometheus wire buffer positioned at [`METRICS_WIRE_HEADER_RESERVE`].
///
/// # Arguments
///
/// - `usize` - Estimated Prometheus body length in bytes.
///
/// # Returns
///
/// - `String` - Reusable wire buffer ready for direct Prometheus body writing.
#[inline]
pub(crate) fn take_metrics_wire_buf(est_body: usize) -> String {
    let mut buf: String = METRICS_WIRE_BUF_POOL
        .with(|pool: &RefCell<Vec<String>>| pool.borrow_mut().pop().unwrap_or_default());
    let needed: usize = METRICS_WIRE_HEADER_RESERVE.saturating_add(est_body);
    buf.clear();
    if buf.capacity() < needed {
        buf.reserve(needed);
    }
    buf.push_str(&METRICS_WIRE_RESERVE_PAD[..METRICS_WIRE_HEADER_RESERVE]);
    buf
}

/// Returns a used Prometheus wire buffer to the per-thread pool when within bounds.
///
/// # Arguments
///
/// - `String` - Wire buffer to recycle.
#[inline]
pub(crate) fn return_metrics_wire_buf(mut buf: String) {
    if buf.capacity() > METRICS_WIRE_POOL_MAX_CAP {
        return;
    }
    buf.clear();
    METRICS_WIRE_BUF_POOL.with(|pool: &RefCell<Vec<String>>| {
        let mut guard: RefMut<'_, Vec<String>> = pool.borrow_mut();
        if guard.len() < METRICS_WIRE_POOL_MAX_BUFS {
            guard.push(buf);
        }
    });
}

/// Back-fills the HTTP/1.1 `200 OK` Prometheus header in place before the body starting at [`METRICS_WIRE_HEADER_RESERVE`].
///
/// # Arguments
///
/// - `&mut str` - Pooled wire buffer whose Prometheus body begins at [`METRICS_WIRE_HEADER_RESERVE`].
///
/// # Returns
///
/// - `usize` - Start byte offset of the complete HTTP/1.1 wire response.
#[inline]
pub(crate) fn finalize_metrics_http11_wire(buf: &mut str) -> usize {
    let payload_len: usize = buf.len() - METRICS_WIRE_HEADER_RESERVE;
    let mut digits: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    let digit_start: usize = format_u64_nl_into(payload_len as u64, &mut digits);
    let digit_len: usize = (INT_STACK_BUF_LEN - 1) - digit_start;
    let len_bytes: &[u8] =
        unsafe { from_raw_parts(digits.as_ptr().add(digit_start).cast::<u8>(), digit_len) };
    let pfx: &[u8] = WIRE_HTTP11_200_PROM_PREFIX;
    let header_len: usize = pfx.len() + len_bytes.len() + WIRE_HEADER_END.len();
    let start: usize = METRICS_WIRE_HEADER_RESERVE - header_len;
    let raw: &mut [u8] = unsafe { buf.as_bytes_mut() };
    raw[start..start + pfx.len()].copy_from_slice(pfx);
    let len_start: usize = start + pfx.len();
    raw[len_start..len_start + len_bytes.len()].copy_from_slice(len_bytes);
    let end_start: usize = len_start + len_bytes.len();
    raw[end_start..METRICS_WIRE_HEADER_RESERVE].copy_from_slice(WIRE_HEADER_END);
    start
}

/// Sets `bit` in `mask` on the cold first-touch path of a worker shard.
///
/// # Arguments
///
/// - `&AtomicU32` - Shared active-shard bitmask.
/// - `u32` - Single-bit shard mask.
#[cold]
#[inline(never)]
fn mark_shard_active_cold(mask: &AtomicU32, bit: u32) {
    let _: u32 = mask.fetch_or(bit, Ordering::Release);
}

/// Marks `shard_idx` active in `mask` using a read-only fast path to avoid cross-core cache bouncing.
///
/// # Arguments
///
/// - `&AtomicU32` - Shared active-shard bitmask.
/// - `usize` - Worker shard index in `0..METRICS_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn mark_shard_active(mask: &AtomicU32, shard_idx: usize) {
    let bit: u32 = 1u32 << shard_idx;
    if (mask.load(Ordering::Relaxed) & bit) == 0 {
        mark_shard_active_cold(mask, bit);
    }
}

/// Maps an HTTP status code to its built-in status class index without hardware division.
///
/// # Arguments
///
/// - `usize` - HTTP status code.
///
/// # Returns
///
/// - `usize` - Class index (`0`=1xx, `1`=2xx, `2`=3xx, `3`=4xx, `4`=5xx, `5`=other).
#[inline(always)]
pub(crate) fn status_code_class_idx(status_code: usize) -> usize {
    if (200..300).contains(&status_code) {
        1
    } else if (400..500).contains(&status_code) {
        3
    } else if (300..400).contains(&status_code) {
        2
    } else if (500..600).contains(&status_code) {
        4
    } else if (100..200).contains(&status_code) {
        0
    } else {
        5
    }
}

/// Copies `src` bytes directly to `dst` and returns the advanced cursor pointer.
///
/// # Arguments
///
/// - `*mut u8` - Destination raw buffer cursor with sufficient remaining capacity.
/// - `&[u8]` - Source byte slice to copy.
///
/// # Returns
///
/// - `*mut u8` - Advanced cursor pointer (`dst.add(src.len())`).
#[inline(always)]
pub(crate) unsafe fn write_bytes_raw(dst: *mut u8, src: &[u8]) -> *mut u8 {
    let len: usize = src.len();
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dst, len);
        dst.add(len)
    }
}

/// Formats `value` followed by `'\n'` directly to `dst` and returns the advanced cursor pointer.
///
/// # Arguments
///
/// - `*mut u8` - Destination raw buffer cursor with at least `24` bytes available.
/// - `u64` - Unsigned integer to format.
///
/// # Returns
///
/// - `*mut u8` - Advanced cursor pointer.
#[inline(always)]
pub(crate) unsafe fn write_u64_nl_raw(dst: *mut u8, value: u64) -> *mut u8 {
    if value < 100 {
        let s: &[u8] = PROM_DEC_0_99_NL[value as usize].as_bytes();
        return unsafe { write_bytes_raw(dst, s) };
    }
    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] = [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    let pos: usize = format_u64_nl_into(value, &mut buf);
    let len: usize = INT_STACK_BUF_LEN - pos;
    unsafe {
        copy_nonoverlapping(buf.as_ptr().add(pos).cast::<u8>(), dst, len);
        dst.add(len)
    }
}

/// Formats signed `value` followed by `'\n'` directly to `dst` and returns the advanced cursor pointer.
///
/// # Arguments
///
/// - `*mut u8` - Destination raw buffer cursor with at least `24` bytes available.
/// - `i64` - Signed integer to format.
///
/// # Returns
///
/// - `*mut u8` - Advanced cursor pointer.
#[inline(always)]
pub(crate) unsafe fn write_i64_nl_raw(mut dst: *mut u8, value: i64) -> *mut u8 {
    if value < 0 {
        unsafe {
            dst.write(b'-');
            dst = dst.add(1);
        }
    }
    unsafe { write_u64_nl_raw(dst, value.unsigned_abs()) }
}

/// Appends an unsigned 64-bit integer followed by `'\n'` to `out` using LUT fast paths.
///
/// # Arguments
///
/// - `u64` - Unsigned integer to format.
/// - `&mut String` - Destination text buffer.
#[inline(always)]
pub(crate) fn push_u64_nl(value: u64, out: &mut String) {
    if value < 100 {
        out.push_str(PROM_DEC_0_99_NL[value as usize]);
        return;
    }
    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] = [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    let pos: usize = format_u64_nl_into(value, &mut buf);
    let formatted: &[u8] =
        unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), INT_STACK_BUF_LEN - pos) };
    out.push_str(unsafe { from_utf8_unchecked(formatted) });
}

/// Appends a signed 64-bit integer followed by `'\n'` to `out` without `fmt::Arguments` overhead.
///
/// # Arguments
///
/// - `i64` - Signed integer to format.
/// - `&mut String` - Destination text buffer.
#[inline(always)]
pub(crate) fn push_i64_nl(value: i64, out: &mut String) {
    if value < 0 {
        out.push('-');
    }
    push_u64_nl(value.unsigned_abs(), out);
}

/// Writes integer-nanosecond duration sum formatted as decimal seconds followed by `'\n'` directly to `dst`.
///
/// # Arguments
///
/// - `*mut u8` - Destination raw buffer cursor with at least `36` bytes remaining.
/// - `u128` - Total duration accumulated in integer nanoseconds.
///
/// # Returns
///
/// - `*mut u8` - Advanced destination cursor pointer.
#[inline(always)]
pub(crate) unsafe fn write_duration_nanos_nl_raw(dst: *mut u8, nanos: u128) -> *mut u8 {
    if nanos == 0 {
        return unsafe { write_bytes_raw(dst, PROM_DEC_0_99_NL[0].as_bytes()) };
    }
    let secs: u64 = (nanos / 1_000_000_000) as u64;
    let rem: u32 = (nanos % 1_000_000_000) as u32;
    if rem == 0 {
        return unsafe { write_u64_nl_raw(dst, secs) };
    }
    let mut buf: [MaybeUninit<u8>; 36] = [const { MaybeUninit::uninit() }; 36];
    let int_start: usize = format_u64_nl_into(secs, unsafe {
        &mut *(buf
            .as_mut_ptr()
            .cast::<[MaybeUninit<u8>; INT_STACK_BUF_LEN]>())
    });
    let dot_pos: usize = INT_STACK_BUF_LEN - 1;
    buf[dot_pos].write(b'.');
    let d0: u8 = ASCII_ZERO + ((rem / 100_000_000) as u8);
    let r8: usize = (rem % 100_000_000) as usize;
    let hi4: usize = r8 / 10_000;
    let lo4: usize = r8 % 10_000;
    let p1: usize = (hi4 / 100) * 2;
    let p2: usize = (hi4 % 100) * 2;
    let p3: usize = (lo4 / 100) * 2;
    let p4: usize = (lo4 % 100) * 2;
    buf[dot_pos + 1].write(d0);
    buf[dot_pos + 2].write(PROM_DEC_DIGITS_LUT[p1]);
    buf[dot_pos + 3].write(PROM_DEC_DIGITS_LUT[p1 + 1]);
    buf[dot_pos + 4].write(PROM_DEC_DIGITS_LUT[p2]);
    buf[dot_pos + 5].write(PROM_DEC_DIGITS_LUT[p2 + 1]);
    buf[dot_pos + 6].write(PROM_DEC_DIGITS_LUT[p3]);
    buf[dot_pos + 7].write(PROM_DEC_DIGITS_LUT[p3 + 1]);
    buf[dot_pos + 8].write(PROM_DEC_DIGITS_LUT[p4]);
    buf[dot_pos + 9].write(PROM_DEC_DIGITS_LUT[p4 + 1]);
    let mut end: usize = dot_pos + 10;
    while unsafe { buf[end - 1].assume_init() } == ASCII_ZERO {
        end -= 1;
    }
    buf[end].write(b'\n');
    end += 1;
    let len: usize = end - int_start;
    unsafe {
        copy_nonoverlapping(buf.as_ptr().add(int_start).cast::<u8>(), dst, len);
        dst.add(len)
    }
}

/// Appends built-in duration sum formatted as decimal seconds followed by `'\n'`, fast-pathing integer nanoseconds.
///
/// # Arguments
///
/// - `u128` - Total duration accumulated in integer nanoseconds.
/// - `u64` - IEEE-754 bit pattern of overflow `f64` duration sum.
/// - `&mut String` - Destination text buffer.
#[inline]
pub(crate) fn push_duration_sum_nl(nanos: u128, extra_bits: u64, out: &mut String) {
    if extra_bits != 0 {
        let dur_sum_secs: f64 = ((nanos as f64) / NANOS_PER_SEC_F64) + f64::from_bits(extra_bits);
        push_f64_nl(dur_sum_secs, out);
        return;
    }
    let vec: &mut Vec<u8> = unsafe { out.as_mut_vec() };
    vec.reserve(36);
    let start_ptr: *mut u8 = unsafe { vec.as_mut_ptr().add(vec.len()) };
    let end_ptr: *mut u8 = unsafe { write_duration_nanos_nl_raw(start_ptr, nanos) };
    let new_len: usize = unsafe { end_ptr.offset_from(vec.as_ptr()) as usize };
    unsafe {
        vec.set_len(new_len);
    }
}

/// Appends a floating-point sum followed by `'\n'` to `out`, fast-pathing exact zero and integers.
///
/// # Arguments
///
/// - `f64` - Floating-point value to format.
/// - `&mut String` - Destination text buffer.
#[inline(always)]
pub(crate) fn push_f64_nl(value: f64, out: &mut String) {
    if value == 0.0 {
        out.push_str(PROM_DEC_0_99_NL[0]);
        return;
    }
    if value > 0.0 && value < MAX_EXACT_F64_INT && value.fract() == 0.0 {
        push_u64_nl(value as u64, out);
        return;
    }
    let _: fmt::Result = writeln!(out, "{value}");
}

/// Compares two byte slices in constant time using 16-byte overlapping-tail SIMD XOR accumulation.
///
/// # Arguments
///
/// - `&[u8]` - First byte slice.
/// - `&[u8]` - Second byte slice.
///
/// # Returns
///
/// - `bool` - `true` iff both slices match identically.
#[inline(never)]
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let len: usize = a.len();
    if len != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let mut acc: uint8x16_t = unsafe { veorq_u8(vld1q_u8(a.as_ptr()), vld1q_u8(b.as_ptr())) };
        i = 16;
        while i + 16 <= len {
            let x: uint8x16_t =
                unsafe { veorq_u8(vld1q_u8(a.as_ptr().add(i)), vld1q_u8(b.as_ptr().add(i))) };
            acc = unsafe { vorrq_u8(acc, x) };
            i += 16;
        }
        if i < len {
            let tail: usize = len - 16;
            let x: uint8x16_t = unsafe {
                veorq_u8(
                    vld1q_u8(a.as_ptr().add(tail)),
                    vld1q_u8(b.as_ptr().add(tail)),
                )
            };
            acc = unsafe { vorrq_u8(acc, x) };
        }
        return black_box(unsafe { vmaxvq_u8(acc) }) == 0;
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let mut acc: __m128i = unsafe { _mm_setzero_si128() };
        while i + 16 <= len {
            let va: __m128i = unsafe { _mm_loadu_si128(a.as_ptr().add(i).cast::<__m128i>()) };
            let vb: __m128i = unsafe { _mm_loadu_si128(b.as_ptr().add(i).cast::<__m128i>()) };
            acc = unsafe { _mm_or_si128(acc, _mm_xor_si128(va, vb)) };
            i += 16;
        }
        if i < len {
            let tail: usize = len - 16;
            let va: __m128i = unsafe { _mm_loadu_si128(a.as_ptr().add(tail).cast::<__m128i>()) };
            let vb: __m128i = unsafe { _mm_loadu_si128(b.as_ptr().add(tail).cast::<__m128i>()) };
            acc = unsafe { _mm_or_si128(acc, _mm_xor_si128(va, vb)) };
        }
        let eq_mask: i32 = unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_setzero_si128())) };
        return black_box(eq_mask) == 0xFFFF;
    }
    if len >= 8 {
        let lo: u64 = unsafe {
            read_unaligned(a.as_ptr().cast::<u64>()) ^ read_unaligned(b.as_ptr().cast::<u64>())
        };
        let hi: u64 = unsafe {
            read_unaligned(a.as_ptr().add(len - 8).cast::<u64>())
                ^ read_unaligned(b.as_ptr().add(len - 8).cast::<u64>())
        };
        return black_box(lo | hi) == 0;
    }
    if len >= 4 {
        let lo: u32 = unsafe {
            read_unaligned(a.as_ptr().cast::<u32>()) ^ read_unaligned(b.as_ptr().cast::<u32>())
        };
        let hi: u32 = unsafe {
            read_unaligned(a.as_ptr().add(len - 4).cast::<u32>())
                ^ read_unaligned(b.as_ptr().add(len - 4).cast::<u32>())
        };
        return black_box(lo | hi) == 0;
    }
    while i < len {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    black_box(diff) == 0
}

/// Checks optional `Authorization: Bearer <token>` header against `expected_token`.
///
/// # Arguments
///
/// - `&Context` - Incoming request context.
/// - `Option<&str>` - Expected secret bearer token (`None` permits public scrape).
///
/// # Returns
///
/// - `bool` - `true` when access to `/metrics` is authorized.
#[inline]
pub(crate) fn is_scrape_authorized(ctx: &Context, expected_token: Option<&str>) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let Some(header) = request_header_back(ctx.get_request(), AUTHORIZATION) else {
        return false;
    };
    let trimmed: &str = header.trim();
    if trimmed.len() < PREFIX_BEARER.len() {
        return false;
    }
    let (scheme, token): (&str, &str) = trimmed.split_at(PREFIX_BEARER.len());
    scheme.eq_ignore_ascii_case(PREFIX_BEARER)
        && constant_time_eq(token.trim().as_bytes(), expected.as_bytes())
}

/// Atomically adds `delta` to an `f64` stored in `target` via IEEE-754 bit CAS loop.
///
/// # Arguments
///
/// - `&AtomicU64` - Atomic bit storage holding `f64::to_bits`.
/// - `f64` - Floating-point increment.
#[inline(always)]
pub(crate) fn atomic_f64_add(target: &AtomicU64, delta: f64) {
    let _: Result<u64, u64> =
        target.try_update(Ordering::Relaxed, Ordering::Relaxed, |observed: u64| {
            Some((f64::from_bits(observed) + delta).to_bits())
        });
}

/// Returns a stable per-thread shard index in `0..METRICS_SHARD_COUNT`.
///
/// # Returns
///
/// - `usize` - Thread-local built-in metrics shard index.
#[inline(always)]
pub(crate) fn worker_metrics_shard_index() -> usize {
    WORKER_METRICS_SHARD.with(|shard: &usize| *shard)
}

/// Inserts the initial request start timestamp slot into `attrs` on the first request of a connection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `Instant` - Request start timestamp.
#[cold]
#[inline(never)]
fn insert_metrics_started_at(attrs: &mut HashMap<String, ArcAnySendSync>, started: Instant) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_METRICS_STARTED_AT_MAP_KEY.to_owned(),
        Arc::new(started),
    );
}

/// Stores the request entry `Instant` in `ctx`, reusing any unique existing `Arc` slot and bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&mut Context` - Incoming request context.
/// - `Instant` - Request start timestamp.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn put_metrics_started_at(ctx: &mut Context, started: Instant) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let kb: &[u8] = ATTR_METRICS_STARTED_AT_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&mut ArcAnySendSync> = None;
            for (k, v) in attrs.iter_mut() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get_mut(ATTR_METRICS_STARTED_AT_MAP_KEY)
        };
        if let Some(slot) = slot_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<Instant>()
            {
                *existing = started;
                return;
            }
            *slot = Arc::new(started);
            return;
        }
    }
    insert_metrics_started_at(attrs, started);
}

/// Reads the request entry `Instant` from `ctx` without key formatting, bypassing SipHash on small maps.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<Instant>` - Stored request start timestamp, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_metrics_started_at(ctx: &Context) -> Option<Instant> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_METRICS_STARTED_AT_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return v.downcast_ref::<Instant>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_METRICS_STARTED_AT_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>())
        .copied()
}
