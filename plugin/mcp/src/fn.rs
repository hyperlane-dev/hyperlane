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
#[inline(always)]
pub(crate) fn request_header_back<'a>(req: &'a Request, lower_key: &str) -> Option<&'a str> {
    let headers: &RequestHeaders = req.get_headers();
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= MCP_SMALL_HEADER_MAP_CAP {
        let klen: usize = lower_key.len();
        for (k, vals) in headers {
            if k.len() == klen && k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Decodes 16 lowercase ASCII hex digits at `ptr` into a big-endian `u64` using 16-byte SIMD.
///
/// # Safety
///
/// `ptr` must be valid for 16 readable bytes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 ASCII hex bytes.
///
/// # Returns
///
/// - `Option<u64>` - Decoded 64-bit big-endian integer, or `None` on non-lowercase-hex bytes.
#[cfg(target_arch = "aarch64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn decode_hex16_be_u64(ptr: *const u8) -> Option<u64> {
    unsafe {
        let v: uint8x16_t = vld1q_u8(ptr);
        let v_0: uint8x16_t = vdupq_n_u8(b'0');
        let v_9: uint8x16_t = vdupq_n_u8(b'9');
        let v_a: uint8x16_t = vdupq_n_u8(b'a');
        let v_f: uint8x16_t = vdupq_n_u8(b'f');
        let is_dig: uint8x16_t = vandq_u8(vcgeq_u8(v, v_0), vcleq_u8(v, v_9));
        let is_hex: uint8x16_t = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_f));
        if vminvq_u8(vorrq_u8(is_dig, is_hex)) == 0 {
            return None;
        }
        let v_a_m10: uint8x16_t = vdupq_n_u8(b'a' - 10);
        let nibs: uint8x16_t = vbslq_u8(is_dig, vsubq_u8(v, v_0), vsubq_u8(v, v_a_m10));
        let hi_nibs: uint8x16_t = vuzp1q_u8(nibs, nibs);
        let lo_nibs: uint8x16_t = vuzp2q_u8(nibs, nibs);
        let packed: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(hi_nibs), lo_nibs);
        let raw_le: u64 = vgetq_lane_u64::<0>(vreinterpretq_u64_u8(packed));
        Some(raw_le.swap_bytes())
    }
}

/// Decodes 16 lowercase ASCII hex digits at `ptr` into a big-endian `u64` using 16-byte SSE2.
///
/// # Safety
///
/// `ptr` must be valid for 16 readable bytes.
///
/// # Arguments
///
/// - `*const u8` - Pointer to 16 ASCII hex bytes.
///
/// # Returns
///
/// - `Option<u64>` - Decoded 64-bit big-endian integer, or `None` on non-lowercase-hex bytes.
#[cfg(target_arch = "x86_64")]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
unsafe fn decode_hex16_be_u64(ptr: *const u8) -> Option<u64> {
    unsafe {
        let v: __m128i = _mm_loadu_si128(ptr.cast::<__m128i>());
        let is_dig: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(v, _mm_set1_epi8((b'0' - 1) as i8)),
            _mm_cmplt_epi8(v, _mm_set1_epi8((b'9' + 1) as i8)),
        );
        let is_hex: __m128i = _mm_and_si128(
            _mm_cmpgt_epi8(v, _mm_set1_epi8((b'a' - 1) as i8)),
            _mm_cmplt_epi8(v, _mm_set1_epi8((b'f' + 1) as i8)),
        );
        if _mm_movemask_epi8(_mm_or_si128(is_dig, is_hex)) != 0xFFFF {
            return None;
        }
        let d_nibs: __m128i = _mm_and_si128(is_dig, _mm_sub_epi8(v, _mm_set1_epi8(b'0' as i8)));
        let h_nibs: __m128i =
            _mm_andnot_si128(is_dig, _mm_sub_epi8(v, _mm_set1_epi8((b'a' - 10) as i8)));
        let nibs: __m128i = _mm_or_si128(d_nibs, h_nibs);
        let lo_q: u64 = _mm_cvtsi128_si64(nibs) as u64;
        let hi_q: u64 = _mm_cvtsi128_si64(_mm_srli_si128::<8>(nibs)) as u64;
        let pack_pair: fn(u64) -> u32 = |q: u64| -> u32 {
            let merged: u64 =
                ((q & 0x00FF_00FF_00FF_00FF) << 4) | ((q >> 8) & 0x00FF_00FF_00FF_00FF);
            let p0: u32 = (merged & 0xFF) as u32;
            let p1: u32 = ((merged >> 16) & 0xFF) as u32;
            let p2: u32 = ((merged >> 32) & 0xFF) as u32;
            let p3: u32 = ((merged >> 48) & 0xFF) as u32;
            (p0 << 24) | (p1 << 16) | (p2 << 8) | p3
        };
        let top: u32 = pack_pair(lo_q);
        let bot: u32 = pack_pair(hi_q);
        Some((u64::from(top) << 32) | u64::from(bot))
    }
}

/// Decodes a minted MCP session identifier (`"mcp-sess-"` + 32 lowercase hex digits) into its 128-bit key.
///
/// # Arguments
///
/// - `&str` - Candidate session identifier from the `Mcp-Session-Id` header.
///
/// # Returns
///
/// - `Option<u128>` - Decoded 128-bit session key, or `None` if malformed.
#[inline(always)]
pub(crate) fn parse_mcp_session_key(session_id: &str) -> Option<u128> {
    let bytes: &[u8] = session_id.as_bytes();
    if bytes.len() != MCP_SESSION_ID_LEN || !bytes.starts_with(MCP_SESSION_PREFIX.as_bytes()) {
        return None;
    }
    let hex: &[u8] = &bytes[MCP_SESSION_PREFIX.len()..];
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    {
        // SAFETY: `hex.len() == 32` is guaranteed by `MCP_SESSION_ID_LEN`.
        let hi: u64 = unsafe { decode_hex16_be_u64(hex.as_ptr()) }?;
        let lo: u64 = unsafe { decode_hex16_be_u64(hex.as_ptr().add(16)) }?;
        Some((u128::from(hi) << 64) | u128::from(lo))
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, _): (&[[u8; 4]], &[u8]) = hex.as_chunks::<4>();
        let mut hi: u64 = 0;
        let mut lo: u64 = 0;
        let mut err: u8 = 0;
        for chunk in &chunks[..4] {
            let a: u8 = MCP_HEX_DECODE_LUT[chunk[0] as usize];
            let b: u8 = MCP_HEX_DECODE_LUT[chunk[1] as usize];
            let c: u8 = MCP_HEX_DECODE_LUT[chunk[2] as usize];
            let d: u8 = MCP_HEX_DECODE_LUT[chunk[3] as usize];
            err |= (a | b) | (c | d);
            hi = (hi << 16)
                | (u64::from(a & 0x0F) << 12)
                | (u64::from(b & 0x0F) << 8)
                | (u64::from(c & 0x0F) << 4)
                | u64::from(d & 0x0F);
        }
        for chunk in &chunks[4..8] {
            let a: u8 = MCP_HEX_DECODE_LUT[chunk[0] as usize];
            let b: u8 = MCP_HEX_DECODE_LUT[chunk[1] as usize];
            let c: u8 = MCP_HEX_DECODE_LUT[chunk[2] as usize];
            let d: u8 = MCP_HEX_DECODE_LUT[chunk[3] as usize];
            err |= (a | b) | (c | d);
            lo = (lo << 16)
                | (u64::from(a & 0x0F) << 12)
                | (u64::from(b & 0x0F) << 8)
                | (u64::from(c & 0x0F) << 4)
                | u64::from(d & 0x0F);
        }
        if (err & 0xF0) != 0 {
            return None;
        }
        Some((u128::from(hi) << 64) | u128::from(lo))
    }
}

/// Computes the shard index for a decoded 128-bit MCP session key in O(1) time.
///
/// # Arguments
///
/// - `u128` - Decoded 128-bit session key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..MCP_SESSION_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn mcp_session_shard_index(session_key: u128) -> usize {
    (((session_key as u64) ^ ((session_key >> 64) as u64)) as usize) & (MCP_SESSION_SHARD_COUNT - 1)
}

/// Applies one SplitMix64 avalanche step to `x`.
///
/// # Arguments
///
/// - `u64` - Input state value.
///
/// # Returns
///
/// - `u64` - Mixed 64-bit output.
#[inline(always)]
pub(crate) fn mix_splitmix64(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(SPLITMIX_MUL1);
    x = (x ^ (x >> 27)).wrapping_mul(SPLITMIX_MUL2);
    x ^ (x >> 31)
}

/// Generates a process-unique 64-bit seed from wall-clock nanoseconds, PID, and stack ASLR entropy.
///
/// # Returns
///
/// - `u64` - Non-trivial per-registry entropy seed.
pub(crate) fn mcp_random_seed() -> u64 {
    let nanos: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur: Duration| dur.as_nanos())
        .unwrap_or(0);
    let pid: u64 = process::id() as u64;
    let stack_probe: u64 = (&nanos as *const u128) as usize as u64;
    let mixed: u64 =
        (nanos as u64) ^ ((nanos >> 64) as u64).rotate_left(17) ^ pid.rotate_left(33) ^ stack_probe;
    mix_splitmix64(mixed.wrapping_add(SPLITMIX_GAMMA))
}

/// Mints an unpredictable 128-bit session key and formatted string identifier via SIMD/LUT stack hex encoding.
///
/// # Arguments
///
/// - `u64` - Registry entropy seed.
/// - `u64` - Monotonic sequence number.
/// - `u64` - Monotonic nanosecond entropy sample.
///
/// # Returns
///
/// - `(u128, String)` - Compact 128-bit session key paired with its formatted header string.
#[inline]
pub(crate) fn mint_mcp_session_id(seed: u64, seq: u64, nanos: u64) -> (u128, String) {
    let hi: u64 =
        mix_splitmix64(seed.wrapping_add(seq.wrapping_mul(SPLITMIX_GAMMA)) ^ nanos.rotate_left(13));
    let lo: u64 = mix_splitmix64(hi.wrapping_add(SPLITMIX_GAMMA) ^ seq.rotate_left(29));
    let key: u128 = (u128::from(hi) << 64) | u128::from(lo);
    let prefix: &[u8] = MCP_SESSION_PREFIX.as_bytes();
    let mut stack: MaybeUninit<[u8; MCP_SESSION_ID_LEN]> = MaybeUninit::uninit();
    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
    let raw: [u8; 16] = key.to_be_bytes();
    // SAFETY: All `MCP_SESSION_ID_LEN` bytes are initialized with valid ASCII prefix and hex digits.
    unsafe {
        copy_nonoverlapping(prefix.as_ptr(), dst, prefix.len());
        let hex_dst: *mut u8 = dst.add(prefix.len());
        #[cfg(target_arch = "aarch64")]
        {
            let lut: uint8x16_t = vld1q_u8(MCP_HEX_DIGITS.as_ptr());
            let v: uint8x16_t = vld1q_u8(raw.as_ptr());
            let hi_nibs: uint8x16_t = vshrq_n_u8::<4>(v);
            let lo_nibs: uint8x16_t = vandq_u8(v, vdupq_n_u8(0x0F));
            let hi_ascii: uint8x16_t = vqtbl1q_u8(lut, hi_nibs);
            let lo_ascii: uint8x16_t = vqtbl1q_u8(lut, lo_nibs);
            let out_lo: uint8x16_t = vzip1q_u8(hi_ascii, lo_ascii);
            let out_hi: uint8x16_t = vzip2q_u8(hi_ascii, lo_ascii);
            vst1q_u8(hex_dst, out_lo);
            vst1q_u8(hex_dst.add(16), out_hi);
        }
        #[cfg(target_arch = "x86_64")]
        {
            let v: __m128i = _mm_loadu_si128(raw.as_ptr().cast::<__m128i>());
            let mask_0f: __m128i = _mm_set1_epi8(0x0F);
            let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
            let v_nine: __m128i = _mm_set1_epi8(9);
            let v_alpha_off: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
            let hi_nibs: __m128i = _mm_and_si128(_mm_srli_epi16::<4>(v), mask_0f);
            let lo_nibs: __m128i = _mm_and_si128(v, mask_0f);
            let hi_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(hi_nibs, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(hi_nibs, v_nine), v_alpha_off),
            );
            let lo_ascii: __m128i = _mm_add_epi8(
                _mm_add_epi8(lo_nibs, v_zero),
                _mm_and_si128(_mm_cmpgt_epi8(lo_nibs, v_nine), v_alpha_off),
            );
            let out_lo: __m128i = _mm_unpacklo_epi8(hi_ascii, lo_ascii);
            let out_hi: __m128i = _mm_unpackhi_epi8(hi_ascii, lo_ascii);
            _mm_storeu_si128(hex_dst.cast::<__m128i>(), out_lo);
            _mm_storeu_si128(hex_dst.add(16).cast::<__m128i>(), out_hi);
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let lut: *const u8 = MCP_HEX_PAIR_LUT.as_ptr();
            let mut idx: usize = 0;
            while idx < 16 {
                copy_nonoverlapping(lut.add((raw[idx] as usize) * 2), hex_dst.add(idx * 2), 2);
                idx += 1;
            }
        }
        let slice: &[u8] = from_raw_parts(dst.cast_const(), MCP_SESSION_ID_LEN);
        (key, from_utf8_unchecked(slice).to_owned())
    }
}

/// Appends an unsigned 64-bit integer in ASCII decimal directly into `out`.
///
/// # Arguments
///
/// - `u64` - Non-negative integer to format.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline]
pub(crate) fn push_u64_json(mut val: u64, out: &mut Vec<u8>) {
    if val < 100 {
        out.extend_from_slice(MCP_DEC_0_99[val as usize]);
        return;
    }
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    let mut pos: usize = 20;
    while val > MCP_FAST_DIV100_MAX {
        let pair: usize = ((val % 100) as usize) * 2;
        val /= 100;
        pos -= 2;
        digits[pos].write(MCP_DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(MCP_DEC_DIGITS_LUT[pair + 1]);
    }
    while val >= 100 {
        let q: u64 = (val * MCP_RECIP_DIV100_MUL) >> MCP_RECIP_DIV100_SHIFT;
        let pair: usize = ((val - q * 100) as usize) * 2;
        val = q;
        pos -= 2;
        digits[pos].write(MCP_DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(MCP_DEC_DIGITS_LUT[pair + 1]);
    }
    if val < 10 {
        pos -= 1;
        digits[pos].write(ASCII_ZERO + (val as u8));
    } else {
        let pair: usize = (val as usize) * 2;
        pos -= 2;
        digits[pos].write(MCP_DEC_DIGITS_LUT[pair]);
        digits[pos + 1].write(MCP_DEC_DIGITS_LUT[pair + 1]);
    }
    let formatted: &[u8] =
        unsafe { from_raw_parts(digits.as_ptr().add(pos).cast::<u8>(), 20 - pos) };
    out.extend_from_slice(formatted);
}

/// Appends a signed 64-bit integer in ASCII decimal directly into `out`.
///
/// # Arguments
///
/// - `i64` - Signed integer to format.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline]
pub(crate) fn push_i64_json(val: i64, out: &mut Vec<u8>) {
    if val < 0 {
        out.push(ASCII_MINUS);
    }
    push_u64_json(val.unsigned_abs(), out);
}

/// Reports whether `bytes` contains any JSON-escapable byte (`< 0x20`, `"` or `\`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - UTF-8 string bytes.
///
/// # Returns
///
/// - `bool` - `true` when `serde_json` escaping is required.
#[inline(always)]
pub(crate) fn has_json_escape_bytes(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_space: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(ASCII_QUOTE) };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(ASCII_BACKSLASH) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let ctrl: uint8x16_t = unsafe { vcltq_u8(chunk, v_space) };
            let quote: uint8x16_t = unsafe { vceqq_u8(chunk, v_quote) };
            let bs: uint8x16_t = unsafe { vceqq_u8(chunk, v_bs) };
            let any: uint8x16_t = unsafe { vorrq_u8(vorrq_u8(ctrl, quote), bs) };
            if unsafe { vmaxvq_u8(any) } != 0 {
                return true;
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sign: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_space_xor: __m128i = unsafe { _mm_set1_epi8((0x20u8 ^ 0x80u8) as i8) };
        let v_quote: __m128i = unsafe { _mm_set1_epi8(ASCII_QUOTE as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(ASCII_BACKSLASH as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let ctrl: __m128i =
                unsafe { _mm_cmplt_epi8(_mm_xor_si128(chunk, v_sign), v_space_xor) };
            let quote: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_quote) };
            let bs: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_bs) };
            let any: __m128i = unsafe { _mm_or_si128(_mm_or_si128(ctrl, quote), bs) };
            if unsafe { _mm_movemask_epi8(any) } != 0 {
                return true;
            }
            i += 16;
        }
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
    {
        let (chunks, _): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            let word: u64 = u64::from_ne_bytes(*chunk);
            let below_space: u64 = word.wrapping_sub(SWAR_SPACE_BROADCAST) & !word & SWAR_HIGH_BITS;
            let xq: u64 = word ^ SWAR_QUOTE_BROADCAST;
            let is_quote: u64 = xq.wrapping_sub(SWAR_ONES_BROADCAST) & !xq & SWAR_HIGH_BITS;
            let xb: u64 = word ^ SWAR_BACKSLASH_BROADCAST;
            let is_bs: u64 = xb.wrapping_sub(SWAR_ONES_BROADCAST) & !xb & SWAR_HIGH_BITS;
            if ((below_space | is_quote) | is_bs) != 0 {
                return true;
            }
            i += 8;
        }
    }
    bytes[i..]
        .iter()
        .any(|&b: &u8| b < 0x20 || b == ASCII_QUOTE || b == ASCII_BACKSLASH)
}

/// Copies `src` bytes directly to `dst` and returns the advanced raw cursor pointer.
///
/// # Arguments
///
/// - `*mut u8` - Destination raw buffer cursor with sufficient remaining capacity.
/// - `&[u8]` - Source byte slice.
///
/// # Returns
///
/// - `*mut u8` - Advanced cursor pointer (`dst.add(src.len())`).
#[inline(always)]
unsafe fn write_bytes_raw(dst: *mut u8, src: &[u8]) -> *mut u8 {
    let len: usize = src.len();
    unsafe {
        copy_nonoverlapping(src.as_ptr(), dst, len);
        dst.add(len)
    }
}

/// Appends a JSON-quoted string directly into `out`, falling back to `serde_json` only when escaping is needed.
///
/// # Arguments
///
/// - `&str` - String value to serialize.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline]
pub(crate) fn push_json_str_fast(s: &str, out: &mut Vec<u8>) {
    let bytes: &[u8] = s.as_bytes();
    if !has_json_escape_bytes(bytes) {
        out.push(ASCII_QUOTE);
        out.extend_from_slice(bytes);
        out.push(ASCII_QUOTE);
        return;
    }
    let _: Option<()> = to_writer(&mut *out, s).ok();
}

/// Appends the serialized JSON representation of [`McpRpcId`] directly into `out`.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `&mut Vec<u8>` - Destination byte buffer.
#[inline]
pub(crate) fn push_mcp_id_json(id: &McpRpcId<'_>, out: &mut Vec<u8>) {
    match id {
        McpRpcId::Null => out.extend_from_slice(MCP_JSON_NULL),
        McpRpcId::U64(n) => push_u64_json(*n, out),
        McpRpcId::I64(n) => push_i64_json(*n, out),
        McpRpcId::Str(s) => push_json_str_fast(s.as_ref(), out),
        McpRpcId::Other(v) => {
            let _: Option<()> = to_writer(&mut *out, v).ok();
        }
    }
}

/// Builds a standard MCP text content block `{"type": "text", "text": text}`.
///
/// # Arguments
///
/// - `String` - Plain-text content payload.
///
/// # Returns
///
/// - `Value` - Constructed text content JSON object.
#[inline]
pub(crate) fn mcp_text_content(text: String) -> Value {
    let mut map: Map<String, Value> = Map::with_capacity(2);
    map.insert(KEY_TYPE.to_owned(), Value::String(KEY_TEXT.to_owned()));
    map.insert(KEY_TEXT.to_owned(), Value::String(text));
    Value::Object(map)
}

/// Formats a JSON-RPC 2.0 error envelope directly into a single exact-sized `Vec<u8>`.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier (`McpRpcId::Null` if unavailable).
/// - `i64` - JSON-RPC error code.
/// - `&str` - Human-readable error message.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC error response.
#[inline]
pub(crate) fn mcp_json_error(id: &McpRpcId<'_>, code: i64, message: &str) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(64 + message.len());
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_ERROR_CODE_SEP);
    push_i64_json(code, &mut out);
    out.extend_from_slice(MCP_WIRE_ERROR_MSG_SEP);
    push_json_str_fast(message, &mut out);
    out.extend_from_slice(MCP_WIRE_ERROR_SUFFIX);
    out
}

/// Formats a JSON-RPC 2.0 `ping` success envelope `{"jsonrpc":"2.0","id":<id>,"result":{}}` in one allocation.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC ping response.
#[inline]
pub(crate) fn mcp_json_ping(id: &McpRpcId<'_>) -> Vec<u8> {
    if let McpRpcId::U64(n) = *id
        && n < 100
    {
        let id_bytes: &[u8] = MCP_DEC_0_99[n as usize];
        let total: usize =
            MCP_WIRE_ENVELOPE_PREFIX.len() + id_bytes.len() + MCP_WIRE_PING_SUFFIX.len();
        let mut out: Vec<u8> = Vec::with_capacity(total);
        unsafe {
            let mut cur: *mut u8 = out.as_mut_ptr();
            cur = write_bytes_raw(cur, MCP_WIRE_ENVELOPE_PREFIX);
            cur = write_bytes_raw(cur, id_bytes);
            let _: *mut u8 = write_bytes_raw(cur, MCP_WIRE_PING_SUFFIX);
            out.set_len(total);
        }
        return out;
    }
    let mut out: Vec<u8> = Vec::with_capacity(48);
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_PING_SUFFIX);
    out
}

/// Formats a JSON-RPC 2.0 success envelope wrapping pre-serialized `result_json` bytes in one allocation.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `&[u8]` - Pre-serialized JSON bytes for the `"result"` value.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC success response.
#[inline]
pub(crate) fn mcp_json_raw_result(id: &McpRpcId<'_>, result_json: &[u8]) -> Vec<u8> {
    if let McpRpcId::U64(n) = *id
        && n < 100
    {
        let id_bytes: &[u8] = MCP_DEC_0_99[n as usize];
        let total: usize = MCP_WIRE_ENVELOPE_PREFIX.len()
            + id_bytes.len()
            + MCP_WIRE_RESULT_SEP.len()
            + result_json.len()
            + 1;
        let mut out: Vec<u8> = Vec::with_capacity(total);
        unsafe {
            let mut cur: *mut u8 = out.as_mut_ptr();
            cur = write_bytes_raw(cur, MCP_WIRE_ENVELOPE_PREFIX);
            cur = write_bytes_raw(cur, id_bytes);
            cur = write_bytes_raw(cur, MCP_WIRE_RESULT_SEP);
            cur = write_bytes_raw(cur, result_json);
            cur.write(ASCII_RBRACE);
            out.set_len(total);
        }
        return out;
    }
    let mut out: Vec<u8> = Vec::with_capacity(44 + result_json.len());
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_RESULT_SEP);
    out.extend_from_slice(result_json);
    out.push(ASCII_RBRACE);
    out
}

/// Formats a JSON-RPC 2.0 `initialize` success response directly into one pre-sized `Vec<u8>`.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `&McpServerConfig` - Server metadata configuration.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC `initialize` response.
#[inline]
pub(crate) fn mcp_json_initialize(id: &McpRpcId<'_>, config: &McpServerConfig) -> Vec<u8> {
    let proto: &str = config.get_protocol_version().as_str();
    let name: &str = config.get_name().as_str();
    let version: &str = config.get_version().as_str();
    let cap: usize = MCP_WIRE_ENVELOPE_PREFIX.len()
        + MCP_WIRE_RESULT_SEP.len()
        + MCP_WIRE_INIT_PROTO.len()
        + MCP_WIRE_INIT_CAPS_NAME.len()
        + MCP_WIRE_INIT_VERSION.len()
        + MCP_WIRE_INIT_SUFFIX.len()
        + 32
        + proto.len()
        + name.len()
        + version.len();
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_RESULT_SEP);
    out.extend_from_slice(MCP_WIRE_INIT_PROTO);
    push_json_str_fast(proto, &mut out);
    out.extend_from_slice(MCP_WIRE_INIT_CAPS_NAME);
    push_json_str_fast(name, &mut out);
    out.extend_from_slice(MCP_WIRE_INIT_VERSION);
    push_json_str_fast(version, &mut out);
    out.extend_from_slice(MCP_WIRE_INIT_SUFFIX);
    out
}

/// Formats a JSON-RPC 2.0 `resources/read` success response directly into one pre-sized `Vec<u8>`.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `&McpResourceContent` - Returned resource payload.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC `resources/read` response.
#[inline]
pub(crate) fn mcp_json_resource_read(id: &McpRpcId<'_>, content: &McpResourceContent) -> Vec<u8> {
    let uri: &str = content.get_uri().as_str();
    let mime: &str = content.get_mime_type().as_str();
    let text: &str = content.get_text().as_str();
    let cap: usize = MCP_WIRE_ENVELOPE_PREFIX.len()
        + MCP_WIRE_RESULT_SEP.len()
        + MCP_WIRE_RES_READ_URI.len()
        + MCP_WIRE_RES_READ_MIME.len()
        + MCP_WIRE_RES_READ_TEXT.len()
        + MCP_WIRE_RES_READ_SUFFIX.len()
        + 32
        + uri.len()
        + mime.len()
        + text.len();
    let mut out: Vec<u8> = Vec::with_capacity(cap);
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_RESULT_SEP);
    out.extend_from_slice(MCP_WIRE_RES_READ_URI);
    push_json_str_fast(uri, &mut out);
    out.extend_from_slice(MCP_WIRE_RES_READ_MIME);
    push_json_str_fast(mime, &mut out);
    out.extend_from_slice(MCP_WIRE_RES_READ_TEXT);
    push_json_str_fast(text, &mut out);
    out.extend_from_slice(MCP_WIRE_RES_READ_SUFFIX);
    out
}

/// Formats a JSON-RPC 2.0 `tools/call` success response directly without `serde_json` framing on standard text blocks.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `&McpToolResult` - Tool execution result.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC success response.
#[inline]
pub(crate) fn mcp_json_tool_result(id: &McpRpcId<'_>, res: &McpToolResult) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(MCP_TOOL_RESULT_INITIAL_CAP);
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_RESULT_SEP);
    out.extend_from_slice(MCP_WIRE_TOOL_CONTENT_OPEN);
    let blocks: &[Value] = res.get_content();
    for (idx, item) in blocks.iter().enumerate() {
        if idx > 0 {
            out.push(ASCII_COMMA);
        }
        if let Value::Object(map) = item
            && map.len() == 2
            && let Some(Value::String(kind)) = map.get(KEY_TYPE)
            && kind.as_str() == KEY_TEXT
            && let Some(Value::String(text)) = map.get(KEY_TEXT)
        {
            out.extend_from_slice(MCP_WIRE_TEXT_BLOCK_PREFIX);
            push_json_str_fast(text.as_str(), &mut out);
            out.push(ASCII_RBRACE);
            continue;
        }
        drop(to_writer(&mut out, item));
    }
    if res.get_is_error() {
        out.extend_from_slice(MCP_WIRE_TOOL_SUFFIX_ERR);
    } else {
        out.extend_from_slice(MCP_WIRE_TOOL_SUFFIX_OK);
    }
    out
}

/// Appends fallback `null` on serialization failure and closes a JSON-RPC success envelope.
///
/// # Arguments
///
/// - `&mut Vec<u8>` - Destination wire buffer.
/// - `bool` - Whether `serde_json::to_writer` returned an error.
#[inline]
pub(crate) fn finish_mcp_json_success(out: &mut Vec<u8>, failed: bool) {
    if failed {
        out.extend_from_slice(MCP_JSON_NULL);
    }
    out.push(ASCII_RBRACE);
}

/// Formats a JSON-RPC 2.0 success envelope for any serializable `result` directly into one `Vec<u8>`.
///
/// # Arguments
///
/// - `&McpRpcId<'_>` - Request correlation identifier.
/// - `T` - Typed serializable result payload.
///
/// # Returns
///
/// - `Vec<u8>` - Serialized JSON-RPC success response.
#[inline]
pub(crate) fn mcp_json_success<T>(id: &McpRpcId<'_>, result: T) -> Vec<u8>
where
    T: Serialize,
{
    let mut out: Vec<u8> = Vec::with_capacity(MCP_TOOL_RESULT_INITIAL_CAP);
    out.extend_from_slice(MCP_WIRE_ENVELOPE_PREFIX);
    push_mcp_id_json(id, &mut out);
    out.extend_from_slice(MCP_WIRE_RESULT_SEP);
    let failed: bool = to_writer(&mut out, &result).is_err();
    finish_mcp_json_success(&mut out, failed);
    out
}

/// Validates an incoming `Origin` header against `allowed_origins` to mitigate DNS rebinding.
///
/// # Arguments
///
/// - `Option<&str>` - Incoming `Origin` header value.
/// - `&[String]` - Configured allowed origins (empty allows all origins).
///
/// # Returns
///
/// - `bool` - `true` when the request origin is permitted.
#[inline]
pub(crate) fn is_origin_allowed(origin: Option<&str>, allowed_origins: &[String]) -> bool {
    if allowed_origins.is_empty() {
        return true;
    }
    let Some(value) = origin else {
        return true;
    };
    let trimmed: &str = value.trim();
    allowed_origins
        .iter()
        .any(|allowed: &String| allowed.eq_ignore_ascii_case(trimmed))
}

/// Skips JSON ASCII whitespace (` `, `\t`, `\n`, `\r`) starting at `pos`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `usize` - First non-whitespace byte offset.
#[inline(always)]
pub(crate) fn skip_mcp_ws(bytes: &[u8], mut pos: usize) -> usize {
    if let Some(&first) = bytes.get(pos)
        && first > b' '
    {
        return pos;
    }
    while pos < bytes.len() {
        let b: u8 = bytes[pos];
        if b == b' ' || b == b'\t' || b == b'\n' || b == b'\r' {
            pos += 1;
        } else {
            break;
        }
    }
    pos
}

/// Parses an unescaped plain ASCII JSON string literal starting at `pos` using 16-byte SIMD.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw JSON bytes.
/// - `usize` - Byte offset expected to point at opening `"`.
///
/// # Returns
///
/// - `Option<(&'a str, usize)>` - Borrowed string contents and offset after closing `"`, or `None`.
#[inline(always)]
pub(crate) fn parse_mcp_plain_ascii(bytes: &[u8], pos: usize) -> Option<(&str, usize)> {
    if *bytes.get(pos)? != ASCII_QUOTE {
        return None;
    }
    let len: usize = bytes.len();
    let start: usize = pos + 1;
    let mut i: usize = start;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_space: uint8x16_t = unsafe { vdupq_n_u8(0x20) };
        let v_range: uint8x16_t = unsafe { vdupq_n_u8(0x60) };
        let v_quote: uint8x16_t = unsafe { vdupq_n_u8(ASCII_QUOTE) };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(ASCII_BACKSLASH) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let out_of_range: uint8x16_t = unsafe { vcgeq_u8(vsubq_u8(chunk, v_space), v_range) };
            let quote: uint8x16_t = unsafe { vceqq_u8(chunk, v_quote) };
            let bs: uint8x16_t = unsafe { vceqq_u8(chunk, v_bs) };
            let stop: uint8x16_t = unsafe { vorrq_u8(vorrq_u8(out_of_range, quote), bs) };
            if unsafe { vmaxvq_u8(stop) } != 0 {
                let nibbles: u64 = unsafe {
                    vget_lane_u64(
                        vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(stop), 4)),
                        0,
                    )
                };
                i += (nibbles.trailing_zeros() as usize) >> 2;
                if bytes[i] == ASCII_QUOTE {
                    let s: &str = unsafe { from_utf8_unchecked(&bytes[start..i]) };
                    return Some((s, i + 1));
                }
                return None;
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_space: __m128i = unsafe { _mm_set1_epi8(0x20) };
        let v_quote: __m128i = unsafe { _mm_set1_epi8(ASCII_QUOTE as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(ASCII_BACKSLASH as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let out_of_range: __m128i = unsafe { _mm_cmplt_epi8(chunk, v_space) };
            let quote: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_quote) };
            let bs: __m128i = unsafe { _mm_cmpeq_epi8(chunk, v_bs) };
            let mask: i32 =
                unsafe { _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(out_of_range, quote), bs)) };
            if mask != 0 {
                i += mask.trailing_zeros() as usize;
                if bytes[i] == ASCII_QUOTE {
                    let s: &str = unsafe { from_utf8_unchecked(&bytes[start..i]) };
                    return Some((s, i + 1));
                }
                return None;
            }
            i += 16;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if b == ASCII_QUOTE {
            let s: &str = unsafe { from_utf8_unchecked(&bytes[start..i]) };
            return Some((s, i + 1));
        }
        if b < 0x20 || b == ASCII_BACKSLASH || b >= 0x80 {
            return None;
        }
        i += 1;
    }
    None
}

/// Parses an unsigned JSON decimal integer starting at `pos`, rejecting floats and leading zeros.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON bytes.
/// - `usize` - Byte offset of first ASCII digit.
///
/// # Returns
///
/// - `Option<(u64, usize)>` - Parsed `u64` value and offset after the last digit, or `None`.
#[inline(always)]
pub(crate) fn parse_mcp_u64(bytes: &[u8], pos: usize) -> Option<(u64, usize)> {
    let first: u8 = *bytes.get(pos)?;
    let d0: u8 = first.wrapping_sub(ASCII_ZERO);
    if d0 > 9 {
        return None;
    }
    let mut val: u64 = u64::from(d0);
    let mut i: usize = pos + 1;
    if d0 == 0 {
        if let Some(&next) = bytes.get(i)
            && (next.is_ascii_digit() || next == b'.' || next == b'e' || next == b'E')
        {
            return None;
        }
        return Some((0, i));
    }
    let fast_end: usize = bytes.len().min(pos + 19);
    while i < fast_end {
        let b: u8 = bytes[i];
        let d: u8 = b.wrapping_sub(ASCII_ZERO);
        if d <= 9 {
            val = val * 10 + u64::from(d);
            i += 1;
        } else if b == b'.' || b == b'e' || b == b'E' {
            return None;
        } else {
            return Some((val, i));
        }
    }
    while i < bytes.len() {
        let b: u8 = bytes[i];
        let d: u8 = b.wrapping_sub(ASCII_ZERO);
        if d <= 9 {
            val = val.checked_mul(10)?.checked_add(u64::from(d))?;
            i += 1;
        } else if b == b'.' || b == b'e' || b == b'E' {
            return None;
        } else {
            break;
        }
    }
    Some((val, i))
}

/// Parses a flat JSON scalar value (`string`, signed/unsigned integer, `true`, `false`, `null`) without `serde_json`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON bytes.
/// - `usize` - Starting byte offset.
///
/// # Returns
///
/// - `Option<(Value, usize)>` - Parsed JSON scalar and ending byte offset, or `None` to trigger `serde_json` fallback.
#[inline]
pub(crate) fn parse_mcp_flat_scalar(bytes: &[u8], pos: usize) -> Option<(Value, usize)> {
    let first: u8 = *bytes.get(pos)?;
    if first == ASCII_QUOTE {
        let (s, next): (&str, usize) = parse_mcp_plain_ascii(bytes, pos)?;
        return Some((Value::String(s.to_owned()), next));
    }
    if first == ASCII_MINUS {
        let (mag, next): (u64, usize) = parse_mcp_u64(bytes, pos + 1)?;
        let signed: i64 = if mag == (i64::MAX as u64) + 1 {
            i64::MIN
        } else {
            -i64::try_from(mag).ok()?
        };
        return Some((Value::Number(Number::from(signed)), next));
    }
    if first.is_ascii_digit() {
        let (n, next): (u64, usize) = parse_mcp_u64(bytes, pos)?;
        return Some((Value::Number(Number::from(n)), next));
    }
    if first == b't' && bytes.get(pos..pos + 4) == Some(MCP_JSON_TRUE) {
        return Some((Value::Bool(true), pos + 4));
    }
    if first == b'f' && bytes.get(pos..pos + 5) == Some(MCP_JSON_FALSE) {
        return Some((Value::Bool(false), pos + 5));
    }
    if first == b'n' && bytes.get(pos..pos + 4) == Some(MCP_JSON_NULL) {
        return Some((Value::Null, pos + 4));
    }
    None
}

/// Parses a flat JSON object of scalar values (`{"k": scalar, ...}`) for `tools/call` and `prompts/get` arguments.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON bytes.
/// - `usize` - Byte offset positioned at opening `'{'`.
///
/// # Returns
///
/// - `Option<(Value, usize)>` - Parsed JSON object and byte offset after `'}'`, or `None` on nested/escaped values.
#[inline]
pub(crate) fn parse_mcp_flat_args_obj(bytes: &[u8], pos: usize) -> Option<(Value, usize)> {
    if *bytes.get(pos)? != ASCII_LBRACE {
        return None;
    }
    let mut p: usize = skip_mcp_ws(bytes, pos + 1);
    if *bytes.get(p)? == ASCII_RBRACE {
        return Some((Value::Object(Map::new()), p + 1));
    }
    let mut map: Map<String, Value> = Map::new();
    loop {
        let (k, after_k): (&str, usize) = parse_mcp_plain_ascii(bytes, p)?;
        p = skip_mcp_ws(bytes, after_k);
        if *bytes.get(p)? != ASCII_COLON {
            return None;
        }
        p = skip_mcp_ws(bytes, p + 1);
        let (val, after_v): (Value, usize) = parse_mcp_flat_scalar(bytes, p)?;
        let _: Option<Value> = map.insert(k.to_owned(), val);
        p = skip_mcp_ws(bytes, after_v);
        let delim: u8 = *bytes.get(p)?;
        if delim == ASCII_COMMA {
            p = skip_mcp_ws(bytes, p + 1);
        } else if delim == ASCII_RBRACE {
            return Some((Value::Object(map), p + 1));
        } else {
            return None;
        }
    }
}

/// Skips a syntactically valid plain-ASCII JSON value (object, string, number, bool, null) up to depth 4.
///
/// Returns `None` on escapes, non-ASCII, arrays, deep nesting, or syntax errors so the caller falls back to `serde_json`.
///
/// # Arguments
///
/// - `&[u8]` - Raw JSON bytes.
/// - `usize` - Starting byte offset.
/// - `u8` - Remaining nesting budget.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset immediately after the JSON value, or `None` to trigger `serde_json` fallback.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
fn skip_mcp_plain_json_value(bytes: &[u8], pos: usize, depth: u8) -> Option<usize> {
    let first: u8 = *bytes.get(pos)?;
    if first == ASCII_QUOTE {
        let (_, next): (&str, usize) = parse_mcp_plain_ascii(bytes, pos)?;
        return Some(next);
    }
    if first == ASCII_LBRACE {
        if depth == 0 {
            return None;
        }
        let mut p: usize = skip_mcp_ws(bytes, pos + 1);
        if *bytes.get(p)? == ASCII_RBRACE {
            return Some(p + 1);
        }
        loop {
            let (_, after_key): (&str, usize) = parse_mcp_plain_ascii(bytes, p)?;
            p = skip_mcp_ws(bytes, after_key);
            if *bytes.get(p)? != ASCII_COLON {
                return None;
            }
            p = skip_mcp_ws(bytes, p + 1);
            p = skip_mcp_plain_json_value(bytes, p, depth - 1)?;
            p = skip_mcp_ws(bytes, p);
            let delim: u8 = *bytes.get(p)?;
            if delim == ASCII_COMMA {
                p = skip_mcp_ws(bytes, p + 1);
            } else if delim == ASCII_RBRACE {
                return Some(p + 1);
            } else {
                return None;
            }
        }
    }
    if first.is_ascii_digit() {
        let (_, next): (u64, usize) = parse_mcp_u64(bytes, pos)?;
        return Some(next);
    }
    None
}

/// Fast single-pass parser for common flat unescaped ASCII MCP JSON-RPC 2.0 envelopes.
///
/// Handles envelopes without `params`, `resources/read` with `{"uri":"..."}`, `tools/call` and
/// `prompts/get` with `{"name":"..."}` or `{"name":"...","arguments":{}}`, and `initialize` /
/// `ping` / list requests with flat plain-ASCII `params`. Falls back seamlessly to `serde_json`
/// on anything else.
///
/// # Arguments
///
/// - `&'a [u8]` - Raw JSON request bytes.
///
/// # Returns
///
/// - `Option<McpRpcRequest<'a>>` - Parsed request envelope on fast-path hit, or `None`.
#[inline]
pub(crate) fn try_parse_mcp_request_fast(raw: &[u8]) -> Option<McpRpcRequest<'_>> {
    let mut pos: usize = skip_mcp_ws(raw, 0);
    if *raw.get(pos)? != ASCII_LBRACE {
        return None;
    }
    pos = skip_mcp_ws(raw, pos + 1);
    if *raw.get(pos)? == ASCII_RBRACE {
        return None;
    }
    let mut seen: u8 = 0;
    let mut jsonrpc: Option<Cow<'_, str>> = None;
    let mut method: Option<Cow<'_, str>> = None;
    let mut id: Option<McpRpcId<'_>> = None;
    let mut params: McpParsedParams<'_> = McpParsedParams::None;
    loop {
        let (key, after_key): (&str, usize) = parse_mcp_plain_ascii(raw, pos)?;
        pos = skip_mcp_ws(raw, after_key);
        if *raw.get(pos)? != ASCII_COLON {
            return None;
        }
        pos = skip_mcp_ws(raw, pos + 1);
        let kb: &[u8] = key.as_bytes();
        match kb.len() {
            7 if kb == KEY_BYTES_JSONRPC => {
                if (seen & MCP_SEEN_JSONRPC) != 0 {
                    return None;
                }
                seen |= MCP_SEEN_JSONRPC;
                let (val, next): (&str, usize) = parse_mcp_plain_ascii(raw, pos)?;
                jsonrpc = Some(Cow::Borrowed(val));
                pos = next;
            }
            6 if kb[0] == b'm' && kb == KEY_BYTES_METHOD => {
                if (seen & MCP_SEEN_METHOD) != 0 {
                    return None;
                }
                seen |= MCP_SEEN_METHOD;
                let (val, next): (&str, usize) = parse_mcp_plain_ascii(raw, pos)?;
                method = Some(Cow::Borrowed(val));
                pos = next;
            }
            2 if kb == KEY_BYTES_ID => {
                if (seen & MCP_SEEN_ID) != 0 {
                    return None;
                }
                seen |= MCP_SEEN_ID;
                let first: u8 = *raw.get(pos)?;
                if first == ASCII_QUOTE {
                    let (val, next): (&str, usize) = parse_mcp_plain_ascii(raw, pos)?;
                    id = Some(McpRpcId::Str(Cow::Borrowed(val)));
                    pos = next;
                } else {
                    let (num, next): (u64, usize) = parse_mcp_u64(raw, pos)?;
                    id = Some(McpRpcId::U64(num));
                    pos = next;
                }
            }
            6 if kb[0] == b'p' && kb == KEY_BYTES_PARAMS => {
                if (seen & MCP_SEEN_PARAMS) != 0 {
                    return None;
                }
                seen |= MCP_SEEN_PARAMS;
                let method_name: &str = method.as_deref()?;
                if method_name == METHOD_RESOURCES_READ {
                    if *raw.get(pos)? != ASCII_LBRACE {
                        return None;
                    }
                    let mut p: usize = skip_mcp_ws(raw, pos + 1);
                    if *raw.get(p)? != ASCII_RBRACE {
                        let (pk, after_pk): (&str, usize) = parse_mcp_plain_ascii(raw, p)?;
                        if pk.as_bytes() != KEY_BYTES_URI {
                            return None;
                        }
                        p = skip_mcp_ws(raw, after_pk);
                        if *raw.get(p)? != ASCII_COLON {
                            return None;
                        }
                        p = skip_mcp_ws(raw, p + 1);
                        let (uri_val, after_uri): (&str, usize) = parse_mcp_plain_ascii(raw, p)?;
                        p = skip_mcp_ws(raw, after_uri);
                        if *raw.get(p)? != ASCII_RBRACE {
                            return None;
                        }
                        params = McpParsedParams::Uri {
                            uri: Some(uri_val.to_owned()),
                        };
                    }
                    pos = p + 1;
                } else if method_name == METHOD_TOOLS_CALL || method_name == METHOD_PROMPTS_GET {
                    if *raw.get(pos)? != ASCII_LBRACE {
                        return None;
                    }
                    let mut p: usize = skip_mcp_ws(raw, pos + 1);
                    let mut named: Option<Cow<'_, str>> = None;
                    let mut parsed_args: Option<Value> = None;
                    if *raw.get(p)? != ASCII_RBRACE {
                        loop {
                            let (pk, after_pk): (&str, usize) = parse_mcp_plain_ascii(raw, p)?;
                            p = skip_mcp_ws(raw, after_pk);
                            if *raw.get(p)? != ASCII_COLON {
                                return None;
                            }
                            p = skip_mcp_ws(raw, p + 1);
                            if pk.as_bytes() == KEY_BYTES_NAME && named.is_none() {
                                let (name_val, after_name): (&str, usize) =
                                    parse_mcp_plain_ascii(raw, p)?;
                                named = Some(Cow::Borrowed(name_val));
                                p = after_name;
                            } else if pk.as_bytes() == KEY_BYTES_ARGUMENTS && parsed_args.is_none()
                            {
                                let (args_val, after_args): (Value, usize) =
                                    parse_mcp_flat_args_obj(raw, p)?;
                                parsed_args = Some(args_val);
                                p = after_args;
                            } else {
                                return None;
                            }
                            p = skip_mcp_ws(raw, p);
                            let delim: u8 = *raw.get(p)?;
                            if delim == ASCII_COMMA {
                                p = skip_mcp_ws(raw, p + 1);
                            } else if delim == ASCII_RBRACE {
                                break;
                            } else {
                                return None;
                            }
                        }
                    }
                    if named.is_none() && parsed_args.is_some() {
                        return None;
                    }
                    params = McpParsedParams::Named {
                        name: named,
                        arguments: parsed_args,
                    };
                    pos = p + 1;
                } else {
                    pos = skip_mcp_plain_json_value(raw, pos, 4)?;
                }
            }
            _ => return None,
        }
        pos = skip_mcp_ws(raw, pos);
        let delim: u8 = *raw.get(pos)?;
        if delim == ASCII_COMMA {
            pos = skip_mcp_ws(raw, pos + 1);
        } else if delim == ASCII_RBRACE {
            pos = skip_mcp_ws(raw, pos + 1);
            break;
        } else {
            return None;
        }
    }
    if pos != raw.len() {
        return None;
    }
    Some(McpRpcRequest {
        jsonrpc,
        method,
        id,
        params,
    })
}
