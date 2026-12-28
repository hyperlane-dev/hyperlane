use super::*;

/// Predicate used by serde to omit `false` boolean fields.
///
/// # Arguments
///
/// - `&bool` - Reference to boolean flag.
///
/// # Returns
///
/// - `bool` - `true` when the flag is `false`.
pub(crate) fn is_false(value: &bool) -> bool {
    !*value
}

/// Builds the default OpenAPI media-type schema entry `{ "schema": { "type": "object" } }`.
///
/// # Returns
///
/// - `Value` - JSON value describing an object-typed media schema.
pub(crate) fn default_object_schema() -> Value {
    let mut inner: Map<String, Value> = Map::new();
    let _: Option<Value> = inner.insert(
        OPENAPI_KEY_TYPE.to_owned(),
        Value::String(OPENAPI_SCHEMA_OBJECT.to_owned()),
    );
    let mut outer: Map<String, Value> = Map::new();
    let _: Option<Value> = outer.insert(OPENAPI_KEY_SCHEMA.to_owned(), Value::Object(inner));
    Value::Object(outer)
}

/// Builds an OpenAPI media-type schema entry from an optional compile-time JSON Schema string.
///
/// Falls back to [`default_object_schema`] when `raw_schema` is absent or cannot be parsed.
///
/// # Arguments
///
/// - `Option<&str>` - Optional raw JSON Schema document.
///
/// # Returns
///
/// - `Value` - JSON value `{ "schema": ... }`.
pub(crate) fn media_type_schema(raw_schema: Option<&str>) -> Value {
    if let Some(schema_json) = raw_schema
        && let Ok(parsed) = from_str::<Value>(schema_json)
    {
        let mut outer: Map<String, Value> = Map::new();
        let _: Option<Value> = outer.insert(OPENAPI_KEY_SCHEMA.to_owned(), parsed);
        return Value::Object(outer);
    }
    default_object_schema()
}

/// Computes a strong quoted `XxHash3_64` ETag for pre-serialized OpenAPI payloads.
///
/// # Arguments
///
/// - `&[u8]` - Pre-serialized response body bytes.
///
/// # Returns
///
/// - `String` - Strong quoted ETag (`"<16-hex>"`).
pub(crate) fn compute_strong_etag(bytes: &[u8]) -> String {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(bytes);
    let digest: u64 = hasher.finish();
    let mut out: [u8; 18] = [BYTE_QUOTE; 18];
    let raw: [u8; 8] = digest.to_be_bytes();
    let lut: *const u8 = HEX_PAIR_LUT.as_ptr();
    let dst: *mut u8 = out.as_mut_ptr();
    // SAFETY: All 18 bytes of `out` are valid ASCII quotes and hex digit pairs.
    unsafe {
        for (i, &byte) in raw.iter().enumerate() {
            copy_nonoverlapping(lut.add((byte as usize) * 2), dst.add(1 + i * 2), 2);
        }
        from_utf8_unchecked(&out).to_owned()
    }
}

/// Builds 64-bit length and 256-bit byte-1 prefilter masks over `spec_path` and optional `docs_path`.
///
/// # Arguments
///
/// - `&OpenApiConfig` - Configured OpenAPI spec and optional docs endpoint paths.
///
/// # Returns
///
/// - `(u64, bool, [u64; 4], bool)` - `(len_mask, has_long, byte1_mask, has_short)`.
pub(crate) fn build_openapi_route_masks(config: &OpenApiConfig) -> (u64, bool, [u64; 4], bool) {
    let mut len_mask: u64 = 0;
    let mut has_long: bool = false;
    let mut byte1_mask: [u64; 4] = [0u64; 4];
    let mut has_short: bool = false;
    for path in [
        Some(config.get_spec_path().as_str()),
        config.try_get_docs_path().as_deref(),
    ]
    .into_iter()
    .flatten()
    {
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
            let b: u8 = bytes[1];
            byte1_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }
    (len_mask, has_long, byte1_mask, has_short)
}

/// Finds the first index of an HTML-escapable byte (`&`, `<`, `>`, `"`, `'`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input UTF-8 byte slice.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first special HTML byte, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_html_special_simd(bytes: &[u8]) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vamp: uint8x16_t = vdupq_n_u8(BYTE_AMP);
                let vlt: uint8x16_t = vdupq_n_u8(BYTE_LT);
                let vgt: uint8x16_t = vdupq_n_u8(BYTE_GT);
                let vquot: uint8x16_t = vdupq_n_u8(BYTE_QUOTE);
                let vapos: uint8x16_t = vdupq_n_u8(BYTE_APOS);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let hit: uint8x16_t = vorrq_u8(
                        vorrq_u8(
                            vorrq_u8(vceqq_u8(c, vamp), vceqq_u8(c, vlt)),
                            vceqq_u8(c, vgt),
                        ),
                        vorrq_u8(vceqq_u8(c, vquot), vceqq_u8(c, vapos)),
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
                let c: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let hit: uint8x16_t = vorrq_u8(
                    vorrq_u8(
                        vorrq_u8(vceqq_u8(c, vamp), vceqq_u8(c, vlt)),
                        vceqq_u8(c, vgt),
                    ),
                    vorrq_u8(vceqq_u8(c, vquot), vceqq_u8(c, vapos)),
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
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vamp: __m128i = _mm_set1_epi8(BYTE_AMP as i8);
                let vlt: __m128i = _mm_set1_epi8(BYTE_LT as i8);
                let vgt: __m128i = _mm_set1_epi8(BYTE_GT as i8);
                let vquot: __m128i = _mm_set1_epi8(BYTE_QUOTE as i8);
                let vapos: __m128i = _mm_set1_epi8(BYTE_APOS as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let hit: __m128i = _mm_or_si128(
                        _mm_or_si128(
                            _mm_or_si128(_mm_cmpeq_epi8(c, vamp), _mm_cmpeq_epi8(c, vlt)),
                            _mm_cmpeq_epi8(c, vgt),
                        ),
                        _mm_or_si128(_mm_cmpeq_epi8(c, vquot), _mm_cmpeq_epi8(c, vapos)),
                    );
                    let mask: i32 = _mm_movemask_epi8(hit);
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let c: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let hit: __m128i = _mm_or_si128(
                    _mm_or_si128(
                        _mm_or_si128(_mm_cmpeq_epi8(c, vamp), _mm_cmpeq_epi8(c, vlt)),
                        _mm_cmpeq_epi8(c, vgt),
                    ),
                    _mm_or_si128(_mm_cmpeq_epi8(c, vquot), _mm_cmpeq_epi8(c, vapos)),
                );
                let mask: i32 = _mm_movemask_epi8(hit);
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    bytes.iter().position(|&b: &u8| {
        b == BYTE_AMP || b == BYTE_LT || b == BYTE_GT || b == BYTE_QUOTE || b == BYTE_APOS
    })
}

/// Finds the first occurrence of `needle` inside `bytes` using overlapping-tail 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    {
        if len >= 16 {
            let ptr: *const u8 = bytes.as_ptr();
            // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: uint8x16_t = vdupq_n_u8(needle);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: uint8x16_t = vld1q_u8(ptr.add(idx));
                    let eq: uint8x16_t = vceqq_u8(c, vneedle);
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
                let c: uint8x16_t = vld1q_u8(ptr.add(tail_start));
                let eq: uint8x16_t = vceqq_u8(c, vneedle);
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
            // SAFETY: SSE2 is mandatory on x86_64 and every unaligned 16-byte load stays within `0..len`.
            unsafe {
                let vneedle: __m128i = _mm_set1_epi8(needle as i8);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let c: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                    let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(c, vneedle));
                    if mask != 0 {
                        return Some(idx + (mask.trailing_zeros() as usize));
                    }
                    idx += 16;
                }
                let tail_start: usize = len - 16;
                let c: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(c, vneedle));
                if mask != 0 {
                    return Some(tail_start + (mask.trailing_zeros() as usize));
                }
                return None;
            }
        }
    }
    if len >= 8 {
        let broadcast: u64 = u64::from(needle) * SWAR_ONES;
        let w0: u64 = u64::from_ne_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let x0: u64 = w0 ^ broadcast;
        let m0: u64 = x0.wrapping_sub(SWAR_ONES) & !x0 & SWAR_HIGH_BITS;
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
        let x1: u64 = w1 ^ broadcast;
        let m1: u64 = x1.wrapping_sub(SWAR_ONES) & !x1 & SWAR_HIGH_BITS;
        if (m0 | m1) == 0 {
            return None;
        }
    }
    bytes.iter().position(|&b: &u8| b == needle)
}

/// Trims leading and trailing HTTP optional whitespace (`' '` and `'\t'`) from `bytes`.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice.
///
/// # Returns
///
/// - `&[u8]` - Trimmed byte slice.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn trim_ows(mut bytes: &[u8]) -> &[u8] {
    while let Some(&first) = bytes.first() {
        if first == BYTE_SPACE || first == BYTE_TAB {
            bytes = &bytes[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = bytes.last() {
        if last == BYTE_SPACE || last == BYTE_TAB {
            bytes = &bytes[..bytes.len() - 1];
        } else {
            break;
        }
    }
    bytes
}

/// Escapes HTML special characters in API titles embedded inside the interactive docs page using SIMD bulk span copies.
///
/// # Arguments
///
/// - `&str` - Raw text string.
///
/// # Returns
///
/// - `String` - HTML-escaped text.
pub(crate) fn html_escape(input: &str) -> String {
    let bytes: &[u8] = input.as_bytes();
    let Some(first) = find_html_special_simd(bytes) else {
        return input.to_owned();
    };
    let mut out: String = String::with_capacity(input.len() + 16);
    out.push_str(&input[..first]);
    let mut pos: usize = first;
    loop {
        let byte: u8 = bytes[pos];
        if byte == BYTE_AMP {
            out.push_str("&amp;");
        } else if byte == BYTE_LT {
            out.push_str("&lt;");
        } else if byte == BYTE_GT {
            out.push_str("&gt;");
        } else if byte == BYTE_QUOTE {
            out.push_str("&quot;");
        } else {
            out.push_str("&#39;");
        }
        pos += 1;
        if pos >= bytes.len() {
            break;
        }
        match find_html_special_simd(&bytes[pos..]) {
            Some(rel) => {
                out.push_str(&input[pos..pos + rel]);
                pos += rel;
            }
            None => {
                out.push_str(&input[pos..]);
                break;
            }
        }
    }
    out
}

/// Evaluates multi-value or comma-separated `If-None-Match` lists on the cold fallback path.
///
/// # Arguments
///
/// - `&VecDeque<String>` - All `If-None-Match` header values.
/// - `&[u8]` - Precomputed strong quoted ETag bytes.
///
/// # Returns
///
/// - `bool` - `true` when any valid tag in the list matches `target`.
#[cold]
#[inline(never)]
fn matches_spec_etag_slow(values: &VecDeque<String>, target: &[u8]) -> bool {
    let mut matched: bool = false;
    for value in values {
        let mut rest: &[u8] = value.as_bytes();
        while !rest.is_empty() {
            let (part, next_rest): (&[u8], &[u8]) = match find_byte_simd(rest, BYTE_COMMA) {
                Some(pos) => (&rest[..pos], &rest[pos + 1..]),
                None => (rest, &[]),
            };
            let cand: &[u8] = trim_ows(part);
            if !cand.is_empty() {
                if cand == ETAG_WILDCARD.as_bytes() {
                    return true;
                }
                let opaque: &[u8] = if cand.len() >= 2
                    && cand[0] == WEAK_PREFIX_BYTES[0]
                    && cand[1] == WEAK_PREFIX_BYTES[1]
                {
                    &cand[2..]
                } else {
                    cand
                };
                if opaque.len() < 2
                    || opaque[0] != BYTE_QUOTE
                    || opaque[opaque.len() - 1] != BYTE_QUOTE
                {
                    return false;
                }
                if opaque == target {
                    matched = true;
                }
            }
            rest = next_rest;
        }
    }
    matched
}

/// Evaluates `If-None-Match` against the precomputed strong `spec_etag` with SIMD comma scanning and weak fast paths.
///
/// # Arguments
///
/// - `&Request` - Incoming HTTP request.
/// - `&str` - Precomputed strong quoted ETag for the OpenAPI document.
///
/// # Returns
///
/// - `bool` - `true` when the client's `If-None-Match` matches `spec_etag`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn matches_spec_etag(request: &Request, spec_etag: &str) -> bool {
    let headers: &RequestHeaders = request.get_headers();
    if headers.is_empty() {
        return false;
    }
    let values_opt: Option<&VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = IF_NONE_MATCH.as_bytes();
        let klen: usize = kb.len();
        let mut found: Option<&VecDeque<String>> = None;
        for (k, v) in headers.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get(IF_NONE_MATCH)
    };
    let Some(values) = values_opt else {
        return false;
    };
    let target: &[u8] = spec_etag.as_bytes();
    if values.len() == 1 {
        let raw: &[u8] = values[0].as_bytes();
        if raw == target {
            return true;
        }
        let trimmed: &[u8] = trim_ows(raw);
        if trimmed == ETAG_WILDCARD.as_bytes() || trimmed == target {
            return true;
        }
        if trimmed.len() == target.len() + 2
            && trimmed[0] == WEAK_PREFIX_BYTES[0]
            && trimmed[1] == WEAK_PREFIX_BYTES[1]
            && &trimmed[2..] == target
        {
            return true;
        }
        if trimmed.len() >= 2
            && trimmed[0] == BYTE_QUOTE
            && trimmed[trimmed.len() - 1] == BYTE_QUOTE
            && find_byte_simd(&trimmed[1..trimmed.len() - 1], BYTE_COMMA).is_none()
        {
            return false;
        }
    }
    matches_spec_etag_slow(values, target)
}

/// Inserts a fresh keep-alive atomic OpenAPI wire selector slot on the first matched request of a connection.
///
/// # Arguments
///
/// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
/// - `u8` - Wire selector value.
#[cold]
#[inline(never)]
fn insert_openapi_wire_slot(attrs: &mut HashMap<String, ArcAnySendSync>, kind: u8) {
    let _: Option<ArcAnySendSync> = attrs.insert(
        ATTR_OPENAPI_WIRE_MAP_KEY.to_owned(),
        Arc::new(PendingOpenApiWireSlot {
            kind: AtomicU8::new(kind),
        }),
    );
}

/// Stashes the matched OpenAPI prebuilt wire selector in `ctx` reusing a keep-alive atomic slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `u8` - Wire selector (`1 = spec_200`, `2 = spec_304`, `3 = docs_200`).
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_openapi_wire_kind(ctx: &mut Context, kind: u8) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let kb: &[u8] = ATTR_OPENAPI_WIRE_MAP_KEY.as_bytes();
            let klen: usize = kb.len();
            let mut found: Option<&ArcAnySendSync> = None;
            for (k, v) in attrs.iter() {
                if k.len() == klen && k.as_bytes() == kb {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get(ATTR_OPENAPI_WIRE_MAP_KEY)
        };
        if let Some(slot) = slot_opt
            && let Some(existing) = slot.downcast_ref::<PendingOpenApiWireSlot>()
        {
            existing.kind.store(kind, Ordering::Relaxed);
            return;
        }
    }
    insert_openapi_wire_slot(attrs, kind);
}

/// Consumes any OpenAPI wire selector stashed by `OpenapiHook::try_handle_sync`, retaining the keep-alive slot.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<u8>` - Stashed wire selector, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_openapi_wire_kind(ctx: &mut Context) -> Option<u8> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_OPENAPI_WIRE_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        let mut found: Option<&ArcAnySendSync> = None;
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                found = Some(v);
                break;
            }
        }
        found?
    } else {
        attrs.get(ATTR_OPENAPI_WIRE_MAP_KEY)?
    };
    let existing: &PendingOpenApiWireSlot = slot.downcast_ref::<PendingOpenApiWireSlot>()?;
    let kind: u8 = existing.kind.swap(OPENAPI_WIRE_NONE, Ordering::Relaxed);
    (kind != OPENAPI_WIRE_NONE).then_some(kind)
}

/// Renders a self-contained zero-CDN HTML interactive OpenAPI viewer pointing at `spec_path`.
///
/// # Arguments
///
/// - `&str` - API title.
/// - `&str` - API version.
/// - `&str` - Endpoint path of `/openapi.json`.
///
/// # Returns
///
/// - `String` - Complete HTML document.
pub(crate) fn render_docs_html(title: &str, version: &str, spec_path: &str) -> String {
    let safe_title: String = html_escape(title);
    let safe_version: String = html_escape(version);
    let safe_spec: String = html_escape(spec_path);
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{safe_title} ({safe_version})</title><style>body{{font-family:system-ui,sans-serif;max-width:960px;margin:2rem auto;padding:0 1rem;color:#111}}code,pre{{background:#f4f4f6;padding:.2rem .4rem;border-radius:4px}}pre{{padding:1rem;overflow:auto}}.op{{border:1px solid #ddd;border-radius:8px;padding:1rem;margin:.75rem 0}}.m{{font-weight:700;text-transform:uppercase;margin-right:.5rem;color:#0b5fff}}</style></head><body><h1>{safe_title} <small>{safe_version}</small></h1><p>Spec: <a href=\"{safe_spec}\">{safe_spec}</a></p><div id=\"ops\">Loading specification...</div><script>fetch('{safe_spec}').then(r=>r.json()).then(spec=>{{const root=document.getElementById('ops');root.innerHTML='';for(const [path,methods] of Object.entries(spec.paths||{{}})){{for(const [m,op] of Object.entries(methods)){{const el=document.createElement('div');el.className='op';el.innerHTML='<span class=\"m\">'+m+'</span><code>'+path+'</code> — '+(op.summary||'');root.appendChild(el);}}}}}});</script></body></html>"
    )
}
