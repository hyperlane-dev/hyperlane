use super::*;

/// Validates a single byte as an RFC 8555 §8.3 Base64URL character (`[A-Za-z0-9_-]`).
///
/// # Arguments
///
/// - `u8` - Byte to test.
///
/// # Returns
///
/// - `bool` - `true` when the byte is in `[A-Za-z0-9_-]`.
#[inline(always)]
pub(crate) fn is_base64url_byte(b: u8) -> bool {
    let is_alnum: bool = b.is_ascii_alphanumeric();
    let is_sym: bool = b == ASCII_HYPHEN_BYTE || b == ASCII_UNDERSCORE_BYTE;
    is_alnum || is_sym
}

/// Validates that every byte in `bytes` belongs to the RFC 8555 Base64URL alphabet `[A-Za-z0-9_-]`
/// using 16-byte NEON (`aarch64`), 16-byte SSE2 (`x86_64`), or 8-byte SWAR fallback.
///
/// # Arguments
///
/// - `&[u8]` - Candidate Base64URL byte slice.
///
/// # Returns
///
/// - `bool` - `true` when all bytes are valid Base64URL characters.
#[inline(always)]
pub(crate) fn is_all_base64url_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on `aarch64`; every 16-byte load stays within `0..len`.
        unsafe {
            let v_zero: uint8x16_t = vdupq_n_u8(ASCII_DIGIT_ZERO);
            let v_digit_span: uint8x16_t = vdupq_n_u8(ASCII_DIGIT_SPAN);
            let v_lower_bit: uint8x16_t = vdupq_n_u8(ASCII_LOWER_BIT);
            let v_lower_a: uint8x16_t = vdupq_n_u8(ASCII_LOWER_A);
            let v_alpha_span: uint8x16_t = vdupq_n_u8(ASCII_ALPHA_SPAN);
            let v_hyphen: uint8x16_t = vdupq_n_u8(ASCII_HYPHEN_BYTE);
            let v_underscore: uint8x16_t = vdupq_n_u8(ASCII_UNDERSCORE_BYTE);
            loop {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let is_digit: uint8x16_t = vcleq_u8(vsubq_u8(chunk, v_zero), v_digit_span);
                let folded: uint8x16_t = vorrq_u8(chunk, v_lower_bit);
                let is_alpha: uint8x16_t = vcleq_u8(vsubq_u8(folded, v_lower_a), v_alpha_span);
                let is_sym: uint8x16_t =
                    vorrq_u8(vceqq_u8(chunk, v_hyphen), vceqq_u8(chunk, v_underscore));
                let valid: uint8x16_t = vorrq_u8(vorrq_u8(is_digit, is_alpha), is_sym);
                if vminvq_u8(valid) == 0 {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let mut idx: usize = 0;
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is mandatory on `x86_64`; every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let v_zero: __m128i = _mm_setzero_si128();
            let v_digit_base: __m128i = _mm_set1_epi8(ASCII_DIGIT_ZERO as i8);
            let v_digit_span: __m128i = _mm_set1_epi8(ASCII_DIGIT_SPAN as i8);
            let v_lower_bit: __m128i = _mm_set1_epi8(ASCII_LOWER_BIT as i8);
            let v_lower_a: __m128i = _mm_set1_epi8(ASCII_LOWER_A as i8);
            let v_alpha_span: __m128i = _mm_set1_epi8(ASCII_ALPHA_SPAN as i8);
            let v_hyphen: __m128i = _mm_set1_epi8(ASCII_HYPHEN_BYTE as i8);
            let v_underscore: __m128i = _mm_set1_epi8(ASCII_UNDERSCORE_BYTE as i8);
            loop {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let d_off: __m128i = _mm_sub_epi8(chunk, v_digit_base);
                let is_digit: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(d_off, v_digit_span), v_zero);
                let folded: __m128i = _mm_or_si128(chunk, v_lower_bit);
                let a_off: __m128i = _mm_sub_epi8(folded, v_lower_a);
                let is_alpha: __m128i = _mm_cmpeq_epi8(_mm_subs_epu8(a_off, v_alpha_span), v_zero);
                let is_sym: __m128i = _mm_or_si128(
                    _mm_cmpeq_epi8(chunk, v_hyphen),
                    _mm_cmpeq_epi8(chunk, v_underscore),
                );
                let valid: __m128i = _mm_or_si128(_mm_or_si128(is_digit, is_alpha), is_sym);
                if _mm_movemask_epi8(valid) != 0xFFFF {
                    return false;
                }
                if idx + 16 >= len {
                    return true;
                }
                idx += 16;
                if idx + 16 > len {
                    idx = len - 16;
                }
            }
        }
    }
    let _: usize = len;
    bytes.iter().copied().all(is_base64url_byte)
}

/// Validates an RFC 8555 §8.3 HTTP-01 challenge token (`43..=128` Base64URL characters).
///
/// Rejects path traversal (`..`, `/`), control characters, whitespace, non-ASCII bytes, and
/// out-of-range lengths using SIMD/SWAR byte validation.
///
/// # Arguments
///
/// - `&str` - Candidate challenge token or account thumbprint string.
///
/// # Returns
///
/// - `bool` - `true` when the token conforms strictly to RFC 8555 §8.3.
#[inline(always)]
pub(crate) fn is_valid_acme_token(token: &str) -> bool {
    let bytes: &[u8] = token.as_bytes();
    let len: usize = bytes.len();
    (MIN_ACME_TOKEN_LEN..=MAX_ACME_TOKEN_LEN).contains(&len) && is_all_base64url_simd(bytes)
}

/// Validates an RFC 8555 key authorization string (`[A-Za-z0-9_.-]`, non-empty, bounded).
///
/// # Arguments
///
/// - `&str` - Candidate key authorization payload.
///
/// # Returns
///
/// - `bool` - `true` when syntactically valid and free of unsafe control bytes.
#[inline(always)]
pub(crate) fn is_valid_key_authorization(key_auth: &str) -> bool {
    let bytes: &[u8] = key_auth.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_ACME_KEY_AUTH_LEN {
        return false;
    }
    bytes
        .iter()
        .copied()
        .all(|b: u8| is_base64url_byte(b) || b == ASCII_DOT_BYTE)
}

/// Scans `bytes` for ASCII control or whitespace characters (`<= 0x20` or `0x7F`).
///
/// # Arguments
///
/// - `&[u8]` - Candidate host or prefix bytes.
///
/// # Returns
///
/// - `bool` - `true` when any unsafe byte is found.
#[inline(always)]
pub(crate) fn has_control_or_whitespace_bytes(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b: &u8| b <= ASCII_SPACE_BYTE || b == ASCII_DEL_BYTE)
}

/// Validates a non-zero decimal TCP/UDP port string (`1..=65535`).
///
/// # Arguments
///
/// - `&str` - Candidate decimal port string.
///
/// # Returns
///
/// - `Option<u16>` - Parsed non-zero port number, or `None`.
#[inline(always)]
pub(crate) fn validate_port_str(port_str: &str) -> Option<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b: u8| b.is_ascii_digit()) {
        return None;
    }
    let port: u16 = port_str.parse::<u16>().ok()?;
    if port == 0 {
        return None;
    }
    Some(port)
}

/// Validates and extracts the bare hostname (without optional `:port`) from a `Host` header or config entry.
///
/// # Arguments
///
/// - `&str` - Raw `Host` header value or configured hostname.
///
/// # Returns
///
/// - `Option<&str>` - Sanitized hostname slice (preserving `[ipv6]` brackets), or `None`.
#[inline(always)]
pub(crate) fn extract_safe_host(raw: &str) -> Option<&str> {
    let bytes: &[u8] = raw.as_bytes();
    let len: usize = bytes.len();
    if len == 0 || len > MAX_HOST_LEN {
        return None;
    }
    if bytes[0] == ASCII_LBRACKET_BYTE {
        let mut close: Option<usize> = None;
        for (i, &b) in bytes.iter().enumerate() {
            if HOST_BAD_LUT[usize::from(b)] {
                return None;
            }
            if close.is_none() && b == b']' {
                close = Some(i);
            }
        }
        let close_idx: usize = close?;
        if close_idx <= 1 {
            return None;
        }
        let host_part: &str = &raw[..=close_idx];
        let rest: &str = &raw[close_idx + 1..];
        if rest.is_empty() {
            return Some(host_part);
        }
        let port_str: &str = rest.strip_prefix(':')?;
        validate_port_str(port_str)?;
        return Some(host_part);
    }
    let mut colon_idx: Option<usize> = None;
    for (i, &b) in bytes.iter().enumerate() {
        if HOST_BAD_LUT[usize::from(b)] {
            return None;
        }
        if b == b':' {
            if colon_idx.is_some() {
                return None;
            }
            colon_idx = Some(i);
        }
    }
    if let Some(cidx) = colon_idx {
        if cidx == 0 {
            return None;
        }
        validate_port_str(&raw[cidx + 1..])?;
        return Some(&raw[..cidx]);
    }
    Some(raw)
}

/// Validates and normalizes a configured ACME challenge prefix so it starts and ends with `/`.
///
/// # Arguments
///
/// - `&str` - Raw configured prefix.
///
/// # Returns
///
/// - `Option<String>` - Normalized prefix ending with `/`, or `None` if invalid.
pub(crate) fn normalize_acme_prefix(raw: &str) -> Option<String> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PREFIX_LEN
        || bytes[0] != ASCII_SLASH_BYTE
        || has_control_or_whitespace_bytes(bytes)
    {
        return None;
    }
    let trimmed: &str = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let mut normalized: String = String::with_capacity(trimmed.len() + 1);
    normalized.push_str(trimmed);
    normalized.push('/');
    Some(normalized)
}

/// Compiles a normalized list of hostnames into a [`HostMatcher`], or `None` when empty.
///
/// # Arguments
///
/// - `&[String]` - Configured raw host entries.
///
/// # Returns
///
/// - `Result<Option<HostMatcher>, AcmeError>` - Compiled matcher, or `InvalidHost`.
pub(crate) fn compile_host_matcher(raw_hosts: &[String]) -> Result<Option<HostMatcher>, AcmeError> {
    if raw_hosts.is_empty() {
        return Ok(None);
    }
    let mut normalized: Vec<String> = Vec::with_capacity(raw_hosts.len());
    for raw in raw_hosts {
        let host: &str = extract_safe_host(raw).ok_or(AcmeError::InvalidHost)?;
        let lowered: String = host.to_ascii_lowercase();
        if !normalized.contains(&lowered) {
            normalized.push(lowered);
        }
    }
    if normalized.len() <= EXACT_SET_THRESHOLD {
        return Ok(Some(HostMatcher {
            small: normalized.into_boxed_slice(),
            set: None,
        }));
    }
    let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
    for host in normalized {
        set.insert(host);
    }
    Ok(Some(HostMatcher {
        small: Box::new([]),
        set: Some(set),
    }))
}

/// Computes the deterministic shard index (`0..CHALLENGE_SHARD_COUNT`) for a challenge token.
///
/// # Arguments
///
/// - `&str` - Challenge token.
///
/// # Returns
///
/// - `usize` - Shard index.
#[inline(always)]
pub(crate) fn challenge_shard_index(token: &str) -> usize {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in token.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (hash as usize) & CHALLENGE_SHARD_MASK
}

/// Formats a decimal `usize` into an uninitialized 20-byte stack buffer without heap allocation.
///
/// # Arguments
///
/// - `usize` - Non-negative integer value.
/// - `&mut [MaybeUninit<u8>; USIZE_STACK_CAP]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&[u8]` - Borrowed ASCII decimal byte slice inside `buf`.
#[inline(always)]
pub(crate) fn format_usize_stack(
    mut value: usize,
    buf: &mut [MaybeUninit<u8>; USIZE_STACK_CAP],
) -> &[u8] {
    let mut pos: usize = USIZE_STACK_CAP;
    while value >= 100 {
        let pair: usize = (value % 100) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = value * 2;
        pos -= 2;
        buf[pos].write(DEC_PAIR_LUT[pair]);
        buf[pos + 1].write(DEC_PAIR_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(ASCII_DIGIT_ZERO + (value as u8));
    }
    // SAFETY: All bytes in `pos..USIZE_STACK_CAP` were initialized with ASCII digits above.
    unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), USIZE_STACK_CAP - pos) }
}

/// Pre-bakes a single frozen HTTP/1.1 `200 OK` GET or HEAD wire frame for stateless thumbprint hits.
///
/// # Arguments
///
/// - `AcmeContentType` - Configured `Content-Type` header variant.
/// - `&str` - Validated key authorization payload.
/// - `bool` - `true` for `HEAD` (headers only), `false` for `GET` (headers + body).
///
/// # Returns
///
/// - `Arc<[u8]>` - Frozen HTTP/1.1 wire frame.
pub(crate) fn bake_h1_challenge_wire_single(
    content_type: AcmeContentType,
    key_authorization: &str,
    is_head: bool,
) -> Arc<[u8]> {
    let prefix: &[u8] = match content_type {
        AcmeContentType::OctetStream => WIRE_H1_200_OCTET_PREFIX,
        AcmeContentType::TextPlain => WIRE_H1_200_PLAIN_PREFIX,
    };
    let body_bytes: &[u8] = key_authorization.as_bytes();
    let mut len_buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    let len_bytes: &[u8] = format_usize_stack(body_bytes.len(), &mut len_buf);
    let head_len: usize = prefix.len() + len_bytes.len() + WIRE_H1_CRLF_CRLF.len();
    let cap: usize = if is_head {
        head_len
    } else {
        head_len + body_bytes.len()
    };
    let mut buf: Vec<u8> = Vec::with_capacity(cap);
    buf.extend_from_slice(prefix);
    buf.extend_from_slice(len_bytes);
    buf.extend_from_slice(WIRE_H1_CRLF_CRLF);
    if !is_head {
        buf.extend_from_slice(body_bytes);
    }
    Arc::from(buf)
}

/// Pre-bakes frozen HTTP/1.1 `200 OK` GET and HEAD wire response buffers for a key authorization.
///
/// # Arguments
///
/// - `AcmeContentType` - Configured `Content-Type` header variant.
/// - `&str` - Validated key authorization payload.
///
/// # Returns
///
/// - `(Arc<[u8]>, Arc<[u8]>)` - `(wire_get, wire_head)` frozen HTTP/1.1 wire frames.
pub(crate) fn bake_h1_challenge_wires(
    content_type: AcmeContentType,
    key_authorization: &str,
) -> (Arc<[u8]>, Arc<[u8]>) {
    let prefix: &[u8] = match content_type {
        AcmeContentType::OctetStream => WIRE_H1_200_OCTET_PREFIX,
        AcmeContentType::TextPlain => WIRE_H1_200_PLAIN_PREFIX,
    };
    let body_bytes: &[u8] = key_authorization.as_bytes();
    let mut len_buf: [MaybeUninit<u8>; USIZE_STACK_CAP] =
        [const { MaybeUninit::uninit() }; USIZE_STACK_CAP];
    let len_bytes: &[u8] = format_usize_stack(body_bytes.len(), &mut len_buf);
    let head_len: usize = prefix.len() + len_bytes.len() + WIRE_H1_CRLF_CRLF.len();
    let mut head: Vec<u8> = Vec::with_capacity(head_len);
    head.extend_from_slice(prefix);
    head.extend_from_slice(len_bytes);
    head.extend_from_slice(WIRE_H1_CRLF_CRLF);
    let mut get_buf: Vec<u8> = Vec::with_capacity(head_len + body_bytes.len());
    get_buf.extend_from_slice(&head);
    get_buf.extend_from_slice(body_bytes);
    (Arc::from(get_buf), Arc::from(head))
}

/// Stores a staged ACME response in `ctx`, reusing any uniquely owned keep-alive slot without SipHash on compact maps.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `AcmeStagedResponse` - Staged response ready for async wire emission.
#[inline(always)]
pub(crate) fn store_staged_acme_response(ctx: &mut Context, staged: AcmeStagedResponse) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let existing_slot: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ACME_STAGED_RESPONSE_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)
    } else {
        attrs.get_mut(ACME_STAGED_RESPONSE_MAP_KEY)
    };
    if let Some(slot) = existing_slot {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<StagedAcmeSlot>()
        {
            existing.staged = Some(staged);
            return;
        }
        *slot = Arc::new(StagedAcmeSlot {
            staged: Some(staged),
        });
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(
        ACME_STAGED_RESPONSE_MAP_KEY.to_owned(),
        Arc::new(StagedAcmeSlot {
            staged: Some(staged),
        }),
    );
}

/// Consumes any staged ACME response from `ctx` without cloning, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<AcmeStagedResponse>` - Staged response, if present.
#[inline(always)]
pub(crate) fn take_staged_acme_response(ctx: &mut Context) -> Option<AcmeStagedResponse> {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
        attrs
            .iter_mut()
            .find(|(k, _): &(&String, &mut ArcAnySendSync)| {
                k.as_str() == ACME_STAGED_RESPONSE_MAP_KEY
            })
            .map(|(_, s): (&String, &mut ArcAnySendSync)| s)?
    } else {
        attrs.get_mut(ACME_STAGED_RESPONSE_MAP_KEY)?
    };
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<StagedAcmeSlot>()
    {
        return existing.staged.take();
    }
    None
}

/// Returns the calling thread's telemetry stripe index (`0..TELEMETRY_STRIPE_COUNT`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe slot index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    TELEMETRY_STRIPE_INDEX.with(|idx: &usize| *idx)
}

/// Transmits a staged ACME HTTP-01 response onto `stream` using frozen HTTP/1.1 frames or H2/H3 fallback.
///
/// # Arguments
///
/// - `AcmeContentType` - Configured `Content-Type` header variant.
/// - `&AcmeStagedResponse` - Staged challenge or rejection response.
/// - `&mut Stream` - Active client stream.
/// - `&mut Context` - Active request context.
pub(crate) async fn send_staged_acme_response(
    content_type: AcmeContentType,
    staged: &AcmeStagedResponse,
    stream: &mut Stream,
    ctx: &mut Context,
) {
    let version: HttpVersion = ctx.get_request().get_version().clone();
    if version.is_http1_1() {
        let wire: &[u8] = match staged {
            AcmeStagedResponse::Challenge { wire_h1, .. } => wire_h1.as_ref(),
            AcmeStagedResponse::InvalidToken => WIRE_H1_400_INVALID_TOKEN,
            AcmeStagedResponse::HostRejected => WIRE_H1_403_HOST_REJECTED,
            AcmeStagedResponse::NotFound => WIRE_H1_404_NOT_FOUND,
            AcmeStagedResponse::MethodNotAllowed => WIRE_H1_405_METHOD_NOT_ALLOWED,
        };
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
        return;
    }
    let response: &mut Response = ctx.get_mut_response();
    response
        .set_version(version)
        .set_header(CACHE_CONTROL_HEADER, CACHE_CONTROL_NO_STORE);
    match staged {
        AcmeStagedResponse::Challenge {
            key_authorization,
            is_head,
            ..
        } => {
            let ct_value: &str = content_type.header_value();
            let body_bytes: &[u8] = key_authorization.as_bytes();
            let len_str: String = body_bytes.len().to_string();
            response
                .set_status_code(HttpStatus::Ok.code())
                .set_header(CONTENT_TYPE_HEADER, ct_value)
                .set_header(CONTENT_LENGTH, len_str);
            if *is_head {
                response.set_body(Vec::new());
            } else {
                response.set_body(body_bytes);
            }
        }
        AcmeStagedResponse::InvalidToken => {
            response
                .set_status_code(HttpStatus::BadRequest.code())
                .set_header(CONTENT_LENGTH, ZERO_STR)
                .set_body(Vec::new());
        }
        AcmeStagedResponse::HostRejected => {
            response
                .set_status_code(HttpStatus::Forbidden.code())
                .set_header(CONTENT_LENGTH, ZERO_STR)
                .set_body(Vec::new());
        }
        AcmeStagedResponse::NotFound => {
            response
                .set_status_code(HttpStatus::NotFound.code())
                .set_header(CONTENT_LENGTH, ZERO_STR)
                .set_body(Vec::new());
        }
        AcmeStagedResponse::MethodNotAllowed => {
            response
                .set_status_code(HttpStatus::MethodNotAllowed.code())
                .set_header(ALLOW_HEADER, ALLOW_GET_HEAD)
                .set_header(CONTENT_LENGTH, ZERO_STR)
                .set_body(Vec::new());
        }
    }
    let wire: Vec<u8> = ctx.build_response();
    let _: Result<(), ResponseError> = stream.try_send(wire).await;
}
