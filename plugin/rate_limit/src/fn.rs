use super::*;

/// Computes the shard index for `key` using zero-allocation 8-byte word hashing.
///
/// # Arguments
///
/// - `&str` - Bucket key.
///
/// # Returns
///
/// - `usize` - Shard index in `0..RATE_LIMIT_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn rate_limit_shard_index(key: &str) -> usize {
    let mut hasher: FxHasher = FxHasher::default();
    hasher.write(key.as_bytes());
    let h: u64 = hasher.finish();
    (((h >> 32) ^ h) as usize) & (RATE_LIMIT_SHARD_COUNT - 1)
}

/// Converts nanoseconds upward to whole seconds (minimum `1` when `nanos > 0`).
///
/// # Arguments
///
/// - `u64` - Duration in nanoseconds.
///
/// # Returns
///
/// - `u64` - Ceiling whole seconds.
#[inline(always)]
pub(crate) fn ceil_nanos_to_secs(nanos: u64) -> u64 {
    if nanos == 0 {
        return 0;
    }
    if nanos <= NANOS_PER_SEC {
        return 1;
    }
    nanos.div_ceil(NANOS_PER_SEC)
}

/// Formats an unsigned 64-bit integer into `buf` without heap allocation or prior zero-initialization using a 2-digit LUT.
///
/// # Arguments
///
/// - `u64` - Value to format in decimal.
/// - `&mut [MaybeUninit<u8>; U64_STACK_BUF_LEN]` - Uninitialized stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed decimal string slice inside `buf`.
#[inline]
pub(crate) fn format_u64_stack(
    mut value: u64,
    buf: &mut [MaybeUninit<u8>; U64_STACK_BUF_LEN],
) -> &str {
    if value < 100 {
        return DEC_0_99[value as usize];
    }
    let mut pos: usize = U64_STACK_BUF_LEN;
    while value >= 100 {
        let pair: usize = ((value % 100) as usize) * 2;
        value /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if value >= 10 {
        let pair: usize = (value as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    } else {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + value as u8);
    }
    let slice: &[u8] =
        unsafe { from_raw_parts(buf.as_ptr().add(pos).cast::<u8>(), U64_STACK_BUF_LEN - pos) };
    unsafe { from_utf8_unchecked(slice) }
}

/// Borrows the last value of request header `name` case-insensitively without heap allocation.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Header name to inspect.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[inline]
pub(crate) fn get_request_header_back_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    let bytes: &[u8] = name.as_bytes();
    if !bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
        return request
            .get_headers()
            .get(name)
            .and_then(|values: &VecDeque<String>| values.back())
            .map(String::as_str);
    }
    if bytes.len() <= STACK_HEADER_NAME_LEN {
        let mut stack_key: [MaybeUninit<u8>; STACK_HEADER_NAME_LEN] =
            [MaybeUninit::uninit(); STACK_HEADER_NAME_LEN];
        for (dst, &src) in stack_key.iter_mut().zip(bytes.iter()) {
            dst.write(src.to_ascii_lowercase());
        }
        let lowered_bytes: &[u8] =
            unsafe { from_raw_parts(stack_key.as_ptr().cast::<u8>(), bytes.len()) };
        let lower: &str = from_utf8(lowered_bytes).unwrap_or_default();
        return request
            .get_headers()
            .get(lower)
            .and_then(|values: &VecDeque<String>| values.back())
            .map(String::as_str);
    }
    request
        .get_headers()
        .get(&name.to_ascii_lowercase())
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Appends one decimal octet (`0..=255`) into `buf` at `pos` using the 2-digit lookup table.
///
/// # Arguments
///
/// - `u8` - Octet value.
/// - `&mut [u8]` - Destination byte slice.
/// - `usize` - Starting write offset.
///
/// # Returns
///
/// - `usize` - Updated write offset.
#[inline(always)]
pub(crate) fn write_octet(octet: u8, buf: &mut [u8], pos: usize) -> usize {
    if octet >= 100 {
        let hundreds: u8 = octet / 100;
        let rem: usize = ((octet - hundreds * 100) as usize) * 2;
        buf[pos] = BYTE_ZERO + hundreds;
        buf[pos + 1] = DEC_DIGITS_LUT[rem];
        buf[pos + 2] = DEC_DIGITS_LUT[rem + 1];
        return pos + 3;
    }
    if octet >= 10 {
        let pair: usize = (octet as usize) * 2;
        buf[pos] = DEC_DIGITS_LUT[pair];
        buf[pos + 1] = DEC_DIGITS_LUT[pair + 1];
        return pos + 2;
    }
    buf[pos] = BYTE_ZERO + octet;
    pos + 1
}

/// Formats `ip` into `buf` without heap allocation.
///
/// # Arguments
///
/// - `IpAddr` - Peer IP address.
/// - `&mut [u8; IP_STACK_BUF_LEN]` - Stack byte buffer.
///
/// # Returns
///
/// - `&str` - Borrowed formatted IP string slice inside `buf`.
#[inline]
pub(crate) fn format_ip_stack(ip: IpAddr, buf: &mut [u8; IP_STACK_BUF_LEN]) -> &str {
    match ip {
        IpAddr::V4(v4) => {
            let octets: [u8; 4] = v4.octets();
            let mut pos: usize = write_octet(octets[0], buf, 0);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[1], buf, pos + 1);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[2], buf, pos + 1);
            buf[pos] = BYTE_DOT;
            pos = write_octet(octets[3], buf, pos + 1);
            unsafe { from_utf8_unchecked(&buf[..pos]) }
        }
        IpAddr::V6(v6) => {
            let mut writer: StackFmtWriter<'_> = StackFmtWriter { buf, len: 0 };
            let _: fmt::Result = write!(&mut writer, "{v6}");
            let written: usize = writer.len;
            from_utf8(&buf[..written]).unwrap_or(FALLBACK_CLIENT_KEY)
        }
    }
}

/// Resolves the client IP key directly as a borrowed slice without heap allocation.
///
/// # Arguments
///
/// - `&Stream` - Transport stream.
/// - `&'a Context` - Request context.
/// - `bool` - Whether forwarding headers (`X-Forwarded-For` / `X-Real-Ip`) are trusted.
/// - `&'a mut [u8; IP_STACK_BUF_LEN]` - Stack scratch buffer used when formatting peer socket IPs.
///
/// # Returns
///
/// - `&'a str` - Borrowed client IP partition key.
#[inline]
pub(crate) fn resolve_client_ip_ref<'a>(
    stream: &Stream,
    ctx: &'a Context,
    trust_proxy: bool,
    buf: &'a mut [u8; IP_STACK_BUF_LEN],
) -> &'a str {
    if trust_proxy {
        let request: &'a Request = ctx.get_request();
        if let Some(xff) = request
            .get_headers()
            .get(X_FORWARDED_FOR)
            .and_then(|values: &VecDeque<String>| values.back())
        {
            let first: &'a str = xff
                .split(XFF_COMMA_DELIMITER)
                .next()
                .unwrap_or(xff.as_str());
            let trimmed: &'a str = first.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        if let Some(real_ip) = request
            .get_headers()
            .get(X_REAL_IP)
            .and_then(|values: &VecDeque<String>| values.back())
        {
            let trimmed: &'a str = real_ip.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
    }
    if let Ok(addr) = stream.get_peer_addr() {
        let peer: SocketAddr = addr;
        return format_ip_stack(peer.ip(), buf);
    }
    FALLBACK_CLIENT_KEY
}

/// Extracts the first client IP token from `X-Forwarded-For`, `X-Real-Ip`, or peer socket address.
///
/// # Arguments
///
/// - `&Stream` - Transport stream.
/// - `&Context` - Request context.
/// - `bool` - Whether forwarding headers (`X-Forwarded-For` / `X-Real-Ip`) are trusted.
///
/// # Returns
///
/// - `String` - Resolved client key.
#[inline]
pub(crate) fn resolve_client_ip(stream: &Stream, ctx: &Context, trust_proxy: bool) -> String {
    if trust_proxy {
        let request: &Request = ctx.get_request();
        if let Some(xff) = request
            .get_headers()
            .get(X_FORWARDED_FOR)
            .and_then(|values: &VecDeque<String>| values.back())
        {
            let first: &str = xff
                .split(XFF_COMMA_DELIMITER)
                .next()
                .unwrap_or(xff.as_str());
            let trimmed: &str = first.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        if let Some(real_ip) = request
            .get_headers()
            .get(X_REAL_IP)
            .and_then(|values: &VecDeque<String>| values.back())
        {
            let trimmed: &str = real_ip.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
    }
    if let Ok(addr) = stream.get_peer_addr() {
        let mut ip_buf: [u8; IP_STACK_BUF_LEN] = [0u8; IP_STACK_BUF_LEN];
        return format_ip_stack(addr.ip(), &mut ip_buf).to_owned();
    }
    FALLBACK_CLIENT_KEY.to_owned()
}

/// Applies `RateLimit-*` headers and `429 Too Many Requests` status onto `response` in one batch.
///
/// # Arguments
///
/// - `&RateLimitPolicy` - Active rate-limiting policy.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Evaluated quota decision.
/// - `&mut Response` - Target HTTP response.
#[inline]
pub(crate) fn apply_rate_limit_response(
    policy: &RateLimitPolicy,
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    response: &mut Response,
) {
    let include_headers: bool = policy.get_include_headers();
    if decision.get_allowed() {
        if include_headers {
            let mut limit_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let mut rem_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let mut reset_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
            let limit_str: &str = if decision.get_limit() == expected_limit {
                preformatted_limit
            } else {
                format_u64_stack(decision.get_limit(), &mut limit_buf)
            };
            let rem_str: &str = format_u64_stack(decision.get_remaining(), &mut rem_buf);
            let reset_str: &str = format_u64_stack(decision.get_reset_after_secs(), &mut reset_buf);
            response.set_headers_batch(&[
                (HEADER_RATE_LIMIT_LIMIT, limit_str),
                (HEADER_RATE_LIMIT_REMAINING, rem_str),
                (HEADER_RATE_LIMIT_RESET, reset_str),
            ]);
        }
        return;
    }
    let mut retry_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
        [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
    let retry_str: &str = format_u64_stack(decision.get_retry_after_secs(), &mut retry_buf);
    response.set_status_code(HttpStatus::TooManyRequests.code());
    response.get_mut_body().clear();
    if include_headers {
        let mut limit_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let mut rem_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let mut reset_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
        let limit_str: &str = if decision.get_limit() == expected_limit {
            preformatted_limit
        } else {
            format_u64_stack(decision.get_limit(), &mut limit_buf)
        };
        let rem_str: &str = format_u64_stack(decision.get_remaining(), &mut rem_buf);
        let reset_str: &str = format_u64_stack(decision.get_reset_after_secs(), &mut reset_buf);
        response.set_headers_batch(&[
            (HEADER_RATE_LIMIT_LIMIT, limit_str),
            (HEADER_RATE_LIMIT_REMAINING, rem_str),
            (HEADER_RATE_LIMIT_RESET, reset_str),
            (RETRY_AFTER, retry_str),
        ]);
    } else {
        response.set_header(RETRY_AFTER, retry_str);
    }
}

/// Appends `bytes` into an uninitialized stack wire buffer at `*pos`.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Destination stack buffer.
/// - `&mut usize` - Running write cursor updated in place.
/// - `&[u8]` - Source byte slice to copy.
#[inline(always)]
pub(crate) fn push_wire_bytes(
    buf: &mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
    pos: &mut usize,
    bytes: &[u8],
) {
    let start: usize = *pos;
    let len: usize = bytes.len();
    unsafe {
        copy_nonoverlapping(
            bytes.as_ptr(),
            buf.as_mut_ptr().add(start).cast::<u8>(),
            len,
        );
    }
    *pos = start + len;
}

/// Formats `value` directly into `buf` at `*pos` without intermediate buffers.
///
/// # Arguments
///
/// - `&mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Destination stack wire buffer.
/// - `&mut usize` - Running write cursor updated in place.
/// - `u64` - Unsigned decimal value to append.
#[inline(always)]
pub(crate) fn push_u64_wire_bytes(
    buf: &mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
    pos: &mut usize,
    value: u64,
) {
    if value < 100 {
        push_wire_bytes(buf, pos, DEC_0_99[value as usize].as_bytes());
        return;
    }
    let mut tmp: [MaybeUninit<u8>; U64_STACK_BUF_LEN] = [MaybeUninit::uninit(); U64_STACK_BUF_LEN];
    let digits: &str = format_u64_stack(value, &mut tmp);
    push_wire_bytes(buf, pos, digits.as_bytes());
}

/// Builds the frozen HTTP/1.1 `429 Too Many Requests` wire prefix through the first dynamic field.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers are enabled.
/// - `&str` - Preformatted `RateLimit-Limit` value.
///
/// # Returns
///
/// - `Box<[u8]>` - Frozen HTTP/1.1 `429` header prefix bytes.
pub(crate) fn build_prebuilt_429_prefix(
    include_headers: bool,
    preformatted_limit: &str,
) -> Box<[u8]> {
    let mut out: Vec<u8> = Vec::with_capacity(96);
    out.extend_from_slice(WIRE_429_STATUS);
    if include_headers {
        out.extend_from_slice(WIRE_HDR_LIMIT);
        out.extend_from_slice(preformatted_limit.as_bytes());
        out.extend_from_slice(WIRE_CRLF);
        out.extend_from_slice(WIRE_HDR_REMAINING);
    } else {
        out.extend_from_slice(WIRE_HDR_RETRY_AFTER);
    }
    out.into_boxed_slice()
}

/// Formats a complete HTTP/1.1 `429 Too Many Requests` wire response using a pre-baked frozen header prefix.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers should be emitted alongside `Retry-After`.
/// - `&[u8]` - Pre-baked frozen HTTP/1.1 `429` prefix matching `expected_limit`.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Throttled quota decision.
/// - `&'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Complete initialized HTTP/1.1 `429` wire slice inside `buf`.
#[inline]
pub(crate) fn format_rate_limit_429_wire_prefixed<'a>(
    include_headers: bool,
    prebuilt_prefix: &[u8],
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    buf: &'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
) -> &'a [u8] {
    if include_headers && decision.get_limit() != expected_limit {
        return format_rate_limit_429_wire(
            include_headers,
            expected_limit,
            preformatted_limit,
            decision,
            buf,
        );
    }
    let mut pos: usize = 0;
    push_wire_bytes(buf, &mut pos, prebuilt_prefix);
    if include_headers {
        push_u64_wire_bytes(buf, &mut pos, decision.get_remaining());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RESET);
        push_u64_wire_bytes(buf, &mut pos, decision.get_reset_after_secs());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RETRY_AFTER);
    }
    push_u64_wire_bytes(buf, &mut pos, decision.get_retry_after_secs());
    push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    push_wire_bytes(buf, &mut pos, WIRE_429_TAIL);
    unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
}

/// Formats a complete HTTP/1.1 `429 Too Many Requests` wire response onto `buf` without heap allocation.
///
/// # Arguments
///
/// - `bool` - Whether `RateLimit-*` headers should be emitted alongside `Retry-After`.
/// - `u64` - Expected quota limit matching `preformatted_limit`.
/// - `&str` - Preformatted decimal string for `expected_limit`.
/// - `&RateLimitDecision` - Throttled quota decision.
/// - `&'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN]` - Uninitialized stack output buffer.
///
/// # Returns
///
/// - `&'a [u8]` - Complete initialized HTTP/1.1 `429` wire slice inside `buf`.
#[inline]
pub(crate) fn format_rate_limit_429_wire<'a>(
    include_headers: bool,
    expected_limit: u64,
    preformatted_limit: &str,
    decision: &RateLimitDecision,
    buf: &'a mut [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN],
) -> &'a [u8] {
    let mut pos: usize = 0;
    push_wire_bytes(buf, &mut pos, WIRE_429_STATUS);
    if include_headers {
        push_wire_bytes(buf, &mut pos, WIRE_HDR_LIMIT);
        if decision.get_limit() == expected_limit {
            push_wire_bytes(buf, &mut pos, preformatted_limit.as_bytes());
        } else {
            push_u64_wire_bytes(buf, &mut pos, decision.get_limit());
        }
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_REMAINING);
        push_u64_wire_bytes(buf, &mut pos, decision.get_remaining());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
        push_wire_bytes(buf, &mut pos, WIRE_HDR_RESET);
        push_u64_wire_bytes(buf, &mut pos, decision.get_reset_after_secs());
        push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    }
    push_wire_bytes(buf, &mut pos, WIRE_HDR_RETRY_AFTER);
    push_u64_wire_bytes(buf, &mut pos, decision.get_retry_after_secs());
    push_wire_bytes(buf, &mut pos, WIRE_CRLF);
    push_wire_bytes(buf, &mut pos, WIRE_429_TAIL);
    unsafe { from_raw_parts(buf.as_ptr().cast::<u8>(), pos) }
}

/// Stashes a sync rejection in `ctx`, reusing any existing unique attribute slot in place on keep-alive.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `Option<RateLimitDecision>` - Optional HTTP/1.1 decision (`None` for H2/H3).
#[inline(always)]
pub(crate) fn stash_rate_limit_slot(ctx: &mut Context, decision: Option<RateLimitDecision>) {
    if let Some(slot) = ctx
        .get_mut_attributes()
        .get_mut(ATTR_RATE_LIMIT_REJECTED_MAP_KEY)
        && let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RateLimitStagedSlot>()
    {
        existing.pending = true;
        existing.decision = decision;
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_RATE_LIMIT_REJECTED_MAP_KEY.to_owned(),
        Arc::new(RateLimitStagedSlot {
            pending: true,
            decision,
        }),
    );
}

/// Marks `ctx` as having a pre-populated `429` response ready for async flush in `RateLimitHook::handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[inline(always)]
pub(crate) fn stash_rate_limit_rejected(ctx: &mut Context) {
    stash_rate_limit_slot(ctx, None);
}

/// Stashes a rejected [`RateLimitDecision`] for zero-allocation HTTP/1.1 stack wire flushing in `RateLimitHook::handle`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `RateLimitDecision` - Throttled quota decision.
#[inline(always)]
pub(crate) fn stash_rate_limit_decision(ctx: &mut Context, decision: RateLimitDecision) {
    stash_rate_limit_slot(ctx, Some(decision));
}

/// Consumes any sync-rejection marker or HTTP/1.1 decision placed by `RateLimitHook::try_handle_sync`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `Option<Option<RateLimitDecision>>` - `None` when nothing was staged, `Some(Some(decision))` for HTTP/1.1 stack wire send, or `Some(None)` when `ctx.get_response()` is ready.
#[inline(always)]
pub(crate) fn take_rate_limit_staged(ctx: &mut Context) -> Option<Option<RateLimitDecision>> {
    if ctx.get_attributes().is_empty() {
        return None;
    }
    let slot: &mut ArcAnySendSync = ctx
        .get_mut_attributes()
        .get_mut(ATTR_RATE_LIMIT_REJECTED_MAP_KEY)?;
    if let Some(any_mut) = Arc::get_mut(slot)
        && let Some(existing) = any_mut.downcast_mut::<RateLimitStagedSlot>()
        && existing.pending
    {
        existing.pending = false;
        return Some(existing.decision.take());
    }
    None
}
