use super::*;

/// Returns the calling thread's cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Thread-local stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|slot: &usize| *slot)
}

/// Marks `byte` in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&mut [u64; 4]` - Target 256-bit mask.
/// - `u8` - Byte value to set.
#[inline(always)]
pub(crate) fn mask256_set(mask: &mut [u64; 4], byte: u8) {
    mask[(byte >> 6) as usize] |= 1u64 << (byte & 63);
}

/// Tests whether `byte` is present in a 256-bit four-word lookup mask.
///
/// # Arguments
///
/// - `&[u64; 4]` - Prebuilt 256-bit mask.
/// - `u8` - Candidate byte value.
///
/// # Returns
///
/// - `bool` - `true` when the bit for `byte` is set.
#[inline(always)]
pub(crate) fn mask256_contains(mask: &[u64; 4], byte: u8) -> bool {
    (mask[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
}

/// Checks whether `bytes` contains any unsafe ASCII byte (`<= 0x20` or `0x7F`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate path, extension, or pattern byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control, whitespace, or DEL byte is present.
#[inline(always)]
pub(crate) fn has_unsafe_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = vdupq_n_u8(BYTE_SPACE);
        let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let bad: uint8x16_t = vorrq_u8(vcleq_u8(chunk, v_sp), vceqq_u8(chunk, v_del));
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
        let v_after_sp: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x21));
        let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let bad: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_after_sp),
                _mm_cmpeq_epi8(chunk, v_del),
            );
            if _mm_movemask_epi8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b <= BYTE_SPACE || b == BYTE_DEL {
            return true;
        }
        idx += 1;
    }
    false
}

/// Checks whether `bytes` contains any control (`< 0x20` or `0x7F`) or header delimiter byte (`;`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Candidate `unavailable_after` date byte slice.
///
/// # Returns
///
/// - `bool` - `true` when any control, DEL, or semicolon byte is present.
#[inline(always)]
pub(crate) fn has_invalid_date_byte_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut idx: usize = 0;
    #[cfg(target_arch = "aarch64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_ctl: uint8x16_t = vdupq_n_u8(0x1F);
        let v_del: uint8x16_t = vdupq_n_u8(BYTE_DEL);
        let v_semi: uint8x16_t = vdupq_n_u8(BYTE_SEMICOLON);
        while idx + 16 <= len {
            let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
            let ctl_or_del: uint8x16_t = vorrq_u8(vcleq_u8(chunk, v_ctl), vceqq_u8(chunk, v_del));
            let bad: uint8x16_t = vorrq_u8(ctl_or_del, vceqq_u8(chunk, v_semi));
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = _mm_set1_epi8(i8::MIN);
        let v_space_biased: __m128i = _mm_set1_epi8(i8::MIN.wrapping_add(0x20));
        let v_del: __m128i = _mm_set1_epi8(BYTE_DEL as i8);
        let v_semi: __m128i = _mm_set1_epi8(BYTE_SEMICOLON as i8);
        while idx + 16 <= len {
            let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
            let ctl_or_del: __m128i = _mm_or_si128(
                _mm_cmplt_epi8(_mm_add_epi8(chunk, v_bias), v_space_biased),
                _mm_cmpeq_epi8(chunk, v_del),
            );
            let bad: __m128i = _mm_or_si128(ctl_or_del, _mm_cmpeq_epi8(chunk, v_semi));
            if _mm_movemask_epi8(bad) != 0 {
                return true;
            }
            idx += 16;
        }
    }
    while idx < len {
        let b: u8 = bytes[idx];
        if b < BYTE_SPACE || b == BYTE_DEL || b == BYTE_SEMICOLON {
            return true;
        }
        idx += 1;
    }
    false
}

/// Formats a signed 32-bit integer into `buf` without heap allocation.
///
/// # Arguments
///
/// - `i32` - Signed integer value (`>= -1`).
/// - `&mut [MaybeUninit<u8>; INT_STACK_BUF_LEN]` - Uninitialized stack buffer.
///
/// # Returns
///
/// - `&str` - Initialized ASCII decimal slice inside `buf`.
#[inline(always)]
pub(crate) fn format_i32_stack(value: i32, buf: &mut [MaybeUninit<u8>; INT_STACK_BUF_LEN]) -> &str {
    let negative: bool = value < 0;
    let mut mag: u32 = value.unsigned_abs();
    let mut pos: usize = INT_STACK_BUF_LEN;
    while mag >= 100 {
        let pair: usize = ((mag % 100) as usize) * 2;
        mag /= 100;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if mag < 10 {
        pos -= 1;
        buf[pos].write(BYTE_ZERO + (mag as u8));
    } else {
        let pair: usize = (mag as usize) * 2;
        pos -= 2;
        buf[pos].write(DEC_DIGITS_LUT[pair]);
        buf[pos + 1].write(DEC_DIGITS_LUT[pair + 1]);
    }
    if negative {
        pos -= 1;
        buf[pos].write(BYTE_MINUS);
    }
    unsafe {
        from_utf8_unchecked(from_raw_parts(
            buf.as_ptr().add(pos).cast::<u8>(),
            INT_STACK_BUF_LEN - pos,
        ))
    }
}

/// Validates and normalizes a configured path or prefix (must start with `/` and be ASCII-safe).
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `XRobotsTagResult<String>` - Normalized path with trailing slashes trimmed except `"/"`.
pub(crate) fn normalize_config_path(raw: &str) -> XRobotsTagResult<String> {
    let bytes: &[u8] = raw.as_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_PATH_LEN
        || bytes[0] != BYTE_SLASH
        || has_unsafe_ascii_simd(bytes)
    {
        return Err(XRobotsTagError::InvalidPath(raw.to_owned()));
    }
    let trimmed: &str = raw.trim_end_matches(ROOT_PATH);
    if trimmed.is_empty() {
        Ok(ROOT_PATH.to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}

/// Validates and normalizes a configured file extension (`".pdf"` or `"pdf"` -> `".pdf"`).
///
/// # Arguments
///
/// - `&str` - Raw configured extension string.
///
/// # Returns
///
/// - `XRobotsTagResult<Box<str>>` - Lowercase extension starting with `.` or validation error.
pub(crate) fn normalize_extension(raw: &str) -> XRobotsTagResult<Box<str>> {
    let trimmed: &str = raw.trim();
    let body: &str = trimmed.strip_prefix('.').unwrap_or(trimmed);
    let bytes: &[u8] = body.as_bytes();
    let valid_ext_chars: bool = bytes.iter().all(|&b: &u8| EXT_CHAR_LUT[b as usize]);
    if bytes.is_empty()
        || bytes.len() + 1 > MAX_EXTENSION_LEN
        || has_unsafe_ascii_simd(bytes)
        || !valid_ext_chars
    {
        return Err(XRobotsTagError::InvalidExtension(raw.to_owned()));
    }
    let mut out: String = String::with_capacity(bytes.len() + 1);
    out.push('.');
    for &b in bytes {
        out.push(b.to_ascii_lowercase() as char);
    }
    Ok(out.into_boxed_str())
}

/// Validates and normalizes a crawler bot token against RFC 9110 `tchar` syntax.
///
/// # Arguments
///
/// - `&str` - Raw bot user-agent name.
///
/// # Returns
///
/// - `XRobotsTagResult<String>` - Lowercase validated bot token or [`XRobotsTagError::InvalidBotName`].
pub(crate) fn normalize_bot_name(raw: &str) -> XRobotsTagResult<String> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let valid_bot_chars: bool = bytes.iter().all(|&b: &u8| HTTP_TCHAR_LUT[b as usize]);
    if bytes.is_empty()
        || bytes.len() > MAX_BOT_NAME_LEN
        || has_unsafe_ascii_simd(bytes)
        || !valid_bot_chars
    {
        return Err(XRobotsTagError::InvalidBotName(raw.to_owned()));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validates an optional diagnostic rule label emitted in `X-Robots-Rule`.
///
/// # Arguments
///
/// - `&str` - Candidate rule label (empty falls back to `fallback`).
/// - `&str` - Default fallback label when `raw` is empty.
///
/// # Returns
///
/// - `XRobotsTagResult<Box<str>>` - Validated rule label or [`XRobotsTagError::InvalidRuleName`].
pub(crate) fn validate_rule_name(raw: &str, fallback: &str) -> XRobotsTagResult<Box<str>> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() {
        return Ok(Box::from(fallback));
    }
    let bytes: &[u8] = trimmed.as_bytes();
    let valid_rule_chars: bool = bytes.iter().all(|&b: &u8| HTTP_TCHAR_LUT[b as usize]);
    if bytes.len() > MAX_RULE_NAME_LEN || has_unsafe_ascii_simd(bytes) || !valid_rule_chars {
        return Err(XRobotsTagError::InvalidRuleName(raw.to_owned()));
    }
    Ok(Box::from(trimmed))
}

/// Compiles a staging host pattern (`"staging.example.com"`, `"*.staging.example.com"`, `"staging.*"`, or `"*.staging.*"`).
///
/// # Arguments
///
/// - `&str` - Raw staging host wildcard pattern.
///
/// # Returns
///
/// - `XRobotsTagResult<CompiledHostPattern>` - Compiled matcher or [`XRobotsTagError::InvalidHostPattern`].
pub(crate) fn compile_host_pattern(raw: &str) -> XRobotsTagResult<CompiledHostPattern> {
    let trimmed: &str = raw.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    let valid_host_chars: bool = bytes
        .iter()
        .all(|&b: &u8| HOST_PATTERN_CHAR_LUT[b as usize]);
    if bytes.is_empty()
        || bytes.len() > MAX_HOST_PATTERN_LEN
        || has_unsafe_ascii_simd(bytes)
        || !valid_host_chars
    {
        return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
    }
    let lower: String = trimmed.to_ascii_lowercase();
    let lb: &[u8] = lower.as_bytes();
    let leading_star: bool = lb.len() >= 2 && lb[0] == BYTE_STAR && lb[1] == BYTE_DOT;
    let trailing_star: bool =
        lb.len() >= 2 && lb[lb.len() - 1] == BYTE_STAR && lb[lb.len() - 2] == BYTE_DOT;
    let star_count: usize = lb.iter().filter(|&&b: &&u8| b == BYTE_STAR).count();
    if leading_star && trailing_star {
        if star_count != 2 || lb.len() <= 4 {
            return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
        }
        let inner: &str = &lower[1..lower.len() - 1];
        if inner.contains("..") {
            return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
        }
        return Ok(CompiledHostPattern::Contains(Box::from(inner)));
    }
    if leading_star {
        if star_count != 1 || lb.len() <= 2 || lower[2..].starts_with('.') || lower.ends_with('.') {
            return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
        }
        return Ok(CompiledHostPattern::Suffix(Box::from(&lower[1..])));
    }
    if trailing_star {
        if star_count != 1
            || lb.len() <= 2
            || lower.starts_with('.')
            || lower[..lower.len() - 2].ends_with('.')
        {
            return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
        }
        return Ok(CompiledHostPattern::Prefix(Box::from(
            &lower[..lower.len() - 1],
        )));
    }
    if star_count != 0 || lower.starts_with('.') || lower.ends_with('.') {
        return Err(XRobotsTagError::InvalidHostPattern(raw.to_owned()));
    }
    Ok(CompiledHostPattern::Exact(lower.into_boxed_str()))
}

/// Appends one serialized [`XRobotsDirective`] onto `out`, validating integer bounds and date syntax.
///
/// # Arguments
///
/// - `&XRobotsDirective` - Directive to serialize.
/// - `&mut String` - Destination wire header buffer.
///
/// # Returns
///
/// - `XRobotsTagResult<()>` - `Ok(())` on success or [`XRobotsTagError::InvalidDirectiveValue`].
pub(crate) fn append_directive(
    directive: &XRobotsDirective,
    out: &mut String,
) -> XRobotsTagResult<()> {
    match directive {
        XRobotsDirective::NoIndex => out.push_str(DIRECTIVE_NOINDEX),
        XRobotsDirective::NoFollow => out.push_str(DIRECTIVE_NOFOLLOW),
        XRobotsDirective::NoArchive => out.push_str(DIRECTIVE_NOARCHIVE),
        XRobotsDirective::NoSnippet => out.push_str(DIRECTIVE_NOSNIPPET),
        XRobotsDirective::NoImageIndex => out.push_str(DIRECTIVE_NOIMAGEINDEX),
        XRobotsDirective::NoTranslate => out.push_str(DIRECTIVE_NOTRANSLATE),
        XRobotsDirective::None => out.push_str(DIRECTIVE_NONE),
        XRobotsDirective::All => out.push_str(DIRECTIVE_ALL),
        XRobotsDirective::MaxSnippet(n) => {
            if *n < -1 {
                return Err(XRobotsTagError::InvalidDirectiveValue(n.to_string()));
            }
            out.push_str(DIRECTIVE_MAX_SNIPPET_PREFIX);
            let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
            out.push_str(format_i32_stack(*n, &mut buf));
        }
        XRobotsDirective::MaxImagePreview(size) => {
            out.push_str(DIRECTIVE_MAX_IMAGE_PREVIEW_PREFIX);
            let token: &str = match size {
                MaxImagePreview::None => DIRECTIVE_NONE,
                MaxImagePreview::Standard => IMAGE_PREVIEW_STANDARD,
                MaxImagePreview::Large => IMAGE_PREVIEW_LARGE,
            };
            out.push_str(token);
        }
        XRobotsDirective::MaxVideoPreview(n) => {
            if *n < -1 {
                return Err(XRobotsTagError::InvalidDirectiveValue(n.to_string()));
            }
            out.push_str(DIRECTIVE_MAX_VIDEO_PREVIEW_PREFIX);
            let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
            out.push_str(format_i32_stack(*n, &mut buf));
        }
        XRobotsDirective::UnavailableAfter(raw_date) => {
            let trimmed: &str = raw_date.trim();
            let bytes: &[u8] = trimmed.as_bytes();
            if bytes.is_empty()
                || bytes.len() > MAX_DATE_LEN
                || has_invalid_date_byte_simd(bytes)
                || bytes.contains(&BYTE_COMMA)
            {
                return Err(XRobotsTagError::InvalidDirectiveValue(raw_date.clone()));
            }
            out.push_str(DIRECTIVE_UNAVAILABLE_AFTER_PREFIX);
            out.push_str(trimmed);
        }
    }
    Ok(())
}

/// Compiles a declarative [`XRobotsTagPolicy`] into pre-frozen zero-allocation `X-Robots-Tag` header values.
///
/// # Arguments
///
/// - `&XRobotsTagPolicy` - Policy to validate and pre-serialize.
/// - `bool` - Whether the enclosing rule is enabled (disabled rules allow empty policies).
///
/// # Returns
///
/// - `XRobotsTagResult<Box<[Box<str>]>>` - Frozen header value list or validation error.
pub(crate) fn compile_policy_headers(
    policy: &XRobotsTagPolicy,
    enabled: bool,
) -> XRobotsTagResult<Box<[Box<str>]>> {
    if !enabled {
        return Ok(Box::new([]));
    }
    let directives: &[XRobotsDirective] = policy.get_directives();
    let bot_rules: &[XRobotsBotRule] = policy.get_bot_rules();
    if directives.is_empty() && bot_rules.is_empty() {
        return Err(XRobotsTagError::EmptyPolicy);
    }
    let mut entries: Vec<String> =
        Vec::with_capacity(usize::from(!directives.is_empty()) + bot_rules.len());
    if !directives.is_empty() {
        let mut line: String = String::new();
        for (idx, directive) in directives.iter().enumerate() {
            if idx > 0 {
                line.push_str(DIRECTIVE_SEP);
            }
            append_directive(directive, &mut line)?;
        }
        entries.push(line);
    }
    for bot_rule in bot_rules {
        let bot: String = normalize_bot_name(bot_rule.get_bot_name())?;
        let bot_dirs: &[XRobotsDirective] = bot_rule.get_directives();
        if bot_dirs.is_empty() {
            return Err(XRobotsTagError::EmptyBotDirectives(bot));
        }
        let mut line: String = String::with_capacity(bot.len() + BOT_NAME_SEP.len() + 16);
        line.push_str(&bot);
        line.push_str(BOT_NAME_SEP);
        for (idx, directive) in bot_dirs.iter().enumerate() {
            if idx > 0 {
                line.push_str(DIRECTIVE_SEP);
            }
            append_directive(directive, &mut line)?;
        }
        entries.push(line);
    }
    match policy.get_header_format() {
        XRobotsHeaderFormat::SeparateHeaders => {
            let frozen: Vec<Box<str>> = entries.into_iter().map(String::into_boxed_str).collect();
            Ok(frozen.into_boxed_slice())
        }
        XRobotsHeaderFormat::CommaJoined => {
            let joined: String = entries.join(DIRECTIVE_SEP);
            Ok(vec![joined.into_boxed_str()].into_boxed_slice())
        }
    }
}

/// Reports whether `path` matches normalized segment-bounded `prefix`.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix (`"/"` or `"/seg..."` without trailing slash).
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or starts with `prefix/` (or `prefix == "/"`).
#[inline(always)]
pub(crate) fn matches_segment_prefix(path: &str, prefix: &str) -> bool {
    let pb: &[u8] = prefix.as_bytes();
    let plen: usize = pb.len();
    if plen == 1 {
        return true;
    }
    let path_bytes: &[u8] = path.as_bytes();
    if path_bytes.len() < plen {
        return false;
    }
    if path_bytes.len() > plen && path_bytes[plen] != BYTE_SLASH {
        return false;
    }
    &path_bytes[..plen] == pb
}

/// Reports whether `path` ends with lowercase `ext` (`".pdf"`) ASCII case-insensitively.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized lowercase extension beginning with `.`.
///
/// # Returns
///
/// - `bool` - `true` when `path` ends with `ext` and has at least one filename byte before `.`.
#[inline(always)]
pub(crate) fn matches_extension_suffix(path: &str, ext: &str) -> bool {
    let pb: &[u8] = path.as_bytes();
    let eb: &[u8] = ext.as_bytes();
    if pb.len() <= eb.len() {
        return false;
    }
    let start: usize = pb.len() - eb.len();
    if pb[start - 1] == BYTE_SLASH {
        return false;
    }
    pb[start..].eq_ignore_ascii_case(eb)
}

/// Extracts the bare hostname from a raw `Host` header value (stripping optional `:port` and whitespace).
///
/// # Arguments
///
/// - `&'a str` - Raw `Host` header value.
///
/// # Returns
///
/// - `&'a str` - Hostname substring without port.
#[inline(always)]
pub(crate) fn extract_host_without_port<'a>(raw_host: &'a str) -> &'a str {
    let trimmed: &'a str = raw_host.trim_ascii();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() {
        return trimmed;
    }
    if bytes[0] == BYTE_LBRACKET {
        if let Some(close) = bytes.iter().position(|&b: &u8| b == BYTE_RBRACKET) {
            return &trimmed[..=close];
        }
        return trimmed;
    }
    if let Some(colon) = bytes.iter().position(|&b: &u8| b == BYTE_COLON) {
        return &trimmed[..colon];
    }
    trimmed
}

/// Tests whether `hostname` matches a precompiled [`CompiledHostPattern`] ASCII case-insensitively without allocation.
///
/// # Arguments
///
/// - `&str` - Incoming bare hostname (without port).
/// - `&CompiledHostPattern` - Precompiled lowercase host pattern.
///
/// # Returns
///
/// - `bool` - `true` when matched.
#[inline(always)]
pub(crate) fn matches_host_pattern(hostname: &str, pattern: &CompiledHostPattern) -> bool {
    let hb: &[u8] = hostname.as_bytes();
    match pattern {
        CompiledHostPattern::Exact(target) => {
            let tb: &[u8] = target.as_bytes();
            hb.len() == tb.len() && hb.eq_ignore_ascii_case(tb)
        }
        CompiledHostPattern::Suffix(dot_suffix) => {
            let sb: &[u8] = dot_suffix.as_bytes();
            hb.len() > sb.len() && hb[hb.len() - sb.len()..].eq_ignore_ascii_case(sb)
        }
        CompiledHostPattern::Prefix(prefix_dot) => {
            let pb: &[u8] = prefix_dot.as_bytes();
            hb.len() > pb.len() && hb[..pb.len()].eq_ignore_ascii_case(pb)
        }
        CompiledHostPattern::Contains(mid) => {
            let mb: &[u8] = mid.as_bytes();
            if hb.len() < mb.len() + 2 {
                return false;
            }
            let last_start: usize = hb.len() - mb.len() - 1;
            let mut idx: usize = 1;
            while idx <= last_start {
                if hb[idx] == BYTE_DOT && hb[idx..idx + mb.len()].eq_ignore_ascii_case(mb) {
                    return true;
                }
                idx += 1;
            }
            false
        }
    }
}

/// Evaluates whether `status_code` satisfies `filter`.
///
/// # Arguments
///
/// - `usize` - HTTP response status code.
/// - `XRobotsStatusFilter` - Active status filter policy.
///
/// # Returns
///
/// - `bool` - `true` when `X-Robots-Tag` should be stamped.
#[inline(always)]
pub(crate) fn status_matches_filter(status_code: usize, filter: XRobotsStatusFilter) -> bool {
    match filter {
        XRobotsStatusFilter::All => true,
        XRobotsStatusFilter::SuccessAndRedirect => (200..400).contains(&status_code),
        XRobotsStatusFilter::SuccessOnly => (200..300).contains(&status_code),
        XRobotsStatusFilter::NonError => (100..400).contains(&status_code),
    }
}

/// Compiles normalized exact strings into either a linear small slice (`<= 8`) or `HashSetXxHash3_64`.
///
/// # Arguments
///
/// - `Vec<String>` - Normalized exact strings.
///
/// # Returns
///
/// - `CompiledStringSet` - `(linear_small, hash_set_opt)`.
pub(crate) fn compile_string_set(mut items: Vec<String>) -> CompiledStringSet {
    items.sort_unstable();
    items.dedup();
    if items.len() <= LINEAR_SET_THRESHOLD {
        let small: Vec<Box<str>> = items.into_iter().map(String::into_boxed_str).collect();
        (small.into_boxed_slice(), None)
    } else {
        let mut set: HashSetXxHash3_64<String> = HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
        for item in items {
            let _: bool = set.insert(item);
        }
        (Box::new([]), Some(set))
    }
}

/// Builds a 256-bit first-byte prefilter mask, root flag, and minimum length over normalized paths.
///
/// # Arguments
///
/// - `&[Box<str>]` - Normalized path entries.
///
/// # Returns
///
/// - `PrefixFilterMeta` - `(first_byte_mask, has_root_entry, min_len)`.
pub(crate) fn build_prefix_filter_meta(paths: &[Box<str>]) -> PrefixFilterMeta {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut has_root: bool = false;
    let mut min_len: usize = usize::MAX;
    for path in paths {
        let pb: &[u8] = path.as_bytes();
        if pb.len() < min_len {
            min_len = pb.len();
        }
        if pb.len() == 1 {
            has_root = true;
        } else {
            mask256_set(&mut mask, pb[1]);
        }
    }
    (mask, has_root, min_len)
}

/// Builds a 256-bit last-byte prefilter mask and minimum length over normalized lowercase file extensions.
///
/// # Arguments
///
/// - `&[CompiledRobotsRule]` - Compiled extension rules.
///
/// # Returns
///
/// - `ExtensionFilterMeta` - `(last_byte_mask, min_ext_len)`.
pub(crate) fn build_extension_filter_meta(rules: &[CompiledRobotsRule]) -> ExtensionFilterMeta {
    let mut mask: [u64; 4] = [0u64; 4];
    let mut min_len: usize = usize::MAX;
    for rule in rules {
        let eb: &[u8] = rule.pattern.as_bytes();
        if eb.len() < min_len {
            min_len = eb.len();
        }
        let last: u8 = eb[eb.len() - 1];
        mask256_set(&mut mask, last);
        mask256_set(&mut mask, last.to_ascii_uppercase());
    }
    (mask, min_len)
}

/// Borrows the last value of the `Host` request header without hashing on small header maps.
///
/// # Arguments
///
/// - `&RequestHeaders` - Incoming request headers map.
///
/// # Returns
///
/// - `Option<&str>` - Borrowed last `Host` header value, if present.
#[inline(always)]
pub(crate) fn find_request_host(headers: &RequestHeaders) -> Option<&str> {
    if headers.is_empty() {
        return None;
    }
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let hb: &[u8] = HOST.as_bytes();
        let hlen: usize = hb.len();
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == hlen && (kb == hb || kb.eq_ignore_ascii_case(hb)) {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(HOST)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Checks whether a response already contains `X-Robots-Tag` using a single-pass small-map scan.
///
/// # Arguments
///
/// - `&ResponseHeaders` - Outgoing response headers map.
///
/// # Returns
///
/// - `bool` - `true` when any `X-Robots-Tag` header is already present.
#[inline(always)]
pub(crate) fn has_response_robots_header(headers: &ResponseHeaders) -> bool {
    if headers.is_empty() {
        return false;
    }
    let nb: &[u8] = HEADER_X_ROBOTS_TAG.as_bytes();
    let nlen: usize = nb.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            let kb: &[u8] = k.as_bytes();
            if kb.len() == nlen && (kb == nb || kb.eq_ignore_ascii_case(nb)) && !vals.is_empty() {
                return true;
            }
        }
        return false;
    }
    headers
        .get(HEADER_X_ROBOTS_TAG)
        .is_some_and(|vals: &VecDeque<String>| !vals.is_empty())
}

/// Stamps one or more pre-frozen `X-Robots-Tag` header values onto `response`, reusing existing keep-alive slots in place.
///
/// # Arguments
///
/// - `&mut Response` - Outgoing HTTP response.
/// - `&[Box<str>]` - Non-empty pre-frozen header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stamp_frozen_robots_headers(response: &mut Response, values: &[Box<str>]) {
    if values.is_empty() {
        return;
    }
    let headers: &mut ResponseHeaders = response.get_mut_headers();
    let slot_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = HEADER_X_ROBOTS_TAG.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(HEADER_X_ROBOTS_TAG)
    };
    if let Some(existing) = slot_opt {
        let target_len: usize = values.len();
        let mut idx: usize = 0;
        for dst in existing.iter_mut().take(target_len) {
            let val: &str = values[idx].as_ref();
            if dst.as_str() != val {
                dst.clear();
                dst.push_str(val);
            }
            idx += 1;
        }
        existing.truncate(target_len);
        while idx < target_len {
            existing.push_back(values[idx].as_ref().to_owned());
            idx += 1;
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(values.len());
    for val in values {
        deque.push_back(val.as_ref().to_owned());
    }
    let _: Option<VecDeque<String>> = headers.insert(HEADER_X_ROBOTS_TAG.to_owned(), deque);
}

/// Writes or updates a single response header while reusing existing keep-alive slot capacity.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Target response header map.
/// - `&str` - Lowercase static header name.
/// - `&str` - Header value to write.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn write_response_header_reuse(headers: &mut ResponseHeaders, name: &str, value: &str) {
    let slot_opt: Option<&mut VecDeque<String>> = if headers.is_empty() {
        None
    } else if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let nb: &[u8] = name.as_bytes();
        let nlen: usize = nb.len();
        let mut found: Option<&mut VecDeque<String>> = None;
        for (k, v) in headers.iter_mut() {
            if k.len() == nlen && k.as_bytes() == nb {
                found = Some(v);
                break;
            }
        }
        found
    } else {
        headers.get_mut(name)
    };
    if let Some(existing) = slot_opt {
        if let Some(first) = existing.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            existing.truncate(1);
        } else {
            existing.push_back(value.to_owned());
        }
        return;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), deque);
}

/// Stores [`XRobotsTagSummary`] into `ctx`, reusing any unique existing `Arc` slot on keep-alive connections.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
/// - `XRobotsTagSummary` - Summary snapshot to store.
#[inline(always)]
pub(crate) fn store_summary(ctx: &mut Context, summary: XRobotsTagSummary) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if !attrs.is_empty() {
        let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found: Option<&mut ArcAnySendSync> = None;
            for (k, v) in attrs.iter_mut() {
                if k == ATTR_X_ROBOTS_SUMMARY_MAP_KEY {
                    found = Some(v);
                    break;
                }
            }
            found
        } else {
            attrs.get_mut(ATTR_X_ROBOTS_SUMMARY_MAP_KEY)
        };
        if let Some(slot) = slot_opt {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<XRobotsTagSummary>()
            {
                if *existing != summary {
                    *existing = summary;
                }
                return;
            }
            *slot = Arc::new(summary);
            return;
        }
    }
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_X_ROBOTS_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
}

/// Loads [`XRobotsTagSummary`] from `ctx` without hashing on small attribute maps.
///
/// # Arguments
///
/// - `&Context` - Active request/response context.
///
/// # Returns
///
/// - `Option<XRobotsTagSummary>` - Stored summary, if present.
#[inline(always)]
pub(crate) fn load_summary(ctx: &Context) -> Option<XRobotsTagSummary> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_X_ROBOTS_SUMMARY_MAP_KEY.as_bytes();
        let klen: usize = kb.len();
        for (k, v) in attrs.iter() {
            if k.len() == klen && k.as_bytes() == kb {
                return v.downcast_ref::<XRobotsTagSummary>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_X_ROBOTS_SUMMARY_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<XRobotsTagSummary>())
        .copied()
}

/// Loads [`XRobotsTagSummary`] from `ctx` and updates it in place using a single compact attribute lookup when present.
///
/// # Arguments
///
/// - `&mut Context` - Active request/response context.
/// - `F` - Closure computing `(final_summary, diagnostic_rule_label)` from the optional existing summary.
///
/// # Returns
///
/// - `(XRobotsTagSummary, &'a str)` - Finalized summary and diagnostic rule label.
#[inline(always)]
pub(crate) fn update_summary_in_place<'a, F>(
    ctx: &mut Context,
    compute: F,
) -> (XRobotsTagSummary, &'a str)
where
    F: FnOnce(Option<XRobotsTagSummary>, &Request, &mut Response) -> (XRobotsTagSummary, &'a str),
{
    let req_ptr: *const Request = ctx.get_request() as *const Request;
    let resp_ptr: *mut Response = ctx.get_mut_response() as *mut Response;
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    let slot_opt: Option<&mut ArcAnySendSync> = if attrs.is_empty() {
        None
    } else if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        let kb: &[u8] = ATTR_X_ROBOTS_SUMMARY_MAP_KEY.as_bytes();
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
        attrs.get_mut(ATTR_X_ROBOTS_SUMMARY_MAP_KEY)
    };
    if let Some(slot) = slot_opt {
        if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<XRobotsTagSummary>()
        {
            // SAFETY: `Request`, `Response`, and `attributes` are disjoint fields inside `Context`.
            let (summary, label): (XRobotsTagSummary, &'a str) =
                unsafe { compute(Some(*existing), &*req_ptr, &mut *resp_ptr) };
            *existing = summary;
            return (summary, label);
        }
        let prev: Option<XRobotsTagSummary> = slot.downcast_ref::<XRobotsTagSummary>().copied();
        // SAFETY: `Request`, `Response`, and `attributes` are disjoint fields inside `Context`.
        let (summary, label): (XRobotsTagSummary, &'a str) =
            unsafe { compute(prev, &*req_ptr, &mut *resp_ptr) };
        *slot = Arc::new(summary);
        return (summary, label);
    }
    // SAFETY: `Request`, `Response`, and `attributes` are disjoint fields inside `Context`.
    let (summary, label): (XRobotsTagSummary, &'a str) =
        unsafe { compute(None, &*req_ptr, &mut *resp_ptr) };
    let _: Option<ArcAnySendSync> =
        attrs.insert(ATTR_X_ROBOTS_SUMMARY_MAP_KEY.to_owned(), Arc::new(summary));
    (summary, label)
}
