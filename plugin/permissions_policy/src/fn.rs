use super::*;

/// Returns the calling thread's dedicated cache-line-isolated telemetry stripe index (`0..32`).
///
/// # Returns
///
/// - `usize` - Telemetry stripe index.
#[inline(always)]
pub(crate) fn current_telemetry_stripe() -> usize {
    THREAD_TELEMETRY_STRIPE.with(|idx: &usize| *idx)
}

/// Maps a standard HTTP [`Method`] to a bitmask bit (`0` for custom unknown methods).
///
/// # Arguments
///
/// - `&Method` - Incoming HTTP method.
///
/// # Returns
///
/// - `u16` - Unique bitmask for standard methods, or `0` for `Method::Unknown`.
#[inline(always)]
pub(crate) fn method_to_bit(method: &Method) -> u16 {
    match method {
        Method::Get => 1 << 0,
        Method::Post => 1 << 1,
        Method::Put => 1 << 2,
        Method::Delete => 1 << 3,
        Method::Patch => 1 << 4,
        Method::Head => 1 << 5,
        Method::Options => 1 << 6,
        Method::Connect => 1 << 7,
        Method::Trace => 1 << 8,
        Method::Unknown(_) => 0,
    }
}

/// Validates that `bytes` consists exclusively of printable ASCII bytes (`0x20..=0x7E`) using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw byte slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when every byte is printable ASCII (no control bytes, DEL, or non-ASCII).
#[inline]
pub(crate) fn is_printable_ascii_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_sp: uint8x16_t = unsafe { vdupq_n_u8(BYTE_SPACE) };
        let v_del: uint8x16_t = unsafe { vdupq_n_u8(BYTE_DEL) };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let bad: uint8x16_t =
                unsafe { vorrq_u8(vcltq_u8(chunk, v_sp), vcgeq_u8(chunk, v_del)) };
            if unsafe { vmaxvq_u8(bad) } != 0 {
                return false;
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(BYTE_SPACE as i8)) };
        let v_hi: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x7E)) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let biased: __m128i = unsafe { _mm_add_epi8(chunk, v_bias) };
            let bad: __m128i =
                unsafe { _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi)) };
            if unsafe { _mm_movemask_epi8(bad) } != 0 {
                return false;
            }
            i += 16;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if !(BYTE_SPACE..BYTE_DEL).contains(&b) {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates that `bytes` contains only visible non-space ASCII bytes (`0x21..=0x7E`) excluding `'"'` and `'\\'` using 16-byte SIMD.
///
/// # Arguments
///
/// - `&[u8]` - Raw origin byte slice to inspect.
///
/// # Returns
///
/// - `bool` - `true` when safe for unescaped inclusion inside a quoted W3C allowlist or origin table.
#[inline]
pub(crate) fn is_safe_origin_bytes_simd(bytes: &[u8]) -> bool {
    let len: usize = bytes.len();
    let mut i: usize = 0;
    #[cfg(target_arch = "aarch64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_lo: uint8x16_t = unsafe { vdupq_n_u8(0x21) };
        let v_del: uint8x16_t = unsafe { vdupq_n_u8(BYTE_DEL) };
        let v_q: uint8x16_t = unsafe { vdupq_n_u8(b'"') };
        let v_bs: uint8x16_t = unsafe { vdupq_n_u8(b'\\') };
        while i + 16 <= len {
            let chunk: uint8x16_t = unsafe { vld1q_u8(ptr.add(i)) };
            let bad: uint8x16_t = unsafe {
                vorrq_u8(
                    vorrq_u8(vcltq_u8(chunk, v_lo), vcgeq_u8(chunk, v_del)),
                    vorrq_u8(vceqq_u8(chunk, v_q), vceqq_u8(chunk, v_bs)),
                )
            };
            if unsafe { vmaxvq_u8(bad) } != 0 {
                return false;
            }
            i += 16;
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        let ptr: *const u8 = bytes.as_ptr();
        let v_bias: __m128i = unsafe { _mm_set1_epi8(i8::MIN) };
        let v_lo: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x21)) };
        let v_hi: __m128i = unsafe { _mm_set1_epi8(i8::MIN.wrapping_add(0x7E)) };
        let v_q: __m128i = unsafe { _mm_set1_epi8(b'"' as i8) };
        let v_bs: __m128i = unsafe { _mm_set1_epi8(b'\\' as i8) };
        while i + 16 <= len {
            let chunk: __m128i = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let biased: __m128i = unsafe { _mm_add_epi8(chunk, v_bias) };
            let bad: __m128i = unsafe {
                _mm_or_si128(
                    _mm_or_si128(_mm_cmplt_epi8(biased, v_lo), _mm_cmpgt_epi8(biased, v_hi)),
                    _mm_or_si128(_mm_cmpeq_epi8(chunk, v_q), _mm_cmpeq_epi8(chunk, v_bs)),
                )
            };
            if unsafe { _mm_movemask_epi8(bad) } != 0 {
                return false;
            }
            i += 16;
        }
    }
    while i < len {
        let b: u8 = bytes[i];
        if !(0x21..BYTE_DEL).contains(&b) || b == b'"' || b == b'\\' {
            return false;
        }
        i += 1;
    }
    true
}

/// Validates and normalizes a W3C Permissions-Policy directive token (`[a-z0-9-]`).
///
/// # Arguments
///
/// - `&str` - Raw directive token string.
///
/// # Returns
///
/// - `Result<String, PermissionsPolicyError>` - Validated lowercase directive token.
pub(crate) fn validate_directive_token(raw: &str) -> Result<String, PermissionsPolicyError> {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty()
        || !trimmed
            .bytes()
            .all(|b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(PermissionsPolicyError::InvalidDirective(raw.to_owned()));
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes an explicit HTTP/HTTPS origin string for allowlists or trusted Fetch Metadata origins.
///
/// # Arguments
///
/// - `&str` - Raw origin URL (for example `"https://app.example.com"`).
///
/// # Returns
///
/// - `Result<String, PermissionsPolicyError>` - Validated origin string without trailing `'/'`.
pub(crate) fn validate_origin(raw: &str) -> Result<String, PermissionsPolicyError> {
    let trimmed: &str = raw.trim();
    let (scheme, rest_raw): (&str, &str) = if let Some(r) = trimmed.strip_prefix(SCHEME_HTTPS) {
        (SCHEME_HTTPS, r)
    } else if let Some(r) = trimmed.strip_prefix(SCHEME_HTTP) {
        (SCHEME_HTTP, r)
    } else {
        return Err(PermissionsPolicyError::InvalidOrigin(raw.to_owned()));
    };
    let rest: &str = rest_raw.trim_end_matches('/');
    if rest.is_empty() || rest.contains('/') || !is_safe_origin_bytes_simd(rest.as_bytes()) {
        return Err(PermissionsPolicyError::InvalidOrigin(raw.to_owned()));
    }
    let mut normalized: String = String::with_capacity(scheme.len() + rest.len());
    normalized.push_str(scheme);
    normalized.push_str(rest);
    Ok(normalized)
}

/// Validates and normalizes an exact path or segment-bounded path prefix starting with `'/'`.
///
/// # Arguments
///
/// - `&str` - Raw path or prefix string.
///
/// # Returns
///
/// - `Result<String, PermissionsPolicyError>` - Normalized path string.
pub(crate) fn normalize_path(raw: &str) -> Result<String, PermissionsPolicyError> {
    let trimmed: &str = raw.trim();
    if !trimmed.starts_with('/') || !is_printable_ascii_simd(trimmed.as_bytes()) {
        return Err(PermissionsPolicyError::InvalidPath(raw.to_owned()));
    }
    if trimmed.len() > 1 {
        Ok(trimmed.trim_end_matches('/').to_owned())
    } else {
        Ok(ROOT_PATH.to_owned())
    }
}

/// Reports whether `path` matches `prefix` on a segment boundary.
///
/// # Arguments
///
/// - `&str` - Incoming request path.
/// - `&str` - Normalized path prefix starting with `'/'`.
///
/// # Returns
///
/// - `bool` - `true` when `prefix == "/"` or `path` equals `prefix` or starts with `prefix/`.
#[inline(always)]
pub(crate) fn prefix_matches_segment(path: &str, prefix: &str) -> bool {
    if prefix == ROOT_PATH {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.as_bytes()[0] == BYTE_SLASH
}

/// Borrows the last value of a lowercased HTTP request header without heap allocation or small-map SipHash.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming request header map.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed last header value, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn request_header_back<'a>(
    headers: &'a RequestHeaders,
    lower_key: &str,
) -> Option<&'a str> {
    if headers.is_empty() {
        return None;
    }
    let target_len: usize = lower_key.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, vals) in headers.iter() {
            if k.len() == target_len && k.as_str() == lower_key {
                return vals.back().map(String::as_str);
            }
        }
        return None;
    }
    headers
        .get(lower_key)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str)
}

/// Extracts `sec-fetch-mode` and `sec-fetch-dest` in a single early-exiting pass for cross-site GET checks.
///
/// # Arguments
///
/// - `&'a RequestHeaders` - Incoming HTTP request header map.
///
/// # Returns
///
/// - `(Option<&'a str>, Option<&'a str>)` - Borrowed `(mode, dest)` header values.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn extract_cross_site_nav_headers<'a>(
    headers: &'a RequestHeaders,
) -> (Option<&'a str>, Option<&'a str>) {
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let mut mode: Option<&'a str> = None;
        let mut dest: Option<&'a str> = None;
        for (k, vals) in headers.iter() {
            let ks: &str = k.as_str();
            if ks.len() == HEADER_SEC_FETCH_MODE.len() {
                if ks == HEADER_SEC_FETCH_MODE {
                    mode = vals.back().map(String::as_str);
                } else if ks == HEADER_SEC_FETCH_DEST {
                    dest = vals.back().map(String::as_str);
                }
                if mode.is_some() && dest.is_some() {
                    break;
                }
            }
        }
        return (mode, dest);
    }
    let mode: Option<&'a str> = headers
        .get(HEADER_SEC_FETCH_MODE)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    let dest: Option<&'a str> = headers
        .get(HEADER_SEC_FETCH_DEST)
        .and_then(|vals: &VecDeque<String>| vals.back())
        .map(String::as_str);
    (mode, dest)
}

/// Inserts or updates a single response header in place on compact maps without SipHash or key reallocation.
///
/// # Arguments
///
/// - `&mut ResponseHeaders` - Outgoing HTTP response header map.
/// - `&str` - Lowercased response header name.
/// - `&str` - Frozen response header value.
/// - `bool` - When `true`, preserves any already present non-empty header.
///
/// # Returns
///
/// - `bool` - `true` when the header was written or already satisfied as an update.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn upsert_response_header_in_place(
    headers: &mut ResponseHeaders,
    lower_key: &str,
    value: &str,
    skip_if_already_set: bool,
) -> bool {
    let existing_opt: Option<&mut VecDeque<String>> = if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        let target_len: usize = lower_key.len();
        headers
            .iter_mut()
            .find(|(k, _): &(&String, &mut VecDeque<String>)| {
                k.len() == target_len && k.as_str() == lower_key
            })
            .map(|(_, vals): (&String, &mut VecDeque<String>)| vals)
    } else {
        headers.get_mut(lower_key)
    };
    if let Some(vals) = existing_opt {
        if skip_if_already_set && !vals.is_empty() {
            return false;
        }
        if let Some(first) = vals.front_mut() {
            if first.as_str() != value {
                first.clear();
                first.push_str(value);
            }
            vals.truncate(1);
        } else {
            vals.push_back(value.to_owned());
        }
        return true;
    }
    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
    deque.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = headers.insert(lower_key.to_owned(), deque);
    true
}

/// Returns a reference to the pre-allocated static [`ArcAnySendSync`] carrying `decision`.
///
/// # Arguments
///
/// - `PermissionsPolicyDecision` - Decision variant to store.
///
/// # Returns
///
/// - `&'static ArcAnySendSync` - Borrowed static `Arc` reference avoiding unnecessary refcount bumps.
#[inline(always)]
pub(crate) fn shared_decision_arc_ref(
    decision: PermissionsPolicyDecision,
) -> &'static ArcAnySendSync {
    match decision {
        PermissionsPolicyDecision::FetchMetadataAllowed => {
            DECISION_FETCH_ALLOWED.get_or_init(|| Arc::new(decision))
        }
        PermissionsPolicyDecision::FetchMetadataBlocked => {
            DECISION_FETCH_BLOCKED.get_or_init(|| Arc::new(decision))
        }
        PermissionsPolicyDecision::FetchMetadataMonitored => {
            DECISION_FETCH_MONITORED.get_or_init(|| Arc::new(decision))
        }
        PermissionsPolicyDecision::Applied => DECISION_APPLIED.get_or_init(|| Arc::new(decision)),
        PermissionsPolicyDecision::Overridden => {
            DECISION_OVERRIDDEN.get_or_init(|| Arc::new(decision))
        }
        PermissionsPolicyDecision::Skipped => DECISION_SKIPPED.get_or_init(|| Arc::new(decision)),
    }
}

/// Inserts or updates a shared [`Context`] attribute slot in place, skipping atomic refcount churn on pointer hits.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `&str` - Preformatted attribute map key.
/// - `&ArcAnySendSync` - Shared attribute value to store.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn set_attr_reuse_ref(ctx: &mut Context, map_key: &str, value: &ArcAnySendSync) {
    let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k == map_key {
                if !Arc::ptr_eq(slot, value) {
                    *slot = Arc::clone(value);
                }
                return;
            }
        }
    } else if let Some(slot) = attrs.get_mut(map_key) {
        if !Arc::ptr_eq(slot, value) {
            *slot = Arc::clone(value);
        }
        return;
    }
    let _: Option<ArcAnySendSync> = attrs.insert(map_key.to_owned(), Arc::clone(value));
}

/// Records `decision` in `ctx` under [`ATTR_DECISION_MAP_KEY`] with zero-atomic keep-alive slot reuse.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `PermissionsPolicyDecision` - Decision to record.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_decision(ctx: &mut Context, decision: PermissionsPolicyDecision) {
    set_attr_reuse_ref(
        ctx,
        ATTR_DECISION_MAP_KEY,
        shared_decision_arc_ref(decision),
    );
}

/// Reads the stored [`PermissionsPolicyDecision`] from `ctx` avoiding small-map SipHash.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<PermissionsPolicyDecision>` - Recorded policy decision.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn read_decision(ctx: &Context) -> Option<PermissionsPolicyDecision> {
    let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, arc) in attrs.iter() {
            if k == ATTR_DECISION_MAP_KEY {
                return arc.downcast_ref::<PermissionsPolicyDecision>().copied();
            }
        }
        return None;
    }
    attrs
        .get(ATTR_DECISION_MAP_KEY)
        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<PermissionsPolicyDecision>())
        .copied()
}

/// Stashes the deferred `403 Forbidden` marker in `ctx` when `try_handle_sync` escalates to async send.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn stash_pending_reject(ctx: &mut Context) {
    let marker: &ArcAnySendSync = PENDING_REJECT_MARKER.get_or_init(|| Arc::new(true));
    set_attr_reuse_ref(ctx, ATTR_PENDING_REJECT_MAP_KEY, marker);
}

/// Removes and returns whether a deferred `403 Forbidden` rejection marker was stashed in `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
///
/// # Returns
///
/// - `bool` - `true` when `try_handle_sync` requested a `403` send.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_pending_reject(ctx: &mut Context) -> bool {
    if ctx.get_attributes().is_empty() {
        return false;
    }
    ctx.get_mut_attributes()
        .remove(ATTR_PENDING_REJECT_MAP_KEY)
        .is_some()
}

/// Compiles exact paths, segment-bounded prefixes, and HTTP methods into a [`CompiledExclusions`] matcher.
///
/// # Arguments
///
/// - `&[String]` - Raw exact paths.
/// - `&[String]` - Raw path prefixes.
/// - `&[Method]` - Excluded HTTP methods.
///
/// # Returns
///
/// - `Result<CompiledExclusions, PermissionsPolicyError>` - Compiled exclusion matcher.
pub(crate) fn compile_exclusions(
    raw_paths: &[String],
    raw_prefixes: &[String],
    raw_methods: &[Method],
) -> Result<CompiledExclusions, PermissionsPolicyError> {
    let mut methods_mask: u16 = 0;
    for method in raw_methods {
        methods_mask |= method_to_bit(method);
    }
    let mut paths: Vec<String> = Vec::with_capacity(raw_paths.len());
    let mut paths_len_mask: u64 = 0;
    for path in raw_paths {
        let norm: String = normalize_path(path)?;
        paths_len_mask |= 1u64 << (norm.len().min(63) as u32);
        paths.push(norm);
    }
    let (paths_small, paths_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
        if paths.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in paths {
                let _: bool = set.insert(p);
            }
            (Box::new([]), Some(set))
        } else {
            (paths.into_boxed_slice(), None)
        };
    let mut prefixes: Vec<String> = Vec::with_capacity(raw_prefixes.len());
    let mut prefix_mask: [u64; 4] = [0u64; 4];
    let mut prefix_min_len: usize = usize::MAX;
    let mut prefix_has_root: bool = false;
    for prefix in raw_prefixes {
        let norm: String = normalize_path(prefix)?;
        let pb: &[u8] = norm.as_bytes();
        if pb.len() <= 1 {
            prefix_has_root = true;
        } else {
            let b: usize = usize::from(pb[1]);
            prefix_mask[b >> 6] |= 1u64 << (b & 63);
            if pb.len() < prefix_min_len {
                prefix_min_len = pb.len();
            }
        }
        prefixes.push(norm);
    }
    let has_exclusions: bool =
        methods_mask != 0 || !paths_small.is_empty() || paths_set.is_some() || !prefixes.is_empty();
    Ok(CompiledExclusions {
        has_exclusions,
        methods_mask,
        paths_small,
        paths_len_mask,
        paths_set,
        prefixes: prefixes.into_boxed_slice(),
        prefix_mask,
        prefix_min_len,
        prefix_has_root,
    })
}

/// Compiles a list of `(PermissionsFeature, PermissionsAllowlist)` directives into a deterministic W3C `Permissions-Policy` header string.
///
/// # Arguments
///
/// - `&[(PermissionsFeature, PermissionsAllowlist)]` - Directives to validate and serialize.
///
/// # Returns
///
/// - `Result<String, PermissionsPolicyError>` - Serialized W3C `Permissions-Policy` header string.
pub(crate) fn compile_permissions_directives(
    directives: &[(PermissionsFeature, PermissionsAllowlist)],
) -> Result<String, PermissionsPolicyError> {
    if directives.is_empty() {
        return Ok(String::new());
    }
    let mut normalized: Vec<(String, String)> = Vec::with_capacity(directives.len());
    for (feature, allowlist) in directives {
        let name: String = match feature {
            PermissionsFeature::Camera => FEATURE_CAMERA.to_owned(),
            PermissionsFeature::Microphone => FEATURE_MICROPHONE.to_owned(),
            PermissionsFeature::Geolocation => FEATURE_GEOLOCATION.to_owned(),
            PermissionsFeature::Payment => FEATURE_PAYMENT.to_owned(),
            PermissionsFeature::Usb => FEATURE_USB.to_owned(),
            PermissionsFeature::Fullscreen => FEATURE_FULLSCREEN.to_owned(),
            PermissionsFeature::Autoplay => FEATURE_AUTOPLAY.to_owned(),
            PermissionsFeature::ClipboardRead => FEATURE_CLIPBOARD_READ.to_owned(),
            PermissionsFeature::ClipboardWrite => FEATURE_CLIPBOARD_WRITE.to_owned(),
            PermissionsFeature::DisplayCapture => FEATURE_DISPLAY_CAPTURE.to_owned(),
            PermissionsFeature::Accelerometer => FEATURE_ACCELEROMETER.to_owned(),
            PermissionsFeature::Gyroscope => FEATURE_GYROSCOPE.to_owned(),
            PermissionsFeature::Magnetometer => FEATURE_MAGNETOMETER.to_owned(),
            PermissionsFeature::BrowsingTopics => FEATURE_BROWSING_TOPICS.to_owned(),
            PermissionsFeature::InterestCohort => FEATURE_INTEREST_COHORT.to_owned(),
            PermissionsFeature::Custom(raw) => validate_directive_token(raw)?,
        };
        let value: String = match allowlist {
            PermissionsAllowlist::None => ALLOWLIST_NONE.to_owned(),
            PermissionsAllowlist::SelfOnly => ALLOWLIST_SELF.to_owned(),
            PermissionsAllowlist::Any => ALLOWLIST_ANY.to_owned(),
            PermissionsAllowlist::Origins(origins) => {
                if origins.is_empty() {
                    ALLOWLIST_NONE.to_owned()
                } else {
                    let mut buf: String = String::with_capacity(origins.len() * 28 + 2);
                    buf.push('(');
                    for (idx, origin) in origins.iter().enumerate() {
                        let valid: String = validate_origin(origin)?;
                        if idx > 0 {
                            buf.push(' ');
                        }
                        buf.push('"');
                        buf.push_str(&valid);
                        buf.push('"');
                    }
                    buf.push(')');
                    buf
                }
            }
            PermissionsAllowlist::SelfAndOrigins(origins) => {
                if origins.is_empty() {
                    ALLOWLIST_SELF.to_owned()
                } else {
                    let mut buf: String = String::with_capacity(origins.len() * 28 + 8);
                    buf.push_str(ALLOWLIST_SELF_PREFIX);
                    for origin in origins {
                        let valid: String = validate_origin(origin)?;
                        buf.push(' ');
                        buf.push('"');
                        buf.push_str(&valid);
                        buf.push('"');
                    }
                    buf.push(')');
                    buf
                }
            }
        };
        if let Some((_, slot)) = normalized
            .iter_mut()
            .find(|(existing, _): &&mut (String, String)| existing == &name)
        {
            *slot = value;
        } else {
            normalized.push((name, value));
        }
    }
    normalized.sort_by(|a: &(String, String), b: &(String, String)| a.0.cmp(&b.0));
    let total_len: usize = normalized
        .iter()
        .map(|(k, v): &(String, String)| k.len() + v.len() + 3)
        .sum();
    let mut header: String = String::with_capacity(total_len);
    for (idx, (name, value)) in normalized.iter().enumerate() {
        if idx > 0 {
            header.push_str(", ");
        }
        header.push_str(name);
        header.push('=');
        header.push_str(value);
    }
    Ok(header)
}

/// Compiles a [`PermissionsPolicyBundle`] into frozen `Arc<str>` headers for zero-allocation hot-path stamping.
///
/// # Arguments
///
/// - `&PermissionsPolicyBundle` - Source policy bundle.
///
/// # Returns
///
/// - `Result<CompiledPolicyBundle, PermissionsPolicyError>` - Compiled frozen header bundle.
pub(crate) fn compile_policy_bundle(
    bundle: &PermissionsPolicyBundle,
) -> Result<CompiledPolicyBundle, PermissionsPolicyError> {
    if bundle.get_skip_headers() {
        return Ok(CompiledPolicyBundle {
            permissions_policy: None,
            skip_headers: true,
            headers: Box::new([]),
        });
    }
    let pp_str: String = compile_permissions_directives(bundle.get_directives())?;
    let permissions_policy: Option<Arc<str>> = if pp_str.is_empty() {
        None
    } else {
        Some(Arc::from(pp_str))
    };
    let coop: Option<&'static str> = bundle.get_coop().map(CoopPolicy::as_str);
    let coep: Option<&'static str> = bundle.get_coep().map(CoepPolicy::as_str);
    let corp: Option<&'static str> = bundle.get_corp().map(CorpPolicy::as_str);
    let origin_agent_cluster: bool = bundle.get_origin_agent_cluster();
    let document_policy: Option<Arc<str>> = match bundle.document_policy.as_deref() {
        Some(raw) => {
            if !is_printable_ascii_simd(raw.as_bytes()) {
                return Err(PermissionsPolicyError::InvalidDocumentPolicy);
            }
            let trimmed: &str = raw.trim();
            if trimmed.is_empty() {
                return Err(PermissionsPolicyError::InvalidDocumentPolicy);
            }
            Some(Arc::from(trimmed))
        }
        None => None,
    };
    let mut headers: Vec<(&'static str, Arc<str>)> = Vec::with_capacity(6);
    if let Some(ref val) = permissions_policy {
        headers.push((HEADER_PERMISSIONS_POLICY, Arc::clone(val)));
    }
    if let Some(val) = coop {
        headers.push((HEADER_COOP, Arc::from(val)));
    }
    if let Some(val) = coep {
        headers.push((HEADER_COEP, Arc::from(val)));
    }
    if let Some(val) = corp {
        headers.push((HEADER_CORP, Arc::from(val)));
    }
    if origin_agent_cluster {
        headers.push((
            HEADER_ORIGIN_AGENT_CLUSTER,
            Arc::from(ORIGIN_AGENT_CLUSTER_VALUE),
        ));
    }
    if let Some(ref val) = document_policy {
        headers.push((HEADER_DOCUMENT_POLICY, Arc::clone(val)));
    }
    Ok(CompiledPolicyBundle {
        permissions_policy,
        skip_headers: false,
        headers: headers.into_boxed_slice(),
    })
}

/// Prebuilds frozen HTTP/1.1 `403 Forbidden` GET and HEAD wire buffers matching [`Response::build`].
///
/// # Arguments
///
/// - `&[u8]` - Plain-text rejection body bytes.
///
/// # Returns
///
/// - `(Box<[u8]>, Box<[u8]>)` - `(full_403_wire, head_403_wire)`.
pub(crate) fn build_403_wires(body: &[u8]) -> (Box<[u8]>, Box<[u8]>) {
    let mut resp: Response = Response::default();
    resp.set_status_code(HttpStatus::Forbidden.code())
        .set_header(CONTENT_TYPE, REJECTED_CONTENT_TYPE)
        .set_body(body);
    let full: Box<[u8]> = resp.build().into_boxed_slice();
    let mut head_resp: Response = Response::default();
    head_resp
        .set_status_code(HttpStatus::Forbidden.code())
        .set_header(CONTENT_TYPE, REJECTED_CONTENT_TYPE)
        .set_body(&[] as &[u8]);
    let head: Box<[u8]> = head_resp.build().into_boxed_slice();
    (full, head)
}
