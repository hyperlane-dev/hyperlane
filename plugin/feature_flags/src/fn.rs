use super::*;

/// Returns the calling thread's dedicated telemetry stripe index (`0..FEATURE_FLAGS_METRIC_STRIPES`).
///
/// # Returns
///
/// - `usize` - Cache-line-isolated metric stripe index.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn current_feature_flags_stripe() -> usize {
    FEATURE_FLAGS_THREAD_STRIPE.with(|idx: &usize| *idx)
}

/// Computes the single-bit 64-bit folded mask for `byte` (`1 << (byte & 63)`).
///
/// # Arguments
///
/// - `u8` - Byte value to map.
///
/// # Returns
///
/// - `u64` - Single-bit 64-bit mask.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn mask64_bit(byte: u8) -> u64 {
    1u64 << (byte & 63)
}

/// Finds an immutable attribute reference by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a ArcAnySendSync>` - Attribute reference, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_ref<'a>(
    attrs: &'a HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get(map_key)
}

/// Finds a mutable attribute slot by `map_key`, avoiding SipHash on small attribute maps.
///
/// # Arguments
///
/// - `&'a mut HashMap<String, ArcAnySendSync>` - Context attribute map.
/// - `&str` - Preformatted attribute map key.
///
/// # Returns
///
/// - `Option<&'a mut ArcAnySendSync>` - Mutable attribute slot, if present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_attr_slot_mut<'a>(
    attrs: &'a mut HashMap<String, ArcAnySendSync>,
    map_key: &str,
) -> Option<&'a mut ArcAnySendSync> {
    if attrs.is_empty() {
        return None;
    }
    if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (k, slot) in attrs.iter_mut() {
            if k.as_str() == map_key {
                return Some(slot);
            }
        }
        return None;
    }
    attrs.get_mut(map_key)
}

/// Checks whether `subject` belongs to a small linear slice or hash set without unnecessary hashing.
///
/// # Arguments
///
/// - `&[Box<str>]` - Small linear subject slice.
/// - `&HashSetXxHash3_64<String>` - Overflow hash set.
/// - `&str` - Candidate subject key.
///
/// # Returns
///
/// - `bool` - `true` when `subject` is present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn subject_list_contains(
    small: &[Box<str>],
    set: &HashSetXxHash3_64<String>,
    subject: &str,
) -> bool {
    if !small.is_empty() {
        let sb: &[u8] = subject.as_bytes();
        let slen: usize = sb.len();
        for item in small {
            let ib: &[u8] = item.as_bytes();
            if ib.len() == slen && ib == sb {
                return true;
            }
        }
        return false;
    }
    !set.is_empty() && set.contains(subject)
}

/// Computes `XxHash3_64` directly over `prefix || subject` without an intermediate stack copy.
///
/// # Arguments
///
/// - `&[u8]` - Pre-concatenated `<flag_name>:<domain>:` prefix bytes.
/// - `&str` - Sticky subject key.
///
/// # Returns
///
/// - `u64` - Deterministic 64-bit `XxHash3_64` digest.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn hash_prefix_and_subject(prefix: &[u8], subject: &str) -> u64 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(prefix);
    hasher.write(subject.as_bytes());
    hasher.finish()
}

/// Computes a deterministic basis-point bucket in `0..10_000` for `(flag_name, subject)`.
///
/// # Arguments
///
/// - `&str` - Feature flag name.
/// - `&str` - Sticky subject key.
///
/// # Returns
///
/// - `u16` - Deterministic bucket in `0..10_000`.
#[cfg(test)]
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_rollout_bucket(flag_name: &str, subject: &str) -> u16 {
    let mut hasher: XxHash3_64 = XxHash3_64::default();
    hasher.write(flag_name.as_bytes());
    hasher.write(ROLLOUT_HASH_SEP);
    hasher.write(subject.as_bytes());
    (hasher.finish() % u64::from(ROLLOUT_BASIS_POINTS)) as u16
}

/// Computes a deterministic basis-point bucket in `0..10_000` for pre-concatenated `rollout_prefix` and `subject`.
///
/// # Arguments
///
/// - `&[u8]` - Pre-concatenated `<flag_name>:rollout:` prefix bytes.
/// - `&str` - Sticky subject key.
///
/// # Returns
///
/// - `u16` - Deterministic bucket in `0..10_000`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_rollout_bucket_prefixed(rollout_prefix: &[u8], subject: &str) -> u16 {
    (hash_prefix_and_subject(rollout_prefix, subject) % u64::from(ROLLOUT_BASIS_POINTS)) as u16
}

/// Computes an independent deterministic variant point in `0..total_weight` for pre-concatenated `variant_prefix` and `subject`.
///
/// # Arguments
///
/// - `&[u8]` - Pre-concatenated `<flag_name>:variant:` prefix bytes.
/// - `&str` - Sticky subject key.
/// - `u32` - Positive sum of configured variant weights.
///
/// # Returns
///
/// - `u32` - Deterministic variant selector in `0..total_weight`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn compute_variant_point_prefixed(
    variant_prefix: &[u8],
    subject: &str,
    total_weight: u32,
) -> u32 {
    let hash: u64 = hash_prefix_and_subject(variant_prefix, subject);
    if total_weight == ROLLOUT_BASIS_POINTS {
        return (hash % u64::from(ROLLOUT_BASIS_POINTS)) as u32;
    }
    (hash % u64::from(total_weight)) as u32
}

/// Normalizes a path prefix into canonical leading-slash, no-trailing-slash form.
///
/// # Arguments
///
/// - `&str` - Raw configured path prefix.
///
/// # Returns
///
/// - `String` - Normalized prefix (or `"/"` for root/blank inputs).
pub(crate) fn normalize_prefix(raw: &str) -> String {
    let trimmed: &str = raw.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_owned();
    }
    let without_trailing: &str = trimmed.trim_end_matches('/');
    if without_trailing.is_empty() {
        return "/".to_owned();
    }
    if without_trailing.starts_with('/') {
        without_trailing.to_owned()
    } else {
        format!("/{without_trailing}")
    }
}

/// Checks whether `path` begins with segment-bounded normalized `prefix`.
///
/// # Arguments
///
/// - `&str` - Request path.
/// - `&str` - Normalized path prefix.
///
/// # Returns
///
/// - `bool` - `true` when `path` equals `prefix` or continues with `'/'`.
#[inline(always)]
pub(crate) fn matches_path_prefix(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    let Some(rest) = path.strip_prefix(prefix) else {
        return false;
    };
    rest.is_empty() || rest.starts_with('/')
}

/// Finds the first index of `needle` inside `bytes` using overlapping-tail 16-byte SIMD, 8-byte SWAR, and scalar tail.
///
/// # Arguments
///
/// - `&[u8]` - Input byte slice.
/// - `u8` - Target delimiter byte.
///
/// # Returns
///
/// - `Option<usize>` - Byte offset of the first match, or `None`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn find_byte_simd(bytes: &[u8], needle: u8) -> Option<usize> {
    let len: usize = bytes.len();
    #[cfg(target_arch = "aarch64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: NEON is mandatory on aarch64 and every 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: uint8x16_t = vdupq_n_u8(needle);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: uint8x16_t = vld1q_u8(ptr.add(idx));
                let eq: uint8x16_t = vceqq_u8(chunk, vneedle);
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
            let tail: uint8x16_t = vld1q_u8(ptr.add(tail_start));
            let eq: uint8x16_t = vceqq_u8(tail, vneedle);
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
    #[cfg(target_arch = "x86_64")]
    if len >= 16 {
        let ptr: *const u8 = bytes.as_ptr();
        // SAFETY: SSE2 is baseline on x86_64 and every unaligned 16-byte load stays within `0..len`.
        unsafe {
            let vneedle: __m128i = _mm_set1_epi8(needle as i8);
            let mut idx: usize = 0;
            while idx + 16 < len {
                let chunk: __m128i = _mm_loadu_si128(ptr.add(idx).cast::<__m128i>());
                let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vneedle));
                if mask != 0 {
                    return Some(idx + (mask.trailing_zeros() as usize));
                }
                idx += 16;
            }
            let tail_start: usize = len - 16;
            let tail: __m128i = _mm_loadu_si128(ptr.add(tail_start).cast::<__m128i>());
            let mask: i32 = _mm_movemask_epi8(_mm_cmpeq_epi8(tail, vneedle));
            if mask != 0 {
                return Some(tail_start + (mask.trailing_zeros() as usize));
            }
            return None;
        }
    }
    let mut idx: usize = 0;
    if len >= 8 {
        let spread: u64 = SWAR_LO_ONES * u64::from(needle);
        while idx + 8 <= len {
            let word: u64 = u64::from_le_bytes([
                bytes[idx],
                bytes[idx + 1],
                bytes[idx + 2],
                bytes[idx + 3],
                bytes[idx + 4],
                bytes[idx + 5],
                bytes[idx + 6],
                bytes[idx + 7],
            ]);
            let xored: u64 = word ^ spread;
            let hit: u64 = xored.wrapping_sub(SWAR_LO_ONES) & !xored & SWAR_HI_BITS;
            if hit != 0 {
                return Some(idx + ((hit.trailing_zeros() as usize) >> 3));
            }
            idx += 8;
        }
    }
    while idx < len {
        if bytes[idx] == needle {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Looks up the last value of `lower_key` on `request` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Lowercased header name.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed header value when present.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn get_request_header_back_ref<'a>(
    request: &'a Request,
    lower_key: &str,
) -> Option<&'a str> {
    let headers: &HashMapXxHash3_64<String, VecDeque<String>> = request.get_headers();
    if headers.is_empty() {
        return None;
    }
    let key_len: usize = lower_key.len();
    if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
        for (name, values) in headers {
            if name.len() == key_len
                && (name.as_bytes() == lower_key.as_bytes() || name.eq_ignore_ascii_case(lower_key))
            {
                return values.back().map(String::as_str);
            }
        }
        return None;
    }
    if let Some(values) = headers.get(lower_key) {
        return values.back().map(String::as_str);
    }
    for (name, values) in headers {
        if name.len() == key_len && name.eq_ignore_ascii_case(lower_key) {
            return values.back().map(String::as_str);
        }
    }
    None
}

/// Looks up the last value of query parameter `name` on `request` without allocating.
///
/// # Arguments
///
/// - `&'a Request` - Incoming HTTP request.
/// - `&str` - Query parameter key.
///
/// # Returns
///
/// - `Option<&'a str>` - Borrowed query value when present.
#[inline(always)]
pub(crate) fn get_request_query_ref<'a>(request: &'a Request, name: &str) -> Option<&'a str> {
    request
        .get_querys()
        .get(name)
        .and_then(|values: &VecDeque<String>| values.back())
        .map(String::as_str)
}

/// Extracts a named cookie value from an HTTP `Cookie` header without heap allocation using SIMD/SWAR scanning.
///
/// # Arguments
///
/// - `&'a str` - Raw `Cookie` header value.
/// - `&str` - Target cookie name.
///
/// # Returns
///
/// - `Option<&'a str>` - Trimmed non-empty cookie value when found.
#[inline]
pub(crate) fn find_cookie_value<'a>(cookie_header: &'a str, target_name: &str) -> Option<&'a str> {
    let mut rest: &'a str = cookie_header;
    let target_bytes: &[u8] = target_name.as_bytes();
    while !rest.is_empty() {
        let (part, next): (&'a str, &'a str) = match find_byte_simd(rest.as_bytes(), b';') {
            Some(pos) => (&rest[..pos], &rest[pos + 1..]),
            None => (rest, ""),
        };
        if let Some(eq_pos) = find_byte_simd(part.as_bytes(), b'=') {
            let raw_name: &str = part[..eq_pos].trim();
            if raw_name.as_bytes() == target_bytes {
                let value: &'a str = part[eq_pos + 1..].trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
        rest = next;
    }
    None
}

/// Builds preformatted HTTP/1.1 full and `HEAD` wire rejection responses for a [`RouteFlagGate`].
///
/// # Arguments
///
/// - `usize` - HTTP status code.
/// - `&str` - `Content-Type` header value.
/// - `&[u8]` - Response body payload.
///
/// # Returns
///
/// - `(Arc<[u8]>, Arc<[u8]>)` - `(full_wire, head_wire)` immutable prebuilt HTTP/1.1 wire bytes.
pub(crate) fn build_prebuilt_gate_wires(
    status: usize,
    content_type: &str,
    body: &[u8],
) -> (Arc<[u8]>, Arc<[u8]>) {
    let phrase: &'static str = HttpStatus::phrase_ref(status);
    let len_str: String = body.len().to_string();
    let head_cap: usize = HTTP11_WIRE_PREFIX.len()
        + 4
        + phrase.len()
        + WIRE_HEADER_CONTENT_TYPE.len()
        + content_type.len()
        + WIRE_HEADER_CONTENT_LENGTH.len()
        + len_str.len()
        + WIRE_HEADER_TAIL.len();
    let mut out: Vec<u8> = Vec::with_capacity(head_cap + body.len());
    out.extend_from_slice(HTTP11_WIRE_PREFIX.as_bytes());
    out.extend_from_slice(status.to_string().as_bytes());
    out.push(b' ');
    out.extend_from_slice(phrase.as_bytes());
    out.extend_from_slice(WIRE_HEADER_CONTENT_TYPE.as_bytes());
    out.extend_from_slice(content_type.as_bytes());
    out.extend_from_slice(WIRE_HEADER_CONTENT_LENGTH.as_bytes());
    out.extend_from_slice(len_str.as_bytes());
    out.extend_from_slice(WIRE_HEADER_TAIL.as_bytes());
    let head_wire: Arc<[u8]> = Arc::from(out.as_slice());
    out.extend_from_slice(body);
    (Arc::from(out), head_wire)
}

/// Compiles one [`FlagDefinition`] into an immutable read-optimized [`CompiledFlag`].
///
/// # Arguments
///
/// - `&FlagDefinition` - Declarative flag definition.
///
/// # Returns
///
/// - `CompiledFlag` - Compiled read-optimized flag.
pub(crate) fn compile_flag(def: &FlagDefinition) -> CompiledFlag {
    let (allowlist_small, allowlist): (Box<[Box<str>]>, HashSetXxHash3_64<String>) =
        if def.get_allowlist().len() <= SUBJECT_LIST_SMALL_MAX {
            let small: Box<[Box<str>]> = def
                .get_allowlist()
                .iter()
                .map(|s: &String| Box::from(s.as_str()))
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice();
            (small, HashSetXxHash3_64Factory::hash_set_xx_hash3_64())
        } else {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for item in def.get_allowlist() {
                let _: bool = set.insert(item.clone());
            }
            (Box::new([]), set)
        };
    let (blocklist_small, blocklist): (Box<[Box<str>]>, HashSetXxHash3_64<String>) =
        if def.get_blocklist().len() <= SUBJECT_LIST_SMALL_MAX {
            let small: Box<[Box<str>]> = def
                .get_blocklist()
                .iter()
                .map(|s: &String| Box::from(s.as_str()))
                .collect::<Vec<Box<str>>>()
                .into_boxed_slice();
            (small, HashSetXxHash3_64Factory::hash_set_xx_hash3_64())
        } else {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for item in def.get_blocklist() {
                let _: bool = set.insert(item.clone());
            }
            (Box::new([]), set)
        };
    let rules: Box<[CompiledRule]> = def
        .get_rules()
        .iter()
        .map(|rule: &TargetingRule| -> CompiledRule {
            let condition: CompiledCondition = match rule.get_condition() {
                TargetingCondition::HeaderEquals { name, value } => {
                    CompiledCondition::HeaderEquals {
                        name_lower: name.to_ascii_lowercase(),
                        value: value.clone(),
                    }
                }
                TargetingCondition::QueryEquals { name, value } => CompiledCondition::QueryEquals {
                    name: name.clone(),
                    value: value.clone(),
                },
                TargetingCondition::PathPrefix(prefix) => {
                    CompiledCondition::PathPrefix(normalize_prefix(prefix))
                }
            };
            CompiledRule {
                condition,
                enabled: rule.get_enabled(),
                variant: Arc::from(rule.get_variant().as_str()),
            }
        })
        .collect::<Vec<CompiledRule>>()
        .into_boxed_slice();
    let mut variant_thresholds: Vec<(u32, Arc<str>)> = Vec::with_capacity(def.get_variants().len());
    let mut cumulative: u32 = 0;
    for arm in def.get_variants() {
        let weight: u32 = arm.get_weight_bps();
        if weight > 0 {
            cumulative = cumulative.saturating_add(weight);
            variant_thresholds.push((cumulative, Arc::from(arm.get_name().as_str())));
        }
    }
    let name_bytes: &[u8] = def.get_name().as_bytes();
    let mut rollout_prefix: Vec<u8> = Vec::with_capacity(name_bytes.len() + ROLLOUT_HASH_SEP.len());
    rollout_prefix.extend_from_slice(name_bytes);
    rollout_prefix.extend_from_slice(ROLLOUT_HASH_SEP);
    let mut variant_prefix: Vec<u8> = Vec::with_capacity(name_bytes.len() + VARIANT_HASH_SEP.len());
    variant_prefix.extend_from_slice(name_bytes);
    variant_prefix.extend_from_slice(VARIANT_HASH_SEP);
    CompiledFlag {
        name: Arc::from(def.get_name().as_str()),
        rollout_hash_prefix: rollout_prefix.into_boxed_slice(),
        variant_hash_prefix: variant_prefix.into_boxed_slice(),
        enabled: def.get_enabled(),
        kill_switch: def.get_kill_switch(),
        rollout_bps: def.get_rollout_bps().min(ROLLOUT_BASIS_POINTS),
        allowlist_small,
        allowlist,
        blocklist_small,
        blocklist,
        rules,
        variant_thresholds: variant_thresholds.into_boxed_slice(),
        variant_total_weight: cumulative,
        default_variant: Arc::from(def.get_default_variant().as_str()),
        off_variant: Arc::from(def.get_off_variant().as_str()),
    }
}

/// Compiles a full [`FeatureFlagsConfig`] into an immutable [`FlagSnapshot`].
///
/// # Arguments
///
/// - `FeatureFlagsConfig` - Declarative plugin configuration.
/// - `u64` - Snapshot generation counter.
///
/// # Returns
///
/// - `FlagSnapshot` - Compiled read-optimized snapshot.
pub(crate) fn compile_snapshot(config: FeatureFlagsConfig, generation: u64) -> FlagSnapshot {
    let mut flag_index: HashMapXxHash3_64<String, usize> =
        HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
    let mut ordered_vec: Vec<CompiledFlag> = Vec::with_capacity(config.get_flags().len());
    for def in config.get_flags() {
        let idx: usize = ordered_vec.len();
        let _: Option<usize> = flag_index.insert(def.get_name().clone(), idx);
        ordered_vec.push(compile_flag(def));
    }
    let gates: Box<[CompiledGate]> = config
        .get_gates()
        .iter()
        .map(|gate: &RouteFlagGate| -> CompiledGate {
            let (prebuilt_wire, prebuilt_head_wire): (Arc<[u8]>, Arc<[u8]>) =
                build_prebuilt_gate_wires(
                    gate.get_status(),
                    gate.get_content_type(),
                    gate.get_body(),
                );
            CompiledGate {
                path_prefix: normalize_prefix(gate.get_path_prefix()),
                flag_index: flag_index
                    .get(gate.get_flag_name())
                    .copied()
                    .unwrap_or(usize::MAX),
                status: gate.get_status(),
                content_type: Arc::from(gate.get_content_type().as_str()),
                body: Arc::from(gate.get_body().as_slice()),
                prebuilt_wire,
                prebuilt_head_wire,
            }
        })
        .collect::<Vec<CompiledGate>>()
        .into_boxed_slice();
    let mut gate_first_mask: u64 = 0;
    let mut has_root_gate: bool = false;
    let mut min_gate_prefix_len: usize = usize::MAX;
    for gate in gates.iter() {
        let pb: &[u8] = gate.path_prefix.as_bytes();
        min_gate_prefix_len = min_gate_prefix_len.min(pb.len());
        if pb.len() == 1 {
            has_root_gate = true;
        } else {
            gate_first_mask |= mask64_bit(pb[1]);
        }
    }
    FlagSnapshot {
        subject_header_lower: config.get_subject_header().to_ascii_lowercase(),
        subject_cookie: config.subject_cookie.clone(),
        fallback_subject: config.get_fallback_subject().clone(),
        emit_response_header: config.get_emit_response_header(),
        response_header_name: config.get_response_header_name().clone(),
        config,
        generation,
        flag_index,
        ordered: ordered_vec.into_boxed_slice(),
        gates,
        gate_first_mask,
        has_root_gate,
        min_gate_prefix_len,
    }
}

/// Reads an `Arc<FlagSnapshot>` from a shared [`RwLock`], recovering transparently if poisoned.
///
/// # Arguments
///
/// - `&RwLock<Arc<FlagSnapshot>>` - Shared snapshot lock.
///
/// # Returns
///
/// - `Arc<FlagSnapshot>` - Cloned handle to the active immutable snapshot.
#[inline(always)]
pub(crate) fn load_snapshot(lock: &RwLock<Arc<FlagSnapshot>>) -> Arc<FlagSnapshot> {
    let guard: RwLockReadGuard<'_, Arc<FlagSnapshot>> =
        lock.read().unwrap_or_else(PoisonError::into_inner);
    Arc::clone(&guard)
}

/// Formats evaluated flags into a stack `MaybeUninit` buffer without heap allocation when `<= 512` bytes.
///
/// # Arguments
///
/// - `&FeatureFlagEvaluations` - Evaluated flags for the current request.
/// - `&'a mut [MaybeUninit<u8>; STACK_HEADER_BUF_CAP]` - Uninitialized 512-byte stack buffer.
///
/// # Returns
///
/// - `Option<&'a str>` - Formatted slice on stack (`Some("")` when empty), or `None` when exceeding 512 bytes.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn format_response_header_stack<'a>(
    evaluations: &FeatureFlagEvaluations,
    dst: &'a mut [MaybeUninit<u8>; STACK_HEADER_BUF_CAP],
) -> Option<&'a str> {
    let entries: &[FlagEvaluation] = evaluations.get_entries().as_slice();
    let ptr: *mut u8 = dst.as_mut_ptr().cast::<u8>();
    let mut pos: usize = 0;
    for (idx, item) in entries.iter().enumerate() {
        let name: &[u8] = item.get_name().as_bytes();
        let variant: &[u8] = item.get_variant().as_bytes();
        let sep_len: usize = usize::from(idx > 0);
        let needed: usize = sep_len + name.len() + 1 + variant.len();
        if pos + needed > STACK_HEADER_BUF_CAP {
            return None;
        }
        // SAFETY: `pos + needed <= STACK_HEADER_BUF_CAP` guarantees in-bounds non-overlapping writes.
        unsafe {
            if sep_len == 1 {
                *ptr.add(pos) = b',';
                pos += 1;
            }
            copy_nonoverlapping(name.as_ptr(), ptr.add(pos), name.len());
            pos += name.len();
            *ptr.add(pos) = b'=';
            pos += 1;
            copy_nonoverlapping(variant.as_ptr(), ptr.add(pos), variant.len());
            pos += variant.len();
        }
    }
    // SAFETY: Every byte written into `dst[..pos]` came from valid UTF-8 `&str` slices and ASCII `,`/`=`.
    unsafe { Some(from_utf8_unchecked(slice::from_raw_parts(ptr, pos))) }
}

/// Formats evaluated flags into a compact comma-separated `name=variant` header string.
///
/// # Arguments
///
/// - `&FeatureFlagEvaluations` - Evaluated flags for the current request.
///
/// # Returns
///
/// - `String` - Formatted response header value (empty when no flags are configured).
#[cold]
#[inline(never)]
pub(crate) fn format_response_header(evaluations: &FeatureFlagEvaluations) -> String {
    let entries: &[FlagEvaluation] = evaluations.get_entries().as_slice();
    if entries.is_empty() {
        return String::new();
    }
    let mut out: String = String::with_capacity(entries.len() * 16);
    for (idx, item) in entries.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(item.get_name());
        out.push('=');
        out.push_str(item.get_variant());
    }
    out
}

/// Stores a staged route gate index inside a keep-alive reusable attribute slot on `ctx`.
///
/// # Arguments
///
/// - `&mut Context` - Active request context.
/// - `usize` - Triggered gate index into `FlagSnapshot::gates`.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn store_gate_rejection_index(ctx: &mut Context, gate_index: usize) {
    if let Some(existing) = find_attr_ref(ctx.get_attributes(), ATTR_FEATURE_FLAGS_GATE_PENDING)
        .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<PendingGateRejectionSlot>())
    {
        existing.gate_index.store(gate_index, Ordering::Relaxed);
        return;
    }
    let _: Option<ArcAnySendSync> = ctx.get_mut_attributes().insert(
        ATTR_FEATURE_FLAGS_GATE_PENDING.to_owned(),
        Arc::new(PendingGateRejectionSlot {
            gate_index: AtomicUsize::new(gate_index),
        }),
    );
}

/// Consumes any staged route gate index from `ctx`, retaining the slot for keep-alive reuse.
///
/// # Arguments
///
/// - `&Context` - Active request context.
///
/// # Returns
///
/// - `Option<usize>` - Staged gate index into `FlagSnapshot::gates`, if any.
#[cfg_attr(not(debug_assertions), inline(always))]
#[cfg_attr(debug_assertions, inline)]
pub(crate) fn take_gate_rejection_index(ctx: &Context) -> Option<usize> {
    let slot: &PendingGateRejectionSlot =
        find_attr_ref(ctx.get_attributes(), ATTR_FEATURE_FLAGS_GATE_PENDING)
            .and_then(|entry: &ArcAnySendSync| entry.downcast_ref::<PendingGateRejectionSlot>())?;
    let idx: usize = slot.gate_index.swap(usize::MAX, Ordering::Relaxed);
    (idx != usize::MAX).then_some(idx)
}
