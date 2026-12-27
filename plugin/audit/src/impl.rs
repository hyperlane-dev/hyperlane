use super::*;

/// Streaming FIPS 180-4 SHA-256 implementation for zero-allocation audit hashing.
impl AuditSha256 {
    /// Initializes a fresh SHA-256 state.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready incremental hasher.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            state: SHA256_H0,
            block: [0u8; 64],
            block_len: 0,
            total_bytes: 0,
        }
    }

    /// Absorbs a single byte into the running SHA-256 state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    pub(crate) fn update_byte(&mut self, byte: u8) {
        let Self {
            state,
            block,
            block_len,
            total_bytes,
        } = self;
        *total_bytes = total_bytes.wrapping_add(1);
        block[*block_len] = byte;
        *block_len += 1;
        if *block_len == 64 {
            sha256_compress(state, block);
            *block_len = 0;
        }
    }

    /// Absorbs a slice of bytes into the running SHA-256 state.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline]
    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Self {
            state,
            block,
            block_len,
            total_bytes,
        } = self;
        *total_bytes = total_bytes.wrapping_add(data.len() as u64);
        if *block_len > 0 {
            let need: usize = 64 - *block_len;
            if data.len() < need {
                block[*block_len..*block_len + data.len()].copy_from_slice(data);
                *block_len += data.len();
                return;
            }
            block[*block_len..64].copy_from_slice(&data[..need]);
            sha256_compress(state, block);
            *block_len = 0;
            data = &data[need..];
        }
        let (chunks, rem): (&[[u8; 64]], &[u8]) = data.as_chunks::<64>();
        for chunk in chunks {
            sha256_compress(state, chunk);
        }
        if !rem.is_empty() {
            block[..rem.len()].copy_from_slice(rem);
            *block_len = rem.len();
        }
    }

    /// Finalizes the SHA-256 digest directly into a 64-byte lowercase ASCII hex array.
    ///
    /// # Returns
    ///
    /// - `[u8; 64]` - 64-byte lowercase hexadecimal digest.
    #[inline]
    pub(crate) fn finalize_hex(self) -> [u8; 64] {
        let Self {
            mut state,
            mut block,
            block_len,
            total_bytes,
        } = self;
        let bit_len: u64 = total_bytes.wrapping_mul(8);
        block[block_len] = 0x80;
        if block_len < 56 {
            block[block_len + 1..56].fill(0);
            block[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(&mut state, &block);
        } else {
            block[block_len + 1..64].fill(0);
            sha256_compress(&mut state, &block);
            let mut last_block: [u8; 64] = [0u8; 64];
            last_block[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(&mut state, &last_block);
        }
        sha256_state_to_hex(state)
    }
}

/// Bounded ring-buffer operations for [`InMemoryAuditSink`].
impl InMemoryAuditSink {
    /// Creates a new [`InMemoryAuditSink`] retaining at most `capacity` records (`>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum number of records retained in memory.
    ///
    /// # Returns
    ///
    /// - `Self` - Bounded in-memory audit sink.
    pub fn new(capacity: usize) -> Self {
        let cap: usize = capacity.max(1);
        Self {
            capacity: cap,
            count: AtomicUsize::new(0),
            records: Mutex::new(VecDeque::with_capacity(cap.min(256))),
        }
    }

    /// Returns a cloned snapshot of all currently buffered records in chronological order.
    ///
    /// # Returns
    ///
    /// - `Vec<AuditRecord>` - Buffered audit records.
    pub fn snapshot(&self) -> Vec<AuditRecord> {
        let Self { records, .. } = self;
        match records.lock() {
            Ok(guard) => guard.iter().cloned().collect(),
            Err(_) => Vec::new(),
        }
    }

    /// Returns the number of currently buffered audit records.
    ///
    /// # Returns
    ///
    /// - `usize` - Current buffer length.
    #[inline(always)]
    pub fn len(&self) -> usize {
        let Self { count, .. } = self;
        count.load(Ordering::Relaxed)
    }

    /// Reports whether zero records are buffered.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Clears all buffered records from memory.
    pub fn clear(&self) {
        let Self { count, records, .. } = self;
        if let Ok(mut guard) = records.lock() {
            guard.clear();
            count.store(0, Ordering::Relaxed);
        }
    }
}

/// Implements [`AuditSink`] for [`InMemoryAuditSink`].
impl AuditSink for InMemoryAuditSink {
    /// Appends `event` to the bounded ring buffer, evicting the oldest record if full.
    ///
    /// # Arguments
    ///
    /// - `AuditRecord` - Finalized audit event.
    fn record(&self, event: AuditRecord) {
        let Self {
            capacity,
            count,
            records,
            ..
        } = self;
        let evicted: Option<AuditRecord> = if let Ok(mut guard) = records.lock() {
            let old: Option<AuditRecord> = if guard.len() >= *capacity {
                guard.pop_front()
            } else {
                None
            };
            guard.push_back(event);
            count.store(guard.len(), Ordering::Relaxed);
            old
        } else {
            None
        };
        drop(evicted);
    }
}

/// Default construction for [`AuditConfig`].
impl Default for AuditConfig {
    /// Constructs a default [`AuditConfig`] auditing mutating methods and redacting auth/cookie headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mutations_only: true,
            include_prefixes: Vec::new(),
            exclude_prefixes: Vec::new(),
            capture_headers: Vec::new(),
            redact_headers: vec![AUTHORIZATION.to_owned(), COOKIE.to_owned()],
            request_id_header: DEFAULT_REQUEST_ID_HEADER.to_owned(),
            in_memory_capacity: DEFAULT_AUDIT_CAPACITY,
        }
    }
}

/// Fluent builder helpers for [`AuditConfig`].
impl AuditConfig {
    /// Configures whether only state-mutating HTTP methods are audited (`false` audits all methods).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for mutating methods only.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mutations_only(mut self, enabled: bool) -> Self {
        self.set_mutations_only(enabled);
        self
    }

    /// Restricts auditing to requests matching at least one prefix in `prefixes`.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_include_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Excludes matching path prefixes from audit recording.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of excluded path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exclude_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exclude_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Configures request headers copied into each audit record (sensitive headers are auto-redacted).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_capture_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_capture_headers(headers.into_iter().map(Into::into).collect());
        self
    }
}

/// Audit filtering, hash-chaining, and recording methods for [`AuditPlugin`].
/// Static hash-chain helpers for [`AuditRecord`].
impl AuditRecord {
    /// Computes the canonical hash-chain digest for an [`AuditRecord`] given its fields.
    ///
    /// # Arguments
    ///
    /// - `&AuditRecord` - Audit record whose `entry_hash` is computed.
    ///
    /// # Returns
    ///
    /// - `String` - 64-character lowercase hex SHA-256 chain hash.
    pub fn compute_record_hash(record: &AuditRecord) -> String {
        let digest: [u8; 64] = compute_record_hash_bytes(
            (
                record.get_sequence(),
                record.get_timestamp_ms(),
                record.get_status_code(),
            ),
            record.get_prev_hash().as_bytes(),
            (record.get_method(), record.get_path()),
            (
                record.get_actor(),
                record.get_action(),
                record.get_request_id(),
            ),
        );
        unsafe { String::from_utf8_unchecked(digest.to_vec()) }
    }

    /// Verifies cryptographic hash-chain integrity across an ordered slice of [`AuditRecord`]s.
    ///
    /// # Arguments
    ///
    /// - `&[AuditRecord]` - Ordered slice of consecutive audit records.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` iff every record's `entry_hash` and `prev_hash` link are cryptographically valid.
    pub fn verify_audit_chain(records: &[AuditRecord]) -> bool {
        let mut expected_prev: Option<&str> = None;
        for rec in records {
            if let Some(prev) = expected_prev
                && rec.get_prev_hash().as_str() != prev
            {
                return false;
            }
            let recomputed: [u8; 64] = compute_record_hash_bytes(
                (
                    rec.get_sequence(),
                    rec.get_timestamp_ms(),
                    rec.get_status_code(),
                ),
                rec.get_prev_hash().as_bytes(),
                (rec.get_method(), rec.get_path()),
                (rec.get_actor(), rec.get_action(), rec.get_request_id()),
            );
            if recomputed.as_slice() != rec.get_entry_hash().as_bytes() {
                return false;
            }
            expected_prev = Some(rec.get_entry_hash().as_str());
        }
        true
    }
}

/// Inherent implementation of [`AuditPlugin`].
impl AuditPlugin {
    /// Attaches an authenticated actor identifier to `ctx` for audit trail attribution.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `S` - Actor/user/service identifier.
    pub fn set_audit_actor<S>(ctx: &mut Context, actor: S)
    where
        S: Into<String>,
    {
        put_audit_string_attr(ctx, ATTR_AUDIT_ACTOR_MAP_KEY, actor.into());
    }

    /// Attaches a semantic action name (for example `"billing.refund"`) to `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `S` - Semantic action label.
    pub fn set_audit_action<S>(ctx: &mut Context, action: S)
    where
        S: Into<String>,
    {
        put_audit_string_attr(ctx, ATTR_AUDIT_ACTION_MAP_KEY, action.into());
    }

    /// Compiles a standalone [`AuditPlugin`] backed by an [`InMemoryAuditSink`].
    ///
    /// # Arguments
    ///
    /// - `AuditConfig` - Audit configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: AuditConfig) -> Self {
        let mem: Arc<InMemoryAuditSink> =
            Arc::new(InMemoryAuditSink::new(config.get_in_memory_capacity()));
        let sink: Arc<dyn AuditSink> = Arc::clone(&mem) as Arc<dyn AuditSink>;
        Self::build(config, sink, Some(mem))
    }

    /// Compiles a standalone [`AuditPlugin`] writing events to a custom [`AuditSink`].
    ///
    /// # Arguments
    ///
    /// - `AuditConfig` - Audit configuration.
    /// - `Arc<dyn AuditSink>` - Custom sink destination.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn with_sink(config: AuditConfig, sink: Arc<dyn AuditSink>) -> Self {
        Self::build(config, sink, None)
    }

    /// Internal constructor compiling normalized prefix and header tables.
    ///
    /// # Arguments
    ///
    /// - `AuditConfig` - Audit configuration.
    /// - `Arc<dyn AuditSink>` - Sink trait object.
    /// - `Option<Arc<InMemoryAuditSink>>` - Optional in-memory ring buffer reference.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    fn build(
        config: AuditConfig,
        sink: Arc<dyn AuditSink>,
        memory_sink: Option<Arc<InMemoryAuditSink>>,
    ) -> Self {
        let include_prefixes: Box<[String]> = config
            .get_include_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let exclude_prefixes: Box<[String]> = config
            .get_exclude_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let redact_headers_lower: Vec<String> = config
            .get_redact_headers()
            .iter()
            .map(|h: &String| h.trim().to_ascii_lowercase())
            .filter(|h: &String| !h.is_empty())
            .collect();
        let capture_headers: Box<[(String, bool)]> = config
            .get_capture_headers()
            .iter()
            .map(|h: &String| h.trim().to_ascii_lowercase())
            .filter(|h: &String| !h.is_empty())
            .map(|h: String| {
                let redacted: bool = redact_headers_lower
                    .iter()
                    .any(|r: &String| r.as_str() == h.as_str());
                (h, redacted)
            })
            .collect::<Vec<(String, bool)>>()
            .into_boxed_slice();
        let request_id_header_lower: String =
            config.get_request_id_header().trim().to_ascii_lowercase();
        let mutations_only: bool = config.get_mutations_only();
        let epoch_instant: Instant = Instant::now();
        let epoch_unix_ms: u64 = current_unix_ms();
        let (include_first_mask, has_root_include, include_min_len): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&include_prefixes);
        let (exclude_first_mask, has_root_exclude, exclude_min_len): ([u64; 4], bool, usize) =
            build_prefix_filter_meta(&exclude_prefixes);
        let has_prefix_filters: bool = !include_prefixes.is_empty() || !exclude_prefixes.is_empty();
        let mut capture_len_mask: u64 = 0;
        for (name, _) in capture_headers.iter() {
            if name.len() < 64 {
                capture_len_mask |= 1u64 << name.len();
            }
        }
        Self {
            mutations_only,
            has_prefix_filters,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            has_sha2_hw: has_aarch64_sha2(),
            capture_len_mask,
            include_prefixes,
            include_first_mask,
            has_root_include,
            include_min_len,
            exclude_prefixes,
            exclude_first_mask,
            has_root_exclude,
            exclude_min_len,
            capture_headers,
            request_id_header_lower,
            epoch_instant,
            epoch_unix_ms,
            chain: AlignedChainState {
                inner: Mutex::new(AuditChainHead {
                    seq: 1,
                    last_hash: AUDIT_GENESIS_BYTES,
                }),
            },
            sink,
            memory_sink,
        }
    }

    /// Initializes `slot` once with an in-memory [`AuditPlugin`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `AuditConfig` - Audit configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_in(slot: &OnceLock<Self>, config: AuditConfig) -> &Self {
        slot.get_or_init(|| Self::new(config))
    }

    /// Initializes `slot` once with a custom-sink [`AuditPlugin`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `AuditConfig` - Audit configuration.
    /// - `Arc<dyn AuditSink>` - Custom audit sink.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_with_sink_in(
        slot: &OnceLock<Self>,
        config: AuditConfig,
        sink: Arc<dyn AuditSink>,
    ) -> &Self {
        slot.get_or_init(|| Self::with_sink(config, sink))
    }

    /// Initializes the global [`AuditPlugin`] singleton with an in-memory ring-buffer sink.
    ///
    /// # Arguments
    ///
    /// - `AuditConfig` - Audit configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: AuditConfig) -> &'static Self {
        Self::init_in(&AUDIT_PLUGIN, config)
    }

    /// Initializes the global [`AuditPlugin`] singleton with a custom [`AuditSink`].
    ///
    /// # Arguments
    ///
    /// - `AuditConfig` - Audit configuration.
    /// - `Arc<dyn AuditSink>` - Custom audit sink.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init_with_sink(config: AuditConfig, sink: Arc<dyn AuditSink>) -> &'static Self {
        Self::init_with_sink_in(&AUDIT_PLUGIN, config, sink)
    }

    /// Returns the initialized global [`AuditPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        AUDIT_PLUGIN.get()
    }

    /// Returns the built-in [`InMemoryAuditSink`] when initialized via [`AuditPlugin::new`] or [`AuditPlugin::init`].
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<InMemoryAuditSink>>` - Reference to the in-memory sink.
    pub fn memory_sink(&self) -> Option<&Arc<InMemoryAuditSink>> {
        let Self { memory_sink, .. } = self;
        memory_sink.as_ref()
    }

    /// Reports whether `request` matches the audit filter policy.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when this request should be audited.
    #[inline(always)]
    pub fn should_audit(&self, request: &Request) -> bool {
        let Self {
            mutations_only,
            has_prefix_filters,
            include_prefixes,
            include_first_mask,
            has_root_include,
            include_min_len,
            exclude_prefixes,
            exclude_first_mask,
            has_root_exclude,
            exclude_min_len,
            ..
        } = self;
        if *mutations_only && !is_mutating_method(request.get_method()) {
            return false;
        }
        if !*has_prefix_filters {
            return true;
        }
        let path: &str = request.get_path();
        let pb: &[u8] = path.as_bytes();
        if pb.len() >= *exclude_min_len
            && (*has_root_exclude || mask256_contains(exclude_first_mask, pb[1]))
            && exclude_prefixes
                .iter()
                .any(|p: &String| path_matches_prefix(path, p))
        {
            return false;
        }
        if !include_prefixes.is_empty() {
            if pb.len() < *include_min_len
                || (!*has_root_include && !mask256_contains(include_first_mask, pb[1]))
            {
                return false;
            }
            if !include_prefixes
                .iter()
                .any(|p: &String| path_matches_prefix(path, p))
            {
                return false;
            }
        }
        true
    }

    /// Builds and hash-chains an [`AuditRecord`] for `ctx` without cloning on dispatch.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Completed request/response context.
    ///
    /// # Returns
    ///
    /// - `AuditRecord` - Finalized hash-chained audit record.
    #[inline]
    fn build_record_for_context(&self, ctx: &Context) -> AuditRecord {
        let Self {
            capture_headers,
            capture_len_mask,
            request_id_header_lower,
            epoch_instant,
            epoch_unix_ms,
            chain,
            #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
            has_sha2_hw,
            ..
        } = self;
        #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
        let use_sha2_hw: bool = *has_sha2_hw;
        #[cfg(not(all(target_arch = "aarch64", target_endian = "little")))]
        let use_sha2_hw: bool = false;
        let request: &Request = ctx.get_request();
        let now: Instant = Instant::now();
        let since_epoch: Duration = now.saturating_duration_since(*epoch_instant);
        let timestamp_ms: u64 = epoch_unix_ms
            .wrapping_add(since_epoch.as_secs().wrapping_mul(MILLIS_PER_SECOND))
            .wrapping_add(u64::from(since_epoch.subsec_millis()));
        let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
        let attrs_len: usize = attrs.len();
        let mut latency_us: u64 = 0;
        let mut actor_ref: &str = ANONYMOUS_ACTOR;
        let mut action_ref: &str = EMPTY_STR;
        if attrs_len > 0 {
            if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
                for (k, v) in attrs.iter() {
                    if k == ATTR_AUDIT_START_MAP_KEY {
                        if let Some(started) = v.downcast_ref::<Instant>() {
                            let elapsed: Duration = now.saturating_duration_since(*started);
                            latency_us = elapsed
                                .as_secs()
                                .wrapping_mul(MICROS_PER_SECOND)
                                .wrapping_add(u64::from(elapsed.subsec_micros()));
                        }
                    } else if k == ATTR_AUDIT_ACTOR_MAP_KEY {
                        if let Some(actor) = v.downcast_ref::<String>() {
                            actor_ref = actor.as_str();
                        }
                    } else if k == ATTR_AUDIT_ACTION_MAP_KEY
                        && let Some(action) = v.downcast_ref::<String>()
                    {
                        action_ref = action.as_str();
                    }
                }
            } else {
                let mut found_start: bool = false;
                if let Some(started) = attrs
                    .get(ATTR_AUDIT_START_MAP_KEY)
                    .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<Instant>())
                {
                    found_start = true;
                    let elapsed: Duration = now.saturating_duration_since(*started);
                    latency_us = elapsed
                        .as_secs()
                        .wrapping_mul(MICROS_PER_SECOND)
                        .wrapping_add(u64::from(elapsed.subsec_micros()));
                }
                if !(attrs_len == 1 && found_start) {
                    if let Some(actor) = attrs
                        .get(ATTR_AUDIT_ACTOR_MAP_KEY)
                        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
                    {
                        actor_ref = actor.as_str();
                    }
                    if let Some(action) = attrs
                        .get(ATTR_AUDIT_ACTION_MAP_KEY)
                        .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<String>())
                    {
                        action_ref = action.as_str();
                    }
                }
            }
        }
        let req_headers: &RequestHeaders = request.get_headers();
        let req_headers_empty: bool = req_headers.is_empty();
        let (request_id_ref, headers): (&str, Vec<(String, String)>) = if req_headers_empty {
            (EMPTY_STR, Vec::new())
        } else if req_headers.capacity() <= SMALL_MAP_CAP_LIMIT && capture_headers.len() <= 8 {
            let mut found_req_id: &str = EMPTY_STR;
            let req_id_len: usize = request_id_header_lower.len();
            let mut matched_vals: [Option<&str>; 8] = [None; 8];
            let mut matched_count: usize = 0;
            let cap_mask: u64 = *capture_len_mask;
            for (k, vals) in req_headers.iter() {
                let klen: usize = k.len();
                if req_id_len > 0
                    && klen == req_id_len
                    && k.as_str() == request_id_header_lower.as_str()
                    && let Some(v) = vals.back()
                {
                    found_req_id = v.as_str();
                }
                if !capture_headers.is_empty() && (klen >= 64 || ((cap_mask >> klen) & 1) != 0) {
                    for (idx, (name, _)) in capture_headers.iter().enumerate() {
                        if name.len() == klen && name.as_str() == k.as_str() {
                            if let Some(val) = vals.back() {
                                matched_vals[idx] = Some(val.as_str());
                                matched_count += 1;
                            }
                            break;
                        }
                    }
                }
            }
            let captured: Vec<(String, String)> = if matched_count == 0 {
                Vec::new()
            } else {
                let mut list: Vec<(String, String)> = Vec::with_capacity(matched_count);
                for (idx, (name, is_redacted)) in capture_headers.iter().enumerate() {
                    if let Some(val) = matched_vals[idx] {
                        let out_val: String = if *is_redacted {
                            REDACTED_VALUE.to_owned()
                        } else {
                            val.to_owned()
                        };
                        list.push((name.clone(), out_val));
                    }
                }
                list
            };
            (found_req_id, captured)
        } else {
            let found_req_id: &str = if request_id_header_lower.is_empty() {
                EMPTY_STR
            } else {
                req_headers
                    .get(request_id_header_lower.as_str())
                    .and_then(|vals: &VecDeque<String>| vals.back())
                    .map(String::as_str)
                    .unwrap_or_default()
            };
            let captured: Vec<(String, String)> = if capture_headers.is_empty() {
                Vec::new()
            } else {
                let mut list: Vec<(String, String)> = Vec::with_capacity(capture_headers.len());
                for (name, is_redacted) in capture_headers.iter() {
                    if let Some(vals) = req_headers.get(name.as_str())
                        && let Some(val) = vals.back()
                    {
                        let out_val: String = if *is_redacted {
                            REDACTED_VALUE.to_owned()
                        } else {
                            val.clone()
                        };
                        list.push((name.clone(), out_val));
                    }
                }
                list
            };
            (found_req_id, captured)
        };
        let method_ref: &str = method_as_str(request.get_method());
        let path_ref: &str = request.get_path();
        let status_code: usize = ctx.get_response().get_status_code();
        let mut status_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
        let status_bytes: &[u8] = format_u64_uninit(status_code as u64, &mut status_buf);
        let suffix_len: usize = 6
            + method_ref.len()
            + path_ref.len()
            + status_bytes.len()
            + actor_ref.len()
            + action_ref.len()
            + request_id_ref.len();
        let mut suffix_stack: MaybeUninit<[u8; AUDIT_SUFFIX_STACK_CAP]> = MaybeUninit::uninit();
        let suffix_heap: Vec<u8>;
        let suffix_slice: &[u8] = if suffix_len <= AUDIT_SUFFIX_STACK_CAP {
            unsafe {
                let dst: *mut u8 = suffix_stack.as_mut_ptr().cast::<u8>();
                let mut off: usize = 0;
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(method_ref.as_ptr(), method_ref.len());
                off += method_ref.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(path_ref.as_ptr(), path_ref.len());
                off += path_ref.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(status_bytes.as_ptr(), status_bytes.len());
                off += status_bytes.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(actor_ref.as_ptr(), actor_ref.len());
                off += actor_ref.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(action_ref.as_ptr(), action_ref.len());
                off += action_ref.len();
                dst.add(off).write(AUDIT_FIELD_SEP);
                off += 1;
                dst.add(off)
                    .copy_from_nonoverlapping(request_id_ref.as_ptr(), request_id_ref.len());
                from_raw_parts(dst.cast_const(), suffix_len)
            }
        } else {
            suffix_heap = build_audit_suffix_heap(
                suffix_len,
                (method_ref, path_ref, status_bytes),
                (actor_ref, action_ref, request_id_ref),
            );
            suffix_heap.as_slice()
        };
        let mut ts_buf: [MaybeUninit<u8>; U64_STACK_BUF_LEN] =
            [const { MaybeUninit::uninit() }; U64_STACK_BUF_LEN];
        let ts_bytes: &[u8] = format_u64_uninit(timestamp_ms, &mut ts_buf);
        let (sequence, prev_bytes, digest_bytes): (u64, [u8; 64], [u8; 64]) = if let Ok(mut head) =
            chain.inner.lock()
        {
            let seq_val: u64 = head.seq;
            head.seq = seq_val.wrapping_add(1);
            let prev: [u8; 64] = head.last_hash;
            let digest: [u8; 64] = compute_record_hash_with_suffix_hw(
                seq_val,
                ts_bytes,
                &prev,
                suffix_slice,
                use_sha2_hw,
            );
            head.last_hash = digest;
            (seq_val, prev, digest)
        } else {
            let prev: [u8; 64] = AUDIT_GENESIS_BYTES;
            let digest: [u8; 64] =
                compute_record_hash_with_suffix_hw(1, ts_bytes, &prev, suffix_slice, use_sha2_hw);
            (1, prev, digest)
        };
        let prev_hash: String = unsafe { String::from_utf8_unchecked(prev_bytes.to_vec()) };
        let entry_hash: String = unsafe { String::from_utf8_unchecked(digest_bytes.to_vec()) };
        AuditRecord {
            sequence,
            timestamp_ms,
            method: method_ref.to_owned(),
            path: path_ref.to_owned(),
            status_code,
            latency_us,
            actor: actor_ref.to_owned(),
            action: action_ref.to_owned(),
            request_id: request_id_ref.to_owned(),
            headers,
            prev_hash,
            entry_hash,
        }
    }

    /// Builds, hash-chains, and dispatches an [`AuditRecord`] for `ctx` to the configured sink.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Completed request/response context.
    ///
    /// # Returns
    ///
    /// - `AuditRecord` - The finalized hash-chained audit record.
    pub fn record_context(&self, ctx: &Context) -> AuditRecord {
        let Self { sink, .. } = self;
        let record: AuditRecord = self.build_record_for_context(ctx);
        sink.record(record.clone());
        record
    }

    /// Stores the audit start timestamp in `ctx`, reusing any unique existing `Arc` slot and bypassing SipHash on small maps.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `Instant` - Request start timestamp.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn put_audit_start(ctx: &mut Context, started: Instant) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if !attrs.is_empty() {
            let slot_opt: Option<&mut ArcAnySendSync> = if attrs.capacity() <= SMALL_MAP_CAP_LIMIT {
                let mut found: Option<&mut ArcAnySendSync> = None;
                for (k, v) in attrs.iter_mut() {
                    if k == ATTR_AUDIT_START_MAP_KEY {
                        found = Some(v);
                        break;
                    }
                }
                found
            } else {
                attrs.get_mut(ATTR_AUDIT_START_MAP_KEY)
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
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_AUDIT_START_MAP_KEY.to_owned(), Arc::new(started));
    }

    /// Builds, hash-chains, and moves an [`AuditRecord`] directly to the sink without cloning.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Completed request/response context.
    #[inline]
    pub(crate) fn record_context_hook(&self, ctx: &Context) {
        let Self { sink, .. } = self;
        let record: AuditRecord = self.build_record_for_context(ctx);
        sink.record(record);
    }
}

/// Implements [`ServerHook`] for [`AuditRequestHook`].
impl ServerHook for AuditRequestHook {
    /// Constructs a per-request [`AuditRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously stamps the entry timestamp when the request qualifies for auditing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = AuditPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.should_audit(ctx.get_request()) {
            AuditPlugin::put_audit_start(ctx, Instant::now());
        }
        Some(Status::Continue)
    }

    /// Stamps the entry timestamp when the request qualifies for auditing.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`AuditResponseHook`].
impl ServerHook for AuditResponseHook {
    /// Constructs a per-response [`AuditResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously emits a finalized hash-chained [`AuditRecord`] for audited requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = AuditPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.should_audit(ctx.get_request()) {
            plugin.record_context_hook(ctx);
        }
        Some(Status::Continue)
    }

    /// Emits a finalized hash-chained [`AuditRecord`] for audited requests.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
