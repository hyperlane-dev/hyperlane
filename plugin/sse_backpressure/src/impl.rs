use super::*;

/// Formats [`SseBackpressureError`] into human-readable diagnostics.
impl Display for SseBackpressureError {
    /// Writes a descriptive error message to `formatter`.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidGlobalCap => write!(formatter, "{ERR_INVALID_GLOBAL_CAP}"),
            Self::InvalidPerKeyCap => write!(formatter, "{ERR_INVALID_PER_KEY_CAP}"),
            Self::InvalidQueueCapacity => write!(formatter, "{ERR_INVALID_QUEUE_CAP}"),
            Self::InvalidWatermarks => write!(formatter, "{ERR_INVALID_WATERMARKS}"),
            Self::InvalidPathRule(val) => write!(formatter, "{ERR_INVALID_PATH_RULE}{val}"),
            Self::InvalidProxyCidr(val) => write!(formatter, "{ERR_INVALID_PROXY_CIDR}{val}"),
            Self::InvalidHeaderName(val) => write!(formatter, "{ERR_INVALID_HEADER_NAME}{val}"),
            Self::InvalidHeaderValue(val) => write!(formatter, "{ERR_INVALID_HEADER_VALUE}{val}"),
            Self::AlreadyInitialized => write!(formatter, "{ERR_ALREADY_INITIALIZED}"),
        }
    }
}

/// Marks [`SseBackpressureError`] as a standard error type.
impl Error for SseBackpressureError {}

/// Canonical header string labels for [`BackpressurePolicy`].
impl BackpressurePolicy {
    /// Returns the lowercase ASCII header label for this backpressure policy.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Policy label emitted in `X-SSE-Backpressure-Policy`.
    #[inline(always)]
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DropOldest => POLICY_LABEL_DROP_OLDEST,
            Self::DropNewest => POLICY_LABEL_DROP_NEWEST,
            Self::CoalesceLatest => POLICY_LABEL_COALESCE_LATEST,
            Self::DisconnectSlow => POLICY_LABEL_DISCONNECT_SLOW,
        }
    }
}

/// Provides default real-time feed SSE backpressure configuration.
impl Default for SseBackpressureConfig {
    /// Returns the default [`SseBackpressureConfig`] (`ClientIp`, `DropOldest`, 16/key, 10k global, 256 queue).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            partition_key: SsePartitionKey::ClientIp,
            tenant_header: DEFAULT_TENANT_HEADER.to_owned(),
            trusted_proxy_cidrs: Vec::new(),
            max_global_streams: DEFAULT_MAX_GLOBAL_STREAMS,
            max_streams_per_key: DEFAULT_MAX_STREAMS_PER_KEY,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            high_watermark_pct: DEFAULT_HIGH_WATERMARK_PCT,
            low_watermark_pct: DEFAULT_LOW_WATERMARK_PCT,
            backpressure_policy: BackpressurePolicy::DropOldest,
            max_consecutive_drops: 0,
            require_accept_event_stream: true,
            include_paths: Vec::new(),
            exclude_paths: Vec::new(),
            max_last_event_id_bytes: DEFAULT_MAX_LAST_EVENT_ID_BYTES,
            max_replay_window: DEFAULT_MAX_REPLAY_WINDOW,
            strict_last_event_id: true,
            heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
            heartbeat_comment: DEFAULT_HEARTBEAT_COMMENT.to_owned(),
            retry_directive_ms: DEFAULT_RETRY_DIRECTIVE_MS,
            stamp_anti_buffering_headers: true,
            emit_diagnostic_headers: true,
            monitor_only: false,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            per_key_reject_body: DEFAULT_PER_KEY_REJECT_BODY.to_owned(),
            global_reject_body: DEFAULT_GLOBAL_REJECT_BODY.to_owned(),
            invalid_resume_body: DEFAULT_INVALID_RESUME_BODY.to_owned(),
        }
    }
}

/// Five enterprise preset constructors for [`SseBackpressureConfig`].
impl SseBackpressureConfig {
    /// Builds an [`SseBackpressureConfig`] from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `SseBackpressurePreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`SseBackpressureConfig`].
    #[must_use]
    pub fn from_preset(preset: SseBackpressurePreset) -> Self {
        match preset {
            SseBackpressurePreset::RealtimeFeed => Self::realtime_feed(),
            SseBackpressurePreset::AiTokenStream => Self::ai_token_stream(),
            SseBackpressurePreset::MultiTenantSse => Self::multi_tenant_sse(),
            SseBackpressurePreset::HighFanoutEdge => Self::high_fanout_edge(),
            SseBackpressurePreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset for general real-time feeds (`ClientIp`, `DropOldest`, 16/client, 10k global).
    ///
    /// # Returns
    ///
    /// - `Self` - Real-time feed configuration.
    #[must_use]
    pub fn realtime_feed() -> Self {
        Self::default()
    }

    /// Enterprise preset for LLM / AI token streaming (`ClientAndTopic`, `DisconnectSlow`, 4/client, 512 queue).
    ///
    /// # Returns
    ///
    /// - `Self` - AI token streaming configuration.
    #[must_use]
    pub fn ai_token_stream() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_partition_key(SsePartitionKey::ClientAndTopic)
            .set_max_global_streams(PRESET_AI_MAX_GLOBAL_STREAMS)
            .set_max_streams_per_key(PRESET_AI_MAX_STREAMS_PER_KEY)
            .set_queue_capacity(PRESET_AI_QUEUE_CAPACITY)
            .set_backpressure_policy(BackpressurePolicy::DisconnectSlow)
            .set_heartbeat_interval_ms(PRESET_AI_HEARTBEAT_MS)
            .set_retry_directive_ms(PRESET_AI_RETRY_MS);
        config
    }

    /// Enterprise preset for multi-tenant SaaS SSE (`TenantAndTopic`, `DropOldest`, 64/tenant, 20k global).
    ///
    /// # Returns
    ///
    /// - `Self` - Multi-tenant SSE configuration.
    #[must_use]
    pub fn multi_tenant_sse() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_partition_key(SsePartitionKey::TenantAndTopic)
            .set_max_global_streams(PRESET_TENANT_MAX_GLOBAL_STREAMS)
            .set_max_streams_per_key(PRESET_TENANT_MAX_STREAMS_PER_KEY)
            .set_backpressure_policy(BackpressurePolicy::DropOldest);
        config
    }

    /// Enterprise preset for high-fanout edge telemetry (`ClientIp`, `CoalesceLatest`, 32/client, 100k global).
    ///
    /// # Returns
    ///
    /// - `Self` - High-fanout edge configuration.
    #[must_use]
    pub fn high_fanout_edge() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_partition_key(SsePartitionKey::ClientIp)
            .set_max_global_streams(PRESET_FANOUT_MAX_GLOBAL_STREAMS)
            .set_max_streams_per_key(PRESET_FANOUT_MAX_STREAMS_PER_KEY)
            .set_queue_capacity(PRESET_FANOUT_QUEUE_CAPACITY)
            .set_backpressure_policy(BackpressurePolicy::CoalesceLatest)
            .set_heartbeat_interval_ms(PRESET_FANOUT_HEARTBEAT_MS)
            .set_retry_directive_ms(PRESET_FANOUT_RETRY_MS);
        config
    }

    /// Enterprise preset running in non-blocking `monitor_only` dry-run audit mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config.set_monitor_only(true);
        config
    }
}

/// Constructors for [`SseQueuedEvent`].
impl SseQueuedEvent {
    /// Creates a queued SSE event payload with no coalescing key.
    ///
    /// # Arguments
    ///
    /// - `Vec<u8>` - Encoded SSE event bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Queued event.
    #[must_use]
    pub fn new(payload: Vec<u8>) -> Self {
        Self {
            coalesce_key: None,
            payload,
        }
    }

    /// Creates a queued SSE event payload tagged with `coalesce_key` for [`BackpressurePolicy::CoalesceLatest`].
    ///
    /// # Arguments
    ///
    /// - `S` - Coalescing key string.
    /// - `Vec<u8>` - Encoded SSE event bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Queued event with coalescing key.
    #[must_use]
    pub fn with_coalesce_key<S>(coalesce_key: S, payload: Vec<u8>) -> Self
    where
        S: Into<String>,
    {
        Self {
            coalesce_key: Some(coalesce_key.into()),
            payload,
        }
    }
}

/// Bounded ring-buffer backpressure queue with watermark hysteresis and slow-consumer protection.
impl SseBackpressureQueue {
    /// Constructs a standalone [`SseBackpressureQueue`] with explicit capacity, watermarks, and overflow policy.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum event capacity (`>= 1`).
    /// - `u8` - High watermark percentage (`1..=100`).
    /// - `u8` - Low watermark recovery percentage (`< high_watermark_pct`).
    /// - `BackpressurePolicy` - Overflow policy enforced at capacity.
    /// - `usize` - Maximum consecutive drops before flagging disconnect (`0` disables drop-streak disconnect).
    ///
    /// # Returns
    ///
    /// - `Result<Self, SseBackpressureError>` - Ready bounded queue or validation error.
    pub fn new(
        capacity: usize,
        high_watermark_pct: u8,
        low_watermark_pct: u8,
        policy: BackpressurePolicy,
        max_consecutive_drops: usize,
    ) -> Result<Self, SseBackpressureError> {
        if capacity == 0 {
            return Err(SseBackpressureError::InvalidQueueCapacity);
        }
        if high_watermark_pct == 0
            || high_watermark_pct > 100
            || low_watermark_pct >= high_watermark_pct
        {
            return Err(SseBackpressureError::InvalidWatermarks);
        }
        let high_watermark_count: usize = ((capacity * usize::from(high_watermark_pct))
            .div_ceil(100))
        .max(1)
        .min(capacity);
        let low_watermark_count: usize =
            ((capacity * usize::from(low_watermark_pct)) / 100).min(high_watermark_count - 1);
        Ok(Self {
            ring: VecDeque::with_capacity(capacity.min(1024)),
            capacity,
            high_watermark_count,
            low_watermark_count,
            policy,
            max_consecutive_drops,
            watermark_state: WatermarkState::Normal,
            consecutive_drops: 0,
            total_dropped: 0,
            disconnected: false,
            engine: None,
        })
    }

    /// Updates watermark hysteresis state after enqueueing an event.
    #[inline]
    fn update_watermark_on_push(&mut self) {
        let Self {
            ring,
            high_watermark_count,
            watermark_state,
            engine,
            ..
        } = self;
        if *watermark_state == WatermarkState::Normal && ring.len() >= *high_watermark_count {
            *watermark_state = WatermarkState::High;
            if let Some(eng) = engine.as_ref() {
                let _: u64 = eng
                    .telemetry_stripe()
                    .high_watermark_events
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Enqueues an [`SseQueuedEvent`] applying watermark hysteresis and the configured [`BackpressurePolicy`].
    ///
    /// # Arguments
    ///
    /// - `SseQueuedEvent` - Event to enqueue.
    ///
    /// # Returns
    ///
    /// - `EnqueueOutcome` - Admission, drop, coalesce, or slow-disconnect outcome.
    pub fn enqueue(&mut self, event: SseQueuedEvent) -> EnqueueOutcome {
        let Self {
            ring,
            capacity,
            policy,
            max_consecutive_drops,
            consecutive_drops,
            total_dropped,
            disconnected,
            engine,
            ..
        } = self;
        if *disconnected {
            return EnqueueOutcome::DisconnectSlow;
        }
        if ring.len() < *capacity {
            ring.push_back(event);
            *consecutive_drops = 0;
            if let Some(eng) = engine.as_ref() {
                let _: u64 = eng
                    .telemetry_stripe()
                    .events_enqueued
                    .fetch_add(1, Ordering::Relaxed);
            }
            self.update_watermark_on_push();
            return EnqueueOutcome::Enqueued;
        }
        match *policy {
            BackpressurePolicy::DisconnectSlow => {
                *disconnected = true;
                *total_dropped += 1;
                if let Some(eng) = engine.as_ref() {
                    let _: u64 = eng
                        .telemetry_stripe()
                        .slow_consumers_disconnected
                        .fetch_add(1, Ordering::Relaxed);
                }
                EnqueueOutcome::DisconnectSlow
            }
            BackpressurePolicy::DropOldest => {
                let _: Option<SseQueuedEvent> = ring.pop_front();
                ring.push_back(event);
                *total_dropped += 1;
                *consecutive_drops += 1;
                if let Some(eng) = engine.as_ref() {
                    let stripe: &SseBackpressureTelemetryStripe = eng.telemetry_stripe();
                    let _: u64 = stripe.events_dropped_oldest.fetch_add(1, Ordering::Relaxed);
                    let _: u64 = stripe.events_enqueued.fetch_add(1, Ordering::Relaxed);
                }
                if *max_consecutive_drops > 0 && *consecutive_drops >= *max_consecutive_drops {
                    *disconnected = true;
                    if let Some(eng) = engine.as_ref() {
                        let _: u64 = eng
                            .telemetry_stripe()
                            .slow_consumers_disconnected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return EnqueueOutcome::DisconnectSlow;
                }
                self.update_watermark_on_push();
                EnqueueOutcome::DroppedOldest
            }
            BackpressurePolicy::DropNewest => {
                *total_dropped += 1;
                *consecutive_drops += 1;
                if let Some(eng) = engine.as_ref() {
                    let _: u64 = eng
                        .telemetry_stripe()
                        .events_dropped_newest
                        .fetch_add(1, Ordering::Relaxed);
                }
                if *max_consecutive_drops > 0 && *consecutive_drops >= *max_consecutive_drops {
                    *disconnected = true;
                    if let Some(eng) = engine.as_ref() {
                        let _: u64 = eng
                            .telemetry_stripe()
                            .slow_consumers_disconnected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return EnqueueOutcome::DisconnectSlow;
                }
                EnqueueOutcome::DroppedNewest
            }
            BackpressurePolicy::CoalesceLatest => {
                let mut coalesced: bool = false;
                if let Some(target_key) = event.coalesce_key.as_deref() {
                    for slot in ring.iter_mut().rev() {
                        if slot.coalesce_key.as_deref() == Some(target_key) {
                            slot.payload = event.payload.clone();
                            coalesced = true;
                            break;
                        }
                    }
                }
                if !coalesced {
                    let last_idx: usize = ring.len() - 1;
                    ring[last_idx] = event;
                }
                *total_dropped += 1;
                *consecutive_drops += 1;
                if let Some(eng) = engine.as_ref() {
                    let _: u64 = eng
                        .telemetry_stripe()
                        .events_coalesced
                        .fetch_add(1, Ordering::Relaxed);
                }
                if *max_consecutive_drops > 0 && *consecutive_drops >= *max_consecutive_drops {
                    *disconnected = true;
                    if let Some(eng) = engine.as_ref() {
                        let _: u64 = eng
                            .telemetry_stripe()
                            .slow_consumers_disconnected
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    return EnqueueOutcome::DisconnectSlow;
                }
                EnqueueOutcome::CoalescedLatest
            }
        }
    }

    /// Dequeues the oldest [`SseQueuedEvent`] and updates low-watermark hysteresis recovery.
    ///
    /// # Returns
    ///
    /// - `Option<SseQueuedEvent>` - Next queued event, or `None` when empty.
    #[inline]
    pub fn dequeue(&mut self) -> Option<SseQueuedEvent> {
        let Self {
            ring,
            low_watermark_count,
            watermark_state,
            consecutive_drops,
            ..
        } = self;
        let item: Option<SseQueuedEvent> = ring.pop_front();
        if item.is_some() {
            *consecutive_drops = 0;
            if *watermark_state == WatermarkState::High && ring.len() <= *low_watermark_count {
                *watermark_state = WatermarkState::Normal;
            }
        }
        item
    }

    /// Returns the number of queued events currently buffered.
    ///
    /// # Returns
    ///
    /// - `usize` - Current queue depth.
    #[inline(always)]
    #[must_use]
    pub fn len(&self) -> usize {
        let Self { ring, .. } = self;
        ring.len()
    }

    /// Reports whether the queue holds zero events.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let Self { ring, .. } = self;
        ring.is_empty()
    }

    /// Returns the maximum configured capacity of this queue.
    ///
    /// # Returns
    ///
    /// - `usize` - Queue capacity.
    #[inline(always)]
    #[must_use]
    pub fn capacity(&self) -> usize {
        let Self { capacity, .. } = self;
        *capacity
    }

    /// Returns the active [`WatermarkState`] (`Normal` or `High`).
    ///
    /// # Returns
    ///
    /// - `WatermarkState` - Current watermark state.
    #[inline(always)]
    #[must_use]
    pub fn watermark_state(&self) -> WatermarkState {
        let Self {
            watermark_state, ..
        } = self;
        *watermark_state
    }

    /// Reports whether this consumer has been flagged for slow disconnect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when disconnected.
    #[inline(always)]
    #[must_use]
    pub fn is_disconnected(&self) -> bool {
        let Self { disconnected, .. } = self;
        *disconnected
    }

    /// Returns cumulative dropped or coalesced event count on this queue.
    ///
    /// # Returns
    ///
    /// - `u64` - Total dropped/coalesced events.
    #[inline(always)]
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        let Self { total_dropped, .. } = self;
        *total_dropped
    }
}

/// Inherent bit operations for [`PrefixMask256`].
impl PrefixMask256 {
    /// Sets the bit for `byte` in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Prefilter byte index.
    #[inline(always)]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        bits[(byte >> 6) as usize] |= 1u64 << (byte & 63);
    }

    /// Tests whether `byte` is set in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Candidate prefilter byte index.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when set.
    #[inline(always)]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        (bits[(byte >> 6) as usize] & (1u64 << (byte & 63))) != 0
    }
}

/// Compilation and matching for [`CompiledPathScope`].
impl CompiledPathScope {
    /// Compiles raw exact and trailing-`*` segment-bounded prefix rules with 256-bit prefilter masks.
    ///
    /// # Arguments
    ///
    /// - `&[String]` - Raw path rules.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SseBackpressureError>` - Compiled path scope or validation error.
    pub(crate) fn compile(rules: &[String]) -> Result<Self, SseBackpressureError> {
        let mut exact_vec: Vec<String> = Vec::new();
        let mut prefix_vec: Vec<String> = Vec::new();
        let mut has_root_exact: bool = false;
        let mut has_root_prefix: bool = false;
        for raw in rules {
            let (norm, is_prefix): (String, bool) = parse_path_rule(raw)?;
            if is_prefix {
                if norm.as_str() == ROOT_SLASH {
                    has_root_prefix = true;
                } else {
                    prefix_vec.push(norm);
                }
            } else if norm.as_str() == ROOT_SLASH {
                has_root_exact = true;
            } else {
                exact_vec.push(norm);
            }
        }
        prefix_vec.sort_unstable_by_key(|p: &String| Reverse(p.len()));
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        for p in &exact_vec {
            let len: usize = p.len();
            if len < exact_min_len {
                exact_min_len = len;
            }
            if len > exact_max_len {
                exact_max_len = len;
            }
        }
        let mut exact_mask: PrefixMask256 = PrefixMask256::default();
        for p in &exact_vec {
            exact_mask.insert(path_mix_byte(p.as_bytes(), exact_min_len));
        }
        let mut prefix_min_len: usize = usize::MAX;
        for p in &prefix_vec {
            let len: usize = p.len();
            if len < prefix_min_len {
                prefix_min_len = len;
            }
        }
        let mut prefix_mask: PrefixMask256 = PrefixMask256::default();
        for p in &prefix_vec {
            prefix_mask.insert(path_mix_byte(p.as_bytes(), prefix_min_len));
        }
        let has_exact_rules: bool = has_root_exact || !exact_vec.is_empty();
        let has_prefix_rules: bool = has_root_prefix || !prefix_vec.is_empty();
        let has_rules: bool = has_exact_rules || has_prefix_rules;
        let (exact_small, exact_set): (Box<[Box<str>]>, Option<HashSet<String>>) =
            if exact_vec.len() <= EXACT_PATH_LINEAR_LIMIT {
                let small: Vec<Box<str>> =
                    exact_vec.into_iter().map(String::into_boxed_str).collect();
                (small.into_boxed_slice(), None)
            } else {
                let set: HashSet<String> = exact_vec.into_iter().collect();
                (Box::from([]), Some(set))
            };
        let prefixes: Box<[Box<str>]> = prefix_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        Ok(Self {
            has_rules,
            exact_small,
            exact_set,
            exact_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefixes,
            prefix_mask,
            prefix_min_len,
            has_root_prefix,
        })
    }

    /// Tests whether `path` matches any compiled exact or segment-bounded prefix rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    pub(crate) fn matches(&self, path: &str) -> bool {
        let Self {
            has_rules,
            exact_small,
            exact_set,
            exact_mask,
            exact_min_len,
            exact_max_len,
            has_root_exact,
            prefixes,
            prefix_mask,
            prefix_min_len,
            has_root_prefix,
        } = self;
        if !*has_rules {
            return false;
        }
        if *has_root_prefix {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_root_exact && path == ROOT_SLASH {
            return true;
        }
        if plen >= *exact_min_len
            && plen <= *exact_max_len
            && exact_mask.contains(path_mix_byte(pb, *exact_min_len))
        {
            if let Some(set) = exact_set.as_ref() {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in exact_small.iter() {
                    if exact.as_bytes() == pb {
                        return true;
                    }
                }
            }
        }
        if plen >= *prefix_min_len && prefix_mask.contains(path_mix_byte(pb, *prefix_min_len)) {
            for pfx in prefixes.iter() {
                if path_matches_non_root_prefix(pb, pfx.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }
}

/// Ensures dropped [`SseStreamPermit`] handles release their global and shard stream slots exactly once.
impl Drop for SseStreamPermitInner {
    /// Decrements global and per-key active SSE stream counts if not already released.
    fn drop(&mut self) {
        let Self {
            engine,
            key_hash,
            key_bytes,
            released,
        } = self;
        if !*released.get_mut() {
            *released.get_mut() = true;
            engine.release_stream_slot(*key_hash, key_bytes.as_slice());
        }
    }
}

/// Explicit release and status inspection for [`SseStreamPermit`].
impl SseStreamPermit {
    /// Explicitly releases this SSE stream slot immediately (idempotent).
    #[inline]
    pub fn release(&self) {
        let Self { inner } = self;
        if !inner.released.swap(true, Ordering::AcqRel) {
            inner
                .engine
                .release_stream_slot(inner.key_hash, inner.key_bytes.as_slice());
        }
    }

    /// Reports whether this SSE stream permit has already been released.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when released.
    #[inline(always)]
    #[must_use]
    pub fn is_released(&self) -> bool {
        let Self { inner } = self;
        inner.released.load(Ordering::Acquire)
    }
}

/// Internal 64-shard admission, release, and key-derivation helpers for [`SseBackpressureEngineInner`].
impl SseBackpressureEngineInner {
    /// Returns the calling thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&SseBackpressureTelemetryStripe` - Calling thread's stripe.
    #[inline(always)]
    pub(crate) fn telemetry_stripe(&self) -> &SseBackpressureTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Decrements both per-key shard count and `active_global_streams` for a released stream permit.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit `XxHash3_64` partition digest.
    /// - `&[u8]` - Exact partition key bytes.
    pub(crate) fn release_stream_slot(&self, key_hash: u64, key_bytes: &[u8]) {
        let Self {
            shards,
            active_global_streams,
            ..
        } = self;
        let shard_idx: usize = (key_hash as usize) & STREAM_SHARD_MASK;
        let mut guard: MutexGuard<'_, ShardCountMap> = shards[shard_idx]
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut remove_bucket: bool = false;
        if let Some(bucket) = guard.get_mut(&key_hash) {
            if let Some(pos) = bucket
                .iter()
                .position(|(k, _): &(Vec<u8>, usize)| k.as_slice() == key_bytes)
            {
                if bucket[pos].1 > 1 {
                    bucket[pos].1 -= 1;
                } else {
                    let _: (Vec<u8>, usize) = bucket.swap_remove(pos);
                }
            }
            remove_bucket = bucket.is_empty();
        }
        if remove_bucket {
            let _: Option<Vec<(Vec<u8>, usize)>> = guard.remove(&key_hash);
        }
        drop(guard);
        let _: usize = active_global_streams.fetch_sub(1, Ordering::AcqRel);
    }

    /// Resolves the partition key bytes for `request` into a stack buffer or owned fallback.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming Hyperlane request.
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `Option<&str>` - Pre-extracted tenant header value.
    /// - `&'a mut KeyStackBuf` - Stack scratch buffer avoiding allocation for typical keys.
    /// - `&'a mut Option<Vec<u8>>` - Heap fallback for long partition keys.
    ///
    /// # Returns
    ///
    /// - `&'a [u8]` - Resolved partition key byte slice.
    pub(crate) fn resolve_partition_key<'a>(
        &self,
        request: &Request,
        peer_ip: Option<IpAddr>,
        tenant_val: Option<&str>,
        stack_buf: &'a mut KeyStackBuf,
        heap_buf: &'a mut Option<Vec<u8>>,
    ) -> &'a [u8] {
        let Self {
            partition_key,
            trusted_proxies,
            ..
        } = self;
        let mut ip_buf: IpStackBuf = [const { MaybeUninit::uninit() }; IP_STACK_BUF_LEN];
        let path_bytes: &[u8] = request.get_path().as_bytes();
        let headers: &RequestHeaders = request.get_headers();
        let (part_a, part_b): (&[u8], Option<&[u8]>) = match *partition_key {
            SsePartitionKey::ClientIp => (
                resolve_ip_or_anon(headers, peer_ip, trusted_proxies, &mut ip_buf),
                None,
            ),
            SsePartitionKey::TenantHeader => {
                let primary: &[u8] = match tenant_val
                    .map(str::trim_ascii)
                    .filter(|s: &&str| !s.is_empty())
                {
                    Some(t) => t.as_bytes(),
                    None => resolve_ip_or_anon(headers, peer_ip, trusted_proxies, &mut ip_buf),
                };
                (primary, None)
            }
            SsePartitionKey::TopicPath => (path_bytes, None),
            SsePartitionKey::ClientAndTopic => (
                resolve_ip_or_anon(headers, peer_ip, trusted_proxies, &mut ip_buf),
                Some(path_bytes),
            ),
            SsePartitionKey::TenantAndTopic => {
                let primary: &[u8] = match tenant_val
                    .map(str::trim_ascii)
                    .filter(|s: &&str| !s.is_empty())
                {
                    Some(t) => t.as_bytes(),
                    None => resolve_ip_or_anon(headers, peer_ip, trusted_proxies, &mut ip_buf),
                };
                (primary, Some(path_bytes))
            }
        };
        let total_len: usize = match part_b {
            Some(b) => part_a.len() + 1 + b.len(),
            None => part_a.len(),
        };
        if total_len <= KEY_STACK_BUF_LEN {
            let dst: *mut u8 = stack_buf.as_mut_ptr().cast::<u8>();
            // SAFETY: `total_len <= KEY_STACK_BUF_LEN` guarantees in-bounds non-overlapping writes.
            unsafe {
                copy_nonoverlapping(part_a.as_ptr(), dst, part_a.len());
                if let Some(b) = part_b {
                    dst.add(part_a.len()).write(KEY_FIELD_SEP);
                    copy_nonoverlapping(b.as_ptr(), dst.add(part_a.len() + 1), b.len());
                }
                from_raw_parts(dst.cast_const(), total_len)
            }
        } else {
            let mut owned: Vec<u8> = Vec::with_capacity(total_len);
            owned.extend_from_slice(part_a);
            if let Some(b) = part_b {
                owned.push(KEY_FIELD_SEP);
                owned.extend_from_slice(b);
            }
            *heap_buf = Some(owned);
            heap_buf.as_deref().unwrap_or_default()
        }
    }

    /// Atomically attempts to admit one SSE stream within global and per-key caps across the 64-shard table.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Self>` - Shared engine handle.
    /// - `u64` - 64-bit `XxHash3_64` partition digest.
    /// - `&[u8]` - Exact partition key bytes.
    ///
    /// # Returns
    ///
    /// - `Result<(SseStreamPermit, usize, usize), PendingRejectionKind>` - `(permit, active_key, active_global)` or rejection reason.
    pub(crate) fn try_admit_stream(
        engine: &Arc<Self>,
        key_hash: u64,
        key_bytes: &[u8],
    ) -> Result<(SseStreamPermit, usize, usize), PendingRejectionKind> {
        let Self {
            max_global_streams,
            max_streams_per_key,
            active_global_streams,
            shards,
            ..
        } = engine.as_ref();
        let observed_global: usize = active_global_streams.load(Ordering::Relaxed);
        let Some(active_global) =
            try_increment_bounded_from(active_global_streams, *max_global_streams, observed_global)
        else {
            return Err(PendingRejectionKind::GlobalCap);
        };
        let shard_idx: usize = (key_hash as usize) & STREAM_SHARD_MASK;
        let mut guard: MutexGuard<'_, ShardCountMap> = shards[shard_idx]
            .counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let bucket: &mut Vec<(Vec<u8>, usize)> = guard.entry(key_hash).or_default();
        let active_key: usize = if let Some((_, count)) = bucket
            .iter_mut()
            .find(|(k, _): &&mut (Vec<u8>, usize)| k.as_slice() == key_bytes)
        {
            if *count >= *max_streams_per_key {
                drop(guard);
                let _: usize = active_global_streams.fetch_sub(1, Ordering::AcqRel);
                return Err(PendingRejectionKind::PerKeyCap);
            }
            *count += 1;
            *count
        } else {
            bucket.push((key_bytes.to_vec(), 1));
            1
        };
        drop(guard);
        let permit: SseStreamPermit = SseStreamPermit {
            inner: Arc::new(SseStreamPermitInner {
                engine: Arc::clone(engine),
                key_hash,
                key_bytes: key_bytes.to_vec(),
                released: AtomicBool::new(false),
            }),
        };
        Ok((permit, active_key, active_global))
    }
}

/// Compiles, evaluates, stamps responses, and reports telemetry for [`SseBackpressureEngine`].
impl SseBackpressureEngine {
    /// Compiles and validates an [`SseBackpressureConfig`] into a lock-free 64-shard [`SseBackpressureEngine`].
    ///
    /// # Arguments
    ///
    /// - `SseBackpressureConfig` - Declarative SSE backpressure configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SseBackpressureError>` - Compiled engine or validation error.
    pub fn new(config: SseBackpressureConfig) -> Result<Self, SseBackpressureError> {
        let max_global: usize = config.get_max_global_streams();
        if max_global == 0 {
            return Err(SseBackpressureError::InvalidGlobalCap);
        }
        let max_per_key: usize = config.get_max_streams_per_key();
        if max_per_key == 0 || max_per_key > max_global {
            return Err(SseBackpressureError::InvalidPerKeyCap);
        }
        let queue_capacity: usize = config.get_queue_capacity();
        if queue_capacity == 0 {
            return Err(SseBackpressureError::InvalidQueueCapacity);
        }
        let hi_pct: u8 = config.get_high_watermark_pct();
        let lo_pct: u8 = config.get_low_watermark_pct();
        if hi_pct == 0 || hi_pct > 100 {
            return Err(SseBackpressureError::InvalidWatermarks);
        }
        if lo_pct >= hi_pct {
            return Err(SseBackpressureError::InvalidWatermarks);
        }
        let tenant_header: String = normalize_header_name(config.get_tenant_header().as_str())?;
        validate_header_value(config.get_reject_content_type().as_str(), true)?;
        if config.get_heartbeat_interval_ms() > 0 {
            validate_header_value(config.get_heartbeat_comment().as_str(), false)?;
        }
        let trusted_proxies: CompiledProxyCidrs =
            compile_proxy_cidrs(config.get_trusted_proxy_cidrs())?;
        let include_scope: CompiledPathScope =
            CompiledPathScope::compile(config.get_include_paths())?;
        let exclude_scope: CompiledPathScope =
            CompiledPathScope::compile(config.get_exclude_paths())?;
        let high_watermark_count: usize = ((queue_capacity * usize::from(hi_pct)).div_ceil(100))
            .max(1)
            .min(queue_capacity);
        let low_watermark_count: usize =
            ((queue_capacity * usize::from(lo_pct)) / 100).min(high_watermark_count - 1);
        let mut retry_after_buf: DecimalStackBuf =
            [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let retry_after_header: Box<str> = Box::from(format_u64_stack(
            config.get_retry_after_secs(),
            &mut retry_after_buf,
        ));
        let reject_content_type: Box<str> = Box::from(config.get_reject_content_type().trim());
        let per_key_reject_body: Box<[u8]> = Box::from(config.get_per_key_reject_body().as_bytes());
        let global_reject_body: Box<[u8]> = Box::from(config.get_global_reject_body().as_bytes());
        let invalid_resume_body: Box<[u8]> = Box::from(config.get_invalid_resume_body().as_bytes());
        let frozen_429_h1_full: Box<[u8]> = build_frozen_reject_wire(
            STATUS_TOO_MANY_REQUESTS,
            reject_content_type.as_ref(),
            per_key_reject_body.as_ref(),
            Some(retry_after_header.as_ref()),
            false,
        );
        let frozen_429_h1_head: Box<[u8]> = build_frozen_reject_wire(
            STATUS_TOO_MANY_REQUESTS,
            reject_content_type.as_ref(),
            per_key_reject_body.as_ref(),
            Some(retry_after_header.as_ref()),
            true,
        );
        let frozen_503_h1_full: Box<[u8]> = build_frozen_reject_wire(
            STATUS_SERVICE_UNAVAILABLE,
            reject_content_type.as_ref(),
            global_reject_body.as_ref(),
            Some(retry_after_header.as_ref()),
            false,
        );
        let frozen_503_h1_head: Box<[u8]> = build_frozen_reject_wire(
            STATUS_SERVICE_UNAVAILABLE,
            reject_content_type.as_ref(),
            global_reject_body.as_ref(),
            Some(retry_after_header.as_ref()),
            true,
        );
        let frozen_400_h1_full: Box<[u8]> = build_frozen_reject_wire(
            STATUS_BAD_REQUEST,
            reject_content_type.as_ref(),
            invalid_resume_body.as_ref(),
            None,
            false,
        );
        let frozen_400_h1_head: Box<[u8]> = build_frozen_reject_wire(
            STATUS_BAD_REQUEST,
            reject_content_type.as_ref(),
            invalid_resume_body.as_ref(),
            None,
            true,
        );
        let hb_ms: u64 = config.get_heartbeat_interval_ms();
        let (heartbeat_ms_header, heartbeat_frame): (Box<str>, Box<[u8]>) = if hb_ms > 0 {
            let mut hb_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let hb_str: Box<str> = Box::from(format_u64_stack(hb_ms, &mut hb_buf));
            let comment: &str = config.get_heartbeat_comment().trim();
            let mut frame: Vec<u8> =
                Vec::with_capacity(SSE_COMMENT_PREFIX.len() + comment.len() + SSE_FRAME_END.len());
            frame.extend_from_slice(SSE_COMMENT_PREFIX.as_bytes());
            frame.extend_from_slice(comment.as_bytes());
            frame.extend_from_slice(SSE_FRAME_END.as_bytes());
            (hb_str, frame.into_boxed_slice())
        } else {
            (Box::from(""), Box::from([]))
        };
        let retry_ms: u64 = config.get_retry_directive_ms();
        let (retry_ms_header, retry_directive_frame): (Box<str>, Box<[u8]>) = if retry_ms > 0 {
            let mut r_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let r_str: &str = format_u64_stack(retry_ms, &mut r_buf);
            let mut frame: Vec<u8> =
                Vec::with_capacity(SSE_RETRY_PREFIX.len() + r_str.len() + SSE_FRAME_END.len());
            frame.extend_from_slice(SSE_RETRY_PREFIX.as_bytes());
            frame.extend_from_slice(r_str.as_bytes());
            frame.extend_from_slice(SSE_FRAME_END.as_bytes());
            (Box::from(r_str), frame.into_boxed_slice())
        } else {
            (Box::from(""), Box::from([]))
        };
        let shards: Box<StreamShardArray> =
            Box::new(from_fn(|_: usize| StreamPartitionShard::default()));
        let telemetry: Box<TelemetryStripeArray> = Box::new(from_fn(|_: usize| {
            SseBackpressureTelemetryStripe::default()
        }));
        Ok(Self {
            inner: Arc::new(SseBackpressureEngineInner {
                enabled: config.get_enabled(),
                partition_key: config.get_partition_key(),
                tenant_header: tenant_header.into_boxed_str(),
                trusted_proxies,
                max_global_streams: max_global,
                max_streams_per_key: max_per_key,
                queue_capacity,
                high_watermark_count,
                low_watermark_count,
                backpressure_policy: config.get_backpressure_policy(),
                max_consecutive_drops: config.get_max_consecutive_drops(),
                require_accept_event_stream: config.get_require_accept_event_stream(),
                include_scope,
                exclude_scope,
                max_last_event_id_bytes: config.get_max_last_event_id_bytes(),
                max_replay_window: config.get_max_replay_window(),
                strict_last_event_id: config.get_strict_last_event_id(),
                heartbeat_interval_ms: hb_ms,
                heartbeat_ms_header,
                heartbeat_frame,
                retry_directive_ms: retry_ms,
                retry_ms_header,
                retry_directive_frame,
                stamp_anti_buffering_headers: config.get_stamp_anti_buffering_headers(),
                emit_diagnostic_headers: config.get_emit_diagnostic_headers(),
                monitor_only: config.get_monitor_only(),
                retry_after_header,
                reject_content_type,
                per_key_reject_body,
                global_reject_body,
                invalid_resume_body,
                frozen_429_h1_full,
                frozen_429_h1_head,
                frozen_503_h1_full,
                frozen_503_h1_head,
                frozen_400_h1_full,
                frozen_400_h1_head,
                active_global_streams: AtomicUsize::new(0),
                shards,
                telemetry,
            }),
        })
    }

    /// Creates a bounded [`SseBackpressureQueue`] preconfigured with this engine's watermarks, policy, and telemetry.
    ///
    /// # Returns
    ///
    /// - `SseBackpressureQueue` - Consumer queue wired to this engine's 32-stripe telemetry.
    #[must_use]
    pub fn create_queue(&self) -> SseBackpressureQueue {
        let Self { inner } = self;
        SseBackpressureQueue {
            ring: VecDeque::with_capacity(inner.queue_capacity.min(1024)),
            capacity: inner.queue_capacity,
            high_watermark_count: inner.high_watermark_count,
            low_watermark_count: inner.low_watermark_count,
            policy: inner.backpressure_policy,
            max_consecutive_drops: inner.max_consecutive_drops,
            watermark_state: WatermarkState::Normal,
            consecutive_drops: 0,
            total_dropped: 0,
            disconnected: false,
            engine: Some(Arc::clone(inner)),
        }
    }

    /// Returns the pre-encoded SSE keep-alive heartbeat comment wire frame (`: <comment>\n\n`).
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Static heartbeat wire bytes (empty when heartbeat interval is `0`).
    #[inline(always)]
    #[must_use]
    pub fn heartbeat_frame(&self) -> &[u8] {
        let Self { inner } = self;
        inner.heartbeat_frame.as_ref()
    }

    /// Returns the pre-encoded SSE `retry: <ms>\n\n` reconnect directive wire frame.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Static retry directive wire bytes (empty when retry directive is `0`).
    #[inline(always)]
    #[must_use]
    pub fn retry_directive_frame(&self) -> &[u8] {
        let Self { inner } = self;
        inner.retry_directive_frame.as_ref()
    }

    /// Returns the configured heartbeat interval in milliseconds.
    ///
    /// # Returns
    ///
    /// - `u64` - Heartbeat interval in milliseconds (`0` when disabled).
    #[inline(always)]
    #[must_use]
    pub fn heartbeat_interval_ms(&self) -> u64 {
        let Self { inner } = self;
        inner.heartbeat_interval_ms
    }

    /// Returns the configured `retry:` directive interval in milliseconds.
    ///
    /// # Returns
    ///
    /// - `u64` - Reconnect hint in milliseconds (`0` when disabled).
    #[inline(always)]
    #[must_use]
    pub fn retry_directive_ms(&self) -> u64 {
        let Self { inner } = self;
        inner.retry_directive_ms
    }

    /// Evaluates a `Last-Event-ID` value against this engine's length limit and replay-window clamp.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate `Last-Event-ID` value.
    /// - `Option<u64>` - Optional latest server event cursor for numeric replay-window clamping.
    ///
    /// # Returns
    ///
    /// - `(ResumeDecision, Option<u64>)` - Decision and clamped/parsed numeric cursor if applicable.
    #[inline]
    #[must_use]
    pub fn evaluate_resume(
        &self,
        raw_last_event_id: &str,
        latest_event_id: Option<u64>,
    ) -> (ResumeDecision, Option<u64>) {
        let Self { inner } = self;
        let (decision, cursor): (ResumeDecision, Option<u64>) = evaluate_last_event_id_resume(
            raw_last_event_id,
            inner.max_last_event_id_bytes,
            latest_event_id,
            inner.max_replay_window,
        );
        let stripe: &SseBackpressureTelemetryStripe = inner.telemetry_stripe();
        if decision == ResumeDecision::Clamped {
            let _: u64 = stripe.resume_clamped.fetch_add(1, Ordering::Relaxed);
        } else if decision == ResumeDecision::Resumed {
            let _: u64 = stripe.resume_accepted.fetch_add(1, Ordering::Relaxed);
        }
        (decision, cursor)
    }

    /// Evaluates SSE admission, `Last-Event-ID` validation, and 64-shard stream caps synchronously on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    ///
    /// # Returns
    ///
    /// - `SseAdmissionDecision` - Final admission or rejection decision.
    #[inline]
    pub fn evaluate_request(
        &self,
        ctx: &mut Context,
        peer_ip: Option<IpAddr>,
    ) -> SseAdmissionDecision {
        let Self { inner } = self;
        let stripe: &SseBackpressureTelemetryStripe = inner.telemetry_stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.path_bypassed.fetch_add(1, Ordering::Relaxed);
            store_sse_context_slots(
                ctx,
                SseBackpressureSummary {
                    decision: SseAdmissionDecision::BypassDisabled,
                    ..SseBackpressureSummary::default()
                },
                SseBackpressureReqState::default(),
            );
            return SseAdmissionDecision::BypassDisabled;
        }
        let path: &str = ctx.get_request().get_path().as_str();
        let excluded: bool = (inner.include_scope.has_rules && !inner.include_scope.matches(path))
            || inner.exclude_scope.matches(path);
        if excluded {
            let _: u64 = stripe.path_bypassed.fetch_add(1, Ordering::Relaxed);
            store_sse_context_slots(
                ctx,
                SseBackpressureSummary {
                    decision: SseAdmissionDecision::BypassPath,
                    ..SseBackpressureSummary::default()
                },
                SseBackpressureReqState::default(),
            );
            return SseAdmissionDecision::BypassPath;
        }
        let needs_tenant: bool = matches!(
            inner.partition_key,
            SsePartitionKey::TenantHeader | SsePartitionKey::TenantAndTopic
        );
        let tenant_hdr_opt: Option<&str> = if needs_tenant {
            Some(inner.tenant_header.as_ref())
        } else {
            None
        };
        let mut key_stack: KeyStackBuf = [const { MaybeUninit::uninit() }; KEY_STACK_BUF_LEN];
        let mut key_heap: Option<Vec<u8>> = None;
        let (is_sse, resume_decision, last_event_id_owned, key_hash, key_str): (
            bool,
            ResumeDecision,
            Option<String>,
            u64,
            String,
        ) = {
            let req: &Request = ctx.get_request();
            let (accept_opt, lei_opt, tenant_opt): (
                Option<&VecDeque<String>>,
                Option<&str>,
                Option<&str>,
            ) = scan_sse_request_headers(req.get_headers(), tenant_hdr_opt);
            let is_sse: bool = !inner.require_accept_event_stream
                || accept_opt.is_some_and(accept_requests_event_stream);
            if !is_sse {
                (false, ResumeDecision::Fresh, None, 0, String::new())
            } else {
                let (res_dec, res_id): (ResumeDecision, Option<String>) = match lei_opt {
                    Some(raw) => {
                        if validate_last_event_id(raw, inner.max_last_event_id_bytes) {
                            let _: u64 = stripe.resume_accepted.fetch_add(1, Ordering::Relaxed);
                            (ResumeDecision::Resumed, Some(raw.trim_ascii().to_owned()))
                        } else {
                            (ResumeDecision::Invalid, None)
                        }
                    }
                    None => (ResumeDecision::Fresh, None),
                };
                let key_bytes: &[u8] = inner.resolve_partition_key(
                    req,
                    peer_ip,
                    tenant_opt,
                    &mut key_stack,
                    &mut key_heap,
                );
                let digest: u64 = hash_partition_key(key_bytes);
                let label: String = String::from_utf8_lossy(key_bytes).into_owned();
                (true, res_dec, res_id, digest, label)
            }
        };
        if !is_sse {
            let _: u64 = stripe.non_sse_bypassed.fetch_add(1, Ordering::Relaxed);
            store_sse_context_slots(
                ctx,
                SseBackpressureSummary {
                    decision: SseAdmissionDecision::BypassNonSse,
                    ..SseBackpressureSummary::default()
                },
                SseBackpressureReqState::default(),
            );
            return SseAdmissionDecision::BypassNonSse;
        }
        if resume_decision == ResumeDecision::Invalid && inner.strict_last_event_id {
            if inner.monitor_only {
                let _: u64 = stripe.monitor_only_observed.fetch_add(1, Ordering::Relaxed);
                store_sse_context_slots(
                    ctx,
                    SseBackpressureSummary {
                        decision: SseAdmissionDecision::MonitorObserved,
                        resume_decision,
                        partition_key: key_str,
                        key_hash,
                        active_key_streams: 0,
                        active_global_streams: inner.active_global_streams.load(Ordering::Relaxed),
                        last_event_id: None,
                        monitor_only: true,
                        blocked: false,
                    },
                    SseBackpressureReqState {
                        stamp_response: true,
                        active_key_streams: 0,
                        pending_reject: PendingRejectionKind::None,
                    },
                );
                return SseAdmissionDecision::MonitorObserved;
            }
            let _: u64 = stripe
                .rejected_invalid_resume
                .fetch_add(1, Ordering::Relaxed);
            store_sse_context_slots(
                ctx,
                SseBackpressureSummary {
                    decision: SseAdmissionDecision::RejectedInvalidResume,
                    resume_decision,
                    partition_key: key_str,
                    key_hash,
                    active_key_streams: 0,
                    active_global_streams: inner.active_global_streams.load(Ordering::Relaxed),
                    last_event_id: None,
                    monitor_only: false,
                    blocked: true,
                },
                SseBackpressureReqState {
                    stamp_response: false,
                    active_key_streams: 0,
                    pending_reject: PendingRejectionKind::InvalidResume,
                },
            );
            return SseAdmissionDecision::RejectedInvalidResume;
        }
        match SseBackpressureEngineInner::try_admit_stream(inner, key_hash, key_str.as_bytes()) {
            Ok((permit, active_key, active_global)) => {
                let _: u64 = stripe.admitted_streams.fetch_add(1, Ordering::Relaxed);
                store_stream_permit_in_place(ctx, permit);
                store_sse_context_slots(
                    ctx,
                    SseBackpressureSummary {
                        decision: SseAdmissionDecision::Admitted,
                        resume_decision,
                        partition_key: key_str,
                        key_hash,
                        active_key_streams: active_key,
                        active_global_streams: active_global,
                        last_event_id: last_event_id_owned,
                        monitor_only: inner.monitor_only,
                        blocked: false,
                    },
                    SseBackpressureReqState {
                        stamp_response: true,
                        active_key_streams: active_key,
                        pending_reject: PendingRejectionKind::None,
                    },
                );
                SseAdmissionDecision::Admitted
            }
            Err(reject_kind) => {
                if inner.monitor_only {
                    let _: u64 = stripe.monitor_only_observed.fetch_add(1, Ordering::Relaxed);
                    store_sse_context_slots(
                        ctx,
                        SseBackpressureSummary {
                            decision: SseAdmissionDecision::MonitorObserved,
                            resume_decision,
                            partition_key: key_str,
                            key_hash,
                            active_key_streams: inner.max_streams_per_key,
                            active_global_streams: inner
                                .active_global_streams
                                .load(Ordering::Relaxed),
                            last_event_id: last_event_id_owned,
                            monitor_only: true,
                            blocked: false,
                        },
                        SseBackpressureReqState {
                            stamp_response: true,
                            active_key_streams: inner.max_streams_per_key,
                            pending_reject: PendingRejectionKind::None,
                        },
                    );
                    return SseAdmissionDecision::MonitorObserved;
                }
                let decision: SseAdmissionDecision = match reject_kind {
                    PendingRejectionKind::PerKeyCap => {
                        let _: u64 = stripe.rejected_per_key.fetch_add(1, Ordering::Relaxed);
                        SseAdmissionDecision::RejectedPerKeyCap
                    }
                    _ => {
                        let _: u64 = stripe.rejected_global.fetch_add(1, Ordering::Relaxed);
                        SseAdmissionDecision::RejectedGlobalCap
                    }
                };
                store_sse_context_slots(
                    ctx,
                    SseBackpressureSummary {
                        decision,
                        resume_decision,
                        partition_key: key_str,
                        key_hash,
                        active_key_streams: inner.max_streams_per_key,
                        active_global_streams: inner.active_global_streams.load(Ordering::Relaxed),
                        last_event_id: last_event_id_owned,
                        monitor_only: false,
                        blocked: true,
                    },
                    SseBackpressureReqState {
                        stamp_response: false,
                        active_key_streams: 0,
                        pending_reject: reject_kind,
                    },
                );
                decision
            }
        }
    }

    /// Writes a pre-frozen HTTP/1.1 (`429`/`503`/`400`) full or `HEAD` wire rejection (with H2/H3 fallback).
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `PendingRejectionKind` - Specific rejection status kind.
    pub(crate) async fn write_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: PendingRejectionKind,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match (kind, is_head) {
                (PendingRejectionKind::PerKeyCap, false) => inner.frozen_429_h1_full.as_ref(),
                (PendingRejectionKind::PerKeyCap, true) => inner.frozen_429_h1_head.as_ref(),
                (PendingRejectionKind::InvalidResume, false) => inner.frozen_400_h1_full.as_ref(),
                (PendingRejectionKind::InvalidResume, true) => inner.frozen_400_h1_head.as_ref(),
                (_, false) => inner.frozen_503_h1_full.as_ref(),
                (_, true) => inner.frozen_503_h1_head.as_ref(),
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (status, body, include_retry): (usize, &[u8], bool) = match kind {
            PendingRejectionKind::PerKeyCap => (
                HttpStatus::TooManyRequests.code(),
                inner.per_key_reject_body.as_ref(),
                true,
            ),
            PendingRejectionKind::InvalidResume => (
                HttpStatus::BadRequest.code(),
                inner.invalid_resume_body.as_ref(),
                false,
            ),
            _ => (
                HttpStatus::ServiceUnavailable.code(),
                inner.global_reject_body.as_ref(),
                true,
            ),
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status)
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
            .set_header(CACHE_CONTROL, VALUE_SSE_CACHE_CONTROL);
        if include_retry {
            resp.set_header(RETRY_AFTER, inner.retry_after_header.as_ref());
        }
        if is_head {
            resp.set_body(&[] as &[u8]);
        } else {
            resp.set_body(body);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Stamps `X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform`, and diagnostic `X-SSE-*` headers on SSE responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        let Some(state) = take_req_state_in_place(ctx) else {
            return;
        };
        if !state.stamp_response {
            return;
        }
        if inner.stamp_anti_buffering_headers || inner.emit_diagnostic_headers {
            stamp_sse_response_headers(
                ctx.get_mut_response(),
                inner.stamp_anti_buffering_headers,
                inner.emit_diagnostic_headers,
                inner.backpressure_policy,
                inner.heartbeat_ms_header.as_ref(),
                inner.retry_ms_header.as_ref(),
                state.active_key_streams,
            );
            let _: u64 = inner
                .telemetry_stripe()
                .responses_stamped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Returns the live global count of active SSE streams across all 64 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Live active global SSE stream count.
    #[inline(always)]
    #[must_use]
    pub fn active_global_streams(&self) -> usize {
        let Self { inner } = self;
        inner.active_global_streams.load(Ordering::Acquire)
    }

    /// Captures a point-in-time snapshot aggregated across all 32 atomic telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `SseBackpressureStatsSnapshot` - Aggregated telemetry counters and live active stream count.
    #[must_use]
    pub fn stats(&self) -> SseBackpressureStatsSnapshot {
        let Self { inner } = self;
        let mut snap: SseBackpressureStatsSnapshot = SseBackpressureStatsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.non_sse_bypassed += stripe.non_sse_bypassed.load(Ordering::Relaxed);
            snap.path_bypassed += stripe.path_bypassed.load(Ordering::Relaxed);
            snap.admitted_streams += stripe.admitted_streams.load(Ordering::Relaxed);
            snap.rejected_per_key += stripe.rejected_per_key.load(Ordering::Relaxed);
            snap.rejected_global += stripe.rejected_global.load(Ordering::Relaxed);
            snap.rejected_invalid_resume += stripe.rejected_invalid_resume.load(Ordering::Relaxed);
            snap.monitor_only_observed += stripe.monitor_only_observed.load(Ordering::Relaxed);
            snap.resume_accepted += stripe.resume_accepted.load(Ordering::Relaxed);
            snap.resume_clamped += stripe.resume_clamped.load(Ordering::Relaxed);
            snap.responses_stamped += stripe.responses_stamped.load(Ordering::Relaxed);
            snap.events_enqueued += stripe.events_enqueued.load(Ordering::Relaxed);
            snap.events_dropped_oldest += stripe.events_dropped_oldest.load(Ordering::Relaxed);
            snap.events_dropped_newest += stripe.events_dropped_newest.load(Ordering::Relaxed);
            snap.events_coalesced += stripe.events_coalesced.load(Ordering::Relaxed);
            snap.slow_consumers_disconnected +=
                stripe.slow_consumers_disconnected.load(Ordering::Relaxed);
            snap.high_watermark_events += stripe.high_watermark_events.load(Ordering::Relaxed);
        }
        snap.active_global_streams = inner.active_global_streams.load(Ordering::Acquire);
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero (live active stream counts are preserved).
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.non_sse_bypassed.store(0, Ordering::Relaxed);
            stripe.path_bypassed.store(0, Ordering::Relaxed);
            stripe.admitted_streams.store(0, Ordering::Relaxed);
            stripe.rejected_per_key.store(0, Ordering::Relaxed);
            stripe.rejected_global.store(0, Ordering::Relaxed);
            stripe.rejected_invalid_resume.store(0, Ordering::Relaxed);
            stripe.monitor_only_observed.store(0, Ordering::Relaxed);
            stripe.resume_accepted.store(0, Ordering::Relaxed);
            stripe.resume_clamped.store(0, Ordering::Relaxed);
            stripe.responses_stamped.store(0, Ordering::Relaxed);
            stripe.events_enqueued.store(0, Ordering::Relaxed);
            stripe.events_dropped_oldest.store(0, Ordering::Relaxed);
            stripe.events_dropped_newest.store(0, Ordering::Relaxed);
            stripe.events_coalesced.store(0, Ordering::Relaxed);
            stripe
                .slow_consumers_disconnected
                .store(0, Ordering::Relaxed);
            stripe.high_watermark_events.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and [`Context`] helpers for `hyperlane-plugin-sse-backpressure`.
impl SseBackpressurePlugin {
    /// Compiles `config` and installs the process-wide [`SseBackpressureEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `SseBackpressureConfig` - Validated SSE backpressure configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SseBackpressureEngine, SseBackpressureError>` - Cloned engine handle or error.
    pub fn init(
        config: SseBackpressureConfig,
    ) -> Result<SseBackpressureEngine, SseBackpressureError> {
        let engine: SseBackpressureEngine = SseBackpressureEngine::new(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: SseBackpressureEngine| SseBackpressureError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a reference to the globally installed [`SseBackpressureEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static SseBackpressureEngine>` - Global engine reference, or `None`.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<&'static SseBackpressureEngine> {
        GLOBAL_ENGINE.get()
    }

    /// Reports whether [`SseBackpressurePlugin::init`] has been called.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Reads the [`SseBackpressureSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<SseBackpressureSummary>` - Recorded admission summary, or `None`.
    #[inline]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<SseBackpressureSummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_SUMMARY_MAP_KEY).and_then(
            |slot: &ArcAnySendSync| slot.downcast_ref::<SseBackpressureSummary>().cloned(),
        )
    }

    /// Reads the active RAII [`SseStreamPermit`] stored in `ctx`, if admitted.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<SseStreamPermit>` - Cloned RAII permit handle, or `None`.
    #[inline]
    #[must_use]
    pub fn permit(ctx: &Context) -> Option<SseStreamPermit> {
        find_attr_ref(ctx.get_attributes(), ATTR_PERMIT_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<SseStreamPermit>().cloned())
    }

    /// Returns aggregated telemetry for the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SseBackpressureStatsSnapshot>` - Telemetry snapshot, or `None`.
    #[inline]
    #[must_use]
    pub fn stats() -> Option<SseBackpressureStatsSnapshot> {
        GLOBAL_ENGINE.get().map(SseBackpressureEngine::stats)
    }
}

/// Implements [`ServerHook`] for [`SseBackpressureRequestHook`] (`#[request_middleware(-173)]`).
impl ServerHook for SseBackpressureRequestHook {
    /// Constructs a per-request [`SseBackpressureRequestHook`].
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

    /// Zero-future synchronous fast path completing admitted, bypassed, non-SSE, and monitor-only requests inline.
    ///
    /// Only returns `None` when a stream cap or strict `Last-Event-ID` rejection must flush a frozen wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled inline, or `None` to flush rejection asynchronously.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = SseBackpressurePlugin::engine() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        match engine.evaluate_request(ctx, peer_ip) {
            SseAdmissionDecision::RejectedPerKeyCap
            | SseAdmissionDecision::RejectedGlobalCap
            | SseAdmissionDecision::RejectedInvalidResume => None,
            _ => Some(Status::Continue),
        }
    }

    /// Flushes any staged frozen rejection wire frame or evaluates admission when called asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection wire; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = SseBackpressurePlugin::engine() else {
            return Status::Continue;
        };
        if let Some(state) = take_req_state_in_place(ctx)
            && state.pending_reject != PendingRejectionKind::None
        {
            engine
                .write_rejection(stream, ctx, state.pending_reject)
                .await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let kind: PendingRejectionKind = match engine.evaluate_request(ctx, peer_ip) {
            SseAdmissionDecision::RejectedPerKeyCap => PendingRejectionKind::PerKeyCap,
            SseAdmissionDecision::RejectedGlobalCap => PendingRejectionKind::GlobalCap,
            SseAdmissionDecision::RejectedInvalidResume => PendingRejectionKind::InvalidResume,
            _ => return Status::Continue,
        };
        let _: Option<SseBackpressureReqState> = take_req_state_in_place(ctx);
        engine.write_rejection(stream, ctx, kind).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`SseBackpressureResponseHook`] (`#[response_middleware(-81)]`).
impl ServerHook for SseBackpressureResponseHook {
    /// Constructs a per-response [`SseBackpressureResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously stamps SSE anti-buffering and diagnostic response headers without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = SseBackpressurePlugin::engine() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
