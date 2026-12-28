use super::*;

/// Formats [`RequestCoalesceError`] into human-readable diagnostics.
impl Display for RequestCoalesceError {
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
            Self::InvalidPathRule(value) => {
                write!(formatter, "{ERR_MSG_INVALID_PATH_RULE}{value}")
            }
            Self::InvalidHeaderName(value) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_NAME}{value}")
            }
            Self::InvalidMethodMask => write!(formatter, "{ERR_MSG_INVALID_METHOD_MASK}"),
            Self::InvalidMaxInflightKeys => write!(formatter, "{ERR_MSG_INVALID_MAX_INFLIGHT}"),
            Self::InvalidOverflowStatus(code) => {
                write!(formatter, "{ERR_MSG_INVALID_OVERFLOW_STATUS}{code}")
            }
            Self::InvalidHeaderValue(value) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_VALUE}{value}")
            }
            Self::AlreadyInitialized => write!(formatter, "{ERR_MSG_ALREADY_INITIALIZED}"),
        }
    }
}

/// Marks [`RequestCoalesceError`] as a standard error type.
impl Error for RequestCoalesceError {}

/// Provides default CDN origin-shield singleflight configuration.
impl Default for RequestCoalesceConfig {
    /// Returns the default [`RequestCoalesceConfig`] (`GET`/`HEAD`, normalized query, 64 waiters, 5000 ms timeout, `CacheableOnly`, `OverflowPolicy::Bypass`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            enabled: true,
            allowed_methods_mask: DEFAULT_ALLOWED_METHODS_MASK,
            include_query: true,
            vary_headers: Vec::new(),
            tenant_header: None,
            max_waiters_per_key: DEFAULT_MAX_WAITERS_PER_KEY,
            overflow_policy: OverflowPolicy::Bypass,
            max_inflight_keys: DEFAULT_MAX_INFLIGHT_KEYS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            wait_timeout_ms: DEFAULT_WAIT_TIMEOUT_MS,
            share_window_ms: DEFAULT_SHARE_WINDOW_MS,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            skip_on_authorization: true,
            skip_on_cookie: true,
            skip_on_no_cache: true,
            status_policy: CoalesceStatusPolicy::CacheableOnly,
            emit_headers: true,
            monitor_only: false,
            overflow_status: STATUS_SERVICE_UNAVAILABLE,
            overflow_content_type: DEFAULT_OVERFLOW_CONTENT_TYPE.to_owned(),
            overflow_body: DEFAULT_OVERFLOW_BODY.to_owned(),
            overflow_retry_after_secs: Some(DEFAULT_RETRY_AFTER_SECS),
        }
    }
}

/// Enterprise preset constructors and builder helpers for [`RequestCoalesceConfig`].
impl RequestCoalesceConfig {
    /// Builds a [`RequestCoalesceConfig`] from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `RequestCoalescePreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset-configured [`RequestCoalesceConfig`].
    #[must_use]
    pub fn from_preset(preset: RequestCoalescePreset) -> Self {
        match preset {
            RequestCoalescePreset::CdnOriginShield => Self::cdn_origin_shield(),
            RequestCoalescePreset::ApiReadHeavy => Self::api_read_heavy(),
            RequestCoalescePreset::StrictSingleflight => Self::strict_singleflight(),
            RequestCoalescePreset::MicroCacheBurst => Self::micro_cache_burst(),
            RequestCoalescePreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset for CDN origin shields (`Vary: accept-encoding`, 128 waiters, 50 ms share window).
    ///
    /// # Returns
    ///
    /// - `Self` - CDN origin shield configuration.
    #[must_use]
    pub fn cdn_origin_shield() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_vary_headers(vec![PRESET_VARY_ACCEPT_ENCODING.to_owned()])
            .set_max_waiters_per_key(CDN_MAX_WAITERS_PER_KEY)
            .set_share_window_ms(CDN_SHARE_WINDOW_MS)
            .set_status_policy(CoalesceStatusPolicy::CacheableOnly)
            .set_overflow_policy(OverflowPolicy::Bypass);
        config
    }

    /// Enterprise preset for read-heavy APIs (`Vary: accept, accept-encoding`, 3000 ms timeout, `SuccessOnly`).
    ///
    /// # Returns
    ///
    /// - `Self` - Read-heavy API configuration.
    #[must_use]
    pub fn api_read_heavy() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_vary_headers(vec![
                PRESET_VARY_ACCEPT.to_owned(),
                PRESET_VARY_ACCEPT_ENCODING.to_owned(),
            ])
            .set_wait_timeout_ms(API_WAIT_TIMEOUT_MS)
            .set_status_policy(CoalesceStatusPolicy::SuccessOnly)
            .set_overflow_policy(OverflowPolicy::Bypass);
        config
    }

    /// Enterprise preset enforcing strict bounded singleflight rejecting excess waiters with `503`.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict singleflight configuration.
    #[must_use]
    pub fn strict_singleflight() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_max_waiters_per_key(STRICT_MAX_WAITERS_PER_KEY)
            .set_wait_timeout_ms(STRICT_WAIT_TIMEOUT_MS)
            .set_overflow_policy(OverflowPolicy::Reject)
            .set_overflow_status(STATUS_SERVICE_UNAVAILABLE);
        config
    }

    /// Enterprise preset tuned for ultra-hot micro-bursts with a 250 ms post-completion share window.
    ///
    /// # Returns
    ///
    /// - `Self` - Micro-cache burst configuration.
    #[must_use]
    pub fn micro_cache_burst() -> Self {
        let mut config: Self = Self::default();
        let _: &mut Self = config
            .set_max_waiters_per_key(MICRO_CACHE_MAX_WAITERS_PER_KEY)
            .set_share_window_ms(MICRO_CACHE_SHARE_WINDOW_MS)
            .set_status_policy(CoalesceStatusPolicy::CacheableOnly);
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

/// Inherent implementation of [`PrefixMask256`].
impl PrefixMask256 {
    /// Sets the bit corresponding to `byte` in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Leading path segment byte.
    #[inline]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = (byte >> 6) as usize;
        let bit: u64 = 1u64 << (byte & 63);
        bits[lane] |= bit;
    }

    /// Tests whether `byte` is present in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Candidate leading path segment byte.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one prefix starts with `byte`.
    #[inline]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = (byte >> 6) as usize;
        let bit: u64 = 1u64 << (byte & 63);
        (bits[lane] & bit) != 0
    }
}

/// Inherent implementation of [`ExactPathTable`].
impl ExactPathTable {
    /// Compiles a normalized list of exact excluded paths with 64-bit length and 256-bit byte-1 prefilters.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Normalized exact path list.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled exact lookup table.
    pub(crate) fn compile(paths: Vec<String>) -> Self {
        let mut len_mask: u64 = 0;
        let mut first_byte_mask: PrefixMask256 = PrefixMask256::default();
        for p in &paths {
            let pb: &[u8] = p.as_bytes();
            len_mask |= 1u64 << pb.len().min(63);
            if pb.len() >= 2 {
                first_byte_mask.insert(pb[1]);
            }
        }
        if paths.len() <= EXACT_LINEAR_THRESHOLD {
            Self {
                len_mask,
                first_byte_mask,
                flat: paths,
                hashed: None,
            }
        } else {
            let hashed: HashSet<String> = paths.into_iter().collect();
            Self {
                len_mask,
                first_byte_mask,
                flat: Vec::new(),
                hashed: Some(hashed),
            }
        }
    }

    /// Tests whether `path` exactly matches an excluded path entry.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    pub(crate) fn contains(&self, path: &str) -> bool {
        let Self {
            len_mask,
            first_byte_mask,
            flat,
            hashed,
        } = self;
        let target: &[u8] = path.as_bytes();
        if (*len_mask & (1u64 << target.len().min(63))) == 0 {
            return false;
        }
        if target.len() >= 2 && !first_byte_mask.contains(target[1]) {
            return false;
        }
        if let Some(set) = hashed.as_ref() {
            return set.contains(path);
        }
        for item in flat.iter() {
            if item.as_bytes() == target {
                return true;
            }
        }
        false
    }
}

/// Inherent implementation of [`PrefixExclusionTable`].
impl PrefixExclusionTable {
    /// Compiles a normalized list of segment-bounded excluded path prefixes.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Normalized prefix rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled prefix table with 256-bit first-byte mask.
    pub(crate) fn compile(raw_prefixes: Vec<String>) -> Self {
        let mut first_byte_mask: PrefixMask256 = PrefixMask256::default();
        let mut prefixes: Vec<String> = Vec::with_capacity(raw_prefixes.len());
        let mut matches_root: bool = false;
        for prefix in raw_prefixes {
            if prefix.as_str() == ROOT_PATH {
                matches_root = true;
                continue;
            }
            let bytes: &[u8] = prefix.as_bytes();
            first_byte_mask.insert(bytes[1]);
            prefixes.push(prefix);
        }
        prefixes.sort_unstable_by_key(|a: &String| Reverse(a.len()));
        Self {
            first_byte_mask,
            prefixes,
            matches_root,
        }
    }

    /// Tests whether `path` matches any segment-bounded excluded prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is excluded.
    #[inline]
    pub(crate) fn matches(&self, path: &str) -> bool {
        let Self {
            first_byte_mask,
            prefixes,
            matches_root,
        } = self;
        if *matches_root {
            return true;
        }
        let path_bytes: &[u8] = path.as_bytes();
        if path_bytes.len() < 2 || !first_byte_mask.contains(path_bytes[1]) {
            return false;
        }
        for prefix in prefixes.iter() {
            let p_bytes: &[u8] = prefix.as_bytes();
            if path_bytes.len() >= p_bytes.len() && path_bytes[..p_bytes.len()] == *p_bytes {
                let exact: bool = path_bytes.len() == p_bytes.len();
                let seg_boundary: bool = !exact && path_bytes[p_bytes.len()] == b'/';
                if exact || seg_boundary {
                    return true;
                }
            }
        }
        false
    }
}

/// Ensures dropped or panicked leader requests release their singleflight slot and wake all waiters.
impl Drop for LeaderSlotGuard {
    /// Cleans up the in-flight slot if the response hook did not already complete publication.
    fn drop(&mut self) {
        let Self {
            engine,
            key_hash,
            entry,
            completed,
        } = self;
        if completed.swap(true, Ordering::AcqRel) {
            return;
        }
        engine.remove_inflight_entry(*key_hash, entry);
        engine.publish_outcome(entry, SharedResponseOutcome::BypassLeader);
        let stripe: &RequestCoalesceTelemetryStripe = engine.telemetry_stripe();
        let _: u64 = stripe.leader_aborted.fetch_add(1, Ordering::Relaxed);
    }
}

/// Inherent helpers for [`RequestCoalesceEngineInner`].
impl RequestCoalesceEngineInner {
    /// Returns the calling thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&RequestCoalesceTelemetryStripe` - Calling thread's stripe.
    #[inline]
    pub(crate) fn telemetry_stripe(&self) -> &RequestCoalesceTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Removes `entry` from its shard's in-flight table and decrements `active_inflight_keys`.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit composite key hash identifying the shard.
    /// - `&Arc<InflightEntry>` - Exact entry instance to remove.
    pub(crate) fn remove_inflight_entry(&self, key_hash: u64, entry: &Arc<InflightEntry>) {
        let Self {
            shards,
            active_inflight_keys,
            ..
        } = self;
        let shard_idx: usize = (key_hash as usize) & SINGLEFLIGHT_SHARD_MASK;
        let mut guard: MutexGuard<'_, SingleflightShardState> = shards[shard_idx]
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut removed: bool = false;
        let mut bucket_empty: bool = false;
        if let Some(bucket) = guard.inflight.get_mut(&key_hash) {
            if let Some(pos) = bucket
                .iter()
                .position(|item: &Arc<InflightEntry>| Arc::ptr_eq(item, entry))
            {
                let _: Arc<InflightEntry> = bucket.swap_remove(pos);
                removed = true;
            }
            bucket_empty = bucket.is_empty();
        }
        if bucket_empty {
            let _: Option<Vec<Arc<InflightEntry>>> = guard.inflight.remove(&key_hash);
        }
        drop(guard);
        if removed {
            let _: usize = active_inflight_keys.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Stores `outcome` into `entry` and broadcasts wakeup to all attached followers.
    ///
    /// # Arguments
    ///
    /// - `&InflightEntry` - Active singleflight slot.
    /// - `SharedResponseOutcome` - Broadcast outcome (`Shared` or `BypassLeader`).
    #[inline]
    pub(crate) fn publish_outcome(&self, entry: &InflightEntry, outcome: SharedResponseOutcome) {
        let mut guard: MutexGuard<'_, Option<SharedResponseOutcome>> =
            entry.outcome.lock().unwrap_or_else(PoisonError::into_inner);
        *guard = Some(outcome);
        drop(guard);
        entry.notify.notify_waiters();
    }

    /// Stores a completed shareable response into the shard's micro-TTL share window when enabled.
    ///
    /// # Arguments
    ///
    /// - `u64` - 64-bit composite key hash.
    /// - `Vec<u8>` - Exact composite key bytes.
    /// - `Arc<CoalescedResponse>` - Shareable response snapshot.
    /// - `Duration` - Configured micro-TTL share window duration.
    pub(crate) fn store_shared_window(
        &self,
        key_hash: u64,
        key_bytes: Vec<u8>,
        response: Arc<CoalescedResponse>,
        window: Duration,
    ) {
        let Self { shards, .. } = self;
        let now: Instant = Instant::now();
        let expires_at: Instant = now + window;
        let shard_idx: usize = (key_hash as usize) & SINGLEFLIGHT_SHARD_MASK;
        let mut guard: MutexGuard<'_, SingleflightShardState> = shards[shard_idx]
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.shared_window.len() >= MAX_SHARED_ENTRIES_PER_SHARD {
            guard
                .shared_window
                .retain(|_: &u64, item: &mut SharedWindowEntry| item.expires_at > now);
            if guard.shared_window.len() >= MAX_SHARED_ENTRIES_PER_SHARD {
                guard.shared_window.clear();
            }
        }
        let _: Option<SharedWindowEntry> = guard.shared_window.insert(
            key_hash,
            SharedWindowEntry {
                key_bytes,
                expires_at,
                response,
            },
        );
    }

    /// Records a synchronous bypass decision on `ctx` and configures response header stamping.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `RequestCoalesceDecision` - Specific bypass or monitor decision.
    /// - `&'static str` - Canonical `X-Coalesce-Status` token (`bypass` or `overflow`).
    /// - `u64` - Composite key hash (`0` when key building was skipped).
    /// - `bool` - `true` for `monitor_only` observations.
    #[inline]
    pub(crate) fn record_bypass_state(
        &self,
        ctx: &mut Context,
        decision: RequestCoalesceDecision,
        status_label: &'static str,
        key_hash: u64,
        monitor_only: bool,
    ) {
        let Self { emit_headers, .. } = self;
        let flags: u8 = if monitor_only {
            SUMMARY_FLAG_MONITOR_ONLY
        } else {
            SUMMARY_FLAG_BYPASSED
        };
        write_summary_in_place(ctx, decision, status_label, key_hash, 0, flags);
        stash_state_reusing_slot(
            ctx,
            RequestCoalesceState {
                leader_guard: None,
                status_label,
                stamp_response: *emit_headers,
            },
        );
    }

    /// Acquires or joins a singleflight shard slot using a borrowed key slice, allocating key bytes only for new leaders.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Self>` - Shared engine handle.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&RequestCoalesceTelemetryStripe` - Calling thread's telemetry stripe.
    /// - `u64` - 64-bit `XxHash3_64` composite key hash.
    /// - `&[u8]` - Borrowed composite key bytes.
    ///
    /// # Returns
    ///
    /// - `RequestIngressAction` - Synchronous continuation, micro-TTL hit, leader wait, or overflow reject.
    #[inline]
    pub(crate) fn coordinate_shard_with_key(
        self: &Arc<Self>,
        ctx: &mut Context,
        stripe: &RequestCoalesceTelemetryStripe,
        key_hash: u64,
        key_slice: &[u8],
    ) -> RequestIngressAction {
        let Self {
            monitor_only,
            shards,
            share_window,
            max_waiters_per_key,
            overflow_policy,
            active_inflight_keys,
            max_inflight_keys,
            emit_headers,
            ..
        } = self.as_ref();
        if *monitor_only {
            let _: u64 = stripe.monitor_only_observed.fetch_add(1, Ordering::Relaxed);
            self.record_bypass_state(
                ctx,
                RequestCoalesceDecision::MonitorObserved,
                COALESCE_STATUS_BYPASS,
                key_hash,
                true,
            );
            return RequestIngressAction::SyncContinue;
        }
        let shard_idx: usize = (key_hash as usize) & SINGLEFLIGHT_SHARD_MASK;
        let mut shard_guard: MutexGuard<'_, SingleflightShardState> = shards[shard_idx]
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if share_window.is_some() {
            let now: Instant = Instant::now();
            let mut expired: bool = false;
            if let Some(shared_entry) = shard_guard.shared_window.get(&key_hash) {
                if shared_entry.expires_at > now {
                    if shared_entry.key_bytes.as_slice() == key_slice {
                        let shared_resp: Arc<CoalescedResponse> =
                            Arc::clone(&shared_entry.response);
                        drop(shard_guard);
                        let _: u64 = stripe.shared_window_hits.fetch_add(1, Ordering::Relaxed);
                        return RequestIngressAction::ServeSharedWindow(shared_resp, key_hash);
                    }
                } else {
                    expired = true;
                }
            }
            if expired {
                let _: Option<SharedWindowEntry> = shard_guard.shared_window.remove(&key_hash);
            }
        }
        let existing_leader: Option<Arc<InflightEntry>> = shard_guard
            .inflight
            .get(&key_hash)
            .and_then(|bucket: &Vec<Arc<InflightEntry>>| {
                bucket
                    .iter()
                    .find(|item: &&Arc<InflightEntry>| item.key_bytes.as_slice() == key_slice)
                    .cloned()
            });
        if let Some(leader_entry) = existing_leader {
            let current_waiters: usize = leader_entry.waiters.load(Ordering::Acquire);
            if current_waiters >= *max_waiters_per_key {
                drop(shard_guard);
                match *overflow_policy {
                    OverflowPolicy::Bypass => {
                        let _: u64 = stripe
                            .waiter_overflow_bypass
                            .fetch_add(1, Ordering::Relaxed);
                        self.record_bypass_state(
                            ctx,
                            RequestCoalesceDecision::BypassWaiterOverflow,
                            COALESCE_STATUS_OVERFLOW,
                            key_hash,
                            false,
                        );
                        return RequestIngressAction::SyncContinue;
                    }
                    OverflowPolicy::Reject => {
                        let _: u64 = stripe
                            .waiter_overflow_rejected
                            .fetch_add(1, Ordering::Relaxed);
                        return RequestIngressAction::RejectOverflow(key_hash);
                    }
                }
            }
            let _: usize = leader_entry.waiters.fetch_add(1, Ordering::AcqRel);
            drop(shard_guard);
            return RequestIngressAction::AwaitLeader(leader_entry, key_hash);
        }
        let prev_active: usize = active_inflight_keys.load(Ordering::Acquire);
        if prev_active >= *max_inflight_keys {
            drop(shard_guard);
            let _: u64 = stripe.bypass_inflight_cap.fetch_add(1, Ordering::Relaxed);
            self.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassInflightCap,
                COALESCE_STATUS_BYPASS,
                key_hash,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        let _: usize = active_inflight_keys.fetch_add(1, Ordering::AcqRel);
        let leader_entry: Arc<InflightEntry> = Arc::new(InflightEntry {
            key_bytes: key_slice.to_vec(),
            notify: Notify::new(),
            outcome: Mutex::new(None),
            waiters: AtomicUsize::new(0),
        });
        shard_guard
            .inflight
            .entry(key_hash)
            .or_default()
            .push(Arc::clone(&leader_entry));
        drop(shard_guard);
        let _: u64 = stripe.leader_requests.fetch_add(1, Ordering::Relaxed);
        write_summary_in_place(
            ctx,
            RequestCoalesceDecision::Leader,
            COALESCE_STATUS_LEADER,
            key_hash,
            0,
            0,
        );
        stash_state_reusing_slot(
            ctx,
            RequestCoalesceState {
                leader_guard: Some(LeaderSlotGuard {
                    engine: Arc::clone(self),
                    key_hash,
                    entry: leader_entry,
                    completed: AtomicBool::new(false),
                }),
                status_label: COALESCE_STATUS_LEADER,
                stamp_response: *emit_headers,
            },
        );
        RequestIngressAction::SyncContinue
    }
}

/// Compiles, executes, and reports telemetry for [`RequestCoalesceEngine`].
impl RequestCoalesceEngine {
    /// Compiles and validates a [`RequestCoalesceConfig`] into a lock-free 64-shard [`RequestCoalesceEngine`].
    ///
    /// # Arguments
    ///
    /// - `RequestCoalesceConfig` - Declarative singleflight configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RequestCoalesceError>` - Compiled engine or validation error.
    pub fn new(config: RequestCoalesceConfig) -> Result<Self, RequestCoalesceError> {
        let mask: u8 = config.get_allowed_methods_mask();
        let invalid_bits: bool = (mask & !ALL_SUPPORTED_METHODS_MASK) != 0;
        if mask == 0 || invalid_bits {
            return Err(RequestCoalesceError::InvalidMethodMask);
        }
        if config.get_max_inflight_keys() == 0 {
            return Err(RequestCoalesceError::InvalidMaxInflightKeys);
        }
        let overflow_status: usize = config.get_overflow_status();
        if !(400..=599).contains(&overflow_status) {
            return Err(RequestCoalesceError::InvalidOverflowStatus(overflow_status));
        }
        validate_header_value(config.get_overflow_content_type())?;
        let mut vary_headers: Vec<String> = Vec::with_capacity(config.get_vary_headers().len());
        for raw_name in config.get_vary_headers().iter() {
            vary_headers.push(normalize_header_name(raw_name)?);
        }
        let tenant_header: Option<String> = match config.try_get_tenant_header() {
            Some(raw_name) => Some(normalize_header_name(raw_name.as_str())?),
            None => None,
        };
        let mut normalized_paths: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw_path in config.get_excluded_paths().iter() {
            normalized_paths.push(normalize_path_rule(raw_path)?);
        }
        let mut normalized_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw_prefix in config.get_excluded_prefixes().iter() {
            normalized_prefixes.push(normalize_path_rule(raw_prefix)?);
        }
        Ok(Self::from_validated(
            config,
            vary_headers,
            tenant_header,
            normalized_paths,
            normalized_prefixes,
        ))
    }

    /// Compiles a pre-validated [`RequestCoalesceConfig`] and normalized lookup tables into an engine.
    ///
    /// # Arguments
    ///
    /// - `RequestCoalesceConfig` - Pre-validated configuration.
    /// - `Vec<String>` - Normalized lowercase `Vary` header names.
    /// - `Option<String>` - Normalized lowercase tenant header name.
    /// - `Vec<String>` - Normalized exact excluded path rules.
    /// - `Vec<String>` - Normalized segment-bounded excluded prefix rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled engine.
    fn from_validated(
        config: RequestCoalesceConfig,
        vary_headers: Vec<String>,
        tenant_header: Option<String>,
        normalized_paths: Vec<String>,
        normalized_prefixes: Vec<String>,
    ) -> Self {
        let mask: u8 = config.get_allowed_methods_mask();
        let overflow_status: usize = config.get_overflow_status();
        let overflow_content_type: String = config.get_overflow_content_type().trim().to_owned();
        let overflow_body: Vec<u8> = config.get_overflow_body().as_bytes().to_vec();
        let overflow_retry_after: Option<String> =
            config.try_get_overflow_retry_after_secs().map(|secs: u64| {
                let mut buf: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
                    [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
                format_usize_stack(secs as usize, &mut buf).to_owned()
            });
        let frozen_overflow_h1_full: Vec<u8> = build_frozen_overflow_wire(
            overflow_status,
            overflow_content_type.as_str(),
            overflow_body.as_slice(),
            overflow_retry_after.as_deref(),
            false,
        );
        let frozen_overflow_h1_head: Vec<u8> = build_frozen_overflow_wire(
            overflow_status,
            overflow_content_type.as_str(),
            overflow_body.as_slice(),
            overflow_retry_after.as_deref(),
            true,
        );
        let wait_timeout: Option<Duration> = if config.get_wait_timeout_ms() == 0 {
            None
        } else {
            Some(Duration::from_millis(config.get_wait_timeout_ms()))
        };
        let share_window: Option<Duration> = if config.get_share_window_ms() == 0 {
            None
        } else {
            Some(Duration::from_millis(config.get_share_window_ms()))
        };
        let shards_array: SingleflightShardArray = from_fn(|_: usize| SingleflightShard::default());
        let telemetry: TelemetryStripeArray =
            from_fn(|_: usize| RequestCoalesceTelemetryStripe::default());
        let inner: RequestCoalesceEngineInner = RequestCoalesceEngineInner {
            enabled: config.get_enabled(),
            allowed_methods_mask: mask,
            include_query: config.get_include_query(),
            vary_headers,
            tenant_header,
            max_waiters_per_key: config.get_max_waiters_per_key(),
            overflow_policy: config.get_overflow_policy(),
            max_inflight_keys: config.get_max_inflight_keys(),
            max_body_bytes: config.get_max_body_bytes(),
            wait_timeout,
            share_window,
            excluded_paths: ExactPathTable::compile(normalized_paths),
            excluded_prefixes: PrefixExclusionTable::compile(normalized_prefixes),
            skip_on_authorization: config.get_skip_on_authorization(),
            skip_on_cookie: config.get_skip_on_cookie(),
            skip_on_no_cache: config.get_skip_on_no_cache(),
            status_policy: config.get_status_policy(),
            emit_headers: config.get_emit_headers(),
            monitor_only: config.get_monitor_only(),
            overflow_status,
            overflow_content_type,
            overflow_body,
            overflow_retry_after,
            frozen_overflow_h1_full,
            frozen_overflow_h1_head,
            active_inflight_keys: AtomicUsize::new(0),
            shards: Box::new(shards_array),
            telemetry,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Compiles one of the five enterprise presets directly into a [`RequestCoalesceEngine`].
    ///
    /// # Arguments
    ///
    /// - `RequestCoalescePreset` - Enterprise preset identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled engine.
    #[must_use]
    pub fn from_preset(preset: RequestCoalescePreset) -> Self {
        let config: RequestCoalesceConfig = RequestCoalesceConfig::from_preset(preset);
        let vary_headers: Vec<String> = config.get_vary_headers().clone();
        let tenant_header: Option<String> = config.try_get_tenant_header().clone();
        let normalized_paths: Vec<String> = config.get_excluded_paths().clone();
        let normalized_prefixes: Vec<String> = config.get_excluded_prefixes().clone();
        Self::from_validated(
            config,
            vary_headers,
            tenant_header,
            normalized_paths,
            normalized_prefixes,
        )
    }

    /// Clears all cached micro-TTL shared response window entries across all 64 shards.
    pub fn clear_shared_window(&self) {
        let Self { inner } = self;
        for shard in inner.shards.iter() {
            let mut guard: MutexGuard<'_, SingleflightShardState> =
                shard.state.lock().unwrap_or_else(PoisonError::into_inner);
            guard.shared_window.clear();
        }
    }

    /// Aggregates lock-free telemetry across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `RequestCoalesceStats` - Point-in-time aggregated telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> RequestCoalesceStats {
        let Self { inner } = self;
        let mut stats: RequestCoalesceStats = RequestCoalesceStats {
            active_inflight_keys: inner.active_inflight_keys.load(Ordering::Relaxed),
            ..RequestCoalesceStats::default()
        };
        for stripe in inner.telemetry.iter() {
            stats.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            stats.total_responses += stripe.total_responses.load(Ordering::Relaxed);
            stats.leader_requests += stripe.leader_requests.load(Ordering::Relaxed);
            stats.follower_coalesced += stripe.follower_coalesced.load(Ordering::Relaxed);
            stats.shared_window_hits += stripe.shared_window_hits.load(Ordering::Relaxed);
            stats.bypass_disabled += stripe.bypass_disabled.load(Ordering::Relaxed);
            stats.bypass_excluded += stripe.bypass_excluded.load(Ordering::Relaxed);
            stats.bypass_method += stripe.bypass_method.load(Ordering::Relaxed);
            stats.bypass_private_header += stripe.bypass_private_header.load(Ordering::Relaxed);
            stats.bypass_cache_control += stripe.bypass_cache_control.load(Ordering::Relaxed);
            stats.bypass_inflight_cap += stripe.bypass_inflight_cap.load(Ordering::Relaxed);
            stats.waiter_overflow_bypass += stripe.waiter_overflow_bypass.load(Ordering::Relaxed);
            stats.waiter_overflow_rejected +=
                stripe.waiter_overflow_rejected.load(Ordering::Relaxed);
            stats.follower_timeouts += stripe.follower_timeouts.load(Ordering::Relaxed);
            stats.leader_aborted += stripe.leader_aborted.load(Ordering::Relaxed);
            stats.body_too_large_skips += stripe.body_too_large_skips.load(Ordering::Relaxed);
            stats.status_ineligible_skips += stripe.status_ineligible_skips.load(Ordering::Relaxed);
            stats.monitor_only_observed += stripe.monitor_only_observed.load(Ordering::Relaxed);
        }
        stats
    }

    /// Resets all 32 telemetry stripe counters to zero (live `active_inflight_keys` is preserved).
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.total_responses.store(0, Ordering::Relaxed);
            stripe.leader_requests.store(0, Ordering::Relaxed);
            stripe.follower_coalesced.store(0, Ordering::Relaxed);
            stripe.shared_window_hits.store(0, Ordering::Relaxed);
            stripe.bypass_disabled.store(0, Ordering::Relaxed);
            stripe.bypass_excluded.store(0, Ordering::Relaxed);
            stripe.bypass_method.store(0, Ordering::Relaxed);
            stripe.bypass_private_header.store(0, Ordering::Relaxed);
            stripe.bypass_cache_control.store(0, Ordering::Relaxed);
            stripe.bypass_inflight_cap.store(0, Ordering::Relaxed);
            stripe.waiter_overflow_bypass.store(0, Ordering::Relaxed);
            stripe.waiter_overflow_rejected.store(0, Ordering::Relaxed);
            stripe.follower_timeouts.store(0, Ordering::Relaxed);
            stripe.leader_aborted.store(0, Ordering::Relaxed);
            stripe.body_too_large_skips.store(0, Ordering::Relaxed);
            stripe.status_ineligible_skips.store(0, Ordering::Relaxed);
            stripe.monitor_only_observed.store(0, Ordering::Relaxed);
        }
    }

    /// Evaluates incoming request eligibility and attempts lock-free/single-shard leader acquisition.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `RequestIngressAction` - Synchronous continuation, micro-TTL hit, leader wait, or overflow reject.
    pub(crate) fn evaluate_request_ingress(&self, ctx: &mut Context) -> RequestIngressAction {
        let Self { inner } = self;
        let stripe: &RequestCoalesceTelemetryStripe = inner.telemetry_stripe();
        let _: u64 = stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.bypass_disabled.fetch_add(1, Ordering::Relaxed);
            write_summary_in_place(
                ctx,
                RequestCoalesceDecision::BypassDisabled,
                COALESCE_STATUS_BYPASS,
                0,
                0,
                SUMMARY_FLAG_BYPASSED,
            );
            return RequestIngressAction::SyncContinue;
        }
        let manual_bypass: bool =
            find_summary_ref(ctx).is_some_and(|existing: &RequestCoalesceSummary| {
                existing.get_decision() == RequestCoalesceDecision::BypassManual
            });
        if manual_bypass {
            let _: u64 = stripe.bypass_excluded.fetch_add(1, Ordering::Relaxed);
            inner.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassManual,
                COALESCE_STATUS_BYPASS,
                0,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        let request: &Request = ctx.get_request();
        let bit: u8 = method_bit(request.get_method());
        if (inner.allowed_methods_mask & bit) == 0 {
            let _: u64 = stripe.bypass_method.fetch_add(1, Ordering::Relaxed);
            inner.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassMethod,
                COALESCE_STATUS_BYPASS,
                0,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        let path: &str = request.get_path().as_str();
        let excluded_exact: bool = inner.excluded_paths.contains(path);
        let excluded_prefix: bool = !excluded_exact && inner.excluded_prefixes.matches(path);
        if excluded_exact || excluded_prefix {
            let _: u64 = stripe.bypass_excluded.fetch_add(1, Ordering::Relaxed);
            inner.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassExcludedPath,
                COALESCE_STATUS_BYPASS,
                0,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        let headers: &RequestHeaders = request.get_headers();
        let has_auth: bool =
            inner.skip_on_authorization && find_req_header_values(headers, AUTHORIZATION).is_some();
        let has_cookie: bool =
            inner.skip_on_cookie && find_req_header_values(headers, COOKIE).is_some();
        if has_auth || has_cookie {
            let _: u64 = stripe.bypass_private_header.fetch_add(1, Ordering::Relaxed);
            inner.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassAuthOrCookie,
                COALESCE_STATUS_BYPASS,
                0,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        if inner.skip_on_no_cache && request_has_no_cache(headers) {
            let _: u64 = stripe.bypass_cache_control.fetch_add(1, Ordering::Relaxed);
            inner.record_bypass_state(
                ctx,
                RequestCoalesceDecision::BypassCacheControl,
                COALESCE_STATUS_BYPASS,
                0,
                false,
            );
            return RequestIngressAction::SyncContinue;
        }
        let mut stack_key: [MaybeUninit<u8>; STACK_KEY_CAP] =
            [const { MaybeUninit::uninit() }; STACK_KEY_CAP];
        if let Some(key_len) = try_write_composite_key_stack(
            request,
            inner.include_query,
            inner.vary_headers.as_slice(),
            inner.tenant_header.as_deref(),
            &mut stack_key,
        ) {
            // SAFETY: `try_write_composite_key_stack` initialized exactly `0..key_len` bytes.
            let key_slice: &[u8] =
                unsafe { from_raw_parts(stack_key.as_ptr().cast::<u8>(), key_len) };
            let key_hash: u64 = hash_key_bytes(key_slice);
            return inner.coordinate_shard_with_key(ctx, stripe, key_hash, key_slice);
        }
        let (key_hash, key_bytes): (u64, Vec<u8>) = build_composite_key(
            request,
            inner.include_query,
            inner.vary_headers.as_slice(),
            inner.tenant_header.as_deref(),
        );
        inner.coordinate_shard_with_key(ctx, stripe, key_hash, key_bytes.as_slice())
    }

    /// Zero-future synchronous request fast path invoked by [`RequestCoalesceRequestHook::try_handle_sync`].
    ///
    /// Executes bypasses, monitor-only observations, and uncontested leader acquisitions entirely synchronously
    /// without constructing an async future; stages follower waits, micro-TTL sends, or overflow rejections for `handle`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for bypass/monitor/leader, or `None` when async waiting/sending is required.
    #[inline]
    pub(crate) fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        match self.evaluate_request_ingress(ctx) {
            RequestIngressAction::SyncContinue => Some(Status::Continue),
            pending => {
                stash_pending_action(ctx, pending);
                None
            }
        }
    }

    /// Executes the full asynchronous request coalescing flow for followers, micro-TTL hits, and overflow rejections.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when answered as follower/micro-TTL/overflow, or [`Status::Continue`] for leader/bypass/timeout.
    pub async fn process_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let action: RequestIngressAction =
            take_pending_action(ctx).unwrap_or_else(|| self.evaluate_request_ingress(ctx));
        match action {
            RequestIngressAction::SyncContinue => Status::Continue,
            RequestIngressAction::ServeSharedWindow(shared_resp, key_hash) => {
                self.send_coalesced_response(stream, ctx, &shared_resp, key_hash, 0, true)
                    .await;
                Status::Reject
            }
            RequestIngressAction::RejectOverflow(key_hash) => {
                self.send_overflow_rejection(stream, ctx, key_hash).await;
                Status::Reject
            }
            RequestIngressAction::AwaitLeader(leader_entry, key_hash) => {
                self.await_leader_response(stream, ctx, &leader_entry, key_hash)
                    .await
            }
        }
    }

    /// Awaits the leader's broadcast notification (bounded by `wait_timeout`) and sends the shared response.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&InflightEntry` - Shared leader singleflight slot.
    /// - `u64` - 64-bit composite key hash.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when answered from leader, or [`Status::Continue`] on bypass/timeout.
    pub(crate) async fn await_leader_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        leader_entry: &InflightEntry,
        key_hash: u64,
    ) -> Status {
        let Self { inner } = self;
        let outcome: Option<SharedResponseOutcome> = loop {
            let notified: Notified<'_> = leader_entry.notify.notified();
            let ready: Option<SharedResponseOutcome> = {
                let guard: MutexGuard<'_, Option<SharedResponseOutcome>> = leader_entry
                    .outcome
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.clone()
            };
            if let Some(result) = ready {
                break Some(result);
            }
            match inner.wait_timeout {
                Some(limit) => {
                    if timeout(limit, notified).await.is_err() {
                        break None;
                    }
                }
                None => {
                    notified.await;
                }
            }
        };
        let stripe: &RequestCoalesceTelemetryStripe = inner.telemetry_stripe();
        match outcome {
            Some(SharedResponseOutcome::Shared(shared_resp)) => {
                let waiters: usize = leader_entry.waiters.load(Ordering::Relaxed);
                let _: u64 = stripe.follower_coalesced.fetch_add(1, Ordering::Relaxed);
                self.send_coalesced_response(stream, ctx, &shared_resp, key_hash, waiters, false)
                    .await;
                Status::Reject
            }
            Some(SharedResponseOutcome::BypassLeader) => {
                inner.record_bypass_state(
                    ctx,
                    RequestCoalesceDecision::BypassWaiterOverflow,
                    COALESCE_STATUS_BYPASS,
                    key_hash,
                    false,
                );
                Status::Continue
            }
            None => {
                let _: u64 = stripe.follower_timeouts.fetch_add(1, Ordering::Relaxed);
                inner.record_bypass_state(
                    ctx,
                    RequestCoalesceDecision::FollowerTimeout,
                    COALESCE_STATUS_TIMEOUT,
                    key_hash,
                    false,
                );
                Status::Continue
            }
        }
    }

    /// Populates `ctx` with the shared response snapshot, stamps diagnostic headers, and writes it to `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&CoalescedResponse` - Shared leader response snapshot.
    /// - `u64` - Composite key hash.
    /// - `usize` - Coalesced waiter count reported in `X-Coalesce-Waiters`.
    /// - `bool` - `true` for micro-TTL shared window hits, `false` for in-flight followers.
    async fn send_coalesced_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        shared_resp: &CoalescedResponse,
        key_hash: u64,
        waiters: usize,
        shared_window: bool,
    ) {
        let Self { inner } = self;
        let decision: RequestCoalesceDecision = if shared_window {
            RequestCoalesceDecision::SharedWindowHit
        } else {
            RequestCoalesceDecision::Follower
        };
        let flags: u8 = if shared_window {
            SUMMARY_FLAG_COALESCED | SUMMARY_FLAG_SHARED_WINDOW
        } else {
            SUMMARY_FLAG_COALESCED
        };
        write_summary_in_place(
            ctx,
            decision,
            COALESCE_STATUS_FOLLOWER,
            key_hash,
            waiters,
            flags,
        );
        let response: &mut Response = ctx.get_mut_response();
        apply_coalesced_response(response, shared_resp);
        if inner.emit_headers {
            stamp_coalesce_headers(response, COALESCE_STATUS_FOLLOWER, waiters);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Emits a precompiled frozen HTTP/1.1 overflow rejection frame (with HTTP/2 and HTTP/3 fallback).
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Composite key hash.
    async fn send_overflow_rejection(&self, stream: &mut Stream, ctx: &mut Context, key_hash: u64) {
        let Self { inner } = self;
        write_summary_in_place(
            ctx,
            RequestCoalesceDecision::RejectedOverflow,
            COALESCE_STATUS_OVERFLOW,
            key_hash,
            0,
            SUMMARY_FLAG_BLOCKED,
        );
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        let is_head: bool = ctx.get_request().get_method().is_head();
        if is_h11 {
            let wire: &[u8] = if is_head {
                inner.frozen_overflow_h1_head.as_slice()
            } else {
                inner.frozen_overflow_h1_full.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .clear_headers()
            .set_status_code(inner.overflow_status)
            .set_reason_phrase(overflow_reason_phrase(inner.overflow_status))
            .set_header(CONTENT_TYPE, inner.overflow_content_type.as_str())
            .set_body(inner.overflow_body.clone());
        if let Some(retry_after) = inner.overflow_retry_after.as_deref() {
            let _: &mut Response = response.set_header(RETRY_AFTER, retry_after);
        }
        let mut len_buf: [MaybeUninit<u8>; DECIMAL_STACK_CAP] =
            [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let len_str: &str = format_usize_stack(inner.overflow_body.len(), &mut len_buf);
        let _: &mut Response = response.set_header(CONTENT_LENGTH, len_str);
        if inner.emit_headers {
            stamp_coalesce_headers(response, COALESCE_STATUS_OVERFLOW, 0);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Finalizes a leader response (publishing to waiting followers and optional micro-TTL share window)
    /// and stamps `X-Coalesce-Status` / `X-Coalesce-Waiters` diagnostic headers.
    ///
    /// Publishes any active leader response snapshot and stamps diagnostic headers in place without cloning the summary.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub(crate) fn finalize_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        let stripe: &RequestCoalesceTelemetryStripe = inner.telemetry_stripe();
        let _: u64 = stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            return;
        }
        let Some(state) = take_request_state(ctx) else {
            return;
        };
        if let Some(guard) = state.leader_guard.as_ref() {
            let _: bool = guard.completed.swap(true, Ordering::AcqRel);
            inner.remove_inflight_entry(guard.key_hash, &guard.entry);
            let waiters: usize = guard.entry.waiters.load(Ordering::Acquire);
            let response_ref: &Response = ctx.get_response();
            let status_code: usize = response_ref.get_status_code();
            let body_len: usize = response_ref.get_body().len();
            let status_ok: bool = status_is_shareable(inner.status_policy, status_code);
            let body_ok: bool = body_len <= inner.max_body_bytes;
            if status_ok && body_ok {
                if waiters > 0 || inner.share_window.is_some() {
                    let snapshot: Arc<CoalescedResponse> = capture_coalesced_response(response_ref);
                    if let Some(window) = inner.share_window {
                        inner.store_shared_window(
                            guard.key_hash,
                            guard.entry.key_bytes.clone(),
                            Arc::clone(&snapshot),
                            window,
                        );
                    }
                    if waiters > 0 {
                        inner
                            .publish_outcome(&guard.entry, SharedResponseOutcome::Shared(snapshot));
                    }
                }
            } else {
                if !status_ok {
                    let _: u64 = stripe
                        .status_ineligible_skips
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    let _: u64 = stripe.body_too_large_skips.fetch_add(1, Ordering::Relaxed);
                }
                if waiters > 0 {
                    inner.publish_outcome(&guard.entry, SharedResponseOutcome::BypassLeader);
                }
            }
            if state.stamp_response {
                stamp_coalesce_headers(ctx.get_mut_response(), COALESCE_STATUS_LEADER, waiters);
            }
            write_summary_in_place(
                ctx,
                RequestCoalesceDecision::Leader,
                COALESCE_STATUS_LEADER,
                guard.key_hash,
                waiters,
                0,
            );
            return;
        }
        if state.stamp_response {
            stamp_coalesce_headers(ctx.get_mut_response(), state.status_label, 0);
        }
    }

    /// Finalizes a leader response (publishing to waiting followers and optional micro-TTL share window)
    /// and stamps `X-Coalesce-Status` / `X-Coalesce-Waiters` diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `RequestCoalesceSummary` - Finalized per-request summary.
    pub fn evaluate_response(&self, ctx: &mut Context) -> RequestCoalesceSummary {
        self.finalize_response(ctx);
        find_summary_ref(ctx).cloned().unwrap_or_default()
    }

    /// Zero-future synchronous response fast path invoked by [`RequestCoalesceResponseHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    pub(crate) fn process_response_sync(&self, ctx: &mut Context) -> Option<Status> {
        self.finalize_response(ctx);
        Some(Status::Continue)
    }
}

/// Inherent implementation of [`RequestCoalescePlugin`].
impl RequestCoalescePlugin {
    /// Compiles and installs the process-wide [`RequestCoalesceEngine`] singleton.
    ///
    /// # Arguments
    ///
    /// - `RequestCoalesceConfig` - Declarative singleflight coalescing configuration.
    ///
    /// # Returns
    ///
    /// - `Result<RequestCoalesceEngine, RequestCoalesceError>` - Installed engine handle, or validation/duplicate-init error.
    pub fn init(
        config: RequestCoalesceConfig,
    ) -> Result<RequestCoalesceEngine, RequestCoalesceError> {
        let engine: RequestCoalesceEngine = RequestCoalesceEngine::new(config)?;
        match GLOBAL_ENGINE.set(engine.clone()) {
            Ok(()) => Ok(engine),
            Err(_) => Err(RequestCoalesceError::AlreadyInitialized),
        }
    }

    /// Returns a cloned handle to the globally installed [`RequestCoalesceEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<RequestCoalesceEngine>` - Installed global engine handle.
    #[inline]
    pub fn engine() -> Option<RequestCoalesceEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Retrieves the per-request [`RequestCoalesceSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<RequestCoalesceSummary>` - Recorded summary for the active request.
    #[inline]
    pub fn summary(ctx: &Context) -> Option<RequestCoalesceSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Marks the active request to bypass singleflight coalescing.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn bypass_request(ctx: &mut Context) {
        write_summary_in_place(
            ctx,
            RequestCoalesceDecision::BypassManual,
            COALESCE_STATUS_BYPASS,
            0,
            0,
            SUMMARY_FLAG_BYPASSED,
        );
    }

    /// Returns aggregated telemetry counters from the globally installed engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `RequestCoalesceStats` - Aggregated global telemetry snapshot.
    #[inline]
    pub fn stats() -> RequestCoalesceStats {
        match GLOBAL_ENGINE.get() {
            Some(engine) => engine.stats(),
            None => RequestCoalesceStats::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`RequestCoalesceRequestHook`] (`#[request_middleware(-165)]`).
impl ServerHook for RequestCoalesceRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path for bypass, skip, excluded, monitor-only, and disabled traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when bypassed/uninitialized, or `None` for singleflight coordination.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Executes singleflight coordination asynchronously when follower waiting, micro-TTL serving, or overflow rejection may occur.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when answered as follower/micro-TTL/overflow, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`RequestCoalesceResponseHook`] (`#[response_middleware(-1)]`).
impl ServerHook for RequestCoalesceResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path publishing leader responses and stamping diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_response_sync(ctx)
    }

    /// Executes the response hook asynchronously when invoked directly outside the inline sync fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        let _: RequestCoalesceSummary = engine.evaluate_response(ctx);
        Status::Continue
    }
}
