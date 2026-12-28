use super::*;

/// Formats [`ReplayGuardError`] as a human-readable diagnostic string.
impl Display for ReplayGuardError {
    /// Writes a human-readable description of the anti-replay configuration or lifecycle error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHeaderName(name) => {
                write!(f, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}")
            }
            Self::InvalidHeaderValue(val) => {
                write!(f, "{ERR_INVALID_HEADER_VALUE_PREFIX}{val}")
            }
            Self::InvalidPath(path) => {
                write!(f, "{ERR_INVALID_PATH_PREFIX}{path}")
            }
            Self::InvalidNonceBounds => f.write_str(ERR_INVALID_NONCE_BOUNDS),
            Self::InvalidWindowOrCapacity => f.write_str(ERR_INVALID_WINDOW_OR_CAPACITY),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`ReplayGuardError`] as a standard error type.
impl Error for ReplayGuardError {}

/// Inherent helpers for [`ReplayGuardAction`].
impl ReplayGuardAction {
    /// Returns the canonical diagnostic header label corresponding to this action.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Static lowercase ASCII diagnostic label.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::Allowed => ACTION_LABEL_ALLOWED,
            Self::Bypassed => ACTION_LABEL_BYPASSED,
            Self::MonitorViolation => ACTION_LABEL_MONITOR_VIOLATION,
            Self::RejectedBadRequest => ACTION_LABEL_REJECTED_BAD_REQUEST,
            Self::RejectedTimestamp => ACTION_LABEL_REJECTED_TIMESTAMP,
            Self::RejectedReplay => ACTION_LABEL_REJECTED_REPLAY,
        }
    }
}

/// Default enterprise configuration matching [`ReplayGuardPreset::StrictApiMutations`].
impl Default for ReplayGuardConfig {
    /// Constructs the default anti-replay configuration (`StrictApiMutations`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(ReplayGuardPreset::StrictApiMutations)
    }
}

/// Preset constructors and fluent builders for [`ReplayGuardConfig`].
impl ReplayGuardConfig {
    /// Builds a [`ReplayGuardConfig`] initialized from one of the five enterprise presets.
    ///
    /// # Arguments
    ///
    /// - `ReplayGuardPreset` - Selected preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Preconfigured anti-replay configuration.
    pub fn from_preset(preset: ReplayGuardPreset) -> Self {
        let base: Self = Self {
            enabled: true,
            monitor_only: false,
            protected_methods: METHOD_MASK_MUTATIONS,
            nonce_header: DEFAULT_NONCE_HEADER.to_owned(),
            timestamp_header: DEFAULT_TIMESTAMP_HEADER.to_owned(),
            nonce_format: NonceFormat::PrintableToken,
            min_nonce_len: DEFAULT_MIN_NONCE_LEN,
            max_nonce_len: DEFAULT_MAX_NONCE_LEN,
            timestamp_unit: TimestampUnit::Auto,
            max_age_secs: DEFAULT_MAX_AGE_SECS,
            max_future_skew_secs: DEFAULT_MAX_FUTURE_SKEW_SECS,
            max_tracked_nonces: DEFAULT_MAX_TRACKED_NONCES,
            scope: ReplayScope::ClientIp,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            emit_diagnostic_header: false,
            diagnostic_header: DEFAULT_DIAGNOSTIC_HEADER.to_owned(),
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            bad_request_body: DEFAULT_BAD_REQUEST_BODY.as_bytes().to_vec(),
            timestamp_body: DEFAULT_TIMESTAMP_BODY.as_bytes().to_vec(),
            replay_body: DEFAULT_REPLAY_BODY.as_bytes().to_vec(),
        };
        match preset {
            ReplayGuardPreset::StrictApiMutations => base,
            ReplayGuardPreset::PaymentHighAssurance => base
                .with_nonce_format(NonceFormat::Hex)
                .with_nonce_length_bounds(PAYMENT_MIN_NONCE_LEN, DEFAULT_MAX_NONCE_LEN)
                .with_timestamp_unit(TimestampUnit::Milliseconds)
                .with_max_age_secs(PAYMENT_MAX_AGE_SECS)
                .with_max_future_skew_secs(PAYMENT_MAX_FUTURE_SKEW_SECS)
                .with_emit_diagnostic_header(true),
            ReplayGuardPreset::WebhookAntiReplay => base
                .with_protected_methods(METHOD_BIT_POST)
                .with_nonce_length_bounds(WEBHOOK_MIN_NONCE_LEN, DEFAULT_MAX_NONCE_LEN)
                .with_timestamp_unit(TimestampUnit::Seconds)
                .with_max_future_skew_secs(WEBHOOK_MAX_FUTURE_SKEW_SECS)
                .with_scope(ReplayScope::None),
            ReplayGuardPreset::AuditOnly => base
                .with_monitor_only(true)
                .with_emit_diagnostic_header(true),
            ReplayGuardPreset::Disabled => base.with_enabled(false),
        }
    }

    /// Enables or disables anti-replay enforcement globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables non-blocking `monitor_only` violation auditing.
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Configures the bitmask of HTTP methods enforced by anti-replay validation.
    ///
    /// # Arguments
    ///
    /// - `u16` - Method bitmask (`METHOD_BIT_*` / `METHOD_MASK_*`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_protected_methods(mut self, protected_methods: u16) -> Self {
        self.set_protected_methods(protected_methods);
        self
    }

    /// Configures the request header carrying the cryptographic nonce.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name (case-insensitive; normalized to lowercase on compile).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nonce_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_nonce_header(header.into());
        self
    }

    /// Configures the request header carrying the Unix timestamp.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name (case-insensitive; normalized to lowercase on compile).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timestamp_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_timestamp_header(header.into());
        self
    }

    /// Configures the permitted ASCII character class for nonces.
    ///
    /// # Arguments
    ///
    /// - `NonceFormat` - Enforced ASCII format (`PrintableToken`, `Hex`, or `Base64Url`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nonce_format(mut self, format: NonceFormat) -> Self {
        self.set_nonce_format(format);
        self
    }

    /// Configures the inclusive byte length bounds `[min_len, max_len]` for incoming nonces.
    ///
    /// # Arguments
    ///
    /// - `usize` - Minimum required nonce length (`>= 1`).
    /// - `usize` - Maximum permitted nonce length (`<= MAX_ALLOWED_NONCE_LEN`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nonce_length_bounds(mut self, min_len: usize, max_len: usize) -> Self {
        self.set_min_nonce_len(min_len).set_max_nonce_len(max_len);
        self
    }

    /// Configures how numeric Unix timestamps are interpreted (`Auto`, `Seconds`, or `Milliseconds`).
    ///
    /// # Arguments
    ///
    /// - `TimestampUnit` - Timestamp unit mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_timestamp_unit(mut self, unit: TimestampUnit) -> Self {
        self.set_timestamp_unit(unit);
        self
    }

    /// Configures the maximum accepted age of a request timestamp in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum request age in seconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_age_secs(mut self, max_age_secs: u64) -> Self {
        self.set_max_age_secs(max_age_secs);
        self
    }

    /// Configures the maximum tolerated future clock skew in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum future clock skew in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_future_skew_secs(mut self, max_future_skew_secs: u64) -> Self {
        self.set_max_future_skew_secs(max_future_skew_secs);
        self
    }

    /// Configures the total tracked nonce capacity distributed across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Total tracked nonces (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_tracked_nonces(mut self, max_tracked_nonces: usize) -> Self {
        self.set_max_tracked_nonces(max_tracked_nonces);
        self
    }

    /// Configures the caller scoping strategy combined into the nonce digest.
    ///
    /// # Arguments
    ///
    /// - `ReplayScope` - Scoping dimension (`None`, `ClientIp`, or `Header(name)`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_scope(mut self, scope: ReplayScope) -> Self {
        self.set_scope(scope);
        self
    }

    /// Adds an exact request path excluded from anti-replay enforcement.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from anti-replay enforcement.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Enables or disables stamping the diagnostic response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Diagnostic header emission flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Customizes the diagnostic response header name.
    ///
    /// # Arguments
    ///
    /// - `H` - Diagnostic header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_diagnostic_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_diagnostic_header(header.into());
        self
    }

    /// Customizes the `Content-Type` header emitted on `400`/`401`/`409` rejection responses.
    ///
    /// # Arguments
    ///
    /// - `C` - Content-Type header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_content_type<C>(mut self, content_type: C) -> Self
    where
        C: Into<String>,
    {
        self.set_reject_content_type(content_type.into());
        self
    }

    /// Customizes the response bodies emitted on `400`, `401`, and `409` rejections.
    ///
    /// # Arguments
    ///
    /// - `B1` - `400 Bad Request` body bytes.
    /// - `B2` - `401 Unauthorized` timestamp window body bytes.
    /// - `B3` - `409 Conflict` replay body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_bodies<B1, B2, B3>(
        mut self,
        bad_request_body: B1,
        timestamp_body: B2,
        replay_body: B3,
    ) -> Self
    where
        B1: Into<Vec<u8>>,
        B2: Into<Vec<u8>>,
        B3: Into<Vec<u8>>,
    {
        self.set_bad_request_body(bad_request_body.into())
            .set_timestamp_body(timestamp_body.into())
            .set_replay_body(replay_body.into());
        self
    }
}

/// Open-addressed O(1) index helpers for [`ReplayShardTable`].
impl ReplayShardTable {
    /// Creates an empty shard table sized for `per_shard_cap`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entries retained in this shard.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty O(1) indexed shard table.
    pub(crate) fn new(per_shard_cap: usize) -> Self {
        let initial_cap: usize = per_shard_cap.min(64);
        Self {
            entries: Vec::with_capacity(initial_cap),
            index: Vec::new(),
            min_expires_at_ms: u64::MAX,
            last_inserted_ms: 0,
            last_ttl_ms: 0,
            fifo_head: 0,
            is_monotonic: true,
        }
    }

    /// Ensures the open-addressed index table is sized at least `2x` `target_entries`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Expected entry count requiring O(1) hash indexing.
    #[inline]
    fn ensure_index(&mut self, target_entries: usize) {
        let desired: usize = (target_entries.saturating_mul(2))
            .max(16)
            .next_power_of_two();
        let current_len: usize = {
            let Self { index, .. } = self;
            index.len()
        };
        if current_len >= desired {
            return;
        }
        self.rebuild_index(desired);
    }

    /// Rebuilds the power-of-two open-addressed index from `self.entries`.
    ///
    /// # Arguments
    ///
    /// - `usize` - New power-of-two index table length.
    #[cold]
    #[inline(never)]
    fn rebuild_index(&mut self, new_len: usize) {
        let Self { entries, index, .. } = self;
        index.clear();
        index.resize(new_len, 0);
        let mask: usize = new_len - 1;
        for (slot, entry) in entries.iter().enumerate() {
            let mut p: usize = ((entry.key_hash >> 7) as usize) & mask;
            while index[p] != 0 {
                p = (p + 1) & mask;
            }
            index[p] = (slot + 1) as u32;
        }
    }

    /// Looks up `key_hash` in `O(1)` time via the open-addressed index.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit scoped nonce digest.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Slot index in `entries`, if present.
    #[inline(always)]
    fn lookup(&self, key_hash: u64) -> Option<usize> {
        let Self { entries, index, .. } = self;
        if index.is_empty() {
            return None;
        }
        let mask: usize = index.len() - 1;
        let mut p: usize = ((key_hash >> 7) as usize) & mask;
        loop {
            let slot_plus_1: u32 = index[p];
            if slot_plus_1 == 0 {
                return None;
            }
            let slot: usize = (slot_plus_1 - 1) as usize;
            if entries[slot].key_hash == key_hash {
                return Some(slot);
            }
            p = (p + 1) & mask;
        }
    }

    /// Inserts `(key_hash, slot)` into the open-addressed index.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit scoped nonce digest.
    /// - `usize` - Target slot index in `entries`.
    #[inline(always)]
    fn index_insert(&mut self, key_hash: u64, slot: usize) {
        let Self { index, .. } = self;
        let mask: usize = index.len() - 1;
        let mut p: usize = ((key_hash >> 7) as usize) & mask;
        while index[p] != 0 {
            p = (p + 1) & mask;
        }
        index[p] = (slot + 1) as u32;
    }

    /// Removes `(old_hash, slot)` from the open-addressed index using Knuth backward-shift deletion.
    ///
    /// # Arguments
    ///
    /// - `u64` - Existing key hash stored at `slot`.
    /// - `usize` - Slot index in `entries` being overwritten.
    #[inline(always)]
    fn index_remove(&mut self, old_hash: u64, slot: usize) {
        let Self { entries, index, .. } = self;
        let mask: usize = index.len() - 1;
        let target: u32 = (slot + 1) as u32;
        let mut p: usize = ((old_hash >> 7) as usize) & mask;
        while index[p] != target {
            p = (p + 1) & mask;
        }
        let mut hole: usize = p;
        let mut next: usize = (hole + 1) & mask;
        while index[next] != 0 {
            let next_slot: usize = (index[next] - 1) as usize;
            let home: usize = ((entries[next_slot].key_hash >> 7) as usize) & mask;
            let dist_next: usize = next.wrapping_sub(home) & mask;
            let dist_hole: usize = hole.wrapping_sub(home) & mask;
            if dist_hole < dist_next {
                index[hole] = index[next];
                hole = next;
            }
            next = (next + 1) & mask;
        }
        index[hole] = 0;
    }

    /// Recomputes `min_expires_at_ms` across `entries`.
    #[cold]
    #[inline(never)]
    fn recompute_min_expires(&mut self) {
        let Self {
            entries,
            min_expires_at_ms,
            ..
        } = self;
        let mut min_exp: u64 = u64::MAX;
        for e in entries.iter() {
            if e.expires_at_ms < min_exp {
                min_exp = e.expires_at_ms;
            }
        }
        *min_expires_at_ms = min_exp;
    }
}

/// Inherent implementation of [`ReplayShard`].
impl ReplayShard {
    /// Creates an empty shard with pre-allocated initial capacity bounded cleanly.
    ///
    /// # Arguments
    ///
    /// - `usize` - Per-shard entry cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized shard.
    pub(crate) fn new(per_shard_cap: usize) -> Self {
        Self {
            entries: Mutex::new(ReplayShardTable::new(per_shard_cap)),
        }
    }

    /// Checks whether `key_hash` is currently active in O(1), otherwise records it with lazy TTL expiration and oldest-slot eviction.
    ///
    /// # Arguments
    ///
    /// - `u64` - Non-zero 64-bit scoped nonce digest.
    /// - `u64` - Current Unix timestamp in milliseconds.
    /// - `u64` - Retention TTL in milliseconds.
    /// - `usize` - Maximum tracked entries in this shard.
    ///
    /// # Returns
    ///
    /// - `ShardInsertOutcome` - `(is_replay, evicted_live_entry)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn check_and_insert(
        &self,
        key_hash: u64,
        now_ms: u64,
        ttl_ms: u64,
        per_shard_cap: usize,
    ) -> ShardInsertOutcome {
        let Self { entries } = self;
        let expires_at_ms: u64 = now_ms.saturating_add(ttl_ms);
        let mut table: MutexGuard<'_, ReplayShardTable> =
            entries.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(slot) = table.lookup(key_hash) {
            if now_ms < table.entries[slot].expires_at_ms {
                return (true, false);
            }
            table.entries[slot].expires_at_ms = expires_at_ms;
            table.entries[slot].inserted_at_ms = now_ms;
            table.is_monotonic = false;
            table.recompute_min_expires();
            return (false, false);
        }
        let fresh: ReplayNonceEntry = ReplayNonceEntry {
            key_hash,
            expires_at_ms,
            inserted_at_ms: now_ms,
        };
        if now_ms >= table.min_expires_at_ms {
            for slot in 0..table.entries.len() {
                if now_ms >= table.entries[slot].expires_at_ms {
                    let old_hash: u64 = table.entries[slot].key_hash;
                    table.index_remove(old_hash, slot);
                    table.entries[slot] = fresh;
                    table.index_insert(key_hash, slot);
                    table.is_monotonic = false;
                    table.recompute_min_expires();
                    return (false, false);
                }
            }
        }
        let cur_len: usize = table.entries.len();
        if cur_len < per_shard_cap {
            table.ensure_index(cur_len + 1);
            if cur_len == 0 {
                table.last_inserted_ms = now_ms;
                table.last_ttl_ms = ttl_ms;
                table.min_expires_at_ms = expires_at_ms;
            } else {
                if now_ms < table.last_inserted_ms || ttl_ms != table.last_ttl_ms {
                    table.is_monotonic = false;
                }
                table.last_inserted_ms = now_ms;
                if expires_at_ms < table.min_expires_at_ms {
                    table.min_expires_at_ms = expires_at_ms;
                }
            }
            table.entries.push(fresh);
            table.index_insert(key_hash, cur_len);
            return (false, false);
        }
        let evict_slot: usize = if table.is_monotonic
            && now_ms >= table.last_inserted_ms
            && ttl_ms == table.last_ttl_ms
        {
            let head: usize = table.fifo_head;
            table.fifo_head = if head + 1 >= per_shard_cap {
                0
            } else {
                head + 1
            };
            table.last_inserted_ms = now_ms;
            head
        } else {
            table.is_monotonic = false;
            let mut oldest_idx: usize = 0;
            let mut oldest_ts: u64 = u64::MAX;
            for (idx, e) in table.entries.iter().enumerate() {
                if e.inserted_at_ms < oldest_ts {
                    oldest_ts = e.inserted_at_ms;
                    oldest_idx = idx;
                }
            }
            oldest_idx
        };
        let old_hash: u64 = table.entries[evict_slot].key_hash;
        table.index_remove(old_hash, evict_slot);
        table.entries[evict_slot] = fresh;
        table.index_insert(key_hash, evict_slot);
        if table.is_monotonic {
            table.min_expires_at_ms = table.entries[table.fifo_head].expires_at_ms;
        } else {
            table.recompute_min_expires();
        }
        (false, true)
    }

    /// Removes all tracked nonce entries from this shard.
    pub(crate) fn clear(&self) {
        let Self { entries } = self;
        let mut table: MutexGuard<'_, ReplayShardTable> =
            entries.lock().unwrap_or_else(PoisonError::into_inner);
        table.entries.clear();
        table.index.fill(0);
        table.min_expires_at_ms = u64::MAX;
        table.last_inserted_ms = 0;
        table.last_ttl_ms = 0;
        table.fifo_head = 0;
        table.is_monotonic = true;
    }
}

/// Inherent implementation of [`ReplayGuardEngineInner`].
impl ReplayGuardEngineInner {
    /// Checks whether `path` matches any configured exact excluded path or segment-bounded prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` is excluded from anti-replay checks.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_small,
            excluded_set,
            excluded_first_mask,
            min_excluded_len,
            max_excluded_len,
            excluded_prefixes,
            excluded_prefix_mask,
            has_root_excluded_prefix,
            min_excluded_prefix_len,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_root_excluded_prefix {
            return true;
        }
        if plen >= *min_excluded_len && plen <= *max_excluded_len {
            let key_byte: u8 = if plen > 1 { pb[1] } else { pb[0] };
            if mask256_has(excluded_first_mask, key_byte) {
                if let Some(set) = excluded_set {
                    if set.contains(path) {
                        return true;
                    }
                } else {
                    for item in excluded_small.iter() {
                        if item.as_ref() == path {
                            return true;
                        }
                    }
                }
            }
        }
        if !excluded_prefixes.is_empty()
            && plen >= *min_excluded_prefix_len
            && mask256_has(excluded_prefix_mask, pb[1])
        {
            for pref in excluded_prefixes.iter() {
                if matches_segment_prefix(pb, pref.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }

    /// Records a validation violation into telemetry and computes the resulting [`ReplayGuardSummary`].
    ///
    /// # Arguments
    ///
    /// - `&ReplayTelemetryStripe` - Calling worker's atomic telemetry stripe.
    /// - `ReplayRejectReason` - Specific failure reason.
    /// - `Option<u64>` - Parsed timestamp in milliseconds, if available.
    /// - `u64` - Computed scoped nonce digest (`0` if rejected prior to hashing).
    ///
    /// # Returns
    ///
    /// - `ReplayGuardSummary` - Resulting enforcement or monitor-only summary.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn record_violation(
        &self,
        stripe: &ReplayTelemetryStripe,
        reason: ReplayRejectReason,
        timestamp_ms: Option<u64>,
        nonce_digest: u64,
    ) -> ReplayGuardSummary {
        let Self { monitor_only, .. } = self;
        let reject_action: ReplayGuardAction = if reason == ReplayRejectReason::NonceReplayed {
            stripe.rejected_replay.fetch_add(1, Ordering::Relaxed);
            ReplayGuardAction::RejectedReplay
        } else if reason == ReplayRejectReason::TimestampExpired
            || reason == ReplayRejectReason::TimestampInFuture
        {
            stripe.rejected_timestamp.fetch_add(1, Ordering::Relaxed);
            ReplayGuardAction::RejectedTimestamp
        } else {
            stripe.rejected_bad_request.fetch_add(1, Ordering::Relaxed);
            ReplayGuardAction::RejectedBadRequest
        };
        let action: ReplayGuardAction = if *monitor_only {
            stripe.monitored_violations.fetch_add(1, Ordering::Relaxed);
            ReplayGuardAction::MonitorViolation
        } else {
            reject_action
        };
        ReplayGuardSummary {
            action,
            reason,
            timestamp_ms,
            nonce_digest,
            monitor_only: *monitor_only,
        }
    }
}

/// Concise debug representation for [`ReplayGuardEngine`].
impl Debug for ReplayGuardEngine {
    /// Formats key compiled settings without dumping internal shards or telemetry stripes.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(DEBUG_FIELD_MONITOR_ONLY, &inner.monitor_only)
            .field(
                DEBUG_FIELD_MAX_AGE_SECS,
                &(inner.max_age_ms / MILLIS_PER_SEC),
            )
            .field(DEBUG_FIELD_PER_SHARD_CAP, &inner.per_shard_cap)
            .finish()
    }
}

/// Compilation, evaluation, response emission, and telemetry APIs for [`ReplayGuardEngine`].
impl ReplayGuardEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`ReplayGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `ReplayGuardConfig` - Declarative anti-replay configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ReplayGuardError>` - Compiled engine handle, or validation error.
    pub fn compile(config: ReplayGuardConfig) -> Result<Self, ReplayGuardError> {
        let enabled: bool = config.get_enabled();
        let monitor_only: bool = config.get_monitor_only();
        let protected_methods: u16 = config.get_protected_methods();
        let nonce_header_raw: &str = config.get_nonce_header().as_str();
        if !is_valid_header_name(nonce_header_raw) {
            return Err(ReplayGuardError::InvalidHeaderName(
                nonce_header_raw.to_owned(),
            ));
        }
        let timestamp_header_raw: &str = config.get_timestamp_header().as_str();
        if !is_valid_header_name(timestamp_header_raw) {
            return Err(ReplayGuardError::InvalidHeaderName(
                timestamp_header_raw.to_owned(),
            ));
        }
        let diagnostic_header_raw: &str = config.get_diagnostic_header().as_str();
        if !is_valid_header_name(diagnostic_header_raw) {
            return Err(ReplayGuardError::InvalidHeaderName(
                diagnostic_header_raw.to_owned(),
            ));
        }
        let reject_content_type_raw: &str = config.get_reject_content_type().as_str();
        if !is_valid_header_value(reject_content_type_raw) {
            return Err(ReplayGuardError::InvalidHeaderValue(
                reject_content_type_raw.to_owned(),
            ));
        }
        let min_nonce_len: usize = config.get_min_nonce_len();
        let max_nonce_len: usize = config.get_max_nonce_len();
        if min_nonce_len == 0
            || min_nonce_len > max_nonce_len
            || max_nonce_len > MAX_ALLOWED_NONCE_LEN
        {
            return Err(ReplayGuardError::InvalidNonceBounds);
        }
        let max_age_secs: u64 = config.get_max_age_secs();
        let max_tracked_nonces: usize = config.get_max_tracked_nonces();
        if max_age_secs == 0 || max_tracked_nonces == 0 {
            return Err(ReplayGuardError::InvalidWindowOrCapacity);
        }
        let scope: CompiledReplayScope = match config.get_scope() {
            ReplayScope::None => CompiledReplayScope::None,
            ReplayScope::ClientIp => CompiledReplayScope::ClientIp,
            ReplayScope::Header(hdr) => {
                if !is_valid_header_name(hdr.as_str()) {
                    return Err(ReplayGuardError::InvalidHeaderName(hdr.clone()));
                }
                CompiledReplayScope::Header(hdr.to_ascii_lowercase())
            }
        };
        let mut normalized_exact: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        let mut excluded_first_mask: [u64; 4] = [0u64; 4];
        let mut min_excluded_len: usize = usize::MAX;
        let mut max_excluded_len: usize = 0;
        for raw_path in config.get_excluded_paths().iter() {
            let norm: String = normalize_route_path(raw_path.as_str())?;
            let nb: &[u8] = norm.as_bytes();
            let key_byte: u8 = if nb.len() > 1 { nb[1] } else { nb[0] };
            mask256_set(&mut excluded_first_mask, key_byte);
            min_excluded_len = min_excluded_len.min(nb.len());
            max_excluded_len = max_excluded_len.max(nb.len());
            normalized_exact.push(norm);
        }
        let (excluded_small, excluded_set): CompiledExcludedPaths =
            compile_excluded_paths(normalized_exact);
        let mut normalized_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        let mut excluded_prefix_mask: [u64; 4] = [0u64; 4];
        let mut has_root_excluded_prefix: bool = false;
        let mut min_excluded_prefix_len: usize = usize::MAX;
        for raw_pref in config.get_excluded_prefixes().iter() {
            let norm: String = normalize_route_path(raw_pref.as_str())?;
            if norm.as_str() == ROOT_PATH {
                has_root_excluded_prefix = true;
            } else {
                let nb: &[u8] = norm.as_bytes();
                mask256_set(&mut excluded_prefix_mask, nb[1]);
                min_excluded_prefix_len = min_excluded_prefix_len.min(nb.len());
                normalized_prefixes.push(norm);
            }
        }
        normalized_prefixes.sort();
        normalized_prefixes.dedup();
        let excluded_prefixes: Box<[Box<str>]> = normalized_prefixes
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_exclusions: bool = has_root_excluded_prefix
            || !excluded_small.is_empty()
            || excluded_set.is_some()
            || !excluded_prefixes.is_empty();
        let max_age_ms: u64 = max_age_secs.saturating_mul(MILLIS_PER_SEC);
        let max_future_skew_ms: u64 = config
            .get_max_future_skew_secs()
            .saturating_mul(MILLIS_PER_SEC);
        let retention_ttl_ms: u64 = max_age_ms.saturating_add(max_future_skew_ms);
        let per_shard_cap: usize = max_tracked_nonces.div_ceil(REPLAY_SHARD_COUNT);
        let emit_diagnostic_header: bool = config.get_emit_diagnostic_header();
        let diagnostic_header: String = diagnostic_header_raw.to_ascii_lowercase();
        let diag_400: Option<(&str, &str)> = if emit_diagnostic_header {
            Some((
                diagnostic_header.as_str(),
                ACTION_LABEL_REJECTED_BAD_REQUEST,
            ))
        } else {
            None
        };
        let diag_401: Option<(&str, &str)> = if emit_diagnostic_header {
            Some((diagnostic_header.as_str(), ACTION_LABEL_REJECTED_TIMESTAMP))
        } else {
            None
        };
        let diag_409: Option<(&str, &str)> = if emit_diagnostic_header {
            Some((diagnostic_header.as_str(), ACTION_LABEL_REJECTED_REPLAY))
        } else {
            None
        };
        let bad_request_body: Vec<u8> = config.get_bad_request_body().clone();
        let timestamp_body: Vec<u8> = config.get_timestamp_body().clone();
        let replay_body: Vec<u8> = config.get_replay_body().clone();
        let (wire_400_full, wire_400_head): FrozenWirePair = build_frozen_reject_wires(
            HttpStatus::BadRequest,
            reject_content_type_raw,
            diag_400,
            bad_request_body.as_slice(),
        );
        let (wire_401_full, wire_401_head): FrozenWirePair = build_frozen_reject_wires(
            HttpStatus::Unauthorized,
            reject_content_type_raw,
            diag_401,
            timestamp_body.as_slice(),
        );
        let (wire_409_full, wire_409_head): FrozenWirePair = build_frozen_reject_wires(
            HttpStatus::Conflict,
            reject_content_type_raw,
            diag_409,
            replay_body.as_slice(),
        );
        let shards: Box<[ReplayShard; REPLAY_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| ReplayShard::new(per_shard_cap)));
        let telemetry: Box<[ReplayTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| ReplayTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ReplayGuardEngineInner {
                enabled,
                monitor_only,
                protected_methods,
                nonce_header_lower: nonce_header_raw.to_ascii_lowercase(),
                timestamp_header_lower: timestamp_header_raw.to_ascii_lowercase(),
                nonce_format: config.get_nonce_format(),
                min_nonce_len,
                max_nonce_len,
                timestamp_unit: config.get_timestamp_unit(),
                max_age_ms,
                max_future_skew_ms,
                retention_ttl_ms,
                per_shard_cap,
                scope,
                shards,
                has_exclusions,
                excluded_small,
                excluded_set,
                excluded_first_mask,
                min_excluded_len,
                max_excluded_len,
                excluded_prefixes,
                excluded_prefix_mask,
                has_root_excluded_prefix,
                min_excluded_prefix_len,
                emit_diagnostic_header,
                diagnostic_header,
                reject_content_type: reject_content_type_raw.to_owned(),
                bad_request_body,
                timestamp_body,
                replay_body,
                wire_400_full,
                wire_400_head,
                wire_401_full,
                wire_401_head,
                wire_409_full,
                wire_409_head,
                telemetry,
            }),
        })
    }

    /// Evaluates anti-replay rules against `ctx` using the current wall-clock Unix millisecond timestamp.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active Hyperlane connection stream (used for `ReplayScope::ClientIp`).
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `ReplayGuardSummary` - Recorded enforcement summary (also stashed in `ctx`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn evaluate(&self, stream: &Stream, ctx: &mut Context) -> ReplayGuardSummary {
        self.evaluate_at_ms(stream, ctx, current_unix_millis())
    }

    /// Evaluates anti-replay rules against `ctx` at an explicit Unix millisecond timestamp `now_ms`.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active Hyperlane connection stream (used for `ReplayScope::ClientIp`).
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Reference Unix epoch timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `ReplayGuardSummary` - Recorded enforcement summary (also stashed in `ctx`).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn evaluate_at_ms(
        &self,
        stream: &Stream,
        ctx: &mut Context,
        now_ms: u64,
    ) -> ReplayGuardSummary {
        self.evaluate_with_peer_at_ms(stream.get_peer_addr().ok(), ctx, now_ms)
    }

    /// Evaluates anti-replay rules against `ctx` using an explicit optional peer address and timestamp.
    ///
    /// Useful for deterministic unit tests and custom time or peer-address sources while executing
    /// the exact same production hot path as [`ReplayGuardEngine::evaluate`].
    ///
    /// # Arguments
    ///
    /// - `Option<SocketAddr>` - Peer socket address used when [`ReplayScope::ClientIp`] is active.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Reference Unix epoch timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `ReplayGuardSummary` - Recorded enforcement summary (also stashed in `ctx`).
    pub fn evaluate_with_peer_at_ms(
        &self,
        peer_addr: Option<SocketAddr>,
        ctx: &mut Context,
        now_ms: u64,
    ) -> ReplayGuardSummary {
        let Self { inner } = self;
        let stripe: &ReplayTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            let summary: ReplayGuardSummary = ReplayGuardSummary {
                action: ReplayGuardAction::Bypassed,
                reason: ReplayRejectReason::None,
                timestamp_ms: None,
                nonce_digest: 0,
                monitor_only: inner.monitor_only,
            };
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let req: &Request = ctx.get_request();
        let method_bit: u16 = method_to_bit(req.get_method());
        if (inner.protected_methods & method_bit) == 0
            || inner.is_path_excluded(req.get_path().as_str())
        {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            let summary: ReplayGuardSummary = ReplayGuardSummary {
                action: ReplayGuardAction::Bypassed,
                reason: ReplayRejectReason::None,
                timestamp_ms: None,
                nonce_digest: 0,
                monitor_only: inner.monitor_only,
            };
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let scope_hdr_name: Option<&str> = match &inner.scope {
            CompiledReplayScope::Header(name) => Some(name.as_str()),
            CompiledReplayScope::None | CompiledReplayScope::ClientIp => None,
        };
        let scanned: ScannedReplayHeaders<'_> = scan_replay_headers(
            req.get_headers(),
            inner.nonce_header_lower.as_str(),
            inner.timestamp_header_lower.as_str(),
            scope_hdr_name,
        );
        let nonce_trimmed: &str = match scanned.nonce {
            Some(raw) => trim_ascii_fast(raw),
            None => "",
        };
        if nonce_trimmed.is_empty() {
            let summary: ReplayGuardSummary =
                inner.record_violation(stripe, ReplayRejectReason::MissingNonce, None, 0);
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let nonce_bytes: &[u8] = nonce_trimmed.as_bytes();
        let nonce_len: usize = nonce_bytes.len();
        if nonce_len < inner.min_nonce_len
            || nonce_len > inner.max_nonce_len
            || !is_valid_nonce_bytes(nonce_bytes, inner.nonce_format)
        {
            let summary: ReplayGuardSummary =
                inner.record_violation(stripe, ReplayRejectReason::MalformedNonce, None, 0);
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let ts_raw: &str = match scanned.timestamp {
            Some(raw) => trim_ascii_fast(raw),
            None => "",
        };
        if ts_raw.is_empty() {
            let summary: ReplayGuardSummary =
                inner.record_violation(stripe, ReplayRejectReason::MissingTimestamp, None, 0);
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let Some(ts_ms) = parse_unix_timestamp_ms(ts_raw, inner.timestamp_unit) else {
            let summary: ReplayGuardSummary =
                inner.record_violation(stripe, ReplayRejectReason::MalformedTimestamp, None, 0);
            store_summary_reusing_slot(ctx, summary);
            return summary;
        };
        let oldest_valid_ms: u64 = now_ms.saturating_sub(inner.max_age_ms);
        if ts_ms < oldest_valid_ms {
            let summary: ReplayGuardSummary = inner.record_violation(
                stripe,
                ReplayRejectReason::TimestampExpired,
                Some(ts_ms),
                0,
            );
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let newest_valid_ms: u64 = now_ms.saturating_add(inner.max_future_skew_ms);
        if ts_ms > newest_valid_ms {
            let summary: ReplayGuardSummary = inner.record_violation(
                stripe,
                ReplayRejectReason::TimestampInFuture,
                Some(ts_ms),
                0,
            );
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let digest: u64 = match &inner.scope {
            CompiledReplayScope::None => compute_unscoped_nonce_hash(nonce_bytes),
            CompiledReplayScope::ClientIp => compute_ip_scoped_nonce_hash(peer_addr, nonce_bytes),
            CompiledReplayScope::Header(_) => {
                let scope_bytes: &[u8] = scanned
                    .scope_header
                    .map(|val: &str| trim_ascii_fast(val).as_bytes())
                    .unwrap_or(&[]);
                compute_scoped_nonce_hash(scope_bytes, nonce_bytes)
            }
        };
        let shard_idx: usize = ((digest >> 1) as usize) & REPLAY_SHARD_MASK;
        let (is_replay, evicted): ShardInsertOutcome = inner.shards[shard_idx].check_and_insert(
            digest,
            now_ms,
            inner.retention_ttl_ms,
            inner.per_shard_cap,
        );
        if evicted {
            stripe.cache_evictions.fetch_add(1, Ordering::Relaxed);
        }
        if is_replay {
            let summary: ReplayGuardSummary = inner.record_violation(
                stripe,
                ReplayRejectReason::NonceReplayed,
                Some(ts_ms),
                digest,
            );
            store_summary_reusing_slot(ctx, summary);
            return summary;
        }
        stripe.allowed.fetch_add(1, Ordering::Relaxed);
        let summary: ReplayGuardSummary = ReplayGuardSummary {
            action: ReplayGuardAction::Allowed,
            reason: ReplayRejectReason::None,
            timestamp_ms: Some(ts_ms),
            nonce_digest: digest,
            monitor_only: inner.monitor_only,
        };
        store_summary_reusing_slot(ctx, summary);
        summary
    }

    /// Stamps the optional diagnostic response header onto `ctx` when `emit_diagnostic_header` is enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the diagnostic header was stamped.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn apply_response_headers(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.emit_diagnostic_header {
            return false;
        }
        let Some(summary) = ReplayGuardPlugin::get_summary(ctx) else {
            return false;
        };
        let label: &'static str = summary.get_action().as_label();
        ctx.get_mut_response()
            .set_header(inner.diagnostic_header.as_str(), label);
        inner.telemetry[current_telemetry_stripe()]
            .diagnostic_headers_emitted
            .fetch_add(1, Ordering::Relaxed);
        true
    }

    /// Emits a frozen HTTP/1.1 (`full` or `HEAD`) or structured HTTP/2/HTTP/3 rejection response for `action`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `ReplayGuardAction` - Rejection action (`RejectedBadRequest`, `RejectedTimestamp`, or `RejectedReplay`).
    pub async fn send_reject_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        action: ReplayGuardAction,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match action {
                ReplayGuardAction::RejectedTimestamp => {
                    if is_head {
                        inner.wire_401_head.as_slice()
                    } else {
                        inner.wire_401_full.as_slice()
                    }
                }
                ReplayGuardAction::RejectedReplay => {
                    if is_head {
                        inner.wire_409_head.as_slice()
                    } else {
                        inner.wire_409_full.as_slice()
                    }
                }
                _ => {
                    if is_head {
                        inner.wire_400_head.as_slice()
                    } else {
                        inner.wire_400_full.as_slice()
                    }
                }
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let (status, body): (HttpStatus, &[u8]) = match action {
            ReplayGuardAction::RejectedTimestamp => {
                (HttpStatus::Unauthorized, inner.timestamp_body.as_slice())
            }
            ReplayGuardAction::RejectedReplay => {
                (HttpStatus::Conflict, inner.replay_body.as_slice())
            }
            _ => (HttpStatus::BadRequest, inner.bad_request_body.as_slice()),
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status.code())
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_str())
            .set_header(CACHE_CONTROL_HEADER, CACHE_CONTROL_NO_STORE)
            .set_body(body);
        if inner.emit_diagnostic_header {
            resp.set_header(inner.diagnostic_header.as_str(), action.as_label());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Clears all tracked nonces across all 64 shards.
    pub fn clear_replay_cache(&self) {
        let Self { inner } = self;
        for shard in inner.shards.iter() {
            shard.clear();
        }
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `ReplayGuardMetricsSnapshot` - Aggregated request, rejection, eviction, and header counters.
    pub fn metrics(&self) -> ReplayGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ReplayGuardMetricsSnapshot = ReplayGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.monitored_violations += stripe.monitored_violations.load(Ordering::Relaxed);
            snap.rejected_bad_request += stripe.rejected_bad_request.load(Ordering::Relaxed);
            snap.rejected_timestamp += stripe.rejected_timestamp.load(Ordering::Relaxed);
            snap.rejected_replay += stripe.rejected_replay.load(Ordering::Relaxed);
            snap.cache_evictions += stripe.cache_evictions.load(Ordering::Relaxed);
            snap.diagnostic_headers_emitted +=
                stripe.diagnostic_headers_emitted.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.allowed.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.monitored_violations.store(0, Ordering::Relaxed);
            stripe.rejected_bad_request.store(0, Ordering::Relaxed);
            stripe.rejected_timestamp.store(0, Ordering::Relaxed);
            stripe.rejected_replay.store(0, Ordering::Relaxed);
            stripe.cache_evictions.store(0, Ordering::Relaxed);
            stripe
                .diagnostic_headers_emitted
                .store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle, context lookup, and telemetry namespace for [`ReplayGuardPlugin`].
impl ReplayGuardPlugin {
    /// Compiles `config` and installs the global [`ReplayGuardEngine`] once for [`ReplayGuardRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `ReplayGuardConfig` - Declarative anti-replay configuration.
    ///
    /// # Returns
    ///
    /// - `Result<ReplayGuardEngine, ReplayGuardError>` - Installed engine handle, or validation/duplicate error.
    pub fn init(config: ReplayGuardConfig) -> Result<ReplayGuardEngine, ReplayGuardError> {
        let engine: ReplayGuardEngine = ReplayGuardEngine::compile(config)?;
        GLOBAL_REPLAY_GUARD_ENGINE
            .set(engine.clone())
            .map_err(|_| ReplayGuardError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether the process-wide [`ReplayGuardEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`ReplayGuardPlugin::init`] succeeds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn is_initialized() -> bool {
        GLOBAL_REPLAY_GUARD_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`ReplayGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ReplayGuardEngine>` - Global engine handle, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn engine() -> Option<ReplayGuardEngine> {
        GLOBAL_REPLAY_GUARD_ENGINE.get().cloned()
    }

    /// Reads the [`ReplayGuardSummary`] stored in `ctx` under [`REPLAY_GUARD_ATTR`], if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ReplayGuardSummary>` - Recorded summary, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn get_summary(ctx: &Context) -> Option<ReplayGuardSummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<ReplayGuardSummary>())
            .copied()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ReplayGuardMetricsSnapshot>` - Global telemetry snapshot, or `None`.
    pub fn metrics() -> Option<ReplayGuardMetricsSnapshot> {
        GLOBAL_REPLAY_GUARD_ENGINE
            .get()
            .map(ReplayGuardEngine::metrics)
    }

    /// Resets telemetry counters on the globally installed engine, if initialized.
    pub fn reset_metrics() {
        if let Some(engine) = GLOBAL_REPLAY_GUARD_ENGINE.get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`ReplayGuardRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ReplayGuardRequestHook {
    /// Evaluates anti-replay rules synchronously without allocating a future on permitted, bypassed,
    /// monitored, or uninitialized requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to asynchronously transmit rejection bytes.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_REPLAY_GUARD_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let summary: ReplayGuardSummary = engine.evaluate(stream, ctx);
        match summary.get_action() {
            ReplayGuardAction::RejectedBadRequest => {
                stage_pending_reject(ctx, PENDING_REJECT_BAD_REQUEST);
                None
            }
            ReplayGuardAction::RejectedTimestamp => {
                stage_pending_reject(ctx, PENDING_REJECT_TIMESTAMP);
                None
            }
            ReplayGuardAction::RejectedReplay => {
                stage_pending_reject(ctx, PENDING_REJECT_REPLAY);
                None
            }
            _ => Some(Status::Continue),
        }
    }

    /// Constructs [`ReplayGuardRequestHook`] for async rejection emission.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Sends the frozen `400`/`401`/`409` or structured HTTP/2/HTTP/3 rejection response and terminates the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection bytes, or `Status::Continue` when permitted.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_REPLAY_GUARD_ENGINE.get() else {
            return Status::Continue;
        };
        let staged: u8 = take_pending_reject(ctx);
        let action: ReplayGuardAction = match staged {
            PENDING_REJECT_BAD_REQUEST => ReplayGuardAction::RejectedBadRequest,
            PENDING_REJECT_TIMESTAMP => ReplayGuardAction::RejectedTimestamp,
            PENDING_REJECT_REPLAY => ReplayGuardAction::RejectedReplay,
            _ => engine.evaluate(stream, ctx).get_action(),
        };
        let is_reject: bool = action == ReplayGuardAction::RejectedBadRequest
            || action == ReplayGuardAction::RejectedTimestamp
            || action == ReplayGuardAction::RejectedReplay;
        if is_reject {
            engine.send_reject_response(stream, ctx, action).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ReplayGuardResponseHook`] with a zero-future synchronous fast path.
impl ServerHook for ReplayGuardResponseHook {
    /// Synchronously stamps the optional diagnostic header without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_REPLAY_GUARD_ENGINE.get() {
            engine.apply_response_headers(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`ReplayGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Stamps the optional diagnostic header in the async fallback path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_REPLAY_GUARD_ENGINE.get() {
            engine.apply_response_headers(ctx);
        }
        Status::Continue
    }
}
