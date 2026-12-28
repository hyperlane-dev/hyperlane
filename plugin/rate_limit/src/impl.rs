use super::*;

/// Implements [`Hasher`] for [`FxHasher`] with zero heap allocations and 8-byte word mixing.
impl Hasher for FxHasher {
    /// Finalizes the 64-bit hash state.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized 64-bit hash.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` into the hash state 8 bytes at a time without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(FX_HASH_K);
        }
        let mut tail: &[u8] = rem;
        if tail.len() >= 4 {
            let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
            h = (h.rotate_left(5) ^ u64::from(word)).wrapping_mul(FX_HASH_K);
            tail = &tail[4..];
        }
        if tail.len() >= 2 {
            let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
            h = (h.rotate_left(5) ^ u64::from(half)).wrapping_mul(FX_HASH_K);
            tail = &tail[2..];
        }
        if let Some(&b) = tail.first() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_HASH_K);
        }
        *state = h;
    }

    /// Mixes a single `u8` byte directly into the hash state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }
}

/// Exact precomputed unsigned 64-bit division helpers for [`FastDiv64`].
impl FastDiv64 {
    /// Precomputes Granlund-Montgomery reciprocal parameters for `divisor >= 1`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Positive divisor.
    ///
    /// # Returns
    ///
    /// - `Self` - Precomputed fast divider.
    pub(crate) fn new(divisor: u64) -> Self {
        let d: u64 = divisor.max(1);
        if d.is_power_of_two() {
            return Self {
                divisor: d,
                mult: 0,
                shift: d.trailing_zeros(),
                is_pow2: true,
            };
        }
        let l: u32 = 64 - (d - 1).leading_zeros();
        if l >= 64 {
            return Self {
                divisor: d,
                mult: 0,
                shift: 64,
                is_pow2: false,
            };
        }
        let pow: u128 = 1u128 << (64 + l);
        let m_full: u128 = (pow + u128::from(d) - 1) / u128::from(d);
        let mult: u64 = (m_full - (1u128 << 64)) as u64;
        Self {
            divisor: d,
            mult,
            shift: l - 1,
            is_pow2: false,
        }
    }

    /// Computes exact `n / self.divisor` without executing a hardware `udiv` instruction.
    ///
    /// # Arguments
    ///
    /// - `u64` - Dividend.
    ///
    /// # Returns
    ///
    /// - `u64` - Exact unsigned integer quotient.
    #[inline(always)]
    pub(crate) fn div(self, n: u64) -> u64 {
        let Self {
            divisor,
            mult,
            shift,
            is_pow2,
        } = self;
        if is_pow2 {
            return n >> shift;
        }
        if shift >= 64 {
            return u64::from(n >= divisor);
        }
        let t: u64 = ((u128::from(n) * u128::from(mult)) >> 64) as u64;
        (((n - t) >> 1) + t) >> shift
    }

    /// Computes exact `(n / self.divisor, n % self.divisor)` in one reciprocal multiply.
    ///
    /// # Arguments
    ///
    /// - `u64` - Dividend.
    ///
    /// # Returns
    ///
    /// - `(u64, u64)` - Exact `(quotient, remainder)`.
    #[inline(always)]
    pub(crate) fn div_rem(self, n: u64) -> (u64, u64) {
        let q: u64 = self.div(n);
        let Self { divisor, .. } = self;
        (q, n - q.wrapping_mul(divisor))
    }
}

/// Implements `fmt::Write` for [`StackFmtWriter`].
impl Write for StackFmtWriter<'_> {
    /// Copies `s` into the underlying stack byte slice if capacity permits.
    ///
    /// # Arguments
    ///
    /// - `&str` - UTF-8 chunk to append.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - `Ok(())` on success or `Err(fmt::Error)` on overflow.
    #[inline]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { buf, len } = self;
        let bytes: &[u8] = s.as_bytes();
        let next: usize = *len + bytes.len();
        if next > buf.len() {
            return Err(fmt::Error);
        }
        buf[*len..next].copy_from_slice(bytes);
        *len = next;
        Ok(())
    }
}

/// Default construction for [`RateLimitPolicy`].
impl Default for RateLimitPolicy {
    /// Constructs a default [`RateLimitPolicy`] (100 req / 60 s, GCRA, 65 536 max keys).
    fn default() -> Self {
        Self {
            requests_per_window: DEFAULT_RATE_LIMIT_REQUESTS,
            window_ms: DEFAULT_RATE_LIMIT_WINDOW_MS,
            burst: DEFAULT_RATE_LIMIT_BURST,
            algorithm: RateLimitAlgorithm::Gcra,
            max_keys: DEFAULT_RATE_LIMIT_MAX_KEYS,
            include_headers: true,
            exempt_paths: Vec::new(),
        }
    }
}

/// Inherent fluent builders for [`RateLimitPolicy`].
impl RateLimitPolicy {
    /// Constructs a policy with `requests_per_window` allowed over `window_ms`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sustained requests per window.
    /// - `u64` - Window duration in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed rate-limit policy.
    pub fn new(requests_per_window: u64, window_ms: u64) -> Self {
        let count: u64 = requests_per_window.max(1);
        Self {
            requests_per_window: count,
            window_ms: window_ms.max(1),
            burst: count,
            algorithm: RateLimitAlgorithm::Gcra,
            max_keys: DEFAULT_RATE_LIMIT_MAX_KEYS,
            include_headers: true,
            exempt_paths: Vec::new(),
        }
    }

    /// Sets the burst allowance for GCRA enforcement.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum instantaneous burst capacity.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_burst(mut self, burst: u64) -> Self {
        self.set_burst(burst.max(1));
        self
    }

    /// Sets the rate-limiting algorithm (`Gcra` or `FixedWindow`).
    ///
    /// # Arguments
    ///
    /// - `RateLimitAlgorithm` - Desired enforcement algorithm.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_algorithm(mut self, algorithm: RateLimitAlgorithm) -> Self {
        self.set_algorithm(algorithm);
        self
    }

    /// Sets the maximum tracked key capacity across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum number of concurrent tracked keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_max_keys(mut self, max_keys: usize) -> Self {
        self.set_max_keys(max_keys.max(1));
        self
    }

    /// Enables or disables `RateLimit-*` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to attach headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_include_headers(mut self, include_headers: bool) -> Self {
        self.set_include_headers(include_headers);
        self
    }

    /// Sets exact request paths exempted from rate limiting.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact exempt paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }
}

/// Inherent implementation of [`BucketEntry`].
impl BucketEntry {
    /// Creates a fresh zero-initialized atomic bucket entry.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized atomic bucket.
    pub(crate) fn new(now_ns: u64) -> Self {
        Self {
            primary: AtomicU64::new(0),
            counter: AtomicU64::new(0),
            last_seen_ns: AtomicU64::new(now_ns),
        }
    }

    /// Refreshes `last_seen_ns` only when elapsed time exceeds `step_ns` to avoid dirtying hot cache lines.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current monotonic timestamp in nanoseconds.
    /// - `u64` - Refresh interval step in nanoseconds.
    #[inline(always)]
    fn touch_last_seen(&self, now_ns: u64, step_ns: u64) {
        let Self { last_seen_ns, .. } = self;
        let prev: u64 = last_seen_ns.load(Ordering::Relaxed);
        if now_ns.saturating_sub(prev) >= step_ns {
            last_seen_ns.store(now_ns, Ordering::Relaxed);
        }
    }

    /// Evaluates one GCRA request atomically using a lock-free CAS loop and reciprocal division.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current elapsed nanoseconds since limiter epoch.
    /// - `u64` - Emission interval in nanoseconds per token.
    /// - `FastDiv64` - Precomputed reciprocal divider for `emission_interval_ns`.
    /// - `u64` - Burst tolerance in nanoseconds (`emission_interval_ns * burst`).
    /// - `u64` - Effective burst limit.
    /// - `u64` - Lazy `last_seen_ns` refresh step in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Admission decision and remaining tokens.
    #[inline]
    pub(crate) fn check_gcra(
        &self,
        now_ns: u64,
        emission_interval_ns: u64,
        emission_div: FastDiv64,
        burst_tolerance_ns: u64,
        limit: u64,
        last_seen_step_ns: u64,
    ) -> RateLimitDecision {
        let Self { primary, .. } = self;
        self.touch_last_seen(now_ns, last_seen_step_ns);
        let max_tat: u64 = now_ns.saturating_add(burst_tolerance_ns);
        let mut out_tat: u64 = 0;
        match primary.try_update(Ordering::Relaxed, Ordering::Relaxed, |observed: u64| {
            let base: u64 = observed.max(now_ns);
            let next_tat: u64 = base.saturating_add(emission_interval_ns);
            out_tat = next_tat;
            (next_tat <= max_tat).then_some(next_tat)
        }) {
            Ok(_) => {
                let headroom_ns: u64 = max_tat.saturating_sub(out_tat);
                let remaining: u64 = emission_div.div(headroom_ns);
                let reset_ns: u64 = out_tat.saturating_sub(now_ns);
                RateLimitDecision {
                    allowed: true,
                    limit,
                    remaining,
                    reset_after_secs: ceil_nanos_to_secs(reset_ns),
                    retry_after_secs: 0,
                }
            }
            Err(observed) => {
                let wait_ns: u64 = out_tat.saturating_sub(max_tat);
                let reset_ns: u64 = observed.saturating_sub(now_ns);
                RateLimitDecision {
                    allowed: false,
                    limit,
                    remaining: 0,
                    reset_after_secs: ceil_nanos_to_secs(reset_ns),
                    retry_after_secs: ceil_nanos_to_secs(wait_ns).max(1),
                }
            }
        }
    }

    /// Evaluates one fixed-window request atomically via a single packed `(window_id, count)` CAS when representable.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current elapsed nanoseconds since limiter epoch.
    /// - `u64` - Window size in nanoseconds.
    /// - `FastDiv64` - Precomputed reciprocal divider for `window_ns`.
    /// - `u64` - Maximum requests permitted in one window.
    /// - `u64` - Lazy `last_seen_ns` refresh step in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Admission decision and remaining quota.
    #[inline]
    pub(crate) fn check_fixed_window(
        &self,
        now_ns: u64,
        window_ns: u64,
        window_div: FastDiv64,
        limit: u64,
        last_seen_step_ns: u64,
    ) -> RateLimitDecision {
        let Self {
            primary, counter, ..
        } = self;
        self.touch_last_seen(now_ns, last_seen_step_ns);
        let (win_quot, elapsed_in_win): (u64, u64) = window_div.div_rem(now_ns);
        let current_win: u64 = win_quot.saturating_add(1);
        let reset_ns: u64 = window_ns.saturating_sub(elapsed_in_win);
        let reset_secs: u64 = ceil_nanos_to_secs(reset_ns).max(1);
        if limit <= FIXED_WIN_COUNT_MASK && current_win <= FIXED_WIN_COUNT_MASK {
            let win_prefix: u64 = current_win << FIXED_WIN_PACK_SHIFT;
            let mut out_count: u64 = 0;
            return match primary.try_update(Ordering::Relaxed, Ordering::Relaxed, |packed: u64| {
                let cur_count: u64 = if (packed >> FIXED_WIN_PACK_SHIFT) == current_win {
                    packed & FIXED_WIN_COUNT_MASK
                } else {
                    0
                };
                let next_count: u64 = cur_count.wrapping_add(1);
                out_count = next_count;
                (cur_count < limit).then_some(win_prefix | next_count)
            }) {
                Ok(_) => RateLimitDecision {
                    allowed: true,
                    limit,
                    remaining: limit.saturating_sub(out_count),
                    reset_after_secs: reset_secs,
                    retry_after_secs: 0,
                },
                Err(_) => RateLimitDecision {
                    allowed: false,
                    limit,
                    remaining: 0,
                    reset_after_secs: reset_secs,
                    retry_after_secs: reset_secs,
                },
            };
        }
        let observed_win: u64 = primary.load(Ordering::Acquire);
        if observed_win != current_win
            && primary
                .compare_exchange(
                    observed_win,
                    current_win,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            counter.store(1, Ordering::Release);
            return RateLimitDecision {
                allowed: true,
                limit,
                remaining: limit.saturating_sub(1),
                reset_after_secs: reset_secs,
                retry_after_secs: 0,
            };
        }
        match counter.try_update(Ordering::AcqRel, Ordering::Relaxed, |cur: u64| {
            (cur < limit).then_some(cur.wrapping_add(1))
        }) {
            Ok(prev) => RateLimitDecision {
                allowed: true,
                limit,
                remaining: limit.saturating_sub(prev + 1),
                reset_after_secs: reset_secs,
                retry_after_secs: 0,
            },
            Err(_) => RateLimitDecision {
                allowed: false,
                limit,
                remaining: 0,
                reset_after_secs: reset_secs,
                retry_after_secs: reset_secs,
            },
        }
    }
}

/// Hybrid SoA small-vector / overflow-map operations for [`RateLimitShardTable`].
impl RateLimitShardTable {
    /// Creates an empty shard table without heap allocation.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty shard table.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            small_keys: Vec::new(),
            small_entries: Vec::new(),
            large: None,
        }
    }

    /// Reports whether this shard contains zero tracked keys.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        let Self {
            small_keys, large, ..
        } = self;
        match large {
            Some(map) => map.is_empty(),
            None => small_keys.is_empty(),
        }
    }

    /// Looks up `key` using precomputed `key_hash` in the compact key slice or overflow map.
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit hash from [`rate_limit_key_hash`].
    /// - `&str` - Partition key string.
    ///
    /// # Returns
    ///
    /// - `Option<&BucketEntry>` - Matching bucket entry, if present.
    #[inline(always)]
    pub(crate) fn get_hashed(&self, key_hash: u64, key: &str) -> Option<&BucketEntry> {
        let Self {
            small_keys,
            small_entries,
            large,
        } = self;
        if let Some(map) = large {
            return map.get(key);
        }
        let kb: &[u8] = key.as_bytes();
        let klen: usize = kb.len();
        for (idx, (h, k)) in small_keys.iter().enumerate() {
            if *h == key_hash && k.len() == klen && k.as_bytes() == kb {
                return Some(&small_entries[idx]);
            }
        }
        None
    }

    /// Inserts a fresh `(key_hash, key, entry)`, promoting to `RateLimitShardMap` past [`SHARD_LINEAR_SCAN_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit hash from [`rate_limit_key_hash`].
    /// - `String` - Partition key.
    /// - `BucketEntry` - Newly initialized bucket entry.
    #[inline]
    pub(crate) fn insert_hashed(&mut self, key_hash: u64, key: String, entry: BucketEntry) {
        let Self {
            small_keys,
            small_entries,
            large,
        } = self;
        if let Some(map) = large {
            let _: Option<BucketEntry> = map.insert(key, entry);
            return;
        }
        if small_keys.len() < SHARD_LINEAR_SCAN_LIMIT {
            small_keys.push((key_hash, key));
            small_entries.push(entry);
            return;
        }
        let mut map: RateLimitShardMap = RateLimitShardMap::default();
        map.reserve(small_keys.len() + 1);
        for ((_, k), e) in small_keys.drain(..).zip(small_entries.drain(..)) {
            let _: Option<BucketEntry> = map.insert(k, e);
        }
        let _: Option<BucketEntry> = map.insert(key, entry);
        *large = Some(map);
    }

    /// Retains only entries satisfying `keep`, returning the number of evicted entries.
    ///
    /// # Arguments
    ///
    /// - `&mut dyn FnMut(&BucketEntry) -> bool` - Predicate returning `true` for live entries.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of evicted entries.
    #[inline]
    pub(crate) fn retain_entries(&mut self, keep: &mut dyn FnMut(&BucketEntry) -> bool) -> usize {
        let Self {
            small_keys,
            small_entries,
            large,
        } = self;
        if let Some(map) = large {
            let before: usize = map.len();
            map.retain(|_: &String, entry: &mut BucketEntry| keep(entry));
            return before.saturating_sub(map.len());
        }
        let before: usize = small_keys.len();
        let mut i: usize = 0;
        while i < small_keys.len() {
            if keep(&small_entries[i]) {
                i += 1;
            } else {
                let _: (u64, String) = small_keys.swap_remove(i);
                let _: BucketEntry = small_entries.swap_remove(i);
            }
        }
        before.saturating_sub(small_keys.len())
    }
}

/// Inherent implementation of [`ShardedRateLimiter`].
impl ShardedRateLimiter {
    /// Builds a 64-way cache-aligned sharded lock-free [`ShardedRateLimiter`] governed by `policy`.
    ///
    /// # Arguments
    ///
    /// - `RateLimitPolicy` - Quota, window, burst, algorithm, and memory cap settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready rate limiter.
    pub fn new(policy: RateLimitPolicy) -> Self {
        let window_ns: u64 = policy.get_window_ms().max(1).saturating_mul(NANOS_PER_MS);
        let rpw: u64 = policy.get_requests_per_window().max(1);
        let burst: u64 = policy.get_burst().max(1);
        let emission_interval_ns: u64 = (window_ns / rpw).max(1);
        let burst_tolerance_ns: u64 = emission_interval_ns.saturating_mul(burst);
        let emission_div: FastDiv64 = FastDiv64::new(emission_interval_ns);
        let window_div: FastDiv64 = FastDiv64::new(window_ns);
        let last_seen_step_ns: u64 = (window_ns >> 3).min(NANOS_PER_SEC);
        let is_fixed_window: bool = policy.get_algorithm() == RateLimitAlgorithm::FixedWindow;
        let effective_limit: u64 = if is_fixed_window { rpw } else { burst };
        let shards: Box<[RateLimitShard; RATE_LIMIT_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| RateLimitShard {
                map: RwLock::new(RateLimitShardTable::new()),
            }));
        Self {
            inner: Arc::new(ShardedRateLimiterInner {
                is_fixed_window,
                effective_limit,
                epoch: Instant::now(),
                emission_interval_ns,
                emission_div,
                burst_tolerance_ns,
                window_ns,
                window_div,
                last_seen_step_ns,
                shards,
                key_count: PaddedAtomicUsize {
                    value: AtomicUsize::new(0),
                },
                purging: AtomicBool::new(false),
                policy,
            }),
        }
    }

    /// Returns the number of currently tracked distinct keys in `O(1)` time without locking.
    ///
    /// # Returns
    ///
    /// - `usize` - Active tracked key count.
    pub fn tracked_keys(&self) -> usize {
        let Self { inner } = self;
        inner.key_count.value.load(Ordering::Relaxed)
    }

    /// Evaluates one decision against `entry` using the configured lock-free algorithm.
    ///
    /// # Arguments
    ///
    /// - `&BucketEntry` - Target atomic bucket entry.
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Admission decision and remaining quota.
    #[inline(always)]
    fn eval_entry(&self, entry: &BucketEntry, now_ns: u64) -> RateLimitDecision {
        let Self { inner } = self;
        if inner.is_fixed_window {
            entry.check_fixed_window(
                now_ns,
                inner.window_ns,
                inner.window_div,
                inner.effective_limit,
                inner.last_seen_step_ns,
            )
        } else {
            entry.check_gcra(
                now_ns,
                inner.emission_interval_ns,
                inner.emission_div,
                inner.burst_tolerance_ns,
                inner.effective_limit,
                inner.last_seen_step_ns,
            )
        }
    }

    /// Computes the eviction staleness cutoff accounting for `window_ns`, `burst_tolerance_ns`, and `last_seen_step_ns` lag.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    ///
    /// # Returns
    ///
    /// - `u64` - Cutoff timestamp below or equal to which idle buckets may be evicted.
    #[inline(always)]
    fn stale_cutoff_ns(&self, now_ns: u64) -> u64 {
        let Self { inner } = self;
        let retention_ns: u64 = inner
            .window_ns
            .max(inner.burst_tolerance_ns)
            .saturating_add(inner.last_seen_step_ns);
        now_ns.saturating_sub(retention_ns)
    }

    /// Reports whether `entry` must be retained because it is within the retention window or carries live quota state.
    ///
    /// # Arguments
    ///
    /// - `&BucketEntry` - Candidate bucket entry.
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    /// - `u64` - Precomputed staleness cutoff timestamp.
    /// - `u64` - Current fixed-window identifier (`0` for GCRA).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the bucket must not be evicted.
    #[inline(always)]
    pub(crate) fn is_entry_live(
        &self,
        entry: &BucketEntry,
        now_ns: u64,
        stale_cutoff: u64,
        current_win: u64,
    ) -> bool {
        if entry.last_seen_ns.load(Ordering::Relaxed) > stale_cutoff {
            return true;
        }
        let Self { inner } = self;
        match inner.policy.get_algorithm() {
            RateLimitAlgorithm::Gcra => entry.primary.load(Ordering::Relaxed) > now_ns,
            RateLimitAlgorithm::FixedWindow => {
                let limit: u64 = inner.policy.get_requests_per_window().max(1);
                let primary_val: u64 = entry.primary.load(Ordering::Relaxed);
                let entry_win: u64 =
                    if limit <= FIXED_WIN_COUNT_MASK && current_win <= FIXED_WIN_COUNT_MASK {
                        primary_val >> FIXED_WIN_PACK_SHIFT
                    } else {
                        primary_val
                    };
                entry_win == current_win
            }
        }
    }

    /// Evicts expired entries from a single shard under a write lock.
    ///
    /// # Arguments
    ///
    /// - `&RateLimitShard` - Target shard to sweep.
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    /// - `u64` - Precomputed staleness cutoff timestamp.
    /// - `u64` - Current fixed-window identifier (`0` for GCRA).
    ///
    /// # Returns
    ///
    /// - `usize` - Number of stale entries evicted from this shard.
    #[inline(always)]
    pub(crate) fn purge_shard_write(
        &self,
        shard: &RateLimitShard,
        now_ns: u64,
        stale_cutoff: u64,
        current_win: u64,
    ) -> usize {
        let Ok(mut table) = shard.map.write() else {
            return 0;
        };
        table.retain_entries(&mut |entry: &BucketEntry| {
            self.is_entry_live(entry, now_ns, stale_cutoff, current_win)
        })
    }

    /// Evaluates one request against `key` under a write lock when the key is absent from the read fast path.
    ///
    /// # Arguments
    ///
    /// - `&str` - Bucket partition key.
    /// - `usize` - Precomputed shard index.
    /// - `u64` - Current timestamp in nanoseconds since limiter epoch.
    ///
    /// # Returns
    ///
    /// - `Option<RateLimitDecision>` - Decision once inserted or found, or `None` when capacity is full.
    #[cold]
    pub(crate) fn check_or_insert_slow(
        &self,
        key: &str,
        idx: usize,
        now_ns: u64,
    ) -> Option<RateLimitDecision> {
        let Self { inner } = self;
        let key_hash: u64 = rate_limit_key_hash(key);
        let max_keys: usize = inner.policy.get_max_keys();
        if inner.key_count.value.load(Ordering::Relaxed) >= max_keys
            && inner
                .purging
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            let _: usize = self.purge_expired();
            inner.purging.store(false, Ordering::Release);
        }
        let mut write_table: RwLockWriteGuard<'_, RateLimitShardTable> =
            inner.shards[idx].map.write().ok()?;
        if let Some(existing) = write_table.get_hashed(key_hash, key) {
            return Some(self.eval_entry(existing, now_ns));
        }
        if inner.key_count.value.load(Ordering::Relaxed) >= max_keys {
            let stale_cutoff: u64 = self.stale_cutoff_ns(now_ns);
            let current_win: u64 = inner.window_div.div(now_ns).saturating_add(1);
            let removed: usize = write_table.retain_entries(&mut |entry: &BucketEntry| {
                self.is_entry_live(entry, now_ns, stale_cutoff, current_win)
            });
            if removed > 0 {
                inner.key_count.value.fetch_sub(removed, Ordering::Relaxed);
            }
            if inner.key_count.value.load(Ordering::Relaxed) >= max_keys {
                return None;
            }
        }
        let entry: BucketEntry = BucketEntry::new(now_ns);
        let decision: RateLimitDecision = self.eval_entry(&entry, now_ns);
        write_table.insert_hashed(key_hash, key.to_owned(), entry);
        inner.key_count.value.fetch_add(1, Ordering::Relaxed);
        Some(decision)
    }

    /// Direct non-virtual quota evaluation fast path called by [`RateLimitPlugin`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Bucket partition key.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Admission decision and remaining quota.
    #[inline]
    pub(crate) fn check_direct(&self, key: &str) -> RateLimitDecision {
        let Self { inner } = self;
        let elapsed: Duration = inner.epoch.elapsed();
        let now_ns: u64 = elapsed
            .as_secs()
            .saturating_mul(NANOS_PER_SEC)
            .saturating_add(u64::from(elapsed.subsec_nanos()));
        let key_hash: u64 = rate_limit_key_hash(key);
        let idx: usize = (key_hash as usize) & (RATE_LIMIT_SHARD_COUNT - 1);
        if let Ok(read_table) = inner.shards[idx].map.read()
            && let Some(existing) = read_table.get_hashed(key_hash, key)
        {
            return self.eval_entry(existing, now_ns);
        }
        if let Some(decision) = self.check_or_insert_slow(key, idx, now_ns) {
            return decision;
        }
        let limit: u64 = inner.policy.get_requests_per_window();
        let reset_secs: u64 = ceil_nanos_to_secs(inner.window_ns).max(1);
        RateLimitDecision {
            allowed: false,
            limit,
            remaining: 0,
            reset_after_secs: reset_secs,
            retry_after_secs: reset_secs,
        }
    }
}

/// Implements [`RateLimitStore`] for [`ShardedRateLimiter`].
impl RateLimitStore for ShardedRateLimiter {
    /// Evaluates one request against `key` using the configured lock-free algorithm.
    ///
    /// # Arguments
    ///
    /// - `&str` - Bucket partition key.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Admission decision and remaining quota.
    #[inline]
    fn check(&self, key: &str) -> RateLimitDecision {
        self.check_direct(key)
    }

    /// Evicts entries whose idle age exceeds the configured window duration across all 64 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Total number of stale keys evicted.
    fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        let now_ns: u64 = inner.epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        let stale_cutoff: u64 = self.stale_cutoff_ns(now_ns);
        let current_win: u64 = inner.window_div.div(now_ns).saturating_add(1);
        let mut evicted: usize = 0;
        for shard in inner.shards.iter() {
            let needs_evict: bool = shard
                .map
                .read()
                .map(|table: RwLockReadGuard<'_, RateLimitShardTable>| !table.is_empty())
                .unwrap_or(false);
            if !needs_evict {
                continue;
            }
            evicted += self.purge_shard_write(shard, now_ns, stale_cutoff, current_win);
        }
        if evicted > 0 {
            inner.key_count.value.fetch_sub(evicted, Ordering::Relaxed);
        }
        evicted
    }
}

/// Inherent constructors for built-in key extractors.
impl ClientIpKeyExtractor {
    /// Creates a [`ClientIpKeyExtractor`] choosing whether to trust `X-Forwarded-For` / `X-Real-Ip`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` when behind a trusted reverse proxy.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key extractor.
    pub fn new(trust_proxy_headers: bool) -> Self {
        Self {
            trust_proxy_headers,
        }
    }
}

/// Implements [`KeyExtractor`] for [`ClientIpKeyExtractor`].
impl KeyExtractor for ClientIpKeyExtractor {
    /// Extracts the client IP address as the bucket key.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Transport stream.
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `String` - Client IP partition key.
    fn extract(&self, stream: &Stream, ctx: &Context) -> String {
        resolve_client_ip(stream, ctx, self.get_trust_proxy_headers())
    }
}

/// Inherent constructors for [`HeaderKeyExtractor`].
impl HeaderKeyExtractor {
    /// Creates a [`HeaderKeyExtractor`] reading `header_name` with optional client-IP fallback.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name convertible into `String`.
    /// - `bool` - Whether to fall back to client IP when the header is absent.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key extractor.
    pub fn new<H>(header_name: H, fallback_to_ip: bool) -> Self
    where
        H: Into<String>,
    {
        Self {
            header_name: header_name.into(),
            fallback_to_ip,
        }
    }
}

/// Implements [`KeyExtractor`] for [`HeaderKeyExtractor`].
impl KeyExtractor for HeaderKeyExtractor {
    /// Extracts the configured request header value (or client IP fallback) as the bucket key.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Transport stream.
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `String` - Header-derived partition key.
    fn extract(&self, stream: &Stream, ctx: &Context) -> String {
        if let Some(val) = get_request_header_back_ref(ctx.get_request(), self.get_header_name()) {
            let trimmed: &str = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_owned();
            }
        }
        if self.get_fallback_to_ip() {
            resolve_client_ip(stream, ctx, false)
        } else {
            FALLBACK_CLIENT_KEY.to_owned()
        }
    }
}

/// Inherent constructors for [`PathAndIpKeyExtractor`].
impl PathAndIpKeyExtractor {
    /// Creates a [`PathAndIpKeyExtractor`] combining request path and client IP.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` when forwarding proxy headers are trusted.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key extractor.
    pub fn new(trust_proxy_headers: bool) -> Self {
        Self {
            trust_proxy_headers,
        }
    }
}

/// Implements [`KeyExtractor`] for [`PathAndIpKeyExtractor`].
impl KeyExtractor for PathAndIpKeyExtractor {
    /// Extracts `"<path>|<client_ip>"` as the partition key.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Transport stream.
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `String` - Composite path-and-IP partition key.
    fn extract(&self, stream: &Stream, ctx: &Context) -> String {
        let path: &str = ctx.get_request().get_path();
        let mut ip_buf: [u8; IP_STACK_BUF_LEN] = [0u8; IP_STACK_BUF_LEN];
        let ip: &str =
            resolve_client_ip_ref(stream, ctx, self.get_trust_proxy_headers(), &mut ip_buf);
        let mut out: String = String::with_capacity(path.len() + ip.len() + 1);
        out.push_str(path);
        out.push(KEY_PATH_IP_SEPARATOR);
        out.push_str(ip);
        out
    }
}

/// Inherent implementation of [`RateLimitPlugin`].
impl RateLimitPlugin {
    /// Builds an optional O(1) lookup set when exempt path count exceeds [`EXEMPT_PATH_SET_THRESHOLD`].
    ///
    /// # Arguments
    ///
    /// - `&[String]` - Configured exempt paths.
    ///
    /// # Returns
    ///
    /// - `Option<HashSet<String>>` - Hash set for large lists, or `None` for small linear lists.
    fn build_exempt_path_set(paths: &[String]) -> Option<HashSet<String>> {
        (paths.len() > EXEMPT_PATH_SET_THRESHOLD).then(|| paths.iter().cloned().collect())
    }

    /// Initializes `slot` once with the default 64-shard limiter and client-IP extractor.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Destination singleton slot.
    /// - `RateLimitPolicy` - Quota and algorithm policy.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_in(slot: &OnceLock<Self>, policy: RateLimitPolicy) -> &Self {
        let limiter: ShardedRateLimiter = ShardedRateLimiter::new(policy.clone());
        let store: Arc<dyn RateLimitStore> = Arc::new(limiter.clone());
        let expected_limit: u64 = match policy.get_algorithm() {
            RateLimitAlgorithm::Gcra => policy.get_burst().max(1),
            RateLimitAlgorithm::FixedWindow => policy.get_requests_per_window().max(1),
        };
        let preformatted_limit: String = expected_limit.to_string();
        let prebuilt_429_prefix: Box<[u8]> =
            build_prebuilt_429_prefix(policy.get_include_headers(), preformatted_limit.as_str());
        let key_extractor: Arc<dyn KeyExtractor> = Arc::new(ClientIpKeyExtractor::new(false));
        let exempt_path_set: Option<HashSet<String>> =
            Self::build_exempt_path_set(policy.get_exempt_paths());
        let has_exempt_paths: bool = !policy.get_exempt_paths().is_empty();
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_exempt_mask(policy.get_exempt_paths());
        slot.get_or_init(|| Self {
            has_exempt_paths,
            has_root_exempt,
            expected_limit,
            exempt_first_mask,
            fast_store: Some(limiter),
            preformatted_limit,
            prebuilt_429_prefix,
            exempt_path_set,
            store,
            key_extractor,
            policy,
        })
    }

    /// Initializes `slot` once with custom [`RateLimitStore`] and [`KeyExtractor`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Destination singleton slot.
    /// - `RateLimitPolicy` - Quota header and exempt-path policy.
    /// - `Arc<dyn RateLimitStore>` - Custom or distributed backend store.
    /// - `Arc<dyn KeyExtractor>` - Custom partition key extractor.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_custom_in(
        slot: &OnceLock<Self>,
        policy: RateLimitPolicy,
        store: Arc<dyn RateLimitStore>,
        key_extractor: Arc<dyn KeyExtractor>,
    ) -> &Self {
        let expected_limit: u64 = match policy.get_algorithm() {
            RateLimitAlgorithm::Gcra => policy.get_burst().max(1),
            RateLimitAlgorithm::FixedWindow => policy.get_requests_per_window().max(1),
        };
        let preformatted_limit: String = expected_limit.to_string();
        let prebuilt_429_prefix: Box<[u8]> =
            build_prebuilt_429_prefix(policy.get_include_headers(), preformatted_limit.as_str());
        let exempt_path_set: Option<HashSet<String>> =
            Self::build_exempt_path_set(policy.get_exempt_paths());
        let has_exempt_paths: bool = !policy.get_exempt_paths().is_empty();
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_exempt_mask(policy.get_exempt_paths());
        slot.get_or_init(|| Self {
            has_exempt_paths,
            has_root_exempt,
            expected_limit,
            exempt_first_mask,
            fast_store: None,
            preformatted_limit,
            prebuilt_429_prefix,
            exempt_path_set,
            store,
            key_extractor,
            policy,
        })
    }

    /// Initializes the global [`RateLimitPlugin`] with the default 64-shard limiter and client-IP extractor.
    ///
    /// # Arguments
    ///
    /// - `RateLimitPolicy` - Quota and algorithm policy.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(policy: RateLimitPolicy) -> &'static Self {
        Self::init_in(&RATE_LIMIT_PLUGIN, policy)
    }

    /// Initializes the global [`RateLimitPlugin`] with custom [`RateLimitStore`] and [`KeyExtractor`].
    ///
    /// # Arguments
    ///
    /// - `RateLimitPolicy` - Quota header and exempt-path policy.
    /// - `Arc<dyn RateLimitStore>` - Custom or distributed backend store.
    /// - `Arc<dyn KeyExtractor>` - Custom partition key extractor.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_custom(
        policy: RateLimitPolicy,
        store: Arc<dyn RateLimitStore>,
        key_extractor: Arc<dyn KeyExtractor>,
    ) -> &'static Self {
        Self::init_custom_in(&RATE_LIMIT_PLUGIN, policy, store, key_extractor)
    }

    /// Returns the initialized global [`RateLimitPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        RATE_LIMIT_PLUGIN.get()
    }

    /// Returns the active [`RateLimitPolicy`].
    ///
    /// # Returns
    ///
    /// - `&RateLimitPolicy` - Active policy.
    pub fn get_policy(&self) -> &RateLimitPolicy {
        let Self { policy, .. } = self;
        policy
    }

    /// Returns the active [`Arc<dyn RateLimitStore>`].
    ///
    /// # Returns
    ///
    /// - `&Arc<dyn RateLimitStore>` - Active backend store.
    pub fn get_store(&self) -> &Arc<dyn RateLimitStore> {
        let Self { store, .. } = self;
        store
    }

    /// Returns the active [`Arc<dyn KeyExtractor>`].
    ///
    /// # Returns
    ///
    /// - `&Arc<dyn KeyExtractor>` - Active key extractor.
    pub fn get_key_extractor(&self) -> &Arc<dyn KeyExtractor> {
        let Self { key_extractor, .. } = self;
        key_extractor
    }

    /// Evaluates one request against `key` and attaches standard `RateLimit-*` response headers.
    ///
    /// # Arguments
    ///
    /// - `&str` - Partition key.
    /// - `&mut Context` - Request and response context.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Quota decision for this request.
    #[inline]
    pub fn evaluate_key(&self, key: &str, ctx: &mut Context) -> RateLimitDecision {
        let Self {
            policy,
            store,
            fast_store,
            preformatted_limit,
            expected_limit,
            ..
        } = self;
        let decision: RateLimitDecision = match fast_store {
            Some(limiter) => limiter.check_direct(key),
            None => store.check(key),
        };
        apply_rate_limit_response(
            policy,
            *expected_limit,
            preformatted_limit.as_str(),
            &decision,
            ctx.get_mut_response(),
        );
        decision
    }

    /// Reports whether the incoming request path matches an exempt path in this policy.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request and response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request path bypasses rate limiting.
    #[inline(always)]
    pub(crate) fn is_path_exempt(&self, ctx: &Context) -> bool {
        let Self {
            has_exempt_paths,
            has_root_exempt,
            exempt_first_mask,
            policy,
            exempt_path_set,
            ..
        } = self;
        if !*has_exempt_paths {
            return false;
        }
        let path: &str = ctx.get_request().get_path();
        if !*has_root_exempt {
            let p_bytes: &[u8] = path.as_bytes();
            if p_bytes.len() < 2
                || (exempt_first_mask[(p_bytes[1] >> 6) as usize] & (1u64 << (p_bytes[1] & 63)))
                    == 0
            {
                return false;
            }
        }
        if let Some(set) = exempt_path_set {
            return set.contains(path);
        }
        policy
            .get_exempt_paths()
            .iter()
            .any(|exempt: &String| exempt.as_str() == path)
    }

    /// Evaluates one request against the configured store without touching `ctx.get_response()`.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Transport stream.
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `RateLimitDecision` - Quota decision for this request.
    #[inline]
    pub(crate) fn check_request_decision(
        &self,
        stream: &Stream,
        ctx: &Context,
    ) -> RateLimitDecision {
        let Self {
            store,
            fast_store,
            key_extractor,
            ..
        } = self;
        if let Some(limiter) = fast_store {
            let mut ip_buf: [MaybeUninit<u8>; IP_STACK_BUF_LEN] =
                [MaybeUninit::uninit(); IP_STACK_BUF_LEN];
            let peer_key: &str = if let Ok(addr) = stream.get_peer_addr() {
                format_ip_stack_uninit(addr.ip(), &mut ip_buf)
            } else {
                FALLBACK_CLIENT_KEY
            };
            limiter.check_direct(peer_key)
        } else {
            let key: String = key_extractor.extract(stream, ctx);
            store.check(&key)
        }
    }

    /// Evaluates one request synchronously using `fast_store` or custom `store` and prepares response headers or HTTP/1.1 stack wire state.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Transport stream.
    /// - `&mut Context` - Request and response context.
    ///
    /// # Returns
    ///
    /// - `Option<RateLimitDecision>` - `None` when admitted; `Some(decision)` when throttled.
    #[inline]
    pub(crate) fn evaluate_request_sync(
        &self,
        stream: &Stream,
        ctx: &mut Context,
    ) -> Option<RateLimitDecision> {
        let Self {
            policy,
            preformatted_limit,
            expected_limit,
            ..
        } = self;
        let decision: RateLimitDecision = self.check_request_decision(stream, ctx);
        if decision.get_allowed() {
            apply_rate_limit_response(
                policy,
                *expected_limit,
                preformatted_limit.as_str(),
                &decision,
                ctx.get_mut_response(),
            );
            return None;
        }
        if !ctx.get_request().get_version().is_http1_1() {
            apply_rate_limit_response(
                policy,
                *expected_limit,
                preformatted_limit.as_str(),
                &decision,
                ctx.get_mut_response(),
            );
        }
        Some(decision)
    }

    /// Sends a `429 Too Many Requests` HTTP/1.1 wire response directly from a stack buffer without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&RateLimitDecision` - Throttled quota decision.
    #[inline]
    pub(crate) async fn send_http11_429_stack(
        &self,
        stream: &mut Stream,
        decision: &RateLimitDecision,
    ) {
        let Self {
            policy,
            preformatted_limit,
            prebuilt_429_prefix,
            expected_limit,
            ..
        } = self;
        let mut wire_buf: [MaybeUninit<u8>; WIRE_429_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); WIRE_429_STACK_BUF_LEN];
        let wire: &[u8] = format_rate_limit_429_wire_prefixed(
            policy.get_include_headers(),
            prebuilt_429_prefix,
            *expected_limit,
            preformatted_limit.as_str(),
            decision,
            &mut wire_buf,
        );
        let _: Result<(), ResponseError> = stream.try_send(wire).await;
    }
}

/// Implements [`ServerHook`] for [`RateLimitHook`].
impl ServerHook for RateLimitHook {
    /// Constructs a per-request [`RateLimitHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously enforces rate limiting on all paths, stashing throttled decisions to avoid double work in `handle`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, exempt, or admitted; `None` when `429` must be sent.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = RateLimitPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.is_path_exempt(ctx) {
            return Some(Status::Continue);
        }
        let Some(decision) = plugin.evaluate_request_sync(stream, ctx) else {
            return Some(Status::Continue);
        };
        if ctx.get_request().get_version().is_http1_1() {
            stash_rate_limit_decision(ctx, decision);
        } else {
            stash_rate_limit_rejected(ctx);
        }
        None
    }

    /// Enforces the configured rate limit and flushes any `429 Too Many Requests` response prepared by `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured, exempt, or admitted; `Status::Reject` when throttled.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = RateLimitPlugin::get() else {
            return Status::Continue;
        };
        if let Some(staged) = take_rate_limit_staged(ctx) {
            if let Some(decision) = staged {
                plugin.send_http11_429_stack(stream, &decision).await;
            } else {
                let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            }
            return Status::Reject;
        }
        if plugin.is_path_exempt(ctx) {
            return Status::Continue;
        }
        let Some(decision) = plugin.evaluate_request_sync(stream, ctx) else {
            return Status::Continue;
        };
        if ctx.get_request().get_version().is_http1_1() {
            plugin.send_http11_429_stack(stream, &decision).await;
        } else {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
        Status::Reject
    }
}
