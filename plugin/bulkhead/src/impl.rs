use super::*;

/// Implements [`Display`] for [`BulkheadRejectReason`].
impl Display for BulkheadRejectReason {
    /// Formats the bulkhead rejection reason as a stable lowercase identifier.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::QueueFull => LABEL_REJECT_QUEUE_FULL,
            Self::WaitTimeout => LABEL_REJECT_WAIT_TIMEOUT,
        };
        f.write_str(label)
    }
}

/// Default construction for [`BulkheadAdaptiveConfig`].
impl Default for BulkheadAdaptiveConfig {
    /// Constructs default AIMD adaptive parameters (`min = 4`, `max = 64`, `target = 100 ms`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default adaptive configuration.
    fn default() -> Self {
        Self {
            min_limit: 4,
            max_limit: DEFAULT_MAX_CONCURRENT,
            target_latency_ms: DEFAULT_ADAPTIVE_TARGET_LATENCY_MS,
            additive_increase: 1,
            decrease_percent: 80,
        }
    }
}

/// Inherent constructors and fluent builders for [`BulkheadAdaptiveConfig`].
impl BulkheadAdaptiveConfig {
    /// Creates an adaptive AIMD ceiling bounded within `[min_limit, max_limit]`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Lower concurrency floor (`>= 1`).
    /// - `usize` - Upper concurrency ceiling (`>= min_limit`).
    /// - `u64` - Target latency threshold in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed adaptive configuration.
    pub fn new(min_limit: usize, max_limit: usize, target_latency_ms: u64) -> Self {
        let floor: usize = min_limit.max(1);
        let ceiling: usize = max_limit.max(floor);
        Self {
            min_limit: floor,
            max_limit: ceiling,
            target_latency_ms: target_latency_ms.max(1),
            additive_increase: 1,
            decrease_percent: 80,
        }
    }

    /// Sets the additive increase step applied on low-latency completions.
    ///
    /// # Arguments
    ///
    /// - `usize` - Additive increase step (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_additive_increase(mut self, step: usize) -> Self {
        self.set_additive_increase(step.max(1));
        self
    }

    /// Sets the multiplicative backoff retention percentage (`1..=99`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Percentage of current limit retained on overload (`1..=99`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_decrease_percent(mut self, percent: usize) -> Self {
        self.set_decrease_percent(percent.clamp(MIN_DECREASE_PERCENT, MAX_DECREASE_PERCENT));
        self
    }
}

/// Default construction for [`BulkheadPartitionConfig`].
impl Default for BulkheadPartitionConfig {
    /// Constructs the default partition (`"default"`, `max_concurrent = 64`, immediate fail-fast).
    ///
    /// # Returns
    ///
    /// - `Self` - Default partition configuration.
    fn default() -> Self {
        Self {
            name: DEFAULT_PARTITION_NAME.to_owned(),
            max_concurrent: DEFAULT_MAX_CONCURRENT,
            max_wait_queue: 0,
            max_wait_ms: 0,
            adaptive: None,
            path_prefixes: Vec::new(),
            tenant_values: Vec::new(),
        }
    }
}

/// Inherent constructors and fluent builders for [`BulkheadPartitionConfig`].
impl BulkheadPartitionConfig {
    /// Creates a named bulkhead partition capped at `max_concurrent` active permits.
    ///
    /// # Arguments
    ///
    /// - `S` - Stable partition identifier.
    /// - `usize` - Maximum concurrent active permits (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed partition configuration.
    pub fn new<S>(name: S, max_concurrent: usize) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            max_concurrent: max_concurrent.max(1),
            ..Self::default()
        }
    }

    /// Sets the bounded FIFO wait queue capacity (`0` disables queuing for immediate fail-fast).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum queued waiters permitted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated partition configuration.
    pub fn with_max_wait_queue(mut self, max_wait_queue: usize) -> Self {
        self.set_max_wait_queue(max_wait_queue);
        self
    }

    /// Sets the maximum wait deadline in milliseconds before queued waiters are evicted.
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum wait deadline in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated partition configuration.
    pub fn with_max_wait_ms(mut self, max_wait_ms: u64) -> Self {
        self.set_max_wait_ms(max_wait_ms);
        self
    }

    /// Enables AIMD adaptive concurrency ceiling adjustment for this partition.
    ///
    /// # Arguments
    ///
    /// - `BulkheadAdaptiveConfig` - Adaptive ceiling configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated partition configuration.
    pub fn with_adaptive(mut self, adaptive: BulkheadAdaptiveConfig) -> Self {
        self.set_adaptive(Some(adaptive));
        self
    }

    /// Routes requests matching segment-bounded `prefix` into this bulkhead partition.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated partition configuration.
    pub fn with_path_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_path_prefixes().push(prefix.into());
        self
    }

    /// Routes requests carrying `tenant` in `BulkheadConfig::tenant_header` into this partition.
    ///
    /// # Arguments
    ///
    /// - `T` - Exact tenant header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated partition configuration.
    pub fn with_tenant_value<T>(mut self, tenant: T) -> Self
    where
        T: Into<String>,
    {
        self.get_mut_tenant_values().push(tenant.into());
        self
    }
}

/// Default construction for [`BulkheadConfig`].
impl Default for BulkheadConfig {
    /// Constructs a default [`BulkheadConfig`] with a 64-permit default partition and prebuilt `503`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default bulkhead configuration.
    fn default() -> Self {
        Self {
            default_partition: BulkheadPartitionConfig::default(),
            partitions: Vec::new(),
            tenant_header: None,
            exempt_paths: Vec::new(),
            emit_headers: false,
            retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            reject_content_type: DEFAULT_BULKHEAD_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_BULKHEAD_REJECT_BODY.to_vec(),
        }
    }
}

/// Inherent constructors and fluent builders for [`BulkheadConfig`].
impl BulkheadConfig {
    /// Creates a [`BulkheadConfig`] whose default partition allows `max_concurrent` active permits.
    ///
    /// # Arguments
    ///
    /// - `usize` - Default partition concurrent permit ceiling (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed configuration.
    pub fn new(max_concurrent: usize) -> Self {
        Self {
            default_partition: BulkheadPartitionConfig::new(
                DEFAULT_PARTITION_NAME,
                max_concurrent.max(1),
            ),
            ..Self::default()
        }
    }

    /// Replaces the default fallback bulkhead partition configuration.
    ///
    /// # Arguments
    ///
    /// - `BulkheadPartitionConfig` - Fallback partition specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_partition(mut self, partition: BulkheadPartitionConfig) -> Self {
        self.set_default_partition(partition);
        self
    }

    /// Registers a named isolated bulkhead partition.
    ///
    /// # Arguments
    ///
    /// - `BulkheadPartitionConfig` - Isolated partition specification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_partition(mut self, partition: BulkheadPartitionConfig) -> Self {
        self.get_mut_partitions().push(partition);
        self
    }

    /// Sets the request header name used for `O(1)` per-tenant bulkhead partition routing.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name (matched case-insensitively).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tenant_header<H>(mut self, header_name: H) -> Self
    where
        H: Into<String>,
    {
        self.set_tenant_header(Some(header_name.into()));
        self
    }

    /// Adds an exact request path exempted from bulkhead isolation.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact request path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Enables or disables `X-Bulkhead-Partition` and `X-Bulkhead-Inflight` response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit bulkhead diagnostic headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_headers(mut self, emit: bool) -> Self {
        self.set_emit_headers(emit);
        self
    }

    /// Sets the `Retry-After` delay in seconds emitted on `503 Service Unavailable` responses.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retry delay in seconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_after_secs(mut self, secs: u64) -> Self {
        self.set_retry_after_secs(secs.max(1));
        self
    }

    /// Customizes the `Content-Type` and body emitted on `503 Service Unavailable` rejections.
    ///
    /// # Arguments
    ///
    /// - `C` - Rejection `Content-Type` header value.
    /// - `B` - Rejection response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response<C, B>(mut self, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_content_type(content_type.into())
            .set_reject_body(body.into());
        self
    }
}

/// Default construction for [`BulkheadMetrics`].
impl Default for BulkheadMetrics {
    /// Allocates 32 zeroed cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded telemetry container.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| BulkheadMetricStripe::default())),
        }
    }
}

/// Inherent lock-free compilation and wakeup helpers for [`CompiledPartition`].
impl CompiledPartition {
    /// Compiles a [`BulkheadPartitionConfig`] into cache-line-isolated runtime state.
    ///
    /// # Arguments
    ///
    /// - `&BulkheadPartitionConfig` - Source partition configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled partition state.
    pub(crate) fn from_config(cfg: &BulkheadPartitionConfig) -> Self {
        let max_concurrent: usize = cfg.get_max_concurrent().max(1);
        let initial_effective: usize = match cfg.try_get_adaptive() {
            Some(adaptive) => {
                max_concurrent.clamp(adaptive.get_min_limit(), adaptive.get_max_limit())
            }
            None => max_concurrent,
        };
        Self {
            name: cfg.get_name().clone(),
            max_concurrent,
            max_wait_queue: cfg.get_max_wait_queue(),
            max_wait_duration: Duration::from_millis(cfg.get_max_wait_ms()),
            adaptive: cfg.try_get_adaptive(),
            active_permits: PaddedActivePermits::default(),
            queued_waiters: AtomicUsize::new(0),
            effective_limit: AtomicUsize::new(initial_effective),
            ewma_latency_us: AtomicU64::new(0),
            wait_queue: Mutex::new(VecDeque::new()),
        }
    }

    /// Outlined cold path popping and waking the oldest queued FIFO waiter under the shard lock.
    #[cold]
    #[inline(never)]
    pub(crate) fn wake_next_waiter_slow(&self) {
        let Self { wait_queue, .. } = self;
        let next_waiter: Option<Arc<Notify>> = {
            let mut guard: MutexGuard<'_, VecDeque<Arc<Notify>>> =
                wait_queue.lock().unwrap_or_else(PoisonError::into_inner);
            guard.pop_front()
        };
        if let Some(waiter) = next_waiter {
            waiter.notify_one();
        }
    }

    /// Wakes the single oldest FIFO waiter when the bounded wait queue is non-empty.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn wake_next_waiter(&self) {
        let Self { queued_waiters, .. } = self;
        if queued_waiters.load(Ordering::Acquire) == 0 {
            return;
        }
        self.wake_next_waiter_slow();
    }

    /// Removes `waiter` from this partition's FIFO wait queue if still enqueued.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Notify>` - Waiter handle to remove.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when found and removed; `false` when already popped by a wake-up.
    pub(crate) fn remove_waiter(&self, waiter: &Arc<Notify>) -> bool {
        let Self { wait_queue, .. } = self;
        let mut guard: MutexGuard<'_, VecDeque<Arc<Notify>>> =
            wait_queue.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(pos) = guard
            .iter()
            .position(|entry: &Arc<Notify>| Arc::ptr_eq(entry, waiter))
        {
            let _: Option<Arc<Notify>> = guard.remove(pos);
            true
        } else {
            false
        }
    }
}

/// Cancellation-safe queue cleanup for [`QueueWaitGuard`].
impl Drop for QueueWaitGuard<'_> {
    /// Removes this waiter from the FIFO queue if still pending and decrements `queued_waiters`.
    fn drop(&mut self) {
        let Self {
            partition,
            waiter,
            active,
        } = self;
        if !*active {
            return;
        }
        *active = false;
        let removed_from_queue: bool = partition.remove_waiter(waiter);
        let _: usize = partition.queued_waiters.fetch_sub(1, Ordering::AcqRel);
        if !removed_from_queue {
            partition.wake_next_waiter();
        }
    }
}

/// Inherent single-release logic for [`BulkheadPermitInner`].
impl BulkheadPermitInner {
    /// Releases the held partition permit assuming exclusive mutable ownership without an atomic swap.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn release_exclusive(&mut self) {
        let Self {
            engine,
            partition_idx,
            acquired_at_us,
            released,
            ..
        } = self;
        if *released.get_mut() {
            return;
        }
        *released.get_mut() = true;
        let partition: &CompiledPartition = &engine.partitions[*partition_idx];
        let _: usize = partition
            .active_permits
            .count
            .fetch_sub(1, Ordering::AcqRel);
        let _: u64 = engine.metrics.stripes[current_bulkhead_stripe()]
            .released
            .fetch_add(1, Ordering::Relaxed);
        if let Some(adaptive) = partition.adaptive {
            let elapsed_us: u64 = elapsed_micros_u64(engine.epoch).saturating_sub(*acquired_at_us);
            record_adaptive_latency(partition, adaptive, elapsed_us);
        }
        partition.wake_next_waiter();
    }

    /// Releases the held partition permit at most once, updates adaptive latency, and wakes one waiter.
    #[inline]
    pub(crate) fn release_once(&self) {
        let Self {
            engine,
            partition_idx,
            acquired_at_us,
            released,
            ..
        } = self;
        if released.swap(true, Ordering::AcqRel) {
            return;
        }
        let partition: &CompiledPartition = &engine.partitions[*partition_idx];
        let _: usize = partition
            .active_permits
            .count
            .fetch_sub(1, Ordering::AcqRel);
        let _: u64 = engine.metrics.stripes[current_bulkhead_stripe()]
            .released
            .fetch_add(1, Ordering::Relaxed);
        if let Some(adaptive) = partition.adaptive {
            let elapsed_us: u64 = elapsed_micros_u64(engine.epoch).saturating_sub(*acquired_at_us);
            record_adaptive_latency(partition, adaptive, elapsed_us);
        }
        partition.wake_next_waiter();
    }
}

/// Guarantees automatic permit release when the final [`BulkheadPermit`] drops.
impl Drop for BulkheadPermitInner {
    /// Releases the held permit if it was not explicitly released earlier.
    #[inline]
    fn drop(&mut self) {
        let Self { released, .. } = self;
        if !*released.get_mut() {
            self.release_once();
        }
    }
}

/// Inherent inspection and explicit release methods for [`BulkheadPermit`].
impl BulkheadPermit {
    /// Explicitly releases the partition permit immediately (idempotent).
    #[inline(always)]
    pub fn release(&self) {
        let Self { inner } = self;
        inner.release_once();
    }

    /// Reports whether this permit has already been released.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when already released.
    #[inline(always)]
    pub fn is_released(&self) -> bool {
        let Self { inner } = self;
        inner.released.load(Ordering::Acquire)
    }

    /// Returns the name of the bulkhead partition that granted this permit.
    ///
    /// # Returns
    ///
    /// - `&str` - Stable partition identifier.
    #[inline(always)]
    pub fn partition_name(&self) -> &str {
        let Self { inner } = self;
        inner.engine.partitions[inner.partition_idx].name.as_str()
    }

    /// Returns the active in-flight permit count observed when this permit was acquired.
    ///
    /// # Returns
    ///
    /// - `usize` - Observed partition in-flight count.
    #[cfg(test)]
    #[inline(always)]
    pub(crate) fn observed_inflight(&self) -> usize {
        let Self { inner } = self;
        inner.observed_inflight
    }

    /// Retrieves the active [`BulkheadPermit`] stored in `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Permit handle when present.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_attr_ref(ctx.get_attributes(), ATTR_BULKHEAD_PERMIT_MAP_KEY)
            .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<Self>())
            .filter(|permit: &&Self| permit.inner.active_in_ctx.load(Ordering::Relaxed))
            .cloned()
    }
}

/// Core compilation, partitioned acquisition, bounded FIFO queuing, and telemetry for [`BulkheadEngine`].
impl BulkheadEngine {
    /// Compiles `config` into a ready-to-serve partitioned [`BulkheadEngine`].
    ///
    /// # Arguments
    ///
    /// - `BulkheadConfig` - Bulkhead partition, routing, adaptive, and rejection configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation bulkhead engine.
    pub fn new(config: BulkheadConfig) -> Self {
        let mut partitions_vec: Vec<CompiledPartition> =
            Vec::with_capacity(config.get_partitions().len() + 1);
        let mut partition_by_name: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let default_compiled: CompiledPartition =
            CompiledPartition::from_config(config.get_default_partition());
        let _: Option<usize> = partition_by_name.insert(default_compiled.name.clone(), 0);
        partitions_vec.push(default_compiled);

        let mut tenant_routes: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_routes_vec: Vec<CompiledPrefixRoute> = Vec::new();
        for p_cfg in config.get_partitions().iter() {
            let idx: usize = partitions_vec.len();
            let compiled: CompiledPartition = CompiledPartition::from_config(p_cfg);
            let _: Option<usize> = partition_by_name.insert(compiled.name.clone(), idx);
            for raw_prefix in p_cfg.get_path_prefixes().iter() {
                let normalized: String = normalize_prefix(raw_prefix);
                prefix_routes_vec.push(CompiledPrefixRoute {
                    prefix: normalized,
                    partition_idx: idx,
                });
            }
            for tenant in p_cfg.get_tenant_values().iter() {
                let trimmed: &str = tenant.trim();
                if !trimmed.is_empty() {
                    let _: Option<usize> = tenant_routes.insert(trimmed.to_owned(), idx);
                }
            }
            partitions_vec.push(compiled);
        }
        prefix_routes_vec.sort_by(|a: &CompiledPrefixRoute, b: &CompiledPrefixRoute| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let prefix_refs: Vec<&str> = prefix_routes_vec
            .iter()
            .map(|r: &CompiledPrefixRoute| r.prefix.as_str())
            .collect();
        let (prefix_first_mask, prefix_min_len, has_root_prefix): ([u64; 4], usize, bool) =
            build_path_mix_mask(&prefix_refs);
        let tenant_header_lower: Option<String> = config
            .try_get_tenant_header()
            .map(|h: String| h.trim().to_ascii_lowercase())
            .filter(|h: &String| !h.is_empty());
        let mut tenant_first_mask: [u64; 4] = [0u64; 4];
        for k in tenant_routes.keys() {
            let b: u8 = k.as_bytes()[0];
            tenant_first_mask[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
        let tenant_small: Box<[(Box<str>, usize)]> =
            if tenant_routes.len() <= TENANT_LINEAR_THRESHOLD {
                let mut entries: Vec<(Box<str>, usize)> = tenant_routes
                    .drain()
                    .map(|(k, v): (String, usize)| (k.into_boxed_str(), v))
                    .collect();
                entries.sort_by(|a: &(Box<str>, usize), b: &(Box<str>, usize)| a.0.cmp(&b.0));
                entries.into_boxed_slice()
            } else {
                Box::new([])
            };
        let raw_exempt: &Vec<String> = config.get_exempt_paths();
        let has_exempt_paths: bool = !raw_exempt.is_empty();
        let exempt_refs: Vec<&str> = raw_exempt.iter().map(String::as_str).collect();
        let (exempt_first_mask, exempt_min_len, has_root_exempt): ([u64; 4], usize, bool) =
            build_path_mix_mask(&exempt_refs);
        let mut exempt_len_mask: u64 = 0;
        let mut exempt_max_len: usize = 0;
        for path in raw_exempt.iter() {
            let plen: usize = path.len();
            if plen < 64 {
                exempt_len_mask |= 1u64 << plen;
            }
            if plen > exempt_max_len {
                exempt_max_len = plen;
            }
        }
        let has_tenant_routes: bool = !tenant_small.is_empty() || !tenant_routes.is_empty();
        let single_default: bool =
            prefix_routes_vec.is_empty() && (tenant_header_lower.is_none() || !has_tenant_routes);
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if raw_exempt.len() > EXEMPT_HASH_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in raw_exempt.iter() {
                    let _: bool = set.insert(path.clone());
                }
                (Vec::new().into_boxed_slice(), Some(set))
            } else {
                (raw_exempt.clone().into_boxed_slice(), None)
            };
        let retry_after_header: String = config.get_retry_after_secs().max(1).to_string();
        let (prebuilt_reject_wire, prebuilt_reject_head_wire): (Vec<u8>, Box<[u8]>) =
            build_reject_wires(&config, &retry_after_header);
        Self {
            inner: Arc::new(BulkheadEngineInner {
                config,
                epoch: Instant::now(),
                partitions: partitions_vec.into_boxed_slice(),
                partition_by_name,
                tenant_header_lower,
                tenant_small,
                tenant_first_mask,
                tenant_routes,
                prefix_routes: prefix_routes_vec.into_boxed_slice(),
                prefix_first_mask,
                prefix_min_len,
                has_root_prefix,
                exempt_small,
                exempt_set,
                exempt_first_mask,
                exempt_len_mask,
                exempt_max_len,
                exempt_min_len,
                has_root_exempt,
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                retry_after_header,
                has_exempt_paths,
                single_default,
                metrics: BulkheadMetrics::default(),
            }),
        }
    }

    /// Returns the retained [`BulkheadConfig`].
    ///
    /// # Returns
    ///
    /// - `&BulkheadConfig` - Active bulkhead configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &BulkheadConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Reports whether `path` is exempted from bulkhead isolation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` bypasses bulkhead checks.
    #[inline]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        let plen: usize = path.len();
        if !inner.has_exempt_paths
            || plen > inner.exempt_max_len
            || (plen < 64 && ((inner.exempt_len_mask >> plen) & 1) == 0)
            || !path_mix_may_match(
                path,
                &inner.exempt_first_mask,
                inner.exempt_min_len,
                inner.has_root_exempt,
            )
        {
            return false;
        }
        if let Some(ref set) = inner.exempt_set {
            return set.contains(path);
        }
        inner
            .exempt_small
            .iter()
            .any(|exempt: &String| exempt.as_str() == path)
    }

    /// Resolves the target compiled partition index for `request` without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `usize` - Index into `self.inner.partitions` (`0` = default partition).
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_partition_index(&self, request: &Request) -> usize {
        let Self { inner } = self;
        if inner.single_default {
            return 0;
        }
        if let Some(ref header_name) = inner.tenant_header_lower
            && (!inner.tenant_small.is_empty() || !inner.tenant_routes.is_empty())
            && let Some(tenant_val) = find_req_header_front(request.get_headers(), header_name)
        {
            let tb: &[u8] = tenant_val.as_bytes();
            if !tb.is_empty()
                && (inner.tenant_first_mask[(tb[0] >> 6) as usize] & (1u64 << (tb[0] & 63))) != 0
            {
                if !inner.tenant_small.is_empty() {
                    for (k, idx) in inner.tenant_small.iter() {
                        if k.as_ref() == tenant_val {
                            return *idx;
                        }
                    }
                } else if let Some(&idx) = inner.tenant_routes.get(tenant_val) {
                    return idx;
                }
            }
        }
        if !inner.prefix_routes.is_empty() {
            let path: &str = request.get_path().as_str();
            if path_mix_may_match(
                path,
                &inner.prefix_first_mask,
                inner.prefix_min_len,
                inner.has_root_prefix,
            ) {
                for route in inner.prefix_routes.iter() {
                    if prefix_matches(path, &route.prefix) {
                        return route.partition_idx;
                    }
                }
            }
        }
        0
    }

    /// Resolves the stable bulkhead partition name that governs `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `&str` - Matched partition identifier.
    #[inline]
    pub fn resolve_partition_name(&self, request: &Request) -> &str {
        let Self { inner } = self;
        let idx: usize = self.resolve_partition_index(request);
        inner.partitions[idx].name.as_str()
    }

    /// Constructs a [`BulkheadPermit`] after acquiring a slot in `partition_idx`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Partition index.
    /// - `usize` - Observed active permit count after increment.
    ///
    /// # Returns
    ///
    /// - `BulkheadPermit` - Active RAII permit.
    #[inline(always)]
    fn build_permit(&self, partition_idx: usize, observed_inflight: usize) -> BulkheadPermit {
        let Self { inner } = self;
        let partition: &CompiledPartition = &inner.partitions[partition_idx];
        let acquired_at_us: u64 = if partition.adaptive.is_some() {
            elapsed_micros_u64(inner.epoch)
        } else {
            0
        };
        BulkheadPermit {
            inner: Arc::new(BulkheadPermitInner {
                engine: Arc::clone(inner),
                partition_idx,
                acquired_at_us,
                observed_inflight,
                released: AtomicBool::new(false),
                active_in_ctx: AtomicBool::new(true),
            }),
        }
    }

    /// Attempts a wait-free CAS acquisition on partition `idx`, returning only the observed in-flight count.
    ///
    /// # Arguments
    ///
    /// - `usize` - Target partition index.
    /// - `bool` - Whether failure should record `rejected_full` and apply adaptive backoff.
    ///
    /// # Returns
    ///
    /// - `Result<usize, BulkheadRejectReason>` - Observed in-flight count on success, or `QueueFull`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_acquire_raw_index(
        &self,
        idx: usize,
        record_reject: bool,
    ) -> Result<usize, BulkheadRejectReason> {
        let Self { inner } = self;
        let partition: &CompiledPartition = &inner.partitions[idx];
        let limit: usize = partition.effective_limit.load(Ordering::Relaxed);
        if let Some(inflight) = try_cas_inc_bounded(&partition.active_permits.count, limit) {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .acquired_immediate
                .fetch_add(1, Ordering::Relaxed);
            return Ok(inflight);
        }
        if record_reject {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .rejected_full
                .fetch_add(1, Ordering::Relaxed);
            backoff_on_rejection(partition);
        }
        Err(BulkheadRejectReason::QueueFull)
    }

    /// Stores a newly acquired permit in `ctx`, reusing any retired keep-alive permit slot in place without allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `usize` - Target partition index.
    /// - `usize` - Observed active in-flight count.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn store_or_reuse_permit_slot(
        &self,
        ctx: &mut Context,
        partition_idx: usize,
        observed_inflight: usize,
    ) {
        let Self { inner } = self;
        let acquired_at_us: u64 = if inner.partitions[partition_idx].adaptive.is_some() {
            elapsed_micros_u64(inner.epoch)
        } else {
            0
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_BULKHEAD_PERMIT_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(permit_mut) = any_mut.downcast_mut::<BulkheadPermit>()
                && let Some(inner_mut) = Arc::get_mut(&mut permit_mut.inner)
                && Arc::ptr_eq(&inner_mut.engine, inner)
            {
                if !*inner_mut.released.get_mut() {
                    inner_mut.release_exclusive();
                }
                inner_mut.partition_idx = partition_idx;
                inner_mut.acquired_at_us = acquired_at_us;
                inner_mut.observed_inflight = observed_inflight;
                *inner_mut.released.get_mut() = false;
                *inner_mut.active_in_ctx.get_mut() = true;
                return;
            }
            *slot = Arc::new(self.build_permit(partition_idx, observed_inflight));
            return;
        }
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_BULKHEAD_PERMIT_MAP_KEY.to_owned(),
            Arc::new(self.build_permit(partition_idx, observed_inflight)),
        );
    }

    /// Attempts a wait-free immediate permit acquisition without queuing.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<BulkheadPermit, BulkheadRejectReason>` - Permit on success, or [`BulkheadRejectReason::QueueFull`].
    #[inline]
    pub fn try_acquire(&self, request: &Request) -> Result<BulkheadPermit, BulkheadRejectReason> {
        let idx: usize = self.resolve_partition_index(request);
        self.try_acquire_index(idx, true)
    }

    /// Attempts a wait-free CAS acquisition on partition `idx`, optionally recording rejection metrics.
    ///
    /// # Arguments
    ///
    /// - `usize` - Target partition index.
    /// - `bool` - Whether failure should record `rejected_full` and apply adaptive backoff.
    ///
    /// # Returns
    ///
    /// - `Result<BulkheadPermit, BulkheadRejectReason>` - Acquired permit or `QueueFull`.
    #[inline]
    pub(crate) fn try_acquire_index(
        &self,
        idx: usize,
        record_reject: bool,
    ) -> Result<BulkheadPermit, BulkheadRejectReason> {
        let Self { inner } = self;
        let partition: &CompiledPartition = &inner.partitions[idx];
        let limit: usize = partition.effective_limit.load(Ordering::Relaxed);
        if let Some(inflight) = try_cas_inc_bounded(&partition.active_permits.count, limit) {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .acquired_immediate
                .fetch_add(1, Ordering::Relaxed);
            return Ok(self.build_permit(idx, inflight));
        }
        if record_reject {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .rejected_full
                .fetch_add(1, Ordering::Relaxed);
            backoff_on_rejection(partition);
        }
        Err(BulkheadRejectReason::QueueFull)
    }

    /// Acquires a permit for `request`, using wait-free CAS first and bounded FIFO queuing when configured.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Result<BulkheadPermit, BulkheadRejectReason>` - Acquired permit, or `QueueFull` / `WaitTimeout`.
    pub async fn acquire(&self, request: &Request) -> Result<BulkheadPermit, BulkheadRejectReason> {
        let idx: usize = self.resolve_partition_index(request);
        self.acquire_index(idx).await
    }

    /// Acquires a permit on partition `idx`, falling back to the bounded FIFO wait queue on saturation.
    ///
    /// # Arguments
    ///
    /// - `usize` - Target partition index.
    ///
    /// # Returns
    ///
    /// - `Result<BulkheadPermit, BulkheadRejectReason>` - Acquired permit or rejection reason.
    pub(crate) async fn acquire_index(
        &self,
        idx: usize,
    ) -> Result<BulkheadPermit, BulkheadRejectReason> {
        if let Ok(permit) = self.try_acquire_index(idx, false) {
            return Ok(permit);
        }
        let Self { inner } = self;
        let partition: &CompiledPartition = &inner.partitions[idx];
        if partition.max_wait_queue == 0 || partition.max_wait_duration.is_zero() {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .rejected_full
                .fetch_add(1, Ordering::Relaxed);
            backoff_on_rejection(partition);
            return Err(BulkheadRejectReason::QueueFull);
        }
        if try_cas_inc_bounded(&partition.queued_waiters, partition.max_wait_queue).is_none() {
            let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                .rejected_full
                .fetch_add(1, Ordering::Relaxed);
            backoff_on_rejection(partition);
            return Err(BulkheadRejectReason::QueueFull);
        }
        let waiter: Arc<Notify> = Arc::new(Notify::new());
        let mut queue_guard: QueueWaitGuard<'_> = QueueWaitGuard {
            partition,
            waiter: Arc::clone(&waiter),
            active: true,
        };
        let deadline: Instant = Instant::now() + partition.max_wait_duration;
        loop {
            let notified: Notified<'_> = waiter.notified();
            {
                let mut guard: MutexGuard<'_, VecDeque<Arc<Notify>>> = partition
                    .wait_queue
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                guard.push_back(Arc::clone(&waiter));
            }
            let limit: usize = partition.effective_limit.load(Ordering::Relaxed);
            if let Some(inflight) = try_cas_inc_bounded(&partition.active_permits.count, limit) {
                queue_guard.active = false;
                let _: bool = partition.remove_waiter(&waiter);
                let _: usize = partition.queued_waiters.fetch_sub(1, Ordering::AcqRel);
                let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                    .acquired_queued
                    .fetch_add(1, Ordering::Relaxed);
                return Ok(self.build_permit(idx, inflight));
            }
            let remaining: Duration = deadline.saturating_duration_since(Instant::now());
            if timeout(remaining, notified).await.is_err() {
                drop(queue_guard);
                let _: u64 = inner.metrics.stripes[current_bulkhead_stripe()]
                    .rejected_timeout
                    .fetch_add(1, Ordering::Relaxed);
                backoff_on_rejection(partition);
                return Err(BulkheadRejectReason::WaitTimeout);
            }
        }
    }

    /// Captures a lock-free snapshot of all sharded bulkhead telemetry counters.
    ///
    /// # Returns
    ///
    /// - `BulkheadMetricsSnapshot` - Aggregated telemetry counter snapshot.
    #[inline]
    pub fn metrics(&self) -> BulkheadMetricsSnapshot {
        let Self { inner } = self;
        let mut acquired_immediate: u64 = 0;
        let mut acquired_queued: u64 = 0;
        let mut rejected_full: u64 = 0;
        let mut rejected_timeout: u64 = 0;
        let mut released: u64 = 0;
        for stripe in inner.metrics.stripes.iter() {
            acquired_immediate += stripe.acquired_immediate.load(Ordering::Relaxed);
            acquired_queued += stripe.acquired_queued.load(Ordering::Relaxed);
            rejected_full += stripe.rejected_full.load(Ordering::Relaxed);
            rejected_timeout += stripe.rejected_timeout.load(Ordering::Relaxed);
            released += stripe.released.load(Ordering::Relaxed);
        }
        BulkheadMetricsSnapshot {
            acquired_immediate,
            acquired_queued,
            rejected_full,
            rejected_timeout,
            released,
        }
    }

    /// Captures an operational snapshot of a single partition by name, if registered.
    ///
    /// # Arguments
    ///
    /// - `&str` - Partition identifier.
    ///
    /// # Returns
    ///
    /// - `Option<BulkheadPartitionSnapshot>` - Partition state snapshot when found.
    pub fn partition_snapshot(&self, name: &str) -> Option<BulkheadPartitionSnapshot> {
        let Self { inner } = self;
        let &idx = inner.partition_by_name.get(name)?;
        let partition: &CompiledPartition = &inner.partitions[idx];
        Some(BulkheadPartitionSnapshot {
            name: partition.name.clone(),
            active_permits: partition.active_permits.count.load(Ordering::Relaxed),
            queued_waiters: partition.queued_waiters.load(Ordering::Relaxed),
            effective_limit: partition.effective_limit.load(Ordering::Relaxed),
            max_concurrent: partition.max_concurrent,
            max_wait_queue: partition.max_wait_queue,
            ewma_latency_us: partition.ewma_latency_us.load(Ordering::Relaxed),
        })
    }

    /// Emits a `503 Service Unavailable` rejection using prebuilt HTTP/1.1 wire bytes or H2/H3/HEAD fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let req: &Request = ctx.get_request();
        if req.get_version().is_http1_1() {
            let wire: &[u8] = if req.get_method().is_head() {
                inner.prebuilt_reject_head_wire.as_ref()
            } else {
                inner.prebuilt_reject_wire.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::ServiceUnavailable.code())
            .set_header(CONTENT_TYPE, inner.config.get_reject_content_type())
            .set_header(RETRY_AFTER, &inner.retry_after_header)
            .set_body(inner.config.get_reject_body().as_slice());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Test-only helper delegating to [`Self::apply_diagnostic_headers_raw`] with a [`BulkheadPermit`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&BulkheadPermit` - Active permit handle.
    #[cfg(test)]
    pub(crate) fn apply_diagnostic_headers(&self, ctx: &mut Context, permit: &BulkheadPermit) {
        self.apply_diagnostic_headers_raw(
            ctx.get_mut_response(),
            permit.inner.partition_idx,
            permit.observed_inflight(),
        );
    }

    /// Stamps diagnostic bulkhead partition and in-flight response headers when enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Active HTTP response.
    /// - `usize` - Target partition index.
    /// - `usize` - Observed active in-flight count at acquisition.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn apply_diagnostic_headers_raw(
        &self,
        resp: &mut Response,
        partition_idx: usize,
        observed_inflight: usize,
    ) {
        let Self { inner } = self;
        if !inner.config.get_emit_headers() {
            return;
        }
        let partition_name: &str = inner.partitions[partition_idx].name.as_str();
        let mut inflight_buf: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
        let inflight_str: &str = format_usize_stack(observed_inflight, &mut inflight_buf);
        if resp.get_headers().is_empty() {
            resp.set_headers_batch(&[
                (HEADER_BULKHEAD_PARTITION, partition_name),
                (HEADER_BULKHEAD_INFLIGHT, inflight_str),
            ]);
        } else {
            upsert_response_header_fast(resp, HEADER_BULKHEAD_PARTITION, partition_name);
            upsert_response_header_fast(resp, HEADER_BULKHEAD_INFLIGHT, inflight_str);
        }
    }
}

/// Process-wide singleton management for [`BulkheadPlugin`].
impl BulkheadPlugin {
    /// Initializes `slot` once with a compiled [`BulkheadEngine`] for `config`.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization slot.
    /// - `BulkheadConfig` - Bulkhead configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin instance.
    pub fn init_in(slot: &OnceLock<Self>, config: BulkheadConfig) -> &Self {
        slot.get_or_init(|| Self {
            engine: BulkheadEngine::new(config),
        })
    }

    /// Initializes the global [`BulkheadPlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `BulkheadConfig` - Bulkhead configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the process-wide plugin instance.
    pub fn init(config: BulkheadConfig) -> &'static Self {
        Self::init_in(&GLOBAL_BULKHEAD_PLUGIN, config)
    }

    /// Returns the initialized global [`BulkheadPlugin`], or `None` when unconfigured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Active plugin instance if initialized.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_BULKHEAD_PLUGIN.get()
    }

    /// Returns a reference to the shared [`BulkheadEngine`].
    ///
    /// # Returns
    ///
    /// - `&BulkheadEngine` - Compiled bulkhead engine.
    #[inline(always)]
    pub fn get_engine(&self) -> &BulkheadEngine {
        let Self { engine } = self;
        engine
    }

    /// Captures a telemetry snapshot from the global [`BulkheadPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BulkheadMetricsSnapshot>` - Counter snapshot when initialized.
    #[inline]
    pub fn metrics() -> Option<BulkheadMetricsSnapshot> {
        Self::get().map(|plugin: &Self| plugin.get_engine().metrics())
    }
}

/// Implements [`ServerHook`] for [`BulkheadRequestHook`].
impl ServerHook for BulkheadRequestHook {
    /// Constructs a per-request [`BulkheadRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Wait-free synchronous fast path admitting immediately available permits without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, exempt, or admitted immediately; `None` to run async queue/rejection.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = BulkheadPlugin::get() else {
            return Some(Status::Continue);
        };
        let engine: &BulkheadEngine = plugin.get_engine();
        if engine.is_path_exempt(ctx.get_request().get_path().as_str()) {
            return Some(Status::Continue);
        }
        let idx: usize = engine.resolve_partition_index(ctx.get_request());
        let partition: &CompiledPartition = &engine.inner.partitions[idx];
        let fail_fast: bool =
            partition.max_wait_queue == 0 || partition.max_wait_duration.is_zero();
        match engine.try_acquire_raw_index(idx, fail_fast) {
            Ok(inflight) => {
                engine.store_or_reuse_permit_slot(ctx, idx, inflight);
                Some(Status::Continue)
            }
            Err(_) => {
                if fail_fast {
                    mark_reject_pending(ctx);
                }
                None
            }
        }
    }

    /// Executes bounded FIFO waiting or flushes the prebuilt `503` rejection response.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when admitted, or `Status::Reject` after sending `503`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = BulkheadPlugin::get() else {
            return Status::Continue;
        };
        let engine: &BulkheadEngine = plugin.get_engine();
        if take_reject_pending(ctx) {
            engine.send_reject(stream, ctx).await;
            return Status::Reject;
        }
        if engine.is_path_exempt(ctx.get_request().get_path().as_str()) {
            return Status::Continue;
        }
        let idx: usize = engine.resolve_partition_index(ctx.get_request());
        match engine.acquire_index(idx).await {
            Ok(permit) => {
                ctx.set_attribute(ATTR_BULKHEAD_PERMIT, permit);
                Status::Continue
            }
            Err(_) => {
                engine.send_reject(stream, ctx).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`BulkheadResponseHook`].
impl ServerHook for BulkheadResponseHook {
    /// Constructs a per-response [`BulkheadResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously releases the request's [`BulkheadPermit`] and emits optional diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = BulkheadPlugin::get() else {
            return Some(Status::Continue);
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        let Some(slot) = find_attr_slot_mut(attrs, ATTR_BULKHEAD_PERMIT_MAP_KEY) else {
            return Some(Status::Continue);
        };
        let released_info: Option<(usize, usize)> = if let Some(any_mut) = Arc::get_mut(slot)
            && let Some(permit_mut) = any_mut.downcast_mut::<BulkheadPermit>()
        {
            if !permit_mut.inner.active_in_ctx.load(Ordering::Relaxed) {
                None
            } else {
                let info: (usize, usize) = (
                    permit_mut.inner.partition_idx,
                    permit_mut.inner.observed_inflight,
                );
                if let Some(inner_mut) = Arc::get_mut(&mut permit_mut.inner) {
                    *inner_mut.active_in_ctx.get_mut() = false;
                    inner_mut.release_exclusive();
                } else {
                    permit_mut
                        .inner
                        .active_in_ctx
                        .store(false, Ordering::Relaxed);
                    permit_mut.release();
                }
                Some(info)
            }
        } else if let Some(permit) = slot.downcast_ref::<BulkheadPermit>()
            && permit.inner.active_in_ctx.swap(false, Ordering::Relaxed)
        {
            let info: (usize, usize) = (permit.inner.partition_idx, permit.inner.observed_inflight);
            permit.release();
            Some(info)
        } else {
            None
        };
        if let Some((partition_idx, observed_inflight)) = released_info {
            plugin.get_engine().apply_diagnostic_headers_raw(
                ctx.get_mut_response(),
                partition_idx,
                observed_inflight,
            );
        }
        Some(Status::Continue)
    }

    /// Releases the request's [`BulkheadPermit`] when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
