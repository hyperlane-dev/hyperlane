use super::*;

/// Default construction for [`HistogramShardBlock`].
impl Default for HistogramShardBlock {
    /// Constructs a zero-initialized cache-line-aligned [`HistogramShardBlock`].
    fn default() -> Self {
        Self {
            slots: from_fn(|_: usize| AtomicU64::new(0)),
        }
    }
}

/// Default construction for [`Counter`].
impl Default for Counter {
    /// Constructs a zero-initialized sharded [`Counter`].
    fn default() -> Self {
        Self::new()
    }
}

/// Inherent implementation of [`Counter`].
impl Counter {
    /// Creates a new zero-initialized [`Counter`].
    ///
    /// # Returns
    ///
    /// - `Self` - Counter initialized to `0`.
    pub fn new() -> Self {
        Self {
            active_shard_mask: AtomicU32::new(0),
            shards: Box::new(from_fn(|_: usize| PaddedAtomicU64::default())),
        }
    }

    /// Increments the counter by `1`.
    #[inline(always)]
    pub fn inc(&self) {
        self.inc_by(1);
    }

    /// Increments the counter by `delta`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Increment amount.
    #[inline(always)]
    pub fn inc_by(&self, delta: u64) {
        let Self {
            active_shard_mask,
            shards,
        } = self;
        let idx: usize = worker_metrics_shard_index();
        mark_shard_active(active_shard_mask, idx);
        shards[idx].value.fetch_add(delta, Ordering::Relaxed);
    }

    /// Reads the current counter value.
    ///
    /// # Returns
    ///
    /// - `u64` - Cumulative count.
    #[inline]
    pub fn get(&self) -> u64 {
        let Self {
            active_shard_mask,
            shards,
        } = self;
        let mut mask: u32 = active_shard_mask.load(Ordering::Acquire);
        let mut total: u64 = 0;
        while mask != 0 {
            let idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            total = total.wrapping_add(shards[idx].value.load(Ordering::Relaxed));
        }
        total
    }
}

/// Inherent implementation of [`Gauge`].
impl Gauge {
    /// Creates a new zero-initialized [`Gauge`].
    ///
    /// # Returns
    ///
    /// - `Self` - Gauge initialized to `0`.
    pub fn new() -> Self {
        Self {
            value: AtomicI64::new(0),
        }
    }

    /// Increments the gauge by `1`.
    #[inline(always)]
    pub fn inc(&self) {
        let Self { value } = self;
        value.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrements the gauge by `1`.
    #[inline(always)]
    pub fn dec(&self) {
        let Self { value } = self;
        value.fetch_sub(1, Ordering::Relaxed);
    }

    /// Adds signed `delta` to the gauge.
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed delta.
    #[inline(always)]
    pub fn add(&self, delta: i64) {
        let Self { value } = self;
        value.fetch_add(delta, Ordering::Relaxed);
    }

    /// Overwrites the gauge value atomically.
    ///
    /// # Arguments
    ///
    /// - `i64` - New gauge value.
    #[inline(always)]
    pub fn set(&self, next: i64) {
        let Self { value } = self;
        value.store(next, Ordering::Relaxed);
    }

    /// Reads the current gauge value.
    ///
    /// # Returns
    ///
    /// - `i64` - Current value.
    #[inline(always)]
    pub fn get(&self) -> i64 {
        let Self { value } = self;
        value.load(Ordering::Relaxed)
    }
}

/// Inherent implementation of [`Histogram`].
impl Histogram {
    /// Creates a lock-free [`Histogram`] with the provided upper bucket `bounds`.
    ///
    /// # Arguments
    ///
    /// - `&[f64]` - Finite bucket upper bounds (sorted and deduplicated automatically).
    ///
    /// # Returns
    ///
    /// - `Self` - Ready atomic histogram.
    pub fn new(bounds: &[f64]) -> Self {
        let mut sorted: Vec<f64> = bounds
            .iter()
            .copied()
            .filter(|v: &f64| v.is_finite())
            .collect();
        sorted.sort_by(|a: &f64, b: &f64| a.total_cmp(b));
        sorted.dedup();
        let bound_labels: Vec<String> = sorted.iter().map(|b: &f64| b.to_string()).collect();
        let slots_per_shard: usize = sorted.len() + 2;
        let shard_stride_blocks: usize = slots_per_shard.div_ceil(HISTOGRAM_BLOCK_SLOTS);
        let total_blocks: usize = METRICS_SHARD_COUNT * shard_stride_blocks;
        let mut shard_blocks: Vec<HistogramShardBlock> = Vec::with_capacity(total_blocks);
        for _ in 0..total_blocks {
            shard_blocks.push(HistogramShardBlock::default());
        }
        Self {
            bounds: sorted.into_boxed_slice(),
            bound_labels: bound_labels.into_boxed_slice(),
            active_shard_mask: AtomicU32::new(0),
            shard_stride_blocks,
            shard_blocks: shard_blocks.into_boxed_slice(),
        }
    }

    /// Loads the bucket count for `bucket_idx` aggregated across all active worker shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Bucket index in `0..=bounds.len()`.
    ///
    /// # Returns
    ///
    /// - `u64` - Aggregated bucket observation count.
    #[inline(always)]
    fn load_bucket_total(&self, bucket_idx: usize) -> u64 {
        let Self {
            active_shard_mask,
            shard_stride_blocks,
            shard_blocks,
            ..
        } = self;
        let mut mask: u32 = active_shard_mask.load(Ordering::Acquire);
        let stride: usize = *shard_stride_blocks;
        let slot_offset: usize = bucket_idx + 1;
        let mut total: u64 = 0;
        if stride == 1 {
            while mask != 0 {
                let shard_idx: usize = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                total = total.wrapping_add(
                    shard_blocks[shard_idx].slots[slot_offset].load(Ordering::Relaxed),
                );
            }
            return total;
        }
        let block_off: usize = slot_offset >> HISTOGRAM_BLOCK_SHIFT;
        let lane: usize = slot_offset & HISTOGRAM_BLOCK_MASK;
        while mask != 0 {
            let shard_idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            total = total.wrapping_add(
                shard_blocks[shard_idx * stride + block_off].slots[lane].load(Ordering::Relaxed),
            );
        }
        total
    }

    /// Records a single floating-point observation without locks or cross-core contention.
    ///
    /// # Arguments
    ///
    /// - `f64` - Observed value (for example latency in seconds).
    #[inline]
    pub fn observe(&self, sample: f64) {
        if !sample.is_finite() {
            return;
        }
        let Self {
            bounds,
            active_shard_mask,
            shard_stride_blocks,
            shard_blocks,
            ..
        } = self;
        let idx: usize = if bounds.len() <= LINEAR_SCAN_BUCKET_LIMIT {
            let mut count: usize = 0;
            for &bound in bounds.iter() {
                count += usize::from(bound < sample);
            }
            count
        } else {
            bounds.partition_point(|bound: &f64| *bound < sample)
        };
        let shard_idx: usize = worker_metrics_shard_index();
        mark_shard_active(active_shard_mask, shard_idx);
        let slot_offset: usize = idx + 1;
        let stride: usize = *shard_stride_blocks;
        if stride == 1 {
            let block: &HistogramShardBlock = &shard_blocks[shard_idx];
            block.slots[slot_offset].fetch_add(1, Ordering::Relaxed);
            atomic_f64_add(&block.slots[0], sample);
            return;
        }
        let base: usize = shard_idx * stride;
        let bucket_block: usize = base + (slot_offset >> HISTOGRAM_BLOCK_SHIFT);
        let bucket_lane: usize = slot_offset & HISTOGRAM_BLOCK_MASK;
        shard_blocks[bucket_block].slots[bucket_lane].fetch_add(1, Ordering::Relaxed);
        atomic_f64_add(&shard_blocks[base].slots[0], sample);
    }

    /// Returns total recorded observations across all active shards.
    ///
    /// # Returns
    ///
    /// - `u64` - Observation count.
    #[inline]
    pub fn count(&self) -> u64 {
        let Self {
            bounds,
            active_shard_mask,
            shard_stride_blocks,
            shard_blocks,
            ..
        } = self;
        let mut mask: u32 = active_shard_mask.load(Ordering::Acquire);
        let bucket_total_count: usize = bounds.len() + 1;
        let stride: usize = *shard_stride_blocks;
        let mut total: u64 = 0;
        if stride == 1 {
            let end_slot: usize = bucket_total_count + 1;
            while mask != 0 {
                let shard_idx: usize = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                for slot in &shard_blocks[shard_idx].slots[1..end_slot] {
                    total = total.wrapping_add(slot.load(Ordering::Relaxed));
                }
            }
            return total;
        }
        while mask != 0 {
            let shard_idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let base: usize = shard_idx * stride;
            for bucket_idx in 0..bucket_total_count {
                let slot_offset: usize = bucket_idx + 1;
                total = total.wrapping_add(
                    shard_blocks[base + (slot_offset >> HISTOGRAM_BLOCK_SHIFT)].slots
                        [slot_offset & HISTOGRAM_BLOCK_MASK]
                        .load(Ordering::Relaxed),
                );
            }
        }
        total
    }

    /// Returns the cumulative sum of all recorded observations across all active shards.
    ///
    /// # Returns
    ///
    /// - `f64` - Observation sum.
    #[inline]
    pub fn sum(&self) -> f64 {
        let Self {
            active_shard_mask,
            shard_stride_blocks,
            shard_blocks,
            ..
        } = self;
        let mut mask: u32 = active_shard_mask.load(Ordering::Acquire);
        let stride: usize = *shard_stride_blocks;
        let mut total: f64 = 0.0;
        if stride == 1 {
            while mask != 0 {
                let shard_idx: usize = mask.trailing_zeros() as usize;
                mask &= mask - 1;
                let bits: u64 = shard_blocks[shard_idx].slots[0].load(Ordering::Relaxed);
                total += f64::from_bits(bits);
            }
            return total;
        }
        while mask != 0 {
            let shard_idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let bits: u64 = shard_blocks[shard_idx * stride].slots[0].load(Ordering::Relaxed);
            total += f64::from_bits(bits);
        }
        total
    }

    /// Appends Prometheus cumulative `_bucket`, `_sum`, and `_count` lines using pre-formatted prefixes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Pre-formatted `# HELP` and `# TYPE` header.
    /// - `&[String]` - Pre-formatted finite bucket line prefixes matching `bounds`.
    /// - `&str` - Pre-formatted `+Inf` bucket line prefix.
    /// - `&str` - Pre-formatted `_sum ` line prefix.
    /// - `&str` - Pre-formatted `_count ` line prefix.
    /// - `&mut String` - Destination Prometheus exposition buffer.
    #[inline]
    pub(crate) fn write_prometheus_preformatted(
        &self,
        header: &str,
        bucket_prefixes: &[String],
        inf_prefix: &str,
        sum_prefix: &str,
        count_prefix: &str,
        out: &mut String,
    ) {
        out.push_str(header);
        let mut cumulative: u64 = 0;
        let mut num_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
        let mut num_start: usize = INT_STACK_BUF_LEN;
        let mut formatted_val: u64 = 0;
        for (bucket_idx, bucket_prefix) in bucket_prefixes.iter().enumerate() {
            cumulative = cumulative.wrapping_add(self.load_bucket_total(bucket_idx));
            out.push_str(bucket_prefix);
            if cumulative < 100 {
                out.push_str(PROM_DEC_0_99_NL[cumulative as usize]);
            } else {
                if cumulative != formatted_val {
                    num_start = format_u64_nl_into(cumulative, &mut num_buf);
                    formatted_val = cumulative;
                }
                let formatted: &[u8] = unsafe {
                    from_raw_parts(
                        num_buf.as_ptr().add(num_start).cast::<u8>(),
                        INT_STACK_BUF_LEN - num_start,
                    )
                };
                out.push_str(unsafe { from_utf8_unchecked(formatted) });
            }
        }
        let total: u64 = cumulative.wrapping_add(self.load_bucket_total(bucket_prefixes.len()));
        out.push_str(inf_prefix);
        if total < 100 {
            let total_str: &str = PROM_DEC_0_99_NL[total as usize];
            out.push_str(total_str);
            out.push_str(sum_prefix);
            push_f64_nl(self.sum(), out);
            out.push_str(count_prefix);
            out.push_str(total_str);
        } else {
            if total != formatted_val {
                num_start = format_u64_nl_into(total, &mut num_buf);
            }
            let formatted: &[u8] = unsafe {
                from_raw_parts(
                    num_buf.as_ptr().add(num_start).cast::<u8>(),
                    INT_STACK_BUF_LEN - num_start,
                )
            };
            let text: &str = unsafe { from_utf8_unchecked(formatted) };
            out.push_str(text);
            out.push_str(sum_prefix);
            push_f64_nl(self.sum(), out);
            out.push_str(count_prefix);
            out.push_str(text);
        }
    }
}

/// Default construction for [`MetricsConfig`].
impl Default for MetricsConfig {
    /// Constructs a default [`MetricsConfig`] exposing `/metrics` under namespace `"hyperlane"`.
    fn default() -> Self {
        Self {
            endpoint: DEFAULT_METRICS_ENDPOINT.to_owned(),
            namespace: DEFAULT_METRICS_NAMESPACE.to_owned(),
            bearer_token: None,
        }
    }
}

/// Inherent builders for [`MetricsConfig`].
impl MetricsConfig {
    /// Sets the scrape endpoint path.
    ///
    /// # Arguments
    ///
    /// - `E` - Path convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint<E>(mut self, endpoint: E) -> Self
    where
        E: Into<String>,
    {
        self.set_endpoint(endpoint.into());
        self
    }

    /// Sets the metric namespace prefix.
    ///
    /// # Arguments
    ///
    /// - `N` - Namespace convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_namespace<N>(mut self, namespace: N) -> Self
    where
        N: Into<String>,
    {
        self.set_namespace(namespace.into());
        self
    }

    /// Requires `Authorization: Bearer <token>` on `/metrics` scrapes.
    ///
    /// # Arguments
    ///
    /// - `T` - Secret bearer token convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bearer_token<T>(mut self, token: T) -> Self
    where
        T: Into<String>,
    {
        self.set_bearer_token(Some(token.into()));
        self
    }

    /// Borrows the optional bearer token without cloning.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Borrowed bearer token, if configured.
    #[inline(always)]
    pub(crate) fn get_bearer_token_ref(&self) -> Option<&str> {
        self.bearer_token.as_deref()
    }
}

/// Inherent constructors for [`BuiltinMetricsShard`].
impl BuiltinMetricsShard {
    /// Creates a zero-initialized cache-line-aligned [`BuiltinMetricsShard`].
    ///
    /// # Returns
    ///
    /// - `Self` - Zeroed shard.
    pub(crate) fn new() -> Self {
        Self {
            status_class_counts: from_fn(|_: usize| AtomicU64::new(0)),
            in_flight: AtomicI64::new(0),
            response_bytes_total: AtomicU64::new(0),
            duration_buckets: from_fn(|_: usize| AtomicU64::new(0)),
            duration_nanos_sum: AtomicU64::new(0),
        }
    }
}

/// Default construction for [`MetricsRegistry`].
impl Default for MetricsRegistry {
    /// Constructs a default [`MetricsRegistry`] under namespace `"hyperlane"`.
    fn default() -> Self {
        Self::new(DEFAULT_METRICS_NAMESPACE)
    }
}

/// Inherent implementation of [`MetricsRegistry`].
impl MetricsRegistry {
    /// Creates a new lock-free [`MetricsRegistry`] using `namespace` for built-in HTTP metrics.
    ///
    /// # Arguments
    ///
    /// - `N` - Metric namespace prefix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready metrics registry.
    pub fn new<N>(namespace: N) -> Self
    where
        N: Into<String>,
    {
        let ns: String = namespace.into();
        let dur_name: String = format!("{ns}_http_request_duration_seconds");
        let mut prom_template: String = String::with_capacity(1536);
        let mut prom_offsets: [usize; PROM_BUILTIN_SEGMENT_COUNT + 1] =
            [0; PROM_BUILTIN_SEGMENT_COUNT + 1];
        let mut seg_idx: usize = 0;
        let _: fmt::Result = write!(
            prom_template,
            "# HELP {ns}_http_requests_total Total HTTP requests partitioned by status class.\n# TYPE {ns}_http_requests_total counter\n{ns}_http_requests_total{{status_class=\"{}\"}} ",
            STATUS_CLASS_LABELS[0]
        );
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        for label in &STATUS_CLASS_LABELS[1..] {
            let _: fmt::Result = write!(
                prom_template,
                "{ns}_http_requests_total{{status_class=\"{label}\"}} "
            );
            seg_idx += 1;
            prom_offsets[seg_idx] = prom_template.len();
        }
        let _: fmt::Result = write!(
            prom_template,
            "# HELP {ns}_http_requests_in_flight Current number of active in-flight HTTP requests.\n# TYPE {ns}_http_requests_in_flight gauge\n{ns}_http_requests_in_flight "
        );
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        let _: fmt::Result = write!(
            prom_template,
            "# HELP {ns}_http_response_bytes_total Cumulative HTTP response body bytes sent.\n# TYPE {ns}_http_response_bytes_total counter\n{ns}_http_response_bytes_total "
        );
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        let _: fmt::Result = write!(
            prom_template,
            "# HELP {dur_name} {HELP_HTTP_DURATION}\n# TYPE {dur_name} histogram\n{dur_name}_bucket{{le=\"{}\"}} ",
            DEFAULT_LATENCY_BUCKETS[0]
        );
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        for bound in &DEFAULT_LATENCY_BUCKETS[1..] {
            let _: fmt::Result = write!(prom_template, "{dur_name}_bucket{{le=\"{bound}\"}} ");
            seg_idx += 1;
            prom_offsets[seg_idx] = prom_template.len();
        }
        let _: fmt::Result = write!(prom_template, "{dur_name}_bucket{{le=\"+Inf\"}} ");
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        let _: fmt::Result = write!(prom_template, "{dur_name}_sum ");
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        let _: fmt::Result = write!(prom_template, "{dur_name}_count ");
        seg_idx += 1;
        prom_offsets[seg_idx] = prom_template.len();
        let builtin_est_bytes: usize =
            prom_template.len() + PROM_BUILTIN_SEGMENT_COUNT * PROM_EST_DIGITS_PER_LINE + 8;
        let builtin_shards: Box<[BuiltinMetricsShard; METRICS_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| BuiltinMetricsShard::new()));
        Self {
            inner: Arc::new(MetricsRegistryInner {
                builtin_est_bytes,
                prom_template: prom_template.into_boxed_str(),
                prom_offsets,
                active_shard_mask: AtomicU32::new(0),
                builtin_shards,
                duration_extra_sum_bits: AtomicU64::new(0.0_f64.to_bits()),
                custom_counter_count: AtomicUsize::new(0),
                custom_gauge_count: AtomicUsize::new(0),
                custom_histogram_count: AtomicUsize::new(0),
                custom_est_bytes: AtomicUsize::new(0),
                custom_counters: RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
                custom_gauges: RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
                custom_histograms: RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
            }),
        }
    }

    /// Registers or retrieves a custom lock-free [`Counter`] handle.
    ///
    /// # Arguments
    ///
    /// - `N` - Metric name.
    /// - `H` - Prometheus `# HELP` description.
    ///
    /// # Returns
    ///
    /// - `Arc<Counter>` - Lock-free counter handle.
    pub fn register_counter<N, H>(&self, name: N, help: H) -> Arc<Counter>
    where
        N: Into<String>,
        H: Into<String>,
    {
        let Self { inner } = self;
        let key: String = name.into();
        if let Ok(read_map) = inner.custom_counters.read()
            && let Some(entry) = read_map.get(&key)
        {
            return Arc::clone(&entry.metric);
        }
        let metric: Arc<Counter> = Arc::new(Counter::new());
        if let Ok(mut write_map) = inner.custom_counters.write() {
            let entry: &mut RegisteredCounter = write_map.entry(key.clone()).or_insert_with(|| {
                let help_str: String = help.into();
                let prom_prefix: String =
                    format!("# HELP {key} {help_str}\n# TYPE {key} counter\n{key} ");
                inner.custom_counter_count.fetch_add(1, Ordering::Release);
                inner.custom_est_bytes.fetch_add(
                    prom_prefix.len() + PROM_EST_DIGITS_PER_LINE,
                    Ordering::Relaxed,
                );
                RegisteredCounter {
                    prom_prefix,
                    metric: Arc::clone(&metric),
                }
            });
            return Arc::clone(&entry.metric);
        }
        metric
    }

    /// Registers or retrieves a custom lock-free [`Gauge`] handle.
    ///
    /// # Arguments
    ///
    /// - `N` - Metric name.
    /// - `H` - Prometheus `# HELP` description.
    ///
    /// # Returns
    ///
    /// - `Arc<Gauge>` - Lock-free gauge handle.
    pub fn register_gauge<N, H>(&self, name: N, help: H) -> Arc<Gauge>
    where
        N: Into<String>,
        H: Into<String>,
    {
        let Self { inner } = self;
        let key: String = name.into();
        if let Ok(read_map) = inner.custom_gauges.read()
            && let Some(entry) = read_map.get(&key)
        {
            return Arc::clone(&entry.metric);
        }
        let metric: Arc<Gauge> = Arc::new(Gauge::new());
        if let Ok(mut write_map) = inner.custom_gauges.write() {
            let entry: &mut RegisteredGauge = write_map.entry(key.clone()).or_insert_with(|| {
                let help_str: String = help.into();
                let prom_prefix: String =
                    format!("# HELP {key} {help_str}\n# TYPE {key} gauge\n{key} ");
                inner.custom_gauge_count.fetch_add(1, Ordering::Release);
                inner.custom_est_bytes.fetch_add(
                    prom_prefix.len() + PROM_EST_DIGITS_PER_LINE,
                    Ordering::Relaxed,
                );
                RegisteredGauge {
                    prom_prefix,
                    metric: Arc::clone(&metric),
                }
            });
            return Arc::clone(&entry.metric);
        }
        metric
    }

    /// Registers or retrieves a custom lock-free [`Histogram`] handle.
    ///
    /// # Arguments
    ///
    /// - `N` - Metric name.
    /// - `H` - Prometheus `# HELP` description.
    /// - `&[f64]` - Bucket upper bounds.
    ///
    /// # Returns
    ///
    /// - `Arc<Histogram>` - Lock-free histogram handle.
    pub fn register_histogram<N, H>(&self, name: N, help: H, bounds: &[f64]) -> Arc<Histogram>
    where
        N: Into<String>,
        H: Into<String>,
    {
        let Self { inner } = self;
        let key: String = name.into();
        if let Ok(read_map) = inner.custom_histograms.read()
            && let Some(entry) = read_map.get(&key)
        {
            return Arc::clone(&entry.metric);
        }
        let metric: Arc<Histogram> = Arc::new(Histogram::new(bounds));
        if let Ok(mut write_map) = inner.custom_histograms.write() {
            let entry: &mut RegisteredHistogram =
                write_map.entry(key.clone()).or_insert_with(|| {
                    let help_str: String = help.into();
                    let prom_header: String =
                        format!("# HELP {key} {help_str}\n# TYPE {key} histogram\n");
                    let prom_bucket_prefixes: Box<[String]> = metric
                        .bound_labels
                        .iter()
                        .map(|label: &String| format!("{key}_bucket{{le=\"{label}\"}} "))
                        .collect::<Vec<String>>()
                        .into_boxed_slice();
                    let prom_inf_prefix: String = format!("{key}_bucket{{le=\"+Inf\"}} ");
                    let prom_sum_prefix: String = format!("{key}_sum ");
                    let prom_count_prefix: String = format!("{key}_count ");
                    let mut est: usize = prom_header.len()
                        + prom_inf_prefix.len()
                        + PROM_EST_DIGITS_PER_LINE
                        + prom_sum_prefix.len()
                        + PROM_EST_DIGITS_PER_LINE
                        + 8
                        + prom_count_prefix.len()
                        + PROM_EST_DIGITS_PER_LINE;
                    for bucket_prefix in prom_bucket_prefixes.iter() {
                        est += bucket_prefix.len() + PROM_EST_DIGITS_PER_LINE;
                    }
                    inner.custom_histogram_count.fetch_add(1, Ordering::Release);
                    inner.custom_est_bytes.fetch_add(est, Ordering::Relaxed);
                    RegisteredHistogram {
                        prom_header,
                        prom_bucket_prefixes,
                        prom_inf_prefix,
                        prom_sum_prefix,
                        prom_count_prefix,
                        metric: Arc::clone(&metric),
                    }
                });
            return Arc::clone(&entry.metric);
        }
        metric
    }

    /// Increments the built-in in-flight HTTP request gauge.
    #[inline(always)]
    pub fn record_request_start(&self) {
        let Self { inner } = self;
        let idx: usize = worker_metrics_shard_index();
        mark_shard_active(&inner.active_shard_mask, idx);
        inner.builtin_shards[idx]
            .in_flight
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Records a completed HTTP exchange directly from integer nanoseconds without float or CAS loops.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    /// - `usize` - Response body length in bytes.
    /// - `u64` - Request duration in integer nanoseconds.
    #[inline]
    pub(crate) fn record_request_finish_nanos(
        &self,
        status_code: usize,
        response_bytes: usize,
        duration_ns: u64,
    ) {
        let Self { inner } = self;
        let idx: usize = worker_metrics_shard_index();
        mark_shard_active(&inner.active_shard_mask, idx);
        let shard: &BuiltinMetricsShard = &inner.builtin_shards[idx];
        shard.in_flight.fetch_sub(1, Ordering::Relaxed);
        let class_idx: usize = match status_code / 100 {
            2 => 1,
            4 => 3,
            3 => 2,
            5 => 4,
            1 => 0,
            _ => 5,
        };
        shard.status_class_counts[class_idx].fetch_add(1, Ordering::Relaxed);
        shard
            .response_bytes_total
            .fetch_add(response_bytes as u64, Ordering::Relaxed);
        let mut bucket_idx: usize = usize::from(DEFAULT_LATENCY_BUCKETS_NS[5] < duration_ns) * 6;
        bucket_idx += usize::from(DEFAULT_LATENCY_BUCKETS_NS[bucket_idx + 2] < duration_ns) * 3;
        bucket_idx += usize::from(DEFAULT_LATENCY_BUCKETS_NS[bucket_idx] < duration_ns)
            + usize::from(DEFAULT_LATENCY_BUCKETS_NS[bucket_idx + 1] < duration_ns)
            + usize::from(DEFAULT_LATENCY_BUCKETS_NS[bucket_idx + 2] < duration_ns);
        shard.duration_buckets[bucket_idx].fetch_add(1, Ordering::Relaxed);
        shard
            .duration_nanos_sum
            .fetch_add(duration_ns, Ordering::Relaxed);
    }

    /// Records a completed HTTP exchange in lock-free built-in counters and latency histogram.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    /// - `usize` - Response body length in bytes.
    /// - `f64` - Request duration in seconds.
    #[inline]
    pub fn record_request_finish(
        &self,
        status_code: usize,
        response_bytes: usize,
        duration_secs: f64,
    ) {
        let Self { inner } = self;
        let idx: usize = worker_metrics_shard_index();
        mark_shard_active(&inner.active_shard_mask, idx);
        let shard: &BuiltinMetricsShard = &inner.builtin_shards[idx];
        shard.in_flight.fetch_sub(1, Ordering::Relaxed);
        let class_idx: usize = match status_code / 100 {
            2 => 1,
            4 => 3,
            3 => 2,
            5 => 4,
            1 => 0,
            _ => 5,
        };
        shard.status_class_counts[class_idx].fetch_add(1, Ordering::Relaxed);
        shard
            .response_bytes_total
            .fetch_add(response_bytes as u64, Ordering::Relaxed);
        if duration_secs.is_finite() {
            let mut bucket_idx: usize = usize::from(DEFAULT_LATENCY_BUCKETS[5] < duration_secs) * 6;
            bucket_idx += usize::from(DEFAULT_LATENCY_BUCKETS[bucket_idx + 2] < duration_secs) * 3;
            bucket_idx += usize::from(DEFAULT_LATENCY_BUCKETS[bucket_idx] < duration_secs)
                + usize::from(DEFAULT_LATENCY_BUCKETS[bucket_idx + 1] < duration_secs)
                + usize::from(DEFAULT_LATENCY_BUCKETS[bucket_idx + 2] < duration_secs);
            shard.duration_buckets[bucket_idx].fetch_add(1, Ordering::Relaxed);
            if (0.0..MAX_SHARD_DURATION_SECS).contains(&duration_secs) {
                let nanos: u64 = (duration_secs * NANOS_PER_SEC_F64) as u64;
                shard.duration_nanos_sum.fetch_add(nanos, Ordering::Relaxed);
            } else {
                atomic_f64_add(&inner.duration_extra_sum_bits, duration_secs);
            }
        }
    }

    /// Returns total HTTP requests observed across all status classes.
    ///
    /// # Returns
    ///
    /// - `u64` - Cumulative request count.
    #[inline]
    pub fn total_http_requests(&self) -> u64 {
        let Self { inner } = self;
        let mut mask: u32 = inner.active_shard_mask.load(Ordering::Acquire);
        let mut total: u64 = 0;
        while mask != 0 {
            let idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            for counter in &inner.builtin_shards[idx].status_class_counts {
                total = total.wrapping_add(counter.load(Ordering::Relaxed));
            }
        }
        total
    }

    /// Renders all built-in and custom metrics into Prometheus text exposition format 0.0.4.
    ///
    /// # Returns
    ///
    /// - `String` - Prometheus scrape body.
    pub fn render_prometheus(&self) -> String {
        let Self { inner } = self;
        let capacity: usize =
            inner.builtin_est_bytes + inner.custom_est_bytes.load(Ordering::Relaxed);
        let mut out: String = String::with_capacity(capacity);
        self.render_prometheus_into(&mut out);
        out
    }

    /// Returns the estimated byte length of the rendered Prometheus exposition body.
    ///
    /// # Returns
    ///
    /// - `usize` - Estimated output length in bytes.
    #[inline(always)]
    pub(crate) fn estimated_prometheus_bytes(&self) -> usize {
        let Self { inner } = self;
        inner.builtin_est_bytes + inner.custom_est_bytes.load(Ordering::Relaxed)
    }

    /// Appends all built-in and custom metrics into `out` in Prometheus text exposition format 0.0.4.
    ///
    /// # Arguments
    ///
    /// - `&mut String` - Destination Prometheus exposition buffer.
    pub(crate) fn render_prometheus_into(&self, out: &mut String) {
        let Self { inner } = self;
        let mut status_totals: [u64; 6] = [0; 6];
        let mut in_flight_total: i64 = 0;
        let mut resp_bytes_total: u64 = 0;
        let mut bucket_totals: [u64; 12] = [0; 12];
        let mut dur_overflow_total: u64 = 0;
        let mut dur_nanos_total: u128 = 0;
        let mut mask: u32 = inner.active_shard_mask.load(Ordering::Acquire);
        while mask != 0 {
            let shard_idx: usize = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let shard: &BuiltinMetricsShard = &inner.builtin_shards[shard_idx];
            for (total, count) in status_totals
                .iter_mut()
                .zip(shard.status_class_counts.iter())
            {
                *total = total.wrapping_add(count.load(Ordering::Relaxed));
            }
            in_flight_total = in_flight_total.wrapping_add(shard.in_flight.load(Ordering::Relaxed));
            resp_bytes_total =
                resp_bytes_total.wrapping_add(shard.response_bytes_total.load(Ordering::Relaxed));
            for (total, count) in bucket_totals.iter_mut().zip(shard.duration_buckets.iter()) {
                *total = total.wrapping_add(count.load(Ordering::Relaxed));
            }
            dur_overflow_total =
                dur_overflow_total.wrapping_add(shard.duration_buckets[12].load(Ordering::Relaxed));
            dur_nanos_total = dur_nanos_total
                .wrapping_add(u128::from(shard.duration_nanos_sum.load(Ordering::Relaxed)));
        }
        let mut dur_count_total: u64 = dur_overflow_total;
        for &count in &bucket_totals {
            dur_count_total = dur_count_total.wrapping_add(count);
        }
        let extra_bits: u64 = inner.duration_extra_sum_bits.load(Ordering::Relaxed);
        let tpl: &str = &inner.prom_template;
        let off: &[usize; PROM_BUILTIN_SEGMENT_COUNT + 1] = &inner.prom_offsets;
        for (idx, count) in status_totals.iter().enumerate() {
            out.push_str(&tpl[off[idx]..off[idx + 1]]);
            push_u64_nl(*count, out);
        }
        out.push_str(&tpl[off[6]..off[7]]);
        push_i64_nl(in_flight_total, out);
        out.push_str(&tpl[off[7]..off[8]]);
        push_u64_nl(resp_bytes_total, out);
        let mut cumulative: u64 = 0;
        let mut num_buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] =
            [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
        let mut num_start: usize = INT_STACK_BUF_LEN;
        let mut formatted_val: u64 = 0;
        for (idx, bucket_count) in bucket_totals.iter().enumerate() {
            cumulative = cumulative.wrapping_add(*bucket_count);
            out.push_str(&tpl[off[8 + idx]..off[9 + idx]]);
            if cumulative < 100 {
                out.push_str(PROM_DEC_0_99_NL[cumulative as usize]);
            } else {
                if cumulative != formatted_val {
                    num_start = format_u64_nl_into(cumulative, &mut num_buf);
                    formatted_val = cumulative;
                }
                let formatted: &[u8] = unsafe {
                    from_raw_parts(
                        num_buf.as_ptr().add(num_start).cast::<u8>(),
                        INT_STACK_BUF_LEN - num_start,
                    )
                };
                out.push_str(unsafe { from_utf8_unchecked(formatted) });
            }
        }
        out.push_str(&tpl[off[20]..off[21]]);
        if dur_count_total < 100 {
            let total_str: &str = PROM_DEC_0_99_NL[dur_count_total as usize];
            out.push_str(total_str);
            out.push_str(&tpl[off[21]..off[22]]);
            push_duration_sum_nl(dur_nanos_total, extra_bits, out);
            out.push_str(&tpl[off[22]..off[23]]);
            out.push_str(total_str);
        } else {
            if dur_count_total != formatted_val {
                num_start = format_u64_nl_into(dur_count_total, &mut num_buf);
            }
            let formatted: &[u8] = unsafe {
                from_raw_parts(
                    num_buf.as_ptr().add(num_start).cast::<u8>(),
                    INT_STACK_BUF_LEN - num_start,
                )
            };
            let text: &str = unsafe { from_utf8_unchecked(formatted) };
            out.push_str(text);
            out.push_str(&tpl[off[21]..off[22]]);
            push_duration_sum_nl(dur_nanos_total, extra_bits, out);
            out.push_str(&tpl[off[22]..off[23]]);
            out.push_str(text);
        }
        if inner.custom_counter_count.load(Ordering::Acquire) != 0
            && let Ok(counters) = inner.custom_counters.read()
        {
            for entry in counters.values() {
                out.push_str(&entry.prom_prefix);
                push_u64_nl(entry.metric.get(), out);
            }
        }
        if inner.custom_gauge_count.load(Ordering::Acquire) != 0
            && let Ok(gauges) = inner.custom_gauges.read()
        {
            for entry in gauges.values() {
                out.push_str(&entry.prom_prefix);
                push_i64_nl(entry.metric.get(), out);
            }
        }
        if inner.custom_histogram_count.load(Ordering::Acquire) != 0
            && let Ok(histograms) = inner.custom_histograms.read()
        {
            for entry in histograms.values() {
                entry.metric.write_prometheus_preformatted(
                    &entry.prom_header,
                    &entry.prom_bucket_prefixes,
                    &entry.prom_inf_prefix,
                    &entry.prom_sum_prefix,
                    &entry.prom_count_prefix,
                    out,
                );
            }
        }
    }
}

/// Inherent implementation of [`MetricsPlugin`].
impl MetricsPlugin {
    /// Initializes the global [`MetricsPlugin`] once with `config` and an automatically created registry.
    ///
    /// # Arguments
    ///
    /// - `MetricsConfig` - Scrape endpoint, namespace, and optional auth settings.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: MetricsConfig) -> &'static Self {
        let registry: MetricsRegistry = MetricsRegistry::new(config.get_namespace().clone());
        Self::init_with_registry(config, registry)
    }

    /// Initializes the global [`MetricsPlugin`] once with `config` and a pre-created [`MetricsRegistry`].
    ///
    /// # Arguments
    ///
    /// - `MetricsConfig` - Scrape endpoint and auth settings.
    /// - `MetricsRegistry` - Shared metrics registry.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_registry(config: MetricsConfig, registry: MetricsRegistry) -> &'static Self {
        METRICS_PLUGIN.get_or_init(|| Self { config, registry })
    }

    /// Returns the initialized global [`MetricsPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        METRICS_PLUGIN.get()
    }

    /// Returns the active [`MetricsConfig`].
    ///
    /// # Returns
    ///
    /// - `&MetricsConfig` - Active metrics configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &MetricsConfig {
        &self.config
    }

    /// Returns the shared lock-free [`MetricsRegistry`].
    ///
    /// # Returns
    ///
    /// - `&MetricsRegistry` - Active metrics registry.
    #[inline(always)]
    pub fn get_registry(&self) -> &MetricsRegistry {
        &self.registry
    }
}

/// Implements [`ServerHook`] for [`MetricsRequestHook`].
impl ServerHook for MetricsRequestHook {
    /// Constructs a per-request [`MetricsRequestHook`].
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

    /// Synchronously handles normal non-scrape requests and unconfigured pass-through without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for pass-through/normal requests, or `None` for `/metrics` scrapes.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = MetricsPlugin::get() else {
            return Some(Status::Continue);
        };
        if ctx.get_request().get_path() == plugin.get_config().get_endpoint() {
            return None;
        }
        plugin.get_registry().record_request_start();
        put_metrics_started_at(ctx, Instant::now());
        Some(Status::Continue)
    }

    /// Answers `/metrics` scrapes or starts request timing and increments in-flight gauge.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after answering `/metrics`; `Status::Continue` for normal requests.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = MetricsPlugin::get() else {
            return Status::Continue;
        };
        let config: &MetricsConfig = plugin.get_config();
        if ctx.get_request().get_path() == config.get_endpoint() {
            let is_http11: bool = ctx.get_request().get_version().is_http1_1();
            if !is_scrape_authorized(ctx, config.get_bearer_token_ref()) {
                if is_http11 {
                    let _: Result<(), ResponseError> =
                        stream.try_send(get_metrics_401_wire()).await;
                    return Status::Reject;
                }
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Unauthorized.code())
                    .set_body(&[] as &[u8]);
                let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
                return Status::Reject;
            }
            let is_head: bool = ctx.get_request().get_method().is_head();
            if is_http11 {
                if is_head {
                    let _: Result<(), ResponseError> =
                        stream.try_send(get_metrics_200_head_wire()).await;
                    return Status::Reject;
                }
                let registry: &MetricsRegistry = plugin.get_registry();
                let mut wire: String = take_metrics_wire_buf(registry.estimated_prometheus_bytes());
                registry.render_prometheus_into(&mut wire);
                let start: usize = finalize_metrics_http11_wire(&mut wire);
                let _: Result<(), ResponseError> = stream.try_send(&wire.as_bytes()[start..]).await;
                return_metrics_wire_buf(wire);
                return Status::Reject;
            }
            let body: Vec<u8> = if is_head {
                Vec::new()
            } else {
                plugin.get_registry().render_prometheus().into_bytes()
            };
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Ok.code())
                .set_header(CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)
                .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                .set_body(body);
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        plugin.get_registry().record_request_start();
        put_metrics_started_at(ctx, Instant::now());
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`MetricsResponseHook`].
impl ServerHook for MetricsResponseHook {
    /// Constructs a per-response [`MetricsResponseHook`].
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

    /// Synchronously records HTTP status class, response bytes, and integer-nanosecond latency without async futures.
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
        let Some(plugin) = MetricsPlugin::get() else {
            return Some(Status::Continue);
        };
        let Some(started_at) = get_metrics_started_at(ctx) else {
            return Some(Status::Continue);
        };
        let status: usize = ctx.get_response().get_status_code();
        let bytes: usize = ctx.get_response().get_body().len();
        let duration_ns: u64 = started_at.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        plugin
            .get_registry()
            .record_request_finish_nanos(status, bytes, duration_ns);
        Some(Status::Continue)
    }

    /// Records HTTP status class, response payload bytes, and latency histogram observation.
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
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
