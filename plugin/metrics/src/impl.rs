use super::*;

/// Inherent implementation of [`Counter`].
impl Counter {
    /// Creates a new zero-initialized [`Counter`].
    ///
    /// # Returns
    ///
    /// - `Self` - Counter initialized to `0`.
    pub fn new() -> Self {
        Self {
            value: AtomicU64::new(0),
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
        let Self { value } = self;
        value.fetch_add(delta, Ordering::Relaxed);
    }

    /// Reads the current counter value.
    ///
    /// # Returns
    ///
    /// - `u64` - Cumulative count.
    #[inline(always)]
    pub fn get(&self) -> u64 {
        let Self { value } = self;
        value.load(Ordering::Relaxed)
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
        let mut bucket_counts: Vec<AtomicU64> = Vec::with_capacity(sorted.len() + 1);
        for _ in 0..=sorted.len() {
            bucket_counts.push(AtomicU64::new(0));
        }
        Self {
            bounds: sorted.into_boxed_slice(),
            bound_labels: bound_labels.into_boxed_slice(),
            bucket_counts: bucket_counts.into_boxed_slice(),
            total_count: AtomicU64::new(0),
            sum_bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }

    /// Records a single floating-point observation without locks.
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
            bucket_counts,
            total_count,
            sum_bits,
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
        bucket_counts[idx].fetch_add(1, Ordering::Relaxed);
        total_count.fetch_add(1, Ordering::Relaxed);
        atomic_f64_add(sum_bits, sample);
    }

    /// Returns total recorded observations.
    ///
    /// # Returns
    ///
    /// - `u64` - Observation count.
    #[inline(always)]
    pub fn count(&self) -> u64 {
        let Self { total_count, .. } = self;
        total_count.load(Ordering::Relaxed)
    }

    /// Returns the cumulative sum of all recorded observations.
    ///
    /// # Returns
    ///
    /// - `f64` - Observation sum.
    #[inline(always)]
    pub fn sum(&self) -> f64 {
        let Self { sum_bits, .. } = self;
        f64::from_bits(sum_bits.load(Ordering::Relaxed))
    }

    /// Appends Prometheus cumulative `_bucket`, `_sum`, and `_count` lines using pre-formatted prefixes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Pre-formatted `# HELP` and `# TYPE` header.
    /// - `&[String]` - Pre-formatted finite bucket line prefixes matching `bucket_counts`.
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
        let Self { bucket_counts, .. } = self;
        out.push_str(header);
        let mut cumulative: u64 = 0;
        let mut num_buf: [u8; INT_STACK_BUF_LEN] = [0u8; INT_STACK_BUF_LEN];
        let mut num_start: usize = INT_STACK_BUF_LEN;
        let mut formatted_val: u64 = 0;
        for (bucket_prefix, bucket_count) in bucket_prefixes.iter().zip(bucket_counts.iter()) {
            cumulative += bucket_count.load(Ordering::Relaxed);
            out.push_str(bucket_prefix);
            if cumulative < 100 {
                out.push_str(PROM_DEC_0_99_NL[cumulative as usize]);
            } else {
                if cumulative != formatted_val {
                    num_start = format_u64_nl_into(cumulative, &mut num_buf);
                    formatted_val = cumulative;
                }
                if let Ok(text) = from_utf8(&num_buf[num_start..]) {
                    out.push_str(text);
                }
            }
        }
        let total: u64 = self.count();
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
            if let Ok(text) = from_utf8(&num_buf[num_start..]) {
                out.push_str(text);
                out.push_str(sum_prefix);
                push_f64_nl(self.sum(), out);
                out.push_str(count_prefix);
                out.push_str(text);
            } else {
                out.push_str(sum_prefix);
                push_f64_nl(self.sum(), out);
                out.push_str(count_prefix);
            }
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
        let duration_seconds: Histogram = Histogram::new(&DEFAULT_LATENCY_BUCKETS);
        let prom_req_header: String = format!(
            "# HELP {ns}_http_requests_total Total HTTP requests partitioned by status class.\n# TYPE {ns}_http_requests_total counter\n"
        );
        let prom_req_lines: [String; 6] = from_fn(|idx: usize| {
            format!(
                "{ns}_http_requests_total{{status_class=\"{}\"}} ",
                STATUS_CLASS_LABELS[idx]
            )
        });
        let prom_in_flight_prefix: String = format!(
            "# HELP {ns}_http_requests_in_flight Current number of active in-flight HTTP requests.\n# TYPE {ns}_http_requests_in_flight gauge\n{ns}_http_requests_in_flight "
        );
        let prom_resp_bytes_prefix: String = format!(
            "# HELP {ns}_http_response_bytes_total Cumulative HTTP response body bytes sent.\n# TYPE {ns}_http_response_bytes_total counter\n{ns}_http_response_bytes_total "
        );
        let dur_name: String = format!("{ns}_http_request_duration_seconds");
        let prom_dur_header: String =
            format!("# HELP {dur_name} {HELP_HTTP_DURATION}\n# TYPE {dur_name} histogram\n");
        let prom_dur_bucket_prefixes: Box<[String]> = duration_seconds
            .bound_labels
            .iter()
            .map(|label: &String| format!("{dur_name}_bucket{{le=\"{label}\"}} "))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let prom_dur_inf_prefix: String = format!("{dur_name}_bucket{{le=\"+Inf\"}} ");
        let prom_dur_sum_prefix: String = format!("{dur_name}_sum ");
        let prom_dur_count_prefix: String = format!("{dur_name}_count ");
        let mut builtin_est_bytes: usize = prom_req_header.len()
            + prom_in_flight_prefix.len()
            + PROM_EST_DIGITS_PER_LINE
            + prom_resp_bytes_prefix.len()
            + PROM_EST_DIGITS_PER_LINE
            + prom_dur_header.len()
            + prom_dur_inf_prefix.len()
            + PROM_EST_DIGITS_PER_LINE
            + prom_dur_sum_prefix.len()
            + PROM_EST_DIGITS_PER_LINE
            + 8
            + prom_dur_count_prefix.len()
            + PROM_EST_DIGITS_PER_LINE;
        for line_prefix in &prom_req_lines {
            builtin_est_bytes += line_prefix.len() + PROM_EST_DIGITS_PER_LINE;
        }
        for bucket_prefix in prom_dur_bucket_prefixes.iter() {
            builtin_est_bytes += bucket_prefix.len() + PROM_EST_DIGITS_PER_LINE;
        }
        Self {
            inner: Arc::new(MetricsRegistryInner {
                builtin_est_bytes,
                prom_req_header,
                prom_req_lines,
                prom_in_flight_prefix,
                prom_resp_bytes_prefix,
                prom_dur_header,
                prom_dur_bucket_prefixes,
                prom_dur_inf_prefix,
                prom_dur_sum_prefix,
                prom_dur_count_prefix,
                status_class_counts: [
                    Counter::new(),
                    Counter::new(),
                    Counter::new(),
                    Counter::new(),
                    Counter::new(),
                    Counter::new(),
                ],
                in_flight: Gauge::new(),
                response_bytes_total: Counter::new(),
                duration_seconds,
                custom_counter_count: AtomicUsize::new(0),
                custom_gauge_count: AtomicUsize::new(0),
                custom_histogram_count: AtomicUsize::new(0),
                custom_est_bytes: AtomicUsize::new(0),
                custom_counters: RwLock::new(hash_map_xx_hash3_64()),
                custom_gauges: RwLock::new(hash_map_xx_hash3_64()),
                custom_histograms: RwLock::new(hash_map_xx_hash3_64()),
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
            let mut inserted_est: usize = 0;
            let entry: &mut RegisteredCounter = write_map.entry(key.clone()).or_insert_with(|| {
                let help_str: String = help.into();
                let prom_prefix: String =
                    format!("# HELP {key} {help_str}\n# TYPE {key} counter\n{key} ");
                inserted_est = prom_prefix.len() + PROM_EST_DIGITS_PER_LINE;
                RegisteredCounter {
                    prom_prefix,
                    metric: Arc::clone(&metric),
                }
            });
            if inserted_est != 0 {
                inner.custom_counter_count.fetch_add(1, Ordering::Release);
                inner
                    .custom_est_bytes
                    .fetch_add(inserted_est, Ordering::Relaxed);
            }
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
            let mut inserted_est: usize = 0;
            let entry: &mut RegisteredGauge = write_map.entry(key.clone()).or_insert_with(|| {
                let help_str: String = help.into();
                let prom_prefix: String =
                    format!("# HELP {key} {help_str}\n# TYPE {key} gauge\n{key} ");
                inserted_est = prom_prefix.len() + PROM_EST_DIGITS_PER_LINE;
                RegisteredGauge {
                    prom_prefix,
                    metric: Arc::clone(&metric),
                }
            });
            if inserted_est != 0 {
                inner.custom_gauge_count.fetch_add(1, Ordering::Release);
                inner
                    .custom_est_bytes
                    .fetch_add(inserted_est, Ordering::Relaxed);
            }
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
            let mut inserted_est: usize = 0;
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
                    inserted_est = est;
                    RegisteredHistogram {
                        prom_header,
                        prom_bucket_prefixes,
                        prom_inf_prefix,
                        prom_sum_prefix,
                        prom_count_prefix,
                        metric: Arc::clone(&metric),
                    }
                });
            if inserted_est != 0 {
                inner.custom_histogram_count.fetch_add(1, Ordering::Release);
                inner
                    .custom_est_bytes
                    .fetch_add(inserted_est, Ordering::Relaxed);
            }
            return Arc::clone(&entry.metric);
        }
        metric
    }

    /// Increments the built-in in-flight HTTP request gauge.
    #[inline(always)]
    pub fn record_request_start(&self) {
        let Self { inner } = self;
        inner.in_flight.inc();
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
        inner.in_flight.dec();
        let class_idx: usize = match status_code / 100 {
            2 => 1,
            4 => 3,
            3 => 2,
            5 => 4,
            1 => 0,
            _ => 5,
        };
        inner.status_class_counts[class_idx].inc();
        inner.response_bytes_total.inc_by(response_bytes as u64);
        inner.duration_seconds.observe(duration_secs);
    }

    /// Returns total HTTP requests observed across all status classes.
    ///
    /// # Returns
    ///
    /// - `u64` - Cumulative request count.
    #[inline]
    pub fn total_http_requests(&self) -> u64 {
        let Self { inner } = self;
        inner.status_class_counts.iter().map(Counter::get).sum()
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
        out.push_str(&inner.prom_req_header);
        for (line_prefix, counter) in inner
            .prom_req_lines
            .iter()
            .zip(inner.status_class_counts.iter())
        {
            out.push_str(line_prefix);
            push_u64_nl(counter.get(), &mut out);
        }
        out.push_str(&inner.prom_in_flight_prefix);
        push_i64_nl(inner.in_flight.get(), &mut out);
        out.push_str(&inner.prom_resp_bytes_prefix);
        push_u64_nl(inner.response_bytes_total.get(), &mut out);
        inner.duration_seconds.write_prometheus_preformatted(
            &inner.prom_dur_header,
            &inner.prom_dur_bucket_prefixes,
            &inner.prom_dur_inf_prefix,
            &inner.prom_dur_sum_prefix,
            &inner.prom_dur_count_prefix,
            &mut out,
        );
        if inner.custom_counter_count.load(Ordering::Acquire) != 0
            && let Ok(counters) = inner.custom_counters.read()
        {
            for entry in counters.values() {
                out.push_str(&entry.prom_prefix);
                push_u64_nl(entry.metric.get(), &mut out);
            }
        }
        if inner.custom_gauge_count.load(Ordering::Acquire) != 0
            && let Ok(gauges) = inner.custom_gauges.read()
        {
            for entry in gauges.values() {
                out.push_str(&entry.prom_prefix);
                push_i64_nl(entry.metric.get(), &mut out);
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
                    &mut out,
                );
            }
        }
        out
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
            if !is_scrape_authorized(ctx, config.get_bearer_token_ref()) {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Unauthorized.code())
                    .set_body(&[] as &[u8]);
            } else {
                let body: Vec<u8> = if ctx.get_request().get_method().is_head() {
                    Vec::new()
                } else {
                    plugin.get_registry().render_prometheus().into_bytes()
                };
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::Ok.code())
                    .set_header(CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE)
                    .set_header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                    .set_body(body);
            }
            let wire: ResponseData = ctx.get_mut_response().build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        plugin.get_registry().record_request_start();
        ctx.set_attribute(ATTR_METRICS_STARTED_AT, Instant::now());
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = MetricsPlugin::get() else {
            return Status::Continue;
        };
        let Some(started_at) = ctx.try_get_attribute::<Instant, _>(ATTR_METRICS_STARTED_AT) else {
            return Status::Continue;
        };
        let status: usize = ctx.get_response().get_status_code();
        let bytes: usize = ctx.get_response().get_body().len();
        let duration_secs: f64 = started_at.elapsed().as_secs_f64();
        plugin
            .get_registry()
            .record_request_finish(status, bytes, duration_secs);
        Status::Continue
    }
}
