use super::*;

/// Implements [`Display`] for [`DedupStatus`].
impl Display for DedupStatus {
    /// Formats this status as its canonical `X-Dedup-Status` header value.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let label: &str = match self {
            Self::Leader => DEDUP_STATUS_LEADER,
            Self::Coalesced => DEDUP_STATUS_COALESCED,
            Self::Bypass => DEDUP_STATUS_BYPASS,
        };
        f.write_str(label)
    }
}

/// Implements [`Default`] for [`DedupConfig`].
impl Default for DedupConfig {
    /// Constructs a production-safe default [`DedupConfig`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            max_inflight_flights: DEFAULT_MAX_INFLIGHT_FLIGHTS,
            max_body_bytes: DEFAULT_MAX_COALESCED_BODY_BYTES,
            wait_timeout_ms: DEFAULT_WAIT_TIMEOUT_MS,
            include_query: true,
            bypass_authenticated: true,
            coalesce_error_statuses: false,
            emit_status_header: true,
            vary_headers: Vec::new(),
            bypass_paths: Vec::new(),
            bypass_prefixes: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`DedupConfig`].
impl DedupConfig {
    /// Sets the maximum concurrent tracked singleflight keys across all shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum active flights (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_inflight_flights(mut self, max_flights: usize) -> Self {
        self.set_max_inflight_flights(max_flights.max(1));
        self
    }

    /// Sets the maximum coalesced response body size in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body bytes eligible for broadcast.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_body_bytes(max_bytes);
        self
    }

    /// Sets the follower wait timeout in milliseconds (`0` disables timeout).
    ///
    /// # Arguments
    ///
    /// - `u64` - Timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_wait_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.set_wait_timeout_ms(timeout_ms);
        self
    }

    /// Enables or disables including query parameters in derived flight keys.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether query parameters partition flights.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_query(mut self, include_query: bool) -> Self {
        self.set_include_query(include_query);
        self
    }

    /// Enables or disables bypassing requests with `Authorization` or `Cookie` headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether authenticated requests bypass coalescing.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bypass_authenticated(mut self, bypass: bool) -> Self {
        self.set_bypass_authenticated(bypass);
        self
    }

    /// Enables or disables coalescing `4xx`/`5xx` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether non-`2xx`/`3xx` responses are broadcast to followers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_coalesce_error_statuses(mut self, coalesce_errors: bool) -> Self {
        self.set_coalesce_error_statuses(coalesce_errors);
        self
    }

    /// Enables or disables emitting `X-Dedup-Status` diagnostic response headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to stamp `X-Dedup-Status`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_status_header(mut self, emit: bool) -> Self {
        self.set_emit_status_header(emit);
        self
    }

    /// Configures request header names included in the singleflight key.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_vary_headers<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_vary_headers(headers.into_iter().map(Into::into).collect());
        self
    }

    /// Configures exact request paths excluded from coalescing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact path strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bypass_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_bypass_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Configures segment-bounded path prefixes excluded from coalescing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefix strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_bypass_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_bypass_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }
}

/// Inherent accessors and lazy wire caching for [`CoalescedPayload`].
impl CoalescedPayload {
    /// Returns the structured [`CoalescedResponse`] carried by this payload.
    ///
    /// # Returns
    ///
    /// - `&CoalescedResponse` - Captured status, headers, and body.
    #[inline(always)]
    pub fn get_response(&self) -> &CoalescedResponse {
        let Self { response, .. } = self;
        response
    }

    /// Returns lazily prebuilt HTTP/1.1 `GET` wire bytes shared across all coalesced HTTP/1.1 followers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Dedup-Status: COALESCED` is included in the wire bytes.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Complete serialized HTTP/1.1 `GET` response wire bytes.
    #[inline]
    pub(crate) fn get_h11_wire(&self, emit_header: bool) -> &[u8] {
        let Self {
            response, wire_h11, ..
        } = self;
        wire_h11
            .get_or_init(|| build_coalesced_h11_wire(response, emit_header, false))
            .as_slice()
    }

    /// Returns lazily prebuilt HTTP/1.1 `HEAD` wire bytes shared across all coalesced HTTP/1.1 `HEAD` followers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Dedup-Status: COALESCED` is included in the wire bytes.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Complete serialized HTTP/1.1 `HEAD` response wire bytes.
    #[inline]
    pub(crate) fn get_h11_wire_head(&self, emit_header: bool) -> &[u8] {
        let Self {
            response,
            wire_h11_head,
            ..
        } = self;
        wire_h11_head
            .get_or_init(|| build_coalesced_h11_wire(response, emit_header, true))
            .as_slice()
    }
}

/// Default construction for [`DedupMetrics`].
impl Default for DedupMetrics {
    /// Allocates 32 zero-initialized cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized sharded telemetry state.
    fn default() -> Self {
        Self {
            active_flights: AtomicUsize::new(0),
            stripes: Box::new(from_fn(|_: usize| DedupMetricStripe::default())),
        }
    }
}

/// Inherent helpers for [`DedupMetrics`].
impl DedupMetrics {
    /// Returns the calling thread's dedicated telemetry counter stripe.
    ///
    /// # Returns
    ///
    /// - `&DedupMetricStripe` - Cache-line-isolated stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &DedupMetricStripe {
        let Self { stripes, .. } = self;
        &stripes[current_dedup_stripe()]
    }

    /// Aggregates all 32 per-thread stripes into a consistent [`DedupMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `DedupMetricsSnapshot` - Aggregated point-in-time metrics snapshot.
    #[inline]
    pub(crate) fn snapshot(&self) -> DedupMetricsSnapshot {
        let Self {
            active_flights,
            stripes,
        } = self;
        let mut leaders_total: u64 = 0;
        let mut coalesced_total: u64 = 0;
        let mut bypassed_total: u64 = 0;
        let mut timed_out_total: u64 = 0;
        let mut aborted_total: u64 = 0;
        for stripe in stripes.iter() {
            leaders_total += stripe.leaders_total.load(Ordering::Relaxed);
            coalesced_total += stripe.coalesced_total.load(Ordering::Relaxed);
            bypassed_total += stripe.bypassed_total.load(Ordering::Relaxed);
            timed_out_total += stripe.timed_out_total.load(Ordering::Relaxed);
            aborted_total += stripe.aborted_total.load(Ordering::Relaxed);
        }
        DedupMetricsSnapshot {
            leaders_total,
            coalesced_total,
            bypassed_total,
            timed_out_total,
            aborted_total,
            active_flights: active_flights.load(Ordering::Relaxed),
        }
    }
}

/// Inherent completion helpers for [`DedupLeaderGuard`].
impl DedupLeaderGuard {
    /// Removes this leader flight from its shard table and marks the guard finished.
    ///
    /// Removing the shard entry before inspecting follower reference counts guarantees
    /// that no new follower can attach to `self.flight` afterward.
    #[inline]
    pub(crate) fn detach_from_shard(&mut self) {
        let Self {
            engine,
            shard_idx,
            key,
            flight,
            finished,
        } = self;
        *finished = true;
        let removed: bool = {
            let mut map: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
                lock_shard(&engine.shards[*shard_idx]);
            if map
                .get(key.as_ref())
                .is_some_and(|cur: &Arc<DedupFlight>| Arc::ptr_eq(cur, flight))
            {
                let _: Option<Arc<DedupFlight>> = map.remove(key.as_ref());
                true
            } else {
                false
            }
        };
        if removed {
            engine
                .metrics
                .active_flights
                .fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Reports whether any waiting followers still hold a clone of this leader's flight handle.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one follower is awaiting this flight's outcome.
    #[inline(always)]
    pub(crate) fn has_followers(&self) -> bool {
        let Self { flight, .. } = self;
        Arc::strong_count(flight) > 1
    }

    /// Publishes `outcome` to already-detached waiting followers and wakes them.
    ///
    /// # Arguments
    ///
    /// - `DedupOutcome` - Terminal outcome broadcast to waiting followers.
    #[inline]
    pub(crate) fn publish_detached(self, outcome: DedupOutcome) {
        let Self { engine, flight, .. } = &self;
        if matches!(outcome, DedupOutcome::Aborted) {
            engine
                .metrics
                .stripe()
                .aborted_total
                .fetch_add(1, Ordering::Relaxed);
        }
        let _: Result<(), DedupOutcome> = flight.outcome.set(outcome);
        flight.notify.notify_waiters();
    }

    /// Finalizes this leader flight, removes its shard entry, publishes `outcome`, and wakes followers.
    ///
    /// # Arguments
    ///
    /// - `DedupOutcome` - Terminal outcome broadcast to waiting followers.
    pub(crate) fn complete(mut self, outcome: DedupOutcome) {
        self.detach_from_shard();
        self.publish_detached(outcome);
    }
}

/// Guarantees waiting followers never hang if a leader panics, rejects early, or disconnects.
impl Drop for DedupLeaderGuard {
    /// Aborts the flight and wakes all waiting followers if dropped prior to [`Self::complete`].
    fn drop(&mut self) {
        let Self {
            engine,
            shard_idx,
            key,
            flight,
            finished,
        } = self;
        if *finished {
            return;
        }
        let removed: bool = {
            let mut map: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
                lock_shard(&engine.shards[*shard_idx]);
            if map
                .get(key.as_ref())
                .is_some_and(|cur: &Arc<DedupFlight>| Arc::ptr_eq(cur, flight))
            {
                let _: Option<Arc<DedupFlight>> = map.remove(key.as_ref());
                true
            } else {
                false
            }
        };
        if removed {
            engine
                .metrics
                .active_flights
                .fetch_sub(1, Ordering::Relaxed);
        }
        engine
            .metrics
            .stripe()
            .aborted_total
            .fetch_add(1, Ordering::Relaxed);
        let _: Result<(), DedupOutcome> = flight.outcome.set(DedupOutcome::Aborted);
        flight.notify.notify_waiters();
    }
}

/// Inherent implementation of [`DedupEngine`].
impl DedupEngine {
    /// Compiles a new 64-shard [`DedupEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `DedupConfig` - Singleflight coalescing policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled deduplication engine.
    pub fn new(config: DedupConfig) -> Self {
        let vary_headers_lower: Box<[String]> = config
            .get_vary_headers()
            .iter()
            .map(|name: &String| name.trim().to_ascii_lowercase())
            .filter(|name: &String| !name.is_empty())
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let exact_list: Vec<String> = config
            .get_bypass_paths()
            .iter()
            .map(|path: &String| path.trim().to_owned())
            .filter(|path: &String| !path.is_empty())
            .collect();
        let (bypass_exact_mask, bypass_exact_min_len, has_root_bypass_exact): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_mix_mask(&exact_list);
        let mut bypass_exact_len_mask: u64 = 0;
        for item in &exact_list {
            if item.len() > 1 {
                bypass_exact_len_mask |= length_mask_bit(item.len());
            }
        }
        let (bypass_path_set, bypass_paths_small): (
            Option<HashSetXxHash3_64<String>>,
            Box<[String]>,
        ) = if exact_list.len() > BYPASS_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for item in exact_list {
                let _: bool = set.insert(item);
            }
            (Some(set), Box::new([]))
        } else {
            (None, exact_list.into_boxed_slice())
        };
        let bypass_prefixes: Box<[String]> = config
            .get_bypass_prefixes()
            .iter()
            .filter(|prefix: &&String| !prefix.trim().is_empty())
            .map(|prefix: &String| normalize_prefix(prefix))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let (bypass_prefix_mask, bypass_prefix_min_len, has_root_bypass_prefix): (
            [u64; 4],
            usize,
            bool,
        ) = build_path_mix_mask(&bypass_prefixes);
        let has_path_bypasses: bool = bypass_path_set.is_some()
            || !bypass_paths_small.is_empty()
            || !bypass_prefixes.is_empty();
        let shards: Box<[DedupShard; DEDUP_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| DedupShard {
                flights: Mutex::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
            }));
        Self {
            inner: Arc::new(DedupEngineInner {
                config,
                vary_headers_lower,
                bypass_path_set,
                bypass_paths_small,
                bypass_exact_mask,
                bypass_exact_len_mask,
                bypass_exact_min_len,
                has_root_bypass_exact,
                bypass_prefixes,
                bypass_prefix_mask,
                bypass_prefix_min_len,
                has_root_bypass_prefix,
                has_path_bypasses,
                shards,
                metrics: DedupMetrics::default(),
            }),
        }
    }

    /// Returns the active [`DedupConfig`].
    ///
    /// # Returns
    ///
    /// - `&DedupConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &DedupConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Captures a point-in-time snapshot of all atomic telemetry counters.
    ///
    /// # Returns
    ///
    /// - `DedupMetricsSnapshot` - Telemetry snapshot.
    #[inline]
    pub fn metrics(&self) -> DedupMetricsSnapshot {
        let Self { inner } = self;
        inner.metrics.snapshot()
    }

    /// Checks whether `path` is excluded by configured exact paths or segment-bounded prefixes.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` must bypass coalescing.
    #[inline]
    fn is_path_bypassed(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_path_bypasses {
            return false;
        }
        if (path.len() <= 1 || (inner.bypass_exact_len_mask & length_mask_bit(path.len())) != 0)
            && path_mix_may_match(
                path,
                &inner.bypass_exact_mask,
                inner.bypass_exact_min_len,
                inner.has_root_bypass_exact,
            )
        {
            if let Some(ref set) = inner.bypass_path_set {
                if set.contains(path) {
                    return true;
                }
            } else if inner
                .bypass_paths_small
                .iter()
                .any(|exact: &String| exact.as_str() == path)
            {
                return true;
            }
        }
        if !inner.bypass_prefixes.is_empty()
            && path_mix_may_match(
                path,
                &inner.bypass_prefix_mask,
                inner.bypass_prefix_min_len,
                inner.has_root_bypass_prefix,
            )
        {
            return inner
                .bypass_prefixes
                .iter()
                .any(|prefix: &String| path_matches_prefix(path, prefix));
        }
        false
    }

    /// Reports whether `request` is eligible for singleflight coalescing without allocating a key.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request must bypass coalescing.
    #[inline(always)]
    pub(crate) fn should_bypass_request(&self, request: &Request) -> bool {
        let method: &Method = request.get_method();
        if !method.is_get() && !method.is_head() {
            return true;
        }
        let Self { inner } = self;
        let config: &DedupConfig = &inner.config;
        if config.get_bypass_authenticated() && has_auth_or_cookie_header(request.get_headers()) {
            return true;
        }
        self.is_path_bypassed(request.get_path().as_str())
    }

    /// Derives the canonical singleflight key for `request`, or `None` when the request must bypass.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Canonical singleflight key, or `None` on bypass.
    pub fn derive_key(&self, request: &Request) -> Option<String> {
        if self.should_bypass_request(request) {
            return None;
        }
        Some(self.derive_key_unchecked(request))
    }

    /// Derives the canonical singleflight key assuming `request` has already passed bypass checks.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request already verified eligible for coalescing.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical singleflight key.
    fn derive_key_unchecked(&self, request: &Request) -> String {
        let Self { inner } = self;
        let config: &DedupConfig = &inner.config;
        let path: &str = request.get_path().as_str();
        let method_str: &str = if request.get_method().is_head() {
            HEAD
        } else {
            GET
        };
        let querys: &RequestQuerys = request.get_querys();
        let include_q: bool = config.get_include_query() && !querys.is_empty();
        if !include_q && inner.vary_headers_lower.is_empty() {
            let total: usize = method_str.len() + 1 + path.len();
            let mut key_bytes: Vec<u8> = Vec::with_capacity(total);
            // SAFETY: `method_str`, `KEY_DELIM` (`0x1f`), and `path` are valid UTF-8 and fit in `total`.
            unsafe {
                let dst: *mut u8 = key_bytes.as_mut_ptr();
                copy_nonoverlapping(method_str.as_ptr(), dst, method_str.len());
                *dst.add(method_str.len()) = KEY_DELIM as u8;
                copy_nonoverlapping(path.as_ptr(), dst.add(method_str.len() + 1), path.len());
                key_bytes.set_len(total);
                return String::from_utf8_unchecked(key_bytes);
            }
        }
        let req_headers: &RequestHeaders = request.get_headers();
        let mut key: String = String::with_capacity(
            method_str.len()
                + 1
                + path.len()
                + if include_q { 48 } else { 0 }
                + inner.vary_headers_lower.len() * 32,
        );
        key.push_str(method_str);
        key.push(KEY_DELIM);
        key.push_str(path);
        if include_q {
            key.push(QUERY_SEP);
            let qlen: usize = querys.len();
            if qlen == 1 {
                for (qkey, qvals) in querys {
                    key.push_str(qkey);
                    key.push(KEY_KV_SEP);
                    for (v_idx, val) in qvals.iter().enumerate() {
                        if v_idx > 0 {
                            key.push(VALUE_JOIN_SEP);
                        }
                        key.push_str(val);
                    }
                }
            } else if qlen <= DEDUP_QUERY_STACK_SORT_CAP {
                let mut stack_pairs: [MaybeUninit<(&str, &VecDeque<String>)>;
                    DEDUP_QUERY_STACK_SORT_CAP] =
                    [const { MaybeUninit::uninit() }; DEDUP_QUERY_STACK_SORT_CAP];
                let mut count: usize = 0;
                for (qk, qvs) in querys {
                    stack_pairs[count].write((qk.as_str(), qvs));
                    count += 1;
                }
                let pairs_slice: &mut [(&str, &VecDeque<String>)] = unsafe {
                    from_raw_parts_mut(
                        stack_pairs.as_mut_ptr().cast::<(&str, &VecDeque<String>)>(),
                        count,
                    )
                };
                let mut i: usize = 1;
                while i < count {
                    let mut j: usize = i;
                    while j > 0 && pairs_slice[j - 1].0 > pairs_slice[j].0 {
                        pairs_slice.swap(j - 1, j);
                        j -= 1;
                    }
                    i += 1;
                }
                for (idx, &(qkey, qvals)) in pairs_slice.iter().enumerate() {
                    if idx > 0 {
                        key.push(QUERY_PAIR_SEP);
                    }
                    key.push_str(qkey);
                    key.push(KEY_KV_SEP);
                    for (v_idx, val) in qvals.iter().enumerate() {
                        if v_idx > 0 {
                            key.push(VALUE_JOIN_SEP);
                        }
                        key.push_str(val);
                    }
                }
            } else {
                let mut pairs: Vec<(&String, &VecDeque<String>)> = querys.iter().collect();
                pairs.sort_unstable_by(
                    |a: &(&String, &VecDeque<String>), b: &(&String, &VecDeque<String>)| {
                        a.0.cmp(b.0)
                    },
                );
                for (idx, (qkey, qvals)) in pairs.iter().enumerate() {
                    if idx > 0 {
                        key.push(QUERY_PAIR_SEP);
                    }
                    key.push_str(qkey);
                    key.push(KEY_KV_SEP);
                    for (v_idx, val) in qvals.iter().enumerate() {
                        if v_idx > 0 {
                            key.push(VALUE_JOIN_SEP);
                        }
                        key.push_str(val);
                    }
                }
            }
        }
        for header_name in inner.vary_headers_lower.iter() {
            key.push(KEY_DELIM);
            key.push_str(header_name);
            key.push(KEY_KV_SEP);
            if let Some(values) = find_request_header_values(req_headers, header_name.as_str()) {
                for (v_idx, val) in values.iter().enumerate() {
                    if v_idx > 0 {
                        key.push(VALUE_JOIN_SEP);
                    }
                    key.push_str(val);
                }
            }
        }
        key
    }

    /// Derives a simple (no-query, no-vary) singleflight key into a stack buffer with zero heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request already verified not to bypass.
    /// - `&'a mut [MaybeUninit<u8>; STACK_KEY_CAP]` - Uninitialized stack output buffer.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed stack key when simple and within [`STACK_KEY_CAP`].
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_derive_simple_key_stack<'a>(
        &self,
        request: &Request,
        buf: &'a mut [MaybeUninit<u8>; STACK_KEY_CAP],
    ) -> Option<&'a str> {
        let Self { inner } = self;
        if (inner.config.get_include_query() && !request.get_querys().is_empty())
            || !inner.vary_headers_lower.is_empty()
        {
            return None;
        }
        let method_str: &str = if request.get_method().is_head() {
            HEAD
        } else {
            GET
        };
        let path: &str = request.get_path().as_str();
        let total: usize = method_str.len() + 1 + path.len();
        if total > STACK_KEY_CAP {
            return None;
        }
        let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
        // SAFETY: `total <= STACK_KEY_CAP` and all written bytes are valid UTF-8.
        unsafe {
            copy_nonoverlapping(method_str.as_ptr(), dst, method_str.len());
            *dst.add(method_str.len()) = KEY_DELIM as u8;
            copy_nonoverlapping(path.as_ptr(), dst.add(method_str.len() + 1), path.len());
            Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), total)))
        }
    }

    /// Transmits a coalesced response to a waiting follower across HTTP/1.1, HTTP/2, HTTP/3, and `HEAD`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Follower connection stream.
    /// - `&mut Context` - Follower request/response context.
    /// - `&CoalescedPayload` - Captured leader payload with lazy HTTP/1.1 wire buffer.
    async fn send_coalesced_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        payload: &CoalescedPayload,
    ) {
        let Self { inner } = self;
        let emit_header: bool = inner.config.get_emit_status_header();
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty()
        {
            let wire: &[u8] = if is_head {
                payload.get_h11_wire_head(emit_header)
            } else {
                payload.get_h11_wire(emit_header)
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let captured: &CoalescedResponse = payload.get_response();
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(captured.get_status_code());
        for (name, value) in captured.get_headers() {
            resp.add_header(name, value);
        }
        if emit_header {
            resp.set_header(HEADER_X_DEDUP_STATUS, DEDUP_STATUS_COALESCED);
        }
        resp.set_body(captured.get_body());
        if is_head {
            let _: Result<(), ResponseError> =
                stream.try_send_response_head(ctx.get_mut_response()).await;
        } else {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        }
    }

    /// Elects a leader or returns a shared follower flight handle synchronously before any `.await`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<DedupFlight>>` - `Some(flight)` when this request is a follower, `None` when elected leader or bypassed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_elect_or_follow_sync(&self, ctx: &mut Context) -> Option<Arc<DedupFlight>> {
        let Self { inner } = self;
        if self.should_bypass_request(ctx.get_request()) {
            inner
                .metrics
                .stripe()
                .bypassed_total
                .fetch_add(1, Ordering::Relaxed);
            if inner.config.get_emit_status_header() {
                mark_bypassed(ctx);
            }
            return None;
        }
        let mut key_buf: [MaybeUninit<u8>; STACK_KEY_CAP] =
            [const { MaybeUninit::uninit() }; STACK_KEY_CAP];
        let key_cow: Cow<'_, str> =
            match self.try_derive_simple_key_stack(ctx.get_request(), &mut key_buf) {
                Some(stack_key) => Cow::Borrowed(stack_key),
                None => Cow::Owned(self.derive_key_unchecked(ctx.get_request())),
            };
        let key_str: &str = key_cow.as_ref();
        let shard_idx: usize = dedup_shard_index(key_str);
        let max_flights: usize = inner.config.get_max_inflight_flights();
        let mut map: MutexGuard<'_, HashMapXxHash3_64<Arc<str>, Arc<DedupFlight>>> =
            lock_shard(&inner.shards[shard_idx]);
        if let Some(existing) = map.get(key_str) {
            return Some(Arc::clone(existing));
        }
        let current: usize = inner.metrics.active_flights.load(Ordering::Relaxed);
        if current >= max_flights {
            drop(map);
            inner
                .metrics
                .stripe()
                .bypassed_total
                .fetch_add(1, Ordering::Relaxed);
            if inner.config.get_emit_status_header() {
                mark_bypassed(ctx);
            }
            return None;
        }
        let leader_key: Arc<str> = Arc::from(key_str);
        let created: Arc<DedupFlight> = Arc::new(DedupFlight {
            notify: Notify::new(),
            outcome: OnceLock::new(),
        });
        let _: Option<Arc<DedupFlight>> = map.insert(Arc::clone(&leader_key), Arc::clone(&created));
        drop(map);
        inner.metrics.active_flights.fetch_add(1, Ordering::Relaxed);
        inner
            .metrics
            .stripe()
            .leaders_total
            .fetch_add(1, Ordering::Relaxed);
        put_leader_guard(
            ctx,
            DedupLeaderGuard {
                engine: Arc::clone(inner),
                shard_idx,
                key: leader_key,
                flight: created,
                finished: false,
            },
        );
        None
    }

    /// Awaits a resolved follower `flight` handle, applying timeout and coalesced wire emission.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `Arc<DedupFlight>` - Shared leader flight handle.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when satisfied via coalescing, `Status::Continue` otherwise.
    async fn follow_flight(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        flight: Arc<DedupFlight>,
    ) -> Status {
        let Self { inner } = self;
        let wait_ms: u64 = inner.config.get_wait_timeout_ms();
        let outcome: Option<DedupOutcome> = if wait_ms == 0 {
            Some(await_flight_outcome(&flight).await)
        } else {
            timeout(
                Duration::from_millis(wait_ms),
                await_flight_outcome(&flight),
            )
            .await
            .ok()
        };
        match outcome {
            Some(DedupOutcome::Completed(payload)) => {
                inner
                    .metrics
                    .stripe()
                    .coalesced_total
                    .fetch_add(1, Ordering::Relaxed);
                self.send_coalesced_response(stream, ctx, &payload).await;
                Status::Reject
            }
            Some(DedupOutcome::Aborted) => {
                inner
                    .metrics
                    .stripe()
                    .bypassed_total
                    .fetch_add(1, Ordering::Relaxed);
                if inner.config.get_emit_status_header() {
                    mark_bypassed(ctx);
                }
                Status::Continue
            }
            None => {
                inner
                    .metrics
                    .stripe()
                    .timed_out_total
                    .fetch_add(1, Ordering::Relaxed);
                if inner.config.get_emit_status_header() {
                    mark_bypassed(ctx);
                }
                Status::Continue
            }
        }
    }

    /// Handles request entry against this engine (leader election, follower coalescing, or bypass).
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when satisfied via coalescing, `Status::Continue` otherwise.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let flight: Arc<DedupFlight> = match take_pending_flight(ctx) {
            Some(staged) => staged,
            None => match self.try_elect_or_follow_sync(ctx) {
                Some(elected_follow) => elected_follow,
                None => return Status::Continue,
            },
        };
        self.follow_flight(stream, ctx, flight).await
    }

    /// Publishes a leader's response to waiting followers and stamps diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    pub fn handle_response(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let emit_header: bool = inner.config.get_emit_status_header();
        if let Some(mut guard) = take_leader_guard(ctx) {
            let resp: &Response = ctx.get_response();
            let status_code: usize = resp.get_status_code();
            let status_eligible: bool =
                inner.config.get_coalesce_error_statuses() || (200..400).contains(&status_code);
            let body_eligible: bool = resp.get_body().len() <= inner.config.get_max_body_bytes();
            if status_eligible && body_eligible {
                guard.detach_from_shard();
                if guard.has_followers() {
                    let mut headers: Vec<(String, String)> =
                        Vec::with_capacity(resp.get_headers().len());
                    for (name, values) in resp.get_headers() {
                        if !name.eq_ignore_ascii_case(HEADER_X_DEDUP_STATUS) {
                            for val in values {
                                headers.push((name.clone(), val.clone()));
                            }
                        }
                    }
                    let payload: Arc<CoalescedPayload> = Arc::new(CoalescedPayload {
                        response: CoalescedResponse {
                            status_code,
                            headers,
                            body: resp.get_body().clone(),
                        },
                        wire_h11: OnceLock::new(),
                        wire_h11_head: OnceLock::new(),
                    });
                    guard.publish_detached(DedupOutcome::Completed(payload));
                }
            } else {
                guard.complete(DedupOutcome::Aborted);
            }
            if emit_header {
                upsert_response_header_fast(
                    ctx.get_mut_response(),
                    HEADER_X_DEDUP_STATUS,
                    DEDUP_STATUS_LEADER,
                );
            }
            return Status::Continue;
        }
        if emit_header && take_bypassed(ctx) {
            upsert_response_header_fast(
                ctx.get_mut_response(),
                HEADER_X_DEDUP_STATUS,
                DEDUP_STATUS_BYPASS,
            );
        }
        Status::Continue
    }
}

/// Process-wide singleton management for [`DedupPlugin`].
impl DedupPlugin {
    /// Initializes `slot` once with a compiled [`DedupEngine`] for `config`.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization slot.
    /// - `DedupConfig` - Singleflight coalescing configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub fn init_in(slot: &OnceLock<Self>, config: DedupConfig) -> &Self {
        slot.get_or_init(|| Self {
            engine: Arc::new(DedupEngine::new(config)),
        })
    }

    /// Initializes the global [`DedupPlugin`] singleton once before server startup.
    ///
    /// # Arguments
    ///
    /// - `DedupConfig` - Singleflight coalescing configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: DedupConfig) -> &'static Self {
        Self::init_in(&GLOBAL_DEDUP_PLUGIN, config)
    }

    /// Returns the initialized global [`DedupPlugin`], or `None` if unconfigured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_DEDUP_PLUGIN.get()
    }

    /// Returns the shared [`DedupEngine`] owned by this plugin.
    ///
    /// # Returns
    ///
    /// - `&Arc<DedupEngine>` - Compiled deduplication engine.
    #[inline(always)]
    pub fn get_engine(&self) -> &Arc<DedupEngine> {
        let Self { engine } = self;
        engine
    }

    /// Captures a telemetry snapshot from the global [`DedupPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<DedupMetricsSnapshot>` - Counter snapshot when initialized.
    #[inline]
    pub fn metrics() -> Option<DedupMetricsSnapshot> {
        Self::get().map(|plugin: &Self| plugin.get_engine().metrics())
    }
}

/// Implements [`ServerHook`] for [`DedupRequestHook`].
impl ServerHook for DedupRequestHook {
    /// Constructs a per-request [`DedupRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-overhead synchronous fast path for unconfigured, bypassed, and newly elected leader requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, bypassed, or elected leader; `None` only when awaiting an active flight as a follower.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = DedupPlugin::get() else {
            return Some(Status::Continue);
        };
        let engine: &DedupEngine = plugin.get_engine();
        if let Some(flight) = engine.try_elect_or_follow_sync(ctx) {
            put_pending_flight(ctx, flight);
            return None;
        }
        Some(Status::Continue)
    }

    /// Evaluates singleflight coalescing on incoming requests.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` if coalesced, `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = DedupPlugin::get() else {
            return Status::Continue;
        };
        plugin.get_engine().handle_request(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`DedupResponseHook`].
impl ServerHook for DedupResponseHook {
    /// Constructs a per-response [`DedupResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-allocation synchronous response publication waking all waiting followers.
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
        let Some(plugin) = DedupPlugin::get() else {
            return Some(Status::Continue);
        };
        Some(plugin.get_engine().handle_response(ctx))
    }

    /// Publishes leader responses to waiting followers on direct async hook invocations.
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = DedupPlugin::get() else {
            return Status::Continue;
        };
        plugin.get_engine().handle_response(ctx)
    }
}
