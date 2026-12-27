use super::*;

/// Inherent implementation of [`RateLimitConfig`].
impl RateLimitConfig {
    /// Creates a [`RateLimitConfig`] with sustained `requests_per_second` and `burst` capacity.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sustained requests per second.
    /// - `u64` - Maximum burst token capacity.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed rate-limit parameters.
    pub fn new(requests_per_second: u64, burst: u64) -> Self {
        Self {
            requests_per_second,
            burst,
        }
    }
}

/// Inherent implementation of [`UpstreamTarget`].
impl UpstreamTarget {
    /// Creates an [`UpstreamTarget`] with default load-balancing weight `1`.
    ///
    /// # Arguments
    ///
    /// - `U` - Upstream base URL convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Upstream target with weight `1`.
    pub fn new<U>(url: U) -> Self
    where
        U: Into<String>,
    {
        Self {
            url: url.into(),
            weight: 1,
        }
    }

    /// Sets a custom positive load-balancing weight (clamped to `>= 1`).
    ///
    /// # Arguments
    ///
    /// - `u32` - Desired relative weight.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated upstream target.
    pub fn with_weight(mut self, weight: u32) -> Self {
        self.set_weight(weight.max(1));
        self
    }
}

/// Inherent implementation of [`GatewayRoute`].
impl GatewayRoute {
    /// Creates a new [`GatewayRoute`] matching `prefix` and forwarding to `upstreams`.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix convertible into `String`.
    /// - `Vec<UpstreamTarget>` - Upstream backend pool for this route.
    ///
    /// # Returns
    ///
    /// - `Self` - Route with default round-robin balancing and 10 s timeout.
    pub fn new<P>(prefix: P, upstreams: Vec<UpstreamTarget>) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            strip_prefix: false,
            host: None,
            upstreams,
            strategy: LoadBalanceStrategy::RoundRobin,
            timeout_ms: DEFAULT_UPSTREAM_TIMEOUT_MS,
            max_retries: 0,
            rate_limit: None,
            use_http2: false,
        }
    }

    /// Configures whether the matched prefix is stripped before forwarding upstream.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to strip prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route.
    pub fn with_strip_prefix(mut self, strip_prefix: bool) -> Self {
        self.set_strip_prefix(strip_prefix);
        self
    }

    /// Configures the upstream load-balancing strategy.
    ///
    /// # Arguments
    ///
    /// - `LoadBalanceStrategy` - Desired selection algorithm.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route.
    pub fn with_strategy(mut self, strategy: LoadBalanceStrategy) -> Self {
        self.set_strategy(strategy);
        self
    }

    /// Configures an optional per-route lock-free GCRA rate limiter.
    ///
    /// # Arguments
    ///
    /// - `RateLimitConfig` - Sustained rate and burst parameters.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route.
    pub fn with_rate_limit(mut self, rate_limit: RateLimitConfig) -> Self {
        self.set_rate_limit(Some(rate_limit));
        self
    }
}

/// Default construction for [`GatewayConfig`].
impl Default for GatewayConfig {
    /// Constructs a default [`GatewayConfig`] value.
    fn default() -> Self {
        Self {
            routes: Vec::new(),
            max_body_size: DEFAULT_GATEWAY_MAX_BODY_SIZE,
            circuit_failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            circuit_reset_ms: DEFAULT_CIRCUIT_RESET_MS,
        }
    }
}

/// Inherent implementation of [`FastModU64`].
impl FastModU64 {
    /// Precomputes a division-free modulo table for `divisor` (clamped to `>= 1`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Positive divisor.
    ///
    /// # Returns
    ///
    /// - `Self` - Precomputed modulo helper.
    pub(crate) fn new(divisor: usize) -> Self {
        let d: u64 = (divisor.max(1)) as u64;
        if d.is_power_of_two() {
            return Self {
                divisor: d,
                pow2_mask: d - 1,
                mult: 0,
                shift: 0,
                is_pow2: true,
            };
        }
        let l: u32 = 64 - d.leading_zeros();
        let mult: u64 = if l <= 63 {
            let m_full: u128 = ((1u128 << (64 + l)) / u128::from(d)) + 1;
            (m_full - (1u128 << 64)) as u64
        } else {
            0
        };
        Self {
            divisor: d,
            pow2_mask: 0,
            mult,
            shift: l.saturating_sub(1),
            is_pow2: false,
        }
    }

    /// Computes `n % self.divisor` without executing a hardware division instruction.
    ///
    /// # Arguments
    ///
    /// - `usize` - Dividend.
    ///
    /// # Returns
    ///
    /// - `usize` - Remainder in `0..self.divisor`.
    #[inline(always)]
    pub(crate) fn rem(&self, n: usize) -> usize {
        let Self {
            divisor,
            pow2_mask,
            mult,
            shift,
            is_pow2,
        } = *self;
        let x: u64 = n as u64;
        if is_pow2 {
            return (x & pow2_mask) as usize;
        }
        if mult == 0 {
            return (x % divisor) as usize;
        }
        let t: u64 = ((u128::from(mult) * u128::from(x)) >> 64) as u64;
        let q: u64 = (((x - t) >> 1) + t) >> shift;
        (x - q * divisor) as usize
    }
}

/// Inherent implementation of [`TokenBucket`].
impl TokenBucket {
    /// Builds a lock-free GCRA token-bucket rate limiter from `config`.
    ///
    /// # Arguments
    ///
    /// - `RateLimitConfig` - Refill rate and burst capacity.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized full lock-free limiter.
    pub(crate) fn new(config: RateLimitConfig) -> Self {
        let rps: u64 = config.get_requests_per_second().max(1);
        let burst: u64 = config.get_burst().max(1);
        let emission_interval_ns: u64 = (NANOS_PER_SECOND / rps).max(1);
        let burst_tolerance_ns: u64 = emission_interval_ns.saturating_mul(burst);
        Self {
            emission_interval_ns,
            burst_tolerance_ns,
            epoch: Instant::now(),
            tat_ns: AtomicU64::new(0),
        }
    }

    /// Attempts to consume one request token via a lock-free atomic CAS loop.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted; `false` when rate-limited.
    #[inline]
    pub(crate) fn try_acquire(&self) -> bool {
        let Self {
            emission_interval_ns,
            burst_tolerance_ns,
            epoch,
            tat_ns,
        } = self;
        let elapsed: Duration = epoch.elapsed();
        let elapsed_ns: u64 = elapsed
            .as_secs()
            .saturating_mul(NANOS_PER_SECOND)
            .saturating_add(u64::from(elapsed.subsec_nanos()));
        let max_tat: u64 = elapsed_ns.saturating_add(*burst_tolerance_ns);
        tat_ns
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |observed: u64| {
                let base: u64 = observed.max(elapsed_ns);
                let next_tat: u64 = base.saturating_add(*emission_interval_ns);
                (next_tat <= max_tat).then_some(next_tat)
            })
            .is_ok()
    }
}

/// Inherent implementation of [`UpstreamRuntime`].
impl UpstreamRuntime {
    /// Reports whether this upstream's circuit breaker is closed or ready to probe, reading wall clock lazily.
    ///
    /// # Arguments
    ///
    /// - `&mut Option<u64>` - Lazy cached Unix timestamp in milliseconds, populated only if a circuit is open.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when traffic may be dispatched to this upstream.
    #[inline(always)]
    pub(crate) fn is_available_lazy(&self, now_cache: &mut Option<u64>) -> bool {
        let Self { open_until_ms, .. } = self;
        let open_until: u64 = open_until_ms.load(Ordering::Relaxed);
        if open_until == 0 {
            return true;
        }
        let now_ms: u64 = *now_cache.get_or_insert_with(gateway_now_ms);
        now_ms >= open_until
    }

    /// Records a successful upstream exchange, resetting failure count and closing the circuit.
    #[inline]
    pub(crate) fn record_success(&self) {
        let Self {
            consecutive_failures,
            open_until_ms,
            ..
        } = self;
        if consecutive_failures.load(Ordering::Relaxed) != 0 {
            consecutive_failures.store(0, Ordering::Relaxed);
        }
        if open_until_ms.load(Ordering::Relaxed) != 0 {
            open_until_ms.store(0, Ordering::Relaxed);
        }
    }

    /// Records an upstream failure, opening the circuit when consecutive failures hit `threshold`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Failure threshold required to trip the circuit.
    /// - `u64` - Cooldown duration in milliseconds.
    pub(crate) fn record_failure(&self, threshold: u32, reset_ms: u64) {
        let Self {
            consecutive_failures,
            open_until_ms,
            ..
        } = self;
        let failures: u32 = consecutive_failures.fetch_add(1, Ordering::Relaxed) + 1;
        if threshold > 0 && failures >= threshold {
            let until: u64 = gateway_now_ms().saturating_add(reset_ms);
            open_until_ms.store(until, Ordering::Relaxed);
        }
    }
}

/// Inherent implementation of [`CompiledRoute`].
impl CompiledRoute {
    /// Selects one healthy upstream node reference without heap or atomic-refcount overhead.
    ///
    /// # Returns
    ///
    /// - `Option<&UpstreamRuntime>` - Borrowed chosen upstream, or `None` when all circuits are open.
    #[inline]
    pub(crate) fn select_upstream_ref(&self) -> Option<&UpstreamRuntime> {
        let Self {
            route,
            upstreams,
            upstreams_mod,
            upstreams_minus1_mod,
            weighted_ring,
            weighted_ring_mod,
            cursor,
            ..
        } = self;
        let len: usize = upstreams.len();
        if len == 0 {
            return None;
        }
        let mut now_cache: Option<u64> = None;
        if len == 1 {
            let single: &UpstreamRuntime = &upstreams[0];
            return single.is_available_lazy(&mut now_cache).then_some(single);
        }
        match route.get_strategy() {
            LoadBalanceStrategy::RoundRobin => {
                let start: usize = upstreams_mod.rem(cursor.fetch_add(1, Ordering::Relaxed));
                let primary: &UpstreamRuntime = &upstreams[start];
                if primary.is_available_lazy(&mut now_cache) {
                    return Some(primary);
                }
                let mut idx: usize = start;
                for _ in 1..len {
                    idx += 1;
                    if idx == len {
                        idx = 0;
                    }
                    let candidate: &UpstreamRuntime = &upstreams[idx];
                    if candidate.is_available_lazy(&mut now_cache) {
                        return Some(candidate);
                    }
                }
                None
            }
            LoadBalanceStrategy::LeastConnections => {
                let mut best: Option<&UpstreamRuntime> = None;
                let mut best_conns: usize = usize::MAX;
                for candidate in upstreams.iter() {
                    if candidate.is_available_lazy(&mut now_cache) {
                        let conns: usize = candidate.active_conns.load(Ordering::Relaxed);
                        if conns < best_conns {
                            best_conns = conns;
                            best = Some(candidate);
                        }
                    }
                }
                best
            }
            LoadBalanceStrategy::WeightedRoundRobin => {
                if !weighted_ring.is_empty() {
                    let ring_slot: usize =
                        weighted_ring_mod.rem(cursor.fetch_add(1, Ordering::Relaxed));
                    let candidate: &UpstreamRuntime = &upstreams[weighted_ring[ring_slot] as usize];
                    if candidate.is_available_lazy(&mut now_cache) {
                        return Some(candidate);
                    }
                }
                let total_weight: usize = upstreams
                    .iter()
                    .filter(|node: &&UpstreamRuntime| node.is_available_lazy(&mut now_cache))
                    .map(|node: &UpstreamRuntime| node.weight.max(1) as usize)
                    .sum();
                if total_weight == 0 {
                    return None;
                }
                let mut slot: usize = cursor.fetch_add(1, Ordering::Relaxed) % total_weight;
                let mut chosen: Option<&UpstreamRuntime> = None;
                for candidate in upstreams.iter() {
                    if !candidate.is_available_lazy(&mut now_cache) {
                        continue;
                    }
                    let w: usize = candidate.weight.max(1) as usize;
                    if chosen.is_none() {
                        if slot < w {
                            chosen = Some(candidate);
                        } else {
                            slot -= w;
                        }
                    }
                }
                chosen
            }
            LoadBalanceStrategy::PowerOfTwoChoices => {
                let tick: usize = cursor.fetch_add(1, Ordering::Relaxed);
                let idx_a: usize = upstreams_mod.rem(tick);
                let step: usize =
                    upstreams_minus1_mod.rem(tick.wrapping_mul(P2C_MIX_MULTIPLIER) >> 16) + 1;
                let sum: usize = idx_a + step;
                let idx_b: usize = if sum >= len { sum - len } else { sum };
                let node_a: &UpstreamRuntime = &upstreams[idx_a];
                let node_b: &UpstreamRuntime = &upstreams[idx_b];
                let avail_a: bool = node_a.is_available_lazy(&mut now_cache);
                let avail_b: bool = node_b.is_available_lazy(&mut now_cache);
                match (avail_a, avail_b) {
                    (true, true) => {
                        if node_a.active_conns.load(Ordering::Relaxed)
                            <= node_b.active_conns.load(Ordering::Relaxed)
                        {
                            Some(node_a)
                        } else {
                            Some(node_b)
                        }
                    }
                    (true, false) => Some(node_a),
                    (false, true) => Some(node_b),
                    (false, false) => upstreams
                        .iter()
                        .find(|node: &&UpstreamRuntime| node.is_available_lazy(&mut now_cache)),
                }
            }
        }
    }
}

/// Releases tracked active connection count on completion or future cancellation.
impl Drop for ActiveConnGuard<'_> {
    /// Decrements the tracked upstream `active_conns` counter when present.
    #[inline(always)]
    fn drop(&mut self) {
        let Self { counter } = self;
        if let Some(c) = counter {
            c.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// Implements [`fmt::Write`] for [`StackIpFmt`].
impl Write for StackIpFmt {
    /// Appends UTF-8 bytes from `s` into the fixed stack buffer.
    ///
    /// # Arguments
    ///
    /// - `&str` - Formatted chunk.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - `Ok(())` when it fits within capacity.
    #[inline(always)]
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { buf, len } = self;
        let bytes: &[u8] = s.as_bytes();
        let next: usize = *len + bytes.len();
        if next > GATEWAY_PEER_IP_STACK_CAP {
            return Err(fmt::Error);
        }
        unsafe {
            let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>().add(*len);
            dst.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        }
        *len = next;
        Ok(())
    }
}

/// Stack formatting helper for [`StackIpFmt`].
impl StackIpFmt {
    /// Formats `ip` into a stack buffer with zero heap allocation.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Peer IP address.
    ///
    /// # Returns
    ///
    /// - `Self` - Populated stack buffer.
    #[inline(always)]
    pub(crate) fn from_ip(ip: IpAddr) -> Self {
        let mut out: Self = Self {
            buf: MaybeUninit::uninit(),
            len: 0,
        };
        match ip {
            IpAddr::V4(v4) => {
                let octets: [u8; 4] = v4.octets();
                let dst: *mut u8 = out.buf.as_mut_ptr().cast::<u8>();
                unsafe {
                    let mut pos: usize = write_ipv4_octet(dst, 0, octets[0]);
                    dst.add(pos).write(ASCII_DOT);
                    pos = write_ipv4_octet(dst, pos + 1, octets[1]);
                    dst.add(pos).write(ASCII_DOT);
                    pos = write_ipv4_octet(dst, pos + 1, octets[2]);
                    dst.add(pos).write(ASCII_DOT);
                    out.len = write_ipv4_octet(dst, pos + 1, octets[3]);
                }
            }
            IpAddr::V6(v6) => {
                let _: fmt::Result = write!(&mut out, "{v6}");
            }
        }
        out
    }

    /// Returns the formatted IP string slice.
    ///
    /// # Returns
    ///
    /// - `&str` - Borrowed IP text.
    #[inline(always)]
    pub(crate) fn as_str(&self) -> &str {
        let Self { buf, len } = self;
        unsafe {
            let slice: &[u8] = from_raw_parts(buf.as_ptr().cast::<u8>(), *len);
            from_utf8_unchecked(slice)
        }
    }
}

/// Inherent implementation of [`GatewayRuntime`].
impl GatewayRuntime {
    /// Compiles a [`GatewayConfig`] into an immutable longest-prefix-sorted [`GatewayRuntime`].
    ///
    /// # Arguments
    ///
    /// - `GatewayConfig` - Gateway routing and resilience configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready reverse-proxy runtime.
    pub fn new(config: GatewayConfig) -> Self {
        let mut any_host_route: bool = false;
        let mut compiled: Vec<CompiledRoute> = config
            .get_routes()
            .iter()
            .map(|route: &GatewayRoute| {
                let normalized_prefix: String = normalize_prefix(route.get_prefix());
                let normalized_host: Option<String> = route
                    .get_host()
                    .map(|h: String| h.trim().to_owned())
                    .filter(|h: &String| !h.is_empty());
                if normalized_host.is_some() {
                    any_host_route = true;
                }
                let upstreams: Box<[UpstreamRuntime]> = route
                    .get_upstreams()
                    .iter()
                    .map(|u: &UpstreamTarget| UpstreamRuntime {
                        base_url: u.get_url().trim_end_matches('/').to_owned(),
                        weight: u.get_weight().max(1),
                        active_conns: AtomicUsize::new(0),
                        consecutive_failures: AtomicU32::new(0),
                        open_until_ms: AtomicU64::new(0),
                    })
                    .collect::<Vec<UpstreamRuntime>>()
                    .into_boxed_slice();
                let upstreams_len: usize = upstreams.len();
                let upstreams_mod: FastModU64 = FastModU64::new(upstreams_len);
                let upstreams_minus1_mod: FastModU64 =
                    FastModU64::new(upstreams_len.saturating_sub(1));
                let mut weighted_ring_vec: Vec<u16> = Vec::new();
                if route.get_strategy() == LoadBalanceStrategy::WeightedRoundRobin
                    && upstreams_len <= usize::from(u16::MAX)
                {
                    let total_weight: usize = upstreams
                        .iter()
                        .map(|u: &UpstreamRuntime| u.weight as usize)
                        .sum();
                    if total_weight > 0 && total_weight <= WEIGHTED_RING_MAX_LEN {
                        weighted_ring_vec.reserve(total_weight);
                        for (idx, u) in upstreams.iter().enumerate() {
                            for _ in 0..u.weight {
                                weighted_ring_vec.push(idx as u16);
                            }
                        }
                    }
                }
                let weighted_ring_mod: FastModU64 = FastModU64::new(weighted_ring_vec.len());
                let limiter: Option<TokenBucket> = route.get_rate_limit().map(TokenBucket::new);
                let tracks_active_conns: bool = matches!(
                    route.get_strategy(),
                    LoadBalanceStrategy::LeastConnections | LoadBalanceStrategy::PowerOfTwoChoices
                );
                let is_single_segment: bool = normalized_prefix.len() > 1
                    && !normalized_prefix.as_bytes()[1..].contains(&ASCII_SLASH);
                CompiledRoute {
                    route: route.clone(),
                    normalized_prefix,
                    is_single_segment,
                    normalized_host,
                    upstreams,
                    upstreams_mod,
                    upstreams_minus1_mod,
                    weighted_ring: weighted_ring_vec.into_boxed_slice(),
                    weighted_ring_mod,
                    cursor: AtomicUsize::new(0),
                    limiter,
                    tracks_active_conns,
                }
            })
            .collect();
        compiled.sort_by(|a: &CompiledRoute, b: &CompiledRoute| {
            b.normalized_prefix
                .len()
                .cmp(&a.normalized_prefix.len())
                .then_with(|| {
                    b.normalized_host
                        .is_some()
                        .cmp(&a.normalized_host.is_some())
                })
        });
        let mut segment_routes: Option<Arc<HashMapXxHash3_64<String, Box<[usize]>>>> = None;
        let mut root_routes: Arc<[usize]> = Arc::from(Vec::new());
        if compiled.len() > GATEWAY_ROUTE_INDEX_THRESHOLD {
            let mut buckets: HashMapXxHash3_64<String, Vec<usize>> =
                HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
            let mut roots: Vec<usize> = Vec::new();
            for (idx, item) in compiled.iter().enumerate() {
                let seg: &str = first_path_segment(&item.normalized_prefix);
                if seg.is_empty() {
                    roots.push(idx);
                } else {
                    buckets.entry(seg.to_owned()).or_default().push(idx);
                }
            }
            let mut frozen: HashMapXxHash3_64<String, Box<[usize]>> =
                HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
            for (seg, list) in buckets {
                frozen.insert(seg, list.into_boxed_slice());
            }
            segment_routes = Some(Arc::new(frozen));
            root_routes = Arc::from(roots);
        }
        let mut route_first_mask: [u64; 4] = [0u64; 4];
        let mut has_root_route: bool = false;
        let mut min_prefix_len: usize = usize::MAX;
        for item in compiled.iter() {
            let pb: &[u8] = item.normalized_prefix.as_bytes();
            let plen: usize = pb.len();
            if plen < min_prefix_len {
                min_prefix_len = plen;
            }
            if plen <= 1 {
                has_root_route = true;
            } else {
                let b1: u8 = pb[1];
                route_first_mask[(b1 >> 6) as usize] |= 1u64 << (b1 & 63);
            }
        }
        Self {
            config,
            routes: Arc::from(compiled),
            segment_routes,
            root_routes,
            route_first_mask,
            has_root_route,
            min_prefix_len,
            interceptors: Arc::from(Vec::new()),
            any_host_route,
        }
    }

    /// Returns a [`GatewayRuntime`] with an additional pluggable [`GatewayInterceptor`].
    ///
    /// # Arguments
    ///
    /// - `I` - Interceptor implementation.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated runtime carrying the interceptor.
    pub fn with_interceptor<I>(self, interceptor: I) -> Self
    where
        I: GatewayInterceptor,
    {
        let Self {
            config,
            routes,
            segment_routes,
            root_routes,
            route_first_mask,
            has_root_route,
            min_prefix_len,
            interceptors,
            any_host_route,
        } = self;
        let mut list: Vec<Arc<dyn GatewayInterceptor>> = interceptors.to_vec();
        list.push(Arc::new(interceptor));
        Self {
            config,
            routes,
            segment_routes,
            root_routes,
            route_first_mask,
            has_root_route,
            min_prefix_len,
            interceptors: Arc::from(list),
            any_host_route,
        }
    }

    /// Returns a reference to the active [`GatewayConfig`].
    ///
    /// # Returns
    ///
    /// - `&GatewayConfig` - Gateway configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &GatewayConfig {
        &self.config
    }

    /// Matches the first compiled route accepting `host` and `path`.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Incoming `Host` header value.
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRoute>` - Best matching route, or `None`.
    #[inline]
    pub(crate) fn match_route(&self, host: Option<&str>, path: &str) -> Option<&CompiledRoute> {
        let Self {
            routes,
            segment_routes,
            root_routes,
            route_first_mask,
            has_root_route,
            min_prefix_len,
            ..
        } = self;
        if routes.is_empty() {
            return None;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !*has_root_route {
            if plen < *min_prefix_len {
                return None;
            }
            let b1: u8 = pb[1];
            if (route_first_mask[(b1 >> 6) as usize] & (1u64 << (b1 & 63))) == 0 {
                return None;
            }
        }
        if let Some(index) = segment_routes {
            let seg: &str = first_path_segment(path);
            if !seg.is_empty()
                && (route_first_mask[(seg.as_bytes()[0] >> 6) as usize]
                    & (1u64 << (seg.as_bytes()[0] & 63)))
                    != 0
                && let Some(candidates) = index.get(seg)
            {
                for &idx in candidates.iter() {
                    let compiled: &CompiledRoute = &routes[idx];
                    if !compiled.is_single_segment
                        && !GatewayPlugin::path_matches_prefix(path, &compiled.normalized_prefix)
                    {
                        continue;
                    }
                    if let Some(ref required_host) = compiled.normalized_host {
                        let matches_host: bool = host.is_some_and(|incoming: &str| {
                            incoming.trim().eq_ignore_ascii_case(required_host.as_str())
                        });
                        if !matches_host {
                            continue;
                        }
                    }
                    return Some(compiled);
                }
            }
            for &idx in root_routes.iter() {
                let compiled: &CompiledRoute = &routes[idx];
                if let Some(ref required_host) = compiled.normalized_host {
                    let matches_host: bool = host.is_some_and(|incoming: &str| {
                        incoming.trim().eq_ignore_ascii_case(required_host.as_str())
                    });
                    if !matches_host {
                        continue;
                    }
                }
                return Some(compiled);
            }
            return None;
        }
        for compiled in routes.iter() {
            if !GatewayPlugin::path_matches_prefix(path, &compiled.normalized_prefix) {
                continue;
            }
            if let Some(ref required_host) = compiled.normalized_host {
                let matches_host: bool = host.is_some_and(|incoming: &str| {
                    incoming.trim().eq_ignore_ascii_case(required_host.as_str())
                });
                if !matches_host {
                    continue;
                }
            }
            return Some(compiled);
        }
        None
    }

    /// Matches the first compiled route accepting `ctx` without heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRoute>` - Matched route, or `None`.
    #[inline]
    pub(crate) fn match_route_for_ctx(&self, ctx: &Context) -> Option<&CompiledRoute> {
        let Self { any_host_route, .. } = self;
        let req: &Request = ctx.get_request();
        let host_hdr: Option<&str> = if *any_host_route {
            request_header_back(req, HOST)
        } else {
            None
        };
        self.match_route(host_hdr, req.get_path())
    }

    /// Selects the next healthy upstream URL for a `(host, path)` pair (useful for inspection/testing).
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Optional incoming `Host` header value.
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Selected upstream base URL, or `None`.
    #[inline]
    pub fn select_target_url(&self, host: Option<&str>, path: &str) -> Option<String> {
        let route: &CompiledRoute = self.match_route(host, path)?;
        route
            .select_upstream_ref()
            .map(|node: &UpstreamRuntime| node.base_url.clone())
    }

    /// Forwards an incoming Hyperlane [`Context`] to the matched route's healthy upstream.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request and response context.
    /// - `Option<&str>` - Optional client IP address for `X-Forwarded-For`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a route matched and populated `ctx.response`; `false` otherwise.
    pub async fn forward(&self, ctx: &mut Context, peer_ip: Option<&str>) -> bool {
        let Some(compiled) = self.match_route_for_ctx(ctx) else {
            return false;
        };
        self.forward_matched(compiled, ctx, peer_ip).await;
        true
    }

    /// Synchronously validates limits, runs `before_forward` interceptors, and builds the upstream [`HttpRequest`].
    ///
    /// Keeping all temporary header maps and builders in this synchronous helper avoids retaining them across `.await`.
    ///
    /// # Arguments
    ///
    /// - `&'a CompiledRoute` - Matched gateway route.
    /// - `&mut Context` - Incoming request and outgoing response context.
    /// - `Option<&str>` - Optional client IP address for `X-Forwarded-For`.
    ///
    /// # Returns
    ///
    /// - `Option<(HttpRequest, &'a UpstreamRuntime)>` - Built upstream request and chosen node, or `None` when short-circuited.
    pub(crate) fn prepare_upstream_request<'a>(
        &self,
        compiled: &'a CompiledRoute,
        ctx: &mut Context,
        peer_ip: Option<&str>,
    ) -> Option<(HttpRequest, &'a UpstreamRuntime)> {
        let Self { interceptors, .. } = self;
        if let Some(limiter) = &compiled.limiter
            && !limiter.try_acquire()
        {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::TooManyRequests.code())
                .set_body(&[] as &[u8]);
            return None;
        }
        if ctx.get_request().get_body().len() > self.get_config().get_max_body_size() {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::PayloadTooLarge.code())
                .set_body(&[] as &[u8]);
            return None;
        }
        let Some(upstream) = compiled.select_upstream_ref() else {
            ctx.get_mut_response()
                .set_status_code(HttpStatus::ServiceUnavailable.code())
                .set_body(&[] as &[u8]);
            return None;
        };
        let target_url: String = build_upstream_url_from_request(
            &upstream.base_url,
            ctx.get_request(),
            &compiled.normalized_prefix,
            compiled.route.get_strip_prefix(),
        );
        for interceptor in interceptors.iter() {
            if !interceptor.before_forward(ctx, &target_url) {
                return None;
            }
        }
        let req: &Request = ctx.get_request();
        let req_body: Vec<u8> = if req.get_body().is_empty() {
            Vec::new()
        } else {
            req.get_body().clone()
        };
        let extra_hop: HashSet<String> = extract_request_connection_tokens(req);
        let mut builder: RequestBuilder = RequestBuilder::new();
        builder
            .method(req.get_method().clone())
            .url(target_url)
            .body(req_body)
            .timeout(compiled.route.get_timeout_ms())
            .retry(compiled.route.get_max_retries())
            .keep_alive(true);
        let active_client_ip: Option<&str> = peer_ip.filter(|ip: &&str| !ip.is_empty());
        let mut original_host: Option<&str> = None;
        let mut existing_xff: Option<&str> = None;
        let mut has_xfh: bool = false;
        let mut has_xfp: bool = false;
        for (name, values) in req.get_headers() {
            let name_len: usize = name.len();
            if name_len == HOST.len() && name.eq_ignore_ascii_case(HOST) {
                original_host = values.back().map(String::as_str);
                continue;
            }
            if (name_len == HEADER_CONTENT_LENGTH.len()
                && name.eq_ignore_ascii_case(HEADER_CONTENT_LENGTH))
                || GatewayPlugin::is_hop_by_hop_header(name, &extra_hop)
            {
                continue;
            }
            if let Some(last) = values.back() {
                if name_len == HEADER_X_FORWARDED_FOR.len()
                    && name.eq_ignore_ascii_case(HEADER_X_FORWARDED_FOR)
                {
                    existing_xff = Some(last.as_str());
                } else if name_len == HEADER_X_FORWARDED_HOST.len()
                    && name.eq_ignore_ascii_case(HEADER_X_FORWARDED_HOST)
                {
                    has_xfh = true;
                } else if name_len == HEADER_X_FORWARDED_PROTO.len()
                    && name.eq_ignore_ascii_case(HEADER_X_FORWARDED_PROTO)
                {
                    has_xfp = true;
                }
                builder.header(name.as_str(), last.as_str());
            }
        }
        if let Some(client_ip) = active_client_ip {
            match existing_xff {
                Some(prev) if !prev.is_empty() => {
                    let mut combined: String =
                        String::with_capacity(prev.len() + XFF_SEPARATOR.len() + client_ip.len());
                    combined.push_str(prev);
                    combined.push_str(XFF_SEPARATOR);
                    combined.push_str(client_ip);
                    builder.header(HEADER_X_FORWARDED_FOR, combined);
                }
                _ => {
                    builder.header(HEADER_X_FORWARDED_FOR, client_ip);
                }
            }
        }
        if let Some(host_val) = original_host
            && !has_xfh
        {
            builder.header(HEADER_X_FORWARDED_HOST, host_val);
        }
        if !has_xfp {
            builder.header(HEADER_X_FORWARDED_PROTO, PROTO_HTTP);
        }
        if compiled.route.get_use_http2() {
            builder.http2_only();
        }
        Some((builder.build(), upstream))
    }

    /// Applies the upstream response or failure onto `ctx` and invokes `after_forward` interceptors synchronously.
    ///
    /// # Arguments
    ///
    /// - `&UpstreamRuntime` - Upstream node that handled the request.
    /// - `Result<HttpResponse, RequestError>` - Outcome of the upstream exchange.
    /// - `&mut Context` - Active response context.
    pub(crate) fn apply_upstream_outcome(
        &self,
        upstream: &UpstreamRuntime,
        send_res: Result<HttpResponse, RequestError>,
        ctx: &mut Context,
    ) {
        let Self { interceptors, .. } = self;
        match send_res {
            Ok(resp) => {
                let status_code: usize = resp.get_status_code();
                if (502..=504).contains(&status_code) {
                    upstream.record_failure(
                        self.get_config().get_circuit_failure_threshold(),
                        self.get_config().get_circuit_reset_ms(),
                    );
                } else {
                    upstream.record_success();
                }
                let resp_extra_hop: HashSet<String> =
                    extract_response_connection_tokens(resp.get_headers());
                let out_resp: &mut Response = ctx.get_mut_response();
                out_resp.set_status_code(status_code);
                for (name, value) in resp.get_headers() {
                    if (name.len() == HEADER_CONTENT_LENGTH.len()
                        && name.eq_ignore_ascii_case(HEADER_CONTENT_LENGTH))
                        || GatewayPlugin::is_hop_by_hop_header(name, &resp_extra_hop)
                    {
                        continue;
                    }
                    out_resp.set_header(name, value);
                }
                out_resp
                    .set_header(HEADER_X_GATEWAY_UPSTREAM, &upstream.base_url)
                    .set_body(resp.bytes());
                for interceptor in interceptors.iter() {
                    interceptor.after_forward(ctx, &upstream.base_url);
                }
            }
            Err(_) => {
                upstream.record_failure(
                    self.get_config().get_circuit_failure_threshold(),
                    self.get_config().get_circuit_reset_ms(),
                );
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::BadGateway.code())
                    .set_body(&[] as &[u8]);
            }
        }
    }

    /// Forwards `ctx` using an already-matched [`CompiledRoute`], keeping future state minimal across `.await`.
    ///
    /// # Arguments
    ///
    /// - `&CompiledRoute` - Matched gateway route.
    /// - `&mut Context` - Request and response context.
    /// - `Option<&str>` - Optional client IP address for `X-Forwarded-For`.
    pub(crate) async fn forward_matched(
        &self,
        compiled: &CompiledRoute,
        ctx: &mut Context,
        peer_ip: Option<&str>,
    ) {
        let Some((mut upstream_req, upstream)) =
            self.prepare_upstream_request(compiled, ctx, peer_ip)
        else {
            return;
        };
        let send_res: Result<HttpResponse, RequestError> = {
            let _conn_guard: ActiveConnGuard<'_> = if compiled.tracks_active_conns {
                upstream.active_conns.fetch_add(1, Ordering::Relaxed);
                ActiveConnGuard {
                    counter: Some(&upstream.active_conns),
                }
            } else {
                ActiveConnGuard { counter: None }
            };
            upstream_req.send_async().await
        };
        self.apply_upstream_outcome(upstream, send_res, ctx);
    }

    /// Forwards `ctx` using a stack-formatted peer [`IpAddr`], avoiding heap `String` allocation across `.await`.
    ///
    /// # Arguments
    ///
    /// - `&CompiledRoute` - Matched gateway route.
    /// - `&mut Context` - Request and response context.
    /// - `Option<IpAddr>` - Optional peer IP address.
    pub(crate) async fn forward_matched_ip(
        &self,
        compiled: &CompiledRoute,
        ctx: &mut Context,
        peer_ip: Option<IpAddr>,
    ) {
        let prepared: Option<(HttpRequest, &UpstreamRuntime)> = match peer_ip {
            Some(ip) => {
                let formatted: StackIpFmt = StackIpFmt::from_ip(ip);
                self.prepare_upstream_request(compiled, ctx, Some(formatted.as_str()))
            }
            None => self.prepare_upstream_request(compiled, ctx, None),
        };
        let Some((mut upstream_req, upstream)) = prepared else {
            return;
        };
        let send_res: Result<HttpResponse, RequestError> = {
            let _conn_guard: ActiveConnGuard<'_> = if compiled.tracks_active_conns {
                upstream.active_conns.fetch_add(1, Ordering::Relaxed);
                ActiveConnGuard {
                    counter: Some(&upstream.active_conns),
                }
            } else {
                ActiveConnGuard { counter: None }
            };
            upstream_req.send_async().await
        };
        self.apply_upstream_outcome(upstream, send_res, ctx);
    }
}

/// Inherent implementation of [`GatewayPlugin`].
impl GatewayPlugin {
    /// Reports whether `path` matches `prefix` on an exact path-segment boundary.
    ///
    /// For example, `"/api"` matches `"/api"` and `"/api/orders"`, but never `"/apiv2"`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&str` - Normalized route prefix.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `path` falls under `prefix`.
    #[inline(always)]
    pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
        let p_bytes: &[u8] = prefix.as_bytes();
        let plen: usize = p_bytes.len();
        if plen == 1 && p_bytes[0] == ASCII_SLASH {
            return true;
        }
        let path_bytes: &[u8] = path.as_bytes();
        if path_bytes.len() < plen {
            return false;
        }
        if path_bytes.len() > plen && path_bytes[plen] != ASCII_SLASH {
            return false;
        }
        if plen > 0 && path_bytes[plen - 1] != p_bytes[plen - 1] {
            return false;
        }
        &path_bytes[..plen] == p_bytes
    }

    /// Rewrites an incoming path + optional query string onto `base_url`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized upstream base URL (no trailing slash).
    /// - `&str` - Incoming request path.
    /// - `&str` - Incoming query string (without leading `?`).
    /// - `&str` - Normalized matched prefix.
    /// - `bool` - Whether to strip `prefix` from the forwarded path.
    ///
    /// # Returns
    ///
    /// - `String` - Complete upstream URL ready for `http-request`.
    #[inline]
    pub fn build_upstream_url(
        base_url: &str,
        path: &str,
        query: &str,
        prefix: &str,
        strip_prefix: bool,
    ) -> String {
        let forward_path: &str = if strip_prefix && prefix != "/" {
            let stripped: &str = path.strip_prefix(prefix).unwrap_or(path);
            if stripped.is_empty() { "/" } else { stripped }
        } else if path.is_empty() {
            "/"
        } else {
            path
        };
        let extra: usize = if query.is_empty() { 0 } else { 1 + query.len() };
        let total: usize = base_url.len() + forward_path.len() + extra;
        let mut buf: Vec<u8> = Vec::with_capacity(total);
        // SAFETY: `buf` has exact capacity `total` and every written slice and `?` byte is valid UTF-8.
        unsafe {
            let dst: *mut u8 = buf.as_mut_ptr();
            let mut pos: usize = 0;
            copy_nonoverlapping(base_url.as_ptr(), dst, base_url.len());
            pos += base_url.len();
            copy_nonoverlapping(forward_path.as_ptr(), dst.add(pos), forward_path.len());
            pos += forward_path.len();
            if !query.is_empty() {
                dst.add(pos).write(ASCII_QUESTION);
                pos += 1;
                copy_nonoverlapping(query.as_ptr(), dst.add(pos), query.len());
                pos += query.len();
            }
            buf.set_len(pos);
            String::from_utf8_unchecked(buf)
        }
    }

    /// Reports whether `name` is an RFC 9110 hop-by-hop header that proxies must not forward.
    ///
    /// Uses length-dispatched zero-allocation ASCII case-insensitive comparison for standard
    /// hop-by-hop headers and only consults `extra_connection_headers` when non-empty.
    ///
    /// # Arguments
    ///
    /// - `&str` - Header name (any casing).
    /// - `&HashSet<String>` - Additional lowercased header names nominated by `Connection`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the header must be stripped before forwarding.
    #[inline(always)]
    pub fn is_hop_by_hop_header(name: &str, extra_connection_headers: &HashSet<String>) -> bool {
        let name_bytes: &[u8] = name.as_bytes();
        let name_len: usize = name_bytes.len();
        let is_standard: bool = name_len < 20
            && ((HOP_BY_HOP_LEN_MASK >> name_len) & 1) != 0
            && match name_len {
                2 => unsafe {
                    (read_unaligned(name_bytes.as_ptr().cast::<u16>()) | CASE_FOLD_U16)
                        == PACKED_TE_U16
                },
                7 => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u32 = read_unaligned(p.cast::<u32>()) | CASE_FOLD_U32;
                    let t: u32 = read_unaligned(p.add(3).cast::<u32>()) | CASE_FOLD_U32;
                    ((h ^ PACKED_UPGRADE_HEAD) | (t ^ PACKED_UPGRADE_TAIL)) == 0
                        || ((h ^ PACKED_TRAILER_HEAD) | (t ^ PACKED_TRAILER_TAIL)) == 0
                },
                10 => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u64 = read_unaligned(p.cast::<u64>()) | CASE_FOLD_U64;
                    let t: u16 = read_unaligned(p.add(8).cast::<u16>()) | CASE_FOLD_U16;
                    ((h ^ PACKED_CONN_HEAD) | u64::from(t ^ PACKED_CONN_TAIL)) == 0
                        || ((h ^ PACKED_KEEP_HEAD)
                            | u64::from(name_bytes[4] ^ ASCII_DASH)
                            | u64::from(t ^ PACKED_KEEP_TAIL))
                            == 0
                },
                16 => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u64 = read_unaligned(p.cast::<u64>()) | CASE_FOLD_U64;
                    let t: u64 = read_unaligned(p.add(8).cast::<u64>()) | CASE_FOLD_U64;
                    ((h ^ PACKED_PROXY_CONN_0)
                        | u64::from(name_bytes[5] ^ ASCII_DASH)
                        | (t ^ PACKED_PROXY_CONN_1))
                        == 0
                },
                17 => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u64 = read_unaligned(p.cast::<u64>()) | CASE_FOLD_U64;
                    let t: u64 = read_unaligned(p.add(9).cast::<u64>()) | CASE_FOLD_U64;
                    ((h ^ PACKED_TRANSFER_0)
                        | u64::from(name_bytes[8] ^ ASCII_DASH)
                        | (t ^ PACKED_TRANSFER_1))
                        == 0
                },
                18 => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u64 = read_unaligned(p.cast::<u64>()) | CASE_FOLD_U64;
                    let m: u64 = read_unaligned(p.add(8).cast::<u64>()) | CASE_FOLD_U64;
                    let t: u16 = read_unaligned(p.add(16).cast::<u16>()) | CASE_FOLD_U16;
                    (((h ^ PACKED_PROXY_AU_0) | u64::from(name_bytes[5] ^ ASCII_DASH))
                        | ((m ^ PACKED_PROXY_AUTH_1) | u64::from(t ^ PACKED_PROXY_AUTH_2)))
                        == 0
                },
                _ => unsafe {
                    let p: *const u8 = name_bytes.as_ptr();
                    let h: u64 = read_unaligned(p.cast::<u64>()) | CASE_FOLD_U64;
                    let m: u64 = read_unaligned(p.add(8).cast::<u64>()) | CASE_FOLD_U64;
                    let t: u32 = read_unaligned(p.add(15).cast::<u32>()) | CASE_FOLD_U32;
                    (((h ^ PACKED_PROXY_AU_0) | u64::from(name_bytes[5] ^ ASCII_DASH))
                        | ((m ^ PACKED_PROXY_AUTHZ_1) | u64::from(t ^ PACKED_PROXY_AUTHZ_2)))
                        == 0
                },
            };
        if is_standard {
            return true;
        }
        if extra_connection_headers.is_empty() {
            return false;
        }
        if !name_bytes.iter().any(u8::is_ascii_uppercase) {
            return extra_connection_headers.contains(name);
        }
        if name_bytes.len() <= 64 {
            let mut stack_buf: [MaybeUninit<u8>; 64] = [MaybeUninit::uninit(); 64];
            for (slot, &src) in stack_buf.iter_mut().zip(name_bytes.iter()) {
                slot.write(src.to_ascii_lowercase());
            }
            let lowered: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(
                    stack_buf.as_ptr().cast::<u8>(),
                    name_bytes.len(),
                ))
            };
            return extra_connection_headers.contains(lowered);
        }
        extra_connection_headers.contains(&name.to_ascii_lowercase())
    }

    /// Initializes the global [`GatewayPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `GatewayConfig` - Reverse-proxy and resilience configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: GatewayConfig) -> &'static Self {
        GATEWAY_PLUGIN.get_or_init(|| Self {
            runtime: GatewayRuntime::new(config),
        })
    }

    /// Initializes the global [`GatewayPlugin`] once with a prebuilt [`GatewayRuntime`].
    ///
    /// # Arguments
    ///
    /// - `GatewayRuntime` - Compiled gateway runtime (including any attached interceptors).
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_runtime(runtime: GatewayRuntime) -> &'static Self {
        GATEWAY_PLUGIN.get_or_init(|| Self { runtime })
    }

    /// Returns the initialized global [`GatewayPlugin`], if [`GatewayPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        GATEWAY_PLUGIN.get()
    }

    /// Returns the compiled [`GatewayRuntime`].
    ///
    /// # Returns
    ///
    /// - `&GatewayRuntime` - Active reverse-proxy runtime.
    #[inline(always)]
    pub fn get_runtime(&self) -> &GatewayRuntime {
        &self.runtime
    }
}

/// Implements [`ServerHook`] for [`GatewayHook`].
impl ServerHook for GatewayHook {
    /// Constructs a per-request [`GatewayHook`].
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

    /// Synchronously passes through unconfigured and non-matching routes without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured or no route matches; `None` when matched.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = GatewayPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.get_runtime().match_route_for_ctx(ctx).is_none() {
            return Some(Status::Continue);
        }
        None
    }

    /// Forwards matched requests to configured upstreams via [`GatewayPlugin`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when unconfigured or no route matches; `Status::Reject` once forwarded.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = GatewayPlugin::get() else {
            return Status::Continue;
        };
        let runtime: &GatewayRuntime = plugin.get_runtime();
        let Some(compiled) = runtime.match_route_for_ctx(ctx) else {
            return Status::Continue;
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        runtime.forward_matched_ip(compiled, ctx, peer_ip).await;
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
        Status::Reject
    }
}
