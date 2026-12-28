use super::*;

/// Inherent implementation of [`FlagReason`].
impl FlagReason {
    /// Returns the canonical snake-case reason label.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical reason label.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::KillSwitch => REASON_KILL_SWITCH,
            Self::Blocklist => REASON_BLOCKLIST,
            Self::Allowlist => REASON_ALLOWLIST,
            Self::Rule => REASON_RULE,
            Self::Rollout => REASON_ROLLOUT,
            Self::Default => REASON_DEFAULT,
            Self::NotFound => REASON_NOT_FOUND,
        }
    }
}

/// Formatting for [`FlagReason`].
impl Display for FlagReason {
    /// Writes the canonical snake-case reason label.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Default construction for [`FeatureFlagsMetrics`].
impl Default for FeatureFlagsMetrics {
    /// Allocates 32 zeroed cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded telemetry container.
    fn default() -> Self {
        Self {
            stripes: Box::new(from_fn(|_: usize| FeatureFlagsMetricStripe::default())),
        }
    }
}

/// Lock-free atomic telemetry recording for [`FeatureFlagsMetrics`].
impl FeatureFlagsMetrics {
    /// Records one flag evaluation outcome using relaxed atomic increments on the thread's stripe.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the flag evaluated to enabled.
    #[inline(always)]
    pub(crate) fn record_evaluation(&self, enabled: bool) {
        let Self { stripes } = self;
        let stripe: &FeatureFlagsMetricStripe = &stripes[current_feature_flags_stripe()];
        let _: u64 = stripe.evaluations.fetch_add(1, Ordering::Relaxed);
        if enabled {
            let _: u64 = stripe.enabled_hits.fetch_add(1, Ordering::Relaxed);
        } else {
            let _: u64 = stripe.disabled_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a batch of flag evaluation outcomes in a single relaxed atomic update per counter.
    ///
    /// # Arguments
    ///
    /// - `u64` - Number of flags evaluated to enabled.
    /// - `u64` - Number of flags evaluated to disabled.
    #[inline(always)]
    pub(crate) fn record_evaluations_batch(&self, enabled_count: u64, disabled_count: u64) {
        let total: u64 = enabled_count + disabled_count;
        if total == 0 {
            return;
        }
        let Self { stripes } = self;
        let stripe: &FeatureFlagsMetricStripe = &stripes[current_feature_flags_stripe()];
        let _: u64 = stripe.evaluations.fetch_add(total, Ordering::Relaxed);
        if enabled_count > 0 {
            let _: u64 = stripe
                .enabled_hits
                .fetch_add(enabled_count, Ordering::Relaxed);
        }
        if disabled_count > 0 {
            let _: u64 = stripe
                .disabled_hits
                .fetch_add(disabled_count, Ordering::Relaxed);
        }
    }

    /// Records one route gate rejection using a relaxed atomic increment on the thread's stripe.
    #[inline(always)]
    pub(crate) fn record_gated_rejection(&self) {
        let Self { stripes } = self;
        let _: u64 = stripes[current_feature_flags_stripe()]
            .gated_rejections
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a point-in-time [`FeatureFlagsMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `FeatureFlagsMetricsSnapshot` - Snapshot of all telemetry counters.
    #[inline]
    pub(crate) fn snapshot(&self) -> FeatureFlagsMetricsSnapshot {
        let Self { stripes } = self;
        let mut evaluations: u64 = 0;
        let mut enabled_hits: u64 = 0;
        let mut disabled_hits: u64 = 0;
        let mut gated_rejections: u64 = 0;
        for stripe in stripes.iter() {
            evaluations += stripe.evaluations.load(Ordering::Relaxed);
            enabled_hits += stripe.enabled_hits.load(Ordering::Relaxed);
            disabled_hits += stripe.disabled_hits.load(Ordering::Relaxed);
            gated_rejections += stripe.gated_rejections.load(Ordering::Relaxed);
        }
        FeatureFlagsMetricsSnapshot {
            evaluations,
            enabled_hits,
            disabled_hits,
            gated_rejections,
        }
    }
}

/// Inherent constructors for [`FlagVariant`].
impl FlagVariant {
    /// Creates a weighted [`FlagVariant`].
    ///
    /// # Arguments
    ///
    /// - `S` - Variant name.
    /// - `u32` - Relative weight in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed variant.
    pub fn new<S>(name: S, weight_bps: u32) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            weight_bps,
        }
    }
}

/// Inherent constructors for [`TargetingRule`].
impl TargetingRule {
    /// Creates a [`TargetingRule`] matching `condition` and assigning `(enabled, variant)`.
    ///
    /// # Arguments
    ///
    /// - `TargetingCondition` - Request predicate.
    /// - `bool` - Enabled state on match.
    /// - `S` - Variant assigned on match.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed targeting rule.
    pub fn new<S>(condition: TargetingCondition, enabled: bool, variant: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            condition,
            enabled,
            variant: variant.into(),
        }
    }
}

/// Inherent builders for [`FlagDefinition`].
impl FlagDefinition {
    /// Creates a disabled [`FlagDefinition`] named `name`.
    ///
    /// # Arguments
    ///
    /// - `S` - Flag identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Default disabled flag definition.
    pub fn new<S>(name: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            enabled: false,
            kill_switch: false,
            rollout_bps: ROLLOUT_BASIS_POINTS,
            allowlist: Vec::new(),
            blocklist: Vec::new(),
            rules: Vec::new(),
            variants: Vec::new(),
            default_variant: DEFAULT_VARIANT_ON.to_owned(),
            off_variant: DEFAULT_VARIANT_OFF.to_owned(),
        }
    }

    /// Sets the master enable switch.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the flag is enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the emergency kill-switch override.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the kill switch is active.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_kill_switch(mut self, kill_switch: bool) -> Self {
        self.set_kill_switch(kill_switch);
        self
    }

    /// Sets the deterministic rollout exposure in basis points (`0..=10_000`).
    ///
    /// # Arguments
    ///
    /// - `u32` - Rollout exposure in basis points.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_rollout_bps(mut self, rollout_bps: u32) -> Self {
        self.set_rollout_bps(rollout_bps);
        self
    }

    /// Sets exact allowlisted subjects forced ON.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding subject keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_allowlist<I, S>(mut self, subjects: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allowlist(subjects.into_iter().map(Into::into).collect());
        self
    }

    /// Sets exact blocklisted subjects forced OFF.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding subject keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_blocklist<I, S>(mut self, subjects: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_blocklist(subjects.into_iter().map(Into::into).collect());
        self
    }

    /// Sets ordered targeting rules evaluated before rollout bucketing.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding [`TargetingRule`] items.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = TargetingRule>,
    {
        self.set_rules(rules.into_iter().collect());
        self
    }

    /// Sets weighted multi-variant arms.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding [`FlagVariant`] items.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_variants<I>(mut self, variants: I) -> Self
    where
        I: IntoIterator<Item = FlagVariant>,
    {
        self.set_variants(variants.into_iter().collect());
        self
    }

    /// Sets the fallback variant emitted when enabled.
    ///
    /// # Arguments
    ///
    /// - `S` - Default enabled variant name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_default_variant<S>(mut self, variant: S) -> Self
    where
        S: Into<String>,
    {
        self.set_default_variant(variant.into());
        self
    }

    /// Sets the variant emitted when disabled.
    ///
    /// # Arguments
    ///
    /// - `S` - Disabled variant name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated flag definition.
    pub fn with_off_variant<S>(mut self, variant: S) -> Self
    where
        S: Into<String>,
    {
        self.set_off_variant(variant.into());
        self
    }
}

/// Inherent builders for [`RouteFlagGate`].
impl RouteFlagGate {
    /// Creates a route gate returning `404` when `flag_name` evaluates to disabled.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix.
    /// - `F` - Required feature flag name.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed route gate.
    pub fn new<P, F>(path_prefix: P, flag_name: F) -> Self
    where
        P: Into<String>,
        F: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            flag_name: flag_name.into(),
            status: DEFAULT_GATE_STATUS,
            content_type: DEFAULT_GATE_CONTENT_TYPE.to_owned(),
            body: DEFAULT_GATE_BODY.to_vec(),
        }
    }

    /// Sets the HTTP status code emitted on gate rejection.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route gate.
    pub fn with_status(mut self, status: usize) -> Self {
        self.set_status(status);
        self
    }

    /// Sets the `Content-Type` header emitted on gate rejection.
    ///
    /// # Arguments
    ///
    /// - `S` - MIME content type.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route gate.
    pub fn with_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_content_type(content_type.into());
        self
    }

    /// Sets the response body emitted on gate rejection.
    ///
    /// # Arguments
    ///
    /// - `B` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated route gate.
    pub fn with_body<B>(mut self, body: B) -> Self
    where
        B: Into<Vec<u8>>,
    {
        self.set_body(body.into());
        self
    }
}

/// Convenience query helpers on [`FeatureFlagEvaluations`].
impl FeatureFlagEvaluations {
    /// Looks up a single [`FlagEvaluation`] by flag name.
    ///
    /// # Arguments
    ///
    /// - `&str` - Feature flag name.
    ///
    /// # Returns
    ///
    /// - `Option<&FlagEvaluation>` - Matching evaluation, if present.
    #[inline]
    pub fn get(&self, flag: &str) -> Option<&FlagEvaluation> {
        self.get_entries()
            .iter()
            .find(|item: &&FlagEvaluation| item.get_name() == flag)
    }

    /// Returns whether `flag` evaluated to enabled for this request.
    ///
    /// # Arguments
    ///
    /// - `&str` - Feature flag name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when present and enabled.
    #[inline]
    pub fn is_enabled(&self, flag: &str) -> bool {
        self.get(flag).is_some_and(FlagEvaluation::get_enabled)
    }

    /// Returns the assigned variant label for `flag`, if present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Feature flag name.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Assigned variant label.
    #[inline]
    pub fn variant(&self, flag: &str) -> Option<&str> {
        self.get(flag)
            .map(|item: &FlagEvaluation| item.get_variant().as_str())
    }
}

/// Default construction for [`FeatureFlagsConfig`].
impl Default for FeatureFlagsConfig {
    /// Builds an empty default [`FeatureFlagsConfig`].
    fn default() -> Self {
        Self {
            flags: Vec::new(),
            gates: Vec::new(),
            subject_header: DEFAULT_SUBJECT_HEADER.to_owned(),
            subject_cookie: Some(DEFAULT_SUBJECT_COOKIE.to_owned()),
            fallback_subject: DEFAULT_FALLBACK_SUBJECT.to_owned(),
            emit_response_header: false,
            response_header_name: DEFAULT_FEATURE_FLAGS_HEADER.to_owned(),
        }
    }
}

/// Fluent builders for [`FeatureFlagsConfig`].
impl FeatureFlagsConfig {
    /// Appends one [`FlagDefinition`] to the configuration.
    ///
    /// # Arguments
    ///
    /// - `FlagDefinition` - Flag definition to register.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_flag(mut self, flag: FlagDefinition) -> Self {
        self.get_mut_flags().push(flag);
        self
    }

    /// Appends one [`RouteFlagGate`] to the configuration.
    ///
    /// # Arguments
    ///
    /// - `RouteFlagGate` - Route gate to enforce.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_gate(mut self, gate: RouteFlagGate) -> Self {
        self.get_mut_gates().push(gate);
        self
    }

    /// Sets the request header carrying the sticky subject key.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_subject_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_subject_header(header.into());
        self
    }

    /// Sets or clears the fallback cookie carrying the sticky subject key.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional cookie name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_subject_cookie(mut self, cookie: Option<String>) -> Self {
        self.set_subject_cookie(cookie);
        self
    }

    /// Sets the fallback subject key used when neither header nor cookie supplies one.
    ///
    /// # Arguments
    ///
    /// - `S` - Fallback subject key.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_fallback_subject<S>(mut self, subject: S) -> Self
    where
        S: Into<String>,
    {
        self.set_fallback_subject(subject.into());
        self
    }

    /// Enables or disables emitting the summary feature-flags response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit the response header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_response_header(mut self, emit: bool) -> Self {
        self.set_emit_response_header(emit);
        self
    }

    /// Sets the summary response header name emitted when `emit_response_header` is `true`.
    ///
    /// # Arguments
    ///
    /// - `S` - Response header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_response_header_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_response_header_name(name.into());
        self
    }
}

/// Inherent evaluation helpers for [`CompiledCondition`].
impl CompiledCondition {
    /// Tests whether this compiled predicate matches `request` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    pub(crate) fn matches(&self, request: &Request) -> bool {
        match self {
            Self::HeaderEquals { name_lower, value } => {
                get_request_header_back_ref(request, name_lower)
                    .is_some_and(|hdr: &str| hdr.trim() == value)
            }
            Self::QueryEquals { name, value } => {
                get_request_query_ref(request, name).is_some_and(|val: &str| val == value)
            }
            Self::PathPrefix(prefix) => matches_path_prefix(request.get_path(), prefix),
        }
    }
}

/// Inherent evaluation helpers for [`CompiledFlag`].
impl CompiledFlag {
    /// Selects a weighted enabled variant or returns the fallback `default_variant`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Sticky subject key.
    ///
    /// # Returns
    ///
    /// - `&str` - Selected variant label.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn select_enabled_variant(&self, subject: &str) -> &str {
        let Self {
            variant_hash_prefix,
            variant_thresholds,
            variant_total_weight,
            default_variant,
            ..
        } = self;
        let Some((last, prefix)) = variant_thresholds.split_last() else {
            return default_variant;
        };
        if prefix.is_empty() {
            return &last.1;
        }
        let point: u32 =
            compute_variant_point_prefixed(variant_hash_prefix, subject, *variant_total_weight);
        for (upper, variant) in prefix {
            if point < *upper {
                return variant;
            }
        }
        &last.1
    }

    /// Evaluates this compiled flag against `request` and `subject` without allocating.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Compiled feature flag.
    /// - `&Request` - Incoming HTTP request.
    /// - `&str` - Resolved sticky subject key.
    ///
    /// # Returns
    ///
    /// - `(bool, &'a str, FlagReason, u16)` - `(enabled, variant, reason, bucket)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_ref<'a>(
        &'a self,
        request: &Request,
        subject: &str,
    ) -> (bool, &'a str, FlagReason, u16) {
        let Self {
            rollout_hash_prefix,
            enabled,
            kill_switch,
            rollout_bps,
            allowlist_small,
            allowlist,
            blocklist_small,
            blocklist,
            rules,
            off_variant,
            ..
        } = self;
        let bucket: u16 = compute_rollout_bucket_prefixed(rollout_hash_prefix, subject);
        if *kill_switch {
            return (false, off_variant, FlagReason::KillSwitch, bucket);
        }
        if !*enabled {
            return (false, off_variant, FlagReason::Default, bucket);
        }
        if subject_list_contains(blocklist_small, blocklist, subject) {
            return (false, off_variant, FlagReason::Blocklist, bucket);
        }
        if subject_list_contains(allowlist_small, allowlist, subject) {
            let variant: &str = self.select_enabled_variant(subject);
            return (true, variant, FlagReason::Allowlist, bucket);
        }
        for rule in rules.iter() {
            if rule.condition.matches(request) {
                return (rule.enabled, &rule.variant, FlagReason::Rule, bucket);
            }
        }
        if u32::from(bucket) < *rollout_bps {
            let variant: &str = self.select_enabled_variant(subject);
            (true, variant, FlagReason::Rollout, bucket)
        } else {
            (false, off_variant, FlagReason::Rollout, bucket)
        }
    }
}

/// Inherent request-resolution helpers for [`FlagSnapshot`].
impl FlagSnapshot {
    /// Resolves the sticky subject key from header, optional cookie, or fallback without allocating.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Active compiled snapshot.
    /// - `&'a Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `&'a str` - Borrowed subject key slice.
    #[inline]
    pub(crate) fn resolve_subject<'a>(&'a self, request: &'a Request) -> &'a str {
        let Self {
            subject_header_lower,
            subject_cookie,
            fallback_subject,
            ..
        } = self;
        if let Some(raw) = get_request_header_back_ref(request, subject_header_lower) {
            let trimmed: &str = raw.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        if let Some(cookie_name) = subject_cookie
            && let Some(raw_cookie) = get_request_header_back_ref(request, COOKIE)
            && let Some(cookie_val) = find_cookie_value(raw_cookie, cookie_name)
        {
            return cookie_val;
        }
        fallback_subject
    }
}

/// Core evaluation, hot-reload, and singleton API for [`FeatureFlagsPlugin`].
impl FeatureFlagsPlugin {
    /// Compiles a standalone [`FeatureFlagsPlugin`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `FeatureFlagsConfig` - Declarative feature-flag configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin engine.
    pub fn new(config: FeatureFlagsConfig) -> Self {
        let compiled: FlagSnapshot = compile_snapshot(config, 1);
        let emit_header: bool = compiled.emit_response_header;
        let engine_id: u64 = FEATURE_FLAGS_NEXT_ENGINE_ID.fetch_add(1, Ordering::Relaxed);
        Self {
            engine_id,
            generation_atomic: Arc::new(AtomicU64::new(1)),
            snapshot: Arc::new(RwLock::new(Arc::new(compiled))),
            metrics: Arc::new(FeatureFlagsMetrics::default()),
            emit_response_header: Arc::new(AtomicBool::new(emit_header)),
        }
    }

    /// Executes `operation` with a lock-free thread-local borrowed reference to the active [`FlagSnapshot`].
    ///
    /// # Arguments
    ///
    /// - `F` - Non-reentrant closure reading the active [`FlagSnapshot`].
    ///
    /// # Returns
    ///
    /// - `R` - Closure return value.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn with_snapshot_cached<F, R>(&self, operation: F) -> R
    where
        F: FnOnce(&FlagSnapshot) -> R,
    {
        let Self {
            engine_id,
            generation_atomic,
            snapshot,
            ..
        } = self;
        let current_gen: u64 = generation_atomic.load(Ordering::Acquire);
        let eid: u64 = *engine_id;
        FEATURE_FLAGS_SNAPSHOT_CACHE.with(|cell: &RefCell<ThreadSnapshotCache>| {
            let mut cache: RefMut<'_, ThreadSnapshotCache> = cell.borrow_mut();
            let snap: &FlagSnapshot = if let Some(ref cached) = cache.snapshot
                && cache.engine_id == eid
                && cache.generation == current_gen
            {
                cached
            } else {
                let fresh: Arc<FlagSnapshot> = load_snapshot(snapshot);
                cache.engine_id = eid;
                cache.generation = current_gen;
                cache.snapshot.insert(fresh)
            };
            operation(snap)
        })
    }

    /// Initializes the global [`FeatureFlagsPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `FeatureFlagsConfig` - Initial feature-flag configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global singleton.
    pub fn init(config: FeatureFlagsConfig) -> &'static Self {
        FEATURE_FLAGS_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`FeatureFlagsPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global singleton, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        FEATURE_FLAGS_PLUGIN.get()
    }

    /// Returns the active snapshot generation counter.
    ///
    /// # Returns
    ///
    /// - `u64` - Current snapshot generation.
    #[inline(always)]
    pub fn generation(&self) -> u64 {
        let Self {
            generation_atomic, ..
        } = self;
        generation_atomic.load(Ordering::Acquire)
    }

    /// Atomically hot-reloads the compiled snapshot from `config`.
    ///
    /// # Arguments
    ///
    /// - `FeatureFlagsConfig` - Replacement feature-flag configuration.
    ///
    /// # Returns
    ///
    /// - `u64` - New snapshot generation.
    pub fn reload(&self, config: FeatureFlagsConfig) -> u64 {
        let Self {
            generation_atomic,
            snapshot,
            emit_response_header,
            ..
        } = self;
        let mut guard: RwLockWriteGuard<'_, Arc<FlagSnapshot>> =
            snapshot.write().unwrap_or_else(PoisonError::into_inner);
        let next_gen: u64 = guard.generation + 1;
        let compiled: FlagSnapshot = compile_snapshot(config, next_gen);
        emit_response_header.store(compiled.emit_response_header, Ordering::Relaxed);
        *guard = Arc::new(compiled);
        drop(guard);
        generation_atomic.store(next_gen, Ordering::Release);
        next_gen
    }

    /// Atomically toggles the emergency kill switch on `flag_name`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Target flag name.
    /// - `bool` - New kill-switch state.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `flag_name` existed and the snapshot was updated.
    pub fn set_kill_switch(&self, flag_name: &str, kill_switch: bool) -> bool {
        let Self {
            generation_atomic,
            snapshot,
            ..
        } = self;
        let mut guard: RwLockWriteGuard<'_, Arc<FlagSnapshot>> =
            snapshot.write().unwrap_or_else(PoisonError::into_inner);
        let mut next_config: FeatureFlagsConfig = guard.config.clone();
        let mut found: bool = false;
        for flag in next_config.get_mut_flags() {
            if flag.get_name() == flag_name {
                flag.set_kill_switch(kill_switch);
                found = true;
            }
        }
        if !found {
            return false;
        }
        let next_gen: u64 = guard.generation + 1;
        *guard = Arc::new(compile_snapshot(next_config, next_gen));
        drop(guard);
        generation_atomic.store(next_gen, Ordering::Release);
        true
    }

    /// Captures a point-in-time [`FeatureFlagsMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `FeatureFlagsMetricsSnapshot` - Telemetry counter snapshot.
    #[inline]
    pub fn metrics(&self) -> FeatureFlagsMetricsSnapshot {
        let Self { metrics, .. } = self;
        metrics.snapshot()
    }

    /// Evaluates one named feature flag against `request`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Feature flag name.
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `FlagEvaluation` - Evaluation decision.
    pub fn evaluate_flag(&self, name: &str, request: &Request) -> FlagEvaluation {
        let Self { metrics, .. } = self;
        self.with_snapshot_cached(|snap: &FlagSnapshot| {
            let Some(&idx) = snap.flag_index.get(name) else {
                metrics.record_evaluation(false);
                return FlagEvaluation {
                    name: name.to_owned(),
                    enabled: false,
                    variant: DEFAULT_VARIANT_OFF.to_owned(),
                    reason: FlagReason::NotFound,
                    bucket: 0,
                };
            };
            let subject: &str = snap.resolve_subject(request);
            let compiled: &CompiledFlag = &snap.ordered[idx];
            let (enabled, variant, reason, bucket): (bool, &str, FlagReason, u16) =
                compiled.evaluate_ref(request, subject);
            metrics.record_evaluation(enabled);
            FlagEvaluation {
                name: compiled.name.to_string(),
                enabled,
                variant: variant.to_owned(),
                reason,
                bucket,
            }
        })
    }

    /// Evaluates all configured feature flags against `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `FeatureFlagEvaluations` - Full per-request evaluation snapshot.
    pub fn evaluate_all(&self, request: &Request) -> FeatureFlagEvaluations {
        let Self { metrics, .. } = self;
        self.with_snapshot_cached(|snap: &FlagSnapshot| {
            Self::evaluate_snapshot(snap, metrics, request)
        })
    }

    /// Evaluates every flag inside `snap` against `request` and updates telemetry.
    ///
    /// # Arguments
    ///
    /// - `&FlagSnapshot` - Active immutable snapshot.
    /// - `&FeatureFlagsMetrics` - Lock-free telemetry counters.
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `FeatureFlagEvaluations` - Per-request evaluation collection.
    pub(crate) fn evaluate_snapshot(
        snap: &FlagSnapshot,
        metrics: &FeatureFlagsMetrics,
        request: &Request,
    ) -> FeatureFlagEvaluations {
        let subject: &str = snap.resolve_subject(request);
        let mut entries: Vec<FlagEvaluation> = Vec::with_capacity(snap.ordered.len());
        let mut enabled_count: u64 = 0;
        let mut disabled_count: u64 = 0;
        for compiled in snap.ordered.iter() {
            let (enabled, variant, reason, bucket): (bool, &str, FlagReason, u16) =
                compiled.evaluate_ref(request, subject);
            if enabled {
                enabled_count += 1;
            } else {
                disabled_count += 1;
            }
            entries.push(FlagEvaluation {
                name: compiled.name.to_string(),
                enabled,
                variant: variant.to_owned(),
                reason,
                bucket,
            });
        }
        metrics.record_evaluations_batch(enabled_count, disabled_count);
        FeatureFlagEvaluations {
            subject: subject.to_owned(),
            generation: snap.generation,
            entries,
        }
    }

    /// Evaluates every flag inside `snap` into an existing [`FeatureFlagEvaluations`] in place without reallocating.
    ///
    /// # Arguments
    ///
    /// - `&FlagSnapshot` - Active immutable snapshot.
    /// - `&FeatureFlagsMetrics` - Lock-free telemetry counters.
    /// - `&Request` - Incoming HTTP request.
    /// - `&mut FeatureFlagEvaluations` - Reusable keep-alive evaluations container.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_snapshot_into(
        snap: &FlagSnapshot,
        metrics: &FeatureFlagsMetrics,
        request: &Request,
        target: &mut FeatureFlagEvaluations,
    ) {
        let subject: &str = snap.resolve_subject(request);
        if target.subject.as_str() != subject {
            target.subject.clear();
            target.subject.push_str(subject);
        }
        let mut enabled_count: u64 = 0;
        let mut disabled_count: u64 = 0;
        let same_layout: bool =
            target.generation == snap.generation && target.entries.len() == snap.ordered.len();
        if same_layout {
            for (compiled, entry) in snap.ordered.iter().zip(target.entries.iter_mut()) {
                let (enabled, variant, reason, bucket): (bool, &str, FlagReason, u16) =
                    compiled.evaluate_ref(request, subject);
                if enabled {
                    enabled_count += 1;
                } else {
                    disabled_count += 1;
                }
                entry.enabled = enabled;
                entry.reason = reason;
                entry.bucket = bucket;
                if entry.variant.as_str() != variant {
                    entry.variant.clear();
                    entry.variant.push_str(variant);
                }
            }
        } else {
            target.generation = snap.generation;
            target.entries.clear();
            target.entries.reserve(snap.ordered.len());
            for compiled in snap.ordered.iter() {
                let (enabled, variant, reason, bucket): (bool, &str, FlagReason, u16) =
                    compiled.evaluate_ref(request, subject);
                if enabled {
                    enabled_count += 1;
                } else {
                    disabled_count += 1;
                }
                target.entries.push(FlagEvaluation {
                    name: compiled.name.to_string(),
                    enabled,
                    variant: variant.to_owned(),
                    reason,
                    bucket,
                });
            }
        }
        metrics.record_evaluations_batch(enabled_count, disabled_count);
    }

    /// Evaluates configured route gates against `request` and `evaluations`, returning the first triggered gate index.
    ///
    /// # Arguments
    ///
    /// - `&FlagSnapshot` - Active immutable snapshot.
    /// - `&Request` - Incoming HTTP request.
    /// - `&FeatureFlagEvaluations` - Already-computed per-request evaluations.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - First blocking gate index in `snap.gates`, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn check_route_gates_index(
        snap: &FlagSnapshot,
        request: &Request,
        evaluations: &FeatureFlagEvaluations,
    ) -> Option<usize> {
        let path: &str = request.get_path();
        let pb: &[u8] = path.as_bytes();
        if pb.len() < snap.min_gate_prefix_len {
            return None;
        }
        if !snap.has_root_gate && (snap.gate_first_mask & mask64_bit(pb[1])) == 0 {
            return None;
        }
        for (idx, gate) in snap.gates.iter().enumerate() {
            if matches_path_prefix(path, &gate.path_prefix) {
                let allowed: bool = evaluations
                    .get_entries()
                    .get(gate.flag_index)
                    .is_some_and(FlagEvaluation::get_enabled);
                if !allowed {
                    return Some(idx);
                }
            }
        }
        None
    }

    /// Evaluates all flags in `snap` directly into `ctx`, reusing the keep-alive attribute slot in place.
    ///
    /// # Arguments
    ///
    /// - `&FlagSnapshot` - Active immutable snapshot.
    /// - `&FeatureFlagsMetrics` - Telemetry counters.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - First blocking gate index in `snap.gates`, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_into_context(
        snap: &FlagSnapshot,
        metrics: &FeatureFlagsMetrics,
        ctx: &mut Context,
    ) -> Option<usize> {
        let req_ptr: *const Request = ctx.get_request() as *const Request;
        if let Some(slot) = find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_FEATURE_FLAGS_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<FeatureFlagEvaluations>()
        {
            // SAFETY: `ctx.request` and `ctx.attributes` are disjoint fields; `ctx.request` is not mutated here.
            let request: &Request = unsafe { &*req_ptr };
            Self::evaluate_snapshot_into(snap, metrics, request, existing);
            return Self::check_route_gates_index(snap, request, existing);
        }
        let evaluations: FeatureFlagEvaluations =
            Self::evaluate_snapshot(snap, metrics, ctx.get_request());
        let blocked_idx: Option<usize> =
            Self::check_route_gates_index(snap, ctx.get_request(), &evaluations);
        let _: Option<ArcAnySendSync> = ctx
            .get_mut_attributes()
            .insert(ATTR_FEATURE_FLAGS_MAP_KEY.to_owned(), Arc::new(evaluations));
        blocked_idx
    }

    /// Reads the [`FeatureFlagEvaluations`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<FeatureFlagEvaluations>` - Attached evaluations.
    #[inline]
    pub fn evaluations_from_context(ctx: &Context) -> Option<FeatureFlagEvaluations> {
        find_attr_ref(ctx.get_attributes(), ATTR_FEATURE_FLAGS_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<FeatureFlagEvaluations>())
            .cloned()
    }

    /// Checks whether `flag_name` evaluated to enabled on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    /// - `&str` - Feature flag name.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when attached and enabled.
    #[inline]
    pub fn is_enabled_in_context(ctx: &Context, flag_name: &str) -> bool {
        find_attr_ref(ctx.get_attributes(), ATTR_FEATURE_FLAGS_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<FeatureFlagEvaluations>())
            .is_some_and(|evals: &FeatureFlagEvaluations| evals.is_enabled(flag_name))
    }

    /// Sends a gate rejection response via prebuilt HTTP/1.1 wire bytes or H2/H3/HEAD-safe framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `&CompiledGate` - Triggered route gate.
    pub(crate) async fn send_gate_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        gate: &CompiledGate,
    ) {
        let Self { metrics, .. } = self;
        metrics.record_gated_rejection();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &gate.prebuilt_head_wire
            } else {
                &gate.prebuilt_wire
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(gate.status)
            .set_header(CONTENT_TYPE, gate.content_type.as_ref())
            .set_body(gate.body.as_ref());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Evaluates flags synchronously in `try_handle_sync`, staging any gate rejection for async flush.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when a route gate blocked.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { metrics, .. } = self;
        let blocked_idx: Option<usize> = self.with_snapshot_cached(|snap: &FlagSnapshot| {
            Self::evaluate_into_context(snap, metrics, ctx)
        });
        if let Some(idx) = blocked_idx {
            store_gate_rejection_index(ctx, idx);
            return None;
        }
        Some(Status::Continue)
    }

    /// Completes asynchronous request hook dispatch, flushing a staged or freshly evaluated gate rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when blocked; `Status::Continue` otherwise.
    pub(crate) async fn handle_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let Self {
            snapshot, metrics, ..
        } = self;
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
        if let Some(gate_idx) = take_gate_rejection_index(ctx)
            && let Some(gate) = snap.gates.get(gate_idx)
        {
            self.send_gate_rejection(stream, ctx, gate).await;
            return Status::Reject;
        }
        if let Some(gate_idx) = Self::evaluate_into_context(&snap, metrics, ctx) {
            self.send_gate_rejection(stream, ctx, &snap.gates[gate_idx])
                .await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Emits the summary feature-flags response header onto `ctx` when enabled in the active snapshot.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn maybe_emit_response_header(&self, ctx: &mut Context) {
        let Self {
            emit_response_header,
            ..
        } = self;
        if !emit_response_header.load(Ordering::Relaxed) {
            return;
        }
        let Some(evals_arc) = find_attr_ref(ctx.get_attributes(), ATTR_FEATURE_FLAGS_MAP_KEY)
        else {
            return;
        };
        let Some(evals) = evals_arc.downcast_ref::<FeatureFlagEvaluations>() else {
            return;
        };
        if evals.get_entries().is_empty() {
            return;
        }
        let mut stack: [MaybeUninit<u8>; STACK_HEADER_BUF_CAP] =
            [const { MaybeUninit::uninit() }; STACK_HEADER_BUF_CAP];
        let heap_opt: Option<String>;
        let header_val: &str = if let Some(s) = format_response_header_stack(evals, &mut stack) {
            s
        } else {
            heap_opt = Some(format_response_header(evals));
            heap_opt.as_deref().unwrap_or_default()
        };
        self.with_snapshot_cached(|snap: &FlagSnapshot| {
            let response: &mut Response = ctx.get_mut_response();
            let header_name: &str = snap.response_header_name.as_str();
            let resp_headers: &mut HashMapXxHash3_64<String, VecDeque<String>> =
                response.get_mut_headers();
            let existing: Option<&mut VecDeque<String>> =
                if resp_headers.capacity() <= SMALL_MAP_CAP_LIMIT {
                    let hlen: usize = header_name.len();
                    let mut hit: Option<&mut VecDeque<String>> = None;
                    for (k, v) in resp_headers.iter_mut() {
                        if k.len() == hlen && k.as_str() == header_name {
                            hit = Some(v);
                            break;
                        }
                    }
                    hit
                } else {
                    resp_headers.get_mut(header_name)
                };
            if let Some(existing) = existing {
                if existing.len() == 1 {
                    let slot: &mut String = &mut existing[0];
                    if slot.as_str() != header_val {
                        slot.clear();
                        slot.push_str(header_val);
                    }
                    return;
                }
                existing.clear();
                existing.push_back(header_val.to_owned());
                return;
            }
            let _: &mut _ = response.set_header(header_name, header_val);
        });
    }
}

/// Implements [`ServerHook`] for [`FeatureFlagsRequestHook`].
impl ServerHook for FeatureFlagsRequestHook {
    /// Constructs a per-request [`FeatureFlagsRequestHook`].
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

    /// Synchronously evaluates feature flags when no route gate requires async wire rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed or unconfigured; `None` when gated.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = FeatureFlagsPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.handle_request_sync(ctx)
    }

    /// Handles asynchronous gate rejections or direct async hook invocations.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when gated; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = FeatureFlagsPlugin::get() else {
            return Status::Continue;
        };
        plugin.handle_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`FeatureFlagsResponseHook`].
impl ServerHook for FeatureFlagsResponseHook {
    /// Constructs a per-response [`FeatureFlagsResponseHook`].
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

    /// Synchronously emits the summary response header when configured.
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
        if let Some(plugin) = FeatureFlagsPlugin::get() {
            plugin.maybe_emit_response_header(ctx);
        }
        Some(Status::Continue)
    }

    /// Emits the summary response header when invoked asynchronously.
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
        if let Some(plugin) = FeatureFlagsPlugin::get() {
            plugin.maybe_emit_response_header(ctx);
        }
        Status::Continue
    }
}
