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
    #[inline]
    pub(crate) fn select_enabled_variant(&self, subject: &str) -> &str {
        let Self {
            name,
            variant_thresholds,
            variant_total_weight,
            default_variant,
            ..
        } = self;
        let Some((last, prefix)) = variant_thresholds.split_last() else {
            return default_variant;
        };
        let point: u32 = compute_variant_point(name, subject, *variant_total_weight);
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
    #[inline]
    pub(crate) fn evaluate_ref<'a>(
        &'a self,
        request: &Request,
        subject: &str,
    ) -> (bool, &'a str, FlagReason, u16) {
        let Self {
            name,
            enabled,
            kill_switch,
            rollout_bps,
            allowlist,
            blocklist,
            rules,
            off_variant,
            ..
        } = self;
        let bucket: u16 = compute_rollout_bucket(name, subject);
        if *kill_switch {
            return (false, off_variant, FlagReason::KillSwitch, bucket);
        }
        if !*enabled {
            return (false, off_variant, FlagReason::Default, bucket);
        }
        if blocklist.contains(subject) {
            return (false, off_variant, FlagReason::Blocklist, bucket);
        }
        if allowlist.contains(subject) {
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
        Self {
            snapshot: Arc::new(RwLock::new(Arc::new(compiled))),
            metrics: Arc::new(FeatureFlagsMetrics::default()),
            emit_response_header: Arc::new(AtomicBool::new(emit_header)),
        }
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
        let Self { snapshot, .. } = self;
        load_snapshot(snapshot).generation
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
        let Self { snapshot, .. } = self;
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
        let Self {
            snapshot, metrics, ..
        } = self;
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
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
        let Self {
            snapshot, metrics, ..
        } = self;
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
        Self::evaluate_snapshot(&snap, metrics, request)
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

    /// Evaluates configured route gates against `request` and `evaluations`, returning the first triggered gate.
    ///
    /// # Arguments
    ///
    /// - `&FlagSnapshot` - Active immutable snapshot.
    /// - `&Request` - Incoming HTTP request.
    /// - `&FeatureFlagEvaluations` - Already-computed per-request evaluations.
    ///
    /// # Returns
    ///
    /// - `Option<CompiledGate>` - First blocking gate whose required flag is disabled, if any.
    #[inline]
    pub(crate) fn check_route_gates(
        snap: &FlagSnapshot,
        request: &Request,
        evaluations: &FeatureFlagEvaluations,
    ) -> Option<CompiledGate> {
        let path: &str = request.get_path();
        for gate in snap.gates.iter() {
            if matches_path_prefix(path, &gate.path_prefix) {
                let allowed: bool = evaluations
                    .get_entries()
                    .get(gate.flag_index)
                    .is_some_and(FlagEvaluation::get_enabled);
                if !allowed {
                    return Some(gate.clone());
                }
            }
        }
        None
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
        ctx.try_get_attribute::<FeatureFlagEvaluations, _>(ATTR_FEATURE_FLAGS)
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
        ctx.try_get_attribute_ref::<FeatureFlagEvaluations, _>(ATTR_FEATURE_FLAGS)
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
        if ctx.get_request().get_version().is_http1_1() && !ctx.get_request().get_method().is_head()
        {
            let _: Result<(), ResponseError> = stream.try_send(&gate.prebuilt_wire).await;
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
    #[inline(always)]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            snapshot, metrics, ..
        } = self;
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
        let evaluations: FeatureFlagEvaluations =
            Self::evaluate_snapshot(&snap, metrics, ctx.get_request());
        let blocked_gate: Option<CompiledGate> =
            Self::check_route_gates(&snap, ctx.get_request(), &evaluations);
        let _: &mut Context = ctx.set_attribute(ATTR_FEATURE_FLAGS, evaluations);
        if let Some(gate) = blocked_gate {
            store_gate_rejection(ctx, gate);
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
        if let Some(gate) = take_gate_rejection(ctx) {
            self.send_gate_rejection(stream, ctx, &gate).await;
            return Status::Reject;
        }
        let Self {
            snapshot, metrics, ..
        } = self;
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
        let evaluations: FeatureFlagEvaluations =
            Self::evaluate_snapshot(&snap, metrics, ctx.get_request());
        let blocked_gate: Option<CompiledGate> =
            Self::check_route_gates(&snap, ctx.get_request(), &evaluations);
        let _: &mut Context = ctx.set_attribute(ATTR_FEATURE_FLAGS, evaluations);
        if let Some(gate) = blocked_gate {
            self.send_gate_rejection(stream, ctx, &gate).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Emits the summary feature-flags response header onto `ctx` when enabled in the active snapshot.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline]
    pub(crate) fn maybe_emit_response_header(&self, ctx: &mut Context) {
        let Self {
            snapshot,
            emit_response_header,
            ..
        } = self;
        if !emit_response_header.load(Ordering::Relaxed) {
            return;
        }
        let snap: Arc<FlagSnapshot> = load_snapshot(snapshot);
        let header_value: Option<String> = ctx
            .try_get_attribute_ref::<FeatureFlagEvaluations, _>(ATTR_FEATURE_FLAGS)
            .map(format_response_header)
            .filter(|val: &String| !val.is_empty());
        if let Some(value) = header_value {
            let _: &mut _ = ctx
                .get_mut_response()
                .set_header(snap.response_header_name.as_str(), value);
        }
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
