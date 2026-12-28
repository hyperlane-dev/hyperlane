use super::*;

/// Implements [`Display`] for [`GracefulDrainError`].
impl Display for GracefulDrainError {
    /// Formats a human-readable validation or lifecycle error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(path) => write!(f, "invalid graceful drain path: {path}"),
            Self::InvalidHeaderName(name) => {
                write!(f, "invalid graceful drain header name: {name}")
            }
            Self::InvalidHeaderValue(value) => {
                write!(f, "invalid graceful drain header value: {value}")
            }
            Self::InvalidStatusCode(code) => {
                write!(f, "invalid graceful drain reject status code: {code}")
            }
            Self::AlreadyInitialized => {
                f.write_str("hyperlane-plugin-graceful-drain global engine is already initialized")
            }
        }
    }
}

/// Implements [`Error`] for [`GracefulDrainError`].
impl Error for GracefulDrainError {}

/// Inherent helpers for [`DrainPhase`].
impl DrainPhase {
    /// Returns the canonical lowercase string label for this drain phase.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen static phase label.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Serving => LABEL_PHASE_SERVING,
            Self::SoftDraining => LABEL_PHASE_SOFT_DRAINING,
            Self::HardDraining => LABEL_PHASE_HARD_DRAINING,
            Self::Drained => LABEL_PHASE_DRAINED,
        }
    }

    /// Reports whether the engine is actively draining or drained (not [`DrainPhase::Serving`]).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for `SoftDraining`, `HardDraining`, and `Drained`.
    #[must_use]
    #[inline]
    pub const fn is_draining(self) -> bool {
        !matches!(self, Self::Serving)
    }
}

/// Implements [`Display`] for [`DrainPhase`].
impl Display for DrainPhase {
    /// Writes the canonical lowercase string label for this drain phase.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Inherent helpers for [`DrainOutcome`].
impl DrainOutcome {
    /// Returns the canonical lowercase string label for this enforcement outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen static outcome label.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Serving => LABEL_OUTCOME_SERVING,
            Self::SoftDrainAllowed => LABEL_OUTCOME_SOFT_DRAIN_ALLOWED,
            Self::ExemptBypass => LABEL_OUTCOME_EXEMPT_BYPASS,
            Self::BypassTokenAllowed => LABEL_OUTCOME_BYPASS_TOKEN_ALLOWED,
            Self::MonitoredReject => LABEL_OUTCOME_MONITORED_REJECT,
            Self::HardDrainRejected => LABEL_OUTCOME_HARD_DRAIN_REJECTED,
            Self::DrainedRejected => LABEL_OUTCOME_DRAINED_REJECTED,
            Self::Disabled => LABEL_OUTCOME_DISABLED,
        }
    }
}

/// Implements [`Display`] for [`DrainOutcome`].
impl Display for DrainOutcome {
    /// Writes the canonical lowercase string label for this enforcement outcome.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Implements [`Default`] for [`GracefulDrainConfig`], returning [`GracefulDrainPreset::ZeroDowntimeRolling`].
impl Default for GracefulDrainConfig {
    /// Returns the default enterprise zero-downtime rolling-deploy configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default graceful drain configuration.
    fn default() -> Self {
        Self::from_preset(GracefulDrainPreset::ZeroDowntimeRolling)
    }
}

/// Fluent constructors and builders for [`GracefulDrainConfig`].
impl GracefulDrainConfig {
    /// Materializes a curated enterprise configuration for `preset`.
    ///
    /// # Arguments
    ///
    /// - `GracefulDrainPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`GracefulDrainConfig`].
    #[must_use]
    pub fn from_preset(preset: GracefulDrainPreset) -> Self {
        let probes: Vec<String> = DEFAULT_EXEMPT_PROBES
            .iter()
            .map(|p: &&str| (*p).to_owned())
            .collect();
        match preset {
            GracefulDrainPreset::ZeroDowntimeRolling => Self {
                enabled: true,
                monitor_only: false,
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                soft_drain_duration_ms: ROLLING_SOFT_DRAIN_DURATION_MS,
                soft_drain_add_connection_close: true,
                hard_drain_status: DEFAULT_HARD_DRAIN_STATUS,
                reject_content_type: DEFAULT_DRAIN_REJECT_CONTENT_TYPE.to_owned(),
                reject_body: DEFAULT_DRAIN_REJECT_BODY.to_vec(),
                emit_drain_state_header: false,
                emit_diagnostic_header: false,
                exempt_paths: probes,
                exempt_prefixes: Vec::new(),
                exempt_methods: vec![Method::Options],
                bypass_header_name: None,
                bypass_header_token: None,
            },
            GracefulDrainPreset::KubernetesPodTerm => Self {
                enabled: true,
                monitor_only: false,
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                soft_drain_duration_ms: K8S_SOFT_DRAIN_DURATION_MS,
                soft_drain_add_connection_close: true,
                hard_drain_status: DEFAULT_HARD_DRAIN_STATUS,
                reject_content_type: DEFAULT_DRAIN_REJECT_CONTENT_TYPE.to_owned(),
                reject_body: DEFAULT_DRAIN_REJECT_BODY.to_vec(),
                emit_drain_state_header: true,
                emit_diagnostic_header: false,
                exempt_paths: probes,
                exempt_prefixes: Vec::new(),
                exempt_methods: vec![Method::Options],
                bypass_header_name: None,
                bypass_header_token: None,
            },
            GracefulDrainPreset::ImmediateHardDrain => Self {
                enabled: true,
                monitor_only: false,
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                soft_drain_duration_ms: DEFAULT_SOFT_DRAIN_DURATION_MS,
                soft_drain_add_connection_close: true,
                hard_drain_status: DEFAULT_HARD_DRAIN_STATUS,
                reject_content_type: DEFAULT_DRAIN_REJECT_CONTENT_TYPE.to_owned(),
                reject_body: DEFAULT_DRAIN_REJECT_BODY.to_vec(),
                emit_drain_state_header: true,
                emit_diagnostic_header: false,
                exempt_paths: probes,
                exempt_prefixes: Vec::new(),
                exempt_methods: Vec::new(),
                bypass_header_name: None,
                bypass_header_token: None,
            },
            GracefulDrainPreset::AuditOnly => Self {
                enabled: true,
                monitor_only: true,
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                soft_drain_duration_ms: DEFAULT_SOFT_DRAIN_DURATION_MS,
                soft_drain_add_connection_close: false,
                hard_drain_status: DEFAULT_HARD_DRAIN_STATUS,
                reject_content_type: DEFAULT_DRAIN_REJECT_CONTENT_TYPE.to_owned(),
                reject_body: DEFAULT_DRAIN_REJECT_BODY.to_vec(),
                emit_drain_state_header: true,
                emit_diagnostic_header: true,
                exempt_paths: probes,
                exempt_prefixes: Vec::new(),
                exempt_methods: vec![Method::Options],
                bypass_header_name: None,
                bypass_header_token: None,
            },
            GracefulDrainPreset::Disabled => Self {
                enabled: false,
                monitor_only: false,
                retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
                soft_drain_duration_ms: DEFAULT_SOFT_DRAIN_DURATION_MS,
                soft_drain_add_connection_close: false,
                hard_drain_status: DEFAULT_HARD_DRAIN_STATUS,
                reject_content_type: DEFAULT_DRAIN_REJECT_CONTENT_TYPE.to_owned(),
                reject_body: DEFAULT_DRAIN_REJECT_BODY.to_vec(),
                emit_drain_state_header: false,
                emit_diagnostic_header: false,
                exempt_paths: Vec::new(),
                exempt_prefixes: Vec::new(),
                exempt_methods: Vec::new(),
                bypass_header_name: None,
                bypass_header_token: None,
            },
        }
    }

    /// Enables or disables graceful drain middleware enforcement.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether the middleware is active.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, hard-drain rejections are logged and counted without blocking.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the `Retry-After` header value in seconds emitted on `503` rejections.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retry delay in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_retry_after_secs(mut self, secs: u64) -> Self {
        self.set_retry_after_secs(secs);
        self
    }

    /// Sets the default soft-drain window in milliseconds before automatic escalation to hard drain (`0` disables auto-escalation).
    ///
    /// # Arguments
    ///
    /// - `u64` - Soft-drain duration in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_soft_drain_duration_ms(mut self, duration_ms: u64) -> Self {
        self.set_soft_drain_duration_ms(duration_ms);
        self
    }

    /// Controls whether HTTP/1.1 responses receive `Connection: close` during soft and hard drain.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enables `Connection: close` keep-alive pool recycling when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_soft_drain_add_connection_close(mut self, add_close: bool) -> Self {
        self.set_soft_drain_add_connection_close(add_close);
        self
    }

    /// Sets the HTTP error status code (`400..=599`) emitted on hard-drain rejections.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_hard_drain_status(mut self, status: usize) -> Self {
        self.set_hard_drain_status(status);
        self
    }

    /// Sets the hard-drain rejection status code from an [`HttpStatus`] enum variant.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - HTTP status code variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_hard_drain_http_status(self, status: HttpStatus) -> Self {
        self.with_hard_drain_status(status.code())
    }

    /// Customizes the `Content-Type` header and response body emitted on hard-drain rejections.
    ///
    /// # Arguments
    ///
    /// - `C` - Rejection `Content-Type` header value.
    /// - `B` - Rejection body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_response<C, B>(mut self, content_type: C, body: B) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_content_type(content_type.into());
        self.set_reject_body(body.into());
        self
    }

    /// Enables or disables the `X-Drain-State` response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Drain-State` is emitted on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_drain_state_header(mut self, emit: bool) -> Self {
        self.set_emit_drain_state_header(emit);
        self
    }

    /// Enables or disables the `X-Graceful-Drain` diagnostic response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Graceful-Drain` is emitted on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Replaces the list of exact exempt request paths (for example `["/healthz", "/readyz"]`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact exempt paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single exact exempt request path.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact exempt path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Replaces the list of segment-bounded exempt path prefixes (for example `["/internal"]`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exempt path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single segment-bounded exempt path prefix.
    ///
    /// # Arguments
    ///
    /// - `S` - Exempt path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Replaces the list of HTTP methods exempt from drain rejection.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exempt [`Method`] values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exempt_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        self.set_exempt_methods(methods.into_iter().collect());
        self
    }

    /// Configures an in-flight or operator bypass header and secret token matched in constant time.
    ///
    /// # Arguments
    ///
    /// - `H` - Header name (for example [`DEFAULT_BYPASS_HEADER`]).
    /// - `T` - Secret token value matched in constant time.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_bypass_header<H, T>(mut self, header_name: H, token: T) -> Self
    where
        H: Into<String>,
        T: Into<String>,
    {
        self.set_bypass_header_name(Some(header_name.into()));
        self.set_bypass_header_token(Some(token.into()));
        self
    }

    /// Configures a secret bypass token using [`DEFAULT_BYPASS_HEADER`] (`"x-drain-bypass"`).
    ///
    /// # Arguments
    ///
    /// - `T` - Secret token value matched in constant time.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_bypass_token<T>(self, token: T) -> Self
    where
        T: Into<String>,
    {
        self.with_bypass_header(DEFAULT_BYPASS_HEADER, token)
    }

    /// Compiles this declarative configuration into a lock-free [`GracefulDrainEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<GracefulDrainEngine, GracefulDrainError>` - Compiled engine or validation error.
    pub fn compile(self) -> Result<GracefulDrainEngine, GracefulDrainError> {
        GracefulDrainEngine::compile(self)
    }
}

/// Core lock-free lifecycle engine, evaluation hot path, and telemetry implementation for [`GracefulDrainEngine`].
impl GracefulDrainEngine {
    /// Compiles and validates `config` into a zero-allocation [`GracefulDrainEngine`].
    ///
    /// # Arguments
    ///
    /// - `GracefulDrainConfig` - Declarative graceful drain configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GracefulDrainError>` - Compiled engine or validation error.
    pub fn compile(config: GracefulDrainConfig) -> Result<Self, GracefulDrainError> {
        let status: usize = config.get_hard_drain_status();
        if !(MIN_REJECT_STATUS..=MAX_REJECT_STATUS).contains(&status) {
            return Err(GracefulDrainError::InvalidStatusCode(status));
        }
        let content_type: &str = config.get_reject_content_type().as_str();
        if !is_valid_header_value(content_type) {
            return Err(GracefulDrainError::InvalidHeaderValue(
                content_type.to_owned(),
            ));
        }
        let mut exact_norm: Vec<Box<str>> = Vec::with_capacity(config.get_exempt_paths().len());
        for raw in config.get_exempt_paths() {
            let norm: Box<str> = normalize_and_validate_path(raw.as_str())?;
            if !exact_norm
                .iter()
                .map(Box::as_ref)
                .any(|existing: &str| existing == norm.as_ref())
            {
                exact_norm.push(norm);
            }
        }
        let mut prefix_norm: Vec<Box<str>> = Vec::with_capacity(config.get_exempt_prefixes().len());
        for raw in config.get_exempt_prefixes() {
            let norm: Box<str> = normalize_and_validate_path(raw.as_str())?;
            if !prefix_norm
                .iter()
                .map(Box::as_ref)
                .any(|existing: &str| existing == norm.as_ref())
            {
                prefix_norm.push(norm);
            }
        }
        let bypass_header_token: Option<BypassHeaderToken> = match (
            config.get_bypass_header_name(),
            config.get_bypass_header_token(),
        ) {
            (Some(name), Some(token)) => {
                if !is_valid_header_name(name.as_str()) {
                    return Err(GracefulDrainError::InvalidHeaderName(name));
                }
                if !is_valid_header_value(token.as_str()) {
                    return Err(GracefulDrainError::InvalidHeaderValue(token));
                }
                Some((
                    name.to_ascii_lowercase().into_boxed_str(),
                    token.into_bytes().into_boxed_slice(),
                ))
            }
            (Some(name), None) => {
                return Err(GracefulDrainError::InvalidHeaderValue(name));
            }
            (None, Some(token)) => {
                return Err(GracefulDrainError::InvalidHeaderName(token));
            }
            (None, None) => None,
        };
        let (exempt_first_mask, has_root_exempt): PathMaskAndRoot =
            build_exempt_mask(&exact_norm, &prefix_norm);
        let has_exemptions: bool = !exact_norm.is_empty() || !prefix_norm.is_empty();
        let (exempt_small, exempt_set): CompiledExactExempts = compile_exact_exempts(exact_norm);
        let exempt_prefixes: Box<[Box<str>]> = prefix_norm.into_boxed_slice();
        let mut exempt_methods_mask: u16 = 0;
        for method in config.get_exempt_methods() {
            exempt_methods_mask |= method_bit(method);
        }
        let retry_after_str: Box<str> = config.get_retry_after_secs().to_string().into_boxed_str();
        let reject_content_type: Box<str> = content_type.into();
        let reject_body: Box<[u8]> = config.get_reject_body().as_slice().into();
        let add_close: bool = config.get_soft_drain_add_connection_close();
        let emit_state: bool = config.get_emit_drain_state_header();
        let emit_diag: bool = config.get_emit_diagnostic_header();
        let (wire_hard_reject, wire_hard_reject_head): FrozenWirePair = build_frozen_reject_wire(
            &config,
            &retry_after_str,
            DrainPhase::HardDraining,
            DrainOutcome::HardDrainRejected,
        );
        let (wire_drained_reject, wire_drained_reject_head): FrozenWirePair =
            build_frozen_reject_wire(
                &config,
                &retry_after_str,
                DrainPhase::Drained,
                DrainOutcome::DrainedRejected,
            );
        let telemetry: Box<[GracefulDrainTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| GracefulDrainTelemetryStripe::default()));
        let inner: GracefulDrainEngineInner = GracefulDrainEngineInner {
            lifecycle: DrainLifecycleState {
                phase_epoch: AtomicU64::new(pack_phase_epoch(PHASE_SERVING, 0)),
                deadline_ns: AtomicU64::new(0),
            },
            origin: Instant::now(),
            enabled: config.get_enabled(),
            monitor_only: config.get_monitor_only(),
            soft_drain_add_connection_close: add_close,
            emit_drain_state_header: emit_state,
            emit_diagnostic_header: emit_diag,
            has_exemptions,
            has_root_exempt,
            exempt_methods_mask,
            default_soft_drain_ns: config
                .get_soft_drain_duration_ms()
                .saturating_mul(NANOS_PER_MS),
            hard_drain_status: status,
            retry_after_str,
            exempt_first_mask,
            exempt_small,
            exempt_set,
            exempt_prefixes,
            bypass_header_token,
            reject_content_type,
            reject_body,
            wire_hard_reject,
            wire_hard_reject_head,
            wire_drained_reject,
            wire_drained_reject_head,
            telemetry,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Compiles a curated [`GracefulDrainPreset`] directly into a [`GracefulDrainEngine`].
    ///
    /// # Arguments
    ///
    /// - `GracefulDrainPreset` - Preset profile to compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GracefulDrainError>` - Compiled engine.
    pub fn from_preset(preset: GracefulDrainPreset) -> Result<Self, GracefulDrainError> {
        Self::compile(GracefulDrainConfig::from_preset(preset))
    }

    /// Attempts an atomic `SoftDraining -> HardDraining` escalation, returning the resulting `(phase, epoch)`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Observed packed `phase_epoch` word.
    ///
    /// # Returns
    ///
    /// - `PhaseAndEpoch` - Resulting `(phase, epoch)` after attempting atomic escalation.
    #[cold]
    #[inline(never)]
    pub(crate) fn try_escalate_soft_drain_packed(&self, observed: u64) -> PhaseAndEpoch {
        let Self { inner } = self;
        let next_epoch: u64 = (observed >> PACKED_EPOCH_SHIFT).wrapping_add(1);
        let next_packed: u64 = pack_phase_epoch(PHASE_HARD_DRAINING, next_epoch);
        match inner.lifecycle.phase_epoch.compare_exchange(
            observed,
            next_packed,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => {
                inner.lifecycle.deadline_ns.store(0, Ordering::Release);
                (DrainPhase::HardDraining, next_epoch)
            }
            Err(actual) => (
                phase_from_u8((actual & PACKED_PHASE_MASK) as u8),
                actual >> PACKED_EPOCH_SHIFT,
            ),
        }
    }

    /// Attempts an atomic `SoftDraining -> HardDraining` escalation, returning the resulting phase.
    ///
    /// # Returns
    ///
    /// - `DrainPhase` - Resulting phase after attempting atomic escalation.
    #[cfg(test)]
    pub(crate) fn try_escalate_soft_drain(&self) -> DrainPhase {
        let expected: u64 = pack_phase_epoch(PHASE_SOFT_DRAINING, self.epoch());
        self.try_escalate_soft_drain_packed(expected).0
    }

    /// Reads the active [`DrainPhase`] and monotonic epoch in a single atomic load, auto-escalating expired soft drains.
    ///
    /// # Returns
    ///
    /// - `PhaseAndEpoch` - Effective `(phase, epoch)` snapshot.
    #[inline(always)]
    pub(crate) fn effective_phase_and_epoch(&self) -> PhaseAndEpoch {
        let Self { inner } = self;
        let packed: u64 = inner.lifecycle.phase_epoch.load(Ordering::Acquire);
        let raw_phase: u8 = (packed & PACKED_PHASE_MASK) as u8;
        if raw_phase == PHASE_SERVING {
            return (DrainPhase::Serving, packed >> PACKED_EPOCH_SHIFT);
        }
        if raw_phase == PHASE_SOFT_DRAINING {
            let deadline: u64 = inner.lifecycle.deadline_ns.load(Ordering::Acquire);
            if deadline != 0 {
                let elapsed: u64 =
                    inner.origin.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
                if elapsed >= deadline {
                    return self.try_escalate_soft_drain_packed(packed);
                }
            }
        }
        (phase_from_u8(raw_phase), packed >> PACKED_EPOCH_SHIFT)
    }

    /// Returns the active [`DrainPhase`], auto-escalating an expired soft drain when configured.
    ///
    /// # Returns
    ///
    /// - `DrainPhase` - Active drain lifecycle phase.
    #[must_use]
    #[inline]
    pub fn phase(&self) -> DrainPhase {
        let (phase, _): PhaseAndEpoch = self.effective_phase_and_epoch();
        phase
    }

    /// Returns the current monotonic drain lifecycle transition epoch.
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic transition counter.
    #[must_use]
    #[inline]
    pub fn epoch(&self) -> u64 {
        let Self { inner } = self;
        inner.lifecycle.phase_epoch.load(Ordering::Acquire) >> PACKED_EPOCH_SHIFT
    }

    /// Returns `true` whenever the engine is in `SoftDraining`, `HardDraining`, or `Drained` phase.
    ///
    /// # Returns
    ///
    /// - `bool` - `false` during [`DrainPhase::Serving`], `true` otherwise.
    #[must_use]
    #[inline]
    pub fn is_draining(&self) -> bool {
        let Self { inner } = self;
        ((inner.lifecycle.phase_epoch.load(Ordering::Acquire) & PACKED_PHASE_MASK) as u8)
            != PHASE_SERVING
    }

    /// Transitions the engine into [`DrainPhase::SoftDraining`] using the configured default soft-drain window.
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub fn start_soft_drain(&self) -> u64 {
        let Self { inner } = self;
        self.start_soft_drain_ns(inner.default_soft_drain_ns)
    }

    /// Transitions the engine into [`DrainPhase::SoftDraining`] with an explicit auto-escalation deadline in milliseconds (`0` disables auto-escalation).
    ///
    /// # Arguments
    ///
    /// - `u64` - Soft-drain duration in milliseconds before automatic escalation to hard drain.
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub fn start_soft_drain_for(&self, duration_ms: u64) -> u64 {
        self.start_soft_drain_ns(duration_ms.saturating_mul(NANOS_PER_MS))
    }

    /// Internal helper installing a soft-drain phase with a nanosecond deadline.
    ///
    /// # Arguments
    ///
    /// - `u64` - Soft-drain window in nanoseconds (`0` disables auto-escalation).
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub(crate) fn start_soft_drain_ns(&self, duration_ns: u64) -> u64 {
        let Self { inner } = self;
        let deadline: u64 = if duration_ns == 0 {
            0
        } else {
            let now_ns: u64 = inner.origin.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
            now_ns.saturating_add(duration_ns).max(1)
        };
        inner
            .lifecycle
            .deadline_ns
            .store(deadline, Ordering::Release);
        let mut next_epoch: u64 = 0;
        let _: Result<u64, u64> = inner.lifecycle.phase_epoch.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |cur: u64| {
                next_epoch = (cur >> PACKED_EPOCH_SHIFT).wrapping_add(1);
                Some(pack_phase_epoch(PHASE_SOFT_DRAINING, next_epoch))
            },
        );
        next_epoch
    }

    /// Immediately transitions the engine into [`DrainPhase::HardDraining`] (`503` rejection of non-exempt traffic).
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub fn start_hard_drain(&self) -> u64 {
        self.set_phase_direct(DrainPhase::HardDraining)
    }

    /// Transitions the engine into the terminal [`DrainPhase::Drained`] phase.
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub fn mark_drained(&self) -> u64 {
        self.set_phase_direct(DrainPhase::Drained)
    }

    /// Resumes normal [`DrainPhase::Serving`] admission and clears any pending soft-drain escalation deadline.
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub fn resume_serving(&self) -> u64 {
        self.set_phase_direct(DrainPhase::Serving)
    }

    /// Atomically installs a non-timed lifecycle phase and increments the monotonic epoch.
    ///
    /// # Arguments
    ///
    /// - `DrainPhase` - Target lifecycle phase.
    ///
    /// # Returns
    ///
    /// - `u64` - New monotonic lifecycle epoch.
    pub(crate) fn set_phase_direct(&self, phase: DrainPhase) -> u64 {
        let Self { inner } = self;
        inner.lifecycle.deadline_ns.store(0, Ordering::Release);
        let phase_u8: u8 = phase_to_u8(phase);
        let mut next_epoch: u64 = 0;
        let _: Result<u64, u64> = inner.lifecycle.phase_epoch.try_update(
            Ordering::AcqRel,
            Ordering::Acquire,
            |cur: u64| {
                next_epoch = (cur >> PACKED_EPOCH_SHIFT).wrapping_add(1);
                Some(pack_phase_epoch(phase_u8, next_epoch))
            },
        );
        next_epoch
    }

    /// Computes the current total number of active in-flight requests across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `u64` - Active in-flight request count.
    #[must_use]
    pub fn in_flight_count(&self) -> u64 {
        let Self { inner } = self;
        let mut entered: u64 = 0;
        let mut exited: u64 = 0;
        for stripe in inner.telemetry.iter() {
            entered = entered.saturating_add(stripe.in_flight_entered.load(Ordering::Relaxed));
            exited = exited.saturating_add(stripe.in_flight_exited.load(Ordering::Relaxed));
        }
        entered.saturating_sub(exited)
    }

    /// Aggregates a point-in-time [`GracefulDrainMetricsSnapshot`] across all 32 telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `GracefulDrainMetricsSnapshot` - Aggregated telemetry and lifecycle snapshot.
    #[must_use]
    pub fn metrics(&self) -> GracefulDrainMetricsSnapshot {
        let Self { inner } = self;
        let (current_phase, current_epoch): PhaseAndEpoch = self.effective_phase_and_epoch();
        let mut requests_serving: u64 = 0;
        let mut requests_soft_draining: u64 = 0;
        let mut requests_rejected: u64 = 0;
        let mut requests_monitored: u64 = 0;
        let mut requests_exempt: u64 = 0;
        let mut requests_bypass_token: u64 = 0;
        let mut connection_close_emitted: u64 = 0;
        let mut entered: u64 = 0;
        let mut exited: u64 = 0;
        for stripe in inner.telemetry.iter() {
            requests_serving =
                requests_serving.saturating_add(stripe.requests_serving.load(Ordering::Relaxed));
            requests_soft_draining = requests_soft_draining
                .saturating_add(stripe.requests_soft_draining.load(Ordering::Relaxed));
            requests_rejected =
                requests_rejected.saturating_add(stripe.requests_rejected.load(Ordering::Relaxed));
            requests_monitored = requests_monitored
                .saturating_add(stripe.requests_monitored.load(Ordering::Relaxed));
            requests_exempt =
                requests_exempt.saturating_add(stripe.requests_exempt.load(Ordering::Relaxed));
            requests_bypass_token = requests_bypass_token
                .saturating_add(stripe.requests_bypass_token.load(Ordering::Relaxed));
            connection_close_emitted = connection_close_emitted
                .saturating_add(stripe.connection_close_emitted.load(Ordering::Relaxed));
            entered = entered.saturating_add(stripe.in_flight_entered.load(Ordering::Relaxed));
            exited = exited.saturating_add(stripe.in_flight_exited.load(Ordering::Relaxed));
        }
        GracefulDrainMetricsSnapshot {
            requests_serving,
            requests_soft_draining,
            requests_rejected,
            requests_monitored,
            requests_exempt,
            requests_bypass_token,
            connection_close_emitted,
            current_in_flight: entered.saturating_sub(exited),
            current_phase,
            current_epoch,
        }
    }

    /// Evaluates whether a request path matches any configured exact exempt path or segment-bounded prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming raw request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the path is exempt from drain rejection.
    #[inline]
    pub(crate) fn is_path_exempt(&self, raw_path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exemptions {
            return false;
        }
        let path: &str = normalize_request_path(raw_path);
        if !exempt_mask_may_match(path, &inner.exempt_first_mask, inner.has_root_exempt) {
            return false;
        }
        if !inner.exempt_small.is_empty() {
            for exact in inner.exempt_small.iter() {
                if exact.as_ref() == path {
                    return true;
                }
            }
        } else if let Some(ref set) = inner.exempt_set
            && set.contains(path)
        {
            return true;
        }
        for prefix in inner.exempt_prefixes.iter() {
            if path_matches_prefix(path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Evaluates whether the request carries a valid constant-time bypass header token.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming request headers map.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a bypass token is configured and matches in constant time.
    #[inline]
    pub(crate) fn has_valid_bypass_token(&self, headers: &RequestHeaders) -> bool {
        let Self { inner } = self;
        let Some((ref header_name, ref expected_token)) = inner.bypass_header_token else {
            return false;
        };
        let Some(actual) = find_req_header_back(headers, header_name.as_ref()) else {
            return false;
        };
        constant_time_eq(actual.as_bytes(), expected_token.as_ref())
    }

    /// Outlined cold path evaluating drain exemptions, bypass tokens, soft drain, and hard rejections.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&GracefulDrainTelemetryStripe` - Calling thread telemetry stripe.
    /// - `DrainPhase` - Active non-serving drain phase.
    /// - `u64` - Active monotonic epoch.
    ///
    /// # Returns
    ///
    /// - `GracefulDrainSummary` - Recorded per-request drain summary.
    #[cold]
    #[inline(never)]
    pub(crate) fn process_request_draining_cold(
        &self,
        ctx: &mut Context,
        stripe: &GracefulDrainTelemetryStripe,
        phase: DrainPhase,
        epoch: u64,
    ) -> GracefulDrainSummary {
        let Self { inner } = self;
        let method_exempt: bool = inner.exempt_methods_mask != 0
            && (inner.exempt_methods_mask & method_bit(ctx.get_request().get_method())) != 0;
        let path_exempt: bool =
            !method_exempt && self.is_path_exempt(ctx.get_request().get_path().as_str());
        if method_exempt || path_exempt {
            let _: u64 = stripe.requests_exempt.fetch_add(1, Ordering::Relaxed);
            let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
            let summary: GracefulDrainSummary = GracefulDrainSummary {
                phase,
                outcome: DrainOutcome::ExemptBypass,
                connection_close_applied: false,
                in_flight_tracked: true,
                epoch,
            };
            write_summary_reusing_slot(ctx, summary);
            return summary;
        }
        if self.has_valid_bypass_token(ctx.get_request().get_headers()) {
            let _: u64 = stripe.requests_bypass_token.fetch_add(1, Ordering::Relaxed);
            let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
            let summary: GracefulDrainSummary = GracefulDrainSummary {
                phase,
                outcome: DrainOutcome::BypassTokenAllowed,
                connection_close_applied: false,
                in_flight_tracked: true,
                epoch,
            };
            write_summary_reusing_slot(ctx, summary);
            return summary;
        }
        if phase == DrainPhase::SoftDraining {
            let _: u64 = stripe
                .requests_soft_draining
                .fetch_add(1, Ordering::Relaxed);
            let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
            let summary: GracefulDrainSummary = GracefulDrainSummary {
                phase,
                outcome: DrainOutcome::SoftDrainAllowed,
                connection_close_applied: false,
                in_flight_tracked: true,
                epoch,
            };
            write_summary_reusing_slot(ctx, summary);
            return summary;
        }
        if inner.monitor_only {
            let _: u64 = stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
            let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
            let summary: GracefulDrainSummary = GracefulDrainSummary {
                phase,
                outcome: DrainOutcome::MonitoredReject,
                connection_close_applied: false,
                in_flight_tracked: true,
                epoch,
            };
            write_summary_reusing_slot(ctx, summary);
            return summary;
        }
        let outcome: DrainOutcome = if phase == DrainPhase::HardDraining {
            DrainOutcome::HardDrainRejected
        } else {
            DrainOutcome::DrainedRejected
        };
        let _: u64 = stripe.requests_rejected.fetch_add(1, Ordering::Relaxed);
        let summary: GracefulDrainSummary = GracefulDrainSummary {
            phase,
            outcome,
            connection_close_applied: inner.soft_drain_add_connection_close
                && ctx.get_request().get_version().is_http1_1(),
            in_flight_tracked: false,
            epoch,
        };
        write_summary_reusing_slot(ctx, summary);
        summary
    }

    /// Synchronously evaluates one incoming request against the active drain lifecycle state.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `GracefulDrainSummary` - Recorded per-request drain summary.
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> GracefulDrainSummary {
        let Self { inner } = self;
        if !inner.enabled {
            return GracefulDrainSummary {
                phase: DrainPhase::Serving,
                outcome: DrainOutcome::Disabled,
                connection_close_applied: false,
                in_flight_tracked: false,
                epoch: 0,
            };
        }
        let stripe: &GracefulDrainTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let (phase, epoch): PhaseAndEpoch = self.effective_phase_and_epoch();
        if phase == DrainPhase::Serving {
            let _: u64 = stripe.requests_serving.fetch_add(1, Ordering::Relaxed);
            let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
            let summary: GracefulDrainSummary = GracefulDrainSummary {
                phase: DrainPhase::Serving,
                outcome: DrainOutcome::Serving,
                connection_close_applied: false,
                in_flight_tracked: true,
                epoch,
            };
            write_summary_reusing_slot(ctx, summary);
            return summary;
        }
        self.process_request_draining_cold(ctx, stripe, phase, epoch)
    }

    /// Synchronously finalizes in-flight accounting and stamps drain response headers (`Connection: close`, `X-Drain-State`, `X-Graceful-Drain`).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<GracefulDrainSummary>` - Updated summary when the request was tracked by this engine.
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> Option<GracefulDrainSummary> {
        let Self { inner } = self;
        if !inner.enabled {
            return None;
        }
        let (live_phase, _): PhaseAndEpoch = self.effective_phase_and_epoch();
        let can_apply_close: bool =
            inner.soft_drain_add_connection_close && ctx.get_request().get_version().is_http1_1();
        let live_draining: bool = live_phase.is_draining();
        let (summary, was_tracked): (GracefulDrainSummary, bool) =
            finalize_summary_in_place(ctx, can_apply_close, live_draining)?;
        let stripe: &GracefulDrainTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if was_tracked {
            let _: u64 = stripe.in_flight_exited.fetch_add(1, Ordering::Relaxed);
        }
        let applied_close: bool = can_apply_close && (summary.phase.is_draining() || live_draining);
        let mut pairs: [(&str, &str); 3] = [("", ""); 3];
        let mut count: usize = 0;
        if applied_close {
            let _: u64 = stripe
                .connection_close_emitted
                .fetch_add(1, Ordering::Relaxed);
            pairs[count] = (CONNECTION, VALUE_CONNECTION_CLOSE);
            count += 1;
        }
        if inner.emit_drain_state_header {
            let state_phase: DrainPhase = if live_draining {
                live_phase
            } else {
                summary.phase
            };
            pairs[count] = (HEADER_X_DRAIN_STATE, state_phase.as_str());
            count += 1;
        }
        if inner.emit_diagnostic_header {
            pairs[count] = (HEADER_X_GRACEFUL_DRAIN, summary.outcome.as_str());
            count += 1;
        }
        if count > 0 {
            write_drain_response_headers(ctx.get_mut_response().get_mut_headers(), &pairs[..count]);
        }
        Some(summary)
    }

    /// Sends a hard-drain or drained rejection response using prebuilt frozen HTTP/1.1 wire bytes (full or `HEAD`) or HTTP/2/HTTP/3 framed fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `DrainPhase` - Active rejection phase (`HardDraining` or `Drained`).
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        phase: DrainPhase,
    ) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_http1_1: bool = ctx.get_request().get_version().is_http1_1();
        if inner.soft_drain_add_connection_close && is_http1_1 {
            let stripe: &GracefulDrainTelemetryStripe =
                &inner.telemetry[current_telemetry_stripe()];
            let _: u64 = stripe
                .connection_close_emitted
                .fetch_add(1, Ordering::Relaxed);
        }
        if is_http1_1 {
            let wire: &[u8] = match (phase, is_head) {
                (DrainPhase::HardDraining, false) => &inner.wire_hard_reject,
                (DrainPhase::HardDraining, true) => &inner.wire_hard_reject_head,
                (_, false) => &inner.wire_drained_reject,
                (_, true) => &inner.wire_drained_reject_head,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let outcome: DrainOutcome = if phase == DrainPhase::HardDraining {
            DrainOutcome::HardDrainRejected
        } else {
            DrainOutcome::DrainedRejected
        };
        let resp: &mut Response = ctx.get_mut_response();
        let _: &mut Response = resp
            .set_status_code(inner.hard_drain_status)
            .set_header(RETRY_AFTER, inner.retry_after_str.as_ref())
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref());
        if inner.emit_drain_state_header {
            let _: &mut Response = resp.set_header(HEADER_X_DRAIN_STATE, phase.as_str());
        }
        if inner.emit_diagnostic_header {
            let _: &mut Response = resp.set_header(HEADER_X_GRACEFUL_DRAIN, outcome.as_str());
        }
        if is_head {
            let _: &mut Response = resp.set_body(Vec::new());
        } else {
            let _: &mut Response = resp.set_body(&inner.reject_body);
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Process-wide lifecycle control facade operating on the global [`GracefulDrainEngine`].
impl GracefulDrainController {
    /// Starts a soft drain on the global engine using its configured default window.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - New monotonic epoch when initialized, or `None`.
    pub fn start_soft_drain() -> Option<u64> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::start_soft_drain)
    }

    /// Starts a soft drain on the global engine with an explicit auto-escalation window in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Soft-drain duration in milliseconds (`0` disables auto-escalation).
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - New monotonic epoch when initialized, or `None`.
    pub fn start_soft_drain_for(duration_ms: u64) -> Option<u64> {
        GracefulDrainPlugin::get()
            .map(|engine: &GracefulDrainEngine| engine.start_soft_drain_for(duration_ms))
    }

    /// Transitions the global engine immediately into [`DrainPhase::HardDraining`].
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - New monotonic epoch when initialized, or `None`.
    pub fn start_hard_drain() -> Option<u64> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::start_hard_drain)
    }

    /// Marks the global engine as terminally [`DrainPhase::Drained`].
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - New monotonic epoch when initialized, or `None`.
    pub fn mark_drained() -> Option<u64> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::mark_drained)
    }

    /// Resumes normal [`DrainPhase::Serving`] admission on the global engine.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - New monotonic epoch when initialized, or `None`.
    pub fn resume_serving() -> Option<u64> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::resume_serving)
    }

    /// Returns the active [`DrainPhase`] of the global engine, or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<DrainPhase>` - Current drain phase or `None`.
    #[must_use]
    pub fn phase() -> Option<DrainPhase> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::phase)
    }

    /// Returns the monotonic lifecycle epoch of the global engine, or `None` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Current epoch or `None`.
    #[must_use]
    pub fn epoch() -> Option<u64> {
        GracefulDrainPlugin::get().map(GracefulDrainEngine::epoch)
    }

    /// Reports whether the global engine is actively draining (`false` when uninitialized or serving).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized and draining.
    #[must_use]
    pub fn is_draining() -> bool {
        GracefulDrainPlugin::get().is_some_and(GracefulDrainEngine::is_draining)
    }

    /// Returns the current active in-flight request count on the global engine (`0` when uninitialized).
    ///
    /// # Returns
    ///
    /// - `u64` - Active in-flight request count.
    #[must_use]
    pub fn in_flight_count() -> u64 {
        GracefulDrainPlugin::get().map_or(0, GracefulDrainEngine::in_flight_count)
    }
}

/// Process-wide initialization and [`Context`] inspection facade for [`GracefulDrainPlugin`].
impl GracefulDrainPlugin {
    /// Compiles `config` and installs the global [`GracefulDrainEngine`] inside `slot` once.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<GracefulDrainEngine>` - Target singleton slot.
    /// - `GracefulDrainConfig` - Configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<&GracefulDrainEngine, GracefulDrainError>` - Installed engine reference or error.
    pub(crate) fn init_in_slot(
        slot: &OnceLock<GracefulDrainEngine>,
        config: GracefulDrainConfig,
    ) -> Result<&GracefulDrainEngine, GracefulDrainError> {
        let engine: GracefulDrainEngine = GracefulDrainEngine::compile(config)?;
        if slot.get().is_some() {
            return Err(GracefulDrainError::AlreadyInitialized);
        }
        Ok(slot.get_or_init(|| engine))
    }

    /// Compiles `config` and installs the process-wide [`GracefulDrainEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `GracefulDrainConfig` - Declarative graceful drain configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static GracefulDrainEngine, GracefulDrainError>` - Installed engine reference or error.
    pub fn init(
        config: GracefulDrainConfig,
    ) -> Result<&'static GracefulDrainEngine, GracefulDrainError> {
        Self::init_in_slot(&GRACEFUL_DRAIN_ENGINE, config)
    }

    /// Compiles a curated [`GracefulDrainPreset`] and installs the process-wide [`GracefulDrainEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `GracefulDrainPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Result<&'static GracefulDrainEngine, GracefulDrainError>` - Installed engine reference or error.
    pub fn init_preset(
        preset: GracefulDrainPreset,
    ) -> Result<&'static GracefulDrainEngine, GracefulDrainError> {
        Self::init(GracefulDrainConfig::from_preset(preset))
    }

    /// Returns the initialized process-wide [`GracefulDrainEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<&'static GracefulDrainEngine>` - Global engine reference or `None`.
    #[must_use]
    #[inline]
    pub fn get() -> Option<&'static GracefulDrainEngine> {
        GRACEFUL_DRAIN_ENGINE.get()
    }

    /// Returns a telemetry snapshot from the process-wide [`GracefulDrainEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<GracefulDrainMetricsSnapshot>` - Aggregated metrics snapshot or `None`.
    #[must_use]
    pub fn metrics() -> Option<GracefulDrainMetricsSnapshot> {
        Self::get().map(GracefulDrainEngine::metrics)
    }

    /// Reads the per-request [`GracefulDrainSummary`] stored on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<GracefulDrainSummary>` - Recorded summary or `None`.
    #[must_use]
    #[inline]
    pub fn summary(ctx: &Context) -> Option<GracefulDrainSummary> {
        read_summary_fast(ctx)
    }
}

/// Implements [`ServerHook`] for [`GracefulDrainRequestHook`] at request priority `-150`.
impl ServerHook for GracefulDrainRequestHook {
    /// Constructs a per-request [`GracefulDrainRequestHook`] instance.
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

    /// Synchronously evaluates drain state with zero async future overhead for admitted requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/uninitialized/disabled; `None` when a `503` rejection must flush asynchronously.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GracefulDrainPlugin::get() else {
            return Some(Status::Continue);
        };
        let summary: GracefulDrainSummary = engine.process_request_sync(ctx);
        if summary.outcome == DrainOutcome::HardDrainRejected
            || summary.outcome == DrainOutcome::DrainedRejected
        {
            stage_pending_reject(ctx, summary.phase);
            return None;
        }
        Some(Status::Continue)
    }

    /// Flushes staged hard-drain or drained rejections asynchronously via frozen HTTP/1.1 wire bytes or H2/H3 response framing.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection bytes; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GracefulDrainPlugin::get() else {
            return Status::Continue;
        };
        if let Some(phase) = take_pending_reject(ctx) {
            engine.send_reject(stream, ctx, phase).await;
            return Status::Reject;
        }
        let summary: GracefulDrainSummary = engine.process_request_sync(ctx);
        if summary.outcome == DrainOutcome::HardDrainRejected
            || summary.outcome == DrainOutcome::DrainedRejected
        {
            engine.send_reject(stream, ctx, summary.phase).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`GracefulDrainResponseHook`] at response priority `-16`.
impl ServerHook for GracefulDrainResponseHook {
    /// Constructs a per-request [`GracefulDrainResponseHook`] instance.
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

    /// Synchronously completes in-flight request accounting and stamps drain response headers without async future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GracefulDrainPlugin::get() {
            let _: Option<GracefulDrainSummary> = engine.process_response_sync(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`GracefulDrainEngine::process_response_sync`].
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
        if let Some(engine) = GracefulDrainPlugin::get() {
            let _: Option<GracefulDrainSummary> = engine.process_response_sync(ctx);
        }
        Status::Continue
    }
}
