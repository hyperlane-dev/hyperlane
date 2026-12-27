use super::*;

/// Implements [`Display`] for [`SlowlorisGuardError`].
impl Display for SlowlorisGuardError {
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
            Self::InvalidPath(path) => write!(f, "invalid slowloris guard path: {path}"),
            Self::InvalidCidr(cidr) => write!(f, "invalid slowloris guard trusted cidr: {cidr}"),
            Self::InvalidHeaderValue(value) => {
                write!(f, "invalid slowloris guard header value: {value}")
            }
            Self::InvalidLimit(msg) => write!(f, "invalid slowloris guard limit: {msg}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`SlowlorisGuardError`].
impl Error for SlowlorisGuardError {}

/// Inherent helpers for [`SlowlorisViolation`].
impl SlowlorisViolation {
    /// Returns the canonical lowercase string label for this Slowloris violation.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen static violation label.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => LABEL_VIOLATION_NONE,
            Self::IpTemporarilyBanned => LABEL_VIOLATION_BANNED,
            Self::ConcurrentLimitExceeded => LABEL_VIOLATION_CONCURRENT,
            Self::HeaderCountExceeded => LABEL_VIOLATION_HEADER_COUNT,
            Self::HeaderBytesExceeded => LABEL_VIOLATION_HEADER_BYTES,
            Self::SlowPostIncompleteBody => LABEL_VIOLATION_SLOW_POST_INCOMPLETE,
            Self::BodyThroughputTooLow => LABEL_VIOLATION_LOW_THROUGHPUT,
        }
    }
}

/// Implements [`Display`] for [`SlowlorisViolation`].
impl Display for SlowlorisViolation {
    /// Writes the canonical lowercase string label for this Slowloris violation.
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

/// Inherent helpers for [`SlowlorisAction`].
impl SlowlorisAction {
    /// Returns the canonical lowercase string label for this Slowloris decision action.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Pre-frozen static action label.
    #[must_use]
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => LABEL_ACTION_ALLOWED,
            Self::Exempt => LABEL_ACTION_EXEMPT,
            Self::Monitored => LABEL_ACTION_MONITORED,
            Self::RejectedTimeout => LABEL_ACTION_REJECTED_408,
            Self::RejectedTooManyRequests => LABEL_ACTION_REJECTED_429,
            Self::Disabled => LABEL_ACTION_DISABLED,
        }
    }
}

/// Implements [`Display`] for [`SlowlorisAction`].
impl Display for SlowlorisAction {
    /// Writes the canonical lowercase string label for this Slowloris decision action.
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

/// Implements [`Default`] for [`SlowlorisShard`].
impl Default for SlowlorisShard {
    /// Creates an empty cache-line-aligned per-IP tracking shard.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized shard.
    fn default() -> Self {
        Self {
            slots: from_fn(|_: usize| SlowlorisIpSlot::default()),
        }
    }
}

/// Implements [`Default`] for [`SlowlorisGuardConfig`], returning [`SlowlorisGuardPreset::BalancedApi`].
impl Default for SlowlorisGuardConfig {
    /// Returns the balanced production API Slowloris guard configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(SlowlorisGuardPreset::BalancedApi)
    }
}

/// Fluent constructors and builders for [`SlowlorisGuardConfig`].
impl SlowlorisGuardConfig {
    /// Materializes a curated enterprise configuration for `preset`.
    ///
    /// # Arguments
    ///
    /// - `SlowlorisGuardPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`SlowlorisGuardConfig`].
    #[must_use]
    pub fn from_preset(preset: SlowlorisGuardPreset) -> Self {
        let probes: Vec<String> = DEFAULT_EXCLUDED_PROBES
            .iter()
            .map(|p: &&str| (*p).to_owned())
            .collect();
        match preset {
            SlowlorisGuardPreset::StrictPublicEdge => Self {
                enabled: true,
                monitor_only: false,
                max_concurrent_per_ip: STRICT_MAX_CONCURRENT_PER_IP,
                max_header_count: STRICT_MAX_HEADER_COUNT,
                max_total_header_bytes: STRICT_MAX_TOTAL_HEADER_BYTES,
                max_content_length_without_body: STRICT_MAX_CONTENT_LENGTH_WITHOUT_BODY,
                min_body_throughput_bps: STRICT_MIN_BODY_THROUGHPUT_BPS,
                strike_threshold: STRICT_STRIKE_THRESHOLD,
                ban_duration_secs: STRICT_BAN_DURATION_SECS,
                strike_window_secs: DEFAULT_STRIKE_WINDOW_SECS,
                emit_diagnostic_header: false,
                trusted_proxies: Vec::new(),
                excluded_paths: probes,
                excluded_prefixes: Vec::new(),
                reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
                timeout_reject_body: DEFAULT_TIMEOUT_REJECT_BODY.to_vec(),
                rate_reject_body: DEFAULT_RATE_REJECT_BODY.to_vec(),
            },
            SlowlorisGuardPreset::BalancedApi => Self {
                enabled: true,
                monitor_only: false,
                max_concurrent_per_ip: DEFAULT_MAX_CONCURRENT_PER_IP,
                max_header_count: DEFAULT_MAX_HEADER_COUNT,
                max_total_header_bytes: DEFAULT_MAX_TOTAL_HEADER_BYTES,
                max_content_length_without_body: DEFAULT_MAX_CONTENT_LENGTH_WITHOUT_BODY,
                min_body_throughput_bps: DEFAULT_MIN_BODY_THROUGHPUT_BPS,
                strike_threshold: DEFAULT_STRIKE_THRESHOLD,
                ban_duration_secs: DEFAULT_BAN_DURATION_SECS,
                strike_window_secs: DEFAULT_STRIKE_WINDOW_SECS,
                emit_diagnostic_header: false,
                trusted_proxies: Vec::new(),
                excluded_paths: probes,
                excluded_prefixes: Vec::new(),
                reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
                timeout_reject_body: DEFAULT_TIMEOUT_REJECT_BODY.to_vec(),
                rate_reject_body: DEFAULT_RATE_REJECT_BODY.to_vec(),
            },
            SlowlorisGuardPreset::UploadFriendly => Self {
                enabled: true,
                monitor_only: false,
                max_concurrent_per_ip: UPLOAD_MAX_CONCURRENT_PER_IP,
                max_header_count: UPLOAD_MAX_HEADER_COUNT,
                max_total_header_bytes: UPLOAD_MAX_TOTAL_HEADER_BYTES,
                max_content_length_without_body: UPLOAD_MAX_CONTENT_LENGTH_WITHOUT_BODY,
                min_body_throughput_bps: UPLOAD_MIN_BODY_THROUGHPUT_BPS,
                strike_threshold: UPLOAD_STRIKE_THRESHOLD,
                ban_duration_secs: UPLOAD_BAN_DURATION_SECS,
                strike_window_secs: DEFAULT_STRIKE_WINDOW_SECS,
                emit_diagnostic_header: false,
                trusted_proxies: Vec::new(),
                excluded_paths: probes,
                excluded_prefixes: Vec::new(),
                reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
                timeout_reject_body: DEFAULT_TIMEOUT_REJECT_BODY.to_vec(),
                rate_reject_body: DEFAULT_RATE_REJECT_BODY.to_vec(),
            },
            SlowlorisGuardPreset::AuditOnly => Self {
                enabled: true,
                monitor_only: true,
                max_concurrent_per_ip: DEFAULT_MAX_CONCURRENT_PER_IP,
                max_header_count: DEFAULT_MAX_HEADER_COUNT,
                max_total_header_bytes: DEFAULT_MAX_TOTAL_HEADER_BYTES,
                max_content_length_without_body: DEFAULT_MAX_CONTENT_LENGTH_WITHOUT_BODY,
                min_body_throughput_bps: DEFAULT_MIN_BODY_THROUGHPUT_BPS,
                strike_threshold: DEFAULT_STRIKE_THRESHOLD,
                ban_duration_secs: DEFAULT_BAN_DURATION_SECS,
                strike_window_secs: DEFAULT_STRIKE_WINDOW_SECS,
                emit_diagnostic_header: true,
                trusted_proxies: Vec::new(),
                excluded_paths: probes,
                excluded_prefixes: Vec::new(),
                reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
                timeout_reject_body: DEFAULT_TIMEOUT_REJECT_BODY.to_vec(),
                rate_reject_body: DEFAULT_RATE_REJECT_BODY.to_vec(),
            },
            SlowlorisGuardPreset::Disabled => Self {
                enabled: false,
                monitor_only: false,
                max_concurrent_per_ip: DEFAULT_MAX_CONCURRENT_PER_IP,
                max_header_count: DEFAULT_MAX_HEADER_COUNT,
                max_total_header_bytes: DEFAULT_MAX_TOTAL_HEADER_BYTES,
                max_content_length_without_body: DEFAULT_MAX_CONTENT_LENGTH_WITHOUT_BODY,
                min_body_throughput_bps: DEFAULT_MIN_BODY_THROUGHPUT_BPS,
                strike_threshold: DEFAULT_STRIKE_THRESHOLD,
                ban_duration_secs: DEFAULT_BAN_DURATION_SECS,
                strike_window_secs: DEFAULT_STRIKE_WINDOW_SECS,
                emit_diagnostic_header: false,
                trusted_proxies: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
                timeout_reject_body: DEFAULT_TIMEOUT_REJECT_BODY.to_vec(),
                rate_reject_body: DEFAULT_RATE_REJECT_BODY.to_vec(),
            },
        }
    }

    /// Enables or disables Slowloris guard middleware enforcement.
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
    /// - `bool` - When `true`, violations are audited without rejecting requests or installing bans.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Sets the maximum active concurrent in-flight requests allowed per client IP (`0` disables check).
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum concurrent requests per client IP.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_concurrent_per_ip(mut self, max_concurrent: u32) -> Self {
        self.set_max_concurrent_per_ip(max_concurrent);
        self
    }

    /// Sets the maximum permitted HTTP request header count (`0` disables check).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum header count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_header_count(mut self, max_headers: usize) -> Self {
        self.set_max_header_count(max_headers);
        self
    }

    /// Sets the maximum permitted cumulative HTTP request header bytes (`0` disables check).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum cumulative header byte budget.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_total_header_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_total_header_bytes(max_bytes);
        self
    }

    /// Sets the maximum declared `Content-Length` permitted when request body is empty or incomplete (`0` disables check).
    ///
    /// # Arguments
    ///
    /// - `u64` - Maximum declared `Content-Length` without matching body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_content_length_without_body(mut self, max_len: u64) -> Self {
        self.set_max_content_length_without_body(max_len);
        self
    }

    /// Sets the minimum body upload throughput in bytes per second (`0` disables check).
    ///
    /// # Arguments
    ///
    /// - `u64` - Minimum body upload throughput in bytes per second.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_min_body_throughput_bps(mut self, min_bps: u64) -> Self {
        self.set_min_body_throughput_bps(min_bps);
        self
    }

    /// Configures repeat-offender strike threshold and temporary ban duration in seconds (`0` threshold disables bans).
    ///
    /// # Arguments
    ///
    /// - `u32` - Number of violations before temporary cooldown ban.
    /// - `u64` - Temporary ban duration in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strike_policy(mut self, strike_threshold: u32, ban_duration_secs: u64) -> Self {
        self.set_strike_threshold(strike_threshold);
        self.set_ban_duration_secs(ban_duration_secs);
        self
    }

    /// Sets the sliding strike expiry window in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Strike decay window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strike_window_secs(mut self, window_secs: u64) -> Self {
        self.set_strike_window_secs(window_secs);
        self
    }

    /// Enables or disables the `X-Slowloris-Action` diagnostic response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Slowloris-Action` is emitted on responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Replaces the list of trusted proxy IPs or CIDR blocks permitted to supply forwarding headers.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of trusted IP or CIDR strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_proxies<I, S>(mut self, proxies: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_trusted_proxies(proxies.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single trusted proxy IP or CIDR block.
    ///
    /// # Arguments
    ///
    /// - `S` - Trusted IP or CIDR string (for example `"10.0.0.0/8"` or `"127.0.0.1"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_proxy<S>(mut self, proxy: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_trusted_proxies().push(proxy.into());
        self
    }

    /// Replaces the list of exact excluded request paths.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact excluded paths starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single exact excluded request path.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact excluded path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Replaces the list of segment-bounded excluded request path prefixes.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of excluded path prefixes starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_excluded_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Appends a single segment-bounded excluded request path prefix.
    ///
    /// # Arguments
    ///
    /// - `S` - Excluded path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Customizes rejection `Content-Type`, `408 Request Timeout` body, and `429 Too Many Requests` body.
    ///
    /// # Arguments
    ///
    /// - `C` - Rejection `Content-Type` header value.
    /// - `B1` - `408 Request Timeout` response body bytes.
    /// - `B2` - `429 Too Many Requests` response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_reject_responses<C, B1, B2>(
        mut self,
        content_type: C,
        timeout_body: B1,
        rate_body: B2,
    ) -> Self
    where
        C: Into<String>,
        B1: Into<Vec<u8>>,
        B2: Into<Vec<u8>>,
    {
        self.set_reject_content_type(content_type.into());
        self.set_timeout_reject_body(timeout_body.into());
        self.set_rate_reject_body(rate_body.into());
        self
    }

    /// Compiles and validates this configuration into a lock-free [`SlowlorisGuardEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<SlowlorisGuardEngine, SlowlorisGuardError>` - Compiled engine or validation error.
    pub fn compile(self) -> Result<SlowlorisGuardEngine, SlowlorisGuardError> {
        SlowlorisGuardEngine::compile(self)
    }
}

/// Core 64-shard lock-free Slowloris tracking engine, request/response evaluation, and telemetry for [`SlowlorisGuardEngine`].
impl SlowlorisGuardEngine {
    /// Compiles and validates `config` into a lock-free [`SlowlorisGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `SlowlorisGuardConfig` - Declarative Slowloris guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SlowlorisGuardError>` - Compiled engine or validation error.
    pub fn compile(config: SlowlorisGuardConfig) -> Result<Self, SlowlorisGuardError> {
        let content_type: &str = config.get_reject_content_type().as_str();
        if !is_valid_header_value(content_type) {
            return Err(SlowlorisGuardError::InvalidHeaderValue(
                content_type.to_owned(),
            ));
        }
        if config.get_strike_threshold() > 0 && config.get_ban_duration_secs() == 0 {
            return Err(SlowlorisGuardError::InvalidLimit(
                ERR_BAN_DURATION_ZERO.to_owned(),
            ));
        }
        if config.get_strike_threshold() > 0 && config.get_strike_window_secs() == 0 {
            return Err(SlowlorisGuardError::InvalidLimit(
                ERR_STRIKE_WINDOW_ZERO.to_owned(),
            ));
        }
        let (trusted_v4, trusted_v6): CompiledTrustedCidrs =
            parse_trusted_cidrs(config.get_trusted_proxies())?;
        let has_trusted_proxies: bool = !trusted_v4.is_empty() || !trusted_v6.is_empty();
        let mut exact_norm: Vec<Box<str>> = Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            let norm: Box<str> = normalize_and_validate_path(raw.as_str())?;
            if !exact_norm
                .iter()
                .map(Box::as_ref)
                .any(|existing: &str| existing == norm.as_ref())
            {
                exact_norm.push(norm);
            }
        }
        let mut prefix_norm: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_and_validate_path(raw.as_str())?;
            if !prefix_norm
                .iter()
                .map(Box::as_ref)
                .any(|existing: &str| existing == norm.as_ref())
            {
                prefix_norm.push(norm);
            }
        }
        let (excluded_exact_mask, has_root_excluded_exact): PathMaskAndRoot =
            build_path_mask(&exact_norm);
        let mut excluded_exact_len_mask: u64 = 0;
        for item in &exact_norm {
            if item.len() > 1 {
                excluded_exact_len_mask |= length_mask_bit(item.len());
            }
        }
        let (excluded_prefix_mask, has_root_excluded_prefix): PathMaskAndRoot =
            build_path_mask(&prefix_norm);
        let mut excluded_prefix_min_len: usize = usize::MAX;
        for item in &prefix_norm {
            if item.len() > 1 && item.len() < excluded_prefix_min_len {
                excluded_prefix_min_len = item.len();
            }
        }
        let has_exclusions: bool = !exact_norm.is_empty() || !prefix_norm.is_empty();
        let (excluded_small, excluded_set): CompiledExactExclusions =
            compile_exact_exclusions(exact_norm);
        let excluded_prefixes: Box<[Box<str>]> = prefix_norm.into_boxed_slice();
        let ban_secs: u64 = config.get_ban_duration_secs();
        let retry_after_val: u64 = if ban_secs > 0 { ban_secs } else { 1 };
        let retry_after_str: Box<str> = retry_after_val.to_string().into_boxed_str();
        let emit_diag: bool = config.get_emit_diagnostic_header();
        let diag_408: Option<&str> = if emit_diag {
            Some(LABEL_ACTION_REJECTED_408)
        } else {
            None
        };
        let diag_429: Option<&str> = if emit_diag {
            Some(LABEL_ACTION_REJECTED_429)
        } else {
            None
        };
        let (wire_408, wire_408_head): FrozenWirePair = build_frozen_reject_wire(
            HttpStatus::RequestTimeout.code(),
            content_type,
            config.get_timeout_reject_body().as_slice(),
            None,
            diag_408,
        );
        let (wire_429, wire_429_head): FrozenWirePair = build_frozen_reject_wire(
            HttpStatus::TooManyRequests.code(),
            content_type,
            config.get_rate_reject_body().as_slice(),
            Some(retry_after_str.as_ref()),
            diag_429,
        );
        let shards: Box<[SlowlorisShard; IP_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| SlowlorisShard::default()));
        let telemetry: Box<[SlowlorisTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| SlowlorisTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(SlowlorisGuardEngineInner {
                origin: Instant::now(),
                enabled: config.get_enabled(),
                monitor_only: config.get_monitor_only(),
                max_concurrent_per_ip: config.get_max_concurrent_per_ip(),
                max_header_count: config.get_max_header_count(),
                max_total_header_bytes: config.get_max_total_header_bytes(),
                max_content_length_without_body: config.get_max_content_length_without_body(),
                min_body_throughput_bps: config.get_min_body_throughput_bps(),
                strike_threshold: config.get_strike_threshold(),
                ban_duration_ms: ban_secs.saturating_mul(MS_PER_SEC),
                strike_window_ms: config.get_strike_window_secs().saturating_mul(MS_PER_SEC),
                retry_after_str,
                emit_diagnostic_header: emit_diag,
                has_trusted_proxies,
                trusted_v4,
                trusted_v6,
                has_exclusions,
                has_root_excluded_exact,
                has_root_excluded_prefix,
                excluded_exact_len_mask,
                excluded_exact_mask,
                excluded_prefix_mask,
                excluded_prefix_min_len,
                excluded_small,
                excluded_set,
                excluded_prefixes,
                reject_content_type: content_type.into(),
                timeout_reject_body: config.get_timeout_reject_body().as_slice().into(),
                rate_reject_body: config.get_rate_reject_body().as_slice().into(),
                wire_408,
                wire_408_head,
                wire_429,
                wire_429_head,
                shards,
                telemetry,
            }),
        })
    }

    /// Compiles a curated [`SlowlorisGuardPreset`] directly into a [`SlowlorisGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `SlowlorisGuardPreset` - Preset profile to compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SlowlorisGuardError>` - Compiled engine.
    pub fn from_preset(preset: SlowlorisGuardPreset) -> Result<Self, SlowlorisGuardError> {
        Self::compile(SlowlorisGuardConfig::from_preset(preset))
    }

    /// Returns current monotonic elapsed milliseconds since engine creation (always `>= 1`).
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic milliseconds since engine initialization.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn now_ms(&self) -> u64 {
        let Self { inner } = self;
        let elapsed: Duration = inner.origin.elapsed();
        elapsed
            .as_secs()
            .saturating_mul(MS_PER_SEC)
            .saturating_add(u64::from(elapsed.subsec_millis()))
            .saturating_add(1)
    }

    /// Resolves the canonical client IP from `peer_ip` and trusted forwarding headers (`XFF`, `Forwarded`, `X-Real-IP`).
    ///
    /// Forwarding headers are strictly ignored unless `peer_ip` matches a configured trusted proxy CIDR.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&RequestHeaders` - Incoming HTTP request headers.
    ///
    /// # Returns
    ///
    /// - `IpAddr` - Resolved canonical client IP address (falls back to `0.0.0.0` when `peer_ip` is absent).
    #[must_use]
    pub fn resolve_client_ip(&self, peer_ip: Option<IpAddr>, headers: &RequestHeaders) -> IpAddr {
        let Self { inner } = self;
        let Some(raw_peer) = peer_ip else {
            return FALLBACK_UNSPECIFIED_IP;
        };
        let canonical_peer: IpAddr = canonicalize_ip(raw_peer);
        if !inner.has_trusted_proxies
            || !ip_in_trusted_cidrs(canonical_peer, &inner.trusted_v4, &inner.trusted_v6)
        {
            return canonical_peer;
        }
        if let Some(xff_vals) = find_req_header_values(headers, HEADER_X_FORWARDED_FOR)
            && let Some(ip) = peel_xff_right_to_left(xff_vals, &inner.trusted_v4, &inner.trusted_v6)
        {
            return ip;
        }
        if let Some(fwd_vals) = find_req_header_values(headers, HEADER_FORWARDED)
            && let Some(ip) =
                peel_forwarded_right_to_left(fwd_vals, &inner.trusted_v4, &inner.trusted_v6)
        {
            return ip;
        }
        if let Some(real_vals) = find_req_header_values(headers, HEADER_X_REAL_IP)
            && let Some(last) = real_vals.back()
            && let Some(ip) = parse_forwarded_ip_bytes(last.as_bytes())
        {
            return ip;
        }
        canonical_peer
    }

    /// Reports whether `raw_path` matches any configured exact excluded path or segment-bounded excluded prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `raw_path` is excluded from Slowloris enforcement.
    #[inline]
    pub(crate) fn is_path_excluded(&self, raw_path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let path: &str = normalize_request_path(raw_path);
        let pb: &[u8] = path.as_bytes();
        let len: usize = pb.len();
        if len <= 1 {
            return inner.has_root_excluded_exact || inner.has_root_excluded_prefix;
        }
        let b1: u8 = pb[1];
        let word_idx: usize = (b1 >> 6) as usize;
        let bit: u64 = 1u64 << (b1 & 63);
        if (inner.excluded_exact_len_mask & length_mask_bit(len)) != 0
            && (inner.excluded_exact_mask[word_idx] & bit) != 0
        {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                for exact in inner.excluded_small.iter() {
                    if exact.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if inner.excluded_prefixes.is_empty() {
            return false;
        }
        if !inner.has_root_excluded_prefix
            && (len < inner.excluded_prefix_min_len
                || (inner.excluded_prefix_mask[word_idx] & bit) == 0)
        {
            return false;
        }
        for prefix in inner.excluded_prefixes.iter() {
            if path_matches_prefix(path, prefix.as_ref()) {
                return true;
            }
        }
        false
    }

    /// Locates or lock-free allocates/evicts a tracking slot for `ip_key` inside its shard.
    ///
    /// # Arguments
    ///
    /// - `usize` - Shard index in `0..IP_SHARD_COUNT`.
    /// - `u64` - Non-zero 64-bit client IP fingerprint.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Slot index in `0..SHARD_SLOT_COUNT`, or `None` if every slot is actively in-flight.
    pub(crate) fn find_or_claim_slot(
        &self,
        shard_idx: usize,
        ip_key: u64,
        now_ms: u64,
    ) -> Option<usize> {
        let Self { inner } = self;
        let shard: &SlowlorisShard = &inner.shards[shard_idx];
        let start: usize = ((ip_key >> 7) as usize) & SHARD_SLOT_MASK;
        if shard.slots[start].key.load(Ordering::Relaxed) == ip_key {
            return Some(start);
        }
        let mut empty_idx: Option<usize> = None;
        let mut evict_idx: Option<usize> = None;
        let mut evict_ts: u64 = u64::MAX;
        let mut step: usize = 0;
        while step < SHARD_SLOT_COUNT {
            let idx: usize = (start + step) & SHARD_SLOT_MASK;
            let slot: &SlowlorisIpSlot = &shard.slots[idx];
            let k: u64 = slot.key.load(Ordering::Acquire);
            if k == ip_key {
                return Some(idx);
            }
            if k == 0 {
                if empty_idx.is_none() {
                    empty_idx = Some(idx);
                }
            } else if empty_idx.is_none() {
                let active: u32 = slot.in_flight.load(Ordering::Acquire);
                let ban_until: u64 = slot.ban_until_ms.load(Ordering::Acquire);
                if active == 0 && ban_until <= now_ms {
                    let seen: u64 = slot.last_seen_ms.load(Ordering::Relaxed);
                    if seen < evict_ts {
                        evict_ts = seen;
                        evict_idx = Some(idx);
                    }
                }
            }
            step += 1;
        }
        let candidate: usize = empty_idx.or(evict_idx)?;
        let slot: &SlowlorisIpSlot = &shard.slots[candidate];
        let prev_key: u64 = slot.key.load(Ordering::Acquire);
        self.claim_slot_cas(slot, candidate, prev_key, ip_key, now_ms)
    }

    /// Atomically claims `slot` from `expected_key` to `ip_key` and resets its counters on success.
    ///
    /// # Arguments
    ///
    /// - `&SlowlorisIpSlot` - Candidate slot to claim.
    /// - `usize` - Candidate slot index inside its shard.
    /// - `u64` - Previously observed slot key (`0` or idle evicted key).
    /// - `u64` - Target non-zero client IP fingerprint.
    /// - `u64` - Current monotonic millisecond timestamp.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - `Some(candidate)` when the CAS succeeded and counters were initialized.
    pub(crate) fn claim_slot_cas(
        &self,
        slot: &SlowlorisIpSlot,
        candidate: usize,
        expected_key: u64,
        ip_key: u64,
        now_ms: u64,
    ) -> Option<usize> {
        if slot
            .key
            .compare_exchange(expected_key, ip_key, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            slot.in_flight.store(0, Ordering::Release);
            slot.strikes.store(0, Ordering::Release);
            slot.ban_until_ms.store(0, Ordering::Release);
            slot.last_seen_ms.store(now_ms, Ordering::Release);
            return Some(candidate);
        }
        None
    }

    /// Records a violation strike against `slot`, installing a temporary cooldown ban upon reaching `strike_threshold`.
    ///
    /// # Arguments
    ///
    /// - `&SlowlorisIpSlot` - Target per-IP atomic slot.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    /// - `bool` - Whether a cooldown ban may be installed (disabled under `monitor_only`).
    ///
    /// # Returns
    ///
    /// - `(u32, bool)` - `(updated_strikes, ban_newly_triggered)`.
    pub(crate) fn record_slot_strike(
        &self,
        slot: &SlowlorisIpSlot,
        now_ms: u64,
        install_ban: bool,
    ) -> (u32, bool) {
        let Self { inner } = self;
        let prev_seen: u64 = slot.last_seen_ms.swap(now_ms, Ordering::AcqRel);
        if inner.strike_window_ms > 0 && now_ms.saturating_sub(prev_seen) > inner.strike_window_ms {
            slot.strikes.store(0, Ordering::Release);
        }
        let strikes: u32 = slot
            .strikes
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        if install_ban && inner.strike_threshold > 0 && strikes >= inner.strike_threshold {
            let prev_ban: u64 = slot.ban_until_ms.load(Ordering::Acquire);
            let new_until: u64 = now_ms.saturating_add(inner.ban_duration_ms);
            slot.ban_until_ms.store(new_until, Ordering::Release);
            return (strikes, prev_ban <= now_ms);
        }
        (strikes, false)
    }

    /// Checks ban state and attempts to acquire a per-IP concurrency permit in `slot`.
    ///
    /// # Arguments
    ///
    /// - `&SlowlorisIpSlot` - Target per-IP atomic slot.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    /// - `bool` - Whether enforcement may reject/ban (`!monitor_only`).
    ///
    /// # Returns
    ///
    /// - `SlotAcquireResult` - `(acquired, violation, active_count, strikes, ban_triggered)`.
    pub(crate) fn try_acquire_slot(
        &self,
        slot: &SlowlorisIpSlot,
        now_ms: u64,
        enforce_ban: bool,
    ) -> SlotAcquireResult {
        let Self { inner } = self;
        let ban_until: u64 = slot.ban_until_ms.load(Ordering::Relaxed);
        if ban_until > now_ms {
            let active: u32 = slot.in_flight.load(Ordering::Relaxed);
            let strikes: u32 = slot.strikes.load(Ordering::Relaxed);
            return (
                false,
                SlowlorisViolation::IpTemporarilyBanned,
                active,
                strikes,
                false,
            );
        }
        if inner.max_concurrent_per_ip == 0 {
            if slot.last_seen_ms.load(Ordering::Relaxed) != now_ms {
                slot.last_seen_ms.store(now_ms, Ordering::Relaxed);
            }
            let active: u32 = slot
                .in_flight
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            let strikes: u32 = slot.strikes.load(Ordering::Relaxed);
            return (true, SlowlorisViolation::None, active, strikes, false);
        }
        let prev: u32 = slot.in_flight.fetch_add(1, Ordering::Relaxed);
        if prev >= inner.max_concurrent_per_ip {
            let _: u32 = slot.in_flight.fetch_sub(1, Ordering::Release);
            let (strikes, banned): (u32, bool) = self.record_slot_strike(slot, now_ms, enforce_ban);
            return (
                false,
                SlowlorisViolation::ConcurrentLimitExceeded,
                prev,
                strikes,
                banned,
            );
        }
        if slot.last_seen_ms.load(Ordering::Relaxed) != now_ms {
            slot.last_seen_ms.store(now_ms, Ordering::Relaxed);
        }
        let strikes: u32 = slot.strikes.load(Ordering::Relaxed);
        (true, SlowlorisViolation::None, prev + 1, strikes, false)
    }

    /// Releases a previously acquired per-IP concurrency permit if the slot still belongs to `ip_key`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Shard index in `0..IP_SHARD_COUNT`.
    /// - `usize` - Slot index in `0..SHARD_SLOT_COUNT`.
    /// - `u64` - Expected non-zero client IP fingerprint.
    pub(crate) fn release_slot(&self, shard_idx: usize, slot_idx: usize, ip_key: u64) {
        let Self { inner } = self;
        let slot: &SlowlorisIpSlot = &inner.shards[shard_idx].slots[slot_idx];
        if slot.key.load(Ordering::Relaxed) != ip_key {
            return;
        }
        let prev: u32 = slot.in_flight.fetch_sub(1, Ordering::Release);
        if prev == 0 {
            let _: u32 = slot.in_flight.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Evaluates header budgets, incomplete Slow-POST anomalies, and optional body upload throughput from pre-scanned header counts.
    ///
    /// # Arguments
    ///
    /// - `usize` - Header field count.
    /// - `usize` - Cumulative header byte size.
    /// - `Option<u64>` - Parsed `Content-Length` if present.
    /// - `u64` - Actual request body length in bytes.
    /// - `u64` - Elapsed upload duration in milliseconds (`0` at normal ingress).
    ///
    /// # Returns
    ///
    /// - `(SlowlorisViolation, u64)` - `(detected_violation, declared_content_length)`.
    #[inline]
    pub(crate) fn classify_payload_violation(
        &self,
        header_count: usize,
        total_header_bytes: usize,
        content_length_opt: Option<u64>,
        body_len: u64,
        elapsed_upload_ms: u64,
    ) -> (SlowlorisViolation, u64) {
        let Self { inner } = self;
        let declared_cl: u64 = content_length_opt.unwrap_or(0);
        if inner.max_header_count > 0 && header_count > inner.max_header_count {
            return (SlowlorisViolation::HeaderCountExceeded, declared_cl);
        }
        if inner.max_total_header_bytes > 0 && total_header_bytes > inner.max_total_header_bytes {
            return (SlowlorisViolation::HeaderBytesExceeded, declared_cl);
        }
        if declared_cl > 0 {
            if inner.max_content_length_without_body > 0
                && declared_cl > inner.max_content_length_without_body
                && body_len < declared_cl
            {
                return (SlowlorisViolation::SlowPostIncompleteBody, declared_cl);
            }
            if inner.min_body_throughput_bps > 0 {
                let observed_bytes: u64 = if body_len > 0 { body_len } else { declared_cl };
                if let Some(effective_bps) = observed_bytes
                    .saturating_mul(MS_PER_SEC)
                    .checked_div(elapsed_upload_ms)
                    && effective_bps < inner.min_body_throughput_bps
                {
                    return (SlowlorisViolation::BodyThroughputTooLow, declared_cl);
                }
            }
        }
        (SlowlorisViolation::None, declared_cl)
    }

    /// Evaluates an incoming request synchronously with an explicit elapsed upload duration in milliseconds.
    ///
    /// Returns `Some(Status::Continue)` when admitted/exempt/monitored, or `None` when a frozen `408` or `429`
    /// wire response was staged for asynchronous flushing in [`Self::send_staged_reject`].
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Elapsed upload window in milliseconds (`0` at normal synchronous ingress).
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on admission, or `None` when rejection is staged.
    pub fn evaluate_request_with_elapsed(
        &self,
        peer_ip: Option<IpAddr>,
        ctx: &mut Context,
        elapsed_upload_ms: u64,
    ) -> Option<Status> {
        let Self { inner } = self;
        if !inner.enabled {
            write_summary_reusing_slot(
                ctx,
                SlowlorisGuardSummary {
                    action: SlowlorisAction::Disabled,
                    violation: SlowlorisViolation::None,
                    active_for_ip: 0,
                    strikes_for_ip: 0,
                    in_flight_tracked: false,
                },
            );
            return Some(Status::Continue);
        }
        let stripe: &SlowlorisTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if self.is_path_excluded(ctx.get_request().get_path().as_str()) {
            let _: u64 = stripe.requests_exempt.fetch_add(1, Ordering::Relaxed);
            write_summary_and_slot_reusing(
                ctx,
                SlowlorisGuardSummary {
                    action: SlowlorisAction::Exempt,
                    violation: SlowlorisViolation::None,
                    active_for_ip: 0,
                    strikes_for_ip: 0,
                    in_flight_tracked: false,
                },
                SlowlorisGuardSlot {
                    reject_kind: StagedRejectKind::None,
                    permit_held: false,
                    shard_idx: 0,
                    slot_idx: 0,
                    ip_key: 0,
                    started_ms: 0,
                    declared_content_length: 0,
                    action: SlowlorisAction::Exempt,
                },
            );
            return Some(Status::Continue);
        }
        let now_ms: u64 = self.now_ms();
        let canonical_peer: Option<IpAddr> = peer_ip.map(canonicalize_ip);
        let peer_is_trusted: bool = inner.has_trusted_proxies
            && canonical_peer.is_some_and(|ip: IpAddr| {
                ip_in_trusted_cidrs(ip, &inner.trusted_v4, &inner.trusted_v6)
            });
        let (client_ip, payload_violation, declared_cl): (IpAddr, SlowlorisViolation, u64) = {
            let req: &Request = ctx.get_request();
            let (hdr_count, hdr_bytes, cl_opt, xff_opt, fwd_opt, real_opt): CombinedHeaderScan<'_> =
                inspect_headers_and_proxy_single_pass(req.get_headers(), peer_is_trusted);
            let resolved_ip: IpAddr = match canonical_peer {
                None => FALLBACK_UNSPECIFIED_IP,
                Some(cpeer) if !peer_is_trusted => cpeer,
                Some(cpeer) => {
                    if let Some(xff_vals) = xff_opt
                        && let Some(ip) =
                            peel_xff_right_to_left(xff_vals, &inner.trusted_v4, &inner.trusted_v6)
                    {
                        ip
                    } else if let Some(fwd_vals) = fwd_opt
                        && let Some(ip) = peel_forwarded_right_to_left(
                            fwd_vals,
                            &inner.trusted_v4,
                            &inner.trusted_v6,
                        )
                    {
                        ip
                    } else if let Some(real_vals) = real_opt
                        && let Some(last) = real_vals.back()
                        && let Some(ip) = parse_forwarded_ip_bytes(last.as_bytes())
                    {
                        ip
                    } else {
                        cpeer
                    }
                }
            };
            let (viol, dcl): (SlowlorisViolation, u64) = self.classify_payload_violation(
                hdr_count,
                hdr_bytes,
                cl_opt,
                req.get_body().len() as u64,
                elapsed_upload_ms,
            );
            (resolved_ip, viol, dcl)
        };
        let ip_key: u64 = hash_ip_key(client_ip);
        let shard_idx: usize = ((ip_key >> 1) as usize) & IP_SHARD_MASK;
        let slot_opt: Option<usize> = self.find_or_claim_slot(shard_idx, ip_key, now_ms);
        if payload_violation != SlowlorisViolation::None {
            if payload_violation == SlowlorisViolation::HeaderCountExceeded
                || payload_violation == SlowlorisViolation::HeaderBytesExceeded
            {
                let _: u64 = stripe.header_violations.fetch_add(1, Ordering::Relaxed);
            } else {
                let _: u64 = stripe.slow_post_violations.fetch_add(1, Ordering::Relaxed);
            }
            let (strikes, ban_triggered, active): (u32, bool, u32) =
                if let Some(slot_idx) = slot_opt {
                    let slot: &SlowlorisIpSlot = &inner.shards[shard_idx].slots[slot_idx];
                    let (st, banned): (u32, bool) =
                        self.record_slot_strike(slot, now_ms, !inner.monitor_only);
                    (st, banned, slot.in_flight.load(Ordering::Relaxed))
                } else {
                    (1, false, 0)
                };
            if ban_triggered {
                let _: u64 = stripe.bans_triggered.fetch_add(1, Ordering::Relaxed);
            }
            if inner.monitor_only {
                let _: u64 = stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                write_summary_and_slot_reusing(
                    ctx,
                    SlowlorisGuardSummary {
                        action: SlowlorisAction::Monitored,
                        violation: payload_violation,
                        active_for_ip: active,
                        strikes_for_ip: strikes,
                        in_flight_tracked: false,
                    },
                    SlowlorisGuardSlot {
                        reject_kind: StagedRejectKind::None,
                        permit_held: false,
                        shard_idx,
                        slot_idx: 0,
                        ip_key,
                        started_ms: now_ms,
                        declared_content_length: declared_cl,
                        action: SlowlorisAction::Monitored,
                    },
                );
                return Some(Status::Continue);
            }
            let _: u64 = stripe.rejected_timeout_408.fetch_add(1, Ordering::Relaxed);
            write_summary_and_slot_reusing(
                ctx,
                SlowlorisGuardSummary {
                    action: SlowlorisAction::RejectedTimeout,
                    violation: payload_violation,
                    active_for_ip: active,
                    strikes_for_ip: strikes,
                    in_flight_tracked: false,
                },
                SlowlorisGuardSlot {
                    reject_kind: StagedRejectKind::Timeout408,
                    permit_held: false,
                    shard_idx,
                    slot_idx: 0,
                    ip_key,
                    started_ms: now_ms,
                    declared_content_length: declared_cl,
                    action: SlowlorisAction::RejectedTimeout,
                },
            );
            return None;
        }
        let Some(slot_idx) = slot_opt else {
            let _: u64 = stripe.requests_allowed.fetch_add(1, Ordering::Relaxed);
            write_summary_reusing_slot(
                ctx,
                SlowlorisGuardSummary {
                    action: SlowlorisAction::Allowed,
                    violation: SlowlorisViolation::None,
                    active_for_ip: 0,
                    strikes_for_ip: 0,
                    in_flight_tracked: false,
                },
            );
            return Some(Status::Continue);
        };
        let slot: &SlowlorisIpSlot = &inner.shards[shard_idx].slots[slot_idx];
        let (acquired, violation, active, strikes, ban_triggered): SlotAcquireResult =
            self.try_acquire_slot(slot, now_ms, !inner.monitor_only);
        if ban_triggered {
            let _: u64 = stripe.bans_triggered.fetch_add(1, Ordering::Relaxed);
        }
        if !acquired {
            if inner.monitor_only {
                let _: u64 = stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                write_summary_and_slot_reusing(
                    ctx,
                    SlowlorisGuardSummary {
                        action: SlowlorisAction::Monitored,
                        violation,
                        active_for_ip: active,
                        strikes_for_ip: strikes,
                        in_flight_tracked: false,
                    },
                    SlowlorisGuardSlot {
                        reject_kind: StagedRejectKind::None,
                        permit_held: false,
                        shard_idx,
                        slot_idx,
                        ip_key,
                        started_ms: now_ms,
                        declared_content_length: declared_cl,
                        action: SlowlorisAction::Monitored,
                    },
                );
                return Some(Status::Continue);
            }
            let _: u64 = stripe.rejected_rate_429.fetch_add(1, Ordering::Relaxed);
            write_summary_and_slot_reusing(
                ctx,
                SlowlorisGuardSummary {
                    action: SlowlorisAction::RejectedTooManyRequests,
                    violation,
                    active_for_ip: active,
                    strikes_for_ip: strikes,
                    in_flight_tracked: false,
                },
                SlowlorisGuardSlot {
                    reject_kind: StagedRejectKind::TooManyRequests429,
                    permit_held: false,
                    shard_idx,
                    slot_idx,
                    ip_key,
                    started_ms: now_ms,
                    declared_content_length: declared_cl,
                    action: SlowlorisAction::RejectedTooManyRequests,
                },
            );
            return None;
        }
        let _: u64 = stripe.requests_allowed.fetch_add(1, Ordering::Relaxed);
        let _: u64 = stripe.in_flight_entered.fetch_add(1, Ordering::Relaxed);
        write_summary_and_slot_reusing(
            ctx,
            SlowlorisGuardSummary {
                action: SlowlorisAction::Allowed,
                violation: SlowlorisViolation::None,
                active_for_ip: active,
                strikes_for_ip: strikes,
                in_flight_tracked: true,
            },
            SlowlorisGuardSlot {
                reject_kind: StagedRejectKind::None,
                permit_held: true,
                shard_idx,
                slot_idx,
                ip_key,
                started_ms: now_ms,
                declared_content_length: declared_cl,
                action: SlowlorisAction::Allowed,
            },
        );
        Some(Status::Continue)
    }

    /// Evaluates an incoming request synchronously at middleware ingress (`elapsed_upload_ms = 0`).
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted, or `None` when rejection is staged.
    #[inline]
    pub fn evaluate_request_sync(
        &self,
        peer_ip: Option<IpAddr>,
        ctx: &mut Context,
    ) -> Option<Status> {
        self.evaluate_request_with_elapsed(peer_ip, ctx, 0)
    }

    /// Finalizes request tracking on response completion, releasing the per-IP permit and stamping diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    #[inline]
    pub fn apply_response_sync(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled {
            return;
        }
        let Some(slot_snap) = take_response_guard_slot(ctx) else {
            return;
        };
        if slot_snap.permit_held {
            self.release_slot(slot_snap.shard_idx, slot_snap.slot_idx, slot_snap.ip_key);
            let stripe: &SlowlorisTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
            let _: u64 = stripe.in_flight_exited.fetch_add(1, Ordering::Relaxed);
            if inner.min_body_throughput_bps > 0 && slot_snap.declared_content_length > 0 {
                let elapsed_ms: u64 = self.now_ms().saturating_sub(slot_snap.started_ms);
                if let Some(bps) = slot_snap
                    .declared_content_length
                    .saturating_mul(MS_PER_SEC)
                    .checked_div(elapsed_ms)
                    && bps < inner.min_body_throughput_bps
                {
                    let _: u64 = stripe.slow_post_violations.fetch_add(1, Ordering::Relaxed);
                    let shard_slot: &SlowlorisIpSlot =
                        &inner.shards[slot_snap.shard_idx].slots[slot_snap.slot_idx];
                    if shard_slot.key.load(Ordering::Acquire) == slot_snap.ip_key {
                        let (_, banned): (u32, bool) =
                            self.record_slot_strike(shard_slot, self.now_ms(), !inner.monitor_only);
                        if banned {
                            let _: u64 = stripe.bans_triggered.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
        if inner.emit_diagnostic_header {
            set_resp_header_in_place(
                ctx.get_mut_response().get_mut_headers(),
                HEADER_X_SLOWLORIS_ACTION,
                slot_snap.action.as_str(),
            );
        }
    }

    /// Flushes a staged `408 Request Timeout` or `429 Too Many Requests` rejection over `stream` with `Connection: close`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active Hyperlane context.
    /// - `StagedRejectKind` - Rejection wire kind to send.
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: StagedRejectKind,
    ) {
        let Self { inner } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let is_head: bool = ctx.get_request().get_method().is_head();
            let wire: &[u8] = match (kind, is_head) {
                (StagedRejectKind::TooManyRequests429, true) => &inner.wire_429_head,
                (StagedRejectKind::TooManyRequests429, false) => &inner.wire_429,
                (_, true) => &inner.wire_408_head,
                (_, false) => &inner.wire_408,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        if kind == StagedRejectKind::TooManyRequests429 {
            let _: &mut Response = resp
                .set_status_code(HttpStatus::TooManyRequests.code())
                .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
                .set_header(CONNECTION, VALUE_CONNECTION_CLOSE)
                .set_header(RETRY_AFTER, inner.retry_after_str.as_ref())
                .set_body(inner.rate_reject_body.as_ref());
            if inner.emit_diagnostic_header {
                let _: &mut Response =
                    resp.set_header(HEADER_X_SLOWLORIS_ACTION, LABEL_ACTION_REJECTED_429);
            }
        } else {
            let _: &mut Response = resp
                .set_status_code(HttpStatus::RequestTimeout.code())
                .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
                .set_header(CONNECTION, VALUE_CONNECTION_CLOSE)
                .set_body(inner.timeout_reject_body.as_ref());
            if inner.emit_diagnostic_header {
                let _: &mut Response =
                    resp.set_header(HEADER_X_SLOWLORIS_ACTION, LABEL_ACTION_REJECTED_408);
            }
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Manually lifts any temporary cooldown ban and clears strikes for `ip`.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Client IP address to unban.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a tracked slot for `ip` was found and cleared.
    pub fn clear_ip_state(&self, ip: IpAddr) -> bool {
        let Self { inner } = self;
        let ip_key: u64 = hash_ip_key(canonicalize_ip(ip));
        let shard_idx: usize = ((ip_key >> 1) as usize) & IP_SHARD_MASK;
        for slot in inner.shards[shard_idx].slots.iter() {
            if slot.key.load(Ordering::Acquire) == ip_key {
                slot.strikes.store(0, Ordering::Release);
                slot.ban_until_ms.store(0, Ordering::Release);
                return true;
            }
        }
        false
    }

    /// Reports whether `ip` is currently serving a temporary cooldown ban.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Client IP address to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` while an active ban deadline remains in the future.
    #[must_use]
    pub fn is_ip_banned(&self, ip: IpAddr) -> bool {
        let Self { inner } = self;
        let now_ms: u64 = self.now_ms();
        let ip_key: u64 = hash_ip_key(canonicalize_ip(ip));
        let shard_idx: usize = ((ip_key >> 1) as usize) & IP_SHARD_MASK;
        for slot in inner.shards[shard_idx].slots.iter() {
            if slot.key.load(Ordering::Acquire) == ip_key {
                return slot.ban_until_ms.load(Ordering::Acquire) > now_ms;
            }
        }
        false
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `SlowlorisGuardMetricsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn metrics(&self) -> SlowlorisGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: SlowlorisGuardMetricsSnapshot = SlowlorisGuardMetricsSnapshot::default();
        let mut entered: u64 = 0;
        let mut exited: u64 = 0;
        for stripe in inner.telemetry.iter() {
            snap.requests_allowed += stripe.requests_allowed.load(Ordering::Relaxed);
            snap.requests_exempt += stripe.requests_exempt.load(Ordering::Relaxed);
            snap.requests_monitored += stripe.requests_monitored.load(Ordering::Relaxed);
            snap.rejected_timeout_408 += stripe.rejected_timeout_408.load(Ordering::Relaxed);
            snap.rejected_rate_429 += stripe.rejected_rate_429.load(Ordering::Relaxed);
            snap.bans_triggered += stripe.bans_triggered.load(Ordering::Relaxed);
            snap.header_violations += stripe.header_violations.load(Ordering::Relaxed);
            snap.slow_post_violations += stripe.slow_post_violations.load(Ordering::Relaxed);
            entered += stripe.in_flight_entered.load(Ordering::Relaxed);
            exited += stripe.in_flight_exited.load(Ordering::Relaxed);
        }
        snap.current_in_flight = entered.saturating_sub(exited);
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_allowed.store(0, Ordering::Relaxed);
            stripe.requests_exempt.store(0, Ordering::Relaxed);
            stripe.requests_monitored.store(0, Ordering::Relaxed);
            stripe.rejected_timeout_408.store(0, Ordering::Relaxed);
            stripe.rejected_rate_429.store(0, Ordering::Relaxed);
            stripe.bans_triggered.store(0, Ordering::Relaxed);
            stripe.header_violations.store(0, Ordering::Relaxed);
            stripe.slow_post_violations.store(0, Ordering::Relaxed);
            stripe.in_flight_entered.store(0, Ordering::Relaxed);
            stripe.in_flight_exited.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide initialization, per-request [`Context`] helpers, and telemetry facade for [`SlowlorisGuardPlugin`].
impl SlowlorisGuardPlugin {
    /// Compiles `config` and installs it as the global [`SlowlorisGuardEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `SlowlorisGuardConfig` - Declarative Slowloris guard configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static SlowlorisGuardEngine, SlowlorisGuardError>` - Installed engine reference or error.
    pub fn init(
        config: SlowlorisGuardConfig,
    ) -> Result<&'static SlowlorisGuardEngine, SlowlorisGuardError> {
        let engine: SlowlorisGuardEngine = SlowlorisGuardEngine::compile(config)?;
        let mut installed_here: bool = false;
        let engine_ref: &'static SlowlorisGuardEngine = SLOWLORIS_GUARD_ENGINE.get_or_init(|| {
            installed_here = true;
            engine
        });
        if !installed_here {
            return Err(SlowlorisGuardError::AlreadyInitialized);
        }
        Ok(engine_ref)
    }

    /// Compiles `preset` and installs it as the global [`SlowlorisGuardEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `SlowlorisGuardPreset` - Curated enterprise preset.
    ///
    /// # Returns
    ///
    /// - `Result<&'static SlowlorisGuardEngine, SlowlorisGuardError>` - Installed engine reference or error.
    pub fn init_preset(
        preset: SlowlorisGuardPreset,
    ) -> Result<&'static SlowlorisGuardEngine, SlowlorisGuardError> {
        Self::init(SlowlorisGuardConfig::from_preset(preset))
    }

    /// Returns the installed global [`SlowlorisGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static SlowlorisGuardEngine>` - Global engine reference or `None`.
    #[must_use]
    #[inline]
    pub fn get() -> Option<&'static SlowlorisGuardEngine> {
        SLOWLORIS_GUARD_ENGINE.get()
    }

    /// Returns the per-request [`SlowlorisGuardSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SlowlorisGuardSummary>` - Recorded summary or `None`.
    #[must_use]
    #[inline]
    pub fn summary(ctx: &Context) -> Option<SlowlorisGuardSummary> {
        read_summary_fast(ctx)
    }

    /// Returns an aggregated telemetry snapshot from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SlowlorisGuardMetricsSnapshot>` - Telemetry snapshot or `None`.
    #[must_use]
    #[inline]
    pub fn metrics() -> Option<SlowlorisGuardMetricsSnapshot> {
        Self::get().map(SlowlorisGuardEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`SlowlorisGuardRequestHook`] (`#[request_middleware(-156)]`).
impl ServerHook for SlowlorisGuardRequestHook {
    /// Constructs a stateless request hook instance.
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

    /// Zero-future synchronous request fast path enforcing Slowloris, Slow-POST, and per-IP concurrency limits.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/unconfigured/monitored, or `None` when a `408`/`429` wire rejection was staged.
    #[inline]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = SlowlorisGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        engine.evaluate_request_sync(peer_ip, ctx)
    }

    /// Asynchronous completion flushing staged frozen `408`/`429` wire responses with `Connection: close`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending `408`/`429`, or `Status::Continue` when admitted.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = SlowlorisGuardPlugin::get() else {
            return Status::Continue;
        };
        let staged: StagedRejectKind = take_staged_reject(ctx);
        if staged != StagedRejectKind::None {
            engine.send_reject(stream, ctx, staged).await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        if engine.evaluate_request_sync(peer_ip, ctx).is_some() {
            return Status::Continue;
        }
        let next_staged: StagedRejectKind = take_staged_reject(ctx);
        engine.send_reject(stream, ctx, next_staged).await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`SlowlorisGuardResponseHook`] (`#[response_middleware(-10)]`).
impl ServerHook for SlowlorisGuardResponseHook {
    /// Constructs a stateless response hook instance.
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

    /// Zero-future synchronous response hook releasing per-IP concurrency permits and stamping optional diagnostics.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = SlowlorisGuardPlugin::get() {
            engine.apply_response_sync(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
