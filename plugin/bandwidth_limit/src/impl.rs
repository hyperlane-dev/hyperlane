use super::*;

/// Implements [`Display`] for [`BandwidthLimitError`].
impl Display for BandwidthLimitError {
    /// Formats the error as a human-readable diagnostic message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Destination formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRate => formatter.write_str(ERR_MSG_INVALID_RATE),
            Self::InvalidBurst => formatter.write_str(ERR_MSG_INVALID_BURST),
            Self::InvalidPathRule(rule) => write!(formatter, "{ERR_MSG_INVALID_PATH_RULE}{rule}"),
            Self::InvalidContentType(mime) => {
                write!(formatter, "{ERR_MSG_INVALID_CONTENT_TYPE}{mime}")
            }
            Self::InvalidHeaderName(name) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_NAME}{name}")
            }
            Self::InvalidRejectStatus(code) => {
                write!(formatter, "{ERR_MSG_INVALID_REJECT_STATUS}{code}")
            }
            Self::InvalidHeaderValue(val) => {
                write!(formatter, "{ERR_MSG_INVALID_HEADER_VALUE}{val}")
            }
            Self::AlreadyInitialized => formatter.write_str(ERR_MSG_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`BandwidthLimitError`].
impl Error for BandwidthLimitError {}

/// Zero-allocation stack writer formatting IPv6 addresses into [`ClientKeyStackBuf`].
impl Write for ClientIpStackCursor<'_> {
    /// Copies `s` bytes into the remaining capacity of `self.dst`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Text fragment to write.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Always `Ok(())`.
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let Self { dst, len } = self;
        let bytes: &[u8] = s.as_bytes();
        let avail: usize = CLIENT_KEY_STACK_CAP.saturating_sub(*len);
        let copy_len: usize = bytes.len().min(avail);
        let mut i: usize = 0;
        while i < copy_len {
            dst[*len + i].write(bytes[i]);
            i += 1;
        }
        *len += copy_len;
        Ok(())
    }
}

/// Implements [`Default`] for [`BucketStripe`].
impl Default for BucketStripe {
    /// Creates an empty 64-slot cache-line-aligned client token-bucket stripe.
    ///
    /// # Returns
    ///
    /// - `Self` - Zero-initialized atomic bucket stripe.
    fn default() -> Self {
        Self {
            slots: from_fn(|_: usize| BucketSlot::default()),
        }
    }
}

/// Inherent implementation of [`PrefixMask256`].
impl PrefixMask256 {
    /// Sets the prefilter bit for `byte`.
    ///
    /// # Arguments
    ///
    /// - `u8` - First byte after the leading `'/'` of a prefix rule.
    #[inline]
    pub(crate) fn insert(&mut self, byte: u8) {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let offset: u32 = u32::from(byte & 63);
        bits[lane] |= 1u64 << offset;
    }

    /// Tests whether the prefilter bit for `byte` is set.
    ///
    /// # Arguments
    ///
    /// - `u8` - First byte after the leading `'/'` of a request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one configured prefix starts with `/<byte>`.
    #[inline]
    pub(crate) fn contains(&self, byte: u8) -> bool {
        let Self { bits } = self;
        let lane: usize = usize::from(byte >> 6);
        let offset: u32 = u32::from(byte & 63);
        ((bits[lane] >> offset) & 1) != 0
    }
}

/// Inherent implementation of [`BandwidthLimitDecision`].
impl BandwidthLimitDecision {
    /// Maps a decision and `monitor_only` flag to the canonical `X-Bandwidth-Action` label.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `monitor_only` audit mode is active.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical action label string.
    #[inline]
    #[must_use]
    pub fn action_label(self, monitor_only: bool) -> &'static str {
        match self {
            Self::AllowDisabled => ACTION_BYPASSED,
            Self::AllowBypassed => ACTION_BYPASSED,
            Self::AllowExcludedPath => ACTION_BYPASSED,
            Self::AllowExcludedMime => ACTION_BYPASSED,
            Self::AllowBelowMinBytes => ACTION_BYPASSED,
            Self::AllowWithinLimit => ACTION_ALLOWED,
            Self::ThrottlePaced => {
                if monitor_only {
                    ACTION_MONITORED
                } else {
                    ACTION_THROTTLED
                }
            }
            Self::RejectRequestTooLarge => {
                if monitor_only {
                    ACTION_MONITORED
                } else {
                    ACTION_REJECTED
                }
            }
            Self::RejectRequestRateExceeded => {
                if monitor_only {
                    ACTION_MONITORED
                } else {
                    ACTION_REJECTED
                }
            }
            Self::RejectResponseRateExceeded => {
                if monitor_only {
                    ACTION_MONITORED
                } else {
                    ACTION_REJECTED
                }
            }
        }
    }
}

/// Inherent implementation of [`BandwidthPathRule`].
impl BandwidthPathRule {
    /// Creates a new segment-bounded per-prefix bandwidth override rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix (for example `"/downloads"`).
    /// - `u64` - Sustained bandwidth limit in bytes per second.
    /// - `u64` - Burst capacity in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed path rule.
    #[must_use]
    pub fn new(prefix: impl Into<String>, bytes_per_sec: u64, burst_bytes: u64) -> Self {
        Self {
            prefix: prefix.into(),
            bytes_per_sec,
            burst_bytes,
            max_request_bytes: None,
            action: None,
        }
    }

    /// Sets an optional single-request payload cap override for matching routes.
    ///
    /// # Arguments
    ///
    /// - `Option<u64>` - Maximum single-request payload size in bytes.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn with_max_request_bytes(&mut self, max_bytes: Option<u64>) -> &mut Self {
        let _: &mut Self = self.set_max_request_bytes(max_bytes);
        self
    }

    /// Sets an optional enforcement action override for matching routes.
    ///
    /// # Arguments
    ///
    /// - `Option<BandwidthAction>` - Override action (`Reject` or `Throttle`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn with_action(&mut self, action: Option<BandwidthAction>) -> &mut Self {
        let _: &mut Self = self.set_action(action);
        self
    }
}

/// Implements [`Default`] for [`BandwidthLimitConfig`].
impl Default for BandwidthLimitConfig {
    /// Returns the [`BandwidthLimitPreset::DefaultApi`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default API bandwidth-shaping configuration.
    fn default() -> Self {
        Self::default_api()
    }
}

/// Inherent implementation of [`BandwidthLimitConfig`].
impl BandwidthLimitConfig {
    /// Constructs a configuration from one of the five enterprise [`BandwidthLimitPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `BandwidthLimitPreset` - Preset profile selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Preconfigured bandwidth-limit settings.
    #[must_use]
    pub fn from_preset(preset: BandwidthLimitPreset) -> Self {
        match preset {
            BandwidthLimitPreset::DefaultApi => Self::default_api(),
            BandwidthLimitPreset::MediaCdn => Self::media_cdn(),
            BandwidthLimitPreset::StrictTenant => Self::strict_tenant(),
            BandwidthLimitPreset::DownloadCap => Self::download_cap(),
            BandwidthLimitPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise preset: balanced API protection (`10 MiB/s`, `2 MiB` burst, `X-Forwarded-For`, `429`, bypasses `< 4 KiB` and `application/json`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default API configuration.
    #[must_use]
    pub fn default_api() -> Self {
        Self {
            enabled: true,
            bytes_per_sec: DEFAULT_API_BYTES_PER_SEC,
            burst_bytes: DEFAULT_API_BURST_BYTES,
            max_request_bytes: None,
            min_response_bytes: DEFAULT_API_MIN_RESPONSE_BYTES,
            meter_request_body: false,
            meter_response_body: true,
            action: BandwidthAction::Reject,
            max_throttle_delay_ms: 0,
            client_key_source: ClientKeySource::XForwardedFor,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            target_content_types: Vec::new(),
            excluded_content_types: vec![MIME_APPLICATION_JSON.to_owned()],
            monitor_only: false,
            emit_headers: true,
            emit_action_header: false,
            reject_status: STATUS_TOO_MANY_REQUESTS,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Enterprise preset: smooth media/CDN pacing (`2 MiB/s`, `512 KiB` burst, `Throttle` up to `2000 ms`, targets media MIME prefixes).
    ///
    /// # Returns
    ///
    /// - `Self` - Media CDN configuration.
    #[must_use]
    pub fn media_cdn() -> Self {
        Self {
            enabled: true,
            bytes_per_sec: MEDIA_CDN_BYTES_PER_SEC,
            burst_bytes: MEDIA_CDN_BURST_BYTES,
            max_request_bytes: None,
            min_response_bytes: 0,
            meter_request_body: false,
            meter_response_body: true,
            action: BandwidthAction::Throttle,
            max_throttle_delay_ms: MEDIA_CDN_MAX_THROTTLE_MS,
            client_key_source: ClientKeySource::XForwardedFor,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            target_content_types: vec![
                MIME_VIDEO_PREFIX.to_owned(),
                MIME_AUDIO_PREFIX.to_owned(),
                MIME_IMAGE_PREFIX.to_owned(),
                MIME_OCTET_STREAM.to_owned(),
            ],
            excluded_content_types: Vec::new(),
            monitor_only: false,
            emit_headers: true,
            emit_action_header: true,
            reject_status: STATUS_BANDWIDTH_LIMIT_EXCEEDED,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Enterprise preset: strict per-tenant isolation (`1 MiB/s`, `256 KiB` burst, `x-tenant-id` header, request+response metering, `509` rejection).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict multi-tenant configuration.
    #[must_use]
    pub fn strict_tenant() -> Self {
        Self {
            enabled: true,
            bytes_per_sec: STRICT_TENANT_BYTES_PER_SEC,
            burst_bytes: STRICT_TENANT_BURST_BYTES,
            max_request_bytes: Some(STRICT_TENANT_MAX_REQUEST_BYTES),
            min_response_bytes: 0,
            meter_request_body: true,
            meter_response_body: true,
            action: BandwidthAction::Reject,
            max_throttle_delay_ms: 0,
            client_key_source: ClientKeySource::Header(DEFAULT_TENANT_HEADER.to_owned()),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            target_content_types: Vec::new(),
            excluded_content_types: Vec::new(),
            monitor_only: false,
            emit_headers: true,
            emit_action_header: true,
            reject_status: STATUS_BANDWIDTH_LIMIT_EXCEEDED,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Enterprise preset: large download cap (`5 MiB/s`, `1 MiB` burst, `RemoteIp`, `Throttle` up to `1000 ms`, meters responses `>= 64 KiB`).
    ///
    /// # Returns
    ///
    /// - `Self` - Download cap configuration.
    #[must_use]
    pub fn download_cap() -> Self {
        Self {
            enabled: true,
            bytes_per_sec: DOWNLOAD_CAP_BYTES_PER_SEC,
            burst_bytes: DOWNLOAD_CAP_BURST_BYTES,
            max_request_bytes: None,
            min_response_bytes: DOWNLOAD_CAP_MIN_RESPONSE_BYTES,
            meter_request_body: false,
            meter_response_body: true,
            action: BandwidthAction::Throttle,
            max_throttle_delay_ms: DOWNLOAD_CAP_MAX_THROTTLE_MS,
            client_key_source: ClientKeySource::RemoteIp,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            path_rules: Vec::new(),
            target_content_types: Vec::new(),
            excluded_content_types: Vec::new(),
            monitor_only: false,
            emit_headers: true,
            emit_action_header: false,
            reject_status: STATUS_BANDWIDTH_LIMIT_EXCEEDED,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Enterprise preset: audit-only telemetry mode evaluating rules without blocking or throttling traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::default_api();
        let _: &mut Self = cfg.set_min_response_bytes(0);
        let _: &mut Self = cfg.set_meter_request_body(true);
        let _: &mut Self = cfg.set_monitor_only(true);
        let _: &mut Self = cfg.set_emit_action_header(true);
        cfg.get_mut_excluded_content_types().clear();
        cfg
    }

    /// Adds an exact path exempted from bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact path (for example `"/healthz"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_path(&mut self, path: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix exempted from bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Path prefix (for example `"/internal"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_prefix(&mut self, prefix: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Adds a per-prefix bandwidth override rule.
    ///
    /// # Arguments
    ///
    /// - `BandwidthPathRule` - Path rule specifying custom rate, burst, and optional action/cap.
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_path_rule(&mut self, rule: BandwidthPathRule) -> &mut Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an ASCII case-insensitive response `Content-Type` prefix targeted for bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - MIME prefix (for example `"video/"` or `"application/octet-stream"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_target_content_type(&mut self, mime_prefix: impl Into<String>) -> &mut Self {
        self.get_mut_target_content_types().push(mime_prefix.into());
        self
    }

    /// Adds an ASCII case-insensitive response `Content-Type` prefix excluded from bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - MIME prefix (for example `"application/json"` or `"text/plain"`).
    ///
    /// # Returns
    ///
    /// - `&mut Self` - Mutable reference for fluent chaining.
    pub fn add_excluded_content_type(&mut self, mime_prefix: impl Into<String>) -> &mut Self {
        self.get_mut_excluded_content_types()
            .push(mime_prefix.into());
        self
    }
}

/// Inherent implementation of [`BandwidthLimitEngineInner`].
impl BandwidthLimitEngineInner {
    /// Checks whether a normalized request path is excluded via `excluded_paths` or `excluded_prefixes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the path bypasses bandwidth shaping.
    #[inline]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_exact_len_mask,
            excluded_exact_small,
            excluded_exact_set,
            excluded_prefix_mask,
            excluded_root_prefix,
            excluded_prefixes,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let plen: usize = path.len();
        let len_bit_hit: bool = plen >= 64 || ((*excluded_exact_len_mask >> plen) & 1) != 0;
        if len_bit_hit {
            if !excluded_exact_small.is_empty() {
                for exact in excluded_exact_small.iter() {
                    if exact.as_ref() == path {
                        return true;
                    }
                }
            } else if !excluded_exact_set.is_empty() && excluded_exact_set.contains(path) {
                return true;
            }
        }
        if *excluded_root_prefix {
            return true;
        }
        if !excluded_prefixes.is_empty() && plen > 1 {
            let first_after_slash: u8 = path.as_bytes()[1];
            if excluded_prefix_mask.contains(first_after_slash) {
                for prefix in excluded_prefixes.iter() {
                    if matches_segment_prefix(path, prefix.as_ref()) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Resolves the active bandwidth policy (per-prefix rule or global default) for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `ActiveBandwidthPolicy` - Tuple `(bucket_scope_idx, bytes_per_sec, burst_bytes, burst_ns, max_request_bytes, action)`.
    #[inline]
    pub(crate) fn resolve_policy(&self, path: &str) -> ActiveBandwidthPolicy {
        let Self {
            bytes_per_sec,
            burst_bytes,
            burst_ns,
            max_request_bytes,
            action,
            rule_prefix_mask,
            root_rule_index,
            path_rules,
            ..
        } = self;
        if !path_rules.is_empty() {
            if path.len() > 1 {
                let first_after_slash: u8 = path.as_bytes()[1];
                if rule_prefix_mask.contains(first_after_slash) {
                    for (idx, rule) in path_rules.iter().enumerate() {
                        if rule.prefix.as_ref() != ROOT_PATH
                            && matches_segment_prefix(path, rule.prefix.as_ref())
                        {
                            return (
                                idx + 1,
                                rule.bytes_per_sec,
                                rule.burst_bytes,
                                rule.burst_ns,
                                rule.max_request_bytes.or(*max_request_bytes),
                                rule.action.unwrap_or(*action),
                            );
                        }
                    }
                }
            }
            if let Some(root_idx) = *root_rule_index {
                let rule: &CompiledPathRule = &path_rules[root_idx];
                return (
                    root_idx + 1,
                    rule.bytes_per_sec,
                    rule.burst_bytes,
                    rule.burst_ns,
                    rule.max_request_bytes.or(*max_request_bytes),
                    rule.action.unwrap_or(*action),
                );
            }
        }
        (
            0,
            *bytes_per_sec,
            *burst_bytes,
            *burst_ns,
            *max_request_bytes,
            *action,
        )
    }

    /// Determines whether a response `Content-Type` header is subject to response bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `Option<&str>` - Extracted response `Content-Type` value, if any.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when response bandwidth shaping applies to this MIME type.
    #[inline]
    pub(crate) fn should_meter_mime(&self, content_type: Option<&str>) -> bool {
        let Self {
            target_content_types,
            excluded_content_types,
            ..
        } = self;
        if target_content_types.is_empty() && excluded_content_types.is_empty() {
            return true;
        }
        let mime_bytes: &[u8] = match content_type {
            Some(ct) => ct.trim().as_bytes(),
            None => &[],
        };
        for excluded in excluded_content_types.iter() {
            if starts_with_ignore_ascii_case_fast(mime_bytes, excluded.as_bytes()) {
                return false;
            }
        }
        if target_content_types.is_empty() {
            return true;
        }
        for target in target_content_types.iter() {
            if starts_with_ignore_ascii_case_fast(mime_bytes, target.as_bytes()) {
                return true;
            }
        }
        false
    }

    /// Consumes `bytes` from either the global bucket or the 32-stripe client bucket at timestamp `now_ns`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Policy bucket scope index (`0` default, `1..` path rule).
    /// - `&str` - Resolved client key slice.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    /// - `u64` - Bytes to consume.
    /// - `(u64, u64, bool, bool)` - Tuple `(bytes_per_sec, burst_ns, allow_throttle, dry_run)`.
    ///
    /// # Returns
    ///
    /// - `BucketConsumeResult` - Atomic bucket consumption outcome.
    #[inline]
    pub(crate) fn consume_bytes(
        &self,
        scope_idx: usize,
        client_key: &str,
        now_ns: u64,
        bytes: u64,
        params: (u64, u64, bool, bool),
    ) -> BucketConsumeResult {
        let Self {
            max_throttle_delay_ns,
            client_key_source,
            global_buckets,
            client_stripes,
            ..
        } = self;
        let (bytes_per_sec, burst_ns, allow_throttle, dry_run): (u64, u64, bool, bool) = params;
        if matches!(client_key_source, ClientKeySource::Global) {
            let bucket: &AtomicTokenBucket = &global_buckets[scope_idx];
            return consume_bucket_atomic(
                &bucket.tat_ns,
                now_ns,
                bytes,
                (bytes_per_sec, burst_ns, *max_throttle_delay_ns),
                (allow_throttle, dry_run),
            );
        }
        let key_hash: u64 = hash_client_bucket_key(scope_idx, client_key.as_bytes());
        let slot: &BucketSlot = resolve_client_bucket_slot(client_stripes, key_hash, now_ns);
        consume_bucket_atomic(
            &slot.tat_ns,
            now_ns,
            bytes,
            (bytes_per_sec, burst_ns, *max_throttle_delay_ns),
            (allow_throttle, dry_run),
        )
    }

    /// Stamps `X-Bandwidth-Limit`, `X-Bandwidth-Remaining`, and optional `X-Bandwidth-Action` onto `response`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Active response to annotate.
    /// - `&BandwidthLimitSummary` - Per-request summary providing limit, remaining, and decision values.
    /// - `&BandwidthLimitTelemetryStripe` - Active telemetry stripe for header counters.
    #[inline]
    pub(crate) fn stamp_response_headers(
        &self,
        response: &mut Response,
        summary: &BandwidthLimitSummary,
        stripe: &BandwidthLimitTelemetryStripe,
    ) {
        let Self {
            emit_headers,
            emit_action_header,
            bytes_per_sec,
            default_limit_str,
            ..
        } = self;
        if *emit_headers && summary.get_limit_bytes_per_sec() > 0 {
            let mut limit_buf: DecimalStackBuf =
                [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let limit_str: &str = if summary.get_limit_bytes_per_sec() == *bytes_per_sec {
                default_limit_str.as_ref()
            } else {
                format_u64_stack(summary.get_limit_bytes_per_sec(), &mut limit_buf)
            };
            let mut rem_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let rem_str: &str = format_u64_stack(summary.get_remaining_bytes(), &mut rem_buf);
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            set_response_header_case_insensitive(headers, RESP_HDR_LIMIT_LOWER, limit_str);
            set_response_header_case_insensitive(headers, RESP_HDR_REMAINING_LOWER, rem_str);
            stripe.headers_written.fetch_add(1, Ordering::Relaxed);
        }
        if *emit_action_header {
            let label: &'static str = summary
                .get_decision()
                .action_label(summary.get_monitor_only());
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                RESP_HDR_ACTION_LOWER,
                label,
            );
        }
    }
}

/// Inherent implementation of [`BandwidthLimitEngine`].
impl BandwidthLimitEngine {
    /// Validates and compiles a [`BandwidthLimitConfig`] into a lock-free [`BandwidthLimitEngine`].
    ///
    /// # Arguments
    ///
    /// - `&BandwidthLimitConfig` - Declarative configuration to compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, BandwidthLimitError>` - Compiled engine or validation error.
    pub fn compile(config: &BandwidthLimitConfig) -> Result<Self, BandwidthLimitError> {
        let bytes_per_sec: u64 = config.get_bytes_per_sec();
        if bytes_per_sec == 0 {
            return Err(BandwidthLimitError::InvalidRate);
        }
        let burst_bytes: u64 = config.get_burst_bytes();
        if burst_bytes == 0 {
            return Err(BandwidthLimitError::InvalidBurst);
        }
        let reject_status: usize = config.get_reject_status();
        if !(400..=599).contains(&reject_status) {
            return Err(BandwidthLimitError::InvalidRejectStatus(reject_status));
        }
        let reject_content_type: String = validate_header_value(config.get_reject_content_type())?;
        let custom_header_lower: String = match config.get_client_key_source() {
            ClientKeySource::Header(name) => validate_header_name(name)?,
            _ => String::new(),
        };
        let mut exact_vec: Vec<Box<str>> = Vec::new();
        let mut exact_len_mask: u64 = 0;
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_path_rule(raw)?;
            let nlen: usize = norm.len();
            if nlen < 64 {
                exact_len_mask |= 1u64 << nlen;
            }
            exact_vec.push(norm.into_boxed_str());
        }
        let (excluded_exact_small, excluded_exact_set): (Box<[Box<str>]>, HashSet<Box<str>>) =
            if exact_vec.len() <= EXACT_LINEAR_THRESHOLD {
                (exact_vec.into_boxed_slice(), HashSet::new())
            } else {
                let mut set: HashSet<Box<str>> = HashSet::with_capacity(exact_vec.len());
                for item in exact_vec {
                    let _: bool = set.insert(item);
                }
                (Vec::new().into_boxed_slice(), set)
            };
        let mut excluded_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_root_prefix: bool = false;
        let mut excluded_prefix_raw: Vec<String> = Vec::new();
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_path_rule(raw)?;
            if norm == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                excluded_prefix_mask.insert(norm.as_bytes()[1]);
                excluded_prefix_raw.push(norm);
            }
        }
        excluded_prefix_raw
            .sort_unstable_by(|a: &String, b: &String| b.len().cmp(&a.len()).then(a.cmp(b)));
        let excluded_prefix_vec: Vec<Box<str>> = excluded_prefix_raw
            .into_iter()
            .map(String::into_boxed_str)
            .collect();
        let has_exact_exclusions: bool =
            !excluded_exact_small.is_empty() || !excluded_exact_set.is_empty();
        let has_prefix_exclusions: bool = !excluded_prefix_vec.is_empty() || excluded_root_prefix;
        let has_exclusions: bool = has_exact_exclusions || has_prefix_exclusions;
        let mut compiled_rules: Vec<CompiledPathRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            if rule.get_bytes_per_sec() == 0 {
                return Err(BandwidthLimitError::InvalidRate);
            }
            if rule.get_burst_bytes() == 0 {
                return Err(BandwidthLimitError::InvalidBurst);
            }
            let norm: String = normalize_path_rule(rule.get_prefix())?;
            let r_bps: u64 = rule.get_bytes_per_sec();
            let r_burst: u64 = rule.get_burst_bytes();
            let r_burst_ns: u64 = compute_burst_ns(r_burst, r_bps);
            let BandwidthPathRule {
                max_request_bytes: r_max_req,
                action: r_action,
                ..
            } = rule;
            compiled_rules.push(CompiledPathRule {
                prefix: norm.into_boxed_str(),
                bytes_per_sec: r_bps,
                burst_bytes: r_burst,
                burst_ns: r_burst_ns,
                max_request_bytes: *r_max_req,
                action: *r_action,
            });
        }
        compiled_rules.sort_unstable_by(|a: &CompiledPathRule, b: &CompiledPathRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then(a.prefix.cmp(&b.prefix))
        });
        let mut rule_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut root_rule_index: Option<usize> = None;
        for (idx, rule) in compiled_rules.iter().enumerate() {
            if rule.prefix.as_ref() == ROOT_PATH {
                if root_rule_index.is_none() {
                    root_rule_index = Some(idx);
                }
            } else {
                rule_prefix_mask.insert(rule.prefix.as_bytes()[1]);
            }
        }
        let mut target_mimes: Vec<Box<str>> =
            Vec::with_capacity(config.get_target_content_types().len());
        for raw in config.get_target_content_types() {
            target_mimes.push(validate_content_type_prefix(raw)?.into_boxed_str());
        }
        let mut excluded_mimes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_content_types().len());
        for raw in config.get_excluded_content_types() {
            excluded_mimes.push(validate_content_type_prefix(raw)?.into_boxed_str());
        }
        let burst_ns: u64 = compute_burst_ns(burst_bytes, bytes_per_sec);
        let max_throttle_delay_ns: u64 = config
            .get_max_throttle_delay_ms()
            .saturating_mul(NANOS_PER_MS);
        let reject_body: String = config.get_reject_body().clone();
        let emit_headers: bool = config.get_emit_headers();
        let emit_action_header: bool = config.get_emit_action_header();
        let prebuilt_reject_wire: Box<[u8]> = build_reject_wire_frame(
            reject_status,
            (&reject_content_type, &reject_body),
            (1, bytes_per_sec),
            (emit_headers, emit_action_header, false),
        );
        let prebuilt_reject_head_wire: Box<[u8]> = build_reject_wire_frame(
            reject_status,
            (&reject_content_type, &reject_body),
            (1, bytes_per_sec),
            (emit_headers, emit_action_header, true),
        );
        let bucket_count: usize = compiled_rules.len() + 1;
        let mut global_buckets_vec: Vec<AtomicTokenBucket> = Vec::with_capacity(bucket_count);
        for _ in 0..bucket_count {
            global_buckets_vec.push(AtomicTokenBucket::default());
        }
        let client_stripes: Box<BucketStripeArray> =
            Box::new(from_fn(|_: usize| BucketStripe::default()));
        let telemetry_stripes: Box<TelemetryStripeArray> =
            Box::new(from_fn(|_: usize| BandwidthLimitTelemetryStripe::default()));
        let BandwidthLimitConfig {
            max_request_bytes: cfg_max_request_bytes,
            ..
        } = config;
        Ok(Self {
            inner: Arc::new(BandwidthLimitEngineInner {
                enabled: config.get_enabled(),
                bytes_per_sec,
                burst_bytes,
                burst_ns,
                max_request_bytes: *cfg_max_request_bytes,
                min_response_bytes: config.get_min_response_bytes(),
                meter_request_body: config.get_meter_request_body(),
                meter_response_body: config.get_meter_response_body(),
                action: config.get_action(),
                max_throttle_delay_ns,
                client_key_source: config.get_client_key_source().clone(),
                custom_header_lower: custom_header_lower.into_boxed_str(),
                has_exclusions,
                excluded_exact_len_mask: exact_len_mask,
                excluded_exact_small,
                excluded_exact_set,
                excluded_prefix_mask,
                excluded_root_prefix,
                excluded_prefixes: excluded_prefix_vec.into_boxed_slice(),
                rule_prefix_mask,
                root_rule_index,
                path_rules: compiled_rules.into_boxed_slice(),
                target_content_types: target_mimes.into_boxed_slice(),
                excluded_content_types: excluded_mimes.into_boxed_slice(),
                monitor_only: config.get_monitor_only(),
                emit_headers,
                emit_action_header,
                reject_status,
                reject_content_type: reject_content_type.into_boxed_str(),
                reject_body: reject_body.into_boxed_str(),
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                default_limit_str: bytes_per_sec.to_string().into_boxed_str(),
                global_buckets: global_buckets_vec.into_boxed_slice(),
                client_stripes,
                telemetry_stripes,
            }),
        })
    }

    /// Resets all global and per-client lock-free token buckets to empty state.
    pub fn reset_buckets(&self) {
        let Self { inner } = self;
        for bucket in inner.global_buckets.iter() {
            bucket.tat_ns.store(0, Ordering::Release);
        }
        for stripe in inner.client_stripes.iter() {
            for slot in stripe.slots.iter() {
                slot.key_hash.store(0, Ordering::Release);
                slot.tat_ns.store(0, Ordering::Release);
            }
        }
    }

    /// Evaluates the request phase at an explicit monotonic nanosecond timestamp `now_ns`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `BandwidthLimitSummary` - Recorded request-phase shaping summary.
    pub fn evaluate_request_at(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> BandwidthLimitSummary {
        let _: Option<PendingAsyncAction> = self.evaluate_request_in_place(ctx, peer_addr, now_ns);
        read_summary_attr(ctx).unwrap_or_default()
    }

    /// Evaluates the request phase using the live monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    ///
    /// # Returns
    ///
    /// - `BandwidthLimitSummary` - Recorded request-phase shaping summary.
    pub fn evaluate_request(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
    ) -> BandwidthLimitSummary {
        self.evaluate_request_at(ctx, peer_addr, monotonic_now_ns())
    }

    /// Evaluates the response phase at an explicit monotonic nanosecond timestamp `now_ns`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `BandwidthLimitSummary` - Updated response-phase shaping summary.
    pub fn evaluate_response_at(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> BandwidthLimitSummary {
        let _: Option<PendingAsyncAction> = self.evaluate_response_in_place(ctx, peer_addr, now_ns);
        read_summary_attr(ctx).unwrap_or_default()
    }

    /// Evaluates the response phase using the live monotonic clock.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    ///
    /// # Returns
    ///
    /// - `BandwidthLimitSummary` - Updated response-phase shaping summary.
    pub fn evaluate_response(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
    ) -> BandwidthLimitSummary {
        self.evaluate_response_at(ctx, peer_addr, monotonic_now_ns())
    }

    /// Zero-clone request-phase evaluator updating the keep-alive summary slot in place and returning any pending async action.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `Option<PendingAsyncAction>` - Optional pending async throttle or rejection action.
    pub(crate) fn evaluate_request_in_place(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> Option<PendingAsyncAction> {
        let Self { inner } = self;
        let stripe: &BandwidthLimitTelemetryStripe =
            &inner.telemetry_stripes[current_telemetry_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::AllowDisabled;
                slot.limit_bytes_per_sec = 0;
                slot.burst_bytes = 0;
                slot.remaining_bytes = 0;
                slot.request_bytes = 0;
                slot.response_bytes = 0;
                slot.throttled_ms = 0;
                slot.retry_after_secs = 0;
                slot.monitor_only = false;
                slot.blocked = false;
                slot.bypassed = false;
                slot.client_key.clear();
            });
            return None;
        }
        if let Some(existing) = find_summary_ref(ctx)
            && existing.get_bypassed()
        {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let mut key_buf: ClientKeyStackBuf =
            [const { MaybeUninit::uninit() }; CLIENT_KEY_STACK_CAP];
        let mut key_copy: ClientKeyStackBuf =
            [const { MaybeUninit::uninit() }; CLIENT_KEY_STACK_CAP];
        let (path_excluded, policy, req_bytes, key_len): (bool, ActiveBandwidthPolicy, u64, usize) = {
            let path_norm: &str = normalize_request_path(ctx.get_request().get_path());
            if inner.is_path_excluded(path_norm) {
                (true, (0, 0, 0, 0, None, BandwidthAction::Reject), 0, 0)
            } else {
                let pol: ActiveBandwidthPolicy = inner.resolve_policy(path_norm);
                let rbytes: u64 = accounted_request_bytes(
                    ctx.get_request().get_headers(),
                    ctx.get_request().get_body().len(),
                );
                let kstr: &str = resolve_client_key(
                    &inner.client_key_source,
                    &inner.custom_header_lower,
                    ctx.get_request().get_headers(),
                    peer_addr,
                    &mut key_buf,
                );
                let kbytes: &[u8] = kstr.as_bytes();
                let copy_len: usize = kbytes.len().min(CLIENT_KEY_STACK_CAP);
                let mut i: usize = 0;
                while i < copy_len {
                    key_copy[i].write(kbytes[i]);
                    i += 1;
                }
                (false, pol, rbytes, copy_len)
            }
        };
        if path_excluded {
            stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::AllowExcludedPath;
                slot.limit_bytes_per_sec = 0;
                slot.burst_bytes = 0;
                slot.remaining_bytes = 0;
                slot.request_bytes = 0;
                slot.response_bytes = 0;
                slot.throttled_ms = 0;
                slot.retry_after_secs = 0;
                slot.monitor_only = false;
                slot.blocked = false;
                slot.bypassed = false;
                slot.client_key.clear();
            });
            return None;
        }
        let (scope_idx, limit_bps, burst_bytes, burst_ns, max_req_bytes, action): ActiveBandwidthPolicy =
            policy;
        if req_bytes > 0 {
            stripe
                .total_request_bytes
                .fetch_add(req_bytes, Ordering::Relaxed);
        }
        let client_key: &str =
            unsafe { from_utf8_unchecked(from_raw_parts(key_copy.as_ptr().cast::<u8>(), key_len)) };
        if let Some(cap) = max_req_bytes
            && req_bytes > cap
        {
            let is_mon: bool = inner.monitor_only;
            if is_mon {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe
                    .rejected_request_too_large
                    .fetch_add(1, Ordering::Relaxed);
            }
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::RejectRequestTooLarge;
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.remaining_bytes = if is_mon { burst_bytes } else { 0 };
                slot.request_bytes = req_bytes;
                slot.response_bytes = 0;
                slot.throttled_ms = 0;
                slot.retry_after_secs = 1;
                slot.monitor_only = is_mon;
                slot.blocked = !is_mon;
                slot.bypassed = false;
                reuse_string_in_place(&mut slot.client_key, client_key);
            });
            return if is_mon {
                None
            } else {
                Some(PendingAsyncAction::Reject(1, limit_bps))
            };
        }
        if !inner.meter_request_body || req_bytes == 0 {
            stripe.allowed_within_limit.fetch_add(1, Ordering::Relaxed);
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::AllowWithinLimit;
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.remaining_bytes = burst_bytes;
                slot.request_bytes = req_bytes;
                slot.response_bytes = 0;
                slot.throttled_ms = 0;
                slot.retry_after_secs = 0;
                slot.monitor_only = inner.monitor_only;
                slot.blocked = false;
                slot.bypassed = false;
                reuse_string_in_place(&mut slot.client_key, client_key);
            });
            return None;
        }
        let allow_throttle: bool = matches!(action, BandwidthAction::Throttle);
        let outcome: BucketConsumeResult = inner.consume_bytes(
            scope_idx,
            client_key,
            now_ns,
            req_bytes,
            (limit_bps, burst_ns, allow_throttle, inner.monitor_only),
        );
        if outcome.allowed {
            stripe.allowed_within_limit.fetch_add(1, Ordering::Relaxed);
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::AllowWithinLimit;
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.remaining_bytes = outcome.remaining_bytes;
                slot.request_bytes = req_bytes;
                slot.response_bytes = 0;
                slot.throttled_ms = 0;
                slot.retry_after_secs = 0;
                slot.monitor_only = inner.monitor_only;
                slot.blocked = false;
                slot.bypassed = false;
                reuse_string_in_place(&mut slot.client_key, client_key);
            });
            return None;
        }
        if outcome.throttled {
            let delay_ms: u64 = outcome.wait_ns.div_ceil(NANOS_PER_MS);
            let is_mon: bool = inner.monitor_only;
            if is_mon {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.throttled_count.fetch_add(1, Ordering::Relaxed);
                stripe
                    .throttled_delay_ms_total
                    .fetch_add(delay_ms, Ordering::Relaxed);
            }
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::ThrottlePaced;
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.remaining_bytes = 0;
                slot.request_bytes = req_bytes;
                slot.response_bytes = 0;
                slot.throttled_ms = delay_ms;
                slot.retry_after_secs = 0;
                slot.monitor_only = is_mon;
                slot.blocked = false;
                slot.bypassed = false;
                reuse_string_in_place(&mut slot.client_key, client_key);
            });
            return if is_mon {
                None
            } else {
                Some(PendingAsyncAction::Throttle(outcome.wait_ns))
            };
        }
        let is_mon: bool = inner.monitor_only;
        if is_mon {
            stripe
                .monitor_only_violations
                .fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.rejected_request_rate.fetch_add(1, Ordering::Relaxed);
        }
        mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
            slot.decision = BandwidthLimitDecision::RejectRequestRateExceeded;
            slot.limit_bytes_per_sec = limit_bps;
            slot.burst_bytes = burst_bytes;
            slot.remaining_bytes = 0;
            slot.request_bytes = req_bytes;
            slot.response_bytes = 0;
            slot.throttled_ms = 0;
            slot.retry_after_secs = outcome.retry_after_secs;
            slot.monitor_only = is_mon;
            slot.blocked = !is_mon;
            slot.bypassed = false;
            reuse_string_in_place(&mut slot.client_key, client_key);
        });
        if is_mon {
            None
        } else {
            Some(PendingAsyncAction::Reject(
                outcome.retry_after_secs,
                limit_bps,
            ))
        }
    }

    /// Zero-clone response-phase evaluator metering response bytes, stamping headers, and returning optional async throttle delay.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `Option<SocketAddr>` - Optional peer socket address.
    /// - `u64` - Monotonic timestamp in nanoseconds.
    ///
    /// # Returns
    ///
    /// - `Option<PendingAsyncAction>` - Optional async throttle delay action.
    pub(crate) fn evaluate_response_in_place(
        &self,
        ctx: &mut Context,
        peer_addr: Option<SocketAddr>,
        now_ns: u64,
    ) -> Option<PendingAsyncAction> {
        let Self { inner } = self;
        let stripe: &BandwidthLimitTelemetryStripe =
            &inner.telemetry_stripes[current_telemetry_stripe_index()];
        stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            return None;
        }
        if let Some(existing) = find_summary_ref(ctx)
            && (existing.get_bypassed()
                || matches!(
                    existing.get_decision(),
                    BandwidthLimitDecision::AllowExcludedPath
                ))
        {
            let snap: BandwidthLimitSummary = existing.clone();
            inner.stamp_response_headers(ctx.get_mut_response(), &snap, stripe);
            return None;
        }
        let mut key_buf: ClientKeyStackBuf =
            [const { MaybeUninit::uninit() }; CLIENT_KEY_STACK_CAP];
        let mut key_copy: ClientKeyStackBuf =
            [const { MaybeUninit::uninit() }; CLIENT_KEY_STACK_CAP];
        let (path_excluded, policy, resp_bytes, meter_mime, need_key_len): (
            bool,
            ActiveBandwidthPolicy,
            u64,
            bool,
            usize,
        ) = {
            let path_norm: &str = normalize_request_path(ctx.get_request().get_path());
            if inner.is_path_excluded(path_norm) {
                (
                    true,
                    (0, 0, 0, 0, None, BandwidthAction::Reject),
                    0,
                    false,
                    0,
                )
            } else {
                let pol: ActiveBandwidthPolicy = inner.resolve_policy(path_norm);
                let rbytes: u64 = accounted_response_bytes(
                    ctx.get_response().get_headers(),
                    ctx.get_response().get_body().len(),
                );
                let mime_ok: bool = if inner.meter_response_body {
                    let resp_ct: Option<&str> =
                        find_response_header(ctx.get_response().get_headers(), CONTENT_TYPE);
                    inner.should_meter_mime(resp_ct)
                } else {
                    false
                };
                let existing_key: &str = find_summary_ref(ctx)
                    .map(|s: &BandwidthLimitSummary| s.get_client_key().as_str())
                    .unwrap_or(EMPTY_STR);
                let kstr: &str = if !existing_key.is_empty() {
                    existing_key
                } else {
                    resolve_client_key(
                        &inner.client_key_source,
                        &inner.custom_header_lower,
                        ctx.get_request().get_headers(),
                        peer_addr,
                        &mut key_buf,
                    )
                };
                let kbytes: &[u8] = kstr.as_bytes();
                let copy_len: usize = kbytes.len().min(CLIENT_KEY_STACK_CAP);
                let mut i: usize = 0;
                while i < copy_len {
                    key_copy[i].write(kbytes[i]);
                    i += 1;
                }
                (false, pol, rbytes, mime_ok, copy_len)
            }
        };
        if path_excluded {
            let mut snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.decision = BandwidthLimitDecision::AllowExcludedPath;
                snap.decision = slot.decision;
                snap.limit_bytes_per_sec = slot.limit_bytes_per_sec;
                snap.remaining_bytes = slot.remaining_bytes;
                snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &snap, stripe);
            return None;
        }
        let (scope_idx, limit_bps, burst_bytes, burst_ns, _, action): ActiveBandwidthPolicy =
            policy;
        let client_key: &str = unsafe {
            from_utf8_unchecked(from_raw_parts(key_copy.as_ptr().cast::<u8>(), need_key_len))
        };
        if resp_bytes > 0 {
            stripe
                .total_response_bytes
                .fetch_add(resp_bytes, Ordering::Relaxed);
        }
        if !inner.meter_response_body {
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                if slot.remaining_bytes == 0 && !slot.blocked {
                    slot.remaining_bytes = burst_bytes;
                }
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = slot.limit_bytes_per_sec;
                hdr_snap.remaining_bytes = slot.remaining_bytes;
                hdr_snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return None;
        }
        if !meter_mime {
            stripe.allowed_excluded_mime.fetch_add(1, Ordering::Relaxed);
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                slot.decision = BandwidthLimitDecision::AllowExcludedMime;
                slot.remaining_bytes = burst_bytes;
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = limit_bps;
                hdr_snap.remaining_bytes = burst_bytes;
                hdr_snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return None;
        }
        if resp_bytes == 0 || resp_bytes < inner.min_response_bytes {
            stripe
                .allowed_below_min_bytes
                .fetch_add(1, Ordering::Relaxed);
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                slot.decision = BandwidthLimitDecision::AllowBelowMinBytes;
                slot.remaining_bytes = burst_bytes;
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = limit_bps;
                hdr_snap.remaining_bytes = burst_bytes;
                hdr_snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return None;
        }
        let allow_throttle: bool = matches!(action, BandwidthAction::Throttle);
        let outcome: BucketConsumeResult = inner.consume_bytes(
            scope_idx,
            client_key,
            now_ns,
            resp_bytes,
            (limit_bps, burst_ns, allow_throttle, inner.monitor_only),
        );
        if outcome.allowed {
            stripe.allowed_within_limit.fetch_add(1, Ordering::Relaxed);
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                slot.decision = BandwidthLimitDecision::AllowWithinLimit;
                slot.remaining_bytes = outcome.remaining_bytes;
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = limit_bps;
                hdr_snap.remaining_bytes = outcome.remaining_bytes;
                hdr_snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return None;
        }
        if outcome.throttled {
            let delay_ms: u64 = outcome.wait_ns.div_ceil(NANOS_PER_MS);
            let is_mon: bool = inner.monitor_only;
            if is_mon {
                stripe
                    .monitor_only_violations
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.throttled_count.fetch_add(1, Ordering::Relaxed);
                stripe
                    .throttled_delay_ms_total
                    .fetch_add(delay_ms, Ordering::Relaxed);
            }
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                slot.decision = BandwidthLimitDecision::ThrottlePaced;
                slot.remaining_bytes = 0;
                slot.throttled_ms = slot.throttled_ms.saturating_add(delay_ms);
                if is_mon {
                    slot.monitor_only = true;
                }
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = limit_bps;
                hdr_snap.remaining_bytes = 0;
                hdr_snap.monitor_only = slot.monitor_only;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return if is_mon {
                None
            } else {
                Some(PendingAsyncAction::Throttle(outcome.wait_ns))
            };
        }
        let is_mon: bool = inner.monitor_only;
        if is_mon {
            stripe
                .monitor_only_violations
                .fetch_add(1, Ordering::Relaxed);
            let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
            mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
                slot.limit_bytes_per_sec = limit_bps;
                slot.burst_bytes = burst_bytes;
                slot.response_bytes = resp_bytes;
                if slot.client_key.is_empty() {
                    reuse_string_in_place(&mut slot.client_key, client_key);
                }
                slot.decision = BandwidthLimitDecision::RejectResponseRateExceeded;
                slot.remaining_bytes = 0;
                slot.retry_after_secs = outcome.retry_after_secs;
                slot.monitor_only = true;
                hdr_snap.decision = slot.decision;
                hdr_snap.limit_bytes_per_sec = limit_bps;
                hdr_snap.remaining_bytes = 0;
                hdr_snap.monitor_only = true;
            });
            inner.stamp_response_headers(ctx.get_mut_response(), &hdr_snap, stripe);
            return None;
        }
        stripe
            .rejected_response_rate
            .fetch_add(1, Ordering::Relaxed);
        let mut hdr_snap: BandwidthLimitSummary = BandwidthLimitSummary::default();
        mutate_summary_slot(ctx, &mut |slot: &mut BandwidthLimitSummary| {
            slot.limit_bytes_per_sec = limit_bps;
            slot.burst_bytes = burst_bytes;
            slot.response_bytes = resp_bytes;
            if slot.client_key.is_empty() {
                reuse_string_in_place(&mut slot.client_key, client_key);
            }
            slot.decision = BandwidthLimitDecision::RejectResponseRateExceeded;
            slot.remaining_bytes = 0;
            slot.retry_after_secs = outcome.retry_after_secs;
            slot.blocked = true;
            hdr_snap.decision = slot.decision;
            hdr_snap.limit_bytes_per_sec = limit_bps;
            hdr_snap.remaining_bytes = 0;
            hdr_snap.monitor_only = slot.monitor_only;
        });
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(inner.reject_status)
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
            .set_body(inner.reject_body.as_ref());
        let mut retry_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let retry_str: &str = format_u64_stack(outcome.retry_after_secs.max(1), &mut retry_buf);
        set_response_header_case_insensitive(
            response.get_mut_headers(),
            RESP_HDR_RETRY_AFTER_LOWER,
            retry_str,
        );
        inner.stamp_response_headers(response, &hdr_snap, stripe);
        None
    }

    /// Zero-future synchronous request fast path invoked by [`BandwidthLimitRequestHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active client stream providing optional peer socket address.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed immediately, or `None` to dispatch async rejection/throttle.
    #[inline]
    pub(crate) fn process_request_sync(
        &self,
        stream: &Stream,
        ctx: &mut Context,
    ) -> Option<Status> {
        let Self { inner } = self;
        let peer_addr: Option<SocketAddr> = match inner.client_key_source {
            ClientKeySource::RemoteIp | ClientKeySource::XForwardedFor => {
                stream.get_peer_addr().ok()
            }
            ClientKeySource::Global | ClientKeySource::Header(_) => None,
        };
        if let Some(action) = self.evaluate_request_in_place(ctx, peer_addr, monotonic_now_ns()) {
            set_pending_request_action(ctx, action);
            return None;
        }
        Some(Status::Continue)
    }

    /// Asynchronous request completion emitting frozen HTTP/1.1 or H2/H3 rejection or executing throttle sleep.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after sending rejection, or [`Status::Continue`] after throttle/pass.
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let action: Option<PendingAsyncAction> = match take_pending_request_action(ctx) {
            Some(staged) => Some(staged),
            None => {
                let Self { inner } = self;
                let peer_addr: Option<SocketAddr> = match inner.client_key_source {
                    ClientKeySource::RemoteIp | ClientKeySource::XForwardedFor => {
                        stream.get_peer_addr().ok()
                    }
                    ClientKeySource::Global | ClientKeySource::Header(_) => None,
                };
                self.evaluate_request_in_place(ctx, peer_addr, monotonic_now_ns())
            }
        };
        match action {
            None => Status::Continue,
            Some(PendingAsyncAction::Throttle(delay_ns)) => {
                sleep(Duration::from_nanos(delay_ns)).await;
                Status::Continue
            }
            Some(PendingAsyncAction::Reject(retry_after_secs, limit_bps)) => {
                self.send_reject(stream, ctx, retry_after_secs, limit_bps)
                    .await;
                Status::Reject
            }
        }
    }

    /// Sends a rejection response via frozen HTTP/1.1 wire frames (full or `HEAD`) or HTTP/2 and HTTP/3 framing.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    /// - `u64` - `Retry-After` interval in seconds.
    /// - `u64` - Active bandwidth limit in bytes per second.
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        retry_after_secs: u64,
        limit_bps: u64,
    ) {
        let Self { inner } = self;
        let is_h11: bool = ctx.get_request().get_version().is_http1_1();
        if is_h11 {
            let is_head: bool = ctx.get_request().get_method().is_head();
            if retry_after_secs <= 1 && limit_bps == inner.bytes_per_sec {
                let wire: &[u8] = if is_head {
                    &inner.prebuilt_reject_head_wire
                } else {
                    &inner.prebuilt_reject_wire
                };
                let _: Result<(), ResponseError> = stream.try_send(wire).await;
                return;
            }
            let dynamic_wire: Box<[u8]> = build_reject_wire_frame(
                inner.reject_status,
                (&inner.reject_content_type, &inner.reject_body),
                (retry_after_secs.max(1), limit_bps),
                (inner.emit_headers, inner.emit_action_header, is_head),
            );
            let _: Result<(), ResponseError> = stream.try_send(dynamic_wire.as_ref()).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let _: &mut Response = response
            .set_status_code(inner.reject_status)
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_ref())
            .set_body(inner.reject_body.as_ref());
        let mut retry_buf: DecimalStackBuf = [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
        let retry_str: &str = format_u64_stack(retry_after_secs.max(1), &mut retry_buf);
        set_response_header_case_insensitive(
            response.get_mut_headers(),
            RESP_HDR_RETRY_AFTER_LOWER,
            retry_str,
        );
        if inner.emit_headers {
            let mut limit_buf: DecimalStackBuf =
                [const { MaybeUninit::uninit() }; DECIMAL_STACK_CAP];
            let limit_str: &str = format_u64_stack(limit_bps, &mut limit_buf);
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                RESP_HDR_LIMIT_LOWER,
                limit_str,
            );
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                RESP_HDR_REMAINING_LOWER,
                ZERO_VALUE_STR,
            );
        }
        if inner.emit_action_header {
            set_response_header_case_insensitive(
                response.get_mut_headers(),
                RESP_HDR_ACTION_LOWER,
                ACTION_REJECTED,
            );
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Zero-future synchronous response fast path invoked by [`BandwidthLimitResponseHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active client stream providing optional peer socket address.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when no async sleep is required, or `None` to await pacing delay.
    #[inline]
    pub(crate) fn process_response_sync(
        &self,
        stream: &Stream,
        ctx: &mut Context,
    ) -> Option<Status> {
        let Self { inner } = self;
        let peer_addr: Option<SocketAddr> = match inner.client_key_source {
            ClientKeySource::RemoteIp | ClientKeySource::XForwardedFor => {
                if find_summary_ref(ctx)
                    .is_some_and(|s: &BandwidthLimitSummary| !s.get_client_key().is_empty())
                {
                    None
                } else {
                    stream.get_peer_addr().ok()
                }
            }
            ClientKeySource::Global | ClientKeySource::Header(_) => None,
        };
        if let Some(action) = self.evaluate_response_in_place(ctx, peer_addr, monotonic_now_ns()) {
            set_pending_response_action(ctx, action);
            return None;
        }
        Some(Status::Continue)
    }

    /// Asynchronous response completion executing any deferred throttle pacing delay.
    ///
    /// # Arguments
    ///
    /// - `&Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    pub(crate) async fn process_response_async(
        &self,
        stream: &Stream,
        ctx: &mut Context,
    ) -> Status {
        let action: Option<PendingAsyncAction> = match take_pending_response_action(ctx) {
            Some(staged) => Some(staged),
            None => {
                let Self { inner } = self;
                let peer_addr: Option<SocketAddr> = match inner.client_key_source {
                    ClientKeySource::RemoteIp | ClientKeySource::XForwardedFor => {
                        stream.get_peer_addr().ok()
                    }
                    ClientKeySource::Global | ClientKeySource::Header(_) => None,
                };
                self.evaluate_response_in_place(ctx, peer_addr, monotonic_now_ns())
            }
        };
        if let Some(PendingAsyncAction::Throttle(delay_ns)) = action {
            sleep(Duration::from_nanos(delay_ns)).await;
        }
        Status::Continue
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time [`BandwidthLimitStats`] snapshot.
    ///
    /// # Returns
    ///
    /// - `BandwidthLimitStats` - Summed telemetry counters across all 32 stripes.
    #[must_use]
    pub fn stats(&self) -> BandwidthLimitStats {
        let Self { inner } = self;
        let mut snap: BandwidthLimitStats = BandwidthLimitStats::default();
        for stripe in inner.telemetry_stripes.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.total_responses += stripe.total_responses.load(Ordering::Relaxed);
            snap.allowed_disabled += stripe.allowed_disabled.load(Ordering::Relaxed);
            snap.allowed_excluded += stripe.allowed_excluded.load(Ordering::Relaxed);
            snap.allowed_excluded_mime += stripe.allowed_excluded_mime.load(Ordering::Relaxed);
            snap.allowed_below_min_bytes += stripe.allowed_below_min_bytes.load(Ordering::Relaxed);
            snap.allowed_within_limit += stripe.allowed_within_limit.load(Ordering::Relaxed);
            snap.throttled_count += stripe.throttled_count.load(Ordering::Relaxed);
            snap.throttled_delay_ms_total +=
                stripe.throttled_delay_ms_total.load(Ordering::Relaxed);
            snap.rejected_request_too_large +=
                stripe.rejected_request_too_large.load(Ordering::Relaxed);
            snap.rejected_request_rate += stripe.rejected_request_rate.load(Ordering::Relaxed);
            snap.rejected_response_rate += stripe.rejected_response_rate.load(Ordering::Relaxed);
            snap.monitor_only_violations += stripe.monitor_only_violations.load(Ordering::Relaxed);
            snap.total_request_bytes += stripe.total_request_bytes.load(Ordering::Relaxed);
            snap.total_response_bytes += stripe.total_response_bytes.load(Ordering::Relaxed);
            snap.headers_written += stripe.headers_written.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper namespace.
impl BandwidthLimitPlugin {
    /// Compiles `config` and installs it as the process-wide singleton engine.
    ///
    /// # Arguments
    ///
    /// - `BandwidthLimitConfig` - Declarative plugin configuration.
    ///
    /// # Returns
    ///
    /// - `Result<BandwidthLimitEngine, BandwidthLimitError>` - Installed engine handle or error.
    pub fn init(config: BandwidthLimitConfig) -> Result<BandwidthLimitEngine, BandwidthLimitError> {
        let engine: BandwidthLimitEngine = BandwidthLimitEngine::compile(&config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_: BandwidthLimitEngine| BandwidthLimitError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the installed process-wide engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BandwidthLimitEngine>` - Installed engine handle, or `None`.
    #[must_use]
    pub fn engine() -> Option<BandwidthLimitEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Reads the [`BandwidthLimitSummary`] stashed on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<BandwidthLimitSummary>` - Cloned summary if recorded.
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<BandwidthLimitSummary> {
        read_summary_attr(ctx)
    }

    /// Marks the active request bypassed so both middleware hooks skip bandwidth shaping.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn bypass_request(ctx: &mut Context) {
        let mut summary: BandwidthLimitSummary = read_summary_attr(ctx).unwrap_or_default();
        let _: &mut BandwidthLimitSummary =
            summary.set_decision(BandwidthLimitDecision::AllowBypassed);
        let _: &mut BandwidthLimitSummary = summary.set_bypassed(true);
        let _: &mut BandwidthLimitSummary = summary.set_blocked(false);
        set_summary_attr_reusing_slot(ctx, summary);
    }

    /// Returns the aggregated [`BandwidthLimitStats`] snapshot of the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<BandwidthLimitStats>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn stats() -> Option<BandwidthLimitStats> {
        GLOBAL_ENGINE
            .get()
            .map(|engine: &BandwidthLimitEngine| engine.stats())
    }
}

/// Implements [`ServerHook`] for [`BandwidthLimitRequestHook`] (`#[request_middleware(-158)]`).
impl ServerHook for BandwidthLimitRequestHook {
    /// Creates a zero-sized request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/uninitialized, or `None` to trigger async rejection or throttle.
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(stream, ctx)
    }

    /// Executes the request hook asynchronously when wire rejection or throttle sleep is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] on enforced violation, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`BandwidthLimitResponseHook`] (`#[response_middleware(-8)]`).
impl ServerHook for BandwidthLimitResponseHook {
    /// Creates a zero-sized response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path metering response bytes and stamping bandwidth headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/rejected synchronously, or `None` to await pacing delay.
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_response_sync(stream, ctx)
    }

    /// Executes the response hook asynchronously when throttle pacing sleep is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_response_async(stream, ctx).await
    }
}
