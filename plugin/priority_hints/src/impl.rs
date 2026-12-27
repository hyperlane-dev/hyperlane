use super::*;

/// Human-readable error formatting for [`PriorityHintsError`].
impl Display for PriorityHintsError {
    /// Formats a [`PriorityHintsError`] into `f`.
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
            Self::InvalidUrgency(u) => write!(f, "{ERR_INVALID_URGENCY_PREFIX}{u}"),
            Self::InvalidUrgencyRange => f.write_str(ERR_INVALID_URGENCY_RANGE),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}"),
            Self::InvalidContentType(ct) => write!(f, "{ERR_INVALID_CONTENT_TYPE_PREFIX}{ct}"),
            Self::InvalidExtension(ext) => write!(f, "{ERR_INVALID_EXTENSION_PREFIX}{ext}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`PriorityHintsError`] as a standard error type.
impl Error for PriorityHintsError {}

/// Inherent conversion and classification helpers for [`PriorityClass`].
impl PriorityClass {
    /// Maps an RFC 9218 urgency level (`0..=7`) to its semantic [`PriorityClass`].
    ///
    /// # Arguments
    ///
    /// - `u8` - RFC 9218 urgency (`0..=7`).
    ///
    /// # Returns
    ///
    /// - `Self` - Corresponding semantic priority tier.
    #[inline]
    pub fn from_urgency(urgency: u8) -> Self {
        match urgency {
            0 | 1 => Self::Critical,
            2 => Self::High,
            3 => Self::Normal,
            4 | 5 => Self::Low,
            _ => Self::Background,
        }
    }

    /// Returns the default [`HttpPriority`] representing this semantic [`PriorityClass`].
    ///
    /// # Returns
    ///
    /// - `HttpPriority` - Representative RFC 9218 priority for this tier.
    #[inline]
    pub fn default_priority(self) -> HttpPriority {
        match self {
            Self::Critical => HttpPriority {
                urgency: 0,
                incremental: false,
            },
            Self::High => HttpPriority {
                urgency: 2,
                incremental: false,
            },
            Self::Normal => HttpPriority {
                urgency: 3,
                incremental: false,
            },
            Self::Low => HttpPriority {
                urgency: 5,
                incremental: true,
            },
            Self::Background => HttpPriority {
                urgency: 7,
                incremental: true,
            },
        }
    }

    /// Returns the canonical lowercase diagnostic label for this [`PriorityClass`].
    ///
    /// # Returns
    ///
    /// - `&'static str` - Static lowercase tier label (`"critical"` .. `"background"`).
    #[inline]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Critical => CLASS_LABEL_CRITICAL,
            Self::High => CLASS_LABEL_HIGH,
            Self::Normal => CLASS_LABEL_NORMAL,
            Self::Low => CLASS_LABEL_LOW,
            Self::Background => CLASS_LABEL_BACKGROUND,
        }
    }
}

/// RFC 9218 default priority (`u=3, i=false`) for [`HttpPriority`].
impl Default for HttpPriority {
    /// Constructs the RFC 9218 default priority (`u=3`, `i=false`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default priority.
    #[inline]
    fn default() -> Self {
        Self {
            urgency: PRIORITY_DEFAULT_URGENCY,
            incremental: false,
        }
    }
}

/// Display formatting emitting the canonical RFC 9218 `Priority` header value.
impl Display for HttpPriority {
    /// Formats `self` as its canonical RFC 9218 Structured Field Dictionary string.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_header_value())
    }
}

/// Inherent constructors, parser, and `O(1)` canonical formatting for [`HttpPriority`].
impl HttpPriority {
    /// Constructs a validated [`HttpPriority`] checking that `urgency <= 7`.
    ///
    /// # Arguments
    ///
    /// - `u8` - RFC 9218 urgency level (`0..=7`).
    /// - `bool` - RFC 9218 incremental delivery flag.
    ///
    /// # Returns
    ///
    /// - `Result<Self, PriorityHintsError>` - Validated priority or [`PriorityHintsError::InvalidUrgency`].
    #[inline]
    pub fn new(urgency: u8, incremental: bool) -> Result<Self, PriorityHintsError> {
        if urgency > PRIORITY_MAX_URGENCY {
            return Err(PriorityHintsError::InvalidUrgency(urgency));
        }
        Ok(Self {
            urgency,
            incremental,
        })
    }

    /// Parses an RFC 9218 `Priority` Structured Fields Dictionary header value without allocating.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Priority` header string (for example `"u=1, i"`).
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Parsed [`HttpPriority`], or `None` when malformed or out of range.
    #[inline]
    pub fn parse(raw: &str) -> Option<Self> {
        parse_priority_header(raw)
    }

    /// Returns the pre-baked static canonical RFC 9218 `Priority` header value in `O(1)` time.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical static header string (`"u=0"` .. `"u=7, i"`).
    #[inline]
    pub fn as_header_value(self) -> &'static str {
        canonical_priority_header(self)
    }

    /// Returns the semantic [`PriorityClass`] corresponding to this priority's urgency.
    ///
    /// # Returns
    ///
    /// - `PriorityClass` - Derived semantic priority tier.
    #[inline]
    pub fn class(self) -> PriorityClass {
        PriorityClass::from_urgency(self.get_urgency())
    }

    /// Returns a copy of `self` with its urgency clamped to `[min_urgency, max_urgency]`.
    ///
    /// # Arguments
    ///
    /// - `u8` - Inclusive minimum urgency (`0..=7`).
    /// - `u8` - Inclusive maximum urgency (`0..=7`).
    ///
    /// # Returns
    ///
    /// - `Self` - Clamped priority preserving the `incremental` flag.
    #[inline]
    pub fn clamp_urgency(self, min_urgency: u8, max_urgency: u8) -> Self {
        let lo: u8 = min_urgency.min(PRIORITY_MAX_URGENCY);
        let hi: u8 = max_urgency.min(PRIORITY_MAX_URGENCY).max(lo);
        Self {
            urgency: self.get_urgency().clamp(lo, hi),
            incremental: self.get_incremental(),
        }
    }
}

/// Inherent builders for [`PriorityPathRule`].
impl PriorityPathRule {
    /// Creates a segment-bounded path rule assigning `priority` to `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `'/'`.
    /// - `HttpPriority` - Server-assigned priority for matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured path rule.
    pub fn new<P>(path_prefix: P, priority: HttpPriority) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            priority,
            merge_policy: None,
            bypass: false,
        }
    }

    /// Creates a bypass path rule suppressing Priority Hints emission on `path_prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Bypass path rule.
    pub fn bypass<P>(path_prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            path_prefix: path_prefix.into(),
            priority: HttpPriority::default(),
            merge_policy: None,
            bypass: true,
        }
    }

    /// Overrides the global [`PriorityMergePolicy`] for requests matching this path rule.
    ///
    /// # Arguments
    ///
    /// - `PriorityMergePolicy` - Path-specific merge policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_merge_policy(mut self, policy: PriorityMergePolicy) -> Self {
        self.set_merge_policy(Some(policy));
        self
    }
}

/// Default RFC 9218 configuration for [`PriorityHintsConfig`].
impl Default for PriorityHintsConfig {
    /// Builds a default [`PriorityHintsConfig`] using RFC 9218 defaults (`u=3, i=false`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            default_priority: HttpPriority::default(),
            merge_policy: PriorityMergePolicy::ClientPreferred,
            min_urgency: PRIORITY_MIN_URGENCY,
            max_urgency: PRIORITY_MAX_URGENCY,
            emit_response_header: true,
            skip_if_present: true,
            merge_vary: false,
            emit_class_header: false,
            class_header_name: DEFAULT_CLASS_HEADER.to_owned(),
            auto_classify_content_type: true,
            auto_classify_extension: true,
            path_rules: Vec::new(),
            content_type_rules: Vec::new(),
            extension_rules: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`PriorityHintsConfig`].
impl PriorityHintsConfig {
    /// Sets the baseline default [`HttpPriority`].
    ///
    /// # Arguments
    ///
    /// - `HttpPriority` - Default server priority.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_priority(mut self, priority: HttpPriority) -> Self {
        self.set_default_priority(priority);
        self
    }

    /// Sets the global [`PriorityMergePolicy`].
    ///
    /// # Arguments
    ///
    /// - `PriorityMergePolicy` - Merge policy for client vs. server priority.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_merge_policy(mut self, policy: PriorityMergePolicy) -> Self {
        self.set_merge_policy(policy);
        self
    }

    /// Configures `[min_urgency, max_urgency]` clamp bounds for [`PriorityMergePolicy::ClampUrgency`].
    ///
    /// # Arguments
    ///
    /// - `u8` - Inclusive minimum urgency (`0..=7`).
    /// - `u8` - Inclusive maximum urgency (`0..=7`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_urgency_bounds(mut self, min_urgency: u8, max_urgency: u8) -> Self {
        self.set_min_urgency(min_urgency)
            .set_max_urgency(max_urgency);
        self
    }

    /// Enables or disables emitting the canonical `Priority` response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to emit the response `Priority` header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_response_header(mut self, emit: bool) -> Self {
        self.set_emit_response_header(emit);
        self
    }

    /// Configures whether an existing route-supplied `Priority` response header is preserved.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to keep route-supplied `Priority` headers untouched.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Enables or disables deduplicated `Vary: Priority` merging on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to merge `Priority` into `Vary`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_merge_vary(mut self, merge: bool) -> Self {
        self.set_merge_vary(merge);
        self
    }

    /// Enables emitting a diagnostic priority-class header using `header_name`.
    ///
    /// # Arguments
    ///
    /// - `H` - Diagnostic response header name (for example `"x-priority-class"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_class_header<H>(mut self, header_name: H) -> Self
    where
        H: Into<String>,
    {
        self.set_emit_class_header(true)
            .set_class_header_name(header_name.into());
        self
    }

    /// Enables or disables built-in `Content-Type` and file-extension auto-classification.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable `Content-Type` auto-classification.
    /// - `bool` - Enable file-extension auto-classification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_auto_classify(mut self, content_type: bool, extension: bool) -> Self {
        self.set_auto_classify_content_type(content_type)
            .set_auto_classify_extension(extension);
        self
    }

    /// Appends a segment-bounded [`PriorityPathRule`].
    ///
    /// # Arguments
    ///
    /// - `PriorityPathRule` - Path override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: PriorityPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Appends a custom `Content-Type` media prefix priority rule.
    ///
    /// # Arguments
    ///
    /// - `M` - MIME media prefix (for example `"application/grpc"`).
    /// - `HttpPriority` - Priority assigned to matching responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_content_type_rule<M>(mut self, mime_prefix: M, priority: HttpPriority) -> Self
    where
        M: Into<String>,
    {
        self.get_mut_content_type_rules()
            .push((mime_prefix.into(), priority));
        self
    }

    /// Appends a custom file-extension priority rule (with or without leading `.`).
    ///
    /// # Arguments
    ///
    /// - `E` - File extension (for example `"parquet"` or `".parquet"`).
    /// - `HttpPriority` - Priority assigned to matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_extension_rule<E>(mut self, extension: E, priority: HttpPriority) -> Self
    where
        E: Into<String>,
    {
        self.get_mut_extension_rules()
            .push((extension.into(), priority));
        self
    }
}

/// Internal hot-path evaluation helpers for [`PriorityHintsEngineInner`].
impl PriorityHintsEngineInner {
    /// Returns the active worker thread's cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&PriorityTelemetryStripe` - Calling thread's telemetry stripe.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn stripe(&self) -> &PriorityTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }

    /// Finds the longest matching segment-bounded [`CompiledPathRule`] for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledPathRule>` - Longest matching path rule, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_path_rule(&self, path: &str) -> Option<&CompiledPathRule> {
        let Self {
            path_rules,
            path_rule_mask,
            path_rule_min_len,
            path_rule_has_root,
            ..
        } = self;
        if path_rules.is_empty() {
            return None;
        }
        let pb: &[u8] = path.as_bytes();
        if !*path_rule_has_root
            && (pb.len() < *path_rule_min_len
                || (path_rule_mask[usize::from(pb[1]) >> 6] & (1u64 << (usize::from(pb[1]) & 63)))
                    == 0)
        {
            return None;
        }
        path_rules.iter().find(|rule: &&CompiledPathRule| {
            matches_segment_prefix(path, rule.path_prefix.as_str())
        })
    }

    /// Classifies `path` using custom extension rules first, then built-in web extensions when enabled.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<HttpPriority>` - Classified priority, if an extension matched.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_extension(&self, path: &str) -> Option<HttpPriority> {
        let Self {
            auto_classify_extension,
            extension_rules,
            ..
        } = self;
        if extension_rules.is_empty() && !*auto_classify_extension {
            return None;
        }
        let ext: &str = extract_path_extension(path)?;
        for (rule_ext, prio) in extension_rules.iter() {
            if ext.eq_ignore_ascii_case(rule_ext.as_str()) {
                return Some(*prio);
            }
        }
        if *auto_classify_extension {
            classify_builtin_extension(ext)
        } else {
            None
        }
    }

    /// Classifies a response `Content-Type` media type using custom rules first, then built-in MIME rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Trimmed response media type (without `;` parameters).
    ///
    /// # Returns
    ///
    /// - `Option<HttpPriority>` - Classified priority, if a MIME prefix matched.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn classify_content_type(&self, media: &str) -> Option<HttpPriority> {
        let Self {
            auto_classify_content_type,
            content_type_rules,
            ..
        } = self;
        let media_bytes: &[u8] = media.as_bytes();
        for (prefix, prio) in content_type_rules.iter() {
            let p_bytes: &[u8] = prefix.as_bytes();
            if media_bytes.len() >= p_bytes.len()
                && media_bytes[..p_bytes.len()].eq_ignore_ascii_case(p_bytes)
            {
                return Some(*prio);
            }
        }
        if *auto_classify_content_type {
            classify_builtin_content_type(media)
        } else {
            None
        }
    }

    /// Merges optional `client_priority` with `(server_priority, server_source)` under `policy`.
    ///
    /// # Arguments
    ///
    /// - `Option<HttpPriority>` - Parsed client `Priority` header, if valid.
    /// - `HttpPriority` - Server-computed baseline priority.
    /// - `PrioritySource` - Source of `server_priority`.
    /// - `PriorityMergePolicy` - Active merge policy.
    ///
    /// # Returns
    ///
    /// - `(HttpPriority, PrioritySource)` - Effective priority and its provenance.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn merge_priorities(
        &self,
        client_priority: Option<HttpPriority>,
        server_priority: HttpPriority,
        server_source: PrioritySource,
        policy: PriorityMergePolicy,
    ) -> (HttpPriority, PrioritySource) {
        let Self {
            min_urgency,
            max_urgency,
            ..
        } = self;
        match (policy, client_priority) {
            (PriorityMergePolicy::ClientPreferred, Some(client)) => {
                (client, PrioritySource::ClientHeader)
            }
            (PriorityMergePolicy::ClampUrgency, Some(client)) => (
                client.clamp_urgency(*min_urgency, *max_urgency),
                PrioritySource::ClientHeader,
            ),
            _ => (server_priority, server_source),
        }
    }
}

/// Compilation, request/response evaluation, and telemetry methods for [`PriorityHintsEngine`].
impl PriorityHintsEngine {
    /// Compiles and validates a [`PriorityHintsConfig`] into an immutable [`PriorityHintsEngine`].
    ///
    /// # Arguments
    ///
    /// - `PriorityHintsConfig` - Source RFC 9218 Priority Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, PriorityHintsError>` - Compiled engine or validation error.
    pub fn compile(config: PriorityHintsConfig) -> Result<Self, PriorityHintsError> {
        let PriorityHintsConfig {
            default_priority,
            merge_policy,
            min_urgency,
            max_urgency,
            emit_response_header,
            skip_if_present,
            merge_vary,
            emit_class_header,
            class_header_name,
            auto_classify_content_type,
            auto_classify_extension,
            path_rules,
            content_type_rules,
            extension_rules,
        } = config;
        if default_priority.get_urgency() > PRIORITY_MAX_URGENCY {
            return Err(PriorityHintsError::InvalidUrgency(
                default_priority.get_urgency(),
            ));
        }
        if min_urgency > PRIORITY_MAX_URGENCY {
            return Err(PriorityHintsError::InvalidUrgency(min_urgency));
        }
        if max_urgency > PRIORITY_MAX_URGENCY {
            return Err(PriorityHintsError::InvalidUrgency(max_urgency));
        }
        if min_urgency > max_urgency {
            return Err(PriorityHintsError::InvalidUrgencyRange);
        }
        if emit_class_header && !is_valid_header_name_simd(&class_header_name) {
            return Err(PriorityHintsError::InvalidHeaderName(class_header_name));
        }
        let mut compiled_paths: Vec<CompiledPathRule> = Vec::with_capacity(path_rules.len());
        for rule in path_rules {
            let PriorityPathRule {
                path_prefix,
                priority,
                merge_policy: rule_policy,
                bypass,
            } = rule;
            if priority.get_urgency() > PRIORITY_MAX_URGENCY {
                return Err(PriorityHintsError::InvalidUrgency(priority.get_urgency()));
            }
            let normalized: String = normalize_path_prefix(&path_prefix)?;
            compiled_paths.push(CompiledPathRule {
                path_prefix: normalized,
                priority,
                merge_policy: rule_policy,
                bypass,
            });
        }
        compiled_paths.sort_by_key(|r: &CompiledPathRule| Reverse(r.path_prefix.len()));
        let mut path_rule_mask: [u64; 4] = [0u64; 4];
        let mut path_rule_min_len: usize = usize::MAX;
        let mut path_rule_has_root: bool = false;
        let mut has_bypass_rule: bool = false;
        for rule in &compiled_paths {
            if rule.bypass {
                has_bypass_rule = true;
            }
            let pb: &[u8] = rule.path_prefix.as_bytes();
            if pb.len() <= 1 {
                path_rule_has_root = true;
            } else {
                let b: usize = usize::from(pb[1]);
                path_rule_mask[b >> 6] |= 1u64 << (b & 63);
                if pb.len() < path_rule_min_len {
                    path_rule_min_len = pb.len();
                }
            }
        }
        let mut compiled_ct: Vec<(String, HttpPriority)> =
            Vec::with_capacity(content_type_rules.len());
        for (raw_ct, prio) in content_type_rules {
            if prio.get_urgency() > PRIORITY_MAX_URGENCY {
                return Err(PriorityHintsError::InvalidUrgency(prio.get_urgency()));
            }
            let trimmed: &str = raw_ct.trim();
            let has_ws: bool = trimmed.bytes().any(|b: u8| matches!(b, b' ' | b'\t'));
            if trimmed.is_empty() || !is_valid_ascii_field_simd(trimmed.as_bytes()) || has_ws {
                return Err(PriorityHintsError::InvalidContentType(raw_ct));
            }
            compiled_ct.push((trimmed.to_ascii_lowercase(), prio));
        }
        compiled_ct.sort_by_key(|item: &(String, HttpPriority)| Reverse(item.0.len()));
        let mut compiled_ext: Vec<(String, HttpPriority)> =
            Vec::with_capacity(extension_rules.len());
        for (raw_ext, prio) in extension_rules {
            if prio.get_urgency() > PRIORITY_MAX_URGENCY {
                return Err(PriorityHintsError::InvalidUrgency(prio.get_urgency()));
            }
            let cleaned: &str = raw_ext.trim().trim_start_matches('.');
            if cleaned.is_empty()
                || !cleaned
                    .bytes()
                    .all(|b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(PriorityHintsError::InvalidExtension(raw_ext));
            }
            compiled_ext.push((cleaned.to_ascii_lowercase(), prio));
        }
        let telemetry: Box<[PriorityTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| PriorityTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(PriorityHintsEngineInner {
                default_priority,
                merge_policy,
                min_urgency,
                max_urgency,
                emit_response_header,
                skip_if_present,
                merge_vary,
                emit_class_header,
                class_header_name: class_header_name.to_ascii_lowercase(),
                auto_classify_content_type,
                auto_classify_extension,
                path_rules: compiled_paths.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                has_bypass_rule,
                content_type_rules: compiled_ct.into_boxed_slice(),
                extension_rules: compiled_ext.into_boxed_slice(),
                telemetry,
            }),
        })
    }

    /// Evaluates incoming request `Priority`, path rules, and extension classification synchronously.
    ///
    /// Stores the resolved [`PriorityDecision`] in `ctx` with keep-alive slot reuse.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `PriorityDecision` - Resolved request-phase priority decision.
    #[inline]
    pub fn apply_request(&self, ctx: &mut Context) -> PriorityDecision {
        let Self { inner } = self;
        let stripe: &PriorityTelemetryStripe = inner.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let request: &Request = ctx.get_request();
        let client_priority: Option<HttpPriority> =
            match find_request_header_back(request.get_headers(), PRIORITY_HEADER_NAME) {
                Some(raw) => match parse_priority_header(raw) {
                    Some(parsed) => {
                        stripe.client_header_parsed.fetch_add(1, Ordering::Relaxed);
                        Some(parsed)
                    }
                    None => {
                        stripe.client_header_invalid.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                },
                None => None,
            };
        let path: &str = request.get_path();
        let (server_priority, server_source, effective_policy): (
            HttpPriority,
            PrioritySource,
            PriorityMergePolicy,
        ) = if let Some(rule) = inner.match_path_rule(path) {
            stripe.path_overridden.fetch_add(1, Ordering::Relaxed);
            (
                rule.priority,
                PrioritySource::PathRule,
                rule.merge_policy.unwrap_or(inner.merge_policy),
            )
        } else if let Some(ext_prio) = inner.classify_extension(path) {
            stripe.auto_classified.fetch_add(1, Ordering::Relaxed);
            (ext_prio, PrioritySource::FileExtension, inner.merge_policy)
        } else {
            (
                inner.default_priority,
                PrioritySource::Default,
                inner.merge_policy,
            )
        };
        let (priority, source): (HttpPriority, PrioritySource) = inner.merge_priorities(
            client_priority,
            server_priority,
            server_source,
            effective_policy,
        );
        let decision: PriorityDecision = PriorityDecision {
            priority,
            class: priority.class(),
            source,
            client_priority,
        };
        put_priority_decision(ctx, decision);
        decision
    }

    /// Finalizes priority using response `Content-Type` or manual overrides and emits headers synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one response header (`Priority`, `Vary`, or class header) was written.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if inner.has_bypass_rule {
            let path: &str = ctx.get_request().get_path();
            if let Some(rule) = inner.match_path_rule(path)
                && rule.bypass
            {
                return false;
            }
        }
        let stripe: &PriorityTelemetryStripe = inner.stripe();
        let mut decision: PriorityDecision =
            get_priority_decision(ctx).unwrap_or_else(|| PriorityDecision {
                priority: inner.default_priority,
                class: inner.default_priority.class(),
                source: PrioritySource::Default,
                client_priority: None,
            });
        if decision.get_source() == PrioritySource::ManualOverride {
            stripe.manual_overridden.fetch_add(1, Ordering::Relaxed);
        } else if decision.get_source() == PrioritySource::Default
            && (!inner.content_type_rules.is_empty() || inner.auto_classify_content_type)
            && let Some(media) = extract_response_content_type(ctx.get_response().get_headers())
            && let Some(ct_prio) = inner.classify_content_type(media)
        {
            stripe.auto_classified.fetch_add(1, Ordering::Relaxed);
            let (merged_prio, merged_src): (HttpPriority, PrioritySource) = inner.merge_priorities(
                decision.try_get_client_priority(),
                ct_prio,
                PrioritySource::ContentType,
                inner.merge_policy,
            );
            decision = PriorityDecision {
                priority: merged_prio,
                class: merged_prio.class(),
                source: merged_src,
                client_priority: decision.try_get_client_priority(),
            };
            put_priority_decision(ctx, decision);
        }
        let final_priority: HttpPriority = decision.get_priority();
        let urgency_idx: usize =
            usize::from(final_priority.get_urgency().min(PRIORITY_MAX_URGENCY));
        stripe.urgency_counts[urgency_idx].fetch_add(1, Ordering::Relaxed);
        let mut mutated: bool = false;
        let response: &mut Response = ctx.get_mut_response();
        if inner.emit_response_header
            && (!inner.skip_if_present
                || !has_response_header_ci(response.get_headers(), PRIORITY_HEADER_NAME))
        {
            set_response_header_in_place(
                response,
                PRIORITY_HEADER_NAME,
                final_priority.as_header_value(),
            );
            stripe
                .response_header_emitted
                .fetch_add(1, Ordering::Relaxed);
            mutated = true;
        }
        if inner.merge_vary && merge_vary_priority(response) {
            stripe.vary_merged.fetch_add(1, Ordering::Relaxed);
            mutated = true;
        }
        if inner.emit_class_header {
            set_response_header_in_place(
                response,
                inner.class_header_name.as_str(),
                decision.get_class().as_str(),
            );
            stripe.class_header_emitted.fetch_add(1, Ordering::Relaxed);
            mutated = true;
        }
        mutated
    }

    /// Aggregates a point-in-time [`PriorityHintsMetricsSnapshot`] across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `PriorityHintsMetricsSnapshot` - Aggregated telemetry counters including per-urgency counts `0..=7`.
    pub fn metrics(&self) -> PriorityHintsMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: PriorityHintsMetricsSnapshot = PriorityHintsMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.client_header_parsed += stripe.client_header_parsed.load(Ordering::Relaxed);
            snap.client_header_invalid += stripe.client_header_invalid.load(Ordering::Relaxed);
            snap.response_header_emitted += stripe.response_header_emitted.load(Ordering::Relaxed);
            snap.vary_merged += stripe.vary_merged.load(Ordering::Relaxed);
            snap.class_header_emitted += stripe.class_header_emitted.load(Ordering::Relaxed);
            snap.path_overridden += stripe.path_overridden.load(Ordering::Relaxed);
            snap.auto_classified += stripe.auto_classified.load(Ordering::Relaxed);
            snap.manual_overridden += stripe.manual_overridden.load(Ordering::Relaxed);
            let mut u: usize = 0;
            while u < URGENCY_BUCKET_COUNT {
                snap.urgency_counts[u] += stripe.urgency_counts[u].load(Ordering::Relaxed);
                u += 1;
            }
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.client_header_parsed.store(0, Ordering::Relaxed);
            stripe.client_header_invalid.store(0, Ordering::Relaxed);
            stripe.response_header_emitted.store(0, Ordering::Relaxed);
            stripe.vary_merged.store(0, Ordering::Relaxed);
            stripe.class_header_emitted.store(0, Ordering::Relaxed);
            stripe.path_overridden.store(0, Ordering::Relaxed);
            stripe.auto_classified.store(0, Ordering::Relaxed);
            stripe.manual_overridden.store(0, Ordering::Relaxed);
            let mut u: usize = 0;
            while u < URGENCY_BUCKET_COUNT {
                stripe.urgency_counts[u].store(0, Ordering::Relaxed);
                u += 1;
            }
        }
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] handle for [`PriorityHintsPlugin`].
impl PriorityHintsPlugin {
    /// Compiles `config` and installs the global [`PriorityHintsEngine`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `PriorityHintsConfig` - RFC 9218 Priority Hints configuration.
    ///
    /// # Returns
    ///
    /// - `Result<PriorityHintsEngine, PriorityHintsError>` - Installed global engine handle or error.
    pub fn init(config: PriorityHintsConfig) -> Result<PriorityHintsEngine, PriorityHintsError> {
        let compiled: PriorityHintsEngine = PriorityHintsEngine::compile(config)?;
        let handle: PriorityHintsEngine = compiled.clone();
        PRIORITY_HINTS_ENGINE
            .set(compiled)
            .map_err(|_| PriorityHintsError::AlreadyInitialized)?;
        Ok(handle)
    }

    /// Returns the initialized global [`PriorityHintsEngine`], if [`PriorityHintsPlugin::init`] succeeded.
    ///
    /// # Returns
    ///
    /// - `Option<&'static PriorityHintsEngine>` - Active global engine, or `None`.
    #[inline]
    pub fn get() -> Option<&'static PriorityHintsEngine> {
        PRIORITY_HINTS_ENGINE.get()
    }

    /// Overrides the effective [`HttpPriority`] for the current request in `ctx` with keep-alive slot reuse.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `HttpPriority` - Explicit priority to enforce on the response.
    #[inline]
    pub fn set_priority(ctx: &mut Context, priority: HttpPriority) {
        let clamped_urgency: u8 = priority.get_urgency().min(PRIORITY_MAX_URGENCY);
        let normalized: HttpPriority = HttpPriority {
            urgency: clamped_urgency,
            incremental: priority.get_incremental(),
        };
        let client_priority: Option<HttpPriority> =
            get_priority_decision(ctx).and_then(|d: PriorityDecision| d.try_get_client_priority());
        put_priority_decision(
            ctx,
            PriorityDecision {
                priority: normalized,
                class: normalized.class(),
                source: PrioritySource::ManualOverride,
                client_priority,
            },
        );
    }

    /// Returns the effective [`HttpPriority`] stored in `ctx`, if resolved or manually set.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<HttpPriority>` - Active priority, if present.
    #[inline]
    pub fn get_priority(ctx: &Context) -> Option<HttpPriority> {
        get_priority_decision(ctx).map(|d: PriorityDecision| d.get_priority())
    }

    /// Returns the full [`PriorityDecision`] stored in `ctx`, if resolved or manually set.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<PriorityDecision>` - Stored priority decision metadata.
    #[inline]
    pub fn decision(ctx: &Context) -> Option<PriorityDecision> {
        get_priority_decision(ctx)
    }

    /// Aggregates telemetry from the global [`PriorityHintsEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<PriorityHintsMetricsSnapshot>` - Telemetry snapshot, or `None` if uninitialized.
    pub fn metrics() -> Option<PriorityHintsMetricsSnapshot> {
        Self::get().map(PriorityHintsEngine::metrics)
    }

    /// Resets telemetry on the global [`PriorityHintsEngine`], if initialized.
    pub fn reset_metrics() {
        if let Some(engine) = Self::get() {
            engine.reset_metrics();
        }
    }
}

/// Implements [`ServerHook`] for [`PriorityHintsRequestHook`] (`#[request_middleware(-126)]`).
impl ServerHook for PriorityHintsRequestHook {
    /// Constructs a per-request [`PriorityHintsRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous request fast path parsing `Priority` headers and classifying routes.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = PriorityHintsPlugin::get() {
            let _: PriorityDecision = engine.apply_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback invoking the identical zero-allocation request evaluation path.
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
    #[inline]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = PriorityHintsPlugin::get() {
            let _: PriorityDecision = engine.apply_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`PriorityHintsResponseHook`] (`#[response_middleware(-38)]`).
impl ServerHook for PriorityHintsResponseHook {
    /// Constructs a per-response [`PriorityHintsResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous response fast path emitting canonical `Priority`, `Vary`, and class headers.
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
        if let Some(engine) = PriorityHintsPlugin::get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous fallback invoking the identical zero-allocation response emission path.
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
    #[inline]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = PriorityHintsPlugin::get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
