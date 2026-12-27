use super::*;

/// Human-readable formatting for [`MimeSniffGuardError`].
impl Display for MimeSniffGuardError {
    /// Writes a descriptive English diagnostic for this configuration or lifecycle error.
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
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH_PREFIX}{path}"),
            Self::InvalidRuleName(name) => write!(f, "{ERR_INVALID_RULE_NAME_PREFIX}{name}"),
            Self::InvalidMaxInspectBytes => f.write_str(ERR_INVALID_INSPECT_LIMIT),
            Self::DuplicateRule(rule) => write!(f, "{ERR_DUPLICATE_RULE_PREFIX}{rule}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard error trait implementation for [`MimeSniffGuardError`].
impl Error for MimeSniffGuardError {}

/// Helper predicates and canonical MIME mappings for [`DetectedMimeKind`].
impl DetectedMimeKind {
    /// Reports whether this detected kind is an executable binary (`ELF`, `Mach-O`, `PE`, or `WASM`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for executable binary formats.
    #[inline]
    pub fn is_executable(self) -> bool {
        self == Self::Elf || self == Self::MachO || self == Self::PeExecutable || self == Self::Wasm
    }

    /// Reports whether this detected kind is active web markup capable of executing scripts (`HTML` or `SVG`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for [`DetectedMimeKind::HtmlScript`] or [`DetectedMimeKind::SvgXml`].
    #[inline]
    pub fn is_active_web_content(self) -> bool {
        self == Self::HtmlScript || self == Self::SvgXml
    }

    /// Returns the canonical lowercase MIME media-type string corresponding to this detected kind.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical MIME string.
    #[inline]
    pub fn canonical_mime(self) -> &'static str {
        match self {
            Self::Png => MIME_IMAGE_PNG,
            Self::Jpeg => MIME_IMAGE_JPEG,
            Self::Gif => MIME_IMAGE_GIF,
            Self::Webp => MIME_IMAGE_WEBP,
            Self::Pdf => MIME_APPLICATION_PDF,
            Self::Zip => MIME_APPLICATION_ZIP,
            Self::Gzip => MIME_APPLICATION_GZIP,
            Self::Wasm => MIME_APPLICATION_WASM,
            Self::Elf => MIME_APPLICATION_ELF,
            Self::MachO => MIME_APPLICATION_MACHO,
            Self::PeExecutable => MIME_APPLICATION_PE,
            Self::HtmlScript => MIME_TEXT_HTML,
            Self::SvgXml => MIME_IMAGE_SVG,
            Self::PlainText => MIME_TEXT_PLAIN,
            Self::Unknown => MIME_OCTET_STREAM,
        }
    }
}

/// Convenience predicates for [`MimeSniffGuardOutcome`].
impl MimeSniffGuardOutcome {
    /// Reports whether this outcome represents a `415 Unsupported Media Type` rejection.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for `RejectedPolyglot`, `RejectedExecutable`, or `RejectedMimeMismatch`.
    #[inline]
    pub fn is_rejected(self) -> bool {
        self == Self::RejectedPolyglot
            || self == Self::RejectedExecutable
            || self == Self::RejectedMimeMismatch
    }
}

/// Constructors and fluent override setters for [`MimeSniffPathRule`].
impl MimeSniffPathRule {
    /// Creates an exact-path policy override rule.
    ///
    /// # Arguments
    ///
    /// - `N` - Rule diagnostic name.
    /// - `P` - Exact normalized route path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact-path rule inheriting global toggles unless overridden.
    pub fn exact<N, P>(name: N, path: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: path.into(),
            match_kind: MimeSniffPathMatch::Exact,
            bypass: false,
            emit_nosniff: None,
            block_polyglot_uploads: None,
            block_executable_uploads: None,
            verify_response_mime: None,
            monitor_only: None,
        }
    }

    /// Creates a segment-bounded prefix policy override rule.
    ///
    /// # Arguments
    ///
    /// - `N` - Rule diagnostic name.
    /// - `P` - Segment-bounded route prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix rule inheriting global toggles unless overridden.
    pub fn prefix<N, P>(name: N, prefix: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: prefix.into(),
            match_kind: MimeSniffPathMatch::Prefix,
            bypass: false,
            emit_nosniff: None,
            block_polyglot_uploads: None,
            block_executable_uploads: None,
            verify_response_mime: None,
            monitor_only: None,
        }
    }

    /// Marks this rule as a complete bypass skipping both request and response MIME checks.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to bypass evaluation on matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_bypass(mut self, bypass: bool) -> Self {
        self.set_bypass(bypass);
        self
    }

    /// Overrides whether `X-Content-Type-Options: nosniff` is emitted on matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-path `emit_nosniff` override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_emit_nosniff(mut self, emit: bool) -> Self {
        self.set_emit_nosniff(Some(emit));
        self
    }

    /// Overrides whether polyglot uploads are blocked on matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-path `block_polyglot_uploads` override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_block_polyglot_uploads(mut self, block: bool) -> Self {
        self.set_block_polyglot_uploads(Some(block));
        self
    }

    /// Overrides whether executable uploads are blocked on matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-path `block_executable_uploads` override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_block_executable_uploads(mut self, block: bool) -> Self {
        self.set_block_executable_uploads(Some(block));
        self
    }

    /// Overrides whether response bodies are verified against declared `Content-Type` on matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-path `verify_response_mime` override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_verify_response_mime(mut self, verify: bool) -> Self {
        self.set_verify_response_mime(Some(verify));
        self
    }

    /// Overrides whether matching paths operate in non-blocking `monitor_only` mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Per-path `monitor_only` override.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    pub fn with_monitor_only(mut self, monitor: bool) -> Self {
        self.set_monitor_only(Some(monitor));
        self
    }
}

/// Default construction for [`MimeSniffGuardConfig`] matching [`MimeSniffGuardPreset::StrictUploadAndResponse`].
impl Default for MimeSniffGuardConfig {
    /// Returns the default strict upload and response MIME-sniff guard configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`MimeSniffGuardConfig`].
    fn default() -> Self {
        Self::from_preset(MimeSniffGuardPreset::StrictUploadAndResponse)
    }
}

/// Enterprise presets and fluent builders for [`MimeSniffGuardConfig`].
impl MimeSniffGuardConfig {
    /// Materializes a built-in enterprise [`MimeSniffGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `MimeSniffGuardPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Materialized [`MimeSniffGuardConfig`].
    pub fn from_preset(preset: MimeSniffGuardPreset) -> Self {
        match preset {
            MimeSniffGuardPreset::StrictUploadAndResponse => Self {
                enabled: true,
                emit_nosniff: true,
                overwrite_existing: true,
                skip_if_present: false,
                block_polyglot_uploads: true,
                block_executable_uploads: true,
                verify_response_mime: true,
                max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                monitor_only: false,
                emit_diagnostic_headers: false,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                path_rules: Vec::new(),
            },
            MimeSniffGuardPreset::NosniffHeadersOnly => Self {
                enabled: true,
                emit_nosniff: true,
                overwrite_existing: false,
                skip_if_present: true,
                block_polyglot_uploads: false,
                block_executable_uploads: false,
                verify_response_mime: false,
                max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                monitor_only: false,
                emit_diagnostic_headers: false,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                path_rules: Vec::new(),
            },
            MimeSniffGuardPreset::UploadMagicVerify => Self {
                enabled: true,
                emit_nosniff: true,
                overwrite_existing: false,
                skip_if_present: true,
                block_polyglot_uploads: true,
                block_executable_uploads: true,
                verify_response_mime: false,
                max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                monitor_only: false,
                emit_diagnostic_headers: false,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                path_rules: Vec::new(),
            },
            MimeSniffGuardPreset::AuditOnly => Self {
                enabled: true,
                emit_nosniff: true,
                overwrite_existing: false,
                skip_if_present: true,
                block_polyglot_uploads: true,
                block_executable_uploads: true,
                verify_response_mime: true,
                max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                monitor_only: true,
                emit_diagnostic_headers: true,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                path_rules: Vec::new(),
            },
            MimeSniffGuardPreset::Disabled => Self {
                enabled: false,
                emit_nosniff: false,
                overwrite_existing: false,
                skip_if_present: true,
                block_polyglot_uploads: false,
                block_executable_uploads: false,
                verify_response_mime: false,
                max_inspect_bytes: DEFAULT_MAX_INSPECT_BYTES,
                monitor_only: false,
                emit_diagnostic_headers: false,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
                path_rules: Vec::new(),
            },
        }
    }

    /// Enables or disables middleware evaluation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Master enable switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Controls whether `X-Content-Type-Options: nosniff` is stamped on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to stamp `nosniff`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_nosniff(mut self, emit: bool) -> Self {
        self.set_emit_nosniff(emit);
        self
    }

    /// Controls whether an existing `X-Content-Type-Options` header is overwritten with `nosniff`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to overwrite existing header values.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_overwrite_existing(mut self, overwrite: bool) -> Self {
        self.set_overwrite_existing(overwrite);
        self
    }

    /// Controls whether an existing `X-Content-Type-Options` header is preserved when `overwrite_existing` is `false`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to skip stamping when the header is already present.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Controls whether polyglot and MIME-confusion uploads are blocked with `415`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block polyglot uploads.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_block_polyglot_uploads(mut self, block: bool) -> Self {
        self.set_block_polyglot_uploads(block);
        self
    }

    /// Controls whether executable binary uploads (`ELF`, `Mach-O`, `PE`, `WASM`) are blocked with `415`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block executable uploads.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_block_executable_uploads(mut self, block: bool) -> Self {
        self.set_block_executable_uploads(block);
        self
    }

    /// Controls whether outgoing response bodies are verified against their declared `Content-Type`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable response MIME verification.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_verify_response_mime(mut self, verify: bool) -> Self {
        self.set_verify_response_mime(verify);
        self
    }

    /// Sets the maximum number of leading payload bytes inspected per request/response body.
    ///
    /// # Arguments
    ///
    /// - `usize` - Non-zero inspection window in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_inspect_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_inspect_bytes(max_bytes);
        self
    }

    /// Enables or disables non-blocking `monitor_only` audit mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to monitor without blocking.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_monitor_only(mut self, monitor: bool) -> Self {
        self.set_monitor_only(monitor);
        self
    }

    /// Controls whether `X-Mime-Sniff-Action` diagnostic headers are emitted on responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit diagnostic response headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_headers(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_headers(emit);
        self
    }

    /// Appends an exact path excluded from MIME-sniffing inspection and header stamping.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Appends a segment-bounded path prefix excluded from inspection and header stamping.
    ///
    /// # Arguments
    ///
    /// - `S` - Route prefix starting with `'/'`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Appends a per-path policy override rule.
    ///
    /// # Arguments
    ///
    /// - `MimeSniffPathRule` - Exact or segment-bounded prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_path_rule(mut self, rule: MimeSniffPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }
}

/// Compilation, inspection, and zero-allocation evaluation methods for [`MimeSniffGuardEngine`].
impl MimeSniffGuardEngine {
    /// Validates and compiles a [`MimeSniffGuardConfig`] into an immutable [`MimeSniffGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `MimeSniffGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `MimeSniffGuardResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: MimeSniffGuardConfig) -> MimeSniffGuardResult<Self> {
        let max_inspect_bytes: usize = config.get_max_inspect_bytes();
        if max_inspect_bytes == 0 {
            return Err(MimeSniffGuardError::InvalidMaxInspectBytes);
        }
        let default_policy: CompiledMimeSniffPolicy = CompiledMimeSniffPolicy {
            name: DEFAULT_RULE_NAME.into(),
            bypass: false,
            emit_nosniff: config.get_emit_nosniff(),
            block_polyglot_uploads: config.get_block_polyglot_uploads(),
            block_executable_uploads: config.get_block_executable_uploads(),
            verify_response_mime: config.get_verify_response_mime(),
            monitor_only: config.get_monitor_only(),
        };
        let mut policies: Vec<CompiledMimeSniffPolicy> = vec![default_policy];
        let mut exact_entries: Vec<(Box<str>, usize)> = Vec::new();
        let mut seen_exact: HashMapXxHash3_64<Box<str>, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        let mut seen_prefix: HashMapXxHash3_64<Box<str>, ()> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for rule in config.get_path_rules() {
            let name: &str = rule.get_name().as_str();
            if name.is_empty() || has_ctl_bytes(name.as_bytes()) {
                return Err(MimeSniffGuardError::InvalidRuleName(name.to_owned()));
            }
            let norm: Box<str> = normalize_path_pattern(rule.get_pattern().as_str())?;
            let policy_idx: usize = policies.len();
            policies.push(CompiledMimeSniffPolicy {
                name: name.into(),
                bypass: rule.get_bypass(),
                emit_nosniff: rule.get_emit_nosniff().unwrap_or(config.get_emit_nosniff()),
                block_polyglot_uploads: rule
                    .get_block_polyglot_uploads()
                    .unwrap_or(config.get_block_polyglot_uploads()),
                block_executable_uploads: rule
                    .get_block_executable_uploads()
                    .unwrap_or(config.get_block_executable_uploads()),
                verify_response_mime: rule
                    .get_verify_response_mime()
                    .unwrap_or(config.get_verify_response_mime()),
                monitor_only: rule.get_monitor_only().unwrap_or(config.get_monitor_only()),
            });
            match rule.get_match_kind() {
                MimeSniffPathMatch::Exact => {
                    if seen_exact.insert(norm.clone(), ()).is_some() {
                        return Err(MimeSniffGuardError::DuplicateRule(norm.into_string()));
                    }
                    exact_entries.push((norm, policy_idx));
                }
                MimeSniffPathMatch::Prefix => {
                    if seen_prefix.insert(norm.clone(), ()).is_some() {
                        return Err(MimeSniffGuardError::DuplicateRule(norm.into_string()));
                    }
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm.as_bytes().into(),
                        policy_idx,
                    });
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let (exact_rule_mask, exact_rule_min_len, exact_rule_has_root): PrefixFilterMeta =
            build_prefix_filter_meta(
                exact_entries
                    .iter()
                    .map(|(p, _): &(Box<str>, usize)| p.as_bytes()),
            );
        let (exact_small, exact_map): ExactRulePartition =
            if exact_entries.len() <= SMALL_RULE_LINEAR_THRESHOLD {
                (
                    exact_entries.into_boxed_slice(),
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
                )
            } else {
                let mut map: HashMapXxHash3_64<Box<str>, usize> =
                    HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
                for (path, idx) in exact_entries {
                    let _: Option<usize> = map.insert(path, idx);
                }
                (Box::new([]), map)
            };
        let (prefix_rule_mask, prefix_rule_min_len, prefix_rule_has_root): PrefixFilterMeta =
            build_prefix_filter_meta(
                prefix_rules
                    .iter()
                    .map(|r: &CompiledPrefixRule| r.prefix.as_ref()),
            );
        let mut excluded_paths: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw_ex in config.get_excluded_paths() {
            excluded_paths.push(normalize_path_pattern(raw_ex.as_str())?);
        }
        let mut excluded_prefixes: Vec<Box<[u8]>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw_pfx in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_path_pattern(raw_pfx.as_str())?;
            excluded_prefixes.push(norm.as_bytes().into());
        }
        let mut ex_path_slices: Vec<&[u8]> = Vec::with_capacity(excluded_paths.len());
        for p in &excluded_paths {
            ex_path_slices.push(p.as_bytes());
        }
        let (exclude_exact_mask, exclude_exact_min_len, exclude_exact_has_root): PrefixFilterMeta =
            build_prefix_filter_meta(ex_path_slices);
        let mut ex_pfx_slices: Vec<&[u8]> = Vec::with_capacity(excluded_prefixes.len());
        for p in &excluded_prefixes {
            ex_pfx_slices.push(p.as_ref());
        }
        let (exclude_prefix_mask, exclude_prefix_min_len, exclude_prefix_has_root): PrefixFilterMeta =
            build_prefix_filter_meta(ex_pfx_slices);
        let has_exclusions: bool = !excluded_paths.is_empty() || !excluded_prefixes.is_empty();
        let telemetry: Box<[MimeSniffTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| MimeSniffTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(MimeSniffGuardEngineInner {
                enabled: config.get_enabled(),
                policies: policies.into_boxed_slice(),
                exact_small,
                exact_map,
                exact_rule_mask,
                exact_rule_min_len,
                exact_rule_has_root,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                excluded_paths: excluded_paths.into_boxed_slice(),
                exclude_exact_mask,
                exclude_exact_min_len,
                exclude_exact_has_root,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                exclude_prefix_mask,
                exclude_prefix_min_len,
                exclude_prefix_has_root,
                has_exclusions,
                overwrite_existing: config.get_overwrite_existing(),
                skip_if_present: config.get_skip_if_present(),
                max_inspect_bytes,
                emit_diagnostic_headers: config.get_emit_diagnostic_headers(),
                wire_415_polyglot: build_frozen_415_pair(REJECT_415_POLYGLOT_BODY),
                wire_415_executable: build_frozen_415_pair(REJECT_415_EXECUTABLE_BODY),
                wire_415_mismatch: build_frozen_415_pair(REJECT_415_MISMATCH_BODY),
                telemetry,
            }),
        })
    }

    /// Detects the content kind of `bytes` using this engine's configured `max_inspect_bytes`.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw payload bytes.
    ///
    /// # Returns
    ///
    /// - `DetectedMimeKind` - Identified content classification.
    #[inline]
    pub fn detect_bytes(&self, bytes: &[u8]) -> DetectedMimeKind {
        let Self { inner } = self;
        detect_magic_kind(bytes, inner.max_inspect_bytes)
    }

    /// Checks whether a normalized request path is excluded via `excluded_paths` or `excluded_prefixes`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    fn is_path_excluded(&self, norm_path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        let pb: &[u8] = norm_path.as_bytes();
        if !inner.excluded_paths.is_empty()
            && may_match_prefix_filter(
                pb,
                &inner.exclude_exact_mask,
                inner.exclude_exact_min_len,
                inner.exclude_exact_has_root,
            )
        {
            for p in inner.excluded_paths.iter() {
                if p.as_ref() == norm_path {
                    return true;
                }
            }
        }
        if !inner.excluded_prefixes.is_empty()
            && may_match_prefix_filter(
                pb,
                &inner.exclude_prefix_mask,
                inner.exclude_prefix_min_len,
                inner.exclude_prefix_has_root,
            )
        {
            for pfx in inner.excluded_prefixes.iter() {
                if path_matches_prefix_segment(pb, pfx.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the active compiled policy for a normalized request path (exact first, then longest prefix, else default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `ResolvedPolicy<'_>` - Matched policy index and immutable policy reference.
    fn resolve_policy(&self, norm_path: &str) -> ResolvedPolicy<'_> {
        let Self { inner } = self;
        let pb: &[u8] = norm_path.as_bytes();
        if (!inner.exact_small.is_empty() || !inner.exact_map.is_empty())
            && may_match_prefix_filter(
                pb,
                &inner.exact_rule_mask,
                inner.exact_rule_min_len,
                inner.exact_rule_has_root,
            )
        {
            if !inner.exact_small.is_empty() {
                for (path, idx) in inner.exact_small.iter() {
                    if path.as_ref() == norm_path {
                        return (*idx, &inner.policies[*idx]);
                    }
                }
            } else if let Some(&idx) = inner.exact_map.get(norm_path) {
                return (idx, &inner.policies[idx]);
            }
        }
        if !inner.prefix_rules.is_empty()
            && may_match_prefix_filter(
                pb,
                &inner.prefix_rule_mask,
                inner.prefix_rule_min_len,
                inner.prefix_rule_has_root,
            )
        {
            for rule in inner.prefix_rules.iter() {
                if path_matches_prefix_segment(pb, rule.prefix.as_ref()) {
                    return (rule.policy_idx, &inner.policies[rule.policy_idx]);
                }
            }
        }
        (0, &inner.policies[0])
    }

    /// Inspects `body` against `declared_ct` for executable, polyglot, or concrete MIME-mismatch violations.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Payload body bytes.
    /// - `Option<&str>` - Declared `Content-Type` header value, if present.
    /// - `&CompiledMimeSniffPolicy` - Active policy flags.
    ///
    /// # Returns
    ///
    /// - `(DetectedMimeKind, bool, Option<RejectWireKind>)` - `(detected_kind, polyglot_flag, optional_violation)`.
    fn inspect_payload(
        &self,
        body: &[u8],
        declared_ct: Option<&str>,
        policy: &CompiledMimeSniffPolicy,
    ) -> (DetectedMimeKind, bool, Option<RejectWireKind>) {
        let Self { inner } = self;
        let inspect_len: usize = body.len().min(inner.max_inspect_bytes);
        let prefix: &[u8] = &body[..inspect_len];
        let detected: DetectedMimeKind = detect_magic_kind(prefix, inspect_len);
        if policy.block_executable_uploads && detected.is_executable() {
            return (detected, false, Some(RejectWireKind::Executable));
        }
        let media_type: &str = declared_ct.map_or("", extract_media_type_slice);
        if !policy.block_polyglot_uploads {
            return (detected, false, None);
        }
        if detected == DetectedMimeKind::HtmlScript && !is_declared_html(media_type) {
            return (detected, true, Some(RejectWireKind::Polyglot));
        }
        if detected == DetectedMimeKind::SvgXml
            && !is_declared_svg_or_xml(media_type)
            && !is_declared_html(media_type)
        {
            return (detected, true, Some(RejectWireKind::Polyglot));
        }
        if !media_type.is_empty() && is_declared_passive_media(media_type) {
            let embedded_polyglot: bool = contains_embedded_polyglot_tag(prefix);
            if embedded_polyglot {
                return (detected, true, Some(RejectWireKind::Polyglot));
            }
        }
        if !media_type.is_empty()
            && let Some(expected) = expected_kind_for_declared_mime(media_type)
            && detected != expected
            && detected != DetectedMimeKind::Unknown
        {
            return (detected, false, Some(RejectWireKind::Mismatch));
        }
        (detected, false, None)
    }

    /// Selects the frozen HTTP/1.1 `415` wire buffer or populates a structured HTTP/2+ `415` response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `RejectWireKind` - Violation classification.
    /// - `&CompiledMimeSniffPolicy` - Active policy flags.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<[u8]>>` - Frozen HTTP/1.1 `415` wire bytes, or `None` when structured `Response` was populated.
    fn prepare_415_rejection(
        &self,
        ctx: &mut Context,
        kind: RejectWireKind,
        policy: &CompiledMimeSniffPolicy,
    ) -> Option<Arc<[u8]>> {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let version: &HttpVersion = ctx.get_request().get_version();
        let is_http1: bool = *version == HttpVersion::Http1_1 || *version == HttpVersion::Http1_0;
        if is_http1 && !inner.emit_diagnostic_headers {
            let pair: &FrozenWirePair = match kind {
                RejectWireKind::Polyglot => &inner.wire_415_polyglot,
                RejectWireKind::Executable => &inner.wire_415_executable,
                RejectWireKind::Mismatch => &inner.wire_415_mismatch,
            };
            return Some(if is_head {
                Arc::clone(&pair.1)
            } else {
                Arc::clone(&pair.0)
            });
        }
        let (body, action): (&[u8], &str) = match kind {
            RejectWireKind::Polyglot => (REJECT_415_POLYGLOT_BODY, ACTION_BLOCKED_POLYGLOT),
            RejectWireKind::Executable => (REJECT_415_EXECUTABLE_BODY, ACTION_BLOCKED_EXECUTABLE),
            RejectWireKind::Mismatch => (REJECT_415_MISMATCH_BODY, ACTION_BLOCKED_MISMATCH),
        };
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(HttpStatus::UnsupportedMediaType.code());
        response.set_header(CONTENT_TYPE, REJECT_415_CONTENT_TYPE);
        if policy.emit_nosniff {
            response.set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
        }
        if inner.emit_diagnostic_headers {
            response.set_header(HEADER_X_MIME_SNIFF_ACTION, action);
        }
        if !is_head {
            response.set_body(body);
        }
        None
    }

    /// Evaluates an incoming request upload body against declared `Content-Type` without allocating wire vectors.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Arc<[u8]>>>` - `Ok(Status::Continue)` when allowed/bypassed/monitored, or `Err(...)` on `415`.
    pub(crate) fn evaluate_request_shared(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, Option<Arc<[u8]>>> {
        let Self { inner } = self;
        let stripe: &MimeSniffTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Bypassed,
                    detected_kind: DetectedMimeKind::Unknown,
                    rule_name: String::new(),
                    polyglot_detected: false,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        }
        let norm_path: &str = normalize_runtime_path(ctx.get_request().get_path().as_str());
        if self.is_path_excluded(norm_path) {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Bypassed,
                    detected_kind: DetectedMimeKind::Unknown,
                    rule_name: String::new(),
                    polyglot_detected: false,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        }
        let (_, policy): ResolvedPolicy<'_> = self.resolve_policy(norm_path);
        if policy.bypass {
            stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Bypassed,
                    detected_kind: DetectedMimeKind::Unknown,
                    rule_name: policy.name.as_ref().to_owned(),
                    polyglot_detected: false,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        }
        let body: &[u8] = ctx.get_request().get_body();
        if body.is_empty() || (!policy.block_polyglot_uploads && !policy.block_executable_uploads) {
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Allowed,
                    detected_kind: DetectedMimeKind::Unknown,
                    rule_name: policy.name.as_ref().to_owned(),
                    polyglot_detected: false,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        }
        let declared_ct: Option<&str> = find_request_content_type(ctx.get_request().get_headers());
        let (detected_kind, polyglot_detected, violation): (
            DetectedMimeKind,
            bool,
            Option<RejectWireKind>,
        ) = self.inspect_payload(body, declared_ct, policy);
        let Some(kind) = violation else {
            stripe.uploads_allowed.fetch_add(1, Ordering::Relaxed);
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Allowed,
                    detected_kind,
                    rule_name: policy.name.as_ref().to_owned(),
                    polyglot_detected: false,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        };
        if policy.monitor_only {
            stripe.monitored.fetch_add(1, Ordering::Relaxed);
            store_summary_reusing_slot(
                ctx,
                MimeSniffGuardSummary {
                    outcome: MimeSniffGuardOutcome::Monitored,
                    detected_kind,
                    rule_name: policy.name.as_ref().to_owned(),
                    polyglot_detected,
                    nosniff_stamped: false,
                },
            );
            return Ok(Status::Continue);
        }
        let outcome: MimeSniffGuardOutcome = match kind {
            RejectWireKind::Polyglot => {
                stripe.blocked_polyglot.fetch_add(1, Ordering::Relaxed);
                MimeSniffGuardOutcome::RejectedPolyglot
            }
            RejectWireKind::Executable => {
                stripe.blocked_executable.fetch_add(1, Ordering::Relaxed);
                MimeSniffGuardOutcome::RejectedExecutable
            }
            RejectWireKind::Mismatch => {
                stripe.blocked_mime_mismatch.fetch_add(1, Ordering::Relaxed);
                MimeSniffGuardOutcome::RejectedMimeMismatch
            }
        };
        store_summary_reusing_slot(
            ctx,
            MimeSniffGuardSummary {
                outcome,
                detected_kind,
                rule_name: policy.name.as_ref().to_owned(),
                polyglot_detected,
                nosniff_stamped: policy.emit_nosniff,
            },
        );
        Err(self.prepare_415_rejection(ctx, kind, policy))
    }

    /// Evaluates incoming request upload payloads against declared `Content-Type`.
    ///
    /// Returns `Ok(Status::Continue)` when allowed, bypassed, or monitored, or `Err(Option<Vec<u8>>)`
    /// carrying frozen HTTP/1.1 `415` wire bytes (or `None` when structured `Response` was populated).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Vec<u8>>>` - Continuation or `415` rejection payload.
    pub fn evaluate_request(&self, ctx: &mut Context) -> Result<Status, Option<Vec<u8>>> {
        self.evaluate_request_shared(ctx)
            .map_err(|opt: Option<Arc<[u8]>>| opt.map(|wire: Arc<[u8]>| wire.to_vec()))
    }

    /// Stamps `X-Content-Type-Options: nosniff`, optionally verifies response body MIME, and writes diagnostic headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `X-Content-Type-Options: nosniff` was written onto the response.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if !inner.enabled {
            return false;
        }
        let norm_path: &str = normalize_runtime_path(ctx.get_request().get_path().as_str());
        if self.is_path_excluded(norm_path) {
            return false;
        }
        let (_, policy): ResolvedPolicy<'_> = self.resolve_policy(norm_path);
        if policy.bypass {
            return false;
        }
        let stripe: &MimeSniffTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let mut response_mismatch: bool = false;
        let mut resp_detected: DetectedMimeKind = DetectedMimeKind::Unknown;
        let mut resp_polyglot: bool = false;
        if policy.verify_response_mime && !ctx.get_response().get_body().is_empty() {
            let declared_resp_ct: Option<&str> =
                find_response_content_type(ctx.get_response().get_headers());
            let body: &[u8] = ctx.get_response().get_body();
            let (kind, poly, viol): (DetectedMimeKind, bool, Option<RejectWireKind>) =
                self.inspect_payload(body, declared_resp_ct, policy);
            resp_detected = kind;
            resp_polyglot = poly;
            if viol.is_some() {
                response_mismatch = true;
                stripe
                    .response_mime_mismatches
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
        let mut nosniff_written: bool = false;
        if policy.emit_nosniff && !policy.monitor_only {
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            nosniff_written = write_response_header(
                headers,
                HEADER_X_CONTENT_TYPE_OPTIONS,
                VALUE_NOSNIFF,
                inner.overwrite_existing,
                inner.skip_if_present,
            );
            if nosniff_written {
                stripe.nosniff_stamped.fetch_add(1, Ordering::Relaxed);
            }
        }
        let prior_summary: Option<MimeSniffGuardSummary> = MimeSniffGuardPlugin::get_summary(ctx);
        let final_outcome: MimeSniffGuardOutcome = if response_mismatch {
            if policy.monitor_only {
                MimeSniffGuardOutcome::Monitored
            } else {
                MimeSniffGuardOutcome::ResponseMimeMismatch
            }
        } else if let Some(ref prior) = prior_summary {
            if prior.get_outcome().is_rejected()
                || prior.get_outcome() == MimeSniffGuardOutcome::Monitored
            {
                prior.get_outcome()
            } else if nosniff_written {
                MimeSniffGuardOutcome::NosniffStamped
            } else {
                prior.get_outcome()
            }
        } else if nosniff_written {
            MimeSniffGuardOutcome::NosniffStamped
        } else if policy.monitor_only {
            MimeSniffGuardOutcome::Monitored
        } else {
            MimeSniffGuardOutcome::Allowed
        };
        let final_detected: DetectedMimeKind = if resp_detected != DetectedMimeKind::Unknown {
            resp_detected
        } else {
            prior_summary.as_ref().map_or(
                DetectedMimeKind::Unknown,
                MimeSniffGuardSummary::get_detected_kind,
            )
        };
        let final_polyglot: bool = resp_polyglot
            || prior_summary
                .as_ref()
                .is_some_and(MimeSniffGuardSummary::get_polyglot_detected);
        if inner.emit_diagnostic_headers {
            let action: &str = action_label_for_outcome(final_outcome);
            let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
            let _: bool =
                write_response_header(headers, HEADER_X_MIME_SNIFF_ACTION, action, true, false);
        }
        store_summary_reusing_slot(
            ctx,
            MimeSniffGuardSummary {
                outcome: final_outcome,
                detected_kind: final_detected,
                rule_name: policy.name.as_ref().to_owned(),
                polyglot_detected: final_polyglot,
                nosniff_stamped: nosniff_written,
            },
        );
        nosniff_written
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `MimeSniffGuardMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> MimeSniffGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: MimeSniffGuardMetricsSnapshot = MimeSniffGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.uploads_allowed += stripe.uploads_allowed.load(Ordering::Relaxed);
            snap.blocked_polyglot += stripe.blocked_polyglot.load(Ordering::Relaxed);
            snap.blocked_executable += stripe.blocked_executable.load(Ordering::Relaxed);
            snap.blocked_mime_mismatch += stripe.blocked_mime_mismatch.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.nosniff_stamped += stripe.nosniff_stamped.load(Ordering::Relaxed);
            snap.response_mime_mismatches +=
                stripe.response_mime_mismatches.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_requests.store(0, Ordering::Relaxed);
            stripe.uploads_allowed.store(0, Ordering::Relaxed);
            stripe.blocked_polyglot.store(0, Ordering::Relaxed);
            stripe.blocked_executable.store(0, Ordering::Relaxed);
            stripe.blocked_mime_mismatch.store(0, Ordering::Relaxed);
            stripe.monitored.store(0, Ordering::Relaxed);
            stripe.nosniff_stamped.store(0, Ordering::Relaxed);
            stripe.response_mime_mismatches.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller, standalone detector, and [`Context`] inspection APIs for [`MimeSniffGuardPlugin`].
impl MimeSniffGuardPlugin {
    /// Compiles `config` and installs it as the process-wide global [`MimeSniffGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `MimeSniffGuardConfig` - Declarative MIME-sniff guard configuration.
    ///
    /// # Returns
    ///
    /// - `MimeSniffGuardResult<MimeSniffGuardEngine>` - Cloned handle to the installed engine, or an error.
    pub fn init(config: MimeSniffGuardConfig) -> MimeSniffGuardResult<MimeSniffGuardEngine> {
        let engine: MimeSniffGuardEngine = MimeSniffGuardEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-compiled [`MimeSniffGuardEngine`] as the global engine.
    ///
    /// # Arguments
    ///
    /// - `MimeSniffGuardEngine` - Pre-compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `MimeSniffGuardResult<()>` - `Ok(())` on first initialization, or [`MimeSniffGuardError::AlreadyInitialized`].
    pub fn init_with_engine(engine: MimeSniffGuardEngine) -> MimeSniffGuardResult<()> {
        GLOBAL_MIME_SNIFF_ENGINE
            .set(engine)
            .map_err(|_: MimeSniffGuardEngine| MimeSniffGuardError::AlreadyInitialized)
    }

    /// Reports whether the global [`MimeSniffGuardEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`MimeSniffGuardPlugin::init`] succeeds.
    pub fn is_initialized() -> bool {
        GLOBAL_MIME_SNIFF_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`MimeSniffGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<MimeSniffGuardEngine>` - Installed global engine handle, or `None`.
    pub fn engine() -> Option<MimeSniffGuardEngine> {
        GLOBAL_MIME_SNIFF_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<MimeSniffGuardMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<MimeSniffGuardMetricsSnapshot> {
        GLOBAL_MIME_SNIFF_ENGINE
            .get()
            .map(MimeSniffGuardEngine::metrics)
    }

    /// Detects the [`DetectedMimeKind`] of `bytes` inspecting up to `max_inspect_bytes` leading bytes.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw payload bytes.
    /// - `usize` - Maximum leading byte count inspected.
    ///
    /// # Returns
    ///
    /// - `DetectedMimeKind` - Identified content kind.
    #[inline]
    pub fn detect_bytes(bytes: &[u8], max_inspect_bytes: usize) -> DetectedMimeKind {
        detect_magic_kind(bytes, max_inspect_bytes)
    }

    /// Reads the [`MimeSniffGuardSummary`] recorded on `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<MimeSniffGuardSummary>` - Cloned evaluation summary, or `None`.
    pub fn get_summary(ctx: &Context) -> Option<MimeSniffGuardSummary> {
        let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
        if attrs.is_empty() {
            return None;
        }
        if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            for (k, v) in attrs.iter() {
                if k.as_str() == ATTR_SUMMARY_MAP_KEY {
                    return v.downcast_ref::<MimeSniffGuardSummary>().cloned();
                }
            }
            return None;
        }
        attrs
            .get(ATTR_SUMMARY_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<MimeSniffGuardSummary>())
            .cloned()
    }
}

/// Implements [`ServerHook`] for [`MimeSniffGuardRequestHook`] (`#[request_middleware(-154)]`).
impl ServerHook for MimeSniffGuardRequestHook {
    /// Synchronously evaluates upload polyglot and executable guards with zero future overhead unless flushing HTTP/1.1 `415`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush frozen HTTP/1.1 `415` asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_MIME_SNIFF_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request_shared(ctx) {
            Ok(status) => Some(status),
            Err(None) => Some(Status::Reject),
            Err(Some(wire)) => {
                store_pending_415_reusing_slot(ctx, wire);
                None
            }
        }
    }

    /// Constructs [`MimeSniffGuardRequestHook`], consuming any deferred HTTP/1.1 `415` wire buffer staged by `try_handle_sync`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request hook.
    async fn new(_stream: &mut Stream, ctx: &mut Context) -> Self {
        if let Some(wire) = take_pending_415(ctx) {
            return Self {
                reject_wire: Some(wire),
            };
        }
        let Some(engine) = GLOBAL_MIME_SNIFF_ENGINE.get() else {
            return Self { reject_wire: None };
        };
        match engine.evaluate_request_shared(ctx) {
            Err(Some(wire)) => Self {
                reject_wire: Some(wire),
            },
            _ => Self { reject_wire: None },
        }
    }

    /// Writes a prebuilt frozen HTTP/1.1 `415 Unsupported Media Type` response and rejects the pipeline when needed.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when `415` was emitted, otherwise `Status::Continue`.
    async fn handle(self, stream: &mut Stream, _ctx: &mut Context) -> Status {
        let Self { reject_wire } = self;
        let Some(wire) = reject_wire else {
            return Status::Continue;
        };
        let _: Result<(), ResponseError> = stream.try_send(&*wire).await;
        let _: Result<(), ResponseError> = stream.try_flush().await;
        Status::Reject
    }
}

/// Implements [`ServerHook`] for [`MimeSniffGuardResponseHook`] (`#[response_middleware(-12)]`).
impl ServerHook for MimeSniffGuardResponseHook {
    /// Synchronously stamps `X-Content-Type-Options: nosniff` and optionally verifies outgoing response MIME.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_MIME_SNIFF_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`MimeSniffGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Fallback async response handler delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
