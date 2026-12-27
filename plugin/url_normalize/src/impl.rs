use super::*;

/// Implements [`Display`] for [`UrlNormalizeError`].
impl Display for UrlNormalizeError {
    /// Formats a human-readable English validation or lifecycle error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath(raw) => write!(f, "{ERR_INVALID_PATH}{raw}"),
            Self::InvalidCacheControl(raw) => write!(f, "{ERR_INVALID_CACHE_CONTROL}{raw}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`UrlNormalizeError`].
impl Error for UrlNormalizeError {}

/// Inherent helpers for [`UrlNormalizeRedirectStatus`].
impl UrlNormalizeRedirectStatus {
    /// Returns the numeric HTTP status code (`301`, `302`, `307`, or `308`).
    ///
    /// # Returns
    ///
    /// - `u16` - HTTP redirect status code.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn status_code(self) -> u16 {
        match self {
            Self::MovedPermanently => 301,
            Self::Found => 302,
            Self::TemporaryRedirect => 307,
            Self::PermanentRedirect => 308,
        }
    }

    /// Returns the preformatted HTTP/1.1 status line ending with `\r\n`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Preformatted HTTP/1.1 status line.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) const fn status_line(self) -> &'static str {
        match self {
            Self::MovedPermanently => STATUS_LINE_301,
            Self::Found => STATUS_LINE_302,
            Self::TemporaryRedirect => STATUS_LINE_307,
            Self::PermanentRedirect => STATUS_LINE_308,
        }
    }
}

/// Inherent helpers for [`UrlNormalizeOutcome`].
impl UrlNormalizeOutcome {
    /// Returns the canonical diagnostic `X-Url-Normalized` header label for this outcome.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Lowercase diagnostic header token.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub const fn diagnostic_label(self) -> &'static str {
        match self {
            Self::AlreadyCanonical => DIAG_CANONICAL,
            Self::Rewritten => DIAG_REWRITTEN,
            Self::Redirected => DIAG_REDIRECTED,
            Self::Audited => DIAG_AUDIT,
            Self::Bypassed | Self::RejectedUnsafe => DIAG_BYPASSED,
        }
    }
}

/// Implements [`Default`] for [`UrlNormalizeConfig`] using [`UrlNormalizePreset::CanonicalRedirect`].
impl Default for UrlNormalizeConfig {
    /// Constructs the default enterprise URL normalization configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration matching [`UrlNormalizePreset::CanonicalRedirect`].
    fn default() -> Self {
        Self::from_preset(UrlNormalizePreset::CanonicalRedirect)
    }
}

/// Builder methods and presets for [`UrlNormalizeConfig`].
impl UrlNormalizeConfig {
    /// Constructs a curated [`UrlNormalizeConfig`] from a [`UrlNormalizePreset`].
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizePreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`UrlNormalizeConfig`].
    pub fn from_preset(preset: UrlNormalizePreset) -> Self {
        match preset {
            UrlNormalizePreset::CanonicalRedirect => Self {
                enabled: true,
                action: UrlNormalizeAction::Redirect,
                redirect_status: UrlNormalizeRedirectStatus::PermanentRedirect,
                redirect_methods: METHOD_MASK_SAFE_REDIRECT,
                collapse_slashes: true,
                remove_dot_segments: true,
                uppercase_percent_encoding: true,
                decode_unreserved: true,
                reject_malformed_percent: false,
                lowercase_path: false,
                trailing_slash: UrlTrailingSlashPolicy::Strip,
                sort_query_params: true,
                strip_empty_query_params: false,
                emit_diagnostic_header: false,
                redirect_cache_control: None,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            UrlNormalizePreset::SilentRewrite => Self {
                enabled: true,
                action: UrlNormalizeAction::Rewrite,
                redirect_status: UrlNormalizeRedirectStatus::PermanentRedirect,
                redirect_methods: METHOD_MASK_SAFE_REDIRECT,
                collapse_slashes: true,
                remove_dot_segments: true,
                uppercase_percent_encoding: true,
                decode_unreserved: true,
                reject_malformed_percent: false,
                lowercase_path: false,
                trailing_slash: UrlTrailingSlashPolicy::Preserve,
                sort_query_params: true,
                strip_empty_query_params: false,
                emit_diagnostic_header: false,
                redirect_cache_control: None,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            UrlNormalizePreset::StrictRfc3986 => Self {
                enabled: true,
                action: UrlNormalizeAction::Redirect,
                redirect_status: UrlNormalizeRedirectStatus::MovedPermanently,
                redirect_methods: METHOD_MASK_SAFE_REDIRECT,
                collapse_slashes: true,
                remove_dot_segments: true,
                uppercase_percent_encoding: true,
                decode_unreserved: true,
                reject_malformed_percent: true,
                lowercase_path: true,
                trailing_slash: UrlTrailingSlashPolicy::Strip,
                sort_query_params: true,
                strip_empty_query_params: true,
                emit_diagnostic_header: false,
                redirect_cache_control: None,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            UrlNormalizePreset::AuditOnly => Self {
                enabled: true,
                action: UrlNormalizeAction::AuditOnly,
                redirect_status: UrlNormalizeRedirectStatus::PermanentRedirect,
                redirect_methods: METHOD_MASK_ALL,
                collapse_slashes: true,
                remove_dot_segments: true,
                uppercase_percent_encoding: true,
                decode_unreserved: true,
                reject_malformed_percent: false,
                lowercase_path: false,
                trailing_slash: UrlTrailingSlashPolicy::Strip,
                sort_query_params: true,
                strip_empty_query_params: false,
                emit_diagnostic_header: true,
                redirect_cache_control: None,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            UrlNormalizePreset::Disabled => Self {
                enabled: false,
                action: UrlNormalizeAction::AuditOnly,
                redirect_status: UrlNormalizeRedirectStatus::PermanentRedirect,
                redirect_methods: METHOD_MASK_SAFE_REDIRECT,
                collapse_slashes: false,
                remove_dot_segments: false,
                uppercase_percent_encoding: false,
                decode_unreserved: false,
                reject_malformed_percent: false,
                lowercase_path: false,
                trailing_slash: UrlTrailingSlashPolicy::Preserve,
                sort_query_params: false,
                strip_empty_query_params: false,
                emit_diagnostic_header: false,
                redirect_cache_control: None,
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
        }
    }

    /// Sets the global enable flag.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable or disable normalization.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the normalization action (`Rewrite`, `Redirect`, or `AuditOnly`).
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizeAction` - Desired action mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_action(mut self, action: UrlNormalizeAction) -> Self {
        self.set_action(action);
        self
    }

    /// Sets the HTTP redirect status emitted in [`UrlNormalizeAction::Redirect`] mode.
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizeRedirectStatus` - Desired `3xx` redirect status.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_redirect_status(mut self, status: UrlNormalizeRedirectStatus) -> Self {
        self.set_redirect_status(status);
        self
    }

    /// Sets the HTTP method bitmask eligible for redirects.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `METHOD_BIT_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_redirect_methods(mut self, methods: u16) -> Self {
        self.set_redirect_methods(methods);
        self
    }

    /// Enables or disables consecutive duplicate slash collapsing (`//` -> `/`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Collapse duplicate slashes when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_collapse_slashes(mut self, collapse: bool) -> Self {
        self.set_collapse_slashes(collapse);
        self
    }

    /// Enables or disables RFC 3986 dot-segment resolution (`/.` and `/..`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Remove dot segments when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_remove_dot_segments(mut self, remove: bool) -> Self {
        self.set_remove_dot_segments(remove);
        self
    }

    /// Enables or disables percent-encoding hex uppercasing (`%2f` -> `%2F`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Uppercase percent-encoding hex digits when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_uppercase_percent_encoding(mut self, uppercase: bool) -> Self {
        self.set_uppercase_percent_encoding(uppercase);
        self
    }

    /// Enables or disables decoding of percent-encoded RFC 3986 unreserved bytes (`A-Za-z0-9-._~`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Decode unreserved bytes when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_decode_unreserved(mut self, decode: bool) -> Self {
        self.set_decode_unreserved(decode);
        self
    }

    /// Enables or disables `400 Bad Request` rejection on malformed `%XX` sequences.
    ///
    /// # Arguments
    ///
    /// - `bool` - Reject malformed percent-encodings when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_malformed_percent(mut self, reject: bool) -> Self {
        self.set_reject_malformed_percent(reject);
        self
    }

    /// Enables or disables ASCII lowercasing of the URL path component.
    ///
    /// # Arguments
    ///
    /// - `bool` - Lowercase ASCII path letters when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_lowercase_path(mut self, lowercase: bool) -> Self {
        self.set_lowercase_path(lowercase);
        self
    }

    /// Sets the trailing-slash normalization policy for non-root paths.
    ///
    /// # Arguments
    ///
    /// - `UrlTrailingSlashPolicy` - `Preserve`, `Add`, or `Strip`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trailing_slash(mut self, policy: UrlTrailingSlashPolicy) -> Self {
        self.set_trailing_slash(policy);
        self
    }

    /// Enables or disables lexicographical query-parameter sorting.
    ///
    /// # Arguments
    ///
    /// - `bool` - Sort query parameters when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sort_query_params(mut self, sort: bool) -> Self {
        self.set_sort_query_params(sort);
        self
    }

    /// Enables or disables stripping empty-valued query parameters.
    ///
    /// # Arguments
    ///
    /// - `bool` - Strip empty query parameters when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strip_empty_query_params(mut self, strip: bool) -> Self {
        self.set_strip_empty_query_params(strip);
        self
    }

    /// Enables or disables emitting the `X-Url-Normalized` diagnostic response header.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit diagnostic header when `true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_diagnostic_header(mut self, emit: bool) -> Self {
        self.set_emit_diagnostic_header(emit);
        self
    }

    /// Sets an optional `Cache-Control` header emitted on `3xx` redirect responses.
    ///
    /// # Arguments
    ///
    /// - `S` - `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_redirect_cache_control<S>(mut self, value: S) -> Self
    where
        S: Into<String>,
    {
        self.set_redirect_cache_control(Some(value.into()));
        self
    }

    /// Appends an exact path excluded from URL normalization.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `/`.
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

    /// Appends a segment-bounded path prefix excluded from URL normalization.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `/`.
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
}

/// Implements [`Debug`] for [`UrlNormalizeEngine`].
impl Debug for UrlNormalizeEngine {
    /// Formats a compact debug summary of the compiled engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        let exclusions: usize = inner.excluded_paths.len() + inner.excluded_prefixes.len();
        f.debug_struct(ENGINE_DEBUG_NAME)
            .field(ENGINE_DEBUG_FIELD_ENABLED, &inner.enabled)
            .field(ENGINE_DEBUG_FIELD_ACTION, &inner.action)
            .field(ENGINE_DEBUG_FIELD_EXCLUSIONS, &exclusions)
            .finish()
    }
}

/// Internal helpers for [`UrlNormalizeEngineInner`].
impl UrlNormalizeEngineInner {
    /// Checks whether `path` matches any configured exact exclusion or segment-bounded prefix exclusion.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded from normalization.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_exact_mask,
            excluded_exact_root,
            excluded_exact_min_len,
            excluded_exact_max_len,
            excluded_paths,
            excluded_prefix_mask,
            excluded_prefix_root,
            excluded_prefix_min_len,
            excluded_prefixes,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *excluded_exact_root && plen == 1 && pb[0] == BYTE_SLASH {
            return true;
        }
        if !excluded_paths.is_empty()
            && plen >= *excluded_exact_min_len
            && plen <= *excluded_exact_max_len
            && bitset_contains(excluded_exact_mask, pb[1])
            && excluded_paths.contains(path)
        {
            return true;
        }
        if *excluded_prefix_root && plen >= 1 && pb[0] == BYTE_SLASH {
            return true;
        }
        if !excluded_prefixes.is_empty()
            && plen >= *excluded_prefix_min_len
            && bitset_contains(excluded_prefix_mask, pb[1])
        {
            for prefix in excluded_prefixes.iter() {
                if matches_segment_prefix(path, prefix) {
                    return true;
                }
            }
        }
        false
    }
}

/// Core compiled RFC 3986 URL normalization engine methods.
impl UrlNormalizeEngine {
    /// Compiles and validates a [`UrlNormalizeConfig`] into an immutable [`UrlNormalizeEngine`].
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizeConfig` - Declarative URL normalization configuration.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeResult<Self>` - Compiled engine or validation error.
    pub fn compile(config: UrlNormalizeConfig) -> UrlNormalizeResult<Self> {
        let redirect_cache_control: Option<Box<str>> =
            match config.try_get_redirect_cache_control().as_deref() {
                Some(raw) => Some(validate_cache_control(raw)?),
                None => None,
            };
        let mut excluded_exact_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_exact_root: bool = false;
        let mut excluded_exact_min_len: usize = usize::MAX;
        let mut excluded_exact_max_len: usize = 0;
        let mut excluded_paths: HashSet<Box<str>> =
            HashSet::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            let norm: Box<str> = normalize_rule_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            let nlen: usize = nb.len();
            if nlen == 1 {
                excluded_exact_root = true;
            } else {
                if nlen < excluded_exact_min_len {
                    excluded_exact_min_len = nlen;
                }
                if nlen > excluded_exact_max_len {
                    excluded_exact_max_len = nlen;
                }
                bitset_set(&mut excluded_exact_mask, nb[1]);
                let _: bool = excluded_paths.insert(norm);
            }
        }
        let mut excluded_prefix_mask: ByteBitset256 = [0u64; 4];
        let mut excluded_prefix_root: bool = false;
        let mut excluded_prefix_min_len: usize = usize::MAX;
        let mut prefixes_vec: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            let norm: Box<str> = normalize_rule_path(raw)?;
            let nb: &[u8] = norm.as_bytes();
            let nlen: usize = nb.len();
            if nlen == 1 {
                excluded_prefix_root = true;
            } else {
                if nlen < excluded_prefix_min_len {
                    excluded_prefix_min_len = nlen;
                }
                bitset_set(&mut excluded_prefix_mask, nb[1]);
                prefixes_vec.push(norm.into_string());
            }
        }
        prefixes_vec.sort_by_key(|p: &String| Reverse(p.len()));
        let excluded_prefixes: Box<[Box<str>]> = prefixes_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let mut has_exclusions: bool = excluded_exact_root || excluded_prefix_root;
        if !excluded_paths.is_empty() || !excluded_prefixes.is_empty() {
            has_exclusions = true;
        }
        let exclusions: CompiledExclusions = CompiledExclusions {
            excluded_exact_mask,
            excluded_exact_root,
            excluded_exact_min_len,
            excluded_exact_max_len,
            excluded_paths,
            excluded_prefix_mask,
            excluded_prefix_root,
            excluded_prefix_min_len,
            excluded_prefixes,
            has_exclusions,
        };
        Ok(Self::build_from_config(
            &config,
            redirect_cache_control,
            exclusions,
        ))
    }

    /// Assembles a compiled [`UrlNormalizeEngine`] from pre-validated configuration and exclusions.
    ///
    /// # Arguments
    ///
    /// - `&UrlNormalizeConfig` - Source normalization policy flags.
    /// - `Option<Box<str>>` - Validated redirect `Cache-Control` header value.
    /// - `CompiledExclusions` - Validated exact and prefix exclusion tables.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled immutable engine.
    fn build_from_config(
        config: &UrlNormalizeConfig,
        redirect_cache_control: Option<Box<str>>,
        exclusions: CompiledExclusions,
    ) -> Self {
        let canonical_slot_attr: ArcAnySendSync = Arc::new(UrlNormalizeSummary {
            outcome: UrlNormalizeOutcome::AlreadyCanonical,
            original_path: String::new(),
            normalized_path: String::new(),
            redirect_location: None,
            redirect_status: None,
            path_changed: false,
            query_changed: false,
        });
        let bypassed_slot_attr: ArcAnySendSync = Arc::new(UrlNormalizeSummary {
            outcome: UrlNormalizeOutcome::Bypassed,
            original_path: String::new(),
            normalized_path: String::new(),
            redirect_location: None,
            redirect_status: None,
            path_changed: false,
            query_changed: false,
        });
        let unsafe_slot_attr: ArcAnySendSync = Arc::new(UrlNormalizeSummary {
            outcome: UrlNormalizeOutcome::RejectedUnsafe,
            original_path: String::new(),
            normalized_path: String::new(),
            redirect_location: None,
            redirect_status: None,
            path_changed: false,
            query_changed: false,
        });
        let inner: UrlNormalizeEngineInner = UrlNormalizeEngineInner {
            enabled: config.get_enabled(),
            action: config.get_action(),
            redirect_status: config.get_redirect_status(),
            redirect_methods: config.get_redirect_methods(),
            collapse_slashes: config.get_collapse_slashes(),
            remove_dot_segments: config.get_remove_dot_segments(),
            uppercase_percent_encoding: config.get_uppercase_percent_encoding(),
            decode_unreserved: config.get_decode_unreserved(),
            reject_malformed_percent: config.get_reject_malformed_percent(),
            lowercase_path: config.get_lowercase_path(),
            trailing_slash: config.get_trailing_slash(),
            sort_query_params: config.get_sort_query_params(),
            strip_empty_query_params: config.get_strip_empty_query_params(),
            emit_diagnostic_header: config.get_emit_diagnostic_header(),
            redirect_cache_control,
            excluded_exact_mask: exclusions.excluded_exact_mask,
            excluded_exact_root: exclusions.excluded_exact_root,
            excluded_exact_min_len: exclusions.excluded_exact_min_len,
            excluded_exact_max_len: exclusions.excluded_exact_max_len,
            excluded_paths: exclusions.excluded_paths,
            excluded_prefix_mask: exclusions.excluded_prefix_mask,
            excluded_prefix_root: exclusions.excluded_prefix_root,
            excluded_prefix_min_len: exclusions.excluded_prefix_min_len,
            excluded_prefixes: exclusions.excluded_prefixes,
            has_exclusions: exclusions.has_exclusions,
            canonical_slot_attr,
            bypassed_slot_attr,
            unsafe_slot_attr,
            wire_400_full: build_400_wire(false),
            wire_400_head: build_400_wire(true),
            telemetry: Box::new(from_fn(|_: usize| UrlNormalizeTelemetryStripe::default())),
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Compiles a [`UrlNormalizeEngine`] directly from a curated [`UrlNormalizePreset`].
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizePreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled engine.
    pub fn from_preset(preset: UrlNormalizePreset) -> Self {
        let config: UrlNormalizeConfig = UrlNormalizeConfig::from_preset(preset);
        let redirect_cache_control: Option<Box<str>> = config
            .try_get_redirect_cache_control()
            .as_deref()
            .map(Box::from);
        let exclusions: CompiledExclusions = CompiledExclusions {
            excluded_exact_mask: [0u64; 4],
            excluded_exact_root: false,
            excluded_exact_min_len: usize::MAX,
            excluded_exact_max_len: 0,
            excluded_paths: HashSet::new(),
            excluded_prefix_mask: [0u64; 4],
            excluded_prefix_root: false,
            excluded_prefix_min_len: usize::MAX,
            excluded_prefixes: Box::new([]),
            has_exclusions: false,
        };
        Self::build_from_config(&config, redirect_cache_control, exclusions)
    }

    /// Standalone RFC 3986 normalizer for a raw path or `path?query` URL string.
    ///
    /// Returns `Ok(None)` with zero heap allocations when `raw_url` is already canonical (or excluded/disabled),
    /// `Ok(Some(normalized))` when normalization modified the URL, or `Err(UrlNormalizeError::InvalidPath)` on unsafe/malformed input.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw path or `path?query` URL string.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeResult<Option<String>>` - Normalized URL if changed, `None` if already canonical, or error.
    pub fn normalize_url(&self, raw_url: &str) -> UrlNormalizeResult<Option<String>> {
        let Self { inner } = self;
        if !inner.enabled {
            return Ok(None);
        }
        let (path, raw_query): (&str, Option<&str>) = match raw_url.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_url, None),
        };
        if inner.is_excluded(path) {
            return Ok(None);
        }
        let path_scan: PathScanStatus = scan_path_canonical_fast(path.as_bytes(), inner);
        if path_scan == PathScanStatus::Unsafe {
            return Err(UrlNormalizeError::InvalidPath(raw_url.to_owned()));
        }
        let norm_path_opt: Option<String> = if path_scan == PathScanStatus::NeedsNormalize {
            let Some(normalized) = normalize_path_full(path, inner) else {
                return Err(UrlNormalizeError::InvalidPath(raw_url.to_owned()));
            };
            if normalized != path {
                Some(normalized)
            } else {
                None
            }
        } else {
            None
        };
        let norm_query_opt: Option<(String, bool)> = match raw_query {
            Some(q) => match normalize_raw_query(q, inner) {
                Some(res) => Some(res),
                None => return Err(UrlNormalizeError::InvalidPath(raw_url.to_owned())),
            },
            None => None,
        };
        let path_changed: bool = norm_path_opt.is_some();
        let query_changed: bool = norm_query_opt
            .as_ref()
            .is_some_and(|(_, changed): &(String, bool)| *changed);
        if !path_changed && !query_changed {
            return Ok(None);
        }
        let final_path: &str = norm_path_opt.as_deref().unwrap_or(path);
        match norm_query_opt {
            Some((q, _)) if !q.is_empty() => {
                let mut out: String = String::with_capacity(final_path.len() + 1 + q.len());
                out.push_str(final_path);
                out.push(BYTE_QUESTION as char);
                out.push_str(&q);
                Ok(Some(out))
            }
            _ => Ok(Some(final_path.to_owned())),
        }
    }

    /// Evaluates one HTTP request on `ctx`, applying `Rewrite`/`AuditOnly` in place or preparing a `Redirect`/`400` response.
    ///
    /// On the canonical fast path, completes in a single SIMD/SWAR pass with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeOutcome` - Normalization decision recorded on `ctx`.
    #[inline]
    pub fn evaluate_request(&self, ctx: &mut Context) -> UrlNormalizeOutcome {
        let (outcome, _): (UrlNormalizeOutcome, Option<Arc<[u8]>>) =
            self.evaluate_request_internal(ctx, false);
        outcome
    }

    /// Core request evaluation shared by [`Self::evaluate_request`] and [`UrlNormalizeRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    /// - `bool` - When `true`, builds a deferred HTTP/1.1 wire frame on `Redirect`/`400` rejections.
    ///
    /// # Returns
    ///
    /// - `EvalRequestOutput` - Evaluation outcome and optional deferred HTTP/1.1 wire frame.
    pub(crate) fn evaluate_request_internal(
        &self,
        ctx: &mut Context,
        stage_h1_wire: bool,
    ) -> EvalRequestOutput {
        let Self { inner } = self;
        let stripe: &UrlNormalizeTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let _: u64 = stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reuse(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.bypassed_slot_attr),
            );
            return (UrlNormalizeOutcome::Bypassed, None);
        }
        let (path_scan, excluded, query_unsafe, query_changed, method_bit, is_h1, is_head): (
            PathScanStatus,
            bool,
            bool,
            bool,
            u16,
            bool,
            bool,
        ) = {
            let req: &Request = ctx.get_request();
            let path: &str = req.get_path();
            if inner.is_excluded(path) {
                (
                    PathScanStatus::Canonical,
                    true,
                    false,
                    false,
                    0,
                    false,
                    false,
                )
            } else {
                let ps: PathScanStatus = scan_path_canonical_fast(path.as_bytes(), inner);
                let (q_unsafe, q_changed): (bool, bool) =
                    inspect_request_querys(req.get_querys(), inner);
                let mb: u16 = method_to_bit(req.get_method());
                let h1: bool = req.get_version().is_http1_1();
                let head: bool = req.get_method().is_head();
                (ps, false, q_unsafe, q_changed, mb, h1, head)
            }
        };
        if excluded {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reuse(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.bypassed_slot_attr),
            );
            return (UrlNormalizeOutcome::Bypassed, None);
        }
        if path_scan == PathScanStatus::Unsafe || query_unsafe {
            let _: u64 = stripe.rejected_unsafe.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reuse(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.unsafe_slot_attr),
            );
            let wire: Option<Arc<[u8]>> = if stage_h1_wire && is_h1 {
                Some(Arc::clone(if is_head {
                    &inner.wire_400_head
                } else {
                    &inner.wire_400_full
                }))
            } else {
                ctx.get_mut_response()
                    .set_status_code(HttpStatus::BadRequest.code())
                    .set_header(CONTENT_TYPE, REJECT_400_CONTENT_TYPE)
                    .set_body(if is_head {
                        &[] as &[u8]
                    } else {
                        REJECT_400_BODY
                    });
                None
            };
            return (UrlNormalizeOutcome::RejectedUnsafe, wire);
        }
        if path_scan == PathScanStatus::Canonical && !query_changed {
            let _: u64 = stripe.already_canonical.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reuse(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.canonical_slot_attr),
            );
            return (UrlNormalizeOutcome::AlreadyCanonical, None);
        }
        let normalized_path: String = if path_scan == PathScanStatus::NeedsNormalize {
            let Some(norm) = normalize_path_full(ctx.get_request().get_path(), inner) else {
                let _: u64 = stripe.rejected_unsafe.fetch_add(1, Ordering::Relaxed);
                set_context_attr_reuse(
                    ctx,
                    ATTR_MAP_KEY_SUMMARY,
                    Arc::clone(&inner.unsafe_slot_attr),
                );
                let wire: Option<Arc<[u8]>> = if stage_h1_wire && is_h1 {
                    Some(Arc::clone(if is_head {
                        &inner.wire_400_head
                    } else {
                        &inner.wire_400_full
                    }))
                } else {
                    ctx.get_mut_response()
                        .set_status_code(HttpStatus::BadRequest.code())
                        .set_header(CONTENT_TYPE, REJECT_400_CONTENT_TYPE)
                        .set_body(if is_head {
                            &[] as &[u8]
                        } else {
                            REJECT_400_BODY
                        });
                    None
                };
                return (UrlNormalizeOutcome::RejectedUnsafe, wire);
            };
            norm
        } else {
            ctx.get_request().get_path().clone()
        };
        let path_changed: bool = normalized_path != *ctx.get_request().get_path();
        if !path_changed && !query_changed {
            let _: u64 = stripe.already_canonical.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reuse(
                ctx,
                ATTR_MAP_KEY_SUMMARY,
                Arc::clone(&inner.canonical_slot_attr),
            );
            return (UrlNormalizeOutcome::AlreadyCanonical, None);
        }
        let original_path: String = ctx.get_request().get_path().clone();
        match inner.action {
            UrlNormalizeAction::Rewrite => {
                if path_changed {
                    ctx.get_mut_request().set_path(normalized_path.clone());
                }
                if query_changed {
                    normalize_request_querys_in_place(
                        ctx.get_mut_request().get_mut_querys(),
                        inner,
                    );
                }
                let _: u64 = stripe.rewritten.fetch_add(1, Ordering::Relaxed);
                let summary: UrlNormalizeSummary = UrlNormalizeSummary {
                    outcome: UrlNormalizeOutcome::Rewritten,
                    original_path,
                    normalized_path,
                    redirect_location: None,
                    redirect_status: None,
                    path_changed,
                    query_changed,
                };
                set_context_attr_reuse(ctx, ATTR_MAP_KEY_SUMMARY, Arc::new(summary));
                (UrlNormalizeOutcome::Rewritten, None)
            }
            UrlNormalizeAction::AuditOnly => {
                let location: String = build_canonical_location(
                    &normalized_path,
                    ctx.get_request().get_querys(),
                    inner,
                );
                let _: u64 = stripe.audited.fetch_add(1, Ordering::Relaxed);
                let summary: UrlNormalizeSummary = UrlNormalizeSummary {
                    outcome: UrlNormalizeOutcome::Audited,
                    original_path,
                    normalized_path,
                    redirect_location: Some(location),
                    redirect_status: None,
                    path_changed,
                    query_changed,
                };
                set_context_attr_reuse(ctx, ATTR_MAP_KEY_SUMMARY, Arc::new(summary));
                (UrlNormalizeOutcome::Audited, None)
            }
            UrlNormalizeAction::Redirect => {
                if (inner.redirect_methods & method_bit) == 0 {
                    let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                    set_context_attr_reuse(
                        ctx,
                        ATTR_MAP_KEY_SUMMARY,
                        Arc::clone(&inner.bypassed_slot_attr),
                    );
                    return (UrlNormalizeOutcome::Bypassed, None);
                }
                let location: String = build_canonical_location(
                    &normalized_path,
                    ctx.get_request().get_querys(),
                    inner,
                );
                let status_code: u16 = inner.redirect_status.status_code();
                let _: u64 = stripe.redirected.fetch_add(1, Ordering::Relaxed);
                let wire: Option<Arc<[u8]>> = if stage_h1_wire && is_h1 {
                    if inner.emit_diagnostic_header {
                        let _: u64 = stripe
                            .diagnostic_headers_written
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    Some(build_redirect_wire_h1(inner, &location))
                } else {
                    let resp: &mut Response = ctx.get_mut_response();
                    resp.set_status_code(usize::from(status_code))
                        .set_header(LOCATION, &location)
                        .set_header(CONTENT_LENGTH, "0")
                        .set_body(Vec::new());
                    if let Some(ref cc) = inner.redirect_cache_control {
                        resp.set_header(CACHE_CONTROL, cc.as_ref());
                    }
                    if inner.emit_diagnostic_header {
                        resp.set_header(HEADER_X_URL_NORMALIZED, DIAG_REDIRECTED);
                        let _: u64 = stripe
                            .diagnostic_headers_written
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    None
                };
                let summary: UrlNormalizeSummary = UrlNormalizeSummary {
                    outcome: UrlNormalizeOutcome::Redirected,
                    original_path,
                    normalized_path,
                    redirect_location: Some(location),
                    redirect_status: Some(status_code),
                    path_changed,
                    query_changed,
                };
                set_context_attr_reuse(ctx, ATTR_MAP_KEY_SUMMARY, Arc::new(summary));
                (UrlNormalizeOutcome::Redirected, wire)
            }
        }
    }

    /// Stamps the optional `X-Url-Normalized` diagnostic response header when enabled.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Outgoing request/response context.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) {
        let Self { inner } = self;
        if !inner.enabled || !inner.emit_diagnostic_header {
            return;
        }
        let outcome: UrlNormalizeOutcome =
            match find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<UrlNormalizeSummary>())
            {
                Some(summary) => summary.get_outcome(),
                None => return,
            };
        let label: &str = outcome.diagnostic_label();
        write_response_header_reuse(
            ctx.get_mut_response().get_mut_headers(),
            HEADER_X_URL_NORMALIZED,
            label,
        );
        let stripe: &UrlNormalizeTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let _: u64 = stripe
            .diagnostic_headers_written
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Captures a point-in-time telemetry snapshot aggregated across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeMetricsSnapshot` - Aggregated telemetry counts.
    pub fn metrics(&self) -> UrlNormalizeMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: UrlNormalizeMetricsSnapshot = UrlNormalizeMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            snap.already_canonical += stripe.already_canonical.load(Ordering::Relaxed);
            snap.rewritten += stripe.rewritten.load(Ordering::Relaxed);
            snap.redirected += stripe.redirected.load(Ordering::Relaxed);
            snap.audited += stripe.audited.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.rejected_unsafe += stripe.rejected_unsafe.load(Ordering::Relaxed);
            snap.diagnostic_headers_written +=
                stripe.diagnostic_headers_written.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and [`Context`] helpers for [`UrlNormalizePlugin`].
impl UrlNormalizePlugin {
    /// Initializes the global [`UrlNormalizeEngine`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizeConfig` - Declarative URL normalization configuration.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeResult<UrlNormalizeEngine>` - Cloned handle to the installed engine, or error.
    pub fn init(config: UrlNormalizeConfig) -> UrlNormalizeResult<UrlNormalizeEngine> {
        let engine: UrlNormalizeEngine = UrlNormalizeEngine::compile(config)?;
        GLOBAL_ENGINE
            .set(engine.clone())
            .map_err(|_| UrlNormalizeError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Initializes the global [`UrlNormalizeEngine`] once from a curated [`UrlNormalizePreset`].
    ///
    /// # Arguments
    ///
    /// - `UrlNormalizePreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `UrlNormalizeResult<UrlNormalizeEngine>` - Cloned handle to the installed engine, or error.
    pub fn init_preset(preset: UrlNormalizePreset) -> UrlNormalizeResult<UrlNormalizeEngine> {
        Self::init(UrlNormalizeConfig::from_preset(preset))
    }

    /// Reports whether the global [`UrlNormalizeEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`UrlNormalizePlugin::init`] succeeds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn is_initialized() -> bool {
        GLOBAL_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`UrlNormalizeEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<UrlNormalizeEngine>` - Engine handle when initialized.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn engine() -> Option<UrlNormalizeEngine> {
        GLOBAL_ENGINE.get().cloned()
    }

    /// Returns a point-in-time telemetry snapshot from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<UrlNormalizeMetricsSnapshot>` - Telemetry snapshot when initialized.
    pub fn metrics() -> Option<UrlNormalizeMetricsSnapshot> {
        GLOBAL_ENGINE.get().map(UrlNormalizeEngine::metrics)
    }

    /// Reads the per-request [`UrlNormalizeSummary`] recorded on `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<UrlNormalizeSummary>` - Cloned summary when present.
    pub fn get_summary(ctx: &Context) -> Option<UrlNormalizeSummary> {
        find_attr_ref(ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<UrlNormalizeSummary>())
            .cloned()
    }
}

/// Implements [`ServerHook`] for [`UrlNormalizeRequestHook`] at priority `-153`.
impl ServerHook for UrlNormalizeRequestHook {
    /// Constructs a per-request [`UrlNormalizeRequestHook`].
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

    /// Evaluates URL normalization synchronously with zero future allocation on canonical, rewritten, audited, and bypassed traffic.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when permitted; `None` when a `3xx` redirect or `400` response must be flushed asynchronously.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let (outcome, wire_opt): EvalRequestOutput = engine.evaluate_request_internal(ctx, true);
        if outcome == UrlNormalizeOutcome::Redirected
            || outcome == UrlNormalizeOutcome::RejectedUnsafe
        {
            if let Some(wire) = wire_opt {
                stash_pending_wire(ctx, wire);
            }
            return None;
        }
        Some(Status::Continue)
    }

    /// Flushes a deferred HTTP/1.1 redirect or `400` wire frame (or H2/H3 structured response) when rejecting.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted; `Status::Reject` after sending `3xx`/`400`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ENGINE.get() else {
            return Status::Continue;
        };
        if let Some(wire) = take_pending_wire(ctx) {
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        if let Some(summary) = UrlNormalizePlugin::get_summary(ctx)
            && (summary.get_outcome() == UrlNormalizeOutcome::Redirected
                || summary.get_outcome() == UrlNormalizeOutcome::RejectedUnsafe)
        {
            let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            return Status::Reject;
        }
        let (outcome, wire_opt): EvalRequestOutput = engine.evaluate_request_internal(ctx, true);
        if outcome == UrlNormalizeOutcome::Redirected
            || outcome == UrlNormalizeOutcome::RejectedUnsafe
        {
            if let Some(wire) = wire_opt {
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            } else {
                let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            }
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`UrlNormalizeResponseHook`] at priority `-13`.
impl ServerHook for UrlNormalizeResponseHook {
    /// Constructs a per-response [`UrlNormalizeResponseHook`].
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

    /// Stamps the optional `X-Url-Normalized` diagnostic response header synchronously with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_ENGINE.get() {
            engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
