use super::*;

/// Header value helpers for [`CoopPolicy`].
impl CoopPolicy {
    /// Returns the canonical W3C header string for this COOP policy.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical `Cross-Origin-Opener-Policy` value.
    #[inline(always)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeNone => COOP_UNSAFE_NONE,
            Self::SameOriginAllowPopups => COOP_SAME_ORIGIN_ALLOW_POPUPS,
            Self::SameOrigin => COOP_SAME_ORIGIN,
        }
    }
}

/// Header value helpers for [`CoepPolicy`].
impl CoepPolicy {
    /// Returns the canonical W3C header string for this COEP policy.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical `Cross-Origin-Embedder-Policy` value.
    #[inline(always)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsafeNone => COEP_UNSAFE_NONE,
            Self::RequireCorp => COEP_REQUIRE_CORP,
            Self::Credentialless => COEP_CREDENTIALLESS,
        }
    }
}

/// Header value helpers for [`CorpPolicy`].
impl CorpPolicy {
    /// Returns the canonical W3C header string for this CORP policy.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical `Cross-Origin-Resource-Policy` value.
    #[inline(always)]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SameSite => CORP_SAME_SITE,
            Self::SameOrigin => CORP_SAME_ORIGIN,
            Self::CrossOrigin => CORP_CROSS_ORIGIN,
        }
    }
}

/// Implements [`Display`] for [`PermissionsPolicyError`].
impl Display for PermissionsPolicyError {
    /// Formats a human-readable configuration or initialization error message.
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
            Self::InvalidDirective(name) => {
                f.write_str(ERR_INVALID_DIRECTIVE_PREFIX)?;
                f.write_str(name)
            }
            Self::InvalidOrigin(origin) => {
                f.write_str(ERR_INVALID_ORIGIN_PREFIX)?;
                f.write_str(origin)
            }
            Self::InvalidDocumentPolicy => f.write_str(ERR_INVALID_DOCUMENT_POLICY),
            Self::InvalidPath(path) => {
                f.write_str(ERR_INVALID_PATH_PREFIX)?;
                f.write_str(path)
            }
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`PermissionsPolicyError`].
impl Error for PermissionsPolicyError {}

/// Implements [`Default`] for [`PermissionsPolicyBundle`] returning [`PermissionsPolicyPreset::Standard`].
impl Default for PermissionsPolicyBundle {
    /// Returns the [`PermissionsPolicyPreset::Standard`] enterprise baseline bundle.
    ///
    /// # Returns
    ///
    /// - `Self` - Standard browser-sandbox policy bundle.
    fn default() -> Self {
        Self::from_preset(PermissionsPolicyPreset::Standard)
    }
}

/// Constructors and fluent builders for [`PermissionsPolicyBundle`].
impl PermissionsPolicyBundle {
    /// Constructs a [`PermissionsPolicyBundle`] from a built-in [`PermissionsPolicyPreset`].
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyPreset` - Built-in browser-sandbox preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-populated policy bundle ready for customization.
    #[must_use]
    pub fn from_preset(preset: PermissionsPolicyPreset) -> Self {
        match preset {
            PermissionsPolicyPreset::Strict => Self {
                directives: vec![
                    (PermissionsFeature::Camera, PermissionsAllowlist::None),
                    (PermissionsFeature::Microphone, PermissionsAllowlist::None),
                    (PermissionsFeature::Geolocation, PermissionsAllowlist::None),
                    (PermissionsFeature::Payment, PermissionsAllowlist::None),
                    (PermissionsFeature::Usb, PermissionsAllowlist::None),
                    (PermissionsFeature::Fullscreen, PermissionsAllowlist::None),
                    (PermissionsFeature::Autoplay, PermissionsAllowlist::None),
                    (
                        PermissionsFeature::ClipboardRead,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::ClipboardWrite,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::DisplayCapture,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::Accelerometer,
                        PermissionsAllowlist::None,
                    ),
                    (PermissionsFeature::Gyroscope, PermissionsAllowlist::None),
                    (PermissionsFeature::Magnetometer, PermissionsAllowlist::None),
                    (
                        PermissionsFeature::BrowsingTopics,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::InterestCohort,
                        PermissionsAllowlist::None,
                    ),
                ],
                coop: Some(CoopPolicy::SameOrigin),
                coep: None,
                corp: Some(CorpPolicy::SameOrigin),
                origin_agent_cluster: true,
                document_policy: None,
                skip_headers: false,
            },
            PermissionsPolicyPreset::Standard => Self {
                directives: vec![
                    (PermissionsFeature::Camera, PermissionsAllowlist::None),
                    (PermissionsFeature::Microphone, PermissionsAllowlist::None),
                    (PermissionsFeature::Geolocation, PermissionsAllowlist::None),
                    (PermissionsFeature::Payment, PermissionsAllowlist::None),
                    (PermissionsFeature::Usb, PermissionsAllowlist::None),
                    (
                        PermissionsFeature::Fullscreen,
                        PermissionsAllowlist::SelfOnly,
                    ),
                    (PermissionsFeature::Autoplay, PermissionsAllowlist::SelfOnly),
                    (
                        PermissionsFeature::ClipboardRead,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::ClipboardWrite,
                        PermissionsAllowlist::SelfOnly,
                    ),
                    (
                        PermissionsFeature::DisplayCapture,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::Accelerometer,
                        PermissionsAllowlist::None,
                    ),
                    (PermissionsFeature::Gyroscope, PermissionsAllowlist::None),
                    (PermissionsFeature::Magnetometer, PermissionsAllowlist::None),
                    (
                        PermissionsFeature::BrowsingTopics,
                        PermissionsAllowlist::None,
                    ),
                    (
                        PermissionsFeature::InterestCohort,
                        PermissionsAllowlist::None,
                    ),
                ],
                coop: Some(CoopPolicy::SameOriginAllowPopups),
                coep: None,
                corp: Some(CorpPolicy::SameSite),
                origin_agent_cluster: true,
                document_policy: None,
                skip_headers: false,
            },
            PermissionsPolicyPreset::CrossOriginIsolated => {
                Self::from_preset(PermissionsPolicyPreset::Standard)
                    .with_coop(Some(CoopPolicy::SameOrigin))
                    .with_coep(Some(CoepPolicy::RequireCorp))
                    .with_corp(Some(CorpPolicy::SameOrigin))
                    .with_origin_agent_cluster(true)
            }
        }
    }

    /// Constructs an empty policy bundle with no directives or isolation headers set.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty [`PermissionsPolicyBundle`].
    #[must_use]
    pub fn empty() -> Self {
        Self {
            directives: Vec::new(),
            coop: None,
            coep: None,
            corp: None,
            origin_agent_cluster: false,
            document_policy: None,
            skip_headers: false,
        }
    }

    /// Constructs a skip-only bundle that suppresses all sandbox headers for matching path prefixes.
    ///
    /// # Returns
    ///
    /// - `Self` - Skip bundle (`skip_headers = true`).
    #[must_use]
    pub fn skip() -> Self {
        Self {
            directives: Vec::new(),
            coop: None,
            coep: None,
            corp: None,
            origin_agent_cluster: false,
            document_policy: None,
            skip_headers: true,
        }
    }

    /// Appends or overrides one `(PermissionsFeature, PermissionsAllowlist)` directive.
    ///
    /// # Arguments
    ///
    /// - `PermissionsFeature` - Feature directive identifier.
    /// - `PermissionsAllowlist` - Allowlist assigned to `feature`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_directive(
        mut self,
        feature: PermissionsFeature,
        allowlist: PermissionsAllowlist,
    ) -> Self {
        self.get_mut_directives().push((feature, allowlist));
        self
    }

    /// Replaces the entire `Permissions-Policy` directive list.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of `(PermissionsFeature, PermissionsAllowlist)` pairs.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_directives<I>(mut self, directives: I) -> Self
    where
        I: IntoIterator<Item = (PermissionsFeature, PermissionsAllowlist)>,
    {
        self.set_directives(directives.into_iter().collect());
        self
    }

    /// Sets the `Cross-Origin-Opener-Policy` (`COOP`) header policy.
    ///
    /// # Arguments
    ///
    /// - `Option<CoopPolicy>` - COOP value, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_coop(mut self, coop: Option<CoopPolicy>) -> Self {
        self.set_coop(coop);
        self
    }

    /// Sets the `Cross-Origin-Embedder-Policy` (`COEP`) header policy.
    ///
    /// # Arguments
    ///
    /// - `Option<CoepPolicy>` - COEP value, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_coep(mut self, coep: Option<CoepPolicy>) -> Self {
        self.set_coep(coep);
        self
    }

    /// Sets the `Cross-Origin-Resource-Policy` (`CORP`) header policy.
    ///
    /// # Arguments
    ///
    /// - `Option<CorpPolicy>` - CORP value, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_corp(mut self, corp: Option<CorpPolicy>) -> Self {
        self.set_corp(corp);
        self
    }

    /// Enables or disables emitting `Origin-Agent-Cluster: ?1`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `Origin-Agent-Cluster: ?1`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_origin_agent_cluster(mut self, enabled: bool) -> Self {
        self.set_origin_agent_cluster(enabled);
        self
    }

    /// Sets an optional `Document-Policy` response header value.
    ///
    /// # Arguments
    ///
    /// - `Option<S>` - Printable ASCII `Document-Policy` string, or `None` to omit.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated bundle.
    #[must_use]
    pub fn with_document_policy<S>(mut self, policy: Option<S>) -> Self
    where
        S: Into<String>,
    {
        self.set_document_policy(policy.map(Into::into));
        self
    }
}

/// Constructor for [`PathPolicyOverride`].
impl PathPolicyOverride {
    /// Creates a segment-bounded path-prefix override pairing `prefix` with `policy`.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'` (for example `"/embed"`).
    /// - `PermissionsPolicyBundle` - Override policy bundle.
    ///
    /// # Returns
    ///
    /// - `Self` - Path override entry.
    #[must_use]
    pub fn new<S>(prefix: S, policy: PermissionsPolicyBundle) -> Self
    where
        S: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            policy,
        }
    }
}

/// Implements [`Default`] for [`FetchMetadataConfig`].
impl Default for FetchMetadataConfig {
    /// Returns a disabled default Fetch Metadata guard following the W3C Resource Isolation Policy defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`FetchMetadataConfig`].
    fn default() -> Self {
        Self {
            enabled: false,
            allow_same_origin: true,
            allow_same_site: true,
            allow_none: true,
            allow_top_level_navigation_get: true,
            allow_missing_header: true,
            trusted_origins: Vec::new(),
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_methods: Vec::new(),
            rejected_body: DEFAULT_FETCH_METADATA_REJECTED_BODY.to_owned(),
        }
    }
}

/// Fluent builders for [`FetchMetadataConfig`].
impl FetchMetadataConfig {
    /// Enables or disables Fetch Metadata request guard evaluation.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable Fetch Metadata inspection.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Configures whether `Sec-Fetch-Site: same-origin` requests are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow `same-origin`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_same_origin(mut self, allow: bool) -> Self {
        self.set_allow_same_origin(allow);
        self
    }

    /// Configures whether `Sec-Fetch-Site: same-site` requests are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow `same-site`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_same_site(mut self, allow: bool) -> Self {
        self.set_allow_same_site(allow);
        self
    }

    /// Configures whether `Sec-Fetch-Site: none` direct navigations are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow `none`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_none(mut self, allow: bool) -> Self {
        self.set_allow_none(allow);
        self
    }

    /// Configures whether top-level `GET` navigations (`Sec-Fetch-Mode: navigate`) are permitted cross-site.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow top-level `GET` navigations.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_top_level_navigation_get(mut self, allow: bool) -> Self {
        self.set_allow_top_level_navigation_get(allow);
        self
    }

    /// Configures whether non-browser requests omitting `Sec-Fetch-Site` are permitted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to allow requests without `Sec-Fetch-Site`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_missing_header(mut self, allow: bool) -> Self {
        self.set_allow_missing_header(allow);
        self
    }

    /// Sets trusted cross-site `Origin` header values explicitly allowed by the Fetch Metadata guard.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of `http(s)://...` origin strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_origins<I, S>(mut self, origins: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let list: Vec<String> = origins.into_iter().map(Into::into).collect();
        self.set_trusted_origins(list);
        self
    }

    /// Sets exact request paths excluded from Fetch Metadata enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `'/'`.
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
        let list: Vec<String> = paths.into_iter().map(Into::into).collect();
        self.set_excluded_paths(list);
        self
    }

    /// Sets segment-bounded path prefixes excluded from Fetch Metadata enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path prefixes starting with `'/'`.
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
        let list: Vec<String> = prefixes.into_iter().map(Into::into).collect();
        self.set_excluded_prefixes(list);
        self
    }

    /// Sets HTTP methods excluded from Fetch Metadata enforcement.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of excluded HTTP methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        let list: Vec<Method> = methods.into_iter().collect();
        self.set_excluded_methods(list);
        self
    }

    /// Sets the plain-text response body emitted on `403 Forbidden` Fetch Metadata rejections.
    ///
    /// # Arguments
    ///
    /// - `S` - Plain-text rejection body.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rejected_body<S>(mut self, body: S) -> Self
    where
        S: Into<String>,
    {
        self.set_rejected_body(body.into());
        self
    }
}

/// Implements [`Default`] for [`PermissionsPolicyConfig`].
impl Default for PermissionsPolicyConfig {
    /// Returns a production-ready default configuration using [`PermissionsPolicyPreset::Standard`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`PermissionsPolicyConfig`].
    fn default() -> Self {
        Self {
            mode: PermissionsPolicyMode::Enforce,
            default_policy: PermissionsPolicyBundle::default(),
            path_overrides: Vec::new(),
            fetch_metadata: FetchMetadataConfig::default(),
            skip_if_already_set: false,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_methods: Vec::new(),
        }
    }
}

/// Constructors and fluent builders for [`PermissionsPolicyConfig`].
impl PermissionsPolicyConfig {
    /// Constructs a [`PermissionsPolicyConfig`] initialized from a built-in [`PermissionsPolicyPreset`].
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyPreset` - Built-in browser-sandbox preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-configured [`PermissionsPolicyConfig`].
    #[must_use]
    pub fn from_preset(preset: PermissionsPolicyPreset) -> Self {
        Self::default().with_default_policy(PermissionsPolicyBundle::from_preset(preset))
    }

    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyMode` - Operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_mode(mut self, mode: PermissionsPolicyMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Replaces the default [`PermissionsPolicyBundle`].
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyBundle` - Default browser-sandbox policy bundle.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_policy(mut self, policy: PermissionsPolicyBundle) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends a segment-bounded path-prefix policy override.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix starting with `'/'`.
    /// - `PermissionsPolicyBundle` - Policy bundle applied for matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_override<S>(mut self, prefix: S, policy: PermissionsPolicyBundle) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_path_overrides()
            .push(PathPolicyOverride::new(prefix, policy));
        self
    }

    /// Sets the optional Fetch Metadata request guard configuration.
    ///
    /// # Arguments
    ///
    /// - `FetchMetadataConfig` - Fetch Metadata guard settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_fetch_metadata(mut self, fetch_metadata: FetchMetadataConfig) -> Self {
        self.set_fetch_metadata(fetch_metadata);
        self
    }

    /// Configures whether existing response headers of the same name are preserved untouched.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to avoid overwriting response headers already set by handlers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_if_already_set(mut self, skip: bool) -> Self {
        self.set_skip_if_already_set(skip);
        self
    }

    /// Sets exact request paths excluded from response header stamping.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of exact paths starting with `'/'`.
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
        let list: Vec<String> = paths.into_iter().map(Into::into).collect();
        self.set_excluded_paths(list);
        self
    }

    /// Sets segment-bounded path prefixes excluded from response header stamping.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of path prefixes starting with `'/'`.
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
        let list: Vec<String> = prefixes.into_iter().map(Into::into).collect();
        self.set_excluded_prefixes(list);
        self
    }

    /// Sets HTTP methods excluded from response header stamping.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterable of excluded HTTP methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_methods<I>(mut self, methods: I) -> Self
    where
        I: IntoIterator<Item = Method>,
    {
        let list: Vec<Method> = methods.into_iter().collect();
        self.set_excluded_methods(list);
        self
    }
}

/// Internal matching helpers for [`CompiledExclusions`].
impl CompiledExclusions {
    /// Reports whether `req` matches any configured path, prefix, or HTTP method exclusion.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline(always)]
    pub(crate) fn matches(&self, req: &Request) -> bool {
        let Self {
            has_exclusions,
            methods_mask,
            paths_small,
            paths_len_mask,
            paths_set,
            prefixes,
            prefix_mask,
            prefix_min_len,
            prefix_has_root,
        } = self;
        if !*has_exclusions {
            return false;
        }
        if (*methods_mask & method_to_bit(req.get_method())) != 0 {
            return true;
        }
        let path: &str = req.get_path();
        let pb: &[u8] = path.as_bytes();
        if (*paths_len_mask & (1u64 << (pb.len().min(63) as u32))) != 0 {
            if let Some(set) = paths_set {
                if set.contains(path) {
                    return true;
                }
            } else if paths_small.iter().any(|excluded: &String| excluded == path) {
                return true;
            }
        }
        if !prefixes.is_empty()
            && (*prefix_has_root
                || (pb.len() >= *prefix_min_len
                    && (prefix_mask[usize::from(pb[1]) >> 6]
                        & (1u64 << (usize::from(pb[1]) & 63)))
                        != 0))
        {
            return prefixes
                .iter()
                .any(|prefix: &String| prefix_matches_segment(path, prefix));
        }
        false
    }
}

/// Internal Fetch Metadata evaluation helpers for [`CompiledFetchMetadata`].
impl CompiledFetchMetadata {
    /// Checks whether `origin` is present in the compiled trusted cross-site origin table.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming `Origin` header value.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `origin` is trusted.
    #[inline]
    pub(crate) fn is_trusted_origin(&self, origin: &str) -> bool {
        let Self {
            trusted_origins_small,
            trusted_origins_set,
            ..
        } = self;
        if let Some(set) = trusted_origins_set {
            set.contains(origin)
        } else {
            trusted_origins_small
                .iter()
                .any(|trusted: &String| trusted == origin)
        }
    }

    /// Evaluates W3C Fetch Metadata headers (`Sec-Fetch-Site`/`Mode`/`Dest`) on `req`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted by the configured Fetch Metadata policy.
    #[inline]
    pub(crate) fn is_allowed(&self, req: &Request) -> bool {
        let Self {
            allow_same_origin,
            allow_same_site,
            allow_none,
            allow_top_level_navigation_get,
            allow_missing_header,
            ..
        } = self;
        let headers: &RequestHeaders = req.get_headers();
        let Some(site_raw) = request_header_back(headers, HEADER_SEC_FETCH_SITE) else {
            return *allow_missing_header;
        };
        let site: &str = site_raw.trim();
        if site.eq_ignore_ascii_case(FETCH_SITE_SAME_ORIGIN) {
            return *allow_same_origin;
        }
        if site.eq_ignore_ascii_case(FETCH_SITE_SAME_SITE) {
            return *allow_same_site;
        }
        if site.eq_ignore_ascii_case(FETCH_SITE_NONE) {
            return *allow_none;
        }
        if *allow_top_level_navigation_get && req.get_method().is_get() {
            let (mode_opt, dest_opt): (Option<&str>, Option<&str>) =
                extract_cross_site_nav_headers(headers);
            if mode_opt
                .is_some_and(|mode: &str| mode.trim().eq_ignore_ascii_case(FETCH_MODE_NAVIGATE))
            {
                let dest_unsafe: bool = dest_opt.is_some_and(|dest: &str| {
                    let trimmed: &str = dest.trim();
                    trimmed.eq_ignore_ascii_case(FETCH_DEST_OBJECT)
                        || trimmed.eq_ignore_ascii_case(FETCH_DEST_EMBED)
                });
                if !dest_unsafe {
                    return true;
                }
            }
        }
        if let Some(origin) = request_header_back(headers, ORIGIN)
            && self.is_trusted_origin(origin.trim())
        {
            return true;
        }
        false
    }
}

/// Internal zero-allocation hot-path handlers for [`PermissionsPolicyEngineInner`].
impl PermissionsPolicyEngineInner {
    /// Selects the active compiled policy bundle for `path` (`(bundle, is_override)`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `(&CompiledPolicyBundle, bool)` - Selected compiled policy bundle and whether it came from a path override.
    #[inline(always)]
    pub(crate) fn select_policy_bundle(&self, path: &str) -> (&CompiledPolicyBundle, bool) {
        let Self {
            default_policy,
            path_overrides,
            override_prefix_mask,
            override_prefix_min_len,
            override_prefix_has_root,
            ..
        } = self;
        if !path_overrides.is_empty() {
            let pb: &[u8] = path.as_bytes();
            if *override_prefix_has_root
                || (pb.len() >= *override_prefix_min_len
                    && (override_prefix_mask[usize::from(pb[1]) >> 6]
                        & (1u64 << (usize::from(pb[1]) & 63)))
                        != 0)
            {
                for entry in path_overrides.iter() {
                    if prefix_matches_segment(path, &entry.prefix) {
                        return (&entry.policy, true);
                    }
                }
            }
        }
        (default_policy, false)
    }

    /// Synchronously executes the request-phase Fetch Metadata guard without constructing a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for disabled, excluded, allowed, or monitored requests; `None` when `403 Forbidden` must be sent.
    #[inline]
    pub(crate) fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self {
            mode,
            fetch_metadata,
            telemetry,
            ..
        } = self;
        if !fetch_metadata.enabled {
            return Some(Status::Continue);
        }
        let stripe: &PermissionsPolicyTelemetryStripe = &telemetry[current_telemetry_stripe()];
        let req: &Request = ctx.get_request();
        if fetch_metadata.exclusions.matches(req) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Skipped);
            return Some(Status::Continue);
        }
        if fetch_metadata.is_allowed(req) {
            stripe
                .fetch_metadata_allowed
                .fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::FetchMetadataAllowed);
            return Some(Status::Continue);
        }
        if *mode == PermissionsPolicyMode::Enforce {
            stripe
                .fetch_metadata_blocked
                .fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::FetchMetadataBlocked);
            stash_pending_reject(ctx);
            return None;
        }
        stripe
            .fetch_metadata_monitored
            .fetch_add(1, Ordering::Relaxed);
        store_decision(ctx, PermissionsPolicyDecision::FetchMetadataMonitored);
        Some(Status::Continue)
    }

    /// Synchronously stamps the frozen browser-sandbox response headers onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub(crate) fn handle_response_sync(&self, ctx: &mut Context) {
        let Self {
            skip_if_already_set,
            exclusions,
            telemetry,
            ..
        } = self;
        let stripe: &PermissionsPolicyTelemetryStripe = &telemetry[current_telemetry_stripe()];
        let req: &Request = ctx.get_request();
        if exclusions.matches(req) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Skipped);
            return;
        }
        let (bundle, is_override): (&CompiledPolicyBundle, bool) =
            self.select_policy_bundle(req.get_path());
        if bundle.skip_headers || bundle.headers.is_empty() {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Skipped);
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        let stamped: usize = if response.get_headers().is_empty() {
            let mut batch: [(&str, &str); 6] = [("", ""); 6];
            let count: usize = bundle.headers.len();
            for (idx, (name, val)) in bundle.headers.iter().enumerate() {
                batch[idx] = (*name, val.as_ref());
            }
            response.set_headers_batch(&batch[..count]);
            count
        } else {
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            let mut count: usize = 0;
            for (name, val) in bundle.headers.iter() {
                if upsert_response_header_in_place(
                    headers,
                    name,
                    val.as_ref(),
                    *skip_if_already_set,
                ) {
                    count += 1;
                }
            }
            count
        };
        if stamped == 0 {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Skipped);
            return;
        }
        if is_override {
            stripe.overridden.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Overridden);
        } else {
            stripe.applied.fetch_add(1, Ordering::Relaxed);
            store_decision(ctx, PermissionsPolicyDecision::Applied);
        }
    }

    /// Sends the `403 Forbidden` Fetch Metadata rejection using frozen HTTP/1.1 wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    pub(crate) async fn send_reject_403(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { fetch_metadata, .. } = self;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if ctx.get_request().get_method().is_head() {
                &fetch_metadata.wire_403_head
            } else {
                &fetch_metadata.wire_403
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Forbidden.code())
            .set_header(CONTENT_TYPE, REJECTED_CONTENT_TYPE)
            .set_body(fetch_metadata.rejected_body.as_ref());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }
}

/// Compilation, inspection, and telemetry APIs for [`PermissionsPolicyEngine`].
impl PermissionsPolicyEngine {
    /// Compiles and validates `config` into an immutable zero-allocation [`PermissionsPolicyEngine`].
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyConfig` - Configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, PermissionsPolicyError>` - Compiled engine or validation error.
    pub fn try_new(config: PermissionsPolicyConfig) -> Result<Self, PermissionsPolicyError> {
        let default_policy: CompiledPolicyBundle =
            compile_policy_bundle(config.get_default_policy())?;
        let mut path_overrides: Vec<CompiledPathOverride> =
            Vec::with_capacity(config.get_path_overrides().len());
        for entry in config.get_path_overrides() {
            let prefix: String = normalize_path(entry.get_prefix())?;
            let policy: CompiledPolicyBundle = compile_policy_bundle(entry.get_policy())?;
            path_overrides.push(CompiledPathOverride { prefix, policy });
        }
        path_overrides.sort_by(|a: &CompiledPathOverride, b: &CompiledPathOverride| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut override_prefix_mask: [u64; 4] = [0u64; 4];
        let mut override_prefix_min_len: usize = usize::MAX;
        let mut override_prefix_has_root: bool = false;
        for entry in &path_overrides {
            let pb: &[u8] = entry.prefix.as_bytes();
            if pb.len() <= 1 {
                override_prefix_has_root = true;
            } else {
                let b: usize = usize::from(pb[1]);
                override_prefix_mask[b >> 6] |= 1u64 << (b & 63);
                if pb.len() < override_prefix_min_len {
                    override_prefix_min_len = pb.len();
                }
            }
        }
        let fm: &FetchMetadataConfig = config.get_fetch_metadata();
        let mut trusted_origins: Vec<String> = Vec::with_capacity(fm.get_trusted_origins().len());
        for origin in fm.get_trusted_origins() {
            trusted_origins.push(validate_origin(origin)?);
        }
        let (trusted_origins_small, trusted_origins_set): (
            Box<[String]>,
            Option<HashSetXxHash3_64<String>>,
        ) = if trusted_origins.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for o in trusted_origins {
                let _: bool = set.insert(o);
            }
            (Box::new([]), Some(set))
        } else {
            (trusted_origins.into_boxed_slice(), None)
        };
        let fm_exclusions: CompiledExclusions = compile_exclusions(
            fm.get_excluded_paths(),
            fm.get_excluded_prefixes(),
            fm.get_excluded_methods(),
        )?;
        let rejected_body: Box<[u8]> = fm
            .get_rejected_body()
            .as_bytes()
            .to_vec()
            .into_boxed_slice();
        let (wire_403, wire_403_head): (Box<[u8]>, Box<[u8]>) = build_403_wires(&rejected_body);
        let exclusions: CompiledExclusions = compile_exclusions(
            config.get_excluded_paths(),
            config.get_excluded_prefixes(),
            config.get_excluded_methods(),
        )?;
        let telemetry: Box<[PermissionsPolicyTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| {
                PermissionsPolicyTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(PermissionsPolicyEngineInner {
                mode: config.get_mode(),
                default_policy,
                path_overrides: path_overrides.into_boxed_slice(),
                override_prefix_mask,
                override_prefix_min_len,
                override_prefix_has_root,
                fetch_metadata: CompiledFetchMetadata {
                    enabled: fm.get_enabled(),
                    allow_same_origin: fm.get_allow_same_origin(),
                    allow_same_site: fm.get_allow_same_site(),
                    allow_none: fm.get_allow_none(),
                    allow_top_level_navigation_get: fm.get_allow_top_level_navigation_get(),
                    allow_missing_header: fm.get_allow_missing_header(),
                    trusted_origins_small,
                    trusted_origins_set,
                    exclusions: fm_exclusions,
                    rejected_body,
                    wire_403,
                    wire_403_head,
                },
                skip_if_already_set: config.get_skip_if_already_set(),
                exclusions,
                telemetry,
            }),
        })
    }

    /// Returns the pre-compiled default `Permissions-Policy` header string, if non-empty.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen `Permissions-Policy` header value.
    #[inline]
    pub fn default_permissions_policy_header(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_policy.permissions_policy.as_deref()
    }

    /// Returns the pre-compiled `Permissions-Policy` header string effective for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen `Permissions-Policy` header value for `path`, or `None` when skipped/empty.
    #[inline]
    pub fn permissions_policy_for_path(&self, path: &str) -> Option<&str> {
        let Self { inner } = self;
        let (bundle, _): (&CompiledPolicyBundle, bool) = inner.select_policy_bundle(path);
        bundle.permissions_policy.as_deref()
    }

    /// Evaluates the configured Fetch Metadata guard against `req` without mutating any state or telemetry.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Candidate HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when Fetch Metadata permits `req` (or when Fetch Metadata is disabled/excluded).
    #[inline]
    pub fn is_fetch_metadata_allowed(&self, req: &Request) -> bool {
        let Self { inner } = self;
        if !inner.fetch_metadata.enabled || inner.fetch_metadata.exclusions.matches(req) {
            return true;
        }
        inner.fetch_metadata.is_allowed(req)
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`PermissionsPolicyMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `PermissionsPolicyMetricsSnapshot` - Aggregated point-in-time metrics snapshot.
    pub fn metrics(&self) -> PermissionsPolicyMetricsSnapshot {
        let Self { inner } = self;
        let mut applied: u64 = 0;
        let mut overridden: u64 = 0;
        let mut fetch_metadata_allowed: u64 = 0;
        let mut fetch_metadata_blocked: u64 = 0;
        let mut fetch_metadata_monitored: u64 = 0;
        let mut skipped: u64 = 0;
        for stripe in inner.telemetry.iter() {
            applied += stripe.applied.load(Ordering::Relaxed);
            overridden += stripe.overridden.load(Ordering::Relaxed);
            fetch_metadata_allowed += stripe.fetch_metadata_allowed.load(Ordering::Relaxed);
            fetch_metadata_blocked += stripe.fetch_metadata_blocked.load(Ordering::Relaxed);
            fetch_metadata_monitored += stripe.fetch_metadata_monitored.load(Ordering::Relaxed);
            skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        PermissionsPolicyMetricsSnapshot {
            applied,
            overridden,
            fetch_metadata_allowed,
            fetch_metadata_blocked,
            fetch_metadata_monitored,
            skipped,
        }
    }

    /// Resets all 32 atomic telemetry stripes to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.applied.store(0, Ordering::Relaxed);
            stripe.overridden.store(0, Ordering::Relaxed);
            stripe.fetch_metadata_allowed.store(0, Ordering::Relaxed);
            stripe.fetch_metadata_blocked.store(0, Ordering::Relaxed);
            stripe.fetch_metadata_monitored.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }

    /// Synchronously executes the request-phase Fetch Metadata guard against `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` or `None` when a `403 Forbidden` response is required.
    #[inline(always)]
    pub fn handle_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        inner.handle_request_sync(ctx)
    }

    /// Synchronously stamps browser-sandbox response headers onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline(always)]
    pub fn handle_response_sync(&self, ctx: &mut Context) {
        let Self { inner } = self;
        inner.handle_response_sync(ctx);
    }

    /// Flushes a `403 Forbidden` Fetch Metadata rejection response over `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    #[inline]
    pub async fn send_reject_403(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        inner.send_reject_403(stream, ctx).await;
    }
}

/// Process-wide singleton management and helper methods for [`PermissionsPolicyPlugin`].
impl PermissionsPolicyPlugin {
    /// Compiles `config` and installs it as the process-wide [`PermissionsPolicyEngine`] singleton.
    ///
    /// # Arguments
    ///
    /// - `PermissionsPolicyConfig` - Policy configuration to validate and install.
    ///
    /// # Returns
    ///
    /// - `Result<&'static PermissionsPolicyEngine, PermissionsPolicyError>` - Installed global engine or error.
    pub fn init(
        config: PermissionsPolicyConfig,
    ) -> Result<&'static PermissionsPolicyEngine, PermissionsPolicyError> {
        let engine: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(config)?;
        let mut initialized_here: bool = false;
        let installed: &'static PermissionsPolicyEngine =
            PERMISSIONS_POLICY_ENGINE.get_or_init(|| {
                initialized_here = true;
                engine
            });
        if !initialized_here {
            return Err(PermissionsPolicyError::AlreadyInitialized);
        }
        Ok(installed)
    }

    /// Returns the installed global [`PermissionsPolicyEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static PermissionsPolicyEngine>` - Active global engine, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static PermissionsPolicyEngine> {
        PERMISSIONS_POLICY_ENGINE.get()
    }

    /// Retrieves the last [`PermissionsPolicyDecision`] recorded in `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<PermissionsPolicyDecision>` - Recorded policy decision.
    #[inline(always)]
    pub fn decision(ctx: &Context) -> Option<PermissionsPolicyDecision> {
        read_decision(ctx)
    }

    /// Returns an aggregated [`PermissionsPolicyMetricsSnapshot`] from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<PermissionsPolicyMetricsSnapshot>` - Telemetry snapshot, or `None` if uninitialized.
    #[inline]
    pub fn metrics() -> Option<PermissionsPolicyMetricsSnapshot> {
        Self::get().map(PermissionsPolicyEngine::metrics)
    }

    /// Serializes a list of `(PermissionsFeature, PermissionsAllowlist)` directives into a canonical W3C header string.
    ///
    /// # Arguments
    ///
    /// - `&[(PermissionsFeature, PermissionsAllowlist)]` - Directive slice to validate and format.
    ///
    /// # Returns
    ///
    /// - `Result<String, PermissionsPolicyError>` - Canonical `Permissions-Policy` header string.
    pub fn format_permissions_policy(
        directives: &[(PermissionsFeature, PermissionsAllowlist)],
    ) -> Result<String, PermissionsPolicyError> {
        compile_permissions_directives(directives)
    }
}

/// Implements [`ServerHook`] for [`PermissionsPolicyRequestHook`] (`priority = -69`).
impl ServerHook for PermissionsPolicyRequestHook {
    /// Constructs a per-request [`PermissionsPolicyRequestHook`].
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

    /// Zero-future synchronous Fetch Metadata request guard fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` for unconfigured/allowed/monitored/skipped requests, or `None` to send `403 Forbidden`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = PermissionsPolicyPlugin::get() else {
            return Some(Status::Continue);
        };
        engine.inner.handle_request_sync(ctx)
    }

    /// Async fallback sending the frozen HTTP/1.1 `403 Forbidden` (or framed H2/H3) Fetch Metadata rejection.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after writing `403`, or `Status::Continue` when permitted.
    #[inline]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = PermissionsPolicyPlugin::get() else {
            return Status::Continue;
        };
        if take_pending_reject(ctx) {
            engine.inner.send_reject_403(stream, ctx).await;
            return Status::Reject;
        }
        match engine.inner.handle_request_sync(ctx) {
            Some(status) => status,
            None => {
                let _: bool = take_pending_reject(ctx);
                engine.inner.send_reject_403(stream, ctx).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`PermissionsPolicyResponseHook`] (`priority = -49`).
impl ServerHook for PermissionsPolicyResponseHook {
    /// Constructs a per-response [`PermissionsPolicyResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous browser-sandbox response header stamping fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = PermissionsPolicyPlugin::get() {
            engine.inner.handle_response_sync(ctx);
        }
        Some(Status::Continue)
    }

    /// Async response hook entry stamping frozen browser-sandbox headers when invoked directly.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline(always)]
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = PermissionsPolicyPlugin::get() {
            engine.inner.handle_response_sync(ctx);
        }
        Status::Continue
    }
}
