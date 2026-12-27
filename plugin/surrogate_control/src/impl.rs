use super::*;

/// Implements [`Display`] for [`SurrogateConfigError`].
impl Display for SurrogateConfigError {
    /// Formats a human-readable diagnostic message for the error variant.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let message: &str = match self {
            SurrogateConfigError::InvalidPrefix => ERR_INVALID_PREFIX,
            SurrogateConfigError::InvalidSurrogateKey => ERR_INVALID_SURROGATE_KEY,
            SurrogateConfigError::InvalidCapabilityToken => ERR_INVALID_CAPABILITY,
            SurrogateConfigError::InvalidHeaderValue => ERR_INVALID_HEADER_VALUE,
            SurrogateConfigError::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(message)
    }
}

/// Implements [`Error`] for [`SurrogateConfigError`].
impl Error for SurrogateConfigError {}

/// Inherent query helpers for [`SurrogateCapabilities`].
impl SurrogateCapabilities {
    /// Reports whether any advertised surrogate device supports `token` (ASCII case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Capability token to look up (for example `"ESI/1.0"` or `"Surrogate/1.0"`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when any parsed entry lists `token`.
    #[inline(always)]
    #[must_use]
    pub fn has_token(&self, token: &str) -> bool {
        self.get_entries()
            .iter()
            .any(|entry: &SurrogateCapabilityEntry| {
                entry
                    .get_tokens()
                    .iter()
                    .any(|cap: &String| cap.eq_ignore_ascii_case(token))
            })
    }

    /// Reports whether any advertised surrogate matches `device` (ASCII case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Surrogate device identifier (for example `"cdn"`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `device` appears in the parsed capability list.
    #[inline(always)]
    #[must_use]
    pub fn has_device(&self, device: &str) -> bool {
        self.get_entries()
            .iter()
            .any(|entry: &SurrogateCapabilityEntry| entry.get_device().eq_ignore_ascii_case(device))
    }
}

/// Builder methods and presets for [`SurrogatePolicy`].
impl SurrogatePolicy {
    /// Constructs a [`SurrogatePolicy`] initialized from a predefined [`SurrogatePreset`].
    ///
    /// # Arguments
    ///
    /// - `SurrogatePreset` - Edge caching preset to apply.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured surrogate policy.
    #[must_use]
    pub fn from_preset(preset: SurrogatePreset) -> Self {
        match preset {
            SurrogatePreset::Private | SurrogatePreset::NoStore => Self {
                no_store: true,
                ..Self::default()
            },
            SurrogatePreset::EdgeOnly => Self {
                max_age_secs: Some(DEFAULT_EDGE_ONLY_MAX_AGE_SECS),
                ..Self::default()
            },
            SurrogatePreset::StaleEdge => Self {
                max_age_secs: Some(DEFAULT_STALE_EDGE_MAX_AGE_SECS),
                stale_while_revalidate_secs: Some(DEFAULT_STALE_WHILE_REVALIDATE_SECS),
                stale_if_error_secs: Some(DEFAULT_STALE_IF_ERROR_SECS),
                ..Self::default()
            },
        }
    }

    /// Sets the surrogate `max-age` directive in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Edge TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_max_age_secs(mut self, secs: u64) -> Self {
        self.set_max_age_secs(Some(secs));
        self
    }

    /// Sets the surrogate `stale-while-revalidate` directive in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Stale-while-revalidate window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_stale_while_revalidate_secs(mut self, secs: u64) -> Self {
        self.set_stale_while_revalidate_secs(Some(secs));
        self
    }

    /// Sets the surrogate `stale-if-error` directive in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Stale-if-error window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_stale_if_error_secs(mut self, secs: u64) -> Self {
        self.set_stale_if_error_secs(Some(secs));
        self
    }

    /// Enables or disables the `no-store` directive.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether surrogates must not store the response.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_no_store(mut self, no_store: bool) -> Self {
        self.set_no_store(no_store);
        self
    }

    /// Enables or disables the `no-store-remote` directive.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether remote surrogates must not store the response.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_no_store_remote(mut self, no_store_remote: bool) -> Self {
        self.set_no_store_remote(no_store_remote);
        self
    }

    /// Appends one edge content capability token (e.g. `"ESI/1.0"`) for `content="..."`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Capability token to require from surrogates.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    #[must_use]
    pub fn with_content_capability(mut self, capability: impl Into<String>) -> Self {
        self.get_mut_content_capabilities().push(capability.into());
        self
    }
}

/// Builder methods for [`SurrogatePathRule`].
impl SurrogatePathRule {
    /// Creates a new segment-bounded path override rule for `prefix` and `policy`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded path prefix starting with `/`.
    /// - `SurrogatePolicy` - Surrogate-Control policy applied on match.
    ///
    /// # Returns
    ///
    /// - `Self` - New path rule ready for optional keys or header overrides.
    #[must_use]
    pub fn from_prefix(prefix: impl Into<String>, policy: SurrogatePolicy) -> Self {
        Self {
            prefix: prefix.into(),
            policy,
            surrogate_keys: Vec::new(),
            cdn_cache_control: None,
            browser_cache_control: None,
            strip_downstream_headers: None,
        }
    }

    /// Appends one static `Surrogate-Key` / `Cache-Tag` invalidation tag to this path rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Surrogate invalidation tag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_surrogate_key(mut self, key: impl Into<String>) -> Self {
        self.get_mut_surrogate_keys().push(key.into());
        self
    }

    /// Sets the static `Surrogate-Key` / `Cache-Tag` list for this path rule.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Surrogate invalidation tags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_surrogate_keys(mut self, keys: Vec<String>) -> Self {
        self.set_surrogate_keys(keys);
        self
    }

    /// Sets an RFC 9213 `CDN-Cache-Control` override for this path rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Validated `CDN-Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_cdn_cache_control(mut self, value: impl Into<String>) -> Self {
        self.set_cdn_cache_control(Some(value.into()));
        self
    }

    /// Sets a browser `Cache-Control` override for this path rule.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Browser `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_browser_cache_control(mut self, value: impl Into<String>) -> Self {
        self.set_browser_cache_control(Some(value.into()));
        self
    }

    /// Overrides downstream surrogate header stripping for matching paths.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether matching responses strip surrogate headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_strip_downstream_headers(mut self, strip: bool) -> Self {
        self.set_strip_downstream_headers(Some(strip));
        self
    }
}

/// Implements [`Default`] for [`SurrogateControlConfig`] using [`SurrogatePreset::EdgeOnly`].
impl Default for SurrogateControlConfig {
    /// Creates a default `EdgeOnly` configuration with `only_cacheable_status = true` and `parse_surrogate_capability = true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self::from_preset(SurrogatePreset::EdgeOnly)
    }
}

/// Builder methods and presets for [`SurrogateControlConfig`].
impl SurrogateControlConfig {
    /// Builds a [`SurrogateControlConfig`] initialized from a predefined [`SurrogatePreset`].
    ///
    /// # Arguments
    ///
    /// - `SurrogatePreset` - Preset configuring `Surrogate-Control`, optional `CDN-Cache-Control`, and browser `Cache-Control`.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured plugin settings.
    #[must_use]
    pub fn from_preset(preset: SurrogatePreset) -> Self {
        let (cdn_cc, browser_cc): (Option<String>, Option<String>) = match preset {
            SurrogatePreset::Private => (None, Some(PRESET_BROWSER_PRIVATE.to_owned())),
            SurrogatePreset::EdgeOnly => (None, Some(PRESET_BROWSER_NO_CACHE.to_owned())),
            SurrogatePreset::StaleEdge => (None, Some(PRESET_BROWSER_STALE_EDGE.to_owned())),
            SurrogatePreset::NoStore => {
                (Some(DIR_NO_STORE.to_owned()), Some(DIR_NO_STORE.to_owned()))
            }
        };
        Self {
            default_policy: SurrogatePolicy::from_preset(preset),
            default_surrogate_keys: Vec::new(),
            cdn_cache_control: cdn_cc,
            browser_cache_control: browser_cc,
            emit_cache_tag: false,
            strip_downstream_headers: false,
            skip_if_present: false,
            only_cacheable_status: true,
            parse_surrogate_capability: true,
            path_rules: Vec::new(),
        }
    }

    /// Replaces the default [`SurrogatePolicy`].
    ///
    /// # Arguments
    ///
    /// - `SurrogatePolicy` - Default edge caching policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_policy(mut self, policy: SurrogatePolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends one default `Surrogate-Key` / `Cache-Tag` invalidation tag.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Surrogate invalidation tag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_surrogate_key(mut self, key: impl Into<String>) -> Self {
        self.get_mut_default_surrogate_keys().push(key.into());
        self
    }

    /// Sets the default `Surrogate-Key` / `Cache-Tag` list.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Surrogate invalidation tags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_surrogate_keys(mut self, keys: Vec<String>) -> Self {
        self.set_default_surrogate_keys(keys);
        self
    }

    /// Sets the default RFC 9213 `CDN-Cache-Control` header value.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - `CDN-Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_cdn_cache_control(mut self, value: impl Into<String>) -> Self {
        self.set_cdn_cache_control(Some(value.into()));
        self
    }

    /// Sets the default browser `Cache-Control` override value.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Browser `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_browser_cache_control(mut self, value: impl Into<String>) -> Self {
        self.set_browser_cache_control(Some(value.into()));
        self
    }

    /// Clears the default browser `Cache-Control` override so upstream values remain untouched.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn without_browser_cache_control(mut self) -> Self {
        self.set_browser_cache_control(None);
        self
    }

    /// Enables or disables emitting comma-separated `Cache-Tag` alongside space-separated `Surrogate-Key`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to also emit `Cache-Tag`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_cache_tag(mut self, emit: bool) -> Self {
        self.set_emit_cache_tag(emit);
        self
    }

    /// Enables or disables stripping internal surrogate headers when acting as a browser-facing edge proxy.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to strip surrogate headers from outgoing responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strip_downstream_headers(mut self, strip: bool) -> Self {
        self.set_strip_downstream_headers(strip);
        self
    }

    /// Enables or disables preserving an existing `Surrogate-Control` header set by upstream handlers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to skip injecting `Surrogate-Control` when already present.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Controls whether surrogate caching headers are restricted to RFC 9110 cacheable statuses.
    ///
    /// # Arguments
    ///
    /// - `bool` - When `true`, only statuses in `200/203/204/206/300/301/404/410` receive headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_cacheable_status(mut self, only_cacheable: bool) -> Self {
        self.set_only_cacheable_status(only_cacheable);
        self
    }

    /// Controls whether incoming `Surrogate-Capability` request headers are parsed into `Context`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to parse incoming `Surrogate-Capability` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_parse_surrogate_capability(mut self, parse: bool) -> Self {
        self.set_parse_surrogate_capability(parse);
        self
    }

    /// Adds one segment-bounded [`SurrogatePathRule`] override.
    ///
    /// # Arguments
    ///
    /// - `SurrogatePathRule` - Path prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: SurrogatePathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Validates and compiles this configuration into an immutable [`SurrogateControlEngine`].
    ///
    /// # Returns
    ///
    /// - `Result<SurrogateControlEngine, SurrogateConfigError>` - Ready engine or validation error.
    pub fn build(self) -> Result<SurrogateControlEngine, SurrogateConfigError> {
        SurrogateControlEngine::compile(self)
    }
}

/// Implements [`Debug`] for [`SurrogateControlEngine`].
impl Debug for SurrogateControlEngine {
    /// Formats a compact diagnostic summary of the compiled surrogate-control engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let Self { inner } = self;
        formatter
            .debug_struct(DEBUG_ENGINE_NAME)
            .field(
                DEBUG_FIELD_SURROGATE_CONTROL,
                &inner.default_rule.surrogate_control,
            )
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .field(
                DEBUG_FIELD_STRIP_DOWNSTREAM,
                &inner.default_rule.strip_downstream_headers,
            )
            .finish()
    }
}

/// Compilation, request capability parsing, response header injection, and telemetry for [`SurrogateControlEngine`].
impl SurrogateControlEngine {
    /// Compiles one rule bundle (default or path override) into frozen headers.
    ///
    /// # Arguments
    ///
    /// - `String` - Normalized rule prefix (`""` for default rule).
    /// - `&SurrogatePolicy` - Declarative policy directives.
    /// - `&[String]` - Raw invalidation keys.
    /// - `Option<&String>` - Optional explicit `CDN-Cache-Control` value.
    /// - `Option<&String>` - Optional explicit browser `Cache-Control` value.
    /// - `bool` - Whether to emit `Cache-Tag` alongside `Surrogate-Key`.
    /// - `bool` - Effective downstream stripping flag.
    ///
    /// # Returns
    ///
    /// - `Result<CompiledSurrogateRule, SurrogateConfigError>` - Frozen rule bundle.
    fn compile_rule(
        prefix: String,
        policy: &SurrogatePolicy,
        raw_keys: &[String],
        cdn_cc: Option<&String>,
        browser_cc: Option<&String>,
        emit_cache_tag: bool,
        strip_downstream_headers: bool,
    ) -> Result<CompiledSurrogateRule, SurrogateConfigError> {
        let surrogate_control: Option<String> = compile_surrogate_control(policy)?;
        let sanitized_keys: Vec<String> = sanitize_and_dedup_keys(raw_keys)?;
        let (surrogate_key, cache_tag): (Option<String>, Option<String>) =
            join_surrogate_key_headers(&sanitized_keys, emit_cache_tag);
        let cdn_cache_control: Option<String> = match cdn_cc {
            Some(val) => Some(validate_header_value(val)?),
            None => None,
        };
        let browser_cache_control: Option<String> = match browser_cc {
            Some(val) => Some(validate_header_value(val)?),
            None => None,
        };
        Ok(CompiledSurrogateRule {
            prefix,
            surrogate_control,
            surrogate_key,
            cache_tag,
            static_keys: sanitized_keys.into_boxed_slice(),
            cdn_cache_control,
            browser_cache_control,
            strip_downstream_headers,
        })
    }

    /// Validates and compiles a [`SurrogateControlConfig`] into an immutable zero-allocation engine.
    ///
    /// # Arguments
    ///
    /// - `SurrogateControlConfig` - Declarative configuration to compile.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SurrogateConfigError>` - Compiled engine or validation error.
    pub fn compile(config: SurrogateControlConfig) -> Result<Self, SurrogateConfigError> {
        let emit_cache_tag: bool = config.get_emit_cache_tag();
        let default_strip: bool = config.get_strip_downstream_headers();
        let default_rule: CompiledSurrogateRule = Self::compile_rule(
            String::new(),
            config.get_default_policy(),
            config.get_default_surrogate_keys(),
            config.try_get_cdn_cache_control().as_ref(),
            config.try_get_browser_cache_control().as_ref(),
            emit_cache_tag,
            default_strip,
        )?;
        let mut compiled_rules: Vec<CompiledSurrogateRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: String = normalize_prefix(rule.get_prefix())?;
            let effective_strip: bool = rule
                .try_get_strip_downstream_headers()
                .unwrap_or(default_strip);
            let compiled: CompiledSurrogateRule = Self::compile_rule(
                prefix,
                rule.get_policy(),
                rule.get_surrogate_keys(),
                rule.try_get_cdn_cache_control().as_ref(),
                rule.try_get_browser_cache_control().as_ref(),
                emit_cache_tag,
                effective_strip,
            )?;
            compiled_rules.push(compiled);
        }
        compiled_rules.sort_by(|a: &CompiledSurrogateRule, b: &CompiledSurrogateRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut path_rule_mask: [u64; 4] = [0u64; 4];
        let mut path_rule_min_len: usize = usize::MAX;
        let mut path_rule_has_root: bool = false;
        for rule in &compiled_rules {
            let bytes: &[u8] = rule.prefix.as_bytes();
            if bytes.len() <= 1 {
                path_rule_has_root = true;
                continue;
            }
            let b: usize = usize::from(bytes[1]);
            path_rule_mask[b >> 6] |= 1u64 << (b & 63);
            if bytes.len() < path_rule_min_len {
                path_rule_min_len = bytes.len();
            }
        }
        let telemetry: Box<[SurrogateTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| SurrogateTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(SurrogateControlEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                emit_cache_tag,
                skip_if_present: config.get_skip_if_present(),
                only_cacheable_status: config.get_only_cacheable_status(),
                parse_surrogate_capability: config.get_parse_surrogate_capability(),
                telemetry,
            }),
        })
    }

    /// Selects the longest-matching segment-bounded rule for `path`, or falls back to the default rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledSurrogateRule` - Matching compiled rule bundle.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_rule(&self, path: &str) -> &CompiledSurrogateRule {
        let Self { inner } = self;
        if inner.path_rules.is_empty() {
            return &inner.default_rule;
        }
        if !inner.path_rule_has_root {
            let bytes: &[u8] = path.as_bytes();
            if bytes.len() < inner.path_rule_min_len {
                return &inner.default_rule;
            }
            let b: usize = usize::from(bytes[1]);
            if (inner.path_rule_mask[b >> 6] & (1u64 << (b & 63))) == 0 {
                return &inner.default_rule;
            }
        }
        for rule in inner.path_rules.iter() {
            if matches_segment_prefix(path, &rule.prefix) {
                return rule;
            }
        }
        &inner.default_rule
    }

    /// Returns the precompiled default `Surrogate-Control` header value, if any.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen default `Surrogate-Control` header string.
    #[inline(always)]
    #[must_use]
    pub fn default_surrogate_control(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_rule.surrogate_control.as_deref()
    }

    /// Returns the precompiled default `Surrogate-Key` header value, if any.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Frozen default `Surrogate-Key` header string.
    #[inline(always)]
    #[must_use]
    pub fn default_surrogate_key(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.default_rule.surrogate_key.as_deref()
    }

    /// Parses incoming `Surrogate-Capability` request headers on `ctx` and stores [`SurrogateCapabilities`]
    /// in request context attributes when present and valid.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when valid surrogate capabilities were parsed and stored.
    #[inline(always)]
    pub fn process_request(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &SurrogateTelemetryStripe = &inner.telemetry[current_stripe_index()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if !inner.parse_surrogate_capability {
            return false;
        }
        let parsed: Option<SurrogateCapabilities> = find_request_header_values(
            ctx.get_request().get_headers(),
            SURROGATE_CAPABILITY_HEADER,
        )
        .and_then(parse_surrogate_capability_values);
        if let Some(capabilities) = parsed {
            put_capabilities_slot(ctx, capabilities);
            stripe.capability_parsed.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Applies precompiled surrogate caching headers or strips downstream surrogate headers on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when any response header was injected or stripped.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let stripe: &SurrogateTelemetryStripe = &inner.telemetry[current_stripe_index()];
        let rule: &CompiledSurrogateRule = self.resolve_rule(ctx.get_request().get_path().as_str());
        if rule.strip_downstream_headers {
            let stripped: bool = strip_surrogate_response_headers(ctx.get_mut_response());
            if stripped {
                stripe.stripped_headers.fetch_add(1, Ordering::Relaxed);
            }
            return stripped;
        }
        let status_code: usize = ctx.get_response().get_status_code();
        if inner.only_cacheable_status && !is_cacheable_status(status_code) {
            stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let merged_dynamic: Option<(Option<String>, Option<String>)> =
            find_attr_ref(ctx.get_attributes(), SURROGATE_DYNAMIC_KEYS_ATTR_MAP_KEY)
                .and_then(|slot: &ArcAnySendSync| slot.downcast_ref::<Vec<String>>())
                .map(|dyn_keys: &Vec<String>| {
                    merge_dynamic_keys(&rule.static_keys, dyn_keys, inner.emit_cache_tag)
                });
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty()
            || !has_any_managed_surrogate_header(response.get_headers())
        {
            let mut batch: [(&str, &str); 5] = [("", ""); 5];
            let mut batch_len: usize = 0;
            if let Some(sc_val) = rule.surrogate_control.as_deref() {
                batch[batch_len] = (SURROGATE_CONTROL_HEADER, sc_val);
                batch_len += 1;
                stripe
                    .surrogate_control_injected
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some((ref merged_sk, ref merged_ct)) = merged_dynamic {
                if let Some(sk_val) = merged_sk.as_deref() {
                    batch[batch_len] = (SURROGATE_KEY_HEADER, sk_val);
                    batch_len += 1;
                    if let Some(ct_val) = merged_ct.as_deref() {
                        batch[batch_len] = (CACHE_TAG_HEADER, ct_val);
                        batch_len += 1;
                    }
                    stripe
                        .surrogate_key_injected
                        .fetch_add(1, Ordering::Relaxed);
                }
            } else if let Some(sk_val) = rule.surrogate_key.as_deref() {
                batch[batch_len] = (SURROGATE_KEY_HEADER, sk_val);
                batch_len += 1;
                if let Some(ct_val) = rule.cache_tag.as_deref() {
                    batch[batch_len] = (CACHE_TAG_HEADER, ct_val);
                    batch_len += 1;
                }
                stripe
                    .surrogate_key_injected
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(cdn_val) = rule.cdn_cache_control.as_deref() {
                batch[batch_len] = (CDN_CACHE_CONTROL_HEADER, cdn_val);
                batch_len += 1;
                stripe
                    .cdn_cache_control_injected
                    .fetch_add(1, Ordering::Relaxed);
            }
            if let Some(browser_val) = rule.browser_cache_control.as_deref() {
                batch[batch_len] = (CACHE_CONTROL_HEADER, browser_val);
                batch_len += 1;
                stripe
                    .browser_cache_control_injected
                    .fetch_add(1, Ordering::Relaxed);
            }
            if batch_len > 0 {
                insert_headers_batch_unchecked_absent(
                    response.get_mut_headers(),
                    &batch[..batch_len],
                );
                return true;
            }
            return false;
        }
        let mut modified: bool = false;
        if let Some(sc_val) = rule.surrogate_control.as_deref() {
            let skip: bool = inner.skip_if_present
                && has_response_header_ci(response.get_headers(), SURROGATE_CONTROL_HEADER);
            if !skip {
                set_response_header_single(response, SURROGATE_CONTROL_HEADER, sc_val);
                stripe
                    .surrogate_control_injected
                    .fetch_add(1, Ordering::Relaxed);
                modified = true;
            }
        }
        if let Some((merged_sk, merged_ct)) = merged_dynamic {
            if let Some(sk_val) = merged_sk.as_deref() {
                set_response_header_single(response, SURROGATE_KEY_HEADER, sk_val);
                if let Some(ct_val) = merged_ct.as_deref() {
                    set_response_header_single(response, CACHE_TAG_HEADER, ct_val);
                }
                stripe
                    .surrogate_key_injected
                    .fetch_add(1, Ordering::Relaxed);
                modified = true;
            }
        } else if let Some(sk_val) = rule.surrogate_key.as_deref() {
            set_response_header_single(response, SURROGATE_KEY_HEADER, sk_val);
            if let Some(ct_val) = rule.cache_tag.as_deref() {
                set_response_header_single(response, CACHE_TAG_HEADER, ct_val);
            }
            stripe
                .surrogate_key_injected
                .fetch_add(1, Ordering::Relaxed);
            modified = true;
        }
        if let Some(cdn_val) = rule.cdn_cache_control.as_deref() {
            set_response_header_single(response, CDN_CACHE_CONTROL_HEADER, cdn_val);
            stripe
                .cdn_cache_control_injected
                .fetch_add(1, Ordering::Relaxed);
            modified = true;
        }
        if let Some(browser_val) = rule.browser_cache_control.as_deref() {
            set_response_header_single(response, CACHE_CONTROL_HEADER, browser_val);
            stripe
                .browser_cache_control_injected
                .fetch_add(1, Ordering::Relaxed);
            modified = true;
        }
        modified
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `SurrogateMetricsSnapshot` - Summed counters across all worker stripes.
    #[must_use]
    pub fn metrics(&self) -> SurrogateMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: SurrogateMetricsSnapshot = SurrogateMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.capability_parsed += stripe.capability_parsed.load(Ordering::Relaxed);
            snap.surrogate_control_injected +=
                stripe.surrogate_control_injected.load(Ordering::Relaxed);
            snap.surrogate_key_injected += stripe.surrogate_key_injected.load(Ordering::Relaxed);
            snap.cdn_cache_control_injected +=
                stripe.cdn_cache_control_injected.load(Ordering::Relaxed);
            snap.browser_cache_control_injected += stripe
                .browser_cache_control_injected
                .load(Ordering::Relaxed);
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
            snap.stripped_headers += stripe.stripped_headers.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and request-attribute helpers for [`SurrogateControlPlugin`].
impl SurrogateControlPlugin {
    /// Compiles and installs the process-wide [`SurrogateControlEngine`] used by the middleware hooks.
    ///
    /// # Arguments
    ///
    /// - `SurrogateControlConfig` - Declarative configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `Result<SurrogateControlEngine, SurrogateConfigError>` - Installed engine handle or error.
    pub fn init(
        config: SurrogateControlConfig,
    ) -> Result<SurrogateControlEngine, SurrogateConfigError> {
        let engine: SurrogateControlEngine = SurrogateControlEngine::compile(config)?;
        GLOBAL_SURROGATE_ENGINE
            .set(engine.clone())
            .map_err(|_: SurrogateControlEngine| SurrogateConfigError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a clone of the globally installed [`SurrogateControlEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SurrogateControlEngine>` - Active engine handle or `None` when uninitialized.
    #[inline(always)]
    #[must_use]
    pub fn engine() -> Option<SurrogateControlEngine> {
        GLOBAL_SURROGATE_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot for the global engine, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `SurrogateMetricsSnapshot` - Aggregated telemetry counters.
    #[must_use]
    pub fn metrics() -> SurrogateMetricsSnapshot {
        GLOBAL_SURROGATE_ENGINE
            .get()
            .map(SurrogateControlEngine::metrics)
            .unwrap_or_default()
    }

    /// Retrieves parsed incoming [`SurrogateCapabilities`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<SurrogateCapabilities>` - Parsed capabilities or `None`.
    #[inline(always)]
    #[must_use]
    pub fn capabilities(ctx: &Context) -> Option<SurrogateCapabilities> {
        ctx.try_get_attribute::<SurrogateCapabilities, _>(SURROGATE_CAPABILITIES_ATTR)
    }

    /// Appends per-request dynamic `Surrogate-Key` / `Cache-Tag` invalidation tags onto `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&[&str]` - Dynamic entity invalidation tags to merge during response handling.
    pub fn add_keys(ctx: &mut Context, keys: &[&str]) {
        if keys.is_empty() {
            return;
        }
        let mut list: Vec<String> = ctx
            .try_get_attribute::<Vec<String>, _>(SURROGATE_DYNAMIC_KEYS_ATTR)
            .unwrap_or_default();
        for &key in keys {
            list.push(key.to_owned());
        }
        ctx.set_attribute(SURROGATE_DYNAMIC_KEYS_ATTR, list);
    }
}

/// Implements [`ServerHook`] for [`SurrogateControlRequestHook`] (`#[request_middleware(-68)]`).
impl ServerHook for SurrogateControlRequestHook {
    /// Constructs the request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path parsing incoming `Surrogate-Capability` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_SURROGATE_ENGINE.get() {
            let _: bool = engine.process_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`SurrogateControlEngine::process_request`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_SURROGATE_ENGINE.get() {
            let _: bool = engine.process_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`SurrogateControlResponseHook`] (`#[response_middleware(-46)]`).
impl ServerHook for SurrogateControlResponseHook {
    /// Constructs the response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path injecting frozen surrogate headers or stripping downstream headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_SURROGATE_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Fallback async entry point delegating to [`SurrogateControlEngine::apply_response`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_SURROGATE_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
