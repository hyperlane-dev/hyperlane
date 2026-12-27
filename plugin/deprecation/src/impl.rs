use super::*;

/// Human-readable formatting for [`DeprecationError`].
impl Display for DeprecationError {
    /// Formats a [`DeprecationError`] message.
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
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidTimestamp(ts) => write!(f, "{ERR_INVALID_TIMESTAMP}{ts}"),
            Self::InvalidLink(uri) => write!(f, "{ERR_INVALID_LINK}{uri}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER}{val}"),
            Self::EmptyRule => f.write_str(ERR_EMPTY_RULE),
            Self::SunsetBeforeDeprecation => f.write_str(ERR_SUNSET_BEFORE_DEP),
            Self::EnforceWithoutSunset => f.write_str(ERR_ENFORCE_WITHOUT_SUNSET),
            Self::DuplicateRule(path) => write!(f, "{ERR_DUPLICATE_RULE}{path}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard [`Error`] implementation for [`DeprecationError`].
impl Error for DeprecationError {}

/// Fluent builders for [`DeprecationRule`].
impl DeprecationRule {
    /// Creates an exact-path [`DeprecationRule`] matching all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Exact-match deprecation rule.
    pub fn exact<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: DeprecationPathMatch::Exact,
            methods: METHOD_MASK_ALL,
            deprecated_at: None,
            sunset_at: None,
            deprecation_link: None,
            sunset_link: None,
            replacement_path: None,
            enforce_sunset: false,
        }
    }

    /// Creates a segment-bounded prefix [`DeprecationRule`] matching all HTTP methods.
    ///
    /// # Arguments
    ///
    /// - `P` - Prefix path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Prefix-match deprecation rule.
    pub fn prefix<P>(pattern: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: DeprecationPathMatch::Prefix,
            methods: METHOD_MASK_ALL,
            deprecated_at: None,
            sunset_at: None,
            deprecation_link: None,
            sunset_link: None,
            replacement_path: None,
            enforce_sunset: false,
        }
    }

    /// Restricts this rule to the specified HTTP method bitmask (`METHOD_BIT_*`).
    ///
    /// # Arguments
    ///
    /// - `u16` - HTTP method bitmask.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_methods(mut self, methods: u16) -> Self {
        self.set_methods(methods);
        self
    }

    /// Sets the RFC 9745 deprecation Unix timestamp in seconds (`Deprecation: @<unix_ts>`).
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_deprecated_at(mut self, unix_ts: i64) -> Self {
        self.set_deprecated_at(Some(unix_ts));
        self
    }

    /// Sets the RFC 8594 sunset Unix timestamp in seconds (pre-formatted as IMF-fixdate `Sunset`).
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_sunset_at(mut self, unix_ts: i64) -> Self {
        self.set_sunset_at(Some(unix_ts));
        self
    }

    /// Sets the RFC 9745 documentation URI emitted as `Link: <uri>; rel="deprecation"`.
    ///
    /// # Arguments
    ///
    /// - `U` - Target URI string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_deprecation_link<U>(mut self, uri: U) -> Self
    where
        U: Into<String>,
    {
        self.set_deprecation_link(Some(uri.into()));
        self
    }

    /// Sets the RFC 8594 sunset policy URI emitted as `Link: <uri>; rel="sunset"`.
    ///
    /// # Arguments
    ///
    /// - `U` - Target URI string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_sunset_link<U>(mut self, uri: U) -> Self
    where
        U: Into<String>,
    {
        self.set_sunset_link(Some(uri.into()));
        self
    }

    /// Sets the successor replacement endpoint URI emitted as `Link: <uri>; rel="successor-version"`.
    ///
    /// # Arguments
    ///
    /// - `U` - Replacement endpoint URI or path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_replacement_path<U>(mut self, path: U) -> Self
    where
        U: Into<String>,
    {
        self.set_replacement_path(Some(path.into()));
        self
    }

    /// Enables or disables automatic HTTP `410 Gone` rejection once `current_time >= sunset_at`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to terminate past-sunset requests with `410 Gone`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    pub fn with_enforce_sunset(mut self, enforce: bool) -> Self {
        self.set_enforce_sunset(enforce);
        self
    }
}

/// Default configuration for [`DeprecationConfig`].
impl Default for DeprecationConfig {
    /// Builds an empty [`DeprecationConfig`] with `preserve_existing_link = true` and JSON `410 Gone` defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            preserve_existing_link: true,
            skip_if_present: false,
            gone_content_type: DEFAULT_GONE_CONTENT_TYPE.to_owned(),
            gone_body: DEFAULT_GONE_BODY.to_owned(),
            clock_override: None,
        }
    }
}

/// Fluent builders for [`DeprecationConfig`].
impl DeprecationConfig {
    /// Appends a [`DeprecationRule`] to this configuration.
    ///
    /// # Arguments
    ///
    /// - `DeprecationRule` - Lifecycle governance rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: DeprecationRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Appends multiple [`DeprecationRule`] entries to this configuration.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator yielding [`DeprecationRule`] items.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rules<I>(mut self, rules: I) -> Self
    where
        I: IntoIterator<Item = DeprecationRule>,
    {
        self.get_mut_rules().extend(rules);
        self
    }

    /// Configures whether existing response `Link` headers are preserved and merged on the stack.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to append onto existing `Link` headers; `false` to replace them.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_preserve_existing_link(mut self, preserve: bool) -> Self {
        self.set_preserve_existing_link(preserve);
        self
    }

    /// Configures whether existing response `Deprecation` or `Sunset` headers are skipped rather than overwritten.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve existing `Deprecation`/`Sunset` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }

    /// Sets the `Content-Type` header emitted on `410 Gone` sunset enforcement responses.
    ///
    /// # Arguments
    ///
    /// - `C` - Valid HTTP `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_gone_content_type<C>(mut self, content_type: C) -> Self
    where
        C: Into<String>,
    {
        self.set_gone_content_type(content_type.into());
        self
    }

    /// Sets the body payload emitted on `410 Gone` sunset enforcement responses.
    ///
    /// # Arguments
    ///
    /// - `B` - Response body string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_gone_body<B>(mut self, body: B) -> Self
    where
        B: Into<String>,
    {
        self.set_gone_body(body.into());
        self
    }

    /// Sets a deterministic Unix timestamp override in seconds (primarily for reproducible tests and replay).
    ///
    /// # Arguments
    ///
    /// - `i64` - Fixed Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_clock_override(mut self, unix_ts: i64) -> Self {
        self.set_clock_override(Some(unix_ts));
        self
    }
}

/// Inherent compilation, formatting, matching, enforcement, and telemetry APIs for [`DeprecationEngine`].
impl DeprecationEngine {
    /// Formats a validated Unix timestamp into an RFC 9745 `Deprecation` structured date string (`@<unix_ts>`).
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<String>` - Formatted RFC 9745 date header value or error.
    pub fn format_deprecation_date(unix_ts: i64) -> DeprecationResult<String> {
        let valid: i64 = validate_unix_timestamp(unix_ts)?;
        let mut buf: [MaybeUninit<u8>; DEP_DATE_STACK_CAP] =
            [const { MaybeUninit::uninit() }; DEP_DATE_STACK_CAP];
        Ok(format_rfc9745_date_stack(valid, &mut buf).to_owned())
    }

    /// Formats a validated Unix timestamp into an RFC 9110 / RFC 8594 IMF-fixdate HTTP-date string.
    ///
    /// # Arguments
    ///
    /// - `i64` - Signed Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<String>` - Exact 29-byte IMF-fixdate string or error.
    pub fn format_sunset_date(unix_ts: i64) -> DeprecationResult<String> {
        let valid: i64 = validate_unix_timestamp(unix_ts)?;
        let mut buf: [MaybeUninit<u8>; IMF_DATE_LEN] =
            [const { MaybeUninit::uninit() }; IMF_DATE_LEN];
        Ok(format_imf_fixdate_stack(valid, &mut buf).to_owned())
    }

    /// Validates and compiles a [`DeprecationConfig`] into an immutable zero-allocation [`DeprecationEngine`].
    ///
    /// # Arguments
    ///
    /// - `DeprecationConfig` - Declarative deprecation and sunset configuration.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: DeprecationConfig) -> DeprecationResult<Self> {
        let gone_ct_raw: &str = config.get_gone_content_type().trim();
        if gone_ct_raw.is_empty() || contains_ctl_bytes(gone_ct_raw.as_bytes()) {
            return Err(DeprecationError::InvalidHeaderValue(
                config.get_gone_content_type().clone(),
            ));
        }
        let gone_content_type: Box<str> = gone_ct_raw.into();
        let gone_body: Box<[u8]> = config.get_gone_body().as_bytes().into();
        let clock_override: Option<i64> = match config.get_clock_override() {
            Some(ts) => Some(validate_unix_timestamp(ts)?),
            None => None,
        };
        let mut compiled_rules: Vec<CompiledDeprecationRule> =
            Vec::with_capacity(config.get_rules().len());
        let mut exact_staging: HashMapXxHash3_64<String, Vec<usize>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut prefix_staging: HashMapXxHash3_64<String, Vec<usize>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for rule in config.get_rules() {
            let norm_path: String = normalize_rule_path(rule.get_pattern().as_str())?;
            let dep_ts: Option<i64> = match rule.get_deprecated_at() {
                Some(ts) => Some(validate_unix_timestamp(ts)?),
                None => None,
            };
            let sun_ts: Option<i64> = match rule.get_sunset_at() {
                Some(ts) => Some(validate_unix_timestamp(ts)?),
                None => None,
            };
            if let (Some(dep), Some(sun)) = (dep_ts, sun_ts)
                && sun < dep
            {
                return Err(DeprecationError::SunsetBeforeDeprecation);
            }
            if rule.get_enforce_sunset() && sun_ts.is_none() {
                return Err(DeprecationError::EnforceWithoutSunset);
            }
            let mut link_buf: String = String::new();
            if let Some(dep_link) = rule.try_get_deprecation_link() {
                if !is_valid_link_uri(dep_link.as_str()) {
                    return Err(DeprecationError::InvalidLink(dep_link.clone()));
                }
                append_link_member(&mut link_buf, dep_link.as_str(), REL_DEPRECATION_SUFFIX);
            }
            if let Some(sun_link) = rule.try_get_sunset_link() {
                if !is_valid_link_uri(sun_link.as_str()) {
                    return Err(DeprecationError::InvalidLink(sun_link.clone()));
                }
                append_link_member(&mut link_buf, sun_link.as_str(), REL_SUNSET_SUFFIX);
            }
            let replacement_path: Option<Box<str>> = match rule.try_get_replacement_path() {
                Some(rep) => {
                    if !is_valid_link_uri(rep.as_str()) {
                        return Err(DeprecationError::InvalidLink(rep.clone()));
                    }
                    append_link_member(&mut link_buf, rep.as_str(), REL_SUCCESSOR_SUFFIX);
                    Some(rep.as_str().into())
                }
                None => None,
            };
            if dep_ts.is_none() && sun_ts.is_none() && link_buf.is_empty() {
                return Err(DeprecationError::EmptyRule);
            }
            let methods: u16 = rule.get_methods();
            let target_map: &mut HashMapXxHash3_64<String, Vec<usize>> = match rule.get_match_kind()
            {
                DeprecationPathMatch::Exact => &mut exact_staging,
                DeprecationPathMatch::Prefix => &mut prefix_staging,
            };
            if let Some(existing_indices) = target_map.get(norm_path.as_str()) {
                for &existing_idx in existing_indices {
                    if (compiled_rules[existing_idx].methods & methods) != 0 {
                        return Err(DeprecationError::DuplicateRule(norm_path));
                    }
                }
            }
            let deprecation_header: Option<Box<str>> = dep_ts.map(|ts: i64| {
                let mut buf: [MaybeUninit<u8>; DEP_DATE_STACK_CAP] =
                    [const { MaybeUninit::uninit() }; DEP_DATE_STACK_CAP];
                Box::<str>::from(format_rfc9745_date_stack(ts, &mut buf))
            });
            let sunset_header: Option<Box<str>> = sun_ts.map(|ts: i64| {
                let mut buf: [MaybeUninit<u8>; IMF_DATE_LEN] =
                    [const { MaybeUninit::uninit() }; IMF_DATE_LEN];
                Box::<str>::from(format_imf_fixdate_stack(ts, &mut buf))
            });
            let link_header: Option<Box<str>> = if link_buf.is_empty() {
                None
            } else {
                Some(link_buf.into_boxed_str())
            };
            let wire_410_full: Arc<[u8]> = build_410_wire(
                &gone_content_type,
                &gone_body,
                deprecation_header.as_deref(),
                sunset_header.as_deref(),
                link_header.as_deref(),
                true,
            );
            let wire_410_head: Arc<[u8]> = build_410_wire(
                &gone_content_type,
                &gone_body,
                deprecation_header.as_deref(),
                sunset_header.as_deref(),
                link_header.as_deref(),
                false,
            );
            let rule_idx: usize = compiled_rules.len();
            let slot_active: ArcAnySendSync = Arc::new(MatchedRuleSlot {
                rule_idx,
                is_sunset: false,
            });
            let slot_sunset: ArcAnySendSync = Arc::new(MatchedRuleSlot {
                rule_idx,
                is_sunset: true,
            });
            let slot_pending_gone: ArcAnySendSync = Arc::new(PendingGoneSlot { rule_idx });
            compiled_rules.push(CompiledDeprecationRule {
                methods,
                deprecated_at: dep_ts,
                sunset_at: sun_ts,
                deprecation_header,
                sunset_header,
                link_header,
                replacement_path,
                enforce_sunset: rule.get_enforce_sunset(),
                wire_410_full,
                wire_410_head,
                slot_active,
                slot_sunset,
                slot_pending_gone,
            });
            target_map.entry(norm_path).or_default().push(rule_idx);
        }
        let mut exact_small_vec: Vec<(Box<str>, Box<[usize]>)> = Vec::new();
        let mut exact_map: HashMapXxHash3_64<Box<str>, Box<[usize]>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_root_indices: Option<Box<[usize]>> = None;
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_len_mask: u64 = 0;
        let mut exact_has_long: bool = false;
        for path in exact_staging.keys() {
            let len: usize = path.len();
            if len > 1 && len < exact_min_len {
                exact_min_len = len;
            }
        }
        let use_exact_small: bool = exact_staging.len() <= EXACT_LINEAR_THRESHOLD;
        if use_exact_small {
            exact_small_vec.reserve(exact_staging.len());
        } else {
            exact_map.reserve(exact_staging.len());
        }
        for (path, indices) in exact_staging {
            let boxed_indices: Box<[usize]> = indices.into_boxed_slice();
            let pb: &[u8] = path.as_bytes();
            if pb.len() <= 1 {
                exact_root_indices = Some(boxed_indices);
                continue;
            }
            let b: usize = path_mix_bit(pb, exact_min_len);
            exact_mask[b >> 6] |= 1u64 << (b & 63);
            if pb.len() < 64 {
                exact_len_mask |= 1u64 << pb.len();
            } else {
                exact_has_long = true;
            }
            if use_exact_small {
                exact_small_vec.push((path.into_boxed_str(), boxed_indices));
            } else {
                let _: Option<Box<[usize]>> =
                    exact_map.insert(path.into_boxed_str(), boxed_indices);
            }
        }
        let mut any_methods_mask: u16 = 0;
        for rule in &compiled_rules {
            any_methods_mask |= rule.methods;
        }
        let mut prefix_vec: Vec<CompiledPrefixBucket> = Vec::with_capacity(prefix_staging.len());
        for (prefix, indices) in prefix_staging {
            prefix_vec.push(CompiledPrefixBucket {
                prefix: prefix.into_boxed_str(),
                rule_indices: indices.into_boxed_slice(),
            });
        }
        prefix_vec.sort_by(|a: &CompiledPrefixBucket, b: &CompiledPrefixBucket| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_has_root: bool = false;
        for bucket in &prefix_vec {
            let bytes: &[u8] = bucket.prefix.as_bytes();
            if bytes.len() <= 1 {
                prefix_has_root = true;
            } else if bytes.len() < prefix_min_len {
                prefix_min_len = bytes.len();
            }
        }
        for bucket in &prefix_vec {
            let bytes: &[u8] = bucket.prefix.as_bytes();
            if bytes.len() > 1 {
                let b: usize = path_mix_bit(bytes, prefix_min_len);
                prefix_mask[b >> 6] |= 1u64 << (b & 63);
            }
        }
        let has_exact: bool =
            exact_root_indices.is_some() || !exact_small_vec.is_empty() || !exact_map.is_empty();
        let has_prefixes: bool = !prefix_vec.is_empty();
        let telemetry: Box<[DeprecationTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| DeprecationTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(DeprecationEngineInner {
                rules: compiled_rules.into_boxed_slice(),
                any_methods_mask,
                exact_small: exact_small_vec.into_boxed_slice(),
                exact_map,
                exact_root_indices,
                exact_mask,
                exact_min_len,
                exact_len_mask,
                exact_has_long,
                prefix_buckets: prefix_vec.into_boxed_slice(),
                prefix_mask,
                prefix_min_len,
                prefix_has_root,
                has_exact,
                has_prefixes,
                preserve_existing_link: config.get_preserve_existing_link(),
                skip_if_present: config.get_skip_if_present(),
                gone_content_type,
                gone_body,
                clock_override,
                telemetry,
            }),
        })
    }

    /// Resolves the effective Unix timestamp in seconds using `clock_override` or the monotonic wall clock.
    ///
    /// # Returns
    ///
    /// - `i64` - Effective Unix timestamp in seconds.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn now_unix_secs(&self) -> i64 {
        let Self { inner } = self;
        match inner.clock_override {
            Some(ts) => ts,
            None => current_unix_secs(),
        }
    }

    /// Finds the first compiled rule index matching `(path, method)` (exact before longest prefix).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    /// - `&Method` - Incoming HTTP request method.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched compiled rule index, or `None`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn match_rule_idx(&self, path: &str, method: &Method) -> Option<usize> {
        let Self { inner } = self;
        let method_bit: u16 = method_to_bit(method);
        if (inner.any_methods_mask & method_bit) == 0 {
            return None;
        }
        let norm_path: &str = normalize_request_path(path);
        let bytes: &[u8] = norm_path.as_bytes();
        if inner.has_exact {
            if bytes.len() <= 1 {
                if let Some(ref indices) = inner.exact_root_indices {
                    for &idx in indices.iter() {
                        if (inner.rules[idx].methods & method_bit) != 0 {
                            return Some(idx);
                        }
                    }
                }
            } else {
                let len_ok: bool = if bytes.len() < 64 {
                    ((inner.exact_len_mask >> bytes.len()) & 1) != 0
                } else {
                    inner.exact_has_long
                };
                if len_ok {
                    let b: usize = path_mix_bit(bytes, inner.exact_min_len);
                    let byte_hit: bool = (inner.exact_mask[b >> 6] & (1u64 << (b & 63))) != 0;
                    if byte_hit {
                        if !inner.exact_small.is_empty() {
                            for (pattern, indices) in inner.exact_small.iter() {
                                if pattern.as_ref() == norm_path {
                                    for &idx in indices.iter() {
                                        if (inner.rules[idx].methods & method_bit) != 0 {
                                            return Some(idx);
                                        }
                                    }
                                    break;
                                }
                            }
                        } else if let Some(indices) = inner.exact_map.get(norm_path) {
                            for &idx in indices.iter() {
                                if (inner.rules[idx].methods & method_bit) != 0 {
                                    return Some(idx);
                                }
                            }
                        }
                    }
                }
            }
        }
        if inner.has_prefixes {
            let may_match: bool = if inner.prefix_has_root {
                true
            } else if bytes.len() < inner.prefix_min_len {
                false
            } else {
                let b: usize = path_mix_bit(bytes, inner.prefix_min_len);
                (inner.prefix_mask[b >> 6] & (1u64 << (b & 63))) != 0
            };
            if may_match {
                for bucket in inner.prefix_buckets.iter() {
                    if matches_segment_prefix(norm_path, &bucket.prefix) {
                        for &idx in bucket.rule_indices.iter() {
                            if (inner.rules[idx].methods & method_bit) != 0 {
                                return Some(idx);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Builds a public [`DeprecationMatch`] descriptor for compiled rule `rule_idx`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Compiled rule index.
    /// - `bool` - Whether the sunset timestamp has been reached.
    ///
    /// # Returns
    ///
    /// - `DeprecationMatch` - Populated match metadata.
    pub(crate) fn build_match_descriptor(
        &self,
        rule_idx: usize,
        is_sunset: bool,
    ) -> DeprecationMatch {
        let Self { inner } = self;
        let rule: &CompiledDeprecationRule = &inner.rules[rule_idx];
        DeprecationMatch {
            deprecated_at: rule.deprecated_at,
            sunset_at: rule.sunset_at,
            deprecation_header: rule.deprecation_header.as_deref().map(str::to_owned),
            sunset_header: rule.sunset_header.as_deref().map(str::to_owned),
            link_header: rule.link_header.as_deref().map(str::to_owned),
            replacement_path: rule.replacement_path.as_deref().map(str::to_owned),
            is_sunset,
            enforce_sunset: rule.enforce_sunset,
        }
    }

    /// Evaluates `request` against compiled deprecation and sunset rules without mutating [`Context`] or telemetry.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<DeprecationMatch>` - Matched lifecycle metadata, or `None`.
    pub fn match_request(&self, request: &Request) -> Option<DeprecationMatch> {
        let Self { inner } = self;
        let rule_idx: usize =
            self.match_rule_idx(request.get_path().as_str(), request.get_method())?;
        let rule: &CompiledDeprecationRule = &inner.rules[rule_idx];
        let is_sunset: bool = rule
            .sunset_at
            .is_some_and(|sun_ts: i64| self.now_unix_secs() >= sun_ts);
        Some(self.build_match_descriptor(rule_idx, is_sunset))
    }

    /// Evaluates incoming request rules, stashes the matched slot into `ctx`, and returns `Some(rule_idx)` when `410 Gone` must be sent.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched rule index requiring `410 Gone` rejection, or `None` to continue.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn evaluate_request_internal(&self, ctx: &mut Context) -> Option<usize> {
        let Self { inner } = self;
        let stripe: &DeprecationTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let _: u64 = stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let request: &Request = ctx.get_request();
        let Some(rule_idx) = self.match_rule_idx(request.get_path().as_str(), request.get_method())
        else {
            remove_context_attr_if_present(ctx, ATTR_MAP_KEY_MATCH);
            return None;
        };
        let _: u64 = stripe.rules_matched.fetch_add(1, Ordering::Relaxed);
        let rule: &CompiledDeprecationRule = &inner.rules[rule_idx];
        let is_sunset: bool = rule
            .sunset_at
            .is_some_and(|sun_ts: i64| self.now_unix_secs() >= sun_ts);
        let slot_ref: &ArcAnySendSync = if is_sunset {
            &rule.slot_sunset
        } else {
            &rule.slot_active
        };
        set_context_attr_reusing_slot_ref(ctx, ATTR_MAP_KEY_MATCH, slot_ref);
        if is_sunset && rule.enforce_sunset {
            let _: u64 = stripe.sunset_enforced_410.fetch_add(1, Ordering::Relaxed);
            return Some(rule_idx);
        }
        None
    }

    /// Evaluates incoming request rules for `ctx`, returning `true` when processing continues or `false` when `410 Gone` is enforced.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` to continue request handling; `false` when past-sunset `410 Gone` enforcement triggered.
    pub fn apply_request(&self, ctx: &mut Context) -> bool {
        self.evaluate_request_internal(ctx).is_none()
    }

    /// Emits a `410 Gone` response for compiled rule `rule_idx` using frozen HTTP/1.1 wire bytes or H2/H3 fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `usize` - Compiled rule index triggering `410 Gone`.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write result.
    pub(crate) async fn send_gone_response(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        rule_idx: usize,
    ) -> Result<(), ResponseError> {
        let Self { inner } = self;
        let rule: &CompiledDeprecationRule = &inner.rules[rule_idx];
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_http1: bool = matches!(
            ctx.get_request().get_version(),
            HttpVersion::Http1_1 | HttpVersion::Http1_0
        );
        if is_http1 {
            let wire: &[u8] = if is_head {
                &rule.wire_410_head
            } else {
                &rule.wire_410_full
            };
            return stream.try_send(wire).await;
        }
        let response: &mut Response = ctx.get_mut_response();
        response
            .set_status_code(HttpStatus::Gone.code())
            .set_header(CONTENT_TYPE, &*inner.gone_content_type);
        if let Some(dep) = rule.deprecation_header.as_deref() {
            response.set_header(HEADER_DEPRECATION, dep);
        }
        let sun: &str = rule.sunset_header.as_deref().unwrap_or_default();
        response.set_header(HEADER_SUNSET, sun);
        if let Some(link) = rule.link_header.as_deref() {
            response.set_header(HEADER_LINK, link);
        }
        if !is_head {
            response.set_body(&*inner.gone_body);
        }
        ctx.try_send_response(stream).await
    }

    /// Applies dynamic per-request lifecycle headers on the cold path when `mark_deprecated` or `mark_sunset` was called.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Outgoing HTTP response.
    /// - `&ArcAnySendSync` - Stored dynamic deprecation attribute.
    ///
    /// # Returns
    ///
    /// - `Option<LifecycleApplyResult>` - Applied counts when downcast succeeded.
    #[cold]
    #[inline(never)]
    fn apply_dynamic_attr(
        &self,
        response: &mut Response,
        dyn_arc: &ArcAnySendSync,
    ) -> Option<LifecycleApplyResult> {
        let Self { inner } = self;
        let dyn_state: &DynamicDeprecationState =
            dyn_arc.downcast_ref::<DynamicDeprecationState>()?;
        Some(apply_lifecycle_headers(
            response,
            dyn_state.deprecation_header.as_deref(),
            dyn_state.sunset_header.as_deref(),
            dyn_state.link_header.as_deref(),
            inner.preserve_existing_link,
            inner.skip_if_present,
        ))
    }

    /// Injects compiled rule and/or dynamic per-request `Deprecation`, `Sunset`, and `Link` headers onto `ctx`'s response.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one lifecycle header was inserted or updated.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        if ctx.get_attributes().is_empty() {
            return false;
        }
        let (matched_slot, dynamic_arc): DeprecationAttrPair =
            find_deprecation_attrs_pair(ctx.get_attributes());
        if matched_slot.is_none() && dynamic_arc.is_none() {
            return false;
        }
        let mut any_dep: bool = false;
        let mut any_sun: bool = false;
        let mut any_link: bool = false;
        let mut total_skipped: u64 = 0;
        let response: &mut Response = ctx.get_mut_response();
        if let Some(slot) = matched_slot {
            let rule: &CompiledDeprecationRule = &inner.rules[slot.rule_idx];
            let (d, s, l, sk): (bool, bool, bool, u64) = apply_lifecycle_headers(
                response,
                rule.deprecation_header.as_deref(),
                rule.sunset_header.as_deref(),
                rule.link_header.as_deref(),
                inner.preserve_existing_link,
                inner.skip_if_present,
            );
            any_dep |= d;
            any_sun |= s;
            any_link |= l;
            total_skipped += sk;
        }
        let mut had_dynamic: bool = false;
        if let Some(ref dyn_arc) = dynamic_arc
            && let Some((d, s, l, sk)) = self.apply_dynamic_attr(response, dyn_arc)
        {
            had_dynamic = true;
            any_dep |= d;
            any_sun |= s;
            any_link |= l;
            total_skipped += sk;
        }
        let stripe: &DeprecationTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        if any_dep {
            let _: u64 = stripe.deprecation_injected.fetch_add(1, Ordering::Relaxed);
        }
        if any_sun {
            let _: u64 = stripe.sunset_injected.fetch_add(1, Ordering::Relaxed);
        }
        if any_link {
            let _: u64 = stripe.links_injected.fetch_add(1, Ordering::Relaxed);
        }
        if had_dynamic {
            let _: u64 = stripe.dynamic_marked.fetch_add(1, Ordering::Relaxed);
        }
        if total_skipped > 0 {
            let _: u64 = stripe
                .skipped_present
                .fetch_add(total_skipped, Ordering::Relaxed);
        }
        let any_lifecycle: bool = any_dep || any_sun;
        any_lifecycle || any_link
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`DeprecationMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `DeprecationMetricsSnapshot` - Aggregated telemetry counts.
    pub fn metrics(&self) -> DeprecationMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: DeprecationMetricsSnapshot = DeprecationMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.requests_evaluated += stripe.requests_evaluated.load(Ordering::Relaxed);
            snap.rules_matched += stripe.rules_matched.load(Ordering::Relaxed);
            snap.deprecation_injected += stripe.deprecation_injected.load(Ordering::Relaxed);
            snap.sunset_injected += stripe.sunset_injected.load(Ordering::Relaxed);
            snap.links_injected += stripe.links_injected.load(Ordering::Relaxed);
            snap.sunset_enforced_410 += stripe.sunset_enforced_410.load(Ordering::Relaxed);
            snap.dynamic_marked += stripe.dynamic_marked.load(Ordering::Relaxed);
            snap.skipped_present += stripe.skipped_present.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.rules_matched.store(0, Ordering::Relaxed);
            stripe.deprecation_injected.store(0, Ordering::Relaxed);
            stripe.sunset_injected.store(0, Ordering::Relaxed);
            stripe.links_injected.store(0, Ordering::Relaxed);
            stripe.sunset_enforced_410.store(0, Ordering::Relaxed);
            stripe.dynamic_marked.store(0, Ordering::Relaxed);
            stripe.skipped_present.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper APIs for [`DeprecationPlugin`].
impl DeprecationPlugin {
    /// Compiles a standalone [`DeprecationEngine`] from `config`.
    ///
    /// # Arguments
    ///
    /// - `DeprecationConfig` - Lifecycle governance configuration.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<DeprecationEngine>` - Compiled engine or validation error.
    pub fn compile(config: DeprecationConfig) -> DeprecationResult<DeprecationEngine> {
        DeprecationEngine::compile(config)
    }

    /// Compiles and installs the global [`DeprecationEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `DeprecationConfig` - Lifecycle governance configuration.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<DeprecationEngine>` - Installed engine handle or error.
    pub fn init(config: DeprecationConfig) -> DeprecationResult<DeprecationEngine> {
        let engine: DeprecationEngine = DeprecationEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-compiled [`DeprecationEngine`] as the global singleton once.
    ///
    /// # Arguments
    ///
    /// - `DeprecationEngine` - Pre-compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<()>` - `Ok(())` on first initialization, or [`DeprecationError::AlreadyInitialized`].
    pub fn init_with_engine(engine: DeprecationEngine) -> DeprecationResult<()> {
        GLOBAL_DEPRECATION_ENGINE
            .set(engine)
            .map_err(|_: DeprecationEngine| DeprecationError::AlreadyInitialized)
    }

    /// Reports whether the global [`DeprecationEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`DeprecationPlugin::init`] succeeds.
    pub fn is_initialized() -> bool {
        GLOBAL_DEPRECATION_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`DeprecationEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<DeprecationEngine>` - Installed global engine handle, or `None`.
    pub fn engine() -> Option<DeprecationEngine> {
        GLOBAL_DEPRECATION_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<DeprecationMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<DeprecationMetricsSnapshot> {
        GLOBAL_DEPRECATION_ENGINE
            .get()
            .map(DeprecationEngine::metrics)
    }

    /// Reads the matched [`DeprecationMatch`] descriptor attached to `ctx`, if a rule matched under the global engine.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<DeprecationMatch>` - Matched lifecycle metadata, or `None`.
    pub fn get_match(ctx: &Context) -> Option<DeprecationMatch> {
        let engine: &DeprecationEngine = GLOBAL_DEPRECATION_ENGINE.get()?;
        Self::get_match_with_engine(ctx, engine)
    }

    /// Reads the matched [`DeprecationMatch`] descriptor attached to `ctx` using a specific [`DeprecationEngine`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `&DeprecationEngine` - Engine that evaluated `ctx`.
    ///
    /// # Returns
    ///
    /// - `Option<DeprecationMatch>` - Matched lifecycle metadata, or `None`.
    pub fn get_match_with_engine(
        ctx: &Context,
        engine: &DeprecationEngine,
    ) -> Option<DeprecationMatch> {
        let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
        if attrs.is_empty() {
            return None;
        }
        let slot: MatchedRuleSlot = if attrs.capacity() <= SMALL_MAP_SCAN_LIMIT {
            attrs
                .iter()
                .find(|(k, _): &(&String, &ArcAnySendSync)| k.as_str() == ATTR_MAP_KEY_MATCH)
                .and_then(|(_, any): (&String, &ArcAnySendSync)| {
                    any.downcast_ref::<MatchedRuleSlot>()
                })
                .copied()?
        } else {
            attrs
                .get(ATTR_MAP_KEY_MATCH)
                .and_then(|any: &ArcAnySendSync| any.downcast_ref::<MatchedRuleSlot>())
                .copied()?
        };
        Some(engine.build_match_descriptor(slot.rule_idx, slot.is_sunset))
    }

    /// Dynamically marks the current request in `ctx` with an RFC 9745 `Deprecation` header and optional `rel="deprecation"` link.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `i64` - Signed Unix timestamp in seconds for `Deprecation: @<unix_ts>`.
    /// - `Option<&str>` - Optional documentation URI emitted as `Link: <uri>; rel="deprecation"`.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<()>` - `Ok(())` when recorded, or validation error.
    pub fn mark_deprecated(
        ctx: &mut Context,
        deprecated_at: i64,
        deprecation_link: Option<&str>,
    ) -> DeprecationResult<()> {
        let dep_header: String = DeprecationEngine::format_deprecation_date(deprecated_at)?;
        let validated_link: Option<&str> = match deprecation_link {
            Some(uri) => {
                if !is_valid_link_uri(uri) {
                    return Err(DeprecationError::InvalidLink(uri.to_owned()));
                }
                Some(uri)
            }
            None => None,
        };
        let mut state: DynamicDeprecationState = ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_DYNAMIC)
            .and_then(|any: &ArcAnySendSync| any.downcast_ref::<DynamicDeprecationState>())
            .cloned()
            .unwrap_or_default();
        state.deprecation_header = Some(dep_header);
        if let Some(uri) = validated_link {
            let mut link_buf: String = state.link_header.unwrap_or_default();
            append_link_member(&mut link_buf, uri, REL_DEPRECATION_SUFFIX);
            state.link_header = Some(link_buf);
        }
        set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_DYNAMIC, Arc::new(state));
        Ok(())
    }

    /// Dynamically marks the current request in `ctx` with an RFC 8594 `Sunset` IMF-fixdate header and optional `rel="sunset"` link.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `i64` - Signed Unix timestamp in seconds formatted as IMF-fixdate `Sunset`.
    /// - `Option<&str>` - Optional sunset policy URI emitted as `Link: <uri>; rel="sunset"`.
    ///
    /// # Returns
    ///
    /// - `DeprecationResult<()>` - `Ok(())` when recorded, or validation error.
    pub fn mark_sunset(
        ctx: &mut Context,
        sunset_at: i64,
        sunset_link: Option<&str>,
    ) -> DeprecationResult<()> {
        let sun_header: String = DeprecationEngine::format_sunset_date(sunset_at)?;
        let validated_link: Option<&str> = match sunset_link {
            Some(uri) => {
                if !is_valid_link_uri(uri) {
                    return Err(DeprecationError::InvalidLink(uri.to_owned()));
                }
                Some(uri)
            }
            None => None,
        };
        let mut state: DynamicDeprecationState = ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_DYNAMIC)
            .and_then(|any: &ArcAnySendSync| any.downcast_ref::<DynamicDeprecationState>())
            .cloned()
            .unwrap_or_default();
        state.sunset_header = Some(sun_header);
        if let Some(uri) = validated_link {
            let mut link_buf: String = state.link_header.unwrap_or_default();
            append_link_member(&mut link_buf, uri, REL_SUNSET_SUFFIX);
            state.link_header = Some(link_buf);
        }
        set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_DYNAMIC, Arc::new(state));
        Ok(())
    }
}

/// Implements [`ServerHook`] for [`DeprecationRequestHook`] (`#[request_middleware(-127)]`).
impl ServerHook for DeprecationRequestHook {
    /// Synchronously evaluates deprecation/sunset rules and defers to async `handle` only when `410 Gone` must be sent.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when `410 Gone` enforcement triggers.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_DEPRECATION_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let Some(rule_idx) = engine.evaluate_request_internal(ctx) else {
            return Some(Status::Continue);
        };
        let DeprecationEngine { inner } = engine;
        set_context_attr_reusing_slot(
            ctx,
            ATTR_MAP_KEY_PENDING_GONE,
            Arc::clone(&inner.rules[rule_idx].slot_pending_gone),
        );
        None
    }

    /// Constructs [`DeprecationRequestHook`].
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

    /// Sends frozen HTTP/1.1 `410 Gone` (or H2/H3 fallback) when an enforced past-sunset rule triggered.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending `410 Gone`, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_DEPRECATION_ENGINE.get() else {
            return Status::Continue;
        };
        let pending_idx: Option<usize> = ctx
            .get_mut_attributes()
            .remove(ATTR_MAP_KEY_PENDING_GONE)
            .and_then(|any: ArcAnySendSync| any.downcast_ref::<PendingGoneSlot>().copied())
            .map(|slot: PendingGoneSlot| slot.rule_idx);
        let gone_rule_idx: Option<usize> = match pending_idx {
            Some(idx) => Some(idx),
            None => engine.evaluate_request_internal(ctx),
        };
        if let Some(rule_idx) = gone_rule_idx {
            let _: Result<(), ResponseError> =
                engine.send_gone_response(stream, ctx, rule_idx).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`DeprecationResponseHook`] (`#[response_middleware(-37)]`).
impl ServerHook for DeprecationResponseHook {
    /// Synchronously injects pre-baked `Deprecation`, `Sunset`, and `Link` headers with zero future allocation.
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
        if let Some(engine) = GLOBAL_DEPRECATION_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        } else if let Some(dyn_arc) = ctx.get_attributes().get(ATTR_MAP_KEY_DYNAMIC).cloned()
            && let Some(dyn_state) = dyn_arc.downcast_ref::<DynamicDeprecationState>()
        {
            let response: &mut Response = ctx.get_mut_response();
            let _: (bool, bool, bool, u64) = apply_lifecycle_headers(
                response,
                dyn_state.deprecation_header.as_deref(),
                dyn_state.sunset_header.as_deref(),
                dyn_state.link_header.as_deref(),
                true,
                false,
            );
        }
        Some(Status::Continue)
    }

    /// Constructs [`DeprecationResponseHook`].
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
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
