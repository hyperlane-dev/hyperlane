use super::*;

/// Constructors for [`VariantWeight`].
impl VariantWeight {
    /// Creates a weighted variant arm.
    ///
    /// # Arguments
    ///
    /// - `S` - Variant label.
    /// - `u16` - Share in basis points (`0..=10_000`, `100` = 1%).
    ///
    /// # Returns
    ///
    /// - `Self` - Variant weight entry.
    pub fn new<S>(name: S, weight_bps: u16) -> Self
    where
        S: Into<String>,
    {
        Self {
            name: name.into(),
            weight_bps: weight_bps.min(BASIS_POINTS_MAX),
        }
    }
}

/// Constructors for [`ExperimentRule`].
impl ExperimentRule {
    /// Creates an [`ExperimentRule`] with `name`, `path_prefix`, and `default_variant`.
    ///
    /// # Arguments
    ///
    /// - `N` - Experiment name.
    /// - `P` - Path prefix scope.
    /// - `D` - Fallback variant label.
    ///
    /// # Returns
    ///
    /// - `Self` - New experiment rule.
    pub fn new<N, P, D>(name: N, path_prefix: P, default_variant: D) -> Self
    where
        N: Into<String>,
        P: Into<String>,
        D: Into<String>,
    {
        Self {
            name: name.into(),
            path_prefix: path_prefix.into(),
            variants: Vec::new(),
            default_variant: default_variant.into(),
        }
    }

    /// Appends a weighted variant arm to this experiment.
    ///
    /// # Arguments
    ///
    /// - `S` - Variant name.
    /// - `u16` - Share in basis points (`0..=10_000`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated experiment rule.
    pub fn with_variant<S>(mut self, name: S, weight_bps: u16) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_variants()
            .push(VariantWeight::new(name, weight_bps));
        self
    }
}

/// Context extraction helpers for [`CanaryDecision`].
impl CanaryDecision {
    /// Retrieves the [`CanaryDecision`] attached by [`CanaryRequestHook`] from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Assigned variant decision, if an experiment matched.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        ctx.try_get_attribute::<Self, _>(ATTR_CANARY_DECISION)
    }

    /// Reports whether the selected variant equals `expected`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Variant name to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    pub fn is_variant(&self, expected: &str) -> bool {
        self.get_variant().as_str() == expected
    }
}

/// Default construction for [`CanaryConfig`].
impl Default for CanaryConfig {
    /// Builds a default [`CanaryConfig`] bucketing on `x-user-id` and emitting `x-variant`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            experiments: Vec::new(),
            sticky_header: DEFAULT_STICKY_HEADER.to_owned(),
            sticky_cookie: None,
            override_header: Some(DEFAULT_OVERRIDE_HEADER.to_owned()),
            variant_response_header: DEFAULT_VARIANT_HEADER.to_owned(),
            emit_vary: true,
        }
    }
}

/// Fluent builders for [`CanaryConfig`].
impl CanaryConfig {
    /// Registers an [`ExperimentRule`] in this configuration.
    ///
    /// # Arguments
    ///
    /// - `ExperimentRule` - Experiment or feature-flag rollout rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_experiment(mut self, rule: ExperimentRule) -> Self {
        self.get_mut_experiments().push(rule);
        self
    }

    /// Sets the sticky identity header name.
    ///
    /// # Arguments
    ///
    /// - `S` - Header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sticky_header<S>(mut self, header: S) -> Self
    where
        S: Into<String>,
    {
        self.set_sticky_header(header.into());
        self
    }

    /// Sets an optional fallback sticky cookie name.
    ///
    /// # Arguments
    ///
    /// - `S` - Cookie name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_sticky_cookie<S>(mut self, cookie: S) -> Self
    where
        S: Into<String>,
    {
        self.set_sticky_cookie(Some(cookie.into()));
        self
    }
}

/// Evaluation and assignment methods for [`CanaryPlugin`].
impl CanaryPlugin {
    /// Compiles `config` into sorted cumulative-threshold experiment tables.
    ///
    /// # Arguments
    ///
    /// - `CanaryConfig` - Canary configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled plugin.
    pub fn new(config: CanaryConfig) -> Self {
        let mut rules: Vec<CompiledExperiment> = config
            .get_experiments()
            .iter()
            .map(|exp: &ExperimentRule| {
                let mut acc: u16 = 0;
                let mut cumulative: Vec<(u16, String)> =
                    Vec::with_capacity(exp.get_variants().len());
                for arm in exp.get_variants() {
                    if arm.get_weight_bps() == 0 {
                        continue;
                    }
                    acc = acc
                        .saturating_add(arm.get_weight_bps())
                        .min(BASIS_POINTS_MAX);
                    cumulative.push((acc, arm.get_name().clone()));
                }
                CompiledExperiment {
                    name: exp.get_name().clone(),
                    prefix: normalize_prefix(exp.get_path_prefix()),
                    cumulative: cumulative.into_boxed_slice(),
                    default_variant: exp.get_default_variant().clone(),
                }
            })
            .collect();
        rules.sort_by(|a: &CompiledExperiment, b: &CompiledExperiment| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let sticky_header_lower: String = config.get_sticky_header().trim().to_ascii_lowercase();
        let override_header_lower: Option<String> = config
            .try_get_override_header()
            .as_ref()
            .map(|h: &String| h.trim().to_ascii_lowercase())
            .filter(|h: &String| !h.is_empty());
        let variant_header_lower: String = config
            .get_variant_response_header()
            .trim()
            .to_ascii_lowercase();
        Self {
            config,
            rules: rules.into_boxed_slice(),
            sticky_header_lower,
            override_header_lower,
            variant_header_lower,
        }
    }

    /// Initializes the global [`CanaryPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `CanaryConfig` - Canary configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the global plugin.
    pub fn init(config: CanaryConfig) -> &'static Self {
        CANARY_PLUGIN.get_or_init(|| Self::new(config))
    }

    /// Returns the initialized global [`CanaryPlugin`], if configured.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        CANARY_PLUGIN.get()
    }

    /// Evaluates the highest-specificity matching experiment for `request`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<CanaryDecision>` - Selected variant decision when an experiment matches.
    #[inline]
    pub fn evaluate(&self, request: &Request) -> Option<CanaryDecision> {
        let Self {
            config,
            rules,
            sticky_header_lower,
            override_header_lower,
            ..
        } = self;
        let path: &str = request.get_path();
        let rule: &CompiledExperiment = rules
            .iter()
            .find(|r: &&CompiledExperiment| path_matches_prefix(path, &r.prefix))?;
        if let Some(ov_header) = override_header_lower
            && let Some(ov_val) = request
                .get_headers()
                .get(ov_header.as_str())
                .and_then(|vals: &VecDeque<String>| vals.back())
        {
            let trimmed: &str = ov_val.trim();
            if !trimmed.is_empty() {
                return Some(CanaryDecision {
                    experiment: rule.name.clone(),
                    variant: trimmed.to_owned(),
                    bucket: 0,
                    overridden: true,
                });
            }
        }
        let subject: &str = if !sticky_header_lower.is_empty()
            && let Some(val) = request
                .get_headers()
                .get(sticky_header_lower.as_str())
                .and_then(|vals: &VecDeque<String>| vals.back())
        {
            val.trim()
        } else if let Some(cookie_name) = config.try_get_sticky_cookie()
            && let Some(raw_cookie) = request
                .get_headers()
                .get(COOKIE)
                .and_then(|vals: &VecDeque<String>| vals.back())
            && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
        {
            found
        } else {
            path
        };
        let bucket: u16 = bucket_basis_points(&rule.name, subject);
        for (upper, variant_name) in rule.cumulative.iter() {
            if bucket < *upper {
                return Some(CanaryDecision {
                    experiment: rule.name.clone(),
                    variant: variant_name.clone(),
                    bucket,
                    overridden: false,
                });
            }
        }
        Some(CanaryDecision {
            experiment: rule.name.clone(),
            variant: rule.default_variant.clone(),
            bucket,
            overridden: false,
        })
    }

    /// Evaluates matching experiment rules and writes [`CanaryDecision`] directly into `ctx`, reusing unique attribute buffers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    #[inline]
    pub(crate) fn evaluate_into_context(&self, ctx: &mut Context) {
        let Self {
            config,
            rules,
            sticky_header_lower,
            override_header_lower,
            ..
        } = self;
        let matched: Option<CanaryRuleMatch> = {
            let request: &Request = ctx.get_request();
            let path: &str = request.get_path();
            if let Some((rule_idx, rule)) = rules
                .iter()
                .enumerate()
                .find(|(_, r): &(usize, &CompiledExperiment)| path_matches_prefix(path, &r.prefix))
            {
                if let Some(ov_header) = override_header_lower
                    && let Some(ov_val) = request
                        .get_headers()
                        .get(ov_header.as_str())
                        .and_then(|vals: &VecDeque<String>| vals.back())
                    && !ov_val.trim().is_empty()
                {
                    Some(CanaryRuleMatch {
                        rule_idx,
                        arm_idx: None,
                        override_variant: Some(ov_val.trim().to_owned()),
                        bucket: 0,
                        overridden: true,
                    })
                } else {
                    let subject: &str = if !sticky_header_lower.is_empty()
                        && let Some(val) = request
                            .get_headers()
                            .get(sticky_header_lower.as_str())
                            .and_then(|vals: &VecDeque<String>| vals.back())
                    {
                        val.trim()
                    } else if let Some(cookie_name) = config.try_get_sticky_cookie()
                        && let Some(raw_cookie) = request
                            .get_headers()
                            .get(COOKIE)
                            .and_then(|vals: &VecDeque<String>| vals.back())
                        && let Some(found) = find_cookie_slice(raw_cookie, cookie_name)
                    {
                        found
                    } else {
                        path
                    };
                    let bucket: u16 = bucket_basis_points(&rule.name, subject);
                    let mut arm_idx: Option<usize> = None;
                    for (idx, (upper, _)) in rule.cumulative.iter().enumerate() {
                        if bucket < *upper {
                            arm_idx = Some(idx);
                            break;
                        }
                    }
                    Some(CanaryRuleMatch {
                        rule_idx,
                        arm_idx,
                        override_variant: None,
                        bucket,
                        overridden: false,
                    })
                }
            } else {
                None
            }
        };
        let Some(CanaryRuleMatch {
            rule_idx,
            arm_idx,
            override_variant,
            bucket,
            overridden,
        }) = matched
        else {
            return;
        };
        let rule: &CompiledExperiment = &rules[rule_idx];
        let rule_variant_ref: &str = if let Some(idx) = arm_idx {
            rule.cumulative[idx].1.as_str()
        } else {
            rule.default_variant.as_str()
        };
        if let Some(slot) = ctx
            .get_mut_attributes()
            .get_mut(ATTR_CANARY_DECISION_MAP_KEY)
        {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<CanaryDecision>()
            {
                existing.experiment.clear();
                existing.experiment.push_str(&rule.name);
                if let Some(ov) = override_variant {
                    existing.variant = ov;
                } else {
                    existing.variant.clear();
                    existing.variant.push_str(rule_variant_ref);
                }
                existing.bucket = bucket;
                existing.overridden = overridden;
                return;
            }
            let variant_owned: String =
                override_variant.unwrap_or_else(|| rule_variant_ref.to_owned());
            *slot = Arc::new(CanaryDecision {
                experiment: rule.name.clone(),
                variant: variant_owned,
                bucket,
                overridden,
            });
            return;
        }
        let variant_owned: String = override_variant.unwrap_or_else(|| rule_variant_ref.to_owned());
        ctx.get_mut_attributes().insert(
            ATTR_CANARY_DECISION_MAP_KEY.to_owned(),
            Arc::new(CanaryDecision {
                experiment: rule.name.clone(),
                variant: variant_owned,
                bucket,
                overridden,
            }),
        );
    }

    /// Emits `X-Variant` and optional `Vary` response headers when a [`CanaryDecision`] is present.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    #[inline]
    pub fn apply_response_headers(&self, ctx: &mut Context) {
        let Self {
            config,
            sticky_header_lower,
            variant_header_lower,
            ..
        } = self;
        if variant_header_lower.is_empty() {
            return;
        }
        let mut stack_buf: [u8; VARIANT_STACK_CAP] = [0u8; VARIANT_STACK_CAP];
        let mut stack_len: Option<usize> = None;
        let mut heap_copy: Option<String> = None;
        {
            let Some(decision) = ctx
                .get_attributes()
                .get(ATTR_CANARY_DECISION_MAP_KEY)
                .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<CanaryDecision>())
            else {
                return;
            };
            let var_bytes: &[u8] = decision.get_variant().as_bytes();
            if var_bytes.len() <= VARIANT_STACK_CAP {
                stack_buf[..var_bytes.len()].copy_from_slice(var_bytes);
                stack_len = Some(var_bytes.len());
            } else {
                heap_copy = Some(decision.get_variant().clone());
            }
        }
        let variant_str: &str = if let Some(len) = stack_len {
            from_utf8(&stack_buf[..len]).unwrap_or_default()
        } else if let Some(ref owned) = heap_copy {
            owned.as_str()
        } else {
            return;
        };
        let response: &mut Response = ctx.get_mut_response();
        if config.get_emit_vary() && !sticky_header_lower.is_empty() {
            if !response.get_headers().contains_key(VARY) {
                response.set_headers_batch(&[
                    (variant_header_lower.as_str(), variant_str),
                    (VARY, sticky_header_lower.as_str()),
                ]);
            } else {
                response.set_header(variant_header_lower.as_str(), variant_str);
                merge_vary_header(response, sticky_header_lower);
            }
        } else {
            response.set_header(variant_header_lower.as_str(), variant_str);
        }
    }
}

/// Implements [`ServerHook`] for [`CanaryRequestHook`].
impl ServerHook for CanaryRequestHook {
    /// Constructs a per-request [`CanaryRequestHook`].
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

    /// Synchronously evaluates matching experiment rules and attaches [`CanaryDecision`] without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CanaryPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.evaluate_into_context(ctx);
        Some(Status::Continue)
    }

    /// Evaluates matching experiment rules and attaches [`CanaryDecision`] to `ctx`.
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
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`CanaryResponseHook`].
impl ServerHook for CanaryResponseHook {
    /// Constructs a per-response [`CanaryResponseHook`].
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

    /// Synchronously writes configured variant and `Vary` headers onto the outgoing response without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CanaryPlugin::get() else {
            return Some(Status::Continue);
        };
        plugin.apply_response_headers(ctx);
        Some(Status::Continue)
    }

    /// Writes configured variant and `Vary` headers onto the outgoing response.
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
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
