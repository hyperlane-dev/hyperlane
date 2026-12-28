use super::*;

/// Human-readable formatting for [`ContentTypeGuardError`].
impl Display for ContentTypeGuardError {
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
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidMediaType(mt) => write!(f, "{ERR_INVALID_MEDIA_TYPE}{mt}"),
            Self::InvalidCharset(cs) => write!(f, "{ERR_INVALID_CHARSET}{cs}"),
            Self::InvalidDefaultResponseContentType(ct) => {
                write!(f, "{ERR_INVALID_DEFAULT_RESPONSE_CT}{ct}")
            }
            Self::DuplicateRule(rule) => write!(f, "{ERR_DUPLICATE_RULE}{rule}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Standard error trait implementation for [`ContentTypeGuardError`].
impl Error for ContentTypeGuardError {}

/// Convenience predicate methods for [`ContentTypeGuardOutcome`].
impl ContentTypeGuardOutcome {
    /// Reports whether this outcome represents a `415 Unsupported Media Type` rejection.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for any `Rejected*` variant.
    #[inline]
    pub fn is_rejected(self) -> bool {
        matches!(
            self,
            Self::RejectedMissing
                | Self::RejectedMalformed
                | Self::RejectedUnsupportedMediaType
                | Self::RejectedCharset
        )
    }
}

/// Default construction for [`ContentTypeGuardPolicy`] (matches [`ContentTypeGuardPreset::JsonApiStrict`]).
impl Default for ContentTypeGuardPolicy {
    /// Returns the default strict JSON API guard policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`ContentTypeGuardPolicy`].
    fn default() -> Self {
        Self::from_preset(ContentTypeGuardPreset::JsonApiStrict)
    }
}

/// Presets and fluent builder methods for [`ContentTypeGuardPolicy`].
impl ContentTypeGuardPolicy {
    /// Constructs a policy initialized from a built-in [`ContentTypeGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardPreset` - Preset profile to materialize.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`ContentTypeGuardPolicy`].
    pub fn from_preset(preset: ContentTypeGuardPreset) -> Self {
        match preset {
            ContentTypeGuardPreset::JsonApiStrict => Self {
                allowed_types: vec![MIME_APPLICATION_JSON.to_owned()],
                denied_types: Vec::new(),
                required_charset: None,
                enforced_methods: METHOD_MASK_BODY_BEARING,
                allow_empty_body: false,
                reject_malformed: true,
                emit_accept_post: true,
                emit_nosniff: true,
                default_response_content_type: None,
            },
            ContentTypeGuardPreset::WebFormAndJson => Self {
                allowed_types: vec![
                    MIME_APPLICATION_JSON.to_owned(),
                    MIME_FORM_URLENCODED.to_owned(),
                    MIME_MULTIPART_FORM_DATA.to_owned(),
                ],
                denied_types: Vec::new(),
                required_charset: None,
                enforced_methods: METHOD_MASK_BODY_BEARING,
                allow_empty_body: true,
                reject_malformed: true,
                emit_accept_post: true,
                emit_nosniff: true,
                default_response_content_type: None,
            },
            ContentTypeGuardPreset::NoSniffOnly => Self {
                allowed_types: Vec::new(),
                denied_types: Vec::new(),
                required_charset: None,
                enforced_methods: 0,
                allow_empty_body: true,
                reject_malformed: false,
                emit_accept_post: false,
                emit_nosniff: true,
                default_response_content_type: None,
            },
            ContentTypeGuardPreset::Disabled => Self {
                allowed_types: Vec::new(),
                denied_types: Vec::new(),
                required_charset: None,
                enforced_methods: 0,
                allow_empty_body: true,
                reject_malformed: false,
                emit_accept_post: false,
                emit_nosniff: false,
                default_response_content_type: None,
            },
        }
    }

    /// Replaces the list of permitted MIME media-type patterns (`type/subtype` or `type/*`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of media-type strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allowed_types<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_allowed_types(types.into_iter().map(Into::into).collect());
        self
    }

    /// Appends one permitted MIME media-type pattern (`type/subtype` or `type/*`).
    ///
    /// # Arguments
    ///
    /// - `S` - Media-type pattern string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allowed_type<S>(mut self, media_type: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_types().push(media_type.into());
        self
    }

    /// Replaces the list of explicitly denied MIME media-type patterns (`type/subtype` or `type/*`).
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of denied media-type strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_denied_types<I, S>(mut self, types: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_denied_types(types.into_iter().map(Into::into).collect());
        self
    }

    /// Appends one explicitly denied MIME media-type pattern (`type/subtype` or `type/*`).
    ///
    /// # Arguments
    ///
    /// - `S` - Denied media-type pattern string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_denied_type<S>(mut self, media_type: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_denied_types().push(media_type.into());
        self
    }

    /// Sets the optional required `charset` parameter (for example `"utf-8"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Required charset token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_required_charset<S>(mut self, charset: S) -> Self
    where
        S: Into<String>,
    {
        self.set_required_charset(Some(charset.into()));
        self
    }

    /// Sets the HTTP method bitmask subject to request `Content-Type` validation.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitmask of `METHOD_BIT_*` flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_enforced_methods(mut self, mask: u16) -> Self {
        self.set_enforced_methods(mask);
        self
    }

    /// Controls whether enforced requests with empty bodies may omit `Content-Type`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to bypass missing `Content-Type` on empty-body requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_allow_empty_body(mut self, allow: bool) -> Self {
        self.set_allow_empty_body(allow);
        self
    }

    /// Controls whether malformed or oversized `Content-Type` headers are rejected with `415`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to reject malformed `Content-Type` headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_reject_malformed(mut self, reject: bool) -> Self {
        self.set_reject_malformed(reject);
        self
    }

    /// Controls whether `Accept-Post` (and `Accept-Patch` when `PATCH` is enforced) is emitted on `415` responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `Accept-Post`/`Accept-Patch` hints.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_accept_post(mut self, emit: bool) -> Self {
        self.set_emit_accept_post(emit);
        self
    }

    /// Controls whether `X-Content-Type-Options: nosniff` is emitted on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit `X-Content-Type-Options: nosniff`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_emit_nosniff(mut self, emit: bool) -> Self {
        self.set_emit_nosniff(emit);
        self
    }

    /// Sets an optional fallback `Content-Type` header emitted on responses lacking `Content-Type`.
    ///
    /// # Arguments
    ///
    /// - `S` - Valid RFC 9110 `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated policy.
    pub fn with_default_response_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_default_response_content_type(Some(content_type.into()));
        self
    }
}

/// Constructors for [`ContentTypeGuardPathRule`].
impl ContentTypeGuardPathRule {
    /// Creates an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact route path starting with `/`.
    /// - `ContentTypeGuardPolicy` - Policy applied when the path matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    pub fn exact<S>(path: S, policy: ContentTypeGuardPolicy) -> Self
    where
        S: Into<String>,
    {
        Self {
            pattern: path.into(),
            match_kind: ContentTypeGuardPathMatch::Exact,
            policy,
        }
    }

    /// Creates a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded route prefix starting with `/`.
    /// - `ContentTypeGuardPolicy` - Policy applied when the prefix matches.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    pub fn prefix<S>(prefix: S, policy: ContentTypeGuardPolicy) -> Self
    where
        S: Into<String>,
    {
        Self {
            pattern: prefix.into(),
            match_kind: ContentTypeGuardPathMatch::Prefix,
            policy,
        }
    }
}

/// Default construction for [`ContentTypeGuardConfig`].
impl Default for ContentTypeGuardConfig {
    /// Returns the default configuration using [`ContentTypeGuardPreset::JsonApiStrict`] with `skip_if_present = true`.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`ContentTypeGuardConfig`].
    fn default() -> Self {
        Self::from_preset(ContentTypeGuardPreset::JsonApiStrict)
    }
}

/// Presets and fluent builder methods for [`ContentTypeGuardConfig`].
impl ContentTypeGuardConfig {
    /// Constructs a configuration initialized from a built-in [`ContentTypeGuardPreset`].
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardPreset` - Deployment preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured [`ContentTypeGuardConfig`].
    pub fn from_preset(preset: ContentTypeGuardPreset) -> Self {
        Self {
            default_policy: ContentTypeGuardPolicy::from_preset(preset),
            rules: Vec::new(),
            skip_if_present: true,
        }
    }

    /// Replaces the default fallback [`ContentTypeGuardPolicy`].
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardPolicy` - Default policy for unmatched paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_policy(mut self, policy: ContentTypeGuardPolicy) -> Self {
        self.set_default_policy(policy);
        self
    }

    /// Appends one path override rule.
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardPathRule` - Exact or segment-bounded prefix override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: ContentTypeGuardPathRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Appends an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact path starting with `/`.
    /// - `ContentTypeGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rule<S>(self, path: S, policy: ContentTypeGuardPolicy) -> Self
    where
        S: Into<String>,
    {
        self.with_rule(ContentTypeGuardPathRule::exact(path, policy))
    }

    /// Appends a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Segment-bounded path prefix starting with `/`.
    /// - `ContentTypeGuardPolicy` - Override policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<S>(self, prefix: S, policy: ContentTypeGuardPolicy) -> Self
    where
        S: Into<String>,
    {
        self.with_rule(ContentTypeGuardPathRule::prefix(prefix, policy))
    }

    /// Controls whether existing response `X-Content-Type-Options` / `Content-Type` headers are preserved.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve existing response headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_skip_if_present(mut self, skip: bool) -> Self {
        self.set_skip_if_present(skip);
        self
    }
}

/// Inherent compilation, RFC 9110 parsing, request/response enforcement, and telemetry APIs for [`ContentTypeGuardEngine`].
impl ContentTypeGuardEngine {
    /// Compiles and validates `config` into an immutable zero-allocation-hot-path [`ContentTypeGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `ContentTypeGuardResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: ContentTypeGuardConfig) -> ContentTypeGuardResult<Self> {
        let mut policies: Vec<CompiledPolicy> = Vec::with_capacity(config.get_rules().len() + 1);
        policies.push(compile_policy(config.get_default_policy(), 0, false)?);
        let mut exact_map: HashMapXxHash3_64<Box<str>, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_root_idx: Option<usize> = None;
        let mut exact_mask: [u64; 4] = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut exact_has_long: bool = false;
        let mut prefix_rules: Vec<CompiledPrefixRule> = Vec::new();
        for rule in config.get_rules() {
            let norm: Box<str> = normalize_rule_path(rule.get_pattern().as_str())?;
            let policy_idx: usize = policies.len();
            match rule.get_match_kind() {
                ContentTypeGuardPathMatch::Exact => {
                    if exact_map.contains_key(norm.as_ref()) {
                        return Err(ContentTypeGuardError::DuplicateRule(norm.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    let nb: &[u8] = norm.as_bytes();
                    if nb.len() <= 1 {
                        exact_root_idx = Some(policy_idx);
                    } else {
                        bitset256_set(&mut exact_mask, nb[1]);
                        if nb.len() < 64 {
                            exact_len_mask |= 1u64 << nb.len();
                        } else {
                            exact_has_long = true;
                        }
                    }
                    let _: Option<usize> = exact_map.insert(norm, policy_idx);
                }
                ContentTypeGuardPathMatch::Prefix => {
                    if prefix_rules
                        .iter()
                        .any(|existing: &CompiledPrefixRule| existing.prefix == norm)
                    {
                        return Err(ContentTypeGuardError::DuplicateRule(norm.into_string()));
                    }
                    policies.push(compile_policy(rule.get_policy(), policy_idx, true)?);
                    prefix_rules.push(CompiledPrefixRule {
                        prefix: norm,
                        policy_idx,
                    });
                }
            }
        }
        prefix_rules.sort_by(|a: &CompiledPrefixRule, b: &CompiledPrefixRule| {
            b.prefix.len().cmp(&a.prefix.len())
        });
        let mut prefix_has_root: bool = false;
        let mut prefix_mask: [u64; 4] = [0u64; 4];
        let mut prefix_min_len: usize = usize::MAX;
        for rule in &prefix_rules {
            let rb: &[u8] = rule.prefix.as_bytes();
            if rb.len() <= 1 {
                prefix_has_root = true;
            } else {
                bitset256_set(&mut prefix_mask, rb[1]);
                if rb.len() < prefix_min_len {
                    prefix_min_len = rb.len();
                }
            }
        }
        let has_exact: bool = !exact_map.is_empty();
        let has_prefixes: bool = !prefix_rules.is_empty();
        let telemetry: Box<[ContentTypeGuardTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| {
                ContentTypeGuardTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(ContentTypeGuardEngineInner {
                policies: policies.into_boxed_slice(),
                exact_map,
                exact_root_idx,
                exact_mask,
                exact_len_mask,
                exact_has_long,
                prefix_rules: prefix_rules.into_boxed_slice(),
                prefix_has_root,
                prefix_mask,
                prefix_min_len,
                has_exact,
                has_prefixes,
                skip_if_present: config.get_skip_if_present(),
                telemetry,
            }),
        })
    }

    /// Parses an RFC 9110 `Content-Type` header string into a normalized [`ParsedMediaType`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Content-Type` header value.
    ///
    /// # Returns
    ///
    /// - `Option<ParsedMediaType>` - Parsed media type and parameters, or `None` when syntactically invalid.
    pub fn parse_content_type(raw: &str) -> Option<ParsedMediaType> {
        let mut scratch: [MaybeUninit<u8>; MAX_CONTENT_TYPE_HEADER_LEN] =
            [const { MaybeUninit::uninit() }; MAX_CONTENT_TYPE_HEADER_LEN];
        let borrowed: BorrowedMediaType<'_> = parse_media_type_stack(raw, &mut scratch)?;
        Some(ParsedMediaType {
            media_type: borrowed.media_type.to_owned(),
            kind: borrowed.kind.to_owned(),
            subtype: borrowed.subtype.to_owned(),
            charset: borrowed.charset.map(str::to_owned),
            boundary: borrowed.boundary.map(str::to_owned),
        })
    }

    /// Resolves the active `(policy_idx, matched_override)` for `path` (exact > longest prefix > default).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming HTTP request path.
    ///
    /// # Returns
    ///
    /// - `(usize, bool)` - `(policy_idx, matched_override)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_policy_index(&self, path: &str) -> (usize, bool) {
        let Self { inner } = self;
        if !inner.has_exact && !inner.has_prefixes {
            return (0, false);
        }
        let norm: &str = normalize_request_path(path);
        let bytes: &[u8] = norm.as_bytes();
        if inner.has_exact {
            if bytes.len() <= 1 {
                if let Some(idx) = inner.exact_root_idx {
                    return (idx, true);
                }
            } else if bitset256_contains(&inner.exact_mask, bytes[1]) {
                let len_ok: bool = if bytes.len() < 64 {
                    ((inner.exact_len_mask >> bytes.len()) & 1) != 0
                } else {
                    inner.exact_has_long
                };
                if len_ok && let Some(&idx) = inner.exact_map.get(norm) {
                    return (idx, true);
                }
            }
        }
        if inner.has_prefixes {
            let may_match: bool = if inner.prefix_has_root {
                true
            } else {
                bytes.len() >= inner.prefix_min_len
                    && bitset256_contains(&inner.prefix_mask, bytes[1])
            };
            if may_match {
                for rule in inner.prefix_rules.iter() {
                    if matches_segment_prefix(norm, rule.prefix.as_ref()) {
                        return (rule.policy_idx, true);
                    }
                }
            }
        }
        (0, false)
    }

    /// Materializes a public [`ContentTypeGuardDecision`] from a stored [`GuardContextSlot`].
    ///
    /// # Arguments
    ///
    /// - `&GuardContextSlot` - Stored context slot.
    ///
    /// # Returns
    ///
    /// - `ContentTypeGuardDecision` - Public decision metadata.
    pub(crate) fn build_decision(&self, slot: &GuardContextSlot) -> ContentTypeGuardDecision {
        let Self { inner } = self;
        let policy: &CompiledPolicy = &inner.policies[slot.policy_idx];
        let media_type: Option<String> = if let Some(idx) = slot.allowed_type_idx {
            Some(policy.allowed_types[idx].full.as_ref().to_owned())
        } else {
            slot.owned_media_type.as_deref().map(str::to_owned)
        };
        let charset: Option<String> = if slot.matched_required_charset {
            policy.required_charset.as_deref().map(str::to_owned)
        } else {
            slot.owned_charset.as_deref().map(str::to_owned)
        };
        ContentTypeGuardDecision {
            outcome: slot.outcome,
            media_type,
            charset,
            matched_override: slot.matched_override,
            nosniff_enabled: policy.emit_nosniff,
        }
    }

    /// Evaluates incoming request `Content-Type` enforcement for `ctx`, returning frozen `Arc<[u8]>` wire bytes on `415`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Arc<[u8]>>>` - `Ok(Status::Continue)` when allowed/bypassed, or `Err(Some(wire))` on HTTP/1.x `415` / `Err(None)` on HTTP/2+ `415`.
    pub(crate) fn evaluate_request_shared(
        &self,
        ctx: &mut Context,
    ) -> Result<Status, Option<Arc<[u8]>>> {
        let Self { inner } = self;
        let stripe: &ContentTypeGuardTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let (policy_idx, matched_override): (usize, bool) =
            self.resolve_policy_index(ctx.get_request().get_path().as_str());
        let policy: &CompiledPolicy = &inner.policies[policy_idx];
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if (policy.enforced_methods & method_bit) == 0 {
            stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
            stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
            set_context_attr_reusing_slot_ref(
                ctx,
                ATTR_MAP_KEY_DECISION,
                &policy.bypassed_slot_attr,
            );
            return Ok(Status::Continue);
        }
        let raw_ct_opt: Option<&str> = request_content_type(ctx.get_request());
        if policy.denied_types.is_empty()
            && !policy.allowed_types.is_empty()
            && let Some(raw_ct) = raw_ct_opt
        {
            if policy.required_charset.is_none() {
                for (idx, pat) in policy.allowed_types.iter().enumerate() {
                    if pat.subtype.is_some() {
                        if raw_ct == pat.full.as_ref() {
                            set_context_attr_reusing_slot_ref(
                                ctx,
                                ATTR_MAP_KEY_DECISION,
                                &policy.allowed_slot_attrs[idx],
                            );
                            stripe.evaluated_and_allowed.fetch_add(1, Ordering::Relaxed);
                            return Ok(Status::Continue);
                        }
                        if raw_ct == policy.allowed_charset_fast[idx].as_ref()
                            || raw_ct == policy.allowed_charset_compact_fast[idx].as_ref()
                        {
                            set_context_attr_reusing_slot_ref(
                                ctx,
                                ATTR_MAP_KEY_DECISION,
                                &policy.allowed_utf8_slot_attrs[idx],
                            );
                            stripe.evaluated_and_allowed.fetch_add(1, Ordering::Relaxed);
                            return Ok(Status::Continue);
                        }
                    }
                }
            } else {
                for (idx, pat) in policy.allowed_types.iter().enumerate() {
                    if pat.subtype.is_some()
                        && (raw_ct == policy.allowed_charset_fast[idx].as_ref()
                            || raw_ct == policy.allowed_charset_compact_fast[idx].as_ref())
                    {
                        set_context_attr_reusing_slot_ref(
                            ctx,
                            ATTR_MAP_KEY_DECISION,
                            &policy.allowed_charset_slot_attrs[idx],
                        );
                        stripe.evaluated_and_allowed.fetch_add(1, Ordering::Relaxed);
                        return Ok(Status::Continue);
                    }
                }
            }
        }
        let mut scratch: [MaybeUninit<u8>; MAX_CONTENT_TYPE_HEADER_LEN] =
            [const { MaybeUninit::uninit() }; MAX_CONTENT_TYPE_HEADER_LEN];
        let (outcome, slot_ref_or_owned): (
            ContentTypeGuardOutcome,
            Result<&ArcAnySendSync, ArcAnySendSync>,
        ) = {
            let request: &Request = ctx.get_request();
            match raw_ct_opt {
                None => {
                    if policy.allow_empty_body && request_has_empty_body(request) {
                        (
                            ContentTypeGuardOutcome::Bypassed,
                            Ok(&policy.bypassed_slot_attr),
                        )
                    } else {
                        (
                            ContentTypeGuardOutcome::RejectedMissing,
                            Ok(&policy.missing_slot_attr),
                        )
                    }
                }
                Some(raw_ct) => match parse_media_type_stack(raw_ct, &mut scratch) {
                    None => {
                        if policy.reject_malformed {
                            (
                                ContentTypeGuardOutcome::RejectedMalformed,
                                Ok(&policy.malformed_slot_attr),
                            )
                        } else {
                            (
                                ContentTypeGuardOutcome::Bypassed,
                                Ok(&policy.bypassed_slot_attr),
                            )
                        }
                    }
                    Some(parsed) => {
                        let mut res_outcome: ContentTypeGuardOutcome =
                            ContentTypeGuardOutcome::Allowed;
                        let mut reused_slot: Option<&ArcAnySendSync> = None;
                        let is_denied: bool = policy
                            .denied_types
                            .iter()
                            .any(|pat: &CompiledMediaPattern| matches_media_pattern(pat, &parsed));
                        if is_denied {
                            res_outcome = ContentTypeGuardOutcome::RejectedUnsupportedMediaType;
                        } else {
                            let mut matched_allowed_idx: Option<usize> = None;
                            if !policy.allowed_types.is_empty() {
                                for (idx, pat) in policy.allowed_types.iter().enumerate() {
                                    if matches_media_pattern(pat, &parsed) {
                                        matched_allowed_idx = Some(idx);
                                        break;
                                    }
                                }
                                if matched_allowed_idx.is_none() {
                                    res_outcome =
                                        ContentTypeGuardOutcome::RejectedUnsupportedMediaType;
                                }
                            }
                            if res_outcome == ContentTypeGuardOutcome::Allowed
                                && let Some(req_cs) = policy.required_charset.as_deref()
                                && parsed.charset != Some(req_cs)
                            {
                                res_outcome = ContentTypeGuardOutcome::RejectedCharset;
                            }
                            if res_outcome == ContentTypeGuardOutcome::Allowed
                                && let Some(idx) = matched_allowed_idx
                                && policy.allowed_types[idx].subtype.is_some()
                            {
                                if policy.required_charset.is_some() {
                                    reused_slot = Some(&policy.allowed_charset_slot_attrs[idx]);
                                } else if parsed.charset.is_none() {
                                    reused_slot = Some(&policy.allowed_slot_attrs[idx]);
                                }
                            }
                        }
                        let slot: Result<&ArcAnySendSync, ArcAnySendSync> = match reused_slot {
                            Some(arc_ref) => Ok(arc_ref),
                            None => Err(Arc::new(GuardContextSlot {
                                policy_idx,
                                matched_override,
                                outcome: res_outcome,
                                allowed_type_idx: None,
                                owned_media_type: Some(Box::from(parsed.media_type)),
                                owned_charset: parsed.charset.map(Box::from),
                                matched_required_charset: false,
                            })),
                        };
                        (res_outcome, slot)
                    }
                },
            }
        };
        match slot_ref_or_owned {
            Ok(arc_ref) => {
                set_context_attr_reusing_slot_ref(ctx, ATTR_MAP_KEY_DECISION, arc_ref);
            }
            Err(arc_owned) => {
                set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_DECISION, arc_owned);
            }
        }
        match outcome {
            ContentTypeGuardOutcome::Allowed => {
                stripe.evaluated_and_allowed.fetch_add(1, Ordering::Relaxed);
                Ok(Status::Continue)
            }
            ContentTypeGuardOutcome::Bypassed => {
                stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
                stripe.requests_bypassed.fetch_add(1, Ordering::Relaxed);
                Ok(Status::Continue)
            }
            ContentTypeGuardOutcome::RejectedMissing => {
                stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_415_total.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_missing.fetch_add(1, Ordering::Relaxed);
                Err(self.prepare_415_rejection(ctx, policy, stripe))
            }
            ContentTypeGuardOutcome::RejectedMalformed => {
                stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_415_total.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_malformed.fetch_add(1, Ordering::Relaxed);
                Err(self.prepare_415_rejection(ctx, policy, stripe))
            }
            ContentTypeGuardOutcome::RejectedUnsupportedMediaType => {
                stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_415_total.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_media_type.fetch_add(1, Ordering::Relaxed);
                Err(self.prepare_415_rejection(ctx, policy, stripe))
            }
            ContentTypeGuardOutcome::RejectedCharset => {
                stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_415_total.fetch_add(1, Ordering::Relaxed);
                stripe.rejected_charset.fetch_add(1, Ordering::Relaxed);
                Err(self.prepare_415_rejection(ctx, policy, stripe))
            }
        }
    }

    /// Populates `415` telemetry and returns frozen HTTP/1.x wire bytes (or populates structured `Response` for HTTP/2+).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane context.
    /// - `&CompiledPolicy` - Active compiled policy.
    /// - `&ContentTypeGuardTelemetryStripe` - Calling thread's telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<[u8]>>` - Frozen HTTP/1.x `415` wire bytes, or `None` when structured `Response` was populated.
    #[cold]
    #[inline(never)]
    fn prepare_415_rejection(
        &self,
        ctx: &mut Context,
        policy: &CompiledPolicy,
        stripe: &ContentTypeGuardTelemetryStripe,
    ) -> Option<Arc<[u8]>> {
        if policy.emit_nosniff {
            stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
        }
        if policy.accept_hint_value.is_some() {
            stripe.accept_post_injected.fetch_add(1, Ordering::Relaxed);
        }
        let is_head: bool = ctx.get_request().get_method().is_head();
        let is_http1: bool = matches!(
            ctx.get_request().get_version(),
            HttpVersion::Http1_1 | HttpVersion::Http1_0
        );
        if is_http1 {
            return Some(if is_head {
                Arc::clone(&policy.wire_415_head)
            } else {
                Arc::clone(&policy.wire_415_full)
            });
        }
        let response: &mut Response = ctx.get_mut_response();
        response.set_status_code(HttpStatus::UnsupportedMediaType.code());
        response.set_header(CONTENT_TYPE, REJECT_415_CONTENT_TYPE);
        if policy.emit_nosniff {
            response.set_header(HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
        }
        if let Some(hint) = policy.accept_hint_value.as_deref() {
            response.set_header(HEADER_ACCEPT_POST, hint);
            if policy.include_accept_patch {
                response.set_header(HEADER_ACCEPT_PATCH, hint);
            }
        }
        if !is_head {
            response.set_body(REJECT_415_BODY);
        }
        None
    }

    /// Evaluates incoming request `Content-Type` enforcement for `ctx`.
    ///
    /// Returns `Ok(Status::Continue)` when allowed or bypassed, or `Err(Option<Vec<u8>>)` on `415 Unsupported Media Type`
    /// carrying frozen HTTP/1.1 wire bytes for HTTP/1.x or `None` when the structured `Response` was populated for HTTP/2+.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Status, Option<Vec<u8>>>` - Pipeline continuation or `415` rejection payload.
    pub fn evaluate_request(&self, ctx: &mut Context) -> Result<Status, Option<Vec<u8>>> {
        self.evaluate_request_shared(ctx)
            .map_err(|opt: Option<Arc<[u8]>>| opt.map(|w: Arc<[u8]>| w.to_vec()))
    }

    /// Injects `X-Content-Type-Options: nosniff`, optional default `Content-Type`, and `Accept-Post` on `415` responses.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of response headers written.
    pub fn apply_response(&self, ctx: &mut Context) -> usize {
        let Self { inner } = self;
        let policy_idx: usize = find_guard_slot_ref(ctx)
            .map(|slot: &GuardContextSlot| slot.policy_idx)
            .unwrap_or_else(|| {
                self.resolve_policy_index(ctx.get_request().get_path().as_str())
                    .0
            });
        let policy: &CompiledPolicy = &inner.policies[policy_idx];
        let stripe: &ContentTypeGuardTelemetryStripe = &inner.telemetry[current_stripe_idx()];
        let is_415: bool =
            ctx.get_response().get_status_code() == HttpStatus::UnsupportedMediaType.code();
        let skip_if_present: bool = inner.skip_if_present;
        let response: &mut Response = ctx.get_mut_response();
        if response.get_headers().is_empty() {
            let headers: &mut ResponseHeaders = response.get_mut_headers();
            if !is_415 && policy.default_response_content_type.is_none() {
                if policy.emit_nosniff {
                    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                    values.push_back(VALUE_NOSNIFF.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), values);
                    stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
                    return 1;
                }
                return 0;
            }
            let mut batch: [(&str, &str); 4] = [("", ""); 4];
            let mut batch_len: usize = 0;
            if policy.emit_nosniff {
                batch[batch_len] = (HEADER_X_CONTENT_TYPE_OPTIONS, VALUE_NOSNIFF);
                batch_len += 1;
                stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(default_ct) = policy.default_response_content_type.as_deref() {
                batch[batch_len] = (CONTENT_TYPE, default_ct);
                batch_len += 1;
                stripe.default_ct_injected.fetch_add(1, Ordering::Relaxed);
            }
            if is_415 && let Some(hint) = policy.accept_hint_value.as_deref() {
                batch[batch_len] = (HEADER_ACCEPT_POST, hint);
                batch_len += 1;
                if policy.include_accept_patch {
                    batch[batch_len] = (HEADER_ACCEPT_PATCH, hint);
                    batch_len += 1;
                }
                stripe.accept_post_injected.fetch_add(1, Ordering::Relaxed);
            }
            if batch_len > 0 {
                headers.reserve(batch_len);
                for &(name, val) in &batch[..batch_len] {
                    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                    values.push_back(val.to_owned());
                    let _: Option<VecDeque<String>> = headers.insert(name.to_owned(), values);
                }
            }
            return batch_len;
        }
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        let mut written: usize = 0;
        if headers.capacity() <= SMALL_MAP_CAP_LIMIT {
            let mut found_mask: u8 = 0;
            let mut post_written: bool = false;
            let mut patch_written: bool = false;
            for (k, existing) in headers.iter_mut() {
                let klen: usize = k.len();
                let ks: &str = k.as_str();
                match klen {
                    11 if is_415 && ks == HEADER_ACCEPT_POST => {
                        found_mask |= RESP_BIT_ACCEPT_POST;
                        if let Some(hint) = policy.accept_hint_value.as_deref()
                            && update_response_deque(existing, hint, skip_if_present)
                        {
                            post_written = true;
                        }
                    }
                    12 => {
                        if ks == CONTENT_TYPE {
                            found_mask |= RESP_BIT_CONTENT_TYPE;
                            if let Some(default_ct) =
                                policy.default_response_content_type.as_deref()
                                && update_response_deque(existing, default_ct, skip_if_present)
                            {
                                written += 1;
                                stripe.default_ct_injected.fetch_add(1, Ordering::Relaxed);
                            }
                        } else if is_415 && policy.include_accept_patch && ks == HEADER_ACCEPT_PATCH
                        {
                            found_mask |= RESP_BIT_ACCEPT_PATCH;
                            if let Some(hint) = policy.accept_hint_value.as_deref()
                                && update_response_deque(existing, hint, skip_if_present)
                            {
                                patch_written = true;
                            }
                        }
                    }
                    22 if ks == HEADER_X_CONTENT_TYPE_OPTIONS => {
                        found_mask |= RESP_BIT_NOSNIFF;
                        if policy.emit_nosniff
                            && update_response_deque(existing, VALUE_NOSNIFF, skip_if_present)
                        {
                            written += 1;
                            stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    _ => {}
                }
            }
            let need_nosniff: bool = policy.emit_nosniff && (found_mask & RESP_BIT_NOSNIFF) == 0;
            let need_default_ct: bool = (found_mask & RESP_BIT_CONTENT_TYPE) == 0
                && policy.default_response_content_type.is_some();
            let need_post: bool = is_415
                && policy.accept_hint_value.is_some()
                && (found_mask & RESP_BIT_ACCEPT_POST) == 0;
            let need_patch: bool = is_415
                && policy.accept_hint_value.is_some()
                && policy.include_accept_patch
                && (found_mask & RESP_BIT_ACCEPT_PATCH) == 0;
            let missing_count: usize = usize::from(need_nosniff)
                + usize::from(need_default_ct)
                + usize::from(need_post)
                + usize::from(need_patch);
            if missing_count > 0 {
                headers.reserve(missing_count);
            }
            if need_nosniff {
                let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                values.push_back(VALUE_NOSNIFF.to_owned());
                let _: Option<VecDeque<String>> =
                    headers.insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), values);
                written += 1;
                stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
            }
            if (found_mask & RESP_BIT_CONTENT_TYPE) == 0
                && let Some(default_ct) = policy.default_response_content_type.as_deref()
            {
                let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                values.push_back(default_ct.to_owned());
                let _: Option<VecDeque<String>> = headers.insert(CONTENT_TYPE.to_owned(), values);
                written += 1;
                stripe.default_ct_injected.fetch_add(1, Ordering::Relaxed);
            }
            if is_415 && let Some(hint) = policy.accept_hint_value.as_deref() {
                if need_post {
                    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                    values.push_back(hint.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_ACCEPT_POST.to_owned(), values);
                    post_written = true;
                }
                if need_patch {
                    let mut values: VecDeque<String> = VecDeque::with_capacity(1);
                    values.push_back(hint.to_owned());
                    let _: Option<VecDeque<String>> =
                        headers.insert(HEADER_ACCEPT_PATCH.to_owned(), values);
                    patch_written = true;
                }
                let added: usize = usize::from(post_written) + usize::from(patch_written);
                if added > 0 {
                    written += added;
                    stripe.accept_post_injected.fetch_add(1, Ordering::Relaxed);
                }
            }
            return written;
        }
        if policy.emit_nosniff
            && write_response_header(
                headers,
                HEADER_X_CONTENT_TYPE_OPTIONS,
                VALUE_NOSNIFF,
                skip_if_present,
            )
        {
            written += 1;
            stripe.nosniff_injected.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(default_ct) = policy.default_response_content_type.as_deref()
            && write_response_header(headers, CONTENT_TYPE, default_ct, skip_if_present)
        {
            written += 1;
            stripe.default_ct_injected.fetch_add(1, Ordering::Relaxed);
        }
        if is_415 && let Some(hint) = policy.accept_hint_value.as_deref() {
            let post_written: bool =
                write_response_header(headers, HEADER_ACCEPT_POST, hint, skip_if_present);
            let patch_written: bool = policy.include_accept_patch
                && write_response_header(headers, HEADER_ACCEPT_PATCH, hint, skip_if_present);
            let added: usize = usize::from(post_written) + usize::from(patch_written);
            if added > 0 {
                written += added;
                stripe.accept_post_injected.fetch_add(1, Ordering::Relaxed);
            }
        }
        written
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `ContentTypeGuardMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> ContentTypeGuardMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ContentTypeGuardMetricsSnapshot = ContentTypeGuardMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            let fast_allowed: u64 = stripe.evaluated_and_allowed.load(Ordering::Relaxed);
            snap.requests_evaluated +=
                stripe.requests_evaluated.load(Ordering::Relaxed) + fast_allowed;
            snap.requests_allowed += stripe.requests_allowed.load(Ordering::Relaxed) + fast_allowed;
            snap.requests_bypassed += stripe.requests_bypassed.load(Ordering::Relaxed);
            snap.rejected_415_total += stripe.rejected_415_total.load(Ordering::Relaxed);
            snap.rejected_missing += stripe.rejected_missing.load(Ordering::Relaxed);
            snap.rejected_malformed += stripe.rejected_malformed.load(Ordering::Relaxed);
            snap.rejected_media_type += stripe.rejected_media_type.load(Ordering::Relaxed);
            snap.rejected_charset += stripe.rejected_charset.load(Ordering::Relaxed);
            snap.nosniff_injected += stripe.nosniff_injected.load(Ordering::Relaxed);
            snap.default_ct_injected += stripe.default_ct_injected.load(Ordering::Relaxed);
            snap.accept_post_injected += stripe.accept_post_injected.load(Ordering::Relaxed);
        }
        snap
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.requests_evaluated.store(0, Ordering::Relaxed);
            stripe.evaluated_and_allowed.store(0, Ordering::Relaxed);
            stripe.requests_allowed.store(0, Ordering::Relaxed);
            stripe.requests_bypassed.store(0, Ordering::Relaxed);
            stripe.rejected_415_total.store(0, Ordering::Relaxed);
            stripe.rejected_missing.store(0, Ordering::Relaxed);
            stripe.rejected_malformed.store(0, Ordering::Relaxed);
            stripe.rejected_media_type.store(0, Ordering::Relaxed);
            stripe.rejected_charset.store(0, Ordering::Relaxed);
            stripe.nosniff_injected.store(0, Ordering::Relaxed);
            stripe.default_ct_injected.store(0, Ordering::Relaxed);
            stripe.accept_post_injected.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and [`Context`] inspection APIs for [`ContentTypeGuardPlugin`].
impl ContentTypeGuardPlugin {
    /// Compiles `config` and installs it as the process-wide global [`ContentTypeGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardConfig` - Declarative guard configuration.
    ///
    /// # Returns
    ///
    /// - `ContentTypeGuardResult<ContentTypeGuardEngine>` - Cloned handle to the installed engine, or an error.
    pub fn init(config: ContentTypeGuardConfig) -> ContentTypeGuardResult<ContentTypeGuardEngine> {
        let engine: ContentTypeGuardEngine = ContentTypeGuardEngine::compile(config)?;
        Self::init_with_engine(engine.clone())?;
        Ok(engine)
    }

    /// Installs a pre-compiled [`ContentTypeGuardEngine`] as the global engine.
    ///
    /// # Arguments
    ///
    /// - `ContentTypeGuardEngine` - Pre-compiled engine handle.
    ///
    /// # Returns
    ///
    /// - `ContentTypeGuardResult<()>` - `Ok(())` on first initialization, or [`ContentTypeGuardError::AlreadyInitialized`].
    pub fn init_with_engine(engine: ContentTypeGuardEngine) -> ContentTypeGuardResult<()> {
        GLOBAL_CTG_ENGINE
            .set(engine)
            .map_err(|_: ContentTypeGuardEngine| ContentTypeGuardError::AlreadyInitialized)
    }

    /// Reports whether the global [`ContentTypeGuardEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`ContentTypeGuardPlugin::init`] succeeds.
    pub fn is_initialized() -> bool {
        GLOBAL_CTG_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`ContentTypeGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ContentTypeGuardEngine>` - Installed global engine handle, or `None`.
    pub fn engine() -> Option<ContentTypeGuardEngine> {
        GLOBAL_CTG_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<ContentTypeGuardMetricsSnapshot>` - Aggregated telemetry snapshot, or `None`.
    pub fn metrics() -> Option<ContentTypeGuardMetricsSnapshot> {
        GLOBAL_CTG_ENGINE.get().map(ContentTypeGuardEngine::metrics)
    }

    /// Reads the matched [`ContentTypeGuardDecision`] attached to `ctx` using the global engine.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ContentTypeGuardDecision>` - Resolved decision metadata, or `None`.
    pub fn get_decision(ctx: &Context) -> Option<ContentTypeGuardDecision> {
        let engine: &ContentTypeGuardEngine = GLOBAL_CTG_ENGINE.get()?;
        Self::get_decision_with_engine(ctx, engine)
    }

    /// Reads the matched [`ContentTypeGuardDecision`] attached to `ctx` using an explicit [`ContentTypeGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `&ContentTypeGuardEngine` - Engine that evaluated `ctx`.
    ///
    /// # Returns
    ///
    /// - `Option<ContentTypeGuardDecision>` - Resolved decision metadata, or `None`.
    pub fn get_decision_with_engine(
        ctx: &Context,
        engine: &ContentTypeGuardEngine,
    ) -> Option<ContentTypeGuardDecision> {
        let slot: &GuardContextSlot = find_guard_slot_ref(ctx)?;
        Some(engine.build_decision(slot))
    }
}

/// Implements [`ServerHook`] for [`ContentTypeGuardRequestHook`] (`#[request_middleware(-136)]`).
impl ServerHook for ContentTypeGuardRequestHook {
    /// Synchronously enforces `Content-Type` rules with zero future overhead when no HTTP/1.x `415` flush is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Synchronous continuation/rejection, or `None` to flush frozen HTTP/1.x `415` asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_CTG_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate_request_shared(ctx) {
            Ok(status) => Some(status),
            Err(None) => Some(Status::Reject),
            Err(Some(wire)) => {
                set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_PENDING_415, Arc::new(wire));
                None
            }
        }
    }

    /// Constructs [`ContentTypeGuardRequestHook`], consuming any deferred HTTP/1.x `415` wire frame staged by `try_handle_sync`.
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
        if let Some(wire) = ctx
            .get_mut_attributes()
            .remove(ATTR_MAP_KEY_PENDING_415)
            .and_then(|any: ArcAnySendSync| any.downcast_ref::<Arc<[u8]>>().cloned())
        {
            return Self {
                reject_wire: Some(wire),
            };
        }
        let Some(engine) = GLOBAL_CTG_ENGINE.get() else {
            return Self { reject_wire: None };
        };
        match engine.evaluate_request_shared(ctx) {
            Err(Some(wire)) => Self {
                reject_wire: Some(wire),
            },
            _ => Self { reject_wire: None },
        }
    }

    /// Writes a prebuilt HTTP/1.x `415 Unsupported Media Type` response and rejects the pipeline when needed.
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

/// Implements [`ServerHook`] for [`ContentTypeGuardResponseHook`] (`#[response_middleware(-30)]`).
impl ServerHook for ContentTypeGuardResponseHook {
    /// Synchronously injects `X-Content-Type-Options: nosniff`, optional default `Content-Type`, and `415` hints.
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
        if let Some(engine) = GLOBAL_CTG_ENGINE.get() {
            let _: usize = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`ContentTypeGuardResponseHook`].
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
