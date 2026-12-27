use super::*;

/// Implements [`Display`] for [`MethodOverrideError`].
impl Display for MethodOverrideError {
    /// Formats a human-readable diagnostic message for `self`.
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
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidQueryParam(name) => write!(f, "{ERR_INVALID_QUERY_PARAM}{name}"),
            Self::InvalidPath(path) => write!(f, "{ERR_INVALID_PATH}{path}"),
            Self::EmptySourceMethods => f.write_str(ERR_EMPTY_SOURCE_METHODS),
            Self::EmptyTargetMethods => f.write_str(ERR_EMPTY_TARGET_METHODS),
            Self::ForbiddenTargetMethod => f.write_str(ERR_FORBIDDEN_TARGET_METHOD),
            Self::NoOverrideSources => f.write_str(ERR_NO_SOURCES),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`MethodOverrideError`].
impl Error for MethodOverrideError {}

/// Inherent constructors and combinators for [`MethodOverrideMethodMask`].
impl MethodOverrideMethodMask {
    /// Creates an empty method bitmask matching no HTTP methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty bitmask (`0`).
    #[must_use]
    pub const fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Creates a bitmask from raw `METHOD_BIT_*` flags.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitflags combining `METHOD_BIT_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Wrapped method mask.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Self {
        Self { bits }
    }

    /// Creates the default secure source-method bitmask matching `POST` only.
    ///
    /// # Returns
    ///
    /// - `Self` - Bitmask containing only [`METHOD_BIT_POST`].
    #[must_use]
    pub const fn post_only() -> Self {
        Self {
            bits: METHOD_BIT_POST,
        }
    }

    /// Creates the default safe REST target-method bitmask (`PUT | PATCH | DELETE`).
    ///
    /// # Returns
    ///
    /// - `Self` - Bitmask containing `PUT`, `PATCH`, and `DELETE`.
    #[must_use]
    pub const fn rest_targets() -> Self {
        Self {
            bits: DEFAULT_ALLOWED_TARGET_BITS,
        }
    }

    /// Creates a bitmask containing a single standard HTTP [`Method`].
    ///
    /// # Arguments
    ///
    /// - `&Method` - HTTP method to encode.
    ///
    /// # Returns
    ///
    /// - `Self` - Single-method bitmask (empty for `Method::Unknown`).
    #[must_use]
    pub fn single(method: &Method) -> Self {
        Self {
            bits: method_to_bit(method),
        }
    }

    /// Reports whether the mask matches no methods.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `bits == 0`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        let Self { bits } = self;
        bits == 0
    }

    /// Reports whether `method` is contained in this bitmask.
    ///
    /// # Arguments
    ///
    /// - `&Method` - HTTP method to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[must_use]
    pub fn contains(self, method: &Method) -> bool {
        let Self { bits } = self;
        (bits & method_to_bit(method)) != 0
    }

    /// Reports whether this bitmask contains either forbidden smuggling method (`TRACE` or `CONNECT`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `TRACE` or `CONNECT` is set.
    #[must_use]
    pub const fn contains_forbidden_target(self) -> bool {
        let Self { bits } = self;
        (bits & FORBIDDEN_TARGET_BITS) != 0
    }
}

/// Implements [`BitOr`] for [`MethodOverrideMethodMask`].
impl BitOr for MethodOverrideMethodMask {
    type Output = Self;

    /// Combines two method bitmasks via bitwise OR.
    ///
    /// # Arguments
    ///
    /// - `Self` - Right-hand bitmask.
    ///
    /// # Returns
    ///
    /// - `Self::Output` - Union bitmask.
    fn bitor(self, rhs: Self) -> Self::Output {
        let Self { bits } = self;
        let Self { bits: rhs_bits } = rhs;
        Self {
            bits: bits | rhs_bits,
        }
    }
}

/// Implements [`BitOrAssign`] for [`MethodOverrideMethodMask`].
impl BitOrAssign for MethodOverrideMethodMask {
    /// Adds all method bits from `rhs` into `self`.
    ///
    /// # Arguments
    ///
    /// - `Self` - Bitmask to merge.
    fn bitor_assign(&mut self, rhs: Self) {
        let Self { bits } = self;
        let Self { bits: rhs_bits } = rhs;
        *bits |= rhs_bits;
    }
}

/// Implements [`BitAnd`] for [`MethodOverrideMethodMask`].
impl BitAnd for MethodOverrideMethodMask {
    type Output = Self;

    /// Intersects two method bitmasks via bitwise AND.
    ///
    /// # Arguments
    ///
    /// - `Self` - Right-hand bitmask.
    ///
    /// # Returns
    ///
    /// - `Self::Output` - Intersection bitmask.
    fn bitand(self, rhs: Self) -> Self::Output {
        let Self { bits } = self;
        let Self { bits: rhs_bits } = rhs;
        Self {
            bits: bits & rhs_bits,
        }
    }
}

/// Inherent builders for [`MethodOverridePathRule`].
impl MethodOverridePathRule {
    /// Creates an enabled segment-bounded path rule inheriting all global method-override settings.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured path rule.
    #[must_use]
    pub fn new<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            enabled: true,
            allowed_source_methods: None,
            allowed_target_methods: None,
            allow_query_param: None,
            disallowed_action: None,
        }
    }

    /// Creates a bypass path rule disabling method-override processing for `prefix`.
    ///
    /// # Arguments
    ///
    /// - `P` - Segment-bounded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Disabled bypass path rule.
    #[must_use]
    pub fn disabled<P>(prefix: P) -> Self
    where
        P: Into<String>,
    {
        Self {
            prefix: prefix.into(),
            enabled: false,
            allowed_source_methods: None,
            allowed_target_methods: None,
            allow_query_param: None,
            disallowed_action: None,
        }
    }

    /// Overrides the allowed source method bitmask for this path rule.
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideMethodMask` - Allowed source methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_allowed_source_methods(mut self, mask: MethodOverrideMethodMask) -> Self {
        let _: &mut Self = self.set_allowed_source_methods(Some(mask));
        self
    }

    /// Overrides the allowed target method bitmask for this path rule.
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideMethodMask` - Allowed target methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_allowed_target_methods(mut self, mask: MethodOverrideMethodMask) -> Self {
        let _: &mut Self = self.set_allowed_target_methods(Some(mask));
        self
    }

    /// Overrides whether `_method` query parameter extraction is permitted for this path rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable or disable query-parameter extraction.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_allow_query_param(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_query_param(Some(allow));
        self
    }

    /// Overrides the disallowed override policy action for this path rule.
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideDisallowedAction` - Policy action on disallowed overrides.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated path rule.
    #[must_use]
    pub fn with_disallowed_action(mut self, action: MethodOverrideDisallowedAction) -> Self {
        let _: &mut Self = self.set_disallowed_action(Some(action));
        self
    }
}

/// Implements [`Default`] for [`MethodOverrideConfig`], matching [`MethodOverridePreset::RestStandard`].
impl Default for MethodOverrideConfig {
    /// Returns the default [`MethodOverridePreset::RestStandard`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default secure REST method-override configuration.
    fn default() -> Self {
        Self::from_preset(MethodOverridePreset::RestStandard)
    }
}

/// Inherent preset constructors and fluent builders for [`MethodOverrideConfig`].
impl MethodOverrideConfig {
    /// Builds a [`MethodOverrideConfig`] from a curated [`MethodOverridePreset`].
    ///
    /// # Arguments
    ///
    /// - `MethodOverridePreset` - Enterprise policy preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-populated configuration ready for further customization or compilation.
    #[must_use]
    pub fn from_preset(preset: MethodOverridePreset) -> Self {
        let default_headers: Vec<String> = DEFAULT_HEADER_SOURCES
            .iter()
            .map(|&name: &&str| name.to_owned())
            .collect();
        match preset {
            MethodOverridePreset::RestStandard => Self {
                enabled: true,
                allowed_source_methods: MethodOverrideMethodMask::post_only(),
                allowed_target_methods: MethodOverrideMethodMask::rest_targets(),
                header_names: default_headers,
                allow_query_param: false,
                query_param_name: DEFAULT_QUERY_PARAM_NAME.to_owned(),
                disallowed_action: MethodOverrideDisallowedAction::Ignore,
                emit_vary: true,
                emit_original_method_header: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            MethodOverridePreset::RestWithQuery => Self {
                enabled: true,
                allowed_source_methods: MethodOverrideMethodMask::post_only(),
                allowed_target_methods: MethodOverrideMethodMask::rest_targets(),
                header_names: default_headers,
                allow_query_param: true,
                query_param_name: DEFAULT_QUERY_PARAM_NAME.to_owned(),
                disallowed_action: MethodOverrideDisallowedAction::Ignore,
                emit_vary: true,
                emit_original_method_header: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            MethodOverridePreset::StrictEnforce => Self {
                enabled: true,
                allowed_source_methods: MethodOverrideMethodMask::post_only(),
                allowed_target_methods: MethodOverrideMethodMask::rest_targets(),
                header_names: vec![HEADER_X_HTTP_METHOD_OVERRIDE.to_owned()],
                allow_query_param: false,
                query_param_name: DEFAULT_QUERY_PARAM_NAME.to_owned(),
                disallowed_action: MethodOverrideDisallowedAction::RejectMethodNotAllowed,
                emit_vary: true,
                emit_original_method_header: true,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
            MethodOverridePreset::Disabled => Self {
                enabled: false,
                allowed_source_methods: MethodOverrideMethodMask::post_only(),
                allowed_target_methods: MethodOverrideMethodMask::rest_targets(),
                header_names: default_headers,
                allow_query_param: false,
                query_param_name: DEFAULT_QUERY_PARAM_NAME.to_owned(),
                disallowed_action: MethodOverrideDisallowedAction::Ignore,
                emit_vary: false,
                emit_original_method_header: false,
                path_rules: Vec::new(),
                excluded_paths: Vec::new(),
                excluded_prefixes: Vec::new(),
            },
        }
    }

    /// Enables or disables method override processing.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        let _: &mut Self = self.set_enabled(enabled);
        self
    }

    /// Sets the allowed original source method bitmask (default: `POST` only).
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideMethodMask` - Allowed source methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_source_methods(mut self, mask: MethodOverrideMethodMask) -> Self {
        let _: &mut Self = self.set_allowed_source_methods(mask);
        self
    }

    /// Sets the allowed target override method bitmask (default: `PUT | PATCH | DELETE`).
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideMethodMask` - Allowed target methods (`TRACE`/`CONNECT` forbidden).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allowed_target_methods(mut self, mask: MethodOverrideMethodMask) -> Self {
        let _: &mut Self = self.set_allowed_target_methods(mask);
        self
    }

    /// Replaces the priority-ordered list of request header names inspected for overrides.
    ///
    /// # Arguments
    ///
    /// - `I` - Ordered iterable of header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_header_names<I, S>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let _: &mut Self =
            self.set_header_names(headers.into_iter().map(Into::into).collect::<Vec<String>>());
        self
    }

    /// Enables or disables fallback extraction from the configured URL query parameter.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable query parameter override extraction.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_query_param(mut self, allow: bool) -> Self {
        let _: &mut Self = self.set_allow_query_param(allow);
        self
    }

    /// Sets the URL query parameter name inspected when `allow_query_param` is enabled.
    ///
    /// # Arguments
    ///
    /// - `S` - Query parameter name (for example `"_method"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_query_param_name<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        let _: &mut Self = self.set_query_param_name(name.into());
        self
    }

    /// Configures the policy action applied when a disallowed or malformed override is encountered.
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideDisallowedAction` - Policy action (`Ignore`, `RejectMethodNotAllowed`, or `RejectBadRequest`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_disallowed_action(mut self, action: MethodOverrideDisallowedAction) -> Self {
        let _: &mut Self = self.set_disallowed_action(action);
        self
    }

    /// Enables or disables `Vary` response header injection/merging.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit `Vary` flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_vary(mut self, emit: bool) -> Self {
        let _: &mut Self = self.set_emit_vary(emit);
        self
    }

    /// Enables or disables emission of the `X-Original-Method` diagnostic response header on overridden requests.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit `X-Original-Method` flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_original_method_header(mut self, emit: bool) -> Self {
        let _: &mut Self = self.set_emit_original_method_header(emit);
        self
    }

    /// Appends a segment-bounded [`MethodOverridePathRule`].
    ///
    /// # Arguments
    ///
    /// - `MethodOverridePathRule` - Path-scoped override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: MethodOverridePathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds an exact request path excluded from method override processing.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from method override processing.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_excluded_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }
}

/// Implements [`Debug`] for [`MethodOverrideEngine`].
impl Debug for MethodOverrideEngine {
    /// Formats a concise structural summary of the compiled engine.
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
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_ENABLED, &inner.default_rule.enabled)
            .field(DEBUG_FIELD_HEADER_COUNT, &inner.header_names_lower.len())
            .field(
                DEBUG_FIELD_ALLOW_QUERY,
                &inner.default_rule.allow_query_param,
            )
            .field(DEBUG_FIELD_RULE_COUNT, &inner.path_rules.len())
            .finish()
    }
}

/// Inherent compilation, hot-path request/response evaluation, and telemetry API for [`MethodOverrideEngine`].
impl MethodOverrideEngine {
    /// Validates and compiles `config` into an immutable zero-allocation [`MethodOverrideEngine`].
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideConfig` - Declarative configuration to validate and compile.
    ///
    /// # Returns
    ///
    /// - `MethodOverrideResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: MethodOverrideConfig) -> MethodOverrideResult<Self> {
        let enabled: bool = config.get_enabled();
        let src_mask: MethodOverrideMethodMask = config.get_allowed_source_methods();
        let dst_mask: MethodOverrideMethodMask = config.get_allowed_target_methods();
        if src_mask.is_empty() {
            return Err(MethodOverrideError::EmptySourceMethods);
        }
        if dst_mask.is_empty() {
            return Err(MethodOverrideError::EmptyTargetMethods);
        }
        if dst_mask.contains_forbidden_target() {
            return Err(MethodOverrideError::ForbiddenTargetMethod);
        }
        let mut header_names_lower: Vec<Box<str>> =
            Vec::with_capacity(config.get_header_names().len());
        let mut vary_tokens: Vec<Box<str>> = Vec::with_capacity(config.get_header_names().len());
        for raw_hdr in config.get_header_names() {
            let trimmed: &str = raw_hdr.trim();
            if !is_valid_ascii_token_simd(trimmed.as_bytes(), MAX_CONFIG_NAME_LEN) {
                return Err(MethodOverrideError::InvalidHeaderName(raw_hdr.clone()));
            }
            let lower: String = trimmed.to_ascii_lowercase();
            if !header_names_lower
                .iter()
                .map(Box::as_ref)
                .any(|existing: &str| existing == lower.as_str())
            {
                header_names_lower.push(lower.into_boxed_str());
                vary_tokens.push(Box::from(trimmed));
            }
        }
        let query_trimmed: &str = config.get_query_param_name().trim();
        if !is_valid_ascii_token_simd(query_trimmed.as_bytes(), MAX_CONFIG_NAME_LEN) {
            return Err(MethodOverrideError::InvalidQueryParam(
                config.get_query_param_name().clone(),
            ));
        }
        if enabled && header_names_lower.is_empty() && !config.get_allow_query_param() {
            return Err(MethodOverrideError::NoOverrideSources);
        }
        let emit_vary: bool = config.get_emit_vary();
        let frozen_vary_str: String = vary_tokens
            .iter()
            .map(Box::as_ref)
            .collect::<Vec<&str>>()
            .join(COMMA_SPACE);
        let vary_for_wire: Option<&str> = if emit_vary && !frozen_vary_str.is_empty() {
            Some(frozen_vary_str.as_str())
        } else {
            None
        };
        let default_allow_hdr: Box<str> = format_allow_header(dst_mask.get_bits());
        let default_rule: CompiledMethodOverrideRule = CompiledMethodOverrideRule {
            prefix: Box::from(""),
            enabled,
            allowed_source_bits: src_mask.get_bits(),
            allowed_target_bits: dst_mask.get_bits(),
            allow_query_param: config.get_allow_query_param(),
            disallowed_action: config.get_disallowed_action(),
            wire_405: build_reject_wire_response(
                HttpStatus::MethodNotAllowed.code(),
                Some(default_allow_hdr.as_ref()),
                vary_for_wire,
                DEFAULT_REJECT_405_BODY,
            ),
            wire_400: build_reject_wire_response(
                HttpStatus::BadRequest.code(),
                None,
                vary_for_wire,
                DEFAULT_REJECT_400_BODY,
            ),
            allow_header: default_allow_hdr,
        };
        let mut compiled_rules: Vec<CompiledMethodOverrideRule> =
            Vec::with_capacity(config.get_path_rules().len());
        for rule in config.get_path_rules() {
            let prefix: Box<str> = normalize_path_pattern(rule.get_prefix().as_str())?;
            let r_src: MethodOverrideMethodMask =
                rule.get_allowed_source_methods().unwrap_or(src_mask);
            let r_dst: MethodOverrideMethodMask =
                rule.get_allowed_target_methods().unwrap_or(dst_mask);
            if r_src.is_empty() {
                return Err(MethodOverrideError::EmptySourceMethods);
            }
            if r_dst.is_empty() {
                return Err(MethodOverrideError::EmptyTargetMethods);
            }
            if r_dst.contains_forbidden_target() {
                return Err(MethodOverrideError::ForbiddenTargetMethod);
            }
            let r_allow_hdr: Box<str> = format_allow_header(r_dst.get_bits());
            let r_wire_405: Box<[u8]> = build_reject_wire_response(
                HttpStatus::MethodNotAllowed.code(),
                Some(r_allow_hdr.as_ref()),
                vary_for_wire,
                DEFAULT_REJECT_405_BODY,
            );
            let r_wire_400: Box<[u8]> = build_reject_wire_response(
                HttpStatus::BadRequest.code(),
                None,
                vary_for_wire,
                DEFAULT_REJECT_400_BODY,
            );
            compiled_rules.push(CompiledMethodOverrideRule {
                prefix,
                enabled: rule.get_enabled(),
                allowed_source_bits: r_src.get_bits(),
                allowed_target_bits: r_dst.get_bits(),
                allow_query_param: rule
                    .get_allow_query_param()
                    .unwrap_or(config.get_allow_query_param()),
                disallowed_action: rule
                    .get_disallowed_action()
                    .unwrap_or(config.get_disallowed_action()),
                allow_header: r_allow_hdr,
                wire_405: r_wire_405,
                wire_400: r_wire_400,
            });
        }
        compiled_rules.sort_by(
            |a: &CompiledMethodOverrideRule, b: &CompiledMethodOverrideRule| {
                b.prefix
                    .len()
                    .cmp(&a.prefix.len())
                    .then_with(|| a.prefix.cmp(&b.prefix))
            },
        );
        let (path_rule_mask, path_rule_min_len, path_rule_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(
                compiled_rules
                    .iter()
                    .map(|r: &CompiledMethodOverrideRule| r.prefix.as_ref()),
            );
        let mut header_len_mask: u64 = 0;
        let mut header_first_mask: [u64; 4] = [0u64; 4];
        for h in &header_names_lower {
            header_len_mask |= 1u64 << (h.len().min(63) as u32);
            let b0: u8 = h.as_bytes()[0];
            header_first_mask[usize::from(b0) >> 6] |= 1u64 << (usize::from(b0) & 63);
            let b0_upper: u8 = b0.to_ascii_uppercase();
            header_first_mask[usize::from(b0_upper) >> 6] |= 1u64 << (usize::from(b0_upper) & 63);
        }
        let mut normalized_excl_paths: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            normalized_excl_paths.push(normalize_path_pattern(raw.as_str())?);
        }
        let mut excluded_len_mask: u64 = 0;
        for p in &normalized_excl_paths {
            excluded_len_mask |= 1u64 << (p.len().min(63) as u32);
        }
        let (excluded_small, excluded_set): CompiledExclusions =
            if normalized_excl_paths.len() <= EXACT_LINEAR_THRESHOLD {
                (normalized_excl_paths.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_excl_paths {
                    let _: bool = set.insert(path.into_string());
                }
                (Box::new([]), Some(set))
            };
        let mut excluded_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_path_pattern(raw.as_str())?);
        }
        let (excluded_prefix_mask, excluded_prefix_min_len, excluded_prefix_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(excluded_prefixes.iter().map(Box::as_ref));
        let has_exclusions: bool =
            !excluded_small.is_empty() || excluded_set.is_some() || !excluded_prefixes.is_empty();
        let has_path_dispatch: bool = has_exclusions || !compiled_rules.is_empty();
        let telemetry: Box<[MethodOverrideTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| MethodOverrideTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(MethodOverrideEngineInner {
                default_rule,
                path_rules: compiled_rules.into_boxed_slice(),
                path_rule_mask,
                path_rule_min_len,
                path_rule_has_root,
                header_names_lower: header_names_lower.into_boxed_slice(),
                header_len_mask,
                header_first_mask,
                vary_tokens: vary_tokens.into_boxed_slice(),
                frozen_vary_header: frozen_vary_str.into_boxed_str(),
                query_param_name: Box::from(query_trimmed),
                emit_vary,
                emit_original_method_header: config.get_emit_original_method_header(),
                excluded_small,
                excluded_len_mask,
                excluded_set,
                excluded_prefixes: excluded_prefixes.into_boxed_slice(),
                excluded_prefix_mask,
                excluded_prefix_min_len,
                excluded_prefix_has_root,
                has_exclusions,
                has_path_dispatch,
                telemetry,
            }),
        })
    }

    /// Returns the pre-baked frozen `Vary` header value configured on this engine.
    ///
    /// # Returns
    ///
    /// - `&str` - Frozen comma-space joined `Vary` header value.
    #[must_use]
    pub fn frozen_vary_header(&self) -> &str {
        let Self { inner } = self;
        inner.frozen_vary_header.as_ref()
    }

    /// Checks whether a normalized request `path` is excluded by exact or prefix exclusions.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when processing should be bypassed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn is_excluded(&self, lookup: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        if (inner.excluded_len_mask & (1u64 << (lookup.len().min(63) as u32))) != 0 {
            if let Some(ref set) = inner.excluded_set {
                if set.contains(lookup) {
                    return true;
                }
            } else {
                for p in inner.excluded_small.iter() {
                    if p.as_ref() == lookup {
                        return true;
                    }
                }
            }
        }
        if !inner.excluded_prefixes.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.excluded_prefix_mask,
                inner.excluded_prefix_min_len,
                inner.excluded_prefix_has_root,
                lookup,
            )
        {
            for prefix in inner.excluded_prefixes.iter() {
                if matches_segment_prefix(lookup, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the longest matching segment-bounded path rule or falls back to the default rule.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `&CompiledMethodOverrideRule` - Active compiled policy rule.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn resolve_rule(&self, lookup: &str) -> &CompiledMethodOverrideRule {
        let Self { inner } = self;
        if !inner.path_rules.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.path_rule_mask,
                inner.path_rule_min_len,
                inner.path_rule_has_root,
                lookup,
            )
        {
            for rule in inner.path_rules.iter() {
                if matches_segment_prefix(lookup, rule.prefix.as_ref()) {
                    return rule;
                }
            }
        }
        &inner.default_rule
    }

    /// Evaluates method override synchronously on `ctx`, returning a pending rejection descriptor when blocked.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<MethodOverrideRejectPending>` - `None` on continue, or `Some(pending)` when rejection must be sent.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<MethodOverrideRejectPending> {
        let Self { inner } = self;
        let stripe: &MethodOverrideTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let rule: &CompiledMethodOverrideRule = if inner.has_path_dispatch {
            let lookup: &str = normalize_runtime_path(ctx.get_request().get_path().as_str());
            if self.is_excluded(lookup) {
                stripe.skipped_requests.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            self.resolve_rule(lookup)
        } else {
            &inner.default_rule
        };
        if !rule.enabled {
            stripe.skipped_requests.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let extracted: Option<(Option<(Method, u16)>, MethodOverrideSource)> =
            extract_override_candidate(
                ctx.get_request(),
                &inner.header_names_lower,
                inner.header_len_mask,
                &inner.header_first_mask,
                rule.allow_query_param,
                inner.query_param_name.as_ref(),
            )
            .map(|(raw_val, src): ExtractedCandidate<'_>| {
                (parse_canonical_override_method(raw_val), src)
            });
        let Some((parsed_target, source)) = extracted else {
            stripe.skipped_requests.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        let original_method: Method = ctx.get_request().get_method().clone();
        let src_bit: u16 = method_to_bit(&original_method);
        let source_allowed: bool = (rule.allowed_source_bits & src_bit) != 0;
        if source_allowed
            && let Some((target_method, target_bit)) = parsed_target
            && (rule.allowed_target_bits & target_bit) != 0
        {
            let _: &mut Request = ctx.get_mut_request().set_method(target_method.clone());
            store_state_in_place(
                ctx,
                MethodOverrideState {
                    original_method,
                    effective_method: target_method,
                    overridden: true,
                    source: Some(source),
                    outcome: MethodOverrideOutcome::Applied,
                },
            );
            stripe.overridden_total.fetch_add(1, Ordering::Relaxed);
            match source {
                MethodOverrideSource::Header => {
                    stripe.overridden_via_header.fetch_add(1, Ordering::Relaxed);
                }
                MethodOverrideSource::QueryParam => {
                    stripe.overridden_via_query.fetch_add(1, Ordering::Relaxed);
                }
            }
            return None;
        }
        match rule.disallowed_action {
            MethodOverrideDisallowedAction::Ignore => {
                stripe.disallowed_ignored.fetch_add(1, Ordering::Relaxed);
                store_state_in_place(
                    ctx,
                    MethodOverrideState {
                        effective_method: original_method.clone(),
                        original_method,
                        overridden: false,
                        source: Some(source),
                        outcome: MethodOverrideOutcome::IgnoredDisallowed,
                    },
                );
                None
            }
            MethodOverrideDisallowedAction::RejectMethodNotAllowed
            | MethodOverrideDisallowedAction::RejectBadRequest => {
                stripe.disallowed_rejected.fetch_add(1, Ordering::Relaxed);
                store_state_in_place(
                    ctx,
                    MethodOverrideState {
                        effective_method: original_method.clone(),
                        original_method,
                        overridden: false,
                        source: Some(source),
                        outcome: MethodOverrideOutcome::Rejected,
                    },
                );
                Some(MethodOverrideRejectPending {
                    action: rule.disallowed_action,
                    allow_mask: rule.allowed_target_bits,
                })
            }
        }
    }

    /// Evaluates method override synchronously on the request hot path, mutating `ctx.request` when allowed.
    ///
    /// Returns `Some(Status::Continue)` for passthrough, applied overrides, and ignored disallowed overrides;
    /// returns `None` after staging a rejection marker when `RejectMethodNotAllowed` or `RejectBadRequest` applies.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` or `None` when async wire rejection is required.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        if let Some(pending) = self.evaluate_request_sync(ctx) {
            stage_reject_pending(ctx, pending);
            return None;
        }
        Some(Status::Continue)
    }

    /// Transmits a prebuilt HTTP/1.1 `405` or `400` wire frame (or H2/H3/`HEAD`-safe fallback) onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    /// - `MethodOverrideRejectPending` - Staged rejection action and `Allow` mask.
    pub(crate) async fn send_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        pending: MethodOverrideRejectPending,
    ) {
        let Self { inner } = self;
        let lookup: &str = normalize_runtime_path(ctx.get_request().get_path().as_str());
        let rule: &CompiledMethodOverrideRule = self.resolve_rule(lookup);
        if ctx.get_request().get_version().is_http1_1() && !ctx.get_request().get_method().is_head()
        {
            let wire: &[u8] = match pending.action {
                MethodOverrideDisallowedAction::RejectBadRequest => &rule.wire_400,
                _ => &rule.wire_405,
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        let response: &mut Response = ctx.get_mut_response();
        match pending.action {
            MethodOverrideDisallowedAction::RejectBadRequest => {
                let _: &mut Response = response
                    .set_status_code(HttpStatus::BadRequest.code())
                    .set_header(CONTENT_TYPE, DEFAULT_REJECT_CONTENT_TYPE)
                    .set_body(DEFAULT_REJECT_400_BODY);
            }
            _ => {
                let allow_val: Box<str> = if rule.allowed_target_bits == pending.allow_mask {
                    rule.allow_header.clone()
                } else {
                    format_allow_header(pending.allow_mask)
                };
                let _: &mut Response = response
                    .set_status_code(HttpStatus::MethodNotAllowed.code())
                    .set_header(HEADER_ALLOW_LOWER, allow_val.as_ref())
                    .set_header(CONTENT_TYPE, DEFAULT_REJECT_CONTENT_TYPE)
                    .set_body(DEFAULT_REJECT_405_BODY);
            }
        }
        if inner.emit_vary {
            let _: bool = merge_vary_headers(
                response,
                &inner.vary_tokens,
                inner.frozen_vary_header.as_ref(),
            );
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Completes asynchronous request handling, flushing any staged rejection or evaluating directly.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] after emitting a rejection frame, or [`Status::Continue`].
    pub async fn process_request_async(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(pending) = take_reject_pending(ctx) {
            self.send_reject(stream, ctx, pending).await;
            return Status::Reject;
        }
        if let Some(pending) = self.evaluate_request_sync(ctx) {
            self.send_reject(stream, ctx, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Emits deduplicated `Vary` and optional `X-Original-Method` response headers synchronously on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one response header was inserted or modified.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let rule: &CompiledMethodOverrideRule = if inner.has_path_dispatch {
            let lookup: &str = normalize_runtime_path(ctx.get_request().get_path().as_str());
            if self.is_excluded(lookup) {
                return false;
            }
            self.resolve_rule(lookup)
        } else {
            &inner.default_rule
        };
        if !rule.enabled {
            return false;
        }
        let stripe: &MethodOverrideTelemetryStripe = &inner.telemetry[current_telemetry_stripe()];
        let orig_method_opt: Option<Method> = if inner.emit_original_method_header {
            find_state_ref(ctx.get_attributes())
                .filter(|st: &&MethodOverrideState| st.get_overridden())
                .map(|st: &MethodOverrideState| st.get_original_method().clone())
        } else {
            None
        };
        let response: &mut Response = ctx.get_mut_response();
        let mut mutated: bool = false;
        if inner.emit_vary
            && merge_vary_headers(
                response,
                &inner.vary_tokens,
                inner.frozen_vary_header.as_ref(),
            )
        {
            stripe.vary_emitted.fetch_add(1, Ordering::Relaxed);
            mutated = true;
        }
        if let Some(orig_method) = orig_method_opt {
            set_response_header_in_place(
                response,
                HEADER_X_ORIGINAL_METHOD,
                method_as_str(&orig_method),
            );
            stripe
                .original_method_emitted
                .fetch_add(1, Ordering::Relaxed);
            mutated = true;
        }
        mutated
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `MethodOverrideMetricsSnapshot` - Summed telemetry counters.
    #[must_use]
    pub fn metrics(&self) -> MethodOverrideMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: MethodOverrideMetricsSnapshot = MethodOverrideMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.overridden_total += stripe.overridden_total.load(Ordering::Relaxed);
            snap.overridden_via_header += stripe.overridden_via_header.load(Ordering::Relaxed);
            snap.overridden_via_query += stripe.overridden_via_query.load(Ordering::Relaxed);
            snap.disallowed_ignored += stripe.disallowed_ignored.load(Ordering::Relaxed);
            snap.disallowed_rejected += stripe.disallowed_rejected.load(Ordering::Relaxed);
            snap.skipped_requests += stripe.skipped_requests.load(Ordering::Relaxed);
            snap.vary_emitted += stripe.vary_emitted.load(Ordering::Relaxed);
            snap.original_method_emitted += stripe.original_method_emitted.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller and per-request [`Context`] helper facade for [`MethodOverridePlugin`].
impl MethodOverridePlugin {
    /// Compiles and installs the process-wide [`MethodOverrideEngine`] once before server startup.
    ///
    /// # Arguments
    ///
    /// - `MethodOverrideConfig` - Declarative configuration to compile and install.
    ///
    /// # Returns
    ///
    /// - `MethodOverrideResult<MethodOverrideEngine>` - Installed engine handle or validation/re-init error.
    pub fn init(config: MethodOverrideConfig) -> MethodOverrideResult<MethodOverrideEngine> {
        let engine: MethodOverrideEngine = MethodOverrideEngine::compile(config)?;
        METHOD_OVERRIDE_ENGINE
            .set(engine.clone())
            .map_err(|_: MethodOverrideEngine| MethodOverrideError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`MethodOverrideEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<MethodOverrideEngine>` - Installed engine handle or `None`.
    #[must_use]
    pub fn engine() -> Option<MethodOverrideEngine> {
        METHOD_OVERRIDE_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot from the global engine, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `MethodOverrideMetricsSnapshot` - Summed telemetry snapshot.
    #[must_use]
    pub fn metrics() -> MethodOverrideMetricsSnapshot {
        METHOD_OVERRIDE_ENGINE
            .get()
            .map(MethodOverrideEngine::metrics)
            .unwrap_or_default()
    }

    /// Reads the [`MethodOverrideState`] attached to `ctx` by [`MethodOverrideRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<MethodOverrideState>` - Cloned per-request override state, if present.
    #[must_use]
    pub fn state(ctx: &Context) -> Option<MethodOverrideState> {
        find_state_ref(ctx.get_attributes()).cloned()
    }

    /// Returns the original HTTP [`Method`] captured prior to override mutation on `ctx`, if overridden.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Method>` - Original HTTP method when an override occurred, or `None`.
    #[must_use]
    pub fn original_method(ctx: &Context) -> Option<Method> {
        find_state_ref(ctx.get_attributes())
            .filter(|st: &&MethodOverrideState| st.get_overridden())
            .map(|st: &MethodOverrideState| st.get_original_method().clone())
    }
}

/// Implements [`ServerHook`] for [`MethodOverrideRequestHook`] (`#[request_middleware(-137)]`).
impl ServerHook for MethodOverrideRequestHook {
    /// Constructs a per-request [`MethodOverrideRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Executes the zero-future synchronous request fast path when [`MethodOverridePlugin`] is initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on allow/passthrough/ignore; `None` when async wire rejection is needed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = METHOD_OVERRIDE_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.process_request_sync(ctx)
    }

    /// Asynchronous request fallback flushing any staged `405`/`400` wire rejection response.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when blocked, or [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = METHOD_OVERRIDE_ENGINE.get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

/// Implements [`ServerHook`] for [`MethodOverrideResponseHook`] (`#[response_middleware(-29)]`).
impl ServerHook for MethodOverrideResponseHook {
    /// Constructs a per-response [`MethodOverrideResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    async fn new(_stream: &mut Stream, _ctx: &mut Context) -> Self {
        Self
    }

    /// Executes the zero-future synchronous response path injecting deduplicated `Vary` and optional `X-Original-Method`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = METHOD_OVERRIDE_ENGINE.get() {
            let _: bool = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Asynchronous response entrypoint delegating directly to [`MethodOverrideResponseHook::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
