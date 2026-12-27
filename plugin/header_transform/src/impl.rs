use super::*;

/// Implements [`Display`] for [`HeaderTransformError`].
impl Display for HeaderTransformError {
    /// Formats a human-readable description of this configuration or initialization error.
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
            Self::InvalidHeaderName(name) => write!(formatter, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidHeaderValue(value) => {
                write!(formatter, "{ERR_INVALID_HEADER_VALUE}{value}")
            }
            Self::InvalidHeaderPrefix(prefix) => {
                write!(formatter, "{ERR_INVALID_HEADER_PREFIX}{prefix}")
            }
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidStatusCode(code) => write!(formatter, "{ERR_INVALID_STATUS_CODE}{code}"),
            Self::InvalidMaskChar => formatter.write_str(ERR_INVALID_MASK_CHAR),
            Self::SameRenameTarget => formatter.write_str(ERR_SAME_RENAME_TARGET),
            Self::EmptyRules => formatter.write_str(ERR_EMPTY_RULES),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`HeaderTransformError`].
impl Error for HeaderTransformError {}

/// Implements [`Default`] for [`HeaderRuleScope`], matching all routes, methods, and status classes.
impl Default for HeaderRuleScope {
    /// Creates an unrestricted scope matching every path, HTTP method, and response status class.
    ///
    /// # Returns
    ///
    /// - `Self` - Default unrestricted scope.
    fn default() -> Self {
        Self {
            path_prefixes: Vec::new(),
            exact_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            methods_mask: METHOD_MASK_ALL,
            status_class_mask: STATUS_CLASS_ALL,
            exact_statuses: Vec::new(),
        }
    }
}

/// Fluent builder methods for [`HeaderRuleScope`].
impl HeaderRuleScope {
    /// Adds a segment-bounded path prefix included by this scope.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_path_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_path_prefixes().push(prefix.into());
        self
    }

    /// Adds an exact request path included by this scope.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_exact_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exact_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from this scope.
    ///
    /// # Arguments
    ///
    /// - `P` - Excluded route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_exclude_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }

    /// Restricts this scope to requests matching the given HTTP method bitmask.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `METHOD_MASK_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_methods_mask(mut self, mask: u16) -> Self {
        self.set_methods_mask(mask);
        self
    }

    /// Restricts response rules to responses matching the given status-class bitmask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Bitwise OR of `STATUS_CLASS_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_status_class_mask(mut self, mask: u8) -> Self {
        self.set_status_class_mask(mask);
        self
    }

    /// Restricts response rules to one or more exact HTTP status codes (`100..=599`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Exact HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope.
    pub fn with_exact_status(mut self, status_code: usize) -> Self {
        self.get_mut_exact_statuses().push(status_code);
        self
    }
}

/// Constructors and scope chaining for [`HeaderTransformRule`].
impl HeaderTransformRule {
    /// Creates a request-phase header transformation rule with an unrestricted scope.
    ///
    /// # Arguments
    ///
    /// - `HeaderAction` - Action to apply on matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed request-phase rule.
    pub fn request(action: HeaderAction) -> Self {
        Self {
            phase: HeaderTransformPhase::Request,
            action,
            scope: HeaderRuleScope::default(),
        }
    }

    /// Creates a response-phase header transformation rule with an unrestricted scope.
    ///
    /// # Arguments
    ///
    /// - `HeaderAction` - Action to apply on matching responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed response-phase rule.
    pub fn response(action: HeaderAction) -> Self {
        Self {
            phase: HeaderTransformPhase::Response,
            action,
            scope: HeaderRuleScope::default(),
        }
    }

    /// Attaches a custom [`HeaderRuleScope`] to this rule.
    ///
    /// # Arguments
    ///
    /// - `HeaderRuleScope` - Route, method, and status scoping predicate.
    ///
    /// # Returns
    ///
    /// - `Self` - Scoped rule.
    pub fn with_scope(mut self, scope: HeaderRuleScope) -> Self {
        self.set_scope(scope);
        self
    }
}

/// Implements [`Default`] for [`HeaderTransformConfig`].
impl Default for HeaderTransformConfig {
    /// Creates an empty [`HeaderTransformMode::Active`] configuration ready for rule registration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: HeaderTransformMode::Active,
            rules: Vec::new(),
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`HeaderTransformConfig`].
impl HeaderTransformConfig {
    /// Configures the operating mode (`Active` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `HeaderTransformMode` - Target operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: HeaderTransformMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Appends a pre-built [`HeaderTransformRule`].
    ///
    /// # Arguments
    ///
    /// - `HeaderTransformRule` - Request or response transformation rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_rule(mut self, rule: HeaderTransformRule) -> Self {
        self.get_mut_rules().push(rule);
        self
    }

    /// Adds a globally exempt exact request path.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Adds a globally exempt segment-bounded request path prefix.
    ///
    /// # Arguments
    ///
    /// - `P` - Route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Appends an unrestricted request-phase `Set` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_set<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::Set {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted request-phase `Add` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Header value to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_add<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::Add {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted request-phase `SetIfMissing` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Fallback header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_set_if_missing<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::SetIfMissing {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted request-phase `Remove` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name to remove.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_remove<K>(self, name: K) -> Self
    where
        K: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::Remove {
            name: name.into(),
        }))
    }

    /// Appends an unrestricted request-phase `RemovePrefix` rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Case-insensitive header name prefix to strip.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_remove_prefix<P>(self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::RemovePrefix {
            prefix: prefix.into(),
        }))
    }

    /// Appends an unrestricted request-phase `Rename` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Source header name.
    /// - `V` - Destination header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_rename<K, V>(self, from: K, to: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::Rename {
            from: from.into(),
            to: to.into(),
        }))
    }

    /// Appends an unrestricted request-phase `Redact` rule preserving `preserve_last` trailing characters.
    ///
    /// # Arguments
    ///
    /// - `K` - Sensitive header name.
    /// - `usize` - Trailing character count to keep unmasked.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn request_redact<K>(self, name: K, preserve_last: usize) -> Self
    where
        K: Into<String>,
    {
        self.with_rule(HeaderTransformRule::request(HeaderAction::Redact {
            name: name.into(),
            preserve_last,
            mask_char: DEFAULT_MASK_CHAR,
            replacement: None,
        }))
    }

    /// Appends an unrestricted response-phase `Set` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_set<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::Set {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted response-phase `Add` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Header value to append.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_add<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::Add {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted response-phase `SetIfMissing` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name.
    /// - `V` - Fallback header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_set_if_missing<K, V>(self, name: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::SetIfMissing {
            name: name.into(),
            value: value.into(),
        }))
    }

    /// Appends an unrestricted response-phase `Remove` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Header name to remove.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_remove<K>(self, name: K) -> Self
    where
        K: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::Remove {
            name: name.into(),
        }))
    }

    /// Appends an unrestricted response-phase `RemovePrefix` rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Case-insensitive header name prefix to strip.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_remove_prefix<P>(self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::RemovePrefix {
            prefix: prefix.into(),
        }))
    }

    /// Appends an unrestricted response-phase `Rename` rule.
    ///
    /// # Arguments
    ///
    /// - `K` - Source header name.
    /// - `V` - Destination header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_rename<K, V>(self, from: K, to: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::Rename {
            from: from.into(),
            to: to.into(),
        }))
    }

    /// Appends an unrestricted response-phase `Redact` rule preserving `preserve_last` trailing characters.
    ///
    /// # Arguments
    ///
    /// - `K` - Sensitive header name.
    /// - `usize` - Trailing character count to keep unmasked.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn response_redact<K>(self, name: K, preserve_last: usize) -> Self
    where
        K: Into<String>,
    {
        self.with_rule(HeaderTransformRule::response(HeaderAction::Redact {
            name: name.into(),
            preserve_last,
            mask_char: DEFAULT_MASK_CHAR,
            replacement: None,
        }))
    }
}

/// Internal scope matching helpers for [`CompiledScope`].
impl CompiledScope {
    /// Compiles and validates a [`HeaderRuleScope`] into `O(1)` lookup structures.
    ///
    /// # Arguments
    ///
    /// - `HeaderRuleScope` - Unvalidated scope specification.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HeaderTransformError>` - Compiled scope or validation error.
    pub(crate) fn compile(scope: HeaderRuleScope) -> Result<Self, HeaderTransformError> {
        let HeaderRuleScope {
            path_prefixes,
            exact_paths,
            exclude_prefixes,
            methods_mask,
            status_class_mask,
            exact_statuses,
        } = scope;
        let mut compiled_prefixes: Vec<String> = Vec::with_capacity(path_prefixes.len());
        for prefix in path_prefixes {
            compiled_prefixes.push(normalize_route_path(&prefix)?);
        }
        let mut compiled_excludes: Vec<String> = Vec::with_capacity(exclude_prefixes.len());
        for prefix in exclude_prefixes {
            compiled_excludes.push(normalize_route_path(&prefix)?);
        }
        let mut normalized_exact: Vec<String> = Vec::with_capacity(exact_paths.len());
        for path in exact_paths {
            normalized_exact.push(normalize_route_path(&path)?);
        }
        let (exclude_first_mask, has_root_exclude): ([u64; 4], bool) =
            build_prefix_filter_meta(&compiled_excludes);
        let mut all_includes: Vec<String> =
            Vec::with_capacity(compiled_prefixes.len() + normalized_exact.len());
        all_includes.extend(compiled_prefixes.iter().cloned());
        all_includes.extend(normalized_exact.iter().cloned());
        let (include_first_mask, has_root_include): ([u64; 4], bool) =
            build_prefix_filter_meta(&all_includes);
        let has_path_filter: bool = !compiled_excludes.is_empty() || !all_includes.is_empty();
        let (exact_small, exact_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if normalized_exact.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_exact {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (normalized_exact.into_boxed_slice(), None)
            };
        for &code in &exact_statuses {
            if !(MIN_HTTP_STATUS..=MAX_HTTP_STATUS).contains(&code) {
                return Err(HeaderTransformError::InvalidStatusCode(code));
            }
        }
        let mut status_bitset: [u64; 8] = [0u64; 8];
        let mut all_set: bool = true;
        let mut code: usize = MIN_HTTP_STATUS;
        while code <= MAX_HTTP_STATUS {
            let class_ok: bool = (status_class_mask & status_to_class_bit(code)) != 0;
            let matched: bool = if exact_statuses.is_empty() {
                class_ok
            } else {
                exact_statuses.contains(&code) || (status_class_mask != 0 && class_ok)
            };
            if matched {
                let idx: usize = code - MIN_HTTP_STATUS;
                status_bitset[idx >> 6] |= 1u64 << (idx & 63);
            } else {
                all_set = false;
            }
            code += 1;
        }
        Ok(Self {
            path_prefixes: compiled_prefixes.into_boxed_slice(),
            exact_small,
            exact_set,
            exclude_prefixes: compiled_excludes.into_boxed_slice(),
            exclude_first_mask,
            has_root_exclude,
            include_first_mask,
            has_root_include,
            has_path_filter,
            methods_mask,
            status_bitset,
            match_all_statuses: all_set,
        })
    }

    /// Evaluates whether a request path, method bit, and optional response status satisfy this scope in `O(1)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `u16` - Pre-computed single-bit HTTP method mask.
    /// - `Option<usize>` - Response status code (`None` during request phase).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the rule should execute.
    #[inline(always)]
    pub(crate) fn matches(&self, path: &str, method_bit: u16, status_code: Option<usize>) -> bool {
        let Self {
            path_prefixes,
            exact_small,
            exact_set,
            exclude_prefixes,
            exclude_first_mask,
            has_root_exclude,
            include_first_mask,
            has_root_include,
            has_path_filter,
            methods_mask,
            status_bitset,
            match_all_statuses,
        } = self;
        if (*methods_mask & method_bit) == 0 {
            return false;
        }
        if let Some(code) = status_code
            && !*match_all_statuses
            && !status_bitset_contains(status_bitset, code)
        {
            return false;
        }
        if !*has_path_filter {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        if !exclude_prefixes.is_empty()
            && (*has_root_exclude || (pb.len() >= 2 && mask256_contains(exclude_first_mask, pb[1])))
            && exclude_prefixes
                .iter()
                .any(|prefix: &String| path_matches_prefix(path, prefix))
        {
            return false;
        }
        let has_exact_filter: bool = !exact_small.is_empty() || exact_set.is_some();
        let has_prefix_filter: bool = !path_prefixes.is_empty();
        if !has_exact_filter && !has_prefix_filter {
            return true;
        }
        if !*has_root_include && (pb.len() < 2 || !mask256_contains(include_first_mask, pb[1])) {
            return false;
        }
        let exact_match: bool =
            has_exact_filter && path_matches_exact(path, exact_small, exact_set);
        let prefix_match: bool = has_prefix_filter
            && path_prefixes
                .iter()
                .any(|prefix: &String| path_matches_prefix(path, prefix));
        exact_match || prefix_match
    }
}

/// Core compilation, execution, and telemetry API for [`HeaderTransformEngine`].
impl HeaderTransformEngine {
    /// Compiles and validates a [`HeaderTransformConfig`] into an immutable zero-allocation engine.
    ///
    /// Validates every header name, prefix, value, route path, and status code at build time using
    /// 16-byte NEON/SSE2 (8-byte SWAR fallback) RFC 9110 scanners so the request/response hot path
    /// never allocates validation structures or rejects malformed config.
    ///
    /// # Arguments
    ///
    /// - `HeaderTransformConfig` - Declarative header transformation configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, HeaderTransformError>` - Compiled engine handle or validation error.
    pub fn compile(config: HeaderTransformConfig) -> Result<Self, HeaderTransformError> {
        let HeaderTransformConfig {
            mode,
            rules,
            exempt_paths,
            exempt_prefixes,
        } = config;
        if rules.is_empty() {
            return Err(HeaderTransformError::EmptyRules);
        }
        let mut normalized_exempt_paths: Vec<String> = Vec::with_capacity(exempt_paths.len());
        for path in exempt_paths {
            normalized_exempt_paths.push(normalize_route_path(&path)?);
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if normalized_exempt_paths.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_exempt_paths {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (normalized_exempt_paths.into_boxed_slice(), None)
            };
        let mut normalized_exempt_prefixes: Vec<String> = Vec::with_capacity(exempt_prefixes.len());
        for prefix in exempt_prefixes {
            normalized_exempt_prefixes.push(normalize_route_path(&prefix)?);
        }
        let mut all_exempts: Vec<String> =
            Vec::with_capacity(exempt_small.len() + normalized_exempt_prefixes.len());
        for p in exempt_small.iter() {
            all_exempts.push(p.clone());
        }
        if let Some(ref set) = exempt_set {
            for p in set.iter() {
                all_exempts.push(p.clone());
            }
        }
        all_exempts.extend(normalized_exempt_prefixes.iter().cloned());
        let (exempt_first_mask, has_root_exempt): ([u64; 4], bool) =
            build_prefix_filter_meta(&all_exempts);
        let has_exemptions: bool = !all_exempts.is_empty();
        let mut req_rules: Vec<CompiledRule> = Vec::new();
        let mut resp_rules: Vec<CompiledRule> = Vec::new();
        for rule in rules {
            let HeaderTransformRule {
                phase,
                action,
                scope,
            } = rule;
            let compiled_scope: CompiledScope = CompiledScope::compile(scope)?;
            let compiled_action: CompiledAction = Self::compile_action(action)?;
            let compiled_rule: CompiledRule = CompiledRule {
                action: compiled_action,
                scope: compiled_scope,
            };
            match phase {
                HeaderTransformPhase::Request => req_rules.push(compiled_rule),
                HeaderTransformPhase::Response => resp_rules.push(compiled_rule),
            }
        }
        let mut req_methods_union: u16 = 0;
        let mut req_needs_path: bool = false;
        for rule in req_rules.iter() {
            req_methods_union |= rule.scope.methods_mask;
            if rule.scope.has_path_filter {
                req_needs_path = true;
            }
        }
        let mut resp_methods_union: u16 = 0;
        let mut resp_status_union: [u64; 8] = [0u64; 8];
        let mut resp_needs_path: bool = false;
        for rule in resp_rules.iter() {
            resp_methods_union |= rule.scope.methods_mask;
            let mut w: usize = 0;
            while w < 8 {
                resp_status_union[w] |= rule.scope.status_bitset[w];
                w += 1;
            }
            if rule.scope.has_path_filter {
                resp_needs_path = true;
            }
        }
        let telemetry: Box<[HeaderTransformTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| {
                HeaderTransformTelemetryStripe::default()
            }));
        Ok(Self {
            inner: Arc::new(HeaderTransformEngineInner {
                mode,
                exempt_small,
                exempt_set,
                exempt_prefixes: normalized_exempt_prefixes.into_boxed_slice(),
                exempt_first_mask,
                has_root_exempt,
                has_exemptions,
                req_methods_union,
                resp_methods_union,
                resp_status_union,
                req_needs_path,
                resp_needs_path,
                req_rules: req_rules.into_boxed_slice(),
                resp_rules: resp_rules.into_boxed_slice(),
                telemetry,
            }),
        })
    }

    /// Validates and compiles one [`HeaderAction`] into its pre-lowercased internal form.
    ///
    /// # Arguments
    ///
    /// - `HeaderAction` - Declarative header action.
    ///
    /// # Returns
    ///
    /// - `Result<CompiledAction, HeaderTransformError>` - Compiled action or validation error.
    fn compile_action(action: HeaderAction) -> Result<CompiledAction, HeaderTransformError> {
        match action {
            HeaderAction::Set { name, value } => {
                if !is_valid_header_name_simd(&name) {
                    return Err(HeaderTransformError::InvalidHeaderName(name));
                }
                if !is_valid_header_value_simd(value.as_bytes()) {
                    return Err(HeaderTransformError::InvalidHeaderValue(value));
                }
                let lower_name: String = name.to_ascii_lowercase();
                Ok(CompiledAction::Set {
                    lower_name,
                    wire_name: name,
                    value,
                })
            }
            HeaderAction::Add { name, value } => {
                if !is_valid_header_name_simd(&name) {
                    return Err(HeaderTransformError::InvalidHeaderName(name));
                }
                if !is_valid_header_value_simd(value.as_bytes()) {
                    return Err(HeaderTransformError::InvalidHeaderValue(value));
                }
                let lower_name: String = name.to_ascii_lowercase();
                Ok(CompiledAction::Add {
                    lower_name,
                    wire_name: name,
                    value,
                })
            }
            HeaderAction::SetIfMissing { name, value } => {
                if !is_valid_header_name_simd(&name) {
                    return Err(HeaderTransformError::InvalidHeaderName(name));
                }
                if !is_valid_header_value_simd(value.as_bytes()) {
                    return Err(HeaderTransformError::InvalidHeaderValue(value));
                }
                let lower_name: String = name.to_ascii_lowercase();
                Ok(CompiledAction::SetIfMissing {
                    lower_name,
                    wire_name: name,
                    value,
                })
            }
            HeaderAction::Remove { name } => {
                if !is_valid_header_name_simd(&name) {
                    return Err(HeaderTransformError::InvalidHeaderName(name));
                }
                Ok(CompiledAction::Remove {
                    lower_name: name.to_ascii_lowercase(),
                })
            }
            HeaderAction::RemovePrefix { prefix } => {
                if !is_valid_header_name_simd(&prefix) {
                    return Err(HeaderTransformError::InvalidHeaderPrefix(prefix));
                }
                Ok(CompiledAction::RemovePrefix {
                    lower_prefix: prefix.to_ascii_lowercase(),
                })
            }
            HeaderAction::Rename { from, to } => {
                if !is_valid_header_name_simd(&from) {
                    return Err(HeaderTransformError::InvalidHeaderName(from));
                }
                if !is_valid_header_name_simd(&to) {
                    return Err(HeaderTransformError::InvalidHeaderName(to));
                }
                let from_lower: String = from.to_ascii_lowercase();
                let to_lower: String = to.to_ascii_lowercase();
                if from_lower == to_lower {
                    return Err(HeaderTransformError::SameRenameTarget);
                }
                Ok(CompiledAction::Rename {
                    from_lower,
                    to_lower,
                    to_wire: to,
                })
            }
            HeaderAction::Redact {
                name,
                preserve_last,
                mask_char,
                replacement,
            } => {
                if !is_valid_header_name_simd(&name) {
                    return Err(HeaderTransformError::InvalidHeaderName(name));
                }
                if !mask_char.is_ascii() || (mask_char as u8) < 0x20 || (mask_char as u8) == 0x7f {
                    return Err(HeaderTransformError::InvalidMaskChar);
                }
                if let Some(ref rep) = replacement
                    && !is_valid_header_value_simd(rep.as_bytes())
                {
                    return Err(HeaderTransformError::InvalidHeaderValue(rep.clone()));
                }
                Ok(CompiledAction::Redact {
                    lower_name: name.to_ascii_lowercase(),
                    preserve_last,
                    mask_char,
                    replacement,
                })
            }
        }
    }

    /// Returns the configured [`HeaderTransformMode`] of this engine.
    ///
    /// # Returns
    ///
    /// - `HeaderTransformMode` - Active or Monitor mode.
    #[inline(always)]
    pub fn mode(&self) -> HeaderTransformMode {
        let Self { inner } = self;
        inner.mode
    }

    /// Checks whether `path` is globally exempted from all request and response transformations.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when globally exempt.
    #[inline(always)]
    fn is_globally_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exemptions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        if !inner.has_root_exempt
            && (pb.len() < 2 || !mask256_contains(&inner.exempt_first_mask, pb[1]))
        {
            return false;
        }
        if path_matches_exact(path, &inner.exempt_small, &inner.exempt_set) {
            return true;
        }
        inner
            .exempt_prefixes
            .iter()
            .any(|prefix: &String| path_matches_prefix(path, prefix))
    }

    /// Records phase telemetry into the calling worker's cache-line-aligned stripe.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for request phase, `false` for response phase.
    /// - `&HeaderTransformOutcome` - Outcome counters from the phase evaluation.
    #[inline(always)]
    fn record_telemetry(&self, is_request: bool, outcome: &HeaderTransformOutcome) {
        let Self { inner } = self;
        let stripe_idx: usize = TELEMETRY_STRIPE_IDX.with(|idx: &usize| *idx);
        let stripe: &HeaderTransformTelemetryStripe = &inner.telemetry[stripe_idx];
        if outcome.get_skipped() {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if is_request {
            stripe.req_transformed.fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.resp_transformed.fetch_add(1, Ordering::Relaxed);
        }
        let set_count: u64 = outcome.get_headers_set();
        if set_count > 0 {
            stripe.headers_set.fetch_add(set_count, Ordering::Relaxed);
        }
        let removed_count: u64 = outcome.get_headers_removed();
        if removed_count > 0 {
            stripe
                .headers_removed
                .fetch_add(removed_count, Ordering::Relaxed);
        }
        let redacted_count: u64 = outcome.get_headers_redacted();
        if redacted_count > 0 {
            stripe
                .headers_redacted
                .fetch_add(redacted_count, Ordering::Relaxed);
        }
    }

    /// Evaluates and applies all matching request-phase transformation rules synchronously on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `HeaderTransformOutcome` - Transformation summary for this request phase.
    #[inline]
    pub fn apply_request(&self, ctx: &mut Context) -> HeaderTransformOutcome {
        let Self { inner } = self;
        if inner.req_rules.is_empty() {
            let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
                transformed: false,
                headers_set: 0,
                headers_removed: 0,
                headers_redacted: 0,
                skipped: true,
            };
            self.record_telemetry(true, &outcome);
            return outcome;
        }
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        if (inner.req_methods_union & method_bit) == 0
            || self.is_globally_exempt(ctx.get_request().get_path())
        {
            let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
                transformed: false,
                headers_set: 0,
                headers_removed: 0,
                headers_redacted: 0,
                skipped: true,
            };
            self.record_telemetry(true, &outcome);
            return outcome;
        }
        let active: bool = inner.mode == HeaderTransformMode::Active;
        let mut total_set: u64 = 0;
        let mut total_removed: u64 = 0;
        let mut total_redacted: u64 = 0;
        let mut base: usize = 0;
        while base < inner.req_rules.len() {
            let chunk_end: usize = (base + 64).min(inner.req_rules.len());
            let mut match_mask: u64 = 0;
            {
                let path_ref: &str = if inner.req_needs_path {
                    ctx.get_request().get_path().as_str()
                } else {
                    ""
                };
                let mut idx: usize = base;
                while idx < chunk_end {
                    if inner.req_rules[idx]
                        .scope
                        .matches(path_ref, method_bit, None)
                    {
                        match_mask |= 1u64 << (idx - base);
                    }
                    idx += 1;
                }
            }
            if match_mask != 0 {
                let headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
                while match_mask != 0 {
                    let off: usize = match_mask.trailing_zeros() as usize;
                    match_mask &= match_mask - 1;
                    let (s, rem, red): (u64, u64, u64) = apply_compiled_action(
                        headers,
                        &inner.req_rules[base + off].action,
                        true,
                        active,
                    );
                    total_set += s;
                    total_removed += rem;
                    total_redacted += red;
                }
            }
            base = chunk_end;
        }
        let transformed: bool = total_set
            .saturating_add(total_removed)
            .saturating_add(total_redacted)
            > 0;
        let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
            transformed,
            headers_set: total_set,
            headers_removed: total_removed,
            headers_redacted: total_redacted,
            skipped: !transformed,
        };
        self.record_telemetry(true, &outcome);
        outcome
    }

    /// Evaluates and applies all matching response-phase transformation rules synchronously on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `HeaderTransformOutcome` - Transformation summary for this response phase.
    #[inline]
    pub fn apply_response(&self, ctx: &mut Context) -> HeaderTransformOutcome {
        let Self { inner } = self;
        if inner.resp_rules.is_empty() {
            let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
                transformed: false,
                headers_set: 0,
                headers_removed: 0,
                headers_redacted: 0,
                skipped: true,
            };
            self.record_telemetry(false, &outcome);
            return outcome;
        }
        let method_bit: u16 = method_to_bit(ctx.get_request().get_method());
        let status_code: usize = ctx.get_response().get_status_code();
        if (inner.resp_methods_union & method_bit) == 0
            || !status_bitset_contains(&inner.resp_status_union, status_code)
            || self.is_globally_exempt(ctx.get_request().get_path())
        {
            let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
                transformed: false,
                headers_set: 0,
                headers_removed: 0,
                headers_redacted: 0,
                skipped: true,
            };
            self.record_telemetry(false, &outcome);
            return outcome;
        }
        let active: bool = inner.mode == HeaderTransformMode::Active;
        let mut total_set: u64 = 0;
        let mut total_removed: u64 = 0;
        let mut total_redacted: u64 = 0;
        let mut base: usize = 0;
        while base < inner.resp_rules.len() {
            let chunk_end: usize = (base + 64).min(inner.resp_rules.len());
            let mut match_mask: u64 = 0;
            {
                let path_ref: &str = if inner.resp_needs_path {
                    ctx.get_request().get_path().as_str()
                } else {
                    ""
                };
                let mut idx: usize = base;
                while idx < chunk_end {
                    if inner.resp_rules[idx]
                        .scope
                        .matches(path_ref, method_bit, Some(status_code))
                    {
                        match_mask |= 1u64 << (idx - base);
                    }
                    idx += 1;
                }
            }
            if match_mask != 0 {
                let headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
                while match_mask != 0 {
                    let off: usize = match_mask.trailing_zeros() as usize;
                    match_mask &= match_mask - 1;
                    let (s, rem, red): (u64, u64, u64) = apply_compiled_action(
                        headers,
                        &inner.resp_rules[base + off].action,
                        false,
                        active,
                    );
                    total_set += s;
                    total_removed += rem;
                    total_redacted += red;
                }
            }
            base = chunk_end;
        }
        let transformed: bool = total_set
            .saturating_add(total_removed)
            .saturating_add(total_redacted)
            > 0;
        let outcome: HeaderTransformOutcome = HeaderTransformOutcome {
            transformed,
            headers_set: total_set,
            headers_removed: total_removed,
            headers_redacted: total_redacted,
            skipped: !transformed,
        };
        self.record_telemetry(false, &outcome);
        outcome
    }

    /// Aggregates telemetry counters across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `HeaderTransformMetricsSnapshot` - Point-in-time aggregated telemetry snapshot.
    pub fn metrics(&self) -> HeaderTransformMetricsSnapshot {
        let Self { inner } = self;
        let mut req_transformed: u64 = 0;
        let mut resp_transformed: u64 = 0;
        let mut headers_set: u64 = 0;
        let mut headers_removed: u64 = 0;
        let mut headers_redacted: u64 = 0;
        let mut skipped: u64 = 0;
        for stripe in inner.telemetry.iter() {
            req_transformed += stripe.req_transformed.load(Ordering::Relaxed);
            resp_transformed += stripe.resp_transformed.load(Ordering::Relaxed);
            headers_set += stripe.headers_set.load(Ordering::Relaxed);
            headers_removed += stripe.headers_removed.load(Ordering::Relaxed);
            headers_redacted += stripe.headers_redacted.load(Ordering::Relaxed);
            skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        HeaderTransformMetricsSnapshot {
            req_transformed,
            resp_transformed,
            headers_set,
            headers_removed,
            headers_redacted,
            skipped,
        }
    }

    /// Resets all 32 atomic telemetry stripes back to zero.
    pub fn reset_metrics(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.req_transformed.store(0, Ordering::Relaxed);
            stripe.resp_transformed.store(0, Ordering::Relaxed);
            stripe.headers_set.store(0, Ordering::Relaxed);
            stripe.headers_removed.store(0, Ordering::Relaxed);
            stripe.headers_redacted.store(0, Ordering::Relaxed);
            stripe.skipped.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller methods for [`HeaderTransformPlugin`].
impl HeaderTransformPlugin {
    /// Compiles and installs the global [`HeaderTransformEngine`] once per process.
    ///
    /// # Arguments
    ///
    /// - `HeaderTransformConfig` - Declarative request and response header transformation rules.
    ///
    /// # Returns
    ///
    /// - `Result<HeaderTransformEngine, HeaderTransformError>` - Installed engine handle or error.
    pub fn init(
        config: HeaderTransformConfig,
    ) -> Result<HeaderTransformEngine, HeaderTransformError> {
        let engine: HeaderTransformEngine = HeaderTransformEngine::compile(config)?;
        HEADER_TRANSFORM_ENGINE
            .set(engine.clone())
            .map_err(|_| HeaderTransformError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether the global [`HeaderTransformEngine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after a successful [`HeaderTransformPlugin::init`] call.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        HEADER_TRANSFORM_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`HeaderTransformEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HeaderTransformEngine>` - Cloned engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<HeaderTransformEngine> {
        HEADER_TRANSFORM_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<HeaderTransformMetricsSnapshot>` - Telemetry snapshot, or `None`.
    pub fn metrics() -> Option<HeaderTransformMetricsSnapshot> {
        HEADER_TRANSFORM_ENGINE
            .get()
            .map(HeaderTransformEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`RequestHeaderTransformHook`] with a zero-future synchronous fast path.
impl ServerHook for RequestHeaderTransformHook {
    /// Applies request-phase header transformations synchronously without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)` for zero-future execution.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = HEADER_TRANSFORM_ENGINE.get() {
            let _: HeaderTransformOutcome = engine.apply_request(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`RequestHeaderTransformHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`HeaderTransformEngine::apply_request`].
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = HEADER_TRANSFORM_ENGINE.get() {
            let _: HeaderTransformOutcome = engine.apply_request(ctx);
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ResponseHeaderTransformHook`] with a zero-future synchronous fast path.
impl ServerHook for ResponseHeaderTransformHook {
    /// Applies response-phase header transformations synchronously without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)` for zero-future execution.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = HEADER_TRANSFORM_ENGINE.get() {
            let _: HeaderTransformOutcome = engine.apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`ResponseHeaderTransformHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`HeaderTransformEngine::apply_response`].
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
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = HEADER_TRANSFORM_ENGINE.get() {
            let _: HeaderTransformOutcome = engine.apply_response(ctx);
        }
        Status::Continue
    }
}
