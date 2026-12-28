use super::*;

/// Implements [`Display`] for [`ClearSiteDataError`].
impl Display for ClearSiteDataError {
    /// Formats a human-readable description of the error.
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
            Self::EmptyDirectives => f.write_str(ERR_EMPTY_DIRECTIVES),
            Self::InvalidDirective(val) => write!(f, "{ERR_INVALID_DIRECTIVE_PREFIX}{val}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_PREFIX}{val}"),
            Self::InvalidPathRule(val) => write!(f, "{ERR_INVALID_PATH_RULE_PREFIX}{val}"),
            Self::EmptyMethodMask => f.write_str(ERR_EMPTY_METHODS),
            Self::InvalidTrigger(val) => write!(f, "{ERR_INVALID_TRIGGER_PREFIX}{val}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`ClearSiteDataError`].
impl Error for ClearSiteDataError {}

/// Inherent implementation of [`ClearSiteDataDirective`].
impl ClearSiteDataDirective {
    /// Returns the bitflag representing this directive.
    ///
    /// # Returns
    ///
    /// - `u8` - Directive bitflag (`DIRECTIVE_BIT_*`).
    #[must_use]
    #[inline(always)]
    pub fn bit(self) -> u8 {
        directive_to_bit(self)
    }

    /// Returns the unquoted W3C directive token name.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Unquoted directive name (`cache`, `cookies`, `storage`, `executionContexts`, `clientHints`, or `*`).
    #[must_use]
    #[inline(always)]
    pub fn as_token(self) -> &'static str {
        directive_token(self)
    }

    /// Converts this single directive into a [`ClearSiteDataDirectives`] bitflags value.
    ///
    /// # Returns
    ///
    /// - `ClearSiteDataDirectives` - Single-bit directive set.
    #[must_use]
    #[inline(always)]
    pub fn into_directives(self) -> ClearSiteDataDirectives {
        ClearSiteDataDirectives::from_bits(self.bit())
    }
}

/// Inherent implementation of [`ClearSiteDataPreset`].
impl ClearSiteDataPreset {
    /// Converts this preset into its corresponding [`ClearSiteDataDirectives`] bitflags.
    ///
    /// # Returns
    ///
    /// - `ClearSiteDataDirectives` - Preconfigured directive bitflags.
    #[must_use]
    #[inline(always)]
    pub fn into_directives(self) -> ClearSiteDataDirectives {
        match self {
            Self::Logout => ClearSiteDataDirectives::logout(),
            Self::FullReset => ClearSiteDataDirectives::full_reset(),
            Self::CacheOnly => ClearSiteDataDirectives::cache_only(),
            Self::SessionOnly => ClearSiteDataDirectives::session_only(),
            Self::Custom(directives) => directives,
        }
    }

    /// Resolves the precompiled static `Clear-Site-Data` header string for this preset, if non-empty.
    ///
    /// # Returns
    ///
    /// - `Option<&'static str>` - Pre-rendered frozen W3C header string, or `None` when empty.
    #[must_use]
    #[inline(always)]
    pub fn as_static_header(self) -> Option<&'static str> {
        self.into_directives().as_static_header()
    }
}

/// Inherent implementation of [`ClearSiteDataDirectives`].
impl ClearSiteDataDirectives {
    /// Returns an empty directive bitflags set.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty directive set.
    #[must_use]
    #[inline(always)]
    pub fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Constructs a directive set from raw bitflags, masking off undefined high bits.
    ///
    /// # Arguments
    ///
    /// - `u8` - Raw bitmask combining `DIRECTIVE_BIT_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Masked directive set.
    #[must_use]
    #[inline(always)]
    pub fn from_bits(bits: u8) -> Self {
        Self {
            bits: bits & (DIRECTIVE_STANDARD_MASK | DIRECTIVE_BIT_WILDCARD),
        }
    }

    /// Creates a directive set containing a single [`ClearSiteDataDirective`].
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataDirective` - Directive to include.
    ///
    /// # Returns
    ///
    /// - `Self` - Single-directive bitflags.
    #[must_use]
    #[inline(always)]
    pub fn single(directive: ClearSiteDataDirective) -> Self {
        Self::from_bits(directive_to_bit(directive))
    }

    /// Returns the standard enterprise logout preset (`"cache", "cookies", "storage"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Logout directive set.
    #[must_use]
    #[inline(always)]
    pub fn logout() -> Self {
        Self {
            bits: DIRECTIVE_LOGOUT_MASK,
        }
    }

    /// Returns the full origin reset wildcard preset (`"*"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Wildcard directive set.
    #[must_use]
    #[inline(always)]
    pub fn full_reset() -> Self {
        Self {
            bits: DIRECTIVE_BIT_WILDCARD,
        }
    }

    /// Returns the cache-only preset (`"cache"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Cache-only directive set.
    #[must_use]
    #[inline(always)]
    pub fn cache_only() -> Self {
        Self {
            bits: DIRECTIVE_BIT_CACHE,
        }
    }

    /// Returns the session-only revocation preset (`"cookies", "storage"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Session-only directive set.
    #[must_use]
    #[inline(always)]
    pub fn session_only() -> Self {
        Self {
            bits: DIRECTIVE_BIT_COOKIES | DIRECTIVE_BIT_STORAGE,
        }
    }

    /// Returns a new directive set with `directive` added.
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataDirective` - Directive to include.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated directive bitflags.
    #[must_use]
    #[inline(always)]
    pub fn with(self, directive: ClearSiteDataDirective) -> Self {
        Self::from_bits(self.get_bits() | directive_to_bit(directive))
    }

    /// Reports whether no directives are set.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when zero directive bits are set.
    #[must_use]
    #[inline(always)]
    pub fn is_empty(self) -> bool {
        self.get_bits() == 0
    }

    /// Reports whether the `"*"` wildcard bit is set.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when wildcard is enabled.
    #[must_use]
    #[inline(always)]
    pub fn is_wildcard(self) -> bool {
        (self.get_bits() & DIRECTIVE_BIT_WILDCARD) != 0
    }

    /// Reports whether `directive` is enabled (including when wildcard is active).
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataDirective` - Directive to query.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the directive bit or wildcard bit is set.
    #[must_use]
    #[inline(always)]
    pub fn contains(self, directive: ClearSiteDataDirective) -> bool {
        let bits: u8 = self.get_bits();
        (bits & DIRECTIVE_BIT_WILDCARD) != 0 || (bits & directive_to_bit(directive)) != 0
    }

    /// Resolves the precompiled zero-allocation static `Clear-Site-Data` header string in `O(1)`.
    ///
    /// # Returns
    ///
    /// - `Option<&'static str>` - Pre-rendered W3C header string, or `None` when empty.
    #[must_use]
    #[inline(always)]
    pub fn as_static_header(self) -> Option<&'static str> {
        let bits: u8 = self.get_bits();
        if bits == 0 {
            return None;
        }
        if (bits & DIRECTIVE_BIT_WILDCARD) != 0 {
            return Some(HEADER_VALUE_WILDCARD);
        }
        Some(DIRECTIVE_HEADER_TABLE[usize::from(bits & DIRECTIVE_STANDARD_MASK)])
    }
}

/// Implements bitwise OR (`|`) combining two [`ClearSiteDataDirectives`] sets.
impl BitOr for ClearSiteDataDirectives {
    type Output = Self;

    /// Combines two directive bitflags sets.
    ///
    /// # Arguments
    ///
    /// - `Self` - Right-hand directive set.
    ///
    /// # Returns
    ///
    /// - `Self::Output` - Union of both directive sets.
    #[inline(always)]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self::from_bits(self.get_bits() | rhs.get_bits())
    }
}

/// Implements bitwise OR-assign (`|=`) for [`ClearSiteDataDirectives`].
impl BitOrAssign for ClearSiteDataDirectives {
    /// Unions `rhs` into `self` in place.
    ///
    /// # Arguments
    ///
    /// - `Self` - Directive set to add.
    #[inline(always)]
    fn bitor_assign(&mut self, rhs: Self) {
        *self = *self | rhs;
    }
}

/// Implements bitwise AND (`&`) intersecting two [`ClearSiteDataDirectives`] sets.
impl BitAnd for ClearSiteDataDirectives {
    type Output = Self;

    /// Intersects two directive bitflags sets.
    ///
    /// # Arguments
    ///
    /// - `Self` - Right-hand directive set.
    ///
    /// # Returns
    ///
    /// - `Self::Output` - Intersection of both directive sets.
    #[inline(always)]
    fn bitand(self, rhs: Self) -> Self::Output {
        Self::from_bits(self.get_bits() & rhs.get_bits())
    }
}

/// Inherent implementation of [`ClearSiteDataMethodMask`].
impl ClearSiteDataMethodMask {
    /// Returns an empty HTTP method bitmask matching no methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty method mask.
    #[must_use]
    #[inline(always)]
    pub fn empty() -> Self {
        Self { bits: 0 }
    }

    /// Returns a method bitmask matching every HTTP method.
    ///
    /// # Returns
    ///
    /// - `Self` - Wildcard method mask.
    #[must_use]
    #[inline(always)]
    pub fn any() -> Self {
        Self {
            bits: METHOD_BIT_ANY,
        }
    }

    /// Constructs a method bitmask from raw `METHOD_BIT_*` flags.
    ///
    /// # Arguments
    ///
    /// - `u16` - Raw bitmask value.
    ///
    /// # Returns
    ///
    /// - `Self` - Masked method bitmask.
    #[must_use]
    #[inline(always)]
    pub fn from_bits(bits: u16) -> Self {
        Self {
            bits: bits & METHOD_BIT_ANY,
        }
    }

    /// Constructs a method bitmask matching a single HTTP [`Method`].
    ///
    /// # Arguments
    ///
    /// - `&Method` - HTTP method to match.
    ///
    /// # Returns
    ///
    /// - `Self` - Single-method bitmask.
    #[must_use]
    #[inline(always)]
    pub fn single(method: &Method) -> Self {
        Self {
            bits: method_to_bit(method),
        }
    }

    /// Returns a method bitmask matching `GET`.
    ///
    /// # Returns
    ///
    /// - `Self` - `GET`-only method mask.
    #[must_use]
    #[inline(always)]
    pub fn get() -> Self {
        Self {
            bits: METHOD_BIT_GET,
        }
    }

    /// Returns a method bitmask matching `POST`.
    ///
    /// # Returns
    ///
    /// - `Self` - `POST`-only method mask.
    #[must_use]
    #[inline(always)]
    pub fn post() -> Self {
        Self {
            bits: METHOD_BIT_POST,
        }
    }

    /// Returns a method bitmask matching `DELETE`.
    ///
    /// # Returns
    ///
    /// - `Self` - `DELETE`-only method mask.
    #[must_use]
    #[inline(always)]
    pub fn delete() -> Self {
        Self {
            bits: METHOD_BIT_DELETE,
        }
    }

    /// Returns a method bitmask matching `POST` and `DELETE`.
    ///
    /// # Returns
    ///
    /// - `Self` - `POST | DELETE` method mask.
    #[must_use]
    #[inline(always)]
    pub fn post_or_delete() -> Self {
        Self {
            bits: METHOD_BIT_POST | METHOD_BIT_DELETE,
        }
    }

    /// Adds one HTTP [`Method`] to this bitmask.
    ///
    /// # Arguments
    ///
    /// - `&Method` - HTTP method to allow.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated method bitmask.
    #[must_use]
    #[inline(always)]
    pub fn with_method(self, method: &Method) -> Self {
        Self::from_bits(self.get_bits() | method_to_bit(method))
    }

    /// Reports whether zero HTTP methods are enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[must_use]
    #[inline(always)]
    pub fn is_empty(self) -> bool {
        self.get_bits() == 0
    }

    /// Reports whether `method` matches this bitmask in `O(1)`.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming request HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the method bit is set.
    #[must_use]
    #[inline(always)]
    pub fn matches(self, method: &Method) -> bool {
        (self.get_bits() & method_to_bit(method)) != 0
    }
}

/// Implements bitwise OR (`|`) combining two [`ClearSiteDataMethodMask`] values.
impl BitOr for ClearSiteDataMethodMask {
    type Output = Self;

    /// Combines two method bitmasks.
    ///
    /// # Arguments
    ///
    /// - `Self` - Right-hand method mask.
    ///
    /// # Returns
    ///
    /// - `Self::Output` - Union of both method masks.
    #[inline(always)]
    fn bitor(self, rhs: Self) -> Self::Output {
        Self::from_bits(self.get_bits() | rhs.get_bits())
    }
}

/// Inherent implementation of [`ClearSiteDataPathRule`].
impl ClearSiteDataPathRule {
    /// Creates an exact-path rule matching `methods` with `directives`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact request path starting with `/`.
    /// - `ClearSiteDataMethodMask` - HTTP methods eligible to trigger this rule.
    /// - `ClearSiteDataDirectives` - W3C directives emitted on match.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact(
        pattern: impl Into<String>,
        methods: ClearSiteDataMethodMask,
        directives: ClearSiteDataDirectives,
    ) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: ClearSiteDataPathMatch::Exact,
            methods,
            directives,
            custom_tokens: Vec::new(),
            trigger_query_param: None,
            trigger_query_value: None,
            trigger_header_name: None,
            trigger_header_value: None,
            only_on_success: None,
            only_on_https: None,
        }
    }

    /// Creates a segment-bounded prefix rule matching `methods` with `directives`.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded prefix starting with `/`.
    /// - `ClearSiteDataMethodMask` - HTTP methods eligible to trigger this rule.
    /// - `ClearSiteDataDirectives` - W3C directives emitted on match.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    #[must_use]
    pub fn prefix(
        pattern: impl Into<String>,
        methods: ClearSiteDataMethodMask,
        directives: ClearSiteDataDirectives,
    ) -> Self {
        Self {
            pattern: pattern.into(),
            match_kind: ClearSiteDataPathMatch::Prefix,
            methods,
            directives,
            custom_tokens: Vec::new(),
            trigger_query_param: None,
            trigger_query_value: None,
            trigger_header_name: None,
            trigger_header_value: None,
            only_on_success: None,
            only_on_https: None,
        }
    }

    /// Creates an exact-path rule from a high-level [`ClearSiteDataPreset`].
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact request path starting with `/`.
    /// - `ClearSiteDataMethodMask` - HTTP methods eligible to trigger this rule.
    /// - `ClearSiteDataPreset` - High-level clearing preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact_preset(
        pattern: impl Into<String>,
        methods: ClearSiteDataMethodMask,
        preset: ClearSiteDataPreset,
    ) -> Self {
        Self::exact(pattern, methods, preset.into_directives())
    }

    /// Creates a segment-bounded prefix rule from a high-level [`ClearSiteDataPreset`].
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Segment-bounded prefix starting with `/`.
    /// - `ClearSiteDataMethodMask` - HTTP methods eligible to trigger this rule.
    /// - `ClearSiteDataPreset` - High-level clearing preset.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    #[must_use]
    pub fn prefix_preset(
        pattern: impl Into<String>,
        methods: ClearSiteDataMethodMask,
        preset: ClearSiteDataPreset,
    ) -> Self {
        Self::prefix(pattern, methods, preset.into_directives())
    }

    /// Appends a custom W3C extension directive token (for example `"prefetchCache"`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Unquoted custom token matching `[A-Za-z0-9_-]+`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_custom_token(mut self, token: impl Into<String>) -> Self {
        self.get_mut_custom_tokens().push(token.into());
        self
    }

    /// Restricts this rule to requests carrying query parameter `param` (optionally matching `expected_value`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Query parameter name.
    /// - `Option<String>` - Optional exact parameter value required.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_trigger_query(
        mut self,
        param: impl Into<String>,
        expected_value: Option<String>,
    ) -> Self {
        self.set_trigger_query_param(Some(param.into()));
        self.set_trigger_query_value(expected_value);
        self
    }

    /// Restricts this rule to requests carrying request header `name` (optionally matching `expected_value`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Request header name (matched ASCII case-insensitively).
    /// - `Option<String>` - Optional exact trimmed header value required.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_trigger_header(
        mut self,
        name: impl Into<String>,
        expected_value: Option<String>,
    ) -> Self {
        self.set_trigger_header_name(Some(name.into()));
        self.set_trigger_header_value(expected_value);
        self
    }

    /// Overrides the global `only_on_success` guard for this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require `2xx`/`3xx` responses, `false` to emit on any status.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_only_on_success(mut self, enabled: bool) -> Self {
        self.set_only_on_success(Some(enabled));
        self
    }

    /// Overrides the global `only_on_https` secure-context guard for this rule.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require a secure HTTPS context, `false` to allow cleartext HTTP.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated rule.
    #[must_use]
    pub fn with_only_on_https(mut self, enabled: bool) -> Self {
        self.set_only_on_https(Some(enabled));
        self
    }
}

/// Implements [`Default`] for [`ClearSiteDataConfig`] with enterprise W3C-safe defaults.
impl Default for ClearSiteDataConfig {
    /// Returns a production-safe default configuration (`only_on_success = true`, `only_on_https = true`, `trust_forwarded_proto = true`, `allow_localhost_http = false`, `skip_if_present = false`, `Replace` mode).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            path_rules: Vec::new(),
            only_on_success: true,
            only_on_https: true,
            trust_forwarded_proto: true,
            allow_localhost_http: false,
            skip_if_present: false,
            header_mode: ClearSiteDataHeaderMode::Replace,
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
        }
    }
}

/// Inherent implementation of [`ClearSiteDataConfig`].
impl ClearSiteDataConfig {
    /// Creates a new configuration starting from production-safe defaults.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration builder.
    #[must_use]
    pub fn builder() -> Self {
        Self::default()
    }

    /// Adds a [`ClearSiteDataPathRule`] to this configuration.
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataPathRule` - Path rule to register.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_rule(mut self, rule: ClearSiteDataPathRule) -> Self {
        self.get_mut_path_rules().push(rule);
        self
    }

    /// Adds a convenience logout rule (`POST <path>` -> `Logout`: `"cache", "cookies", "storage"`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact logout endpoint path (for example `"/auth/logout"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_logout_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_path_rules()
            .push(ClearSiteDataPathRule::exact_preset(
                path,
                ClearSiteDataMethodMask::post(),
                ClearSiteDataPreset::Logout,
            ));
        self
    }

    /// Adds a convenience account-deletion rule (`DELETE <path>` -> `FullReset`: `"*"`).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact account deletion path (for example `"/account"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_account_delete_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_path_rules()
            .push(ClearSiteDataPathRule::exact_preset(
                path,
                ClearSiteDataMethodMask::delete(),
                ClearSiteDataPreset::FullReset,
            ));
        self
    }

    /// Sets whether `Clear-Site-Data` is emitted only on `2xx`/`3xx` responses (`200..=399`).
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to suppress emission on `4xx`/`5xx`/`1xx` responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_on_success(mut self, enabled: bool) -> Self {
        self.set_only_on_success(enabled);
        self
    }

    /// Sets whether the W3C §3.1 HTTPS secure-context guard is enforced.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to require HTTPS/TLS/HTTP3 (or trusted proxy headers / localhost).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_only_on_https(mut self, enabled: bool) -> Self {
        self.set_only_on_https(enabled);
        self
    }

    /// Sets whether reverse-proxy scheme headers (`X-Forwarded-Proto`, `Forwarded`, `X-Url-Scheme`, `Front-End-Https`) are trusted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to trust forwarded HTTPS headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_forwarded_proto(mut self, enabled: bool) -> Self {
        self.set_trust_forwarded_proto(enabled);
        self
    }

    /// Sets whether `localhost`, `*.localhost`, `127.0.0.1`, and `[::1]` satisfy `only_on_https`.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to treat loopback origins as secure contexts.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_localhost_http(mut self, enabled: bool) -> Self {
        self.set_allow_localhost_http(enabled);
        self
    }

    /// Sets whether to skip emitting when a `Clear-Site-Data` header is already present on the response.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to preserve existing response headers untouched.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_skip_if_present(mut self, enabled: bool) -> Self {
        self.set_skip_if_present(enabled);
        self
    }

    /// Sets the header conflict mode (`Replace` or deduplicated `Append`).
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataHeaderMode` - Header merge strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_header_mode(mut self, mode: ClearSiteDataHeaderMode) -> Self {
        self.set_header_mode(mode);
        self
    }

    /// Adds an exact request path excluded from rule matching.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_exclude_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix excluded from rule matching.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }
}

/// Inherent implementation of [`CompiledClearRule`].
impl CompiledClearRule {
    /// Compiles a declarative [`ClearSiteDataPathRule`] into a frozen zero-alloc hot-path rule.
    ///
    /// # Arguments
    ///
    /// - `&ClearSiteDataPathRule` - Declarative rule.
    /// - `bool` - Global default `only_on_success`.
    /// - `bool` - Global default `only_on_https`.
    ///
    /// # Returns
    ///
    /// - `Result<(Box<str>, ClearSiteDataPathMatch, Self), ClearSiteDataError>` - Normalized pattern, match kind, and compiled rule.
    fn compile(
        rule: &ClearSiteDataPathRule,
        default_only_on_success: bool,
        default_only_on_https: bool,
    ) -> Result<(Box<str>, ClearSiteDataPathMatch, Self), ClearSiteDataError> {
        let pattern: Box<str> = normalize_path_pattern(rule.get_pattern())?;
        let methods: u16 = rule.get_methods().get_bits();
        if methods == 0 {
            return Err(ClearSiteDataError::EmptyMethodMask);
        }
        let directives: ClearSiteDataDirectives = rule.get_directives();
        let custom_tokens: &Vec<String> = rule.get_custom_tokens();
        if directives.is_empty() && custom_tokens.is_empty() {
            return Err(ClearSiteDataError::EmptyDirectives);
        }
        let (static_header, frozen_header, is_wildcard): (Option<&'static str>, Arc<str>, bool) =
            if directives.is_wildcard() {
                (
                    Some(HEADER_VALUE_WILDCARD),
                    Arc::from(HEADER_VALUE_WILDCARD),
                    true,
                )
            } else if custom_tokens.is_empty() {
                let static_hdr: &'static str = directives
                    .as_static_header()
                    .unwrap_or(HEADER_VALUE_WILDCARD);
                (Some(static_hdr), Arc::from(static_hdr), false)
            } else {
                let mut rendered: String = String::new();
                if let Some(base) = directives.as_static_header() {
                    rendered.push_str(base);
                }
                for raw_tok in custom_tokens {
                    let tok: &str = raw_tok.trim_ascii();
                    if tok == TOKEN_WILDCARD {
                        return Ok((
                            pattern,
                            rule.get_match_kind(),
                            Self::finalize_compiled(
                                rule,
                                methods,
                                Some(HEADER_VALUE_WILDCARD),
                                Arc::from(HEADER_VALUE_WILDCARD),
                                true,
                                default_only_on_success,
                                default_only_on_https,
                            )?,
                        ));
                    }
                    if !is_valid_directive_token(tok.as_bytes()) {
                        return Err(ClearSiteDataError::InvalidDirective(raw_tok.clone()));
                    }
                    if !rendered.is_empty() {
                        rendered.push_str(DIRECTIVE_JOINER);
                    }
                    rendered.push(BYTE_QUOTE as char);
                    rendered.push_str(tok);
                    rendered.push(BYTE_QUOTE as char);
                }
                (None, Arc::from(rendered), false)
            };
        let compiled: Self = Self::finalize_compiled(
            rule,
            methods,
            static_header,
            frozen_header,
            is_wildcard,
            default_only_on_success,
            default_only_on_https,
        )?;
        Ok((pattern, rule.get_match_kind(), compiled))
    }

    /// Validates optional query/header triggers and constructs [`CompiledClearRule`].
    ///
    /// # Arguments
    ///
    /// - `&ClearSiteDataPathRule` - Declarative rule.
    /// - `u16` - Non-zero HTTP method bitmask.
    /// - `Option<&'static str>` - Optional static header slice avoiding atomic refcounts on standard directives.
    /// - `Arc<str>` - Precompiled frozen header string.
    /// - `bool` - Whether the frozen header is `"*"`.
    /// - `bool` - Global default `only_on_success`.
    /// - `bool` - Global default `only_on_https`.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ClearSiteDataError>` - Validated compiled rule.
    fn finalize_compiled(
        rule: &ClearSiteDataPathRule,
        methods: u16,
        static_header: Option<&'static str>,
        frozen_header: Arc<str>,
        is_wildcard: bool,
        default_only_on_success: bool,
        default_only_on_https: bool,
    ) -> Result<Self, ClearSiteDataError> {
        let trigger_query_param: Option<Box<str>> = match rule.try_get_trigger_query_param() {
            Some(param) => {
                if param.is_empty() || !is_safe_ascii_bytes(param.as_bytes(), false) {
                    return Err(ClearSiteDataError::InvalidTrigger(param.clone()));
                }
                Some(param.as_str().into())
            }
            None => None,
        };
        let trigger_query_value: Option<Box<str>> = match rule.try_get_trigger_query_value() {
            Some(val) => {
                if !is_safe_ascii_bytes(val.as_bytes(), true) {
                    return Err(ClearSiteDataError::InvalidTrigger(val.clone()));
                }
                Some(val.as_str().into())
            }
            None => None,
        };
        let trigger_header_name: Option<Box<str>> = match rule.try_get_trigger_header_name() {
            Some(name) => {
                if !is_valid_directive_token(name.as_bytes()) {
                    return Err(ClearSiteDataError::InvalidTrigger(name.clone()));
                }
                Some(name.to_ascii_lowercase().into_boxed_str())
            }
            None => None,
        };
        let trigger_header_value: Option<Box<str>> = match rule.try_get_trigger_header_value() {
            Some(val) => {
                if !is_safe_ascii_bytes(val.as_bytes(), true) {
                    return Err(ClearSiteDataError::InvalidTrigger(val.clone()));
                }
                Some(val.trim_ascii().into())
            }
            None => None,
        };
        let decision_slot: ArcAnySendSync = Arc::new(MatchedClearDecision {
            static_header,
            frozen_header,
            is_wildcard,
            only_on_success: rule
                .get_only_on_success()
                .unwrap_or(default_only_on_success),
            only_on_https: rule.get_only_on_https().unwrap_or(default_only_on_https),
        });
        Ok(Self {
            methods,
            trigger_query_param,
            trigger_query_value,
            trigger_header_name,
            trigger_header_value,
            decision_slot,
        })
    }

    /// Tests whether `request` satisfies this rule's method bitmask and optional query/header triggers.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `u16` - Precomputed `method_to_bit(request.get_method())`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all rule predicates match.
    #[inline(always)]
    fn matches_request(&self, request: &Request, method_bit: u16) -> bool {
        let Self {
            methods,
            trigger_query_param,
            trigger_query_value,
            trigger_header_name,
            trigger_header_value,
            ..
        } = self;
        if (*methods & method_bit) == 0 {
            return false;
        }
        if let Some(param) = trigger_query_param {
            let Some(actual) = request.try_get_query_back(param.as_ref()) else {
                return false;
            };
            if let Some(expected) = trigger_query_value
                && actual.as_str() != expected.as_ref()
            {
                return false;
            }
        }
        if let Some(header_name) = trigger_header_name {
            let Some(actual) = request_header_back(request.get_headers(), header_name.as_ref())
            else {
                return false;
            };
            if let Some(expected) = trigger_header_value
                && actual.trim_ascii() != expected.as_ref()
            {
                return false;
            }
        }
        true
    }

    /// Borrows the pre-allocated shared [`MatchedClearDecision`] slot handle for carrying into the response hook.
    ///
    /// # Returns
    ///
    /// - `&ArcAnySendSync` - Pre-allocated shared decision slot handle reference.
    #[inline(always)]
    fn decision_slot_ref(&self) -> &ArcAnySendSync {
        let Self { decision_slot, .. } = self;
        decision_slot
    }
}

/// Inherent implementation of [`ClearSiteDataEngine`].
impl ClearSiteDataEngine {
    /// Validates and compiles a [`ClearSiteDataConfig`] into an immutable lock-free engine.
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ClearSiteDataError>` - Compiled engine, or a validation error.
    pub fn compile(config: ClearSiteDataConfig) -> Result<Self, ClearSiteDataError> {
        let default_success: bool = config.get_only_on_success();
        let default_https: bool = config.get_only_on_https();
        let mut exact_map: HashMap<Box<str>, Vec<CompiledClearRule>> = HashMap::new();
        let mut prefix_map: HashMap<Box<str>, Vec<CompiledClearRule>> = HashMap::new();
        let mut all_rules_methods_mask: u16 = 0;
        for rule in config.get_path_rules() {
            let (pattern, match_kind, compiled): (
                Box<str>,
                ClearSiteDataPathMatch,
                CompiledClearRule,
            ) = CompiledClearRule::compile(rule, default_success, default_https)?;
            all_rules_methods_mask |= compiled.methods;
            match match_kind {
                ClearSiteDataPathMatch::Exact => {
                    exact_map.entry(pattern).or_default().push(compiled);
                }
                ClearSiteDataPathMatch::Prefix => {
                    prefix_map.entry(pattern).or_default().push(compiled);
                }
            }
        }
        let exact_rules_map: HashMap<Box<str>, ExactRuleList> = exact_map
            .into_iter()
            .map(|(k, v): (Box<str>, Vec<CompiledClearRule>)| (k, v.into_boxed_slice()))
            .collect();
        let (exact_rule_mask, exact_rule_min_len, exact_rule_max_len, exact_rule_has_root): ExactPathFilter =
            build_exact_path_filter(exact_rules_map.keys().map(Box::as_ref));
        let (exact_small, exact_rules): ExactRulePartition =
            if exact_rules_map.len() <= EXACT_LINEAR_THRESHOLD {
                (
                    exact_rules_map
                        .into_iter()
                        .collect::<Vec<_>>()
                        .into_boxed_slice(),
                    HashMap::new(),
                )
            } else {
                (Box::new([]), exact_rules_map)
            };
        let mut prefix_vec: Vec<CompiledPrefixClearRule> = prefix_map
            .into_iter()
            .map(
                |(prefix, rules): (Box<str>, Vec<CompiledClearRule>)| CompiledPrefixClearRule {
                    prefix,
                    rules: rules.into_boxed_slice(),
                },
            )
            .collect();
        prefix_vec.sort_by(|a: &CompiledPrefixClearRule, b: &CompiledPrefixClearRule| {
            b.prefix
                .len()
                .cmp(&a.prefix.len())
                .then_with(|| a.prefix.cmp(&b.prefix))
        });
        let mut exclude_paths: Vec<Box<str>> = Vec::with_capacity(config.get_exclude_paths().len());
        for path in config.get_exclude_paths() {
            exclude_paths.push(normalize_path_pattern(path)?);
        }
        let (
            exclude_exact_mask,
            exclude_exact_min_len,
            exclude_exact_max_len,
            exclude_exact_has_root,
        ): ExactPathFilter = build_exact_path_filter(exclude_paths.iter().map(Box::as_ref));
        let mut exclude_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_exclude_prefixes().len());
        for prefix in config.get_exclude_prefixes() {
            exclude_prefixes.push(normalize_path_pattern(prefix)?);
        }
        let (prefix_rule_mask, prefix_rule_min_len, prefix_rule_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(
                prefix_vec
                    .iter()
                    .map(|bucket: &CompiledPrefixClearRule| bucket.prefix.as_ref()),
            );
        let (exclude_prefix_mask, exclude_prefix_min_len, exclude_prefix_has_root): SecondBytePrefixFilter =
            build_second_byte_prefix_filter(exclude_prefixes.iter().map(Box::as_ref));
        let has_rules: bool =
            !exact_small.is_empty() || !exact_rules.is_empty() || !prefix_vec.is_empty();
        let has_exclusions: bool = !exclude_paths.is_empty() || !exclude_prefixes.is_empty();
        let telemetry: Box<[ClearSiteDataTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| ClearSiteDataTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ClearSiteDataEngineInner {
                all_rules_methods_mask,
                exact_small,
                exact_rules,
                exact_rule_mask,
                exact_rule_min_len,
                exact_rule_max_len,
                exact_rule_has_root,
                prefix_rules: prefix_vec.into_boxed_slice(),
                prefix_rule_mask,
                prefix_rule_min_len,
                prefix_rule_has_root,
                has_rules,
                only_on_success: default_success,
                only_on_https: default_https,
                trust_forwarded_proto: config.get_trust_forwarded_proto(),
                allow_localhost_http: config.get_allow_localhost_http(),
                skip_if_present: config.get_skip_if_present(),
                header_mode: config.get_header_mode(),
                exclude_paths: exclude_paths.into_boxed_slice(),
                exclude_exact_mask,
                exclude_exact_min_len,
                exclude_exact_max_len,
                exclude_exact_has_root,
                exclude_prefixes: exclude_prefixes.into_boxed_slice(),
                exclude_prefix_mask,
                exclude_prefix_min_len,
                exclude_prefix_has_root,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Returns the telemetry stripe assigned to the current thread.
    ///
    /// # Returns
    ///
    /// - `&ClearSiteDataTelemetryStripe` - Cache-line-isolated atomic stripe.
    #[inline(always)]
    fn stripe(&self) -> &ClearSiteDataTelemetryStripe {
        let Self { inner } = self;
        &inner.telemetry[current_telemetry_stripe_index()]
    }

    /// Checks whether a normalized request path is bypassed by exact or prefix exclusion rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when rule matching should be skipped.
    #[inline(always)]
    fn is_excluded(&self, lookup: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        if !inner.exclude_paths.is_empty()
            && matches_exact_path_filter(
                &inner.exclude_exact_mask,
                inner.exclude_exact_min_len,
                inner.exclude_exact_max_len,
                inner.exclude_exact_has_root,
                lookup,
            )
        {
            for path in inner.exclude_paths.iter() {
                if path.as_ref() == lookup {
                    return true;
                }
            }
        }
        if !inner.exclude_prefixes.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.exclude_prefix_mask,
                inner.exclude_prefix_min_len,
                inner.exclude_prefix_has_root,
                lookup,
            )
        {
            for prefix in inner.exclude_prefixes.iter() {
                if matches_segment_prefix(lookup, prefix.as_ref()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the first matching compiled rule for `request` (exact path first, then longest matching segment prefix).
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledClearRule>` - Matched compiled rule, if any.
    #[inline]
    fn resolve_rule(&self, request: &Request) -> Option<&CompiledClearRule> {
        let Self { inner } = self;
        if !inner.has_rules {
            return None;
        }
        let method_bit: u16 = method_to_bit(request.get_method());
        if (inner.all_rules_methods_mask & method_bit) == 0 {
            return None;
        }
        let raw_path: &str = request.get_path();
        let raw_bytes: &[u8] = raw_path.as_bytes();
        let lookup: &str = if raw_bytes.len() > 1 && raw_bytes[raw_bytes.len() - 1] == BYTE_SLASH {
            let trimmed: &str = raw_path.trim_end_matches(BYTE_SLASH as char);
            if trimmed.is_empty() {
                ROOT_PATH
            } else {
                trimmed
            }
        } else {
            raw_path
        };
        if self.is_excluded(lookup) {
            return None;
        }
        if (!inner.exact_small.is_empty() || !inner.exact_rules.is_empty())
            && (inner.exact_small.len() == 1
                || matches_exact_path_filter(
                    &inner.exact_rule_mask,
                    inner.exact_rule_min_len,
                    inner.exact_rule_max_len,
                    inner.exact_rule_has_root,
                    lookup,
                ))
        {
            if !inner.exact_small.is_empty() {
                for (pattern, rules) in inner.exact_small.iter() {
                    if pattern.as_ref() == lookup {
                        for rule in rules.iter() {
                            if rule.matches_request(request, method_bit) {
                                return Some(rule);
                            }
                        }
                        break;
                    }
                }
            } else if let Some(rules) = inner.exact_rules.get(lookup) {
                for rule in rules.iter() {
                    if rule.matches_request(request, method_bit) {
                        return Some(rule);
                    }
                }
            }
        }
        if !inner.prefix_rules.is_empty()
            && matches_second_byte_prefix_filter(
                &inner.prefix_rule_mask,
                inner.prefix_rule_min_len,
                inner.prefix_rule_has_root,
                lookup,
            )
        {
            for bucket in inner.prefix_rules.iter() {
                if matches_segment_prefix(lookup, bucket.prefix.as_ref()) {
                    for rule in bucket.rules.iter() {
                        if rule.matches_request(request, method_bit) {
                            return Some(rule);
                        }
                    }
                }
            }
        }
        None
    }

    /// Evaluates configured path rules synchronously on the request hot path and stores any match in [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn process_request_sync(&self, ctx: &mut Context) -> Status {
        let stripe: &ClearSiteDataTelemetryStripe = self.stripe();
        let Some(matched_rule) = self.resolve_rule(ctx.get_request()) else {
            stripe.total_requests.fetch_add(1, Ordering::Relaxed);
            return Status::Continue;
        };
        stripe.matched_requests.fetch_add(1, Ordering::Relaxed);
        put_matched_decision_ref(ctx, matched_rule.decision_slot_ref());
        Status::Continue
    }

    /// Injects `Clear-Site-Data` synchronously on the response hot path when a path rule matched or dynamic trigger was invoked.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn process_response_sync(&self, ctx: &mut Context) -> Status {
        let attrs: &HashMap<String, ArcAnySendSync> = ctx.get_attributes();
        if attrs.is_empty() {
            return Status::Continue;
        }
        let (matched_ref, dynamic_ref): ClearAttrPair<'_> = find_clear_attrs_pair(attrs);
        if matched_ref.is_none() && dynamic_ref.is_none() {
            return Status::Continue;
        }
        let Self { inner } = self;
        let stripe: &ClearSiteDataTelemetryStripe = self.stripe();
        if dynamic_ref.is_some() {
            stripe.dynamic_triggered.fetch_add(1, Ordering::Relaxed);
        }
        let (effective_success, effective_https): (bool, bool) = match matched_ref {
            Some(decision) => (decision.only_on_success, decision.only_on_https),
            None => (inner.only_on_success, inner.only_on_https),
        };
        if effective_success {
            let status_code: usize = ctx.get_response().get_status_code();
            if !(SUCCESS_STATUS_MIN..=SUCCESS_STATUS_MAX).contains(&status_code) {
                stripe.skipped_status.fetch_add(1, Ordering::Relaxed);
                return Status::Continue;
            }
        }
        if effective_https
            && !is_request_secure_context(
                ctx.get_request(),
                inner.trust_forwarded_proto,
                inner.allow_localhost_http,
            )
        {
            stripe.skipped_insecure.fetch_add(1, Ordering::Relaxed);
            return Status::Continue;
        }
        let headers_empty: bool = ctx.get_response().get_headers().is_empty();
        if headers_empty
            && let Some(rule_dec) = matched_ref
            && dynamic_ref.is_none()
        {
            let is_wild: bool = rule_dec.is_wildcard;
            if let Some(static_hdr) = rule_dec.static_header {
                let resp_headers: &mut ResponseHeaders = ctx.get_mut_response().get_mut_headers();
                let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                deque.push_back(static_hdr.to_owned());
                let _: Option<VecDeque<String>> =
                    resp_headers.insert(HEADER_CLEAR_SITE_DATA.to_owned(), deque);
            } else {
                let mut stack_hdr: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
                let raw_bytes: &[u8] = rule_dec.frozen_header.as_bytes();
                let raw_len: usize = raw_bytes.len();
                if raw_len <= 128 {
                    let dst: *mut u8 = stack_hdr.as_mut_ptr().cast::<u8>();
                    // SAFETY: `raw_len <= 128` and `raw_bytes` is valid UTF-8.
                    let copied: &str = unsafe {
                        ptr::copy_nonoverlapping(raw_bytes.as_ptr(), dst, raw_len);
                        from_utf8_unchecked(slice::from_raw_parts(dst.cast_const(), raw_len))
                    };
                    let resp_headers: &mut ResponseHeaders =
                        ctx.get_mut_response().get_mut_headers();
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(copied.to_owned());
                    let _: Option<VecDeque<String>> =
                        resp_headers.insert(HEADER_CLEAR_SITE_DATA.to_owned(), deque);
                } else {
                    let frozen: Arc<str> = Arc::clone(&rule_dec.frozen_header);
                    set_clear_site_data_header_in_place(ctx.get_mut_response(), frozen.as_ref());
                }
            }
            if is_wild {
                stripe.wildcard_injected.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let need_existing: bool = !headers_empty
            && (inner.skip_if_present || inner.header_mode == ClearSiteDataHeaderMode::Append);
        let existing_ref: Option<&str> = if need_existing {
            existing_clear_site_data_header_ref(ctx.get_response().get_headers())
        } else {
            None
        };
        if inner.skip_if_present && existing_ref.is_some() {
            stripe.skipped_present.fetch_add(1, Ordering::Relaxed);
            return Status::Continue;
        }
        if let Some(rule_dec) = matched_ref
            && dynamic_ref.is_none()
            && !(inner.header_mode == ClearSiteDataHeaderMode::Append && existing_ref.is_some())
        {
            let is_wild: bool = rule_dec.is_wildcard;
            if let Some(static_hdr) = rule_dec.static_header {
                if need_existing {
                    let resp_headers: &mut ResponseHeaders =
                        ctx.get_mut_response().get_mut_headers();
                    let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                    deque.push_back(static_hdr.to_owned());
                    let _: Option<VecDeque<String>> =
                        resp_headers.insert(HEADER_CLEAR_SITE_DATA.to_owned(), deque);
                } else {
                    set_clear_site_data_header_in_place(ctx.get_mut_response(), static_hdr);
                }
            } else {
                let mut stack_hdr: [MaybeUninit<u8>; 128] = [const { MaybeUninit::uninit() }; 128];
                let raw_bytes: &[u8] = rule_dec.frozen_header.as_bytes();
                let raw_len: usize = raw_bytes.len();
                if raw_len <= 128 {
                    let dst: *mut u8 = stack_hdr.as_mut_ptr().cast::<u8>();
                    // SAFETY: `raw_len <= 128` and `raw_bytes` is valid UTF-8.
                    let copied: &str = unsafe {
                        ptr::copy_nonoverlapping(raw_bytes.as_ptr(), dst, raw_len);
                        from_utf8_unchecked(slice::from_raw_parts(dst.cast_const(), raw_len))
                    };
                    if need_existing {
                        let resp_headers: &mut ResponseHeaders =
                            ctx.get_mut_response().get_mut_headers();
                        let mut deque: VecDeque<String> = VecDeque::with_capacity(1);
                        deque.push_back(copied.to_owned());
                        let _: Option<VecDeque<String>> =
                            resp_headers.insert(HEADER_CLEAR_SITE_DATA.to_owned(), deque);
                    } else {
                        set_clear_site_data_header_in_place(ctx.get_mut_response(), copied);
                    }
                } else {
                    let frozen: Arc<str> = Arc::clone(&rule_dec.frozen_header);
                    set_clear_site_data_header_in_place(ctx.get_mut_response(), frozen.as_ref());
                }
            }
            if is_wild {
                stripe.wildcard_injected.fetch_add(1, Ordering::Relaxed);
            } else {
                stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
            }
            return Status::Continue;
        }
        let (candidate, candidate_wildcard): (String, bool) = match matched_ref {
            Some(rule_dec) => match dynamic_ref {
                Some(dyn_val) => {
                    if rule_dec.is_wildcard || dyn_val.as_str() == HEADER_VALUE_WILDCARD {
                        (HEADER_VALUE_WILDCARD.to_owned(), true)
                    } else {
                        merge_clear_site_data_headers(
                            rule_dec.frozen_header.as_ref(),
                            dyn_val.as_str(),
                        )
                    }
                }
                None => (rule_dec.frozen_header.to_string(), rule_dec.is_wildcard),
            },
            None => {
                let dyn_val: &str = dynamic_ref.map_or("", String::as_str);
                let is_wild: bool = dyn_val == HEADER_VALUE_WILDCARD;
                (dyn_val.to_owned(), is_wild)
            }
        };
        let (final_header, final_wildcard): (String, bool) = match (inner.header_mode, existing_ref)
        {
            (ClearSiteDataHeaderMode::Append, Some(existing)) => {
                merge_clear_site_data_headers(existing, candidate.as_str())
            }
            _ => (candidate, candidate_wildcard),
        };
        set_clear_site_data_header_in_place(ctx.get_mut_response(), final_header.as_str());
        if final_wildcard {
            stripe.wildcard_injected.fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.headers_injected.fetch_add(1, Ordering::Relaxed);
        }
        Status::Continue
    }

    /// Aggregates lock-free telemetry counters across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `ClearSiteDataMetricsSnapshot` - Summed telemetry counters.
    #[must_use]
    pub fn metrics_snapshot(&self) -> ClearSiteDataMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: ClearSiteDataMetricsSnapshot = ClearSiteDataMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            let matched: u64 = stripe.matched_requests.load(Ordering::Relaxed);
            let wild_inj: u64 = stripe.wildcard_injected.load(Ordering::Relaxed);
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed) + matched;
            snap.rule_matched += stripe.rule_matched.load(Ordering::Relaxed) + matched;
            snap.dynamic_triggered += stripe.dynamic_triggered.load(Ordering::Relaxed);
            snap.headers_injected += stripe.headers_injected.load(Ordering::Relaxed) + wild_inj;
            snap.skipped_status += stripe.skipped_status.load(Ordering::Relaxed);
            snap.skipped_insecure += stripe.skipped_insecure.load(Ordering::Relaxed);
            snap.skipped_present += stripe.skipped_present.load(Ordering::Relaxed);
            snap.wildcard_emitted += stripe.wildcard_emitted.load(Ordering::Relaxed) + wild_inj;
        }
        snap
    }
}

/// Inherent implementation of [`ClearSiteDataPlugin`].
impl ClearSiteDataPlugin {
    /// Compiles `config` and installs it as the process-wide global engine.
    ///
    /// # Arguments
    ///
    /// - `ClearSiteDataConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), ClearSiteDataError>` - `Ok(())` on first initialization, or an error on invalid config or double init.
    pub fn init(config: ClearSiteDataConfig) -> Result<(), ClearSiteDataError> {
        let engine: ClearSiteDataEngine = ClearSiteDataEngine::compile(config)?;
        GLOBAL_CLEAR_SITE_DATA_ENGINE
            .set(engine)
            .map_err(|_: ClearSiteDataEngine| ClearSiteDataError::AlreadyInitialized)
    }

    /// Returns a reference to the globally initialized [`ClearSiteDataEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ClearSiteDataEngine>` - Active global engine, or `None`.
    #[must_use]
    pub fn engine() -> Option<&'static ClearSiteDataEngine> {
        GLOBAL_CLEAR_SITE_DATA_ENGINE.get()
    }

    /// Returns aggregated telemetry counters from the global engine, or zeros when uninitialized.
    ///
    /// # Returns
    ///
    /// - `ClearSiteDataMetricsSnapshot` - Telemetry snapshot.
    #[must_use]
    pub fn metrics_snapshot() -> ClearSiteDataMetricsSnapshot {
        match Self::engine() {
            Some(engine) => engine.metrics_snapshot(),
            None => ClearSiteDataMetricsSnapshot::default(),
        }
    }

    /// Imperatively triggers `Clear-Site-Data` emission on the current request [`Context`] using typed [`ClearSiteDataDirectives`].
    ///
    /// Multiple triggers on the same request merge cleanly without duplicates and collapse to `"*"` when wildcard is present.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `ClearSiteDataDirectives` - Non-empty directive bitflags to emit.
    ///
    /// # Returns
    ///
    /// - `Result<(), ClearSiteDataError>` - `Ok(())` when scheduled, or [`ClearSiteDataError::EmptyDirectives`].
    pub fn trigger_clear(
        ctx: &mut Context,
        directives: ClearSiteDataDirectives,
    ) -> Result<(), ClearSiteDataError> {
        let header: &str = directives
            .as_static_header()
            .ok_or(ClearSiteDataError::EmptyDirectives)?;
        Self::merge_dynamic_header(ctx, header);
        Ok(())
    }

    /// Imperatively triggers `Clear-Site-Data` emission using a high-level [`ClearSiteDataPreset`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `ClearSiteDataPreset` - Clearing preset (`Logout`, `FullReset`, `CacheOnly`, `SessionOnly`, `Custom`).
    ///
    /// # Returns
    ///
    /// - `Result<(), ClearSiteDataError>` - `Ok(())` when scheduled, or [`ClearSiteDataError::EmptyDirectives`].
    pub fn trigger_preset(
        ctx: &mut Context,
        preset: ClearSiteDataPreset,
    ) -> Result<(), ClearSiteDataError> {
        Self::trigger_clear(ctx, preset.into_directives())
    }

    /// Imperatively triggers `Clear-Site-Data` emission using a SIMD-validated raw W3C header string (such as `"cache", "prefetchCache"`).
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&str` - Candidate raw W3C `Clear-Site-Data` header value.
    ///
    /// # Returns
    ///
    /// - `Result<(), ClearSiteDataError>` - `Ok(())` when valid and scheduled, or [`ClearSiteDataError::InvalidHeaderValue`].
    pub fn trigger_raw(ctx: &mut Context, raw_header: &str) -> Result<(), ClearSiteDataError> {
        let (normalized, _): (String, bool) = validate_and_normalize_raw_header(raw_header)?;
        Self::merge_dynamic_header(ctx, normalized.as_str());
        Ok(())
    }

    /// Convenience helper scheduling a full wildcard `Clear-Site-Data: "*"` wipe on the current request [`Context`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    #[inline]
    pub fn clear_all(ctx: &mut Context) {
        let _: &mut Context = ctx.set_attribute(
            ATTR_DYNAMIC_CLEAR_SITE_DATA,
            HEADER_VALUE_WILDCARD.to_owned(),
        );
    }

    /// Reads the currently scheduled dynamic `Clear-Site-Data` header value on `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Scheduled dynamic header value, if present.
    #[must_use]
    pub fn pending_dynamic_header(ctx: &Context) -> Option<String> {
        ctx.try_get_attribute(ATTR_DYNAMIC_CLEAR_SITE_DATA)
    }

    /// Reads the path-rule-matched `Clear-Site-Data` header value stored by [`ClearSiteDataRequestHook`], if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Matched rule's precompiled header value, if present.
    #[must_use]
    pub fn matched_rule_header(ctx: &Context) -> Option<String> {
        ctx.try_get_attribute::<MatchedClearDecision, _>(ATTR_MATCHED_CLEAR_SITE_DATA)
            .map(|decision: MatchedClearDecision| decision.frozen_header.to_string())
    }

    /// Merges `incoming` into [`ATTR_DYNAMIC_CLEAR_SITE_DATA`] on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&str` - Validated canonical directive header string.
    fn merge_dynamic_header(ctx: &mut Context, incoming: &str) {
        let next_value: String = if let Some(existing) =
            ctx.try_get_attribute::<String, _>(ATTR_DYNAMIC_CLEAR_SITE_DATA)
        {
            let (merged, _): (String, bool) =
                merge_clear_site_data_headers(existing.as_str(), incoming);
            merged
        } else {
            incoming.to_owned()
        };
        let _: &mut Context = ctx.set_attribute(ATTR_DYNAMIC_CLEAR_SITE_DATA, next_value);
    }
}

/// Implements [`ServerHook`] for [`ClearSiteDataRequestHook`] (`#[request_middleware(-63)]`).
impl ServerHook for ClearSiteDataRequestHook {
    /// Executes the zero-future synchronous request fast path when initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_CLEAR_SITE_DATA_ENGINE.get() {
            Some(engine) => Some(engine.process_request_sync(ctx)),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`ClearSiteDataResponseHook`] (`#[response_middleware(-42)]`).
impl ServerHook for ClearSiteDataResponseHook {
    /// Executes the zero-future synchronous response fast path when initialized.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        match GLOBAL_CLEAR_SITE_DATA_ENGINE.get() {
            Some(engine) => Some(engine.process_response_sync(ctx)),
            None => Some(Status::Continue),
        }
    }

    /// Constructs a stateless response hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Asynchronous fallback delegating to [`Self::try_handle_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline(always)]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
