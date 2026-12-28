use super::*;

/// Implements [`Display`] for [`OAuth2Error`].
impl Display for OAuth2Error {
    /// Formats a human-readable description of this OAuth 2.0 configuration or lifecycle error.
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
            Self::InvalidRealm => formatter.write_str(ERR_INVALID_REALM),
            Self::InvalidPath(path) => write!(formatter, "{ERR_INVALID_PATH}{path}"),
            Self::InvalidScope(scope) => write!(formatter, "{ERR_INVALID_SCOPE}{scope}"),
            Self::TooManyScopes => formatter.write_str(ERR_TOO_MANY_SCOPES),
            Self::InvalidCacheCapacity => formatter.write_str(ERR_INVALID_CACHE_CAPACITY),
            Self::AlreadyInitialized => formatter.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`OAuth2Error`].
impl Error for OAuth2Error {}

/// Helper methods for [`OAuth2RejectReason`].
impl OAuth2RejectReason {
    /// Returns the stable machine-readable label for this rejection reason.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Snake-case rejection label.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::MissingToken => REASON_MISSING_TOKEN,
            Self::InvalidTokenFormat => REASON_INVALID_TOKEN_FORMAT,
            Self::InvalidToken => REASON_INVALID_TOKEN,
            Self::ExpiredToken => REASON_EXPIRED_TOKEN,
            Self::InactiveToken => REASON_INACTIVE_TOKEN,
            Self::InvalidIssuer => REASON_INVALID_ISSUER,
            Self::InvalidAudience => REASON_INVALID_AUDIENCE,
            Self::InsufficientScope => REASON_INSUFFICIENT_SCOPE,
            Self::IntrospectorError => REASON_INTROSPECTOR_ERROR,
        }
    }
}

/// Helper methods for [`PkceMethod`].
impl PkceMethod {
    /// Returns the RFC 7636 wire string (`"S256"` or `"plain"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - RFC 7636 `code_challenge_method` identifier.
    #[inline(always)]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::S256 => PKCE_METHOD_S256_STR,
            Self::Plain => PKCE_METHOD_PLAIN_STR,
        }
    }
}

/// RFC 7636 PKCE verifier validation and challenge derivation helpers.
impl PkceVerifier {
    /// Checks whether `verifier` conforms to RFC 7636 Section 4.1 (`43..=128` unreserved ASCII chars).
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate PKCE `code_verifier`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `verifier` is syntactically valid.
    #[inline]
    pub fn is_valid_verifier(verifier: &str) -> bool {
        let bytes: &[u8] = verifier.as_bytes();
        let len: usize = bytes.len();
        (PKCE_VERIFIER_MIN_LEN..=PKCE_VERIFIER_MAX_LEN).contains(&len)
            && bytes
                .iter()
                .all(|byte: &u8| PKCE_UNRESERVED_TABLE[usize::from(*byte)])
    }

    /// Computes the RFC 7636 `S256` challenge (`BASE64URL(SHA256(code_verifier))`).
    ///
    /// # Arguments
    ///
    /// - `&str` - PKCE `code_verifier`.
    ///
    /// # Returns
    ///
    /// - `String` - 43-character unpadded Base64URL SHA-256 digest.
    pub fn derive_s256_challenge(verifier: &str) -> String {
        let hash: Digest = digest(&SHA256, verifier.as_bytes());
        base64url_encode_sha256(hash.as_ref())
    }

    /// Verifies a PKCE `code_verifier` against a stored `code_challenge` using constant-time comparison.
    ///
    /// # Arguments
    ///
    /// - `&str` - Client-supplied `code_verifier`.
    /// - `&str` - Stored `code_challenge` from the authorization request.
    /// - `PkceMethod` - Challenge transformation method (`S256` or `Plain`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `verifier` is valid and matches `challenge`.
    pub fn verify(verifier: &str, challenge: &str, method: PkceMethod) -> bool {
        if !Self::is_valid_verifier(verifier) {
            return false;
        }
        match method {
            PkceMethod::S256 => {
                if challenge.len() != PKCE_S256_CHALLENGE_LEN {
                    return false;
                }
                let hash: Digest = digest(&SHA256, verifier.as_bytes());
                let derived: [u8; PKCE_S256_CHALLENGE_LEN] =
                    base64url_encode_sha256_stack(hash.as_ref());
                constant_time_eq(&derived, challenge.as_bytes())
            }
            PkceMethod::Plain => constant_time_eq(verifier.as_bytes(), challenge.as_bytes()),
        }
    }
}

/// Fluent builder helpers for [`OAuth2IntrospectionRecord`].
impl OAuth2IntrospectionRecord {
    /// Creates an active [`OAuth2IntrospectionRecord`] for `subject`.
    ///
    /// # Arguments
    ///
    /// - `S` - Authenticated subject identifier (`sub`).
    ///
    /// # Returns
    ///
    /// - `Self` - Active introspection record with default `"Bearer"` token type.
    pub fn active<S>(subject: S) -> Self
    where
        S: Into<String>,
    {
        Self {
            active: true,
            subject: subject.into(),
            client_id: None,
            issuer: None,
            audiences: Vec::new(),
            tenant: None,
            scopes: Vec::new(),
            exp: None,
            token_type: DEFAULT_TOKEN_TYPE.to_owned(),
        }
    }

    /// Creates an explicitly inactive (`active = false`) introspection record.
    ///
    /// # Returns
    ///
    /// - `Self` - Inactive introspection record.
    pub fn inactive() -> Self {
        Self::default()
    }

    /// Attaches an OAuth 2.0 `client_id` claim.
    ///
    /// # Arguments
    ///
    /// - `C` - Client identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_client_id<C>(mut self, client_id: C) -> Self
    where
        C: Into<String>,
    {
        self.set_client_id(Some(client_id.into()));
        self
    }

    /// Attaches an OIDC `iss` issuer claim.
    ///
    /// # Arguments
    ///
    /// - `I` - Issuer URI or identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_issuer<I>(mut self, issuer: I) -> Self
    where
        I: Into<String>,
    {
        self.set_issuer(Some(issuer.into()));
        self
    }

    /// Appends an audience entry to the `aud` claim list.
    ///
    /// # Arguments
    ///
    /// - `A` - Audience identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_audience<A>(mut self, audience: A) -> Self
    where
        A: Into<String>,
    {
        self.get_mut_audiences().push(audience.into());
        self
    }

    /// Attaches an optional tenant claim.
    ///
    /// # Arguments
    ///
    /// - `T` - Tenant identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_tenant<T>(mut self, tenant: T) -> Self
    where
        T: Into<String>,
    {
        self.set_tenant(Some(tenant.into()));
        self
    }

    /// Appends a single granted scope token.
    ///
    /// # Arguments
    ///
    /// - `S` - Granted scope token.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_scope<S>(mut self, scope: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_scopes().push(scope.into());
        self
    }

    /// Parses and appends a space-delimited RFC 6749 `scope` string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Space-delimited scope string (for example `"read:users write:users"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_scope_str(mut self, scopes: &str) -> Self {
        for token in scopes.split_ascii_whitespace() {
            self.get_mut_scopes().push(token.to_owned());
        }
        self
    }

    /// Sets the expiration Unix epoch timestamp in seconds (`exp`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Expiration Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated record.
    pub fn with_exp(mut self, exp: u64) -> Self {
        self.set_exp(Some(exp));
        self
    }
}

/// Implements [`Default`] for [`OAuth2ScopeRule`].
impl Default for OAuth2ScopeRule {
    /// Creates an unrestricted scope rule matching all routes and HTTP methods with `All` scope policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Default scope rule.
    fn default() -> Self {
        Self {
            exact_paths: Vec::new(),
            path_prefixes: Vec::new(),
            exclude_prefixes: Vec::new(),
            methods_mask: METHOD_MASK_ALL,
            required_scopes: Vec::new(),
            policy: ScopeMatchPolicy::All,
        }
    }
}

/// Fluent builder methods for [`OAuth2ScopeRule`].
impl OAuth2ScopeRule {
    /// Creates a new scope rule requiring all listed scopes.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of scope names.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed scope rule with [`ScopeMatchPolicy::All`].
    pub fn require_all<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let required_scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
        Self {
            required_scopes,
            policy: ScopeMatchPolicy::All,
            ..Self::default()
        }
    }

    /// Creates a new scope rule requiring at least one of the listed scopes.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of scope names.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed scope rule with [`ScopeMatchPolicy::Any`].
    pub fn require_any<I, S>(scopes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let required_scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
        Self {
            required_scopes,
            policy: ScopeMatchPolicy::Any,
            ..Self::default()
        }
    }

    /// Adds an exact request path to this scope rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope rule.
    pub fn with_exact_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exact_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix to this scope rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope rule.
    pub fn with_path_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_path_prefixes().push(prefix.into());
        self
    }

    /// Adds a segment-bounded excluded path prefix to this scope rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Excluded path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope rule.
    pub fn with_exclude_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }

    /// Restricts this scope rule to requests matching `mask`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Bitwise OR of `METHOD_MASK_*` constants.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated scope rule.
    pub fn with_methods_mask(mut self, mask: u16) -> Self {
        self.set_methods_mask(mask);
        self
    }
}

/// Implements [`Default`] for [`OAuth2Config`].
impl Default for OAuth2Config {
    /// Creates a secure default OAuth 2.0 configuration (`Enforce` mode, header-only tokens, 60s positive / 10s negative cache).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: OAuth2Mode::Enforce,
            realm: DEFAULT_OAUTH2_REALM.to_owned(),
            allow_query_token: false,
            allow_form_token: false,
            required_issuer: None,
            required_audience: None,
            forward_headers: false,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            negative_cache_ttl_secs: DEFAULT_NEGATIVE_CACHE_TTL_SECS,
            max_cache_entries: DEFAULT_MAX_CACHE_ENTRIES,
            clock_skew_secs: DEFAULT_CLOCK_SKEW_SECS,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            scope_rules: Vec::new(),
        }
    }
}

/// Fluent builder methods for [`OAuth2Config`].
impl OAuth2Config {
    /// Sets the operating mode ([`OAuth2Mode::Enforce`] or [`OAuth2Mode::Monitor`]).
    ///
    /// # Arguments
    ///
    /// - `OAuth2Mode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: OAuth2Mode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the `WWW-Authenticate` protection realm.
    ///
    /// # Arguments
    ///
    /// - `R` - Safe ASCII realm identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_realm<R>(mut self, realm: R) -> Self
    where
        R: Into<String>,
    {
        self.set_realm(realm.into());
        self
    }

    /// Enables or disables `access_token` query parameter extraction.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether query parameter tokens are accepted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_query_token(mut self, allow: bool) -> Self {
        self.set_allow_query_token(allow);
        self
    }

    /// Enables or disables `access_token` form body extraction.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `application/x-www-form-urlencoded` body tokens are accepted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_form_token(mut self, allow: bool) -> Self {
        self.set_allow_form_token(allow);
        self
    }

    /// Sets the required OIDC `iss` issuer claim.
    ///
    /// # Arguments
    ///
    /// - `I` - Expected issuer string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_issuer<I>(mut self, issuer: I) -> Self
    where
        I: Into<String>,
    {
        self.set_required_issuer(Some(issuer.into()));
        self
    }

    /// Sets the required OAuth 2.0 `aud` audience claim.
    ///
    /// # Arguments
    ///
    /// - `A` - Expected audience identifier.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_required_audience<A>(mut self, audience: A) -> Self
    where
        A: Into<String>,
    {
        self.set_required_audience(Some(audience.into()));
        self
    }

    /// Enables or disables forwarding `X-OAuth2-Subject`, `X-OAuth2-Scopes`, `X-OAuth2-Client-Id`, and `X-OAuth2-Tenant` request headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether identity headers are stamped onto validated requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_forward_headers(mut self, forward: bool) -> Self {
        self.set_forward_headers(forward);
        self
    }

    /// Sets the positive token introspection cache TTL in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Positive cache TTL in seconds (`0` disables positive caching).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cache_ttl_secs(mut self, secs: u64) -> Self {
        self.set_cache_ttl_secs(secs);
        self
    }

    /// Sets the negative token introspection cache TTL in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Negative cache TTL in seconds (`0` disables negative caching).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_negative_cache_ttl_secs(mut self, secs: u64) -> Self {
        self.set_negative_cache_ttl_secs(secs);
        self
    }

    /// Sets the maximum total entries retained across all 32 cache shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entry capacity (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_cache_entries(mut self, max_entries: usize) -> Self {
        self.set_max_cache_entries(max_entries);
        self
    }

    /// Sets the clock-skew leeway in seconds applied to `exp` validation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Clock-skew leeway in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_clock_skew_secs(mut self, secs: u64) -> Self {
        self.set_clock_skew_secs(secs);
        self
    }

    /// Adds an exact public path bypassed without OAuth 2.0 authentication.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact route path starting with `/`.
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

    /// Adds a segment-bounded public path prefix bypassed without OAuth 2.0 authentication.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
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

    /// Appends a route/method scope authorization rule.
    ///
    /// # Arguments
    ///
    /// - `OAuth2ScopeRule` - Scope rule to enforce on matching routes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_scope_rule(mut self, rule: OAuth2ScopeRule) -> Self {
        self.get_mut_scope_rules().push(rule);
        self
    }
}

/// Builder methods for [`StaticTokenIntrospector`].
impl StaticTokenIntrospector {
    /// Creates an empty [`StaticTokenIntrospector`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty token map introspector.
    pub fn new() -> Self {
        Self {
            tokens: HashMapXxHash3_64Factory::hash_map_xx_hash3_64(),
        }
    }

    /// Registers a token and its [`OAuth2IntrospectionRecord`].
    ///
    /// # Arguments
    ///
    /// - `T` - Bearer token string.
    /// - `OAuth2IntrospectionRecord` - Associated introspection record.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated introspector.
    pub fn with_token<T>(mut self, token: T, record: OAuth2IntrospectionRecord) -> Self
    where
        T: Into<String>,
    {
        let Self { tokens } = &mut self;
        let _: Option<OAuth2IntrospectionRecord> = tokens.insert(token.into(), record);
        self
    }
}

/// Implements [`TokenIntrospector`] for [`StaticTokenIntrospector`] with zero-future sync resolution.
impl TokenIntrospector for StaticTokenIntrospector {
    /// Resolves `token` asynchronously from the in-memory map.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Static token introspector instance.
    /// - `&'a str` - Validated Bearer access token.
    ///
    /// # Returns
    ///
    /// - `IntrospectFuture<'a>` - Immediately ready future yielding the matching record.
    fn introspect<'a>(&'a self, token: &'a str) -> IntrospectFuture<'a> {
        let Self { tokens } = self;
        let record: Option<OAuth2IntrospectionRecord> = tokens.get(token).cloned();
        Box::pin(async move { Ok(record) })
    }

    /// Resolves `token` synchronously without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated Bearer access token.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Option<OAuth2IntrospectionRecord>, String>>` - Immediate map lookup result.
    #[inline(always)]
    fn introspect_sync(
        &self,
        token: &str,
    ) -> Option<Result<Option<OAuth2IntrospectionRecord>, String>> {
        let Self { tokens } = self;
        Some(Ok(tokens.get(token).cloned()))
    }
}

/// Helper methods for [`OAuth2Principal`].
impl OAuth2Principal {
    /// Checks whether this principal holds the exact `scope` string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Scope name to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `scope` is granted.
    #[inline]
    pub fn has_scope(&self, scope: &str) -> bool {
        self.get_scopes().iter().any(|s: &String| s == scope)
    }

    /// Evaluates whether this principal's pre-computed 128-bit `scope_mask` satisfies `required` under `policy`.
    ///
    /// # Arguments
    ///
    /// - `ScopeMask` - Required scope bitmask.
    /// - `ScopeMatchPolicy` - `All` or `Any` policy.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when satisfied.
    #[inline(always)]
    pub fn satisfies_mask(&self, required: ScopeMask, policy: ScopeMatchPolicy) -> bool {
        if required == 0 {
            return true;
        }
        let granted: ScopeMask = self.get_scope_mask();
        match policy {
            ScopeMatchPolicy::All => (granted & required) == required,
            ScopeMatchPolicy::Any => (granted & required) != 0,
        }
    }
}

/// Internal matching helpers for [`CompiledScopeRule`].
impl CompiledScopeRule {
    /// Reports whether this compiled scope rule applies to `(path, method_mask)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `u16` - Single-bit HTTP method mask.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when this rule governs the request.
    #[inline]
    pub(crate) fn matches(&self, path: &str, method_mask: u16) -> bool {
        let Self {
            exact_small,
            exact_set,
            path_prefixes,
            prefix_byte1_mask,
            prefix_has_root,
            prefix_min_len,
            exclude_prefixes,
            is_unrestricted_path,
            methods_mask,
            ..
        } = self;
        if (*methods_mask & method_mask) == 0 {
            return false;
        }
        if *is_unrestricted_path {
            return true;
        }
        if !exclude_prefixes.is_empty()
            && exclude_prefixes
                .iter()
                .map(Box::as_ref)
                .any(|prefix: &str| segment_prefix_matches(path, prefix))
        {
            return false;
        }
        let has_exact: bool = !exact_small.is_empty() || exact_set.is_some();
        let has_prefix: bool = !path_prefixes.is_empty();
        if !has_exact && !has_prefix {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if let Some(set) = exact_set {
            if set.contains(path) {
                return true;
            }
        } else if exact_small
            .iter()
            .map(Box::as_ref)
            .any(|p: &str| p.len() == plen && p.as_bytes() == pb)
        {
            return true;
        }
        if !has_prefix || plen < *prefix_min_len {
            return false;
        }
        if *prefix_has_root && pb[0] == b'/' {
            return true;
        }
        if plen >= 2 && !mask256_has(prefix_byte1_mask, pb[1]) {
            return false;
        }
        path_prefixes
            .iter()
            .map(Box::as_ref)
            .any(|prefix: &str| segment_prefix_matches(path, prefix))
    }
}

/// Internal sharded cache operations on [`CacheShard`].
impl CacheShard {
    /// Creates an empty [`CacheShard`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty cache shard.
    pub(crate) fn new() -> Self {
        Self {
            entries: RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
        }
    }

    /// Looks up a non-expired cached entry under a shared read lock without deep-cloning the principal.
    ///
    /// # Arguments
    ///
    /// - `&str` - Bearer access token key.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<OAuth2Principal>, OAuth2RejectReason>>` - Cloned shared cached result if present and unexpired.
    #[inline]
    pub(crate) fn get_valid(
        &self,
        token: &str,
        now: u64,
    ) -> Option<Result<Arc<OAuth2Principal>, OAuth2RejectReason>> {
        let Self { entries } = self;
        let guard: RwLockReadGuard<'_, HashMapXxHash3_64<String, CacheEntry>> =
            entries.read().unwrap_or_else(PoisonError::into_inner);
        let entry: &CacheEntry = guard.get(token)?;
        if now >= entry.expires_at_unix {
            return None;
        }
        Some(entry.state.clone())
    }

    /// Inserts or replaces a cache entry with bounded clock eviction.
    ///
    /// # Arguments
    ///
    /// - `String` - Bearer access token key.
    /// - `CacheEntry` - Entry to store.
    /// - `usize` - Maximum entries allowed in this shard.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `u64` - Number of entries evicted during insertion.
    pub(crate) fn insert_bounded(
        &self,
        token: String,
        entry: CacheEntry,
        max_entries: usize,
        now: u64,
    ) -> u64 {
        let Self { entries } = self;
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, CacheEntry>> =
            entries.write().unwrap_or_else(PoisonError::into_inner);
        let mut evicted: u64 = 0;
        if !guard.contains_key(&token) && guard.len() >= max_entries {
            let before: usize = guard.len();
            guard.retain(|_: &String, item: &mut CacheEntry| now < item.expires_at_unix);
            evicted = (before - guard.len()) as u64;
            if guard.len() >= max_entries {
                let mut victim: Option<String> = None;
                let mut fallback: Option<String> = None;
                for (k, v) in guard.iter_mut() {
                    if fallback.is_none() {
                        fallback = Some(k.clone());
                    }
                    if !v.referenced {
                        victim = Some(k.clone());
                        break;
                    }
                    v.referenced = false;
                }
                let evict_key: String = victim.or(fallback).unwrap_or_default();
                let _: Option<CacheEntry> = guard.remove(&evict_key);
                evicted += 1;
            }
        }
        let _: Option<CacheEntry> = guard.insert(token, entry);
        evicted
    }

    /// Removes a specific token entry from this shard.
    ///
    /// # Arguments
    ///
    /// - `&str` - Token to revoke.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an entry was removed.
    pub(crate) fn remove(&self, token: &str) -> bool {
        let Self { entries } = self;
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, CacheEntry>> =
            entries.write().unwrap_or_else(PoisonError::into_inner);
        guard.remove(token).is_some()
    }

    /// Clears every entry in this shard and returns the number of entries cleared.
    ///
    /// # Returns
    ///
    /// - `u64` - Number of cleared entries.
    pub(crate) fn clear(&self) -> u64 {
        let Self { entries } = self;
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, CacheEntry>> =
            entries.write().unwrap_or_else(PoisonError::into_inner);
        let cleared: u64 = guard.len() as u64;
        guard.clear();
        cleared
    }
}

/// Core compiled OAuth 2.0 & OIDC Resource Server engine implementation.
impl OAuth2Engine {
    /// Validates and compiles an [`OAuth2Config`] paired with a [`TokenIntrospector`] into an immutable [`OAuth2Engine`].
    ///
    /// # Arguments
    ///
    /// - `OAuth2Config` - Declarative OAuth 2.0 security policy.
    /// - `I` - Token introspector implementation.
    ///
    /// # Returns
    ///
    /// - `Result<Self, OAuth2Error>` - Compiled thread-safe engine or validation error.
    pub fn new<I>(config: OAuth2Config, introspector: I) -> Result<Self, OAuth2Error>
    where
        I: TokenIntrospector,
    {
        Self::with_shared_introspector(config, Arc::new(introspector))
    }

    /// Validates and compiles an [`OAuth2Config`] with an already-shared [`Arc<dyn TokenIntrospector>`].
    ///
    /// # Arguments
    ///
    /// - `OAuth2Config` - Declarative OAuth 2.0 security policy.
    /// - `Arc<dyn TokenIntrospector>` - Shared token introspector handle.
    ///
    /// # Returns
    ///
    /// - `Result<Self, OAuth2Error>` - Compiled thread-safe engine or validation error.
    pub fn with_shared_introspector(
        config: OAuth2Config,
        introspector: Arc<dyn TokenIntrospector>,
    ) -> Result<Self, OAuth2Error> {
        let realm: String = config.get_realm().clone();
        if !is_valid_realm(&realm) {
            return Err(OAuth2Error::InvalidRealm);
        }
        let max_cache_entries: usize = config.get_max_cache_entries();
        if max_cache_entries == 0 {
            return Err(OAuth2Error::InvalidCacheCapacity);
        }
        let mut exempt_exact: Vec<String> = Vec::with_capacity(config.get_exempt_paths().len());
        for raw in config.get_exempt_paths() {
            exempt_exact.push(validate_exact_path(raw)?);
        }
        let mut exempt_exact_mask: [u64; 4] = [0u64; 4];
        let mut exempt_exact_len_mask: u64 = 0;
        let mut exempt_exact_has_root: bool = false;
        let mut exempt_exact_min_len: usize = usize::MAX;
        let mut exempt_exact_max_len: usize = 0;
        for path in exempt_exact.iter() {
            let pb: &[u8] = path.as_bytes();
            let plen: usize = pb.len();
            if plen < exempt_exact_min_len {
                exempt_exact_min_len = plen;
            }
            if plen > exempt_exact_max_len {
                exempt_exact_max_len = plen;
            }
            if plen < 64 {
                exempt_exact_len_mask |= 1u64 << plen;
            }
            if plen <= 1 {
                exempt_exact_has_root = true;
            } else {
                mask256_set(&mut exempt_exact_mask, pb[1]);
            }
        }
        let has_exempt_exact: bool = !exempt_exact.is_empty();
        let (exempt_small, exempt_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
            if exempt_exact.len() > EXACT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in exempt_exact {
                    let _: bool = set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (
                    exempt_exact
                        .into_iter()
                        .map(String::into_boxed_str)
                        .collect::<Vec<Box<str>>>()
                        .into_boxed_slice(),
                    None,
                )
            };
        let mut exempt_prefixes: Vec<Box<str>> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        let mut exempt_prefix_mask: [u64; 4] = [0u64; 4];
        let mut exempt_prefix_has_root: bool = false;
        let mut exempt_prefix_min_len: usize = usize::MAX;
        for raw in config.get_exempt_prefixes() {
            let norm: String = normalize_prefix(raw)?;
            let pb: &[u8] = norm.as_bytes();
            let plen: usize = pb.len();
            if plen < exempt_prefix_min_len {
                exempt_prefix_min_len = plen;
            }
            if plen <= 1 {
                exempt_prefix_has_root = true;
            } else {
                mask256_set(&mut exempt_prefix_mask, pb[1]);
            }
            exempt_prefixes.push(norm.into_boxed_str());
        }
        let has_exemptions: bool = has_exempt_exact || !exempt_prefixes.is_empty();
        let mut scope_bits: HashMapXxHash3_64<String, u8> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut scope_rules: Vec<CompiledScopeRule> =
            Vec::with_capacity(config.get_scope_rules().len());
        for rule in config.get_scope_rules() {
            let mut exact: Vec<String> = Vec::with_capacity(rule.get_exact_paths().len());
            for raw in rule.get_exact_paths() {
                exact.push(validate_exact_path(raw)?);
            }
            let has_exact_rule: bool = !exact.is_empty();
            let (exact_small, exact_set): (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>) =
                if exact.len() > EXACT_SET_THRESHOLD {
                    let mut set: HashSetXxHash3_64<String> =
                        HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                    for path in exact {
                        let _: bool = set.insert(path);
                    }
                    (Box::new([]), Some(set))
                } else {
                    (
                        exact
                            .into_iter()
                            .map(String::into_boxed_str)
                            .collect::<Vec<Box<str>>>()
                            .into_boxed_slice(),
                        None,
                    )
                };
            let mut prefixes: Vec<Box<str>> = Vec::with_capacity(rule.get_path_prefixes().len());
            let mut prefix_byte1_mask: [u64; 4] = [0u64; 4];
            let mut prefix_has_root: bool = false;
            let mut prefix_min_len: usize = usize::MAX;
            for raw in rule.get_path_prefixes() {
                let norm: String = normalize_prefix(raw)?;
                let pb: &[u8] = norm.as_bytes();
                let plen: usize = pb.len();
                if plen < prefix_min_len {
                    prefix_min_len = plen;
                }
                if plen <= 1 {
                    prefix_has_root = true;
                } else {
                    mask256_set(&mut prefix_byte1_mask, pb[1]);
                }
                prefixes.push(norm.into_boxed_str());
            }
            let mut excludes: Vec<Box<str>> = Vec::with_capacity(rule.get_exclude_prefixes().len());
            for raw in rule.get_exclude_prefixes() {
                excludes.push(normalize_prefix(raw)?.into_boxed_str());
            }
            let is_unrestricted_path: bool =
                !has_exact_rule && prefixes.is_empty() && excludes.is_empty();
            let mut required_mask: ScopeMask = 0;
            let mut required_scope_header: String = String::new();
            for scope in rule.get_required_scopes() {
                if !is_valid_scope_token(scope) {
                    return Err(OAuth2Error::InvalidScope(scope.clone()));
                }
                let bit: u8 = if let Some(&existing) = scope_bits.get(scope) {
                    existing
                } else {
                    let next_bit: usize = scope_bits.len();
                    if next_bit >= MAX_BITMASK_SCOPES {
                        return Err(OAuth2Error::TooManyScopes);
                    }
                    let assigned: u8 = next_bit as u8;
                    let _: Option<u8> = scope_bits.insert(scope.clone(), assigned);
                    assigned
                };
                required_mask |= 1u128 << bit;
                if !required_scope_header.is_empty() {
                    required_scope_header.push(' ');
                }
                required_scope_header.push_str(scope);
            }
            let www_auth_403: String = build_www_authenticate_header(
                &realm,
                OAUTH2_ERR_INSUFFICIENT_SCOPE,
                Some(&required_scope_header),
            );
            let prebuilt_403_wire: Box<[u8]> = build_frozen_error_wire(
                HttpStatus::Forbidden,
                &www_auth_403,
                BODY_INSUFFICIENT_SCOPE,
            );
            scope_rules.push(CompiledScopeRule {
                exact_small,
                exact_set,
                path_prefixes: prefixes.into_boxed_slice(),
                prefix_byte1_mask,
                prefix_has_root,
                prefix_min_len,
                exclude_prefixes: excludes.into_boxed_slice(),
                is_unrestricted_path,
                methods_mask: rule.get_methods_mask(),
                required_mask,
                policy: rule.get_policy(),
                required_scope_header,
                prebuilt_403_wire,
            });
        }
        let www_auth_invalid_token: String =
            build_www_authenticate_header(&realm, OAUTH2_ERR_INVALID_TOKEN, None);
        let www_auth_invalid_request: String =
            build_www_authenticate_header(&realm, OAUTH2_ERR_INVALID_REQUEST, None);
        let prebuilt_401_invalid_token_wire: Box<[u8]> = build_frozen_error_wire(
            HttpStatus::Unauthorized,
            &www_auth_invalid_token,
            BODY_INVALID_TOKEN,
        );
        let prebuilt_401_invalid_request_wire: Box<[u8]> = build_frozen_error_wire(
            HttpStatus::Unauthorized,
            &www_auth_invalid_request,
            BODY_INVALID_REQUEST,
        );
        let mut scope_rules_method_union: u16 = 0;
        for rule in scope_rules.iter() {
            scope_rules_method_union |= rule.methods_mask;
        }
        let max_entries_per_shard: usize = max_cache_entries.div_ceil(SHARD_COUNT).max(1);
        let shards: Box<[CacheShard; SHARD_COUNT]> = Box::new(from_fn(|_| CacheShard::new()));
        let telemetry: Box<[OAuth2TelemetryStripe; SHARD_COUNT]> =
            Box::new(from_fn(|_| OAuth2TelemetryStripe::default()));
        let inner: OAuth2EngineInner = OAuth2EngineInner {
            mode: config.get_mode(),
            realm,
            allow_query_token: config.get_allow_query_token(),
            allow_form_token: config.get_allow_form_token(),
            required_issuer: config.get_required_issuer(),
            required_audience: config.get_required_audience(),
            forward_headers: config.get_forward_headers(),
            cache_ttl_secs: config.get_cache_ttl_secs(),
            negative_cache_ttl_secs: config.get_negative_cache_ttl_secs(),
            max_entries_per_shard,
            clock_skew_secs: config.get_clock_skew_secs(),
            has_exemptions,
            exempt_small,
            exempt_set,
            exempt_exact_len_mask,
            exempt_exact_mask,
            exempt_exact_has_root,
            exempt_exact_min_len,
            exempt_exact_max_len,
            exempt_prefixes: exempt_prefixes.into_boxed_slice(),
            exempt_prefix_mask,
            exempt_prefix_has_root,
            exempt_prefix_min_len,
            scope_rules_method_union,
            scope_bits,
            scope_rules: scope_rules.into_boxed_slice(),
            introspector,
            shards,
            telemetry,
            prebuilt_401_invalid_token_wire,
            prebuilt_401_invalid_request_wire,
            www_auth_invalid_token,
            www_auth_invalid_request,
        };
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    /// Returns the 128-bit bitmask bit assigned to `scope`, if registered across compiled rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Scope name.
    ///
    /// # Returns
    ///
    /// - `Option<ScopeMask>` - Single-bit mask, or `None` if unregistered.
    #[inline]
    pub fn scope_bit(&self, scope: &str) -> Option<ScopeMask> {
        let Self { inner } = self;
        inner
            .scope_bits
            .get(scope)
            .map(|bit: &u8| 1u128 << (*bit as u32))
    }

    /// Explicitly revokes a cached token from its shard, incrementing the eviction counter when present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Bearer access token to invalidate.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the token was cached and evicted.
    pub fn revoke_token(&self, token: &str) -> bool {
        let Self { inner } = self;
        let shard_idx: usize = (token_hash_u64(token) as usize) & (SHARD_COUNT - 1);
        let removed: bool = inner.shards[shard_idx].remove(token);
        if removed {
            let stripe: usize = current_telemetry_stripe();
            let _: u64 = inner.telemetry[stripe]
                .cache_evictions
                .fetch_add(1, Ordering::Relaxed);
        }
        removed
    }

    /// Clears every entry across all 32 introspection cache shards.
    pub fn clear_cache(&self) {
        let Self { inner } = self;
        let mut total_cleared: u64 = 0;
        for shard in inner.shards.iter() {
            total_cleared += shard.clear();
        }
        if total_cleared > 0 {
            let stripe: usize = current_telemetry_stripe();
            let _: u64 = inner.telemetry[stripe]
                .cache_evictions
                .fetch_add(total_cleared, Ordering::Relaxed);
        }
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 cache-line-aligned atomic stripes.
    ///
    /// # Returns
    ///
    /// - `OAuth2MetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> OAuth2MetricsSnapshot {
        let Self { inner } = self;
        let mut allowed: u64 = 0;
        let mut bypassed: u64 = 0;
        let mut rejected_unauthorized: u64 = 0;
        let mut rejected_forbidden: u64 = 0;
        let mut cache_hits: u64 = 0;
        let mut cache_misses: u64 = 0;
        let mut cache_evictions: u64 = 0;
        for stripe in inner.telemetry.iter() {
            allowed += stripe.allowed.load(Ordering::Relaxed);
            bypassed += stripe.bypassed.load(Ordering::Relaxed);
            rejected_unauthorized += stripe.rejected_unauthorized.load(Ordering::Relaxed);
            rejected_forbidden += stripe.rejected_forbidden.load(Ordering::Relaxed);
            cache_hits += stripe.cache_hits.load(Ordering::Relaxed);
            cache_misses += stripe.cache_misses.load(Ordering::Relaxed);
            cache_evictions += stripe.cache_evictions.load(Ordering::Relaxed);
        }
        OAuth2MetricsSnapshot {
            allowed,
            bypassed,
            rejected_unauthorized,
            rejected_forbidden,
            cache_hits,
            cache_misses,
            cache_evictions,
        }
    }

    /// Evaluates OAuth 2.0 authentication and scope authorization synchronously when possible.
    ///
    /// Returns `Some(outcome)` on exempt routes, missing/malformed tokens, 32-shard cache hits,
    /// or introspectors implementing [`TokenIntrospector::introspect_sync`]. Returns `None` only
    /// when an async-only introspector must be queried.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<OAuth2Outcome>` - Synchronous decision, or `None` when async introspection is required.
    pub fn try_authorize_sync(&self, ctx: &mut Context) -> Option<OAuth2Outcome> {
        match self.evaluate_sync_internal(ctx) {
            SyncEval::Done(outcome) => Some(*outcome),
            SyncEval::NeedsAsync(_, _) => None,
        }
    }

    /// Evaluates OAuth 2.0 authentication and scope authorization asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `OAuth2Outcome` - Authorization decision and optional authenticated [`OAuth2Principal`].
    pub async fn authorize_request(&self, ctx: &mut Context) -> OAuth2Outcome {
        let (token, source): (String, TokenSource) = match self.evaluate_sync_internal(ctx) {
            SyncEval::Done(outcome) => return *outcome,
            SyncEval::NeedsAsync(tok, src) => (tok, src),
        };
        let Self { inner } = self;
        let now: u64 = current_unix_secs();
        let stripe: usize = current_telemetry_stripe();
        let _: u64 = inner.telemetry[stripe]
            .cache_misses
            .fetch_add(1, Ordering::Relaxed);
        let result: Result<Option<OAuth2IntrospectionRecord>, String> =
            inner.introspector.introspect(&token).await;
        self.resolve_introspection_result(ctx, token, source, now, result)
    }

    /// Zero-future fast path used by [`OAuth2Hook::try_handle_sync`].
    ///
    /// Commits telemetry and returns `Some(Status::Continue)` on exempt routes, `Monitor` mode,
    /// or valid cached tokens satisfying all scope rules; returns `None` without double-counting
    /// when async introspection or `401`/`403` wire delivery is required.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on sync allow, or `None` to defer to async `handle`.
    #[inline]
    pub(crate) fn try_handle_sync_fast(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let path: &str = ctx.get_request().get_path();
        if self.is_exempt(path) {
            let stripe: usize = current_telemetry_stripe();
            let _: u64 = inner.telemetry[stripe]
                .bypassed
                .fetch_add(1, Ordering::Relaxed);
            return Some(Status::Continue);
        }
        if inner.mode == OAuth2Mode::Monitor {
            return self.try_authorize_sync(ctx).map(|_| Status::Continue);
        }
        let (token, source): (&str, TokenSource) = self.extract_token_ref_from_context(ctx).ok()?;
        let now: u64 = current_unix_secs();
        let shard_idx: usize = (token_hash_u64(token) as usize) & (SHARD_COUNT - 1);
        let Ok(cached_arc) = inner.shards[shard_idx].get_valid(token, now)? else {
            return None;
        };
        if self.check_scope_rules(ctx, &cached_arc).is_some() {
            return None;
        }
        let stripe: usize = current_telemetry_stripe();
        let _: u64 = inner.telemetry[stripe]
            .cache_hits
            .fetch_add(1, Ordering::Relaxed);
        let _: u64 = inner.telemetry[stripe]
            .allowed
            .fetch_add(1, Ordering::Relaxed);
        if cached_arc.get_source() == source {
            self.attach_principal_arc(ctx, &cached_arc);
        } else {
            let mut principal: OAuth2Principal = (*cached_arc).clone();
            principal.set_source(source);
            self.attach_principal_arc(ctx, &Arc::new(principal));
        }
        Some(Status::Continue)
    }

    /// Writes the RFC 6750 `401 Unauthorized` or `403 Forbidden` rejection response to `stream`.
    ///
    /// Uses pre-serialized frozen HTTP/1.1 wire bytes on HTTP/1.x connections and structured
    /// [`Response`] fields on HTTP/2 and HTTP/3 streams.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `OAuth2RejectReason` - Rejection classification.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport send result.
    pub async fn send_rejection(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        reason: OAuth2RejectReason,
    ) -> Result<(), ResponseError> {
        let Self { inner } = self;
        let is_h1: bool = !ctx.get_request().get_version().is_http2()
            && !ctx.get_request().get_version().is_http3();
        if reason == OAuth2RejectReason::InsufficientScope {
            let matched_rule_idx: Option<usize> = {
                let path: &str = ctx.get_request().get_path();
                let method_mask: u16 = method_bit(ctx.get_request().get_method());
                inner
                    .scope_rules
                    .iter()
                    .position(|rule: &CompiledScopeRule| rule.matches(path, method_mask))
            };
            let matched_rule: Option<&CompiledScopeRule> =
                matched_rule_idx.map(|idx: usize| &inner.scope_rules[idx]);
            if is_h1 && let Some(rule) = matched_rule {
                stream.try_send(&rule.prebuilt_403_wire).await?;
                stream.try_flush().await?;
                return Ok(());
            }
            let scope_header: Option<&str> =
                matched_rule.map(|rule: &CompiledScopeRule| rule.required_scope_header.as_str());
            let www_auth: String = build_www_authenticate_header(
                &inner.realm,
                OAUTH2_ERR_INSUFFICIENT_SCOPE,
                scope_header,
            );
            ctx.get_mut_response()
                .set_status_code(HttpStatus::Forbidden.code())
                .set_reason_phrase(HttpStatus::phrase_ref(HttpStatus::Forbidden.code()))
                .set_header(CONTENT_TYPE, JSON_CONTENT_TYPE)
                .set_header(WWW_AUTHENTICATE, www_auth)
                .set_header(HEADER_CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
                .set_body(BODY_INSUFFICIENT_SCOPE);
            ctx.try_send_response(stream).await?;
            return Ok(());
        }
        let is_bad_format: bool = reason == OAuth2RejectReason::InvalidTokenFormat;
        if is_h1 {
            let wire: &[u8] = if is_bad_format {
                &inner.prebuilt_401_invalid_request_wire
            } else {
                &inner.prebuilt_401_invalid_token_wire
            };
            stream.try_send(wire).await?;
            stream.try_flush().await?;
            return Ok(());
        }
        let (www_auth, body): (&str, &[u8]) = if is_bad_format {
            (&inner.www_auth_invalid_request, BODY_INVALID_REQUEST)
        } else {
            (&inner.www_auth_invalid_token, BODY_INVALID_TOKEN)
        };
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Unauthorized.code())
            .set_reason_phrase(HttpStatus::phrase_ref(HttpStatus::Unauthorized.code()))
            .set_header(CONTENT_TYPE, JSON_CONTENT_TYPE)
            .set_header(WWW_AUTHENTICATE, www_auth)
            .set_header(HEADER_CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
            .set_body(body);
        ctx.try_send_response(stream).await?;
        Ok(())
    }

    /// Checks whether `path` matches any globally exempt exact path or prefix using 256-bit prefiltering.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempt from OAuth 2.0 authentication.
    #[inline]
    fn is_exempt(&self, path: &str) -> bool {
        let Self { inner } = self;
        if !inner.has_exemptions {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if inner.exempt_prefix_has_root && pb.first() == Some(&b'/') {
            return true;
        }
        if plen < 2 {
            return inner.exempt_exact_has_root && plen == 1 && pb[0] == b'/';
        }
        let b1: u8 = pb[1];
        if plen >= inner.exempt_exact_min_len
            && plen <= inner.exempt_exact_max_len
            && (plen >= 64 || (inner.exempt_exact_len_mask & (1u64 << plen)) != 0)
            && mask256_has(&inner.exempt_exact_mask, b1)
        {
            if let Some(ref set) = inner.exempt_set {
                if set.contains(path) {
                    return true;
                }
            } else {
                let last: u8 = pb[plen - 1];
                if inner.exempt_small.iter().map(Box::as_ref).any(|p: &str| {
                    let eb: &[u8] = p.as_bytes();
                    eb.len() == plen && eb[plen - 1] == last && eb == pb
                }) {
                    return true;
                }
            }
        }
        if !inner.exempt_prefixes.is_empty()
            && plen >= inner.exempt_prefix_min_len
            && mask256_has(&inner.exempt_prefix_mask, b1)
        {
            return inner
                .exempt_prefixes
                .iter()
                .map(Box::as_ref)
                .any(|prefix: &str| segment_prefix_matches(path, prefix));
        }
        false
    }

    /// Extracts and validates an RFC 6750 access token by borrowing directly from `ctx` with zero heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Incoming Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<(&'a str, TokenSource), OAuth2RejectReason>` - Borrowed token and transport source, or rejection reason.
    #[inline]
    fn extract_token_ref_from_context<'a>(
        &self,
        ctx: &'a Context,
    ) -> Result<(&'a str, TokenSource), OAuth2RejectReason> {
        let Self { inner } = self;
        let req_headers: &'a RequestHeaders = ctx.get_request().get_headers();
        if let Some(auth_header) = find_header_front_ref(req_headers, AUTHORIZATION)
            && let Some(extracted) = extract_bearer_from_header(auth_header)
        {
            return extracted.map(|tok: &'a str| (tok, TokenSource::Header));
        }
        if inner.allow_query_token
            && let Some(query_tok) =
                find_query_front_ref(ctx.get_request().get_querys(), ACCESS_TOKEN_PARAM)
        {
            if !is_valid_bearer_token(query_tok.as_bytes()) {
                return Err(OAuth2RejectReason::InvalidTokenFormat);
            }
            return Ok((query_tok, TokenSource::Query));
        }
        if inner.allow_form_token
            && let Some(ct) = find_header_front_ref(req_headers, CONTENT_TYPE)
            && ct.trim_ascii().len() >= FORM_URLENCODED_PREFIX.len()
            && ct.trim_ascii()[..FORM_URLENCODED_PREFIX.len()]
                .eq_ignore_ascii_case(FORM_URLENCODED_PREFIX)
            && let Some(extracted) = extract_token_from_form(ctx.get_request().get_body())
        {
            return extracted.map(|tok: &'a str| (tok, TokenSource::Form));
        }
        Err(OAuth2RejectReason::MissingToken)
    }

    /// Core synchronous evaluation path shared by [`Self::try_authorize_sync`] and [`Self::authorize_request`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `SyncEval` - Resolved outcome or async token miss.
    fn evaluate_sync_internal(&self, ctx: &mut Context) -> SyncEval {
        let Self { inner } = self;
        let path: &str = ctx.get_request().get_path();
        if self.is_exempt(path) {
            let stripe: usize = current_telemetry_stripe();
            let _: u64 = inner.telemetry[stripe]
                .bypassed
                .fetch_add(1, Ordering::Relaxed);
            return SyncEval::Done(Box::new(OAuth2Outcome {
                allowed: true,
                bypassed: true,
                cache_hit: false,
                reject_reason: None,
                principal: None,
            }));
        }
        let now: u64 = current_unix_secs();
        let lookup: SyncCacheLookup = match self.extract_token_ref_from_context(ctx) {
            Err(reason) => return SyncEval::Done(Box::new(self.finish_rejection(reason, false))),
            Ok((token_ref, source)) => {
                let shard_idx: usize = (token_hash_u64(token_ref) as usize) & (SHARD_COUNT - 1);
                match inner.shards[shard_idx].get_valid(token_ref, now) {
                    Some(cached) => Ok((cached, source)),
                    None => Err((token_ref.to_owned(), source)),
                }
            }
        };
        let (token, source): (String, TokenSource) = match lookup {
            Ok((cached, source)) => {
                let stripe: usize = current_telemetry_stripe();
                let _: u64 = inner.telemetry[stripe]
                    .cache_hits
                    .fetch_add(1, Ordering::Relaxed);
                return match cached {
                    Ok(cached_arc) => {
                        if let Some(reason) = self.check_scope_rules(ctx, &cached_arc) {
                            let mut principal: OAuth2Principal = (*cached_arc).clone();
                            principal.set_source(source);
                            return SyncEval::Done(Box::new(self.finish_rejection_with_principal(
                                reason,
                                true,
                                Some(principal),
                            )));
                        }
                        let _: u64 = inner.telemetry[stripe]
                            .allowed
                            .fetch_add(1, Ordering::Relaxed);
                        let principal: OAuth2Principal = if cached_arc.get_source() == source {
                            self.attach_principal_arc(ctx, &cached_arc);
                            (*cached_arc).clone()
                        } else {
                            let mut updated: OAuth2Principal = (*cached_arc).clone();
                            updated.set_source(source);
                            self.attach_principal_arc(ctx, &Arc::new(updated.clone()));
                            updated
                        };
                        SyncEval::Done(Box::new(OAuth2Outcome {
                            allowed: true,
                            bypassed: false,
                            cache_hit: true,
                            reject_reason: None,
                            principal: Some(principal),
                        }))
                    }
                    Err(reason) => SyncEval::Done(Box::new(self.finish_rejection(reason, true))),
                };
            }
            Err(pair) => pair,
        };
        let Some(sync_result) = inner.introspector.introspect_sync(&token) else {
            return SyncEval::NeedsAsync(token, source);
        };
        let stripe: usize = current_telemetry_stripe();
        let _: u64 = inner.telemetry[stripe]
            .cache_misses
            .fetch_add(1, Ordering::Relaxed);
        SyncEval::Done(Box::new(self.resolve_introspection_result(
            ctx,
            token,
            source,
            now,
            sync_result,
        )))
    }

    /// Validates an introspection result, populates the 32-shard TTL cache, checks scopes, and attaches claims.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `String` - Validated Bearer access token.
    /// - `TokenSource` - Transport location of the token.
    /// - `u64` - Current Unix timestamp in seconds.
    /// - `Result<Option<OAuth2IntrospectionRecord>, String>` - Raw introspector response.
    ///
    /// # Returns
    ///
    /// - `OAuth2Outcome` - Final authorization outcome.
    fn resolve_introspection_result(
        &self,
        ctx: &mut Context,
        token: String,
        source: TokenSource,
        now: u64,
        result: Result<Option<OAuth2IntrospectionRecord>, String>,
    ) -> OAuth2Outcome {
        let Self { inner } = self;
        let validated: Result<OAuth2Principal, OAuth2RejectReason> = match result {
            Ok(Some(record)) => self.validate_record(&record, source, now),
            Ok(None) => Err(OAuth2RejectReason::InvalidToken),
            Err(_) => {
                return self.finish_rejection(OAuth2RejectReason::IntrospectorError, false);
            }
        };
        let shard_idx: usize = (token_hash_u64(&token) as usize) & (SHARD_COUNT - 1);
        match validated {
            Ok(principal) => {
                let shared_principal: Arc<OAuth2Principal> = Arc::new(principal.clone());
                if inner.cache_ttl_secs > 0 {
                    let default_expiry: u64 = now.saturating_add(inner.cache_ttl_secs);
                    let expires_at_unix: u64 = match shared_principal.get_exp() {
                        Some(exp) => default_expiry.min(exp.saturating_add(inner.clock_skew_secs)),
                        None => default_expiry,
                    };
                    if expires_at_unix > now {
                        let evicted: u64 = inner.shards[shard_idx].insert_bounded(
                            token,
                            CacheEntry {
                                state: Ok(Arc::clone(&shared_principal)),
                                expires_at_unix,
                                referenced: true,
                            },
                            inner.max_entries_per_shard,
                            now,
                        );
                        if evicted > 0 {
                            let stripe: usize = current_telemetry_stripe();
                            let _: u64 = inner.telemetry[stripe]
                                .cache_evictions
                                .fetch_add(evicted, Ordering::Relaxed);
                        }
                    }
                }
                if let Some(reason) = self.check_scope_rules(ctx, &shared_principal) {
                    return self.finish_rejection_with_principal(reason, false, Some(principal));
                }
                let stripe: usize = current_telemetry_stripe();
                let _: u64 = inner.telemetry[stripe]
                    .allowed
                    .fetch_add(1, Ordering::Relaxed);
                self.attach_principal_arc(ctx, &shared_principal);
                OAuth2Outcome {
                    allowed: true,
                    bypassed: false,
                    cache_hit: false,
                    reject_reason: None,
                    principal: Some(principal),
                }
            }
            Err(reason) => {
                if inner.negative_cache_ttl_secs > 0 {
                    let evicted: u64 = inner.shards[shard_idx].insert_bounded(
                        token,
                        CacheEntry {
                            state: Err(reason),
                            expires_at_unix: now.saturating_add(inner.negative_cache_ttl_secs),
                            referenced: true,
                        },
                        inner.max_entries_per_shard,
                        now,
                    );
                    if evicted > 0 {
                        let stripe: usize = current_telemetry_stripe();
                        let _: u64 = inner.telemetry[stripe]
                            .cache_evictions
                            .fetch_add(evicted, Ordering::Relaxed);
                    }
                }
                self.finish_rejection(reason, false)
            }
        }
    }

    /// Validates an [`OAuth2IntrospectionRecord`] against active, `exp`, `iss`, and `aud` policies and computes its 128-bit scope mask.
    ///
    /// # Arguments
    ///
    /// - `&OAuth2IntrospectionRecord` - Raw introspection record.
    /// - `TokenSource` - Transport location of the token.
    /// - `u64` - Current Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Result<OAuth2Principal, OAuth2RejectReason>` - Validated principal or rejection reason.
    fn validate_record(
        &self,
        record: &OAuth2IntrospectionRecord,
        source: TokenSource,
        now: u64,
    ) -> Result<OAuth2Principal, OAuth2RejectReason> {
        let Self { inner } = self;
        if !record.get_active() {
            return Err(OAuth2RejectReason::InactiveToken);
        }
        if let Some(exp) = record.get_exp()
            && now > exp.saturating_add(inner.clock_skew_secs)
        {
            return Err(OAuth2RejectReason::ExpiredToken);
        }
        if let Some(ref req_iss) = inner.required_issuer
            && record.get_issuer().as_deref() != Some(req_iss.as_str())
        {
            return Err(OAuth2RejectReason::InvalidIssuer);
        }
        if let Some(ref req_aud) = inner.required_audience
            && !record
                .get_audiences()
                .iter()
                .any(|aud: &String| aud == req_aud)
        {
            return Err(OAuth2RejectReason::InvalidAudience);
        }
        let mut scope_mask: ScopeMask = 0;
        let mut scopes_header: String = String::new();
        for scope in record.get_scopes() {
            if let Some(&bit) = inner.scope_bits.get(scope) {
                scope_mask |= 1u128 << (bit as u32);
            }
            if !scopes_header.is_empty() {
                scopes_header.push(' ');
            }
            scopes_header.push_str(scope);
        }
        let token_type: String = if record.get_token_type().is_empty() {
            DEFAULT_TOKEN_TYPE.to_owned()
        } else {
            record.get_token_type().clone()
        };
        Ok(OAuth2Principal {
            subject: record.get_subject().clone(),
            client_id: record.get_client_id(),
            issuer: record.get_issuer(),
            audiences: record.get_audiences().clone(),
            tenant: record.get_tenant(),
            scopes: record.get_scopes().clone(),
            scopes_header,
            scope_mask,
            exp: record.get_exp(),
            token_type,
            source,
        })
    }

    /// Evaluates every matching compiled scope rule using `O(1)` 128-bit bitmask comparisons.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    /// - `&OAuth2Principal` - Authenticated caller principal.
    ///
    /// # Returns
    ///
    /// - `Option<OAuth2RejectReason>` - `Some(InsufficientScope)` when any matching rule fails, or `None`.
    #[inline]
    fn check_scope_rules(
        &self,
        ctx: &Context,
        principal: &OAuth2Principal,
    ) -> Option<OAuth2RejectReason> {
        let Self { inner } = self;
        if inner.scope_rules.is_empty() {
            return None;
        }
        let method_mask: u16 = method_bit(ctx.get_request().get_method());
        if (inner.scope_rules_method_union & method_mask) == 0 {
            return None;
        }
        let path: &str = ctx.get_request().get_path();
        for rule in inner.scope_rules.iter() {
            if rule.matches(path, method_mask)
                && !principal.satisfies_mask(rule.required_mask, rule.policy)
            {
                return Some(OAuth2RejectReason::InsufficientScope);
            }
        }
        None
    }

    /// Inserts the initial OAuth2 principal attribute entry on the first authenticated request of a connection.
    ///
    /// # Arguments
    ///
    /// - `&mut HashMap<String, ArcAnySendSync>` - Mutable request attribute map.
    /// - `&Arc<OAuth2Principal>` - Shared validated principal handle.
    #[cold]
    #[inline(never)]
    fn insert_principal_attr(
        attrs: &mut HashMap<String, ArcAnySendSync>,
        principal: &Arc<OAuth2Principal>,
    ) {
        let cloned: Arc<OAuth2Principal> = Arc::clone(principal);
        let coerced: ArcAnySendSync = cloned;
        let _: Option<ArcAnySendSync> =
            attrs.insert(ATTR_OAUTH2_PRINCIPAL_MAP_KEY.to_owned(), coerced);
    }

    /// Stores a shared [`Arc<OAuth2Principal>`] in [`Context`] with zero heap allocation and zero atomic refcount traffic on keep-alive connections.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `&Arc<OAuth2Principal>` - Shared validated principal handle.
    #[inline]
    fn attach_principal_arc(&self, ctx: &mut Context, principal: &Arc<OAuth2Principal>) {
        let Self { inner } = self;
        if inner.forward_headers {
            let subject: &str = principal.get_subject();
            let scopes: &str = principal.get_scopes_header();
            let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            set_req_header_reuse(req_headers, HEADER_OAUTH2_SUBJECT, subject);
            set_req_header_reuse(req_headers, HEADER_OAUTH2_SCOPES, scopes);
            if let Some(ref client_id) = principal.client_id {
                set_req_header_reuse(req_headers, HEADER_OAUTH2_CLIENT_ID, client_id);
            }
            if let Some(ref tenant) = principal.tenant {
                set_req_header_reuse(req_headers, HEADER_OAUTH2_TENANT, tenant);
            }
        }
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_mut(attrs, ATTR_OAUTH2_PRINCIPAL_MAP_KEY) {
            if (Arc::as_ptr(slot) as *const ()) == (Arc::as_ptr(principal) as *const ()) {
                return;
            }
            let cloned: Arc<OAuth2Principal> = Arc::clone(principal);
            let coerced: ArcAnySendSync = cloned;
            *slot = coerced;
            return;
        }
        Self::insert_principal_attr(attrs, principal);
    }

    /// Records rejection telemetry and builds the final [`OAuth2Outcome`] respecting `Enforce`/`Monitor` mode.
    ///
    /// # Arguments
    ///
    /// - `OAuth2RejectReason` - Rejection classification.
    /// - `bool` - Whether the decision came from cache.
    ///
    /// # Returns
    ///
    /// - `OAuth2Outcome` - Outcome with `allowed = (mode == Monitor)`.
    #[inline]
    fn finish_rejection(&self, reason: OAuth2RejectReason, cache_hit: bool) -> OAuth2Outcome {
        self.finish_rejection_with_principal(reason, cache_hit, None)
    }

    /// Records rejection telemetry and builds the final [`OAuth2Outcome`] with an optional principal.
    ///
    /// # Arguments
    ///
    /// - `OAuth2RejectReason` - Rejection classification.
    /// - `bool` - Whether the decision came from cache.
    /// - `Option<OAuth2Principal>` - Principal authenticated prior to scope rejection.
    ///
    /// # Returns
    ///
    /// - `OAuth2Outcome` - Outcome with `allowed = (mode == Monitor)`.
    fn finish_rejection_with_principal(
        &self,
        reason: OAuth2RejectReason,
        cache_hit: bool,
        principal: Option<OAuth2Principal>,
    ) -> OAuth2Outcome {
        let Self { inner } = self;
        let stripe: usize = current_telemetry_stripe();
        if reason == OAuth2RejectReason::InsufficientScope {
            let _: u64 = inner.telemetry[stripe]
                .rejected_forbidden
                .fetch_add(1, Ordering::Relaxed);
        } else {
            let _: u64 = inner.telemetry[stripe]
                .rejected_unauthorized
                .fetch_add(1, Ordering::Relaxed);
        }
        OAuth2Outcome {
            allowed: inner.mode == OAuth2Mode::Monitor,
            bypassed: false,
            cache_hit,
            reject_reason: Some(reason),
            principal,
        }
    }
}

/// Process-wide lifecycle controller for [`OAuth2Plugin`].
impl OAuth2Plugin {
    /// Initializes the global [`OAuth2Engine`] installed into [`OAuth2Hook`].
    ///
    /// # Arguments
    ///
    /// - `OAuth2Config` - Declarative OAuth 2.0 policy.
    /// - `I` - Token introspector implementation.
    ///
    /// # Returns
    ///
    /// - `Result<OAuth2Engine, OAuth2Error>` - Installed engine handle or validation/already-initialized error.
    pub fn init<I>(config: OAuth2Config, introspector: I) -> Result<OAuth2Engine, OAuth2Error>
    where
        I: TokenIntrospector,
    {
        let engine: OAuth2Engine = OAuth2Engine::new(config, introspector)?;
        OAUTH2_ENGINE
            .set(engine.clone())
            .map_err(|_| OAuth2Error::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Reports whether the global [`OAuth2Engine`] has been initialized.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` after [`OAuth2Plugin::init`] succeeds.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        OAUTH2_ENGINE.get().is_some()
    }

    /// Returns a cloned handle to the globally installed [`OAuth2Engine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<OAuth2Engine>` - Cloned engine handle, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<OAuth2Engine> {
        OAUTH2_ENGINE.get().cloned()
    }

    /// Returns the aggregated telemetry snapshot of the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<OAuth2MetricsSnapshot>` - Telemetry snapshot, or `None`.
    pub fn metrics() -> Option<OAuth2MetricsSnapshot> {
        OAUTH2_ENGINE.get().map(OAuth2Engine::metrics)
    }

    /// Extracts the authenticated [`OAuth2Principal`] attached to `ctx`, if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<OAuth2Principal>` - Cloned principal, or `None` when unauthenticated.
    pub fn get_principal(ctx: &Context) -> Option<OAuth2Principal> {
        find_attr_ref(ctx.get_attributes(), ATTR_OAUTH2_PRINCIPAL_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<OAuth2Principal>())
            .cloned()
    }
}

/// Implements [`ServerHook`] for [`OAuth2Hook`] with a zero-future synchronous fast path.
impl ServerHook for OAuth2Hook {
    /// Evaluates OAuth 2.0 authentication and scope checks synchronously when permitted without allocating a future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` on uninitialized/exempt/cached allow, or `None` to defer to async `handle`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = OAUTH2_ENGINE.get() else {
            return Some(Status::Continue);
        };
        engine.try_handle_sync_fast(ctx)
    }

    /// Constructs [`OAuth2Hook`] for asynchronous introspection or rejection delivery.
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

    /// Performs asynchronous introspection and emits prebuilt RFC 6750 `401`/`403` responses on rejection.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Continue` when permitted, or `Status::Reject` after sending `401`/`403`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = OAUTH2_ENGINE.get() else {
            return Status::Continue;
        };
        let outcome: OAuth2Outcome = engine.authorize_request(ctx).await;
        if outcome.get_allowed() {
            return Status::Continue;
        }
        let reason: OAuth2RejectReason = outcome
            .get_reject_reason()
            .unwrap_or(OAuth2RejectReason::InvalidToken);
        let _: Result<(), ResponseError> = engine.send_rejection(stream, ctx, reason).await;
        Status::Reject
    }
}
