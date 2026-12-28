use super::*;

/// Implements [`Display`] for [`RedirectError`].
impl Display for RedirectError {
    /// Formats a human-readable description of the redirect error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        let message: &str = match self {
            Self::InvalidPath => ERR_INVALID_PATH,
            Self::InvalidTarget => ERR_INVALID_TARGET,
            Self::UnsafeHeaderValue => ERR_UNSAFE_HEADER,
            Self::OpenRedirectBlocked => ERR_OPEN_REDIRECT,
            Self::DuplicateRule => ERR_DUPLICATE_RULE,
            Self::RedirectLoop => ERR_REDIRECT_LOOP,
            Self::ZeroMaxHops => ERR_ZERO_MAX_CHAIN,
            Self::InvalidCanonicalHost => ERR_INVALID_HOST,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        formatter.write_str(message)
    }
}

/// Implements [`Error`] for [`RedirectError`].
impl Error for RedirectError {}

/// Inherent implementation of [`RedirectStatus`].
impl RedirectStatus {
    /// Returns the numeric HTTP status code (`301`, `302`, `307`, or `308`).
    ///
    /// # Returns
    ///
    /// - `usize` - Numeric HTTP redirect status code.
    #[inline(always)]
    pub const fn code(self) -> usize {
        match self {
            Self::MovedPermanently301 => 301,
            Self::Found302 => 302,
            Self::Temporary307 => 307,
            Self::Permanent308 => 308,
        }
    }
}

/// Inherent builder implementation of [`RedirectRule`].
impl RedirectRule {
    /// Creates a redirect rule mapping `source` to `target` with `status` and query preservation enabled.
    ///
    /// # Arguments
    ///
    /// - `S` - Source path or segment-bounded prefix starting with `/`.
    /// - `T` - Destination relative path or `http(s)://` URL.
    /// - `RedirectStatus` - Redirect HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed redirect rule.
    #[inline]
    pub fn rule<S, T>(source: S, target: T, status: RedirectStatus) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        Self {
            source: source.into(),
            target: target.into(),
            host: None,
            status,
            preserve_query: true,
        }
    }

    /// Creates a `301 Moved Permanently` redirect rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Source path or prefix.
    /// - `T` - Target path or URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed `301` redirect rule.
    #[inline]
    pub fn moved_permanently<S, T>(source: S, target: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        Self::rule(source, target, RedirectStatus::MovedPermanently301)
    }

    /// Creates a `302 Found` redirect rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Source path or prefix.
    /// - `T` - Target path or URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed `302` redirect rule.
    #[inline]
    pub fn found<S, T>(source: S, target: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        Self::rule(source, target, RedirectStatus::Found302)
    }

    /// Creates a `307 Temporary Redirect` rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Source path or prefix.
    /// - `T` - Target path or URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed `307` redirect rule.
    #[inline]
    pub fn temporary<S, T>(source: S, target: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        Self::rule(source, target, RedirectStatus::Temporary307)
    }

    /// Creates a `308 Permanent Redirect` rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Source path or prefix.
    /// - `T` - Target path or URL.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed `308` redirect rule.
    #[inline]
    pub fn permanent<S, T>(source: S, target: T) -> Self
    where
        S: Into<String>,
        T: Into<String>,
    {
        Self::rule(source, target, RedirectStatus::Permanent308)
    }

    /// Restricts this redirect rule to requests matching `host`.
    ///
    /// # Arguments
    ///
    /// - `H` - Source hostname (case-insensitive, default port ignored).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated redirect rule.
    #[inline]
    pub fn with_host<H>(mut self, host: H) -> Self
    where
        H: Into<String>,
    {
        self.set_host(Some(host.into()));
        self
    }

    /// Controls whether incoming query parameters are preserved when `target` omits `?`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether query strings are preserved.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated redirect rule.
    #[inline]
    pub fn with_preserve_query(mut self, preserve: bool) -> Self {
        self.set_preserve_query(preserve);
        self
    }
}

/// Default configuration for [`RedirectConfig`].
impl Default for RedirectConfig {
    /// Builds a safe default [`RedirectConfig`] (`Enforce`, open-redirect protection enabled, max chain `8`).
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: RedirectMode::Enforce,
            exact_rules: Vec::new(),
            prefix_rules: Vec::new(),
            force_https: false,
            trust_forwarded_proto: true,
            https_redirect_status: RedirectStatus::Permanent308,
            host_canonicalization: HostCanonicalization::None,
            host_redirect_status: RedirectStatus::Permanent308,
            trailing_slash: TrailingSlashPolicy::Preserve,
            slash_redirect_status: RedirectStatus::MovedPermanently301,
            preserve_query_on_canonical: true,
            allow_external_targets: false,
            allowed_target_hosts: Vec::new(),
            max_redirect_chain: DEFAULT_MAX_REDIRECT_CHAIN,
            excluded_paths: Vec::new(),
            excluded_prefixes: Vec::new(),
            excluded_hosts: Vec::new(),
            excluded_methods: Vec::new(),
        }
    }
}

/// Fluent builder implementation for [`RedirectConfig`].
impl RedirectConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `RedirectMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_mode(mut self, mode: RedirectMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Adds an `O(1)` exact-path redirect rule.
    ///
    /// # Arguments
    ///
    /// - `RedirectRule` - Exact redirect rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_exact_rule(mut self, rule: RedirectRule) -> Self {
        self.get_mut_exact_rules().push(rule);
        self
    }

    /// Adds a segment-bounded prefix trie redirect rule.
    ///
    /// # Arguments
    ///
    /// - `RedirectRule` - Prefix redirect rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_prefix_rule(mut self, rule: RedirectRule) -> Self {
        self.get_mut_prefix_rules().push(rule);
        self
    }

    /// Enables or disables automatic HTTP -> HTTPS upgrade redirects.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether HTTPS upgrade is enforced.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_force_https(mut self, force_https: bool) -> Self {
        self.set_force_https(force_https);
        self
    }

    /// Configures whether `X-Forwarded-Proto` and `Forwarded` headers are trusted for HTTPS detection.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether proxy scheme headers are trusted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.set_trust_forwarded_proto(trust);
        self
    }

    /// Sets the HTTP status emitted on HTTPS upgrades.
    ///
    /// # Arguments
    ///
    /// - `RedirectStatus` - HTTPS upgrade status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_https_redirect_status(mut self, status: RedirectStatus) -> Self {
        self.set_https_redirect_status(status);
        self
    }

    /// Configures host canonicalization (`None`, `ForceWww`, `ForceApex`, or `Fixed`).
    ///
    /// # Arguments
    ///
    /// - `HostCanonicalization` - Desired host canonicalization strategy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_host_canonicalization(mut self, policy: HostCanonicalization) -> Self {
        self.set_host_canonicalization(policy);
        self
    }

    /// Sets the HTTP status emitted on host canonicalization redirects.
    ///
    /// # Arguments
    ///
    /// - `RedirectStatus` - Host canonicalization status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_host_redirect_status(mut self, status: RedirectStatus) -> Self {
        self.set_host_redirect_status(status);
        self
    }

    /// Configures trailing-slash normalization (`Preserve`, `Strip`, or `Enforce`).
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashPolicy` - Desired trailing-slash policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_trailing_slash(mut self, policy: TrailingSlashPolicy) -> Self {
        self.set_trailing_slash(policy);
        self
    }

    /// Sets the HTTP status emitted on trailing-slash normalization redirects.
    ///
    /// # Arguments
    ///
    /// - `RedirectStatus` - Trailing-slash redirect status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_slash_redirect_status(mut self, status: RedirectStatus) -> Self {
        self.set_slash_redirect_status(status);
        self
    }

    /// Controls whether canonicalization redirects preserve incoming query parameters.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether query strings are preserved on canonicalization redirects.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_preserve_query_on_canonical(mut self, preserve: bool) -> Self {
        self.set_preserve_query_on_canonical(preserve);
        self
    }

    /// Enables or disables arbitrary validated `http(s)://` external redirect targets.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether external target hosts are permitted without explicit allowlisting.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_allow_external_targets(mut self, allow: bool) -> Self {
        self.set_allow_external_targets(allow);
        self
    }

    /// Adds an explicitly permitted external target host (exact or `.suffix` subdomain).
    ///
    /// # Arguments
    ///
    /// - `H` - Allowed external hostname or `.domain` suffix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_allowed_target_host<H>(mut self, host: H) -> Self
    where
        H: Into<String>,
    {
        self.get_mut_allowed_target_hosts().push(host.into());
        self
    }

    /// Sets the maximum permitted redirect chain depth checked at compile time and runtime.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum redirect chain depth (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_max_redirect_chain(mut self, max_chain: usize) -> Self {
        self.set_max_redirect_chain(max_chain);
        self
    }

    /// Excludes an exact request path from all redirect and canonicalization rules.
    ///
    /// # Arguments
    ///
    /// - `P` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_excluded_path<P>(mut self, path: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Excludes a segment-bounded path prefix from all redirect and canonicalization rules.
    ///
    /// # Arguments
    ///
    /// - `P` - Path prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_excluded_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }

    /// Excludes a hostname from all redirect and canonicalization rules.
    ///
    /// # Arguments
    ///
    /// - `H` - Excluded hostname.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_excluded_host<H>(mut self, host: H) -> Self
    where
        H: Into<String>,
    {
        self.get_mut_excluded_hosts().push(host.into());
        self
    }

    /// Excludes an HTTP method from all redirect and canonicalization rules.
    ///
    /// # Arguments
    ///
    /// - `Method` - Excluded HTTP method.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[inline]
    pub fn with_excluded_method(mut self, method: Method) -> Self {
        self.get_mut_excluded_methods().push(method);
        self
    }
}

/// Inherent compilation, matching, wire transmission, and telemetry for [`RedirectEngine`].
impl RedirectEngine {
    /// Validates and compiles a [`RedirectConfig`] into a zero-allocation runtime engine.
    ///
    /// # Arguments
    ///
    /// - `RedirectConfig` - Redirect rules, canonicalization policies, and safety settings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RedirectError>` - Compiled engine or validation error.
    pub fn compile(config: RedirectConfig) -> Result<Self, RedirectError> {
        let max_chain: usize = config.get_max_redirect_chain();
        if max_chain == 0 {
            return Err(RedirectError::ZeroMaxHops);
        }
        let host_canonicalization: HostCanonicalization = match config.get_host_canonicalization() {
            HostCanonicalization::Fixed(raw) => {
                HostCanonicalization::Fixed(normalize_config_host(raw)?)
            }
            other => other.clone(),
        };
        let mut allowed_hosts: Vec<String> =
            Vec::with_capacity(config.get_allowed_target_hosts().len());
        for raw in config.get_allowed_target_hosts() {
            allowed_hosts.push(normalize_config_host(raw)?);
        }
        let allow_external: bool = config.get_allow_external_targets();
        let total_rules: usize = config.get_exact_rules().len() + config.get_prefix_rules().len();
        let mut rules: Vec<CompiledRedirectRule> = Vec::with_capacity(total_rules);
        let mut exact_global: HashMapXxHash3_64<String, usize> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        let mut exact_by_host: HashMapXxHash3_64<String, HashMapXxHash3_64<String, usize>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        for rule in config.get_exact_rules() {
            let source: String = normalize_source_path(rule.get_source())?;
            let is_abs: bool =
                validate_target_url(rule.get_target(), allow_external, &allowed_hosts)?;
            let host_opt: Option<String> = match rule.try_get_host() {
                Some(h) => Some(normalize_config_host(h)?),
                None => None,
            };
            let rule_idx: usize = rules.len();
            if let Some(host_norm) = host_opt {
                let host_map: &mut HashMapXxHash3_64<String, usize> = exact_by_host
                    .entry(host_norm)
                    .or_insert_with(HashMapXxHash3_64Factory::hash_map_xx_hash3_64);
                if host_map.contains_key(&source) {
                    return Err(RedirectError::DuplicateRule);
                }
                host_map.insert(source.clone(), rule_idx);
            } else {
                if exact_global.contains_key(&source) {
                    return Err(RedirectError::DuplicateRule);
                }
                exact_global.insert(source.clone(), rule_idx);
            }
            let target: String = rule.get_target().clone();
            let target_has_query: bool = target.as_bytes().contains(&BYTE_QUESTION);
            let frozen_wire: Vec<u8> = build_frozen_wire(rule.get_status(), &target);
            rules.push(CompiledRedirectRule {
                source,
                target,
                status: rule.get_status(),
                preserve_query: rule.get_preserve_query(),
                target_has_query,
                target_is_absolute: is_abs,
                frozen_wire,
            });
        }
        verify_exact_chains(&rules, &exact_global, &exact_by_host, max_chain)?;
        let mut prefix_nodes: Vec<PrefixTrieNode> = vec![PrefixTrieNode::default()];
        let has_prefixes: bool = !config.get_prefix_rules().is_empty();
        for rule in config.get_prefix_rules() {
            let source: String = normalize_source_path(rule.get_source())?;
            let is_abs: bool =
                validate_target_url(rule.get_target(), allow_external, &allowed_hosts)?;
            let host_opt: Option<String> = match rule.try_get_host() {
                Some(h) => Some(normalize_config_host(h)?),
                None => None,
            };
            let rule_idx: usize = rules.len();
            insert_prefix_trie(&mut prefix_nodes, &source, host_opt.as_deref(), rule_idx)?;
            let target: String = rule.get_target().clone();
            let target_has_query: bool = target.as_bytes().contains(&BYTE_QUESTION);
            let frozen_wire: Vec<u8> = build_frozen_wire(rule.get_status(), &target);
            rules.push(CompiledRedirectRule {
                source,
                target,
                status: rule.get_status(),
                preserve_query: rule.get_preserve_query(),
                target_has_query,
                target_is_absolute: is_abs,
                frozen_wire,
            });
        }
        let mut excluded_methods_mask: u16 = 0;
        for method in config.get_excluded_methods() {
            excluded_methods_mask |= method_to_bit(method);
        }
        let mut norm_excluded_paths: Vec<String> =
            Vec::with_capacity(config.get_excluded_paths().len());
        for raw in config.get_excluded_paths() {
            norm_excluded_paths.push(normalize_source_path(raw)?);
        }
        let (excluded_paths_set, excluded_paths_small): (
            Option<HashSetXxHash3_64<String>>,
            Vec<String>,
        ) = if norm_excluded_paths.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for p in norm_excluded_paths {
                let _: bool = set.insert(p);
            }
            (Some(set), Vec::new())
        } else {
            (None, norm_excluded_paths)
        };
        let mut excluded_prefixes: Vec<String> =
            Vec::with_capacity(config.get_excluded_prefixes().len());
        for raw in config.get_excluded_prefixes() {
            excluded_prefixes.push(normalize_source_path(raw)?);
        }
        let mut norm_excluded_hosts: Vec<String> =
            Vec::with_capacity(config.get_excluded_hosts().len());
        for raw in config.get_excluded_hosts() {
            norm_excluded_hosts.push(normalize_config_host(raw)?);
        }
        let (excluded_hosts_set, excluded_hosts_small): (
            Option<HashSetXxHash3_64<String>>,
            Vec<String>,
        ) = if norm_excluded_hosts.len() > EXCLUDE_HASH_THRESHOLD {
            let mut set: HashSetXxHash3_64<String> =
                HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
            for h in norm_excluded_hosts {
                let _: bool = set.insert(h);
            }
            (Some(set), Vec::new())
        } else {
            (None, norm_excluded_hosts)
        };
        let mut all_excl_paths: Vec<String> =
            Vec::with_capacity(excluded_paths_small.len() + excluded_prefixes.len());
        all_excl_paths.extend(excluded_paths_small.iter().cloned());
        if let Some(ref set) = excluded_paths_set {
            all_excl_paths.extend(set.iter().cloned());
        }
        all_excl_paths.extend(excluded_prefixes.iter().cloned());
        let (excluded_path_first_mask, has_root_excluded_path): ([u64; 4], bool) =
            build_prefix_filter_meta(&all_excl_paths);
        let has_path_exclusions: bool = !all_excl_paths.is_empty();
        let has_host_exclusions: bool =
            excluded_hosts_set.is_some() || !excluded_hosts_small.is_empty();
        let has_method_exclusions: bool = excluded_methods_mask != 0;
        let has_path_or_host_exclusions: bool = has_path_exclusions || has_host_exclusions;
        let has_exclusions: bool = has_method_exclusions || has_path_or_host_exclusions;
        let has_exact_rules: bool = !exact_global.is_empty() || !exact_by_host.is_empty();
        let exact_count: usize = config.get_exact_rules().len();
        let exact_sources: Vec<String> = rules[..exact_count]
            .iter()
            .map(|r: &CompiledRedirectRule| r.source.clone())
            .collect();
        let (exact_first_mask, has_root_exact): ([u64; 4], bool) =
            build_prefix_filter_meta(&exact_sources);
        let mut exact_len_mask: u64 = 0;
        let mut min_exact_len: usize = usize::MAX;
        let mut max_exact_len: usize = 0;
        for src in &exact_sources {
            let slen: usize = src.len();
            exact_len_mask |= len_bit(slen);
            if slen < min_exact_len {
                min_exact_len = slen;
            }
            if slen > max_exact_len {
                max_exact_len = slen;
            }
        }
        let exact_global_small: Box<[(Box<str>, usize)]> =
            if exact_global.len() <= SMALL_EXACT_RULE_LIMIT {
                exact_global
                    .iter()
                    .map(|(k, &idx): (&String, &usize)| (k.clone().into_boxed_str(), idx))
                    .collect::<Vec<(Box<str>, usize)>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let prefix_sources: Vec<String> = rules[exact_count..]
            .iter()
            .map(|r: &CompiledRedirectRule| r.source.clone())
            .collect();
        let (prefix_first_mask, has_root_prefix): ([u64; 4], bool) =
            build_prefix_filter_meta(&prefix_sources);
        let has_canonicalization: bool = config.get_force_https()
            || !matches!(host_canonicalization, HostCanonicalization::None)
            || config.get_trailing_slash() != TrailingSlashPolicy::Preserve;
        let has_host_prefixes: bool = prefix_nodes
            .iter()
            .any(|node: &PrefixTrieNode| !node.host_rules.is_empty());
        let needs_host: bool = !exact_by_host.is_empty()
            || has_host_prefixes
            || has_host_exclusions
            || has_canonicalization;
        let telemetry: Box<[RedirectTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| RedirectTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(RedirectEngineInner {
                mode: config.get_mode(),
                rules,
                exact_global_small,
                exact_global,
                exact_by_host,
                has_exact_rules,
                exact_first_mask,
                exact_len_mask,
                min_exact_len,
                max_exact_len,
                has_root_exact,
                prefix_nodes,
                has_prefixes,
                prefix_first_mask,
                has_root_prefix,
                force_https: config.get_force_https(),
                trust_forwarded_proto: config.get_trust_forwarded_proto(),
                https_redirect_status: config.get_https_redirect_status(),
                host_canonicalization,
                host_redirect_status: config.get_host_redirect_status(),
                trailing_slash: config.get_trailing_slash(),
                slash_redirect_status: config.get_slash_redirect_status(),
                preserve_query_on_canonical: config.get_preserve_query_on_canonical(),
                max_redirect_chain: max_chain,
                excluded_methods_mask,
                excluded_paths_small,
                excluded_paths_set,
                excluded_prefixes,
                excluded_path_first_mask,
                has_root_excluded_path,
                has_path_exclusions,
                excluded_hosts_small,
                excluded_hosts_set,
                has_host_exclusions,
                has_exclusions,
                has_canonicalization,
                needs_host,
                telemetry,
            }),
        })
    }

    /// Returns the pre-serialized frozen HTTP/1.1 wire bytes for an exact path rule, if present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Request path.
    /// - `Option<&str>` - Optional incoming host.
    ///
    /// # Returns
    ///
    /// - `Option<&[u8]>` - Frozen HTTP/1.1 `3xx` wire response slice.
    #[inline]
    pub fn frozen_wire_for_exact(&self, path: &str, host: Option<&str>) -> Option<&[u8]> {
        let Self { inner } = self;
        let idx: usize = self.lookup_exact(path, host)?;
        Some(inner.rules[idx].frozen_wire.as_slice())
    }

    /// Checks whether a request is excluded by configured method, path, prefix, or host exclusions.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<&str>` - Normalized incoming host (without default port).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request must be bypassed.
    #[inline]
    pub(crate) fn is_excluded(&self, request: &Request, req_host: Option<&str>) -> bool {
        let Self { inner } = self;
        if !inner.has_exclusions {
            return false;
        }
        if inner.excluded_methods_mask != 0
            && (inner.excluded_methods_mask & method_to_bit(request.get_method())) != 0
        {
            return true;
        }
        if inner.has_path_exclusions {
            let path: &str = request.get_path().as_str();
            let pb: &[u8] = path.as_bytes();
            if inner.has_root_excluded_path
                || (pb.len() >= 2 && mask256_contains(&inner.excluded_path_first_mask, pb[1]))
            {
                if let Some(ref set) = inner.excluded_paths_set
                    && set.contains(path)
                {
                    return true;
                }
                if inner
                    .excluded_paths_small
                    .iter()
                    .any(|p: &String| p.as_str() == path)
                {
                    return true;
                }
                if inner
                    .excluded_prefixes
                    .iter()
                    .any(|p: &String| path_matches_prefix(path, p))
                {
                    return true;
                }
            }
        }
        if inner.has_host_exclusions
            && let Some(host) = req_host
        {
            if let Some(ref set) = inner.excluded_hosts_set {
                let hb: &[u8] = host.as_bytes();
                if !hb.iter().any(|b: &u8| b.is_ascii_uppercase()) {
                    if set.contains(host) {
                        return true;
                    }
                } else {
                    let mut stack_buf: [MaybeUninit<u8>; STACK_LOWER_HOST_CAP] =
                        [const { MaybeUninit::uninit() }; STACK_LOWER_HOST_CAP];
                    for (dst, &src) in stack_buf.iter_mut().zip(hb.iter()) {
                        dst.write(src.to_ascii_lowercase());
                    }
                    let lowered: &str = unsafe {
                        from_utf8_unchecked(from_raw_parts(
                            stack_buf.as_ptr().cast::<u8>(),
                            hb.len(),
                        ))
                    };
                    if set.contains(lowered) {
                        return true;
                    }
                }
            }
            if inner
                .excluded_hosts_small
                .iter()
                .any(|h: &String| h.len() == host.len() && h.eq_ignore_ascii_case(host))
            {
                return true;
            }
        }
        false
    }

    /// Resolves an `O(1)` exact rule index, consulting host-scoped rules before global exact rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `Option<&str>` - Normalized incoming host.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Matched rule index, if any.
    #[inline]
    pub(crate) fn lookup_exact(&self, path: &str, req_host: Option<&str>) -> Option<usize> {
        let Self { inner } = self;
        let plen: usize = path.len();
        if plen < inner.min_exact_len
            || plen > inner.max_exact_len
            || (inner.exact_len_mask & len_bit(plen)) == 0
        {
            return None;
        }
        if !inner.exact_by_host.is_empty()
            && let Some(host) = req_host
        {
            if let Some(host_map) = inner.exact_by_host.get(host)
                && let Some(&idx) = host_map.get(path)
            {
                return Some(idx);
            }
            if host.bytes().any(|b: u8| b.is_ascii_uppercase()) {
                let lower: String = host.to_ascii_lowercase();
                if let Some(host_map) = inner.exact_by_host.get(&lower)
                    && let Some(&idx) = host_map.get(path)
                {
                    return Some(idx);
                }
            }
        }
        if !inner.exact_global_small.is_empty() {
            let pb: &[u8] = path.as_bytes();
            let last: u8 = pb[plen - 1];
            for (src, idx) in inner.exact_global_small.iter() {
                let sb: &[u8] = src.as_bytes();
                if sb.len() == plen && sb[plen - 1] == last && sb == pb {
                    return Some(*idx);
                }
            }
            return None;
        }
        inner.exact_global.get(path).copied()
    }

    /// Evaluates rules and canonicalization for `request`, returning `(RedirectDecision, Option<PendingRedirect>)`.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `(RedirectDecision, Option<PendingRedirect>)` - Decision metadata and optional pending wire payload.
    pub(crate) fn evaluate_internal(
        &self,
        request: &Request,
    ) -> (RedirectDecision, Option<PendingRedirect>) {
        let Self { inner } = self;
        let stripe: &RedirectTelemetryStripe = &inner.telemetry[select_telemetry_stripe()];
        let headers: &RequestHeaders = request.get_headers();
        let scanned: ScannedRedirectHeaders<'_> =
            scan_redirect_headers(headers, inner.trust_forwarded_proto);
        let raw_host_opt: Option<&str> = if inner.needs_host {
            scanned
                .host
                .map(strip_default_port)
                .filter(|h: &&str| !h.is_empty() && !contains_ctl_simd(h.as_bytes()))
        } else {
            None
        };
        if self.is_excluded(request, raw_host_opt) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return (
                RedirectDecision {
                    reason: RedirectReason::Skipped,
                    status: None,
                    location: None,
                    enforced: false,
                },
                None,
            );
        }
        if scanned.hops.is_some() && parse_hops_str(scanned.hops) >= inner.max_redirect_chain {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return (
                RedirectDecision {
                    reason: RedirectReason::LoopPrevented,
                    status: None,
                    location: None,
                    enforced: false,
                },
                None,
            );
        }
        let path: &str = request.get_path().as_str();
        let pb: &[u8] = path.as_bytes();
        let querys: &RequestQuerys = request.get_querys();
        let enforced: bool = inner.mode == RedirectMode::Enforce;
        if inner.has_exact_rules
            && (inner.has_root_exact
                || (pb.len() >= 2 && mask256_contains(&inner.exact_first_mask, pb[1])))
            && let Some(rule_idx) = self.lookup_exact(path, raw_host_opt)
        {
            let eff_host: Option<&str> = if inner.needs_host {
                raw_host_opt
            } else {
                scanned
                    .host
                    .map(strip_default_port)
                    .filter(|h: &&str| !h.is_empty() && !contains_ctl_simd(h.as_bytes()))
            };
            let is_https: bool = is_https_from_scanned(&scanned, inner.trust_forwarded_proto);
            let rule: &CompiledRedirectRule = &inner.rules[rule_idx];
            let skip_query_append: bool = !rule.preserve_query || rule.target_has_query;
            let can_use_frozen: bool = skip_query_append || querys.is_empty();
            if can_use_frozen {
                if is_self_redirect(request, &rule.target, is_https, eff_host) {
                    stripe.skipped.fetch_add(1, Ordering::Relaxed);
                    return (
                        RedirectDecision {
                            reason: RedirectReason::LoopPrevented,
                            status: None,
                            location: None,
                            enforced: false,
                        },
                        None,
                    );
                }
                stripe.redirected_exact.fetch_add(1, Ordering::Relaxed);
                let pending: Option<PendingRedirect> = if enforced {
                    Some(PendingRedirect::FrozenExact(rule_idx))
                } else {
                    None
                };
                return (
                    RedirectDecision {
                        reason: RedirectReason::ExactRule,
                        status: Some(rule.status),
                        location: Some(rule.target.clone()),
                        enforced,
                    },
                    pending,
                );
            }
            let location: String = build_exact_location(rule, querys);
            if !is_safe_location_value(&location)
                || is_self_redirect(request, &location, is_https, eff_host)
            {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return (
                    RedirectDecision {
                        reason: RedirectReason::LoopPrevented,
                        status: None,
                        location: None,
                        enforced: false,
                    },
                    None,
                );
            }
            stripe.redirected_exact.fetch_add(1, Ordering::Relaxed);
            let pending: Option<PendingRedirect> = if enforced {
                Some(PendingRedirect::Dynamic {
                    status: rule.status,
                    location: location.clone(),
                })
            } else {
                None
            };
            return (
                RedirectDecision {
                    reason: RedirectReason::ExactRule,
                    status: Some(rule.status),
                    location: Some(location),
                    enforced,
                },
                pending,
            );
        }
        if inner.has_prefixes
            && (inner.has_root_prefix
                || (pb.len() >= 2 && mask256_contains(&inner.prefix_first_mask, pb[1])))
            && let Some(rule_idx) = match_prefix_trie(&inner.prefix_nodes, raw_host_opt, path)
        {
            let eff_host: Option<&str> = if inner.needs_host {
                raw_host_opt
            } else {
                scanned
                    .host
                    .map(strip_default_port)
                    .filter(|h: &&str| !h.is_empty() && !contains_ctl_simd(h.as_bytes()))
            };
            let is_https: bool = is_https_from_scanned(&scanned, inner.trust_forwarded_proto);
            let rule: &CompiledRedirectRule = &inner.rules[rule_idx];
            let location: String = build_prefix_location(rule, path, querys);
            if !is_safe_location_value(&location)
                || is_self_redirect(request, &location, is_https, eff_host)
            {
                stripe.skipped.fetch_add(1, Ordering::Relaxed);
                return (
                    RedirectDecision {
                        reason: RedirectReason::LoopPrevented,
                        status: None,
                        location: None,
                        enforced: false,
                    },
                    None,
                );
            }
            stripe.redirected_prefix.fetch_add(1, Ordering::Relaxed);
            let pending: Option<PendingRedirect> = if enforced {
                Some(PendingRedirect::Dynamic {
                    status: rule.status,
                    location: location.clone(),
                })
            } else {
                None
            };
            return (
                RedirectDecision {
                    reason: RedirectReason::PrefixRule,
                    status: Some(rule.status),
                    location: Some(location),
                    enforced,
                },
                pending,
            );
        }
        if inner.has_canonicalization {
            let is_https: bool = is_https_from_scanned(&scanned, inner.trust_forwarded_proto);
            let need_https: bool = inner.force_https && !is_https;
            let new_host: Option<String> =
                raw_host_opt.and_then(|h: &str| canonicalize_host(h, &inner.host_canonicalization));
            let new_path: Option<String> = normalize_trailing_slash(path, inner.trailing_slash);
            let target_host: Option<&str> = new_host.as_deref().or(raw_host_opt);
            let can_origin_redirect: bool = target_host.is_some();
            let do_https: bool = need_https && can_origin_redirect;
            let do_host: bool = new_host.is_some();
            let do_slash: bool = new_path.is_some();
            let needs_origin_change: bool = do_https || do_host;
            if needs_origin_change || do_slash {
                let (reason, status): (RedirectReason, RedirectStatus) = if do_https {
                    stripe.redirected_https.fetch_add(1, Ordering::Relaxed);
                    (RedirectReason::HttpsUpgrade, inner.https_redirect_status)
                } else if do_host {
                    stripe.redirected_host.fetch_add(1, Ordering::Relaxed);
                    (RedirectReason::HostCanonical, inner.host_redirect_status)
                } else {
                    stripe.redirected_slash.fetch_add(1, Ordering::Relaxed);
                    (RedirectReason::TrailingSlash, inner.slash_redirect_status)
                };
                let final_path: &str = new_path.as_deref().unwrap_or(path);
                let (scheme_opt, host_opt): (Option<&str>, Option<&str>) = if do_https || do_host {
                    let scheme: &str = if do_https || is_https {
                        SCHEME_HTTPS
                    } else {
                        SCHEME_HTTP
                    };
                    (Some(scheme), target_host)
                } else {
                    (None, None)
                };
                let location: String = build_canonical_location(
                    request,
                    scheme_opt,
                    host_opt,
                    final_path,
                    inner.preserve_query_on_canonical,
                );
                if is_safe_location_value(&location) {
                    let pending: Option<PendingRedirect> = if enforced {
                        Some(PendingRedirect::Dynamic {
                            status,
                            location: location.clone(),
                        })
                    } else {
                        None
                    };
                    return (
                        RedirectDecision {
                            reason,
                            status: Some(status),
                            location: Some(location),
                            enforced,
                        },
                        pending,
                    );
                }
            }
        }
        stripe.skipped.fetch_add(1, Ordering::Relaxed);
        (RedirectDecision::default(), None)
    }

    /// Evaluates a request context without performing network I/O and stores [`ATTR_REDIRECT_DECISION`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `RedirectDecision` - Evaluation result.
    #[inline]
    pub fn evaluate(&self, ctx: &mut Context) -> RedirectDecision {
        let (decision, _): (RedirectDecision, Option<PendingRedirect>) =
            self.evaluate_internal(ctx.get_request());
        store_decision_attr(ctx, decision.clone());
        decision
    }

    /// Transmits a pending redirect response using frozen HTTP/1.1 wire bytes or H2/H3/HEAD fallback.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request/response context.
    /// - `PendingRedirect` - Pending redirect payload.
    pub(crate) async fn send_pending(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        pending: PendingRedirect,
    ) {
        let Self { inner } = self;
        let is_h1: bool = ctx.get_request().get_version().is_http1_1();
        match pending {
            PendingRedirect::FrozenExact(idx) => {
                let rule: &CompiledRedirectRule = &inner.rules[idx];
                if is_h1 {
                    let _: Result<(), ResponseError> =
                        stream.try_send(rule.frozen_wire.as_slice()).await;
                    return;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(rule.status.code())
                    .set_header(LOCATION, rule.target.as_str())
                    .set_body(Vec::new());
                let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            }
            PendingRedirect::Dynamic { status, location } => {
                if is_h1 {
                    send_dynamic_h1_redirect(stream, status, &location).await;
                    return;
                }
                let resp: &mut Response = ctx.get_mut_response();
                resp.set_status_code(status.code())
                    .set_header(LOCATION, location.as_str())
                    .set_body(Vec::new());
                let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
            }
        }
    }

    /// Evaluates a request and sends the `3xx` redirect response onto `stream` when enforced.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when a redirect was sent; `Status::Continue` otherwise.
    pub async fn handle_request(&self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let (decision, pending_opt): (RedirectDecision, Option<PendingRedirect>) =
            self.evaluate_internal(ctx.get_request());
        store_decision_attr(ctx, decision);
        if let Some(pending) = pending_opt {
            self.send_pending(stream, ctx, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Aggregates a consistent point-in-time snapshot across all 32 cache-line-aligned telemetry stripes.
    ///
    /// # Returns
    ///
    /// - `RedirectMetricsSnapshot` - Aggregated redirect counters.
    pub fn metrics(&self) -> RedirectMetricsSnapshot {
        let Self { inner } = self;
        let mut redirected_exact: u64 = 0;
        let mut redirected_prefix: u64 = 0;
        let mut redirected_https: u64 = 0;
        let mut redirected_host: u64 = 0;
        let mut redirected_slash: u64 = 0;
        let mut skipped: u64 = 0;
        for stripe in inner.telemetry.iter() {
            redirected_exact += stripe.redirected_exact.load(Ordering::Relaxed);
            redirected_prefix += stripe.redirected_prefix.load(Ordering::Relaxed);
            redirected_https += stripe.redirected_https.load(Ordering::Relaxed);
            redirected_host += stripe.redirected_host.load(Ordering::Relaxed);
            redirected_slash += stripe.redirected_slash.load(Ordering::Relaxed);
            skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        RedirectMetricsSnapshot {
            redirected_exact,
            redirected_prefix,
            redirected_https,
            redirected_host,
            redirected_slash,
            skipped,
        }
    }
}

/// Inherent implementation of [`RedirectPlugin`].
impl RedirectPlugin {
    /// Compiles a [`RedirectConfig`] into a standalone [`RedirectEngine`].
    ///
    /// # Arguments
    ///
    /// - `RedirectConfig` - Redirect configuration to compile.
    ///
    /// # Returns
    ///
    /// - `Result<RedirectEngine, RedirectError>` - Compiled engine or validation error.
    #[inline]
    pub fn compile(config: RedirectConfig) -> Result<RedirectEngine, RedirectError> {
        RedirectEngine::compile(config)
    }

    /// Compiles and installs the process-wide [`RedirectEngine`] consulted by [`RedirectRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `RedirectConfig` - Redirect configuration to install globally.
    ///
    /// # Returns
    ///
    /// - `Result<RedirectEngine, RedirectError>` - Installed engine, or validation / double-init error.
    pub fn init(config: RedirectConfig) -> Result<RedirectEngine, RedirectError> {
        let engine: RedirectEngine = RedirectEngine::compile(config)?;
        GLOBAL_REDIRECT
            .set(engine.clone())
            .map_err(|_: RedirectEngine| RedirectError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally initialized [`RedirectEngine`], if installed.
    ///
    /// # Returns
    ///
    /// - `Option<RedirectEngine>` - Installed global engine, or `None`.
    #[inline]
    pub fn engine() -> Option<RedirectEngine> {
        GLOBAL_REDIRECT.get().cloned()
    }

    /// Returns aggregated telemetry metrics for the globally initialized engine, or zeroes if uninitialized.
    ///
    /// # Returns
    ///
    /// - `RedirectMetricsSnapshot` - Current global telemetry snapshot.
    #[inline]
    pub fn metrics() -> RedirectMetricsSnapshot {
        GLOBAL_REDIRECT
            .get()
            .map(RedirectEngine::metrics)
            .unwrap_or_default()
    }

    /// Reads the latest [`RedirectDecision`] stored in `ctx` under [`ATTR_REDIRECT_DECISION`].
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<RedirectDecision>` - Stored decision, if evaluated.
    #[inline]
    pub fn get_decision(ctx: &Context) -> Option<RedirectDecision> {
        find_attr_ref(ctx.get_attributes(), ATTR_REDIRECT_DECISION_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<RedirectDecision>())
            .cloned()
    }
}

/// Implements [`ServerHook`] for [`RedirectRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for RedirectRequestHook {
    /// Evaluates redirect rules synchronously without allocating a future whenever no enforced redirect fires.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when untouched/monitored, or `None` to asynchronously send the `3xx` response.
    #[inline]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_REDIRECT.get() else {
            return Some(Status::Continue);
        };
        let (decision, pending_opt): (RedirectDecision, Option<PendingRedirect>) =
            engine.evaluate_internal(ctx.get_request());
        store_decision_attr(ctx, decision);
        if let Some(pending) = pending_opt {
            set_attr_reuse(ctx, ATTR_PENDING_REDIRECT_MAP_KEY, Arc::new(pending));
            return None;
        }
        Some(Status::Continue)
    }

    /// Constructs [`RedirectRequestHook`].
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

    /// Flushes a stashed redirect from `try_handle_sync` or evaluates and sends the redirect response.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active transport stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when a redirect response was sent; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_REDIRECT.get() else {
            return Status::Continue;
        };
        if let Some(pending) = ctx
            .get_mut_attributes()
            .remove(ATTR_PENDING_REDIRECT_MAP_KEY)
            .and_then(|arc: ArcAnySendSync| arc.downcast_ref::<PendingRedirect>().cloned())
        {
            engine.send_pending(stream, ctx, pending).await;
            return Status::Reject;
        }
        engine.handle_request(stream, ctx).await
    }
}
