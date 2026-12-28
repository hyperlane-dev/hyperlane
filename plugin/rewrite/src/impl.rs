use super::*;

/// Implements [`Hasher`] for [`FxHasher`] with zero allocations and 8-byte word mixing.
impl Hasher for FxHasher {
    /// Finalizes the 64-bit hash state.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized 64-bit hash.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` into the hash state 8 bytes at a time without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(FX_HASH_K);
        }
        let mut tail: &[u8] = rem;
        if tail.len() >= 4 {
            let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
            h = (h.rotate_left(5) ^ u64::from(word)).wrapping_mul(FX_HASH_K);
            tail = &tail[4..];
        }
        if tail.len() >= 2 {
            let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
            h = (h.rotate_left(5) ^ u64::from(half)).wrapping_mul(FX_HASH_K);
            tail = &tail[2..];
        }
        if let Some(&b) = tail.first() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_HASH_K);
        }
        *state = h;
    }

    /// Mixes a single `u8` delimiter byte without slice overhead.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }
}

/// Formats [`RewriteError`] for display diagnostics.
impl Display for RewriteError {
    /// Renders a human-readable rewrite compilation error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRegex { pattern, message } => {
                write!(f, "{ERR_INVALID_REGEX} `{pattern}`: {message}")
            }
            Self::UnsafeLocation(raw) => write!(f, "{ERR_UNSAFE_LOCATION}: {raw:?}"),
        }
    }
}

/// Marks [`RewriteError`] as a standard error type.
impl error::Error for RewriteError {}

/// Inherent status-code mapping for [`RedirectStatus`].
impl RedirectStatus {
    /// Converts this redirect variant into its numeric HTTP status code (`301`/`302`/`307`/`308`).
    ///
    /// # Returns
    ///
    /// - `usize` - Numeric HTTP status code.
    #[inline]
    pub fn code(self) -> usize {
        match self {
            Self::MovedPermanently301 => HttpStatus::MovedPermanently.code(),
            Self::Found302 => HttpStatus::Found.code(),
            Self::Temporary307 => HttpStatus::TemporaryRedirect.code(),
            Self::Permanent308 => HttpStatus::PermanentRedirect.code(),
        }
    }
}

/// Default construction for [`RewriteConfig`].
impl Default for RewriteConfig {
    /// Constructs a no-op default [`RewriteConfig`] preserving incoming host, scheme, and path.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            force_https: false,
            canonical_host: None,
            canonical_redirect_status: RedirectStatus::Permanent308,
            trust_forwarded_proto: true,
            collapse_duplicate_slashes: false,
            trailing_slash: TrailingSlashMode::Keep,
            normalization_action: RewriteAction::InternalRewrite,
            exact_rules: Vec::new(),
            prefix_rules: Vec::new(),
            regex_rules: Vec::new(),
        }
    }
}

/// Fluent configuration builders for [`RewriteConfig`].
impl RewriteConfig {
    /// Enables or disables redirecting non-HTTPS requests to `https://`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether HTTPS is enforced.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_force_https(mut self, force_https: bool) -> Self {
        self.set_force_https(force_https);
        self
    }

    /// Sets the canonical host (for example `"example.com"`), redirecting mismatches in a single hop.
    ///
    /// # Arguments
    ///
    /// - `S` - Canonical host value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_canonical_host<S>(mut self, host: S) -> Self
    where
        S: Into<String>,
    {
        self.set_canonical_host(Some(host.into()));
        self
    }

    /// Sets the redirect status code used for canonical host and HTTPS redirects.
    ///
    /// # Arguments
    ///
    /// - `RedirectStatus` - Redirect HTTP status (`301`/`302`/`307`/`308`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_canonical_redirect_status(mut self, status: RedirectStatus) -> Self {
        self.set_canonical_redirect_status(status);
        self
    }

    /// Enables or disables trusting `X-Forwarded-Proto` and `Forwarded` when detecting HTTPS.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether forwarded protocol headers are trusted.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_forwarded_proto(mut self, trust: bool) -> Self {
        self.set_trust_forwarded_proto(trust);
        self
    }

    /// Enables or disables collapsing consecutive duplicate slashes (`"//"` -> `"/"`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether duplicate slashes are collapsed.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_collapse_duplicate_slashes(mut self, collapse: bool) -> Self {
        self.set_collapse_duplicate_slashes(collapse);
        self
    }

    /// Configures trailing-slash normalization (`Keep`, `Strip`, or `Enforce`) and its [`RewriteAction`].
    ///
    /// # Arguments
    ///
    /// - `TrailingSlashMode` - Desired trailing-slash policy.
    /// - `RewriteAction` - Whether normalization rewrites internally or redirects.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trailing_slash(mut self, mode: TrailingSlashMode, action: RewriteAction) -> Self {
        self.set_trailing_slash(mode)
            .set_normalization_action(action);
        self
    }

    /// Adds an `O(1)` exact-path internal rewrite rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Exact incoming path.
    /// - `T` - Rewritten internal path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_rewrite<F, T>(mut self, from: F, to: T) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_exact_rules().push(ExactRewriteRule {
            from: from.into(),
            to: to.into(),
            action: RewriteAction::InternalRewrite,
            preserve_query: true,
        });
        self
    }

    /// Adds an `O(1)` exact-path short-circuit HTTP redirect rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Exact incoming path.
    /// - `T` - Redirect destination path or URL.
    /// - `RedirectStatus` - Redirect HTTP status code.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exact_redirect<F, T>(mut self, from: F, to: T, status: RedirectStatus) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_exact_rules().push(ExactRewriteRule {
            from: from.into(),
            to: to.into(),
            action: RewriteAction::Redirect(status),
            preserve_query: true,
        });
        self
    }

    /// Adds a segment-bounded prefix strip rule (for example `"/api/v1"` strips `"/api/v1"` internally).
    ///
    /// # Arguments
    ///
    /// - `F` - Incoming path prefix to strip.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strip_prefix<F>(mut self, from: F) -> Self
    where
        F: Into<String>,
    {
        self.get_mut_prefix_rules().push(PrefixRewriteRule {
            from: from.into(),
            to: String::new(),
            action: RewriteAction::InternalRewrite,
            preserve_query: true,
        });
        self
    }

    /// Adds a segment-bounded prefix rewrite or redirect rule (`from` -> `to`).
    ///
    /// # Arguments
    ///
    /// - `F` - Incoming path prefix.
    /// - `T` - Replacement prefix.
    /// - `RewriteAction` - Internal rewrite or HTTP redirect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix_rule<F, T>(mut self, from: F, to: T, action: RewriteAction) -> Self
    where
        F: Into<String>,
        T: Into<String>,
    {
        self.get_mut_prefix_rules().push(PrefixRewriteRule {
            from: from.into(),
            to: to.into(),
            action,
            preserve_query: true,
        });
        self
    }

    /// Adds a regular-expression rewrite or redirect rule supporting capture replacements (`$1`, `$2`).
    ///
    /// # Arguments
    ///
    /// - `P` - Regular expression pattern.
    /// - `R` - Replacement template.
    /// - `RewriteAction` - Internal rewrite or HTTP redirect.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_regex_rule<P, R>(
        mut self,
        pattern: P,
        replacement: R,
        action: RewriteAction,
    ) -> Self
    where
        P: Into<String>,
        R: Into<String>,
    {
        self.get_mut_regex_rules().push(RegexRewriteRule {
            pattern: pattern.into(),
            replacement: replacement.into(),
            action,
            preserve_query: true,
        });
        self
    }
}

/// Inherent compilation and hot-path request evaluation for [`CompiledRewrite`].
impl CompiledRewrite {
    /// Compiles and validates `config` into `O(1)` zero-allocation hash tables and optimized matchers.
    ///
    /// # Arguments
    ///
    /// - `RewriteConfig` - Source rewrite configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, RewriteError>` - Compiled rewrite engine or validation/regex error.
    pub fn compile(config: RewriteConfig) -> Result<Self, RewriteError> {
        let canonical_host_lower: Option<String> = match config.try_get_canonical_host() {
            Some(host) => {
                let trimmed: &str = host.trim();
                if has_unsafe_header_chars(trimmed) {
                    return Err(RewriteError::UnsafeLocation(trimmed.to_owned()));
                }
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_ascii_lowercase())
                }
            }
            None => None,
        };
        let (canonical_https_origin, canonical_http_origin): (Option<String>, Option<String>) =
            match canonical_host_lower.as_deref() {
                Some(host) => {
                    let mut https_origin: String = String::with_capacity(
                        SCHEME_HTTPS.len() + SCHEME_SEPARATOR.len() + host.len(),
                    );
                    https_origin.push_str(SCHEME_HTTPS);
                    https_origin.push_str(SCHEME_SEPARATOR);
                    https_origin.push_str(host);
                    let mut http_origin: String = String::with_capacity(
                        SCHEME_HTTP.len() + SCHEME_SEPARATOR.len() + host.len(),
                    );
                    http_origin.push_str(SCHEME_HTTP);
                    http_origin.push_str(SCHEME_SEPARATOR);
                    http_origin.push_str(host);
                    (Some(https_origin), Some(http_origin))
                }
                None => (None, None),
            };
        let mut exact_map: FxHashMap<String, CompiledExactTarget> =
            HashMap::with_capacity_and_hasher(
                config.get_exact_rules().len(),
                BuildHasherDefault::default(),
            );
        let mut prebuilt_exact_wires: Vec<Vec<u8>> = Vec::new();
        let mut exact_min_len: usize = usize::MAX;
        let mut exact_max_len: usize = 0;
        let mut exact_len_mask: u64 = 0;
        let mut exact_non_root_min_len: usize = usize::MAX;
        let mut has_short_exact: bool = false;
        for rule in config.get_exact_rules() {
            let to_str: &str = rule.get_to();
            if has_unsafe_header_chars(to_str) {
                return Err(RewriteError::UnsafeLocation(to_str.to_owned()));
            }
            let from_bytes: &[u8] = rule.get_from().as_bytes();
            let from_len: usize = from_bytes.len();
            exact_min_len = exact_min_len.min(from_len);
            exact_max_len = exact_max_len.max(from_len);
            exact_len_mask |= 1u64 << from_len.min(63);
            if from_len < 2 {
                has_short_exact = true;
            } else {
                exact_non_root_min_len = exact_non_root_min_len.min(from_len);
            }
            let prebuilt_wire_idx: usize = match rule.get_action() {
                RewriteAction::Redirect(status) => {
                    match build_exact_redirect_wire(status, to_str) {
                        Some(wire) => {
                            let idx: usize = prebuilt_exact_wires.len();
                            prebuilt_exact_wires.push(wire);
                            idx
                        }
                        None => PREBUILT_WIRE_NONE,
                    }
                }
                RewriteAction::InternalRewrite => PREBUILT_WIRE_NONE,
            };
            exact_map.insert(
                rule.get_from().clone(),
                CompiledExactTarget {
                    has_query: to_str.as_bytes().contains(&BYTE_QUESTION),
                    to: to_str.to_owned(),
                    action: rule.get_action(),
                    preserve_query: rule.get_preserve_query(),
                    prebuilt_wire_idx,
                },
            );
        }
        let mut exact_mix_mask: [u64; 4] = [0u64; 4];
        for key in exact_map.keys() {
            let kb: &[u8] = key.as_bytes();
            if kb.len() >= 2 {
                let bit: usize = path_mix_bit(kb, exact_non_root_min_len);
                exact_mix_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let exact_small: Box<[(Box<str>, CompiledExactTarget)]> =
            if exact_map.len() <= EXACT_LINEAR_LIMIT {
                exact_map
                    .iter()
                    .map(|(k, v): (&String, &CompiledExactTarget)| {
                        (k.clone().into_boxed_str(), v.clone())
                    })
                    .collect::<Vec<(Box<str>, CompiledExactTarget)>>()
                    .into_boxed_slice()
            } else {
                Box::new([])
            };
        let mut prefix_rules: Vec<CompiledPrefixRule> =
            Vec::with_capacity(config.get_prefix_rules().len());
        let mut prefix_min_len: usize = usize::MAX;
        let mut prefix_non_root_min_len: usize = usize::MAX;
        let mut has_short_prefix: bool = false;
        for rule in config.get_prefix_rules() {
            let raw_to: &str = rule.get_to();
            if has_unsafe_header_chars(raw_to) {
                return Err(RewriteError::UnsafeLocation(raw_to.to_owned()));
            }
            let norm_from: String = normalize_rule_prefix(rule.get_from());
            if norm_from.is_empty() {
                continue;
            }
            prefix_min_len = prefix_min_len.min(norm_from.len());
            let first_byte: u8 = if norm_from.len() >= 2 && norm_from.as_bytes()[0] == BYTE_SLASH {
                prefix_non_root_min_len = prefix_non_root_min_len.min(norm_from.len());
                norm_from.as_bytes()[1]
            } else {
                has_short_prefix = true;
                0
            };
            let norm_to: String = if raw_to.is_empty() {
                String::new()
            } else {
                normalize_rule_prefix(raw_to)
            };
            let to_has_query: bool = norm_to.as_bytes().contains(&BYTE_QUESTION);
            prefix_rules.push(CompiledPrefixRule {
                from: norm_from,
                to: norm_to,
                first_byte,
                action: rule.get_action(),
                preserve_query: rule.get_preserve_query(),
                to_has_query,
            });
        }
        let mut prefix_mix_mask: [u64; 4] = [0u64; 4];
        for rule in &prefix_rules {
            let fb: &[u8] = rule.from.as_bytes();
            if fb.len() >= 2 && fb[0] == BYTE_SLASH {
                let bit: usize = path_mix_bit(fb, prefix_non_root_min_len);
                prefix_mix_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        prefix_rules.sort_by_key(|rule: &CompiledPrefixRule| Reverse(rule.from.len()));
        let mut prefix_fallback_rules: Vec<CompiledPrefixRule> = Vec::new();
        let prefix_by_segment: Option<FxHashMap<String, Vec<CompiledPrefixRule>>> =
            if prefix_rules.len() > PREFIX_INDEX_THRESHOLD {
                let mut by_seg: FxHashMap<String, Vec<CompiledPrefixRule>> =
                    HashMap::with_capacity_and_hasher(
                        prefix_rules.len(),
                        BuildHasherDefault::default(),
                    );
                for rule in &prefix_rules {
                    if let Some(seg) = first_path_segment(&rule.from) {
                        by_seg.entry(seg.to_owned()).or_default().push(rule.clone());
                    } else {
                        prefix_fallback_rules.push(rule.clone());
                    }
                }
                Some(by_seg)
            } else {
                None
            };
        let mut regex_rules: Vec<CompiledRegexRule> =
            Vec::with_capacity(config.get_regex_rules().len());
        let mut general_patterns: Vec<&str> = Vec::new();
        for rule in config.get_regex_rules() {
            let repl: &str = rule.get_replacement();
            if has_unsafe_header_chars(repl) {
                return Err(RewriteError::UnsafeLocation(repl.to_owned()));
            }
            let matcher: CompiledRegexMatcher =
                if let Some(fast) = try_compile_fast_regex(rule.get_pattern(), repl) {
                    fast
                } else {
                    let compiled_regex: Regex =
                        Regex::new(rule.get_pattern()).map_err(|e: Error| {
                            RewriteError::InvalidRegex {
                                pattern: rule.get_pattern().clone(),
                                message: e.to_string(),
                            }
                        })?;
                    general_patterns.push(rule.get_pattern().as_str());
                    CompiledRegexMatcher::General {
                        regex: compiled_regex,
                        replacement: repl.to_owned(),
                        has_expand: repl.as_bytes().contains(&BYTE_DOLLAR),
                    }
                };
            regex_rules.push(CompiledRegexRule {
                matcher,
                action: rule.get_action(),
                preserve_query: rule.get_preserve_query(),
            });
        }
        let mut regex_all_prefixed: bool = !regex_rules.is_empty();
        let mut regex_min_len: usize = usize::MAX;
        let mut regex_lits: Vec<&[u8]> = Vec::with_capacity(regex_rules.len());
        for rule in &regex_rules {
            let lit: Option<&str> = match &rule.matcher {
                CompiledRegexMatcher::ExactLiteral { needle, .. } => Some(needle.as_str()),
                CompiledRegexMatcher::PrefixSuffixCapture { prefix, .. } => Some(prefix.as_str()),
                CompiledRegexMatcher::General { .. } => None,
            };
            if let Some(p) = lit
                && p.len() >= 2
                && p.as_bytes()[0] == BYTE_SLASH
            {
                regex_min_len = regex_min_len.min(p.len());
                regex_lits.push(p.as_bytes());
            } else {
                regex_all_prefixed = false;
                break;
            }
        }
        let mut regex_prefix_mask: [u64; 4] = [0u64; 4];
        if regex_all_prefixed {
            for pb in regex_lits {
                let bit: usize = path_mix_bit(pb, regex_min_len);
                regex_prefix_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let general_regex_set: Option<RegexSet> = if general_patterns.len() >= 2 {
            RegexSet::new(&general_patterns).ok()
        } else {
            None
        };
        Ok(Self {
            config,
            canonical_host_lower,
            canonical_https_origin,
            canonical_http_origin,
            exact_min_len,
            exact_max_len,
            exact_len_mask,
            exact_mix_mask,
            exact_non_root_min_len,
            has_short_exact,
            exact_small,
            exact_map,
            prebuilt_exact_wires: prebuilt_exact_wires.into_boxed_slice(),
            prefix_min_len,
            prefix_mix_mask,
            prefix_non_root_min_len,
            has_short_prefix,
            prefix_rules,
            prefix_by_segment,
            prefix_fallback_rules,
            regex_rules,
            regex_all_prefixed,
            regex_prefix_mask,
            regex_min_len,
            general_regex_set,
        })
    }

    /// Looks up the longest matching segment-bounded prefix rule using 1-byte gating or `O(1)` segment indexing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming path.
    ///
    /// # Returns
    ///
    /// - `Option<(&CompiledPrefixRule, usize)>` - Matched prefix rule and remaining suffix start byte offset, if any.
    #[inline]
    fn match_prefix_rules(&self, working_path: &str) -> Option<(&CompiledPrefixRule, usize)> {
        let Self {
            prefix_min_len,
            prefix_mix_mask,
            prefix_non_root_min_len,
            has_short_prefix,
            prefix_rules,
            prefix_by_segment,
            prefix_fallback_rules,
            ..
        } = self;
        let path_len: usize = working_path.len();
        if prefix_rules.is_empty()
            || path_len < *prefix_min_len
            || !path_mix_may_match(
                working_path.as_bytes(),
                prefix_mix_mask,
                *prefix_non_root_min_len,
                *has_short_prefix,
            )
        {
            return None;
        }
        if let Some(by_seg) = prefix_by_segment {
            if let Some(seg) = first_path_segment(working_path)
                && let Some(bucket) = by_seg.get(seg)
            {
                for rule in bucket {
                    if let Some(rest) = strip_prefix_segment(working_path, &rule.from) {
                        return Some((rule, path_len - rest.len()));
                    }
                }
            }
            for rule in prefix_fallback_rules {
                if let Some(rest) = strip_prefix_segment(working_path, &rule.from) {
                    return Some((rule, path_len - rest.len()));
                }
            }
            return None;
        }
        let path_second: u8 = if path_len >= 2 && working_path.as_bytes()[0] == BYTE_SLASH {
            working_path.as_bytes()[1]
        } else {
            0
        };
        for rule in prefix_rules {
            if rule.first_byte != 0 && rule.first_byte != path_second {
                continue;
            }
            if let Some(rest) = strip_prefix_segment(working_path, &rule.from) {
                return Some((rule, path_len - rest.len()));
            }
        }
        None
    }

    /// Looks up an exact-path rule using 64-bit length mask, 256-bit mixed mask, and linear/hash dispatch.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledExactTarget>` - Matching exact rule target, if present.
    #[inline(always)]
    fn lookup_exact(&self, working_path: &str) -> Option<&CompiledExactTarget> {
        let Self {
            exact_min_len,
            exact_max_len,
            exact_len_mask,
            exact_mix_mask,
            exact_non_root_min_len,
            has_short_exact,
            exact_small,
            exact_map,
            ..
        } = self;
        let path_len: usize = working_path.len();
        if exact_map.is_empty()
            || (*exact_len_mask & (1u64 << path_len.min(63))) == 0
            || path_len < *exact_min_len
            || path_len > *exact_max_len
            || !path_mix_may_match(
                working_path.as_bytes(),
                exact_mix_mask,
                *exact_non_root_min_len,
                *has_short_exact,
            )
        {
            return None;
        }
        if !exact_small.is_empty() {
            let wb: &[u8] = working_path.as_bytes();
            for (k, target) in exact_small.iter() {
                if k.len() == path_len && k.as_bytes() == wb {
                    return Some(target);
                }
            }
            return None;
        }
        exact_map.get(working_path)
    }

    /// Reports whether `ctx` is eligible for zero-copy HTTP/1.1 fast-wire redirect emission.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when direct HTTP/1.1 redirect framing is safe.
    #[inline(always)]
    fn can_fast_wire_redirect(ctx: &Context) -> bool {
        let resp: &Response = ctx.get_response();
        ctx.get_request().get_version().is_http1_1()
            && resp.get_version().is_http1_1()
            && resp.get_headers().is_empty()
            && (resp.get_reason_phrase().is_empty() || resp.get_reason_phrase().as_str() == OK)
    }

    /// Returns the source [`RewriteConfig`].
    ///
    /// # Returns
    ///
    /// - `&RewriteConfig` - Active configuration.
    #[inline]
    pub fn get_config(&self) -> &RewriteConfig {
        let Self { config, .. } = self;
        config
    }

    /// Evaluates regex rules using fast matchers and an optional combined `RegexSet` prefilter.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized working path.
    ///
    /// # Returns
    ///
    /// - `Option<(String, RewriteAction, bool)>` - Matched replacement, action, and query preservation flag.
    #[inline]
    fn match_regex_rules(&self, working_path: &str) -> Option<(String, RewriteAction, bool)> {
        let Self {
            regex_rules,
            regex_all_prefixed,
            regex_prefix_mask,
            regex_min_len,
            general_regex_set,
            ..
        } = self;
        if *regex_all_prefixed
            && !path_mix_may_match(
                working_path.as_bytes(),
                regex_prefix_mask,
                *regex_min_len,
                false,
            )
        {
            return None;
        }
        let mut general_checked: bool = false;
        let mut general_any_match: bool = true;
        for rule in regex_rules {
            if matches!(rule.matcher, CompiledRegexMatcher::General { .. }) {
                if !general_checked {
                    general_checked = true;
                    if let Some(set) = general_regex_set {
                        general_any_match = set.is_match(working_path);
                    }
                }
                if !general_any_match {
                    continue;
                }
            }
            if let Some(replaced) = match_compiled_regex(&rule.matcher, working_path) {
                return Some((replaced, rule.action, rule.preserve_query));
            }
        }
        None
    }

    /// Evaluates canonical host/HTTPS, path normalization, exact, prefix, and regex rules against `ctx`.
    ///
    /// On an internal rewrite, updates `ctx.get_mut_request().set_path(...)` and stores the original
    /// path under [`ATTR_ORIGINAL_PATH`]. On a redirect, populates `ctx.get_mut_response()` with the
    /// redirect status code and sanitized `Location` header.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `RewriteOutcome` - Whether the request was unchanged, rewritten internally, or redirected.
    pub fn apply(&self, ctx: &mut Context) -> RewriteOutcome {
        let Self {
            config,
            canonical_host_lower,
            canonical_https_origin,
            canonical_http_origin,
            regex_rules,
            ..
        } = self;
        let force_https: bool = config.get_force_https();
        if force_https || canonical_host_lower.is_some() {
            let headers: &RequestHeaders = ctx.get_request().get_headers();
            let mut req_https: Option<bool> = None;
            let needs_https: bool = if force_https {
                let is_https: bool = is_request_https(headers, config.get_trust_forwarded_proto());
                req_https = Some(is_https);
                !is_https
            } else {
                false
            };
            let req_host_ref: Option<&str> = if canonical_host_lower.is_some() || needs_https {
                find_header_back_ref(headers, HOST)
            } else {
                None
            };
            let needs_host_redirect: bool = match (canonical_host_lower.as_deref(), req_host_ref) {
                (Some(canonical), Some(incoming)) => !host_matches_canonical(incoming, canonical),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if needs_https || needs_host_redirect {
                let is_https: bool = match req_https {
                    Some(v) => v,
                    None => is_request_https(headers, config.get_trust_forwarded_proto()),
                };
                let use_https: bool = force_https || is_https;
                let prebuilt_origin: Option<&str> = if use_https {
                    canonical_https_origin.as_deref()
                } else {
                    canonical_http_origin.as_deref()
                };
                let raw_path: &str = ctx.get_request().get_path();
                let mut location: Option<String> = None;
                if let Some(origin) = prebuilt_origin {
                    let mut loc: String = String::with_capacity(origin.len() + raw_path.len() + 16);
                    loc.push_str(origin);
                    loc.push_str(raw_path);
                    location = Some(loc);
                } else if let Some(host) = req_host_ref
                    && !host.is_empty()
                    && !has_unsafe_header_chars(host)
                {
                    let mut loc: String = String::with_capacity(
                        SCHEME_HTTPS.len()
                            + SCHEME_SEPARATOR.len()
                            + host.len()
                            + raw_path.len()
                            + 16,
                    );
                    loc.push_str(SCHEME_HTTPS);
                    loc.push_str(SCHEME_SEPARATOR);
                    loc.push_str(host);
                    loc.push_str(raw_path);
                    location = Some(loc);
                }
                if let Some(mut final_loc) = location {
                    append_query_from_ctx(&mut final_loc, ctx, true, false);
                    let status_code: usize = config.get_canonical_redirect_status().code();
                    let resp: &mut Response = ctx.get_mut_response();
                    resp.set_status_code(status_code)
                        .set_header(LOCATION, &final_loc)
                        .set_body(Vec::new());
                    return RewriteOutcome::Redirected {
                        status_code,
                        location: final_loc,
                    };
                }
            }
        }
        let original_path: &str = ctx.get_request().get_path();
        let after_slash: Cow<'_, str> = if config.get_collapse_duplicate_slashes() {
            collapse_slashes(original_path)
        } else {
            Cow::Borrowed(original_path)
        };
        let slash_collapsed: bool = matches!(after_slash, Cow::Owned(_));
        let (normalized_path, trailing_changed): (Cow<'_, str>, bool) =
            normalize_trailing_slash_borrowed(after_slash, config.get_trailing_slash());
        let normalized_changed: bool = slash_collapsed || trailing_changed;
        if normalized_changed
            && let RewriteAction::Redirect(status) = config.get_normalization_action()
        {
            let mut location: String = normalized_path.into_owned();
            if !has_unsafe_header_chars(&location) {
                let has_q: bool = location.as_bytes().contains(&BYTE_QUESTION);
                append_query_from_ctx(&mut location, ctx, true, has_q);
                let status_code: usize = status.code();
                ctx.get_mut_response()
                    .set_status_code(status_code)
                    .set_header(LOCATION, &location)
                    .set_body(Vec::new());
                return RewriteOutcome::Redirected {
                    status_code,
                    location,
                };
            }
            return RewriteOutcome::Unchanged;
        }
        let working_path: &str = normalized_path.as_ref();
        if let Some(hit) = self.lookup_exact(working_path) {
            match hit.action {
                RewriteAction::Redirect(status) => {
                    let location: String =
                        clone_with_query_from_ctx(&hit.to, ctx, hit.preserve_query, hit.has_query);
                    let status_code: usize = status.code();
                    ctx.get_mut_response()
                        .set_status_code(status_code)
                        .set_header(LOCATION, &location)
                        .set_body(Vec::new());
                    return RewriteOutcome::Redirected {
                        status_code,
                        location,
                    };
                }
                RewriteAction::InternalRewrite => {
                    let target: String = hit.to.clone();
                    apply_internal_rewrite_copy(ctx, &target);
                    return RewriteOutcome::Rewritten(target);
                }
            }
        }
        let mut matched: Option<(String, RewriteAction, bool, bool)> = None;
        if let Some((rule, rest_start)) = self.match_prefix_rules(working_path) {
            let rest: &str = &working_path[rest_start..];
            let replaced: String = join_prefix_replacement(&rule.to, rest);
            let has_q: bool = matches!(rule.action, RewriteAction::Redirect(_))
                && (rule.to_has_query || rest.as_bytes().contains(&BYTE_QUESTION));
            matched = Some((replaced, rule.action, rule.preserve_query, has_q));
        }
        if matched.is_none()
            && !regex_rules.is_empty()
            && let Some((replaced, action, preserve_query)) = self.match_regex_rules(working_path)
        {
            let has_q: bool = matches!(action, RewriteAction::Redirect(_))
                && replaced.as_bytes().contains(&BYTE_QUESTION);
            matched = Some((replaced, action, preserve_query, has_q));
        }
        if let Some((mut target, action, preserve_query, has_q)) = matched {
            match action {
                RewriteAction::Redirect(status) => {
                    if has_unsafe_header_chars(&target) {
                        return RewriteOutcome::Unchanged;
                    }
                    append_query_from_ctx(&mut target, ctx, preserve_query, has_q);
                    let status_code: usize = status.code();
                    ctx.get_mut_response()
                        .set_status_code(status_code)
                        .set_header(LOCATION, &target)
                        .set_body(Vec::new());
                    return RewriteOutcome::Redirected {
                        status_code,
                        location: target,
                    };
                }
                RewriteAction::InternalRewrite => {
                    apply_internal_rewrite_copy(ctx, &target);
                    return RewriteOutcome::Rewritten(target);
                }
            }
        }
        if normalized_changed {
            let new_path: String = normalized_path.into_owned();
            apply_internal_rewrite_copy(ctx, &new_path);
            return RewriteOutcome::Rewritten(new_path);
        }
        RewriteOutcome::Unchanged
    }

    /// Evaluates rewrite rules synchronously in one pass, applying internal rewrites or returning a prepared redirect.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<PendingRedirect>` - `Some(redirect)` ready to send on wire, or `None` to continue pipeline.
    #[inline]
    pub(crate) fn evaluate_hook_sync(&self, ctx: &mut Context) -> Option<PendingRedirect> {
        let Self {
            config,
            canonical_host_lower,
            canonical_https_origin,
            canonical_http_origin,
            regex_rules,
            ..
        } = self;
        let force_https: bool = config.get_force_https();
        if force_https || canonical_host_lower.is_some() {
            let headers: &RequestHeaders = ctx.get_request().get_headers();
            let mut req_https: Option<bool> = None;
            let needs_https: bool = if force_https {
                let is_https: bool = is_request_https(headers, config.get_trust_forwarded_proto());
                req_https = Some(is_https);
                !is_https
            } else {
                false
            };
            let req_host_ref: Option<&str> = if canonical_host_lower.is_some() || needs_https {
                find_header_back_ref(headers, HOST)
            } else {
                None
            };
            let needs_host_redirect: bool = match (canonical_host_lower.as_deref(), req_host_ref) {
                (Some(canonical), Some(incoming)) => !host_matches_canonical(incoming, canonical),
                (Some(_), None) => true,
                (None, _) => false,
            };
            if needs_https || needs_host_redirect {
                let can_fast_wire: bool = Self::can_fast_wire_redirect(ctx);
                let is_https: bool = match req_https {
                    Some(v) => v,
                    None => is_request_https(headers, config.get_trust_forwarded_proto()),
                };
                let use_https: bool = force_https || is_https;
                let status: RedirectStatus = config.get_canonical_redirect_status();
                let prebuilt_origin: Option<&str> = if use_https {
                    canonical_https_origin.as_deref()
                } else {
                    canonical_http_origin.as_deref()
                };
                if can_fast_wire {
                    let raw_path: &str = ctx.get_request().get_path();
                    let wire_prefix: &[u8] = redirect_wire_prefix(status);
                    let mut stack: [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP] =
                        [const { MaybeUninit::uninit() }; REDIRECT_WIRE_STACK_CAP];
                    let stack_ptr: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                    let mut pos: usize = wire_prefix.len();
                    let host_ok: bool = if let Some(origin) = prebuilt_origin {
                        let ob: &[u8] = origin.as_bytes();
                        let pb: &[u8] = raw_path.as_bytes();
                        if pos + ob.len() + pb.len() + WIRE_HEADER_END.len()
                            <= REDIRECT_WIRE_STACK_CAP
                        {
                            unsafe {
                                copy_nonoverlapping(wire_prefix.as_ptr(), stack_ptr, pos);
                                copy_nonoverlapping(ob.as_ptr(), stack_ptr.add(pos), ob.len());
                                pos += ob.len();
                                copy_nonoverlapping(pb.as_ptr(), stack_ptr.add(pos), pb.len());
                                pos += pb.len();
                            }
                            true
                        } else {
                            false
                        }
                    } else if let Some(host) = req_host_ref
                        && !host.is_empty()
                        && !has_unsafe_header_chars(host)
                    {
                        let scheme: &[u8] = SCHEME_HTTPS.as_bytes();
                        let sep: &[u8] = SCHEME_SEPARATOR.as_bytes();
                        let hb: &[u8] = host.as_bytes();
                        let pb: &[u8] = raw_path.as_bytes();
                        if pos
                            + scheme.len()
                            + sep.len()
                            + hb.len()
                            + pb.len()
                            + WIRE_HEADER_END.len()
                            <= REDIRECT_WIRE_STACK_CAP
                        {
                            unsafe {
                                copy_nonoverlapping(wire_prefix.as_ptr(), stack_ptr, pos);
                                copy_nonoverlapping(
                                    scheme.as_ptr(),
                                    stack_ptr.add(pos),
                                    scheme.len(),
                                );
                                pos += scheme.len();
                                copy_nonoverlapping(sep.as_ptr(), stack_ptr.add(pos), sep.len());
                                pos += sep.len();
                                copy_nonoverlapping(hb.as_ptr(), stack_ptr.add(pos), hb.len());
                                pos += hb.len();
                                copy_nonoverlapping(pb.as_ptr(), stack_ptr.add(pos), pb.len());
                                pos += pb.len();
                            }
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    if host_ok {
                        let q_limit: usize = REDIRECT_WIRE_STACK_CAP - WIRE_HEADER_END.len();
                        let q_slice: &mut [u8] =
                            unsafe { from_raw_parts_mut(stack_ptr.add(pos), q_limit - pos) };
                        if let Some(q_written) =
                            write_query_bytes_from_ctx(q_slice, 0, ctx, true, false)
                        {
                            let end_q: usize = pos + q_written;
                            let val_slice: &[u8] = unsafe {
                                from_raw_parts(
                                    stack_ptr.add(wire_prefix.len()).cast_const(),
                                    end_q - wire_prefix.len(),
                                )
                            };
                            if is_valid_wire_header_value_bytes(val_slice) {
                                let total: usize = end_q + WIRE_HEADER_END.len();
                                unsafe {
                                    copy_nonoverlapping(
                                        WIRE_HEADER_END.as_ptr(),
                                        stack_ptr.add(end_q),
                                        WIRE_HEADER_END.len(),
                                    );
                                    let out_slice: &[u8] =
                                        from_raw_parts(stack_ptr.cast_const(), total);
                                    return Some(PendingRedirect::Wire(out_slice.to_vec()));
                                }
                            }
                        }
                    }
                }
                if matches!(self.apply(ctx), RewriteOutcome::Redirected { .. }) {
                    let wire: Vec<u8> = ctx.get_mut_response().build();
                    return Some(PendingRedirect::Wire(wire));
                }
                return None;
            }
        }
        let original_path: &str = ctx.get_request().get_path();
        let original_bytes: &[u8] = original_path.as_bytes();
        let first_dup: usize =
            if config.get_collapse_duplicate_slashes() && original_bytes.len() >= 2 {
                find_first_dup_slash_simd(original_bytes)
            } else {
                original_bytes.len()
            };
        let slash_collapsed: bool = first_dup < original_bytes.len();
        let mut slash_stack: [MaybeUninit<u8>; STACK_PATH_CAP] =
            [const { MaybeUninit::uninit() }; STACK_PATH_CAP];
        let after_slash: Cow<'_, str> = if slash_collapsed {
            collapse_slashes_from_dup(original_path, first_dup, &mut slash_stack)
        } else {
            Cow::Borrowed(original_path)
        };
        let (normalized_path, trailing_changed): (Cow<'_, str>, bool) =
            normalize_trailing_slash_borrowed(after_slash, config.get_trailing_slash());
        let normalized_changed: bool = slash_collapsed || trailing_changed;
        if normalized_changed
            && let RewriteAction::Redirect(status) = config.get_normalization_action()
        {
            if has_unsafe_header_chars(normalized_path.as_ref()) {
                return None;
            }
            let can_fast_wire: bool = Self::can_fast_wire_redirect(ctx);
            let has_q: bool = normalized_path.as_bytes().contains(&BYTE_QUESTION);
            let target_owned: String = normalized_path.into_owned();
            return Some(Self::build_redirect_pending(
                ctx,
                status,
                target_owned,
                true,
                has_q,
                can_fast_wire,
            ));
        }
        let working_path: &str = normalized_path.as_ref();
        if let Some(hit) = self.lookup_exact(working_path) {
            return match hit.action {
                RewriteAction::Redirect(status) => {
                    let can_fast_wire: bool = Self::can_fast_wire_redirect(ctx);
                    if can_fast_wire
                        && hit.prebuilt_wire_idx != PREBUILT_WIRE_NONE
                        && !has_query_to_append(ctx, hit.preserve_query, hit.has_query)
                    {
                        return Some(PendingRedirect::PrebuiltExact(hit.prebuilt_wire_idx));
                    }
                    Some(Self::build_redirect_pending_borrowed(
                        ctx,
                        status,
                        &hit.to,
                        hit.preserve_query,
                        hit.has_query,
                        can_fast_wire,
                    ))
                }
                RewriteAction::InternalRewrite => {
                    apply_internal_rewrite_copy(ctx, &hit.to);
                    None
                }
            };
        }
        let mut matched: Option<(String, RewriteAction, bool, bool)> = None;
        if let Some((rule, rest_start)) = self.match_prefix_rules(working_path) {
            if !normalized_changed && matches!(rule.action, RewriteAction::InternalRewrite) {
                let to_str: &str = &rule.to;
                apply_internal_rewrite_with(ctx, |old: &str, dst: &mut String| {
                    let rest: &str = &old[rest_start..];
                    if to_str.is_empty() && rest.is_empty() {
                        dst.push('/');
                    } else {
                        dst.reserve(to_str.len() + rest.len());
                        dst.push_str(to_str);
                        dst.push_str(rest);
                    }
                });
                return None;
            }
            let rest: &str = &working_path[rest_start..];
            let replaced: String = join_prefix_replacement(&rule.to, rest);
            let has_q: bool = matches!(rule.action, RewriteAction::Redirect(_))
                && (rule.to_has_query || rest.as_bytes().contains(&BYTE_QUESTION));
            matched = Some((replaced, rule.action, rule.preserve_query, has_q));
        }
        if matched.is_none() && !regex_rules.is_empty() {
            let Self {
                regex_all_prefixed,
                regex_prefix_mask,
                regex_min_len,
                general_regex_set,
                ..
            } = self;
            if !*regex_all_prefixed
                || path_mix_may_match(
                    working_path.as_bytes(),
                    regex_prefix_mask,
                    *regex_min_len,
                    false,
                )
            {
                let mut general_checked: bool = false;
                let mut general_any_match: bool = true;
                for rule in regex_rules {
                    match &rule.matcher {
                        CompiledRegexMatcher::ExactLiteral {
                            needle,
                            replacement,
                        } => {
                            if working_path == needle.as_str() {
                                if matches!(rule.action, RewriteAction::InternalRewrite) {
                                    apply_internal_rewrite_copy(ctx, replacement);
                                    return None;
                                }
                                let has_q: bool = replacement.as_bytes().contains(&BYTE_QUESTION);
                                matched = Some((
                                    replacement.clone(),
                                    rule.action,
                                    rule.preserve_query,
                                    has_q,
                                ));
                                break;
                            }
                        }
                        CompiledRegexMatcher::PrefixSuffixCapture {
                            prefix,
                            suffix,
                            kind,
                            repl_prefix,
                            repl_suffix,
                        } => {
                            if working_path.len() >= prefix.len() + suffix.len()
                                && let Some(after_prefix) =
                                    working_path.strip_prefix(prefix.as_str())
                                && let Some(captured) = after_prefix.strip_suffix(suffix.as_str())
                                && matches_capture_kind(captured, *kind)
                            {
                                if !normalized_changed
                                    && matches!(rule.action, RewriteAction::InternalRewrite)
                                {
                                    let cap_start: usize = prefix.len();
                                    let cap_end: usize = cap_start + captured.len();
                                    let rp: &str = repl_prefix.as_str();
                                    let rs: &str = repl_suffix.as_str();
                                    apply_internal_rewrite_with(
                                        ctx,
                                        |old: &str, dst: &mut String| {
                                            let cap: &str = &old[cap_start..cap_end];
                                            dst.reserve(rp.len() + cap.len() + rs.len());
                                            dst.push_str(rp);
                                            dst.push_str(cap);
                                            dst.push_str(rs);
                                        },
                                    );
                                    return None;
                                }
                                let mut out: String = String::with_capacity(
                                    repl_prefix.len() + captured.len() + repl_suffix.len(),
                                );
                                out.push_str(repl_prefix);
                                out.push_str(captured);
                                out.push_str(repl_suffix);
                                let has_q: bool = matches!(rule.action, RewriteAction::Redirect(_))
                                    && out.as_bytes().contains(&BYTE_QUESTION);
                                matched = Some((out, rule.action, rule.preserve_query, has_q));
                                break;
                            }
                        }
                        CompiledRegexMatcher::General { .. } => {
                            if !general_checked {
                                general_checked = true;
                                if let Some(set) = general_regex_set {
                                    general_any_match = set.is_match(working_path);
                                }
                            }
                            if !general_any_match {
                                continue;
                            }
                            if let Some(replaced) =
                                match_compiled_regex(&rule.matcher, working_path)
                            {
                                let has_q: bool = matches!(rule.action, RewriteAction::Redirect(_))
                                    && replaced.as_bytes().contains(&BYTE_QUESTION);
                                matched = Some((replaced, rule.action, rule.preserve_query, has_q));
                                break;
                            }
                        }
                    }
                }
            }
        }
        if let Some((target, action, preserve_query, has_q)) = matched {
            return match action {
                RewriteAction::Redirect(status) => {
                    if has_unsafe_header_chars(&target) {
                        return None;
                    }
                    let can_fast_wire: bool = Self::can_fast_wire_redirect(ctx);
                    Some(Self::build_redirect_pending(
                        ctx,
                        status,
                        target,
                        preserve_query,
                        has_q,
                        can_fast_wire,
                    ))
                }
                RewriteAction::InternalRewrite => {
                    apply_internal_rewrite_owned(ctx, target);
                    None
                }
            };
        }
        if normalized_changed {
            if slash_collapsed {
                match normalized_path {
                    Cow::Borrowed(s) => {
                        let s_len: usize = s.len();
                        let s_ptr: *const u8 = s.as_ptr();
                        // SAFETY: `s` borrows from `slash_stack`, which outlives `apply_internal_rewrite_copy`.
                        let stack_copy: &str =
                            unsafe { from_utf8_unchecked(from_raw_parts(s_ptr, s_len)) };
                        apply_internal_rewrite_copy(ctx, stack_copy);
                    }
                    Cow::Owned(new_path) => {
                        apply_internal_rewrite_owned(ctx, new_path);
                    }
                }
            } else {
                let new_len: usize = normalized_path.len();
                let is_append: bool = new_len > original_bytes.len();
                apply_internal_rewrite_with(ctx, |old: &str, dst: &mut String| {
                    if is_append {
                        dst.reserve(old.len() + 1);
                        dst.push_str(old);
                        dst.push('/');
                    } else {
                        dst.push_str(&old[..new_len]);
                    }
                });
            }
        }
        None
    }

    /// Sends a prepared [`PendingRedirect`] onto `stream` without holding large stack buffers across `.await`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `PendingRedirect` - Prepared redirect wire or prebuilt exact index.
    #[inline]
    pub(crate) async fn send_pending_redirect(
        &self,
        stream: &mut Stream,
        pending: PendingRedirect,
    ) {
        let Self {
            prebuilt_exact_wires,
            ..
        } = self;
        match pending {
            PendingRedirect::PrebuiltExact(idx) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(&prebuilt_exact_wires[idx]).await;
            }
            PendingRedirect::Wire(wire) => {
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            }
        }
    }

    /// Evaluates rewrite rules for [`RewriteHook`] without cloning discarded outcome strings and sends redirects directly on HTTP/1.1.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` when a redirect was sent; `Status::Continue` otherwise.
    #[inline]
    pub(crate) async fn apply_and_send_hook(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if let Some(pending) = self.evaluate_hook_sync(ctx) {
            self.send_pending_redirect(stream, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }

    /// Formats an HTTP/1.1 redirect wire response into an uninitialized stack buffer with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    /// - `RedirectStatus` - Redirect HTTP status code.
    /// - `&str` - Validated base redirect location.
    /// - `bool` - Whether to append incoming query parameters.
    /// - `bool` - Whether `base_location` already contains `'?'`.
    /// - `&mut [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP]` - Uninitialized destination stack wire buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Total wire bytes written when it fits in `stack`.
    #[inline]
    fn format_redirect_wire_stack(
        ctx: &Context,
        status: RedirectStatus,
        base_location: &str,
        preserve_query: bool,
        target_has_query: bool,
        stack: &mut [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP],
    ) -> Option<usize> {
        let wire_prefix: &[u8] = redirect_wire_prefix(status);
        let loc_bytes: &[u8] = base_location.as_bytes();
        let prefix_total: usize = wire_prefix.len() + loc_bytes.len();
        if prefix_total + WIRE_HEADER_END.len() > REDIRECT_WIRE_STACK_CAP {
            return None;
        }
        let stack_ptr: *mut u8 = stack.as_mut_ptr().cast::<u8>();
        unsafe {
            copy_nonoverlapping(wire_prefix.as_ptr(), stack_ptr, wire_prefix.len());
            copy_nonoverlapping(
                loc_bytes.as_ptr(),
                stack_ptr.add(wire_prefix.len()),
                loc_bytes.len(),
            );
        }
        let q_limit: usize = REDIRECT_WIRE_STACK_CAP - WIRE_HEADER_END.len();
        let q_slice: &mut [u8] =
            unsafe { from_raw_parts_mut(stack_ptr.add(prefix_total), q_limit - prefix_total) };
        let q_written: usize =
            write_query_bytes_from_ctx(q_slice, 0, ctx, preserve_query, target_has_query)?;
        let end_q: usize = prefix_total + q_written;
        let val_slice: &[u8] = unsafe {
            from_raw_parts(
                stack_ptr.add(wire_prefix.len()).cast_const(),
                end_q - wire_prefix.len(),
            )
        };
        if !is_valid_wire_header_value_bytes(val_slice) {
            return None;
        }
        let total: usize = end_q + WIRE_HEADER_END.len();
        unsafe {
            copy_nonoverlapping(
                WIRE_HEADER_END.as_ptr(),
                stack_ptr.add(end_q),
                WIRE_HEADER_END.len(),
            );
        }
        Some(total)
    }

    /// Builds a [`PendingRedirect`] from an owned base location using stack fast-wire or [`Response::build`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `RedirectStatus` - Redirect HTTP status code.
    /// - `String` - Owned base redirect location.
    /// - `bool` - Whether to append incoming query parameters.
    /// - `bool` - Whether `location` already contains `'?'`.
    /// - `bool` - Whether HTTP/1.1 fast-wire framing is eligible.
    ///
    /// # Returns
    ///
    /// - `PendingRedirect` - Serialized redirect wire bytes.
    #[inline]
    fn build_redirect_pending(
        ctx: &mut Context,
        status: RedirectStatus,
        mut location: String,
        preserve_query: bool,
        target_has_query: bool,
        can_fast_wire: bool,
    ) -> PendingRedirect {
        if can_fast_wire {
            let mut stack: [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP] =
                [const { MaybeUninit::uninit() }; REDIRECT_WIRE_STACK_CAP];
            if let Some(total) = Self::format_redirect_wire_stack(
                ctx,
                status,
                &location,
                preserve_query,
                target_has_query,
                &mut stack,
            ) {
                let slice: &[u8] = unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), total) };
                return PendingRedirect::Wire(slice.to_vec());
            }
        }
        append_query_from_ctx(&mut location, ctx, preserve_query, target_has_query);
        let status_code: usize = status.code();
        ctx.get_mut_response()
            .set_status_code(status_code)
            .set_header(LOCATION, &location)
            .set_body(Vec::new());
        PendingRedirect::Wire(ctx.get_mut_response().build())
    }

    /// Builds a [`PendingRedirect`] from a borrowed base location without allocating `String` on the fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request/response context.
    /// - `RedirectStatus` - Redirect HTTP status code.
    /// - `&str` - Borrowed base redirect location.
    /// - `bool` - Whether to append incoming query parameters.
    /// - `bool` - Whether `base_location` already contains `'?'`.
    /// - `bool` - Whether HTTP/1.1 fast-wire framing is eligible.
    ///
    /// # Returns
    ///
    /// - `PendingRedirect` - Serialized redirect wire bytes.
    #[inline]
    fn build_redirect_pending_borrowed(
        ctx: &mut Context,
        status: RedirectStatus,
        base_location: &str,
        preserve_query: bool,
        target_has_query: bool,
        can_fast_wire: bool,
    ) -> PendingRedirect {
        if can_fast_wire {
            let mut stack: [MaybeUninit<u8>; REDIRECT_WIRE_STACK_CAP] =
                [const { MaybeUninit::uninit() }; REDIRECT_WIRE_STACK_CAP];
            if let Some(total) = Self::format_redirect_wire_stack(
                ctx,
                status,
                base_location,
                preserve_query,
                target_has_query,
                &mut stack,
            ) {
                let slice: &[u8] = unsafe { from_raw_parts(stack.as_ptr().cast::<u8>(), total) };
                return PendingRedirect::Wire(slice.to_vec());
            }
        }
        Self::build_redirect_pending(
            ctx,
            status,
            base_location.to_owned(),
            preserve_query,
            target_has_query,
            false,
        )
    }
}

/// Process-wide singleton management for [`RewritePlugin`].
impl RewritePlugin {
    /// Compiles `config` and initializes the global [`RewritePlugin`] once.
    ///
    /// # Arguments
    ///
    /// - `RewriteConfig` - Rewrite and redirect configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, RewriteError>` - Reference to the initialized global plugin or compilation error.
    pub fn init(config: RewriteConfig) -> Result<&'static Self, RewriteError> {
        let compiled: CompiledRewrite = CompiledRewrite::compile(config)?;
        Ok(REWRITE_PLUGIN.get_or_init(|| Self { compiled }))
    }

    /// Returns the initialized global [`RewritePlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        REWRITE_PLUGIN.get()
    }

    /// Returns the compiled [`CompiledRewrite`] engine.
    ///
    /// # Returns
    ///
    /// - `&CompiledRewrite` - Precompiled rewrite engine.
    #[inline]
    pub fn get_compiled(&self) -> &CompiledRewrite {
        let Self { compiled } = self;
        compiled
    }
}

/// Implements [`ServerHook`] for [`RewriteHook`].
impl ServerHook for RewriteHook {
    /// Constructs a per-request [`RewriteHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Applies rewrite/redirect rules, flushing any stashed redirect from `try_handle_sync` without re-evaluating rules.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending redirect bytes; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = RewritePlugin::get() else {
            return Status::Continue;
        };
        let compiled: &CompiledRewrite = plugin.get_compiled();
        if let Some(pending) = take_pending_redirect(ctx) {
            compiled.send_pending_redirect(stream, pending).await;
            return Status::Reject;
        }
        compiled.apply_and_send_hook(stream, ctx).await
    }

    /// Synchronous fast path avoiding future construction on unchanged/rewritten paths and stashing redirects for `handle`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unchanged or internally rewritten; `None` on redirect.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = RewritePlugin::get() else {
            return Some(Status::Continue);
        };
        if let Some(pending) = plugin.get_compiled().evaluate_hook_sync(ctx) {
            stash_pending_redirect(ctx, pending);
            return None;
        }
        Some(Status::Continue)
    }
}
