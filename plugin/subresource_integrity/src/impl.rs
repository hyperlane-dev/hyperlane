use super::*;

/// Implements [`Display`] for [`SriError`].
impl Display for SriError {
    /// Formats a human-readable validation or initialization error message.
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
            Self::InvalidPathRule(rule) => write!(f, "{ERR_INVALID_PATH_RULE}{rule}"),
            Self::InvalidEndpoint(ep) => write!(f, "{ERR_INVALID_ENDPOINT}{ep}"),
            Self::InvalidDigestPin(pin) => write!(f, "{ERR_INVALID_DIGEST_PIN}{pin}"),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME}{name}"),
            Self::InvalidCacheCapacity => f.write_str(ERR_INVALID_CACHE_CAPACITY),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`SriError`].
impl Error for SriError {}

/// Inherent helpers for [`SriAlgorithm`].
impl SriAlgorithm {
    /// Returns the W3C SRI prefix string (`"sha256-"`, `"sha384-"`, or `"sha512-"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase algorithm prefix ending with `-`.
    #[must_use]
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Sha256 => PREFIX_SHA256,
            Self::Sha384 => PREFIX_SHA384,
            Self::Sha512 => PREFIX_SHA512,
        }
    }

    /// Returns the raw digest byte length (`32`, `48`, or `64`).
    ///
    /// # Returns
    ///
    /// - `usize` - Raw digest length in bytes.
    #[must_use]
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => SHA256_LEN,
            Self::Sha384 => SHA384_LEN,
            Self::Sha512 => SHA512_LEN,
        }
    }

    /// Returns the compact single-bit mask identifying this algorithm in cache keys.
    ///
    /// # Returns
    ///
    /// - `u8` - Bit flag (`1`, `2`, or `4`).
    #[inline(always)]
    pub(crate) const fn bit(self) -> u8 {
        match self {
            Self::Sha256 => 1u8,
            Self::Sha384 => 2u8,
            Self::Sha512 => 4u8,
        }
    }
}

/// Inherent helpers for [`SriDestination`].
impl SriDestination {
    /// Returns the W3C `Integrity-Policy` destination token (`"script"` or `"style"`).
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase destination token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Script => DEST_TOKEN_SCRIPT,
            Self::Style => DEST_TOKEN_STYLE,
        }
    }
}

/// Inherent constructors for [`SriPathRule`].
impl SriPathRule {
    /// Creates an exact-path override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path starting with `/`.
    /// - `SriRuleAction` - Policy action applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured exact-path rule.
    #[must_use]
    pub fn exact<P>(pattern: P, action: SriRuleAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: SriPathMatch::Exact,
            action,
        }
    }

    /// Creates a segment-bounded prefix override rule.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized path prefix starting with `/`.
    /// - `SriRuleAction` - Policy action applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured prefix rule.
    #[must_use]
    pub fn prefix<P>(pattern: P, action: SriRuleAction) -> Self
    where
        P: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: SriPathMatch::Prefix,
            action,
        }
    }

    /// Creates a case-insensitive file extension override rule (for example `".js"` or `".css"`).
    ///
    /// # Arguments
    ///
    /// - `E` - Extension pattern starting with `.`.
    /// - `SriRuleAction` - Policy action applied to matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Configured extension rule.
    #[must_use]
    pub fn extension<E>(pattern: E, action: SriRuleAction) -> Self
    where
        E: Into<String>,
    {
        Self {
            pattern: pattern.into(),
            match_kind: SriPathMatch::Extension,
            action,
        }
    }
}

/// Implements [`Default`] for [`SriConfig`], returning [`SriPreset::StrictScripts`].
impl Default for SriConfig {
    /// Constructs the default [`SriPreset::StrictScripts`] configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default strict scripts SRI configuration.
    fn default() -> Self {
        Self::from_preset(SriPreset::StrictScripts)
    }
}

/// Inherent preset constructors and fluent builders for [`SriConfig`].
impl SriConfig {
    /// Materializes a configuration from one of the five curated enterprise [`SriPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `SriPreset` - Enterprise preset profile.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready-to-compile configuration.
    #[must_use]
    pub fn from_preset(preset: SriPreset) -> Self {
        match preset {
            SriPreset::StrictScripts => Self::strict_scripts(),
            SriPreset::StrictScriptsAndStyles => Self::strict_scripts_and_styles(),
            SriPreset::CdnAssetsSha384 => Self::cdn_assets_sha384(),
            SriPreset::ReportOnlyRollout => Self::report_only_rollout(),
            SriPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Builds the `strict_scripts` enterprise preset (`blocked-destinations=(script), sources=(inline)`).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict script enforcement configuration.
    #[must_use]
    pub fn strict_scripts() -> Self {
        Self {
            default_algorithm: SriAlgorithm::Sha384,
            min_algorithm: SriAlgorithm::Sha256,
            stamp_algorithms: vec![SriAlgorithm::Sha384],
            blocked_destinations: vec![SriDestination::Script],
            allow_inline_sources: true,
            report_endpoints: Vec::new(),
            emit_integrity_policy: true,
            emit_report_only_policy: false,
            monitor_only: false,
            require_client_sri_header: false,
            verify_request_body_sri: false,
            stamp_response_sri: true,
            response_sri_header: DEFAULT_RESPONSE_SRI_HEADER.to_owned(),
            client_sri_headers: vec![
                HEADER_CLIENT_SRI_DIGEST.to_owned(),
                HEADER_SEC_SRI_INTEGRITY.to_owned(),
            ],
            pinned_digests: Vec::new(),
            path_rules: Vec::new(),
            cache_max_entries: DEFAULT_SRI_CACHE_MAX_ENTRIES,
            max_body_bytes: DEFAULT_SRI_MAX_BODY_BYTES,
        }
    }

    /// Builds the `strict_scripts_and_styles` enterprise preset (`blocked-destinations=(script style), sources=(inline)`).
    ///
    /// # Returns
    ///
    /// - `Self` - Strict script and stylesheet enforcement configuration.
    #[must_use]
    pub fn strict_scripts_and_styles() -> Self {
        let mut cfg: Self = Self::strict_scripts();
        cfg.set_blocked_destinations(vec![SriDestination::Script, SriDestination::Style]);
        cfg.set_min_algorithm(SriAlgorithm::Sha384);
        cfg.set_stamp_algorithms(vec![SriAlgorithm::Sha384, SriAlgorithm::Sha512]);
        cfg
    }

    /// Builds the `cdn_assets_sha384` enterprise preset targeting `.js`, `.mjs`, and `.css` assets.
    ///
    /// # Returns
    ///
    /// - `Self` - CDN asset SHA-384 stamping and policy configuration.
    #[must_use]
    pub fn cdn_assets_sha384() -> Self {
        let mut cfg: Self = Self::strict_scripts();
        cfg.set_blocked_destinations(vec![SriDestination::Script, SriDestination::Style]);
        cfg.set_path_rules(vec![
            SriPathRule::extension(EXT_JS, SriRuleAction::Enforce),
            SriPathRule::extension(EXT_MJS, SriRuleAction::Enforce),
            SriPathRule::extension(EXT_CSS, SriRuleAction::Enforce),
        ]);
        cfg
    }

    /// Builds the `report_only_rollout` enterprise preset emitting `Integrity-Policy-Report-Only`.
    ///
    /// # Returns
    ///
    /// - `Self` - Report-only phased rollout configuration.
    #[must_use]
    pub fn report_only_rollout() -> Self {
        let mut cfg: Self = Self::strict_scripts();
        cfg.set_blocked_destinations(vec![SriDestination::Script, SriDestination::Style]);
        cfg.set_report_endpoints(vec![DEFAULT_REPORT_ENDPOINT.to_owned()]);
        cfg.set_emit_integrity_policy(false);
        cfg.set_emit_report_only_policy(true);
        cfg
    }

    /// Builds the `monitor_audit` enterprise preset auditing violations without rejecting requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Non-blocking monitor audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::report_only_rollout();
        cfg.set_monitor_only(true);
        cfg
    }

    /// Sets the default SRI hash algorithm.
    ///
    /// # Arguments
    ///
    /// - `SriAlgorithm` - Default hash algorithm.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_default_algorithm(mut self, algorithm: SriAlgorithm) -> Self {
        self.set_default_algorithm(algorithm);
        self
    }

    /// Sets the minimum acceptable client SRI algorithm strength.
    ///
    /// # Arguments
    ///
    /// - `SriAlgorithm` - Minimum algorithm strength.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_min_algorithm(mut self, algorithm: SriAlgorithm) -> Self {
        self.set_min_algorithm(algorithm);
        self
    }

    /// Sets the ordered algorithms stamped onto eligible responses.
    ///
    /// # Arguments
    ///
    /// - `Vec<SriAlgorithm>` - Stamping algorithm list.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_stamp_algorithms(mut self, algorithms: Vec<SriAlgorithm>) -> Self {
        self.set_stamp_algorithms(algorithms);
        self
    }

    /// Sets the W3C `blocked-destinations` list.
    ///
    /// # Arguments
    ///
    /// - `Vec<SriDestination>` - Blocked resource destinations.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_blocked_destinations(mut self, destinations: Vec<SriDestination>) -> Self {
        self.set_blocked_destinations(destinations);
        self
    }

    /// Sets whether `sources=(inline)` is emitted in `Integrity-Policy`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable `sources=(inline)`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_allow_inline_sources(mut self, allow: bool) -> Self {
        self.set_allow_inline_sources(allow);
        self
    }

    /// Sets the W3C Reporting API endpoint list emitted as `endpoints=(...)`.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Reporting endpoint tokens.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_report_endpoints(mut self, endpoints: Vec<String>) -> Self {
        self.set_report_endpoints(endpoints);
        self
    }

    /// Enables or disables emitting `Integrity-Policy`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit enforcing policy header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_integrity_policy(mut self, emit: bool) -> Self {
        self.set_emit_integrity_policy(emit);
        self
    }

    /// Enables or disables emitting `Integrity-Policy-Report-Only`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Emit report-only policy header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_emit_report_only_policy(mut self, emit: bool) -> Self {
        self.set_emit_report_only_policy(emit);
        self
    }

    /// Enables or disables monitor-only mode (never rejects requests).
    ///
    /// # Arguments
    ///
    /// - `bool` - Monitor-only flag.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_monitor_only(mut self, monitor_only: bool) -> Self {
        self.set_monitor_only(monitor_only);
        self
    }

    /// Requires a valid client SRI header (`X-SRI-Digest` / `Sec-SRI-Integrity`) on enforced requests.
    ///
    /// # Arguments
    ///
    /// - `bool` - Require client SRI header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_require_client_sri_header(mut self, required: bool) -> Self {
        self.set_require_client_sri_header(required);
        self
    }

    /// Enables cryptographic verification of incoming request bodies against client SRI headers.
    ///
    /// # Arguments
    ///
    /// - `bool` - Verify request body SRI digest.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_verify_request_body_sri(mut self, verify: bool) -> Self {
        self.set_verify_request_body_sri(verify);
        self
    }

    /// Enables or disables response `X-Content-SRI` digest stamping.
    ///
    /// # Arguments
    ///
    /// - `bool` - Stamp response SRI header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_stamp_response_sri(mut self, stamp: bool) -> Self {
        self.set_stamp_response_sri(stamp);
        self
    }

    /// Sets a custom response header name for stamped SRI digests.
    ///
    /// # Arguments
    ///
    /// - `H` - Valid RFC 9110 header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_response_sri_header<H>(mut self, header: H) -> Self
    where
        H: Into<String>,
    {
        self.set_response_sri_header(header.into());
        self
    }

    /// Sets the list of inbound request headers inspected for client SRI digests.
    ///
    /// # Arguments
    ///
    /// - `Vec<String>` - Header names.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_client_sri_headers(mut self, headers: Vec<String>) -> Self {
        self.set_client_sri_headers(headers);
        self
    }

    /// Appends an exact-path pinned SRI digest expectation.
    ///
    /// # Arguments
    ///
    /// - `P` - Normalized request path starting with `/`.
    /// - `D` - Expected W3C SRI digest string (`sha384-...`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_pinned_digest<P, D>(mut self, path: P, digest: D) -> Self
    where
        P: Into<String>,
        D: Into<String>,
    {
        let mut pins: Vec<(String, String)> = self.get_pinned_digests().clone();
        pins.push((path.into(), digest.into()));
        self.set_pinned_digests(pins);
        self
    }

    /// Appends one segment-bounded path or extension rule.
    ///
    /// # Arguments
    ///
    /// - `SriPathRule` - Path or extension override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_path_rule(mut self, rule: SriPathRule) -> Self {
        let mut rules: Vec<SriPathRule> = self.get_path_rules().clone();
        rules.push(rule);
        self.set_path_rules(rules);
        self
    }

    /// Sets the total response digest cache entry ceiling across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Total cache capacity (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_cache_max_entries(mut self, max_entries: usize) -> Self {
        self.set_cache_max_entries(max_entries);
        self
    }

    /// Sets the maximum body byte length eligible for SRI digest hashing.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_body_bytes(max_bytes);
        self
    }
}

/// Inherent lookup helpers for [`CompiledRuleTable`].
impl CompiledRuleTable {
    /// Compiles and validates ordered [`SriPathRule`] definitions into 256-bit prefiltered tables.
    ///
    /// # Arguments
    ///
    /// - `&[SriPathRule]` - Candidate rules from [`SriConfig`].
    ///
    /// # Returns
    ///
    /// - `Result<Self, SriError>` - Compiled rule table or [`SriError::InvalidPathRule`].
    pub(crate) fn compile(rules: &[SriPathRule]) -> Result<Self, SriError> {
        let mut exact_rules: Vec<(String, SriRuleAction)> = Vec::new();
        let mut exact_mask: PrefilterMask256 = [0u64; 4];
        let mut exact_len_mask: u64 = 0;
        let mut prefix_rules: Vec<(String, SriRuleAction)> = Vec::new();
        let mut prefix_mask: PrefilterMask256 = [0u64; 4];
        let mut prefix_has_root: bool = false;
        let mut prefix_min_len: usize = usize::MAX;
        let mut ext_rules: Vec<(String, SriRuleAction)> = Vec::new();
        let mut ext_last_mask: PrefilterMask256 = [0u64; 4];
        let mut ext_min_len: usize = usize::MAX;
        for rule in rules {
            let pat: &str = rule.get_pattern();
            let action: SriRuleAction = rule.get_action();
            match rule.get_match_kind() {
                SriPathMatch::Exact => {
                    if !pat.starts_with(BYTE_SLASH as char) {
                        return Err(SriError::InvalidPathRule(pat.to_owned()));
                    }
                    let bytes: &[u8] = pat.as_bytes();
                    let key_byte: u8 = if bytes.len() > 1 {
                        bytes[1]
                    } else {
                        BYTE_SLASH
                    };
                    mask256_set(&mut exact_mask, key_byte);
                    exact_len_mask |= length_mask_bit(bytes.len());
                    exact_rules.push((pat.to_owned(), action));
                }
                SriPathMatch::Prefix => {
                    if !pat.starts_with(BYTE_SLASH as char)
                        || (pat.len() > 1 && pat.ends_with(BYTE_SLASH as char))
                    {
                        return Err(SriError::InvalidPathRule(pat.to_owned()));
                    }
                    let bytes: &[u8] = pat.as_bytes();
                    if bytes.len() == 1 {
                        prefix_has_root = true;
                    } else {
                        mask256_set(&mut prefix_mask, bytes[1]);
                    }
                    prefix_min_len = prefix_min_len.min(bytes.len());
                    prefix_rules.push((pat.to_owned(), action));
                }
                SriPathMatch::Extension => {
                    if pat.len() < 2 || !pat.starts_with(BYTE_DOT as char) {
                        return Err(SriError::InvalidPathRule(pat.to_owned()));
                    }
                    let lower: String = pat.to_ascii_lowercase();
                    let last_b: u8 = lower.as_bytes()[lower.len() - 1];
                    mask256_set(&mut ext_last_mask, last_b);
                    mask256_set(&mut ext_last_mask, last_b.to_ascii_uppercase());
                    ext_min_len = ext_min_len.min(lower.len());
                    ext_rules.push((lower, action));
                }
            }
        }
        Ok(Self {
            exact_rules: exact_rules.into_boxed_slice(),
            exact_mask,
            exact_len_mask,
            prefix_rules: prefix_rules.into_boxed_slice(),
            prefix_mask,
            prefix_has_root,
            prefix_min_len,
            ext_rules: ext_rules.into_boxed_slice(),
            ext_last_mask,
            ext_min_len,
        })
    }

    /// Resolves the highest-precedence matching rule action (`Exact` > `Prefix` > `Extension`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<SriRuleAction>` - Matching action, or `None` to fall back to default policy.
    #[inline]
    pub(crate) fn resolve(&self, path: &str) -> Option<SriRuleAction> {
        let Self {
            exact_rules,
            exact_mask,
            exact_len_mask,
            prefix_rules,
            prefix_mask,
            prefix_has_root,
            prefix_min_len,
            ext_rules,
            ext_last_mask,
            ext_min_len,
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if plen == 0 {
            return None;
        }
        if !exact_rules.is_empty() && (*exact_len_mask & length_mask_bit(plen)) != 0 {
            let key_byte: u8 = if plen > 1 { pb[1] } else { pb[0] };
            if mask256_contains(exact_mask, key_byte) {
                for (pat, action) in exact_rules.iter() {
                    if pat.len() == plen && pat.as_bytes() == pb {
                        return Some(*action);
                    }
                }
            }
        }
        if !prefix_rules.is_empty() && plen >= *prefix_min_len {
            let can_hit: bool = *prefix_has_root || mask256_contains(prefix_mask, pb[1]);
            if can_hit {
                let mut best: Option<(usize, SriRuleAction)> = None;
                for (pat, action) in prefix_rules.iter() {
                    if path_matches_prefix_segment(pb, pat.as_bytes())
                        && best.is_none_or(|(best_len, _): (usize, SriRuleAction)| {
                            pat.len() > best_len
                        })
                    {
                        best = Some((pat.len(), *action));
                    }
                }
                if let Some((_, action)) = best {
                    return Some(action);
                }
            }
        }
        if !ext_rules.is_empty() && plen > *ext_min_len {
            let last_b: u8 = pb[plen - 1];
            if mask256_contains(ext_last_mask, last_b) {
                for (ext, action) in ext_rules.iter() {
                    if path_matches_extension_ci(pb, ext.as_bytes()) {
                        return Some(*action);
                    }
                }
            }
        }
        None
    }
}

/// Inherent helpers for [`CompiledPinTable`].
impl CompiledPinTable {
    /// Compiles and validates exact-path pinned SRI digests into a 256-bit prefiltered table.
    ///
    /// # Arguments
    ///
    /// - `&[(String, String)]` - `(path, sri_digest_list)` pairs.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SriError>` - Compiled pin table or [`SriError::InvalidDigestPin`].
    pub(crate) fn compile(entries: &[(String, String)]) -> Result<Self, SriError> {
        let mut pins: Vec<(String, String)> = Vec::with_capacity(entries.len());
        let mut byte_mask: PrefilterMask256 = [0u64; 4];
        let mut len_mask: u64 = 0;
        for (path, digest) in entries {
            if !path.starts_with(BYTE_SLASH as char) || !is_valid_sri_token_list(digest) {
                return Err(SriError::InvalidDigestPin(path.clone()));
            }
            let bytes: &[u8] = path.as_bytes();
            let key_byte: u8 = if bytes.len() > 1 {
                bytes[1]
            } else {
                BYTE_SLASH
            };
            mask256_set(&mut byte_mask, key_byte);
            len_mask |= length_mask_bit(bytes.len());
            pins.push((path.clone(), digest.clone()));
        }
        Ok(Self {
            pins: pins.into_boxed_slice(),
            byte_mask,
            len_mask,
        })
    }

    /// Looks up a pinned SRI digest list for `path` using O(1) bitmask prefiltering.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Expected SRI digest list if pinned.
    #[inline]
    pub(crate) fn get(&self, path: &str) -> Option<&str> {
        let Self {
            pins,
            byte_mask,
            len_mask,
        } = self;
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if pins.is_empty() || plen == 0 || (*len_mask & length_mask_bit(plen)) == 0 {
            return None;
        }
        let key_byte: u8 = if plen > 1 { pb[1] } else { pb[0] };
        if !mask256_contains(byte_mask, key_byte) {
            return None;
        }
        for (pat, expected) in pins.iter() {
            if pat.len() == plen && pat.as_bytes() == pb {
                return Some(expected.as_str());
            }
        }
        None
    }
}

/// Inherent helpers for [`SriEngineInner`].
impl SriEngineInner {
    /// Returns the thread-local cache-line-aligned telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&SriTelemetryStripe` - Active stripe.
    #[inline(always)]
    fn stripe(&self) -> &SriTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_stripe_idx()]
    }

    /// Computes or retrieves a cached response `X-Content-SRI` value via the 64-shard `XxHash3_64` cache.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `(Arc<str>, bool)` - Formatted SRI header string and `cache_hit` flag.
    fn compute_or_get_cached_sri(&self, body: &[u8]) -> (Arc<str>, bool) {
        let Self {
            stamp_algorithms,
            stamp_alg_mask,
            shard_cap,
            cache_shards,
            ..
        } = self;
        let content_hash: u64 = XxHash3_64::oneshot(body);
        let shard_idx: usize = (content_hash as usize) & (DIGEST_CACHE_SHARDS - 1);
        let key: DigestCacheKey = (content_hash, body.len(), *stamp_alg_mask);
        {
            let guard: MutexGuard<'_, DigestCacheShardMap> = cache_shards[shard_idx]
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some(hit) = guard.get(&key) {
                return (Arc::clone(hit), true);
            }
        }
        let formatted: Arc<str> = Arc::from(SubresourceIntegrityEngine::compute_sri_multi(
            stamp_algorithms,
            body,
        ));
        {
            let mut guard: MutexGuard<'_, DigestCacheShardMap> = cache_shards[shard_idx]
                .map
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if guard.len() >= *shard_cap {
                guard.clear();
            }
            let _: Option<Arc<str>> = guard.insert(key, Arc::clone(&formatted));
        }
        (formatted, false)
    }

    /// Evaluates an incoming request and returns either a synchronous [`Status`] or a frozen HTTP/1.1 rejection wire frame.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `(SriDecision, Option<Arc<[u8]>>)` - Evaluated decision and optional frozen HTTP/1.1 wire frame.
    fn evaluate_request_internal(&self, ctx: &mut Context) -> (SriDecision, Option<Arc<[u8]>>) {
        let Self {
            config,
            client_sri_headers,
            client_hdr_len_mask,
            rules,
            pins,
            wire_400_full,
            wire_400_head,
            wire_403_full,
            wire_403_head,
            wire_422_full,
            wire_422_head,
            ..
        } = self;
        let stripe: &SriTelemetryStripe = self.stripe();
        stripe.requests_evaluated.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let rule_action: Option<SriRuleAction> = rules.resolve(path);
        if rule_action == Some(SriRuleAction::Exempt) {
            stripe.requests_exempt.fetch_add(1, Ordering::Relaxed);
            with_summary_slot_mut_dyn(ctx, &mut |slot: &mut SriSummary| {
                slot.set_decision(SriDecision::Exempt);
                slot.set_client_header_outcome(SriClientHeaderOutcome::NotPresent);
                slot.set_matched_algorithm(None);
                slot.set_stamped_integrity(None);
                slot.set_policy_header_emitted(false);
                slot.set_report_only_header_emitted(false);
                slot.set_cache_hit(false);
            });
            return (SriDecision::Exempt, None);
        }
        let monitor_mode: bool =
            config.get_monitor_only() || rule_action == Some(SriRuleAction::Monitor);
        let pin: Option<&str> = pins.get(path);
        let client_hdr: Option<&str> = find_client_sri_header(
            ctx.get_request().get_headers(),
            client_sri_headers,
            *client_hdr_len_mask,
        );
        let (outcome, matched_alg): (SriClientHeaderOutcome, Option<SriAlgorithm>) =
            match client_hdr {
                None => {
                    if config.get_require_client_sri_header() || pin.is_some() {
                        (SriClientHeaderOutcome::MissingRequired, None)
                    } else {
                        (SriClientHeaderOutcome::NotPresent, None)
                    }
                }
                Some(raw_val) => {
                    let body_opt: Option<&[u8]> = if config.get_verify_request_body_sri() {
                        let body: &[u8] = ctx.get_request().get_body().as_slice();
                        if body.len() <= config.get_max_body_bytes() {
                            Some(body)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let result: (SriClientHeaderOutcome, Option<SriAlgorithm>) =
                        verify_sri_value(raw_val, body_opt, pin, config.get_min_algorithm());
                    if body_opt.is_some() {
                        if result.0 == SriClientHeaderOutcome::Valid {
                            stripe.body_digests_verified.fetch_add(1, Ordering::Relaxed);
                        } else if result.0 == SriClientHeaderOutcome::Mismatch {
                            stripe
                                .body_digests_mismatched
                                .fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    result
                }
            };
        let is_head: bool = *ctx.get_request().get_method() == Method::Head;
        let (decision, reject_wire): (SriDecision, Option<Arc<[u8]>>) = match outcome {
            SriClientHeaderOutcome::NotPresent => (SriDecision::Allowed, None),
            SriClientHeaderOutcome::Valid => {
                stripe.client_digests_valid.fetch_add(1, Ordering::Relaxed);
                (SriDecision::Allowed, None)
            }
            SriClientHeaderOutcome::Malformed => {
                stripe
                    .client_digests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                if monitor_mode {
                    stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                    (SriDecision::Monitored, None)
                } else {
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(wire_400_head)
                    } else {
                        Arc::clone(wire_400_full)
                    };
                    (SriDecision::BlockedMalformed, Some(wire))
                }
            }
            SriClientHeaderOutcome::WeakAlgorithm => {
                stripe
                    .client_digests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                if monitor_mode {
                    stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                    (SriDecision::Monitored, None)
                } else {
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(wire_403_head)
                    } else {
                        Arc::clone(wire_403_full)
                    };
                    (SriDecision::BlockedWeakAlgorithm, Some(wire))
                }
            }
            SriClientHeaderOutcome::MissingRequired => {
                stripe
                    .client_digests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                if monitor_mode {
                    stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                    (SriDecision::Monitored, None)
                } else {
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(wire_403_head)
                    } else {
                        Arc::clone(wire_403_full)
                    };
                    (SriDecision::BlockedMissingRequired, Some(wire))
                }
            }
            SriClientHeaderOutcome::Mismatch => {
                stripe
                    .client_digests_rejected
                    .fetch_add(1, Ordering::Relaxed);
                if monitor_mode {
                    stripe.requests_monitored.fetch_add(1, Ordering::Relaxed);
                    (SriDecision::Monitored, None)
                } else {
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(wire_422_head)
                    } else {
                        Arc::clone(wire_422_full)
                    };
                    (SriDecision::BlockedMismatch, Some(wire))
                }
            }
        };
        with_summary_slot_mut_dyn(ctx, &mut |slot: &mut SriSummary| {
            slot.set_decision(decision);
            slot.set_client_header_outcome(outcome);
            slot.set_matched_algorithm(matched_alg);
            slot.set_stamped_integrity(None);
            slot.set_policy_header_emitted(false);
            slot.set_report_only_header_emitted(false);
            slot.set_cache_hit(false);
        });
        (decision, reject_wire)
    }
}

/// Implements [`Debug`] for [`SubresourceIntegrityEngine`].
impl Debug for SubresourceIntegrityEngine {
    /// Formats a concise debug representation of the compiled engine.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_ENGINE_NAME)
            .field(DEBUG_FIELD_CONFIG, self.get_config())
            .finish()
    }
}

/// Inherent implementation of [`SubresourceIntegrityEngine`].
impl SubresourceIntegrityEngine {
    /// Compiles and validates an [`SriConfig`] into a lock-free, 64-shard cached engine.
    ///
    /// # Arguments
    ///
    /// - `SriConfig` - Candidate SRI middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SriError>` - Compiled engine or validation error.
    pub fn compile(config: SriConfig) -> Result<Self, SriError> {
        if config.get_cache_max_entries() == 0 {
            return Err(SriError::InvalidCacheCapacity);
        }
        if !is_valid_header_name(config.get_response_sri_header()) {
            return Err(SriError::InvalidHeaderName(
                config.get_response_sri_header().clone(),
            ));
        }
        let mut client_sri_headers: Vec<String> =
            Vec::with_capacity(config.get_client_sri_headers().len());
        let mut client_hdr_len_mask: u64 = 0;
        for hdr in config.get_client_sri_headers() {
            if !is_valid_header_name(hdr) {
                return Err(SriError::InvalidHeaderName(hdr.clone()));
            }
            let lower: String = hdr.to_ascii_lowercase();
            client_hdr_len_mask |= length_mask_bit(lower.len());
            client_sri_headers.push(lower);
        }
        for ep in config.get_report_endpoints() {
            if !is_valid_endpoint_token(ep) {
                return Err(SriError::InvalidEndpoint(ep.clone()));
            }
        }
        let rules: CompiledRuleTable = CompiledRuleTable::compile(config.get_path_rules())?;
        let pins: CompiledPinTable = CompiledPinTable::compile(config.get_pinned_digests())?;
        let mut stamp_algs: Vec<SriAlgorithm> = Vec::with_capacity(3);
        let mut stamp_alg_mask: u8 = 0;
        for &alg in config.get_stamp_algorithms() {
            if (stamp_alg_mask & alg.bit()) == 0 {
                stamp_alg_mask |= alg.bit();
                stamp_algs.push(alg);
            }
        }
        if stamp_algs.is_empty() {
            let def: SriAlgorithm = config.get_default_algorithm();
            stamp_alg_mask = def.bit();
            stamp_algs.push(def);
        }
        let policy_wire: Option<Arc<str>> = build_integrity_policy_wire(
            config.get_blocked_destinations(),
            config.get_allow_inline_sources(),
            config.get_report_endpoints(),
        );
        let policy_header_value: Option<Arc<str>> = if config.get_emit_integrity_policy() {
            policy_wire.clone()
        } else {
            None
        };
        let report_only_header_value: Option<Arc<str>> = if config.get_emit_report_only_policy() {
            policy_wire
        } else {
            None
        };
        let response_sri_header: String = config.get_response_sri_header().to_ascii_lowercase();
        let shard_cap: usize = (config.get_cache_max_entries() / DIGEST_CACHE_SHARDS).max(1);
        let cache_shards: Box<[DigestCacheShard; DIGEST_CACHE_SHARDS]> =
            Box::new(from_fn(|_: usize| DigestCacheShard {
                map: Mutex::new(HashMap::new()),
            }));
        let telemetry: Box<[SriTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| SriTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(SriEngineInner {
                config,
                stamp_algorithms: stamp_algs.into_boxed_slice(),
                stamp_alg_mask,
                response_sri_header,
                client_sri_headers: client_sri_headers.into_boxed_slice(),
                client_hdr_len_mask,
                policy_header_value,
                report_only_header_value,
                rules,
                pins,
                shard_cap,
                cache_shards,
                telemetry,
                wire_400_full: Arc::from(WIRE_400_FULL),
                wire_400_head: Arc::from(WIRE_400_HEAD),
                wire_403_full: Arc::from(WIRE_403_FULL),
                wire_403_head: Arc::from(WIRE_403_HEAD),
                wire_422_full: Arc::from(WIRE_422_FULL),
                wire_422_head: Arc::from(WIRE_422_HEAD),
            }),
        })
    }

    /// Returns a reference to the original validated [`SriConfig`].
    ///
    /// # Returns
    ///
    /// - `&SriConfig` - Active configuration.
    #[must_use]
    pub fn get_config(&self) -> &SriConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Returns the pre-compiled `Integrity-Policy` wire value if enabled.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Pre-compiled policy header string.
    #[must_use]
    pub fn integrity_policy_value(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.policy_header_value.as_deref()
    }

    /// Returns the pre-compiled `Integrity-Policy-Report-Only` wire value if enabled.
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Pre-compiled report-only policy header string.
    #[must_use]
    pub fn report_only_policy_value(&self) -> Option<&str> {
        let Self { inner } = self;
        inner.report_only_header_value.as_deref()
    }

    /// Computes a single W3C SRI digest string (`sha256-...`, `sha384-...`, or `sha512-...`).
    ///
    /// # Arguments
    ///
    /// - `SriAlgorithm` - Cryptographic hash algorithm.
    /// - `&[u8]` - Resource payload bytes.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical W3C SRI token string.
    #[must_use]
    pub fn compute_sri_digest(alg: SriAlgorithm, payload: &[u8]) -> String {
        let mut stack: [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP] =
            [const { MaybeUninit::uninit() }; SRI_TOKEN_STACK_CAP];
        format_sri_token_stack(alg, payload, &mut stack).to_owned()
    }

    /// Computes a space-separated multi-algorithm W3C SRI digest string (`sha384-... sha512-...`).
    ///
    /// # Arguments
    ///
    /// - `&[SriAlgorithm]` - Ordered list of SRI algorithms.
    /// - `&[u8]` - Resource payload bytes.
    ///
    /// # Returns
    ///
    /// - `String` - Space-separated canonical W3C SRI tokens.
    #[must_use]
    pub fn compute_sri_multi(algs: &[SriAlgorithm], payload: &[u8]) -> String {
        let mut stack: [MaybeUninit<u8>; SRI_TOKEN_STACK_CAP] =
            [const { MaybeUninit::uninit() }; SRI_TOKEN_STACK_CAP];
        let mut out: String = String::with_capacity(algs.len() * SRI_TOKEN_STACK_CAP);
        for (idx, &alg) in algs.iter().enumerate() {
            if idx > 0 {
                out.push(BYTE_SPACE as char);
            }
            out.push_str(format_sri_token_stack(alg, payload, &mut stack));
        }
        out
    }

    /// Verifies a W3C SRI header string against `payload` using constant-time SIMD comparison.
    ///
    /// # Arguments
    ///
    /// - `&str` - Client-provided SRI header value.
    /// - `&[u8]` - Payload bytes to verify against.
    /// - `SriAlgorithm` - Minimum acceptable algorithm strength.
    ///
    /// # Returns
    ///
    /// - `SriClientHeaderOutcome` - Verification result.
    #[must_use]
    pub fn verify_sri_header(
        header: &str,
        payload: &[u8],
        min_alg: SriAlgorithm,
    ) -> SriClientHeaderOutcome {
        verify_sri_value(header, Some(payload), None, min_alg).0
    }

    /// Validates a W3C `Integrity-Policy` or `Integrity-Policy-Report-Only` header value.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate policy header string.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the header conforms to W3C Integrity-Policy syntax.
    #[must_use]
    pub fn validate_integrity_policy(header: &str) -> bool {
        validate_integrity_policy_header(header)
    }

    /// Evaluates inbound SRI rules synchronously on `ctx` and updates [`SriSummary`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `SriDecision` - Request-phase enforcement decision.
    pub fn evaluate_request(&self, ctx: &mut Context) -> SriDecision {
        let Self { inner } = self;
        inner.evaluate_request_internal(ctx).0
    }

    /// Applies outbound `Integrity-Policy`, `Integrity-Policy-Report-Only`, and cached `X-Content-SRI` headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one SRI response header was emitted.
    pub fn apply_response(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let path: &str = ctx.get_request().get_path().as_str();
        if inner.rules.resolve(path) == Some(SriRuleAction::Exempt) {
            return false;
        }
        let stripe: &SriTelemetryStripe = inner.stripe();
        let mut emitted_policy: bool = false;
        let mut emitted_report_only: bool = false;
        if let Some(policy) = inner.policy_header_value.as_deref() {
            set_response_header_in_place(ctx, HEADER_INTEGRITY_POLICY, policy);
            stripe
                .policy_headers_emitted
                .fetch_add(1, Ordering::Relaxed);
            emitted_policy = true;
        }
        if let Some(ro_policy) = inner.report_only_header_value.as_deref() {
            set_response_header_in_place(ctx, HEADER_INTEGRITY_POLICY_REPORT_ONLY, ro_policy);
            stripe
                .report_only_headers_emitted
                .fetch_add(1, Ordering::Relaxed);
            emitted_report_only = true;
        }
        let mut stamped: Option<Arc<str>> = None;
        let mut cache_hit: bool = false;
        if inner.config.get_stamp_response_sri() {
            let body: &[u8] = ctx.get_response().get_body().as_slice();
            if !body.is_empty() && body.len() <= inner.config.get_max_body_bytes() {
                let (sri_val, hit): (Arc<str>, bool) = inner.compute_or_get_cached_sri(body);
                if hit {
                    stripe.cache_hits.fetch_add(1, Ordering::Relaxed);
                } else {
                    stripe.cache_misses.fetch_add(1, Ordering::Relaxed);
                }
                set_response_header_in_place(ctx, &inner.response_sri_header, &sri_val);
                stripe.responses_stamped.fetch_add(1, Ordering::Relaxed);
                stamped = Some(sri_val);
                cache_hit = hit;
            }
        }
        let emitted_any: bool = (emitted_policy || emitted_report_only) || stamped.is_some();
        if emitted_any {
            with_summary_slot_mut_dyn(ctx, &mut |slot: &mut SriSummary| {
                slot.set_policy_header_emitted(emitted_policy);
                slot.set_report_only_header_emitted(emitted_report_only);
                slot.set_cache_hit(cache_hit);
                assign_opt_str_reusing(&mut slot.stamped_integrity, stamped.as_deref());
            });
        }
        emitted_any
    }

    /// Aggregates lock-free telemetry counters across all 32 cache-line-aligned stripes.
    ///
    /// # Returns
    ///
    /// - `SriStats` - Aggregated telemetry snapshot.
    #[must_use]
    pub fn stats(&self) -> SriStats {
        let Self { inner } = self;
        let mut out: SriStats = SriStats::default();
        for s in inner.telemetry.iter() {
            out.requests_evaluated += s.requests_evaluated.load(Ordering::Relaxed);
            out.requests_exempt += s.requests_exempt.load(Ordering::Relaxed);
            out.requests_monitored += s.requests_monitored.load(Ordering::Relaxed);
            out.client_digests_valid += s.client_digests_valid.load(Ordering::Relaxed);
            out.client_digests_rejected += s.client_digests_rejected.load(Ordering::Relaxed);
            out.body_digests_verified += s.body_digests_verified.load(Ordering::Relaxed);
            out.body_digests_mismatched += s.body_digests_mismatched.load(Ordering::Relaxed);
            out.responses_stamped += s.responses_stamped.load(Ordering::Relaxed);
            out.policy_headers_emitted += s.policy_headers_emitted.load(Ordering::Relaxed);
            out.report_only_headers_emitted +=
                s.report_only_headers_emitted.load(Ordering::Relaxed);
            out.cache_hits += s.cache_hits.load(Ordering::Relaxed);
            out.cache_misses += s.cache_misses.load(Ordering::Relaxed);
        }
        out
    }

    /// Resets all 32 telemetry stripes back to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for s in inner.telemetry.iter() {
            s.requests_evaluated.store(0, Ordering::Relaxed);
            s.requests_exempt.store(0, Ordering::Relaxed);
            s.requests_monitored.store(0, Ordering::Relaxed);
            s.client_digests_valid.store(0, Ordering::Relaxed);
            s.client_digests_rejected.store(0, Ordering::Relaxed);
            s.body_digests_verified.store(0, Ordering::Relaxed);
            s.body_digests_mismatched.store(0, Ordering::Relaxed);
            s.responses_stamped.store(0, Ordering::Relaxed);
            s.policy_headers_emitted.store(0, Ordering::Relaxed);
            s.report_only_headers_emitted.store(0, Ordering::Relaxed);
            s.cache_hits.store(0, Ordering::Relaxed);
            s.cache_misses.store(0, Ordering::Relaxed);
        }
    }

    /// Clears all entries from all 64 response digest cache shards.
    pub fn clear_cache(&self) {
        let Self { inner } = self;
        for shard in inner.cache_shards.iter() {
            let mut guard: MutexGuard<'_, DigestCacheShardMap> =
                shard.map.lock().unwrap_or_else(PoisonError::into_inner);
            guard.clear();
        }
    }
}

/// Implements [`Debug`] for [`SubresourceIntegrityPlugin`].
impl Debug for SubresourceIntegrityPlugin {
    /// Formats a debug representation of [`SubresourceIntegrityPlugin`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting status.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_PLUGIN_NAME)
            .field(DEBUG_FIELD_ENGINE, self.engine())
            .finish()
    }
}

/// Inherent implementation of [`SubresourceIntegrityPlugin`].
impl SubresourceIntegrityPlugin {
    /// Compiles a standalone [`SubresourceIntegrityEngine`] without touching global state.
    ///
    /// # Arguments
    ///
    /// - `SriConfig` - Candidate SRI middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SubresourceIntegrityEngine, SriError>` - Compiled engine or validation error.
    pub fn compile(config: SriConfig) -> Result<SubresourceIntegrityEngine, SriError> {
        SubresourceIntegrityEngine::compile(config)
    }

    /// Initializes the process-global [`SubresourceIntegrityPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `SriConfig` - Candidate SRI middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SubresourceIntegrityEngine, SriError>` - Installed engine or validation/re-init error.
    pub fn try_init(config: SriConfig) -> Result<SubresourceIntegrityEngine, SriError> {
        let engine: SubresourceIntegrityEngine = Self::compile(config)?;
        GLOBAL_PLUGIN
            .set(Self {
                engine: engine.clone(),
            })
            .map_err(|_: Self| SriError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Initializes the process-global [`SubresourceIntegrityPlugin`] singleton, returning any already-initialized engine.
    ///
    /// # Arguments
    ///
    /// - `SriConfig` - Candidate SRI middleware configuration.
    ///
    /// # Returns
    ///
    /// - `Result<SubresourceIntegrityEngine, SriError>` - Installed engine or configuration error.
    pub fn init(config: SriConfig) -> Result<SubresourceIntegrityEngine, SriError> {
        if let Some(existing) = GLOBAL_PLUGIN.get() {
            return Ok(existing.engine().clone());
        }
        Self::try_init(config)
    }

    /// Returns the initialized process-global plugin reference, if any.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Global plugin reference or `None`.
    #[must_use]
    pub fn get() -> Option<&'static Self> {
        GLOBAL_PLUGIN.get()
    }

    /// Returns a reference to the compiled [`SubresourceIntegrityEngine`].
    ///
    /// # Returns
    ///
    /// - `&SubresourceIntegrityEngine` - Underlying compiled engine.
    #[must_use]
    pub fn engine(&self) -> &SubresourceIntegrityEngine {
        let Self { engine } = self;
        engine
    }

    /// Returns a cloned copy of the per-request [`SriSummary`] stored on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<SriSummary>` - Recorded summary, if any.
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<SriSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Returns aggregated telemetry counters from the global plugin, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<SriStats>` - Global telemetry snapshot.
    #[must_use]
    pub fn stats() -> Option<SriStats> {
        GLOBAL_PLUGIN.get().map(|p: &Self| p.engine().stats())
    }

    /// Resets telemetry counters on the global plugin, if initialized.
    pub fn reset_stats() {
        if let Some(p) = GLOBAL_PLUGIN.get() {
            p.engine().reset_stats();
        }
    }

    /// Computes a single W3C SRI digest string (`sha256-...`, `sha384-...`, or `sha512-...`).
    ///
    /// # Arguments
    ///
    /// - `SriAlgorithm` - Cryptographic hash algorithm.
    /// - `&[u8]` - Resource payload bytes.
    ///
    /// # Returns
    ///
    /// - `String` - Canonical W3C SRI token string.
    #[must_use]
    pub fn compute_sri_digest(alg: SriAlgorithm, payload: &[u8]) -> String {
        SubresourceIntegrityEngine::compute_sri_digest(alg, payload)
    }

    /// Verifies a client SRI header against `payload` and `min_alg`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Client SRI header value.
    /// - `&[u8]` - Resource payload bytes.
    /// - `SriAlgorithm` - Minimum acceptable algorithm strength.
    ///
    /// # Returns
    ///
    /// - `SriClientHeaderOutcome` - Verification result.
    #[must_use]
    pub fn verify_sri_header(
        header: &str,
        payload: &[u8],
        min_alg: SriAlgorithm,
    ) -> SriClientHeaderOutcome {
        SubresourceIntegrityEngine::verify_sri_header(header, payload, min_alg)
    }

    /// Validates a W3C `Integrity-Policy` or `Integrity-Policy-Report-Only` header string.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate policy header string.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when syntactically valid.
    #[must_use]
    pub fn validate_integrity_policy(header: &str) -> bool {
        SubresourceIntegrityEngine::validate_integrity_policy(header)
    }
}

/// Implements [`ServerHook`] for [`SubresourceIntegrityRequestHook`] (`#[request_middleware(-182)]`).
impl ServerHook for SubresourceIntegrityRequestHook {
    /// Synchronously enforces inbound SRI validation with zero future overhead whenever no HTTP/1.1 error wire flush is needed.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to flush a frozen `400`/`403`/`422` wire frame asynchronously.
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = GLOBAL_PLUGIN.get() else {
            return Some(Status::Continue);
        };
        let (_, reject_wire): (SriDecision, Option<Arc<[u8]>>) =
            plugin.engine().inner.evaluate_request_internal(ctx);
        match reject_wire {
            None => Some(Status::Continue),
            Some(wire) => {
                set_context_attr_reusing_slot(ctx, ATTR_MAP_KEY_PENDING_WIRE, Arc::new(wire));
                None
            }
        }
    }

    /// Constructs [`SubresourceIntegrityRequestHook`], consuming any deferred HTTP/1.1 rejection frame staged by `try_handle_sync`.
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
            .remove(ATTR_MAP_KEY_PENDING_WIRE)
            .and_then(|any: ArcAnySendSync| any.downcast_ref::<Arc<[u8]>>().cloned())
        {
            return Self {
                reject_wire: Some(wire),
            };
        }
        let Some(plugin) = GLOBAL_PLUGIN.get() else {
            return Self { reject_wire: None };
        };
        let (_, reject_wire): (SriDecision, Option<Arc<[u8]>>) =
            plugin.engine().inner.evaluate_request_internal(ctx);
        Self { reject_wire }
    }

    /// Flushes a frozen HTTP/1.1 `400`/`403`/`422` wire frame when staged and rejects the request pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Constructed request hook.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - [`Status::Reject`] when a rejection wire frame was emitted, otherwise [`Status::Continue`].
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

/// Implements [`ServerHook`] for [`SubresourceIntegrityResponseHook`] (`#[response_middleware(-90)]`).
impl ServerHook for SubresourceIntegrityResponseHook {
    /// Synchronously stamps `Integrity-Policy`, `Integrity-Policy-Report-Only`, and cached `X-Content-SRI` headers with zero future overhead.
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
        if let Some(plugin) = GLOBAL_PLUGIN.get() {
            let _: bool = plugin.engine().apply_response(ctx);
        }
        Some(Status::Continue)
    }

    /// Constructs [`SubresourceIntegrityResponseHook`].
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
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let _: Option<Status> = Self::try_handle_sync(stream, ctx);
        Status::Continue
    }
}
