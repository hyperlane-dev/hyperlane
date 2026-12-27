use super::*;

impl PrefixMask256 {
    /// Marks ASCII byte `b` as present in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Byte value (`0..=255`).
    #[inline]
    pub(crate) fn insert(&mut self, b: u8) {
        let Self { words } = self;
        words[usize::from(b >> 6)] |= 1u64 << (b & 63);
    }

    /// Reports whether ASCII byte `b` is marked in the 256-bit prefilter mask.
    ///
    /// # Arguments
    ///
    /// - `u8` - Byte value (`0..=255`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when bit `b` is set.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn contains(&self, b: u8) -> bool {
        let Self { words } = self;
        (words[usize::from(b >> 6)] & (1u64 << (b & 63))) != 0
    }
}

impl Display for MtlsGuardError {
    /// Formats [`MtlsGuardError`] into a human-readable diagnostic message.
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
            Self::AlreadyInitialized => {
                write!(f, "hyperlane-plugin-mtls-guard is already initialized")
            }
            Self::InvalidCidr(val) => write!(f, "invalid trusted-proxy CIDR: {val}"),
            Self::InvalidFingerprint(val) => {
                write!(f, "invalid SHA-256 certificate fingerprint: {val}")
            }
            Self::InvalidSpiffeRule(val) => write!(f, "invalid SPIFFE URI rule: {val}"),
            Self::InvalidPath(val) => write!(f, "invalid mTLS path pattern: {val}"),
            Self::InvalidRuleName(val) => write!(f, "invalid mTLS route rule name: {val}"),
            Self::InvalidIdentityRule(val) => write!(f, "invalid mTLS identity pattern: {val}"),
            Self::InvalidStatusCode(code) => {
                write!(f, "invalid HTTP rejection status code: {code}")
            }
            Self::InvalidContentType(val) => write!(f, "invalid reject_content_type: {val}"),
            Self::DuplicateRouteRule(pat) => write!(f, "duplicate mTLS route rule pattern: {pat}"),
        }
    }
}

impl Error for MtlsGuardError {}

impl MtlsGuardDecision {
    /// Reports whether this decision permits the request to proceed under active enforcement.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for allow decisions, `false` for policy violations.
    #[inline]
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        (self as u8) <= (Self::AllowedSanMatch as u8)
    }

    /// Reports whether this violation represents an authentication failure (`401`) rather than authorization (`403`).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` for `401` unauthenticated errors, `false` for `403` forbidden errors.
    #[inline]
    #[must_use]
    pub const fn is_unauthenticated(self) -> bool {
        let tag: u8 = self as u8;
        tag >= (Self::BlockedMissingCert as u8) && tag <= (Self::BlockedMalformedHeader as u8)
    }

    /// Returns the canonical lowercase status token emitted in `X-Mtls-Status`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `monitor_only` dry-run mode was active.
    /// - `MtlsGuardMode` - Active enforcement mode.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Compact status token literal.
    #[inline]
    #[must_use]
    pub const fn status_label(self, monitor_only: bool, mode: MtlsGuardMode) -> &'static str {
        match self {
            Self::AllowedDisabled => STATUS_LABEL_DISABLED,
            Self::AllowedExcluded => STATUS_LABEL_EXCLUDED,
            Self::AllowedExemptRoute => STATUS_LABEL_EXEMPT,
            Self::AllowedVerified => STATUS_LABEL_VERIFIED,
            Self::AllowedSpiffe => STATUS_LABEL_VERIFIED_SPIFFE,
            Self::AllowedPinnedFingerprint => STATUS_LABEL_VERIFIED_PINNED,
            Self::AllowedSubjectMatch => STATUS_LABEL_VERIFIED_SUBJECT,
            Self::AllowedSanMatch => STATUS_LABEL_VERIFIED_SAN,
            _ => {
                if monitor_only {
                    STATUS_LABEL_MONITOR_BLOCKED
                } else {
                    match mode {
                        MtlsGuardMode::Block => STATUS_LABEL_BLOCKED,
                        MtlsGuardMode::TagOnly => STATUS_LABEL_TAGGED_BLOCKED,
                    }
                }
            }
        }
    }
}

impl MtlsRouteRule {
    /// Creates an exact-match route rule with the given `name` and `/`-anchored `pattern`.
    ///
    /// # Arguments
    ///
    /// - `N` - Route rule name.
    /// - `P` - Exact `/`-anchored request path.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`MtlsRouteRule`].
    pub fn exact<N, P>(name: N, pattern: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: pattern.into(),
            match_kind: MtlsPathMatch::Exact,
            exempt: false,
            require_pinned_fingerprint: false,
            allowed_fingerprints: Vec::new(),
            allowed_spiffe_rules: Vec::new(),
            allowed_cns: Vec::new(),
            allowed_ous: Vec::new(),
            allowed_issuers: Vec::new(),
            allowed_dns_sans: Vec::new(),
        }
    }

    /// Creates a segment-bounded prefix route rule with the given `name` and `/`-anchored `prefix`.
    ///
    /// # Arguments
    ///
    /// - `N` - Route rule name.
    /// - `P` - Segment-bounded `/`-anchored path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`MtlsRouteRule`].
    pub fn prefix<N, P>(name: N, prefix: P) -> Self
    where
        N: Into<String>,
        P: Into<String>,
    {
        Self {
            name: name.into(),
            pattern: prefix.into(),
            match_kind: MtlsPathMatch::Prefix,
            exempt: false,
            require_pinned_fingerprint: false,
            allowed_fingerprints: Vec::new(),
            allowed_spiffe_rules: Vec::new(),
            allowed_cns: Vec::new(),
            allowed_ous: Vec::new(),
            allowed_issuers: Vec::new(),
            allowed_dns_sans: Vec::new(),
        }
    }

    /// Marks this route rule as exempt from mTLS enforcement.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to bypass mTLS on matching paths.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_exempt(mut self, exempt: bool) -> Self {
        let _: &mut Self = self.set_exempt(exempt);
        self
    }

    /// Sets whether matching requests require a pinned SHA-256 fingerprint match.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether fingerprint pinning is mandatory on this route.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_require_pinned_fingerprint(mut self, require: bool) -> Self {
        let _: &mut Self = self.set_require_pinned_fingerprint(require);
        self
    }

    /// Adds a SHA-256 certificate fingerprint allowlist entry to this route rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Hex SHA-256 certificate fingerprint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_allowed_fingerprint<S>(mut self, fp: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_fingerprints().push(fp.into());
        self
    }

    /// Adds a SPIFFE URI allow/prefix rule to this route rule.
    ///
    /// # Arguments
    ///
    /// - `S` - SPIFFE URI rule (for example `"spiffe://prod.mesh/ns/payments/*"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_allowed_spiffe_rule<S>(mut self, rule: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_spiffe_rules().push(rule.into());
        self
    }

    /// Adds a Subject CN allowlist entry to this route rule.
    ///
    /// # Arguments
    ///
    /// - `S` - Subject Common Name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_allowed_cn<S>(mut self, cn: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_cns().push(cn.into());
        self
    }

    /// Adds a DNS SAN allowlist entry to this route rule.
    ///
    /// # Arguments
    ///
    /// - `S` - DNS Subject Alternative Name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsRouteRule`].
    #[must_use]
    pub fn with_allowed_dns_san<S>(mut self, san: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_dns_sans().push(san.into());
        self
    }
}

impl Default for MtlsGuardConfig {
    /// Returns the default zero-trust SPIFFE service mesh configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`MtlsGuardConfig`].
    fn default() -> Self {
        Self::spiffe_service_mesh()
    }
}

impl MtlsGuardConfig {
    /// Builds a configuration from one of the five built-in enterprise [`MtlsGuardPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset [`MtlsGuardConfig`].
    #[must_use]
    pub fn from_preset(preset: MtlsGuardPreset) -> Self {
        match preset {
            MtlsGuardPreset::SpiffeServiceMesh => Self::spiffe_service_mesh(),
            MtlsGuardPreset::StrictPinnedFingerprints => Self::strict_pinned_fingerprints(),
            MtlsGuardPreset::NginxIngressClientCert => Self::nginx_ingress_client_cert(),
            MtlsGuardPreset::EnvoyXfccZeroTrust => Self::envoy_xfcc_zero_trust(),
            MtlsGuardPreset::MonitorAudit => Self::monitor_audit(),
        }
    }

    /// Enterprise Preset 1: Envoy/Istio SPIFFE service mesh with trusted proxy CIDRs and spoof-header stripping.
    ///
    /// # Returns
    ///
    /// - `Self` - SPIFFE service mesh configuration.
    #[must_use]
    pub fn spiffe_service_mesh() -> Self {
        Self {
            enabled: true,
            mode: MtlsGuardMode::Block,
            monitor_only: false,
            trusted_proxy_cidrs: vec![
                "127.0.0.0/8".to_owned(),
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
                "::1/128".to_owned(),
                "fd00::/8".to_owned(),
            ],
            enforce_trusted_proxy: true,
            strip_untrusted_client_cert_headers: true,
            require_client_cert: true,
            accept_xfcc_header: true,
            accept_nginx_ssl_headers: false,
            check_expiration: true,
            allowed_fingerprints: Vec::new(),
            revoked_fingerprints: Vec::new(),
            allowed_spiffe_rules: Vec::new(),
            allowed_cns: Vec::new(),
            allowed_ous: Vec::new(),
            allowed_issuers: Vec::new(),
            allowed_dns_sans: Vec::new(),
            route_rules: Vec::new(),
            excluded_paths: vec!["/healthz".to_owned(), "/readyz".to_owned()],
            excluded_prefixes: Vec::new(),
            propagate_identity_headers: true,
            emit_status_header: true,
            unauthenticated_status_code: DEFAULT_UNAUTHENTICATED_STATUS_CODE,
            forbidden_status_code: DEFAULT_FORBIDDEN_STATUS_CODE,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_owned(),
        }
    }

    /// Enterprise Preset 2: Strict pinned SHA-256 client certificate fingerprint enforcement.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict pinned fingerprint configuration.
    #[must_use]
    pub fn strict_pinned_fingerprints() -> Self {
        let mut cfg: Self = Self::spiffe_service_mesh();
        let _: &mut Self = cfg.set_accept_nginx_ssl_headers(true);
        let _: &mut Self = cfg.set_enforce_trusted_proxy(false);
        let _: &mut Self = cfg.set_strip_untrusted_client_cert_headers(false);
        let _: &mut Self = cfg.set_excluded_paths(Vec::new());
        cfg
    }

    /// Enterprise Preset 3: Nginx/HAProxy ingress client certificate verification (`X-SSL-Client-*`).
    ///
    /// # Returns
    ///
    /// - `Self` - Nginx ingress client certificate configuration.
    #[must_use]
    pub fn nginx_ingress_client_cert() -> Self {
        let mut cfg: Self = Self::spiffe_service_mesh();
        let _: &mut Self = cfg.set_accept_xfcc_header(false);
        let _: &mut Self = cfg.set_accept_nginx_ssl_headers(true);
        let _: &mut Self = cfg.set_enforce_trusted_proxy(false);
        cfg
    }

    /// Enterprise Preset 4: Strict Envoy/Istio XFCC zero-trust enforcement with expiration and identity propagation.
    ///
    /// # Returns
    ///
    /// - `Self` - Envoy XFCC zero-trust configuration.
    #[must_use]
    pub fn envoy_xfcc_zero_trust() -> Self {
        let mut cfg: Self = Self::spiffe_service_mesh();
        let _: &mut Self = cfg.set_excluded_paths(Vec::new());
        cfg
    }

    /// Enterprise Preset 5: Non-blocking audit mode evaluating Envoy XFCC and Nginx SSL headers without rejecting traffic.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit configuration.
    #[must_use]
    pub fn monitor_audit() -> Self {
        let mut cfg: Self = Self::spiffe_service_mesh();
        let _: &mut Self = cfg.set_monitor_only(true);
        let _: &mut Self = cfg.set_accept_nginx_ssl_headers(true);
        let _: &mut Self = cfg.set_enforce_trusted_proxy(false);
        let _: &mut Self = cfg.set_strip_untrusted_client_cert_headers(false);
        cfg
    }

    /// Adds a trusted-proxy CIDR string (`IPv4/mask` or `IPv6/mask`).
    ///
    /// # Arguments
    ///
    /// - `S` - CIDR string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_trusted_proxy_cidr<S>(mut self, cidr: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_trusted_proxy_cidrs().push(cidr.into());
        self
    }

    /// Adds a pinned SHA-256 certificate fingerprint allowlist entry.
    ///
    /// # Arguments
    ///
    /// - `S` - Hex SHA-256 fingerprint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_fingerprint<S>(mut self, fp: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_fingerprints().push(fp.into());
        self
    }

    /// Adds a revoked SHA-256 certificate fingerprint (CRL blocklist entry; always overrides allowlists).
    ///
    /// # Arguments
    ///
    /// - `S` - Hex SHA-256 fingerprint.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_revoked_fingerprint<S>(mut self, fp: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_revoked_fingerprints().push(fp.into());
        self
    }

    /// Adds a global SPIFFE URI allow/prefix rule.
    ///
    /// # Arguments
    ///
    /// - `S` - SPIFFE URI rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_spiffe_rule<S>(mut self, rule: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_spiffe_rules().push(rule.into());
        self
    }

    /// Adds a global Subject Common Name (`CN`) allowlist entry.
    ///
    /// # Arguments
    ///
    /// - `S` - Subject CN.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_cn<S>(mut self, cn: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_cns().push(cn.into());
        self
    }

    /// Adds a global Subject Organizational Unit (`OU`) allowlist entry.
    ///
    /// # Arguments
    ///
    /// - `S` - Subject OU.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_ou<S>(mut self, ou: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_ous().push(ou.into());
        self
    }

    /// Adds a global Issuer DN allowlist entry.
    ///
    /// # Arguments
    ///
    /// - `S` - Issuer DN.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_issuer<S>(mut self, issuer: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_issuers().push(issuer.into());
        self
    }

    /// Adds a global DNS SAN allowlist entry.
    ///
    /// # Arguments
    ///
    /// - `S` - DNS SAN.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_allowed_dns_san<S>(mut self, san: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_allowed_dns_sans().push(san.into());
        self
    }

    /// Appends a per-route mTLS policy override rule.
    ///
    /// # Arguments
    ///
    /// - `MtlsRouteRule` - Route override rule.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_route_rule(mut self, rule: MtlsRouteRule) -> Self {
        self.get_mut_route_rules().push(rule);
        self
    }

    /// Adds a globally excluded exact path.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact `/`-anchored path.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_excluded_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_paths().push(path.into());
        self
    }

    /// Adds a globally excluded segment-bounded path prefix.
    ///
    /// # Arguments
    ///
    /// - `S` - `/`-anchored path prefix.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated [`MtlsGuardConfig`].
    #[must_use]
    pub fn with_excluded_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_excluded_prefixes().push(prefix.into());
        self
    }
}

impl CompiledPolicyScope {
    /// Compiles a global or route-level policy scope from raw declarative lists.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether pinned fingerprints are strictly required.
    /// - `&[String]` - Raw SHA-256 fingerprint allowlist.
    /// - `&[String]` - Raw SPIFFE URI rules.
    /// - `&[String]` - Raw Subject CN allowlist.
    /// - `&[String]` - Raw Subject OU allowlist.
    /// - `&[String]` - Raw Issuer DN allowlist.
    /// - `&[String]` - Raw DNS SAN allowlist.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardResult<Self>` - Compiled scope or validation error.
    pub(crate) fn compile(
        require_pinned_fingerprint: bool,
        raw_fps: &[String],
        raw_spiffe: &[String],
        raw_cns: &[String],
        raw_ous: &[String],
        raw_issuers: &[String],
        raw_sans: &[String],
    ) -> MtlsGuardResult<Self> {
        let allowed_fingerprints: Box<[[u8; SHA256_BYTES]]> = compile_fingerprint_list(raw_fps)?;
        let mut spiffe_first_mask: PrefixMask256 = PrefixMask256::default();
        let mut spiffe_rules: Vec<CompiledSpiffeRule> = Vec::with_capacity(raw_spiffe.len());
        for raw in raw_spiffe {
            let compiled: CompiledSpiffeRule = compile_spiffe_rule(raw)?;
            let first_td_byte: u8 = compiled.normalized.as_bytes()[SPIFFE_SCHEME_PREFIX.len()];
            spiffe_first_mask.insert(first_td_byte);
            spiffe_first_mask.insert(first_td_byte.to_ascii_uppercase());
            if !spiffe_rules.contains(&compiled) {
                spiffe_rules.push(compiled);
            }
        }
        let (cn_len_mask, allowed_cns): (u64, Box<[Box<str>]>) = compile_identity_list(raw_cns)?;
        let (ou_len_mask, allowed_ous): (u64, Box<[Box<str>]>) = compile_identity_list(raw_ous)?;
        let (issuer_len_mask, allowed_issuers): (u64, Box<[Box<str>]>) =
            compile_identity_list(raw_issuers)?;
        let (dns_san_len_mask, allowed_dns_sans): (u64, Box<[Box<str>]>) =
            compile_identity_list(raw_sans)?;
        Ok(Self {
            require_pinned_fingerprint: require_pinned_fingerprint
                || !allowed_fingerprints.is_empty(),
            allowed_fingerprints,
            spiffe_first_mask,
            spiffe_rules: spiffe_rules.into_boxed_slice(),
            cn_len_mask,
            allowed_cns,
            ou_len_mask,
            allowed_ous,
            issuer_len_mask,
            allowed_issuers,
            dns_san_len_mask,
            allowed_dns_sans,
        })
    }

    /// Checks whether a candidate SPIFFE URI matches any rule in this scope using the 256-bit prefilter.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate SPIFFE URI.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn matches_spiffe(&self, uri: &str) -> bool {
        let Self {
            spiffe_first_mask,
            spiffe_rules,
            ..
        } = self;
        let ub: &[u8] = uri.as_bytes();
        if ub.len() <= SPIFFE_SCHEME_PREFIX.len()
            || !spiffe_first_mask.contains(ub[SPIFFE_SCHEME_PREFIX.len()])
        {
            return false;
        }
        for rule in spiffe_rules.iter() {
            if matches_spiffe_rule(uri, rule) {
                return true;
            }
        }
        false
    }
}

impl MtlsGuardEngineInner {
    /// Checks whether normalized `path` is globally excluded via exact or prefix exclusion rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn is_path_excluded(&self, path: &str) -> bool {
        let Self {
            has_exclusions,
            excluded_root_exact,
            excluded_exact_mask,
            excluded_exact_len_mask,
            excluded_exact_small,
            excluded_exact_set,
            excluded_root_prefix,
            excluded_prefix_mask,
            excluded_prefixes,
            ..
        } = self;
        if !*has_exclusions {
            return false;
        }
        if path == ROOT_PATH {
            return *excluded_root_exact || *excluded_root_prefix;
        }
        let pb: &[u8] = path.as_bytes();
        let b1: u8 = pb[1];
        if (*excluded_exact_len_mask & length_mask_bit(pb.len())) != 0
            && excluded_exact_mask.contains(b1)
        {
            if let Some(set) = excluded_exact_set.as_ref() {
                if set.contains(path) {
                    return true;
                }
            } else {
                for item in excluded_exact_small.iter() {
                    if item.as_ref() == path {
                        return true;
                    }
                }
            }
        }
        if *excluded_root_prefix {
            return true;
        }
        if excluded_prefix_mask.contains(b1) {
            for pref in excluded_prefixes.iter() {
                if matches_segment_prefix(pb, pref.as_bytes()) {
                    return true;
                }
            }
        }
        false
    }

    /// Resolves the highest-precedence [`CompiledRouteRule`] matching normalized `path` (exact -> longest-prefix).
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledRouteRule>` - Matched route rule, if any.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn resolve_route_rule(&self, path: &str) -> Option<&CompiledRouteRule> {
        let Self {
            has_route_rules,
            exact_root_route,
            exact_route_mask,
            exact_route_len_mask,
            exact_routes,
            has_root_prefix_route,
            prefix_route_mask,
            prefix_routes,
            ..
        } = self;
        if !*has_route_rules {
            return None;
        }
        if path == ROOT_PATH {
            if let Some(root) = exact_root_route.as_ref() {
                return Some(root);
            }
            if *has_root_prefix_route {
                for rule in prefix_routes.iter() {
                    if rule.pattern.as_ref() == ROOT_PATH {
                        return Some(rule);
                    }
                }
            }
            return None;
        }
        let pb: &[u8] = path.as_bytes();
        let b1: u8 = pb[1];
        if (*exact_route_len_mask & length_mask_bit(pb.len())) != 0 && exact_route_mask.contains(b1)
        {
            for rule in exact_routes.iter() {
                if rule.pattern.as_ref() == path {
                    return Some(rule);
                }
            }
        }
        if prefix_route_mask.contains(b1) || *has_root_prefix_route {
            for rule in prefix_routes.iter() {
                if rule.pattern.as_ref() == ROOT_PATH
                    || matches_segment_prefix(pb, rule.pattern.as_bytes())
                {
                    return Some(rule);
                }
            }
        }
        None
    }

    /// Records atomic decision counters on the current thread's cache-line-aligned stripe.
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardDecision` - Final decision.
    /// - `bool` - Whether rejection was actively enforced.
    /// - `bool` - Whether untrusted headers were stripped.
    /// - `bool` - Whether downstream identity headers were propagated.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn record_decision(
        &self,
        decision: MtlsGuardDecision,
        enforced: bool,
        spoof_stripped: bool,
        identity_propagated: bool,
    ) {
        let Self {
            stripes,
            monitor_only,
            ..
        } = self;
        let stripe: &MtlsTelemetryStripe = &stripes[current_telemetry_stripe()];
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        if spoof_stripped {
            stripe
                .spoofed_headers_stripped
                .fetch_add(1, Ordering::Relaxed);
        }
        if identity_propagated {
            stripe
                .identity_headers_propagated
                .fetch_add(1, Ordering::Relaxed);
        }
        match decision {
            MtlsGuardDecision::AllowedDisabled => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_disabled.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedExcluded => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_excluded.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedExemptRoute => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_exempt_route.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedVerified => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_verified.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedSpiffe => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_verified.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedPinnedFingerprint => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_verified.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedSubjectMatch => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_verified.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::AllowedSanMatch => {
                stripe.allowed_requests.fetch_add(1, Ordering::Relaxed);
                stripe.allowed_verified.fetch_add(1, Ordering::Relaxed);
                return;
            }
            MtlsGuardDecision::BlockedMissingCert => {
                stripe.blocked_missing_cert.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedVerifyFailed => {
                stripe.blocked_verify_failed.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedExpiredCert => {
                stripe.blocked_expired.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedRevokedFingerprint => {
                stripe.blocked_revoked.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedUntrustedProxy => {
                stripe
                    .blocked_untrusted_proxy
                    .fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedUnpinnedFingerprint => {
                stripe.blocked_unpinned.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedSpiffeDenied => {
                stripe.blocked_spiffe_denied.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedSubjectDenied => {
                stripe
                    .blocked_subject_denied
                    .fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedSanDenied => {
                stripe.blocked_san_denied.fetch_add(1, Ordering::Relaxed);
            }
            MtlsGuardDecision::BlockedMalformedHeader => {
                stripe.blocked_malformed.fetch_add(1, Ordering::Relaxed);
            }
        }
        stripe.blocked_requests.fetch_add(1, Ordering::Relaxed);
        if enforced {
            stripe.blocked_enforced.fetch_add(1, Ordering::Relaxed);
        } else if *monitor_only {
            stripe.blocked_monitor_only.fetch_add(1, Ordering::Relaxed);
        } else {
            stripe.blocked_tagged.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl MtlsGuardEngine {
    /// Validates and compiles a [`MtlsGuardConfig`] into an immutable zero-allocation [`MtlsGuardEngine`].
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardConfig` - Declarative mTLS guard configuration.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardResult<Self>` - Compiled engine or validation [`MtlsGuardError`].
    pub fn compile(config: MtlsGuardConfig) -> MtlsGuardResult<Self> {
        let unauth_code: usize = config.get_unauthenticated_status_code();
        if !(400..=599).contains(&unauth_code) {
            return Err(MtlsGuardError::InvalidStatusCode(unauth_code));
        }
        let forb_code: usize = config.get_forbidden_status_code();
        if !(400..=599).contains(&forb_code) {
            return Err(MtlsGuardError::InvalidStatusCode(forb_code));
        }
        let ct_trimmed: &str = config.get_reject_content_type().trim();
        if ct_trimmed.is_empty() || has_ctl_bytes(ct_trimmed.as_bytes()) {
            return Err(MtlsGuardError::InvalidContentType(
                config.get_reject_content_type().clone(),
            ));
        }
        let trusted_proxies: CompiledProxyCidrs =
            compile_proxy_cidrs(config.get_trusted_proxy_cidrs())?;
        let revoked_fingerprints: Box<[[u8; SHA256_BYTES]]> =
            compile_fingerprint_list(config.get_revoked_fingerprints())?;
        let global_scope: CompiledPolicyScope = CompiledPolicyScope::compile(
            false,
            config.get_allowed_fingerprints(),
            config.get_allowed_spiffe_rules(),
            config.get_allowed_cns(),
            config.get_allowed_ous(),
            config.get_allowed_issuers(),
            config.get_allowed_dns_sans(),
        )?;

        let mut excluded_root_exact: bool = false;
        let mut excluded_exact_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_exact_len_mask: u64 = 0;
        let mut excluded_exact_list: Vec<Box<str>> = Vec::new();
        for raw in config.get_excluded_paths() {
            let norm: String = normalize_path_rule(raw)?;
            if norm.as_str() == ROOT_PATH {
                excluded_root_exact = true;
            } else {
                let nb: &[u8] = norm.as_bytes();
                excluded_exact_mask.insert(nb[1]);
                excluded_exact_len_mask |= length_mask_bit(nb.len());
                let boxed: Box<str> = norm.into_boxed_str();
                if !excluded_exact_list.contains(&boxed) {
                    excluded_exact_list.push(boxed);
                }
            }
        }
        let (excluded_exact_small, excluded_exact_set): ExactPathPartition =
            if excluded_exact_list.len() <= EXACT_LINEAR_THRESHOLD {
                (excluded_exact_list.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<Box<str>> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for item in excluded_exact_list {
                    let _: bool = set.insert(item);
                }
                (Box::from([]), Some(set))
            };

        let mut excluded_root_prefix: bool = false;
        let mut excluded_prefix_mask: PrefixMask256 = PrefixMask256::default();
        let mut excluded_prefix_vec: Vec<String> = Vec::new();
        for raw in config.get_excluded_prefixes() {
            let norm: String = normalize_path_rule(raw)?;
            if norm.as_str() == ROOT_PATH {
                excluded_root_prefix = true;
            } else {
                excluded_prefix_mask.insert(norm.as_bytes()[1]);
                if !excluded_prefix_vec.contains(&norm) {
                    excluded_prefix_vec.push(norm);
                }
            }
        }
        excluded_prefix_vec
            .sort_by(|a: &String, b: &String| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        let excluded_prefixes: Box<[Box<str>]> = excluded_prefix_vec
            .into_iter()
            .map(String::into_boxed_str)
            .collect::<Vec<Box<str>>>()
            .into_boxed_slice();
        let has_exclusions: bool = excluded_root_exact
            || !excluded_exact_small.is_empty()
            || excluded_exact_set.is_some()
            || excluded_root_prefix
            || !excluded_prefixes.is_empty();

        let mut exact_root_route: Option<CompiledRouteRule> = None;
        let mut exact_route_mask: PrefixMask256 = PrefixMask256::default();
        let mut exact_route_len_mask: u64 = 0;
        let mut exact_routes_vec: Vec<CompiledRouteRule> = Vec::new();
        let mut has_root_prefix_route: bool = false;
        let mut prefix_route_mask: PrefixMask256 = PrefixMask256::default();
        let mut prefix_routes_vec: Vec<CompiledRouteRule> = Vec::new();
        for rule in config.get_route_rules() {
            let name_trim: &str = rule.get_name().trim();
            if name_trim.is_empty() || has_ctl_bytes(name_trim.as_bytes()) {
                return Err(MtlsGuardError::InvalidRuleName(rule.get_name().clone()));
            }
            let norm_pat: String = normalize_path_rule(rule.get_pattern())?;
            let eff_fps: &[String] = if rule.get_allowed_fingerprints().is_empty() {
                config.get_allowed_fingerprints()
            } else {
                rule.get_allowed_fingerprints()
            };
            let eff_spiffe: &[String] = if rule.get_allowed_spiffe_rules().is_empty() {
                config.get_allowed_spiffe_rules()
            } else {
                rule.get_allowed_spiffe_rules()
            };
            let eff_cns: &[String] = if rule.get_allowed_cns().is_empty() {
                config.get_allowed_cns()
            } else {
                rule.get_allowed_cns()
            };
            let eff_ous: &[String] = if rule.get_allowed_ous().is_empty() {
                config.get_allowed_ous()
            } else {
                rule.get_allowed_ous()
            };
            let eff_issuers: &[String] = if rule.get_allowed_issuers().is_empty() {
                config.get_allowed_issuers()
            } else {
                rule.get_allowed_issuers()
            };
            let eff_sans: &[String] = if rule.get_allowed_dns_sans().is_empty() {
                config.get_allowed_dns_sans()
            } else {
                rule.get_allowed_dns_sans()
            };
            let scope: CompiledPolicyScope = CompiledPolicyScope::compile(
                rule.get_require_pinned_fingerprint(),
                eff_fps,
                eff_spiffe,
                eff_cns,
                eff_ous,
                eff_issuers,
                eff_sans,
            )?;
            let compiled_rule: CompiledRouteRule = CompiledRouteRule {
                name: Box::from(name_trim),
                pattern: norm_pat.clone().into_boxed_str(),
                exempt: rule.get_exempt(),
                scope,
            };
            match rule.get_match_kind() {
                MtlsPathMatch::Exact => {
                    if norm_pat.as_str() == ROOT_PATH {
                        if exact_root_route.is_some() {
                            return Err(MtlsGuardError::DuplicateRouteRule(norm_pat));
                        }
                        exact_root_route = Some(compiled_rule);
                    } else {
                        if exact_routes_vec
                            .iter()
                            .any(|r: &CompiledRouteRule| r.pattern.as_ref() == norm_pat.as_str())
                        {
                            return Err(MtlsGuardError::DuplicateRouteRule(norm_pat));
                        }
                        let nb: &[u8] = norm_pat.as_bytes();
                        exact_route_mask.insert(nb[1]);
                        exact_route_len_mask |= length_mask_bit(nb.len());
                        exact_routes_vec.push(compiled_rule);
                    }
                }
                MtlsPathMatch::Prefix => {
                    if prefix_routes_vec
                        .iter()
                        .any(|r: &CompiledRouteRule| r.pattern.as_ref() == norm_pat.as_str())
                    {
                        return Err(MtlsGuardError::DuplicateRouteRule(norm_pat));
                    }
                    if norm_pat.as_str() == ROOT_PATH {
                        has_root_prefix_route = true;
                    } else {
                        prefix_route_mask.insert(norm_pat.as_bytes()[1]);
                    }
                    prefix_routes_vec.push(compiled_rule);
                }
            }
        }
        prefix_routes_vec.sort_by(|a: &CompiledRouteRule, b: &CompiledRouteRule| {
            b.pattern
                .len()
                .cmp(&a.pattern.len())
                .then_with(|| a.pattern.cmp(&b.pattern))
        });
        let has_route_rules: bool = exact_root_route.is_some()
            || !exact_routes_vec.is_empty()
            || !prefix_routes_vec.is_empty();

        let emit_status_header: bool = config.get_emit_status_header();
        let reject_body: &str = config.get_reject_body().as_str();
        let prebuilt_unauth_wire: Box<[u8]> = build_reject_wire(
            unauth_code,
            ct_trimmed,
            reject_body,
            emit_status_header,
            false,
        );
        let prebuilt_unauth_head_wire: Box<[u8]> = build_reject_wire(
            unauth_code,
            ct_trimmed,
            reject_body,
            emit_status_header,
            true,
        );
        let prebuilt_forbidden_wire: Box<[u8]> = build_reject_wire(
            forb_code,
            ct_trimmed,
            reject_body,
            emit_status_header,
            false,
        );
        let prebuilt_forbidden_head_wire: Box<[u8]> =
            build_reject_wire(forb_code, ct_trimmed, reject_body, emit_status_header, true);
        let stripes: Box<MtlsTelemetryStripeArray> =
            Box::new(from_fn(|_: usize| MtlsTelemetryStripe::default()));

        Ok(Self {
            inner: Arc::new(MtlsGuardEngineInner {
                enabled: config.get_enabled(),
                mode: config.get_mode(),
                monitor_only: config.get_monitor_only(),
                trusted_proxies,
                enforce_trusted_proxy: config.get_enforce_trusted_proxy(),
                strip_untrusted_client_cert_headers: config
                    .get_strip_untrusted_client_cert_headers(),
                require_client_cert: config.get_require_client_cert(),
                accept_xfcc_header: config.get_accept_xfcc_header(),
                accept_nginx_ssl_headers: config.get_accept_nginx_ssl_headers(),
                check_expiration: config.get_check_expiration(),
                revoked_fingerprints,
                global_scope,
                has_route_rules,
                exact_root_route,
                exact_route_mask,
                exact_route_len_mask,
                exact_routes: exact_routes_vec.into_boxed_slice(),
                has_root_prefix_route,
                prefix_route_mask,
                prefix_routes: prefix_routes_vec.into_boxed_slice(),
                has_exclusions,
                excluded_root_exact,
                excluded_exact_mask,
                excluded_exact_len_mask,
                excluded_exact_small,
                excluded_exact_set,
                excluded_root_prefix,
                excluded_prefix_mask,
                excluded_prefixes,
                propagate_identity_headers: config.get_propagate_identity_headers(),
                emit_status_header,
                unauthenticated_status_code: unauth_code,
                forbidden_status_code: forb_code,
                reject_content_type: Box::from(ct_trimmed),
                reject_body: Box::from(reject_body),
                prebuilt_unauth_wire,
                prebuilt_unauth_head_wire,
                prebuilt_forbidden_wire,
                prebuilt_forbidden_head_wire,
                stripes,
            }),
        })
    }

    /// Compiles one of the five built-in enterprise [`MtlsGuardPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardResult<Self>` - Compiled engine.
    pub fn from_preset(preset: MtlsGuardPreset) -> MtlsGuardResult<Self> {
        Self::compile(MtlsGuardConfig::from_preset(preset))
    }

    /// Reports whether this engine is enabled.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        let Self { inner } = self;
        inner.enabled
    }

    /// Evaluates a request synchronously using the live UTC clock.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct TCP peer IP address, if available.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/tagged/monitored, or `None` when async wire rejection is staged.
    #[inline]
    pub fn evaluate_request_sync(
        &self,
        peer_ip: Option<IpAddr>,
        ctx: &mut Context,
    ) -> Option<Status> {
        let Self { inner } = self;
        let now_unix: u64 = if inner.check_expiration {
            current_unix_secs()
        } else {
            0
        };
        self.evaluate_request_at_unix(peer_ip, ctx, now_unix)
    }

    /// Evaluates a request synchronously at an explicit UTC Unix timestamp `now_unix` for deterministic expiration enforcement.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct TCP peer IP address, if available.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Reference UTC Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed/tagged/monitored, or `None` when async wire rejection is staged.
    #[inline]
    pub fn evaluate_request_at_unix(
        &self,
        peer_ip: Option<IpAddr>,
        ctx: &mut Context,
        now_unix: u64,
    ) -> Option<Status> {
        let Self { inner } = self;
        if !inner.enabled {
            inner.record_decision(MtlsGuardDecision::AllowedDisabled, false, false, false);
            store_summary_reusing_slot(
                ctx,
                SummaryUpdate {
                    decision: MtlsGuardDecision::AllowedDisabled,
                    cert_source: MtlsCertSource::None,
                    blocked: false,
                    monitor_only: inner.monitor_only,
                    enforced: false,
                    spoof_stripped: false,
                    matched_route: "",
                    fingerprint: None,
                    spiffe_id: "",
                    subject_cn: "",
                    subject_ou: "",
                    issuer_dn: "",
                    dns_san: "",
                },
            );
            return Some(Status::Continue);
        }
        let norm_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
        if inner.is_path_excluded(norm_path) {
            inner.record_decision(MtlsGuardDecision::AllowedExcluded, false, false, false);
            store_summary_reusing_slot(
                ctx,
                SummaryUpdate {
                    decision: MtlsGuardDecision::AllowedExcluded,
                    cert_source: MtlsCertSource::None,
                    blocked: false,
                    monitor_only: inner.monitor_only,
                    enforced: false,
                    spoof_stripped: false,
                    matched_route: "",
                    fingerprint: None,
                    spiffe_id: "",
                    subject_cn: "",
                    subject_ou: "",
                    issuer_dn: "",
                    dns_san: "",
                },
            );
            return Some(Status::Continue);
        }
        let route_rule: Option<&CompiledRouteRule> = inner.resolve_route_rule(norm_path);
        let route_name: &str = route_rule.map_or("", |r: &CompiledRouteRule| r.name.as_ref());
        if let Some(rule) = route_rule
            && rule.exempt
        {
            inner.record_decision(MtlsGuardDecision::AllowedExemptRoute, false, false, false);
            store_summary_reusing_slot(
                ctx,
                SummaryUpdate {
                    decision: MtlsGuardDecision::AllowedExemptRoute,
                    cert_source: MtlsCertSource::None,
                    blocked: false,
                    monitor_only: inner.monitor_only,
                    enforced: false,
                    spoof_stripped: false,
                    matched_route: route_name,
                    fingerprint: None,
                    spiffe_id: "",
                    subject_cn: "",
                    subject_ou: "",
                    issuer_dn: "",
                    dns_san: "",
                },
            );
            return Some(Status::Continue);
        }
        let scope: &CompiledPolicyScope =
            route_rule.map_or(&inner.global_scope, |r: &CompiledRouteRule| &r.scope);

        let peer_trusted: bool = if !inner.enforce_trusted_proxy || !inner.trusted_proxies.has_rules
        {
            true
        } else {
            peer_ip.is_some_and(|ip: IpAddr| proxy_cidr_contains(&inner.trusted_proxies, ip))
        };

        if !peer_trusted {
            let has_any: bool = extract_cert_headers_single_pass(ctx.get_request().get_headers())
                .has_any_cert_header;
            let mut stripped: bool = false;
            if has_any && inner.strip_untrusted_client_cert_headers {
                strip_client_cert_headers_in_place(ctx.get_mut_request());
                stripped = true;
            }
            if has_any || inner.require_client_cert {
                let outcome: HeaderEvalOutcome = HeaderEvalOutcome {
                    decision: MtlsGuardDecision::BlockedUntrustedProxy,
                    source: MtlsCertSource::None,
                    ..HeaderEvalOutcome::default()
                };
                return self.finalize_violation(ctx, &outcome, stripped, route_name);
            }
            inner.record_decision(MtlsGuardDecision::AllowedVerified, false, stripped, false);
            store_summary_reusing_slot(
                ctx,
                SummaryUpdate {
                    decision: MtlsGuardDecision::AllowedVerified,
                    cert_source: MtlsCertSource::None,
                    blocked: false,
                    monitor_only: inner.monitor_only,
                    enforced: false,
                    spoof_stripped: stripped,
                    matched_route: route_name,
                    fingerprint: None,
                    spiffe_id: "",
                    subject_cn: "",
                    subject_ou: "",
                    issuer_dn: "",
                    dns_san: "",
                },
            );
            return Some(Status::Continue);
        }

        let outcome: HeaderEvalOutcome =
            self.evaluate_headers_borrowed(ctx.get_request().get_headers(), scope, now_unix);

        if !outcome.decision.is_allowed() {
            return self.finalize_violation(ctx, &outcome, false, route_name);
        }

        let mut propagated: bool = false;
        if inner.propagate_identity_headers && outcome.source != MtlsCertSource::None {
            let status_tok: &'static str = outcome
                .decision
                .status_label(inner.monitor_only, inner.mode);
            let req_headers: &mut RequestHeaders = ctx.get_mut_request().get_mut_headers();
            let primary_id: &str = if !outcome.spiffe_id.is_empty() {
                outcome.spiffe_id.as_str()
            } else if !outcome.subject_cn.is_empty() {
                outcome.subject_cn.as_str()
            } else if !outcome.dns_san.is_empty() {
                outcome.dns_san.as_str()
            } else {
                ""
            };
            if !primary_id.is_empty() {
                set_request_header_in_place(req_headers, HEADER_X_CLIENT_IDENTITY, primary_id);
            }
            if !outcome.spiffe_id.is_empty() {
                set_request_header_in_place(
                    req_headers,
                    HEADER_X_CLIENT_SPIFFE_ID,
                    outcome.spiffe_id.as_str(),
                );
            }
            set_request_header_in_place(req_headers, HEADER_X_MTLS_STATUS, status_tok);
            propagated = true;
        }
        inner.record_decision(outcome.decision, false, false, propagated);
        store_summary_reusing_slot(
            ctx,
            SummaryUpdate {
                decision: outcome.decision,
                cert_source: outcome.source,
                blocked: false,
                monitor_only: inner.monitor_only,
                enforced: false,
                spoof_stripped: false,
                matched_route: route_name,
                fingerprint: outcome.fingerprint.as_ref(),
                spiffe_id: outcome.spiffe_id.as_str(),
                subject_cn: outcome.subject_cn.as_str(),
                subject_ou: outcome.subject_ou.as_str(),
                issuer_dn: outcome.issuer_dn.as_str(),
                dns_san: outcome.dns_san.as_str(),
            },
        );
        Some(Status::Continue)
    }

    /// Evaluates borrowed request headers against `scope`, CRL revocations, and expiration clock.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming request headers.
    /// - `&CompiledPolicyScope` - Active global or route-override policy scope.
    /// - `u64` - Reference UTC Unix timestamp.
    ///
    /// # Returns
    ///
    /// - `HeaderEvalOutcome` - Decision, source, decoded fingerprint, and extracted identity strings.
    fn evaluate_headers_borrowed(
        &self,
        headers: &RequestHeaders,
        scope: &CompiledPolicyScope,
        now_unix: u64,
    ) -> HeaderEvalOutcome {
        let Self { inner } = self;
        let extracted: ExtractedCertHeaders<'_> = extract_cert_headers_single_pass(headers);

        let mut source: MtlsCertSource = MtlsCertSource::None;
        let mut raw_fp: Option<&str> = None;
        let mut spiffe_uri: Option<&str> = None;
        let mut subject_dn: Option<&str> = None;
        let mut issuer_dn: Option<&str> = None;
        let mut dns_san: Option<&str> = None;

        if inner.accept_xfcc_header
            && let Some(xfcc_val) = extracted.xfcc
        {
            let trimmed: &str = xfcc_val.trim();
            if !trimmed.is_empty() {
                let parsed: ParsedXfcc<'_> = parse_xfcc_header(trimmed);
                if parsed.malformed {
                    return HeaderEvalOutcome {
                        decision: MtlsGuardDecision::BlockedMalformedHeader,
                        source: MtlsCertSource::EnvoyXfcc,
                        ..HeaderEvalOutcome::default()
                    };
                }
                if parsed.hash.is_some()
                    || parsed.uri.is_some()
                    || parsed.subject.is_some()
                    || parsed.dns.is_some()
                    || parsed.cert.is_some()
                {
                    source = MtlsCertSource::EnvoyXfcc;
                    raw_fp = parsed.hash;
                    spiffe_uri = parsed.uri;
                    subject_dn = parsed.subject;
                    dns_san = parsed.dns;
                    issuer_dn = extracted.ssl_issuer_dn;
                }
            }
        }

        if source == MtlsCertSource::None && inner.accept_nginx_ssl_headers {
            if let Some(verify_val) = extracted.ssl_verify {
                let vt: &str = verify_val.trim();
                if vt.eq_ignore_ascii_case("SUCCESS") {
                    source = MtlsCertSource::NginxSsl;
                    raw_fp = extracted.ssl_fingerprint;
                    subject_dn = extracted.ssl_subject_dn;
                    issuer_dn = extracted.ssl_issuer_dn;
                } else if vt.eq_ignore_ascii_case("NONE") {
                    if inner.require_client_cert {
                        return HeaderEvalOutcome {
                            decision: MtlsGuardDecision::BlockedMissingCert,
                            source: MtlsCertSource::NginxSsl,
                            ..HeaderEvalOutcome::default()
                        };
                    }
                    return HeaderEvalOutcome {
                        decision: MtlsGuardDecision::AllowedVerified,
                        source: MtlsCertSource::None,
                        ..HeaderEvalOutcome::default()
                    };
                } else {
                    return HeaderEvalOutcome {
                        decision: MtlsGuardDecision::BlockedVerifyFailed,
                        source: MtlsCertSource::NginxSsl,
                        ..HeaderEvalOutcome::default()
                    };
                }
            } else if extracted.ssl_fingerprint.is_some() || extracted.ssl_subject_dn.is_some() {
                source = MtlsCertSource::NginxSsl;
                raw_fp = extracted.ssl_fingerprint;
                subject_dn = extracted.ssl_subject_dn;
                issuer_dn = extracted.ssl_issuer_dn;
            }
        }

        if source == MtlsCertSource::None {
            if inner.require_client_cert {
                return HeaderEvalOutcome {
                    decision: MtlsGuardDecision::BlockedMissingCert,
                    source: MtlsCertSource::None,
                    ..HeaderEvalOutcome::default()
                };
            }
            return HeaderEvalOutcome {
                decision: MtlsGuardDecision::AllowedVerified,
                source: MtlsCertSource::None,
                ..HeaderEvalOutcome::default()
            };
        }

        let subject_cn_str: &str = subject_dn
            .and_then(|dn: &str| extract_dn_attribute(dn, "CN"))
            .unwrap_or("");
        let subject_ou_str: &str = subject_dn
            .and_then(|dn: &str| extract_dn_attribute(dn, "OU"))
            .unwrap_or("");
        let spiffe_str: &str = spiffe_uri.unwrap_or("");
        let issuer_str: &str = issuer_dn.map_or("", str::trim);
        let dns_str: &str = dns_san.unwrap_or("");

        let mut out: HeaderEvalOutcome = HeaderEvalOutcome {
            decision: MtlsGuardDecision::AllowedVerified,
            source,
            fingerprint: None,
            spiffe_id: spiffe_str.to_owned(),
            subject_cn: subject_cn_str.to_owned(),
            subject_ou: subject_ou_str.to_owned(),
            issuer_dn: issuer_str.to_owned(),
            dns_san: dns_str.to_owned(),
        };

        if let Some(fp_raw) = raw_fp {
            match decode_sha256_hex_simd(fp_raw) {
                Some(parsed) => out.fingerprint = Some(parsed),
                None => {
                    out.decision = MtlsGuardDecision::BlockedMalformedHeader;
                    return out;
                }
            }
        }

        if inner.check_expiration
            && let Some(not_after_raw) = extracted.ssl_not_after
        {
            let Some(exp_unix) = parse_cert_not_after_unix(not_after_raw) else {
                out.decision = MtlsGuardDecision::BlockedMalformedHeader;
                return out;
            };
            if exp_unix <= now_unix {
                out.decision = MtlsGuardDecision::BlockedExpiredCert;
                return out;
            }
        }

        if let Some(fp) = out.fingerprint.as_ref()
            && !inner.revoked_fingerprints.is_empty()
            && inner.revoked_fingerprints.binary_search(fp).is_ok()
        {
            out.decision = MtlsGuardDecision::BlockedRevokedFingerprint;
            return out;
        }

        if scope.require_pinned_fingerprint {
            let pinned_ok: bool =
                out.fingerprint
                    .as_ref()
                    .is_some_and(|fp: &[u8; SHA256_BYTES]| {
                        scope.allowed_fingerprints.binary_search(fp).is_ok()
                    });
            if !pinned_ok {
                out.decision = MtlsGuardDecision::BlockedUnpinnedFingerprint;
                return out;
            }
            out.decision = MtlsGuardDecision::AllowedPinnedFingerprint;
        }

        if !scope.spiffe_rules.is_empty() {
            if spiffe_str.is_empty() || !scope.matches_spiffe(spiffe_str) {
                out.decision = MtlsGuardDecision::BlockedSpiffeDenied;
                return out;
            }
            out.decision = MtlsGuardDecision::AllowedSpiffe;
        }

        if !scope.allowed_cns.is_empty() {
            if subject_cn_str.is_empty()
                || !matches_identity_list(subject_cn_str, scope.cn_len_mask, &scope.allowed_cns)
            {
                out.decision = MtlsGuardDecision::BlockedSubjectDenied;
                return out;
            }
            if out.decision == MtlsGuardDecision::AllowedVerified {
                out.decision = MtlsGuardDecision::AllowedSubjectMatch;
            }
        }

        if !scope.allowed_ous.is_empty() {
            if subject_ou_str.is_empty()
                || !matches_identity_list(subject_ou_str, scope.ou_len_mask, &scope.allowed_ous)
            {
                out.decision = MtlsGuardDecision::BlockedSubjectDenied;
                return out;
            }
            if out.decision == MtlsGuardDecision::AllowedVerified {
                out.decision = MtlsGuardDecision::AllowedSubjectMatch;
            }
        }

        if !scope.allowed_issuers.is_empty() {
            if issuer_str.is_empty()
                || !matches_identity_list(issuer_str, scope.issuer_len_mask, &scope.allowed_issuers)
            {
                out.decision = MtlsGuardDecision::BlockedSubjectDenied;
                return out;
            }
            if out.decision == MtlsGuardDecision::AllowedVerified {
                out.decision = MtlsGuardDecision::AllowedSubjectMatch;
            }
        }

        if !scope.allowed_dns_sans.is_empty() {
            if dns_str.is_empty()
                || !matches_identity_list(dns_str, scope.dns_san_len_mask, &scope.allowed_dns_sans)
            {
                out.decision = MtlsGuardDecision::BlockedSanDenied;
                return out;
            }
            if out.decision == MtlsGuardDecision::AllowedVerified {
                out.decision = MtlsGuardDecision::AllowedSanMatch;
            }
        }

        out
    }

    /// Cold-path finalizer for mTLS policy violations, recording telemetry, summary, and optional pending rejection.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    /// - `&HeaderEvalOutcome` - Evaluation outcome and extracted identities.
    /// - `bool` - Whether untrusted headers were stripped.
    /// - `&str` - Matched route rule name.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `None` when active `Block` rejection is staged, or `Some(Status::Continue)` for `monitor_only`/`TagOnly`.
    #[cold]
    #[inline(never)]
    fn finalize_violation(
        &self,
        ctx: &mut Context,
        outcome: &HeaderEvalOutcome,
        spoof_stripped: bool,
        route_name: &str,
    ) -> Option<Status> {
        let Self { inner } = self;
        let enforced: bool = !inner.monitor_only && inner.mode == MtlsGuardMode::Block;
        inner.record_decision(outcome.decision, enforced, spoof_stripped, false);
        store_summary_reusing_slot(
            ctx,
            SummaryUpdate {
                decision: outcome.decision,
                cert_source: outcome.source,
                blocked: true,
                monitor_only: inner.monitor_only,
                enforced,
                spoof_stripped,
                matched_route: route_name,
                fingerprint: outcome.fingerprint.as_ref(),
                spiffe_id: outcome.spiffe_id.as_str(),
                subject_cn: outcome.subject_cn.as_str(),
                subject_ou: outcome.subject_ou.as_str(),
                issuer_dn: outcome.issuer_dn.as_str(),
                dns_san: outcome.dns_san.as_str(),
            },
        );
        if !enforced {
            return Some(Status::Continue);
        }
        let kind: u8 = if outcome.decision.is_unauthenticated() {
            REJECT_KIND_UNAUTHENTICATED
        } else {
            REJECT_KIND_FORBIDDEN
        };
        store_reject_pending(ctx, kind);
        None
    }

    /// Sends the pre-frozen HTTP/1.1 (`401`/`403` full or `HEAD`) or HTTP/2 & HTTP/3 rejection response on `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    /// - `u8` - Pending reject kind (`1 = 401`, `2 = 403`).
    #[cold]
    #[inline(never)]
    pub(crate) async fn send_reject(&self, stream: &mut Stream, ctx: &mut Context, kind: u8) {
        let Self { inner } = self;
        let is_unauth: bool = kind == REJECT_KIND_UNAUTHENTICATED;
        let is_head: bool = *ctx.get_request().get_method() == Method::Head;
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = match (is_unauth, is_head) {
                (true, true) => inner.prebuilt_unauth_head_wire.as_ref(),
                (true, false) => inner.prebuilt_unauth_wire.as_ref(),
                (false, true) => inner.prebuilt_forbidden_head_wire.as_ref(),
                (false, false) => inner.prebuilt_forbidden_wire.as_ref(),
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            let _: Result<(), ResponseError> = stream.try_flush().await;
            return;
        }
        let status_code: usize = if is_unauth {
            inner.unauthenticated_status_code
        } else {
            inner.forbidden_status_code
        };
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status_code);
        set_response_header_in_place(
            resp.get_mut_headers(),
            CONTENT_TYPE,
            inner.reject_content_type.as_ref(),
        );
        if inner.emit_status_header {
            set_response_header_in_place(
                resp.get_mut_headers(),
                HEADER_X_MTLS_STATUS,
                STATUS_LABEL_BLOCKED,
            );
        }
        if is_head {
            resp.set_body(Vec::new());
        } else {
            resp.set_body(inner.reject_body.as_bytes());
        }
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Completes asynchronous request hook dispatch, emitting a frozen rejection wire frame when staged.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection, or `Status::Continue`.
    pub(crate) async fn process_request_async(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let pending: u8 = take_reject_pending(ctx);
        if pending != REJECT_KIND_NONE {
            self.send_reject(stream, ctx, pending).await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream.get_peer_addr().ok().map(|a: SocketAddr| a.ip());
        if self.evaluate_request_sync(peer_ip, ctx).is_some() {
            return Status::Continue;
        }
        let next_pending: u8 = take_reject_pending(ctx);
        self.send_reject(stream, ctx, next_pending).await;
        Status::Reject
    }

    /// Stamps `X-Mtls-Status` onto the outgoing HTTP response when configured.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline]
    pub fn apply_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        if !inner.enabled || !inner.emit_status_header {
            return Status::Continue;
        }
        let label_opt: Option<&'static str> = find_summary_ref(ctx).map(|s: &MtlsGuardSummary| {
            s.get_decision()
                .status_label(s.get_monitor_only(), inner.mode)
        });
        if let Some(label) = label_opt {
            set_response_header_in_place(
                ctx.get_mut_response().get_mut_headers(),
                HEADER_X_MTLS_STATUS,
                label,
            );
        }
        Status::Continue
    }

    /// Aggregates all 32 cache-line-aligned atomic telemetry stripes into a [`MtlsGuardStats`] snapshot.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardStats` - Summed telemetry counters across all stripes.
    #[must_use]
    pub fn stats(&self) -> MtlsGuardStats {
        let Self { inner } = self;
        let mut snap: MtlsGuardStats = MtlsGuardStats::default();
        for s in inner.stripes.iter() {
            snap.total_requests += s.total_requests.load(Ordering::Relaxed);
            snap.allowed_requests += s.allowed_requests.load(Ordering::Relaxed);
            snap.allowed_disabled += s.allowed_disabled.load(Ordering::Relaxed);
            snap.allowed_excluded += s.allowed_excluded.load(Ordering::Relaxed);
            snap.allowed_exempt_route += s.allowed_exempt_route.load(Ordering::Relaxed);
            snap.allowed_verified += s.allowed_verified.load(Ordering::Relaxed);
            snap.blocked_requests += s.blocked_requests.load(Ordering::Relaxed);
            snap.blocked_enforced += s.blocked_enforced.load(Ordering::Relaxed);
            snap.blocked_monitor_only += s.blocked_monitor_only.load(Ordering::Relaxed);
            snap.blocked_tagged += s.blocked_tagged.load(Ordering::Relaxed);
            snap.blocked_missing_cert += s.blocked_missing_cert.load(Ordering::Relaxed);
            snap.blocked_verify_failed += s.blocked_verify_failed.load(Ordering::Relaxed);
            snap.blocked_expired += s.blocked_expired.load(Ordering::Relaxed);
            snap.blocked_revoked += s.blocked_revoked.load(Ordering::Relaxed);
            snap.blocked_untrusted_proxy += s.blocked_untrusted_proxy.load(Ordering::Relaxed);
            snap.blocked_unpinned += s.blocked_unpinned.load(Ordering::Relaxed);
            snap.blocked_spiffe_denied += s.blocked_spiffe_denied.load(Ordering::Relaxed);
            snap.blocked_subject_denied += s.blocked_subject_denied.load(Ordering::Relaxed);
            snap.blocked_san_denied += s.blocked_san_denied.load(Ordering::Relaxed);
            snap.blocked_malformed += s.blocked_malformed.load(Ordering::Relaxed);
            snap.spoofed_headers_stripped += s.spoofed_headers_stripped.load(Ordering::Relaxed);
            snap.identity_headers_propagated +=
                s.identity_headers_propagated.load(Ordering::Relaxed);
        }
        snap
    }
}

impl MtlsGuardPlugin {
    /// Compiles `config` and installs it as the process-wide singleton engine.
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardConfig` - Declarative mTLS guard configuration.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardResult<&'static MtlsGuardEngine>` - Installed singleton reference or [`MtlsGuardError`].
    pub fn init(config: MtlsGuardConfig) -> MtlsGuardResult<&'static MtlsGuardEngine> {
        let compiled: MtlsGuardEngine = MtlsGuardEngine::compile(config)?;
        let mut installed: bool = false;
        let engine: &'static MtlsGuardEngine = GLOBAL_MTLS_GUARD_ENGINE.get_or_init(|| {
            installed = true;
            compiled
        });
        if installed {
            Ok(engine)
        } else {
            Err(MtlsGuardError::AlreadyInitialized)
        }
    }

    /// Initializes the global singleton engine using one of the five built-in [`MtlsGuardPreset`] profiles.
    ///
    /// # Arguments
    ///
    /// - `MtlsGuardPreset` - Enterprise preset selector.
    ///
    /// # Returns
    ///
    /// - `MtlsGuardResult<&'static MtlsGuardEngine>` - Installed singleton reference or [`MtlsGuardError`].
    pub fn init_preset(preset: MtlsGuardPreset) -> MtlsGuardResult<&'static MtlsGuardEngine> {
        Self::init(MtlsGuardConfig::from_preset(preset))
    }

    /// Returns the installed global [`MtlsGuardEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static MtlsGuardEngine>` - Global engine reference, or `None`.
    #[inline]
    #[must_use]
    pub fn get() -> Option<&'static MtlsGuardEngine> {
        GLOBAL_MTLS_GUARD_ENGINE.get()
    }

    /// Reads a cloned [`MtlsGuardSummary`] from `ctx`, if evaluated on this request.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<MtlsGuardSummary>` - Cloned evaluation summary.
    #[inline]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<MtlsGuardSummary> {
        find_summary_ref(ctx).cloned()
    }

    /// Captures aggregated [`MtlsGuardStats`] from the global engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<MtlsGuardStats>` - Telemetry snapshot.
    #[inline]
    #[must_use]
    pub fn stats() -> Option<MtlsGuardStats> {
        Self::get().map(MtlsGuardEngine::stats)
    }
}

impl ServerHook for MtlsGuardRequestHook {
    /// Constructs a per-request [`MtlsGuardRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously enforces mTLS client certificate policies with zero future allocation on the fast path.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` when async wire rejection is staged.
    #[inline]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = MtlsGuardPlugin::get() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream.get_peer_addr().ok().map(|a: SocketAddr| a.ip());
        engine.evaluate_request_sync(peer_ip, ctx)
    }

    /// Completes asynchronous request hook dispatch when an active rejection frame must be sent.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection, or `Status::Continue`.
    #[inline]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = MtlsGuardPlugin::get() else {
            return Status::Continue;
        };
        engine.process_request_async(stream, ctx).await
    }
}

impl ServerHook for MtlsGuardResponseHook {
    /// Constructs a per-response [`MtlsGuardResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously stamps `X-Mtls-Status` onto outgoing responses with zero future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = MtlsGuardPlugin::get() {
            return Some(engine.apply_response_sync(ctx));
        }
        Some(Status::Continue)
    }

    /// Stamps `X-Mtls-Status` onto outgoing responses when invoked asynchronously.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    #[inline]
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        Self::try_handle_sync(stream, ctx).unwrap_or(Status::Continue)
    }
}
