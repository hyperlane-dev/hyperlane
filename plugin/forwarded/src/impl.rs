use super::*;

/// Implements [`Display`] for [`ForwardedError`].
impl Display for ForwardedError {
    /// Formats a human-readable description of the configuration error.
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
            Self::InvalidCidr(raw) => write!(f, "{ERR_INVALID_CIDR}: {raw}"),
            Self::InvalidPrefixLength(raw) => write!(f, "{ERR_INVALID_PREFIX_LEN}: {raw}"),
            Self::InvalidMaxHops => f.write_str(ERR_INVALID_MAX_HOPS),
        }
    }
}

/// Implements [`Error`] for [`ForwardedError`].
impl Error for ForwardedError {}

/// Inherent parsing and matching methods for [`CidrRange`].
impl CidrRange {
    /// Parses an IPv4/IPv6 CIDR string (`"10.0.0.0/8"`, `"2001:db8::/32"`) or bare IP (`"127.0.0.1"`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw CIDR or IP address string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ForwardedError>` - Canonicalized [`CidrRange`], or a parse error.
    pub fn parse(raw: &str) -> Result<Self, ForwardedError> {
        parse_cidr_rule(raw)
    }

    /// Reports whether `ip` falls inside this CIDR range (canonicalizing IPv4-mapped IPv6).
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` is contained in this CIDR range.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canonical: IpAddr = canonicalize_ip(ip);
        match (self.get_network(), canonical) {
            (IpAddr::V4(net), IpAddr::V4(addr)) => {
                let mask: u32 = ipv4_prefix_mask(self.get_prefix_len());
                (u32::from(addr) & mask) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(addr)) => {
                let mask: u128 = ipv6_prefix_mask(self.get_prefix_len());
                (u128::from(addr) & mask) == u128::from(net)
            }
            _ => false,
        }
    }
}

/// Implements [`Default`] for [`ForwardedConfig`].
impl Default for ForwardedConfig {
    /// Creates a secure default configuration trusting only loopback proxies with `Rfc7239First`, `Enforce` mode, and spoofed-header stripping enabled.
    ///
    /// # Returns
    ///
    /// - `Self` - Default [`ForwardedConfig`].
    fn default() -> Self {
        Self {
            mode: ForwardedMode::Enforce,
            precedence: ForwardedPrecedence::Rfc7239First,
            trusted_preset: TrustedProxyPreset::LoopbackOnly,
            custom_cidrs: Vec::new(),
            max_trusted_hops: DEFAULT_MAX_TRUSTED_HOPS,
            trust_x_real_ip: true,
            strip_spoofed_headers: true,
            exclude_paths: Vec::new(),
            exclude_prefixes: Vec::new(),
            exclude_methods: Vec::new(),
        }
    }
}

/// Fluent builder helpers for [`ForwardedConfig`].
impl ForwardedConfig {
    /// Sets the operating mode (`Enforce` or `Monitor`).
    ///
    /// # Arguments
    ///
    /// - `ForwardedMode` - Target operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_mode(mut self, mode: ForwardedMode) -> Self {
        let _: &mut Self = self.set_mode(mode);
        self
    }

    /// Sets the header precedence policy.
    ///
    /// # Arguments
    ///
    /// - `ForwardedPrecedence` - Precedence order.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_precedence(mut self, precedence: ForwardedPrecedence) -> Self {
        let _: &mut Self = self.set_precedence(precedence);
        self
    }

    /// Selects a built-in trusted proxy network preset.
    ///
    /// # Arguments
    ///
    /// - `TrustedProxyPreset` - Preset network group.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_preset(mut self, preset: TrustedProxyPreset) -> Self {
        let _: &mut Self = self.set_trusted_preset(preset);
        self
    }

    /// Appends a custom trusted proxy CIDR string (e.g., `"10.20.0.0/16"` or `"2001:db8::/32"`).
    ///
    /// # Arguments
    ///
    /// - `S` - CIDR string convertible via `Into<String>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trusted_cidr<S>(mut self, cidr: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_custom_cidrs().push(cidr.into());
        self
    }

    /// Sets the maximum number of trusted hops walked right-to-left.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum hop count (must be `>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_max_trusted_hops(mut self, max_hops: usize) -> Self {
        let _: &mut Self = self.set_max_trusted_hops(max_hops);
        self
    }

    /// Configures whether `X-Real-IP` is accepted as fallback when `X-Forwarded-For` is absent.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable or disable `X-Real-IP` fallback.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_trust_x_real_ip(mut self, trust: bool) -> Self {
        let _: &mut Self = self.set_trust_x_real_ip(trust);
        self
    }

    /// Configures whether spoofed forwarding headers from untrusted peers are stripped in `Enforce` mode.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable or disable header stripping.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_strip_spoofed_headers(mut self, strip: bool) -> Self {
        let _: &mut Self = self.set_strip_spoofed_headers(strip);
        self
    }

    /// Adds an exact request path to bypass forwarding resolution.
    ///
    /// # Arguments
    ///
    /// - `S` - Exact request path string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_path<S>(mut self, path: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exclude_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded path prefix to bypass forwarding resolution.
    ///
    /// # Arguments
    ///
    /// - `S` - Path prefix string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_prefix<S>(mut self, prefix: S) -> Self
    where
        S: Into<String>,
    {
        self.get_mut_exclude_prefixes().push(prefix.into());
        self
    }

    /// Adds an HTTP [`Method`] to bypass forwarding resolution.
    ///
    /// # Arguments
    ///
    /// - `Method` - HTTP method to skip.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    #[must_use]
    pub fn with_exclude_method(mut self, method: Method) -> Self {
        self.get_mut_exclude_methods().push(method);
        self
    }
}

/// Precompiled IPv4/IPv6 CIDR matcher methods for [`CompiledTrustedProxies`].
impl CompiledTrustedProxies {
    /// Compiles preset and custom CIDR rules into flat bitmask slices.
    ///
    /// # Arguments
    ///
    /// - `TrustedProxyPreset` - Selected built-in preset.
    /// - `&[String]` - Additional custom CIDR strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ForwardedError>` - Compiled bitmask matcher, or parse error.
    pub(crate) fn compile(
        preset: TrustedProxyPreset,
        custom_cidrs: &[String],
    ) -> Result<Self, ForwardedError> {
        let mut v4: Vec<Ipv4CidrRule> = Vec::new();
        let mut v6: Vec<Ipv6CidrRule> = Vec::new();
        match preset {
            TrustedProxyPreset::LoopbackOnly => {
                v4.push(PRESET_LOOPBACK_V4);
                v6.push(PRESET_LOOPBACK_V6);
            }
            TrustedProxyPreset::PrivateRfc1918 => {
                v4.extend_from_slice(&PRESET_PRIVATE_V4);
                v6.extend_from_slice(&PRESET_PRIVATE_V6);
            }
            TrustedProxyPreset::CustomCidrs => {}
        }
        for raw in custom_cidrs {
            let cidr: CidrRange = parse_cidr_rule(raw)?;
            match cidr.get_network() {
                IpAddr::V4(net) => {
                    let mask: u32 = ipv4_prefix_mask(cidr.get_prefix_len());
                    v4.push((u32::from(net), mask));
                }
                IpAddr::V6(net) => {
                    let mask: u128 = ipv6_prefix_mask(cidr.get_prefix_len());
                    v6.push((u128::from(net), mask));
                }
            }
        }
        let mut v4_inline: [Ipv4CidrRule; INLINE_CIDR_V4_CAP] = [(0, 0); INLINE_CIDR_V4_CAP];
        let v4_inline_len: usize = v4.len().min(INLINE_CIDR_V4_CAP);
        v4_inline[..v4_inline_len].copy_from_slice(&v4[..v4_inline_len]);
        let v4_extra: Box<[Ipv4CidrRule]> = v4[v4_inline_len..].to_vec().into_boxed_slice();
        let mut v6_inline: [Ipv6CidrRule; INLINE_CIDR_V6_CAP] = [(0, 0); INLINE_CIDR_V6_CAP];
        let v6_inline_len: usize = v6.len().min(INLINE_CIDR_V6_CAP);
        v6_inline[..v6_inline_len].copy_from_slice(&v6[..v6_inline_len]);
        let v6_extra: Box<[Ipv6CidrRule]> = v6[v6_inline_len..].to_vec().into_boxed_slice();
        Ok(Self {
            v4_inline,
            v4_inline_len,
            v4_extra,
            v6_inline,
            v6_inline_len,
            v6_extra,
        })
    }

    /// Checks whether canonicalized `ip` matches any compiled trusted proxy rule.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Canonicalized IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` belongs to a trusted proxy network.
    #[inline(always)]
    pub(crate) fn is_trusted(&self, ip: IpAddr) -> bool {
        let Self {
            v4_inline,
            v4_inline_len,
            v4_extra,
            v6_inline,
            v6_inline_len,
            v6_extra,
        } = self;
        match ip {
            IpAddr::V4(addr) => {
                let bits: u32 = u32::from(addr);
                for &(net, mask) in &v4_inline[..*v4_inline_len] {
                    if (bits & mask) == net {
                        return true;
                    }
                }
                for &(net, mask) in v4_extra {
                    if (bits & mask) == net {
                        return true;
                    }
                }
                false
            }
            IpAddr::V6(addr) => {
                let bits: u128 = u128::from(addr);
                for &(net, mask) in &v6_inline[..*v6_inline_len] {
                    if (bits & mask) == net {
                        return true;
                    }
                }
                for &(net, mask) in v6_extra {
                    if (bits & mask) == net {
                        return true;
                    }
                }
                false
            }
        }
    }
}

/// Core resolution, parsing, and telemetry methods for [`ForwardedEngine`].
impl ForwardedEngine {
    /// Compiles a declarative [`ForwardedConfig`] into an immutable, thread-safe [`ForwardedEngine`].
    ///
    /// # Arguments
    ///
    /// - `ForwardedConfig` - Forwarded proxy configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, ForwardedError>` - Compiled engine, or a configuration error.
    pub fn compile(config: ForwardedConfig) -> Result<Self, ForwardedError> {
        let max_trusted_hops: usize = config.get_max_trusted_hops();
        if max_trusted_hops == 0 {
            return Err(ForwardedError::InvalidMaxHops);
        }
        let trusted: CompiledTrustedProxies = CompiledTrustedProxies::compile(
            config.get_trusted_preset(),
            config.get_custom_cidrs(),
        )?;
        let exclude_paths: Box<[String]> = config.get_exclude_paths().clone().into_boxed_slice();
        let mut exclude_exact_len_mask: u64 = 0;
        let mut exclude_exact_first_mask: [u64; 4] = [0; 4];
        let mut exclude_has_root_exact: bool = false;
        for exact in exclude_paths.iter() {
            if exact.as_str() == PATH_SLASH {
                exclude_has_root_exact = true;
            } else if exact.len() > 1 {
                exclude_exact_len_mask |= path_len_mask_bit(exact.len());
                byte_mask_insert(&mut exclude_exact_first_mask, exact.as_bytes()[1]);
            }
        }
        let exclude_prefixes: Box<[String]> = config
            .get_exclude_prefixes()
            .iter()
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let mut exclude_prefix_first_mask: [u64; 4] = [0; 4];
        let mut exclude_has_root_prefix: bool = false;
        for pref in exclude_prefixes.iter() {
            if pref.as_str() == PATH_SLASH {
                exclude_has_root_prefix = true;
            } else {
                byte_mask_insert(&mut exclude_prefix_first_mask, pref.as_bytes()[1]);
            }
        }
        let mut exclude_methods_mask: u16 = 0;
        for method in config.get_exclude_methods() {
            exclude_methods_mask |= method_bit(method);
        }
        let has_exclusions: bool =
            !exclude_paths.is_empty() || !exclude_prefixes.is_empty() || exclude_methods_mask != 0;
        let telemetry: Box<[ForwardedTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| ForwardedTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(ForwardedEngineInner {
                mode: config.get_mode(),
                precedence: config.get_precedence(),
                trusted,
                max_trusted_hops,
                trust_x_real_ip: config.get_trust_x_real_ip(),
                strip_spoofed_headers: config.get_strip_spoofed_headers(),
                exclude_paths,
                exclude_exact_len_mask,
                exclude_exact_first_mask,
                exclude_has_root_exact,
                exclude_prefixes,
                exclude_prefix_first_mask,
                exclude_has_root_prefix,
                exclude_methods_mask,
                has_exclusions,
                telemetry,
            }),
        })
    }

    /// Constructs the infallible default loopback-only [`ForwardedEngine`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default compiled engine.
    pub(crate) fn default_fallback() -> Self {
        let mut v4_inline: [Ipv4CidrRule; INLINE_CIDR_V4_CAP] = [(0, 0); INLINE_CIDR_V4_CAP];
        v4_inline[0] = PRESET_LOOPBACK_V4;
        let mut v6_inline: [Ipv6CidrRule; INLINE_CIDR_V6_CAP] = [(0, 0); INLINE_CIDR_V6_CAP];
        v6_inline[0] = PRESET_LOOPBACK_V6;
        let trusted: CompiledTrustedProxies = CompiledTrustedProxies {
            v4_inline,
            v4_inline_len: 1,
            v4_extra: Box::new([]),
            v6_inline,
            v6_inline_len: 1,
            v6_extra: Box::new([]),
        };
        let telemetry: Box<[ForwardedTelemetryStripe; TELEMETRY_STRIPES]> =
            Box::new(from_fn(|_: usize| ForwardedTelemetryStripe::default()));
        Self {
            inner: Arc::new(ForwardedEngineInner {
                mode: ForwardedMode::Enforce,
                precedence: ForwardedPrecedence::Rfc7239First,
                trusted,
                max_trusted_hops: DEFAULT_MAX_TRUSTED_HOPS,
                trust_x_real_ip: true,
                strip_spoofed_headers: true,
                exclude_paths: Box::new([]),
                exclude_exact_len_mask: 0,
                exclude_exact_first_mask: [0; 4],
                exclude_has_root_exact: false,
                exclude_prefixes: Box::new([]),
                exclude_prefix_first_mask: [0; 4],
                exclude_has_root_prefix: false,
                exclude_methods_mask: 0,
                has_exclusions: false,
                telemetry,
            }),
        }
    }

    /// Parses an RFC 7239 `Forwarded` header string into structured [`ForwardedElement`] entries.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Forwarded` header value.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<ForwardedElement>>` - Parsed elements in wire order, or `None` when malformed.
    pub fn parse_rfc7239(raw: &str) -> Option<Vec<ForwardedElement>> {
        let mut elements: Vec<ForwardedElement> = Vec::new();
        if parse_rfc7239_header_into(raw, &mut elements) {
            Some(elements)
        } else {
            None
        }
    }

    /// Checks whether `ip` matches any compiled trusted proxy CIDR block.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` is trusted.
    #[inline]
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let Self { inner } = self;
        inner.trusted.is_trusted(canonicalize_ip(ip))
    }

    /// Resolves client forwarding metadata from `peer_ip` and `headers` without mutating headers or context.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Socket peer IP address.
    /// - `&RequestHeaders` - Normalized request header map.
    ///
    /// # Returns
    ///
    /// - `ForwardedInfo` - Resolved proxy-chain attribution metadata.
    pub fn resolve(&self, peer_ip: Option<IpAddr>, headers: &RequestHeaders) -> ForwardedInfo {
        let Self { inner } = self;
        let canonical_peer: Option<IpAddr> = peer_ip.map(canonicalize_ip);
        let Some(peer) = canonical_peer else {
            let spoofed: bool = spoofable_header_mask(headers) != 0;
            return ForwardedInfo {
                client_ip: None,
                peer_ip: None,
                proto: None,
                host: None,
                source: ForwardedSource::DirectPeer,
                hop_count: 0,
                trusted_chain_len: 0,
                spoofed,
            };
        };
        if !inner.trusted.is_trusted(peer) {
            let spoofed: bool = spoofable_header_mask(headers) != 0;
            return ForwardedInfo {
                client_ip: Some(peer),
                peer_ip: Some(peer),
                proto: None,
                host: None,
                source: ForwardedSource::DirectPeer,
                hop_count: 0,
                trusted_chain_len: 0,
                spoofed,
            };
        }
        let mut malformed: bool = false;
        let resolved: Option<ForwardedInfo> =
            Self::resolve_from_trusted_headers(inner, peer, headers, &mut malformed);
        if let Some(info) = resolved {
            return info;
        }
        ForwardedInfo {
            client_ip: Some(peer),
            peer_ip: Some(peer),
            proto: None,
            host: None,
            source: ForwardedSource::DirectPeer,
            hop_count: 0,
            trusted_chain_len: 1,
            spoofed: false,
        }
    }

    /// Processes a Hyperlane [`Context`] synchronously: enforces exclusions, resolves client attribution, strips spoofed headers in `Enforce` mode, stores attributes, and updates telemetry.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct socket peer IP address.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<ForwardedInfo>` - Resolved [`ForwardedInfo`], or `None` when skipped by exclusion rules.
    pub fn process(&self, peer_ip: Option<IpAddr>, ctx: &mut Context) -> Option<ForwardedInfo> {
        let Self { inner } = self;
        let stripe: &ForwardedTelemetryStripe = &inner.telemetry[current_telemetry_stripe_index()];
        if inner.has_exclusions && Self::is_excluded(inner, ctx) {
            stripe.skipped.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let canonical_peer: Option<IpAddr> = peer_ip.map(canonicalize_ip);
        let trusted_peer: Option<IpAddr> =
            canonical_peer.filter(|ip: &IpAddr| inner.trusted.is_trusted(*ip));
        let Some(peer) = trusted_peer else {
            let spoof_mask: u8 = spoofable_header_mask(ctx.get_request().get_headers());
            let spoofed: bool = spoof_mask != 0;
            stripe.direct_untrusted_peer.fetch_add(1, Ordering::Relaxed);
            if spoofed && inner.mode == ForwardedMode::Enforce && inner.strip_spoofed_headers {
                strip_forwarding_headers_masked(
                    ctx.get_mut_request().get_mut_headers(),
                    spoof_mask,
                );
                stripe.spoofed_stripped.fetch_add(1, Ordering::Relaxed);
            }
            let info: ForwardedInfo = ForwardedInfo {
                client_ip: canonical_peer,
                peer_ip: canonical_peer,
                proto: None,
                host: None,
                source: ForwardedSource::DirectPeer,
                hop_count: 0,
                trusted_chain_len: 0,
                spoofed,
            };
            store_context_attributes_fast(ctx, &info);
            return Some(info);
        };
        let mut malformed: bool = false;
        let info: ForwardedInfo = match Self::resolve_from_trusted_headers(
            inner,
            peer,
            ctx.get_request().get_headers(),
            &mut malformed,
        ) {
            Some(resolved) => resolved,
            None => ForwardedInfo {
                client_ip: Some(peer),
                peer_ip: Some(peer),
                proto: None,
                host: None,
                source: ForwardedSource::DirectPeer,
                hop_count: 0,
                trusted_chain_len: 1,
                spoofed: false,
            },
        };
        if malformed {
            stripe.malformed_ignored.fetch_add(1, Ordering::Relaxed);
        }
        match info.get_source() {
            ForwardedSource::Rfc7239 => {
                stripe.resolved_rfc7239.fetch_add(1, Ordering::Relaxed);
            }
            ForwardedSource::XForwardedFor | ForwardedSource::XRealIp => {
                stripe.resolved_x_forwarded.fetch_add(1, Ordering::Relaxed);
            }
            ForwardedSource::DirectPeer => {}
        }
        store_context_attributes_fast(ctx, &info);
        Some(info)
    }

    /// Aggregates telemetry counters across all 32 stripes into a point-in-time snapshot.
    ///
    /// # Returns
    ///
    /// - `ForwardedMetricsSnapshot` - Aggregated telemetry counters.
    pub fn snapshot(&self) -> ForwardedMetricsSnapshot {
        let Self { inner } = self;
        let mut out: ForwardedMetricsSnapshot = ForwardedMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            out.resolved_rfc7239 += stripe.resolved_rfc7239.load(Ordering::Relaxed);
            out.resolved_x_forwarded += stripe.resolved_x_forwarded.load(Ordering::Relaxed);
            out.direct_untrusted_peer += stripe.direct_untrusted_peer.load(Ordering::Relaxed);
            out.spoofed_stripped += stripe.spoofed_stripped.load(Ordering::Relaxed);
            out.malformed_ignored += stripe.malformed_ignored.load(Ordering::Relaxed);
            out.skipped += stripe.skipped.load(Ordering::Relaxed);
        }
        out
    }

    /// Checks whether the current request is bypassed by path, prefix, or method exclusions.
    ///
    /// # Arguments
    ///
    /// - `&ForwardedEngineInner` - Compiled engine state.
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when excluded.
    #[inline]
    fn is_excluded(inner: &ForwardedEngineInner, ctx: &Context) -> bool {
        if inner.exclude_methods_mask != 0
            && (inner.exclude_methods_mask & method_bit(ctx.get_request().get_method())) != 0
        {
            return true;
        }
        let path: &str = ctx.get_request().get_path();
        let plen: usize = path.len();
        if plen == 1 && path.as_bytes()[0] == BYTE_SLASH {
            return inner.exclude_has_root_exact || inner.exclude_has_root_prefix;
        }
        if plen > 1 {
            let first_after: u8 = path.as_bytes()[1];
            if (inner.exclude_exact_len_mask & path_len_mask_bit(plen)) != 0
                && byte_mask_contains(&inner.exclude_exact_first_mask, first_after)
            {
                for exact in inner.exclude_paths.iter() {
                    if exact.as_str() == path {
                        return true;
                    }
                }
            }
            if inner.exclude_has_root_prefix {
                return true;
            }
            if !inner.exclude_prefixes.is_empty()
                && byte_mask_contains(&inner.exclude_prefix_first_mask, first_after)
            {
                for prefix in inner.exclude_prefixes.iter() {
                    if path_matches_prefix(path, prefix) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Resolves forwarding metadata according to the configured [`ForwardedPrecedence`].
    ///
    /// # Arguments
    ///
    /// - `&ForwardedEngineInner` - Compiled engine state.
    /// - `IpAddr` - Trusted canonical socket peer IP.
    /// - `&RequestHeaders` - Request headers.
    /// - `&mut bool` - Set to `true` if any inspected forwarding header was malformed.
    ///
    /// # Returns
    ///
    /// - `Option<ForwardedInfo>` - Resolved forwarding metadata when a valid trusted header was found.
    fn resolve_from_trusted_headers(
        inner: &ForwardedEngineInner,
        peer: IpAddr,
        headers: &RequestHeaders,
        malformed: &mut bool,
    ) -> Option<ForwardedInfo> {
        let extracted: ExtractedForwardHeaders<'_> = extract_forward_headers(headers);
        match inner.precedence {
            ForwardedPrecedence::Rfc7239First => {
                if let Some(info) = Self::resolve_rfc7239(inner, peer, extracted, malformed) {
                    return Some(info);
                }
                Self::resolve_x_forwarded(inner, peer, extracted, malformed)
            }
            ForwardedPrecedence::XForwardedFirst => {
                if let Some(info) = Self::resolve_x_forwarded(inner, peer, extracted, malformed) {
                    return Some(info);
                }
                Self::resolve_rfc7239(inner, peer, extracted, malformed)
            }
            ForwardedPrecedence::Rfc7239Only => {
                Self::resolve_rfc7239(inner, peer, extracted, malformed)
            }
            ForwardedPrecedence::XForwardedOnly => {
                Self::resolve_x_forwarded(inner, peer, extracted, malformed)
            }
        }
    }

    /// Walks RFC 7239 `Forwarded` elements right-to-left up to `max_trusted_hops`.
    ///
    /// # Arguments
    ///
    /// - `&ForwardedEngineInner` - Compiled engine state.
    /// - `IpAddr` - Trusted canonical socket peer IP.
    /// - `ExtractedForwardHeaders<'_>` - Pre-extracted forwarding header references.
    /// - `&mut bool` - Set to `true` when `Forwarded` header syntax is malformed.
    ///
    /// # Returns
    ///
    /// - `Option<ForwardedInfo>` - Resolved metadata, or `None` when header is absent or malformed.
    fn resolve_rfc7239(
        inner: &ForwardedEngineInner,
        peer: IpAddr,
        headers: ExtractedForwardHeaders<'_>,
        malformed: &mut bool,
    ) -> Option<ForwardedInfo> {
        let values: &VecDeque<String> = headers.forwarded?;
        if values.is_empty() {
            return None;
        }
        let mut stack_elems: [CompactForwardedHop<'_>; FORWARDED_STACK_ELEMS] =
            from_fn(|_: usize| CompactForwardedHop::default());
        let mut stack_len: usize = 0;
        let mut spill: Vec<CompactForwardedHop<'_>> = Vec::new();
        for raw_line in values {
            if !parse_rfc7239_stream(raw_line, false, &mut |elem: ForwardedElementRef<'_>| {
                let hop: CompactForwardedHop<'_> = CompactForwardedHop {
                    for_ip: elem.for_ip,
                    proto: elem.proto,
                    host: elem.host,
                };
                if stack_len < FORWARDED_STACK_ELEMS {
                    stack_elems[stack_len] = hop;
                    stack_len += 1;
                } else {
                    spill.push(hop);
                }
            }) {
                *malformed = true;
                return None;
            }
        }
        let mut client_ip: Option<IpAddr> = None;
        let mut proto: Option<Cow<'_, str>> = None;
        let mut host: Option<Cow<'_, str>> = None;
        let mut hop_count: usize = 0;
        let mut trusted_chain_len: usize = 1;
        let mut slices: [&mut [CompactForwardedHop<'_>]; 2] =
            [spill.as_mut_slice(), &mut stack_elems[..stack_len]];
        'walk: for slice in &mut slices {
            for elem in slice.iter_mut().rev() {
                if hop_count >= inner.max_trusted_hops {
                    break 'walk;
                }
                hop_count += 1;
                if elem.proto.is_some() {
                    proto = elem.proto.take();
                }
                if elem.host.is_some() {
                    host = elem.host.take();
                }
                if let Some(ip) = elem.for_ip {
                    client_ip = Some(ip);
                    if inner.trusted.is_trusted(ip) {
                        trusted_chain_len += 1;
                        continue;
                    }
                    break 'walk;
                }
                break 'walk;
            }
        }
        Some(ForwardedInfo {
            client_ip: client_ip.or(Some(peer)),
            peer_ip: Some(peer),
            proto: proto.map(Cow::into_owned),
            host: host.map(Cow::into_owned),
            source: ForwardedSource::Rfc7239,
            hop_count,
            trusted_chain_len,
            spoofed: false,
        })
    }

    /// Walks `X-Forwarded-For` right-to-left (or falls back to `X-Real-IP`) and extracts `X-Forwarded-Proto` / `X-Forwarded-Host`.
    ///
    /// # Arguments
    ///
    /// - `&ForwardedEngineInner` - Compiled engine state.
    /// - `IpAddr` - Trusted canonical socket peer IP.
    /// - `ExtractedForwardHeaders<'_>` - Pre-extracted forwarding header references.
    /// - `&mut bool` - Set to `true` when header syntax or CTL bytes are invalid.
    ///
    /// # Returns
    ///
    /// - `Option<ForwardedInfo>` - Resolved metadata, or `None` when headers are absent or malformed.
    fn resolve_x_forwarded(
        inner: &ForwardedEngineInner,
        peer: IpAddr,
        headers: ExtractedForwardHeaders<'_>,
        malformed: &mut bool,
    ) -> Option<ForwardedInfo> {
        let proto: Option<Cow<'_, str>> =
            Self::extract_x_forwarded_proto_cow(headers.x_proto, malformed);
        let host: Option<&str> = Self::extract_x_forwarded_host_ref(headers.x_host, malformed);
        if let Some(xff_values) = headers.xff
            && !xff_values.is_empty()
        {
            let mut stack_ips: [MaybeUninit<IpAddr>; XFF_STACK_IPS] =
                [const { MaybeUninit::uninit() }; XFF_STACK_IPS];
            let mut stack_len: usize = 0;
            let mut spill_ips: Vec<IpAddr> = Vec::new();
            for raw_line in xff_values {
                if has_invalid_header_ctl(raw_line.as_bytes()) {
                    *malformed = true;
                    return None;
                }
                for token in raw_line.split(',') {
                    let trimmed: &str = token.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let Some(ip) = parse_xff_ip(trimmed) else {
                        *malformed = true;
                        return None;
                    };
                    if stack_len < XFF_STACK_IPS {
                        stack_ips[stack_len].write(ip);
                        stack_len += 1;
                    } else {
                        spill_ips.push(ip);
                    }
                }
            }
            if stack_len > 0 {
                let mut client_ip: IpAddr = peer;
                let mut hop_count: usize = 0;
                let mut trusted_chain_len: usize = 1;
                // SAFETY: `IpAddr` is `Copy`; slots `0..stack_len` were initialized above.
                let init_ips: &[IpAddr] =
                    unsafe { from_raw_parts(stack_ips.as_ptr().cast::<IpAddr>(), stack_len) };
                let slices: [&[IpAddr]; 2] = [&spill_ips, init_ips];
                'walk_xff: for slice in slices {
                    for &ip in slice.iter().rev() {
                        if hop_count >= inner.max_trusted_hops {
                            break 'walk_xff;
                        }
                        hop_count += 1;
                        client_ip = ip;
                        if inner.trusted.is_trusted(ip) {
                            trusted_chain_len += 1;
                            continue;
                        }
                        break 'walk_xff;
                    }
                }
                return Some(ForwardedInfo {
                    client_ip: Some(client_ip),
                    peer_ip: Some(peer),
                    proto: proto.map(Cow::into_owned),
                    host: host.map(str::to_owned),
                    source: ForwardedSource::XForwardedFor,
                    hop_count,
                    trusted_chain_len,
                    spoofed: false,
                });
            }
        }
        if inner.trust_x_real_ip
            && let Some(real_values) = headers.x_real_ip
            && let Some(raw_real) = real_values.back()
        {
            if has_invalid_header_ctl(raw_real.as_bytes()) {
                *malformed = true;
                return None;
            }
            let Some(ip) = parse_xff_ip(raw_real) else {
                *malformed = true;
                return None;
            };
            let trusted_chain_len: usize = if inner.trusted.is_trusted(ip) { 2 } else { 1 };
            return Some(ForwardedInfo {
                client_ip: Some(ip),
                peer_ip: Some(peer),
                proto: proto.map(Cow::into_owned),
                host: host.map(str::to_owned),
                source: ForwardedSource::XRealIp,
                hop_count: 1,
                trusted_chain_len,
                spoofed: false,
            });
        }
        if proto.is_some() || host.is_some() {
            return Some(ForwardedInfo {
                client_ip: Some(peer),
                peer_ip: Some(peer),
                proto: proto.map(Cow::into_owned),
                host: host.map(str::to_owned),
                source: ForwardedSource::XForwardedFor,
                hop_count: 0,
                trusted_chain_len: 1,
                spoofed: false,
            });
        }
        None
    }

    /// Extracts and validates the rightmost `X-Forwarded-Proto` header token without unnecessary allocation.
    ///
    /// # Arguments
    ///
    /// - `Option<&'a VecDeque<String>>` - Pre-extracted `X-Forwarded-Proto` values.
    /// - `&mut bool` - Set to `true` when the header value is malformed.
    ///
    /// # Returns
    ///
    /// - `Option<Cow<'a, str>>` - Normalized protocol scheme, or `None`.
    fn extract_x_forwarded_proto_cow<'a>(
        values: Option<&'a VecDeque<String>>,
        malformed: &mut bool,
    ) -> Option<Cow<'a, str>> {
        let raw: &String = values?.back()?;
        let bytes: &[u8] = raw.as_bytes();
        if has_invalid_header_ctl(bytes) {
            *malformed = true;
            return None;
        }
        let token_bytes: &[u8] = match bytes.iter().rposition(|&b: &u8| b == BYTE_COMMA) {
            Some(pos) => &bytes[pos + 1..],
            None => bytes,
        };
        let token: &str = unsafe { from_utf8_unchecked(token_bytes) };
        let parsed: Option<Cow<'static, str>> = normalize_forwarded_proto_cow(token);
        if parsed.is_none() {
            *malformed = true;
        }
        parsed
    }

    /// Extracts and validates the rightmost `X-Forwarded-Host` header token as a borrowed slice.
    ///
    /// # Arguments
    ///
    /// - `Option<&'a VecDeque<String>>` - Pre-extracted `X-Forwarded-Host` values.
    /// - `&mut bool` - Set to `true` when the header value is malformed.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Validated borrowed host slice, or `None`.
    fn extract_x_forwarded_host_ref<'a>(
        values: Option<&'a VecDeque<String>>,
        malformed: &mut bool,
    ) -> Option<&'a str> {
        let raw: &String = values?.back()?;
        let bytes: &[u8] = raw.as_bytes();
        if has_invalid_header_ctl(bytes) {
            *malformed = true;
            return None;
        }
        let slice_bytes: &[u8] = match bytes.iter().rposition(|&b: &u8| b == BYTE_COMMA) {
            Some(pos) => &bytes[pos + 1..],
            None => bytes,
        };
        let trimmed: &[u8] = if !slice_bytes.is_empty()
            && slice_bytes[0] > ASCII_SPACE
            && slice_bytes[slice_bytes.len() - 1] > ASCII_SPACE
        {
            slice_bytes
        } else {
            slice_bytes.trim_ascii()
        };
        let token: &str = unsafe { from_utf8_unchecked(trimmed) };
        if !is_valid_forwarded_host(token) {
            *malformed = true;
            return None;
        }
        Some(token)
    }
}

/// Global singleton management and [`Context`] attribute accessors for [`ForwardedPlugin`].
impl ForwardedPlugin {
    /// Compiles `config` and initializes the process-wide [`ForwardedEngine`] once.
    ///
    /// # Arguments
    ///
    /// - `ForwardedConfig` - Forwarded proxy configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static ForwardedEngine, ForwardedError>` - Reference to the initialized global engine, or a validation error.
    pub fn try_init(config: ForwardedConfig) -> Result<&'static ForwardedEngine, ForwardedError> {
        let engine: ForwardedEngine = ForwardedEngine::compile(config)?;
        Ok(GLOBAL_FORWARDED_ENGINE.get_or_init(|| engine))
    }

    /// Initializes the global [`ForwardedEngine`] using a validated configuration.
    ///
    /// # Arguments
    ///
    /// - `ForwardedConfig` - Forwarded proxy configuration.
    ///
    /// # Returns
    ///
    /// - `&'static ForwardedEngine` - Reference to the initialized global engine.
    pub fn init(config: ForwardedConfig) -> &'static ForwardedEngine {
        match Self::try_init(config) {
            Ok(engine) => engine,
            Err(_) => GLOBAL_FORWARDED_ENGINE.get_or_init(ForwardedEngine::default_fallback),
        }
    }

    /// Returns the initialized global [`ForwardedEngine`], if [`ForwardedPlugin::init`] or [`ForwardedPlugin::try_init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static ForwardedEngine>` - Global engine reference, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static ForwardedEngine> {
        GLOBAL_FORWARDED_ENGINE.get()
    }

    /// Retrieves the structured [`ForwardedInfo`] recorded on `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<ForwardedInfo>` - Cloned [`ForwardedInfo`], or `None`.
    pub fn get_info(ctx: &Context) -> Option<ForwardedInfo> {
        read_attr_cloned(ctx, ATTR_MAP_KEY_FORWARDED_INFO)
    }

    /// Retrieves the resolved canonical client IP string recorded on `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Client IP string, or `None`.
    pub fn get_client_ip(ctx: &Context) -> Option<String> {
        read_attr_cloned(ctx, ATTR_MAP_KEY_CLIENT_IP)
    }

    /// Retrieves the resolved client protocol scheme recorded on `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Client protocol string, or `None`.
    pub fn get_client_proto(ctx: &Context) -> Option<String> {
        read_attr_cloned(ctx, ATTR_MAP_KEY_CLIENT_PROTO)
    }

    /// Retrieves the resolved client host recorded on `ctx`, if any.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Client host string, or `None`.
    pub fn get_client_host(ctx: &Context) -> Option<String> {
        read_attr_cloned(ctx, ATTR_MAP_KEY_CLIENT_HOST)
    }

    /// Returns a point-in-time aggregated telemetry snapshot from the global engine, or zeroed defaults when uninitialized.
    ///
    /// # Returns
    ///
    /// - `ForwardedMetricsSnapshot` - Aggregated telemetry counters.
    pub fn snapshot() -> ForwardedMetricsSnapshot {
        match Self::get() {
            Some(engine) => engine.snapshot(),
            None => ForwardedMetricsSnapshot::default(),
        }
    }
}

/// Implements [`ServerHook`] for [`ForwardedRequestHook`] with a zero-future synchronous fast path.
impl ServerHook for ForwardedRequestHook {
    /// Resolves trusted forwarding headers synchronously without allocating an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)` after attribute propagation.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = ForwardedPlugin::get() else {
            return Some(Status::Continue);
        };
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let _: Option<ForwardedInfo> = engine.process(peer_ip, ctx);
        Some(Status::Continue)
    }

    /// Constructs a per-request [`ForwardedRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane connection stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Executes forwarding resolution when invoked through the asynchronous [`ServerHook::handle`] interface.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane connection stream.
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
