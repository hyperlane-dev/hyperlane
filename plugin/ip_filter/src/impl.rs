use super::*;

/// Formats [`IpFilterError`] for display diagnostics.
impl Display for IpFilterError {
    /// Renders a human-readable CIDR parsing error message.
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
            Self::EmptyCidr => f.write_str(ERR_EMPTY_CIDR),
            Self::InvalidIp(raw) => write!(f, "{ERR_INVALID_IP}: {raw}"),
            Self::InvalidPrefix(raw) => write!(f, "{ERR_INVALID_PREFIX}: {raw}"),
            Self::PrefixOutOfRange(len) => write!(f, "{ERR_PREFIX_OUT_OF_RANGE}: /{len}"),
        }
    }
}

/// Marks [`IpFilterError`] as a standard error type.
impl Error for IpFilterError {}

/// Inherent constructors and membership checks for [`IpNet`].
impl IpNet {
    /// Parses a single IP address or CIDR specification (for example `"10.0.0.0/8"`, `"192.168.1.5"`, `"::ffff:10.0.0.0/104"`).
    ///
    /// IPv4-mapped IPv6 addresses and subnets (`>= /96` inside `::ffff:0:0/96`) are canonicalized to IPv4.
    ///
    /// # Arguments
    ///
    /// - `&str` - IP or CIDR string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, IpFilterError>` - Canonicalized CIDR block or parse error.
    pub fn parse(spec: &str) -> Result<Self, IpFilterError> {
        let trimmed: &str = spec.trim();
        if trimmed.is_empty() {
            return Err(IpFilterError::EmptyCidr);
        }
        let (addr_part, prefix_part): (&str, Option<&str>) = match trimmed.split_once('/') {
            Some((addr, prefix)) => (addr.trim(), Some(prefix.trim())),
            None => (trimmed, None),
        };
        let ip: IpAddr = IpAddr::from_str(addr_part)
            .map_err(|_| IpFilterError::InvalidIp(addr_part.to_owned()))?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix_len: u8 = match prefix_part {
                    Some(raw) => raw
                        .parse::<u8>()
                        .map_err(|_| IpFilterError::InvalidPrefix(raw.to_owned()))?,
                    None => IPV4_MAX_PREFIX,
                };
                if prefix_len > IPV4_MAX_PREFIX {
                    return Err(IpFilterError::PrefixOutOfRange(prefix_len));
                }
                let mask: u32 = ipv4_prefix_mask(prefix_len);
                let network: u32 = u32::from(v4) & mask;
                Ok(Self::V4 {
                    network,
                    mask,
                    prefix_len,
                })
            }
            IpAddr::V6(v6) => {
                let prefix_len: u8 = match prefix_part {
                    Some(raw) => raw
                        .parse::<u8>()
                        .map_err(|_| IpFilterError::InvalidPrefix(raw.to_owned()))?,
                    None => IPV6_MAX_PREFIX,
                };
                if prefix_len > IPV6_MAX_PREFIX {
                    return Err(IpFilterError::PrefixOutOfRange(prefix_len));
                }
                let bits: u128 = u128::from(v6);
                if prefix_len >= IPV4_MAPPED_PREFIX_BITS
                    && (bits & IPV6_HIGH_96_MASK) == IPV4_MAPPED_HIGH_96
                {
                    let v4_prefix: u8 = prefix_len - IPV4_MAPPED_PREFIX_BITS;
                    let mask: u32 = ipv4_prefix_mask(v4_prefix);
                    let network: u32 = (bits as u32) & mask;
                    return Ok(Self::V4 {
                        network,
                        mask,
                        prefix_len: v4_prefix,
                    });
                }
                let mask: u128 = ipv6_prefix_mask(prefix_len);
                let network: u128 = bits & mask;
                Ok(Self::V6 {
                    network,
                    mask,
                    prefix_len,
                })
            }
        }
    }

    /// Creates a host-exact CIDR entry (`/32` or `/128`) from an [`IpAddr`].
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Host IP address.
    ///
    /// # Returns
    ///
    /// - `Self` - Canonicalized single-host [`IpNet`].
    pub fn from_host(ip: IpAddr) -> Self {
        match ClientIp::canonicalize_ip(ip) {
            IpAddr::V4(v4) => Self::V4 {
                network: u32::from(v4),
                mask: u32::MAX,
                prefix_len: IPV4_MAX_PREFIX,
            },
            IpAddr::V6(v6) => Self::V6 {
                network: u128::from(v6),
                mask: u128::MAX,
                prefix_len: IPV6_MAX_PREFIX,
            },
        }
    }

    /// Reports whether `ip` belongs to this CIDR block.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address (IPv4-mapped IPv6 is canonicalized automatically).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` matches this network.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ClientIp::canonicalize_ip(ip)) {
            (Self::V4 { network, mask, .. }, IpAddr::V4(v4)) => (u32::from(v4) & mask) == network,
            (Self::V6 { network, mask, .. }, IpAddr::V6(v6)) => (u128::from(v6) & mask) == network,
            _ => false,
        }
    }
}

/// Implements [`FromStr`] for [`IpNet`].
impl FromStr for IpNet {
    type Err = IpFilterError;

    /// Parses an [`IpNet`] via [`IpNet::parse`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Input CIDR or IP string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, Self::Err>` - Parsed network or error.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

/// Context extraction helper for [`ClientIp`].
impl ClientIp {
    /// Canonicalizes `ip` by converting IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to IPv4.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Raw IPv4 or IPv6 address.
    ///
    /// # Returns
    ///
    /// - `IpAddr` - Canonicalized IP address.
    #[inline]
    pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(v4) => IpAddr::V4(v4),
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
        }
    }

    /// Retrieves the [`ClientIp`] injected by [`IpFilterHook`] from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Resolved client IP metadata when present.
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_attr_ref(ctx.get_attributes(), ATTR_CLIENT_IP_MAP_KEY)
            .and_then(|raw: &ArcAnySendSync| raw.downcast_ref::<Self>().copied())
    }
}

/// Default construction for [`CidrTable`].
impl Default for CidrTable {
    /// Constructs an empty [`CidrTable`].
    ///
    /// # Returns
    ///
    /// - `Self` - Empty CIDR lookup table.
    fn default() -> Self {
        Self::from_nets(&[])
    }
}

/// Inherent compilation and zero-allocation lookup methods for [`CidrTable`].
impl CidrTable {
    /// Compiles a slice of [`IpNet`] blocks into a `/8` radix-indexed lookup table.
    ///
    /// # Arguments
    ///
    /// - `&[IpNet]` - Source CIDR entries.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled lookup table ready for zero-allocation queries.
    pub fn from_nets(nets: &[IpNet]) -> Self {
        let mut v4_any: bool = false;
        let mut v6_any: bool = false;
        let mut v4_raw: Vec<(u32, u32)> = Vec::new();
        let mut v6_raw: Vec<(u128, u128)> = Vec::new();
        for net in nets {
            match *net {
                IpNet::V4 {
                    network,
                    mask,
                    prefix_len,
                } => {
                    if prefix_len == 0 {
                        v4_any = true;
                    } else if !v4_any {
                        v4_raw.push((network, network | !mask));
                    }
                }
                IpNet::V6 {
                    network,
                    mask,
                    prefix_len,
                } => {
                    if prefix_len == 0 {
                        v6_any = true;
                    } else if !v6_any {
                        v6_raw.push((network, network | !mask));
                    }
                }
            }
        }
        let v4: V4CidrIndex = if v4_any {
            V4CidrIndex::Any
        } else if v4_raw.is_empty() {
            V4CidrIndex::Empty
        } else {
            merge_v4_intervals(&mut v4_raw);
            if v4_raw.len() == 1 {
                let (lo, hi): (u32, u32) = v4_raw[0];
                if lo == 0 && hi == u32::MAX {
                    V4CidrIndex::Any
                } else {
                    V4CidrIndex::Single { lo, hi }
                }
            } else if v4_raw.len() <= CIDR_V4_INLINE_LIMIT {
                let mut los: [u32; CIDR_V4_INLINE_LIMIT] = [u32::MAX; CIDR_V4_INLINE_LIMIT];
                let mut his: [u32; CIDR_V4_INLINE_LIMIT] = [0; CIDR_V4_INLINE_LIMIT];
                for (i, &(lo, hi)) in v4_raw.iter().enumerate() {
                    los[i] = lo;
                    his[i] = hi;
                }
                V4CidrIndex::Inline { los, his }
            } else {
                let mut full_slash8: [u64; 4] = [0u64; 4];
                let mut partial_slash8: [u64; 4] = [0u64; 4];
                let mut offsets: Box<[u32; CIDR_OFFSET_LEN]> = Box::new([0u32; CIDR_OFFSET_LEN]);
                let mut intervals: Vec<(u32, u32)> = Vec::with_capacity(v4_raw.len());
                for &(lo, hi) in &v4_raw {
                    let first_b: usize = (lo >> 24) as usize;
                    let last_b: usize = (hi >> 24) as usize;
                    for b in first_b..=last_b {
                        let b_lo: u32 = (b as u32) << 24;
                        let b_hi: u32 = b_lo | IPV4_SLASH8_HOST_MASK;
                        let c_lo: u32 = lo.max(b_lo);
                        let c_hi: u32 = hi.min(b_hi);
                        if c_lo == b_lo && c_hi == b_hi {
                            full_slash8[b >> 6] |= 1u64 << (b & 63);
                        } else {
                            partial_slash8[b >> 6] |= 1u64 << (b & 63);
                            offsets[b + 1] += 1;
                            intervals.push((c_lo, c_hi));
                        }
                    }
                }
                for i in 1..CIDR_OFFSET_LEN {
                    offsets[i] += offsets[i - 1];
                }
                V4CidrIndex::Radix(Box::new(V4CidrCsr {
                    full_slash8,
                    partial_slash8,
                    offsets,
                    intervals: intervals.into_boxed_slice(),
                }))
            }
        };
        let v6: V6CidrIndex = if v6_any {
            V6CidrIndex::Any
        } else if v6_raw.is_empty() {
            V6CidrIndex::Empty
        } else {
            merge_v6_intervals(&mut v6_raw);
            if v6_raw.len() == 1 {
                let (lo, hi): (u128, u128) = v6_raw[0];
                if lo == 0 && hi == u128::MAX {
                    V6CidrIndex::Any
                } else {
                    V6CidrIndex::Single { lo, hi }
                }
            } else if v6_raw.len() <= CIDR_INLINE_LIMIT {
                let mut items: [(u128, u128); CIDR_INLINE_LIMIT] = [(0, 0); CIDR_INLINE_LIMIT];
                let count: usize = v6_raw.len();
                items[..count].copy_from_slice(&v6_raw);
                V6CidrIndex::Inline {
                    len: count as u8,
                    items,
                }
            } else {
                let mut full_slash8: [u64; 4] = [0u64; 4];
                let mut offsets: Box<[u32; CIDR_OFFSET_LEN]> = Box::new([0u32; CIDR_OFFSET_LEN]);
                let mut intervals: Vec<(u128, u128)> = Vec::with_capacity(v6_raw.len());
                for &(lo, hi) in &v6_raw {
                    let first_b: usize = (lo >> 120) as usize;
                    let last_b: usize = (hi >> 120) as usize;
                    for b in first_b..=last_b {
                        let b_lo: u128 = (b as u128) << 120;
                        let b_hi: u128 = b_lo | IPV6_SLASH8_HOST_MASK;
                        let c_lo: u128 = lo.max(b_lo);
                        let c_hi: u128 = hi.min(b_hi);
                        if c_lo == b_lo && c_hi == b_hi {
                            full_slash8[b >> 6] |= 1u64 << (b & 63);
                        } else {
                            offsets[b + 1] += 1;
                            intervals.push((c_lo, c_hi));
                        }
                    }
                }
                for i in 1..CIDR_OFFSET_LEN {
                    offsets[i] += offsets[i - 1];
                }
                V6CidrIndex::Radix(Box::new(V6CidrCsr {
                    full_slash8,
                    offsets,
                    intervals: intervals.into_boxed_slice(),
                }))
            }
        };
        Self {
            v4,
            v6,
            entry_count: nets.len(),
        }
    }

    /// Reports whether this table contains zero CIDR entries.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        let Self { entry_count, .. } = self;
        *entry_count == 0
    }

    /// Returns the number of CIDR entries compiled into this table.
    ///
    /// # Returns
    ///
    /// - `usize` - Entry count.
    #[inline]
    pub fn len(&self) -> usize {
        let Self { entry_count, .. } = self;
        *entry_count
    }

    /// Tests whether `ip` matches any compiled CIDR entry without heap allocation.
    ///
    /// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized to IPv4 prior to lookup.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` matches at least one entry.
    #[inline]
    pub fn contains(&self, ip: IpAddr) -> bool {
        if self.is_empty() {
            return false;
        }
        self.contains_canonical(ClientIp::canonicalize_ip(ip))
    }

    /// Tests whether an already-canonicalized `ip` matches any compiled CIDR entry without re-canonicalizing.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Already-canonicalized IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` matches at least one entry.
    #[inline(always)]
    pub(crate) fn contains_canonical(&self, canonical: IpAddr) -> bool {
        match canonical {
            IpAddr::V4(v4) => self.contains_v4(v4),
            IpAddr::V6(v6) => self.contains_v6(v6),
        }
    }

    /// Zero-allocation IPv4 lookup using `/8` radix indexing and binary search.
    ///
    /// # Arguments
    ///
    /// - `Ipv4Addr` - Candidate IPv4 address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    pub fn contains_v4(&self, ip: Ipv4Addr) -> bool {
        let Self { v4, .. } = self;
        match v4 {
            V4CidrIndex::Empty => false,
            V4CidrIndex::Any => true,
            V4CidrIndex::Single { lo, hi } => u32::from(ip).wrapping_sub(*lo) <= *hi - *lo,
            V4CidrIndex::Inline { los, his } => inline_v4_contains_simd(los, his, u32::from(ip)),
            V4CidrIndex::Radix(csr) => {
                let bits: u32 = u32::from(ip);
                let bucket: usize = (bits >> 24) as usize;
                let word: usize = bucket >> 6;
                let mask: u64 = 1u64 << (bucket & 63);
                if (csr.full_slash8[word] & mask) != 0 {
                    return true;
                }
                if (csr.partial_slash8[word] & mask) == 0 {
                    return false;
                }
                let start: usize = csr.offsets[bucket] as usize;
                let end: usize = csr.offsets[bucket + 1] as usize;
                intervals_contain_v4(&csr.intervals[start..end], bits)
            }
        }
    }

    /// Zero-allocation IPv6 lookup using `/8` radix indexing and binary search.
    ///
    /// # Arguments
    ///
    /// - `Ipv6Addr` - Candidate IPv6 address (must not be IPv4-mapped).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when matched.
    #[inline]
    pub fn contains_v6(&self, ip: Ipv6Addr) -> bool {
        let Self { v6, .. } = self;
        match v6 {
            V6CidrIndex::Empty => false,
            V6CidrIndex::Any => true,
            V6CidrIndex::Single { lo, hi } => u128::from(ip).wrapping_sub(*lo) <= *hi - *lo,
            V6CidrIndex::Inline { len, items } => {
                let bits: u128 = u128::from(ip);
                let count: usize = *len as usize;
                let mut i: usize = 0;
                while i < count {
                    let (lo, hi): (u128, u128) = items[i];
                    if bits < lo {
                        return false;
                    }
                    if bits <= hi {
                        return true;
                    }
                    i += 1;
                }
                false
            }
            V6CidrIndex::Radix(csr) => {
                let bits: u128 = u128::from(ip);
                let bucket: usize = (bits >> 120) as usize;
                if (csr.full_slash8[bucket >> 6] & (1u64 << (bucket & 63))) != 0 {
                    return true;
                }
                let start: usize = csr.offsets[bucket] as usize;
                let end: usize = csr.offsets[bucket + 1] as usize;
                if start == end {
                    return false;
                }
                intervals_contain_v6(&csr.intervals[start..end], bits)
            }
        }
    }
}

/// Default construction for [`IpFilterConfig`].
impl Default for IpFilterConfig {
    /// Constructs a permissive default [`IpFilterConfig`] with no trusted proxies and `403 Forbidden` rejection.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            denylist: Vec::new(),
            trusted_proxies: Vec::new(),
            max_trusted_hops: DEFAULT_MAX_TRUSTED_HOPS,
            trust_forwarded_header: true,
            trust_x_real_ip: true,
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            reject_status: HttpStatus::Forbidden,
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_REJECT_BODY.to_vec(),
        }
    }
}

/// Fluent configuration builders for [`IpFilterConfig`].
impl IpFilterConfig {
    /// Parses and appends CIDR entries to the allowlist.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, IpFilterError>` - Updated configuration or parse error.
    pub fn with_allowlist<I, S>(mut self, cidrs: I) -> Result<Self, IpFilterError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in cidrs {
            let net: IpNet = IpNet::parse(spec.as_ref())?;
            self.get_mut_allowlist().push(net);
        }
        Ok(self)
    }

    /// Parses and appends CIDR entries to the denylist.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, IpFilterError>` - Updated configuration or parse error.
    pub fn with_denylist<I, S>(mut self, cidrs: I) -> Result<Self, IpFilterError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in cidrs {
            let net: IpNet = IpNet::parse(spec.as_ref())?;
            self.get_mut_denylist().push(net);
        }
        Ok(self)
    }

    /// Parses and appends trusted proxy CIDRs permitted to supply forwarding headers.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of CIDR or IP strings.
    ///
    /// # Returns
    ///
    /// - `Result<Self, IpFilterError>` - Updated configuration or parse error.
    pub fn with_trusted_proxies<I, S>(mut self, cidrs: I) -> Result<Self, IpFilterError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for spec in cidrs {
            let net: IpNet = IpNet::parse(spec.as_ref())?;
            self.get_mut_trusted_proxies().push(net);
        }
        Ok(self)
    }

    /// Sets the maximum number of trusted proxy hops peeled right-to-left.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum hop count (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_trusted_hops(mut self, max_hops: usize) -> Self {
        self.set_max_trusted_hops(max_hops.max(1));
        self
    }

    /// Enables or disables RFC 7239 `Forwarded` header inspection.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `Forwarded` is trusted behind trusted proxies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_forwarded_header(mut self, enabled: bool) -> Self {
        self.set_trust_forwarded_header(enabled);
        self
    }

    /// Enables or disables `X-Real-IP` fallback inspection.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether `X-Real-IP` is trusted behind trusted proxies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_x_real_ip(mut self, enabled: bool) -> Self {
        self.set_trust_x_real_ip(enabled);
        self
    }

    /// Sets exact request paths exempted from IP blocking.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of exact request paths (for example `"/healthz"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_paths(paths.into_iter().map(Into::into).collect());
        self
    }

    /// Sets path prefixes exempted from IP blocking on segment boundaries.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes (for example `"/public"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_exempt_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Customizes the HTTP status code, `Content-Type`, and body sent for rejected requests.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - Rejection status code (for example `HttpStatus::Forbidden`).
    /// - `C` - `Content-Type` header value.
    /// - `B` - Rejection payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response<C, B>(
        mut self,
        status: HttpStatus,
        content_type: C,
        body: B,
    ) -> Self
    where
        C: Into<String>,
        B: Into<Vec<u8>>,
    {
        self.set_reject_status(status)
            .set_reject_content_type(content_type.into())
            .set_reject_body(body.into());
        self
    }
}

/// Inherent compilation, IP resolution, and filtering engine for [`CompiledIpFilter`].
impl CompiledIpFilter {
    /// Precompiles `config` into radix CIDR tables and a pre-serialized rejection wire buffer.
    ///
    /// # Arguments
    ///
    /// - `IpFilterConfig` - Source filter policy.
    ///
    /// # Returns
    ///
    /// - `Self` - Compiled zero-allocation IP filter.
    pub fn compile(config: IpFilterConfig) -> Self {
        let allowlist: CidrTable = CidrTable::from_nets(config.get_allowlist());
        let denylist: CidrTable = CidrTable::from_nets(config.get_denylist());
        let trusted_proxies: CidrTable = CidrTable::from_nets(config.get_trusted_proxies());
        let mut unique_exempt: Vec<String> = config
            .get_exempt_paths()
            .iter()
            .filter(|p: &&String| !p.is_empty())
            .cloned()
            .collect();
        unique_exempt.sort_unstable();
        unique_exempt.dedup();
        let mut exempt_first_mask: [u64; 4] = [0u64; 4];
        let mut exempt_len_mask: u64 = 0;
        let mut min_exempt_len: usize = usize::MAX;
        let mut max_exempt_len: usize = 0;
        let mut has_root_exact: bool = false;
        for path in &unique_exempt {
            let pb: &[u8] = path.as_bytes();
            if pb.len() == 1 && pb[0] == ASCII_SLASH {
                has_root_exact = true;
            } else if pb.len() >= 2 {
                exempt_len_mask |= len_bit(pb.len());
                if pb.len() < min_exempt_len {
                    min_exempt_len = pb.len();
                }
                if pb.len() > max_exempt_len {
                    max_exempt_len = pb.len();
                }
            }
        }
        for path in &unique_exempt {
            let pb: &[u8] = path.as_bytes();
            if pb.len() >= 2 {
                let bit: usize = path_mix_bit(pb, min_exempt_len);
                exempt_first_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if unique_exempt.len() <= EXEMPT_SET_THRESHOLD {
                (unique_exempt.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in unique_exempt {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            };
        let exempt_prefixes: Box<[String]> = config
            .get_exempt_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect::<Vec<String>>()
            .into_boxed_slice();
        let mut prefix_first_mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix: bool = false;
        let mut min_prefix_len: usize = usize::MAX;
        for prefix in exempt_prefixes.iter() {
            let pb: &[u8] = prefix.as_bytes();
            if pb.len() == 1 {
                has_root_prefix = true;
            } else if pb.len() < min_prefix_len {
                min_prefix_len = pb.len();
            }
        }
        for prefix in exempt_prefixes.iter() {
            let pb: &[u8] = prefix.as_bytes();
            if pb.len() >= 2 {
                let bit: usize = path_mix_bit(pb, min_prefix_len);
                prefix_first_mask[bit >> 6] |= 1u64 << (bit & 63);
            }
        }
        let has_exemptions: bool =
            !exempt_small.is_empty() || exempt_set.is_some() || !exempt_prefixes.is_empty();
        let mut reject_resp: Response = Response::default();
        reject_resp
            .set_status_code(config.get_reject_status().code())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        let prebuilt_reject_wire: Vec<u8> = reject_resp.build();
        let trust_forwarded_header: bool = config.get_trust_forwarded_header();
        let trust_x_real_ip: bool = config.get_trust_x_real_ip();
        let max_trusted_hops: usize = config.get_max_trusted_hops();
        Self {
            has_exemptions,
            has_root_prefix,
            has_root_exact,
            trust_forwarded_header,
            trust_x_real_ip,
            max_trusted_hops,
            trusted_proxies,
            denylist,
            allowlist,
            exempt_first_mask,
            exempt_len_mask,
            min_exempt_len,
            max_exempt_len,
            prefix_first_mask,
            min_prefix_len,
            exempt_small,
            exempt_set,
            exempt_prefixes,
            prebuilt_reject_wire,
            config,
        }
    }

    /// Returns the source [`IpFilterConfig`].
    ///
    /// # Returns
    ///
    /// - `&IpFilterConfig` - Source configuration.
    pub fn get_config(&self) -> &IpFilterConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the pre-serialized HTTP rejection response wire bytes.
    ///
    /// # Returns
    ///
    /// - `&Vec<u8>` - Prebuilt wire response buffer.
    #[inline]
    pub fn get_prebuilt_reject_wire(&self) -> &Vec<u8> {
        let Self {
            prebuilt_reject_wire,
            ..
        } = self;
        prebuilt_reject_wire
    }

    /// Reports whether `path` is exempted from allowlist/denylist enforcement.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when exempt.
    #[inline]
    pub fn is_path_exempt(&self, path: &str) -> bool {
        let Self {
            exempt_small,
            exempt_set,
            exempt_first_mask,
            exempt_len_mask,
            min_exempt_len,
            max_exempt_len,
            exempt_prefixes,
            prefix_first_mask,
            has_root_prefix,
            has_root_exact,
            min_prefix_len,
            has_exemptions,
            ..
        } = self;
        if !*has_exemptions {
            return false;
        }
        if *has_root_prefix {
            return true;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if *has_root_exact && plen == 1 && pb[0] == ASCII_SLASH {
            return true;
        }
        if plen >= *min_exempt_len
            && plen <= *max_exempt_len
            && (*exempt_len_mask & len_bit(plen)) != 0
        {
            let bit: usize = path_mix_bit(pb, *min_exempt_len);
            if (exempt_first_mask[bit >> 6] & (1u64 << (bit & 63))) != 0 {
                if let Some(set) = exempt_set {
                    if set.contains(path) {
                        return true;
                    }
                } else {
                    for exact in exempt_small.iter() {
                        if exact.len() == plen && exact.as_bytes() == pb {
                            return true;
                        }
                    }
                }
            }
        }
        if plen >= *min_prefix_len {
            let bit: usize = path_mix_bit(pb, *min_prefix_len);
            if (prefix_first_mask[bit >> 6] & (1u64 << (bit & 63))) != 0 {
                for prefix in exempt_prefixes.iter() {
                    if path_matches_prefix(path, prefix) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Resolves the real client IP from `peer_ip` and trusted forwarding headers with zero heap allocations.
    ///
    /// Forwarding headers are strictly ignored unless `peer_ip` matches `trusted_proxies`.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&RequestHeaders` - Incoming request headers.
    ///
    /// # Returns
    ///
    /// - `Option<ClientIp>` - Resolved client IP metadata.
    #[inline]
    pub fn resolve_client_ip(
        &self,
        peer_ip: Option<IpAddr>,
        headers: &RequestHeaders,
    ) -> Option<ClientIp> {
        let Self {
            trust_forwarded_header,
            trust_x_real_ip,
            max_trusted_hops,
            trusted_proxies,
            ..
        } = self;
        let canonical_peer: IpAddr = ClientIp::canonicalize_ip(peer_ip?);
        if trusted_proxies.is_empty() || !trusted_proxies.contains_canonical(canonical_peer) {
            return Some(ClientIp {
                ip: canonical_peer,
                peer_ip: Some(canonical_peer),
                via_proxy: false,
            });
        }
        let max_hops: usize = *max_trusted_hops;
        let ScannedProxyHeaders {
            xff: xff_opt,
            fwd: fwd_opt,
            xri: xri_opt,
        } = scan_proxy_headers(headers, *trust_forwarded_header, *trust_x_real_ip);
        if let Some(xff_vals) = xff_opt
            && let Some(resolved) = peel_xff_right_to_left(xff_vals, trusted_proxies, max_hops)
        {
            return Some(ClientIp {
                ip: resolved,
                peer_ip: Some(canonical_peer),
                via_proxy: true,
            });
        }
        if let Some(fwd_vals) = fwd_opt
            && let Some(resolved) =
                peel_forwarded_right_to_left(fwd_vals, trusted_proxies, max_hops)
        {
            return Some(ClientIp {
                ip: resolved,
                peer_ip: Some(canonical_peer),
                via_proxy: true,
            });
        }
        if let Some(real_vals) = xri_opt
            && let Some(raw_val) = real_vals.back()
            && let Some(resolved) = parse_forwarded_ip_token(raw_val)
        {
            return Some(ClientIp {
                ip: resolved,
                peer_ip: Some(canonical_peer),
                via_proxy: true,
            });
        }
        Some(ClientIp {
            ip: canonical_peer,
            peer_ip: Some(canonical_peer),
            via_proxy: false,
        })
    }

    /// Evaluates whether an already-canonicalized `canonical` IP is permitted by denylist and allowlist.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Already-canonicalized client IP.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted; `false` when rejected.
    #[inline(always)]
    pub(crate) fn is_canonical_ip_allowed(&self, canonical: IpAddr) -> bool {
        let Self {
            allowlist,
            denylist,
            ..
        } = self;
        match canonical {
            IpAddr::V4(v4) => {
                if denylist.contains_v4(v4) {
                    return false;
                }
                if !allowlist.is_empty() && !allowlist.contains_v4(v4) {
                    return false;
                }
            }
            IpAddr::V6(v6) => {
                if denylist.contains_v6(v6) {
                    return false;
                }
                if !allowlist.is_empty() && !allowlist.contains_v6(v6) {
                    return false;
                }
            }
        }
        true
    }

    /// Evaluates whether `ip` is permitted by the compiled denylist and allowlist.
    ///
    /// Denylist rules always take precedence over allowlist rules.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Resolved client IP.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when permitted; `false` when rejected.
    #[inline]
    pub fn is_ip_allowed(&self, ip: IpAddr) -> bool {
        self.is_canonical_ip_allowed(ClientIp::canonicalize_ip(ip))
    }

    /// Stores [`ClientIp`] in `ctx`, reusing any unique existing `Arc` slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `ClientIp` - Resolved client IP metadata.
    #[inline(always)]
    pub(crate) fn put_client_ip(ctx: &mut Context, resolved: ClientIp) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_CLIENT_IP_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<ClientIp>()
            {
                *existing = resolved;
                return;
            }
            *slot = Arc::new(resolved);
            return;
        }
        attrs.insert(ATTR_CLIENT_IP_MAP_KEY.to_owned(), Arc::new(resolved));
    }

    /// Records a synchronous IP rejection decision in `ctx` reusing any existing keep-alive slot in place.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    #[inline(always)]
    pub(crate) fn mark_rejected(ctx: &mut Context) {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_IP_FILTER_REJECT_MAP_KEY) {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(state) = any_mut.downcast_mut::<IpFilterRejectSlot>()
            {
                state.rejected = true;
                return;
            }
            *slot = Arc::new(IpFilterRejectSlot { rejected: true });
            return;
        }
        let _: Option<ArcAnySendSync> = attrs.insert(
            ATTR_IP_FILTER_REJECT_MAP_KEY.to_owned(),
            Arc::new(IpFilterRejectSlot { rejected: true }),
        );
    }

    /// Consumes a previously recorded synchronous IP rejection marker from `ctx` without dropping the slot.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `try_handle_sync` already rejected this request.
    #[inline(always)]
    pub(crate) fn take_rejected(ctx: &mut Context) -> bool {
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_IP_FILTER_REJECT_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(state) = any_mut.downcast_mut::<IpFilterRejectSlot>()
            && state.rejected
        {
            state.rejected = false;
            return true;
        }
        false
    }

    /// Resolves `ClientIp`, stores it in `ctx` under [`ATTR_CLIENT_IP`], and enforces allow/deny rules.
    ///
    /// # Arguments
    ///
    /// - `Option<IpAddr>` - Direct transport peer IP address.
    /// - `&mut Context` - Incoming request and outgoing response context.
    ///
    /// # Returns
    ///
    /// - `IpFilterDecision` - Enforcement outcome and resolved client IP metadata.
    pub fn evaluate(&self, peer_ip: Option<IpAddr>, ctx: &mut Context) -> IpFilterDecision {
        let Self {
            allowlist, config, ..
        } = self;
        let client_ip: Option<ClientIp> =
            self.resolve_client_ip(peer_ip, ctx.get_request().get_headers());
        if let Some(resolved) = client_ip {
            Self::put_client_ip(ctx, resolved);
        }
        if self.is_path_exempt(ctx.get_request().get_path()) {
            return IpFilterDecision {
                action: IpFilterAction::Exempt,
                client_ip,
            };
        }
        let allowed: bool = match client_ip {
            Some(resolved) => self.is_canonical_ip_allowed(resolved.get_ip()),
            None => allowlist.is_empty(),
        };
        if allowed {
            return IpFilterDecision {
                action: IpFilterAction::Allow,
                client_ip,
            };
        }
        ctx.get_mut_response()
            .set_status_code(config.get_reject_status().code())
            .set_header(CONTENT_TYPE, config.get_reject_content_type())
            .set_body(config.get_reject_body().clone());
        IpFilterDecision {
            action: IpFilterAction::Deny,
            client_ip,
        }
    }
}

/// Process-wide singleton management for [`IpFilterPlugin`].
impl IpFilterPlugin {
    /// Initializes the global [`IpFilterPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `IpFilterConfig` - IP extraction and CIDR filtering configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: IpFilterConfig) -> &'static Self {
        IP_FILTER_PLUGIN.get_or_init(|| Self {
            compiled: CompiledIpFilter::compile(config),
        })
    }

    /// Returns the initialized global [`IpFilterPlugin`], if [`IpFilterPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        IP_FILTER_PLUGIN.get()
    }

    /// Returns the compiled [`CompiledIpFilter`] engine.
    ///
    /// # Returns
    ///
    /// - `&CompiledIpFilter` - Compiled filter engine.
    #[inline]
    pub fn get_compiled(&self) -> &CompiledIpFilter {
        let Self { compiled } = self;
        compiled
    }
}

/// Implements [`ServerHook`] for [`IpFilterHook`].
impl ServerHook for IpFilterHook {
    /// Constructs a per-request [`IpFilterHook`].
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

    /// Synchronously resolves client IP and admits allowed/exempt/unconfigured peers without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when admitted/exempt/unconfigured; `None` when denied.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = IpFilterPlugin::get() else {
            return Some(Status::Continue);
        };
        let compiled: &CompiledIpFilter = plugin.get_compiled();
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let client_ip: Option<ClientIp> =
            compiled.resolve_client_ip(peer_ip, ctx.get_request().get_headers());
        if let Some(resolved) = client_ip {
            CompiledIpFilter::put_client_ip(ctx, resolved);
        }
        let exempt: bool =
            compiled.has_exemptions && compiled.is_path_exempt(ctx.get_request().get_path());
        let allowed: bool = exempt
            || match client_ip {
                Some(resolved) => compiled.is_canonical_ip_allowed(resolved.get_ip()),
                None => compiled.allowlist.is_empty(),
            };
        if !allowed {
            CompiledIpFilter::mark_rejected(ctx);
            return None;
        }
        Some(Status::Continue)
    }

    /// Extracts client IP into `Context` and short-circuits disallowed peers with prebuilt wire bytes.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending prebuilt rejection bytes; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = IpFilterPlugin::get() else {
            return Status::Continue;
        };
        let compiled: &CompiledIpFilter = plugin.get_compiled();
        if CompiledIpFilter::take_rejected(ctx) {
            let _: Result<(), ResponseError> =
                stream.try_send(compiled.get_prebuilt_reject_wire()).await;
            return Status::Reject;
        }
        let peer_ip: Option<IpAddr> = stream
            .get_peer_addr()
            .ok()
            .map(|addr: SocketAddr| addr.ip());
        let client_ip: Option<ClientIp> =
            compiled.resolve_client_ip(peer_ip, ctx.get_request().get_headers());
        if let Some(resolved) = client_ip {
            CompiledIpFilter::put_client_ip(ctx, resolved);
        }
        if compiled.has_exemptions && compiled.is_path_exempt(ctx.get_request().get_path()) {
            return Status::Continue;
        }
        let allowed: bool = match client_ip {
            Some(resolved) => compiled.is_canonical_ip_allowed(resolved.get_ip()),
            None => compiled.allowlist.is_empty(),
        };
        if allowed {
            return Status::Continue;
        }
        let _: Result<(), ResponseError> =
            stream.try_send(compiled.get_prebuilt_reject_wire()).await;
        Status::Reject
    }
}
