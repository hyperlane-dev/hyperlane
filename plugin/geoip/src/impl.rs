use super::*;

/// Implements [`Display`] for [`GeoIpError`].
impl Display for GeoIpError {
    /// Formats the GeoIP configuration or initialization error.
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
            Self::InvalidCidr(val) => write!(f, "{ERR_INVALID_CIDR_PREFIX}{val}"),
            Self::InvalidCountryCode(val) => write!(f, "{ERR_INVALID_COUNTRY_PREFIX}{val}"),
            Self::InvalidContinentCode(val) => write!(f, "{ERR_INVALID_CONTINENT_PREFIX}{val}"),
            Self::InvalidPath(val) => write!(f, "{ERR_INVALID_PATH_PREFIX}{val}"),
            Self::InvalidHeaderName(val) => write!(f, "{ERR_INVALID_HEADER_NAME_PREFIX}{val}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VALUE_PREFIX}{val}"),
            Self::TooManyRecords(count) => write!(f, "{ERR_TOO_MANY_RECORDS_PREFIX}{count}"),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Implements [`Error`] for [`GeoIpError`].
impl Error for GeoIpError {}

/// Inherent implementation of [`GeoCidr`].
impl GeoCidr {
    /// Parses a strict IPv4 or IPv6 CIDR string (`192.0.2.0/24`, `2001:db8::/32`, or bare IP).
    ///
    /// # Arguments
    ///
    /// - `&str` - CIDR string to parse.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Canonicalized CIDR prefix or validation error.
    pub fn parse(raw: &str) -> Result<Self, GeoIpError> {
        parse_cidr_str(raw)
    }

    /// Creates a canonicalized IPv4 CIDR prefix.
    ///
    /// # Arguments
    ///
    /// - `Ipv4Addr` - Network address (host bits are masked off).
    /// - `u8` - Prefix length (`0..=32`).
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Canonical IPv4 CIDR or error if `prefix_len > 32`.
    pub fn v4(ip: Ipv4Addr, prefix_len: u8) -> Result<Self, GeoIpError> {
        if prefix_len > IPV4_MAX_PREFIX {
            return Err(GeoIpError::InvalidCidr(format!("{ip}/{prefix_len}")));
        }
        let addr: u32 = u32::from(ip) & ipv4_mask(prefix_len);
        Ok(Self::V4 { addr, prefix_len })
    }

    /// Creates a canonicalized IPv6 CIDR prefix (converting IPv4-mapped `::ffff:a.b.c.d` `/96..=/128` to IPv4).
    ///
    /// # Arguments
    ///
    /// - `Ipv6Addr` - Network address (host bits are masked off).
    /// - `u8` - Prefix length (`0..=128`).
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Canonical CIDR or error if `prefix_len > 128`.
    pub fn v6(ip: Ipv6Addr, prefix_len: u8) -> Result<Self, GeoIpError> {
        if prefix_len > IPV6_MAX_PREFIX {
            return Err(GeoIpError::InvalidCidr(format!("{ip}/{prefix_len}")));
        }
        if prefix_len >= 96
            && let Some(v4) = ip.to_ipv4_mapped()
        {
            let v4_prefix: u8 = prefix_len - 96;
            let addr: u32 = u32::from(v4) & ipv4_mask(v4_prefix);
            return Ok(Self::V4 {
                addr,
                prefix_len: v4_prefix,
            });
        }
        let addr: u128 = u128::from(ip) & ipv6_mask(prefix_len);
        Ok(Self::V6 { addr, prefix_len })
    }

    /// Reports whether `ip` falls inside this CIDR prefix.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate IP address (IPv4-mapped IPv6 is canonicalized).
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` matches this prefix.
    #[inline(always)]
    pub fn contains(&self, ip: IpAddr) -> bool {
        let canon: IpAddr = canonicalize_ip(ip);
        match (*self, canon) {
            (Self::V4 { addr, prefix_len }, IpAddr::V4(v4)) => {
                (u32::from(v4) & ipv4_mask(prefix_len)) == addr
            }
            (Self::V6 { addr, prefix_len }, IpAddr::V6(v6)) => {
                (u128::from(v6) & ipv6_mask(prefix_len)) == addr
            }
            _ => false,
        }
    }
}

/// Implements [`FromStr`] for [`GeoCidr`].
impl FromStr for GeoCidr {
    type Err = GeoIpError;

    /// Parses a CIDR string into [`GeoCidr`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Input CIDR specification.
    ///
    /// # Returns
    ///
    /// - `Result<Self, Self::Err>` - Parsed [`GeoCidr`] or [`GeoIpError::InvalidCidr`].
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_cidr_str(s)
    }
}

/// Implements [`Display`] for [`GeoCidr`].
impl Display for GeoCidr {
    /// Formats the canonical CIDR string (`a.b.c.d/len` or `v6/len`).
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting result.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match *self {
            Self::V4 { addr, prefix_len } => write!(f, "{}/{prefix_len}", Ipv4Addr::from(addr)),
            Self::V6 { addr, prefix_len } => write!(f, "{}/{prefix_len}", Ipv6Addr::from(addr)),
        }
    }
}

/// Inherent implementation of [`GeoRecord`].
impl GeoRecord {
    /// Creates a compact [`GeoRecord`] from uppercase country/continent bytes, ASN, and risk flags.
    ///
    /// # Arguments
    ///
    /// - `[u8; 2]` - Two-byte ISO-3166-1 alpha-2 country code (or `[0, 0]`).
    /// - `[u8; 2]` - Two-byte continent code (or `[0, 0]`).
    /// - `u32` - Autonomous System Number (`0` if unknown).
    /// - `u8` - Bitmask of [`GEO_FLAG_*`](crate) flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed [`GeoRecord`].
    #[inline(always)]
    pub const fn new(country: [u8; 2], continent: [u8; 2], asn: u32, flags: u8) -> Self {
        Self {
            country: [
                country[0].to_ascii_uppercase(),
                country[1].to_ascii_uppercase(),
            ],
            continent: [
                continent[0].to_ascii_uppercase(),
                continent[1].to_ascii_uppercase(),
            ],
            asn,
            flags,
        }
    }

    /// Returns the country code as a `&str` when valid uppercase ASCII (`AA..=ZZ`).
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Two-character ISO-3166-1 alpha-2 country code, or `None`.
    #[inline(always)]
    pub fn country_str(&self) -> Option<&str> {
        let code: [u8; 2] = self.get_country();
        let _: usize = country_bit_index(code)?;
        let Self { country, .. } = self;
        // SAFETY: `country_bit_index` verified both bytes are in `b'A'..=b'Z'`.
        Some(unsafe { from_utf8_unchecked(country) })
    }

    /// Returns the continent code as a `&str` when recognized (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`).
    ///
    /// # Returns
    ///
    /// - `Option<&str>` - Two-character continent code, or `None`.
    #[inline(always)]
    pub fn continent_str(&self) -> Option<&str> {
        let code: [u8; 2] = self.get_continent();
        let mask: u8 = continent_mask_for_code(code);
        if mask == CONTINENT_MASK_NONE || mask == CONTINENT_MASK_UNKNOWN {
            return None;
        }
        let Self { continent, .. } = self;
        // SAFETY: `continent_mask_for_code` verified both bytes match an ASCII continent code.
        Some(unsafe { from_utf8_unchecked(continent) })
    }

    /// Returns the single-bit [`CONTINENT_MASK_*`](crate) value for this record.
    ///
    /// # Returns
    ///
    /// - `u8` - Continent bitmask bit.
    #[inline(always)]
    pub fn continent_mask(&self) -> u8 {
        continent_mask_for_code(self.get_continent())
    }

    /// Reports whether any of the requested risk `flag_mask` bits are set on this record.
    ///
    /// # Arguments
    ///
    /// - `u8` - Bitmask of [`GEO_FLAG_*`](crate) bits to test.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `(self.flags & flag_mask) != 0`.
    #[inline(always)]
    pub fn has_any_flag(&self, flag_mask: u8) -> bool {
        (self.get_flags() & flag_mask) != 0
    }
}

/// Inherent implementation of [`GeoCidrEntry`].
impl GeoCidrEntry {
    /// Constructs a [`GeoCidrEntry`] associating `cidr` with `record`.
    ///
    /// # Arguments
    ///
    /// - `GeoCidr` - IPv4 or IPv6 CIDR prefix.
    /// - `GeoRecord` - GeoIP and ASN metadata.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed CIDR mapping entry.
    #[inline(always)]
    pub const fn new(cidr: GeoCidr, record: GeoRecord) -> Self {
        Self { cidr, record }
    }
}

/// Inherent implementation of [`CountryBitset`].
impl CountryBitset {
    /// Creates an empty 88-byte ISO-3166-1 alpha-2 country bitset.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty bitset.
    #[inline(always)]
    pub const fn new() -> Self {
        Self {
            words: [0u64; COUNTRY_BITSET_WORDS],
        }
    }

    /// Inserts a validated 2-letter ISO-3166-1 alpha-2 country code (case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Two-letter ASCII country code (e.g. `"US"`, `"jp"`).
    ///
    /// # Returns
    ///
    /// - `Result<&mut Self, GeoIpError>` - Self for chaining, or [`GeoIpError::InvalidCountryCode`].
    pub fn insert_str(&mut self, code: &str) -> Result<&mut Self, GeoIpError> {
        let parsed: [u8; 2] = parse_country_code(code)?;
        let _: bool = self.insert_bytes(parsed);
        Ok(self)
    }

    /// Inserts a two-byte uppercase ISO-3166-1 alpha-2 country code in O(1).
    ///
    /// # Arguments
    ///
    /// - `[u8; 2]` - Two-byte ASCII country code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the code was valid and set, `false` otherwise.
    #[inline(always)]
    pub fn insert_bytes(&mut self, code: [u8; 2]) -> bool {
        let upper: [u8; 2] = [code[0].to_ascii_uppercase(), code[1].to_ascii_uppercase()];
        let Some(bit) = country_bit_index(upper) else {
            return false;
        };
        let Self { words } = self;
        words[bit >> 6] |= 1u64 << (bit & 63);
        true
    }

    /// Tests whether a two-byte uppercase country code is present in O(1) without branching or hashing.
    ///
    /// # Arguments
    ///
    /// - `[u8; 2]` - Two-byte uppercase ISO-3166-1 alpha-2 country code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the country bit is set.
    #[inline(always)]
    pub fn contains_bytes(&self, code: [u8; 2]) -> bool {
        let Some(bit) = country_bit_index(code) else {
            return false;
        };
        let Self { words } = self;
        ((words[bit >> 6] >> (bit & 63)) & 1) != 0
    }

    /// Tests whether a string country code (case-insensitive) is present in the bitset.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate two-letter country code.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when valid and set.
    #[inline(always)]
    pub fn contains_str(&self, code: &str) -> bool {
        match parse_country_code(code) {
            Ok(bytes) => self.contains_bytes(bytes),
            Err(_) => false,
        }
    }

    /// Reports whether zero country codes are set in this bitset.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when all 11 words are zero.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        let Self { words } = self;
        words.iter().all(|&word: &u64| word == 0)
    }

    /// Counts the total number of country codes set in this bitset.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of enabled country codes (`0..=676`).
    #[inline(always)]
    pub fn len(&self) -> usize {
        let Self { words } = self;
        words
            .iter()
            .map(|&word: &u64| word.count_ones() as usize)
            .sum()
    }
}

/// Implements [`Default`] for [`GeoIpConfig`].
impl Default for GeoIpConfig {
    /// Returns a safe default [`GeoIpConfig`] using `451 Unavailable For Legal Reasons`,
    /// `Enforce` mode, no trusted proxies, and standard `X-Geo-*` enrichment headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            mode: GeoIpMode::Enforce,
            entries: Vec::new(),
            allow_countries: CountryBitset::new(),
            deny_countries: CountryBitset::new(),
            allow_continents: CONTINENT_MASK_NONE,
            deny_continents: CONTINENT_MASK_NONE,
            allow_asns: Vec::new(),
            deny_asns: Vec::new(),
            deny_flags: GEO_FLAG_NONE,
            block_unknown_geo: false,
            block_unknown_ip: false,
            trusted_proxies: Vec::new(),
            max_trusted_hops: DEFAULT_GEOIP_MAX_TRUSTED_HOPS,
            trust_cf_connecting_ip: false,
            trust_x_forwarded_for: true,
            trust_forwarded: true,
            trust_x_real_ip: false,
            enrich_request_headers: false,
            enrich_response_headers: false,
            country_header: DEFAULT_GEOIP_HEADER_COUNTRY.to_owned(),
            continent_header: DEFAULT_GEOIP_HEADER_CONTINENT.to_owned(),
            asn_header: DEFAULT_GEOIP_HEADER_ASN.to_owned(),
            flags_header: DEFAULT_GEOIP_HEADER_FLAGS.to_owned(),
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            include_prefixes: Vec::new(),
            allowed_methods: METHOD_MASK_ALL,
            reject_status: HttpStatus::UnavailableForLegalReasons,
            reject_content_type: DEFAULT_GEOIP_REJECT_CONTENT_TYPE.to_owned(),
            reject_body: DEFAULT_GEOIP_REJECT_BODY.as_bytes().to_vec(),
        }
    }
}

/// Fluent builder helpers on [`GeoIpConfig`].
impl GeoIpConfig {
    /// Sets the enforcement mode (`Enforce`, `Monitor`, or `EnrichOnly`).
    ///
    /// # Arguments
    ///
    /// - `GeoIpMode` - Desired operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: GeoIpMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Appends one [`GeoCidrEntry`] to the GeoIP database.
    ///
    /// # Arguments
    ///
    /// - `GeoCidrEntry` - CIDR-to-GeoRecord mapping entry.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_entry(mut self, entry: GeoCidrEntry) -> Self {
        self.get_mut_entries().push(entry);
        self
    }

    /// Parses a CIDR string and appends its [`GeoCidrEntry`] to the GeoIP database.
    ///
    /// # Arguments
    ///
    /// - `&str` - CIDR string (`"203.0.113.0/24"` or `"2001:db8::/32"`).
    /// - `GeoRecord` - GeoIP and ASN metadata.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or CIDR parse error.
    pub fn with_cidr_record(mut self, cidr: &str, record: GeoRecord) -> Result<Self, GeoIpError> {
        let parsed: GeoCidr = GeoCidr::parse(cidr)?;
        self.get_mut_entries()
            .push(GeoCidrEntry::new(parsed, record));
        Ok(self)
    }

    /// Adds an ISO-3166-1 alpha-2 country code to the allowlist bitset.
    ///
    /// # Arguments
    ///
    /// - `&str` - Two-letter ASCII country code.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or validation error.
    pub fn with_allow_country(mut self, code: &str) -> Result<Self, GeoIpError> {
        let _: &mut CountryBitset = self.get_mut_allow_countries().insert_str(code)?;
        Ok(self)
    }

    /// Adds an ISO-3166-1 alpha-2 country code to the denylist bitset.
    ///
    /// # Arguments
    ///
    /// - `&str` - Two-letter ASCII country code.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or validation error.
    pub fn with_deny_country(mut self, code: &str) -> Result<Self, GeoIpError> {
        let _: &mut CountryBitset = self.get_mut_deny_countries().insert_str(code)?;
        Ok(self)
    }

    /// Adds a continent code (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`) to the continent allowlist mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Two-letter continent code.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or validation error.
    pub fn with_allow_continent(mut self, code: &str) -> Result<Self, GeoIpError> {
        let parsed: [u8; 2] = parse_continent_code(code)?;
        let next: u8 = self.get_allow_continents() | continent_mask_for_code(parsed);
        self.set_allow_continents(next);
        Ok(self)
    }

    /// Adds a continent code (`AF`, `AN`, `AS`, `EU`, `NA`, `OC`, `SA`) to the continent denylist mask.
    ///
    /// # Arguments
    ///
    /// - `&str` - Two-letter continent code.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or validation error.
    pub fn with_deny_continent(mut self, code: &str) -> Result<Self, GeoIpError> {
        let parsed: [u8; 2] = parse_continent_code(code)?;
        let next: u8 = self.get_deny_continents() | continent_mask_for_code(parsed);
        self.set_deny_continents(next);
        Ok(self)
    }

    /// Adds an ASN to the allowlist.
    ///
    /// # Arguments
    ///
    /// - `u32` - Autonomous System Number.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allow_asn(mut self, asn: u32) -> Self {
        self.get_mut_allow_asns().push(asn);
        self
    }

    /// Adds an ASN to the denylist.
    ///
    /// # Arguments
    ///
    /// - `u32` - Autonomous System Number.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_deny_asn(mut self, asn: u32) -> Self {
        self.get_mut_deny_asns().push(asn);
        self
    }

    /// Sets the risk-flag denylist bitmask (`GEO_FLAG_PROXY | GEO_FLAG_TOR | ...`).
    ///
    /// # Arguments
    ///
    /// - `u8` - Bitmask of denied risk flags.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_deny_flags(mut self, flags: u8) -> Self {
        self.set_deny_flags(flags);
        self
    }

    /// Configures whether unmatched client IPs (missing from the GeoIP database) are blocked.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block unknown GeoIP lookups.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_block_unknown_geo(mut self, block: bool) -> Self {
        self.set_block_unknown_geo(block);
        self
    }

    /// Configures whether requests with no determinable client IP are blocked.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to block requests with unknown client IP.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_block_unknown_ip(mut self, block: bool) -> Self {
        self.set_block_unknown_ip(block);
        self
    }

    /// Parses and adds a trusted reverse-proxy CIDR prefix.
    ///
    /// # Arguments
    ///
    /// - `&str` - Trusted proxy CIDR string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Updated configuration or CIDR parse error.
    pub fn with_trusted_proxy(mut self, cidr: &str) -> Result<Self, GeoIpError> {
        let parsed: GeoCidr = GeoCidr::parse(cidr)?;
        self.get_mut_trusted_proxies().push(parsed);
        Ok(self)
    }

    /// Enables or disables `CF-Connecting-IP` extraction for trusted proxies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to trust `CF-Connecting-IP`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_cf_connecting_ip(mut self, trust: bool) -> Self {
        self.set_trust_cf_connecting_ip(trust);
        self
    }

    /// Enables or disables `X-Real-IP` fallback extraction for trusted proxies.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to trust `X-Real-IP`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_trust_x_real_ip(mut self, trust: bool) -> Self {
        self.set_trust_x_real_ip(trust);
        self
    }

    /// Enables or disables downstream request header enrichment (`X-Geo-*`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to stamp resolved GeoIP headers onto the request.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enrich_request_headers(mut self, enrich: bool) -> Self {
        self.set_enrich_request_headers(enrich);
        self
    }

    /// Enables or disables response header enrichment (`X-Geo-*`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether to stamp resolved GeoIP headers onto the response.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enrich_response_headers(mut self, enrich: bool) -> Self {
        self.set_enrich_response_headers(enrich);
        self
    }

    /// Adds an exact exempt route path.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Exact path starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_path(mut self, path: impl Into<String>) -> Self {
        self.get_mut_exempt_paths().push(path.into());
        self
    }

    /// Adds a segment-bounded exempt route prefix.
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_exempt_prefixes().push(prefix.into());
        self
    }

    /// Adds a segment-bounded included route prefix (scoping GeoIP evaluation to matching routes).
    ///
    /// # Arguments
    ///
    /// - `impl Into<String>` - Included route prefix starting with `/`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_include_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.get_mut_include_prefixes().push(prefix.into());
        self
    }

    /// Sets the bitmask of HTTP methods subject to GeoIP evaluation.
    ///
    /// # Arguments
    ///
    /// - `u16` - Method bitmask (`METHOD_MASK_*`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_methods(mut self, mask: u16) -> Self {
        self.set_allowed_methods(mask);
        self
    }

    /// Sets the HTTP rejection status code (`451`, `403`, etc.) and optional body bytes.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - Rejection HTTP status.
    /// - `impl Into<Vec<u8>>` - Rejection body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_response(mut self, status: HttpStatus, body: impl Into<Vec<u8>>) -> Self {
        self.set_reject_status(status);
        self.set_reject_body(body.into());
        self
    }
}

/// Inherent implementation of [`TrustedProxyTable`].
impl TrustedProxyTable {
    /// Checks whether `ip` belongs to any compiled trusted proxy CIDR without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Canonicalized IP address.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when `ip` matches a trusted proxy CIDR.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        let Self { v4, v6 } = self;
        match ip {
            IpAddr::V4(addr) => {
                let len: usize = v4.len();
                if len == 0 {
                    return false;
                }
                let val: u32 = u32::from(addr);
                if len <= LINEAR_BUCKET_THRESHOLD {
                    for &(start, end) in v4.iter() {
                        if val < start {
                            return false;
                        }
                        if val <= end {
                            return true;
                        }
                    }
                    return false;
                }
                let idx: usize = v4.partition_point(|&(start, _): &(u32, u32)| start <= val);
                idx > 0 && val <= v4[idx - 1].1
            }
            IpAddr::V6(addr) => {
                let len: usize = v6.len();
                if len == 0 {
                    return false;
                }
                let val: u128 = u128::from(addr);
                if len <= LINEAR_BUCKET_THRESHOLD {
                    for &(start, end) in v6.iter() {
                        if val < start {
                            return false;
                        }
                        if val <= end {
                            return true;
                        }
                    }
                    return false;
                }
                let idx: usize = v6.partition_point(|&(start, _): &(u128, u128)| start <= val);
                idx > 0 && val <= v6[idx - 1].1
            }
        }
    }
}

/// Inherent implementation of [`GeoCidrDb`].
impl GeoCidrDb {
    /// Performs a zero-allocation longest-prefix-match lookup for `ip`.
    ///
    /// IPv4 lookups execute in O(1) for `/0..=/16` entries via the DIR-16 fast root, or O(1) + O(log k)
    /// binary search over 6-byte sub-intervals for `/17..=/32` entries. IPv6 lookups execute in O(1) `/8`
    /// bucket dispatch + O(log k) binary search.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - Candidate client IP (IPv4-mapped IPv6 is canonicalized to IPv4).
    ///
    /// # Returns
    ///
    /// - `Option<GeoRecord>` - Matched GeoIP/ASN record, or `None`.
    #[inline(always)]
    pub(crate) fn lookup(&self, ip: IpAddr) -> Option<GeoRecord> {
        let Self {
            dir16,
            v4_buckets,
            v4_sub,
            v6_offsets,
            v6_spans,
            records,
        } = self;
        match canonicalize_ip(ip) {
            IpAddr::V4(v4) => {
                let raw: u32 = u32::from(v4);
                let hi: usize = (raw >> 16) as usize;
                let entry: u32 = dir16[hi];
                if entry == 0 {
                    return None;
                }
                if (entry & DIR16_BUCKET_FLAG) == 0 {
                    return Some(records[(entry - 1) as usize]);
                }
                let bucket: V4BucketMeta = v4_buckets[(entry & DIR16_INDEX_MASK) as usize];
                let lo: u16 = raw as u16;
                let start: usize = bucket.start as usize;
                let len: usize = bucket.len as usize;
                let slice: &[V4SubSpan] = &v4_sub[start..start + len];
                if len <= LINEAR_BUCKET_THRESHOLD {
                    for span in slice {
                        if lo < span.start_lo {
                            break;
                        }
                        if lo <= span.end_lo {
                            return Some(records[(span.record_idx - 1) as usize]);
                        }
                    }
                } else {
                    let pos: usize = slice.partition_point(|span: &V4SubSpan| span.start_lo <= lo);
                    if pos > 0 && lo <= slice[pos - 1].end_lo {
                        return Some(records[(slice[pos - 1].record_idx - 1) as usize]);
                    }
                }
                if bucket.fallback_record != 0 {
                    return Some(records[(bucket.fallback_record - 1) as usize]);
                }
                None
            }
            IpAddr::V6(v6) => {
                if v6_spans.is_empty() {
                    return None;
                }
                let raw: u128 = u128::from(v6);
                let bucket_idx: usize = (raw >> 120) as usize;
                let start: usize = v6_offsets[bucket_idx] as usize;
                let end: usize = v6_offsets[bucket_idx + 1] as usize;
                let slice: &[V6Span] = &v6_spans[start..end];
                if slice.len() <= LINEAR_BUCKET_THRESHOLD {
                    for span in slice {
                        if raw < span.start {
                            return None;
                        }
                        if raw <= span.end {
                            return Some(records[(span.record_idx - 1) as usize]);
                        }
                    }
                    return None;
                }
                let pos: usize = slice.partition_point(|span: &V6Span| span.start <= raw);
                if pos > 0 && raw <= slice[pos - 1].end {
                    return Some(records[(slice[pos - 1].record_idx - 1) as usize]);
                }
                None
            }
        }
    }
}

/// Inherent implementation of [`GeoIpEngineInner`].
impl GeoIpEngineInner {
    /// Checks whether a request with `(path, method)` is exempt from GeoIP evaluation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    /// - `&Method` - Incoming HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request must be exempted.
    #[inline(always)]
    pub(crate) fn is_exempt(&self, path: &str, method: &Method) -> bool {
        let Self {
            exempt_small,
            exempt_set,
            exempt_first_mask,
            min_exempt_len,
            max_exempt_len,
            exempt_prefixes,
            exempt_prefix_mask,
            has_root_exempt_prefix,
            min_exempt_prefix_len,
            include_prefixes,
            include_prefix_mask,
            has_root_include_prefix,
            min_include_prefix_len,
            allowed_methods,
            has_exemption_rules,
            ..
        } = self;
        if (*allowed_methods & method_bit(method)) == 0 {
            return true;
        }
        if !*has_exemption_rules {
            return false;
        }
        let pb: &[u8] = path.as_bytes();
        let plen: usize = pb.len();
        if !include_prefixes.is_empty() {
            let can_match_include: bool = plen >= *min_include_prefix_len
                && (*has_root_include_prefix || (*include_prefix_mask & mask64_bit(pb[1])) != 0);
            if !can_match_include
                || !include_prefixes
                    .iter()
                    .any(|prefix: &String| prefix_matches_path(prefix, path))
            {
                return true;
            }
        }
        if plen >= *min_exempt_len
            && plen <= *max_exempt_len
            && (plen < 2 || (*exempt_first_mask & mask64_bit(pb[1])) != 0)
        {
            if let Some(set) = exempt_set {
                if set.contains(path) {
                    return true;
                }
            } else if exempt_small
                .iter()
                .any(|exempt: &String| exempt.len() == plen && exempt.as_bytes() == pb)
            {
                return true;
            }
        }
        plen >= *min_exempt_prefix_len
            && (*has_root_exempt_prefix || (*exempt_prefix_mask & mask64_bit(pb[1])) != 0)
            && exempt_prefixes
                .iter()
                .any(|prefix: &String| prefix_matches_path(prefix, path))
    }

    /// Evaluates configured country, continent, ASN, risk-flag, and unknown policies against `record`.
    ///
    /// # Arguments
    ///
    /// - `Option<GeoRecord>` - Looked-up GeoIP record for the resolved client IP.
    ///
    /// # Returns
    ///
    /// - `Option<GeoBlockReason>` - `Some(reason)` on policy violation, or `None` when allowed.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn check_policy(&self, record: Option<GeoRecord>) -> Option<GeoBlockReason> {
        let Self {
            allow_countries,
            has_allow_countries,
            deny_countries,
            has_deny_countries,
            allow_continents,
            deny_continents,
            allow_asns_small,
            allow_asns,
            deny_asns_small,
            deny_asns,
            deny_flags,
            block_unknown_geo,
            ..
        } = self;
        let Some(rec) = record else {
            return if *block_unknown_geo {
                Some(GeoBlockReason::UnknownGeo)
            } else {
                None
            };
        };
        if *deny_flags != GEO_FLAG_NONE && rec.has_any_flag(*deny_flags) {
            return Some(GeoBlockReason::RiskFlagDenied);
        }
        let country: [u8; 2] = rec.get_country();
        if *has_deny_countries && deny_countries.contains_bytes(country) {
            return Some(GeoBlockReason::CountryDenied);
        }
        if *has_allow_countries && !allow_countries.contains_bytes(country) {
            return Some(GeoBlockReason::CountryNotAllowed);
        }
        let cont_mask: u8 = rec.continent_mask();
        if *deny_continents != CONTINENT_MASK_NONE && (*deny_continents & cont_mask) != 0 {
            return Some(GeoBlockReason::ContinentDenied);
        }
        if *allow_continents != CONTINENT_MASK_NONE && (*allow_continents & cont_mask) == 0 {
            return Some(GeoBlockReason::ContinentNotAllowed);
        }
        let asn: u32 = rec.get_asn();
        if !deny_asns_small.is_empty() {
            if asn != 0 && deny_asns_small.contains(&asn) {
                return Some(GeoBlockReason::AsnDenied);
            }
        } else if let Some(deny) = deny_asns
            && asn != 0
            && deny.contains(&asn)
        {
            return Some(GeoBlockReason::AsnDenied);
        }
        if !allow_asns_small.is_empty() {
            if asn == 0 || !allow_asns_small.contains(&asn) {
                return Some(GeoBlockReason::AsnNotAllowed);
            }
        } else if let Some(allow) = allow_asns
            && (asn == 0 || !allow.contains(&asn))
        {
            return Some(GeoBlockReason::AsnNotAllowed);
        }
        None
    }

    /// Stamps configured GeoIP enrichment headers onto request and/or response when a record matched.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `GeoRecord` - Resolved GeoIP record.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one enrichment header was written.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn apply_enrichment(&self, ctx: &mut Context, rec: GeoRecord) -> bool {
        let Self {
            enrich_request_headers,
            enrich_response_headers,
            country_header,
            continent_header,
            asn_header,
            flags_header,
            country_header_lower,
            continent_header_lower,
            asn_header_lower,
            flags_header_lower,
            ..
        } = self;
        if !*enrich_request_headers && !*enrich_response_headers {
            return false;
        }
        let mut wrote: bool = false;
        let mut resp_pairs: [(&str, &str); 4] = [("", ""); 4];
        let mut resp_count: usize = 0;
        if let Some(country) = rec.country_str() {
            if *enrich_request_headers {
                set_request_header_lower_reused(
                    ctx.get_mut_request(),
                    country_header_lower.as_str(),
                    country,
                );
            }
            if *enrich_response_headers {
                resp_pairs[resp_count] = (country_header.as_str(), country);
                resp_count += 1;
            }
            wrote = true;
        }
        if let Some(continent) = rec.continent_str() {
            if *enrich_request_headers {
                set_request_header_lower_reused(
                    ctx.get_mut_request(),
                    continent_header_lower.as_str(),
                    continent,
                );
            }
            if *enrich_response_headers {
                resp_pairs[resp_count] = (continent_header.as_str(), continent);
                resp_count += 1;
            }
            wrote = true;
        }
        let asn: u32 = rec.get_asn();
        let mut asn_buf: [u8; 16] = [0; 16];
        if asn != 0 {
            let asn_str: &str = format_asn_stack(asn, &mut asn_buf);
            if *enrich_request_headers {
                set_request_header_lower_reused(
                    ctx.get_mut_request(),
                    asn_header_lower.as_str(),
                    asn_str,
                );
            }
            if *enrich_response_headers {
                resp_pairs[resp_count] = (asn_header.as_str(), asn_str);
                resp_count += 1;
            }
            wrote = true;
        }
        let flags: u8 = rec.get_flags() & GEO_FLAG_KNOWN_MASK;
        if flags != GEO_FLAG_NONE {
            let flags_str: &str = flags_label(flags);
            if *enrich_request_headers {
                set_request_header_lower_reused(
                    ctx.get_mut_request(),
                    flags_header_lower.as_str(),
                    flags_str,
                );
            }
            if *enrich_response_headers {
                resp_pairs[resp_count] = (flags_header.as_str(), flags_str);
                resp_count += 1;
            }
            wrote = true;
        }
        if resp_count > 0 {
            ctx.get_mut_response()
                .set_headers_batch(&resp_pairs[..resp_count]);
        }
        wrote
    }

    /// Records the violation reason counter in the worker-local telemetry stripe.
    ///
    /// # Arguments
    ///
    /// - `&GeoTelemetryStripe` - Active worker telemetry stripe.
    /// - `GeoBlockReason` - Policy reason that triggered the block or monitor flag.
    #[inline(always)]
    pub(crate) fn record_reason(stripe: &GeoTelemetryStripe, reason: GeoBlockReason) {
        match reason {
            GeoBlockReason::CountryDenied | GeoBlockReason::CountryNotAllowed => {
                stripe.blocked_country.fetch_add(1, Ordering::Relaxed);
            }
            GeoBlockReason::ContinentDenied | GeoBlockReason::ContinentNotAllowed => {
                stripe.blocked_continent.fetch_add(1, Ordering::Relaxed);
            }
            GeoBlockReason::AsnDenied | GeoBlockReason::AsnNotAllowed => {
                stripe.blocked_asn.fetch_add(1, Ordering::Relaxed);
            }
            GeoBlockReason::RiskFlagDenied => {
                stripe.blocked_flag.fetch_add(1, Ordering::Relaxed);
            }
            GeoBlockReason::UnknownGeo | GeoBlockReason::UnknownClientIp => {}
        }
    }
}

/// Inherent implementation of [`GeoIpEngine`].
impl GeoIpEngine {
    /// Compiles and validates a [`GeoIpConfig`] into an immutable zero-allocation-hot-path [`GeoIpEngine`].
    ///
    /// # Arguments
    ///
    /// - `GeoIpConfig` - User-supplied GeoIP database, policy rules, proxy trust, and enrichment config.
    ///
    /// # Returns
    ///
    /// - `Result<Self, GeoIpError>` - Compiled engine or validation error.
    pub fn compile(config: GeoIpConfig) -> Result<Self, GeoIpError> {
        for name in [
            config.get_country_header().as_str(),
            config.get_continent_header().as_str(),
            config.get_asn_header().as_str(),
            config.get_flags_header().as_str(),
        ] {
            if !is_valid_header_name(name) {
                return Err(GeoIpError::InvalidHeaderName(name.to_owned()));
            }
        }
        let reject_ct: &str = config.get_reject_content_type().as_str();
        if reject_ct.is_empty() || !is_valid_header_value_bytes(reject_ct.as_bytes()) {
            return Err(GeoIpError::InvalidHeaderValue(reject_ct.to_owned()));
        }
        let mut normalized_exempt_paths: Vec<String> =
            Vec::with_capacity(config.get_exempt_paths().len());
        for raw in config.get_exempt_paths() {
            normalized_exempt_paths.push(normalize_route_path(raw)?);
        }
        let mut normalized_exempt_prefixes: Vec<String> =
            Vec::with_capacity(config.get_exempt_prefixes().len());
        for raw in config.get_exempt_prefixes() {
            normalized_exempt_prefixes.push(normalize_route_path(raw)?);
        }
        let mut normalized_include_prefixes: Vec<String> =
            Vec::with_capacity(config.get_include_prefixes().len());
        for raw in config.get_include_prefixes() {
            normalized_include_prefixes.push(normalize_route_path(raw)?);
        }
        let db: GeoCidrDb = compile_geo_db(config.get_entries())?;
        let trusted_proxies: TrustedProxyTable =
            compile_trusted_proxies(config.get_trusted_proxies());
        let mut allow_asns_vec: Vec<u32> = config.get_allow_asns().clone();
        allow_asns_vec.sort_unstable();
        allow_asns_vec.dedup();
        let (allow_asns_small, allow_asns): (Box<[u32]>, Option<HashSetXxHash3_64<u32>>) =
            if allow_asns_vec.len() <= ASN_SMALL_THRESHOLD {
                (allow_asns_vec.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<u32> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for asn in allow_asns_vec {
                    set.insert(asn);
                }
                (Box::new([]), Some(set))
            };
        let mut deny_asns_vec: Vec<u32> = config.get_deny_asns().clone();
        deny_asns_vec.sort_unstable();
        deny_asns_vec.dedup();
        let (deny_asns_small, deny_asns): (Box<[u32]>, Option<HashSetXxHash3_64<u32>>) =
            if deny_asns_vec.len() <= ASN_SMALL_THRESHOLD {
                (deny_asns_vec.into_boxed_slice(), None)
            } else {
                let mut set: HashSetXxHash3_64<u32> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for asn in deny_asns_vec {
                    set.insert(asn);
                }
                (Box::new([]), Some(set))
            };
        let has_exemption_rules: bool = !normalized_exempt_paths.is_empty()
            || !normalized_exempt_prefixes.is_empty()
            || !normalized_include_prefixes.is_empty();
        let mut exempt_first_mask: u64 = 0;
        let mut min_exempt_len: usize = usize::MAX;
        let mut max_exempt_len: usize = 0;
        for path in &normalized_exempt_paths {
            let pb: &[u8] = path.as_bytes();
            if pb.len() < min_exempt_len {
                min_exempt_len = pb.len();
            }
            if pb.len() > max_exempt_len {
                max_exempt_len = pb.len();
            }
            if pb.len() >= 2 {
                exempt_first_mask |= mask64_bit(pb[1]);
            }
        }
        let mut exempt_prefix_mask: u64 = 0;
        let mut has_root_exempt_prefix: bool = false;
        let mut min_exempt_prefix_len: usize = usize::MAX;
        for prefix in &normalized_exempt_prefixes {
            let pb: &[u8] = prefix.as_bytes();
            min_exempt_prefix_len = min_exempt_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_exempt_prefix = true;
            } else {
                exempt_prefix_mask |= mask64_bit(pb[1]);
            }
        }
        let mut include_prefix_mask: u64 = 0;
        let mut has_root_include_prefix: bool = false;
        let mut min_include_prefix_len: usize = usize::MAX;
        for prefix in &normalized_include_prefixes {
            let pb: &[u8] = prefix.as_bytes();
            min_include_prefix_len = min_include_prefix_len.min(pb.len());
            if pb.len() == 1 {
                has_root_include_prefix = true;
            } else {
                include_prefix_mask |= mask64_bit(pb[1]);
            }
        }
        let (exempt_small, exempt_set): (Box<[String]>, Option<HashSetXxHash3_64<String>>) =
            if normalized_exempt_paths.len() > EXEMPT_SET_THRESHOLD {
                let mut set: HashSetXxHash3_64<String> =
                    HashSetXxHash3_64Factory::hash_set_xx_hash3_64();
                for path in normalized_exempt_paths {
                    set.insert(path);
                }
                (Box::new([]), Some(set))
            } else {
                (normalized_exempt_paths.into_boxed_slice(), None)
            };
        let (prebuilt_reject_wire, prebuilt_reject_head_wire): (Vec<u8>, Vec<u8>) =
            build_frozen_reject_wires(
                config.get_reject_status(),
                reject_ct,
                config.get_reject_body(),
            );
        let allow_countries: CountryBitset = config.get_allow_countries();
        let has_allow_countries: bool = !allow_countries.is_empty();
        let deny_countries: CountryBitset = config.get_deny_countries();
        let has_deny_countries: bool = !deny_countries.is_empty();
        let telemetry: Box<[GeoTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| GeoTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(GeoIpEngineInner {
                mode: config.get_mode(),
                db,
                allow_countries,
                has_allow_countries,
                deny_countries,
                has_deny_countries,
                allow_continents: config.get_allow_continents(),
                deny_continents: config.get_deny_continents(),
                allow_asns_small,
                allow_asns,
                deny_asns_small,
                deny_asns,
                deny_flags: config.get_deny_flags(),
                block_unknown_geo: config.get_block_unknown_geo(),
                block_unknown_ip: config.get_block_unknown_ip(),
                trusted_proxies,
                max_trusted_hops: config.get_max_trusted_hops(),
                trust_cf_connecting_ip: config.get_trust_cf_connecting_ip(),
                trust_x_forwarded_for: config.get_trust_x_forwarded_for(),
                trust_forwarded: config.get_trust_forwarded(),
                trust_x_real_ip: config.get_trust_x_real_ip(),
                enrich_request_headers: config.get_enrich_request_headers(),
                enrich_response_headers: config.get_enrich_response_headers(),
                country_header: config.get_country_header().clone(),
                continent_header: config.get_continent_header().clone(),
                asn_header: config.get_asn_header().clone(),
                flags_header: config.get_flags_header().clone(),
                country_header_lower: config.get_country_header().to_ascii_lowercase(),
                continent_header_lower: config.get_continent_header().to_ascii_lowercase(),
                asn_header_lower: config.get_asn_header().to_ascii_lowercase(),
                flags_header_lower: config.get_flags_header().to_ascii_lowercase(),
                has_exemption_rules,
                exempt_small,
                exempt_set,
                exempt_first_mask,
                min_exempt_len,
                max_exempt_len,
                exempt_prefixes: normalized_exempt_prefixes.into_boxed_slice(),
                exempt_prefix_mask,
                has_root_exempt_prefix,
                min_exempt_prefix_len,
                include_prefixes: normalized_include_prefixes.into_boxed_slice(),
                include_prefix_mask,
                has_root_include_prefix,
                min_include_prefix_len,
                allowed_methods: config.get_allowed_methods(),
                reject_status: config.get_reject_status(),
                reject_content_type: reject_ct.to_owned(),
                reject_body: config.get_reject_body().clone(),
                prebuilt_reject_wire,
                prebuilt_reject_head_wire,
                telemetry,
            }),
        })
    }

    /// Performs a direct zero-allocation GeoIP/ASN database lookup for `ip`.
    ///
    /// # Arguments
    ///
    /// - `IpAddr` - IPv4 or IPv6 address (IPv4-mapped IPv6 is canonicalized).
    ///
    /// # Returns
    ///
    /// - `Option<GeoRecord>` - Matched GeoIP/ASN record, or `None`.
    #[inline(always)]
    pub fn lookup_ip(&self, ip: IpAddr) -> Option<GeoRecord> {
        let Self { inner } = self;
        inner.db.lookup(ip)
    }

    /// Evaluates GeoIP resolution, policy rules, enrichment, and telemetry for `(stream, ctx)`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `GeoLookup` - Resolved IP, GeoRecord, and final policy decision.
    pub fn evaluate(&self, stream: &mut Stream, ctx: &mut Context) -> GeoLookup {
        let Self { inner } = self;
        let stripe: &GeoTelemetryStripe = current_telemetry_stripe(&inner.telemetry);
        stripe.evaluated.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let method: &Method = ctx.get_request().get_method();
        if inner.is_exempt(path, method) {
            stripe.exempted.fetch_add(1, Ordering::Relaxed);
            return GeoLookup {
                ip: None,
                via_proxy: false,
                record: None,
                decision: GeoDecision::Exempted,
            };
        }
        let peer_addr: Option<SocketAddr> = stream.get_peer_addr().ok();
        let resolved: Option<(IpAddr, bool)> =
            resolve_client_ip(peer_addr, ctx.get_request().get_headers(), inner);
        let Some((ip, via_proxy)) = resolved else {
            stripe.unknown_ip.fetch_add(1, Ordering::Relaxed);
            let decision: GeoDecision = if inner.block_unknown_ip {
                match inner.mode {
                    GeoIpMode::Enforce => {
                        stripe.blocked.fetch_add(1, Ordering::Relaxed);
                        GeoDecision::Blocked(GeoBlockReason::UnknownClientIp)
                    }
                    GeoIpMode::Monitor => {
                        stripe.monitored.fetch_add(1, Ordering::Relaxed);
                        GeoDecision::MonitoredBlocked(GeoBlockReason::UnknownClientIp)
                    }
                    GeoIpMode::EnrichOnly => {
                        stripe.allowed.fetch_add(1, Ordering::Relaxed);
                        GeoDecision::Allowed
                    }
                }
            } else {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
                GeoDecision::Allowed
            };
            let lookup: GeoLookup = GeoLookup {
                ip: None,
                via_proxy: false,
                record: None,
                decision,
            };
            store_geo_lookup(ctx, lookup);
            return lookup;
        };
        let record: Option<GeoRecord> = inner.db.lookup(ip);
        if record.is_none() {
            stripe.unknown_geo.fetch_add(1, Ordering::Relaxed);
        }
        let violation: Option<GeoBlockReason> = if inner.mode == GeoIpMode::EnrichOnly {
            None
        } else {
            inner.check_policy(record)
        };
        let decision: GeoDecision = match violation {
            None => {
                stripe.allowed.fetch_add(1, Ordering::Relaxed);
                GeoDecision::Allowed
            }
            Some(reason) => {
                GeoIpEngineInner::record_reason(stripe, reason);
                if inner.mode == GeoIpMode::Enforce {
                    stripe.blocked.fetch_add(1, Ordering::Relaxed);
                    GeoDecision::Blocked(reason)
                } else {
                    stripe.monitored.fetch_add(1, Ordering::Relaxed);
                    GeoDecision::MonitoredBlocked(reason)
                }
            }
        };
        if let Some(rec) = record
            && !matches!(decision, GeoDecision::Blocked(_))
            && inner.apply_enrichment(ctx, rec)
        {
            stripe.enriched.fetch_add(1, Ordering::Relaxed);
        }
        let lookup: GeoLookup = GeoLookup {
            ip: Some(ip),
            via_proxy,
            record,
            decision,
        };
        store_geo_lookup(ctx, lookup);
        lookup
    }

    /// Emits the configured rejection response onto `stream` using frozen HTTP/1.1 wire bytes
    /// on HTTP/1.1 transports or structured `Response` framing on HTTP/2 and HTTP/3.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    pub async fn send_reject_response(&self, stream: &mut Stream, ctx: &mut Context) {
        let Self { inner } = self;
        let is_head: bool = ctx.get_request().get_method().is_head();
        if ctx.get_request().get_version().is_http1_1() {
            let wire: &[u8] = if is_head {
                inner.prebuilt_reject_head_wire.as_slice()
            } else {
                inner.prebuilt_reject_wire.as_slice()
            };
            let _: Result<(), ResponseError> = stream.try_send(wire).await;
            return;
        }
        ctx.get_mut_response()
            .set_status_code(inner.reject_status.code())
            .set_header(CONTENT_TYPE, inner.reject_content_type.as_str())
            .set_body(inner.reject_body.as_slice());
        let _: Result<(), ResponseError> = ctx.try_send_response(stream).await;
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `GeoIpMetricsSnapshot` - Aggregated request and policy counters.
    pub fn metrics(&self) -> GeoIpMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: GeoIpMetricsSnapshot = GeoIpMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.evaluated += stripe.evaluated.load(Ordering::Relaxed);
            snap.allowed += stripe.allowed.load(Ordering::Relaxed);
            snap.blocked += stripe.blocked.load(Ordering::Relaxed);
            snap.monitored += stripe.monitored.load(Ordering::Relaxed);
            snap.enriched += stripe.enriched.load(Ordering::Relaxed);
            snap.exempted += stripe.exempted.load(Ordering::Relaxed);
            snap.unknown_ip += stripe.unknown_ip.load(Ordering::Relaxed);
            snap.unknown_geo += stripe.unknown_geo.load(Ordering::Relaxed);
            snap.blocked_country += stripe.blocked_country.load(Ordering::Relaxed);
            snap.blocked_continent += stripe.blocked_continent.load(Ordering::Relaxed);
            snap.blocked_asn += stripe.blocked_asn.load(Ordering::Relaxed);
            snap.blocked_flag += stripe.blocked_flag.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Inherent implementation of [`GeoIpPlugin`].
impl GeoIpPlugin {
    /// Compiles `config` and installs the global [`GeoIpEngine`] once for [`GeoIpHook`].
    ///
    /// # Arguments
    ///
    /// - `GeoIpConfig` - GeoIP database, policy rules, proxy trust, and enrichment configuration.
    ///
    /// # Returns
    ///
    /// - `Result<GeoIpEngine, GeoIpError>` - Installed engine handle or validation/duplicate error.
    pub fn init(config: GeoIpConfig) -> Result<GeoIpEngine, GeoIpError> {
        let engine: GeoIpEngine = GeoIpEngine::compile(config)?;
        GEOIP_ENGINE
            .set(engine.clone())
            .map_err(|_| GeoIpError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Returns a cloned handle to the globally installed [`GeoIpEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<GeoIpEngine>` - Global engine handle or `None`.
    #[inline(always)]
    pub fn engine() -> Option<GeoIpEngine> {
        GEOIP_ENGINE.get().cloned()
    }

    /// Returns the aggregated metrics snapshot of the global [`GeoIpEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<GeoIpMetricsSnapshot>` - Global telemetry snapshot or `None`.
    pub fn metrics() -> Option<GeoIpMetricsSnapshot> {
        GEOIP_ENGINE.get().map(GeoIpEngine::metrics)
    }

    /// Reads the resolved [`GeoLookup`] stored in `ctx` under [`ATTR_GEO_INFO`], if present.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<GeoLookup>` - Resolved GeoIP lookup metadata, or `None`.
    pub fn get_lookup(ctx: &Context) -> Option<GeoLookup> {
        find_attr_ref(ctx.get_attributes(), ATTR_GEO_INFO_MAP_KEY)
            .and_then(|arc: &ArcAnySendSync| arc.downcast_ref::<GeoLookup>())
            .copied()
    }
}

/// Implements [`ServerHook`] for [`GeoIpHook`] with a zero-future synchronous fast path.
impl ServerHook for GeoIpHook {
    /// Executes the non-blocking GeoIP evaluation synchronously without creating a future
    /// whenever the plugin is uninitialized, exempted, allowed, enriched, or monitored.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when allowed, or `None` to asynchronously send the rejection wire response.
    #[inline(always)]
    fn try_handle_sync(stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GEOIP_ENGINE.get() else {
            return Some(Status::Continue);
        };
        let lookup: GeoLookup = engine.evaluate(stream, ctx);
        if matches!(lookup.get_decision(), GeoDecision::Blocked(_)) {
            None
        } else {
            Some(Status::Continue)
        }
    }

    /// Constructs [`GeoIpHook`] for async rejection delivery.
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

    /// Sends the frozen or structured GeoIP rejection response and terminates pipeline processing.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active Hyperlane stream.
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending rejection bytes, or `Status::Continue` when uninitialized/allowed.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GEOIP_ENGINE.get() else {
            return Status::Continue;
        };
        let already_blocked: bool =
            GeoIpPlugin::get_lookup(ctx).is_some_and(|lookup: GeoLookup| {
                matches!(lookup.get_decision(), GeoDecision::Blocked(_))
            });
        let should_reject: bool = if already_blocked {
            true
        } else {
            let lookup: GeoLookup = engine.evaluate(stream, ctx);
            matches!(lookup.get_decision(), GeoDecision::Blocked(_))
        };
        if should_reject {
            engine.send_reject_response(stream, ctx).await;
            return Status::Reject;
        }
        Status::Continue
    }
}
