/// Context attribute key under which [`DnsPrefetchControlSummary`] is stored for downstream handlers.
pub const DNS_PREFETCH_CONTROL_ATTR: &str = "hyperlane_dns_prefetch_control_summary";

/// Canonical `X-DNS-Prefetch-Control` response header name.
pub const HEADER_X_DNS_PREFETCH_CONTROL: &str = "x-dns-prefetch-control";

/// Canonical `X-Permitted-Cross-Domain-Policies` response header name.
pub const HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES: &str = "x-permitted-cross-domain-policies";

/// Canonical `X-Download-Options` response header name.
pub const HEADER_X_DOWNLOAD_OPTIONS: &str = "x-download-options";

/// Canonical `X-Content-Type-Options` response header name.
pub const HEADER_X_CONTENT_TYPE_OPTIONS: &str = "x-content-type-options";

/// Canonical `Origin-Agent-Cluster` response header name.
pub const HEADER_ORIGIN_AGENT_CLUSTER: &str = "origin-agent-cluster";

/// Canonical optional diagnostic `X-Hardening-Profile` response header name.
pub const HEADER_X_HARDENING_PROFILE: &str = "x-hardening-profile";

/// Pre-frozen `X-DNS-Prefetch-Control` value disabling speculative DNS lookups.
pub const VALUE_DNS_PREFETCH_OFF: &str = "off";

/// Pre-frozen `X-DNS-Prefetch-Control` value enabling speculative DNS lookups.
pub const VALUE_DNS_PREFETCH_ON: &str = "on";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value blocking all policy files.
pub const VALUE_CROSS_DOMAIN_NONE: &str = "none";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value allowing only the master policy file.
pub const VALUE_CROSS_DOMAIN_MASTER_ONLY: &str = "master-only";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value restricting by content type.
pub const VALUE_CROSS_DOMAIN_BY_CONTENT_TYPE: &str = "by-content-type";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value restricting by FTP filename.
pub const VALUE_CROSS_DOMAIN_BY_FTP_FILENAME: &str = "by-ftp-filename";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value permitting all policy files.
pub const VALUE_CROSS_DOMAIN_ALL: &str = "all";

/// Pre-frozen `X-Permitted-Cross-Domain-Policies` value restricting by content only.
pub const VALUE_CROSS_DOMAIN_BY_CONTENT_ONLY: &str = "by-content-only";

/// Pre-frozen `X-Download-Options` value blocking direct IE download execution.
pub const VALUE_DOWNLOAD_OPTIONS_NOOPEN: &str = "noopen";

/// Pre-frozen `X-Content-Type-Options` value disabling MIME sniffing.
pub const VALUE_CONTENT_TYPE_OPTIONS_NOSNIFF: &str = "nosniff";

/// Pre-frozen `Origin-Agent-Cluster` structured boolean true value enabling process isolation.
pub const VALUE_ORIGIN_AGENT_CLUSTER_TRUE: &str = "?1";

/// Diagnostic profile label for [`DnsPrefetchControlPreset::StrictPrivacy`].
pub const PROFILE_STRICT_PRIVACY: &str = "strict-privacy";

/// Diagnostic profile label for [`DnsPrefetchControlPreset::PerformancePrefetch`].
pub const PROFILE_PERFORMANCE_PREFETCH: &str = "performance-prefetch";

/// Diagnostic profile label for [`DnsPrefetchControlPreset::EnterpriseFullBundle`].
pub const PROFILE_ENTERPRISE_FULL_BUNDLE: &str = "enterprise-full-bundle";

/// Diagnostic profile label for [`DnsPrefetchControlPreset::MinimalOff`].
pub const PROFILE_MINIMAL_OFF: &str = "minimal-off";

/// Diagnostic profile label for [`DnsPrefetchControlPreset::Disabled`].
pub const PROFILE_DISABLED: &str = "disabled";

/// Number of cache-line-aligned atomic telemetry stripes (`32` x `128B`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping monotonic thread IDs into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum response header map length eligible for the single-pass linear small-map scan.
pub(crate) const SMALL_HEADER_MAP_LIMIT: usize = 16;

/// Canonical `Content-Type` header name inspected during `html_only` gating.
pub(crate) const HEADER_CONTENT_TYPE: &str = "content-type";

/// Formatted `Context` external attribute key matching `Context::set_attribute(DNS_PREFETCH_CONTROL_ATTR, ...)`.
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str =
    "External(\"hyperlane_dns_prefetch_control_summary\")";

/// Root path literal used during path normalization.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase packed little-endian `u64` constant for the 8-byte prefix `"text/htm"`.
pub(crate) const PACKED_TEXT_HTM_LOWER: u64 = u64::from_le_bytes(*b"text/htm");

/// Bitmask toggling bit 5 on each ASCII letter inside `"text/htm"` while preserving `'/'` (`0x2F`).
pub(crate) const PACKED_TEXT_HTM_CASE_MASK: u64 =
    u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20]);

/// Trailing ASCII lowercase byte `'l'` completing `"text/html"`.
pub(crate) const BYTE_LOWER_L: u8 = b'l';

/// Path separator character `'/'`.
pub(crate) const CHAR_SLASH: char = '/';

/// Path separator byte `b'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Query delimiter byte `b'?'`.
pub(crate) const BYTE_QUERY: u8 = b'?';

/// Fragment delimiter byte `b'#'`.
pub(crate) const BYTE_HASH: u8 = b'#';

/// Media-type parameter separator byte `b';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII space delimiter byte `b' '`.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab delimiter byte `b'\t'`.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// Lowercase XHTML media type matched alongside `text/html` in `html_only` mode.
pub(crate) const MIME_APPLICATION_XHTML_XML: &[u8] = b"application/xhtml+xml";

/// Presence bitmask flag indicating `X-DNS-Prefetch-Control` is already present.
pub(crate) const PRESENT_DNS_PREFETCH: u8 = 1 << 0;

/// Presence bitmask flag indicating `X-Permitted-Cross-Domain-Policies` is already present.
pub(crate) const PRESENT_CROSS_DOMAIN: u8 = 1 << 1;

/// Presence bitmask flag indicating `X-Download-Options` is already present.
pub(crate) const PRESENT_DOWNLOAD_OPTIONS: u8 = 1 << 2;

/// Presence bitmask flag indicating `X-Content-Type-Options` is already present.
pub(crate) const PRESENT_NOSNIFF: u8 = 1 << 3;

/// Presence bitmask flag indicating `Origin-Agent-Cluster` is already present.
pub(crate) const PRESENT_ORIGIN_AGENT_CLUSTER: u8 = 1 << 4;

/// Presence bitmask flag indicating `X-Hardening-Profile` is already present.
pub(crate) const PRESENT_HARDENING_PROFILE: u8 = 1 << 5;

/// Error prefix for invalid path patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid dns-prefetch-control path rule: ";

/// Error prefix for invalid diagnostic profile header values.
pub(crate) const ERR_INVALID_PROFILE_LABEL: &str = "invalid dns-prefetch-control profile label: ";

/// Error message returned when [`DnsPrefetchControlPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-dns-prefetch-control is already initialized";

/// Debug struct label for [`DnsPrefetchControlEngine`].
pub(crate) const ENGINE_DEBUG_NAME: &str = "DnsPrefetchControlEngine";

/// Debug field label for the engine enabled flag.
pub(crate) const ENGINE_DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for the default policy profile name.
pub(crate) const ENGINE_DEBUG_FIELD_PROFILE: &str = "profile_name";

/// Debug field label for the configured path rule count.
pub(crate) const ENGINE_DEBUG_FIELD_RULES: &str = "path_rules";
