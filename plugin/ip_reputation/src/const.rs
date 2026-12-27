/// [`Context`](hyperlane::Context) attribute key storing [`IpReputationSummary`](crate::IpReputationSummary).
pub const ATTR_IP_REPUTATION_SUMMARY: &str = "hyperlane.ip_reputation.summary";

/// Request header carrying the numeric IP threat score (`0..=100`) on tagged requests.
pub const HEADER_X_IP_REPUTATION_SCORE: &str = "x-ip-reputation-score";

/// Request header carrying comma-separated threat category names on tagged requests.
pub const HEADER_X_IP_REPUTATION_CATEGORIES: &str = "x-ip-reputation-categories";

/// Optional response diagnostic header echoing the evaluated IP reputation action.
pub const HEADER_X_IP_REPUTATION_ACTION: &str = "x-ip-reputation-action";

/// Threat category flag indicating a Tor exit node.
pub const CATEGORY_TOR: u8 = 1 << 0;

/// Threat category flag indicating an anonymous or open proxy.
pub const CATEGORY_PROXY: u8 = 1 << 1;

/// Threat category flag indicating a commercial or anonymizing VPN.
pub const CATEGORY_VPN: u8 = 1 << 2;

/// Threat category flag indicating a cloud hosting or datacenter ASN.
pub const CATEGORY_DATACENTER: u8 = 1 << 3;

/// Threat category flag indicating a known botnet or C2 participant.
pub const CATEGORY_BOTNET: u8 = 1 << 4;

/// Threat category flag indicating an automated vulnerability scanner or scraper.
pub const CATEGORY_SCANNER: u8 = 1 << 5;

/// Threat category flag indicating historical credential-stuffing or abuse traffic.
pub const CATEGORY_ABUSE: u8 = 1 << 6;

/// Category flag marking an explicitly trusted allowlisted IP address.
pub const CATEGORY_TRUSTED_ALLOW: u8 = 1 << 7;

/// Maximum permitted threat reputation score (`100`).
pub const MAX_THREAT_SCORE: u8 = 100;

/// Default minimum score triggering `TagOnly` request header tagging.
pub const DEFAULT_TAG_SCORE_THRESHOLD: u8 = 25;

/// Default minimum score triggering `Challenge` enforcement.
pub const DEFAULT_CHALLENGE_SCORE_THRESHOLD: u8 = 60;

/// Default minimum score triggering `Block` enforcement.
pub const DEFAULT_BLOCK_SCORE_THRESHOLD: u8 = 85;

/// Default `Retry-After` delay in seconds emitted on `Challenge` responses.
pub const DEFAULT_CHALLENGE_RETRY_AFTER_SECS: u64 = 60;

/// Default maximum trusted reverse-proxy hops peeled right-to-left.
pub const DEFAULT_MAX_TRUSTED_HOPS: usize = 8;

/// Default `Content-Type` header emitted on `Challenge` and `Block` rejections.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Default JSON response body emitted on `Block` (`403 Forbidden`) rejections.
pub const DEFAULT_BLOCK_BODY: &str =
    r#"{"error":"ip_reputation_blocked","message":"Request blocked due to IP reputation policy"}"#;

/// Default JSON response body emitted on `Challenge` (`429`/`403`) rejections.
pub const DEFAULT_CHALLENGE_BODY: &str = r#"{"error":"ip_reputation_challenge","message":"Additional verification required due to IP reputation policy"}"#;

/// Preformatted `Context` attribute map key for [`ATTR_IP_REPUTATION_SUMMARY`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.ip_reputation.summary\")";

/// Preformatted `Context` attribute map key for pending async wire handoff.
pub(crate) const ATTR_PENDING_WIRE_MAP_KEY: &str =
    "External(\"hyperlane.ip_reputation.pending_wire\")";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const STATS_STRIPES: usize = 32;

/// Bitmask indexing [`STATS_STRIPES`].
pub(crate) const STATS_STRIPE_MASK: usize = STATS_STRIPES - 1;

/// Number of entries in the O(1) DIR-16 IPv4 `/16` direct lookup table (`2^16`).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// High bit marking a DIR-16 table entry as an indirect long-prefix sub-bucket index.
pub(crate) const DIR16_INDIRECT_BIT: u32 = 1u32 << 31;

/// Bit indicating a direct DIR-16 leaf matched a configured rule.
pub(crate) const DIR16_MATCHED_BIT: u32 = 1u32 << 16;

/// Number of `/8` radix CSR offset slots (`256 + 1`).
pub(crate) const CIDR_OFFSET_LEN: usize = 257;

/// Maximum inline IPv6 interval count before promoting to `/8` radix CSR indexing.
pub(crate) const V6_INLINE_THRESHOLD: usize = 8;

/// Maximum exact excluded path count stored linearly before switching to `HashSetXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Stack buffer capacity in bytes for decimal integer formatting (`u64::MAX` = 20 digits).
pub(crate) const U64_STACK_CAP: usize = 20;

/// Stack buffer capacity in bytes for comma-separated category label assembly.
pub(crate) const CATEGORY_STACK_CAP: usize = 96;

/// Canonical root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase `x-forwarded-for` request header name.
pub(crate) const HEADER_X_FORWARDED_FOR: &str = "x-forwarded-for";

/// Lowercase `forwarded` RFC 7239 request header name.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `x-real-ip` request header name.
pub(crate) const HEADER_X_REAL_IP: &str = "x-real-ip";

/// Lowercase `retry-after` response header name.
pub(crate) const HEADER_RETRY_AFTER: &str = "retry-after";

/// RFC 7239 `for=` directive prefix.
pub(crate) const FORWARDED_FOR_PREFIX: &str = "for=";

/// Category label for [`CATEGORY_TOR`].
pub(crate) const LABEL_TOR: &str = "tor";

/// Category label for [`CATEGORY_PROXY`].
pub(crate) const LABEL_PROXY: &str = "proxy";

/// Category label for [`CATEGORY_VPN`].
pub(crate) const LABEL_VPN: &str = "vpn";

/// Category label for [`CATEGORY_DATACENTER`].
pub(crate) const LABEL_DATACENTER: &str = "datacenter";

/// Category label for [`CATEGORY_BOTNET`].
pub(crate) const LABEL_BOTNET: &str = "botnet";

/// Category label for [`CATEGORY_SCANNER`].
pub(crate) const LABEL_SCANNER: &str = "scanner";

/// Category label for [`CATEGORY_ABUSE`].
pub(crate) const LABEL_ABUSE: &str = "abuse";

/// Category label for [`CATEGORY_TRUSTED_ALLOW`].
pub(crate) const LABEL_TRUSTED: &str = "trusted";

/// Category label emitted when no category bits are set.
pub(crate) const LABEL_NONE: &str = "none";

/// Diagnostic action label for allowed traffic.
pub(crate) const ACTION_LABEL_ALLOW: &str = "allow";

/// Diagnostic action label for tagged traffic.
pub(crate) const ACTION_LABEL_TAG: &str = "tag";

/// Diagnostic action label for challenged traffic.
pub(crate) const ACTION_LABEL_CHALLENGE: &str = "challenge";

/// Diagnostic action label for blocked traffic.
pub(crate) const ACTION_LABEL_BLOCK: &str = "block";

/// Diagnostic action label for bypassed traffic.
pub(crate) const ACTION_LABEL_BYPASS: &str = "bypass";

/// Diagnostic action label for monitor-only traffic.
pub(crate) const ACTION_LABEL_MONITOR: &str = "monitor";

/// Frozen HTTP/1.1 `403 Forbidden` status line.
pub(crate) const WIRE_403_STATUS_LINE: &str = "HTTP/1.1 403 Forbidden\r\n";

/// Frozen HTTP/1.1 `429 Too Many Requests` status line.
pub(crate) const WIRE_429_STATUS_LINE: &str = "HTTP/1.1 429 Too Many Requests\r\n";

/// HTTP/1.1 `content-type: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// HTTP/1.1 `content-length: ` wire header prefix.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// HTTP/1.1 `retry-after: ` wire header prefix.
pub(crate) const WIRE_HDR_RETRY_AFTER: &str = "retry-after: ";

/// HTTP/1.1 `x-ip-reputation-action: ` wire header prefix.
pub(crate) const WIRE_HDR_ACTION: &str = "x-ip-reputation-action: ";

/// HTTP/1.1 `connection: keep-alive\r\n` wire header line.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF line terminator.
pub(crate) const CRLF: &str = "\r\n";

/// Ordered bit-to-label table for zero-allocation category formatting.
pub(crate) const CATEGORY_LABELS: [(u8, &str); 8] = [
    (CATEGORY_TOR, LABEL_TOR),
    (CATEGORY_PROXY, LABEL_PROXY),
    (CATEGORY_VPN, LABEL_VPN),
    (CATEGORY_DATACENTER, LABEL_DATACENTER),
    (CATEGORY_BOTNET, LABEL_BOTNET),
    (CATEGORY_SCANNER, LABEL_SCANNER),
    (CATEGORY_ABUSE, LABEL_ABUSE),
    (CATEGORY_TRUSTED_ALLOW, LABEL_TRUSTED),
];

/// Two-digit ASCII decimal lookup table for zero-allocation integer formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte (`';'`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII colon byte (`':'`).
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII double quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII left bracket byte (`'['`).
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket byte (`']'`).
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// SWAR broadcast constant of `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for invalid CIDR or IP syntax.
pub(crate) const ERR_INVALID_CIDR_PREFIX: &str = "invalid ip-reputation CIDR or IP address: ";

/// Error display prefix for out-of-range threat score (`> 100`).
pub(crate) const ERR_INVALID_SCORE_PREFIX: &str =
    "invalid ip-reputation threat score (expected 0..=100): ";

/// Error display message for invalid threshold ordering (`tag > challenge > block` or `> 100`).
pub(crate) const ERR_INVALID_THRESHOLDS: &str =
    "invalid ip-reputation thresholds: require tag <= challenge <= block <= 100";

/// Error display prefix for invalid excluded path pattern.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid ip-reputation excluded path: ";

/// Error display prefix for unsafe response header value.
pub(crate) const ERR_INVALID_HEADER_PREFIX: &str = "invalid ip-reputation header value: ";

/// Error display message when [`IpReputationPlugin::init`](crate::IpReputationPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-ip-reputation is already initialized";

/// Preset category bitmask blocking Tor, botnet, scanner, and abuse traffic.
pub(crate) const PRESET_STRICT_BLOCK_CATEGORIES: u8 =
    CATEGORY_TOR + CATEGORY_BOTNET + CATEGORY_SCANNER + CATEGORY_ABUSE;

/// Preset category bitmask tagging proxy, VPN, and datacenter traffic.
pub(crate) const PRESET_PROXY_VPN_DC_CATEGORIES: u8 =
    CATEGORY_PROXY + CATEGORY_VPN + CATEGORY_DATACENTER;

/// Preset category bitmask tagging Tor, proxy, VPN, and datacenter traffic.
pub(crate) const PRESET_ANON_TAG_CATEGORIES: u8 =
    CATEGORY_TOR + CATEGORY_PROXY + CATEGORY_VPN + CATEGORY_DATACENTER;

/// Preset category bitmask challenging proxy, VPN, datacenter, and scanner traffic.
pub(crate) const PRESET_CHECKOUT_CHALLENGE_CATEGORIES: u8 =
    CATEGORY_PROXY + CATEGORY_VPN + CATEGORY_DATACENTER + CATEGORY_SCANNER;

/// Preset category bitmask blocking Tor, botnet, and abuse traffic.
pub(crate) const PRESET_CHECKOUT_BLOCK_CATEGORIES: u8 =
    CATEGORY_TOR + CATEGORY_BOTNET + CATEGORY_ABUSE;
