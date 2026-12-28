/// Context attribute key storing the per-request [`GeoFenceSummary`](crate::GeoFenceSummary).
pub const ATTR_GEO_FENCE_SUMMARY: &str = "hyperlane_plugin_geo_fence_summary";

/// Default Cloudflare country header name (`cf-ipcountry`).
pub const HEADER_CF_IPCOUNTRY: &str = "cf-ipcountry";

/// Default CloudFront country header name (`cloudfront-viewer-country`).
pub const HEADER_CLOUDFRONT_COUNTRY: &str = "cloudfront-viewer-country";

/// Default generic country header name (`x-country-code`).
pub const HEADER_X_COUNTRY_CODE: &str = "x-country-code";

/// Default geographic region header name (`x-geo-region`).
pub const HEADER_X_GEO_REGION: &str = "x-geo-region";

/// Default geographic continent header name (`x-geo-continent`).
pub const HEADER_X_GEO_CONTINENT: &str = "x-geo-continent";

/// Default geographic ASN header name (`x-geo-asn`).
pub const HEADER_X_GEO_ASN: &str = "x-geo-asn";

/// Emitted header reporting the geo-fence decision status (`x-geo-fence-status`).
pub const HEADER_X_GEO_FENCE_STATUS: &str = "x-geo-fence-status";

/// Emitted header reporting the resolved ISO-3166-1 alpha-2 country (`x-geo-country`).
pub const HEADER_X_GEO_COUNTRY: &str = "x-geo-country";

/// Emitted header reporting the matched policy name (`x-geo-policy`).
pub const HEADER_X_GEO_POLICY: &str = "x-geo-policy";

/// Default challenge header name (`x-geo-challenge`).
pub const DEFAULT_CHALLENGE_HEADER_NAME: &str = "x-geo-challenge";

/// Default challenge header value (`verify-region`).
pub const DEFAULT_CHALLENGE_HEADER_VALUE: &str = "verify-region";

/// Default policy name applied when none is specified (`default`).
pub const DEFAULT_POLICY_NAME: &str = "default";

/// HTTP `302 Found` redirect status code.
pub const STATUS_FOUND: u16 = 302;

/// HTTP `307 Temporary Redirect` status code.
pub const STATUS_TEMPORARY_REDIRECT: u16 = 307;

/// HTTP `403 Forbidden` status code.
pub const STATUS_FORBIDDEN: u16 = 403;

/// HTTP `451 Unavailable For Legal Reasons` status code.
pub const STATUS_UNAVAILABLE_FOR_LEGAL_REASONS: u16 = 451;

/// Empty continent bitmask (`0`).
pub const CONTINENT_NONE: u8 = 0;

/// Continent bitmask flag for Africa (`AF`).
pub const CONTINENT_AF: u8 = 1 << 0;

/// Continent bitmask flag for Antarctica (`AN`).
pub const CONTINENT_AN: u8 = 1 << 1;

/// Continent bitmask flag for Asia (`AS`).
pub const CONTINENT_AS: u8 = 1 << 2;

/// Continent bitmask flag for Europe (`EU`).
pub const CONTINENT_EU: u8 = 1 << 3;

/// Continent bitmask flag for North America (`NA`).
pub const CONTINENT_NA: u8 = 1 << 4;

/// Continent bitmask flag for Oceania (`OC`).
pub const CONTINENT_OC: u8 = 1 << 5;

/// Continent bitmask flag for South America (`SA`).
pub const CONTINENT_SA: u8 = 1 << 6;

/// Continent bitmask matching all 7 standard continents.
pub const CONTINENT_ALL: u8 = 0x7F;

/// Number of 64-bit words in the 676-bit ISO-3166-1 alpha-2 country bitmap (`11`).
pub const COUNTRY_BITMAP_WORDS: usize = 11;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const GEO_FENCE_STATS_STRIPES: usize = 32;

/// Power-of-two bitmask for selecting a telemetry stripe (`31`).
pub(crate) const GEO_FENCE_STATS_STRIPE_MASK: usize = GEO_FENCE_STATS_STRIPES - 1;

/// Maximum bucket capacity for linear scan on `Context` attributes and header maps avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum linear exact-path list size before switching to `HashSetXxHash3_64`.
pub(crate) const EXACT_SMALL_LIMIT: usize = 8;

/// Maximum sorted ASN slice length scanned linearly with 4-wide SIMD before switching to binary search.
pub(crate) const ASN_SIMD_LINEAR_LIMIT: usize = 16;

/// Maximum accepted byte length for `X-Geo-Region` header values.
pub(crate) const MAX_REGION_LEN: usize = 64;

/// Maximum accepted byte length for policy names, header names, and redirect URLs.
pub(crate) const MAX_CONFIG_STR_LEN: usize = 512;

/// Number of `/16` buckets in the DIR-16 IPv4 trusted-proxy root table (`65536`).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// DIR-16 marker indicating no trusted proxy matches this `/16` prefix.
pub(crate) const DIR16_MISS: u8 = 0;

/// DIR-16 marker indicating the entire `/16` prefix is trusted.
pub(crate) const DIR16_FULL_HIT: u8 = 1;

/// DIR-16 marker indicating sub-`/16` intervals must be checked.
pub(crate) const DIR16_SUB_CHECK: u8 = 2;

/// Maximum IPv4 CIDR prefix length (`32`).
pub(crate) const IPV4_MAX_PREFIX: u8 = 32;

/// Maximum IPv6 CIDR prefix length (`128`).
pub(crate) const IPV6_MAX_PREFIX: u8 = 128;

/// Preformatted `Context` attributes map key for [`ATTR_GEO_FENCE_SUMMARY`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_plugin_geo_fence_summary\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.x wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane_plugin_geo_fence_pending_wire\")";

/// Root path constant `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Unknown continent sentinel token emitted in tagging headers (`"XX"`).
pub(crate) const CONTINENT_UNKNOWN_STR: &str = "XX";

/// Status label for allowed requests.
pub(crate) const STATUS_LABEL_ALLOWED: &str = "allowed";

/// Status label for tagged requests.
pub(crate) const STATUS_LABEL_TAGGED: &str = "tagged";

/// Status label for redirected requests.
pub(crate) const STATUS_LABEL_REDIRECTED: &str = "redirected";

/// Status label for challenged requests.
pub(crate) const STATUS_LABEL_CHALLENGED: &str = "challenged";

/// Status label for blocked requests.
pub(crate) const STATUS_LABEL_BLOCKED: &str = "blocked";

/// Status label for monitor-only dry-run violations.
pub(crate) const STATUS_LABEL_MONITORED: &str = "monitored";

/// Status label for path-excluded requests.
pub(crate) const STATUS_LABEL_EXCLUDED: &str = "excluded";

/// Canonical 2-letter code for Africa.
pub(crate) const CONT_CODE_AF: &str = "AF";

/// Canonical 2-letter code for Antarctica.
pub(crate) const CONT_CODE_AN: &str = "AN";

/// Canonical 2-letter code for Asia.
pub(crate) const CONT_CODE_AS: &str = "AS";

/// Canonical 2-letter code for Europe.
pub(crate) const CONT_CODE_EU: &str = "EU";

/// Canonical 2-letter code for North America.
pub(crate) const CONT_CODE_NA: &str = "NA";

/// Canonical 2-letter code for Oceania.
pub(crate) const CONT_CODE_OC: &str = "OC";

/// Canonical 2-letter code for South America.
pub(crate) const CONT_CODE_SA: &str = "SA";

/// JSON `Content-Type` header value emitted on block and challenge responses.
pub(crate) const JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Frozen JSON body emitted for `451 Unavailable For Legal Reasons` blocks.
pub(crate) const BODY_BLOCK_451: &[u8] =
    br#"{"error":"geo_fenced","status":451,"message":"Unavailable For Legal Reasons"}"#;

/// Frozen JSON body emitted for `403 Forbidden` blocks.
pub(crate) const BODY_BLOCK_403: &[u8] =
    br#"{"error":"geo_fenced","status":403,"message":"Access Denied by Geo-Fence Policy"}"#;

/// Frozen JSON body emitted for `403` challenges.
pub(crate) const BODY_CHALLENGE_403: &[u8] =
    br#"{"error":"geo_challenge","status":403,"message":"Geographic Verification Required"}"#;

/// Frozen JSON body emitted for `451` challenges.
pub(crate) const BODY_CHALLENGE_451: &[u8] =
    br#"{"error":"geo_challenge","status":451,"message":"Geographic Verification Required"}"#;

/// Frozen HTTP/1.1 `302 Found` status line.
pub(crate) const WIRE_STATUS_302: &str = "HTTP/1.1 302 Found\r\n";

/// Frozen HTTP/1.1 `307 Temporary Redirect` status line.
pub(crate) const WIRE_STATUS_307: &str = "HTTP/1.1 307 Temporary Redirect\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` status line.
pub(crate) const WIRE_STATUS_403: &str = "HTTP/1.1 403 Forbidden\r\n";

/// Frozen HTTP/1.1 `451 Unavailable For Legal Reasons` status line.
pub(crate) const WIRE_STATUS_451: &str = "HTTP/1.1 451 Unavailable For Legal Reasons\r\n";

/// HTTP/1.1 wire prefix for `content-type`.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &str = "content-type: ";

/// HTTP/1.1 wire prefix for `content-length`.
pub(crate) const WIRE_HDR_CONTENT_LENGTH: &str = "content-length: ";

/// HTTP/1.1 wire prefix for `x-geo-fence-status`.
pub(crate) const WIRE_HDR_GEO_STATUS: &str = "x-geo-fence-status: ";

/// HTTP/1.1 wire prefix for `x-geo-policy`.
pub(crate) const WIRE_HDR_GEO_POLICY: &str = "x-geo-policy: ";

/// HTTP/1.1 keep-alive connection header line.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 header name/value separator.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// HTTP/1.1 CRLF line ending.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Stack capacity for formatting `usize` lengths into decimal ASCII.
pub(crate) const USIZE_STACK_CAP: usize = 20;

/// Two-digit ASCII decimal lookup table for branch-light stack formatting.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = 0x09;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII digit zero byte `'0'`.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Preset policy name for GDPR EU data residency.
pub(crate) const PRESET_NAME_GDPR_EU: &str = "gdpr-eu-residency";

/// Preset policy name for US sanctions embargo.
pub(crate) const PRESET_NAME_US_SANCTIONS: &str = "us-sanctions-embargo";

/// Preset policy name for strict domestic API.
pub(crate) const PRESET_NAME_STRICT_DOMESTIC: &str = "strict-domestic-api";

/// Preset policy name for CDN edge tagging.
pub(crate) const PRESET_NAME_CDN_TAGGING: &str = "cdn-edge-tagging";

/// Preset policy name for monitor audit.
pub(crate) const PRESET_NAME_MONITOR_AUDIT: &str = "monitor-audit";

/// EU-27 ISO-3166-1 alpha-2 member state codes for [`crate::GeoFenceConfig::gdpr_eu_residency`].
pub(crate) const EU27_COUNTRY_CODES: [&str; 27] = [
    "AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
    "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
];

/// Embargoed territory codes for [`crate::GeoFenceConfig::us_sanctions_embargo`].
pub(crate) const EMBARGO_COUNTRY_CODES: [&str; 4] = ["CU", "IR", "KP", "SY"];

/// Error prefix for invalid ISO-3166-1 alpha-2 country codes.
pub(crate) const ERR_INVALID_COUNTRY: &str = "invalid ISO-3166-1 alpha-2 country code: ";

/// Error prefix for invalid trusted-proxy CIDR notation.
pub(crate) const ERR_INVALID_CIDR: &str = "invalid trusted-proxy CIDR: ";

/// Error prefix for invalid header names or values.
pub(crate) const ERR_INVALID_HEADER: &str = "invalid geo-fence header configuration: ";

/// Error prefix for invalid path or prefix rules.
pub(crate) const ERR_INVALID_PATH: &str = "invalid geo-fence path pattern: ";

/// Error prefix for invalid redirect configuration.
pub(crate) const ERR_INVALID_REDIRECT: &str = "invalid geo-fence redirect configuration: ";

/// Error prefix for invalid block or challenge HTTP status codes.
pub(crate) const ERR_INVALID_STATUS: &str = "invalid geo-fence HTTP status code: ";

/// Error prefix for invalid policy name.
pub(crate) const ERR_INVALID_POLICY_NAME: &str = "invalid geo-fence policy name: ";

/// Error message when `GeoFencePlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-geo-fence has already been initialized";

/// Stack buffer capacity for zero-allocation `policy_name` copy in response hook.
pub(crate) const POLICY_NAME_STACK_CAP: usize = 128;

/// SWAR low-bit lane constant for 8-byte ASCII range validation.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit lane constant for 8-byte ASCII range validation.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Debug struct label for [`crate::GeoFencePlugin`].
pub(crate) const DEBUG_PLUGIN_NAME: &str = "GeoFencePlugin";

/// Debug field name for `mode`.
pub(crate) const DEBUG_FIELD_MODE: &str = "mode";

/// Debug field name for `route_rules`.
pub(crate) const DEBUG_FIELD_ROUTE_RULES: &str = "route_rules";

/// Debug field name for `monitor_only`.
pub(crate) const DEBUG_FIELD_MONITOR_ONLY: &str = "monitor_only";

/// 256-entry RFC 9110 `tchar` lookup table validating HTTP header names (`1` = valid).
pub(crate) const HTTP_TOKEN_LUT: [u8; 256] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x00..0x0F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x10..0x1F
    0, 1, 0, 1, 1, 1, 1, 1, 0, 0, 1, 1, 0, 1, 1, 0, // 0x20..0x2F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, // 0x30..0x3F
    0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x40..0x4F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 1, 1, // 0x50..0x5F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, // 0x60..0x6F
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 1, 0, 1, 0, // 0x70..0x7F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x80..0x8F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0x90..0x9F
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xA0..0xAF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xB0..0xBF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xC0..0xCF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xD0..0xDF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xE0..0xEF
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // 0xF0..0xFF
];
