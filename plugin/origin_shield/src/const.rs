/// Context attribute key storing the per-request [`OriginShieldSummary`](crate::OriginShieldSummary).
pub const ORIGIN_SHIELD_ATTR: &str = "hyperlane.origin_shield.summary";

/// Default request header carrying the shared CDN origin-shield secret token.
pub const DEFAULT_SECRET_HEADER: &str = "x-origin-shield-secret";

/// Alternative AWS CloudFront origin-verify secret header name.
pub const HEADER_CLOUDFRONT_VERIFY: &str = "x-origin-verify";

/// Default request header carrying an HMAC-SHA256 timestamped origin-shield signature.
pub const DEFAULT_SIGNATURE_HEADER: &str = "x-origin-shield-sig";

/// Response diagnostic header reporting the origin-shield verification outcome.
pub const HEADER_ORIGIN_SHIELD: &str = "X-Origin-Shield";

/// `X-Origin-Shield` token emitted when a request passed origin-shield verification.
pub const SHIELD_STATUS_VERIFIED: &str = "verified";

/// `X-Origin-Shield` token emitted when origin shielding was bypassed or disabled.
pub const SHIELD_STATUS_BYPASS: &str = "bypass";

/// `X-Origin-Shield` token emitted when a request failed origin-shield verification.
pub const SHIELD_STATUS_REJECTED: &str = "rejected";

/// Default HTTP status code emitted on rejected direct-to-origin requests (`403 Forbidden`).
pub const STATUS_FORBIDDEN: usize = 403;

/// Stealth HTTP status code masking origin presence (`404 Not Found`).
pub const STATUS_NOT_FOUND: usize = 404;

/// Nginx-style stealth status code for non-standard origin drop responses (`444`).
pub const STATUS_NO_RESPONSE: usize = 444;

/// Default anti-replay clock skew window in seconds for HMAC-SHA256 timestamped signatures (`300` s).
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 300;

/// Default `Content-Type` emitted on frozen rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body payload emitted on frozen `403` rejection responses.
pub const DEFAULT_REJECT_BODY: &str = "Direct Origin Access Forbidden";

/// Stealth response body payload emitted by the `stealth_404_origin_lock` preset.
pub const STEALTH_REJECT_BODY: &str = "Not Found";

/// Default Cloudflare IPv4 edge PoP CIDR blocks bundled for [`OriginShieldPreset::CloudflareStrictDualGate`](crate::OriginShieldPreset::CloudflareStrictDualGate).
pub const CLOUDFLARE_IPV4_CIDRS: [&str; 14] = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
];

/// Default Cloudflare IPv6 edge PoP CIDR blocks bundled for [`OriginShieldPreset::CloudflareStrictDualGate`](crate::OriginShieldPreset::CloudflareStrictDualGate).
pub const CLOUDFLARE_IPV6_CIDRS: [&str; 7] = [
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Representative Fastly IPv4 edge PoP CIDR blocks bundled for [`OriginShieldPreset::FastlyEdgeCidrAndHmac`](crate::OriginShieldPreset::FastlyEdgeCidrAndHmac).
pub const FASTLY_IPV4_CIDRS: [&str; 6] = [
    "23.235.32.0/20",
    "43.249.72.0/22",
    "103.244.50.0/24",
    "151.101.0.0/16",
    "157.52.64.0/18",
    "199.232.0.0/16",
];

/// Representative Fastly IPv6 edge PoP CIDR blocks bundled for [`OriginShieldPreset::FastlyEdgeCidrAndHmac`](crate::OriginShieldPreset::FastlyEdgeCidrAndHmac).
pub const FASTLY_IPV6_CIDRS: [&str; 2] = ["2a04:4e40::/32", "2a04:4e42::/32"];

/// Internal context attribute key storing an optional peer IP override for testing or proxy adapters.
pub(crate) const PEER_IP_OVERRIDE_ATTR: &str = "hyperlane.origin_shield.peer_ip";

/// Internal context attribute key storing a precomputed block decision for async wire emission.
pub(crate) const PENDING_BLOCK_ATTR: &str = "hyperlane.origin_shield.pending_block";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Number of `/16` direct lookup entries in the IPv4 DIR-16 table (`65536`).
pub(crate) const DIR16_TABLE_LEN: usize = 65_536;

/// Direct hit marker stored in a DIR-16 IPv4 table entry.
pub(crate) const DIR16_DIRECT_HIT: u32 = 1;

/// Bit flag indicating a DIR-16 IPv4 entry points to a `/17`–`/32` sorted interval bucket.
pub(crate) const DIR16_INDIRECT_BIT: u32 = 0x8000_0000;

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Default internal server header stripped by hardening presets (`server`).
pub(crate) const HEADER_SERVER_LOWER: &str = "server";

/// Default internal powered-by header stripped by hardening presets (`x-powered-by`).
pub(crate) const HEADER_X_POWERED_BY_LOWER: &str = "x-powered-by";

/// Health-check route path exempted in presets.
pub(crate) const PRESET_HEALTHZ_PATH: &str = "/healthz";

/// Placeholder primary secret used by enterprise presets before operator replacement.
pub(crate) const PRESET_PLACEHOLDER_SECRET: &str = "replace-with-origin-shield-secret";

/// Prefix for timestamp component in HMAC signature header (`t=`).
pub(crate) const SIG_TIMESTAMP_PREFIX: &str = "t=";

/// Prefix for HMAC-SHA256 hex digest component in signature header (`v1=`).
pub(crate) const SIG_V1_PREFIX: &str = "v1=";

/// Exact hex length of a 32-byte HMAC-SHA256 digest (`64`).
pub(crate) const HMAC_SHA256_HEX_LEN: usize = 64;

/// Minimum supported HTTP rejection status code (`400`).
pub(crate) const MIN_REJECT_STATUS: usize = 400;

/// Maximum supported HTTP rejection status code (`599`).
pub(crate) const MAX_REJECT_STATUS: usize = 599;

/// HTTP/1.1 status line prefix for frozen wire responses.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Reason phrase for `403 Forbidden`.
pub(crate) const REASON_FORBIDDEN: &str = "Forbidden";

/// Reason phrase for `404 Not Found`.
pub(crate) const REASON_NOT_FOUND: &str = "Not Found";

/// Reason phrase for `444 No Response`.
pub(crate) const REASON_NO_RESPONSE: &str = "No Response";

/// Fallback reason phrase for other `4xx`/`5xx` rejection codes.
pub(crate) const REASON_ORIGIN_BLOCKED: &str = "Origin Shield Blocked";

/// Wire header prefix for `content-type: `.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "\r\ncontent-type: ";

/// Wire header prefix for `content-length: `.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "\r\ncontent-length: ";

/// Wire header fragment for `x-origin-shield: rejected`.
pub(crate) const WIRE_SHIELD_REJECTED_HEADER: &str = "\r\nx-origin-shield: rejected";

/// Wire header terminator `\r\n\r\n`.
pub(crate) const WIRE_CRLF_END: &str = "\r\n\r\n";

/// Error diagnostic prefix for invalid CIDR entries.
pub(crate) const ERR_MSG_INVALID_CIDR: &str = "invalid CIDR specification: ";

/// Error diagnostic prefix for invalid header names.
pub(crate) const ERR_MSG_INVALID_HEADER_NAME: &str = "invalid header name: ";

/// Error diagnostic prefix for invalid header values.
pub(crate) const ERR_MSG_INVALID_HEADER_VALUE: &str = "invalid header value: ";

/// Error diagnostic prefix for invalid route path rules.
pub(crate) const ERR_MSG_INVALID_PATH_RULE: &str = "invalid route path rule: ";

/// Error diagnostic prefix for invalid rejection status codes.
pub(crate) const ERR_MSG_INVALID_REJECT_STATUS: &str = "invalid rejection HTTP status code: ";

/// Error diagnostic for missing secrets when a secret-requiring mode is active.
pub(crate) const ERR_MSG_MISSING_SECRET: &str =
    "primary or secondary secret must be configured for secret verification";

/// Error diagnostic for missing trusted CIDRs when a CIDR-requiring mode is active.
pub(crate) const ERR_MSG_MISSING_CIDR: &str =
    "at least one trusted CIDR (or allow_loopback) must be configured for CIDR verification";

/// Error diagnostic for empty secret strings.
pub(crate) const ERR_MSG_EMPTY_SECRET: &str = "origin shield secret must not be empty";

/// Error diagnostic when global initialization is attempted more than once.
pub(crate) const ERR_MSG_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-origin-shield engine is already initialized";
