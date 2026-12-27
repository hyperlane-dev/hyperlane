/// Context attribute key under which [`LinkCanonicalSummary`] is stored for downstream handlers.
pub const LINK_CANONICAL_ATTR: &str = "hyperlane_link_canonical_summary";

/// Canonical `Link` response header name (RFC 6596 / RFC 8288).
pub const HEADER_LINK: &str = "link";

/// Optional diagnostic response header name reporting the canonical URL source.
pub const HEADER_X_CANONICAL_SOURCE: &str = "x-canonical-source";

/// Suffix completing an RFC 6596 canonical link value (`>; rel="canonical"`).
pub const LINK_REL_CANONICAL_SUFFIX: &str = ">; rel=\"canonical\"";

/// Diagnostic source label when resolved from the default policy.
pub const SOURCE_DEFAULT: &str = "default";

/// Diagnostic source label when resolved from a matched path rule.
pub const SOURCE_PATH_RULE: &str = "path-rule";

/// Diagnostic source label when pinned via an explicit canonical URL rule.
pub const SOURCE_EXPLICIT_URL: &str = "explicit-url";

/// Diagnostic source label when overridden dynamically via [`LinkCanonicalPlugin::override_url_for_request`].
pub const SOURCE_MANUAL_OVERRIDE: &str = "manual-override";

/// Diagnostic source label when evaluated in audit-only mode without stamping `Link`.
pub const SOURCE_AUDIT_ONLY: &str = "audit-only";

/// Diagnostic source label when canonical stamping was bypassed.
pub const SOURCE_BYPASSED: &str = "bypassed";

/// Default tracking and campaign query parameters stripped by [`LinkCanonicalPreset::StripTrackingParams`].
pub const DEFAULT_TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "utm_id",
    "fbclid",
    "gclid",
    "msclkid",
    "dclid",
    "mc_cid",
    "mc_eid",
];

/// Default minimum HTTP status code eligible for canonical `Link` stamping (`200`).
pub const DEFAULT_MIN_STATUS: u16 = 200;

/// Default maximum HTTP status code eligible for canonical `Link` stamping (`299`).
pub const DEFAULT_MAX_STATUS: u16 = 299;

/// Number of cache-line-aligned atomic telemetry stripes (`32` x `128B`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping monotonic thread IDs into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Maximum response header map length eligible for single-pass linear small-map inspection.
pub(crate) const SMALL_HEADER_MAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation canonical `Link` header assembly and keep-alive response stamping.
pub(crate) const STACK_CANONICAL_BUF_CAP: usize = 512;

/// Maximum query pairs sorted on the stack without heap allocation.
pub(crate) const STACK_QUERY_PAIRS_CAP: usize = 16;

/// Stack buffer capacity for zero-allocation query parameter ASCII lowercasing.
pub(crate) const STACK_PARAM_LOWER_CAP: usize = 128;

/// Maximum canonical URL length accepted during construction (`4096` bytes).
pub(crate) const MAX_CANONICAL_URL_LEN: usize = 4096;

/// Canonical `Content-Type` header name inspected for content-type gating.
pub(crate) const HEADER_CONTENT_TYPE: &str = "content-type";

/// Canonical `X-Forwarded-Proto` request header name inspected when deriving origin scheme.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Formatted `Context` external attribute key matching `Context::set_attribute(LINK_CANONICAL_ATTR, ...)`.
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane_link_canonical_summary\")";

/// Root path literal used during path normalization.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase HTTP scheme token.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Lowercase HTTPS scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Scheme/authority delimiter.
pub(crate) const SCHEME_SEPARATOR: &str = "://";

/// Separator joining merged RFC 8288 `Link` header entries.
pub(crate) const LINK_MERGE_SEPARATOR: &str = ", ";

/// Lowercase `rel` parameter name scanned inside existing `Link` headers.
pub(crate) const LINK_PARAM_REL: &str = "rel";

/// Lowercase `canonical` relation token matched inside existing `Link` headers.
pub(crate) const LINK_REL_CANONICAL: &str = "canonical";

/// Lowercase packed little-endian `u64` constant for the 8-byte prefix `"text/htm"`.
pub(crate) const PACKED_TEXT_HTM_LOWER: u64 = u64::from_le_bytes(*b"text/htm");

/// Bitmask toggling bit 5 on each ASCII letter inside `"text/htm"` while preserving `'/'` (`0x2F`).
pub(crate) const PACKED_TEXT_HTM_CASE_MASK: u64 =
    u64::from_le_bytes([0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20]);

/// Trailing ASCII lowercase byte `'l'` completing `"text/html"`.
pub(crate) const BYTE_LOWER_L: u8 = b'l';

/// Lowercase XHTML media type matched as HTML.
pub(crate) const MIME_APPLICATION_XHTML_XML: &[u8] = b"application/xhtml+xml";

/// Lowercase PDF document media type matched in `HtmlAndDocs` mode.
pub(crate) const MIME_APPLICATION_PDF: &[u8] = b"application/pdf";

/// Lowercase legacy Word document media type matched in `HtmlAndDocs` mode.
pub(crate) const MIME_APPLICATION_MSWORD: &[u8] = b"application/msword";

/// Lowercase Office Open XML media-type prefix matched in `HtmlAndDocs` mode.
pub(crate) const MIME_PREFIX_OPENXML: &[u8] = b"application/vnd.openxmlformats-officedocument.";

/// Uppercase hexadecimal digits used for percent-encoding unsafe URL bytes.
pub(crate) const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

/// Path separator character `'/'`.
pub(crate) const CHAR_SLASH: char = '/';

/// Query delimiter character `'?'`.
pub(crate) const CHAR_QUERY: char = '?';

/// Query pair separator character `'&'`.
pub(crate) const CHAR_AMP: char = '&';

/// Query key/value separator character `'='`.
pub(crate) const CHAR_EQ: char = '=';

/// Path separator byte `b'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Query delimiter byte `b'?'`.
pub(crate) const BYTE_QUERY: u8 = b'?';

/// Fragment delimiter byte `b'#'`.
pub(crate) const BYTE_HASH: u8 = b'#';

/// Media-type or Link parameter separator byte `b';'`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII space delimiter byte `b' '`.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab delimiter byte `b'\t'`.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// Opening angle bracket byte `b'<'`.
pub(crate) const BYTE_LT: u8 = b'<';

/// Closing angle bracket byte `b'>'`.
pub(crate) const BYTE_GT: u8 = b'>';

/// Double-quote byte `b'"'`.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// Backslash byte `b'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// Comma separator byte `b','`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// Percent escape prefix byte `b'%'`.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// Carriage return byte `b'\r'`.
pub(crate) const BYTE_CR: u8 = b'\r';

/// Line feed byte `b'\n'`.
pub(crate) const BYTE_LF: u8 = b'\n';

/// NUL byte `0x00`.
pub(crate) const BYTE_NUL: u8 = 0x00;

/// DEL byte `0x7F`.
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Wildcard suffix character `'*'` supported in tracking-parameter prefix entries like `"utm_*"`.
pub(crate) const CHAR_WILDCARD: char = '*';

/// Error prefix for invalid `base_origin` values.
pub(crate) const ERR_INVALID_BASE_ORIGIN: &str = "invalid link-canonical base origin: ";

/// Error prefix for invalid `canonical_host` values.
pub(crate) const ERR_INVALID_CANONICAL_HOST: &str = "invalid link-canonical host: ";

/// Error prefix for invalid path exclusion or rule patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid link-canonical path rule: ";

/// Error prefix for invalid explicit canonical URLs.
pub(crate) const ERR_INVALID_EXPLICIT_URL: &str = "invalid link-canonical explicit url: ";

/// Error prefix for invalid query parameter names or wildcard prefixes.
pub(crate) const ERR_INVALID_QUERY_PARAM: &str = "invalid link-canonical query parameter: ";

/// Error prefix for invalid status-code ranges.
pub(crate) const ERR_INVALID_STATUS_RANGE: &str = "invalid link-canonical status range: ";

/// Error message returned when [`LinkCanonicalPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-link-canonical is already initialized";

/// Debug struct label for [`LinkCanonicalEngine`].
pub(crate) const ENGINE_DEBUG_NAME: &str = "LinkCanonicalEngine";

/// Debug field label for the engine enabled flag.
pub(crate) const ENGINE_DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for the configured path rule count.
pub(crate) const ENGINE_DEBUG_FIELD_RULES: &str = "path_rules";

/// Debug field label for the diagnostic source header toggle.
pub(crate) const ENGINE_DEBUG_FIELD_SOURCE_HEADER: &str = "emit_source_header";
