/// Canonical W3C `Clear-Site-Data` response header name.
pub const HEADER_CLEAR_SITE_DATA: &str = "Clear-Site-Data";

/// [`Context`] attribute key storing a matched path rule decision for the response hook.
pub const ATTR_MATCHED_CLEAR_SITE_DATA: &str = "clear_site_data_matched";

/// [`Context`] attribute key storing a dynamic per-request `Clear-Site-Data` header value.
pub const ATTR_DYNAMIC_CLEAR_SITE_DATA: &str = "clear_site_data_dynamic";

/// Bitflag for the W3C `"cache"` directive.
pub const DIRECTIVE_BIT_CACHE: u8 = 1 << 0;

/// Bitflag for the W3C `"cookies"` directive.
pub const DIRECTIVE_BIT_COOKIES: u8 = 1 << 1;

/// Bitflag for the W3C `"storage"` directive.
pub const DIRECTIVE_BIT_STORAGE: u8 = 1 << 2;

/// Bitflag for the W3C `"executionContexts"` directive.
pub const DIRECTIVE_BIT_EXECUTION_CONTEXTS: u8 = 1 << 3;

/// Bitflag for the W3C `"clientHints"` directive.
pub const DIRECTIVE_BIT_CLIENT_HINTS: u8 = 1 << 4;

/// Bitflag for the W3C `"*"` wildcard directive clearing all supported types.
pub const DIRECTIVE_BIT_WILDCARD: u8 = 1 << 5;

/// Bitmask covering all five standard individual W3C directives.
pub const DIRECTIVE_STANDARD_MASK: u8 = DIRECTIVE_BIT_CACHE
    | DIRECTIVE_BIT_COOKIES
    | DIRECTIVE_BIT_STORAGE
    | DIRECTIVE_BIT_EXECUTION_CONTEXTS
    | DIRECTIVE_BIT_CLIENT_HINTS;

/// HTTP method bitflag matching `GET` requests.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitflag matching `POST` requests.
pub const METHOD_BIT_POST: u16 = 1 << 1;

/// HTTP method bitflag matching `PUT` requests.
pub const METHOD_BIT_PUT: u16 = 1 << 2;

/// HTTP method bitflag matching `DELETE` requests.
pub const METHOD_BIT_DELETE: u16 = 1 << 3;

/// HTTP method bitflag matching `PATCH` requests.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// HTTP method bitflag matching `HEAD` requests.
pub const METHOD_BIT_HEAD: u16 = 1 << 5;

/// HTTP method bitflag matching `OPTIONS` requests.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitflag matching `TRACE` requests.
pub const METHOD_BIT_TRACE: u16 = 1 << 7;

/// HTTP method bitflag matching `CONNECT` requests.
pub const METHOD_BIT_CONNECT: u16 = 1 << 8;

/// HTTP method bitflag matching any non-standard or custom HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_BIT_ANY: u16 = METHOD_BIT_GET
    | METHOD_BIT_POST
    | METHOD_BIT_PUT
    | METHOD_BIT_DELETE
    | METHOD_BIT_PATCH
    | METHOD_BIT_HEAD
    | METHOD_BIT_OPTIONS
    | METHOD_BIT_TRACE
    | METHOD_BIT_CONNECT
    | METHOD_BIT_OTHER;

/// Pre-rendered W3C wildcard `Clear-Site-Data` header value (`"*"`).
pub const HEADER_VALUE_WILDCARD: &str = "\"*\"";

/// Pre-rendered W3C logout preset header value (`"cache", "cookies", "storage"`).
pub const HEADER_VALUE_LOGOUT: &str = "\"cache\", \"cookies\", \"storage\"";

/// Pre-rendered W3C cache-only preset header value (`"cache"`).
pub const HEADER_VALUE_CACHE_ONLY: &str = "\"cache\"";

/// Pre-rendered W3C session-only preset header value (`"cookies", "storage"`).
pub const HEADER_VALUE_SESSION_ONLY: &str = "\"cookies\", \"storage\"";

/// Bitmask for the standard logout preset (`"cache", "cookies", "storage"`).
pub(crate) const DIRECTIVE_LOGOUT_MASK: u8 =
    DIRECTIVE_BIT_CACHE + DIRECTIVE_BIT_COOKIES + DIRECTIVE_BIT_STORAGE;

/// Preformatted `Context` attribute map key for [`ATTR_MATCHED_CLEAR_SITE_DATA`].
pub(crate) const ATTR_MATCHED_MAP_KEY: &str = "External(\"clear_site_data_matched\")";

/// Preformatted `Context` attribute map key for [`ATTR_DYNAMIC_CLEAR_SITE_DATA`].
pub(crate) const ATTR_DYNAMIC_MAP_KEY: &str = "External(\"clear_site_data_dynamic\")";

/// Maximum exact-path bucket count stored in a flat linear array before falling back to `HashMap`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Lowercase `x-forwarded-proto` request header name checked for HTTPS behind reverse proxies.
pub(crate) const HEADER_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `x-url-scheme` request header name checked for HTTPS behind reverse proxies.
pub(crate) const HEADER_X_URL_SCHEME: &str = "x-url-scheme";

/// Lowercase `front-end-https` request header name checked for HTTPS behind reverse proxies.
pub(crate) const HEADER_FRONT_END_HTTPS: &str = "front-end-https";

/// Lowercase `forwarded` RFC 7239 request header name checked for `proto=https`.
pub(crate) const HEADER_FORWARDED: &str = "forwarded";

/// Lowercase `host` request header name checked when `allow_localhost_http` is enabled.
pub(crate) const HEADER_HOST: &str = "host";

/// Lowercase `https` scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `on` token used by `Front-End-Https: on`.
pub(crate) const VALUE_ON: &str = "on";

/// Parameter prefix `proto=` inside RFC 7239 `Forwarded` headers.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// Localhost hostname treated as a trustworthy W3C secure context when enabled.
pub(crate) const HOST_LOCALHOST: &str = "localhost";

/// `.localhost` subdomain suffix treated as a trustworthy W3C secure context when enabled.
pub(crate) const HOST_DOT_LOCALHOST: &str = ".localhost";

/// IPv4 loopback host treated as a trustworthy W3C secure context when enabled.
pub(crate) const HOST_IPV4_LOOPBACK: &str = "127.0.0.1";

/// Bracketed IPv6 loopback host treated as a trustworthy W3C secure context when enabled.
pub(crate) const HOST_IPV6_LOOPBACK: &str = "[::1]";

/// Bare IPv6 loopback host treated as a trustworthy W3C secure context when enabled.
pub(crate) const HOST_IPV6_LOOPBACK_BARE: &str = "::1";

/// Unquoted directive token for `cache`.
pub(crate) const TOKEN_CACHE: &str = "cache";

/// Unquoted directive token for `cookies`.
pub(crate) const TOKEN_COOKIES: &str = "cookies";

/// Unquoted directive token for `storage`.
pub(crate) const TOKEN_STORAGE: &str = "storage";

/// Unquoted directive token for `executionContexts`.
pub(crate) const TOKEN_EXECUTION_CONTEXTS: &str = "executionContexts";

/// Unquoted directive token for `clientHints`.
pub(crate) const TOKEN_CLIENT_HINTS: &str = "clientHints";

/// Unquoted wildcard directive token `*`.
pub(crate) const TOKEN_WILDCARD: &str = "*";

/// Comma-space separator joining quoted W3C `Clear-Site-Data` directives.
pub(crate) const DIRECTIVE_JOINER: &str = ", ";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Default `2xx`/`3xx` inclusive lower status bound for `only_on_success`.
pub(crate) const SUCCESS_STATUS_MIN: usize = 200;

/// Default `2xx`/`3xx` inclusive upper status bound for `only_on_success`.
pub(crate) const SUCCESS_STATUS_MAX: usize = 399;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Stack buffer capacity used for zero-allocation `Clear-Site-Data` header merging.
pub(crate) const STACK_MERGE_CAP: usize = 512;

/// Maximum number of deduplicated directives tracked on the stack during header merging.
pub(crate) const MAX_MERGED_DIRECTIVES: usize = 16;

/// Maximum permitted length of a single custom directive token.
pub(crate) const MAX_CUSTOM_TOKEN_LEN: usize = 64;

/// Maximum permitted length of a raw `Clear-Site-Data` header passed to [`ClearSiteDataPlugin::trigger_raw`].
pub(crate) const MAX_RAW_HEADER_LEN: usize = 512;

/// Complete 32-entry compile-time lookup table mapping 5-bit standard directive masks to pre-rendered W3C header values.
pub(crate) const DIRECTIVE_HEADER_TABLE: [&str; 32] = [
    "",
    "\"cache\"",
    "\"cookies\"",
    "\"cache\", \"cookies\"",
    "\"storage\"",
    "\"cache\", \"storage\"",
    "\"cookies\", \"storage\"",
    "\"cache\", \"cookies\", \"storage\"",
    "\"executionContexts\"",
    "\"cache\", \"executionContexts\"",
    "\"cookies\", \"executionContexts\"",
    "\"cache\", \"cookies\", \"executionContexts\"",
    "\"storage\", \"executionContexts\"",
    "\"cache\", \"storage\", \"executionContexts\"",
    "\"cookies\", \"storage\", \"executionContexts\"",
    "\"cache\", \"cookies\", \"storage\", \"executionContexts\"",
    "\"clientHints\"",
    "\"cache\", \"clientHints\"",
    "\"cookies\", \"clientHints\"",
    "\"cache\", \"cookies\", \"clientHints\"",
    "\"storage\", \"clientHints\"",
    "\"cache\", \"storage\", \"clientHints\"",
    "\"cookies\", \"storage\", \"clientHints\"",
    "\"cache\", \"cookies\", \"storage\", \"clientHints\"",
    "\"executionContexts\", \"clientHints\"",
    "\"cache\", \"executionContexts\", \"clientHints\"",
    "\"cookies\", \"executionContexts\", \"clientHints\"",
    "\"cache\", \"cookies\", \"executionContexts\", \"clientHints\"",
    "\"storage\", \"executionContexts\", \"clientHints\"",
    "\"cache\", \"storage\", \"executionContexts\", \"clientHints\"",
    "\"cookies\", \"storage\", \"executionContexts\", \"clientHints\"",
    "\"cache\", \"cookies\", \"storage\", \"executionContexts\", \"clientHints\"",
];

/// ASCII slash byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII double quote byte `"`.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII comma byte `,`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon byte `;`.
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII colon byte `:`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII asterisk byte `*`.
pub(crate) const BYTE_STAR: u8 = b'*';

/// ASCII space byte ` `.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII hyphen byte `-`.
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII underscore byte `_`.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII left bracket byte `[`.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket byte `]`.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII lowercase `'a'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'z'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII uppercase `'A'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII digit `'0'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DIGIT_0: u8 = b'0';

/// ASCII digit `'9'` byte.
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DIGIT_9: u8 = b'9';

/// Minimum printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// ASCII DEL byte (`0x7F`).
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact `[A-Za-z0-9_-]` directive token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_DIRECTIVE_LO_LUT: [u8; 16] = [
    0x05, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x02, 0x02, 0x12, 0x02, 0x0A,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact `[A-Za-z0-9_-]` directive token validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_DIRECTIVE_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x10, 0x01, 0x02, 0x0C, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Error display prefix for empty directive sets.
pub(crate) const ERR_EMPTY_DIRECTIVES: &str = "clear-site-data directive set must not be empty";

/// Error display prefix for invalid custom directive tokens.
pub(crate) const ERR_INVALID_DIRECTIVE_PREFIX: &str = "invalid clear-site-data directive token: ";

/// Error display prefix for invalid raw `Clear-Site-Data` header values.
pub(crate) const ERR_INVALID_HEADER_PREFIX: &str = "invalid Clear-Site-Data header value: ";

/// Error display prefix for invalid path rule patterns.
pub(crate) const ERR_INVALID_PATH_RULE_PREFIX: &str = "invalid clear-site-data path rule: ";

/// Error display prefix for invalid HTTP method masks.
pub(crate) const ERR_EMPTY_METHODS: &str =
    "clear-site-data path rule must match at least one HTTP method";

/// Error display prefix for invalid query or header trigger names/values.
pub(crate) const ERR_INVALID_TRIGGER_PREFIX: &str = "invalid clear-site-data trigger condition: ";

/// Error display message when [`ClearSiteDataPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-clear-site-data is already initialized";
