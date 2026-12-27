/// Canonical `Origin` request header name.
pub const HEADER_ORIGIN: &str = "Origin";

/// Canonical `Referer` request header name.
pub const HEADER_REFERER: &str = "Referer";

/// Canonical W3C `Sec-Fetch-Site` request header name.
pub const HEADER_SEC_FETCH_SITE: &str = "Sec-Fetch-Site";

/// Canonical `Host` request header name.
pub const HEADER_HOST: &str = "Host";

/// Canonical `X-Forwarded-Host` proxy header name.
pub const HEADER_X_FORWARDED_HOST: &str = "X-Forwarded-Host";

/// Canonical `X-Forwarded-Proto` proxy header name.
pub const HEADER_X_FORWARDED_PROTO: &str = "X-Forwarded-Proto";

/// Canonical diagnostic `X-Origin-Check-Action` response header name.
pub const HEADER_X_ORIGIN_CHECK_ACTION: &str = "X-Origin-Check-Action";

/// Default frozen `Vary` header value stamped when `inject_vary` is enabled.
pub const DEFAULT_STRICT_ORIGIN_VARY: &str = "Origin, Sec-Fetch-Site";

/// Default HTTP rejection status code (`403 Forbidden`).
pub const DEFAULT_STRICT_ORIGIN_REJECT_STATUS: usize = 403;

/// Default rejection response `Content-Type` header value.
pub const DEFAULT_STRICT_ORIGIN_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection response body payload.
pub const DEFAULT_STRICT_ORIGIN_REJECT_BODY: &str = "Forbidden: origin verification failed";

/// [`Context`] attribute key storing [`StrictOriginCheckSummary`] for the active request.
pub const STRICT_ORIGIN_CHECK_ATTR: &str = "strict_origin_check_summary";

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

/// Default state-changing HTTP method bitmask (`POST`, `PUT`, `PATCH`, `DELETE`).
pub const METHOD_BIT_UNSAFE_DEFAULT: u16 =
    METHOD_BIT_POST + METHOD_BIT_PUT + METHOD_BIT_PATCH + METHOD_BIT_DELETE;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_BIT_ALL: u16 = METHOD_BIT_GET
    + METHOD_BIT_POST
    + METHOD_BIT_PUT
    + METHOD_BIT_DELETE
    + METHOD_BIT_PATCH
    + METHOD_BIT_HEAD
    + METHOD_BIT_OPTIONS
    + METHOD_BIT_TRACE
    + METHOD_BIT_CONNECT
    + METHOD_BIT_OTHER;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping a thread sequence counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Preformatted `Context` attribute map key for [`STRICT_ORIGIN_CHECK_ATTR`].
pub(crate) const ATTR_SUMMARY_MAP_KEY: &str = "External(\"strict_origin_check_summary\")";

/// Preformatted `Context` attribute map key for the staged synchronous rejection marker.
pub(crate) const ATTR_REJECT_MAP_KEY: &str = "External(\"strict_origin_check_reject_pending\")";

/// Linear scan threshold over `RequestHeaders` avoiding hash lookups on typical HTTP requests.
pub(crate) const HEADER_LINEAR_SCAN_LIMIT: usize = 16;

/// Linear scan threshold over `Context` attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 4;

/// Maximum exact trusted origins or excluded paths kept in a flat linear slice.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 16;

/// Maximum length of a normalized stack origin buffer (`scheme://host:port`).
pub(crate) const ORIGIN_STACK_CAP: usize = 256;

/// Stack buffer capacity for merging `Vary` tokens.
pub(crate) const VARY_MERGE_STACK_CAP: usize = 64;

/// Default HTTP port stripped during origin normalization.
pub(crate) const DEFAULT_HTTP_PORT: u16 = 80;

/// Default HTTPS port stripped during origin normalization.
pub(crate) const DEFAULT_HTTPS_PORT: u16 = 443;

/// Minimum allowed HTTP rejection status code (`400`).
pub(crate) const REJECT_STATUS_MIN: usize = 400;

/// Maximum allowed HTTP rejection status code (`599`).
pub(crate) const REJECT_STATUS_MAX: usize = 599;

/// Normalized root path `/`.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase `origin` request header key.
pub(crate) const REQ_HDR_ORIGIN: &str = "origin";

/// Lowercase `referer` request header key.
pub(crate) const REQ_HDR_REFERER: &str = "referer";

/// Lowercase `sec-fetch-site` request header key.
pub(crate) const REQ_HDR_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Lowercase `host` request header key.
pub(crate) const REQ_HDR_HOST: &str = "host";

/// Lowercase `x-forwarded-host` request header key.
pub(crate) const REQ_HDR_X_FORWARDED_HOST: &str = "x-forwarded-host";

/// Lowercase `x-forwarded-proto` request header key.
pub(crate) const REQ_HDR_X_FORWARDED_PROTO: &str = "x-forwarded-proto";

/// Lowercase `cookie` request header key.
pub(crate) const REQ_HDR_COOKIE: &str = "cookie";

/// Lowercase diagnostic `x-origin-check-action` response header key.
pub(crate) const RESP_HDR_ACTION_LOWER: &str = "x-origin-check-action";

/// Lowercase `http` scheme token.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Lowercase `https` scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Lowercase `http://` origin prefix.
pub(crate) const PREFIX_HTTP: &str = "http://";

/// Lowercase `https://` origin prefix.
pub(crate) const PREFIX_HTTPS: &str = "https://";

/// Wildcard subdomain host prefix `*.`.
pub(crate) const WILDCARD_HOST_PREFIX: &str = "*.";

/// Opaque browser origin literal `null`.
pub(crate) const ORIGIN_NULL_LITERAL: &str = "null";

/// W3C `Sec-Fetch-Site` token `same-origin`.
pub(crate) const TOKEN_SITE_SAME_ORIGIN: &str = "same-origin";

/// W3C `Sec-Fetch-Site` token `same-site`.
pub(crate) const TOKEN_SITE_SAME_SITE: &str = "same-site";

/// W3C `Sec-Fetch-Site` token `cross-site`.
pub(crate) const TOKEN_SITE_CROSS_SITE: &str = "cross-site";

/// W3C `Sec-Fetch-Site` token `none`.
pub(crate) const TOKEN_SITE_NONE: &str = "none";

/// Fallback token string for unknown `Sec-Fetch-Site` values.
pub(crate) const TOKEN_UNKNOWN: &str = "unknown";

/// Wildcard `Vary` token `*`.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Comma-space separator for `Vary` header merging.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Ordered `Vary` tokens merged when `inject_vary` is enabled.
pub(crate) const VARY_TOKENS: [&str; 2] = [HEADER_ORIGIN, HEADER_SEC_FETCH_SITE];

/// HTTP/1.1 wire response version prefix.
pub(crate) const WIRE_HTTP_1_1_PREFIX: &str = "HTTP/1.1 ";

/// HTTP/1.1 `Content-Type` header wire prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "\r\nContent-Type: ";

/// HTTP/1.1 `Content-Length` header wire prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "\r\nContent-Length: ";

/// HTTP/1.1 `Vary` header wire prefix.
pub(crate) const WIRE_VARY_PREFIX: &str = "\r\nVary: ";

/// HTTP/1.1 diagnostic action header wire prefix.
pub(crate) const WIRE_ACTION_PREFIX: &str = "\r\nX-Origin-Check-Action: ";

/// HTTP/1.1 `Connection: keep-alive` + header terminator wire suffix.
pub(crate) const WIRE_KEEP_ALIVE_END: &str = "\r\nConnection: keep-alive\r\n\r\n";

/// Diagnostic action value when the plugin is disabled.
pub(crate) const ACTION_ALLOW_DISABLED: &str = "allow-disabled";

/// Diagnostic action value when the request method is outside `checked_methods`.
pub(crate) const ACTION_ALLOW_SAFE_METHOD: &str = "allow-safe-method";

/// Diagnostic action value when the request matched an excluded path or prefix.
pub(crate) const ACTION_ALLOW_EXCLUDED: &str = "allow-excluded";

/// Diagnostic action value when the request was manually bypassed.
pub(crate) const ACTION_ALLOW_BYPASSED: &str = "allow-bypassed";

/// Diagnostic action value when origin matched the request target same-origin.
pub(crate) const ACTION_ALLOW_SAME_ORIGIN: &str = "allow-same-origin";

/// Diagnostic action value when origin matched a configured trusted exact or wildcard origin.
pub(crate) const ACTION_ALLOW_TRUSTED_ORIGIN: &str = "allow-trusted-origin";

/// Diagnostic action value when `Sec-Fetch-Site: same-site` was permitted.
pub(crate) const ACTION_ALLOW_SAME_SITE: &str = "allow-same-site";

/// Diagnostic action value when a non-browser request had no browser origin or cookie headers.
pub(crate) const ACTION_ALLOW_NON_BROWSER: &str = "allow-non-browser";

/// Diagnostic action value when missing origin headers were permitted by configuration.
pub(crate) const ACTION_ALLOW_MISSING: &str = "allow-missing";

/// Diagnostic action value when `monitor_only` recorded a violation without blocking.
pub(crate) const ACTION_MONITOR_VIOLATION: &str = "monitor-violation";

/// Diagnostic action value when enforcement blocked a request.
pub(crate) const ACTION_BLOCKED: &str = "blocked";

/// Error display message for invalid trusted origin patterns.
pub(crate) const ERR_INVALID_TRUSTED_ORIGIN: &str = "invalid trusted origin pattern: ";

/// Error display message for invalid path exclusion patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid strict-origin-check path rule: ";

/// Error display message for out-of-range rejection status codes.
pub(crate) const ERR_INVALID_REJECT_STATUS: &str =
    "invalid strict-origin-check reject status (expected 400..=599): ";

/// Error display message for invalid header values.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str = "invalid strict-origin-check header value: ";

/// Error display message for an empty checked method bitmask.
pub(crate) const ERR_EMPTY_METHOD_MASK: &str =
    "strict-origin-check checked_methods bitmask must not be empty";

/// Error display message for duplicate global initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-strict-origin-check is already initialized";

/// ASCII uppercase `A` byte (`0x41`).
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `Z` byte (`0x5A`).
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII case-folding bit (`0x20`).
pub(crate) const BYTE_ASCII_CASE_BIT: u8 = 0x20;

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// Minimum printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// ASCII slash byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII colon byte `:`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII comma byte `,`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII dot byte `.`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII question mark byte `?`.
pub(crate) const BYTE_QUERY: u8 = b'?';

/// ASCII hash byte `#`.
pub(crate) const BYTE_HASH: u8 = b'#';

/// ASCII left bracket `[` for IPv6 host literals.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket `]` for IPv6 host literals.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// SWAR low-bit broadcast constant for 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit mask constant for 8-byte scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
