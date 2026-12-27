/// Canonical W3C `Referrer-Policy` response header name.
pub const REFERRER_POLICY_HEADER_NAME: &str = "Referrer-Policy";

/// Canonical lowercase `referer` request header lookup key.
pub const REFERER_REQUEST_HEADER_NAME: &str = "referer";

/// [`Context`] attribute key storing per-request Referrer Policy state and overrides.
pub const REFERRER_POLICY_ATTR: &str = "hyperlane_referrer_policy_context";

/// W3C `no-referrer` directive token.
pub const DIRECTIVE_NO_REFERRER: &str = "no-referrer";

/// W3C `no-referrer-when-downgrade` directive token.
pub const DIRECTIVE_NO_REFERRER_WHEN_DOWNGRADE: &str = "no-referrer-when-downgrade";

/// W3C `origin` directive token.
pub const DIRECTIVE_ORIGIN: &str = "origin";

/// W3C `origin-when-cross-origin` directive token.
pub const DIRECTIVE_ORIGIN_WHEN_CROSS_ORIGIN: &str = "origin-when-cross-origin";

/// W3C `same-origin` directive token.
pub const DIRECTIVE_SAME_ORIGIN: &str = "same-origin";

/// W3C `strict-origin` directive token.
pub const DIRECTIVE_STRICT_ORIGIN: &str = "strict-origin";

/// W3C `strict-origin-when-cross-origin` directive token.
pub const DIRECTIVE_STRICT_ORIGIN_WHEN_CROSS_ORIGIN: &str = "strict-origin-when-cross-origin";

/// W3C `unsafe-url` directive token.
pub const DIRECTIVE_UNSAFE_URL: &str = "unsafe-url";

/// Default HTTP rejection status code (`403 Forbidden`) when the inbound `Referer` guard blocks a request.
pub const DEFAULT_GUARD_REJECT_STATUS: usize = 403;

/// Default `Content-Type` header emitted on inbound `Referer` guard rejections.
pub const DEFAULT_GUARD_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default plain-text response body emitted on inbound `Referer` guard rejections.
pub const DEFAULT_GUARD_REJECT_BODY: &str = "Forbidden: blocked by Referrer-Policy origin guard";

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

/// Preformatted `Context` attributes map key for [`REFERRER_POLICY_ATTR`].
pub(crate) const ATTR_REFERRER_POLICY_MAP_KEY: &str =
    "External(\"hyperlane_referrer_policy_context\")";

/// Preformatted `Context` attributes map key for [`ReferrerGuardRejectMarker`].
pub(crate) const ATTR_REFERRER_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_referrer_policy_reject_marker\")";

/// Maximum hash-map capacity scanned linearly without computing SipHash.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Maximum entry count stored in linear small-tables instead of hash tables.
pub(crate) const SMALL_TABLE_LIMIT: usize = 8;

/// Maximum path length represented in the 64-bit exact-path length bitmask.
pub(crate) const MAX_LEN_BITMASK: usize = 63;

/// Lowercase `http` URL scheme literal.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Lowercase `https` URL scheme literal.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Default HTTP port suffix stripped during origin normalization.
pub(crate) const DEFAULT_HTTP_PORT: &str = "80";

/// Default HTTPS port suffix stripped during origin normalization.
pub(crate) const DEFAULT_HTTPS_PORT: &str = "443";

/// URL scheme-to-authority separator literal `"://"`.
pub(crate) const SCHEME_SEP: &str = "://";

/// Lowercase `text/html` MIME media type prefix matched when `only_on_html_or_redirect` is enabled.
pub(crate) const MIME_TEXT_HTML: &str = "text/html";

/// Lowercase `application/xhtml+xml` MIME media type prefix matched when `only_on_html_or_redirect` is enabled.
pub(crate) const MIME_APPLICATION_XHTML: &str = "application/xhtml+xml";

/// Comma-space delimiter separating directives in multi-token fallback chains.
pub(crate) const DIRECTIVE_SEP: &str = ", ";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Frozen HTTP/1.1 rejection response status line prefix.
pub(crate) const H11_STATUS_PREFIX: &str = "HTTP/1.1 ";

/// Frozen HTTP/1.1 `Content-Type` header prefix.
pub(crate) const H11_CONTENT_TYPE_PREFIX: &str = "\r\nContent-Type: ";

/// Frozen HTTP/1.1 `Content-Length` header prefix.
pub(crate) const H11_CONTENT_LENGTH_PREFIX: &str = "\r\nContent-Length: ";

/// Frozen HTTP/1.1 `Referrer-Policy` header prefix embedded in guard rejections.
pub(crate) const H11_REFERRER_POLICY_PREFIX: &str = "\r\nReferrer-Policy: ";

/// Frozen HTTP/1.1 header block terminator.
pub(crate) const H11_HEAD_END: &str = "\r\n\r\n";

/// Minimum HTTP redirect status code (`300`).
pub(crate) const REDIRECT_STATUS_MIN: usize = 300;

/// Maximum HTTP redirect status code (`399`).
pub(crate) const REDIRECT_STATUS_MAX: usize = 399;

/// Minimum allowed custom rejection status code (`400`).
pub(crate) const MIN_REJECT_STATUS: usize = 400;

/// Maximum allowed custom rejection status code (`599`).
pub(crate) const MAX_REJECT_STATUS: usize = 599;

/// Maximum origin length formatted on the stack before falling back to heap allocation.
pub(crate) const ORIGIN_STACK_CAP: usize = 256;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Lowest printable non-space ASCII byte (`0x21`, `'!'`).
pub(crate) const ASCII_VCHAR_MIN: u8 = 0x21;

/// Highest printable ASCII byte (`0x7E`, `'~'`).
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// Error message when a policy directive list is empty.
pub(crate) const ERR_EMPTY_DIRECTIVES: &str = "referrer policy directives list must not be empty";

/// Error message prefix for invalid path rules.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid referrer policy path rule: ";

/// Error message prefix for invalid allowed origin entries.
pub(crate) const ERR_INVALID_ORIGIN: &str = "invalid referrer guard allowed origin: ";

/// Error message prefix for invalid rejection status codes.
pub(crate) const ERR_INVALID_STATUS: &str = "invalid referrer guard reject status: ";

/// Error message prefix for invalid header values.
pub(crate) const ERR_INVALID_HEADER_VAL: &str = "invalid referrer guard header value: ";

/// Error message when a guard path rule has an empty HTTP method bitmask.
pub(crate) const ERR_EMPTY_METHOD_MASK: &str = "referrer guard path rule method bitmask is empty";

/// Error message when `ReferrerPolicyPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-referrer-policy is already initialized";

/// Debug struct name for `ReferrerPolicyEngine`.
pub(crate) const DEBUG_ENGINE_NAME: &str = "ReferrerPolicyEngine";

/// Debug field name for compiled default header value.
pub(crate) const DEBUG_FIELD_HEADER: &str = "default_header";

/// Debug field name for guard mode.
pub(crate) const DEBUG_FIELD_GUARD_MODE: &str = "guard_mode";

/// Debug field name for compiled path rules count.
pub(crate) const DEBUG_FIELD_PATH_RULES: &str = "path_rules";

/// Debug field name for allowed origins count.
pub(crate) const DEBUG_FIELD_ALLOWED_ORIGINS: &str = "allowed_origins";

/// SWAR broadcast constant of `0x01` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant for `/` (`0x2F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SLASH: u64 = 0x2F2F_2F2F_2F2F_2F2F;

/// SWAR broadcast constant for `?` (`0x3F`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_QUERY: u64 = 0x3F3F_3F3F_3F3F_3F3F;

/// SWAR broadcast constant for `#` (`0x23`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HASH: u64 = 0x2323_2323_2323_2323;

/// SWAR broadcast constant for `@` (`0x40`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_AT: u64 = 0x4040_4040_4040_4040;

/// SWAR broadcast constant for `\` (`0x5C`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// SWAR broadcast constant for `0x7F` (`DEL`).
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
