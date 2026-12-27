/// Primary canonical HTTP method override request header name (`X-HTTP-Method-Override`).
pub const HEADER_X_HTTP_METHOD_OVERRIDE: &str = "X-HTTP-Method-Override";

/// Secondary Microsoft/ASP.NET HTTP method override request header name (`X-HTTP-Method`).
pub const HEADER_X_HTTP_METHOD: &str = "X-HTTP-Method";

/// Tertiary IBM/Google HTTP method override request header name (`X-Method-Override`).
pub const HEADER_X_METHOD_OVERRIDE: &str = "X-Method-Override";

/// Optional diagnostic response header emitting the original HTTP request method before override.
pub const HEADER_X_ORIGINAL_METHOD: &str = "X-Original-Method";

/// Default URL query parameter name inspected when query overrides are explicitly enabled.
pub const DEFAULT_QUERY_PARAM_NAME: &str = "_method";

/// Default `Vary` header token emitted by [`crate::MethodOverrideResponseHook`].
pub const DEFAULT_VARY_HEADER_VALUE: &str = "X-HTTP-Method-Override";

/// [`Context`](hyperlane::Context) attribute key storing the per-request [`crate::MethodOverrideState`].
pub const ATTR_METHOD_OVERRIDE_STATE: &str = "hyperlane_method_override_state";

/// Default rejection `Content-Type` header value for `405` / `400` responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default plain-text rejection body emitted for `405 Method Not Allowed` responses.
pub const DEFAULT_REJECT_405_BODY: &str = "Method Not Allowed: disallowed method override";

/// Default plain-text rejection body emitted for `400 Bad Request` responses.
pub const DEFAULT_REJECT_400_BODY: &str = "Bad Request: invalid method override";

/// HTTP method bitflag matching `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitflag matching `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 1;

/// HTTP method bitflag matching `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 2;

/// HTTP method bitflag matching `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 3;

/// HTTP method bitflag matching `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// HTTP method bitflag matching `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 5;

/// HTTP method bitflag matching `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitflag representing `TRACE` (strictly forbidden as an override target).
pub const METHOD_BIT_TRACE: u16 = 1 << 7;

/// HTTP method bitflag representing `CONNECT` (strictly forbidden as an override target).
pub const METHOD_BIT_CONNECT: u16 = 1 << 8;

/// HTTP method bitmask for the default safe REST target methods (`PUT | PATCH | DELETE`).
pub const DEFAULT_ALLOWED_TARGET_BITS: u16 =
    (METHOD_BIT_PUT | METHOD_BIT_PATCH) | METHOD_BIT_DELETE;

/// Forbidden target method bitmask (`TRACE | CONNECT`) always blocked to prevent request smuggling.
pub const FORBIDDEN_TARGET_BITS: u16 = METHOD_BIT_TRACE | METHOD_BIT_CONNECT;

/// Preformatted `Context` attribute map key for [`ATTR_METHOD_OVERRIDE_STATE`].
pub(crate) const ATTR_METHOD_OVERRIDE_STATE_MAP_KEY: &str =
    "External(\"hyperlane_method_override_state\")";

/// Preformatted `Context` attribute map key for synchronous rejection markers staged by `try_handle_sync`.
pub(crate) const ATTR_METHOD_OVERRIDE_REJECT_MAP_KEY: &str =
    "External(\"hyperlane_method_override_reject_pending\")";

/// Lowercase `allow` header name emitted on `405 Method Not Allowed` responses.
pub(crate) const HEADER_ALLOW_LOWER: &str = "allow";

/// Default ordered header sources compiled for standard presets.
pub(crate) const DEFAULT_HEADER_SOURCES: [&str; 3] = [
    HEADER_X_HTTP_METHOD_OVERRIDE,
    HEADER_X_HTTP_METHOD,
    HEADER_X_METHOD_OVERRIDE,
];

/// Canonical HTTP method strings in uppercase wire form.
pub(crate) const METHOD_STR_GET: &str = "GET";

/// Canonical uppercase `POST` method token.
pub(crate) const METHOD_STR_POST: &str = "POST";

/// Canonical uppercase `PUT` method token.
pub(crate) const METHOD_STR_PUT: &str = "PUT";

/// Canonical uppercase `DELETE` method token.
pub(crate) const METHOD_STR_DELETE: &str = "DELETE";

/// Canonical uppercase `PATCH` method token.
pub(crate) const METHOD_STR_PATCH: &str = "PATCH";

/// Canonical uppercase `HEAD` method token.
pub(crate) const METHOD_STR_HEAD: &str = "HEAD";

/// Canonical uppercase `OPTIONS` method token.
pub(crate) const METHOD_STR_OPTIONS: &str = "OPTIONS";

/// Canonical uppercase `TRACE` method token (always rejected).
pub(crate) const METHOD_STR_TRACE: &str = "TRACE";

/// Canonical uppercase `CONNECT` method token (always rejected).
pub(crate) const METHOD_STR_CONNECT: &str = "CONNECT";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Wildcard `Vary: *` token suppressing redundant merges.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Comma-space separator used when merging `Vary` tokens and building `Allow` headers.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPE_COUNT`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Maximum exact excluded path count stored in a flat linear slice before switching to `HashSetXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header, query, and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Maximum request header map capacity scanned linearly in a single pass.
pub(crate) const REQUEST_HEADER_SCAN_LIMIT: usize = 16;

/// SWAR 4-byte ASCII lowercase bitmask setting bit 5 in all 4 lanes.
pub(crate) const SWAR_LOWER_4B: u32 = 0x2020_2020;

/// Lowercase 4-byte little-endian integer encoding `"post"`.
pub(crate) const METHOD_U32_POST: u32 = u32::from_le_bytes(*b"post");

/// Lowercase 4-byte little-endian integer encoding `"head"`.
pub(crate) const METHOD_U32_HEAD: u32 = u32::from_le_bytes(*b"head");

/// Lowercase 4-byte little-endian integer encoding `"patc"`.
pub(crate) const METHOD_U32_PATC: u32 = u32::from_le_bytes(*b"patc");

/// Lowercase 4-byte little-endian integer encoding `"dele"`.
pub(crate) const METHOD_U32_DELE: u32 = u32::from_le_bytes(*b"dele");

/// Lowercase 4-byte little-endian integer encoding `"opti"`.
pub(crate) const METHOD_U32_OPTI: u32 = u32::from_le_bytes(*b"opti");

/// Stack buffer capacity in bytes for zero-allocation `Vary` header merging.
pub(crate) const VARY_MERGE_STACK_CAP: usize = 256;

/// Maximum permitted byte length of a configured header name or query parameter name.
pub(crate) const MAX_CONFIG_NAME_LEN: usize = 128;

/// Maximum permitted byte length of a configured path rule prefix.
pub(crate) const MAX_PATH_LEN: usize = 2048;

/// ASCII slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte `','`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII space byte `' '` (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// Minimum printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// ASCII lowercase `'a'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'z'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII uppercase `'A'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII digit `'0'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_DIGIT_0: u8 = b'0';

/// ASCII digit `'9'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_DIGIT_9: u8 = b'9';

/// ASCII hyphen byte `'-'`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_DASH: u8 = b'-';

/// ASCII underscore byte `'_'`.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// RFC 7230 HTTP token (`tchar`) 256-entry lookup table for O(1) header/method validation.
pub(crate) const HTTP_TCHAR_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        lut[idx] = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'!' | b'#'
                    | b'$'
                    | b'%'
                    | b'&'
                    | b'\''
                    | b'*'
                    | b'+'
                    | b'-'
                    | b'.'
                    | b'^'
                    | b'_'
                    | b'`'
                    | b'|'
                    | b'~'
            );
        idx += 1;
    }
    lut
};

/// Wire HTTP/1.1 status prefix for prebuilt rejection responses.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Wire `Allow` header prefix for prebuilt `405 Method Not Allowed` responses.
pub(crate) const WIRE_ALLOW_LINE: &str = "\r\nAllow: ";

/// Wire `Content-Type` header prefix for prebuilt rejection responses.
pub(crate) const WIRE_CONTENT_TYPE_LINE: &str = "\r\nContent-Type: ";

/// Wire `Content-Length` header prefix for prebuilt rejection responses.
pub(crate) const WIRE_CONTENT_LENGTH_LINE: &str = "\r\nContent-Length: ";

/// Wire `Vary` header prefix for prebuilt rejection responses.
pub(crate) const WIRE_VARY_LINE: &str = "\r\nVary: ";

/// Wire `Connection: keep-alive` terminator for prebuilt HTTP/1.1 rejection responses.
pub(crate) const WIRE_KEEP_ALIVE_END: &str = "\r\nConnection: keep-alive\r\n\r\n";

/// Error display prefix for invalid configured header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "invalid method-override header name: ";

/// Error display prefix for invalid configured query parameter names.
pub(crate) const ERR_INVALID_QUERY_PARAM: &str = "invalid method-override query parameter name: ";

/// Error display prefix for invalid configured path rules or exclusions.
pub(crate) const ERR_INVALID_PATH: &str = "invalid method-override path pattern: ";

/// Error display message when `allowed_source_methods` is empty.
pub(crate) const ERR_EMPTY_SOURCE_METHODS: &str =
    "method-override allowed_source_methods must not be empty";

/// Error display message when `allowed_target_methods` is empty.
pub(crate) const ERR_EMPTY_TARGET_METHODS: &str =
    "method-override allowed_target_methods must not be empty";

/// Error display message when `TRACE` or `CONNECT` is requested as an override target.
pub(crate) const ERR_FORBIDDEN_TARGET_METHOD: &str =
    "method-override strictly forbids TRACE and CONNECT as target methods";

/// Error display message when neither headers nor query parameter sources are configured.
pub(crate) const ERR_NO_SOURCES: &str =
    "method-override requires at least one header source or allow_query_param enabled";

/// Error display message when `MethodOverridePlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-method-override is already initialized";

/// Debug struct label for [`crate::MethodOverrideEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "MethodOverrideEngine";

/// Debug field label for `enabled`.
pub(crate) const DEBUG_FIELD_ENABLED: &str = "enabled";

/// Debug field label for `header_count`.
pub(crate) const DEBUG_FIELD_HEADER_COUNT: &str = "header_count";

/// Debug field label for `allow_query_param`.
pub(crate) const DEBUG_FIELD_ALLOW_QUERY: &str = "allow_query_param";

/// Debug field label for `rule_count`.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";
