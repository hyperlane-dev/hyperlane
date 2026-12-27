/// Default primary version request header name (`api-version`).
pub const DEFAULT_API_VERSION_HEADER: &str = "api-version";

/// Default secondary version request header name (`x-api-version`).
pub const DEFAULT_X_API_VERSION_HEADER: &str = "x-api-version";

/// Default response header advertising the resolved API version (`x-api-version`).
pub const DEFAULT_RESPONSE_VERSION_HEADER: &str = "x-api-version";

/// Default request header propagating the resolved canonical API version (`x-resolved-api-version`).
pub const DEFAULT_RESOLVED_REQUEST_HEADER: &str = "x-resolved-api-version";

/// Default `Accept` media-type parameter carrying the requested API version (`version`).
pub const DEFAULT_ACCEPT_PARAM_NAME: &str = "version";

/// Default query parameter name carrying the requested API version (`api-version`).
pub const DEFAULT_QUERY_PARAM_NAME: &str = "api-version";

/// RFC 8594 / RFC 9745 `Deprecation` response header name.
pub const DEPRECATION_HEADER: &str = "deprecation";

/// RFC 8594 `Sunset` response header name.
pub const SUNSET_HEADER: &str = "sunset";

/// RFC 8288 / RFC 8594 `Link` response header name.
pub const LINK_HEADER: &str = "link";

/// Response header listing active/deprecated supported API versions on `400`/`406` rejections.
pub const SUPPORTED_VERSIONS_HEADER: &str = "x-api-supported-versions";

/// `Context` attribute key storing the resolved [`crate::ResolvedApiVersion`] for downstream routes.
pub const API_VERSION_CONTEXT_ATTR: &str = "hyperlane.api_version.resolved";

/// HTTP method bitmask bit matching `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitmask bit matching `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 1;

/// HTTP method bitmask bit matching `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 2;

/// HTTP method bitmask bit matching `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 3;

/// HTTP method bitmask bit matching `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// HTTP method bitmask bit matching `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 5;

/// HTTP method bitmask bit matching `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask bit matching `CONNECT`.
pub const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// HTTP method bitmask bit matching `TRACE`.
pub const METHOD_BIT_TRACE: u16 = 1 << 8;

/// HTTP method bitmask bit matching custom/unknown HTTP methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = (1 << 10) - 1;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Preformatted `Context` attributes map key for [`API_VERSION_CONTEXT_ATTR`].
pub(crate) const ATTR_API_VERSION_MAP_KEY: &str = "External(\"hyperlane.api_version.resolved\")";

/// Number of [`VersionSource`] variants pre-allocated as canonical attribute slots per policy.
pub(crate) const VERSION_SOURCE_SLOTS: usize = 5;

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Exact-path count threshold above which an `XxHash3_64` hash set replaces linear scanning.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Small-map capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// NEON high-nibble class mask for exact RFC 9110 HTTP token (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const HTTP_TOKEN_HI_LUT_NEON: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// NEON low-nibble class mask for exact RFC 9110 HTTP token (`tchar`) validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const HTTP_TOKEN_LO_LUT_NEON: [u8; 16] = [
    0x3A, 0x3F, 0x3E, 0x3F, 0x3F, 0x3F, 0x3F, 0x3F, 0x3E, 0x3E, 0x3D, 0x15, 0x34, 0x15, 0x3D, 0x1C,
];

/// Maximum permitted length for a version identifier or alias token.
pub(crate) const MAX_VERSION_TOKEN_LEN: usize = 64;

/// Maximum permitted length for a header or parameter name.
pub(crate) const MAX_NAME_LEN: usize = 128;

/// Maximum permitted length for a `Sunset` date or `Link` URI value.
pub(crate) const MAX_HEADER_VALUE_LEN: usize = 512;

/// Maximum number of configured policies in a single engine.
pub(crate) const MAX_POLICY_COUNT: usize = 256;

/// Frozen RFC 8594 boolean `Deprecation` header value when no Unix timestamp is provided.
pub(crate) const DEPRECATION_TRUE_VALUE: &str = "true";

/// Prefix for RFC 9745 structured date `Deprecation` header value (`@`).
pub(crate) const DEPRECATION_TS_PREFIX: &str = "@";

/// Prefix for RFC 8288 successor-version `Link` header value.
pub(crate) const LINK_PREFIX: &str = "<";

/// Suffix for RFC 8288 successor-version `Link` header value.
pub(crate) const LINK_SUCCESSOR_SUFFIX: &str = ">; rel=\"successor-version\"";

/// Canonical `Vary` token for the `Accept` header.
pub(crate) const VARY_ACCEPT_TOKEN: &str = "Accept";

/// Separator between tokens in `Vary` and `X-API-Supported-Versions` headers.
pub(crate) const COMMA_SPACE: &str = ", ";

/// JSON content type emitted on frozen `410`/`400`/`406` rejection responses.
pub(crate) const JSON_CONTENT_TYPE: &str = "application/json";

/// HTTP/1.1 status line for `410 Gone`.
pub(crate) const H1_STATUS_410: &str = "HTTP/1.1 410 Gone\r\n";

/// HTTP/1.1 status line for `400 Bad Request`.
pub(crate) const H1_STATUS_400: &str = "HTTP/1.1 400 Bad Request\r\n";

/// HTTP/1.1 status line for `406 Not Acceptable`.
pub(crate) const H1_STATUS_406: &str = "HTTP/1.1 406 Not Acceptable\r\n";

/// CRLF line ending used in frozen HTTP/1.1 wire responses.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// Header name/value separator used in frozen HTTP/1.1 wire responses.
pub(crate) const WIRE_COLON_SPACE: &str = ": ";

/// Root path literal used when stripping a version prefix leaves an empty path.
pub(crate) const ROOT_PATH: &str = "/";

/// JSON prefix for `410 Gone` sunset rejection payloads.
pub(crate) const SUNSET_BODY_PREFIX: &str = "{\"error\":\"api_version_sunset\",\"version\":\"";

/// JSON suffix for `410 Gone` sunset rejection payloads.
pub(crate) const SUNSET_BODY_SUFFIX: &str = "\"}";

/// JSON body for `400`/`406` unsupported or missing version rejections.
pub(crate) const UNSUPPORTED_BODY: &str = "{\"error\":\"unsupported_api_version\"}";

/// Error display message when no version policies are configured.
pub(crate) const ERR_EMPTY_POLICIES: &str =
    "api version configuration requires at least one policy";

/// Error display message when policy count exceeds the safety bound.
pub(crate) const ERR_TOO_MANY_POLICIES: &str = "api version policy count exceeds maximum limit";

/// Error display message when no extraction strategies and no default version are configured.
pub(crate) const ERR_EMPTY_STRATEGIES: &str =
    "api version configuration requires at least one extraction strategy";

/// Error display message when a version identifier or alias is empty or invalid.
pub(crate) const ERR_INVALID_VERSION: &str =
    "api version identifier must be a non-empty RFC 9110 token";

/// Error display message when a version identifier or alias is duplicated across policies.
pub(crate) const ERR_DUPLICATE_VERSION: &str = "duplicate api version identifier or alias";

/// Error display message when `default_version` does not match any registered policy.
pub(crate) const ERR_UNKNOWN_DEFAULT: &str =
    "default api version does not match any configured policy";

/// Error display message when a header name is invalid.
pub(crate) const ERR_INVALID_HEADER_NAME: &str =
    "configured header name must be a valid RFC 9110 token";

/// Error display message when a query or accept parameter name is invalid.
pub(crate) const ERR_INVALID_PARAM_NAME: &str =
    "configured parameter name must be a valid RFC 9110 token";

/// Error display message when a `Sunset` date or `Link` URI contains unsafe characters.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str =
    "configured RFC 8594 header value contains invalid control or line-break bytes";

/// Error display message when `vendor_prefix` is invalid.
pub(crate) const ERR_INVALID_VENDOR_PREFIX: &str =
    "configured vendor media-type prefix contains invalid bytes";

/// Error display message when a path prefix or exact exempt path does not start with `/`.
pub(crate) const ERR_INVALID_PATH: &str = "configured path or prefix must start with '/'";

/// Error display message when `ApiVersionPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "api version plugin is already initialized";

/// SWAR high-bit mask (`0x80` per lane) for 8-byte ASCII/CTL scanning.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR space broadcast (`0x20` per lane) for `< 0x20` control-byte detection.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR DEL broadcast (`0x7F` per lane) for `0x7F` detection.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR ones broadcast (`0x01` per lane) for zero-byte detection.
pub(crate) const SWAR_ONES: u64 = 0x0101_0101_0101_0101;

/// Lookup table of valid RFC 9110 HTTP token bytes.
pub(crate) const HTTP_TOKEN_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let alnum: bool = b.is_ascii_alphanumeric();
        let punct: bool = matches!(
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
        lut[i] = alnum || punct;
        i += 1;
    }
    lut
};
