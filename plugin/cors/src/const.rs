/// Wildcard value used for `Access-Control-Allow-Origin` and header lists.
pub const CORS_WILDCARD: &str = "*";

/// Standard `Access-Control-Allow-Private-Network` response header name.
pub const ACCESS_CONTROL_ALLOW_PRIVATE_NETWORK: &str = "access-control-allow-private-network";

/// Standard `Access-Control-Request-Private-Network` request header name.
pub const ACCESS_CONTROL_REQUEST_PRIVATE_NETWORK: &str = "access-control-request-private-network";

/// Default preflight cache duration in seconds (10 minutes).
pub const DEFAULT_CORS_MAX_AGE_SECS: u64 = 600;

/// Header value emitted for boolean `true` CORS directives.
pub(crate) const HEADER_VALUE_TRUE: &str = "true";

/// Separator used when joining multiple CORS header tokens.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Stack buffer capacity for zero-allocation ASCII lowercasing of incoming origins.
pub(crate) const ORIGIN_LOWER_STACK_CAP: usize = 128;

/// Maximum exact-origin allowlist size scanned linearly without hashing on [`CompiledCors`].
pub(crate) const CORS_SMALL_EXACT_LIMIT: usize = 8;

/// Maximum hash map capacity eligible for linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation mirrored `Access-Control-Request-Headers` values.
pub(crate) const MIRROR_HEADERS_STACK_CAP: usize = 256;

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII forward-slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII left bracket byte `'['` for IPv6 origin hosts.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII right bracket byte `']'` for IPv6 origin hosts.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// Common lowercase HTTPS origin scheme prefix for zero-scan fast host extraction.
pub(crate) const SCHEME_HTTPS_PREFIX: &[u8] = b"https://";

/// Common lowercase HTTP origin scheme prefix for zero-scan fast host extraction.
pub(crate) const SCHEME_HTTP_PREFIX: &[u8] = b"http://";

/// Static HTTP/1.1 preflight `204 No Content` status line and `Access-Control-Allow-Origin: ` prefix.
pub(crate) const PREFLIGHT_WIRE_STATUS_ORIGIN: &[u8] =
    b"HTTP/1.1 204 No Content\r\naccess-control-allow-origin: ";

/// CRLF line terminator used for direct preflight wire assembly.
pub(crate) const PREFLIGHT_WIRE_CRLF: &[u8] = b"\r\n";

/// HTTP/1.1 header name-value separator (`": "`).
pub(crate) const PREFLIGHT_WIRE_COLON_SPACE: &[u8] = b": ";

/// `Access-Control-Allow-Headers: ` prefix for dynamic mirrored preflight headers.
pub(crate) const PREFLIGHT_WIRE_ALLOW_HEADERS: &[u8] = b"access-control-allow-headers: ";

/// `Access-Control-Allow-Private-Network: true\r\n` header line.
pub(crate) const PREFLIGHT_WIRE_PRIVATE_NET: &[u8] =
    b"access-control-allow-private-network: true\r\n";

/// Stack capacity for zero-allocation preflight wire assembly.
pub(crate) const PREFLIGHT_WIRE_STACK_CAP: usize = 512;

/// `Vary` token representing the incoming `Origin` header.
pub(crate) const VARY_ORIGIN: &str = "Origin";

/// `Vary` token for preflight request method negotiation.
pub(crate) const VARY_PREFLIGHT_METHOD: &str = "Access-Control-Request-Method";

/// `Vary` token for preflight request header negotiation.
pub(crate) const VARY_PREFLIGHT_HEADERS: &str = "Access-Control-Request-Headers";

/// Pre-joined `Vary` header value for credentialed or non-wildcard preflight responses.
pub(crate) const VARY_PREFLIGHT_WITH_ORIGIN: &str =
    "Origin, Access-Control-Request-Method, Access-Control-Request-Headers";

/// Pre-joined `Vary` header value for wildcard preflight responses.
pub(crate) const VARY_PREFLIGHT_WITHOUT_ORIGIN: &str =
    "Access-Control-Request-Method, Access-Control-Request-Headers";

/// Default allowed HTTP methods when none are explicitly configured.
pub(crate) const DEFAULT_ALLOWED_METHODS: [&str; 6] =
    ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"];

/// Default allowed request headers when none are explicitly configured.
pub(crate) const DEFAULT_ALLOWED_HEADERS: [&str; 3] =
    ["content-type", "authorization", "x-requested-with"];

/// Debug label rendered for `AllowOrigin::Any`.
pub(crate) const DEBUG_ALLOW_ORIGIN_ANY: &str = "Any";

/// Debug label rendered for `AllowOrigin::Exact`.
pub(crate) const DEBUG_ALLOW_ORIGIN_EXACT: &str = "Exact";

/// Debug label rendered for `AllowOrigin::Suffix`.
pub(crate) const DEBUG_ALLOW_ORIGIN_SUFFIX: &str = "Suffix";

/// Debug label rendered for `AllowOrigin::Custom`.
pub(crate) const DEBUG_ALLOW_ORIGIN_CUSTOM: &str = "Custom(<fn>)";

/// ASCII horizontal tab byte permitted in HTTP header field values.
pub(crate) const ASCII_TAB: u8 = b'\t';

/// ASCII space byte threshold (`0x20`).
pub(crate) const ASCII_SPACE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// ASCII uppercase `'A'` byte.
#[cfg(target_arch = "aarch64")]
pub(crate) const ASCII_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte.
#[cfg(target_arch = "aarch64")]
pub(crate) const ASCII_UPPER_Z: u8 = b'Z';

/// ASCII case-folding bit (`0x20`).
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// Signed byte just below `'A'` for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_BEFORE_UPPER_A: i8 = (b'A' - 1) as i8;

/// Signed byte just above `'Z'` for SSE2 signed range comparison.
#[cfg(target_arch = "x86_64")]
pub(crate) const ASCII_AFTER_UPPER_Z: i8 = (b'Z' + 1) as i8;

/// SWAR broadcast constant with the lowest bit set in every byte lane (`0x01`).
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane (`0x80`).
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant with ASCII space (`0x20`) in every byte lane.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant with ASCII DEL (`0x7F`) in every byte lane.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
