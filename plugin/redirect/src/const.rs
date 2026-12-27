/// Context attribute key storing the latest [`RedirectDecision`] evaluated for the request.
pub const ATTR_REDIRECT_DECISION: &str = "redirect.decision";

/// Request header inspected for hop count to guard against cross-hop redirect loops.
pub const HEADER_REDIRECT_HOPS: &str = "x-redirect-hops";

/// Default maximum redirect chain depth permitted during compilation and runtime hop checking.
pub const DEFAULT_MAX_REDIRECT_CHAIN: usize = 8;

/// Preformatted `Context` attribute map key for [`ATTR_REDIRECT_DECISION`].
pub(crate) const ATTR_REDIRECT_DECISION_MAP_KEY: &str = "External(\"redirect.decision\")";

/// Preformatted `Context` attribute map key stashing a pending redirect between `try_handle_sync` and `handle`.
pub(crate) const ATTR_PENDING_REDIRECT_MAP_KEY: &str = "External(\"redirect.pending\")";

/// Maximum bucket capacity for capacity-bounded linear scan avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum global exact rule count using flat linear scan instead of `HashMapXxHash3_64`.
pub(crate) const SMALL_EXACT_RULE_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation lowercase host normalization.
pub(crate) const STACK_LOWER_HOST_CAP: usize = 256;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Small-set threshold above which exclusion lists promote to `HashSetXxHash3_64`.
pub(crate) const EXCLUDE_HASH_THRESHOLD: usize = 4;

/// Stack buffer capacity in bytes for zero-allocation HTTP/1.1 dynamic redirect wire framing.
pub(crate) const WIRE_STACK_CAP: usize = 512;

/// Prebuilt HTTP/1.1 `301 Moved Permanently` wire prefix up to the `Location` value.
pub(crate) const WIRE_301_PREFIX: &[u8] =
    b"HTTP/1.1 301 Moved Permanently\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:";

/// Prebuilt HTTP/1.1 `302 Found` wire prefix up to the `Location` value.
pub(crate) const WIRE_302_PREFIX: &[u8] =
    b"HTTP/1.1 302 Found\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:";

/// Prebuilt HTTP/1.1 `307 Temporary Redirect` wire prefix up to the `Location` value.
pub(crate) const WIRE_307_PREFIX: &[u8] =
    b"HTTP/1.1 307 Temporary Redirect\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:";

/// Prebuilt HTTP/1.1 `308 Permanent Redirect` wire prefix up to the `Location` value.
pub(crate) const WIRE_308_PREFIX: &[u8] =
    b"HTTP/1.1 308 Permanent Redirect\r\nconnection:keep-alive\r\ncontent-length:0\r\nlocation:";

/// HTTP/1.1 redirect wire terminator closing the `Location` header and response head.
pub(crate) const WIRE_CRLF_END: &[u8] = b"\r\n\r\n";

/// Canonical HTTP scheme string.
pub(crate) const SCHEME_HTTP: &str = "http";

/// Canonical HTTPS scheme string.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// HTTP scheme prefix including `://`.
pub(crate) const SCHEME_HTTP_PREFIX: &str = "http://";

/// HTTPS scheme prefix including `://`.
pub(crate) const SCHEME_HTTPS_PREFIX: &str = "https://";

/// Scheme-authority separator.
pub(crate) const SCHEME_SEPARATOR: &str = "://";

/// Canonical `www.` subdomain prefix.
pub(crate) const WWW_PREFIX: &str = "www.";

/// Loopback hostname skipped by `ForceWww` canonicalization.
pub(crate) const HOST_LOCALHOST: &str = "localhost";

/// Default HTTP port suffix stripped during host comparison.
pub(crate) const DEFAULT_HTTP_PORT: &str = ":80";

/// Default HTTPS port suffix stripped during host comparison.
pub(crate) const DEFAULT_HTTPS_PORT: &str = ":443";

/// Root path literal.
pub(crate) const ROOT_PATH: &str = "/";

/// RFC 7239 `Forwarded` protocol directive prefix.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// ASCII space threshold below which bytes are C0 control characters.
pub(crate) const ASCII_SPACE: u8 = 0x20;

/// ASCII DEL control byte.
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// Path segment separator byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Query delimiter byte `?`.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// Backslash byte rejected in redirect targets to prevent browser open-redirect bypasses.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// Userinfo delimiter `@` rejected in absolute redirect target authorities.
pub(crate) const BYTE_AT: u8 = b'@';

/// Dot byte used in host and IPv4 checks.
pub(crate) const BYTE_DOT: u8 = b'.';

/// Colon byte separating host and port.
pub(crate) const BYTE_COLON: u8 = b':';

/// Opening bracket denoting an IPv6 literal host.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// Closing bracket delimiting an IPv6 literal host.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// Hash fragment delimiter `#`.
pub(crate) const BYTE_HASH: u8 = b'#';

/// Method bitmask bit for `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method bitmask bit for `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method bitmask bit for `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 2;

/// Method bitmask bit for `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method bitmask bit for `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 4;

/// Method bitmask bit for `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 5;

/// Method bitmask bit for `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method bitmask bit for `CONNECT`.
pub(crate) const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// Method bitmask bit for `TRACE`.
pub(crate) const METHOD_BIT_TRACE: u16 = 1 << 8;

/// Method bitmask bit for non-standard custom methods.
pub(crate) const METHOD_BIT_OTHER: u16 = 1 << 9;

/// Error message when a rule source path is empty, lacks leading `/`, or contains control bytes.
pub(crate) const ERR_INVALID_PATH: &str = "redirect source path must start with '/' and omit CTL";

/// Error message when a redirect target is empty or syntactically malformed.
pub(crate) const ERR_INVALID_TARGET: &str = "redirect target URL is empty or malformed";

/// Error message when a redirect target or host contains CR/LF/CTL injection bytes.
pub(crate) const ERR_UNSAFE_HEADER: &str = "redirect value contains forbidden CTL or CRLF bytes";

/// Error message when an external or protocol-relative target violates open-redirect protection.
pub(crate) const ERR_OPEN_REDIRECT: &str = "redirect target blocked by open-redirect protection";

/// Error message when duplicate exact or prefix rules are configured for the same host and path.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate redirect rule for the same host and path";

/// Error message when exact redirect rules form a cycle or exceed `max_redirect_chain`.
pub(crate) const ERR_REDIRECT_LOOP: &str = "redirect rules form a loop or exceed max chain depth";

/// Error message when `max_redirect_chain` is configured as zero.
pub(crate) const ERR_ZERO_MAX_CHAIN: &str = "redirect max_redirect_chain must be non-zero";

/// Error message when a configured canonical host is empty or invalid.
pub(crate) const ERR_INVALID_HOST: &str = "redirect canonical host is empty or invalid";

/// Error message when `RedirectPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "redirect plugin is already initialized";

/// SWAR broadcast constant of `0x01` across 8 byte lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` across 8 byte lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` across 8 byte lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` across 8 byte lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
