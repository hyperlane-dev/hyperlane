/// Diagnostic HTTP response header name emitted when `emit_guard_header` is enabled (lowercase).
pub const HEADER_X_SSRF_GUARD: &str = "x-ssrf-guard";

/// Context attribute key storing the matched [`SsrfGuardSummary`](crate::SsrfGuardSummary).
pub const ATTR_SSRF_GUARD_SUMMARY: &str = "hyperlane.ssrf_guard.summary";

/// Diagnostic `X-SSRF-Guard` value emitted for clean allowed requests (`allow`).
pub const VALUE_SSRF_GUARD_ALLOW: &str = "allow";

/// Diagnostic `X-SSRF-Guard` value emitted for audited threats under `monitor_only` (`monitor`).
pub const VALUE_SSRF_GUARD_MONITOR: &str = "monitor";

/// Diagnostic `X-SSRF-Guard` value emitted on blocked SSRF responses (`block`).
pub const VALUE_SSRF_GUARD_BLOCK: &str = "block";

/// Diagnostic `X-SSRF-Guard` value emitted when a request bypassed inspection (`bypass`).
pub const VALUE_SSRF_GUARD_BYPASS: &str = "bypass";

/// Default URL-bearing query parameter names inspected for SSRF payloads.
pub const DEFAULT_SSRF_QUERY_PARAMS: &[&str] = &[
    "url",
    "callback",
    "webhook",
    "endpoint",
    "target",
    "dest",
    "uri",
    "feed",
    "image_url",
    "proxy",
];

/// Default URL-bearing request header names inspected for SSRF payloads (lowercase).
pub const DEFAULT_SSRF_HEADERS: &[&str] = &["x-callback-url", "x-webhook-url"];

/// Default maximum permitted target URL byte length (`4096`).
pub const DEFAULT_MAX_URL_LENGTH: usize = 4096;

/// Upper bound accepted for configured `max_url_length` (`65536`).
pub const MAX_CONFIGURABLE_URL_LENGTH: usize = 65_536;

/// Method scope bit for HTTP `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// Method scope bit for HTTP `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method scope bit for HTTP `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 2;

/// Method scope bit for HTTP `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method scope bit for HTTP `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method scope bit for HTTP `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method scope bit for HTTP `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method scope bit for any other HTTP method.
pub const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Method bitmask covering all standard and custom HTTP methods.
pub const METHOD_MASK_ALL: u16 = METHOD_BIT_GET
    + METHOD_BIT_HEAD
    + METHOD_BIT_POST
    + METHOD_BIT_PUT
    + METHOD_BIT_PATCH
    + METHOD_BIT_DELETE
    + METHOD_BIT_OPTIONS
    + METHOD_BIT_OTHER;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping a monotonic thread counter into `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Small-map linear scan capacity threshold avoiding SipHash on compact maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// Stack lowercase scratch capacity in bytes for zero-allocation hostname normalization.
pub(crate) const HOST_LOWER_STACK_CAP: usize = 256;

/// Preformatted `Context` attributes map key for [`ATTR_SSRF_GUARD_SUMMARY`].
pub(crate) const ATTR_MAP_KEY_SUMMARY: &str = "External(\"hyperlane.ssrf_guard.summary\")";

/// Preformatted `Context` attributes map key staging a deferred HTTP/1.1 `400`/`403` wire frame.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str =
    "External(\"hyperlane.ssrf_guard.pending_wire\")";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Frozen `Content-Type` header emitted on `400`/`403` rejections.
pub(crate) const REJECT_CONTENT_TYPE: &str = "application/json; charset=utf-8";

/// Frozen JSON body emitted on `400 Bad Request` rejections (37 bytes).
pub(crate) const REJECT_400_BODY: &[u8] = br#"{"error":"ssrf_blocked","status":400}"#;

/// Frozen JSON body emitted on `403 Forbidden` rejections (37 bytes).
pub(crate) const REJECT_403_BODY: &[u8] = br#"{"error":"ssrf_blocked","status":403}"#;

/// Frozen HTTP/1.1 `400 Bad Request` header block without `X-SSRF-Guard` matching [`REJECT_400_BODY`].
pub(crate) const WIRE_400_HEAD_PLAIN: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `400 Bad Request` header block with `x-ssrf-guard: block`.
pub(crate) const WIRE_400_HEAD_GUARD: &[u8] = b"HTTP/1.1 400 Bad Request\r\ncontent-type: application/json; charset=utf-8\r\nx-ssrf-guard: block\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` header block without `X-SSRF-Guard` matching [`REJECT_403_BODY`].
pub(crate) const WIRE_403_HEAD_PLAIN: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json; charset=utf-8\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\n";

/// Frozen HTTP/1.1 `403 Forbidden` header block with `x-ssrf-guard: block`.
pub(crate) const WIRE_403_HEAD_GUARD: &[u8] = b"HTTP/1.1 403 Forbidden\r\ncontent-type: application/json; charset=utf-8\r\nx-ssrf-guard: block\r\ncontent-length: 37\r\nconnection: keep-alive\r\n\r\n";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = 0x20;

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte `'/'`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII backslash byte `'\\'`.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII dot byte `'.'`.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII colon byte `':'`.
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII `@` userinfo separator byte.
pub(crate) const BYTE_AT: u8 = b'@';

/// ASCII `?` query delimiter byte.
pub(crate) const BYTE_QUESTION: u8 = b'?';

/// ASCII `#` fragment delimiter byte.
pub(crate) const BYTE_HASH: u8 = b'#';

/// ASCII `[` IPv6 bracket open byte.
pub(crate) const BYTE_LBRACKET: u8 = b'[';

/// ASCII `]` IPv6 bracket close byte.
pub(crate) const BYTE_RBRACKET: u8 = b']';

/// ASCII `%` IPv6 zone-ID separator byte.
pub(crate) const BYTE_PERCENT: u8 = b'%';

/// ASCII `0` digit byte.
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Packed lowercase `u32` representation of `"http"`.
pub(crate) const SCHEME_HTTP_U32: u32 = u32::from_ne_bytes(*b"http");

/// Default HTTP port (`80`).
pub(crate) const DEFAULT_HTTP_PORT: u16 = 80;

/// Default HTTPS port (`443`).
pub(crate) const DEFAULT_HTTPS_PORT: u16 = 443;

/// Standard `://` scheme delimiter bytes (`b':'`, `b'/'`, `b'/'`).
pub(crate) const SCHEME_DELIM_BYTES: [u8; 3] = [BYTE_COLON, BYTE_SLASH, BYTE_SLASH];

/// Known cloud instance metadata IPv4 addresses (AWS, GCP, Azure, Alibaba, DigitalOcean, Oracle, ECS).
pub(crate) const CLOUD_METADATA_IPV4: [u32; 4] = [
    u32::from_be_bytes([169, 254, 169, 254]),
    u32::from_be_bytes([169, 254, 170, 2]),
    u32::from_be_bytes([169, 254, 169, 253]),
    u32::from_be_bytes([100, 100, 100, 200]),
];

/// AWS EC2 IMDSv2 IPv6 metadata address (`fd00:ec2::254`).
pub(crate) const AWS_IMDS_IPV6_BYTES: [u8; 16] = [
    0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02, 0x54,
];

/// Well-known cloud instance metadata hostnames (lowercase).
pub(crate) const CLOUD_METADATA_HOSTS: [&str; 5] = [
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "metadata.azure.internal",
    "metadata.tencentyun.com",
];

/// Localhost canonical hostname (`"localhost"`).
pub(crate) const HOST_LOCALHOST: &str = "localhost";

/// Localhost subdomain suffix (`".localhost"`).
pub(crate) const SUFFIX_LOCALHOST: &str = ".localhost";

/// mDNS link-local suffix (`".local"`).
pub(crate) const SUFFIX_LOCAL: &str = ".local";

/// Internal cloud/corp DNS suffix (`".internal"`).
pub(crate) const SUFFIX_INTERNAL: &str = ".internal";

/// Wildcard host pattern prefix (`"*."`).
pub(crate) const WILDCARD_HOST_PREFIX: &str = "*.";

/// SWAR broadcast of `0x01` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast of `0x80` per lane for 8-byte parallel scanning.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `0x21` per lane for `<= 0x20` control/space detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LE_SPACE: u64 = 0x2121_2121_2121_2121;

/// SWAR broadcast of `0x7F` per lane for DEL detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast of `b'\\'` (`0x5C`) per lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_BACKSLASH: u64 = 0x5C5C_5C5C_5C5C_5C5C;

/// Error display prefix for invalid rule or excluded path patterns.
pub(crate) const ERR_INVALID_PATH: &str = "ssrf-guard path must start with '/': ";

/// Error display prefix for invalid host allow/block patterns.
pub(crate) const ERR_INVALID_HOST_PATTERN: &str = "ssrf-guard invalid host pattern: ";

/// Error display prefix for invalid query parameter names.
pub(crate) const ERR_INVALID_PARAM_NAME: &str = "ssrf-guard invalid query parameter name: ";

/// Error display prefix for invalid request header names.
pub(crate) const ERR_INVALID_HEADER_NAME: &str = "ssrf-guard invalid request header name: ";

/// Error display prefix for out-of-range `max_url_length`.
pub(crate) const ERR_INVALID_MAX_URL_LENGTH: &str =
    "ssrf-guard max_url_length must be within 1..=65536: ";

/// Error display prefix for duplicate path rules.
pub(crate) const ERR_DUPLICATE_RULE: &str = "duplicate ssrf-guard path rule: ";

/// Error display message for repeated global plugin initialization.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-ssrf-guard is already initialized";
