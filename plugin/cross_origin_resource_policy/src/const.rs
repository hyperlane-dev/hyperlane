/// Canonical lowercase `Cross-Origin-Resource-Policy` response header name.
pub const HEADER_CORP: &str = "cross-origin-resource-policy";

/// Canonical lowercase `Sec-Fetch-Site` request header name.
pub const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Canonical lowercase `Sec-Fetch-Mode` request header name.
pub const HEADER_SEC_FETCH_MODE: &str = "sec-fetch-mode";

/// Canonical lowercase `Sec-Fetch-Dest` request header name.
pub const HEADER_SEC_FETCH_DEST: &str = "sec-fetch-dest";

/// `Cross-Origin-Resource-Policy` value restricting loads to the exact same origin.
pub const CORP_SAME_ORIGIN: &str = "same-origin";

/// `Cross-Origin-Resource-Policy` value restricting loads to the same registrable site.
pub const CORP_SAME_SITE: &str = "same-site";

/// `Cross-Origin-Resource-Policy` value permitting cross-origin resource embedding.
pub const CORP_CROSS_ORIGIN: &str = "cross-origin";

/// Context attribute key storing the per-request [`CorpSummary`](crate::CorpSummary).
pub const ATTR_CORP_SUMMARY: &str = "hyperlane.corp.summary";

/// Default HTTP `403 Forbidden` plain-text rejection body.
pub const DEFAULT_FORBIDDEN_BODY: &str = "Cross-Origin Resource Policy Blocked";

/// Default HTTP `400 Bad Request` plain-text rejection body for malformed fetch headers.
pub const DEFAULT_MALFORMED_BODY: &str = "Malformed Cross-Origin Fetch Metadata";

/// Default `Content-Type` header emitted on frozen CORP rejection responses.
pub const DEFAULT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Canonical `Vary` value combining `Origin` and `Sec-Fetch-Site`.
pub const DEFAULT_VARY_VALUE: &str = "Origin, Sec-Fetch-Site";

/// Preformatted `Context` attribute map key for [`ATTR_CORP_SUMMARY`].
pub(crate) const ATTR_CORP_SUMMARY_MAP_KEY: &str = "External(\"hyperlane.corp.summary\")";

/// Preformatted `Context` attribute map key for staged async HTTP/1.1 wire rejections.
pub(crate) const ATTR_CORP_PENDING_MAP_KEY: &str = "External(\"hyperlane.corp.pending\")";

/// Number of cache-line-aligned atomic telemetry stripes eliminating false sharing.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Maximum map capacity eligible for linear scan fast paths avoiding SipHash.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Exact path or origin count threshold above which `XxHash3_64` maps/sets replace linear scanning.
pub(crate) const HASH_PROMOTION_THRESHOLD: usize = 8;

/// Stack buffer capacity in bytes for ASCII host/origin lowercasing without heap allocation.
pub(crate) const STACK_LOWER_CAP: usize = 256;

/// Maximum permitted byte length of a configured trusted origin or site entry.
pub(crate) const MAX_ORIGIN_LEN: usize = 256;

/// Maximum permitted byte length of a configured rejection body string.
pub(crate) const MAX_BODY_LEN: usize = 1024;

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Canonical `Sec-Fetch-Site` token `"none"`.
pub(crate) const SITE_NONE: &str = "none";

/// Canonical `Sec-Fetch-Site` token `"cross-site"`.
pub(crate) const SITE_CROSS_SITE: &str = "cross-site";

/// Opaque serialized origin literal `"null"`.
pub(crate) const ORIGIN_NULL: &str = "null";

/// `Sec-Fetch-Mode` token `"no-cors"`.
pub(crate) const MODE_NO_CORS: &str = "no-cors";

/// `Sec-Fetch-Dest` token `"script"`.
pub(crate) const DEST_SCRIPT: &str = "script";

/// `Sec-Fetch-Dest` token `"image"`.
pub(crate) const DEST_IMAGE: &str = "image";

/// `Sec-Fetch-Dest` token `"iframe"`.
pub(crate) const DEST_IFRAME: &str = "iframe";

/// `Sec-Fetch-Dest` token `"object"`.
pub(crate) const DEST_OBJECT: &str = "object";

/// `Sec-Fetch-Dest` token `"embed"`.
pub(crate) const DEST_EMBED: &str = "embed";

/// `Origin` token name emitted in `Vary` headers.
pub(crate) const VARY_TOKEN_ORIGIN: &str = "Origin";

/// `Sec-Fetch-Site` token name emitted in `Vary` headers.
pub(crate) const VARY_TOKEN_SEC_FETCH_SITE: &str = "Sec-Fetch-Site";

/// Wildcard `Vary` token `"*"`.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Scheme prefix `"http://"`.
pub(crate) const SCHEME_HTTP: &str = "http://";

/// Scheme prefix `"https://"`.
pub(crate) const SCHEME_HTTPS: &str = "https://";

/// Default HTTP port suffix `":80"`.
pub(crate) const PORT_HTTP: &str = ":80";

/// Default HTTPS port suffix `":443"`.
pub(crate) const PORT_HTTPS: &str = ":443";

/// Preset static assets prefix `"/assets"`.
pub(crate) const PRESET_PREFIX_ASSETS: &str = "/assets";

/// Preset public CDN prefix `"/public"`.
pub(crate) const PRESET_PREFIX_PUBLIC: &str = "/public";

/// Preset API prefix `"/api"`.
pub(crate) const PRESET_PREFIX_API: &str = "/api";

/// HTTP/1.1 `403 Forbidden` status line.
pub(crate) const WIRE_STATUS_403: &[u8] = b"HTTP/1.1 403 Forbidden\r\n";

/// HTTP/1.1 `400 Bad Request` status line.
pub(crate) const WIRE_STATUS_400: &[u8] = b"HTTP/1.1 400 Bad Request\r\n";

/// Wire header line prefix for `Cross-Origin-Resource-Policy`.
pub(crate) const WIRE_HDR_CORP: &[u8] = b"cross-origin-resource-policy: ";

/// Wire header line prefix for `Vary`.
pub(crate) const WIRE_HDR_VARY: &[u8] = b"vary: ";

/// Wire header line prefix for `Content-Type`.
pub(crate) const WIRE_HDR_CONTENT_TYPE: &[u8] = b"content-type: ";

/// Wire header line prefix for `Content-Length`.
pub(crate) const WIRE_HDR_CONTENT_LEN: &[u8] = b"content-length: ";

/// Wire header line for HTTP/1.1 keep-alive connection reuse.
pub(crate) const WIRE_HDR_KEEP_ALIVE: &[u8] = b"connection: keep-alive\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &[u8] = b"\r\n";

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII dot byte (`'.'`).
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII colon byte (`':'`).
pub(crate) const BYTE_COLON: u8 = b':';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII lowercase `'a'` byte.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII lowercase `'z'` byte.
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII case-fold bit (`0x20`).
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// Comma-space separator for `Vary` header merging.
pub(crate) const COMMA_SPACE: &str = ", ";

/// SWAR broadcast constant of `0x01` across 8 byte lanes.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` across 8 byte lanes.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` across 8 byte lanes.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` across 8 byte lanes.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// SWAR broadcast constant of `0x20` case-fold mask across 8 byte lanes.
pub(crate) const SWAR_CASE_BIT: u64 = 0x2020_2020_2020_2020;

/// SIMD high-nibble class mask for valid origin/host/token ASCII bytes (`[A-Za-z0-9._:/-]`).
#[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
pub(crate) const HOST_HI_LUT_SIMD: [u8; 16] = [
    0x00, 0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SIMD low-nibble class mask for valid origin/host/token ASCII bytes (`[A-Za-z0-9._:/-]`, plus `[` `]`).
#[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
pub(crate) const HOST_LO_LUT_SIMD: [u8; 16] = [
    0x2A, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x3E, 0x1C, 0x14, 0x1D, 0x15, 0x1D,
];

/// Compile-time lookup table of valid origin/host ASCII bytes (`[A-Za-z0-9._:/-\[\]]`).
pub(crate) const HOST_BYTE_LUT: [bool; 256] = {
    let mut lut: [bool; 256] = [false; 256];
    let mut i: usize = 0;
    while i < 256 {
        let b: u8 = i as u8;
        let ok: bool = b.is_ascii_alphanumeric()
            || b == b'-'
            || b == b'.'
            || b == b'_'
            || b == b':'
            || b == b'/'
            || b == b'['
            || b == b']';
        lut[i] = ok;
        i += 1;
    }
    lut
};

/// Two-label public suffix list for accurate registrable-site (eTLD+1) `same-site` classification.
pub(crate) const MULTI_PART_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.cn", "net.cn", "org.cn", "com.br", "co.in", "co.kr", "com.sg", "com.tw", "co.nz",
];

/// Error message prefix for invalid configured path rules or exclusions.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid cross-origin-resource-policy path: ";

/// Error message prefix for invalid configured trusted origin entries.
pub(crate) const ERR_INVALID_ORIGIN_PREFIX: &str = "invalid cross-origin-resource-policy origin: ";

/// Error message prefix for invalid configured trusted site entries.
pub(crate) const ERR_INVALID_SITE_PREFIX: &str = "invalid cross-origin-resource-policy site: ";

/// Error message prefix for invalid configured `Sec-Fetch-Mode` or `Sec-Fetch-Dest` tokens.
pub(crate) const ERR_INVALID_TOKEN_PREFIX: &str = "invalid cross-origin-resource-policy token: ";

/// Error message for invalid rejection body or content-type configuration.
pub(crate) const ERR_INVALID_REJECT_CONFIG: &str =
    "invalid cross-origin-resource-policy rejection body or content-type";

/// Error message when [`CorpPlugin::init`](crate::CorpPlugin::init) is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "cross-origin-resource-policy plugin is already initialized";
