/// Canonical W3C `Sec-Fetch-Site` request header name.
pub const HEADER_SEC_FETCH_SITE: &str = "Sec-Fetch-Site";

/// Canonical W3C `Sec-Fetch-Mode` request header name.
pub const HEADER_SEC_FETCH_MODE: &str = "Sec-Fetch-Mode";

/// Canonical W3C `Sec-Fetch-Dest` request header name.
pub const HEADER_SEC_FETCH_DEST: &str = "Sec-Fetch-Dest";

/// Canonical W3C `Sec-Fetch-User` request header name.
pub const HEADER_SEC_FETCH_USER: &str = "Sec-Fetch-User";

/// Default frozen `Vary` header value injected by [`FetchMetadataResponseHook`].
pub const DEFAULT_FETCH_METADATA_VARY: &str = "Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site";

/// Default HTTP rejection status code (`403 Forbidden`).
pub const DEFAULT_FETCH_METADATA_REJECT_STATUS: usize = 403;

/// Default rejection response `Content-Type` header value.
pub const DEFAULT_FETCH_METADATA_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default rejection response body payload.
pub const DEFAULT_FETCH_METADATA_REJECT_BODY: &str = "Forbidden: blocked by Fetch Metadata policy";

/// [`Context`] attribute key storing the [`FetchMetadataDecision`] recorded for the active request.
pub const ATTR_FETCH_METADATA_DECISION: &str = "fetch_metadata_decision";

/// [`Context`] attribute key storing the parsed [`FetchMetadataHeaders`] for the active request.
pub const ATTR_FETCH_METADATA_HEADERS: &str = "fetch_metadata_headers";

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

/// Preformatted `Context` attribute map key for [`ATTR_FETCH_METADATA_DECISION`].
pub(crate) const ATTR_DECISION_MAP_KEY: &str = "External(\"fetch_metadata_decision\")";

/// Preformatted `Context` attribute map key for [`ATTR_FETCH_METADATA_HEADERS`].
pub(crate) const ATTR_HEADERS_MAP_KEY: &str = "External(\"fetch_metadata_headers\")";

/// Preformatted `Context` attribute map key for [`ATTR_FETCH_METADATA_REJECT_PENDING`].
pub(crate) const ATTR_REJECT_MAP_KEY: &str = "External(\"fetch_metadata_reject_pending\")";

/// Common 10-byte lowercase prefix shared by all four W3C `Sec-Fetch-*` request headers.
pub(crate) const SEC_FETCH_PREFIX: &[u8; 10] = b"sec-fetch-";

/// Exact byte length of every W3C `Sec-Fetch-{Site,Mode,Dest,User}` header name (`14`).
pub(crate) const SEC_FETCH_HEADER_LEN: usize = 14;

/// 4-byte suffix of `sec-fetch-site`.
pub(crate) const SEC_FETCH_SUFFIX_SITE: &[u8; 4] = b"site";

/// 4-byte suffix of `sec-fetch-mode`.
pub(crate) const SEC_FETCH_SUFFIX_MODE: &[u8; 4] = b"mode";

/// 4-byte suffix of `sec-fetch-dest`.
pub(crate) const SEC_FETCH_SUFFIX_DEST: &[u8; 4] = b"dest";

/// 4-byte suffix of `sec-fetch-user`.
pub(crate) const SEC_FETCH_SUFFIX_USER: &[u8; 4] = b"user";

/// Maximum exact-path exemption count stored in a flat linear slice before falling back to `HashMap`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan threshold avoiding SipHash probing on compact attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 4;

/// Lowercase `origin` request header key inspected for CORS preflight detection.
pub(crate) const REQ_HEADER_ORIGIN: &str = "origin";

/// Lowercase `access-control-request-method` request header key inspected for CORS preflight detection.
pub(crate) const REQ_HEADER_ACRM: &str = "access-control-request-method";

/// W3C `Sec-Fetch-User` structured boolean true token (`?1`).
pub(crate) const TOKEN_USER_TRUE: &str = "?1";

/// W3C `Sec-Fetch-Site` token `same-origin`.
pub(crate) const TOKEN_SITE_SAME_ORIGIN: &str = "same-origin";

/// W3C `Sec-Fetch-Site` token `same-site`.
pub(crate) const TOKEN_SITE_SAME_SITE: &str = "same-site";

/// W3C `Sec-Fetch-Site` token `cross-site`.
pub(crate) const TOKEN_SITE_CROSS_SITE: &str = "cross-site";

/// W3C `Sec-Fetch-Site` token `none`.
pub(crate) const TOKEN_SITE_NONE: &str = "none";

/// Fallback token string for unrecognized Fetch Metadata header values.
pub(crate) const TOKEN_UNKNOWN: &str = "unknown";

/// W3C `Sec-Fetch-Mode` token `navigate`.
pub(crate) const TOKEN_MODE_NAVIGATE: &str = "navigate";

/// W3C `Sec-Fetch-Mode` token `cors`.
pub(crate) const TOKEN_MODE_CORS: &str = "cors";

/// W3C `Sec-Fetch-Mode` token `no-cors`.
pub(crate) const TOKEN_MODE_NO_CORS: &str = "no-cors";

/// W3C `Sec-Fetch-Mode` token `same-origin`.
pub(crate) const TOKEN_MODE_SAME_ORIGIN: &str = "same-origin";

/// W3C `Sec-Fetch-Mode` token `websocket`.
pub(crate) const TOKEN_MODE_WEBSOCKET: &str = "websocket";

/// W3C `Sec-Fetch-Dest` token `document`.
pub(crate) const TOKEN_DEST_DOCUMENT: &str = "document";

/// W3C `Sec-Fetch-Dest` token `object`.
pub(crate) const TOKEN_DEST_OBJECT: &str = "object";

/// W3C `Sec-Fetch-Dest` token `embed`.
pub(crate) const TOKEN_DEST_EMBED: &str = "embed";

/// W3C `Sec-Fetch-Dest` token `iframe`.
pub(crate) const TOKEN_DEST_IFRAME: &str = "iframe";

/// W3C `Sec-Fetch-Dest` token `script`.
pub(crate) const TOKEN_DEST_SCRIPT: &str = "script";

/// W3C `Sec-Fetch-Dest` token `image`.
pub(crate) const TOKEN_DEST_IMAGE: &str = "image";

/// W3C `Sec-Fetch-Dest` token `style`.
pub(crate) const TOKEN_DEST_STYLE: &str = "style";

/// W3C `Sec-Fetch-Dest` token `audio`.
pub(crate) const TOKEN_DEST_AUDIO: &str = "audio";

/// W3C `Sec-Fetch-Dest` token `video`.
pub(crate) const TOKEN_DEST_VIDEO: &str = "video";

/// W3C `Sec-Fetch-Dest` token `font`.
pub(crate) const TOKEN_DEST_FONT: &str = "font";

/// W3C `Sec-Fetch-Dest` token `empty`.
pub(crate) const TOKEN_DEST_EMPTY: &str = "empty";

/// W3C `Sec-Fetch-Dest` token `worker`.
pub(crate) const TOKEN_DEST_WORKER: &str = "worker";

/// W3C `Sec-Fetch-Dest` token `sharedworker`.
pub(crate) const TOKEN_DEST_SHARED_WORKER: &str = "sharedworker";

/// W3C `Sec-Fetch-Dest` token `serviceworker`.
pub(crate) const TOKEN_DEST_SERVICE_WORKER: &str = "serviceworker";

/// W3C `Sec-Fetch-Dest` token `manifest`.
pub(crate) const TOKEN_DEST_MANIFEST: &str = "manifest";

/// W3C `Sec-Fetch-Dest` token `frame`.
pub(crate) const TOKEN_DEST_FRAME: &str = "frame";

/// W3C `Sec-Fetch-Dest` token `report`.
pub(crate) const TOKEN_DEST_REPORT: &str = "report";

/// Individual `Vary` tokens merged by [`FetchMetadataResponseHook`].
pub(crate) const VARY_FETCH_METADATA_TOKENS: [&str; 3] = [
    HEADER_SEC_FETCH_DEST,
    HEADER_SEC_FETCH_MODE,
    HEADER_SEC_FETCH_SITE,
];

/// Wildcard `Vary` token suppressing redundant merges.
pub(crate) const VARY_WILDCARD: &str = "*";

/// Comma-space separator used when merging `Vary` header tokens.
pub(crate) const COMMA_SPACE: &str = ", ";

/// Root path literal `"/"`.
pub(crate) const ROOT_PATH: &str = "/";

/// Stack buffer capacity in bytes for zero-allocation `Vary` header merging.
pub(crate) const VARY_MERGE_STACK_CAP: usize = 256;

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask indexing [`TELEMETRY_STRIPES`].
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Minimum allowed HTTP rejection status code (`400 Bad Request`).
pub(crate) const MIN_REJECT_STATUS: usize = 400;

/// Maximum allowed HTTP rejection status code (`599`).
pub(crate) const MAX_REJECT_STATUS: usize = 599;

/// Decision string label for [`FetchMetadataDecision::AllowSameOrigin`].
pub(crate) const DECISION_ALLOW_SAME_ORIGIN: &str = "allow_same_origin";

/// Decision string label for [`FetchMetadataDecision::AllowSameSite`].
pub(crate) const DECISION_ALLOW_SAME_SITE: &str = "allow_same_site";

/// Decision string label for [`FetchMetadataDecision::AllowDirectNavigation`].
pub(crate) const DECISION_ALLOW_DIRECT_NAVIGATION: &str = "allow_direct_navigation";

/// Decision string label for [`FetchMetadataDecision::AllowNavigation`].
pub(crate) const DECISION_ALLOW_NAVIGATION: &str = "allow_navigation";

/// Decision string label for [`FetchMetadataDecision::AllowCorsPreflight`].
pub(crate) const DECISION_ALLOW_CORS_PREFLIGHT: &str = "allow_cors_preflight";

/// Decision string label for [`FetchMetadataDecision::AllowMissingHeaders`].
pub(crate) const DECISION_ALLOW_MISSING_HEADERS: &str = "allow_missing_headers";

/// Decision string label for [`FetchMetadataDecision::AllowExemptPath`].
pub(crate) const DECISION_ALLOW_EXEMPT_PATH: &str = "allow_exempt_path";

/// Decision string label for [`FetchMetadataDecision::AllowCustomRule`].
pub(crate) const DECISION_ALLOW_CUSTOM_RULE: &str = "allow_custom_rule";

/// Decision string label for [`FetchMetadataDecision::BlockCrossSite`].
pub(crate) const DECISION_BLOCK_CROSS_SITE: &str = "block_cross_site";

/// Decision string label for [`FetchMetadataDecision::BlockMissingHeaders`].
pub(crate) const DECISION_BLOCK_MISSING_HEADERS: &str = "block_missing_headers";

/// Decision string label for [`FetchMetadataDecision::BlockInvalidSite`].
pub(crate) const DECISION_BLOCK_INVALID_SITE: &str = "block_invalid_site";

/// ASCII slash byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte `,`.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII space byte ` `.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// Minimum printable non-space ASCII byte (`0x21`).
pub(crate) const BYTE_PRINTABLE_MIN: u8 = 0x21;

/// Maximum printable ASCII byte (`0x7E`).
pub(crate) const BYTE_PRINTABLE_MAX: u8 = 0x7E;

/// ASCII DEL byte (`0x7F`).
#[cfg(target_arch = "x86_64")]
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII uppercase `'A'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `'Z'` byte.
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII case-folding bit (`0x20`).
#[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
pub(crate) const BYTE_ASCII_CASE_BIT: u8 = 0x20;

/// SWAR broadcast constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Wire HTTP/1.1 prefix for prebuilt rejection responses.
pub(crate) const WIRE_HTTP11_PREFIX: &str = "HTTP/1.1 ";

/// Wire `Content-Type` header prefix for prebuilt rejection responses.
pub(crate) const WIRE_CONTENT_TYPE_LINE: &str = "\r\nContent-Type: ";

/// Wire `Content-Length` header prefix for prebuilt rejection responses.
pub(crate) const WIRE_CONTENT_LENGTH_LINE: &str = "\r\nContent-Length: ";

/// Wire `Vary` header line included in prebuilt HTTP/1.1 rejection responses when `inject_vary` is enabled.
pub(crate) const WIRE_VARY_LINE: &str = "\r\nVary: Sec-Fetch-Dest, Sec-Fetch-Mode, Sec-Fetch-Site";

/// Wire `Connection: keep-alive` header and header/body separator for prebuilt HTTP/1.1 rejection responses.
pub(crate) const WIRE_KEEP_ALIVE_END: &str = "\r\nConnection: keep-alive\r\n\r\n";

/// Error display prefix for invalid path exemption rules.
pub(crate) const ERR_INVALID_PATH_RULE_PREFIX: &str = "invalid fetch-metadata path rule: ";

/// Error display prefix for invalid HTTP rejection status codes.
pub(crate) const ERR_INVALID_REJECT_STATUS_PREFIX: &str =
    "invalid fetch-metadata rejection status code (expected 400..=599): ";

/// Error display prefix for invalid rejection header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str =
    "invalid fetch-metadata response header value: ";

/// Error display message for rules with empty method bitmasks.
pub(crate) const ERR_EMPTY_RULE_FILTER: &str =
    "fetch-metadata rule must match at least one HTTP method";

/// Error display message when [`FetchMetadataPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-fetch-metadata is already initialized";
