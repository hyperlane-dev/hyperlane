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

/// Common 8-byte lowercase prefix `"sec-fetc"` for O(1) `Sec-Fetch-*` detection.
pub(crate) const SEC_FETCH_PREFIX_U64: u64 = u64::from_ne_bytes(*b"sec-fetc");

/// Remaining 2-byte lowercase prefix `"h-"` for O(1) `Sec-Fetch-*` detection.
pub(crate) const SEC_FETCH_PREFIX_TAIL_U16: u16 = u16::from_ne_bytes(*b"h-");

/// ASCII case-folding mask for `"sec-fetc"` (0x00 on hyphen lane 3).
pub(crate) const MASK_SEC_FETCH_PREFIX_U64: u64 =
    u64::from_ne_bytes([0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20, 0x20]);

/// ASCII case-folding mask for `"h-"` (0x00 on hyphen lane 1).
pub(crate) const MASK_SEC_FETCH_TAIL_U16: u16 = u16::from_ne_bytes([0x20, 0x00]);

/// Exact byte length of every W3C `Sec-Fetch-{Site,Mode,Dest,User}` header name (`14`).
pub(crate) const SEC_FETCH_HEADER_LEN: usize = 14;

/// 4-byte native-endian word `"site"`.
pub(crate) const SEC_FETCH_SUFFIX_SITE_U32: u32 = u32::from_ne_bytes(*b"site");

/// 4-byte native-endian word `"mode"`.
pub(crate) const SEC_FETCH_SUFFIX_MODE_U32: u32 = u32::from_ne_bytes(*b"mode");

/// 4-byte native-endian word `"dest"`.
pub(crate) const SEC_FETCH_SUFFIX_DEST_U32: u32 = u32::from_ne_bytes(*b"dest");

/// 4-byte native-endian word `"user"`.
pub(crate) const SEC_FETCH_SUFFIX_USER_U32: u32 = u32::from_ne_bytes(*b"user");

/// 2-byte ASCII lowercase mask for all-letter words.
pub(crate) const ASCII_CASE_MASK_U16: u16 = 0x2020;

/// 4-byte ASCII lowercase mask for all-letter words.
pub(crate) const ASCII_CASE_MASK_U32: u32 = 0x2020_2020;

/// 8-byte ASCII lowercase mask for all-letter words.
pub(crate) const ASCII_CASE_MASK_U64: u64 = 0x2020_2020_2020_2020;

/// ASCII lowercase mask for `"same-sit"` / `"same-ori"` (0x00 on hyphen lane 4).
pub(crate) const MASK_SAME_HYPHEN_U64: u64 =
    u64::from_ne_bytes([0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20, 0x20]);

/// ASCII lowercase mask for `"cross-si"` (0x00 on hyphen lane 5).
pub(crate) const MASK_CROSS_HYPHEN_U64: u64 =
    u64::from_ne_bytes([0x20, 0x20, 0x20, 0x20, 0x20, 0x00, 0x20, 0x20]);

/// ASCII lowercase mask for `"no-c"` (0x00 on hyphen lane 2).
pub(crate) const MASK_NO_HYPHEN_U32: u32 = u32::from_ne_bytes([0x20, 0x20, 0x00, 0x20]);

/// Native-endian 4-byte token words for O(1) Fetch Metadata parsing.
pub(crate) const WORD_NONE_U32: u32 = u32::from_ne_bytes(*b"none");
/// Native-endian 4-byte token `"cors"`.
pub(crate) const WORD_CORS_U32: u32 = u32::from_ne_bytes(*b"cors");
/// Native-endian 4-byte token `"no-c"`.
pub(crate) const WORD_NO_C_U32: u32 = u32::from_ne_bytes(*b"no-c");
/// Native-endian 4-byte token `"igin"`.
pub(crate) const WORD_IGIN_U32: u32 = u32::from_ne_bytes(*b"igin");
/// Native-endian 4-byte token `"font"`.
pub(crate) const WORD_FONT_U32: u32 = u32::from_ne_bytes(*b"font");
/// Native-endian 4-byte token `"empt"`.
pub(crate) const WORD_EMPT_U32: u32 = u32::from_ne_bytes(*b"empt");
/// Native-endian 4-byte token `"embe"`.
pub(crate) const WORD_EMBE_U32: u32 = u32::from_ne_bytes(*b"embe");
/// Native-endian 4-byte token `"imag"`.
pub(crate) const WORD_IMAG_U32: u32 = u32::from_ne_bytes(*b"imag");
/// Native-endian 4-byte token `"styl"`.
pub(crate) const WORD_STYL_U32: u32 = u32::from_ne_bytes(*b"styl");
/// Native-endian 4-byte token `"audi"`.
pub(crate) const WORD_AUDI_U32: u32 = u32::from_ne_bytes(*b"audi");
/// Native-endian 4-byte token `"vide"`.
pub(crate) const WORD_VIDE_U32: u32 = u32::from_ne_bytes(*b"vide");
/// Native-endian 4-byte token `"fram"`.
pub(crate) const WORD_FRAM_U32: u32 = u32::from_ne_bytes(*b"fram");
/// Native-endian 4-byte token `"scri"`.
pub(crate) const WORD_SCRI_U32: u32 = u32::from_ne_bytes(*b"scri");
/// Native-endian 4-byte token `"ifra"`.
pub(crate) const WORD_IFRA_U32: u32 = u32::from_ne_bytes(*b"ifra");
/// Native-endian 4-byte token `"obje"`.
pub(crate) const WORD_OBJE_U32: u32 = u32::from_ne_bytes(*b"obje");
/// Native-endian 4-byte token `"work"`.
pub(crate) const WORD_WORK_U32: u32 = u32::from_ne_bytes(*b"work");
/// Native-endian 4-byte token `"repo"`.
pub(crate) const WORD_REPO_U32: u32 = u32::from_ne_bytes(*b"repo");
/// Native-endian 4-byte token `"rker"`.
pub(crate) const WORD_RKER_U32: u32 = u32::from_ne_bytes(*b"rker");

/// Native-endian 2-byte token `"te"`.
pub(crate) const WORD_TE_U16: u16 = u16::from_ne_bytes(*b"te");
/// Native-endian 2-byte token `"pt"`.
pub(crate) const WORD_PT_U16: u16 = u16::from_ne_bytes(*b"pt");
/// Native-endian 2-byte token `"me"`.
pub(crate) const WORD_ME_U16: u16 = u16::from_ne_bytes(*b"me");
/// Native-endian 2-byte token `"ct"`.
pub(crate) const WORD_CT_U16: u16 = u16::from_ne_bytes(*b"ct");
/// Native-endian 2-byte token `"er"`.
pub(crate) const WORD_ER_U16: u16 = u16::from_ne_bytes(*b"er");
/// Native-endian 2-byte token `"rt"`.
pub(crate) const WORD_RT_U16: u16 = u16::from_ne_bytes(*b"rt");

/// Packed 5-byte native-endian keys `(first4 as u64) | ((last as u64) << 32)` for single-compare `Sec-Fetch-Dest` matching.
pub(crate) const KEY_DEST_EMPTY: u64 = (WORD_EMPT_U32 as u64) | ((b'y' as u64) << 32);
/// Packed 5-byte key `"embed"`.
pub(crate) const KEY_DEST_EMBED: u64 = (WORD_EMBE_U32 as u64) | ((b'd' as u64) << 32);
/// Packed 5-byte key `"image"`.
pub(crate) const KEY_DEST_IMAGE: u64 = (WORD_IMAG_U32 as u64) | ((b'e' as u64) << 32);
/// Packed 5-byte key `"style"`.
pub(crate) const KEY_DEST_STYLE: u64 = (WORD_STYL_U32 as u64) | ((b'e' as u64) << 32);
/// Packed 5-byte key `"audio"`.
pub(crate) const KEY_DEST_AUDIO: u64 = (WORD_AUDI_U32 as u64) | ((b'o' as u64) << 32);
/// Packed 5-byte key `"video"`.
pub(crate) const KEY_DEST_VIDEO: u64 = (WORD_VIDE_U32 as u64) | ((b'o' as u64) << 32);
/// Packed 5-byte key `"frame"`.
pub(crate) const KEY_DEST_FRAME: u64 = (WORD_FRAM_U32 as u64) | ((b'e' as u64) << 32);

/// Packed 6-byte native-endian keys `(first4 as u64) | ((last2 as u64) << 32)` for single-compare `Sec-Fetch-Dest` matching.
pub(crate) const KEY_DEST_SCRIPT: u64 = (WORD_SCRI_U32 as u64) | ((WORD_PT_U16 as u64) << 32);
/// Packed 6-byte key `"iframe"`.
pub(crate) const KEY_DEST_IFRAME: u64 = (WORD_IFRA_U32 as u64) | ((WORD_ME_U16 as u64) << 32);
/// Packed 6-byte key `"object"`.
pub(crate) const KEY_DEST_OBJECT: u64 = (WORD_OBJE_U32 as u64) | ((WORD_CT_U16 as u64) << 32);
/// Packed 6-byte key `"worker"`.
pub(crate) const KEY_DEST_WORKER: u64 = (WORD_WORK_U32 as u64) | ((WORD_ER_U16 as u64) << 32);
/// Packed 6-byte key `"report"`.
pub(crate) const KEY_DEST_REPORT: u64 = (WORD_REPO_U32 as u64) | ((WORD_RT_U16 as u64) << 32);

/// Native-endian 8-byte token `"same-sit"`.
pub(crate) const WORD_SAME_SIT_U64: u64 = u64::from_ne_bytes(*b"same-sit");
/// Native-endian 8-byte token `"cross-si"`.
pub(crate) const WORD_CROSS_SI_U64: u64 = u64::from_ne_bytes(*b"cross-si");
/// Native-endian 8-byte token `"same-ori"`.
pub(crate) const WORD_SAME_ORI_U64: u64 = u64::from_ne_bytes(*b"same-ori");
/// Native-endian 8-byte token `"navigate"`.
pub(crate) const WORD_NAVIGATE_U64: u64 = u64::from_ne_bytes(*b"navigate");
/// Native-endian 8-byte token `"websocke"`.
pub(crate) const WORD_WEBSOCKE_U64: u64 = u64::from_ne_bytes(*b"websocke");
/// Native-endian 8-byte token `"document"`.
pub(crate) const WORD_DOCUMENT_U64: u64 = u64::from_ne_bytes(*b"document");
/// Native-endian 8-byte token `"manifest"`.
pub(crate) const WORD_MANIFEST_U64: u64 = u64::from_ne_bytes(*b"manifest");
/// Native-endian 8-byte token `"sharedwo"`.
pub(crate) const WORD_SHAREDWO_U64: u64 = u64::from_ne_bytes(*b"sharedwo");
/// Native-endian 8-byte token `"servicew"`.
pub(crate) const WORD_SERVICEW_U64: u64 = u64::from_ne_bytes(*b"servicew");
/// Native-endian 8-byte token `"ceworker"`.
pub(crate) const WORD_CEWORKER_U64: u64 = u64::from_ne_bytes(*b"ceworker");

/// Bitflag indicating `Sec-Fetch-Dest` is already present in `Vary`.
pub(crate) const VARY_BIT_DEST: u8 = 0b001;

/// Bitflag indicating `Sec-Fetch-Mode` is already present in `Vary`.
pub(crate) const VARY_BIT_MODE: u8 = 0b010;

/// Bitflag indicating `Sec-Fetch-Site` is already present in `Vary`.
pub(crate) const VARY_BIT_SITE: u8 = 0b100;

/// Bitmask indicating all three Fetch Metadata headers are present in `Vary`.
pub(crate) const VARY_ALL_BITS: u8 = 0b111;

/// Bitflag indicating decision attribute slot was updated in place.
pub(crate) const ATTR_BIT_DECISION: u8 = 0b01;

/// Bitflag indicating headers attribute slot was updated in place.
pub(crate) const ATTR_BIT_HEADERS: u8 = 0b10;

/// Bitmask indicating both Fetch Metadata attributes were updated in place.
pub(crate) const ATTR_BOTH_BITS: u8 = 0b11;

/// Maximum exact-path exemption count stored in a flat linear slice before falling back to `HashMapXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan threshold avoiding SipHash probing on compact attribute/header maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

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
