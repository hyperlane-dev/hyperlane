/// [`Context`] attribute key storing parsed incoming RFC 8288 `Link` entries (`Vec<ParsedIncomingLink>`).
pub const ATTR_INCOMING_LINKS: &str = "link_preload_incoming";

/// [`Context`] attribute key storing per-request dynamic formatted `Link` entries (`Vec<String>`).
pub const ATTR_DYNAMIC_LINKS: &str = "link_preload_dynamic";

/// Default maximum number of RFC 8288 link entries emitted per HTTP response.
pub const DEFAULT_MAX_LINKS_PER_RESPONSE: usize = 16;

/// Canonical response header name emitted for RFC 8288 web links.
pub const HEADER_LINK: &str = "Link";

/// Lowercase request header name inspected for incoming RFC 8288 web links.
pub(crate) const HEADER_LINK_LOWER: &str = "link";

/// Preformatted `Context` attribute map key for [`ATTR_INCOMING_LINKS`].
pub(crate) const ATTR_INCOMING_LINKS_MAP_KEY: &str = "External(\"link_preload_incoming\")";

/// Preformatted `Context` attribute map key for [`ATTR_DYNAMIC_LINKS`].
pub(crate) const ATTR_DYNAMIC_LINKS_MAP_KEY: &str = "External(\"link_preload_dynamic\")";

/// Maximum exact-path rule count stored in a flat linear array before falling back to `HashMap`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Title-case `Content-Type` header name checked as fallback on response headers.
pub(crate) const HEADER_CONTENT_TYPE_TITLE: &str = "Content-Type";

/// RFC 8288 relation token for resource preloading.
pub(crate) const REL_PRELOAD: &str = "preload";

/// RFC 8288 relation token for early origin connection setup.
pub(crate) const REL_PRECONNECT: &str = "preconnect";

/// RFC 8288 relation token for early DNS resolution.
pub(crate) const REL_DNS_PREFETCH: &str = "dns-prefetch";

/// RFC 8288 relation token for ES module preloading.
pub(crate) const REL_MODULE_PRELOAD: &str = "modulepreload";

/// RFC 8288 relation token for low-priority future navigation prefetching.
pub(crate) const REL_PREFETCH: &str = "prefetch";

/// RFC 8288 relation token for canonical document URLs.
pub(crate) const REL_CANONICAL: &str = "canonical";

/// RFC 8288 relation token for alternate document representations.
pub(crate) const REL_ALTERNATE: &str = "alternate";

/// RFC 8288 pagination relation token for the first page.
pub(crate) const REL_FIRST: &str = "first";

/// RFC 8288 pagination relation token for the previous page.
pub(crate) const REL_PREV: &str = "prev";

/// RFC 8288 pagination relation token for the next page.
pub(crate) const REL_NEXT: &str = "next";

/// RFC 8288 pagination relation token for the last page.
pub(crate) const REL_LAST: &str = "last";

/// Fetch destination token for scripts.
pub(crate) const AS_SCRIPT: &str = "script";

/// Fetch destination token for stylesheets.
pub(crate) const AS_STYLE: &str = "style";

/// Fetch destination token for web fonts.
pub(crate) const AS_FONT: &str = "font";

/// Fetch destination token for images.
pub(crate) const AS_IMAGE: &str = "image";

/// Fetch destination token for generic `fetch()` / XHR payloads.
pub(crate) const AS_FETCH: &str = "fetch";

/// Fetch destination token for HTML documents.
pub(crate) const AS_DOCUMENT: &str = "document";

/// Fetch destination token for web workers.
pub(crate) const AS_WORKER: &str = "worker";

/// Fetch destination token for audio assets.
pub(crate) const AS_AUDIO: &str = "audio";

/// Fetch destination token for video assets.
pub(crate) const AS_VIDEO: &str = "video";

/// Fetch destination token for timed text tracks.
pub(crate) const AS_TRACK: &str = "track";

/// CORS mode token for anonymous credential-less requests.
pub(crate) const CROSSORIGIN_ANONYMOUS: &str = "anonymous";

/// CORS mode token for credentialed requests.
pub(crate) const CROSSORIGIN_USE_CREDENTIALS: &str = "use-credentials";

/// Fetch priority token requesting high scheduling priority.
pub(crate) const FETCH_PRIORITY_HIGH: &str = "high";

/// Fetch priority token requesting low scheduling priority.
pub(crate) const FETCH_PRIORITY_LOW: &str = "low";

/// Fetch priority token deferring to user-agent default priority.
pub(crate) const FETCH_PRIORITY_AUTO: &str = "auto";

/// HTML MIME type prefix matched when `only_on_html` gating is active.
pub(crate) const MIME_TEXT_HTML: &str = "text/html";

/// XHTML MIME type prefix matched when `only_on_html` gating is active.
pub(crate) const MIME_APPLICATION_XHTML: &str = "application/xhtml+xml";

/// Parameter prefix for RFC 8288 `rel=` token values.
pub(crate) const PARAM_REL_PREFIX: &str = "; rel=";

/// Parameter prefix for RFC 8288 quoted `rel="..."` values.
pub(crate) const PARAM_REL_QUOTED_PREFIX: &str = "; rel=\"";

/// Parameter prefix for `as=` destination attributes.
pub(crate) const PARAM_AS_PREFIX: &str = "; as=";

/// Shorthand `crossorigin` parameter emitted for anonymous CORS preloads.
pub(crate) const PARAM_CROSSORIGIN_ANON: &str = "; crossorigin";

/// Explicit `crossorigin=use-credentials` parameter emitted for credentialed CORS preloads.
pub(crate) const PARAM_CROSSORIGIN_CREDS: &str = "; crossorigin=use-credentials";

/// Parameter prefix for `fetchpriority=` scheduling hints.
pub(crate) const PARAM_FETCHPRIORITY_PREFIX: &str = "; fetchpriority=";

/// Parameter prefix for quoted `type="..."` MIME attributes.
pub(crate) const PARAM_TYPE_PREFIX: &str = "; type=\"";

/// Parameter prefix for quoted `media="..."` media query attributes.
pub(crate) const PARAM_MEDIA_PREFIX: &str = "; media=\"";

/// Parameter prefix for `hreflang=` BCP 47 language tags.
pub(crate) const PARAM_HREFLANG_PREFIX: &str = "; hreflang=";

/// Parameter prefix for quoted `integrity="..."` SRI attributes.
pub(crate) const PARAM_INTEGRITY_PREFIX: &str = "; integrity=\"";

/// Parameter flag disabling HTTP/2 server push for a preload link.
pub(crate) const PARAM_NOPUSH: &str = "; nopush";

/// Comma-space separator joining multiple RFC 8288 link entries in one header value.
pub(crate) const LINK_SEPARATOR: &str = ", ";

/// Lowercase `rel` key matched while parsing incoming `Link` header parameters.
pub(crate) const KEY_REL: &str = "rel";

/// Error display prefix for invalid URI targets.
pub(crate) const ERR_INVALID_URI: &str = "invalid Link URI: ";

/// Error display prefix for invalid relation tokens.
pub(crate) const ERR_INVALID_REL: &str = "invalid Link relation: ";

/// Error display prefix for invalid parameter values.
pub(crate) const ERR_INVALID_PARAM: &str = "invalid Link parameter: ";

/// Error display prefix for invalid path rule patterns.
pub(crate) const ERR_INVALID_PATH_RULE: &str = "invalid Link path rule: ";

/// Error display prefix for invalid maximum link limits.
pub(crate) const ERR_INVALID_MAX_LINKS: &str = "invalid max_links_per_response: ";

/// Error display message when global plugin initialization is attempted twice.
pub(crate) const ERR_ALREADY_INIT: &str = "LinkPreloadPlugin is already initialized";

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPES: usize = 32;

/// Bitmask mapping thread cursor onto `0..TELEMETRY_STRIPES`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPES - 1;

/// Stack buffer capacity used for zero-allocation merging of `Link` header values.
pub(crate) const MERGE_STACK_BUF_CAP: usize = 512;

/// Inline stack slice capacity for zero-allocation deduplication of merged `Link` fragments.
pub(crate) const MERGE_INLINE_CAP: usize = 16;

/// SWAR little-endian 8-byte ASCII lowercase prefix for `"text/htm"`.
pub(crate) const SWAR_TEXT_HTML_8B: u64 = u64::from_le_bytes(*b"text/htm");

/// SWAR ASCII lowercase bitmask setting bit 5 in all 8 lanes.
pub(crate) const SWAR_ASCII_LOWER_MASK: u64 = 0x2020_2020_2020_2020;

/// Maximum incoming `Link` entries parsed per request to bound parsing cost.
pub(crate) const MAX_INCOMING_LINKS: usize = 32;

/// Inclusive lower bound of HTTP `2xx` success status codes.
pub(crate) const STATUS_SUCCESS_MIN: usize = 200;

/// Inclusive upper bound of HTTP `2xx` success status codes.
pub(crate) const STATUS_SUCCESS_MAX: usize = 299;

/// ASCII `<` angle-bracket byte forbidden inside URI targets.
pub(crate) const BYTE_LT: u8 = b'<';

/// ASCII `>` angle-bracket byte forbidden inside URI targets.
pub(crate) const BYTE_GT: u8 = b'>';

/// ASCII `"` double-quote byte forbidden inside parameter values.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII `\` backslash byte forbidden inside parameter values.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// ASCII space byte (`0x20`).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII control threshold (`0x20`).
pub(crate) const BYTE_CTL_LIMIT: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7f;

/// ASCII `/` path segment delimiter.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII `;` parameter delimiter.
pub(crate) const BYTE_SEMI: u8 = b';';

/// ASCII `,` list delimiter.
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII `=` key-value delimiter.
pub(crate) const BYTE_EQ: u8 = b'=';

/// ASCII `a` lower bound for token validation.
pub(crate) const BYTE_LOWER_A: u8 = b'a';

/// ASCII `z` upper bound for token validation.
pub(crate) const BYTE_LOWER_Z: u8 = b'z';

/// ASCII `A` lower bound for token validation.
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII `Z` upper bound for token validation.
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII `0` lower bound for token validation.
pub(crate) const BYTE_DIGIT_0: u8 = b'0';

/// ASCII `9` upper bound for token validation.
pub(crate) const BYTE_DIGIT_9: u8 = b'9';

/// ASCII `-` hyphen byte allowed in tokens and language tags.
pub(crate) const BYTE_HYPHEN: u8 = b'-';

/// ASCII `.` dot byte allowed in extension relations.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII `_` underscore byte allowed in custom relation tokens.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII `:` colon byte allowed in URI extension relation types.
pub(crate) const BYTE_COLON: u8 = b':';

/// NEON `vqtbl1q_u8` low-nibble lookup table for exact `[A-Za-z0-9-]` BCP 47 `hreflang` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_HREFLANG_LO_LUT: [u8; 16] = [
    0x05, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x07, 0x06, 0x02, 0x02, 0x12, 0x02, 0x02,
];

/// NEON `vqtbl1q_u8` high-nibble lookup table for exact `[A-Za-z0-9-]` BCP 47 `hreflang` validation.
#[cfg(target_arch = "aarch64")]
pub(crate) const NEON_HREFLANG_HI_LUT: [u8; 16] = [
    0x00, 0x00, 0x10, 0x01, 0x02, 0x04, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

/// SWAR low-bit broadcast constant for 8-byte parallel byte search.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR high-bit mask constant for 8-byte parallel byte search.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;
