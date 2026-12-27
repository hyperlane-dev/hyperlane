/// Context attribute key storing the per-request emitted Early Hints rule bitmask.
pub const EARLY_HINTS_EMITTED_ATTR: &str = "early_hints.emitted_mask";

/// Context attribute key storing the matched rule index for response `Link` injection.
pub const EARLY_HINTS_MATCHED_RULE_ATTR: &str = "early_hints.matched_rule";

/// Standard HTTP `Link` header name (RFC 8288).
pub const LINK_HEADER: &str = "link";

/// Standard HTTP `Sec-Fetch-Dest` request header name.
pub const SEC_FETCH_DEST_HEADER: &str = "sec-fetch-dest";

/// Standard HTTP `X-Requested-With` request header name.
pub const X_REQUESTED_WITH_HEADER: &str = "x-requested-with";

/// Default maximum links permitted in a single [`EarlyHintsRule`].
pub const DEFAULT_MAX_LINKS_PER_RULE: usize = 32;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Maximum exact route count stored in a flat linear slice before using `HashMapXxHash3_64`.
pub(crate) const EXACT_LINEAR_THRESHOLD: usize = 8;

/// Maximum prefix trie node child count scanned via a flat array before using `HashMapXxHash3_64`.
pub(crate) const PREFIX_SMALL_CHILDREN_MAX: usize = 8;

/// 8-byte ASCII lowercase bitmask for all-letter tokens.
pub(crate) const ASCII_CASE_MASK_U64: u64 = 0x2020_2020_2020_2020;

/// Native-endian 8-byte word `"document"` for O(1) `Sec-Fetch-Dest` verification.
pub(crate) const WORD_DOCUMENT_U64: u64 = u64::from_ne_bytes(*b"document");

/// Native-endian 8-byte prefix `"xmlhttpr"` for O(1) `X-Requested-With` verification.
pub(crate) const WORD_XMLHTTPR_U64: u64 = u64::from_ne_bytes(*b"xmlhttpr");

/// Native-endian 8-byte suffix `"prequest"` for O(1) `X-Requested-With` verification.
pub(crate) const WORD_PREQUEST_U64: u64 = u64::from_ne_bytes(*b"prequest");

/// Byte length of `"accept"` header name (`6`).
pub(crate) const LEN_ACCEPT_HEADER: usize = 6;

/// Byte length of `"user-agent"` header name (`10`).
pub(crate) const LEN_USER_AGENT_HEADER: usize = 10;

/// Byte length of `"sec-fetch-dest"` header name (`14`).
pub(crate) const LEN_SEC_FETCH_DEST_HEADER: usize = 14;

/// Byte length of `"x-requested-with"` header name (`16`).
pub(crate) const LEN_X_REQUESTED_WITH_HEADER: usize = 16;

/// Small-map capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// Frozen HTTP/1.1 `103 Early Hints` status line prefix.
pub(crate) const WIRE_103_STATUS_LINE: &str = "HTTP/1.1 103 Early Hints\r\n";

/// Frozen HTTP/1.1 `Link: ` header line prefix.
pub(crate) const WIRE_LINK_PREFIX: &str = "Link: ";

/// CRLF line terminator.
pub(crate) const CRLF: &str = "\r\n";

/// HTML media type substring checked in `Accept` headers.
pub(crate) const MIME_TEXT_HTML: &[u8] = b"text/html";

/// Wildcard media type substring optionally accepted in `Accept` headers.
pub(crate) const MIME_WILDCARD: &[u8] = b"*/*";

/// Default lowercase bot User-Agent substrings excluded from Early Hints.
pub(crate) const DEFAULT_BOT_TOKENS: [&str; 6] =
    ["bot", "crawler", "spider", "slurp", "curl/", "wget/"];

/// RFC 8288 relation token for `preload`.
pub(crate) const REL_PRELOAD: &str = "preload";

/// RFC 8288 relation token for `preconnect`.
pub(crate) const REL_PRECONNECT: &str = "preconnect";

/// RFC 8288 relation token for `modulepreload`.
pub(crate) const REL_MODULEPRELOAD: &str = "modulepreload";

/// RFC 8288 relation token for `dns-prefetch`.
pub(crate) const REL_DNS_PREFETCH: &str = "dns-prefetch";

/// RFC 8288 `as` destination token for stylesheets.
pub(crate) const AS_STYLE: &str = "style";

/// RFC 8288 `as` destination token for scripts.
pub(crate) const AS_SCRIPT: &str = "script";

/// RFC 8288 `as` destination token for fonts.
pub(crate) const AS_FONT: &str = "font";

/// RFC 8288 `as` destination token for images.
pub(crate) const AS_IMAGE: &str = "image";

/// RFC 8288 `as` destination token for fetch resources.
pub(crate) const AS_FETCH: &str = "fetch";

/// RFC 8288 `as` destination token for documents.
pub(crate) const AS_DOCUMENT: &str = "document";

/// RFC 8288 `as` destination token for audio resources.
pub(crate) const AS_AUDIO: &str = "audio";

/// RFC 8288 `as` destination token for video resources.
pub(crate) const AS_VIDEO: &str = "video";

/// RFC 8288 `as` destination token for media tracks.
pub(crate) const AS_TRACK: &str = "track";

/// RFC 8288 `as` destination token for web workers.
pub(crate) const AS_WORKER: &str = "worker";

/// RFC 8288 `crossorigin` anonymous attribute fragment.
pub(crate) const ATTR_CROSSORIGIN_ANONYMOUS: &str = "; crossorigin";

/// RFC 8288 `crossorigin` credentials attribute fragment.
pub(crate) const ATTR_CROSSORIGIN_CREDENTIALS: &str = "; crossorigin=use-credentials";

/// RFC 8288 `fetchpriority=high` attribute fragment.
pub(crate) const ATTR_PRIORITY_HIGH: &str = "; fetchpriority=high";

/// RFC 8288 `fetchpriority=low` attribute fragment.
pub(crate) const ATTR_PRIORITY_LOW: &str = "; fetchpriority=low";

/// RFC 8288 `fetchpriority=auto` attribute fragment.
pub(crate) const ATTR_PRIORITY_AUTO: &str = "; fetchpriority=auto";

/// RFC 8288 `rel=` attribute prefix.
pub(crate) const ATTR_REL_PREFIX: &str = ">; rel=";

/// RFC 8288 `as=` attribute prefix.
pub(crate) const ATTR_AS_PREFIX: &str = "; as=";

/// RFC 8288 `nopush` attribute fragment.
pub(crate) const ATTR_NOPUSH: &str = "; nopush";

/// RFC 8288 `type="` attribute prefix.
pub(crate) const ATTR_TYPE_PREFIX: &str = "; type=\"";

/// RFC 8288 `imagesrcset="` attribute prefix.
pub(crate) const ATTR_IMAGESRCSET_PREFIX: &str = "; imagesrcset=\"";

/// RFC 8288 `imagesizes="` attribute prefix.
pub(crate) const ATTR_IMAGESIZES_PREFIX: &str = "; imagesizes=\"";

/// Trailing quote closing a quoted RFC 8288 parameter.
pub(crate) const QUOTE_STR: &str = "\"";

/// Opening angle bracket delimiting an RFC 8288 link target URI.
pub(crate) const OPEN_ANGLE: &str = "<";

/// Root path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Error message when a rule path is empty or does not begin with `/`.
pub(crate) const ERR_INVALID_PATH: &str = "early hints rule path must start with '/'";

/// Error message when a rule has zero links.
pub(crate) const ERR_EMPTY_LINKS: &str = "early hints rule must contain at least one link";

/// Error message when a rule exceeds the configured maximum links per rule.
pub(crate) const ERR_TOO_MANY_LINKS: &str = "early hints rule exceeds max_links_per_rule";

/// Error message when a link URI is empty or contains illegal/injection characters.
pub(crate) const ERR_INVALID_URI: &str = "early hints link URI is empty or contains invalid bytes";

/// Error message when a quoted parameter contains control or quote/escape characters.
pub(crate) const ERR_INVALID_PARAM: &str =
    "early hints link parameter contains control or unescaped quote bytes";

/// Error message when duplicate exact or prefix paths are registered.
pub(crate) const ERR_DUPLICATE_ROUTE: &str = "duplicate early hints route pattern";

/// Error message when `max_links_per_rule` is zero.
pub(crate) const ERR_ZERO_MAX_LINKS: &str = "early hints max_links_per_rule must be non-zero";

/// Error message when `EarlyHintsPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "early hints plugin is already initialized";

/// ASCII space threshold below which characters are control bytes.
pub(crate) const ASCII_SPACE: u8 = 0x20;

/// ASCII DEL control byte.
pub(crate) const ASCII_DEL: u8 = 0x7F;

/// ASCII `<` byte forbidden inside an RFC 8288 target URI.
pub(crate) const BYTE_LT: u8 = b'<';

/// ASCII `>` byte forbidden inside an RFC 8288 target URI.
pub(crate) const BYTE_GT: u8 = b'>';

/// ASCII `"` byte forbidden inside an unescaped quoted RFC 8288 parameter.
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII `\` byte forbidden inside an unescaped quoted RFC 8288 parameter.
pub(crate) const BYTE_BACKSLASH: u8 = b'\\';

/// Path segment separator byte `/`.
pub(crate) const BYTE_SLASH: u8 = b'/';

/// Stack lowercase scratch capacity in bytes for single-pass SIMD bot User-Agent scanning.
pub(crate) const BOT_UA_STACK_CAP: usize = 512;

/// Preformatted `Context` attributes map key for [`EARLY_HINTS_EMITTED_ATTR`].
pub(crate) const ATTR_MAP_KEY_EMITTED: &str = "External(\"early_hints.emitted_mask\")";

/// Preformatted `Context` attributes map key for [`EARLY_HINTS_MATCHED_RULE_ATTR`].
pub(crate) const ATTR_MAP_KEY_MATCHED: &str = "External(\"early_hints.matched_rule\")";

/// Preformatted `Context` attributes map key stashing a pending HTTP/1.1 `103` wire rule index.
pub(crate) const ATTR_MAP_KEY_PENDING_WIRE: &str = "External(\"early_hints.pending_wire\")";

/// ASCII uppercase `A` byte.
pub(crate) const BYTE_UPPER_A: u8 = b'A';

/// ASCII uppercase `Z` byte.
pub(crate) const BYTE_UPPER_Z: u8 = b'Z';

/// ASCII case-folding bit (`0x20`).
pub(crate) const BYTE_CASE_BIT: u8 = 0x20;

/// SWAR broadcast constant of `0x01` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant of `0x80` across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of `0x20` (ASCII space) across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of `0x7F` (ASCII DEL) across all 8 lanes.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;
