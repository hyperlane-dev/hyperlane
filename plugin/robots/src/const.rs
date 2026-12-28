/// Default request middleware priority for [`RobotsRequestHook`].
pub const ROBOTS_REQUEST_PRIORITY: isize = -111;

/// Default response middleware priority for [`RobotsResponseHook`].
pub const ROBOTS_RESPONSE_PRIORITY: isize = -63;

/// Default HTTP path at which the compiled `/robots.txt` document is served.
pub const DEFAULT_ROBOTS_PATH: &str = "/robots.txt";

/// Default `Cache-Control` header value emitted on `/robots.txt` responses.
pub const DEFAULT_CACHE_CONTROL: &str = "public, max-age=3600";

/// Default `403 Forbidden` plain-text body emitted when a disallowed crawler is blocked.
pub const DEFAULT_BLOCKED_BODY: &str = "Forbidden by robots.txt policy";

/// Canonical `X-Robots-Tag` response header name.
pub const HEADER_X_ROBOTS_TAG: &str = "x-robots-tag";

/// Context attribute key storing the [`RobotsDecision`] recorded by [`RobotsRequestHook`].
pub const ROBOTS_DECISION_ATTR_KEY: &str = "hyperlane.robots.decision";

/// Context attribute key storing the matched [`RobotsEvaluation`] when crawler rules are evaluated.
pub const ROBOTS_EVALUATION_ATTR_KEY: &str = "hyperlane.robots.evaluation";

/// Built-in list of AI crawler User-Agent tokens blocked by [`RobotsAiPreset::BlockAllAiCrawlers`].
pub const AI_ALL_CRAWLER_AGENTS: &[&str] = &[
    "GPTBot",
    "ChatGPT-User",
    "OAI-SearchBot",
    "ClaudeBot",
    "Claude-Web",
    "anthropic-ai",
    "CCBot",
    "Google-Extended",
    "Bytespider",
    "PerplexityBot",
    "Applebot-Extended",
    "Meta-ExternalAgent",
    "Amazonbot",
    "Diffbot",
    "cohere-ai",
];

/// Built-in list of AI training crawler User-Agent tokens blocked by [`RobotsAiPreset::BlockTrainingCrawlers`].
pub const AI_TRAINING_CRAWLER_AGENTS: &[&str] = &[
    "GPTBot",
    "ClaudeBot",
    "CCBot",
    "Google-Extended",
    "Bytespider",
    "Applebot-Extended",
    "Meta-ExternalAgent",
    "cohere-ai",
];

/// Number of cache-line-aligned atomic telemetry stripes (power of two).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Exact excluded path count threshold above which a `HashSetXxHash3_64` index is built.
pub(crate) const EXCLUDE_HASH_THRESHOLD: usize = 8;

/// Small-map capacity threshold avoiding SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAPACITY_LIMIT: usize = 16;

/// Preformatted external context attribute map key matching the pending HTTP/1.1 wire action slot.
pub(crate) const PENDING_ACTION_MAP_KEY: &str = "External(\"hyperlane.robots.pending_action\")";

/// Preformatted external context attribute map key matching [`ROBOTS_DECISION_ATTR_KEY`].
pub(crate) const ROBOTS_DECISION_MAP_KEY: &str = "External(\"hyperlane.robots.decision\")";

/// Preformatted external context attribute map key matching [`ROBOTS_EVALUATION_ATTR_KEY`].
pub(crate) const ROBOTS_EVALUATION_MAP_KEY: &str = "External(\"hyperlane.robots.evaluation\")";

/// Number of bitmask buckets in the 2-byte Teddy multi-pattern crawler prefilter (`8`).
pub(crate) const TEDDY_BUCKETS: usize = 8;

/// Low-nibble extraction mask (`0x0F`) for 16-entry SIMD Teddy lookup tables.
#[cfg(any(target_arch = "aarch64", target_feature = "ssse3"))]
pub(crate) const NIBBLE_LOW_MASK: u8 = 0x0F;

/// Maximum host override count using compact linear scan before promoting to `HashMapXxHash3_64`.
pub(crate) const SMALL_HOST_OVERRIDE_LIMIT: usize = 16;

/// `Content-Type` header value for `/robots.txt` per RFC 9309 §2.1.
pub(crate) const ROBOTS_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// `Content-Type` header value for `403 Forbidden` crawler rejections.
pub(crate) const BLOCKED_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Wildcard user-agent token (`"*"`).
pub(crate) const WILDCARD_TOKEN: &str = "*";

/// Root path constant (`"/"`).
pub(crate) const ROOT_PATH: &str = "/";

/// Robots.txt `User-agent:` field prefix.
pub(crate) const FIELD_USER_AGENT: &str = "User-agent: ";

/// Robots.txt `Allow:` field prefix.
pub(crate) const FIELD_ALLOW: &str = "Allow: ";

/// Robots.txt `Disallow:` field prefix.
pub(crate) const FIELD_DISALLOW: &str = "Disallow: ";

/// Robots.txt `Crawl-delay:` field prefix.
pub(crate) const FIELD_CRAWL_DELAY: &str = "Crawl-delay: ";

/// Robots.txt `Sitemap:` field prefix.
pub(crate) const FIELD_SITEMAP: &str = "Sitemap: ";

/// Robots.txt `Host:` field prefix.
pub(crate) const FIELD_HOST: &str = "Host: ";

/// Directive token for `noindex`.
pub(crate) const DIRECTIVE_NOINDEX: &str = "noindex";

/// Directive token for `nofollow`.
pub(crate) const DIRECTIVE_NOFOLLOW: &str = "nofollow";

/// Directive token for `noarchive`.
pub(crate) const DIRECTIVE_NOARCHIVE: &str = "noarchive";

/// Directive token for `nosnippet`.
pub(crate) const DIRECTIVE_NOSNIPPET: &str = "nosnippet";

/// Directive token for `noimageindex`.
pub(crate) const DIRECTIVE_NOIMAGEINDEX: &str = "noimageindex";

/// Directive token for `noai`.
pub(crate) const DIRECTIVE_NOAI: &str = "noai";

/// Directive token for `noimageai`.
pub(crate) const DIRECTIVE_NOIMAGEAI: &str = "noimageai";

/// Directive token for `none`.
pub(crate) const DIRECTIVE_NONE: &str = "none";

/// Directive token for `all`.
pub(crate) const DIRECTIVE_ALL: &str = "all";

/// Directive prefix for `max-snippet:`.
pub(crate) const DIRECTIVE_MAX_SNIPPET_PREFIX: &str = "max-snippet:";

/// Directive prefix for `unavailable_after:`.
pub(crate) const DIRECTIVE_UNAVAILABLE_AFTER_PREFIX: &str = "unavailable_after:";

/// Comma-space separator joining multiple `X-Robots-Tag` directives.
pub(crate) const DIRECTIVE_SEP: &str = ", ";

/// Bot-name separator prefixing user-agent-scoped `X-Robots-Tag` values (`": "`).
pub(crate) const BOT_SCOPE_SEP: &str = ": ";

/// HTTP/1.1 `200 OK` status line for frozen `/robots.txt` wire responses.
pub(crate) const WIRE_STATUS_200: &str = "HTTP/1.1 200 OK\r\n";

/// HTTP/1.1 `304 Not Modified` status line for frozen conditional responses.
pub(crate) const WIRE_STATUS_304: &str = "HTTP/1.1 304 Not Modified\r\n";

/// HTTP/1.1 `403 Forbidden` status line for frozen crawler rejection responses.
pub(crate) const WIRE_STATUS_403: &str = "HTTP/1.1 403 Forbidden\r\n";

/// HTTP/1.1 `content-type: ` header line prefix.
pub(crate) const WIRE_CONTENT_TYPE_PREFIX: &str = "content-type: ";

/// HTTP/1.1 `cache-control: ` header line prefix.
pub(crate) const WIRE_CACHE_CONTROL_PREFIX: &str = "cache-control: ";

/// HTTP/1.1 `etag: ` header line prefix.
pub(crate) const WIRE_ETAG_PREFIX: &str = "etag: ";

/// HTTP/1.1 `content-length: ` header line prefix.
pub(crate) const WIRE_CONTENT_LENGTH_PREFIX: &str = "content-length: ";

/// HTTP/1.1 `connection: keep-alive\r\n` header line.
pub(crate) const WIRE_CONNECTION_KEEP_ALIVE: &str = "connection: keep-alive\r\n";

/// HTTP/1.1 CRLF terminator.
pub(crate) const WIRE_CRLF: &str = "\r\n";

/// ASCII space byte.
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte.
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII DEL byte (`0x7F`).
pub(crate) const BYTE_DEL: u8 = 0x7F;

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII double quote byte (`'"'`).
pub(crate) const BYTE_QUOTE: u8 = b'"';

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII asterisk wildcard byte (`'*'`).
pub(crate) const BYTE_ASTERISK: u8 = b'*';

/// ASCII dollar end-anchor byte (`'$'`).
pub(crate) const BYTE_DOLLAR: u8 = b'$';

/// ASCII case-folding bit (`0x20`).
pub(crate) const ASCII_CASE_BIT: u8 = 0x20;

/// Method exclusion bit for HTTP `GET`.
pub(crate) const METHOD_BIT_GET: u16 = 1 << 0;

/// Method exclusion bit for HTTP `HEAD`.
pub(crate) const METHOD_BIT_HEAD: u16 = 1 << 1;

/// Method exclusion bit for HTTP `POST`.
pub(crate) const METHOD_BIT_POST: u16 = 1 << 2;

/// Method exclusion bit for HTTP `PUT`.
pub(crate) const METHOD_BIT_PUT: u16 = 1 << 3;

/// Method exclusion bit for HTTP `PATCH`.
pub(crate) const METHOD_BIT_PATCH: u16 = 1 << 4;

/// Method exclusion bit for HTTP `DELETE`.
pub(crate) const METHOD_BIT_DELETE: u16 = 1 << 5;

/// Method exclusion bit for HTTP `OPTIONS`.
pub(crate) const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// Method exclusion bit for any other HTTP method.
pub(crate) const METHOD_BIT_OTHER: u16 = 1 << 7;

/// Two-character lowercase hexadecimal lookup table for strong ETag formatting.
pub(crate) const HEX_PAIR_LUT: &[u8; 512] = b"000102030405060708090a0b0c0d0e0f\
101112131415161718191a1b1c1d1e1f\
202122232425262728292a2b2c2d2e2f\
303132333435363738393a3b3c3d3e3f\
404142434445464748494a4b4c4d4e4f\
505152535455565758595a5b5c5d5e5f\
606162636465666768696a6b6c6d6e6f\
707172737475767778797a7b7c7d7e7f\
808182838485868788898a8b8c8d8e8f\
909192939495969798999a9b9c9d9e9f\
a0a1a2a3a4a5a6a7a8a9aaabacadaeaf\
b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff";

/// SWAR broadcast constant with the lowest bit set in every byte lane.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast constant of ASCII space (`0x20`) across 8 byte lanes.
pub(crate) const SWAR_SPACES: u64 = 0x2020_2020_2020_2020;

/// SWAR broadcast constant of ASCII DEL (`0x7F`) across 8 byte lanes.
pub(crate) const SWAR_DEL: u64 = 0x7F7F_7F7F_7F7F_7F7F;

/// Error message when a robots group has no valid user-agent tokens.
pub(crate) const ERR_EMPTY_USER_AGENT: &str =
    "robots group must declare at least one non-empty user-agent without control characters";

/// Error message prefix when a configured path is invalid.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid robots path: ";

/// Error message prefix when a header value contains forbidden control bytes.
pub(crate) const ERR_INVALID_HEADER_PREFIX: &str = "invalid robots header value: ";

/// Error message prefix when a host name is empty or malformed.
pub(crate) const ERR_INVALID_HOST_PREFIX: &str = "invalid robots host: ";

/// Error message prefix when a sitemap URL is empty or malformed.
pub(crate) const ERR_INVALID_SITEMAP_PREFIX: &str = "invalid robots sitemap URL: ";

/// Error message prefix when an `Allow`/`Disallow` rule pattern is malformed.
pub(crate) const ERR_INVALID_RULE_PREFIX: &str = "invalid robots rule pattern: ";

/// Error message prefix when duplicate host overrides target the same normalized hostname.
pub(crate) const ERR_DUPLICATE_HOST_PREFIX: &str = "duplicate robots host override: ";

/// Error message when an `X-Robots-Tag` rule declares no directives.
pub(crate) const ERR_EMPTY_TAG_DIRECTIVES: &str =
    "X-Robots-Tag rule must specify at least one directive";

/// Error message when [`RobotsPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "robots plugin is already initialized";
