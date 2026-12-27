/// Request [`Context`](hyperlane::Context) attribute key storing the [`BotAssessment`](crate::BotAssessment).
pub const ATTR_BOT_GUARD_ASSESSMENT: &str = "hyperlane_plugin_bot_guard_assessment";

/// Default tag header reporting the classified [`BotCategory`](crate::BotCategory).
pub const DEFAULT_BOT_HEADER_CATEGORY: &str = "X-Bot-Category";

/// Default tag header reporting the computed bot risk score (`0..=100`).
pub const DEFAULT_BOT_HEADER_SCORE: &str = "X-Bot-Score";

/// Default tag header reporting the hexadecimal header-anomaly bitmask (`0x00`..`0xff`).
pub const DEFAULT_BOT_HEADER_ANOMALIES: &str = "X-Bot-Anomalies";

/// Default `Content-Type` header emitted on bot rejection responses.
pub const DEFAULT_BOT_REJECT_CONTENT_TYPE: &str = "text/plain; charset=utf-8";

/// Default response body emitted on `403 Forbidden` bot blocks.
pub const DEFAULT_BOT_BLOCK_BODY: &str = "Forbidden";

/// Default response body emitted on `429 Too Many Requests` rate-anomaly blocks.
pub const DEFAULT_BOT_RATE_LIMIT_BODY: &str = "Too Many Requests";

/// Default maximum accepted `User-Agent` byte length before flagging [`ANOMALY_OVERSIZED_UA`].
pub const DEFAULT_MAX_UA_LEN: usize = 512;

/// Default risk score threshold (`0..=100`) at or above which requests are flagged or blocked.
pub const DEFAULT_RISK_THRESHOLD: u16 = 50;

/// Default behavioral rate-anomaly sliding window length in milliseconds (60 seconds).
pub const DEFAULT_RATE_WINDOW_MS: u64 = 60_000;

/// Default maximum requests per client IP within [`DEFAULT_RATE_WINDOW_MS`] (`0` disables rate tracking).
pub const DEFAULT_RATE_MAX_REQUESTS: u32 = 120;

/// Default maximum tracked client entries across all 64 rate shards.
pub const DEFAULT_MAX_TRACKED_CLIENTS: usize = 16_384;

/// Default risk weight added when `User-Agent` matches a headless automation signature.
pub const DEFAULT_WEIGHT_HEADLESS: u16 = 60;

/// Default risk weight added when `User-Agent` is missing or empty.
pub const DEFAULT_WEIGHT_MISSING_UA: u16 = 45;

/// Default risk weight added when `User-Agent` exceeds `max_ua_len`.
pub const DEFAULT_WEIGHT_OVERSIZED_UA: u16 = 35;

/// Default risk weight added when `Accept` header is absent.
pub const DEFAULT_WEIGHT_MISSING_ACCEPT: u16 = 15;

/// Default risk weight added when `Accept-Language` header is absent.
pub const DEFAULT_WEIGHT_MISSING_ACCEPT_LANGUAGE: u16 = 15;

/// Default risk weight added when a claimed modern browser lacks `Sec-Fetch-Mode` and `Sec-Fetch-Site`.
pub const DEFAULT_WEIGHT_MISSING_SEC_FETCH: u16 = 25;

/// Default risk weight added when a claimed Chromium browser lacks `Sec-CH-UA`.
pub const DEFAULT_WEIGHT_MISSING_SEC_CH_UA: u16 = 20;

/// Default risk weight added when an HTTP/1.0 request claims a modern browser `User-Agent`.
pub const DEFAULT_WEIGHT_HTTP10_BROWSER: u16 = 30;

/// Empty anomaly bitmask indicating no header or behavioral anomalies were observed.
pub const ANOMALY_NONE: u16 = 0;

/// Anomaly bit set when `User-Agent` is absent or empty.
pub const ANOMALY_MISSING_UA: u16 = 1 << 0;

/// Anomaly bit set when `User-Agent` length exceeds `max_ua_len`.
pub const ANOMALY_OVERSIZED_UA: u16 = 1 << 1;

/// Anomaly bit set when `Accept` header is absent.
pub const ANOMALY_MISSING_ACCEPT: u16 = 1 << 2;

/// Anomaly bit set when `Accept-Language` header is absent.
pub const ANOMALY_MISSING_ACCEPT_LANGUAGE: u16 = 1 << 3;

/// Anomaly bit set when a claimed modern browser omits `Sec-Fetch-Mode` and `Sec-Fetch-Site`.
pub const ANOMALY_MISSING_SEC_FETCH: u16 = 1 << 4;

/// Anomaly bit set when a claimed Chromium/Edge browser omits `Sec-CH-UA`.
pub const ANOMALY_MISSING_SEC_CH_UA: u16 = 1 << 5;

/// Anomaly bit set when an HTTP/1.0 request claims a modern browser `User-Agent`.
pub const ANOMALY_HTTP10_MODERN_BROWSER: u16 = 1 << 6;

/// Anomaly bit set when a client exceeds the behavioral rate-anomaly threshold.
pub const ANOMALY_RATE_EXCEEDED: u16 = 1 << 7;

/// HTTP method bit for `GET`.
pub const METHOD_MASK_GET: u16 = 1 << 0;

/// HTTP method bit for `POST`.
pub const METHOD_MASK_POST: u16 = 1 << 1;

/// HTTP method bit for `PUT`.
pub const METHOD_MASK_PUT: u16 = 1 << 2;

/// HTTP method bit for `DELETE`.
pub const METHOD_MASK_DELETE: u16 = 1 << 3;

/// HTTP method bit for `PATCH`.
pub const METHOD_MASK_PATCH: u16 = 1 << 4;

/// HTTP method bit for `HEAD`.
pub const METHOD_MASK_HEAD: u16 = 1 << 5;

/// HTTP method bit for `OPTIONS`.
pub const METHOD_MASK_OPTIONS: u16 = 1 << 6;

/// HTTP method bit for `CONNECT`.
pub const METHOD_MASK_CONNECT: u16 = 1 << 7;

/// HTTP method bit for `TRACE`.
pub const METHOD_MASK_TRACE: u16 = 1 << 8;

/// HTTP method bit for custom/unknown HTTP methods.
pub const METHOD_MASK_OTHER: u16 = 1 << 9;

/// HTTP method bitmask matching all HTTP methods.
pub const METHOD_MASK_ALL: u16 = 0x03FF;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Number of cache-line-aligned behavioral rate-anomaly shards.
pub(crate) const RATE_SHARD_COUNT: usize = 64;

/// Bitmask mapping a 64-bit client hash into `0..RATE_SHARD_COUNT`.
pub(crate) const RATE_SHARD_MASK: usize = RATE_SHARD_COUNT - 1;

/// Maximum exact exempt paths scanned linearly before upgrading to an `XxHash3_64` hash set.
pub(crate) const EXEMPT_SET_THRESHOLD: usize = 8;

/// Maximum map capacity eligible for zero-hash linear scan fast paths.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// DFA output code indicating no signature matched.
pub(crate) const DFA_CLASS_NONE: u8 = 0;

/// DFA output code for a verified search/social crawler signature.
pub(crate) const DFA_CLASS_VERIFIED: u8 = 1;

/// DFA output code for a headless browser or scripted automation signature.
pub(crate) const DFA_CLASS_HEADLESS: u8 = 2;

/// DFA output code for a malicious scanner or abusive scraper signature.
pub(crate) const DFA_CLASS_MALICIOUS: u8 = 3;

/// Preformatted `Context` attribute map key for [`ATTR_BOT_GUARD_ASSESSMENT`].
pub(crate) const ATTR_BOT_GUARD_ASSESSMENT_MAP_KEY: &str =
    "External(\"hyperlane_plugin_bot_guard_assessment\")";

/// Bitmask hint indicating `User-Agent` matched `mozilla/5.0` during single-pass DFA scanning.
pub(crate) const UA_HINT_MOZILLA5: u8 = 1 << 0;

/// Bitmask hint indicating `User-Agent` matched `chrome/` or `edg/` during single-pass DFA scanning.
pub(crate) const UA_HINT_CHROME_EDGE: u8 = 1 << 1;

/// Bitmask hint indicating `User-Agent` matched `firefox/` during single-pass DFA scanning.
pub(crate) const UA_HINT_FIREFOX: u8 = 1 << 2;

/// Bit shift packing the 3-bit [`UA_HINT_*`](crate) mask into each pre-multiplied DFA transition entry.
pub(crate) const DFA_HINT_SHIFT: u32 = 26;

/// Bitmask extracting the 3-bit [`UA_HINT_*`](crate) mask after shifting right by [`DFA_HINT_SHIFT`].
pub(crate) const DFA_HINT_MASK: u32 = 0x07;

/// One-hot transition flag marking a [`BotCategory::VerifiedCrawler`](crate::BotCategory::VerifiedCrawler) match.
pub(crate) const DFA_FLAG_VERIFIED: u32 = 1u32 << 29;

/// One-hot transition flag marking a [`BotCategory::HeadlessAutomation`](crate::BotCategory::HeadlessAutomation) match.
pub(crate) const DFA_FLAG_HEADLESS: u32 = 1u32 << 30;

/// One-hot transition flag marking a [`BotCategory::MaliciousBot`](crate::BotCategory::MaliciousBot) match.
pub(crate) const DFA_FLAG_MALICIOUS: u32 = 1u32 << 31;

/// Bitmask extracting the pre-multiplied state row offset from a packed DFA transition entry.
pub(crate) const DFA_STATE_OFFSET_MASK: u32 = (1u32 << DFA_HINT_SHIFT) - 1;

/// SplitMix64 mixing multiplier 1 for fast IP-to-hash mixing.
pub(crate) const IP_MIX_MUL1: u64 = 0xbf58_476d_1ce4_e5b9;

/// SplitMix64 mixing multiplier 2 for fast IP-to-hash mixing.
pub(crate) const IP_MIX_MUL2: u64 = 0x94d0_49bb_1331_11eb;

/// Precomputed decimal labels for risk scores `0..=100` eliminating division loops on tag headers.
pub(crate) const SCORE_LABELS: [&str; 101] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    "17", "18", "19", "20", "21", "22", "23", "24", "25", "26", "27", "28", "29", "30", "31", "32",
    "33", "34", "35", "36", "37", "38", "39", "40", "41", "42", "43", "44", "45", "46", "47", "48",
    "49", "50", "51", "52", "53", "54", "55", "56", "57", "58", "59", "60", "61", "62", "63", "64",
    "65", "66", "67", "68", "69", "70", "71", "72", "73", "74", "75", "76", "77", "78", "79", "80",
    "81", "82", "83", "84", "85", "86", "87", "88", "89", "90", "91", "92", "93", "94", "95", "96",
    "97", "98", "99", "100",
];

/// Maximum risk score cap (`100`).
pub(crate) const MAX_RISK_SCORE: u16 = 100;

/// Header name for Fetch Metadata `Sec-Fetch-Mode` (lowercase).
pub(crate) const HEADER_SEC_FETCH_MODE: &str = "sec-fetch-mode";

/// Header name for Fetch Metadata `Sec-Fetch-Site` (lowercase).
pub(crate) const HEADER_SEC_FETCH_SITE: &str = "sec-fetch-site";

/// Header name for Chromium Client Hints `Sec-CH-UA` (lowercase).
pub(crate) const HEADER_SEC_CH_UA: &str = "sec-ch-ua";

/// Lowercase modern browser prefix token (`mozilla/5.0`).
pub(crate) const TOKEN_MOZILLA5: &[u8] = b"mozilla/5.0";

/// Lowercase Chrome browser token (`chrome/`).
pub(crate) const TOKEN_CHROME: &[u8] = b"chrome/";

/// Lowercase Edge browser token (`edg/`).
pub(crate) const TOKEN_EDGE: &[u8] = b"edg/";

/// Lowercase Firefox browser token (`firefox/`).
pub(crate) const TOKEN_FIREFOX: &[u8] = b"firefox/";

/// Built-in verified search and social crawler `User-Agent` signatures.
pub(crate) const BUILTIN_VERIFIED_CRAWLERS: [&str; 10] = [
    "googlebot",
    "bingbot",
    "duckduckbot",
    "slurp",
    "applebot",
    "baiduspider",
    "yandexbot",
    "facebookexternalhit",
    "twitterbot",
    "linkedinbot",
];

/// Built-in malicious security scanner and aggressive scraper `User-Agent` signatures.
pub(crate) const BUILTIN_MALICIOUS_BOTS: [&str; 18] = [
    "sqlmap",
    "nikto",
    "masscan",
    "zgrab",
    "nmap",
    "nuclei",
    "acunetix",
    "nessus",
    "dirbuster",
    "gobuster",
    "wpscan",
    "scrapy",
    "semrushbot",
    "ahrefsbot",
    "mj12bot",
    "dotbot",
    "petalbot",
    "bytespider",
];

/// Built-in headless browser and HTTP scripting library `User-Agent` signatures.
pub(crate) const BUILTIN_HEADLESS_AUTOMATION: [&str; 13] = [
    "headlesschrome",
    "phantomjs",
    "selenium",
    "webdriver",
    "playwright",
    "puppeteer",
    "cypress",
    "htmlunit",
    "curl/",
    "wget/",
    "python-requests",
    "go-http-client",
    "libwww-perl",
];

/// Category header label for [`BotCategory::Standard`](crate::BotCategory::Standard).
pub(crate) const LABEL_CATEGORY_STANDARD: &str = "standard";

/// Category header label for [`BotCategory::VerifiedCrawler`](crate::BotCategory::VerifiedCrawler).
pub(crate) const LABEL_CATEGORY_VERIFIED: &str = "verified-crawler";

/// Category header label for [`BotCategory::HeadlessAutomation`](crate::BotCategory::HeadlessAutomation).
pub(crate) const LABEL_CATEGORY_HEADLESS: &str = "headless-automation";

/// Category header label for [`BotCategory::MaliciousBot`](crate::BotCategory::MaliciousBot).
pub(crate) const LABEL_CATEGORY_MALICIOUS: &str = "malicious-bot";

/// Error display prefix for invalid route paths.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid bot guard path: ";

/// Error display prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid bot guard header name: ";

/// Error display prefix for invalid HTTP header values.
pub(crate) const ERR_INVALID_HEADER_VALUE_PREFIX: &str = "invalid bot guard header value: ";

/// Error display message for invalid threshold or rate-limit parameters.
pub(crate) const ERR_INVALID_THRESHOLD: &str = "invalid bot guard risk threshold or rate config";

/// Error display message when `BotGuardPlugin::init` is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "bot guard plugin is already initialized";

/// Permitted non-alphanumeric RFC 9110 HTTP token punctuation bytes.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// Root route path constant.
pub(crate) const ROOT_PATH: &str = "/";

/// Lowercase hexadecimal digit table for stack anomaly-mask formatting.
pub(crate) const HEX_DIGITS: [u8; 16] = *b"0123456789abcdef";

/// ASCII `'0'` byte offset for stack decimal score formatting.
#[cfg(test)]
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII horizontal tab byte (`0x09`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII forward slash byte (`'/'`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII comma byte (`','`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// Prefix for formatted hexadecimal anomaly mask header values (`0x`).
pub(crate) const HEX_PREFIX_BYTES: [u8; 2] = *b"0x";

/// Bit shift packing the 40-bit monotonic millisecond window start inside `BotRateShard::fast_state`.
pub(crate) const FAST_RATE_WINDOW_SHIFT: u32 = 24;

/// 24-bit mask extracting the packed request count inside `BotRateShard::fast_state`.
pub(crate) const FAST_RATE_COUNT_MASK: u64 = 0x00FF_FFFF;

/// Exclusive upper bound on monotonic milliseconds representable in the lock-free hot slot.
pub(crate) const FAST_RATE_MAX_MS: u64 = 1u64 << 40;

/// Saturation guard bit (bit 23) preventing `fetch_add(1)` from carrying into the 40-bit timestamp field.
pub(crate) const FAST_RATE_SATURATE_BIT: u64 = 0x0080_0000;

/// Maximum request limit supported by the lock-free wait-free hot slot before mutex fallback.
pub(crate) const FAST_RATE_MAX_LIMIT: u32 = 0x007F_FFFE;
