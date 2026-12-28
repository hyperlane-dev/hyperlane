/// Context attribute key storing the per-request [`AcceptLanguageRedirectSummary`](crate::AcceptLanguageRedirectSummary).
pub const ACCEPT_LANGUAGE_REDIRECT_ATTR: &str = "hyperlane.accept_language_redirect.summary";

/// Default cookie name storing the user's explicit locale override (`hl_lang`).
pub const DEFAULT_LOCALE_COOKIE_NAME: &str = "hl_lang";

/// Default query parameter name overriding the negotiated locale (`lang`).
pub const DEFAULT_LOCALE_QUERY_PARAM: &str = "lang";

/// Default `Max-Age` in seconds for persisted locale preference cookies (`31536000` = 1 year).
pub const DEFAULT_COOKIE_MAX_AGE_SECS: u64 = 31_536_000;

/// Diagnostic response header reporting the negotiated BCP 47 locale (`X-Negotiated-Language`).
pub const HEADER_NEGOTIATED_LANGUAGE: &str = "X-Negotiated-Language";

/// Canonical `Content-Language` response header name.
pub const HEADER_CONTENT_LANGUAGE: &str = "Content-Language";

/// Canonical `Vary` token for language negotiation (`Accept-Language`).
pub const VARY_TOKEN_ACCEPT_LANGUAGE: &str = "Accept-Language";

/// Canonical `Vary` token when cookie override negotiation is active (`Cookie`).
pub const VARY_TOKEN_COOKIE: &str = "Cookie";

/// HTTP status code for `301 Moved Permanently`.
pub const STATUS_MOVED_PERMANENTLY: usize = 301;

/// HTTP status code for `302 Found`.
pub const STATUS_FOUND: usize = 302;

/// HTTP status code for `307 Temporary Redirect`.
pub const STATUS_TEMPORARY_REDIRECT: usize = 307;

/// HTTP status code for `308 Permanent Redirect`.
pub const STATUS_PERMANENT_REDIRECT: usize = 308;

/// Internal context attribute key storing deferred async redirect instructions when `try_handle_sync` yields.
pub(crate) const PENDING_REDIRECT_ATTR: &str = "hyperlane.accept_language_redirect.pending";

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask indexing into the 32 telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Fixed-point maximum quality factor representing `q=1.000`.
pub(crate) const QUALITY_MAX: u16 = 1_000;

/// Maximum stack byte length supported for a normalized BCP 47 language tag.
pub(crate) const MAX_BCP47_TAG_LEN: usize = 32;

/// Root path constant (`/`).
pub(crate) const ROOT_PATH: &str = "/";

/// Default HTTPS scheme prefix for subdomain redirects (`https://`).
pub(crate) const DEFAULT_HTTPS_SCHEME: &str = "https";

/// Lowercase `Accept-Language` request header name (`accept-language`).
pub(crate) const HEADER_ACCEPT_LANGUAGE_LOWER: &str = "accept-language";

/// Lowercase `Cookie` request header name (`cookie`).
pub(crate) const HEADER_COOKIE_LOWER: &str = "cookie";

/// Lowercase `User-Agent` request header name (`user-agent`).
pub(crate) const HEADER_USER_AGENT_LOWER: &str = "user-agent";

/// Lowercase `Vary` response header name (`vary`).
pub(crate) const HEADER_VARY_LOWER: &str = "vary";

/// Canonical `Location` response header name (`Location`).
pub(crate) const HEADER_LOCATION: &str = "Location";

/// Canonical `Set-Cookie` response header name (`Set-Cookie`).
pub(crate) const HEADER_SET_COOKIE: &str = "Set-Cookie";

/// Default locale used by built-in enterprise presets (`en`).
pub(crate) const PRESET_LOCALE_EN: &str = "en";

/// Simplified Chinese locale used by built-in enterprise presets (`zh-Hans`).
pub(crate) const PRESET_LOCALE_ZH_HANS: &str = "zh-Hans";

/// Japanese locale used by built-in enterprise presets (`ja`).
pub(crate) const PRESET_LOCALE_JA: &str = "ja";

/// German locale used by built-in enterprise presets (`de`).
pub(crate) const PRESET_LOCALE_DE: &str = "de";

/// French locale used by built-in enterprise presets (`fr`).
pub(crate) const PRESET_LOCALE_FR: &str = "fr";

/// Default excluded API path prefix (`/api`).
pub(crate) const EXCLUDE_API: &str = "/api";

/// Default excluded assets path prefix (`/assets`).
pub(crate) const EXCLUDE_ASSETS: &str = "/assets";

/// Default excluded static path prefix (`/static`).
pub(crate) const EXCLUDE_STATIC: &str = "/static";

/// Default excluded health probe path (`/healthz`).
pub(crate) const EXCLUDE_HEALTHZ: &str = "/healthz";

/// Default excluded `robots.txt` path (`/robots.txt`).
pub(crate) const EXCLUDE_ROBOTS_TXT: &str = "/robots.txt";

/// Default excluded `sitemap.xml` path (`/sitemap.xml`).
pub(crate) const EXCLUDE_SITEMAP_XML: &str = "/sitemap.xml";

/// Default excluded favicon path (`/favicon.ico`).
pub(crate) const EXCLUDE_FAVICON: &str = "/favicon.ico";

/// Default excluded static asset file extensions skipped during redirect negotiation.
pub(crate) const DEFAULT_EXCLUDED_EXTENSIONS: [&str; 12] = [
    ".css", ".js", ".mjs", ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico", ".woff2", ".json",
    ".xml",
];

/// Default lowercase bot/crawler substrings skipped when `skip_bots` is enabled.
pub(crate) const DEFAULT_BOT_TOKENS: [&str; 8] = [
    "googlebot",
    "bingbot",
    "baiduspider",
    "duckduckbot",
    "yandex",
    "slurp",
    "gptbot",
    "claudebot",
];

/// Pre-frozen HTTP/1.1 `301 Moved Permanently` wire status line prefix.
pub(crate) const FROZEN_H11_301_LINE: &[u8] = b"HTTP/1.1 301 Moved Permanently\r\nLocation: ";

/// Pre-frozen HTTP/1.1 `302 Found` wire status line prefix.
pub(crate) const FROZEN_H11_302_LINE: &[u8] = b"HTTP/1.1 302 Found\r\nLocation: ";

/// Pre-frozen HTTP/1.1 `307 Temporary Redirect` wire status line prefix.
pub(crate) const FROZEN_H11_307_LINE: &[u8] = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: ";

/// Pre-frozen HTTP/1.1 `308 Permanent Redirect` wire status line prefix.
pub(crate) const FROZEN_H11_308_LINE: &[u8] = b"HTTP/1.1 308 Permanent Redirect\r\nLocation: ";

/// Wire header line prefix for `Content-Language`.
pub(crate) const WIRE_CONTENT_LANGUAGE_PREFIX: &[u8] = b"\r\nContent-Language: ";

/// Wire header line prefix for `Vary`.
pub(crate) const WIRE_VARY_PREFIX: &[u8] = b"\r\nVary: ";

/// Wire header line prefix for `X-Negotiated-Language`.
pub(crate) const WIRE_NEGOTIATED_LANG_PREFIX: &[u8] = b"\r\nX-Negotiated-Language: ";

/// Wire header line prefix for `Set-Cookie`.
pub(crate) const WIRE_SET_COOKIE_PREFIX: &[u8] = b"\r\nSet-Cookie: ";

/// Pre-frozen HTTP/1.1 redirect trailer for keep-alive connections (`Content-Length: 0`).
pub(crate) const WIRE_REDIRECT_KEEP_ALIVE_TAIL: &[u8] =
    b"\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n";

/// Pre-frozen HTTP/1.1 redirect trailer for close connections (`Content-Length: 0`).
pub(crate) const WIRE_REDIRECT_CLOSE_TAIL: &[u8] =
    b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

/// Combined `Vary` value emitted when both `Accept-Language` and `Cookie` influence negotiation.
pub(crate) const VARY_ACCEPT_LANG_AND_COOKIE: &str = "Accept-Language, Cookie";

/// Cookie attribute tail fragment for `Path=/; Max-Age=`.
pub(crate) const COOKIE_PATH_MAX_AGE: &str = "; Path=/; Max-Age=";

/// Cookie attribute fragment for `SameSite=Lax`.
pub(crate) const COOKIE_SAMESITE_LAX: &str = "; SameSite=Lax";

/// Cookie attribute fragment for `Secure`.
pub(crate) const COOKIE_SECURE_ATTR: &str = "; Secure";

/// Scheme separator for subdomain redirect targets (`://`).
pub(crate) const SCHEME_SEPARATOR: &str = "://";

/// Error display text for empty supported locales.
pub(crate) const ERR_EMPTY_LOCALES: &str = "supported locales list must not be empty";

/// Error display text prefix for invalid BCP 47 locale tag.
pub(crate) const ERR_INVALID_LOCALE_PREFIX: &str = "invalid BCP 47 locale tag: ";

/// Error display text prefix for duplicate locale tag.
pub(crate) const ERR_DUPLICATE_LOCALE_PREFIX: &str = "duplicate locale tag: ";

/// Error display text prefix for default locale not in supported list.
pub(crate) const ERR_DEFAULT_NOT_SUPPORTED_PREFIX: &str = "default locale not in supported list: ";

/// Error display text prefix for invalid subdomain base domain.
pub(crate) const ERR_INVALID_BASE_DOMAIN_PREFIX: &str = "invalid subdomain base domain: ";

/// Error display text prefix for invalid cookie name.
pub(crate) const ERR_INVALID_COOKIE_NAME_PREFIX: &str = "invalid locale cookie name: ";

/// Error display text prefix for invalid query parameter name.
pub(crate) const ERR_INVALID_QUERY_PARAM_PREFIX: &str = "invalid locale query param name: ";

/// Error display text prefix for invalid excluded path rule.
pub(crate) const ERR_INVALID_EXCLUDED_PATH_PREFIX: &str = "invalid excluded path rule: ";

/// Error display text when global plugin engine is already initialized.
pub(crate) const ERR_ALREADY_INITIALIZED: &str =
    "hyperlane-plugin-accept-language-redirect is already initialized";
