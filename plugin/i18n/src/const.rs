/// Request [`Context`](hyperlane::Context) attribute key storing the [`ResolvedLocale`](crate::ResolvedLocale).
pub const ATTR_I18N_LOCALE: &str = "hyperlane_plugin_i18n_locale";

/// Default BCP-47 fallback locale tag (`en`).
pub const DEFAULT_LOCALE: &str = "en";

/// Default URL query parameter inspected for explicit locale selection (`lang`).
pub const DEFAULT_QUERY_PARAM: &str = "lang";

/// Default HTTP `Cookie` name inspected for explicit locale selection (`lang`).
pub const DEFAULT_COOKIE_NAME: &str = "lang";

/// Default custom request header inspected for explicit locale selection (`x-lang`).
pub const DEFAULT_CUSTOM_HEADER: &str = "x-lang";

/// Default request header propagated downstream with the resolved BCP-47 locale tag (`x-locale`).
pub const DEFAULT_REQUEST_LOCALE_HEADER: &str = "x-locale";

/// Default request header propagated downstream with the resolved text direction (`x-locale-direction`).
pub const DEFAULT_REQUEST_DIRECTION_HEADER: &str = "x-locale-direction";

/// Default maximum `Accept-Language` header byte length inspected before marking invalid (`2048`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 2048;

/// Default maximum comma-separated `Accept-Language` ranges inspected per request (`32`).
pub const DEFAULT_MAX_HEADER_TOKENS: usize = 32;

/// Maximum RFC 9110 fixed-point quality score (`1.000` -> `1000`).
pub const MAX_QUALITY_VALUE: u16 = 1000;

/// Minimum RFC 9110 fixed-point quality score (`0.000` -> `0`).
pub const ZERO_QUALITY_VALUE: u16 = 0;

/// HTTP method bitmask flag for `GET`.
pub const METHOD_BIT_GET: u16 = 1 << 0;

/// HTTP method bitmask flag for `POST`.
pub const METHOD_BIT_POST: u16 = 1 << 1;

/// HTTP method bitmask flag for `PUT`.
pub const METHOD_BIT_PUT: u16 = 1 << 2;

/// HTTP method bitmask flag for `DELETE`.
pub const METHOD_BIT_DELETE: u16 = 1 << 3;

/// HTTP method bitmask flag for `PATCH`.
pub const METHOD_BIT_PATCH: u16 = 1 << 4;

/// HTTP method bitmask flag for `HEAD`.
pub const METHOD_BIT_HEAD: u16 = 1 << 5;

/// HTTP method bitmask flag for `OPTIONS`.
pub const METHOD_BIT_OPTIONS: u16 = 1 << 6;

/// HTTP method bitmask flag for `CONNECT`.
pub const METHOD_BIT_CONNECT: u16 = 1 << 7;

/// HTTP method bitmask flag for `TRACE`.
pub const METHOD_BIT_TRACE: u16 = 1 << 8;

/// HTTP method bitmask flag for unknown/custom HTTP methods.
pub const METHOD_BIT_OTHER: u16 = 1 << 9;

/// Number of cache-line-aligned atomic telemetry stripes (`32`).
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Exact-path exclusion count threshold switching from linear scan to `HashSetXxHash3_64`.
pub(crate) const EXCLUDE_HASH_THRESHOLD: usize = 8;

/// Maximum locale map size using a flat length-prefiltered linear table instead of `XxHash3_64`.
pub(crate) const LOCALE_SMALL_TABLE_MAX: usize = 16;

/// Maximum bucket capacity scanned linearly to avoid SipHash on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Maximum BCP-47 tag byte length accepted onto stack normalization buffers (`64`).
pub(crate) const MAX_BCP47_TAG_BYTES: usize = 64;

/// Stack buffer capacity for zero-allocation `Vary` header merging (`256`).
pub(crate) const VARY_STACK_MERGE_CAP: usize = 256;

/// Canonical `Vary` token emitted when `Accept-Language` participates in locale negotiation.
pub(crate) const VARY_ACCEPT_LANGUAGE_TOKEN: &str = "Accept-Language";

/// Separator appended when merging `Accept-Language` into an existing `Vary` header value.
pub(crate) const VARY_SEPARATOR: &str = ", ";

/// Wildcard token (`*`) indicating any language or `Vary: *`.
pub(crate) const WILDCARD_TOKEN: &str = "*";

/// Root path constant (`/`).
pub(crate) const ROOT_PATH: &str = "/";

/// Label for [`crate::LocaleSource::Query`].
pub(crate) const LABEL_SOURCE_QUERY: &str = "query";

/// Label for [`crate::LocaleSource::Cookie`].
pub(crate) const LABEL_SOURCE_COOKIE: &str = "cookie";

/// Label for [`crate::LocaleSource::Header`].
pub(crate) const LABEL_SOURCE_HEADER: &str = "header";

/// Label for [`crate::LocaleSource::AcceptLanguage`].
pub(crate) const LABEL_SOURCE_ACCEPT_LANGUAGE: &str = "accept-language";

/// Label for [`crate::LocaleSource::Default`].
pub(crate) const LABEL_SOURCE_DEFAULT: &str = "default";

/// Label for [`crate::LocaleDirection::Ltr`].
pub(crate) const LABEL_DIRECTION_LTR: &str = "ltr";

/// Label for [`crate::LocaleDirection::Rtl`].
pub(crate) const LABEL_DIRECTION_RTL: &str = "rtl";

/// Label for [`crate::LocaleMatchKind::Exact`].
pub(crate) const LABEL_MATCH_EXACT: &str = "exact";

/// Label for [`crate::LocaleMatchKind::LanguageScript`].
pub(crate) const LABEL_MATCH_LANGUAGE_SCRIPT: &str = "language-script";

/// Label for [`crate::LocaleMatchKind::LanguageRegion`].
pub(crate) const LABEL_MATCH_LANGUAGE_REGION: &str = "language-region";

/// Label for [`crate::LocaleMatchKind::BaseLanguage`].
pub(crate) const LABEL_MATCH_BASE_LANGUAGE: &str = "base-language";

/// Label for [`crate::LocaleMatchKind::Fallback`].
pub(crate) const LABEL_MATCH_FALLBACK: &str = "fallback";

/// Error diagnostic for empty supported locales list.
pub(crate) const ERR_EMPTY_SUPPORTED_LOCALES: &str =
    "i18n configuration must declare at least one supported locale";

/// Error diagnostic prefix for invalid BCP-47 locale tags.
pub(crate) const ERR_INVALID_LOCALE_TAG_PREFIX: &str = "invalid BCP-47 locale tag: ";

/// Error diagnostic prefix when default locale is missing from supported locales.
pub(crate) const ERR_DEFAULT_NOT_SUPPORTED_PREFIX: &str =
    "default locale is not present in supported locales: ";

/// Error diagnostic prefix for invalid HTTP header names.
pub(crate) const ERR_INVALID_HEADER_NAME_PREFIX: &str = "invalid HTTP header name: ";

/// Error diagnostic prefix for invalid query/cookie parameter names.
pub(crate) const ERR_INVALID_PARAM_NAME_PREFIX: &str = "invalid parameter or cookie name: ";

/// Error diagnostic prefix for invalid excluded path or prefix.
pub(crate) const ERR_INVALID_PATH_PREFIX: &str = "invalid route path or prefix: ";

/// Error diagnostic prefix for duplicate locale source precedence entries.
pub(crate) const ERR_DUPLICATE_SOURCE_PREFIX: &str = "duplicate locale source in source_order: ";

/// Error diagnostic for empty `source_order`.
pub(crate) const ERR_EMPTY_SOURCE_ORDER: &str =
    "i18n configuration must specify at least one locale resolution source";

/// Error diagnostic for zero `max_header_bytes`.
pub(crate) const ERR_INVALID_MAX_HEADER_BYTES: &str = "max_header_bytes must be greater than zero";

/// Error diagnostic for zero `max_header_tokens`.
pub(crate) const ERR_INVALID_MAX_HEADER_TOKENS: &str =
    "max_header_tokens must be greater than zero";

/// Error diagnostic when global [`crate::I18nPlugin`] is initialized more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "global I18nPlugin is already initialized";

/// Right-to-left ISO 639 primary language subtags (lowercased).
pub(crate) const RTL_LANGUAGES: [&str; 15] = [
    "ar", "arc", "ckb", "dv", "fa", "he", "iw", "ku", "nqo", "ps", "sd", "syr", "ug", "ur", "yi",
];

/// Right-to-left ISO 15924 script subtags (lowercased).
pub(crate) const RTL_SCRIPTS: [&str; 6] = ["arab", "hebr", "nkoo", "syrc", "thaa", "adlm"];

/// Extra RFC 9110 HTTP token punctuation bytes beyond ASCII alphanumerics.
pub(crate) const HTTP_TOKEN_EXTRA_BYTES: &[u8] = b"!#$%&'*+-.^_`|~";

/// ASCII comma delimiter byte (`,`).
pub(crate) const BYTE_COMMA: u8 = b',';

/// ASCII semicolon delimiter byte (`;`).
pub(crate) const BYTE_SEMICOLON: u8 = b';';

/// ASCII equals delimiter byte (`=`).
pub(crate) const BYTE_EQUALS: u8 = b'=';

/// ASCII space byte (` `).
pub(crate) const BYTE_SPACE: u8 = b' ';

/// ASCII horizontal tab byte (`\t`).
pub(crate) const BYTE_TAB: u8 = b'\t';

/// ASCII forward-slash byte (`/`).
pub(crate) const BYTE_SLASH: u8 = b'/';

/// ASCII hyphen byte (`-`).
pub(crate) const BYTE_HYPHEN: u8 = b'-';

/// ASCII underscore byte (`_`), normalized to `-` during BCP-47 parsing.
pub(crate) const BYTE_UNDERSCORE: u8 = b'_';

/// ASCII dot byte (`.`) used in RFC 9110 quality factors.
pub(crate) const BYTE_DOT: u8 = b'.';

/// ASCII digit zero (`0`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// ASCII digit one (`1`).
pub(crate) const BYTE_ONE: u8 = b'1';

/// ASCII lowercase `q`.
pub(crate) const BYTE_LOWER_Q: u8 = b'q';

/// ASCII uppercase `Q`.
pub(crate) const BYTE_UPPER_Q: u8 = b'Q';

/// ASCII opening brace (`{`) used by [`crate::I18nCatalog::format`].
pub(crate) const BYTE_OPEN_BRACE: u8 = b'{';

/// ASCII closing brace (`}`) used by [`crate::I18nCatalog::format`].
pub(crate) const BYTE_CLOSE_BRACE: u8 = b'}';

/// SWAR constant with the lowest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// Specificity rank for [`crate::LocaleMatchKind::Fallback`].
pub(crate) const RANK_FALLBACK: u8 = 0;

/// Specificity rank for [`crate::LocaleMatchKind::BaseLanguage`].
pub(crate) const RANK_BASE_LANGUAGE: u8 = 1;

/// Specificity rank for [`crate::LocaleMatchKind::LanguageRegion`].
pub(crate) const RANK_LANGUAGE_REGION: u8 = 2;

/// Specificity rank for [`crate::LocaleMatchKind::LanguageScript`].
pub(crate) const RANK_LANGUAGE_SCRIPT: u8 = 3;

/// Specificity rank for [`crate::LocaleMatchKind::Exact`].
pub(crate) const RANK_EXACT: u8 = 4;

/// Sentinel returned by [`BCP47_NORM_LUT`] for `-` and `_` subtag separators.
pub(crate) const BCP47_SEP_SENTINEL: u8 = 0x80;

/// Maximum BCP-47 subtag count tracked on the stack during `parse_bcp47_tag` (`32`).
pub(crate) const MAX_BCP47_SUBTAGS: usize = 32;

/// 256-entry branchless BCP-47 normalization LUT (`A-Z` -> `a-z`, `a-z0-9` -> self, `-`/`_` -> `0x80`, else `0`).
pub(crate) const BCP47_NORM_LUT: [u8; 256] = {
    let mut table: [u8; 256] = [0u8; 256];
    let mut idx: usize = 0;
    while idx < 256 {
        let b: u8 = idx as u8;
        if b == BYTE_HYPHEN || b == BYTE_UNDERSCORE {
            table[idx] = BCP47_SEP_SENTINEL;
        } else if b.is_ascii_alphanumeric() {
            table[idx] = b.to_ascii_lowercase();
        }
        idx += 1;
    }
    table
};
