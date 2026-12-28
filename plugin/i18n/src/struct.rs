use super::*;

/// Top-level configuration compiled into an immutable [`I18nEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct I18nConfig {
    /// Operating mode (`Enforce` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: I18nMode,
    /// Ordered list of supported BCP-47 locale tags (for example `["en-US", "zh-Hans-CN", "ar-SA"]`).
    pub(crate) supported_locales: Vec<String>,
    /// Default fallback BCP-47 locale tag (must match an entry in `supported_locales`).
    pub(crate) default_locale: String,
    /// Ordered precedence of locale resolution sources evaluated before falling back to `default_locale`.
    pub(crate) source_order: Vec<LocaleSource>,
    /// URL query parameter name inspected when [`LocaleSource::Query`] is active (default `"lang"`).
    pub(crate) query_param: String,
    /// HTTP `Cookie` name inspected when [`LocaleSource::Cookie`] is active (default `"lang"`).
    pub(crate) cookie_name: String,
    /// Custom HTTP request header inspected when [`LocaleSource::Header`] is active (default `"x-lang"`).
    pub(crate) custom_header: String,
    /// Whether `Enforce` mode stamps `request_locale_header` and `request_direction_header` onto incoming requests.
    #[get(type(copy))]
    pub(crate) propagate_request_headers: bool,
    /// Request header name receiving the resolved BCP-47 locale tag (default `"x-locale"`).
    pub(crate) request_locale_header: String,
    /// Request header name receiving the resolved text direction (`ltr` or `rtl`, default `"x-locale-direction"`).
    pub(crate) request_direction_header: String,
    /// Whether `Enforce` mode sets `Content-Language` on responses when not already set (default `true`).
    #[get(type(copy))]
    pub(crate) set_content_language: bool,
    /// Whether `Enforce` mode merges `Vary: Accept-Language` on responses (default `true`).
    #[get(type(copy))]
    pub(crate) inject_vary: bool,
    /// Maximum `Accept-Language` header byte length inspected before counting as invalid (default `2048`).
    #[get(type(copy))]
    pub(crate) max_header_bytes: usize,
    /// Maximum comma-separated `Accept-Language` ranges scanned per request (default `32`).
    #[get(type(copy))]
    pub(crate) max_header_tokens: usize,
    /// Exact request paths excluded from locale resolution.
    pub(crate) excluded_paths: Vec<String>,
    /// Segment-bounded path prefixes excluded from locale resolution.
    pub(crate) excluded_prefixes: Vec<String>,
    /// HTTP methods excluded from locale resolution.
    pub(crate) excluded_methods: Vec<Method>,
}

/// Resolved BCP-47 locale metadata stored in [`Context`] and returned by [`I18nEngine`].
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct ResolvedLocale {
    /// Canonical BCP-47 locale tag (for example `"en-US"` or `"zh-Hans-CN"`).
    pub(crate) tag: String,
    /// Lowercased ISO 639 primary language subtag (for example `"en"` or `"zh"`).
    pub(crate) language: String,
    /// Optional title-cased ISO 15924 script subtag (for example `Some("Hans")`).
    pub(crate) script: Option<String>,
    /// Optional uppercased ISO 3166-1 / UN M.49 region subtag (for example `Some("CN")`).
    pub(crate) region: Option<String>,
    /// Text direction (`Ltr` or `Rtl`) inferred from script and primary language.
    #[get(type(copy))]
    pub(crate) direction: LocaleDirection,
    /// Source that resolved this locale (`Query`, `Cookie`, `Header`, `AcceptLanguage`, or `Default`).
    #[get(type(copy))]
    pub(crate) source: LocaleSource,
    /// Specificity tier at which the locale matched (`Exact`, `LanguageScript`, `LanguageRegion`, `BaseLanguage`, or `Fallback`).
    #[get(type(copy))]
    pub(crate) match_kind: LocaleMatchKind,
    /// Fixed-point RFC 9110 quality score (`0..=1000`, `1000` for non-`Accept-Language` sources).
    #[get(type(copy))]
    pub(crate) quality: u16,
}

/// Point-in-time aggregated telemetry snapshot across all 32 cache-line-aligned atomic stripes.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct I18nMetricsSnapshot {
    /// Total requests evaluated by the engine.
    #[get(type(copy))]
    pub(crate) evaluated: u64,
    /// Requests resolved via [`LocaleSource::Query`].
    #[get(type(copy))]
    pub(crate) resolved_query: u64,
    /// Requests resolved via [`LocaleSource::Cookie`].
    #[get(type(copy))]
    pub(crate) resolved_cookie: u64,
    /// Requests resolved via [`LocaleSource::Header`].
    #[get(type(copy))]
    pub(crate) resolved_header: u64,
    /// Requests resolved via [`LocaleSource::AcceptLanguage`].
    #[get(type(copy))]
    pub(crate) resolved_accept_language: u64,
    /// Requests resolved via [`LocaleSource::Default`] fallback.
    #[get(type(copy))]
    pub(crate) resolved_default: u64,
    /// Requests skipped due to path, prefix, or method exclusions.
    #[get(type(copy))]
    pub(crate) skipped: u64,
    /// Requests carrying an oversized or malformed `Accept-Language` header.
    #[get(type(copy))]
    pub(crate) invalid_headers: u64,
    /// Responses enriched with `Content-Language` and/or `Vary: Accept-Language`.
    #[get(type(copy))]
    pub(crate) response_headers_applied: u64,
}

/// Builder constructing an immutable pre-compiled [`I18nCatalog`] for zero-copy message lookup.
#[derive(Clone, Debug)]
pub struct I18nCatalogBuilder {
    /// Fallback BCP-47 locale tag used when no narrower locale entry contains the requested key.
    pub(crate) default_locale: String,
    /// Staged `(locale_tag, key, message)` entries compiled on [`I18nCatalogBuilder::build`].
    pub(crate) entries: Vec<(String, String, String)>,
}

/// Compiled locale entry stored inside [`I18nCatalogInner`].
pub(crate) struct CompiledCatalogLocale {
    /// Zero-copy `key -> localized message` map for this locale.
    pub(crate) messages: HashMapXxHash3_64<String, String>,
    /// Precomputed ordered fallback chain indices (`[self, lang-script?, lang-region?, base-lang?, default]`).
    pub(crate) fallback_chain: Box<[usize]>,
}

/// Flat canonical-tag entry used for fast small-table lookup in [`I18nCatalog`].
pub(crate) struct CanonicalLocaleEntry {
    /// Canonical BCP-47 locale tag.
    pub(crate) canonical: Box<str>,
    /// Locale index into `I18nCatalogInner::locales`.
    pub(crate) idx: usize,
}

/// Shared immutable state backing [`I18nCatalog`].
pub(crate) struct I18nCatalogInner {
    /// Compiled per-locale message tables and precomputed fallback chains.
    pub(crate) locales: Box<[CompiledCatalogLocale]>,
    /// Flat canonical-cased lookup bypassing stack normalization when `locales.len() <= LOCALE_SMALL_TABLE_MAX`.
    pub(crate) canonical_small: Box<[CanonicalLocaleEntry]>,
    /// `O(1)` exact lowercased BCP-47 tag lookup (`lowercased_tag -> locale_idx`).
    pub(crate) exact_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased `language-script` lookup (`lang-script -> locale_idx`).
    pub(crate) lang_script_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased `language-region` lookup (`lang-region -> locale_idx`).
    pub(crate) lang_region_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased primary `language` lookup (`lang -> locale_idx`).
    pub(crate) base_lang_map: HashMapXxHash3_64<String, usize>,
    /// Index of the configured default fallback locale inside `locales`.
    pub(crate) default_idx: usize,
}

/// Pre-compiled thread-safe localized message catalog supporting zero-copy fallback lookups and template formatting.
#[derive(Clone)]
pub struct I18nCatalog {
    /// Shared immutable compiled catalog state.
    pub(crate) inner: Arc<I18nCatalogInner>,
}

/// Parsed BCP-47 tag subcomponents normalized to canonical casing.
pub(crate) struct ParsedBcp47 {
    /// Canonical formatted BCP-47 tag (for example `"zh-Hans-CN"`).
    pub(crate) canonical: String,
    /// Lowercased full tag used for `O(1)` exact lookups (for example `"zh-hans-cn"`).
    pub(crate) lower: String,
    /// Lowercased primary language subtag (for example `"zh"`).
    pub(crate) language: String,
    /// Optional title-cased script subtag (for example `Some("Hans")`).
    pub(crate) script: Option<String>,
    /// Optional uppercased region subtag (for example `Some("CN")`).
    pub(crate) region: Option<String>,
    /// Optional lowercased `language-script` lookup key (for example `Some("zh-hans")`).
    pub(crate) lang_script_key: Option<String>,
    /// Optional lowercased `language-region` lookup key (for example `Some("zh-cn")`).
    pub(crate) lang_region_key: Option<String>,
    /// Auto-detected writing direction (`Ltr` or `Rtl`).
    pub(crate) direction: LocaleDirection,
}

/// Pre-compiled supported locale record stored in [`I18nEngineInner`].
pub(crate) struct CompiledLocale {
    /// Canonical BCP-47 tag (also reused as the frozen `Content-Language` value).
    pub(crate) canonical: String,
    /// Lowercased primary language subtag.
    pub(crate) language: String,
    /// Optional title-cased script subtag.
    pub(crate) script: Option<String>,
    /// Optional uppercased region subtag.
    pub(crate) region: Option<String>,
    /// Auto-detected writing direction (`Ltr` or `Rtl`).
    pub(crate) direction: LocaleDirection,
    /// Pre-cached `Arc<ResolvedLocale>` for `(AcceptLanguage, Exact, 1000)` fast path.
    pub(crate) arc_al_exact: ArcAnySendSync,
    /// Pre-cached `Arc<ResolvedLocale>` for `(AcceptLanguage, BaseLanguage, 1000)` fast path.
    pub(crate) arc_al_base: ArcAnySendSync,
    /// Pre-cached `Arc<ResolvedLocale>` for `(Query, Exact, 1000)` fast path.
    pub(crate) arc_query_exact: ArcAnySendSync,
    /// Pre-cached `Arc<ResolvedLocale>` for `(Cookie, Exact, 1000)` fast path.
    pub(crate) arc_cookie_exact: ArcAnySendSync,
    /// Pre-cached `Arc<ResolvedLocale>` for `(Header, Exact, 1000)` fast path.
    pub(crate) arc_header_exact: ArcAnySendSync,
    /// Pre-cached `Arc<ResolvedLocale>` for `(Default, Fallback, 1000)` fast path.
    pub(crate) arc_default: ArcAnySendSync,
}

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct I18nTelemetryStripe {
    /// Total evaluated requests.
    pub(crate) evaluated: AtomicU64,
    /// Resolved via query parameter.
    pub(crate) resolved_query: AtomicU64,
    /// Resolved via cookie.
    pub(crate) resolved_cookie: AtomicU64,
    /// Resolved via custom header.
    pub(crate) resolved_header: AtomicU64,
    /// Resolved via `Accept-Language`.
    pub(crate) resolved_accept_language: AtomicU64,
    /// Resolved via default fallback.
    pub(crate) resolved_default: AtomicU64,
    /// Skipped requests.
    pub(crate) skipped: AtomicU64,
    /// Invalid or oversized `Accept-Language` headers.
    pub(crate) invalid_headers: AtomicU64,
    /// Responses enriched with `Content-Language` / `Vary`.
    pub(crate) response_headers_applied: AtomicU64,
}

/// Flat exact-match locale entry bypassing hash lookup on small locale tables.
pub(crate) struct SmallExactLocale {
    /// Canonical BCP-47 locale tag.
    pub(crate) canonical: Box<str>,
    /// Lowercased BCP-47 locale tag.
    pub(crate) lower: Box<str>,
    /// Locale index into `I18nEngineInner::locales`.
    pub(crate) idx: usize,
}

/// Shared immutable compiled state backing [`I18nEngine`].
pub(crate) struct I18nEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: I18nMode,
    /// Compiled supported locales in preference order.
    pub(crate) locales: Box<[CompiledLocale]>,
    /// Flat exact-match slice bypassing hash lookups when `locales.len() <= LOCALE_SMALL_TABLE_MAX`.
    pub(crate) exact_small: Box<[SmallExactLocale]>,
    /// Index of the default fallback locale in `locales`.
    pub(crate) default_idx: usize,
    /// `O(1)` exact lowercased BCP-47 tag lookup (`lowercased_tag -> locale_idx`).
    pub(crate) exact_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased `language-script` lookup (`lang-script -> locale_idx`).
    pub(crate) lang_script_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased `language-region` lookup (`lang-region -> locale_idx`).
    pub(crate) lang_region_map: HashMapXxHash3_64<String, usize>,
    /// `O(1)` lowercased primary `language` lookup (`lang -> locale_idx`).
    pub(crate) base_lang_map: HashMapXxHash3_64<String, usize>,
    /// Compiled ordered source precedence chain.
    pub(crate) source_order: Box<[LocaleSource]>,
    /// Query parameter name.
    pub(crate) query_param: String,
    /// Cookie name.
    pub(crate) cookie_name: String,
    /// Lowercased custom request header name.
    pub(crate) custom_header: String,
    /// Whether `Enforce` mode propagates `request_locale_header` and `request_direction_header`.
    pub(crate) propagate_request_headers: bool,
    /// Lowercased request header name for the resolved locale tag.
    pub(crate) request_locale_header: String,
    /// Lowercased request header name for the resolved writing direction.
    pub(crate) request_direction_header: String,
    /// Whether `Enforce` mode sets `Content-Language` when absent.
    pub(crate) set_content_language: bool,
    /// Whether `Enforce` mode merges `Vary: Accept-Language`.
    pub(crate) inject_vary: bool,
    /// Maximum `Accept-Language` header byte length inspected.
    pub(crate) max_header_bytes: usize,
    /// Maximum `Accept-Language` ranges scanned per request.
    pub(crate) max_header_tokens: usize,
    /// Bitmask of excluded HTTP methods for `O(1)` bit-test.
    pub(crate) excluded_methods_mask: u16,
    /// Small linear list of excluded exact paths (`<= EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_small: Box<[String]>,
    /// Hash set of excluded exact paths (`> EXCLUDE_HASH_THRESHOLD`).
    pub(crate) excluded_paths_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of non-root exact excluded paths.
    pub(crate) excluded_path_mask: [u64; 4],
    /// 64-bit saturating length bitmask over exact excluded paths.
    pub(crate) excluded_path_len_mask: u64,
    /// Minimum exact excluded path byte length.
    pub(crate) excluded_path_min_len: usize,
    /// Maximum exact excluded path byte length.
    pub(crate) excluded_path_max_len: usize,
    /// Whether root `"/"` is in exact excluded paths.
    pub(crate) excluded_path_has_root: bool,
    /// Normalized segment-bounded excluded path prefixes.
    pub(crate) excluded_prefixes: Box<[String]>,
    /// 256-bit prefilter mask over byte 1 of non-root excluded prefixes.
    pub(crate) excluded_prefix_mask: [u64; 4],
    /// Minimum non-root excluded prefix byte length.
    pub(crate) excluded_prefix_min_len: usize,
    /// Whether root `"/"` is in excluded prefixes.
    pub(crate) excluded_prefix_has_root: bool,
    /// Precomputed flag indicating whether any exclusion is configured.
    pub(crate) has_exclusions: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[I18nTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}

/// Thread-safe cloneable handle to a compiled zero-allocation BCP-47 locale negotiation engine.
#[derive(Clone)]
pub struct I18nEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<I18nEngineInner>,
}

/// Zero-sized namespace exposing [`I18nPlugin`] compilation, lifecycle, context access, and telemetry APIs.
pub struct I18nPlugin;

/// Opt-in request middleware automatically registered at priority `-84` for RFC 4647 / BCP 47 locale resolution.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-84)]
pub struct I18nRequestHook;

/// Opt-in response middleware automatically registered at priority `-59` emitting `Content-Language` and `Vary: Accept-Language`.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-59)]
pub struct I18nResponseHook;
