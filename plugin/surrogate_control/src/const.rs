/// W3C Edge Architecture `Surrogate-Control` response header name.
pub const SURROGATE_CONTROL_HEADER: &str = "surrogate-control";

/// W3C Edge Architecture `Surrogate-Capability` request header name.
pub const SURROGATE_CAPABILITY_HEADER: &str = "surrogate-capability";

/// Fastly/Varnish `Surrogate-Key` space-separated invalidation tag response header name.
pub const SURROGATE_KEY_HEADER: &str = "surrogate-key";

/// Cloudflare/Akamai `Cache-Tag` comma-separated invalidation tag response header name.
pub const CACHE_TAG_HEADER: &str = "cache-tag";

/// RFC 9213 `CDN-Cache-Control` response header name.
pub const CDN_CACHE_CONTROL_HEADER: &str = "cdn-cache-control";

/// Standard HTTP `Cache-Control` response header name for browser TTL overrides.
pub const CACHE_CONTROL_HEADER: &str = "cache-control";

/// Request `Context` attribute key storing parsed [`crate::SurrogateCapabilities`].
pub const SURROGATE_CAPABILITIES_ATTR: &str = "surrogate_capabilities";

/// Request `Context` attribute key storing handler-injected dynamic surrogate keys (`Vec<String>`).
pub const SURROGATE_DYNAMIC_KEYS_ATTR: &str = "surrogate_dynamic_keys";

/// Standard W3C Edge Architecture surrogate capability token (`Surrogate/1.0`).
pub const CAPABILITY_SURROGATE_1_0: &str = "Surrogate/1.0";

/// Standard W3C Edge Side Includes capability token (`ESI/1.0`).
pub const CAPABILITY_ESI_1_0: &str = "ESI/1.0";

/// Default edge TTL in seconds for [`crate::SurrogatePreset::EdgeOnly`] (`1 hour`).
pub const DEFAULT_EDGE_ONLY_MAX_AGE_SECS: u64 = 3600;

/// Default edge TTL in seconds for [`crate::SurrogatePreset::StaleEdge`] (`5 minutes`).
pub const DEFAULT_STALE_EDGE_MAX_AGE_SECS: u64 = 300;

/// Default `stale-while-revalidate` window in seconds for [`crate::SurrogatePreset::StaleEdge`] (`1 minute`).
pub const DEFAULT_STALE_WHILE_REVALIDATE_SECS: u64 = 60;

/// Default `stale-if-error` window in seconds for [`crate::SurrogatePreset::StaleEdge`] (`24 hours`).
pub const DEFAULT_STALE_IF_ERROR_SECS: u64 = 86_400;

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Exact-entry count threshold above which an `XxHash3_64` set replaces linear deduplication.
pub(crate) const DEDUP_SET_THRESHOLD: usize = 8;

/// Small-map linear scan capacity threshold avoiding SipHash probing on compact header and attribute maps.
pub(crate) const SMALL_MAP_SCAN_LIMIT: usize = 16;

/// Preformatted `Context` attribute map key for [`SURROGATE_CAPABILITIES_ATTR`].
pub(crate) const SURROGATE_CAPABILITIES_ATTR_MAP_KEY: &str = "External(\"surrogate_capabilities\")";

/// Preformatted `Context` attribute map key for [`SURROGATE_DYNAMIC_KEYS_ATTR`].
pub(crate) const SURROGATE_DYNAMIC_KEYS_ATTR_MAP_KEY: &str = "External(\"surrogate_dynamic_keys\")";

/// Maximum permitted byte length of a configured path prefix.
pub(crate) const MAX_PREFIX_LEN: usize = 2048;

/// Maximum permitted byte length of an individual `Surrogate-Key` / `Cache-Tag` token.
pub(crate) const MAX_SURROGATE_KEY_LEN: usize = 128;

/// Maximum permitted total byte length of a compiled `Surrogate-Key` or `Cache-Tag` header value.
pub(crate) const MAX_SURROGATE_KEYS_HEADER_LEN: usize = 16_384;

/// Maximum permitted byte length of an explicit `CDN-Cache-Control` or browser `Cache-Control` value.
pub(crate) const MAX_HEADER_VALUE_LEN: usize = 1024;

/// Maximum permitted byte length of an incoming `Surrogate-Capability` header value before truncation guard.
pub(crate) const MAX_CAPABILITY_HEADER_LEN: usize = 4096;

/// Maximum number of parsed device entries retained from incoming `Surrogate-Capability` headers.
pub(crate) const MAX_CAPABILITY_ENTRIES: usize = 32;

/// Maximum permitted byte length of a single capability token inside `content="..."` or `Surrogate-Capability`.
pub(crate) const MAX_CAPABILITY_TOKEN_LEN: usize = 64;

/// Lookup table for RFC 9110 default heuristically cacheable status codes (`200`, `203`, `204`, `206`, `300`, `301`, `404`, `410`).
pub(crate) const CACHEABLE_STATUS_LUT: [bool; 512] = {
    let mut lut: [bool; 512] = [false; 512];
    lut[200] = true;
    lut[203] = true;
    lut[204] = true;
    lut[206] = true;
    lut[300] = true;
    lut[301] = true;
    lut[404] = true;
    lut[410] = true;
    lut
};

/// Two-digit ASCII decimal lookup table for zero-`format!` directive serialization.
pub(crate) const DEC_PAIR_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// `Surrogate-Control` `max-age=` directive prefix.
pub(crate) const DIR_MAX_AGE_PREFIX: &str = "max-age=";

/// `Surrogate-Control` `stale-while-revalidate=` directive prefix.
pub(crate) const DIR_SWR_PREFIX: &str = "stale-while-revalidate=";

/// `Surrogate-Control` `stale-if-error=` directive prefix.
pub(crate) const DIR_SIE_PREFIX: &str = "stale-if-error=";

/// `Surrogate-Control` `no-store` directive token.
pub(crate) const DIR_NO_STORE: &str = "no-store";

/// `Surrogate-Control` `no-store-remote` directive token.
pub(crate) const DIR_NO_STORE_REMOTE: &str = "no-store-remote";

/// `Surrogate-Control` `content="` directive prefix.
pub(crate) const DIR_CONTENT_PREFIX: &str = "content=\"";

/// Browser `Cache-Control` preset value for [`crate::SurrogatePreset::Private`].
pub(crate) const PRESET_BROWSER_PRIVATE: &str = "private, no-store";

/// Browser `Cache-Control` preset value for [`crate::SurrogatePreset::EdgeOnly`].
pub(crate) const PRESET_BROWSER_NO_CACHE: &str = "no-cache";

/// Browser `Cache-Control` preset value for [`crate::SurrogatePreset::StaleEdge`].
pub(crate) const PRESET_BROWSER_STALE_EDGE: &str = "max-age=60";

/// Separator between directives inside `Surrogate-Control`.
pub(crate) const DIRECTIVE_SEP: &str = ", ";

/// Root path literal.
pub(crate) const SLASH_STR: &str = "/";

/// ASCII space byte threshold (`0x20`).
pub(crate) const ASCII_SPACE_BYTE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const ASCII_DEL_BYTE: u8 = 0x7F;

/// ASCII comma byte (`0x2C`) disallowed inside individual surrogate key tags.
pub(crate) const ASCII_COMMA_BYTE: u8 = b',';

/// ASCII double-quote byte (`0x22`) disallowed inside token and key values.
pub(crate) const ASCII_QUOTE_BYTE: u8 = b'"';

/// ASCII backslash byte (`0x5C`) disallowed inside token and key values.
pub(crate) const ASCII_BACKSLASH_BYTE: u8 = b'\\';

/// SWAR constant with the lowest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR constant with the highest bit set in every byte lane of a `u64`.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR constant repeating `0x21` across all 8 lanes of a `u64` for `<= 0x20` detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_LOW_BOUND: u64 = SWAR_LO_ONES * 0x21;

/// SWAR constant repeating `0x7F` across all 8 lanes of a `u64` for DEL detection.
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
pub(crate) const SWAR_DEL_MASK: u64 = SWAR_LO_ONES * 0x7F;

/// Error display message when a configured path rule prefix is invalid.
pub(crate) const ERR_INVALID_PREFIX: &str =
    "surrogate-control path prefix must start with '/' and contain no control or whitespace bytes";

/// Error display message when a configured surrogate key or tag is invalid or exceeds limits.
pub(crate) const ERR_INVALID_SURROGATE_KEY: &str = "surrogate-control key must be a non-empty bounded ASCII token free of control, whitespace, comma, quote, and backslash bytes";

/// Error display message when a configured capability token in `content="..."` is invalid.
pub(crate) const ERR_INVALID_CAPABILITY: &str = "surrogate-control content capability token must be non-empty, bounded, and free of control, whitespace, quote, and backslash bytes";

/// Error display message when a configured `CDN-Cache-Control` or browser `Cache-Control` value is unsafe.
pub(crate) const ERR_INVALID_HEADER_VALUE: &str =
    "surrogate-control header value must be non-empty, bounded, and free of control bytes";

/// Error display message when [`crate::SurrogateControlPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "surrogate-control plugin is already initialized";

/// Debug struct label for [`crate::SurrogateControlEngine`].
pub(crate) const DEBUG_ENGINE_NAME: &str = "SurrogateControlEngine";

/// Debug field name for compiled default `Surrogate-Control` header.
pub(crate) const DEBUG_FIELD_SURROGATE_CONTROL: &str = "default_surrogate_control";

/// Debug field name for rule count.
pub(crate) const DEBUG_FIELD_RULE_COUNT: &str = "rule_count";

/// Debug field name for downstream stripping flag.
pub(crate) const DEBUG_FIELD_STRIP_DOWNSTREAM: &str = "strip_downstream_headers";
