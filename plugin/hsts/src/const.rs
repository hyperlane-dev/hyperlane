/// `Strict-Transport-Security` response header name (RFC 6797 §6.1).
pub const HSTS_HEADER: &str = "strict-transport-security";

/// `Alt-Svc` response header name (RFC 7838 §3).
pub const ALT_SVC_HEADER: &str = "alt-svc";

/// `Location` response header name for HTTP-to-HTTPS upgrade redirects.
pub const LOCATION_HEADER: &str = "location";

/// `X-Forwarded-Proto` request header inspected when `trust_proxy_headers` is enabled.
pub const X_FORWARDED_PROTO_HEADER: &str = "x-forwarded-proto";

/// RFC 7239 `Forwarded` request header inspected when `trust_proxy_headers` is enabled.
pub const FORWARDED_HEADER: &str = "forwarded";

/// Optional `Context` attribute key (`bool`) allowing callers to mark direct TLS transport state.
pub const HSTS_TLS_CONTEXT_ATTR: &str = "hsts_is_tls";

/// Standard HSTS `max-age` duration in seconds (1 year = `31_536_000` seconds).
pub const DEFAULT_HSTS_MAX_AGE_SECS: u64 = 31_536_000;

/// Preload-ready HSTS `max-age` duration in seconds (2 years = `63_072_000` seconds).
pub const PRELOAD_HSTS_MAX_AGE_SECS: u64 = 63_072_000;

/// Default RFC 7838 `Alt-Svc` `ma` lifetime in seconds (24 hours = `86_400` seconds).
pub const DEFAULT_ALT_SVC_MAX_AGE_SECS: u64 = 86_400;

/// Standard HTTPS TCP/UDP port omitted from generated `Location` URLs.
pub const DEFAULT_HTTPS_PORT: u16 = 443;

/// Internal `Context` attribute key storing a validated redirect `Location` URL for the async hook.
#[cfg(test)]
pub(crate) const HSTS_REDIRECT_TARGET_ATTR: &str = "hyperlane.hsts.redirect_target";

/// Preformatted `Context` attribute map key for [`HSTS_TLS_CONTEXT_ATTR`].
pub(crate) const HSTS_TLS_ATTR_MAP_KEY: &str = "External(\"hsts_is_tls\")";

/// Preformatted `Context` attribute map key for [`HSTS_REDIRECT_TARGET_ATTR`].
pub(crate) const HSTS_REDIRECT_TARGET_MAP_KEY: &str =
    "External(\"hyperlane.hsts.redirect_target\")";

/// Maximum map length for linear scan avoiding SipHash/XxHash3 on compact header and attribute maps.
pub(crate) const SMALL_MAP_CAP_LIMIT: usize = 16;

/// Stack buffer capacity for zero-allocation lowercase host normalization.
pub(crate) const STACK_LOWER_HOST_CAP: usize = 256;

/// Single-byte lookup table marking unsafe host bytes (control `<= 0x20`, `0x7F`, and `/ \ @ ? #`).
pub(crate) const UNSAFE_HOST_BYTE_LUT: [u8; 256] = {
    let mut lut: [u8; 256] = [0u8; 256];
    let mut i: usize = 0;
    while i <= 0x20 {
        lut[i] = 1;
        i += 1;
    }
    lut[0x7F] = 1;
    lut[b'/' as usize] = 1;
    lut[b'\\' as usize] = 1;
    lut[b'@' as usize] = 1;
    lut[b'?' as usize] = 1;
    lut[b'#' as usize] = 1;
    lut
};

/// Number of cache-line-aligned atomic telemetry stripes.
pub(crate) const TELEMETRY_STRIPE_COUNT: usize = 32;

/// Bitmask mapping a thread stripe index into `0..TELEMETRY_STRIPE_COUNT`.
pub(crate) const TELEMETRY_STRIPE_MASK: usize = TELEMETRY_STRIPE_COUNT - 1;

/// Exact-entry count threshold above which an `XxHash3_64` set replaces linear scanning.
pub(crate) const EXACT_SET_THRESHOLD: usize = 8;

/// Maximum permitted byte length of a configured or incoming HTTP host value.
pub(crate) const MAX_HOST_LEN: usize = 253;

/// Maximum permitted byte length of a configured excluded path or prefix.
pub(crate) const MAX_PATH_LEN: usize = 2048;

/// Maximum permitted byte length of a configured `Alt-Svc` header value.
pub(crate) const MAX_ALT_SVC_LEN: usize = 512;

/// Maximum permitted byte length of a generated redirect `Location` URL.
pub(crate) const MAX_REDIRECT_LOCATION_LEN: usize = 4096;

/// Stack buffer capacity for zero-allocation HTTP/1.1 redirect wire responses.
pub(crate) const STACK_WIRE_CAP: usize = 512;

/// Canonical HTTPS scheme token.
pub(crate) const SCHEME_HTTPS: &str = "https";

/// Canonical HTTPS URL scheme prefix.
pub(crate) const HTTPS_URL_PREFIX: &str = "https://";

/// RFC 7239 `Forwarded` protocol parameter prefix.
pub(crate) const FORWARDED_PROTO_PREFIX: &str = "proto=";

/// HSTS `max-age=` directive prefix.
pub(crate) const HSTS_MAX_AGE_PREFIX: &str = "max-age=";

/// HSTS `; includeSubDomains` directive suffix.
pub(crate) const HSTS_INCLUDE_SUBDOMAINS_SUFFIX: &str = "; includeSubDomains";

/// HSTS `; preload` directive suffix.
pub(crate) const HSTS_PRELOAD_SUFFIX: &str = "; preload";

/// RFC 7838 HTTP/3 `Alt-Svc` header prefix.
pub(crate) const ALT_SVC_H3_PREFIX: &str = "h3=\":";

/// RFC 7838 HTTP/3 `Alt-Svc` max-age separator.
pub(crate) const ALT_SVC_H3_MID: &str = "\"; ma=";

/// Frozen HTTP/1.1 `301 Moved Permanently` status line and `Location` header prefix.
pub(crate) const WIRE_H1_301_PREFIX: &[u8] = b"HTTP/1.1 301 Moved Permanently\r\nlocation: ";

/// Frozen HTTP/1.1 `308 Permanent Redirect` status line and `Location` header prefix.
pub(crate) const WIRE_H1_308_PREFIX: &[u8] = b"HTTP/1.1 308 Permanent Redirect\r\nlocation: ";

/// Frozen HTTP/1.1 zero-body redirect suffix.
pub(crate) const WIRE_H1_REDIRECT_SUFFIX: &[u8] = b"\r\ncontent-length: 0\r\n\r\n";

/// Default local development hosts excluded via [`crate::HstsConfig::with_default_dev_exclusions`].
pub(crate) const DEFAULT_DEV_EXCLUDED_HOSTS: [&str; 3] = ["localhost", "127.0.0.1", "[::1]"];

/// ACME HTTP-01 challenge path prefix excluded via [`crate::HstsConfig::with_acme_challenge_exclusion`].
pub(crate) const ACME_CHALLENGE_PREFIX: &str = "/.well-known/acme-challenge";

/// Root path literal.
pub(crate) const SLASH_STR: &str = "/";

/// Zero content-length value string.
pub(crate) const ZERO_STR: &str = "0";

/// ASCII space byte threshold (`0x20`) below or equal to which bytes are unsafe in host/path tokens.
pub(crate) const ASCII_SPACE_BYTE: u8 = 0x20;

/// ASCII DEL control byte (`0x7F`).
pub(crate) const ASCII_DEL_BYTE: u8 = 0x7F;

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

/// Error display message for an invalid configured host entry.
pub(crate) const ERR_INVALID_HOST: &str =
    "hsts configured host must be a valid non-empty hostname without control or delimiter bytes";

/// Error display message for an invalid configured path or prefix entry.
pub(crate) const ERR_INVALID_PATH: &str =
    "hsts configured path or prefix must start with '/' and contain no control or whitespace bytes";

/// Error display message when `https_port` is zero.
pub(crate) const ERR_INVALID_PORT: &str = "hsts https_port must be non-zero";

/// Error display message when a configured `Alt-Svc` header value is empty or unsafe.
pub(crate) const ERR_INVALID_ALT_SVC: &str =
    "hsts alt-svc value must be non-empty, bounded, and free of control bytes";

/// Error display message when `preload` is enabled without `include_sub_domains` and `max_age >= 1 year`.
pub(crate) const ERR_PRELOAD_REQUIREMENTS: &str =
    "hsts preload requires include_sub_domains=true and max_age_secs >= 31536000";

/// Error display message when [`crate::HstsPlugin::init`] is called more than once.
pub(crate) const ERR_ALREADY_INITIALIZED: &str = "hsts plugin is already initialized";

/// Debug struct label for [`crate::HstsEngine`].
pub(crate) const DEBUG_HSTS_ENGINE: &str = "HstsEngine";

/// Debug field name for `mode`.
pub(crate) const DEBUG_FIELD_MODE: &str = "mode";

/// Debug field name for `hsts_header`.
pub(crate) const DEBUG_FIELD_HSTS_HEADER: &str = "hsts_header";

/// Debug field name for `redirect_http_to_https`.
pub(crate) const DEBUG_FIELD_REDIRECT: &str = "redirect_http_to_https";
