use super::*;

/// Single cache-line-aligned per-thread telemetry counter stripe for [`CsrfMetrics`].
#[repr(align(128))]
#[derive(Debug, Default)]
pub(crate) struct CsrfMetricStripe {
    /// Requests admitted via safe HTTP method short-circuit.
    pub(crate) allowed_safe: AtomicU64,
    /// Requests admitted after valid token verification.
    pub(crate) allowed_token: AtomicU64,
    /// Requests admitted via exempt path prefix.
    pub(crate) allowed_exempt: AtomicU64,
    /// Requests blocked due to missing cookie or submitted token.
    pub(crate) blocked_missing: AtomicU64,
    /// Requests blocked due to forged, malformed, or mismatched tokens.
    pub(crate) blocked_mismatch: AtomicU64,
    /// Requests blocked due to Fetch Metadata, `Origin`, or `Referer` mismatch.
    pub(crate) blocked_origin: AtomicU64,
}

/// 32-way sharded cache-line-aligned lock-free atomic CSRF telemetry counters.
#[derive(Debug)]
pub(crate) struct CsrfMetrics {
    /// Per-thread counter stripes summed lazily during [`CsrfMetrics::snapshot`].
    pub(crate) stripes: Box<[CsrfMetricStripe; CSRF_METRIC_STRIPES]>,
}

/// Immutable point-in-time snapshot of [`CsrfPlugin`] telemetry counters.
#[derive(Clone, Copy, Data, Debug, Default, Eq, PartialEq)]
pub struct CsrfMetricsSnapshot {
    /// Requests admitted via safe HTTP method short-circuit.
    #[get(type(copy))]
    pub(crate) allowed_safe: u64,
    /// Requests admitted after valid token verification.
    #[get(type(copy))]
    pub(crate) allowed_token: u64,
    /// Requests admitted via exempt path prefix.
    #[get(type(copy))]
    pub(crate) allowed_exempt: u64,
    /// Requests blocked due to missing cookie or submitted token.
    #[get(type(copy))]
    pub(crate) blocked_missing: u64,
    /// Requests blocked due to forged, malformed, or mismatched tokens.
    #[get(type(copy))]
    pub(crate) blocked_mismatch: u64,
    /// Requests blocked due to Fetch Metadata, `Origin`, or `Referer` mismatch.
    #[get(type(copy))]
    pub(crate) blocked_origin: u64,
}

/// Precomputed SHA-256 ipad and opad midstates for zero-allocation HMAC-SHA256 verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HmacSha256Key {
    /// SHA-256 state after compressing the 64-byte `key ^ 0x36` inner pad block.
    pub(crate) ipad_state: [u32; 8],
    /// SHA-256 state after compressing the 64-byte `key ^ 0x5c` outer pad block.
    pub(crate) opad_state: [u32; 8],
}

/// Zero-sized context marker noting that `try_handle_sync` staged a rejection.
pub(crate) struct CsrfRejectPending;

/// Zero-sized context marker noting that the request already had a valid CSRF cookie.
pub(crate) struct CsrfCookieValidMarker;

/// Single-pass extracted request headers consumed during mutating CSRF evaluation.
#[derive(Default)]
pub(crate) struct CsrfRequestHeaders<'a> {
    /// Trimmed `Origin` header value, if present and non-empty.
    pub(crate) origin: Option<&'a str>,
    /// Raw `Sec-Fetch-Site` header value, if present.
    pub(crate) sec_fetch_site: Option<&'a str>,
    /// Raw `Referer` header value, if present.
    pub(crate) referer: Option<&'a str>,
    /// Raw `Host` header value, if present.
    pub(crate) host: Option<&'a str>,
    /// Raw `Cookie` header value, if present.
    pub(crate) cookie: Option<&'a str>,
    /// Raw configured CSRF token header value, if present.
    pub(crate) token_header: Option<&'a str>,
    /// Raw `Content-Type` header value, if present.
    pub(crate) content_type: Option<&'a str>,
}

/// Configuration for [`CsrfPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CsrfConfig {
    /// Master secret key material fed into HKDF-SHA256 to derive the CSRF HMAC signing key.
    pub(crate) secret: Vec<u8>,
    /// Enforcement mode (`Block` rejects failed requests; `Monitor` records outcomes only).
    #[get(type(copy))]
    pub(crate) mode: CsrfMode,
    /// HTTP methods exempt from CSRF verification.
    pub(crate) safe_methods: Vec<Method>,
    /// Explicitly trusted browser origins (for example `"https://app.example.com"`).
    pub(crate) trusted_origins: Vec<String>,
    /// Segment-bounded path prefixes exempt from CSRF verification (for example `"/webhooks"`).
    pub(crate) exempt_prefixes: Vec<String>,
    /// Cookie name storing the signed CSRF token.
    pub(crate) cookie_name: String,
    /// HTTP request header name carrying the submitted CSRF token.
    pub(crate) header_name: String,
    /// URL-encoded form field name carrying the fallback CSRF token.
    pub(crate) form_field_name: String,
    /// Enables Fetch Metadata (`Sec-Fetch-Site`) defense-in-depth checks.
    #[get(type(copy))]
    pub(crate) check_fetch_metadata: bool,
    /// Permits `Sec-Fetch-Site: same-site` when Fetch Metadata checks are enabled.
    #[get(type(copy))]
    pub(crate) allow_same_site: bool,
    /// Enables `Origin` and `Referer` header verification.
    #[get(type(copy))]
    pub(crate) check_origin: bool,
    /// Enables fallback token extraction from `application/x-www-form-urlencoded` bodies.
    #[get(type(copy))]
    pub(crate) check_form_body: bool,
    /// Automatically issues a signed CSRF `Set-Cookie` header via [`CsrfResponseHook`].
    #[get(type(copy))]
    pub(crate) auto_issue_cookie: bool,
    /// Emits `Secure` attribute on auto-issued CSRF cookies.
    #[get(type(copy))]
    pub(crate) cookie_secure: bool,
    /// Emits `HttpOnly` attribute on auto-issued CSRF cookies.
    #[get(type(copy))]
    pub(crate) cookie_http_only: bool,
    /// `SameSite` attribute policy on auto-issued CSRF cookies.
    #[get(type(copy))]
    pub(crate) cookie_same_site: CsrfSameSite,
    /// `Path` attribute on auto-issued CSRF cookies.
    pub(crate) cookie_path: String,
    /// Optional `Domain` attribute on auto-issued CSRF cookies.
    #[get(type(clone))]
    pub(crate) cookie_domain: Option<String>,
    /// Optional `Max-Age` attribute in seconds on auto-issued CSRF cookies.
    #[get(type(copy))]
    pub(crate) cookie_max_age_secs: Option<u64>,
    /// HTTP status code emitted on blocked requests.
    #[get(type(copy))]
    pub(crate) reject_status: usize,
    /// `Content-Type` header emitted on blocked requests.
    pub(crate) reject_content_type: String,
    /// Body bytes emitted on blocked requests.
    pub(crate) reject_body: Vec<u8>,
}

/// Compiled zero-allocation CSRF protection engine and process-wide singleton facade.
#[derive(Clone)]
pub struct CsrfPlugin {
    /// Bitmask of safe HTTP methods for 1-cycle short-circuiting.
    pub(crate) safe_methods_mask: u16,
    /// Pre-validated RFC 6265 validity of the configured cookie name.
    pub(crate) cookie_name_valid: bool,
    /// Whether a root `"/"` exempt prefix is configured.
    pub(crate) has_root_exempt: bool,
    /// 64-bit length mask over `trusted_origins_small` for `O(1)` reject prefiltering.
    pub(crate) trusted_origins_len_mask: u64,
    /// 256-bit prefilter mask over byte 1 of non-root exempt prefixes.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Precomputed HKDF-derived HMAC-SHA256 signing key midstates.
    pub(crate) signing_key: HmacSha256Key,
    /// Small flat slice of lowercase trusted origins scanned linearly when `len <= 8`.
    pub(crate) trusted_origins_small: Option<Arc<[String]>>,
    /// Precompiled lowercase `O(1)` trusted origin lookup table.
    pub(crate) trusted_origins_set: HashSetXxHash3_64<String>,
    /// Normalized segment-bounded exempt path prefixes.
    pub(crate) exempt_prefixes: Arc<[String]>,
    /// Lowercased CSRF request header name for `O(1)` lookup.
    pub(crate) header_lower: String,
    /// Preformatted static `Set-Cookie` attribute suffix (`; Path=/; Secure; SameSite=Lax`).
    pub(crate) set_cookie_suffix: String,
    /// Prebuilt HTTP/1.1 wire rejection response bytes.
    pub(crate) prebuilt_reject_wire: Arc<[u8]>,
    /// Cache-line-isolated lock-free telemetry counters.
    pub(crate) metrics: Arc<CsrfMetrics>,
    /// Original user configuration.
    pub(crate) config: CsrfConfig,
}

/// Monotonic nanosecond anchor avoiding per-token `SystemTime::now()` syscalls.
pub(crate) struct CsrfClockAnchor {
    /// Monotonic baseline captured at first token generation.
    pub(crate) instant: Instant,
    /// Unix epoch timestamp in nanoseconds captured at `instant`.
    pub(crate) unix_nanos: u128,
}

/// Opt-in request middleware enforcing Fetch Metadata, Origin, and constant-time CSRF token checks.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-99)]
pub struct CsrfRequestHook;

/// Opt-in response middleware issuing signed CSRF cookies when `auto_issue_cookie` is enabled.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-74)]
pub struct CsrfResponseHook;
