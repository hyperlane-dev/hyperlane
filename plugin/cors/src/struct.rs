use super::*;

/// User-facing configuration for [`CorsPlugin`].
#[derive(Clone, Data, Debug)]
pub struct CorsConfig {
    /// Origin matching rule controlling `Access-Control-Allow-Origin`.
    pub(crate) allow_origin: AllowOrigin,
    /// Allowed HTTP methods emitted in preflight `Access-Control-Allow-Methods`.
    pub(crate) allow_methods: Vec<String>,
    /// Allowed request headers emitted in preflight `Access-Control-Allow-Headers` (`*` or empty reflects requested headers).
    pub(crate) allow_headers: Vec<String>,
    /// Response headers exposed to browser scripts via `Access-Control-Expose-Headers`.
    pub(crate) expose_headers: Vec<String>,
    /// Whether `Access-Control-Allow-Credentials: true` is emitted.
    #[get(type(copy))]
    pub(crate) allow_credentials: bool,
    /// Optional preflight cache lifetime in seconds (`Access-Control-Max-Age`).
    #[get(type(copy))]
    pub(crate) max_age_secs: Option<u64>,
    /// Whether to answer `Access-Control-Request-Private-Network: true` with `Access-Control-Allow-Private-Network: true`.
    #[get(type(copy))]
    pub(crate) allow_private_network: bool,
}

/// Precompiled zero-allocation CORS policy stored inside [`CorsPlugin`].
#[derive(Clone, Debug)]
pub struct CompiledCors {
    /// `true` when `AllowOrigin::Any` and `!allow_credentials` (always emits `"*"`).
    pub(crate) is_any_wildcard: bool,
    /// Cached flag indicating whether `Access-Control-Allow-Credentials: true` is emitted.
    pub(crate) allow_credentials: bool,
    /// Cached flag indicating whether private-network preflight requests are approved.
    pub(crate) allow_private_network: bool,
    /// `true` when preflight `Access-Control-Allow-Headers` mirrors incoming `Access-Control-Request-Headers`.
    pub(crate) mirror_headers: bool,
    /// `true` when `Access-Control-Allow-Origin` varies by request `Origin`.
    pub(crate) vary_origin: bool,
    /// `true` when every entry in `exact_small` was pre-validated as CTL-free at compile time.
    pub(crate) exact_validated: bool,
    /// 64-bit length bitmask over `exact_small` lengths (`1 << len.min(63)`) for `O(1)` reject prefiltering.
    pub(crate) exact_len_mask: u64,
    /// 256-bit case-folded last-byte prefilter mask over `exact_small` origins.
    pub(crate) exact_last_mask: [u64; 4],
    /// Small flat slice of lowercased exact origins scanned linearly when `AllowOrigin::Exact` has `<= 8` entries.
    pub(crate) exact_small: Option<Box<[String]>>,
    /// Pre-joined `Access-Control-Expose-Headers` value (pre-validated).
    pub(crate) expose_header: Option<String>,
    /// Pre-joined `Access-Control-Allow-Methods` value (pre-validated for HTTP field-value safety).
    pub(crate) methods_header: String,
    /// Pre-joined `Access-Control-Allow-Headers` value when configured and valid (`None` otherwise).
    pub(crate) headers_header: Option<String>,
    /// Pre-formatted `Access-Control-Max-Age` value.
    pub(crate) max_age_header: Option<String>,
    /// Pre-formatted static preflight HTTP/1.1 header lines (credentials, methods, fixed headers, max-age, vary).
    pub(crate) preflight_static_lines: Box<[u8]>,
    /// Complete frozen HTTP/1.1 `204 No Content` preflight wire for static wildcard policies.
    pub(crate) frozen_wildcard_preflight: Option<Box<[u8]>>,
    /// Original configuration retained for inspection and origin matching.
    pub(crate) config: CorsConfig,
}

/// Process-wide [`CorsPlugin`] singleton holding a precompiled [`CompiledCors`] policy.
#[derive(Clone, Debug)]
pub struct CorsPlugin {
    /// Precompiled CORS header policy.
    pub(crate) compiled: CompiledCors,
}

/// Opt-in request middleware applying CORS headers and answering `OPTIONS` preflight requests.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-100)]
pub struct CorsRequestHook;

/// Opt-in response middleware guaranteeing CORS headers persist even if a route replaced headers.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-80)]
pub struct CorsResponseHook;
