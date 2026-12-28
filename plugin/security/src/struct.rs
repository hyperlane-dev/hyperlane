use super::*;

/// Configurable HTTP security response headers.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SecurityHeadersConfig {
    /// `Strict-Transport-Security` value.
    #[get(type(clone))]
    pub(crate) hsts: Option<String>,
    /// `Content-Security-Policy` value.
    #[get(type(clone))]
    pub(crate) content_security_policy: Option<String>,
    /// `X-Frame-Options` value.
    #[get(type(clone))]
    pub(crate) x_frame_options: Option<String>,
    /// `X-Content-Type-Options` value.
    #[get(type(clone))]
    pub(crate) x_content_type_options: Option<String>,
    /// `Referrer-Policy` value.
    #[get(type(clone))]
    pub(crate) referrer_policy: Option<String>,
    /// `Permissions-Policy` value.
    #[get(type(clone))]
    pub(crate) permissions_policy: Option<String>,
    /// `Cross-Origin-Opener-Policy` value.
    #[get(type(clone))]
    pub(crate) coop: Option<String>,
    /// `Cross-Origin-Embedder-Policy` value.
    #[get(type(clone))]
    pub(crate) coep: Option<String>,
    /// `Cross-Origin-Resource-Policy` value.
    #[get(type(clone))]
    pub(crate) corp: Option<String>,
    /// Strips `X-Powered-By` from outgoing responses when `true`.
    #[get(type(copy))]
    pub(crate) remove_powered_by: bool,
}

/// Stateless double-submit HMAC-SHA256 CSRF protection settings.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct CsrfConfig {
    /// Enables CSRF enforcement on state-changing HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Server-side HMAC-SHA256 signing secret.
    pub(crate) secret: Vec<u8>,
    /// Cookie name holding the signed CSRF token.
    pub(crate) cookie_name: String,
    /// Request header name carrying the matching CSRF token.
    pub(crate) header_name: String,
    /// Exact paths exempted from CSRF checks (for example webhook callbacks).
    pub(crate) exempt_paths: Vec<String>,
}

/// Built-in request guard limits protecting routing and handlers from malformed traffic.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct RequestGuardConfig {
    /// Maximum allowed request body length in bytes (`0` disables this plugin-level cap).
    #[get(type(copy))]
    pub(crate) max_body_bytes: usize,
    /// Maximum allowed request URI path length in bytes (`0` disables cap).
    #[get(type(copy))]
    pub(crate) max_uri_bytes: usize,
    /// Optional case-insensitive `Host` header allowlist (empty allows any host).
    pub(crate) allowed_hosts: Vec<String>,
    /// Blocks `..`, `%2e%2e`, backslashes, and NUL bytes in request paths when `true`.
    #[get(type(copy))]
    pub(crate) block_path_traversal: bool,
}

/// Unified security hardening configuration for [`SecurityPlugin`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct SecurityConfig {
    /// Outgoing HTTP security headers configuration.
    pub(crate) headers: SecurityHeadersConfig,
    /// Double-submit HMAC CSRF protection settings.
    pub(crate) csrf: CsrfConfig,
    /// Incoming request guard settings.
    pub(crate) guard: RequestGuardConfig,
}

/// Precomputed SHA-256 ipad and opad midstates for zero-allocation HMAC-SHA256 verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HmacSha256Key {
    /// SHA-256 state after compressing the 64-byte `key ^ 0x36` inner pad block.
    pub(crate) ipad_state: [u32; 8],
    /// SHA-256 state after compressing the 64-byte `key ^ 0x5c` outer pad block.
    pub(crate) opad_state: [u32; 8],
}

/// Context attribute slot storing an optional staged violation wire payload for keep-alive reuse.
pub(crate) struct SecurityRejectPending {
    /// `true` when `try_handle_sync` staged a rejection for `handle`.
    pub(crate) pending: bool,
    /// Optional pre-baked frozen HTTP/1.1 wire bytes (`None` means `ctx.get_response()` was populated).
    pub(crate) wire: Option<Arc<[u8]>>,
}

/// Process-wide [`SecurityPlugin`] singleton holding prebuilt headers, guards, and custom rules.
#[derive(Clone)]
pub struct SecurityPlugin {
    /// Source security configuration.
    pub(crate) config: SecurityConfig,
    /// Prebuilt `(header_name, header_value)` list applied without per-request allocation.
    pub(crate) compiled_headers: Arc<[(&'static str, String)]>,
    /// Extensible custom security rules evaluated on each incoming request.
    pub(crate) rules: Arc<[Arc<dyn SecurityRule>]>,
    /// Precomputed HMAC-SHA256 key states when CSRF protection is enabled.
    pub(crate) csrf_hmac_key: Option<HmacSha256Key>,
    /// Lowercased CSRF request header name for O(1) borrowed map lookup.
    pub(crate) csrf_header_lower: String,
    /// Pre-validated RFC 6265 validity of the configured CSRF cookie name.
    pub(crate) csrf_cookie_name_valid: bool,
    /// Cached flag indicating whether `X-Powered-By` should be removed from outgoing responses.
    pub(crate) remove_powered_by: bool,
    /// Precompiled lowercase `O(1)` host allowlist used when `allowed_hosts.len() > HASH_LOOKUP_THRESHOLD`.
    pub(crate) allowed_hosts_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit case-folded prefilter mask over byte 0 of allowed hosts.
    pub(crate) allowed_host_mask: [u64; 4],
    /// 64-bit length bitmask over allowed host byte lengths `0..64`.
    pub(crate) allowed_host_len_mask: u64,
    /// Minimum byte length among allowed hosts.
    pub(crate) min_allowed_host_len: usize,
    /// Maximum byte length among allowed hosts.
    pub(crate) max_allowed_host_len: usize,
    /// Precompiled `O(1)` CSRF exempt path set used when `exempt_paths.len() > HASH_LOOKUP_THRESHOLD`.
    pub(crate) csrf_exempt_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit prefilter mask over byte 1 of CSRF exempt paths with length >= 2.
    pub(crate) csrf_exempt_mask: [u64; 4],
    /// 64-bit length bitmask over CSRF exempt path byte lengths `0..64`.
    pub(crate) csrf_exempt_len_mask: u64,
    /// Minimum byte length among CSRF exempt paths.
    pub(crate) min_csrf_exempt_len: usize,
    /// Maximum byte length among CSRF exempt paths.
    pub(crate) max_csrf_exempt_len: usize,
    /// Pre-baked frozen HTTP/1.1 `400 Bad Request` violation wire bytes with security headers.
    pub(crate) wire_reject_400: Arc<[u8]>,
    /// Pre-baked frozen HTTP/1.1 `403 Forbidden` violation wire bytes with security headers.
    pub(crate) wire_reject_403: Arc<[u8]>,
    /// Pre-baked frozen HTTP/1.1 `413 Payload Too Large` violation wire bytes with security headers.
    pub(crate) wire_reject_413: Arc<[u8]>,
    /// Pre-baked frozen HTTP/1.1 `414 URI Too Long` violation wire bytes with security headers.
    pub(crate) wire_reject_414: Arc<[u8]>,
}

/// Opt-in request middleware enforcing guards, CSRF checks, custom rules, and applying security headers.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-105)]
pub struct SecurityRequestHook;

/// Opt-in response middleware guaranteeing security headers and stripping `X-Powered-By`.
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::response_middleware(-75)]
pub struct SecurityResponseHook;

/// Borrowed `Host`, CSRF header, and `Cookie` slices extracted in a single pass on small maps.
#[derive(Clone, Copy, Default)]
pub(crate) struct ScannedSecurityHeaders<'a> {
    /// Borrowed last `Host` header value, if requested and present.
    pub(crate) host: Option<&'a str>,
    /// Borrowed last CSRF request header value, if requested and present.
    pub(crate) csrf_header: Option<&'a str>,
    /// Borrowed last `Cookie` header value, if requested and present.
    pub(crate) cookie: Option<&'a str>,
}
