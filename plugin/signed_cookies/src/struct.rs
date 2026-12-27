use super::*;

/// Single HMAC-SHA256 signing or verification key entry for zero-downtime key rotation.
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SigningKeyConfig {
    /// Unique key identifier (`kid`) embedded in signed cookie envelopes (`[A-Za-z0-9_-]`, `1..=32` bytes).
    pub(crate) kid: String,
    /// Raw HMAC-SHA256 secret key material (at least [`MIN_SECRET_KEY_BYTES`] bytes).
    pub(crate) secret: Vec<u8>,
    /// Optional per-key maximum signature age override in seconds.
    #[get(type(copy))]
    pub(crate) max_age_secs: Option<u64>,
}

/// Declarative configuration compiled into an immutable [`SignedCookiesEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SignedCookiesConfig {
    /// Operating mode ([`SignedCookiesMode::Enforce`] or [`SignedCookiesMode::Monitor`]).
    #[get(type(copy))]
    pub(crate) mode: SignedCookiesMode,
    /// Action applied when a governed incoming cookie fails verification or expires.
    #[get(type(copy))]
    pub(crate) tamper_policy: TamperPolicy,
    /// Selection scope determining which cookie names are governed.
    pub(crate) scope: CookieScope,
    /// RFC 6265bis `__Host-`/`__Secure-` prefix invariant policy on outgoing `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) prefix_enforcement: PrefixEnforcement,
    /// Key identifier (`kid`) used for signing new and rotated cookies.
    pub(crate) active_kid: String,
    /// Full key ring containing the active signing key and zero or more retired verification keys.
    pub(crate) keys: Vec<SigningKeyConfig>,
    /// Optional global maximum signature age in seconds (`None` disables timestamp expiration).
    #[get(type(copy))]
    pub(crate) max_age_secs: Option<u64>,
    /// Clock-skew leeway in seconds applied when validating signed cookie timestamps.
    #[get(type(copy))]
    pub(crate) clock_skew_secs: u64,
    /// Whether verified governed cookies are unwrapped to plain values inside the forwarded `Cookie` header.
    #[get(type(copy))]
    pub(crate) unwrap_verified_cookies: bool,
    /// Whether cookies verified by a retired key are transparently re-signed onto outgoing `Set-Cookie` headers.
    #[get(type(copy))]
    pub(crate) auto_rotate_on_response: bool,
    /// Whether to attach `X-Signed-Cookies-Verified` and `X-Signed-Cookies-Rotated` request headers.
    #[get(type(copy))]
    pub(crate) forward_headers: bool,
    /// Default `Set-Cookie` attributes applied when emitting transparently rotated cookies.
    pub(crate) rotation_cookie_attributes: String,
    /// Exact request paths bypassed without cookie verification or signing.
    pub(crate) exclude_paths: Vec<String>,
    /// Segment-bounded path prefixes bypassed without cookie verification or signing.
    pub(crate) exclude_prefixes: Vec<String>,
}

/// Verified governed cookie extracted from an incoming request.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct VerifiedCookie {
    /// Cookie name.
    pub(crate) name: String,
    /// Verified plain cookie value.
    pub(crate) value: String,
    /// Key identifier (`kid`) that signed this cookie.
    pub(crate) kid: String,
    /// Unix epoch timestamp in seconds when the signature was created.
    #[get(type(copy))]
    pub(crate) issued_at: u64,
    /// `true` when verified with a non-active key and scheduled for transparent response rotation.
    #[get(type(copy))]
    pub(crate) rotation_needed: bool,
}

/// Governed cookie that failed verification on an incoming request.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct RejectedCookie {
    /// Cookie name.
    pub(crate) name: String,
    /// Failure classification (`Tampered`, `Expired`, `UnknownKey`, or `Malformed`).
    #[get(type(copy))]
    pub(crate) status: CookieVerifyStatus,
}

/// Per-request verification summary attached to [`Context`] under [`ATTR_SIGNED_COOKIES_REPORT`].
#[derive(Clone, Debug, Default, Eq, Getter, PartialEq)]
pub struct SignedCookiesReport {
    /// Governed cookies that passed HMAC-SHA256 and expiration verification.
    pub(crate) verified: Vec<VerifiedCookie>,
    /// Governed cookies that failed verification.
    pub(crate) rejected: Vec<RejectedCookie>,
    /// `true` when at least one verified cookie used a retired key and requires transparent rotation.
    #[get(type(copy))]
    pub(crate) has_rotation_needed: bool,
}

/// Point-in-time aggregated telemetry snapshot reported by [`SignedCookiesEngine::metrics`] and [`SignedCookiesPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SignedCookiesMetricsSnapshot {
    /// Total governed incoming cookies that passed verification.
    #[get(type(copy))]
    pub(crate) verified: u64,
    /// Total outgoing `Set-Cookie` headers signed with the active key.
    #[get(type(copy))]
    pub(crate) signed: u64,
    /// Total cookies transparently re-signed from a retired key onto the active key.
    #[get(type(copy))]
    pub(crate) rotated: u64,
    /// Total governed incoming cookies rejected due to tampering, unknown key, or malformed envelope.
    #[get(type(copy))]
    pub(crate) tampered: u64,
    /// Total governed incoming cookies rejected due to timestamp expiration.
    #[get(type(copy))]
    pub(crate) expired: u64,
    /// Total requests bypassed due to missing cookies or excluded paths.
    #[get(type(copy))]
    pub(crate) skipped: u64,
}

/// Thread-safe cloneable handle to a compiled RFC 6265bis signed-cookie engine.
#[derive(Clone)]
pub struct SignedCookiesEngine {
    /// Shared immutable compiled engine state.
    pub(crate) inner: Arc<SignedCookiesEngineInner>,
}

/// Process-wide lifecycle controller for [`SignedCookiesRequestHook`] and [`SignedCookiesResponseHook`].
pub struct SignedCookiesPlugin;

/// Opt-in request middleware [`ServerHook`] registered at priority `-94` (after rate limiting at `-95` and before auth at `-90` / session at `-85`).
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-94)]
pub struct SignedCookiesRequestHook;

/// Opt-in response middleware [`ServerHook`] registered at priority `-69` (after session at `-70` and before canary at `-68` / cache at `-65`).
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-69)]
pub struct SignedCookiesResponseHook;

/// Pure-Rust FIPS 180-4 streaming SHA-256 hash state.
#[derive(Clone)]
pub(crate) struct Sha256State {
    /// Current 256-bit state words (`H0..H7`).
    pub(crate) state: [u32; 8],
    /// Partial 64-byte input block buffer.
    pub(crate) buf: [u8; 64],
    /// Active byte count in `buf` (`0..64`).
    pub(crate) buf_len: usize,
    /// Total absorbed byte count.
    pub(crate) total_bytes: u64,
}

/// Precomputed HMAC-SHA256 signing key holding ipad and opad compression midstates.
pub(crate) struct CompiledSigningKey {
    /// Key identifier (`kid`).
    pub(crate) kid: String,
    /// Pre-formatted ASCII prefix `"v1.<kid>."` used as the leading MAC input bytes.
    pub(crate) prefix_bytes: Box<[u8]>,
    /// Precomputed SHA-256 state after absorbing `key XOR 0x36`.
    pub(crate) ipad_state: [u32; 8],
    /// Precomputed SHA-256 state after absorbing `key XOR 0x5c`.
    pub(crate) opad_state: [u32; 8],
    /// Optional per-key maximum age override in seconds.
    pub(crate) max_age_secs: Option<u64>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across worker threads.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SignedCookiesTelemetryStripe {
    /// Verified incoming cookies counter.
    pub(crate) verified: AtomicU64,
    /// Signed outgoing `Set-Cookie` counter.
    pub(crate) signed: AtomicU64,
    /// Transparently rotated cookies counter.
    pub(crate) rotated: AtomicU64,
    /// Tampered / malformed / unknown-key cookies counter.
    pub(crate) tampered: AtomicU64,
    /// Expired cookies counter.
    pub(crate) expired: AtomicU64,
    /// Skipped requests counter.
    pub(crate) skipped: AtomicU64,
}

/// Monotonic wall-clock anchor pairing an [`Instant`] with its Unix epoch timestamp.
pub(crate) struct SignedCookiesClockAnchor {
    /// Monotonic origin instant.
    pub(crate) instant: Instant,
    /// Unix epoch seconds captured at `instant`.
    pub(crate) unix_secs: u64,
}

/// Immutable compiled signed-cookie engine state shared across worker threads via [`Arc`].
pub(crate) struct SignedCookiesEngineInner {
    /// Operating mode (`Enforce` or `Monitor`).
    pub(crate) mode: SignedCookiesMode,
    /// Tamper policy (`StripTampered`, `Reject400`, or `Monitor`).
    pub(crate) tamper_policy: TamperPolicy,
    /// Cookie selection scope.
    pub(crate) scope: CookieScope,
    /// 256-bit first-byte mask prefiltering `CookieScope` allow/deny/prefix entries.
    pub(crate) scope_first_mask: [u64; 4],
    /// 64-bit length mask prefiltering `CookieScope::AllowList` / `DenyList` entries.
    pub(crate) scope_len_mask: u64,
    /// Minimum length across `CookieScope::Prefixes` entries.
    pub(crate) scope_min_len: usize,
    /// Optional `XxHash3_64` set for large `AllowList` / `DenyList` scopes (`> LINEAR_FILTER_LIMIT`).
    pub(crate) scope_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// RFC 6265bis prefix invariant enforcement policy.
    pub(crate) prefix_enforcement: PrefixEnforcement,
    /// Index of the active signing key inside `keys`.
    pub(crate) active_index: usize,
    /// Compiled signing and verification key ring with precomputed HMAC-SHA256 midstates.
    pub(crate) keys: Box<[CompiledSigningKey]>,
    /// Optional `XxHash3_64` index map for large key rings (`keys.len() > KEY_MAP_THRESHOLD`).
    pub(crate) key_index_map: Option<HashMapXxHash3_64<String, usize>>,
    /// Global maximum signature age in seconds (`None` disables expiration).
    pub(crate) max_age_secs: Option<u64>,
    /// Clock-skew leeway in seconds.
    pub(crate) clock_skew_secs: u64,
    /// Whether verified governed cookies are unwrapped in the forwarded `Cookie` header.
    pub(crate) unwrap_verified_cookies: bool,
    /// Whether retired-key cookies are transparently re-signed on the response.
    pub(crate) auto_rotate_on_response: bool,
    /// Whether to forward `X-Signed-Cookies-*` headers onto the request.
    pub(crate) forward_headers: bool,
    /// Precompiled `"; <rotation_cookie_attributes>"` suffix (or empty when none configured).
    pub(crate) rotation_cookie_attrs_prefixed: Box<str>,
    /// Fast flag skipping path exclusion checks when no exclusions are configured.
    pub(crate) has_exclusions: bool,
    /// Whether `"/"` is an exact excluded path.
    pub(crate) has_root_exclude_exact: bool,
    /// 64-bit length mask prefiltering non-root exact excluded paths.
    pub(crate) exclude_exact_len_mask: u64,
    /// 256-bit second-byte mask prefiltering non-root exact excluded paths.
    pub(crate) exclude_exact_byte1_mask: [u64; 4],
    /// Exact excluded request paths (`<= LINEAR_FILTER_LIMIT`).
    pub(crate) exclude_paths: Box<[String]>,
    /// Optional `XxHash3_64` set for large exact excluded path lists (`> LINEAR_FILTER_LIMIT`).
    pub(crate) exclude_paths_set: Option<HashSetXxHash3_64<Box<str>>>,
    /// Segment-bounded excluded path prefixes.
    pub(crate) exclude_prefixes: Box<[String]>,
    /// Minimum byte length across non-root `exclude_prefixes`.
    pub(crate) min_exclude_prefix_len: usize,
    /// 256-bit prefilter mask over byte index 1 of non-root `exclude_prefixes`.
    pub(crate) exclude_prefix_byte1_mask: [u64; 4],
    /// Whether any excluded prefix equals `"/"`.
    pub(crate) has_root_exclude_prefix: bool,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[SignedCookiesTelemetryStripe; TELEMETRY_STRIPES]>,
}
