/// Curated enterprise sticky-session presets for [`StickySessionConfig`].
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StickySessionPreset {
    /// Balanced web affinity (`hl_sticky`, `HttpOnly`, `Secure`, `SameSite=Lax`, 1h TTL, 15m renew, `ClientIp` fallback, `Vary: Cookie`).
    #[default]
    StandardWeb,
    /// Strict API profile (`__Host-hl_sticky`, `HttpOnly`, `Secure`, `SameSite=Strict`, `Path=/`, 30m TTL, 5m renew, tenant-header/IP fallback).
    StrictSecureApi,
    /// Weighted canary pool profile (`hl_canary_sticky`, `SameSite=Lax`, 2h TTL, 30m renew, `RoundRobin` fallback, diagnostic header enabled).
    WeightedCanaryPool,
    /// Dual-key rotation profile pre-configured for seamless primary/secondary HMAC key rollover.
    KeyRotationReady,
    /// Non-blocking audit profile recording affinity decisions, failovers, and invalid cookies without mutating headers or emitting `Set-Cookie`.
    MonitorAudit,
}

/// `SameSite` attribute policy enforced on issued sticky-session `Set-Cookie` headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StickySameSite {
    /// `SameSite=Lax` (safe default for top-level navigation).
    #[default]
    Lax,
    /// `SameSite=Strict` (strictest CSRF isolation).
    Strict,
    /// `SameSite=None` (cross-site requests; requires `secure = true`).
    None,
}

/// Fallback affinity hashing key used when no valid sticky cookie is present.
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub enum AffinityFallback {
    /// Consistently hashes the client peer IP address (or falls back to round-robin if absent).
    #[default]
    ClientIp,
    /// Consistently hashes a configured HTTP request header value (falling back to round-robin if absent).
    Header(String),
    /// Consistently hashes a configured HTTP request header value, falling back to peer IP then round-robin.
    HeaderOrClientIp(String),
    /// Lock-free atomic round-robin counter mixed through SplitMix64 across consistent buckets.
    RoundRobin,
}

/// Final affinity decision recorded in [`StickySessionSummary`] and optional diagnostic headers.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StickySessionAction {
    /// Existing valid sticky cookie pinned the request to its healthy backend.
    #[default]
    Pinned,
    /// Existing valid sticky cookie was honored and queued for sliding-window renewal.
    Renewed,
    /// Existing valid sticky cookie signed by the secondary key was honored and queued for primary-key re-signing.
    Rotated,
    /// No sticky cookie was present; a healthy backend was selected via consistent hashing and queued for issuance.
    Assigned,
    /// Incoming cookie was invalid, expired, or pointed at an unhealthy/removed backend; failed over to a healthy backend.
    Failover,
    /// Request bypassed sticky session affinity (disabled or excluded path/prefix).
    Bypassed,
    /// No healthy backend was available in the upstream pool.
    NoHealthyBackend,
}

/// Reason why a request triggered assignment or failover when not directly pinned.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum StickyFailoverReason {
    /// No failover occurred (direct pin, bypass, or fresh assignment).
    #[default]
    None,
    /// Cookie value failed syntax, Base64URL, or constant-time HMAC-SHA256 verification.
    InvalidCookie,
    /// Cookie signature was valid, but its expiration timestamp was in the past.
    ExpiredCookie,
    /// Cookie referenced a backend ID that no longer exists in the compiled pool.
    BackendRemoved,
    /// Cookie referenced a backend currently marked unhealthy.
    BackendUnhealthy,
    /// Cookie referenced a draining backend while `allow_draining_affinity` was disabled.
    BackendDraining,
    /// All configured backends were marked unhealthy.
    PoolExhausted,
}

/// Configuration and lifecycle errors returned by [`StickySessionEngine::compile`] and [`StickySessionPlugin::init`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StickySessionError {
    /// Configured backend pool was empty.
    EmptyBackends,
    /// Configured backend pool exceeded [`MAX_BACKENDS`].
    TooManyBackends,
    /// A backend identifier was empty, exceeded `64` bytes, or contained disallowed characters outside `[a-zA-Z0-9_-]`.
    InvalidBackendId(String),
    /// Two backends shared the same identifier.
    DuplicateBackendId(String),
    /// A backend weight was `0` or exceeded [`MAX_BACKEND_WEIGHT`].
    InvalidBackendWeight(String),
    /// Primary or secondary signing key was shorter than [`MIN_SIGNING_KEY_LEN`] (`16` bytes).
    WeakSigningKey,
    /// Configured cookie name was empty or contained invalid RFC 6265 token bytes.
    InvalidCookieName(String),
    /// Cookie configuration violated `__Host-`, `__Secure-`, or `SameSite=None` security invariants.
    CookieHardeningViolation,
    /// A configured HTTP header name was empty or contained invalid RFC 9110 token bytes.
    InvalidHeaderName(String),
    /// An excluded path/prefix, cookie path, or cookie domain was invalid or contained control bytes.
    InvalidPath(String),
    /// `ttl_secs` was zero or `renew_window_secs >= ttl_secs`.
    InvalidTtl,
    /// [`StickySessionPlugin::init`] was called more than once in the same process.
    AlreadyInitialized,
}

/// Internal compiled fallback strategy avoiding per-request header lowercasing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum CompiledAffinityFallback {
    /// Peer IP hashing fallback.
    ClientIp,
    /// Lowercased request header name fallback.
    Header(String),
    /// Lowercased request header name with peer IP fallback.
    HeaderOrClientIp(String),
    /// Atomic round-robin hashing fallback.
    RoundRobin,
}

/// Internal cookie verification outcome returned by [`verify_sticky_cookie`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CookieVerifyOutcome {
    /// Signature matched primary key and expiry is in the future.
    ValidPrimary {
        /// Matched backend slot index.
        backend_idx: usize,
        /// Expiry Unix epoch seconds.
        exp_unix_secs: u64,
    },
    /// Signature matched secondary rotation key and expiry is in the future.
    ValidSecondary {
        /// Matched backend slot index.
        backend_idx: usize,
        /// Expiry Unix epoch seconds.
        exp_unix_secs: u64,
    },
    /// Cookie syntax or HMAC verification failed.
    Invalid,
    /// Cookie signature was authentic, but `exp_unix_secs <= now_unix_secs`.
    Expired,
    /// Cookie signature was authentic and unexpired, but backend ID is not in the pool.
    BackendRemoved,
}
