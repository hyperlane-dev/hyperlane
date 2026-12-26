/// Operating mode of [`SignedCookiesEngine`](crate::SignedCookiesEngine).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SignedCookiesMode {
    /// Applies configured [`TamperPolicy`](crate::TamperPolicy) on incoming requests and signs outgoing cookies.
    #[default]
    Enforce,
    /// Verifies cookies, records telemetry and context reports, and leaves requests unblocked.
    Monitor,
}

/// Handling action applied when a governed incoming cookie fails signature verification or expires.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum TamperPolicy {
    /// Removes invalid, tampered, or expired governed cookies from the `Cookie` header before forwarding.
    #[default]
    StripTampered,
    /// Immediately rejects the request with a frozen `400 Bad Request` JSON response in `Enforce` mode.
    Reject400,
    /// Leaves the incoming `Cookie` header unchanged while recording rejections in telemetry and context.
    Monitor,
}

/// Cookie selection scope controlling which cookie names are signed and verified.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum CookieScope {
    /// Signs and verifies every cookie on non-excluded paths.
    #[default]
    All,
    /// Signs and verifies only cookies whose exact name appears in this list.
    AllowList(Vec<String>),
    /// Signs and verifies every cookie except those whose exact name appears in this list.
    DenyList(Vec<String>),
    /// Signs and verifies only cookies whose name starts with at least one prefix in this list.
    Prefixes(Vec<String>),
}

/// RFC 6265bis `__Host-` and `__Secure-` cookie prefix invariant enforcement policy on outgoing `Set-Cookie` headers.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PrefixEnforcement {
    /// Does not inspect `__Host-` or `__Secure-` attributes on outgoing `Set-Cookie` headers.
    Disabled,
    /// Rejects outgoing `Set-Cookie` signing when `__Host-` or `__Secure-` attributes violate RFC 6265bis.
    #[default]
    Validate,
    /// Automatically appends missing `Secure` / `Path=/` attributes and strips forbidden `Domain` for `__Host-`/`__Secure-` cookies.
    AutoHarden,
}

/// Verification status of a single governed signed cookie.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CookieVerifyStatus {
    /// Signature matched the active signing key and passed expiration checks.
    Valid,
    /// Signature matched a retired verification key; cookie should be transparently re-signed on response.
    ValidNeedsRotation,
    /// HMAC-SHA256 tag did not match the expected signature.
    Tampered,
    /// Signature matched, but the embedded issuance timestamp exceeded configured `max_age_secs`.
    Expired,
    /// Key identifier (`kid`) is not present in the configured key ring.
    UnknownKey,
    /// Cookie value did not match the `v1.<kid>.<ts>.<value>.<sig>` envelope format.
    Malformed,
}

/// Configuration, signing, and lifecycle errors for [`SignedCookiesEngine`](crate::SignedCookiesEngine) and [`SignedCookiesPlugin`](crate::SignedCookiesPlugin).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SignedCookiesError {
    /// Key ring contained zero signing keys.
    EmptyKeyRing,
    /// Key ring contained two keys sharing the same `kid`.
    DuplicateKeyId(String),
    /// Key identifier was empty, too long, or contained characters outside `[A-Za-z0-9_-]`.
    InvalidKeyId(String),
    /// Secret key material was shorter than [`MIN_SECRET_KEY_BYTES`](crate::MIN_SECRET_KEY_BYTES).
    WeakSecretKey(String),
    /// Active signing `kid` did not match any key in the key ring.
    ActiveKeyNotFound(String),
    /// Excluded path or prefix did not start with `/`.
    InvalidPath(String),
    /// Cookie name failed RFC 6265 token grammar validation.
    InvalidCookieName(String),
    /// Cookie value contained forbidden control or delimiter bytes.
    InvalidCookieValue,
    /// Outgoing `Set-Cookie` header violated RFC 6265bis `__Host-` or `__Secure-` invariants.
    PrefixInvariantViolation(String),
    /// [`SignedCookiesPlugin::init`](crate::SignedCookiesPlugin::init) was invoked more than once.
    AlreadyInitialized,
}
