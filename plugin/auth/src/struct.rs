use super::*;

/// JWT JWS header decoded from the first segment of a compact token.
#[derive(Clone, Data, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct JwtHeader {
    /// JWS algorithm identifier (must be `"HS256"`).
    pub(crate) alg: String,
    /// Optional token type (`"JWT"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) typ: Option<String>,
    /// Optional key identifier used for zero-downtime key rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[get(type(clone))]
    pub(crate) kid: Option<String>,
}

/// Zero-copy borrowed JWT JWS header used during token verification.
#[derive(Deserialize)]
pub(crate) struct JwtHeaderRef<'a> {
    /// JWS algorithm identifier borrowed from decoded stack bytes when unescaped.
    #[serde(borrow)]
    pub(crate) alg: Cow<'a, str>,
    /// Optional key identifier borrowed from decoded stack bytes when unescaped.
    #[serde(borrow, default)]
    pub(crate) kid: Option<Cow<'a, str>>,
}

/// Precomputed HMAC-SHA256 inner and outer SHA-256 midstates for a secret key.
#[derive(Clone, Copy, Debug)]
pub(crate) struct HmacSha256Key {
    /// SHA-256 state after compressing the 64-byte `key ^ 0x36` ipad block.
    pub(crate) inner_state: [u32; 8],
    /// SHA-256 state after compressing the 64-byte `key ^ 0x5c` opad block.
    pub(crate) outer_state: [u32; 8],
    /// Cached ARMv8 hardware SHA-256 availability flag avoiding per-MAC atomic probes.
    #[cfg(all(target_arch = "aarch64", target_endian = "little"))]
    pub(crate) has_sha2_hw: bool,
}

/// Keep-alive reusable attribute slot staging a synchronous `401`/`403` rejection without map removal.
pub(crate) struct PendingAuthReject {
    /// Atomic rejection kind (`PENDING_AUTH_REJECT_*`).
    pub(crate) kind: AtomicU8,
}

/// Stack-backed `io::Write` buffer spilling to the heap only when payload exceeds `JWT_STACK_ENCODE_CAP`.
pub(crate) struct StackJsonBuf {
    /// Uninitialized inline stack storage for typical JWT claim payloads.
    pub(crate) stack: [MaybeUninit<u8>; JWT_STACK_ENCODE_CAP],
    /// Number of valid bytes in `stack` when `heap` is `None`.
    pub(crate) len: usize,
    /// Heap fallback used only for payloads exceeding `JWT_STACK_ENCODE_CAP`.
    pub(crate) heap: Option<Vec<u8>>,
}

/// Zero-buffering Serde [`Visitor`] for single-pass [`JwtClaims`] JSON deserialization.
pub(crate) struct JwtClaimsVisitor;

/// Zero-allocation Serde [`Visitor`] decoding [`JwtClaimField`] keys without cloning standard names.
pub(crate) struct JwtClaimFieldVisitor;

/// Standard and extensible JSON Web Token claims payload.
#[derive(Clone, Data, Debug, Default, PartialEq)]
pub struct JwtClaims {
    /// Subject identifier (`sub`).
    pub(crate) sub: String,
    /// Optional issuer (`iss`).
    #[get(type(clone))]
    pub(crate) iss: Option<String>,
    /// Optional audience (`aud`).
    #[get(type(clone))]
    pub(crate) aud: Option<String>,
    /// Optional expiration Unix timestamp in seconds (`exp`).
    #[get(type(copy))]
    pub(crate) exp: Option<u64>,
    /// Optional not-before Unix timestamp in seconds (`nbf`).
    #[get(type(copy))]
    pub(crate) nbf: Option<u64>,
    /// Optional issued-at Unix timestamp in seconds (`iat`).
    #[get(type(copy))]
    pub(crate) iat: Option<u64>,
    /// Optional unique JWT identifier (`jti`).
    #[get(type(clone))]
    pub(crate) jti: Option<String>,
    /// Optional role list used for RBAC authorization checks.
    pub(crate) roles: Vec<String>,
    /// Arbitrary additional custom claims flattened into the JWT JSON object.
    pub(crate) extra: HashMap<String, Value>,
}

/// High-performance HS256 JWT signer and verifier with `kid` key-rotation support.
#[derive(Clone, Debug)]
pub struct JwtCodec {
    /// Primary signing secret used when no `kid` is specified.
    pub(crate) default_secret: Vec<u8>,
    /// Precomputed HMAC-SHA256 midstates for `default_secret`.
    pub(crate) default_hmac: HmacSha256Key,
    /// Pre-resolved HMAC-SHA256 midstates matching `default_header_b64` without keyring lookup.
    pub(crate) active_default_hmac: HmacSha256Key,
    /// Optional default `kid` stamped into minted tokens.
    pub(crate) default_kid: Option<String>,
    /// Pre-encoded base64url JWT header matching `default_kid`.
    pub(crate) default_header_b64: String,
    /// Key rotation keyring indexed by `kid` (`XxHash3_64`).
    pub(crate) keyring: HashMapXxHash3_64<String, Vec<u8>>,
    /// Precomputed HMAC-SHA256 midstates indexed by `kid` (`XxHash3_64`).
    pub(crate) keyring_hmac: HashMapXxHash3_64<String, HmacSha256Key>,
    /// Clock-skew leeway in seconds applied to `exp` and `nbf`.
    pub(crate) leeway_secs: u64,
    /// Optional required `iss` value.
    pub(crate) required_issuer: Option<String>,
    /// Optional required `aud` value.
    pub(crate) required_audience: Option<String>,
}

/// Verified caller identity attached to a Hyperlane [`Context`] by [`AuthHook`].
#[derive(Clone, Data, Debug, PartialEq)]
pub struct AuthPrincipal {
    /// Authenticated user or service subject identifier.
    pub(crate) subject: String,
    /// Granted RBAC roles.
    pub(crate) roles: Vec<String>,
    /// Scheme that authenticated this principal.
    #[get(type(copy))]
    pub(crate) scheme: AuthScheme,
    /// Decoded JWT claims when authenticated via [`AuthScheme::BearerJwt`].
    #[get(type(clone))]
    pub(crate) claims: Option<JwtClaims>,
}

/// Built-in [`Authenticator`] validating `Authorization: Bearer <jwt>` via [`JwtCodec`].
#[derive(Clone, Debug)]
pub struct JwtAuthenticator {
    /// Compiled JWT codec and validation policy.
    pub(crate) codec: JwtCodec,
}

/// Built-in [`Authenticator`] validating static or rotated API keys from a configured header.
#[derive(Clone, Debug)]
pub struct ApiKeyAuthenticator {
    /// Pre-lowercased header name carrying the API key (default `x-api-key`).
    pub(crate) header_name: String,
    /// Registered `(api_key, subject, roles)` records scanned with constant-time comparison.
    pub(crate) entries: Vec<(Vec<u8>, String, Vec<String>)>,
    /// O(1) SHA-256 digest index mapping key hashes to `entries` positions when key count exceeds [`API_KEY_INDEX_THRESHOLD`].
    pub(crate) key_index: HashMapXxHash3_64<[u8; 32], usize>,
}

/// Built-in [`Authenticator`] validating `Authorization: Basic <base64>` credentials.
#[derive(Clone, Debug)]
pub struct BasicAuthenticator {
    /// Registered `(username, password_bytes, roles)` records.
    pub(crate) users: HashMapXxHash3_64<String, (Vec<u8>, Vec<String>)>,
}

/// Composite [`Authenticator`] trying a sequence of authenticators until one succeeds.
#[derive(Clone)]
pub struct CompositeAuthenticator {
    /// Ordered authenticator chain.
    pub(crate) chain: Vec<Arc<dyn Authenticator>>,
}

/// Configuration policy for [`AuthPlugin`] and [`AuthHook`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct AuthConfig {
    /// Exact paths bypassed without authentication (for example `"/healthz"`, `"/login"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Optional roles required on every protected request (any match permits if `require_all_roles` is `false`).
    pub(crate) required_roles: Vec<String>,
    /// When `true`, caller must hold every role in `required_roles`; when `false`, any single match suffices.
    #[get(type(copy))]
    pub(crate) require_all_roles: bool,
    /// `WWW-Authenticate` header value emitted on `401 Unauthorized`.
    pub(crate) www_authenticate: String,
}

/// Process-wide [`AuthPlugin`] singleton storing [`AuthConfig`] and the active [`Authenticator`].
#[derive(Clone)]
pub struct AuthPlugin {
    /// Cached flag indicating whether any exempt paths are configured.
    pub(crate) has_exempt_paths: bool,
    /// Cached flag indicating whether RBAC role checks are configured.
    pub(crate) has_required_roles: bool,
    /// Whether a root `"/"` exempt path is configured.
    pub(crate) has_root_exempt: bool,
    /// 64-bit length bitmask over configured exempt paths for O(1) non-match rejection.
    pub(crate) exempt_len_mask: u64,
    /// Minimum byte length among configured exempt paths.
    pub(crate) exempt_min_len: usize,
    /// Maximum byte length among configured exempt paths.
    pub(crate) exempt_max_len: usize,
    /// 256-bit prefilter mask over byte 1 of non-root exempt paths.
    pub(crate) exempt_first_mask: [u64; 4],
    /// Active authenticator implementation.
    pub(crate) authenticator: Arc<dyn Authenticator>,
    /// Optional `O(1)` lookup set compiled when `exempt_paths.len() > EXEMPT_SET_THRESHOLD`.
    pub(crate) exempt_set: Option<HashSetXxHash3_64<String>>,
    /// Pre-serialized `401 Unauthorized` wire response including configured `WWW-Authenticate`.
    pub(crate) prebuilt_401_wire: Vec<u8>,
    /// Pre-serialized `403 Forbidden` wire response.
    pub(crate) prebuilt_403_wire: Vec<u8>,
    /// Authorization and path-exclusion configuration.
    pub(crate) config: AuthConfig,
}

/// Opt-in [`ServerHook`] authenticating incoming requests and populating [`ATTR_AUTH_PRINCIPAL`].
#[derive(Clone, Copy, Debug, Default)]
#[hyperlane::request_middleware(-90)]
pub struct AuthHook;

/// Monotonic epoch anchor pairing an [`Instant`] with its initial Unix epoch second timestamp.
pub(crate) struct AuthClockAnchor {
    /// Monotonic origin instant.
    pub(crate) instant: Instant,
    /// Unix epoch seconds captured at `instant`.
    pub(crate) unix_secs: u64,
}
