use super::*;

/// Named HMAC-SHA256 signing key participating in the zero-downtime key rotation ring.
#[derive(Clone, Data, Eq, PartialEq)]
pub struct SigningKey {
    /// Unique key identifier carried in the request key-ID header.
    pub(crate) key_id: String,
    /// Raw secret key bytes (precomputed into ipad/opad SHA-256 midstates on compile).
    pub(crate) secret: Vec<u8>,
    /// Optional Unix epoch expiration timestamp in seconds (`None` means never expires).
    #[get(type(copy))]
    pub(crate) expires_at: Option<u64>,
}

/// Verified signing identity attached to [`Context`] on successful verification.
#[derive(Clone, Debug, Eq, Getter, PartialEq)]
pub struct SigningIdentity {
    /// Key identifier that authenticated this request.
    pub(crate) key_id: String,
    /// Verified Unix timestamp in seconds from the request.
    #[get(type(copy))]
    pub(crate) timestamp: u64,
    /// Verified nonce value from the request.
    pub(crate) nonce: String,
}

/// Borrowed canonical request metadata passed to [`SigningPlugin::sign_request`].
#[derive(Clone, Copy, Data, Debug, Eq, PartialEq)]
pub struct SigningInput<'a> {
    /// HTTP method token (for example `"POST"`).
    #[get(type(copy))]
    pub(crate) method: &'a str,
    /// Canonical request path (for example `"/api/v1/orders"`).
    #[get(type(copy))]
    pub(crate) path: &'a str,
    /// Query parameter `(key, value)` pairs (sorted automatically during signing).
    #[get(type(copy))]
    pub(crate) query: &'a [(&'a str, &'a str)],
    /// Unix timestamp string in seconds.
    #[get(type(copy))]
    pub(crate) timestamp: &'a str,
    /// Per-request anti-replay nonce string.
    #[get(type(copy))]
    pub(crate) nonce: &'a str,
    /// Ordered `(header_name, header_value)` pairs matching the server's `signed_headers`.
    #[get(type(copy))]
    pub(crate) signed_headers: &'a [(&'a str, &'a str)],
    /// Raw request body bytes.
    #[get(type(copy))]
    pub(crate) body: &'a [u8],
}

/// Top-level configuration for [`SigningPlugin`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct SigningConfig {
    /// Active and rotating HMAC-SHA256 keys.
    pub(crate) keys: Vec<SigningKey>,
    /// Enforcement mode (`Block` or `Monitor`).
    #[get(type(copy))]
    pub(crate) mode: SigningMode,
    /// Request header carrying the signing key ID.
    pub(crate) key_id_header: String,
    /// Request header carrying the Unix timestamp in seconds.
    pub(crate) timestamp_header: String,
    /// Request header carrying the per-request anti-replay nonce.
    pub(crate) nonce_header: String,
    /// Request header carrying the HMAC-SHA256 hex signature.
    pub(crate) signature_header: String,
    /// Ordered list of additional canonical lowercase request headers bound into the signature.
    pub(crate) signed_headers: Vec<String>,
    /// Optional segment-bounded path prefixes requiring signatures (empty = all paths).
    pub(crate) include_prefixes: Vec<String>,
    /// Segment-bounded path prefixes bypassing signature verification.
    pub(crate) exempt_prefixes: Vec<String>,
    /// HTTP method bitmask enforced by the plugin (defaults to [`SIGNING_METHOD_ANY`]).
    #[get(type(copy))]
    pub(crate) method_mask: u16,
    /// Maximum allowed absolute clock skew in seconds (`>= 1`).
    #[get(type(copy))]
    pub(crate) max_skew_secs: u64,
    /// Maximum tracked nonces across all 64 replay shards.
    #[get(type(copy))]
    pub(crate) max_nonces: usize,
    /// Whether requests must provide a non-empty nonce header for replay protection.
    #[get(type(copy))]
    pub(crate) require_nonce: bool,
}

/// Immutable telemetry snapshot reported by [`SigningEngine::metrics`] and [`SigningPlugin::metrics`].
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct SigningMetricsSnapshot {
    /// Total requests that passed signature verification.
    #[get(type(copy))]
    pub(crate) verified: u64,
    /// Total requests rejected due to missing or malformed signing headers.
    #[get(type(copy))]
    pub(crate) rejected_missing: u64,
    /// Total requests rejected due to an unrecognized key ID.
    #[get(type(copy))]
    pub(crate) rejected_unknown_key: u64,
    /// Total requests rejected due to an expired key or out-of-window timestamp.
    #[get(type(copy))]
    pub(crate) rejected_expired: u64,
    /// Total requests rejected due to a replayed nonce.
    #[get(type(copy))]
    pub(crate) rejected_replay: u64,
    /// Total requests rejected due to an invalid HMAC-SHA256 signature.
    #[get(type(copy))]
    pub(crate) rejected_signature: u64,
    /// Total requests bypassed by scope, method mask, or exempt prefixes.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
}

/// Monotonic wall-clock anchor avoiding per-request `SystemTime::now()` syscalls.
pub(crate) struct SigningClockAnchor {
    /// Monotonic instant captured once at anchor initialization.
    pub(crate) instant: Instant,
    /// Unix epoch seconds captured once at anchor initialization.
    pub(crate) unix_secs: u64,
}

/// Streaming FIPS 180-4 SHA-256 state supporting zero-allocation incremental updates and midstates.
#[derive(Clone, Copy)]
pub(crate) struct Sha256State {
    /// Running 8-word hash state.
    pub(crate) state: [u32; 8],
    /// Partial 64-byte block accumulator.
    pub(crate) buffer: [u8; 64],
    /// Number of valid bytes buffered in `buffer` (`0..64`).
    pub(crate) buf_len: usize,
    /// Total message bytes absorbed so far (including precomputed prefix blocks).
    pub(crate) total_bytes: u64,
}

/// Thread-local single-entry HMAC-SHA256 midstate cache eliminating repeated key hashing in `sign_request` and `hmac_sha256`.
pub(crate) struct CachedSigningKey {
    /// Cached secret bytes for keys up to 64 bytes.
    pub(crate) key_bytes: [u8; 64],
    /// Active length of `key_bytes`, or `u8::MAX` when empty.
    pub(crate) key_len: u8,
    /// Precomputed HMAC-SHA256 ipad/opad midstates.
    pub(crate) compiled: CompiledKey,
}

/// Precomputed per-key HMAC-SHA256 ipad/opad SHA-256 midstates eliminating key hashing per request.
#[derive(Clone, Copy)]
pub(crate) struct CompiledKey {
    /// SHA-256 state after compressing the 64-byte `key XOR 0x36` ipad block.
    pub(crate) ipad_state: [u32; 8],
    /// SHA-256 state after compressing the 64-byte `key XOR 0x5c` opad block.
    pub(crate) opad_state: [u32; 8],
    /// Optional Unix epoch expiration timestamp in seconds.
    pub(crate) expires_at: Option<u64>,
}

/// Cache-line-aligned replay protection shard storing bounded `(fingerprint -> expires_at_secs)` entries.
#[repr(align(128))]
pub(crate) struct NonceShard {
    /// Protected map of `XxHash3_64(kid || 0 || nonce)` to expiration timestamp in seconds.
    pub(crate) map: RwLock<HashMapXxHash3_64<u64, u64>>,
}

/// Cache-line-aligned atomic telemetry stripe eliminating false sharing across cores.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct SigningTelemetryStripe {
    /// Verified request count.
    pub(crate) verified: AtomicU64,
    /// Missing/malformed header rejection count.
    pub(crate) rejected_missing: AtomicU64,
    /// Unknown key ID rejection count.
    pub(crate) rejected_unknown_key: AtomicU64,
    /// Expired key or timestamp skew rejection count.
    pub(crate) rejected_expired: AtomicU64,
    /// Replayed nonce rejection count.
    pub(crate) rejected_replay: AtomicU64,
    /// Invalid signature rejection count.
    pub(crate) rejected_signature: AtomicU64,
    /// Bypassed request count.
    pub(crate) bypassed: AtomicU64,
}

/// Shared compiled state backing [`SigningEngine`].
pub(crate) struct SigningEngineInner {
    /// `O(1)` key-ID rotation ring mapping `kid -> CompiledKey`.
    pub(crate) keys: HashMapXxHash3_64<String, CompiledKey>,
    /// Compact flat key ring scanned linearly when `keys.len() <= SMALL_KEY_LINEAR_LIMIT`.
    pub(crate) keys_small: Box<[(Box<str>, CompiledKey)]>,
    /// Enforcement mode (`Block` or `Monitor`).
    pub(crate) mode: SigningMode,
    /// Canonical lowercase key-ID header name.
    pub(crate) key_id_header: String,
    /// Canonical lowercase timestamp header name.
    pub(crate) timestamp_header: String,
    /// Canonical lowercase nonce header name.
    pub(crate) nonce_header: String,
    /// Canonical lowercase signature header name.
    pub(crate) signature_header: String,
    /// Canonical lowercase additional headers bound into every signature.
    pub(crate) signed_headers: Vec<String>,
    /// Normalized segment-bounded include prefixes.
    pub(crate) include_prefixes: Vec<String>,
    /// 256-bit prefilter mask over byte 1 of non-root include prefixes.
    pub(crate) include_mask: [u64; 4],
    /// Whether root `"/"` is present in `include_prefixes`.
    pub(crate) include_has_root: bool,
    /// Minimum byte length among `include_prefixes` (`usize::MAX` when empty).
    pub(crate) include_min_len: usize,
    /// Normalized segment-bounded exempt prefixes.
    pub(crate) exempt_prefixes: Vec<String>,
    /// 256-bit prefilter mask over byte 1 of non-root exempt prefixes.
    pub(crate) exempt_mask: [u64; 4],
    /// Whether root `"/"` is present in `exempt_prefixes`.
    pub(crate) exempt_has_root: bool,
    /// Minimum byte length among `exempt_prefixes` (`usize::MAX` when empty).
    pub(crate) exempt_min_len: usize,
    /// Active HTTP method bitmask.
    pub(crate) method_mask: u16,
    /// Maximum allowed absolute clock skew in seconds.
    pub(crate) max_skew_secs: u64,
    /// Maximum nonces allowed per shard before bounded eviction.
    pub(crate) max_nonces_per_shard: usize,
    /// Whether nonces are required and checked against the replay guard.
    pub(crate) require_nonce: bool,
    /// 64-way cache-line-aligned sharded nonce replay guard.
    pub(crate) nonce_shards: Box<[NonceShard; NONCE_SHARD_COUNT]>,
    /// 32-stripe cache-line-aligned atomic telemetry counters.
    pub(crate) telemetry: Box<[SigningTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire bytes for missing headers.
    pub(crate) wire_reject_missing: Vec<u8>,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire bytes for unknown key ID.
    pub(crate) wire_reject_unknown_key: Vec<u8>,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire bytes for expired key/timestamp.
    pub(crate) wire_reject_expired: Vec<u8>,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire bytes for replayed nonce.
    pub(crate) wire_reject_replay: Vec<u8>,
    /// Prebuilt HTTP/1.1 `401 Unauthorized` wire bytes for invalid signature.
    pub(crate) wire_reject_signature: Vec<u8>,
}

/// Compiled HMAC-SHA256 request signing engine safe to share across all worker threads.
#[derive(Clone)]
pub struct SigningEngine {
    /// Immutable compiled policy, rotation ring, sharded replay guard, and telemetry.
    pub(crate) inner: Arc<SigningEngineInner>,
}

/// Zero-sized namespace exposing [`SigningPlugin`] lifecycle, crypto, and helper methods.
pub struct SigningPlugin;

/// Automatic request middleware verifying HMAC-SHA256 request signatures at priority `-91`.
#[request_middleware(-91)]
pub struct SigningRequestHook;
