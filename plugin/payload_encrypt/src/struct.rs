use super::*;

/// Symmetric 256-bit ChaCha20-Poly1305 key paired with its rotation identifier (`kid`).
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PayloadEncryptKey {
    /// Key identifier advertised in `X-Payload-Enc: v1;kid=<id>;alg=chacha20poly1305`.
    pub(crate) kid: String,
    /// 256-bit (32-byte) symmetric AEAD key material.
    #[get(type(copy))]
    pub(crate) key: [u8; AEAD_KEY_LEN],
}

/// Declarative configuration compiled into an immutable [`PayloadEncryptEngine`].
#[derive(Clone, Data, Debug, Eq, PartialEq)]
pub struct PayloadEncryptConfig {
    /// Master enable switch; when `false`, both hooks act as zero-work pass-throughs.
    #[get(type(copy))]
    pub(crate) enabled: bool,
    /// Enforcement mode (`RequireEncrypted`, `Opportunistic`, `EncryptResponseOnly`, or `MonitorOnly`).
    #[get(type(copy))]
    pub(crate) mode: PayloadEncryptMode,
    /// Wire encoding format for ciphertext bodies (`Binary` or `Base64Url`).
    #[get(type(copy))]
    pub(crate) wire_mode: PayloadWireMode,
    /// Active key used to encrypt outbound responses and decrypt incoming requests carrying its `kid`.
    pub(crate) active_key: PayloadEncryptKey,
    /// Grace keys accepted for incoming request decryption during zero-downtime key rotation.
    pub(crate) grace_keys: Vec<PayloadEncryptKey>,
    /// Incoming/outgoing HTTP header carrying the envelope (`x-payload-enc` default).
    pub(crate) enc_header: String,
    /// Incoming/outgoing HTTP header carrying the Base64URL 96-bit nonce (`x-payload-nonce` default).
    pub(crate) nonce_header: String,
    /// Optional request header whose value is bound into AEAD AAD alongside HTTP method and path.
    pub(crate) tenant_aad_header: Option<String>,
    /// Whether to strip incoming `enc_header` and `nonce_header` after successful decryption.
    #[get(type(copy))]
    pub(crate) strip_request_envelope_headers: bool,
    /// Whether to encrypt outbound responses (always true in `EncryptResponseOnly`; optional in `RequireEncrypted`).
    #[get(type(copy))]
    pub(crate) encrypt_responses: bool,
    /// Whether to emit `X-Payload-Enc-Status` diagnostic headers on outgoing responses.
    #[get(type(copy))]
    pub(crate) emit_status_header: bool,
    /// Whether to enforce sliding-window nonce replay protection on incoming encrypted requests.
    #[get(type(copy))]
    pub(crate) replay_guard_enabled: bool,
    /// Sliding-window retention duration in seconds for seen `(kid, nonce)` tuples.
    #[get(type(copy))]
    pub(crate) replay_window_secs: u64,
    /// Maximum tracked `(kid, nonce)` entries per shard (`32` shards total).
    #[get(type(copy))]
    pub(crate) replay_shard_capacity: usize,
    /// Strict maximum incoming ciphertext body size in bytes (`413 Payload Too Large` above cap).
    #[get(type(copy))]
    pub(crate) max_ciphertext_bytes: usize,
    /// Exact paths subject to payload encryption (when both protected lists are empty, all non-exempt paths apply).
    pub(crate) protected_paths: Vec<String>,
    /// Segment-bounded prefixes subject to payload encryption.
    pub(crate) protected_prefixes: Vec<String>,
    /// Exact paths always exempt from payload encryption/decryption (e.g. `"/healthz"`).
    pub(crate) exempt_paths: Vec<String>,
    /// Segment-bounded prefixes always exempt from payload encryption/decryption.
    pub(crate) exempt_prefixes: Vec<String>,
    /// `Content-Type` header emitted on frozen `400`/`401`/`413`/`422` rejection responses.
    pub(crate) reject_content_type: String,
    /// Body emitted on `400 Bad Request` rejections.
    pub(crate) bad_request_body: String,
    /// Body emitted on `401 Unauthorized` rejections.
    pub(crate) unauthorized_body: String,
    /// Body emitted on `413 Payload Too Large` rejections.
    pub(crate) too_large_body: String,
    /// Body emitted on `422 Unprocessable Entity` rejections.
    pub(crate) unprocessable_body: String,
}

/// Per-request payload encryption/decryption summary stored in [`Context`] under [`ATTR_PAYLOAD_ENCRYPT_SUMMARY`].
#[derive(Clone, Data, Debug, Default, Eq, PartialEq)]
pub struct PayloadEncryptSummary {
    /// Granular evaluation decision for this request.
    #[get(type(copy))]
    pub(crate) decision: PayloadEncryptDecision,
    /// Key identifier used to decrypt the request or encrypt the response, if applicable.
    pub(crate) kid: Option<String>,
    /// Wire mode applied to this request/response.
    #[get(type(copy))]
    pub(crate) wire_mode: PayloadWireMode,
    /// `true` when the incoming request payload was decrypted.
    #[get(type(copy))]
    pub(crate) request_decrypted: bool,
    /// `true` when decryption succeeded via a rotated grace key rather than the active key.
    #[get(type(copy))]
    pub(crate) used_grace_key: bool,
    /// `true` when the outgoing response payload was encrypted.
    #[get(type(copy))]
    pub(crate) response_encrypted: bool,
    /// `true` when the request was short-circuited with a frozen rejection response.
    #[get(type(copy))]
    pub(crate) blocked: bool,
    /// `true` when evaluated non-blockingly in `MonitorOnly` mode.
    #[get(type(copy))]
    pub(crate) monitored: bool,
    /// `true` when bypassed via disabled toggle, exempt route, or unprotected route.
    #[get(type(copy))]
    pub(crate) bypassed: bool,
    /// Plaintext byte length of the decrypted incoming request body.
    #[get(type(copy))]
    pub(crate) request_plaintext_bytes: usize,
    /// Ciphertext byte length of the encrypted outgoing response body.
    #[get(type(copy))]
    pub(crate) response_ciphertext_bytes: usize,
}

/// Point-in-time aggregated snapshot of 32-stripe cache-line-aligned payload encryption telemetry.
#[derive(Clone, Copy, Debug, Default, Eq, Getter, PartialEq)]
pub struct PayloadEncryptStats {
    /// Total requests inspected by [`PayloadEncryptEngine`].
    #[get(type(copy))]
    pub(crate) total_requests: u64,
    /// Total responses processed by [`PayloadEncryptEngine`].
    #[get(type(copy))]
    pub(crate) total_responses: u64,
    /// Incoming requests successfully decrypted with the active key.
    #[get(type(copy))]
    pub(crate) decrypted_active_key: u64,
    /// Incoming requests successfully decrypted with a grace rotation key.
    #[get(type(copy))]
    pub(crate) decrypted_grace_key: u64,
    /// Outgoing responses successfully encrypted with the active key.
    #[get(type(copy))]
    pub(crate) encrypted_responses: u64,
    /// Plaintext requests passed through untouched.
    #[get(type(copy))]
    pub(crate) passed_plaintext: u64,
    /// Requests bypassed via disabled state or route exclusions.
    #[get(type(copy))]
    pub(crate) bypassed: u64,
    /// Requests rejected (`400`) due to missing envelope headers.
    #[get(type(copy))]
    pub(crate) rejected_missing_envelope: u64,
    /// Requests rejected (`400`) due to malformed envelope or nonce headers.
    #[get(type(copy))]
    pub(crate) rejected_malformed_envelope: u64,
    /// Requests rejected (`401`) due to unknown `kid`.
    #[get(type(copy))]
    pub(crate) rejected_unknown_key: u64,
    /// Requests rejected (`401`) due to failed Poly1305 authentication tag or AAD mismatch.
    #[get(type(copy))]
    pub(crate) rejected_auth_failed: u64,
    /// Requests rejected (`401`) due to sliding-window nonce replay detection.
    #[get(type(copy))]
    pub(crate) rejected_replay_nonce: u64,
    /// Requests rejected (`413`) due to exceeding `max_ciphertext_bytes`.
    #[get(type(copy))]
    pub(crate) rejected_too_large: u64,
    /// Requests rejected (`422`) due to invalid wire encoding or truncated ciphertext.
    #[get(type(copy))]
    pub(crate) rejected_invalid_wire: u64,
    /// Violations observed without blocking under `MonitorOnly` mode.
    #[get(type(copy))]
    pub(crate) monitor_only_violations: u64,
}

/// Thread-safe cloneable handle to a compiled [`PayloadEncryptEngine`].
#[derive(Clone)]
pub struct PayloadEncryptEngine {
    /// Shared immutable compiled keys, route tables, replay guard, wire frames, and telemetry.
    pub(crate) inner: Arc<PayloadEncryptEngineInner>,
}

/// Process-wide lifecycle controller and [`Context`] helper namespace for `hyperlane-plugin-payload-encrypt`.
pub struct PayloadEncryptPlugin;

/// Opt-in request middleware automatically registered at priority `-177` for AEAD request decryption.
#[derive(Clone, Copy, Debug, Default)]
#[request_middleware(-177)]
pub struct PayloadEncryptRequestHook;

/// Opt-in response middleware automatically registered at priority `-85` for AEAD response encryption.
#[derive(Clone, Copy, Debug, Default)]
#[response_middleware(-85)]
pub struct PayloadEncryptResponseHook;

/// Cache-line-aligned atomic telemetry stripe eliminating cross-core false sharing.
#[repr(align(128))]
#[derive(Default)]
pub(crate) struct PayloadEncryptTelemetryStripe {
    /// Total responses processed on this stripe.
    pub(crate) total_responses: AtomicU64,
    /// Decrypted with active key.
    pub(crate) decrypted_active_key: AtomicU64,
    /// Decrypted with grace key.
    pub(crate) decrypted_grace_key: AtomicU64,
    /// Encrypted outbound responses.
    pub(crate) encrypted_responses: AtomicU64,
    /// Plaintext pass-through requests.
    pub(crate) passed_plaintext: AtomicU64,
    /// Bypassed requests.
    pub(crate) bypassed: AtomicU64,
    /// Missing envelope rejections.
    pub(crate) rejected_missing_envelope: AtomicU64,
    /// Malformed envelope rejections.
    pub(crate) rejected_malformed_envelope: AtomicU64,
    /// Unknown key rejections.
    pub(crate) rejected_unknown_key: AtomicU64,
    /// AEAD authentication failures.
    pub(crate) rejected_auth_failed: AtomicU64,
    /// Replay-nonce rejections.
    pub(crate) rejected_replay_nonce: AtomicU64,
    /// Oversized ciphertext rejections.
    pub(crate) rejected_too_large: AtomicU64,
    /// Invalid wire decoding rejections.
    pub(crate) rejected_invalid_wire: AtomicU64,
    /// Non-blocking monitor-only violations.
    pub(crate) monitor_only_violations: AtomicU64,
}

/// Compiled symmetric key entry inside the key rotation ring.
pub(crate) struct CompiledKeyEntry {
    /// Key identifier string.
    pub(crate) kid: Box<str>,
    /// Precomputed 32-bit FNV/mix hash of `kid` used to pack replay-guard fingerprints.
    pub(crate) kid_hash32: u32,
    /// 256-bit ChaCha20-Poly1305 symmetric key.
    pub(crate) key: [u8; AEAD_KEY_LEN],
    /// `true` when this key is a rotated grace key rather than the active key.
    pub(crate) is_grace: bool,
}

/// Compiled exact and segment-bounded prefix route matcher with 256-bit prefilter masks.
pub(crate) struct CompiledRouteSet {
    /// Fast flag skipping all route matching when empty.
    pub(crate) has_entries: bool,
    /// Linear exact paths when `len <= EXACT_SET_THRESHOLD`.
    pub(crate) exact_small: Box<[Box<str>]>,
    /// `XxHash3_64` exact path set when `len > EXACT_SET_THRESHOLD`.
    pub(crate) exact_set: Option<HashSetXxHash3_64<String>>,
    /// 256-bit 2-byte mixed prefilter mask over non-root exact paths.
    pub(crate) exact_mask: [u64; 4],
    /// 64-bit saturating length bitmask over non-root exact paths.
    pub(crate) exact_len_mask: u64,
    /// Minimum byte length across non-root exact paths.
    pub(crate) exact_min_len: usize,
    /// Maximum byte length across non-root exact paths.
    pub(crate) exact_max_len: usize,
    /// Whether exact `"/"` is listed.
    pub(crate) exact_has_root: bool,
    /// Segment-bounded normalized prefixes.
    pub(crate) prefixes: Box<[Box<str>]>,
    /// 256-bit 2-byte mixed prefilter mask over non-root prefixes.
    pub(crate) prefix_mask: [u64; 4],
    /// Minimum byte length across non-root prefixes.
    pub(crate) prefix_min_len: usize,
    /// Whether catch-all `"/"` prefix is listed.
    pub(crate) prefix_has_root: bool,
}

/// Fixed-capacity circular ring of seen `(kid_hash32 << 96 | nonce_96, expires_ms)` records.
pub(crate) struct ReplayShardRing {
    /// Fixed ring slots `(fingerprint_u128, expires_ms)`.
    pub(crate) slots: Box<[(u128, u64)]>,
    /// Next circular write cursor.
    pub(crate) cursor: usize,
}

/// Single 128-byte cache-line-aligned replay-nonce guard shard.
#[repr(align(128))]
pub(crate) struct ReplayShard {
    /// Mutex guarding this shard's fixed circular ring.
    pub(crate) ring: Mutex<ReplayShardRing>,
}

/// 32-shard cache-line-aligned sliding-window anti-replay nonce guard.
pub(crate) struct ReplayNonceGuard {
    /// Monotonic origin timestamp for millisecond expiry calculations.
    pub(crate) epoch: Instant,
    /// Sliding window duration in milliseconds.
    pub(crate) window_ms: u64,
    /// 32 cache-line-isolated shard rings.
    pub(crate) shards: Box<[ReplayShard; REPLAY_SHARD_COUNT]>,
}

/// Keep-alive reusable attribute slot staging a synchronous rejection for `handle`.
pub(crate) struct PendingRejectSlot {
    /// Pending rejection kind waiting to flush on the wire.
    pub(crate) pending: Option<PendingRejectKind>,
}

/// Pre-frozen HTTP/1.1 `400`/`401`/`413`/`422` full + `HEAD` wire frames and H2/H3 fallback data.
pub(crate) struct FrozenRejectFrames {
    /// Frozen `Content-Type` header value.
    pub(crate) content_type: Box<str>,
    /// Frozen `400` body bytes.
    pub(crate) body_400: Box<[u8]>,
    /// Frozen `401` body bytes.
    pub(crate) body_401: Box<[u8]>,
    /// Frozen `413` body bytes.
    pub(crate) body_413: Box<[u8]>,
    /// Frozen `422` body bytes.
    pub(crate) body_422: Box<[u8]>,
    /// Frozen HTTP/1.1 `400` `(full, head)` wire frames.
    pub(crate) wire_400: FrozenWirePair,
    /// Frozen HTTP/1.1 `401` `(full, head)` wire frames.
    pub(crate) wire_401: FrozenWirePair,
    /// Frozen HTTP/1.1 `413` `(full, head)` wire frames.
    pub(crate) wire_413: FrozenWirePair,
    /// Frozen HTTP/1.1 `422` `(full, head)` wire frames.
    pub(crate) wire_422: FrozenWirePair,
}

/// Immutable compiled runtime state shared by [`PayloadEncryptEngine`].
pub(crate) struct PayloadEncryptEngineInner {
    /// Master enable switch.
    pub(crate) enabled: bool,
    /// Active operating mode.
    pub(crate) mode: PayloadEncryptMode,
    /// Default wire encoding mode.
    pub(crate) wire_mode: PayloadWireMode,
    /// Active key entry (`keys[0]`) plus optional grace decryption keys (`keys[1..]`).
    pub(crate) keys: Box<[CompiledKeyEntry]>,
    /// Preformatted frozen outbound `X-Payload-Enc` header value for the active key.
    pub(crate) active_enc_header_value: Box<str>,
    /// Normalized lowercase `enc_header` name.
    pub(crate) enc_header: Box<str>,
    /// Normalized lowercase `nonce_header` name.
    pub(crate) nonce_header: Box<str>,
    /// Optional normalized lowercase tenant AAD header name.
    pub(crate) tenant_aad_header: Option<Box<str>>,
    /// Whether incoming envelope headers are stripped after successful decryption.
    pub(crate) strip_request_envelope_headers: bool,
    /// Whether outbound responses are encrypted.
    pub(crate) encrypt_responses: bool,
    /// Whether `X-Payload-Enc-Status` diagnostic header is emitted on responses.
    pub(crate) emit_status_header: bool,
    /// Strict maximum incoming ciphertext body length in bytes.
    pub(crate) max_ciphertext_bytes: usize,
    /// Compiled protected routes (empty means all non-exempt routes are protected).
    pub(crate) protected_routes: CompiledRouteSet,
    /// Compiled exempt routes (always bypass encryption/decryption).
    pub(crate) exempt_routes: CompiledRouteSet,
    /// Optional 32-shard sliding-window replay-nonce guard.
    pub(crate) replay_guard: Option<ReplayNonceGuard>,
    /// Fixed 32-bit random salt prefix for outbound 96-bit nonces.
    pub(crate) nonce_salt: [u8; 4],
    /// Monotonic 64-bit counter producing globally unique 96-bit nonces without syscalls.
    pub(crate) nonce_counter: AtomicU64,
    /// Pre-frozen HTTP/1.1 rejection wire frames and H2/H3 fallback payloads.
    pub(crate) rejects: FrozenRejectFrames,
    /// 32 cache-line-aligned atomic telemetry stripes.
    pub(crate) telemetry: Box<[PayloadEncryptTelemetryStripe; TELEMETRY_STRIPE_COUNT]>,
}
