use super::*;

/// Human-readable formatting for [`PayloadEncryptError`].
impl Display for PayloadEncryptError {
    /// Formats `self` into a descriptive configuration or lifecycle error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyActiveKid => f.write_str(ERR_EMPTY_ACTIVE_KID),
            Self::InvalidKid(kid) => write!(f, "{ERR_INVALID_KID_PREFIX}{kid}"),
            Self::DuplicateKid(kid) => write!(f, "{ERR_DUPLICATE_KID_PREFIX}{kid}"),
            Self::ZeroKey(kid) => write!(f, "{ERR_ZERO_KEY_PREFIX}{kid}"),
            Self::InvalidHeaderName(name) => write!(f, "{ERR_INVALID_HEADER_NAME_PREFIX}{name}"),
            Self::InvalidHeaderValue(val) => write!(f, "{ERR_INVALID_HEADER_VALUE_PREFIX}{val}"),
            Self::InvalidRouteRule(rule) => write!(f, "{ERR_INVALID_ROUTE_RULE_PREFIX}{rule}"),
            Self::InvalidMaxCiphertextBytes => f.write_str(ERR_INVALID_MAX_CIPHERTEXT),
            Self::InvalidReplayWindow => f.write_str(ERR_INVALID_REPLAY_WINDOW),
            Self::AlreadyInitialized => f.write_str(ERR_ALREADY_INITIALIZED),
        }
    }
}

/// Marks [`PayloadEncryptError`] as a standard error type.
impl Error for PayloadEncryptError {}

/// Inherent helpers for [`PayloadEncryptDecision`].
impl PayloadEncryptDecision {
    /// Returns the concise canonical diagnostic status label emitted in `X-Payload-Enc-Status`.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical lowercase status label.
    #[inline(always)]
    pub fn as_status_label(self) -> &'static str {
        match self {
            Self::Decrypted => LABEL_DECRYPTED,
            Self::EncryptedResponse => LABEL_ENCRYPTED,
            Self::PassedPlaintext => LABEL_PLAINTEXT,
            Self::BypassDisabled | Self::BypassExemptRoute | Self::BypassUnprotectedRoute => {
                LABEL_BYPASS
            }
            Self::RejectedMissingEnvelope
            | Self::RejectedMalformedEnvelope
            | Self::RejectedUnknownKey
            | Self::RejectedAuthFailed
            | Self::RejectedReplayNonce
            | Self::RejectedTooLarge
            | Self::RejectedInvalidWire => LABEL_REJECTED,
            Self::MonitoredViolation => LABEL_MONITORED,
        }
    }
}

/// Inherent constructors for [`PayloadEncryptKey`].
impl PayloadEncryptKey {
    /// Constructs a new [`PayloadEncryptKey`] pairing `kid` with a 256-bit symmetric key.
    ///
    /// # Arguments
    ///
    /// - `K` - Key identifier string.
    /// - `[u8; AEAD_KEY_LEN]` - 256-bit ChaCha20-Poly1305 key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed key entry.
    pub fn new<K>(kid: K, key: [u8; AEAD_KEY_LEN]) -> Self
    where
        K: Into<String>,
    {
        Self {
            kid: kid.into(),
            key,
        }
    }
}

/// Inherent builders and enterprise presets for [`PayloadEncryptConfig`].
impl PayloadEncryptConfig {
    /// Constructs a baseline [`PayloadEncryptConfig`] with the given active encryption key.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key used to seal outbound responses and open matching requests.
    ///
    /// # Returns
    ///
    /// - `Self` - Baseline configuration (`RequireEncrypted`, `Binary`, replay guard enabled, 1 MiB cap).
    pub fn new(active_key: PayloadEncryptKey) -> Self {
        Self {
            enabled: true,
            mode: PayloadEncryptMode::RequireEncrypted,
            wire_mode: PayloadWireMode::Binary,
            active_key,
            grace_keys: Vec::new(),
            enc_header: HEADER_PAYLOAD_ENC.to_owned(),
            nonce_header: HEADER_PAYLOAD_NONCE.to_owned(),
            tenant_aad_header: None,
            strip_request_envelope_headers: true,
            encrypt_responses: true,
            emit_status_header: false,
            replay_guard_enabled: true,
            replay_window_secs: DEFAULT_REPLAY_WINDOW_SECS,
            replay_shard_capacity: DEFAULT_REPLAY_SHARD_CAPACITY,
            max_ciphertext_bytes: DEFAULT_MAX_CIPHERTEXT_BYTES,
            protected_paths: Vec::new(),
            protected_prefixes: Vec::new(),
            exempt_paths: Vec::new(),
            exempt_prefixes: Vec::new(),
            reject_content_type: DEFAULT_REJECT_CONTENT_TYPE.to_owned(),
            bad_request_body: DEFAULT_BODY_BAD_REQUEST.to_owned(),
            unauthorized_body: DEFAULT_BODY_UNAUTHORIZED.to_owned(),
            too_large_body: DEFAULT_BODY_TOO_LARGE.to_owned(),
            unprocessable_body: DEFAULT_BODY_UNPROCESSABLE.to_owned(),
        }
    }

    /// Enterprise preset #1: strict PCI-DSS mode with tenant AAD binding, binary wire, 256 KiB cap, and 120 s replay guard.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `Self` - Strict PCI configuration.
    pub fn pci_strict(active_key: PayloadEncryptKey) -> Self {
        Self::new(active_key)
            .with_mode(PayloadEncryptMode::RequireEncrypted)
            .with_wire_mode(PayloadWireMode::Binary)
            .with_tenant_aad_header(Some(PRESET_TENANT_HEADER.to_owned()))
            .with_max_ciphertext_bytes(PRESET_PCI_MAX_CIPHERTEXT)
            .with_replay_window_secs(PRESET_PCI_REPLAY_WINDOW_SECS)
            .with_exempt_paths([PRESET_EXEMPT_HEALTHZ, PRESET_EXEMPT_READYZ])
            .with_emit_status_header(true)
    }

    /// Enterprise preset #2: zero-downtime key rotation ring accepting both `active_key` and `grace_keys`.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key.
    /// - `I` - Iterator of rotated grace keys still permitted for incoming request decryption.
    ///
    /// # Returns
    ///
    /// - `Self` - Key-rotation configuration.
    pub fn key_rotation_grace<I>(active_key: PayloadEncryptKey, grace_keys: I) -> Self
    where
        I: IntoIterator<Item = PayloadEncryptKey>,
    {
        Self::new(active_key)
            .with_grace_keys(grace_keys)
            .with_emit_status_header(true)
            .with_exempt_paths([PRESET_EXEMPT_HEALTHZ, PRESET_EXEMPT_READYZ])
    }

    /// Enterprise preset #3: outbound response sealing only (`EncryptResponseOnly`).
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `Self` - Response-seal-only configuration.
    pub fn response_seal_only(active_key: PayloadEncryptKey) -> Self {
        Self::new(active_key)
            .with_mode(PayloadEncryptMode::EncryptResponseOnly)
            .with_replay_guard_enabled(false)
            .with_exempt_paths([PRESET_EXEMPT_HEALTHZ, PRESET_EXEMPT_READYZ])
    }

    /// Enterprise preset #4: opportunistic dual-client migration gateway (`Opportunistic` + `Base64Url`).
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `Self` - Opportunistic gateway configuration.
    pub fn opportunistic_gateway(active_key: PayloadEncryptKey) -> Self {
        Self::new(active_key)
            .with_mode(PayloadEncryptMode::Opportunistic)
            .with_wire_mode(PayloadWireMode::Base64Url)
            .with_emit_status_header(true)
            .with_exempt_paths([PRESET_EXEMPT_HEALTHZ, PRESET_EXEMPT_READYZ])
    }

    /// Enterprise preset #5: non-blocking dry-run audit profile (`MonitorOnly`).
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `Self` - Monitor-audit configuration.
    pub fn monitor_audit(active_key: PayloadEncryptKey) -> Self {
        Self::new(active_key)
            .with_mode(PayloadEncryptMode::MonitorOnly)
            .with_encrypt_responses(false)
            .with_emit_status_header(true)
    }

    /// Builds a [`PayloadEncryptConfig`] from a [`PayloadEncryptPreset`] variant and `active_key`.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptPreset` - Preset profile identifier.
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `Self` - Preset configuration.
    pub fn from_preset(preset: PayloadEncryptPreset, active_key: PayloadEncryptKey) -> Self {
        match preset {
            PayloadEncryptPreset::PciStrict => Self::pci_strict(active_key),
            PayloadEncryptPreset::KeyRotationGrace => Self::key_rotation_grace(active_key, []),
            PayloadEncryptPreset::ResponseSealOnly => Self::response_seal_only(active_key),
            PayloadEncryptPreset::OpportunisticGateway => Self::opportunistic_gateway(active_key),
            PayloadEncryptPreset::MonitorAudit => Self::monitor_audit(active_key),
        }
    }

    /// Enables or disables payload encryption globally.
    ///
    /// # Arguments
    ///
    /// - `bool` - Enable switch.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enabled(mut self, enabled: bool) -> Self {
        self.set_enabled(enabled);
        self
    }

    /// Sets the operating [`PayloadEncryptMode`].
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptMode` - Enforcement mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: PayloadEncryptMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets the default body wire encoding [`PayloadWireMode`].
    ///
    /// # Arguments
    ///
    /// - `PayloadWireMode` - Wire encoding (`Binary` or `Base64Url`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_wire_mode(mut self, wire_mode: PayloadWireMode) -> Self {
        self.set_wire_mode(wire_mode);
        self
    }

    /// Appends one grace decryption key to the key rotation ring.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptKey` - Grace key accepted for decryption.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_grace_key(mut self, key: PayloadEncryptKey) -> Self {
        self.get_mut_grace_keys().push(key);
        self
    }

    /// Appends multiple grace decryption keys to the key rotation ring.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of grace keys.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_grace_keys<I>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = PayloadEncryptKey>,
    {
        self.get_mut_grace_keys().extend(keys);
        self
    }

    /// Sets the custom envelope header name (default `"x-payload-enc"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Header name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_enc_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_enc_header(name.into());
        self
    }

    /// Sets the custom nonce header name (default `"x-payload-nonce"`).
    ///
    /// # Arguments
    ///
    /// - `S` - Header name string.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_nonce_header<S>(mut self, name: S) -> Self
    where
        S: Into<String>,
    {
        self.set_nonce_header(name.into());
        self
    }

    /// Sets an optional tenant request header whose value is bound into AEAD AAD.
    ///
    /// # Arguments
    ///
    /// - `Option<String>` - Optional tenant header name.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_tenant_aad_header(mut self, header: Option<String>) -> Self {
        self.set_tenant_aad_header(header);
        self
    }

    /// Controls whether incoming envelope and nonce headers are stripped after successful decryption.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to strip incoming envelope headers.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_strip_request_envelope_headers(mut self, strip: bool) -> Self {
        self.set_strip_request_envelope_headers(strip);
        self
    }

    /// Controls whether outgoing responses are encrypted.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to encrypt outgoing responses.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_encrypt_responses(mut self, encrypt: bool) -> Self {
        self.set_encrypt_responses(encrypt);
        self
    }

    /// Controls whether `X-Payload-Enc-Status` diagnostic headers are emitted on outgoing responses.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to emit status header.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_emit_status_header(mut self, emit: bool) -> Self {
        self.set_emit_status_header(emit);
        self
    }

    /// Enables or disables sliding-window anti-replay nonce tracking.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to enable replay protection.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_replay_guard_enabled(mut self, enabled: bool) -> Self {
        self.set_replay_guard_enabled(enabled);
        self
    }

    /// Sets the anti-replay sliding-window duration in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Retention window in seconds (`>= 1` when replay guard is enabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_replay_window_secs(mut self, secs: u64) -> Self {
        self.set_replay_window_secs(secs);
        self
    }

    /// Sets the per-shard replay-nonce ring capacity (`32` shards total).
    ///
    /// # Arguments
    ///
    /// - `usize` - Capacity per shard (`>= 1` when replay guard is enabled).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_replay_shard_capacity(mut self, cap: usize) -> Self {
        self.set_replay_shard_capacity(cap);
        self
    }

    /// Sets the strict maximum incoming encrypted body size in bytes (`>= 16`).
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum encrypted payload length in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_ciphertext_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_ciphertext_bytes(max_bytes);
        self
    }

    /// Appends exact protected paths subject to payload encryption.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of `/`-anchored path strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_protected_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_protected_paths()
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Appends segment-bounded protected path prefixes subject to payload encryption.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of `/`-anchored prefix strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_protected_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_protected_prefixes()
            .extend(prefixes.into_iter().map(Into::into));
        self
    }

    /// Appends exact exempt paths bypassing payload encryption.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of `/`-anchored path strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_paths<I, S>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_exempt_paths()
            .extend(paths.into_iter().map(Into::into));
        self
    }

    /// Appends segment-bounded exempt path prefixes bypassing payload encryption.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of `/`-anchored prefix strings.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_exempt_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.get_mut_exempt_prefixes()
            .extend(prefixes.into_iter().map(Into::into));
        self
    }

    /// Sets the `Content-Type` header emitted on frozen rejection responses.
    ///
    /// # Arguments
    ///
    /// - `S` - Content-Type header value.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_content_type<S>(mut self, content_type: S) -> Self
    where
        S: Into<String>,
    {
        self.set_reject_content_type(content_type.into());
        self
    }
}

/// Inherent sliding-window anti-replay implementation for [`ReplayNonceGuard`].
impl ReplayNonceGuard {
    /// Creates a new 32-shard cache-line-aligned anti-replay guard.
    ///
    /// # Arguments
    ///
    /// - `u64` - Sliding-window duration in seconds (`>= 1`).
    /// - `usize` - Ring capacity per shard (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Ready replay-nonce guard.
    pub(crate) fn new(window_secs: u64, shard_capacity: usize) -> Self {
        let shards: Box<[ReplayShard; REPLAY_SHARD_COUNT]> = Box::new(from_fn(|_: usize| {
            let slots: Box<[(u128, u64)]> = vec![(0u128, 0u64); shard_capacity].into_boxed_slice();
            ReplayShard {
                ring: Mutex::new(ReplayShardRing { slots, cursor: 0 }),
            }
        }));
        Self {
            epoch: Instant::now(),
            window_ms: window_secs.saturating_mul(1_000),
            shards,
        }
    }

    /// Atomically checks whether `(kid_hash32, nonce)` was seen within the sliding window and records it if fresh.
    ///
    /// # Arguments
    ///
    /// - `u32` - Precomputed 32-bit key identifier hash.
    /// - `&[u8; AEAD_NONCE_LEN]` - 96-bit AEAD nonce.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when fresh and recorded; `false` when a replay was detected.
    #[inline]
    pub(crate) fn check_and_record(&self, kid_hash32: u32, nonce: &[u8; AEAD_NONCE_LEN]) -> bool {
        let Self {
            epoch,
            window_ms,
            shards,
        } = self;
        let now_ms: u64 = (epoch.elapsed().as_millis() as u64).saturating_add(1);
        let (shard_idx, fp): (usize, u128) = pack_replay_fingerprint(kid_hash32, nonce);
        let Ok(mut guard) = shards[shard_idx].ring.lock() else {
            return true;
        };
        for &(seen_fp, expires_ms) in guard.slots.iter() {
            if expires_ms >= now_ms && seen_fp == fp {
                return false;
            }
        }
        let cursor: usize = guard.cursor;
        let len: usize = guard.slots.len();
        guard.slots[cursor] = (fp, now_ms.saturating_add(*window_ms));
        guard.cursor = if cursor + 1 == len { 0 } else { cursor + 1 };
        true
    }
}

/// Internal runtime helpers on [`PayloadEncryptEngineInner`].
impl PayloadEncryptEngineInner {
    /// Returns the calling thread's isolated telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&PayloadEncryptTelemetryStripe` - Cache-line-isolated atomic stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &PayloadEncryptTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe_index()]
    }

    /// Generates a fresh 96-bit outbound AEAD nonce combining `nonce_salt` and a monotonic atomic counter.
    ///
    /// # Returns
    ///
    /// - `[u8; AEAD_NONCE_LEN]` - Unique 96-bit nonce.
    #[inline(always)]
    pub(crate) fn next_outbound_nonce(&self) -> [u8; AEAD_NONCE_LEN] {
        let Self {
            nonce_salt,
            nonce_counter,
            ..
        } = self;
        let seq: u64 = nonce_counter.fetch_add(1, Ordering::Relaxed);
        let seq_bytes: [u8; 8] = seq.to_le_bytes();
        [
            nonce_salt[0],
            nonce_salt[1],
            nonce_salt[2],
            nonce_salt[3],
            seq_bytes[0],
            seq_bytes[1],
            seq_bytes[2],
            seq_bytes[3],
            seq_bytes[4],
            seq_bytes[5],
            seq_bytes[6],
            seq_bytes[7],
        ]
    }

    /// Looks up a key entry in the compiled active + grace rotation ring by `kid`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate key identifier from `X-Payload-Enc`.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledKeyEntry>` - Matching key entry, or `None` if unknown.
    #[inline(always)]
    pub(crate) fn find_key(&self, kid: &str) -> Option<&CompiledKeyEntry> {
        let Self { keys, .. } = self;
        let target_len: usize = kid.len();
        keys.iter().find(|entry: &&CompiledKeyEntry| {
            entry.kid.len() == target_len && entry.kid.as_ref() == kid
        })
    }

    /// Checks whether a normalized route path is exempt or unprotected.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized incoming request path.
    ///
    /// # Returns
    ///
    /// - `Result<(), PayloadEncryptDecision>` - `Ok(())` when protected, or `Err(BypassExemptRoute | BypassUnprotectedRoute)`.
    #[inline(always)]
    pub(crate) fn check_route_policy(&self, norm_path: &str) -> Result<(), PayloadEncryptDecision> {
        let Self {
            protected_routes,
            exempt_routes,
            ..
        } = self;
        if exempt_routes.has_entries && matches_route_set(exempt_routes, norm_path) {
            return Err(PayloadEncryptDecision::BypassExemptRoute);
        }
        if protected_routes.has_entries && !matches_route_set(protected_routes, norm_path) {
            return Err(PayloadEncryptDecision::BypassUnprotectedRoute);
        }
        Ok(())
    }

    /// Records a policy rejection or monitor-only observation and stages wire emission when blocking.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `PayloadEncryptDecision` - Specific failure decision.
    /// - `PendingRejectKind` - HTTP status classification (`400`/`401`/`413`/`422`).
    /// - `Option<String>` - Optional key identifier parsed before failure.
    /// - `PayloadWireMode` - Effective wire mode.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` in `MonitorOnly`, or `None` to flush frozen rejection in `handle`.
    #[cold]
    #[inline(never)]
    pub(crate) fn record_failure(
        &self,
        ctx: &mut Context,
        decision: PayloadEncryptDecision,
        reject_kind: PendingRejectKind,
        kid: Option<String>,
        wire_mode: PayloadWireMode,
    ) -> Option<Status> {
        let Self { mode, .. } = self;
        let stripe: &PayloadEncryptTelemetryStripe = self.stripe();
        if *mode == PayloadEncryptMode::MonitorOnly {
            let _: u64 = stripe
                .monitor_only_violations
                .fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                PayloadEncryptSummary {
                    decision: PayloadEncryptDecision::MonitoredViolation,
                    kid,
                    wire_mode,
                    request_decrypted: false,
                    used_grace_key: false,
                    response_encrypted: false,
                    blocked: false,
                    monitored: true,
                    bypassed: false,
                    request_plaintext_bytes: 0,
                    response_ciphertext_bytes: 0,
                },
            );
            return Some(Status::Continue);
        }
        match decision {
            PayloadEncryptDecision::RejectedMissingEnvelope => {
                let _: u64 = stripe
                    .rejected_missing_envelope
                    .fetch_add(1, Ordering::Relaxed);
            }
            PayloadEncryptDecision::RejectedMalformedEnvelope => {
                let _: u64 = stripe
                    .rejected_malformed_envelope
                    .fetch_add(1, Ordering::Relaxed);
            }
            PayloadEncryptDecision::RejectedUnknownKey => {
                let _: u64 = stripe.rejected_unknown_key.fetch_add(1, Ordering::Relaxed);
            }
            PayloadEncryptDecision::RejectedAuthFailed => {
                let _: u64 = stripe.rejected_auth_failed.fetch_add(1, Ordering::Relaxed);
            }
            PayloadEncryptDecision::RejectedReplayNonce => {
                let _: u64 = stripe.rejected_replay_nonce.fetch_add(1, Ordering::Relaxed);
            }
            PayloadEncryptDecision::RejectedTooLarge => {
                let _: u64 = stripe.rejected_too_large.fetch_add(1, Ordering::Relaxed);
            }
            _ => {
                let _: u64 = stripe.rejected_invalid_wire.fetch_add(1, Ordering::Relaxed);
            }
        }
        put_summary_slot(
            ctx,
            PayloadEncryptSummary {
                decision,
                kid,
                wire_mode,
                request_decrypted: false,
                used_grace_key: false,
                response_encrypted: false,
                blocked: true,
                monitored: false,
                bypassed: false,
                request_plaintext_bytes: 0,
                response_ciphertext_bytes: 0,
            },
        );
        store_pending_reject(ctx, reject_kind);
        None
    }
}

/// Core compilation, AEAD seal/open helpers, middleware evaluation, and telemetry APIs for [`PayloadEncryptEngine`].
impl PayloadEncryptEngine {
    /// Validates and compiles `config` into an immutable zero-dependency [`PayloadEncryptEngine`].
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptConfig` - Declarative encryption, key rotation, replay, and route configuration.
    ///
    /// # Returns
    ///
    /// - `PayloadEncryptResult<Self>` - Compiled engine handle or validation error.
    pub fn compile(config: PayloadEncryptConfig) -> PayloadEncryptResult<Self> {
        let active_raw_kid: &str = config.get_active_key().get_kid().as_str();
        if active_raw_kid.is_empty() {
            return Err(PayloadEncryptError::EmptyActiveKid);
        }
        let active_kid: Box<str> = validate_kid(active_raw_kid)?;
        let active_key_bytes: [u8; AEAD_KEY_LEN] = config.get_active_key().get_key();
        if active_key_bytes.iter().all(|&b: &u8| b == 0) {
            return Err(PayloadEncryptError::ZeroKey(active_kid.into_string()));
        }
        let mut keys: Vec<CompiledKeyEntry> = Vec::with_capacity(1 + config.get_grace_keys().len());
        keys.push(CompiledKeyEntry {
            kid_hash32: hash_kid_u32(active_kid.as_ref()),
            kid: active_kid,
            key: active_key_bytes,
            is_grace: false,
        });
        for grace in config.get_grace_keys() {
            let g_kid: Box<str> = validate_kid(grace.get_kid().as_str())?;
            if keys
                .iter()
                .any(|existing: &CompiledKeyEntry| existing.kid == g_kid)
            {
                return Err(PayloadEncryptError::DuplicateKid(g_kid.into_string()));
            }
            let g_bytes: [u8; AEAD_KEY_LEN] = grace.get_key();
            if g_bytes.iter().all(|&b: &u8| b == 0) {
                return Err(PayloadEncryptError::ZeroKey(g_kid.into_string()));
            }
            keys.push(CompiledKeyEntry {
                kid_hash32: hash_kid_u32(g_kid.as_ref()),
                kid: g_kid,
                key: g_bytes,
                is_grace: true,
            });
        }
        let enc_header: Box<str> = normalize_header_name(config.get_enc_header().as_str())?;
        let nonce_header: Box<str> = normalize_header_name(config.get_nonce_header().as_str())?;
        let tenant_aad_header: Option<Box<str>> = match config.try_get_tenant_aad_header() {
            Some(raw) => Some(normalize_header_name(raw.as_str())?),
            None => None,
        };
        if config.get_max_ciphertext_bytes() < AEAD_TAG_LEN {
            return Err(PayloadEncryptError::InvalidMaxCiphertextBytes);
        }
        let replay_guard: Option<ReplayNonceGuard> = if config.get_replay_guard_enabled() {
            if config.get_replay_window_secs() == 0 || config.get_replay_shard_capacity() == 0 {
                return Err(PayloadEncryptError::InvalidReplayWindow);
            }
            Some(ReplayNonceGuard::new(
                config.get_replay_window_secs(),
                config.get_replay_shard_capacity(),
            ))
        } else {
            None
        };
        let protected_routes: CompiledRouteSet = compile_route_set(
            config.get_protected_paths(),
            config.get_protected_prefixes(),
        )?;
        let exempt_routes: CompiledRouteSet =
            compile_route_set(config.get_exempt_paths(), config.get_exempt_prefixes())?;
        let content_type: Box<str> =
            validate_header_value(config.get_reject_content_type().as_str())?;
        let emit_status_header: bool = config.get_emit_status_header();
        let body_400: Box<[u8]> = config.get_bad_request_body().as_bytes().into();
        let body_401: Box<[u8]> = config.get_unauthorized_body().as_bytes().into();
        let body_413: Box<[u8]> = config.get_too_large_body().as_bytes().into();
        let body_422: Box<[u8]> = config.get_unprocessable_body().as_bytes().into();
        let wire_400: FrozenWirePair = build_frozen_reject_pair(
            WIRE_400_STATUS_LINE,
            content_type.as_ref(),
            &body_400,
            emit_status_header,
        );
        let wire_401: FrozenWirePair = build_frozen_reject_pair(
            WIRE_401_STATUS_LINE,
            content_type.as_ref(),
            &body_401,
            emit_status_header,
        );
        let wire_413: FrozenWirePair = build_frozen_reject_pair(
            WIRE_413_STATUS_LINE,
            content_type.as_ref(),
            &body_413,
            emit_status_header,
        );
        let wire_422: FrozenWirePair = build_frozen_reject_pair(
            WIRE_422_STATUS_LINE,
            content_type.as_ref(),
            &body_422,
            emit_status_header,
        );
        let wire_mode: PayloadWireMode = config.get_wire_mode();
        let mut active_enc_header_value: String = String::with_capacity(
            ENV_HEADER_PREFIX.len() + keys[0].kid.len() + ENV_HEADER_ALG_SUFFIX.len(),
        );
        active_enc_header_value.push_str(ENV_HEADER_PREFIX);
        active_enc_header_value.push_str(keys[0].kid.as_ref());
        active_enc_header_value.push_str(ENV_HEADER_ALG_SUFFIX);
        let telemetry: Box<[PayloadEncryptTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| PayloadEncryptTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(PayloadEncryptEngineInner {
                enabled: config.get_enabled(),
                mode: config.get_mode(),
                wire_mode,
                keys: keys.into_boxed_slice(),
                active_enc_header_value: active_enc_header_value.into_boxed_str(),
                enc_header,
                nonce_header,
                tenant_aad_header,
                strip_request_envelope_headers: config.get_strip_request_envelope_headers(),
                encrypt_responses: config.get_encrypt_responses(),
                emit_status_header,
                max_ciphertext_bytes: config.get_max_ciphertext_bytes(),
                protected_routes,
                exempt_routes,
                replay_guard,
                nonce_salt: generate_nonce_salt(),
                nonce_counter: AtomicU64::new(1),
                rejects: FrozenRejectFrames {
                    content_type,
                    body_400,
                    body_401,
                    body_413,
                    body_422,
                    wire_400,
                    wire_401,
                    wire_413,
                    wire_422,
                },
                telemetry,
            }),
        })
    }

    /// Returns the active encryption key identifier (`kid`).
    ///
    /// # Returns
    ///
    /// - `&str` - Active key identifier.
    #[inline(always)]
    pub fn active_kid(&self) -> &str {
        let Self { inner } = self;
        inner.keys[0].kid.as_ref()
    }

    /// Returns the configured [`PayloadEncryptMode`].
    ///
    /// # Returns
    ///
    /// - `PayloadEncryptMode` - Active enforcement mode.
    #[inline(always)]
    pub fn mode(&self) -> PayloadEncryptMode {
        let Self { inner } = self;
        inner.mode
    }

    /// Returns the default configured [`PayloadWireMode`].
    ///
    /// # Returns
    ///
    /// - `PayloadWireMode` - Configured wire encoding mode.
    #[inline(always)]
    pub fn wire_mode(&self) -> PayloadWireMode {
        let Self { inner } = self;
        inner.wire_mode
    }

    /// Reports whether `path` is protected by this engine's compiled protected and exempt route rules.
    ///
    /// # Arguments
    ///
    /// - `&str` - Candidate HTTP request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the path is subject to payload encryption.
    #[inline]
    pub fn is_route_protected(&self, path: &str) -> bool {
        let Self { inner } = self;
        let norm: &str = normalize_request_path(path);
        inner.check_route_policy(norm).is_ok()
    }

    /// Encrypts `plaintext` using the active key (or explicit `key_override`) and returns `(enc_header, nonce_header, wire_body)`.
    ///
    /// # Arguments
    ///
    /// - `&Method` - HTTP request method bound into AAD.
    /// - `&str` - HTTP request path bound into AAD.
    /// - `Option<&str>` - Optional tenant header value bound into AAD.
    /// - `&[u8]` - Plaintext payload bytes.
    /// - `Option<[u8; AEAD_NONCE_LEN]>` - Optional explicit 96-bit nonce (generates a fresh nonce when `None`).
    ///
    /// # Returns
    ///
    /// - `(String, String, Vec<u8>)` - `(x_payload_enc, x_payload_nonce, wire_ciphertext)`.
    pub fn encrypt_payload(
        &self,
        method: &Method,
        path: &str,
        tenant: Option<&str>,
        plaintext: &[u8],
        explicit_nonce: Option<[u8; AEAD_NONCE_LEN]>,
    ) -> (String, String, Vec<u8>) {
        let Self { inner } = self;
        let nonce: [u8; AEAD_NONCE_LEN] =
            explicit_nonce.unwrap_or_else(|| inner.next_outbound_nonce());
        let method_b: &[u8] = method_aad_bytes(method);
        let sep: [u8; 1] = [AAD_SEPARATOR];
        let sealed: Vec<u8> = match tenant {
            Some(t) => aead_seal(
                &inner.keys[0].key,
                &nonce,
                &[method_b, &sep, path.as_bytes(), &sep, t.as_bytes()],
                plaintext,
            ),
            None => aead_seal(
                &inner.keys[0].key,
                &nonce,
                &[method_b, &sep, path.as_bytes()],
                plaintext,
            ),
        };
        let wire_body: Vec<u8> = match inner.wire_mode {
            PayloadWireMode::Binary => sealed,
            PayloadWireMode::Base64Url => encode_b64url(&sealed),
        };
        let mut nonce_buf: [MaybeUninit<u8>; NONCE_B64URL_LEN] =
            [const { MaybeUninit::uninit() }; NONCE_B64URL_LEN];
        let nonce_b64: &str = encode_nonce_b64url_stack(&nonce, &mut nonce_buf);
        (
            inner.active_enc_header_value.as_ref().to_owned(),
            nonce_b64.to_owned(),
            wire_body,
        )
    }

    /// Decrypts a wire payload directly using the compiled key rotation ring (without mutating replay state or telemetry).
    ///
    /// # Arguments
    ///
    /// - `&str` - `X-Payload-Enc` envelope header value.
    /// - `&str` - `X-Payload-Nonce` Base64URL nonce header value.
    /// - `&Method` - HTTP request method bound into AAD.
    /// - `&str` - HTTP request path bound into AAD.
    /// - `Option<&str>` - Optional tenant header value bound into AAD.
    /// - `&[u8]` - Wire ciphertext body bytes.
    ///
    /// # Returns
    ///
    /// - `Option<Vec<u8>>` - Decrypted plaintext bytes on success, or `None` on any error.
    pub fn decrypt_payload(
        &self,
        enc_header_val: &str,
        nonce_header_val: &str,
        method: &Method,
        path: &str,
        tenant: Option<&str>,
        wire_body: &[u8],
    ) -> Option<Vec<u8>> {
        let Self { inner } = self;
        let (kid, mode_override): ParsedEnvelope<'_> = parse_envelope_header(enc_header_val)?;
        let nonce: [u8; AEAD_NONCE_LEN] = decode_nonce_b64url(nonce_header_val)?;
        let key_entry: &CompiledKeyEntry = inner.find_key(kid)?;
        let eff_wire_mode: PayloadWireMode = mode_override.unwrap_or(inner.wire_mode);
        let decoded_buf: Vec<u8>;
        let sealed: &[u8] = match eff_wire_mode {
            PayloadWireMode::Binary => wire_body,
            PayloadWireMode::Base64Url => {
                decoded_buf = decode_b64url(wire_body)?;
                &decoded_buf
            }
        };
        if sealed.len() < AEAD_TAG_LEN {
            return None;
        }
        let method_b: &[u8] = method_aad_bytes(method);
        let sep: [u8; 1] = [AAD_SEPARATOR];
        match tenant {
            Some(t) => aead_open(
                &key_entry.key,
                &nonce,
                &[method_b, &sep, path.as_bytes(), &sep, t.as_bytes()],
                sealed,
            ),
            None => aead_open(
                &key_entry.key,
                &nonce,
                &[method_b, &sep, path.as_bytes()],
                sealed,
            ),
        }
    }

    /// Evaluates and decrypts an incoming request synchronously with zero async future allocation.
    ///
    /// Returns `Some(Status::Continue)` when decrypted, bypassed, passed through, or observed under
    /// `MonitorOnly`, or `None` after staging a frozen `400`/`401`/`413`/`422` rejection for `handle`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` or `None` when short-circuiting asynchronously.
    #[inline]
    pub fn evaluate_request_sync(&self, ctx: &mut Context) -> Option<Status> {
        let Self { inner } = self;
        let stripe: &PayloadEncryptTelemetryStripe = inner.stripe();
        if !inner.enabled {
            let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                PayloadEncryptSummary {
                    decision: PayloadEncryptDecision::BypassDisabled,
                    kid: None,
                    wire_mode: inner.wire_mode,
                    request_decrypted: false,
                    used_grace_key: false,
                    response_encrypted: false,
                    blocked: false,
                    monitored: false,
                    bypassed: true,
                    request_plaintext_bytes: 0,
                    response_ciphertext_bytes: 0,
                },
            );
            return Some(Status::Continue);
        }
        if inner.exempt_routes.has_entries || inner.protected_routes.has_entries {
            let norm_path: &str = normalize_request_path(ctx.get_request().get_path().as_str());
            if let Err(bypass_decision) = inner.check_route_policy(norm_path) {
                let _: u64 = stripe.bypassed.fetch_add(1, Ordering::Relaxed);
                put_summary_slot(
                    ctx,
                    PayloadEncryptSummary {
                        decision: bypass_decision,
                        kid: None,
                        wire_mode: inner.wire_mode,
                        request_decrypted: false,
                        used_grace_key: false,
                        response_encrypted: false,
                        blocked: false,
                        monitored: false,
                        bypassed: true,
                        request_plaintext_bytes: 0,
                        response_ciphertext_bytes: 0,
                    },
                );
                return Some(Status::Continue);
            }
        }
        if inner.mode == PayloadEncryptMode::EncryptResponseOnly {
            let _: u64 = stripe.passed_plaintext.fetch_add(1, Ordering::Relaxed);
            put_summary_slot(
                ctx,
                PayloadEncryptSummary {
                    decision: PayloadEncryptDecision::PassedPlaintext,
                    kid: None,
                    wire_mode: inner.wire_mode,
                    request_decrypted: false,
                    used_grace_key: false,
                    response_encrypted: false,
                    blocked: false,
                    monitored: false,
                    bypassed: false,
                    request_plaintext_bytes: 0,
                    response_ciphertext_bytes: 0,
                },
            );
            return Some(Status::Continue);
        }
        let (plaintext, kid, used_grace_key, eff_wire_mode): DecryptedRequestPayload = {
            let req: &Request = ctx.get_request();
            let (enc_opt, nonce_opt, tenant_opt): ScannedEncryptHeaders<'_> = scan_encrypt_headers(
                req.get_headers(),
                inner.enc_header.as_ref(),
                inner.nonce_header.as_ref(),
                inner.tenant_aad_header.as_deref(),
            );
            if enc_opt.is_none() && nonce_opt.is_none() {
                if inner.mode == PayloadEncryptMode::Opportunistic {
                    let _: u64 = stripe.passed_plaintext.fetch_add(1, Ordering::Relaxed);
                    put_summary_slot(
                        ctx,
                        PayloadEncryptSummary {
                            decision: PayloadEncryptDecision::PassedPlaintext,
                            kid: None,
                            wire_mode: inner.wire_mode,
                            request_decrypted: false,
                            used_grace_key: false,
                            response_encrypted: false,
                            blocked: false,
                            monitored: false,
                            bypassed: false,
                            request_plaintext_bytes: 0,
                            response_ciphertext_bytes: 0,
                        },
                    );
                    return Some(Status::Continue);
                }
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedMissingEnvelope,
                    PendingRejectKind::BadRequest,
                    None,
                    inner.wire_mode,
                );
            }
            let (Some(enc_val), Some(nonce_val)) = (enc_opt, nonce_opt) else {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedMalformedEnvelope,
                    PendingRejectKind::BadRequest,
                    None,
                    inner.wire_mode,
                );
            };
            let Some((kid, mode_override)) = parse_envelope_header(enc_val) else {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedMalformedEnvelope,
                    PendingRejectKind::BadRequest,
                    None,
                    inner.wire_mode,
                );
            };
            let eff_wire_mode: PayloadWireMode = mode_override.unwrap_or(inner.wire_mode);
            let Some(nonce) = decode_nonce_b64url(nonce_val) else {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedMalformedEnvelope,
                    PendingRejectKind::BadRequest,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            };
            let body: &[u8] = req.get_body().as_slice();
            if body.len() > inner.max_ciphertext_bytes {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedTooLarge,
                    PendingRejectKind::PayloadTooLarge,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            }
            let Some(key_entry) = inner.find_key(kid) else {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedUnknownKey,
                    PendingRejectKind::Unauthorized,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            };
            let decoded_buf: Vec<u8>;
            let sealed: &[u8] = match eff_wire_mode {
                PayloadWireMode::Binary => body,
                PayloadWireMode::Base64Url => {
                    let Some(decoded) = decode_b64url(body) else {
                        return inner.record_failure(
                            ctx,
                            PayloadEncryptDecision::RejectedInvalidWire,
                            PendingRejectKind::UnprocessableEntity,
                            Some(kid.to_owned()),
                            eff_wire_mode,
                        );
                    };
                    decoded_buf = decoded;
                    &decoded_buf
                }
            };
            if sealed.len() < AEAD_TAG_LEN {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedInvalidWire,
                    PendingRejectKind::UnprocessableEntity,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            }
            let method_b: &[u8] = method_aad_bytes(req.get_method());
            let path_b: &[u8] = req.get_path().as_bytes();
            let sep: [u8; 1] = [AAD_SEPARATOR];
            let plain_opt: Option<Vec<u8>> = match tenant_opt {
                Some(t) => aead_open(
                    &key_entry.key,
                    &nonce,
                    &[method_b, &sep, path_b, &sep, t.as_bytes()],
                    sealed,
                ),
                None => aead_open(&key_entry.key, &nonce, &[method_b, &sep, path_b], sealed),
            };
            let Some(plaintext) = plain_opt else {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedAuthFailed,
                    PendingRejectKind::Unauthorized,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            };
            if let Some(guard) = &inner.replay_guard
                && !guard.check_and_record(key_entry.kid_hash32, &nonce)
            {
                return inner.record_failure(
                    ctx,
                    PayloadEncryptDecision::RejectedReplayNonce,
                    PendingRejectKind::Unauthorized,
                    Some(kid.to_owned()),
                    eff_wire_mode,
                );
            }
            (
                plaintext,
                key_entry.kid.as_ref().to_owned(),
                key_entry.is_grace,
                eff_wire_mode,
            )
        };
        let plain_len: usize = plaintext.len();
        if used_grace_key {
            let _: u64 = stripe.decrypted_grace_key.fetch_add(1, Ordering::Relaxed);
        } else {
            let _: u64 = stripe.decrypted_active_key.fetch_add(1, Ordering::Relaxed);
        }
        if inner.mode != PayloadEncryptMode::MonitorOnly {
            let req_mut: &mut Request = ctx.get_mut_request();
            req_mut.set_body(plaintext);
            update_request_content_length_if_present(req_mut.get_mut_headers(), plain_len);
            if inner.strip_request_envelope_headers {
                let hdrs: &mut RequestHeaders = req_mut.get_mut_headers();
                let _: Option<VecDeque<String>> = hdrs.remove(inner.enc_header.as_ref());
                let _: Option<VecDeque<String>> = hdrs.remove(inner.nonce_header.as_ref());
            }
        }
        put_summary_slot(
            ctx,
            PayloadEncryptSummary {
                decision: PayloadEncryptDecision::Decrypted,
                kid: Some(kid),
                wire_mode: eff_wire_mode,
                request_decrypted: true,
                used_grace_key,
                response_encrypted: false,
                blocked: false,
                monitored: inner.mode == PayloadEncryptMode::MonitorOnly,
                bypassed: false,
                request_plaintext_bytes: plain_len,
                response_ciphertext_bytes: 0,
            },
        );
        Some(Status::Continue)
    }

    /// Emits a staged frozen HTTP/1.1 `400`/`401`/`413`/`422` wire rejection frame (or H2/H3 fallback).
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client transport stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `PendingRejectKind` - Staged rejection status classification.
    ///
    /// # Returns
    ///
    /// - `Result<(), ResponseError>` - Transport write outcome.
    pub(crate) async fn emit_pending_reject(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        kind: PendingRejectKind,
    ) -> Result<(), ResponseError> {
        let Self { inner } = self;
        let version: &HttpVersion = ctx.get_request().get_version();
        let is_http1: bool = *version == HttpVersion::Http1_1 || *version == HttpVersion::Http1_0;
        let is_head: bool = ctx.get_request().get_method().is_head();
        let (wire_pair, status_code, body): (&FrozenWirePair, usize, &[u8]) = match kind {
            PendingRejectKind::BadRequest => (
                &inner.rejects.wire_400,
                HttpStatus::BadRequest.code(),
                inner.rejects.body_400.as_ref(),
            ),
            PendingRejectKind::Unauthorized => (
                &inner.rejects.wire_401,
                HttpStatus::Unauthorized.code(),
                inner.rejects.body_401.as_ref(),
            ),
            PendingRejectKind::PayloadTooLarge => (
                &inner.rejects.wire_413,
                HttpStatus::PayloadTooLarge.code(),
                inner.rejects.body_413.as_ref(),
            ),
            PendingRejectKind::UnprocessableEntity => (
                &inner.rejects.wire_422,
                HttpStatus::UnprocessableEntity.code(),
                inner.rejects.body_422.as_ref(),
            ),
        };
        if is_http1 {
            let wire: &[u8] = if is_head { &wire_pair.1 } else { &wire_pair.0 };
            stream.try_send(wire).await?;
            return stream.try_flush().await;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(status_code)
            .set_header(CONTENT_TYPE, inner.rejects.content_type.as_ref());
        if inner.emit_status_header {
            resp.set_header(HEADER_PAYLOAD_ENC_STATUS, LABEL_REJECTED);
        }
        if !is_head {
            resp.set_body(body);
        }
        ctx.try_send_response(stream).await
    }

    /// Encrypts the outbound response payload synchronously on protected routes and updates summary/headers.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    #[inline]
    pub fn apply_response_sync(&self, ctx: &mut Context) -> Status {
        let Self { inner } = self;
        let stripe: &PayloadEncryptTelemetryStripe = inner.stripe();
        let _: u64 = stripe.total_responses.fetch_add(1, Ordering::Relaxed);
        if !inner.enabled {
            return Status::Continue;
        }
        let summary_opt: Option<PayloadEncryptSummary> = get_summary_slot(ctx);
        if let Some(summary) = &summary_opt
            && (summary.get_bypassed() || summary.get_blocked())
        {
            if inner.emit_status_header {
                set_response_header_in_place(
                    ctx.get_mut_response(),
                    HEADER_PAYLOAD_ENC_STATUS,
                    summary.get_decision().as_status_label(),
                );
            }
            return Status::Continue;
        }
        let should_encrypt: bool = match inner.mode {
            PayloadEncryptMode::MonitorOnly => false,
            PayloadEncryptMode::EncryptResponseOnly => {
                if inner.exempt_routes.has_entries || inner.protected_routes.has_entries {
                    let norm: &str = normalize_request_path(ctx.get_request().get_path().as_str());
                    inner.check_route_policy(norm).is_ok()
                } else {
                    true
                }
            }
            PayloadEncryptMode::RequireEncrypted => inner.encrypt_responses,
            PayloadEncryptMode::Opportunistic => {
                inner.encrypt_responses
                    && summary_opt
                        .as_ref()
                        .is_some_and(PayloadEncryptSummary::get_request_decrypted)
            }
        };
        if !should_encrypt {
            if inner.emit_status_header {
                let label: &str = summary_opt
                    .as_ref()
                    .map_or(LABEL_PLAINTEXT, |s: &PayloadEncryptSummary| {
                        s.get_decision().as_status_label()
                    });
                set_response_header_in_place(
                    ctx.get_mut_response(),
                    HEADER_PAYLOAD_ENC_STATUS,
                    label,
                );
            }
            return Status::Continue;
        }
        let eff_wire_mode: PayloadWireMode = summary_opt
            .as_ref()
            .map_or(inner.wire_mode, PayloadEncryptSummary::get_wire_mode);
        let nonce: [u8; AEAD_NONCE_LEN] = inner.next_outbound_nonce();
        let wire_body: Vec<u8> = {
            let req: &Request = ctx.get_request();
            let method_b: &[u8] = method_aad_bytes(req.get_method());
            let path_b: &[u8] = req.get_path().as_bytes();
            let tenant_opt: Option<&str> =
                inner.tenant_aad_header.as_deref().and_then(|t_name: &str| {
                    scan_encrypt_headers(
                        req.get_headers(),
                        inner.enc_header.as_ref(),
                        inner.nonce_header.as_ref(),
                        Some(t_name),
                    )
                    .2
                });
            let sep: [u8; 1] = [AAD_SEPARATOR];
            let plain: &[u8] = ctx.get_response().get_body().as_slice();
            let sealed: Vec<u8> = match tenant_opt {
                Some(t) => aead_seal(
                    &inner.keys[0].key,
                    &nonce,
                    &[method_b, &sep, path_b, &sep, t.as_bytes()],
                    plain,
                ),
                None => aead_seal(&inner.keys[0].key, &nonce, &[method_b, &sep, path_b], plain),
            };
            match eff_wire_mode {
                PayloadWireMode::Binary => sealed,
                PayloadWireMode::Base64Url => encode_b64url(&sealed),
            }
        };
        let ct_len: usize = wire_body.len();
        let mut nonce_buf: [MaybeUninit<u8>; NONCE_B64URL_LEN] =
            [const { MaybeUninit::uninit() }; NONCE_B64URL_LEN];
        let nonce_b64: &str = encode_nonce_b64url_stack(&nonce, &mut nonce_buf);
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_body(wire_body);
        set_response_header_in_place(
            resp,
            inner.enc_header.as_ref(),
            inner.active_enc_header_value.as_ref(),
        );
        set_response_header_in_place(resp, inner.nonce_header.as_ref(), nonce_b64);
        if inner.emit_status_header {
            set_response_header_in_place(resp, HEADER_PAYLOAD_ENC_STATUS, LABEL_ENCRYPTED);
        }
        let _: u64 = stripe.encrypted_responses.fetch_add(1, Ordering::Relaxed);
        update_summary_response_encrypted(ctx, inner.keys[0].kid.as_ref(), eff_wire_mode, ct_len);
        Status::Continue
    }

    /// Aggregates a point-in-time [`PayloadEncryptStats`] snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `PayloadEncryptStats` - Aggregated telemetry counters.
    #[must_use]
    pub fn stats(&self) -> PayloadEncryptStats {
        let Self { inner } = self;
        let mut snap: PayloadEncryptStats = PayloadEncryptStats::default();
        for stripe in inner.telemetry.iter() {
            snap.total_responses += stripe.total_responses.load(Ordering::Relaxed);
            snap.decrypted_active_key += stripe.decrypted_active_key.load(Ordering::Relaxed);
            snap.decrypted_grace_key += stripe.decrypted_grace_key.load(Ordering::Relaxed);
            snap.encrypted_responses += stripe.encrypted_responses.load(Ordering::Relaxed);
            snap.passed_plaintext += stripe.passed_plaintext.load(Ordering::Relaxed);
            snap.bypassed += stripe.bypassed.load(Ordering::Relaxed);
            snap.rejected_missing_envelope +=
                stripe.rejected_missing_envelope.load(Ordering::Relaxed);
            snap.rejected_malformed_envelope +=
                stripe.rejected_malformed_envelope.load(Ordering::Relaxed);
            snap.rejected_unknown_key += stripe.rejected_unknown_key.load(Ordering::Relaxed);
            snap.rejected_auth_failed += stripe.rejected_auth_failed.load(Ordering::Relaxed);
            snap.rejected_replay_nonce += stripe.rejected_replay_nonce.load(Ordering::Relaxed);
            snap.rejected_too_large += stripe.rejected_too_large.load(Ordering::Relaxed);
            snap.rejected_invalid_wire += stripe.rejected_invalid_wire.load(Ordering::Relaxed);
            snap.monitor_only_violations += stripe.monitor_only_violations.load(Ordering::Relaxed);
        }
        snap.total_requests = snap.decrypted_active_key
            + snap.decrypted_grace_key
            + snap.passed_plaintext
            + snap.bypassed
            + snap.rejected_missing_envelope
            + snap.rejected_malformed_envelope
            + snap.rejected_unknown_key
            + snap.rejected_auth_failed
            + snap.rejected_replay_nonce
            + snap.rejected_too_large
            + snap.rejected_invalid_wire
            + snap.monitor_only_violations;
        snap
    }

    /// Resets all 32 atomic telemetry stripes on this engine back to zero.
    pub fn reset_stats(&self) {
        let Self { inner } = self;
        for stripe in inner.telemetry.iter() {
            stripe.total_responses.store(0, Ordering::Relaxed);
            stripe.decrypted_active_key.store(0, Ordering::Relaxed);
            stripe.decrypted_grace_key.store(0, Ordering::Relaxed);
            stripe.encrypted_responses.store(0, Ordering::Relaxed);
            stripe.passed_plaintext.store(0, Ordering::Relaxed);
            stripe.bypassed.store(0, Ordering::Relaxed);
            stripe.rejected_missing_envelope.store(0, Ordering::Relaxed);
            stripe
                .rejected_malformed_envelope
                .store(0, Ordering::Relaxed);
            stripe.rejected_unknown_key.store(0, Ordering::Relaxed);
            stripe.rejected_auth_failed.store(0, Ordering::Relaxed);
            stripe.rejected_replay_nonce.store(0, Ordering::Relaxed);
            stripe.rejected_too_large.store(0, Ordering::Relaxed);
            stripe.rejected_invalid_wire.store(0, Ordering::Relaxed);
            stripe.monitor_only_violations.store(0, Ordering::Relaxed);
        }
    }
}

/// Process-wide lifecycle controller and context helpers for [`PayloadEncryptPlugin`].
impl PayloadEncryptPlugin {
    /// Compiles and installs `config` into the global [`PayloadEncryptPlugin`] singleton once.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptConfig` - Declarative configuration.
    ///
    /// # Returns
    ///
    /// - `PayloadEncryptResult<PayloadEncryptEngine>` - Cloned handle to the installed engine or error.
    pub fn init(config: PayloadEncryptConfig) -> PayloadEncryptResult<PayloadEncryptEngine> {
        let engine: PayloadEncryptEngine = PayloadEncryptEngine::compile(config)?;
        GLOBAL_PAYLOAD_ENCRYPT
            .set(engine.clone())
            .map_err(|_: PayloadEncryptEngine| PayloadEncryptError::AlreadyInitialized)?;
        Ok(engine)
    }

    /// Compiles and installs an enterprise [`PayloadEncryptPreset`] into the global singleton once.
    ///
    /// # Arguments
    ///
    /// - `PayloadEncryptPreset` - Preset profile variant.
    /// - `PayloadEncryptKey` - Active 256-bit key.
    ///
    /// # Returns
    ///
    /// - `PayloadEncryptResult<PayloadEncryptEngine>` - Cloned engine handle or error.
    pub fn init_preset(
        preset: PayloadEncryptPreset,
        active_key: PayloadEncryptKey,
    ) -> PayloadEncryptResult<PayloadEncryptEngine> {
        Self::init(PayloadEncryptConfig::from_preset(preset, active_key))
    }

    /// Returns a reference to the globally installed [`PayloadEncryptEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static PayloadEncryptEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    #[must_use]
    pub fn get() -> Option<&'static PayloadEncryptEngine> {
        GLOBAL_PAYLOAD_ENCRYPT.get()
    }

    /// Reports whether [`Self::init`] has installed the global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    #[must_use]
    pub fn is_initialized() -> bool {
        GLOBAL_PAYLOAD_ENCRYPT.get().is_some()
    }

    /// Reads the per-request [`PayloadEncryptSummary`] stored in `ctx`, if evaluated.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane context.
    ///
    /// # Returns
    ///
    /// - `Option<PayloadEncryptSummary>` - Stored summary snapshot, if present.
    #[inline(always)]
    #[must_use]
    pub fn summary(ctx: &Context) -> Option<PayloadEncryptSummary> {
        get_summary_slot(ctx)
    }

    /// Returns aggregated telemetry counters from the globally installed engine, if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<PayloadEncryptStats>` - Global telemetry snapshot, or `None`.
    #[must_use]
    pub fn global_stats() -> Option<PayloadEncryptStats> {
        GLOBAL_PAYLOAD_ENCRYPT
            .get()
            .map(PayloadEncryptEngine::stats)
    }

    /// Resets telemetry counters on the globally installed engine, if initialized.
    pub fn reset_global_stats() {
        if let Some(engine) = GLOBAL_PAYLOAD_ENCRYPT.get() {
            engine.reset_stats();
        }
    }
}

/// Implements [`ServerHook`] for [`PayloadEncryptRequestHook`] (`#[request_middleware(-177)]`).
impl ServerHook for PayloadEncryptRequestHook {
    /// Constructs a per-request [`PayloadEncryptRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously validates and decrypts incoming request payloads without async future allocation.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` synchronously, or `None` when flushing a frozen rejection.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_PAYLOAD_ENCRYPT.get() else {
            return Some(Status::Continue);
        };
        engine.evaluate_request_sync(ctx)
    }

    /// Flushes any staged frozen `400`/`401`/`413`/`422` wire rejection frame and short-circuits the pipeline.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on policy rejection, or `Status::Continue`.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_PAYLOAD_ENCRYPT.get() else {
            return Status::Continue;
        };
        if let Some(pending) = take_pending_reject(ctx) {
            let _: Result<(), ResponseError> =
                engine.emit_pending_reject(stream, ctx, pending).await;
            return Status::Reject;
        }
        let _: Option<Status> = engine.evaluate_request_sync(ctx);
        if let Some(pending) = take_pending_reject(ctx) {
            let _: Result<(), ResponseError> =
                engine.emit_pending_reject(stream, ctx, pending).await;
            return Status::Reject;
        }
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`PayloadEncryptResponseHook`] (`#[response_middleware(-85)]`).
impl ServerHook for PayloadEncryptResponseHook {
    /// Constructs a per-response [`PayloadEncryptResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously seals outbound response payloads without allocating an async future.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - Always `Some(Status::Continue)`.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        if let Some(engine) = GLOBAL_PAYLOAD_ENCRYPT.get() {
            return Some(engine.apply_response_sync(ctx));
        }
        Some(Status::Continue)
    }

    /// Async fallback delegating directly to [`PayloadEncryptEngine::apply_response_sync`].
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always [`Status::Continue`].
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        if let Some(engine) = GLOBAL_PAYLOAD_ENCRYPT.get() {
            return engine.apply_response_sync(ctx);
        }
        Status::Continue
    }
}
