use super::*;

/// Implements [`Hasher`] for [`DigestIdentityHasher`] reading 8 uniform entropy bytes directly from SHA-256 digests.
impl Hasher for DigestIdentityHasher {
    /// Returns the extracted 64-bit digest word.
    ///
    /// # Returns
    ///
    /// - `u64` - Uniform 64-bit hash key.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Reads bytes `8..16` from a 32-byte SHA-256 digest without hashing overhead.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Digest byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        if bytes.len() >= 16 {
            *state = u64::from_ne_bytes([
                bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14],
                bytes[15],
            ]);
        } else if bytes.len() >= 8 {
            *state = u64::from_ne_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
            ]);
        } else {
            let mut acc: u64 = 0;
            for &b in bytes {
                acc = (acc << 8) | u64::from(b);
            }
            *state = acc;
        }
    }
}

/// Default construction for [`Sha256State`].
impl Default for Sha256State {
    /// Initializes a fresh FIPS 180-4 SHA-256 streaming state.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized SHA-256 state.
    fn default() -> Self {
        Self::new()
    }
}

/// Streaming FIPS 180-4 SHA-256 implementation without heap allocations.
impl Sha256State {
    /// Creates a fresh SHA-256 hasher state initialized to `SHA256_INIT`.
    ///
    /// # Returns
    ///
    /// - `Self` - Fresh SHA-256 state.
    #[inline]
    pub fn new() -> Self {
        Self {
            state: SHA256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    /// Creates a SHA-256 state pre-seeded from a compressed 64-byte midstate block.
    ///
    /// # Arguments
    ///
    /// - `[u32; 8]` - Precomputed state after compressing 64 prefix bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Pre-seeded streaming SHA-256 state.
    #[inline]
    pub(crate) fn from_block_midstate(midstate: [u32; 8]) -> Self {
        Self {
            state: midstate,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 64,
        }
    }

    /// Feeds `data` into the streaming SHA-256 state compressing aligned chunks directly without copy.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        let Self {
            state,
            buf,
            buf_len,
            total_bytes,
        } = self;
        *total_bytes = total_bytes.wrapping_add(data.len() as u64);
        let mut slice: &[u8] = data;
        if *buf_len > 0 {
            let need: usize = 64 - *buf_len;
            if slice.len() < need {
                buf[*buf_len..*buf_len + slice.len()].copy_from_slice(slice);
                *buf_len += slice.len();
                return;
            }
            buf[*buf_len..64].copy_from_slice(&slice[..need]);
            sha256_compress(state, buf);
            *buf_len = 0;
            slice = &slice[need..];
        }
        let (blocks, rem): (&[[u8; 64]], &[u8]) = slice.as_chunks::<64>();
        for block in blocks {
            sha256_compress(state, block);
        }
        if !rem.is_empty() {
            buf[..rem.len()].copy_from_slice(rem);
            *buf_len = rem.len();
        }
    }

    /// Pads and finalizes the SHA-256 state in-place into a 32-byte digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let Self {
            ref mut state,
            ref mut buf,
            buf_len,
            total_bytes,
        } = self;
        let bit_len: u64 = total_bytes.wrapping_mul(8);
        buf[buf_len] = 0x80;
        buf[buf_len + 1..64].fill(0);
        if buf_len < 56 {
            buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(state, buf);
        } else {
            sha256_compress(state, buf);
            let mut tail1: [u8; 64] = [0u8; 64];
            tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
            sha256_compress(state, &tail1);
        }
        sha256_state_to_bytes(state)
    }
}

/// Redacts precomputed midstate words when formatting [`HmacSha256Key`] for debugging.
impl Debug for HmacSha256Key {
    /// Formats [`HmacSha256Key`] without exposing secret-derived state.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_tuple(DEBUG_HMAC_KEY)
            .field(&DEBUG_REDACTED)
            .finish()
    }
}

/// Precomputed-midstate RFC 4231 HMAC-SHA256 implementation.
impl HmacSha256Key {
    /// Precomputes ipad and opad SHA-256 midstates for `secret` once at startup.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw secret key bytes of arbitrary length.
    ///
    /// # Returns
    ///
    /// - `Self` - Precomputed zero-allocation HMAC-SHA256 key.
    pub fn new(secret: &[u8]) -> Self {
        let mut key_block: [u8; 64] = [0u8; 64];
        if secret.len() > 64 {
            let hashed: [u8; 32] = WebhookVerifier::sha256(secret);
            key_block[..32].copy_from_slice(&hashed);
        } else {
            key_block[..secret.len()].copy_from_slice(secret);
        }
        let mut ipad: [u8; 64] = [0u8; 64];
        let mut opad: [u8; 64] = [0u8; 64];
        for i in 0..64usize {
            ipad[i] = key_block[i] ^ 0x36;
            opad[i] = key_block[i] ^ 0x5c;
        }
        let mut ipad_state: [u32; 8] = SHA256_INIT;
        sha256_compress(&mut ipad_state, &ipad);
        let mut opad_state: [u32; 8] = SHA256_INIT;
        sha256_compress(&mut opad_state, &opad);
        Self {
            ipad_state,
            opad_state,
        }
    }

    /// Computes HMAC-SHA256 over a single byte slice with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Message bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn sign(&self, data: &[u8]) -> [u8; 32] {
        let Self {
            ipad_state,
            opad_state,
        } = self;
        let inner_words: [u32; 8] = sha256_finish_words_from(*ipad_state, 64, data);
        hmac_finish_outer_words(*opad_state, &inner_words)
    }

    /// Computes HMAC-SHA256 over multiple non-contiguous message slices with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&[&[u8]]` - Ordered slices hashed as their concatenation.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 tag.
    #[inline]
    pub fn sign_parts(&self, parts: &[&[u8]]) -> [u8; 32] {
        let Self {
            ipad_state,
            opad_state,
        } = self;
        if let [a, b, c] = parts {
            let prefix_len: usize = a.len().saturating_add(b.len());
            if prefix_len <= 64 {
                let mut state: [u32; 8] = *ipad_state;
                let mut block: [u8; 64] = [0u8; 64];
                block[..a.len()].copy_from_slice(a);
                block[a.len()..prefix_len].copy_from_slice(b);
                let total_len: usize = prefix_len.saturating_add(c.len());
                if total_len < 56 {
                    block[prefix_len..total_len].copy_from_slice(c);
                    block[total_len] = 0x80;
                    let bit_len: u64 = (64u64.wrapping_add(total_len as u64)).wrapping_mul(8);
                    block[56..64].copy_from_slice(&bit_len.to_be_bytes());
                    sha256_compress(&mut state, &block);
                    return hmac_finish_outer_words(*opad_state, &state);
                }
                if total_len >= 64 {
                    let fill: usize = 64 - prefix_len;
                    block[prefix_len..64].copy_from_slice(&c[..fill]);
                    sha256_compress(&mut state, &block);
                    let inner_words: [u32; 8] = sha256_finish_words_from(state, 128, &c[fill..]);
                    return hmac_finish_outer_words(*opad_state, &inner_words);
                }
                block[prefix_len..total_len].copy_from_slice(c);
                block[total_len] = 0x80;
                sha256_compress(&mut state, &block);
                let mut tail1: [u8; 64] = [0u8; 64];
                let bit_len: u64 = (64u64.wrapping_add(total_len as u64)).wrapping_mul(8);
                tail1[56..64].copy_from_slice(&bit_len.to_be_bytes());
                sha256_compress(&mut state, &tail1);
                return hmac_finish_outer_words(*opad_state, &state);
            }
        }
        let mut inner: Sha256State = Sha256State::from_block_midstate(*ipad_state);
        for part in parts {
            inner.update(part);
        }
        let inner_digest: [u8; 32] = inner.finalize();
        hmac_finish_outer(*opad_state, &inner_digest)
    }
}

/// Redacts secret bytes when formatting [`WebhookSecret`] for debugging.
impl Debug for WebhookSecret {
    /// Formats [`WebhookSecret`] showing `id` while redacting raw key material.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_WEBHOOK_SECRET)
            .field("id", &self.id)
            .field("secret", &DEBUG_REDACTED)
            .finish()
    }
}

/// Inherent constructors for [`WebhookSecret`].
impl WebhookSecret {
    /// Constructs a named webhook signing secret for per-route rotation.
    ///
    /// # Arguments
    ///
    /// - `I` - Logical key identifier (for example `"primary"` or `"key-2026-01"`).
    /// - `S` - Raw secret key bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Named secret.
    pub fn new<I, S>(id: I, secret: S) -> Self
    where
        I: Into<String>,
        S: Into<Vec<u8>>,
    {
        Self {
            id: id.into(),
            secret: secret.into(),
        }
    }
}

/// Inherent preset constructors and fluent builders for [`WebhookEndpoint`].
impl WebhookEndpoint {
    /// Creates a webhook endpoint verifying `scheme` signatures delivered in `signature_header`.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path or prefix (for example `"/webhooks/events"`).
    /// - `H` - Signature request header name.
    /// - `WebhookScheme` - Signature encoding/framing scheme.
    /// - `Vec<WebhookSecret>` - Active signing secrets (supports rotation).
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed endpoint definition.
    pub fn new<P, H>(
        path_prefix: P,
        signature_header: H,
        scheme: WebhookScheme,
        secrets: Vec<WebhookSecret>,
    ) -> Self
    where
        P: Into<String>,
        H: AsRef<str>,
    {
        Self {
            path_prefix: path_prefix.into(),
            signature_header: signature_header.as_ref().trim().to_ascii_lowercase(),
            scheme,
            secrets,
            timestamp_header: None,
            timestamp_payload_separator: None,
            id_header: None,
            tolerance_secs: DEFAULT_TOLERANCE_SECS,
            replay_ttl_secs: DEFAULT_REPLAY_TTL_SECS,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }

    /// Preset for Stripe-style `Stripe-Signature: t=...,v1=...` timestamped webhooks.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path or prefix (for example `"/webhooks/stripe"`).
    /// - `Vec<WebhookSecret>` - Active Stripe signing secrets.
    ///
    /// # Returns
    ///
    /// - `Self` - Stripe-compatible endpoint configuration.
    pub fn stripe<P>(path_prefix: P, secrets: Vec<WebhookSecret>) -> Self
    where
        P: Into<String>,
    {
        Self::new(
            path_prefix,
            HEADER_STRIPE_SIGNATURE,
            WebhookScheme::StripeTimestamped {
                version: DEFAULT_STRIPE_VERSION.to_owned(),
            },
            secrets,
        )
    }

    /// Preset for GitHub `X-Hub-Signature-256: sha256=<hex>` webhooks with `X-GitHub-Delivery` replay defense.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path or prefix (for example `"/webhooks/github"`).
    /// - `Vec<WebhookSecret>` - Active GitHub webhook secrets.
    ///
    /// # Returns
    ///
    /// - `Self` - GitHub-compatible endpoint configuration.
    pub fn github<P>(path_prefix: P, secrets: Vec<WebhookSecret>) -> Self
    where
        P: Into<String>,
    {
        Self::new(
            path_prefix,
            HEADER_GITHUB_SIGNATURE_256,
            WebhookScheme::Hex {
                prefix: Some(GITHUB_SHA256_PREFIX.to_owned()),
            },
            secrets,
        )
        .with_id_header(HEADER_GITHUB_DELIVERY)
    }

    /// Preset for Shopify `X-Shopify-Hmac-Sha256: <base64>` webhooks.
    ///
    /// # Arguments
    ///
    /// - `P` - Route path or prefix (for example `"/webhooks/shopify"`).
    /// - `Vec<WebhookSecret>` - Active Shopify webhook secrets.
    ///
    /// # Returns
    ///
    /// - `Self` - Shopify-compatible endpoint configuration.
    pub fn shopify<P>(path_prefix: P, secrets: Vec<WebhookSecret>) -> Self
    where
        P: Into<String>,
    {
        Self::new(
            path_prefix,
            HEADER_SHOPIFY_HMAC_SHA256,
            WebhookScheme::Base64 { prefix: None },
            secrets,
        )
    }

    /// Appends an additional active secret key for zero-downtime key rotation.
    ///
    /// # Arguments
    ///
    /// - `WebhookSecret` - Rotated or secondary signing secret.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_secret(mut self, secret: WebhookSecret) -> Self {
        self.get_mut_secrets().push(secret);
        self
    }

    /// Configures a separate Unix-seconds timestamp header and optional `<ts><sep><body>` signing separator.
    ///
    /// # Arguments
    ///
    /// - `H` - Timestamp request header name.
    /// - `Option<String>` - Separator inserted between timestamp and body when signing (or `None` to sign raw body only).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_timestamp_header<H>(mut self, header: H, separator: Option<String>) -> Self
    where
        H: AsRef<str>,
    {
        self.set_timestamp_header(Some(header.as_ref().trim().to_ascii_lowercase()))
            .set_timestamp_payload_separator(separator);
        self
    }

    /// Configures the delivery identifier header used as the replay-cache nonce.
    ///
    /// # Arguments
    ///
    /// - `H` - Delivery ID header name (for example `"x-github-delivery"` or `"webhook-id"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_id_header<H>(mut self, header: H) -> Self
    where
        H: AsRef<str>,
    {
        self.set_id_header(Some(header.as_ref().trim().to_ascii_lowercase()));
        self
    }

    /// Sets the allowed timestamp skew tolerance in seconds (`±tolerance_secs`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Tolerance window in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_tolerance_secs(mut self, tolerance_secs: u64) -> Self {
        self.set_tolerance_secs(tolerance_secs);
        self
    }

    /// Sets the replay-nonce cache TTL in seconds (`0` disables replay caching for this endpoint).
    ///
    /// # Arguments
    ///
    /// - `u64` - Replay retention TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_replay_ttl_secs(mut self, replay_ttl_secs: u64) -> Self {
        self.set_replay_ttl_secs(replay_ttl_secs);
        self
    }

    /// Sets the maximum inbound webhook payload length in bytes.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum body bytes (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated endpoint.
    pub fn with_max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.set_max_body_bytes(max_body_bytes.max(1));
        self
    }
}

/// Default construction for [`WebhookConfig`].
impl Default for WebhookConfig {
    /// Constructs an empty [`WebhookConfig`] with 65 536 max replay cache entries.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            endpoints: Vec::new(),
            replay_max_entries: DEFAULT_REPLAY_MAX_ENTRIES,
        }
    }
}

/// Fluent configuration builders for [`WebhookConfig`].
impl WebhookConfig {
    /// Appends a configured [`WebhookEndpoint`].
    ///
    /// # Arguments
    ///
    /// - `WebhookEndpoint` - Endpoint verification rules.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_endpoint(mut self, endpoint: WebhookEndpoint) -> Self {
        self.get_mut_endpoints().push(endpoint);
        self
    }

    /// Sets the maximum number of replay nonces retained across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entry cap (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_replay_max_entries(mut self, max_entries: usize) -> Self {
        self.set_replay_max_entries(max_entries.max(1));
        self
    }
}

/// Context extraction helper for [`WebhookEvent`].
impl WebhookEvent {
    /// Retrieves the verified [`WebhookEvent`] injected by [`WebhookHook`] from `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Active Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Option<Self>` - Verified event metadata when present.
    #[inline]
    pub fn from_context(ctx: &Context) -> Option<Self> {
        find_webhook_event_ref(ctx).cloned()
    }
}

/// Inherent 64-shard bounded TTL replay-nonce operations for [`ReplayNonceCache`].
impl ReplayNonceCache {
    /// Creates a 64-way sharded bounded [`ReplayNonceCache`].
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entries tracked across all shards (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Ready replay cache.
    pub fn new(max_entries: usize) -> Self {
        let shards: Box<[ReplayShard; REPLAY_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| ReplayShard {
                map: Mutex::new(HashMap::default()),
            }));
        Self {
            inner: Arc::new(ReplayNonceCacheInner {
                max_entries: max_entries.max(1),
                count: AtomicUsize::new(0),
                shards,
            }),
        }
    }

    /// Returns the active entry count across all 64 shards in `O(1)` time.
    ///
    /// # Returns
    ///
    /// - `usize` - Tracked nonce count.
    #[inline]
    pub fn len(&self) -> usize {
        let Self { inner } = self;
        inner.count.load(Ordering::Relaxed)
    }

    /// Reports whether the replay cache holds zero entries.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Checks and atomically inserts `digest` with `ttl_secs`; returns `false` if already seen and unexpired.
    ///
    /// # Arguments
    ///
    /// - `[u8; 32]` - 32-byte replay nonce digest.
    /// - `u64` - Current Unix timestamp in seconds.
    /// - `u64` - Retention TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if fresh (inserted); `false` if replayed within TTL.
    #[inline]
    pub fn check_and_insert(&self, digest: [u8; 32], now_secs: u64, ttl_secs: u64) -> bool {
        if ttl_secs == 0 {
            return true;
        }
        let Self { inner } = self;
        let shard_idx: usize = (digest[0] as usize) & (REPLAY_SHARD_COUNT - 1);
        let Ok(mut map): Result<MutexGuard<'_, ReplayShardMap>, _> =
            inner.shards[shard_idx].map.lock()
        else {
            return true;
        };
        let expires_next: u64 = now_secs.saturating_add(ttl_secs);
        match map.entry(digest) {
            Entry::Occupied(mut occ) => {
                if now_secs < *occ.get() {
                    return false;
                }
                *occ.get_mut() = expires_next;
                return true;
            }
            Entry::Vacant(vac) => {
                if inner.count.load(Ordering::Relaxed) < inner.max_entries {
                    vac.insert(expires_next);
                    inner.count.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            }
        }
        let mut purged: usize = 0;
        map.retain(|_: &[u8; 32], exp: &mut u64| {
            if now_secs >= *exp {
                purged += 1;
                false
            } else {
                true
            }
        });
        if purged > 0 {
            inner.count.fetch_sub(purged, Ordering::Relaxed);
        }
        while inner.count.load(Ordering::Relaxed) >= inner.max_entries {
            let Some(evict) = map
                .iter()
                .min_by_key(|(_, exp): &(&[u8; 32], &u64)| **exp)
                .map(|(k, _): (&[u8; 32], &u64)| *k)
            else {
                break;
            };
            let _: Option<u64> = map.remove(&evict);
            inner.count.fetch_sub(1, Ordering::Relaxed);
        }
        map.insert(digest, expires_next);
        inner.count.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Inherent verification logic for one precompiled [`CompiledEndpoint`].
impl CompiledEndpoint {
    /// Verifies a `Hex` or `Base64` signature header with optional prefix and timestamp validation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Raw HTTP request body bytes.
    /// - `u64` - Current Unix epoch seconds.
    /// - `&str` - Raw signature header value.
    /// - `Option<&str>` - Pre-extracted raw timestamp header value, if configured and present.
    /// - `Option<&str>` - Optional literal signature prefix.
    /// - `bool` - `true` for Base64 decoding, `false` for Hex decoding.
    ///
    /// # Returns
    ///
    /// - `Result<(&str, Option<u64>, [u8; 32]), WebhookRejectReason>` - Matched secret ID, timestamp, and digest.
    fn verify_encoded_signature(
        &self,
        body: &[u8],
        now_secs: u64,
        raw_sig_header: &str,
        raw_ts_header: Option<&str>,
        sig_prefix: Option<&str>,
        is_base64: bool,
    ) -> Result<(&str, Option<u64>, [u8; 32]), WebhookRejectReason> {
        let Self {
            secrets,
            timestamp_header,
            timestamp_payload_separator,
            tolerance_secs,
            ..
        } = self;
        let trimmed_sig: &str = raw_sig_header.trim();
        let stripped: &str = match sig_prefix {
            Some(p) => trimmed_sig
                .strip_prefix(p)
                .ok_or(WebhookRejectReason::MalformedSignature)?,
            None => trimmed_sig,
        };
        let provided: [u8; 32] = if is_base64 {
            WebhookVerifier::decode_base64_32(stripped)
                .ok_or(WebhookRejectReason::MalformedSignature)?
        } else {
            WebhookVerifier::decode_hex_32(stripped)
                .ok_or(WebhookRejectReason::MalformedSignature)?
        };
        let (raw_ts_opt, ts_val_opt): (Option<&str>, Option<u64>) = if timestamp_header.is_some() {
            let raw_ts: &str = raw_ts_header
                .map(str::trim)
                .ok_or(WebhookRejectReason::MissingTimestamp)?;
            let parsed: u64 =
                parse_ascii_u64(raw_ts.as_bytes()).ok_or(WebhookRejectReason::MissingTimestamp)?;
            if *tolerance_secs > 0 && !is_timestamp_within_skew(parsed, now_secs, *tolerance_secs) {
                return Err(WebhookRejectReason::TimestampOutOfRange);
            }
            (Some(raw_ts), Some(parsed))
        } else {
            (None, None)
        };
        let mut matched: Option<(&str, [u8; 32])> = None;
        for secret in secrets {
            let expected: [u8; 32] = match (raw_ts_opt, timestamp_payload_separator.as_deref()) {
                (Some(ts_s), Some(sep)) => {
                    secret
                        .key
                        .sign_parts(&[ts_s.as_bytes(), sep.as_bytes(), body])
                }
                _ => secret.key.sign(body),
            };
            if WebhookVerifier::constant_time_eq(&expected, &provided) && matched.is_none() {
                matched = Some((secret.id.as_str(), expected));
            }
        }
        let (secret_id, digest): (&str, [u8; 32]) =
            matched.ok_or(WebhookRejectReason::InvalidSignature)?;
        Ok((secret_id, ts_val_opt, digest))
    }

    /// Verifies headers and body for this endpoint against `now_secs` and `replay_cache`, returning borrowed event metadata.
    ///
    /// # Arguments
    ///
    /// - `&'e self` - Compiled webhook endpoint.
    /// - `&'h RequestHeaders` - Incoming HTTP request headers.
    /// - `&[u8]` - Raw HTTP request body bytes.
    /// - `u64` - Current Unix epoch seconds.
    /// - `&ReplayNonceCache` - Shared 64-shard replay cache.
    ///
    /// # Returns
    ///
    /// - `Result<VerifiedWebhookParts<'e, 'h>, WebhookRejectReason>` - `(endpoint_prefix, secret_id, timestamp, delivery_id)` or rejection reason.
    pub(crate) fn verify_at_parts<'e, 'h>(
        &'e self,
        headers: &'h RequestHeaders,
        body: &[u8],
        now_secs: u64,
        replay_cache: &ReplayNonceCache,
    ) -> Result<VerifiedWebhookParts<'e, 'h>, WebhookRejectReason> {
        let Self {
            prefix,
            signature_header,
            scheme,
            secrets,
            timestamp_header,
            id_header,
            tolerance_secs,
            replay_ttl_secs,
            max_body_bytes,
            replay_prefix_state,
            ..
        } = self;
        if body.len() > *max_body_bytes {
            return Err(WebhookRejectReason::BodyTooLarge);
        }
        let extracted: ExtractedWebhookHeaders<'h> = extract_webhook_headers(
            headers,
            signature_header.as_str(),
            timestamp_header.as_deref(),
            id_header.as_deref(),
        );
        let Some(raw_sig_header) = extracted.signature else {
            return Err(WebhookRejectReason::MissingSignature);
        };
        let (matched_secret_id, verified_ts, verified_digest): (&'e str, Option<u64>, [u8; 32]) =
            match scheme {
                WebhookScheme::StripeTimestamped { version } => {
                    let mut ts_str: Option<&str> = None;
                    let mut parsed_ts: Option<u64> = None;
                    let mut stack_cands: [MaybeUninit<[u8; 32]>; STRIPE_STACK_CANDIDATES] =
                        [MaybeUninit::uninit(); STRIPE_STACK_CANDIDATES];
                    let mut stack_len: usize = 0;
                    let mut extra_cands: Vec<[u8; 32]> = Vec::new();
                    let version_bytes: &[u8] = version.as_bytes();
                    let mut remaining: &[u8] = raw_sig_header.as_bytes();
                    loop {
                        let (seg_bytes, next_rem): (&[u8], &[u8]) =
                            match find_byte_simd(remaining, BYTE_COMMA) {
                                Some(pos) => (&remaining[..pos], &remaining[pos + 1..]),
                                None => (remaining, &[]),
                            };
                        let trimmed_bytes: &[u8] = if !seg_bytes.is_empty()
                            && seg_bytes[0] > BYTE_SPACE
                            && seg_bytes[seg_bytes.len() - 1] > BYTE_SPACE
                        {
                            seg_bytes
                        } else {
                            seg_bytes.trim_ascii()
                        };
                        if let Some(eq_pos) = find_byte_simd(trimmed_bytes, BYTE_EQ) {
                            let key_raw: &[u8] = &trimmed_bytes[..eq_pos];
                            let key_bytes: &[u8] =
                                if !key_raw.is_empty() && key_raw[key_raw.len() - 1] > BYTE_SPACE {
                                    key_raw
                                } else {
                                    key_raw.trim_ascii()
                                };
                            let val_raw: &[u8] = &trimmed_bytes[eq_pos + 1..];
                            if key_bytes == STRIPE_TIME_KEY.as_bytes() {
                                if ts_str.is_none() {
                                    let val_bytes: &[u8] =
                                        if !val_raw.is_empty() && val_raw[0] > BYTE_SPACE {
                                            val_raw
                                        } else {
                                            val_raw.trim_ascii()
                                        };
                                    ts_str = Some(unsafe { from_utf8_unchecked(val_bytes) });
                                    parsed_ts = parse_ascii_u64(val_bytes);
                                }
                            } else if key_bytes == version_bytes
                                && let Some(provided) = WebhookVerifier::decode_hex_32(unsafe {
                                    from_utf8_unchecked(val_raw)
                                })
                            {
                                if stack_len < STRIPE_STACK_CANDIDATES {
                                    stack_cands[stack_len].write(provided);
                                    stack_len += 1;
                                } else {
                                    extra_cands.push(provided);
                                }
                            }
                        }
                        if next_rem.is_empty() {
                            break;
                        }
                        remaining = next_rem;
                    }
                    let (Some(raw_ts), Some(ts_val)) = (ts_str, parsed_ts) else {
                        return Err(WebhookRejectReason::MissingTimestamp);
                    };
                    if *tolerance_secs > 0
                        && !is_timestamp_within_skew(ts_val, now_secs, *tolerance_secs)
                    {
                        return Err(WebhookRejectReason::TimestampOutOfRange);
                    }
                    if stack_len == 0 {
                        return Err(WebhookRejectReason::MalformedSignature);
                    }
                    let mut matched: Option<(&'e str, [u8; 32])> = None;
                    for secret in secrets {
                        let expected: [u8; 32] =
                            secret
                                .key
                                .sign_parts(&[raw_ts.as_bytes(), STRIPE_TIMESTAMP_SEP, body]);
                        for cand_slot in &stack_cands[..stack_len] {
                            let cand: &[u8; 32] = unsafe { cand_slot.assume_init_ref() };
                            if WebhookVerifier::constant_time_eq(&expected, cand)
                                && matched.is_none()
                            {
                                matched = Some((secret.id.as_str(), expected));
                            }
                        }
                        for cand in &extra_cands {
                            if WebhookVerifier::constant_time_eq(&expected, cand)
                                && matched.is_none()
                            {
                                matched = Some((secret.id.as_str(), expected));
                            }
                        }
                    }
                    let (secret_id, digest): (&'e str, [u8; 32]) =
                        matched.ok_or(WebhookRejectReason::InvalidSignature)?;
                    (secret_id, Some(ts_val), digest)
                }
                WebhookScheme::Hex { prefix: sig_prefix } => self.verify_encoded_signature(
                    body,
                    now_secs,
                    raw_sig_header,
                    extracted.timestamp,
                    sig_prefix.as_deref(),
                    false,
                )?,
                WebhookScheme::Base64 { prefix: sig_prefix } => self.verify_encoded_signature(
                    body,
                    now_secs,
                    raw_sig_header,
                    extracted.timestamp,
                    sig_prefix.as_deref(),
                    true,
                )?,
            };
        let delivery_id: Option<&'h str> = extracted
            .delivery_id
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty());
        if *replay_ttl_secs > 0 {
            let nonce_bytes: &[u8] = match delivery_id {
                Some(id) => id.as_bytes(),
                None => &verified_digest,
            };
            let mut hasher: Sha256State = replay_prefix_state.clone();
            hasher.update(nonce_bytes);
            let replay_key: [u8; 32] = hasher.finalize();
            if !replay_cache.check_and_insert(replay_key, now_secs, *replay_ttl_secs) {
                return Err(WebhookRejectReason::ReplayDetected);
            }
        }
        Ok((prefix.as_str(), matched_secret_id, verified_ts, delivery_id))
    }

    /// Verifies headers and body for this endpoint against `now_secs` and `replay_cache`.
    ///
    /// # Arguments
    ///
    /// - `&RequestHeaders` - Incoming HTTP request headers.
    /// - `&[u8]` - Raw HTTP request body bytes.
    /// - `u64` - Current Unix epoch seconds.
    /// - `&ReplayNonceCache` - Shared 64-shard replay cache.
    ///
    /// # Returns
    ///
    /// - `Result<WebhookEvent, WebhookRejectReason>` - Verified event metadata or rejection reason.
    pub(crate) fn verify_at(
        &self,
        headers: &RequestHeaders,
        body: &[u8],
        now_secs: u64,
        replay_cache: &ReplayNonceCache,
    ) -> Result<WebhookEvent, WebhookRejectReason> {
        let (endpoint_prefix, secret_id, timestamp, delivery_id): (
            &str,
            &str,
            Option<u64>,
            Option<&str>,
        ) = self.verify_at_parts(headers, body, now_secs, replay_cache)?;
        Ok(WebhookEvent {
            endpoint_prefix: endpoint_prefix.to_owned(),
            secret_id: secret_id.to_owned(),
            timestamp,
            delivery_id: delivery_id.map(str::to_owned),
            body_len: body.len(),
            verified: true,
        })
    }
}

/// Compiled webhook verifier engine backing [`WebhookPlugin`].
impl WebhookVerifier {
    /// Returns the current Unix epoch timestamp in whole seconds.
    ///
    /// # Returns
    ///
    /// - `u64` - Seconds since Unix epoch.
    #[inline(always)]
    pub fn webhook_now_secs() -> u64 {
        let anchor: &WebhookClockAnchor = WEBHOOK_CLOCK_ANCHOR.get_or_init(|| {
            let unix_secs: u64 = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|dur: Duration| dur.as_secs())
                .unwrap_or(0);
            WebhookClockAnchor {
                instant: Instant::now(),
                unix_secs,
            }
        });
        anchor
            .unix_secs
            .wrapping_add(anchor.instant.elapsed().as_secs())
    }

    /// Computes the FIPS 180-4 SHA-256 digest of `data` with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn sha256(data: &[u8]) -> [u8; 32] {
        sha256_finish_from(SHA256_INIT, 0, data)
    }

    /// Computes the RFC 4231 HMAC-SHA256 authentication tag of `data` under `key` with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Secret key bytes.
    /// - `&[u8]` - Message payload bytes.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit HMAC-SHA256 digest.
    #[inline]
    pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
        if key.len() <= 64 {
            let pre: HmacSha256Key = THREAD_HMAC_KEY_CACHE.with(|cell: &RefCell<CachedHmacKey>| {
                let mut cache: RefMut<'_, CachedHmacKey> = cell.borrow_mut();
                if usize::from(cache.key_len) == key.len() && cache.key_bytes[..key.len()] == *key {
                    return cache.pre;
                }
                let computed: HmacSha256Key = HmacSha256Key::new(key);
                cache.key_bytes[..key.len()].copy_from_slice(key);
                cache.key_len = key.len() as u8;
                cache.pre = computed;
                computed
            });
            return pre.sign(data);
        }
        HmacSha256Key::new(key).sign(data)
    }

    /// Compares two byte slices in constant time with respect to their contents using 8-byte word XORs.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - First byte slice.
    /// - `&[u8]` - Second byte slice.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` iff both slices have identical length and contents.
    #[inline]
    pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        let len: usize = a.len();
        if len != b.len() {
            return false;
        }
        #[cfg(target_arch = "aarch64")]
        if len == 32 {
            let a_ptr: *const u8 = a.as_ptr();
            let b_ptr: *const u8 = b.as_ptr();
            unsafe {
                let d0: uint8x16_t = veorq_u8(vld1q_u8(a_ptr), vld1q_u8(b_ptr));
                let d1: uint8x16_t = veorq_u8(vld1q_u8(a_ptr.add(16)), vld1q_u8(b_ptr.add(16)));
                return vmaxvq_u8(vorrq_u8(d0, d1)) == 0;
            }
        }
        #[cfg(target_arch = "aarch64")]
        if len >= 16 {
            let a_ptr: *const u8 = a.as_ptr();
            let b_ptr: *const u8 = b.as_ptr();
            // SAFETY: NEON is mandatory on `aarch64` and every 16-byte load lies within `0..len`.
            unsafe {
                let mut acc: uint8x16_t = vdupq_n_u8(0);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let va: uint8x16_t = vld1q_u8(a_ptr.add(idx));
                    let vb: uint8x16_t = vld1q_u8(b_ptr.add(idx));
                    acc = vorrq_u8(acc, veorq_u8(va, vb));
                    idx += 16;
                }
                let tail: usize = len - 16;
                let va: uint8x16_t = vld1q_u8(a_ptr.add(tail));
                let vb: uint8x16_t = vld1q_u8(b_ptr.add(tail));
                acc = vorrq_u8(acc, veorq_u8(va, vb));
                return vmaxvq_u8(acc) == 0;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len == 32 {
            let a_ptr: *const u8 = a.as_ptr();
            let b_ptr: *const u8 = b.as_ptr();
            unsafe {
                let d0: __m128i = _mm_xor_si128(
                    _mm_loadu_si128(a_ptr.cast::<__m128i>()),
                    _mm_loadu_si128(b_ptr.cast::<__m128i>()),
                );
                let d1: __m128i = _mm_xor_si128(
                    _mm_loadu_si128(a_ptr.add(16).cast::<__m128i>()),
                    _mm_loadu_si128(b_ptr.add(16).cast::<__m128i>()),
                );
                return _mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(d0, d1), _mm_set1_epi8(0)))
                    == 0xFFFF;
            }
        }
        #[cfg(target_arch = "x86_64")]
        if len >= 16 {
            let a_ptr: *const u8 = a.as_ptr();
            let b_ptr: *const u8 = b.as_ptr();
            // SAFETY: SSE2 is mandatory on `x86_64` and every unaligned 16-byte load lies within `0..len`.
            unsafe {
                let mut acc: __m128i = _mm_set1_epi8(0);
                let mut idx: usize = 0;
                while idx + 16 < len {
                    let va: __m128i = _mm_loadu_si128(a_ptr.add(idx).cast::<__m128i>());
                    let vb: __m128i = _mm_loadu_si128(b_ptr.add(idx).cast::<__m128i>());
                    acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                    idx += 16;
                }
                let tail: usize = len - 16;
                let va: __m128i = _mm_loadu_si128(a_ptr.add(tail).cast::<__m128i>());
                let vb: __m128i = _mm_loadu_si128(b_ptr.add(tail).cast::<__m128i>());
                acc = _mm_or_si128(acc, _mm_xor_si128(va, vb));
                return _mm_movemask_epi8(_mm_cmpeq_epi8(acc, _mm_set1_epi8(0))) == 0xFFFF;
            }
        }
        let (a_chunks, a_rem): (&[[u8; 8]], &[u8]) = a.as_chunks::<8>();
        let (b_chunks, b_rem): (&[[u8; 8]], &[u8]) = b.as_chunks::<8>();
        let mut diff64: u64 = 0;
        for i in 0..a_chunks.len() {
            diff64 |= u64::from_ne_bytes(a_chunks[i]) ^ u64::from_ne_bytes(b_chunks[i]);
        }
        let mut diff8: u8 = 0;
        for i in 0..a_rem.len() {
            diff8 |= a_rem[i] ^ b_rem[i];
        }
        diff64 == 0 && diff8 == 0
    }

    /// Encodes a 32-byte digest into a 64-character lowercase hexadecimal string using a 2-byte pair LUT.
    ///
    /// # Arguments
    ///
    /// - `&[u8; 32]` - 256-bit digest.
    ///
    /// # Returns
    ///
    /// - `String` - 64-character lowercase hex string.
    #[inline]
    pub fn encode_hex_32(bytes: &[u8; 32]) -> String {
        let mut buf: Vec<u8> = Vec::with_capacity(64);
        let dst: *mut u8 = buf.as_mut_ptr();
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let lut: uint8x16_t = vld1q_u8(HEX_DIGITS.as_ptr());
            let mask_lo: uint8x16_t = vdupq_n_u8(0x0F);
            let src: *const u8 = bytes.as_ptr();
            let v0: uint8x16_t = vld1q_u8(src);
            let hi0: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v0));
            let lo0: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v0, mask_lo));
            vst1q_u8(dst, vzip1q_u8(hi0, lo0));
            vst1q_u8(dst.add(16), vzip2q_u8(hi0, lo0));
            let v1: uint8x16_t = vld1q_u8(src.add(16));
            let hi1: uint8x16_t = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v1));
            let lo1: uint8x16_t = vqtbl1q_u8(lut, vandq_u8(v1, mask_lo));
            vst1q_u8(dst.add(32), vzip1q_u8(hi1, lo1));
            vst1q_u8(dst.add(48), vzip2q_u8(hi1, lo1));
            buf.set_len(64);
            String::from_utf8_unchecked(buf)
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let mask_lo: __m128i = _mm_set1_epi8(0x0F);
            let v_nine: __m128i = _mm_set1_epi8(9);
            let v_zero: __m128i = _mm_set1_epi8(b'0' as i8);
            let v_alpha_off: __m128i = _mm_set1_epi8((b'a' - b'0' - 10) as i8);
            let src: *const u8 = bytes.as_ptr();
            let mut chunk_idx: usize = 0;
            while chunk_idx < 2 {
                let v: __m128i = _mm_loadu_si128(src.add(chunk_idx * 16).cast::<__m128i>());
                let hi_nib: __m128i = _mm_and_si128(_mm_srli_epi16(v, 4), mask_lo);
                let lo_nib: __m128i = _mm_and_si128(v, mask_lo);
                let hi_ascii: __m128i = _mm_add_epi8(
                    _mm_add_epi8(hi_nib, v_zero),
                    _mm_and_si128(_mm_cmpgt_epi8(hi_nib, v_nine), v_alpha_off),
                );
                let lo_ascii: __m128i = _mm_add_epi8(
                    _mm_add_epi8(lo_nib, v_zero),
                    _mm_and_si128(_mm_cmpgt_epi8(lo_nib, v_nine), v_alpha_off),
                );
                let dst_off: usize = chunk_idx * 32;
                _mm_storeu_si128(
                    dst.add(dst_off).cast::<__m128i>(),
                    _mm_unpacklo_epi8(hi_ascii, lo_ascii),
                );
                _mm_storeu_si128(
                    dst.add(dst_off + 16).cast::<__m128i>(),
                    _mm_unpackhi_epi8(hi_ascii, lo_ascii),
                );
                chunk_idx += 1;
            }
            buf.set_len(64);
            String::from_utf8_unchecked(buf)
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            for i in 0..32usize {
                let pair: [u8; 2] = HEX_ENCODE_PAIRS[bytes[i] as usize];
                unsafe {
                    dst.add(i * 2).write(pair[0]);
                    dst.add(i * 2 + 1).write(pair[1]);
                }
            }
            unsafe {
                buf.set_len(64);
                String::from_utf8_unchecked(buf)
            }
        }
    }

    /// Decodes a 64-character ASCII hex digest directly onto the stack using 16-byte SIMD and `MaybeUninit`.
    ///
    /// # Arguments
    ///
    /// - `&str` - 64-character hex string.
    ///
    /// # Returns
    ///
    /// - `Option<[u8; 32]>` - Decoded 32-byte digest.
    #[inline]
    pub fn decode_hex_32(hex_str: &str) -> Option<[u8; 32]> {
        let hb: &[u8] = hex_str.as_bytes();
        let trimmed: &[u8] = if hb.len() == 64 && hb[0] > BYTE_SPACE && hb[63] > BYTE_SPACE {
            hb
        } else {
            hb.trim_ascii()
        };
        let raw: &[u8; 64] = trimmed.try_into().ok()?;
        let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
        #[cfg(target_arch = "aarch64")]
        unsafe {
            let src: *const u8 = raw.as_ptr();
            let (n0, v0): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src));
            let (n1, v1): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(16)));
            let (n2, v2): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(32)));
            let (n3, v3): (uint8x16_t, uint8x16_t) = decode_hex_chunk_neon(vld1q_u8(src.add(48)));
            let all_valid: uint8x16_t = vandq_u8(vandq_u8(v0, v1), vandq_u8(v2, v3));
            if vminvq_u8(all_valid) == 0 {
                return None;
            }
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            let out0: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(vuzp1q_u8(n0, n1)), vuzp2q_u8(n0, n1));
            let out1: uint8x16_t = vorrq_u8(vshlq_n_u8::<4>(vuzp1q_u8(n2, n3)), vuzp2q_u8(n2, n3));
            vst1q_u8(dst, out0);
            vst1q_u8(dst.add(16), out1);
            Some(out.assume_init())
        }
        #[cfg(target_arch = "x86_64")]
        unsafe {
            let src: *const u8 = raw.as_ptr();
            let (p0, v0): (__m128i, __m128i) =
                decode_hex_chunk_sse2(_mm_loadu_si128(src.cast::<__m128i>()));
            let (p1, v1): (__m128i, __m128i) =
                decode_hex_chunk_sse2(_mm_loadu_si128(src.add(16).cast::<__m128i>()));
            let (p2, v2): (__m128i, __m128i) =
                decode_hex_chunk_sse2(_mm_loadu_si128(src.add(32).cast::<__m128i>()));
            let (p3, v3): (__m128i, __m128i) =
                decode_hex_chunk_sse2(_mm_loadu_si128(src.add(48).cast::<__m128i>()));
            let all_valid: __m128i = _mm_and_si128(_mm_and_si128(v0, v1), _mm_and_si128(v2, v3));
            if _mm_movemask_epi8(all_valid) != 0xFFFF {
                return None;
            }
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            _mm_storeu_si128(dst.cast::<__m128i>(), _mm_packus_epi16(p0, p1));
            _mm_storeu_si128(dst.add(16).cast::<__m128i>(), _mm_packus_epi16(p2, p3));
            Some(out.assume_init())
        }
        #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
        {
            let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
            let mut err: u8 = 0;
            for i in 0..32usize {
                let hi: u8 = HEX_DECODE_LUT[raw[i * 2] as usize];
                let lo: u8 = HEX_DECODE_LUT[raw[i * 2 + 1] as usize];
                err |= hi | lo;
                unsafe { dst.add(i).write((hi << 4) | lo) };
            }
            if (err & 0xF0) != 0 {
                return None;
            }
            Some(unsafe { out.assume_init() })
        }
    }

    /// Encodes a 32-byte digest into standard padded RFC 4648 base64 (44 characters) without zero-init.
    ///
    /// # Arguments
    ///
    /// - `&[u8; 32]` - 256-bit digest.
    ///
    /// # Returns
    ///
    /// - `String` - Standard padded base64 string.
    #[inline]
    pub fn encode_base64_32(bytes: &[u8; 32]) -> String {
        let mut out: Vec<u8> = Vec::with_capacity(44);
        let ptr: *mut u8 = out.as_mut_ptr();
        unsafe {
            #[cfg(target_arch = "aarch64")]
            let (mut src, mut dst): (usize, usize) = {
                let alpha_ptr: *const u8 = BASE64_ALPHABET.as_ptr();
                let alphabet: uint8x16x4_t = uint8x16x4_t(
                    vld1q_u8(alpha_ptr),
                    vld1q_u8(alpha_ptr.add(16)),
                    vld1q_u8(alpha_ptr.add(32)),
                    vld1q_u8(alpha_ptr.add(48)),
                );
                let shuffle: uint8x16_t = vld1q_u8(BASE64_ENC_SHUFFLE_NEON.as_ptr());
                encode_base64_12_neon(bytes.as_ptr(), ptr, alphabet, shuffle);
                encode_base64_12_neon(bytes.as_ptr().add(12), ptr.add(16), alphabet, shuffle);
                (24, 32)
            };
            #[cfg(not(target_arch = "aarch64"))]
            let (mut src, mut dst): (usize, usize) = (0, 0);
            while src < 30 {
                let triple: u32 = ((bytes[src] as u32) << 16)
                    | (((bytes[src + 1] as u32) << 8) | (bytes[src + 2] as u32));
                ptr.add(dst)
                    .write(BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize]);
                ptr.add(dst + 1)
                    .write(BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize]);
                ptr.add(dst + 2)
                    .write(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize]);
                ptr.add(dst + 3)
                    .write(BASE64_ALPHABET[(triple & 0x3F) as usize]);
                src += 3;
                dst += 4;
            }
            let pair: u32 = ((bytes[30] as u32) << 16) | ((bytes[31] as u32) << 8);
            ptr.add(40)
                .write(BASE64_ALPHABET[((pair >> 18) & 0x3F) as usize]);
            ptr.add(41)
                .write(BASE64_ALPHABET[((pair >> 12) & 0x3F) as usize]);
            ptr.add(42)
                .write(BASE64_ALPHABET[((pair >> 6) & 0x3F) as usize]);
            ptr.add(43).write(BYTE_EQ);
            out.set_len(44);
            String::from_utf8_unchecked(out)
        }
    }

    /// Decodes a 32-byte RFC 4648 base64 digest (44-char padded or 43-char unpadded) using SIMD and `MaybeUninit`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base64-encoded 32-byte digest.
    ///
    /// # Returns
    ///
    /// - `Option<[u8; 32]>` - Decoded 32-byte digest.
    #[inline]
    pub fn decode_base64_32(encoded: &str) -> Option<[u8; 32]> {
        let eb: &[u8] = encoded.as_bytes();
        let trimmed: &[u8] =
            if !eb.is_empty() && eb[0] > BYTE_SPACE && eb[eb.len() - 1] > BYTE_SPACE {
                eb
            } else {
                eb.trim_ascii()
            };
        let unpadded: &[u8] = match trimmed.len() {
            44 if trimmed[43] == BYTE_EQ => &trimmed[..43],
            43 => trimmed,
            _ => return None,
        };
        let mut out: MaybeUninit<[u8; 32]> = MaybeUninit::uninit();
        let dst: *mut u8 = out.as_mut_ptr().cast::<u8>();
        let mut err: u8 = 0;
        unsafe {
            #[cfg(target_arch = "aarch64")]
            let (mut i, mut out_idx): (usize, usize) = {
                if !decode_base64_32_neon(unpadded.as_ptr(), dst) {
                    return None;
                }
                (32, 24)
            };
            #[cfg(not(target_arch = "aarch64"))]
            let (mut i, mut out_idx): (usize, usize) = (0, 0);
            while i < 40 {
                let a: u8 = BASE64_DECODE_LUT[unpadded[i] as usize];
                let b: u8 = BASE64_DECODE_LUT[unpadded[i + 1] as usize];
                let c: u8 = BASE64_DECODE_LUT[unpadded[i + 2] as usize];
                let d: u8 = BASE64_DECODE_LUT[unpadded[i + 3] as usize];
                err |= (a | b) | (c | d);
                let hi_part: u32 = (u32::from(a) << 18) | (u32::from(b) << 12);
                let lo_part: u32 = (u32::from(c) << 6) | u32::from(d);
                let triple: u32 = hi_part | lo_part;
                dst.add(out_idx).write((triple >> 16) as u8);
                dst.add(out_idx + 1).write(((triple >> 8) & 0xFF) as u8);
                dst.add(out_idx + 2).write((triple & 0xFF) as u8);
                out_idx += 3;
                i += 4;
            }
            let a: u8 = BASE64_DECODE_LUT[unpadded[40] as usize];
            let b: u8 = BASE64_DECODE_LUT[unpadded[41] as usize];
            let c: u8 = BASE64_DECODE_LUT[unpadded[42] as usize];
            err |= (a | b) | c;
            if (err & 0xC0) != 0 || (c & 0x03) != 0 {
                return None;
            }
            let pair_hi: u32 = (u32::from(a) << 18) | (u32::from(b) << 12);
            let pair: u32 = pair_hi | (u32::from(c) << 6);
            dst.add(30).write((pair >> 16) as u8);
            dst.add(31).write(((pair >> 8) & 0xFF) as u8);
            Some(out.assume_init())
        }
    }

    /// Precompiles all endpoints, HMAC-SHA256 midstates, replay cache, and error wire buffers.
    ///
    /// # Arguments
    ///
    /// - `WebhookConfig` - Webhook endpoints and replay-cache settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready webhook verifier.
    pub fn new(config: WebhookConfig) -> Self {
        let mut endpoints: Vec<CompiledEndpoint> = config
            .get_endpoints()
            .iter()
            .filter(|ep: &&WebhookEndpoint| !ep.get_path_prefix().trim().is_empty())
            .map(|ep: &WebhookEndpoint| {
                let secrets: Vec<CompiledSecret> = ep
                    .get_secrets()
                    .iter()
                    .map(|s: &WebhookSecret| CompiledSecret {
                        id: s.get_id().clone(),
                        key: HmacSha256Key::new(s.get_secret()),
                    })
                    .collect();
                let prefix: String = normalize_prefix(ep.get_path_prefix());
                let mut replay_prefix_state: Sha256State = Sha256State::new();
                replay_prefix_state.update(prefix.as_bytes());
                replay_prefix_state.update(REPLAY_SEPARATOR);
                let scheme: WebhookScheme = ep.get_scheme().clone();
                let timestamp_header: Option<String> = ep.try_get_timestamp_header();
                let tolerance_secs: u64 = ep.get_tolerance_secs();
                let replay_ttl_secs: u64 = ep.get_replay_ttl_secs();
                let needs_now: bool = replay_ttl_secs > 0
                    || (tolerance_secs > 0
                        && (matches!(scheme, WebhookScheme::StripeTimestamped { .. })
                            || timestamp_header.is_some()));
                CompiledEndpoint {
                    prefix,
                    signature_header: ep.get_signature_header().to_ascii_lowercase(),
                    scheme,
                    secrets,
                    timestamp_header,
                    timestamp_payload_separator: ep.try_get_timestamp_payload_separator(),
                    id_header: ep.try_get_id_header(),
                    tolerance_secs,
                    replay_ttl_secs,
                    max_body_bytes: ep.get_max_body_bytes(),
                    replay_prefix_state,
                    needs_now,
                }
            })
            .collect();
        endpoints.sort_by_key(|ep: &CompiledEndpoint| Reverse(ep.prefix.len()));
        let mut min_prefix_len: usize = usize::MAX;
        let mut prefix_byte1_mask: [u64; 4] = [0u64; 4];
        let mut has_root_prefix: bool = false;
        for ep in &endpoints {
            let pb: &[u8] = ep.prefix.as_bytes();
            if pb.len() < 2 {
                has_root_prefix = true;
            } else if pb.len() < min_prefix_len {
                min_prefix_len = pb.len();
            }
        }
        let prefix_uses_two_bytes: bool = !has_root_prefix && min_prefix_len >= 3;
        for ep in &endpoints {
            let pb: &[u8] = ep.prefix.as_bytes();
            if pb.len() >= 2 {
                let idx: usize = if prefix_uses_two_bytes {
                    prefix_two_byte_hash(pb)
                } else {
                    usize::from(pb[1])
                };
                prefix_byte1_mask[idx >> 6] |= 1u64 << (idx & 63);
            }
        }
        let replay_cache: ReplayNonceCache = ReplayNonceCache::new(config.get_replay_max_entries());
        let prebuilt_unauthorized_wire: Vec<u8> =
            build_reject_wire(HttpStatus::Unauthorized, BODY_UNAUTHORIZED);
        let prebuilt_replay_wire: Vec<u8> = build_reject_wire(HttpStatus::Conflict, BODY_REPLAY);
        let prebuilt_too_large_wire: Vec<u8> =
            build_reject_wire(HttpStatus::PayloadTooLarge, BODY_TOO_LARGE);
        Self {
            endpoints: Arc::from(endpoints),
            min_prefix_len,
            prefix_byte1_mask,
            prefix_uses_two_bytes,
            has_root_prefix,
            replay_cache,
            prebuilt_unauthorized_wire,
            prebuilt_replay_wire,
            prebuilt_too_large_wire,
        }
    }

    /// Finds the longest matching compiled endpoint for `path`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&CompiledEndpoint>` - Matched endpoint configuration.
    #[inline(always)]
    pub(crate) fn match_endpoint(&self, path: &str) -> Option<&CompiledEndpoint> {
        let Self {
            endpoints,
            min_prefix_len,
            prefix_byte1_mask,
            prefix_uses_two_bytes,
            has_root_prefix,
            ..
        } = self;
        if !*has_root_prefix {
            let pb: &[u8] = path.as_bytes();
            if pb.len() < *min_prefix_len {
                return None;
            }
            let idx: usize = if *prefix_uses_two_bytes {
                prefix_two_byte_hash(pb)
            } else {
                usize::from(pb[1])
            };
            if (prefix_byte1_mask[idx >> 6] & (1u64 << (idx & 63))) == 0 {
                return None;
            }
        }
        if let [single] = endpoints.as_ref() {
            return if path_matches_prefix(path, &single.prefix) {
                Some(single)
            } else {
                None
            };
        }
        endpoints
            .iter()
            .find(|ep: &&CompiledEndpoint| path_matches_prefix(path, &ep.prefix))
    }

    /// Returns the shared [`ReplayNonceCache`].
    ///
    /// # Returns
    ///
    /// - `&ReplayNonceCache` - Replay nonce cache.
    #[inline]
    pub fn get_replay_cache(&self) -> &ReplayNonceCache {
        let Self { replay_cache, .. } = self;
        replay_cache
    }

    /// Maps a [`WebhookRejectReason`] to its prebuilt zero-allocation HTTP wire buffer.
    ///
    /// # Arguments
    ///
    /// - `WebhookRejectReason` - Rejection classification.
    ///
    /// # Returns
    ///
    /// - `&Vec<u8>` - Pre-serialized wire bytes.
    #[inline]
    pub fn reject_wire(&self, reason: WebhookRejectReason) -> &Vec<u8> {
        let Self {
            prebuilt_unauthorized_wire,
            prebuilt_replay_wire,
            prebuilt_too_large_wire,
            ..
        } = self;
        match reason {
            WebhookRejectReason::BodyTooLarge => prebuilt_too_large_wire,
            WebhookRejectReason::ReplayDetected => prebuilt_replay_wire,
            WebhookRejectReason::MissingSignature
            | WebhookRejectReason::MalformedSignature
            | WebhookRejectReason::MissingTimestamp
            | WebhookRejectReason::TimestampOutOfRange
            | WebhookRejectReason::InvalidSignature => prebuilt_unauthorized_wire,
        }
    }

    /// Verifies a request context at an explicit `now_secs` timestamp and injects [`WebhookEvent`] on success.
    ///
    /// Returns `Ok(None)` when `ctx`'s path does not match any configured webhook endpoint.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming Hyperlane request context.
    /// - `u64` - Current Unix epoch seconds.
    ///
    /// # Returns
    ///
    /// - `Result<Option<WebhookEvent>, WebhookRejectReason>` - Verified event, `None` if unmatched, or rejection reason.
    pub fn verify_context_at(
        &self,
        ctx: &mut Context,
        now_secs: u64,
    ) -> Result<Option<WebhookEvent>, WebhookRejectReason> {
        let Self { replay_cache, .. } = self;
        let path: &str = ctx.get_request().get_path();
        let Some(endpoint) = self.match_endpoint(path) else {
            return Ok(None);
        };
        let event: WebhookEvent = endpoint.verify_at(
            ctx.get_request().get_headers(),
            ctx.get_request().get_body(),
            now_secs,
            replay_cache,
        )?;
        store_webhook_event_attr(ctx, event.clone());
        Ok(Some(event))
    }

    /// Verifies a request context using [`WebhookVerifier::webhook_now_secs`] lazily after endpoint matching.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<Option<WebhookEvent>, WebhookRejectReason>` - Verified event, `None` if unmatched, or rejection reason.
    #[inline]
    pub fn verify_context(
        &self,
        ctx: &mut Context,
    ) -> Result<Option<WebhookEvent>, WebhookRejectReason> {
        let Self { replay_cache, .. } = self;
        let path: &str = ctx.get_request().get_path();
        let Some(endpoint) = self.match_endpoint(path) else {
            return Ok(None);
        };
        let now_secs: u64 = if endpoint.needs_now {
            WebhookVerifier::webhook_now_secs()
        } else {
            0
        };
        let event: WebhookEvent = endpoint.verify_at(
            ctx.get_request().get_headers(),
            ctx.get_request().get_body(),
            now_secs,
            replay_cache,
        )?;
        store_webhook_event_attr(ctx, event.clone());
        Ok(Some(event))
    }

    /// Verifies a request context for [`WebhookHook`] without cloning [`WebhookEvent`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming Hyperlane request context.
    ///
    /// # Returns
    ///
    /// - `Result<(), WebhookRejectReason>` - `Ok(())` when unmatched or verified; rejection reason otherwise.
    #[inline]
    pub(crate) fn verify_context_hook(&self, ctx: &mut Context) -> Result<(), WebhookRejectReason> {
        let Self { replay_cache, .. } = self;
        let path: &str = ctx.get_request().get_path();
        let Some(endpoint) = self.match_endpoint(path) else {
            return Ok(());
        };
        let now_secs: u64 = if endpoint.needs_now {
            WebhookVerifier::webhook_now_secs()
        } else {
            0
        };
        let body_len: usize = ctx.get_request().get_body().len();
        let (endpoint_prefix, secret_id, timestamp, delivery_id_owned): (
            &str,
            &str,
            Option<u64>,
            Option<String>,
        ) = {
            let (ep, sid, ts, did): (&str, &str, Option<u64>, Option<&str>) = endpoint
                .verify_at_parts(
                    ctx.get_request().get_headers(),
                    ctx.get_request().get_body(),
                    now_secs,
                    replay_cache,
                )?;
            (ep, sid, ts, did.map(str::to_owned))
        };
        store_webhook_event_ref(
            ctx,
            endpoint_prefix,
            secret_id,
            timestamp,
            delivery_id_owned.as_deref(),
            body_len,
        );
        Ok(())
    }
}

/// Process-wide singleton management for [`WebhookPlugin`].
impl WebhookPlugin {
    /// Initializes the global [`WebhookPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `WebhookConfig` - Webhook endpoints and replay-cache configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: WebhookConfig) -> &'static Self {
        WEBHOOK_PLUGIN.get_or_init(|| Self {
            verifier: WebhookVerifier::new(config),
        })
    }

    /// Returns the initialized global [`WebhookPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        WEBHOOK_PLUGIN.get()
    }

    /// Returns the compiled [`WebhookVerifier`].
    ///
    /// # Returns
    ///
    /// - `&WebhookVerifier` - Active verifier engine.
    #[inline]
    pub fn get_verifier(&self) -> &WebhookVerifier {
        let Self { verifier } = self;
        verifier
    }
}

/// Implements [`ServerHook`] for [`WebhookHook`].
impl ServerHook for WebhookHook {
    /// Constructs a per-request [`WebhookHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Synchronously passes through unconfigured, unmatched, and verified inbound webhooks without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when unconfigured, unmatched, or verified; `None` when rejected.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = WebhookPlugin::get() else {
            return Some(Status::Continue);
        };
        match plugin.get_verifier().verify_context_hook(ctx) {
            Ok(()) => Some(Status::Continue),
            Err(reason) => {
                store_webhook_reject_reason(ctx, reason);
                None
            }
        }
    }

    /// Verifies matched inbound webhooks in constant time and short-circuits invalid/replayed requests.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending prebuilt `401`/`409`/`413` wire bytes; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = WebhookPlugin::get() else {
            return Status::Continue;
        };
        let verifier: &WebhookVerifier = plugin.get_verifier();
        if let Some(reason) = take_webhook_reject_reason(ctx) {
            let _: Result<(), ResponseError> = stream.try_send(verifier.reject_wire(reason)).await;
            return Status::Reject;
        }
        match verifier.verify_context_hook(ctx) {
            Ok(()) => Status::Continue,
            Err(reason) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(verifier.reject_wire(reason)).await;
                Status::Reject
            }
        }
    }
}
