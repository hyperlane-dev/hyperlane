use super::*;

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

    /// Feeds `data` into the streaming SHA-256 state.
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
        let mut offset: usize = 0;
        if *buf_len > 0 {
            let need: usize = 64 - *buf_len;
            if data.len() < need {
                buf[*buf_len..*buf_len + data.len()].copy_from_slice(data);
                *buf_len += data.len();
                return;
            }
            buf[*buf_len..64].copy_from_slice(&data[..need]);
            sha256_compress(state, buf);
            *buf_len = 0;
            offset = need;
        }
        while data.len() - offset >= 64 {
            let mut block: [u8; 64] = [0u8; 64];
            block.copy_from_slice(&data[offset..offset + 64]);
            sha256_compress(state, &block);
            offset += 64;
        }
        let rem: usize = data.len() - offset;
        if rem > 0 {
            buf[..rem].copy_from_slice(&data[offset..]);
            *buf_len = rem;
        }
    }

    /// Pads and finalizes the SHA-256 state into a 32-byte digest.
    ///
    /// # Returns
    ///
    /// - `[u8; 32]` - 256-bit SHA-256 digest.
    #[inline]
    pub fn finalize(mut self) -> [u8; 32] {
        let Self {
            ref mut state,
            ref buf,
            buf_len,
            total_bytes,
        } = self;
        let bit_len: u64 = total_bytes.wrapping_mul(8);
        let mut tail: [u8; 128] = [0u8; 128];
        tail[..buf_len].copy_from_slice(&buf[..buf_len]);
        tail[buf_len] = 0x80;
        let total_tail: usize = if buf_len < 56 { 64 } else { 128 };
        tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
        let mut b0: [u8; 64] = [0u8; 64];
        b0.copy_from_slice(&tail[..64]);
        sha256_compress(state, &b0);
        if total_tail == 128 {
            let mut b1: [u8; 64] = [0u8; 64];
            b1.copy_from_slice(&tail[64..128]);
            sha256_compress(state, &b1);
        }
        let mut out: [u8; 32] = [0u8; 32];
        for (i, word) in state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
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
            let hashed: [u8; 32] = sha256(secret);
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
        self.sign_parts(&[data])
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
        let mut inner: Sha256State = Sha256State::from_block_midstate(*ipad_state);
        for part in parts {
            inner.update(part);
        }
        let inner_digest: [u8; 32] = inner.finalize();
        let mut outer: Sha256State = Sha256State::from_block_midstate(*opad_state);
        outer.update(&inner_digest);
        outer.finalize()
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
    pub fn from_context(ctx: &Context) -> Option<Self> {
        ctx.try_get_attribute::<Self, _>(ATTR_WEBHOOK_EVENT)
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
        let shards: ReplayShardArray =
            Box::new(from_fn(|_: usize| RwLock::new(hash_map_xx_hash3_64())));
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
    pub fn check_and_insert(&self, digest: [u8; 32], now_secs: u64, ttl_secs: u64) -> bool {
        if ttl_secs == 0 {
            return true;
        }
        let Self { inner } = self;
        let shard_idx: usize = (digest[0] as usize) & (REPLAY_SHARD_COUNT - 1);
        let Ok(mut map): Result<RwLockWriteGuard<'_, HashMapXxHash3_64<[u8; 32], u64>>, _> =
            inner.shards[shard_idx].write()
        else {
            return true;
        };
        if let Some(&expires_at) = map.get(&digest) {
            if now_secs < expires_at {
                return false;
            }
            if map.remove(&digest).is_some() {
                inner.count.fetch_sub(1, Ordering::Relaxed);
            }
        }
        if inner.count.load(Ordering::Relaxed) >= inner.max_entries {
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
            while inner.count.load(Ordering::Relaxed) >= inner.max_entries && !map.is_empty() {
                let oldest: Option<[u8; 32]> = map
                    .iter()
                    .min_by_key(|(_, exp): &(&[u8; 32], &u64)| **exp)
                    .map(|(k, _): (&[u8; 32], &u64)| *k);
                if let Some(evict) = oldest
                    && map.remove(&evict).is_some()
                {
                    inner.count.fetch_sub(1, Ordering::Relaxed);
                } else {
                    break;
                }
            }
        }
        map.insert(digest, now_secs.saturating_add(ttl_secs));
        inner.count.fetch_add(1, Ordering::Relaxed);
        true
    }
}

/// Inherent verification logic for one precompiled [`CompiledEndpoint`].
impl CompiledEndpoint {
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
        let Self {
            prefix,
            signature_header,
            scheme,
            secrets,
            timestamp_header,
            timestamp_payload_separator,
            id_header,
            tolerance_secs,
            replay_ttl_secs,
            max_body_bytes,
        } = self;
        if body.len() > *max_body_bytes {
            return Err(WebhookRejectReason::BodyTooLarge);
        }
        let Some(raw_sig_header) = find_header_back_ref(headers, signature_header) else {
            return Err(WebhookRejectReason::MissingSignature);
        };
        let delivery_id: Option<&str> = id_header
            .as_deref()
            .and_then(|h: &str| find_header_back_ref(headers, h))
            .map(str::trim)
            .filter(|s: &&str| !s.is_empty());
        let (matched_secret_id, verified_ts, verified_digest): (&str, Option<u64>, [u8; 32]) =
            match scheme {
                WebhookScheme::StripeTimestamped { version } => {
                    let mut ts_str: Option<&str> = None;
                    let mut parsed_ts: Option<u64> = None;
                    for segment in raw_sig_header.split(',') {
                        let trimmed: &str = segment.trim();
                        if let Some((k, v)) = trimmed.split_once('=')
                            && k.trim() == STRIPE_TIME_KEY
                        {
                            let val: &str = v.trim();
                            ts_str = Some(val);
                            parsed_ts = val.parse::<u64>().ok();
                            break;
                        }
                    }
                    let (Some(raw_ts), Some(ts_val)) = (ts_str, parsed_ts) else {
                        return Err(WebhookRejectReason::MissingTimestamp);
                    };
                    if *tolerance_secs > 0
                        && !is_timestamp_within_skew(ts_val, now_secs, *tolerance_secs)
                    {
                        return Err(WebhookRejectReason::TimestampOutOfRange);
                    }
                    let mut saw_candidate: bool = false;
                    let mut matched: Option<(&str, [u8; 32])> = None;
                    for secret in secrets {
                        let expected: [u8; 32] =
                            secret
                                .key
                                .sign_parts(&[raw_ts.as_bytes(), STRIPE_TIMESTAMP_SEP, body]);
                        for segment in raw_sig_header.split(',') {
                            let trimmed: &str = segment.trim();
                            if let Some((k, v)) = trimmed.split_once('=')
                                && k.trim() == version.as_str()
                                && let Some(provided) = decode_hex_32(v)
                            {
                                saw_candidate = true;
                                if constant_time_eq(&expected, &provided) && matched.is_none() {
                                    matched = Some((secret.id.as_str(), expected));
                                }
                            }
                        }
                    }
                    let (secret_id, digest): (&str, [u8; 32]) = match matched {
                        Some(pair) => pair,
                        None if !saw_candidate => {
                            return Err(WebhookRejectReason::MalformedSignature);
                        }
                        None => return Err(WebhookRejectReason::InvalidSignature),
                    };
                    (secret_id, Some(ts_val), digest)
                }
                WebhookScheme::Hex { prefix: sig_prefix }
                | WebhookScheme::Base64 { prefix: sig_prefix } => {
                    let trimmed_sig: &str = raw_sig_header.trim();
                    let stripped: &str = match sig_prefix.as_deref() {
                        Some(p) => trimmed_sig
                            .strip_prefix(p)
                            .ok_or(WebhookRejectReason::MalformedSignature)?,
                        None => trimmed_sig,
                    };
                    let provided: [u8; 32] = match scheme {
                        WebhookScheme::Hex { .. } => decode_hex_32(stripped)
                            .ok_or(WebhookRejectReason::MalformedSignature)?,
                        WebhookScheme::Base64 { .. } => decode_base64_32(stripped)
                            .ok_or(WebhookRejectReason::MalformedSignature)?,
                        WebhookScheme::StripeTimestamped { .. } => {
                            return Err(WebhookRejectReason::MalformedSignature);
                        }
                    };
                    let (raw_ts_opt, ts_val_opt): (Option<&str>, Option<u64>) =
                        match timestamp_header.as_deref() {
                            Some(ts_hdr) => {
                                let raw_ts: &str = find_header_back_ref(headers, ts_hdr)
                                    .map(str::trim)
                                    .ok_or(WebhookRejectReason::MissingTimestamp)?;
                                let parsed: u64 = raw_ts
                                    .parse::<u64>()
                                    .map_err(|_| WebhookRejectReason::MissingTimestamp)?;
                                if *tolerance_secs > 0
                                    && !is_timestamp_within_skew(parsed, now_secs, *tolerance_secs)
                                {
                                    return Err(WebhookRejectReason::TimestampOutOfRange);
                                }
                                (Some(raw_ts), Some(parsed))
                            }
                            None => (None, None),
                        };
                    let mut matched: Option<(&str, [u8; 32])> = None;
                    for secret in secrets {
                        let expected: [u8; 32] =
                            match (raw_ts_opt, timestamp_payload_separator.as_deref()) {
                                (Some(ts_s), Some(sep)) => {
                                    secret
                                        .key
                                        .sign_parts(&[ts_s.as_bytes(), sep.as_bytes(), body])
                                }
                                _ => secret.key.sign(body),
                            };
                        if constant_time_eq(&expected, &provided) && matched.is_none() {
                            matched = Some((secret.id.as_str(), expected));
                        }
                    }
                    let (secret_id, digest): (&str, [u8; 32]) =
                        matched.ok_or(WebhookRejectReason::InvalidSignature)?;
                    (secret_id, ts_val_opt, digest)
                }
            };
        if *replay_ttl_secs > 0 {
            let nonce_bytes: &[u8] = match delivery_id {
                Some(id) => id.as_bytes(),
                None => &verified_digest,
            };
            let replay_key: [u8; 32] = compute_replay_digest(prefix, nonce_bytes);
            if !replay_cache.check_and_insert(replay_key, now_secs, *replay_ttl_secs) {
                return Err(WebhookRejectReason::ReplayDetected);
            }
        }
        Ok(WebhookEvent {
            endpoint_prefix: prefix.clone(),
            secret_id: matched_secret_id.to_owned(),
            timestamp: verified_ts,
            delivery_id: delivery_id.map(str::to_owned),
            body_len: body.len(),
            verified: true,
        })
    }
}

/// Compiled webhook verifier engine backing [`WebhookPlugin`].
impl WebhookVerifier {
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
                CompiledEndpoint {
                    prefix: normalize_prefix(ep.get_path_prefix()),
                    signature_header: ep.get_signature_header().to_ascii_lowercase(),
                    scheme: ep.get_scheme().clone(),
                    secrets,
                    timestamp_header: ep.try_get_timestamp_header(),
                    timestamp_payload_separator: ep.try_get_timestamp_payload_separator(),
                    id_header: ep.try_get_id_header(),
                    tolerance_secs: ep.get_tolerance_secs(),
                    replay_ttl_secs: ep.get_replay_ttl_secs(),
                    max_body_bytes: ep.get_max_body_bytes(),
                }
            })
            .collect();
        endpoints.sort_by_key(|ep: &CompiledEndpoint| Reverse(ep.prefix.len()));
        let replay_cache: ReplayNonceCache = ReplayNonceCache::new(config.get_replay_max_entries());
        let prebuilt_unauthorized_wire: ResponseData =
            build_reject_wire(HttpStatus::Unauthorized, BODY_UNAUTHORIZED);
        let prebuilt_replay_wire: ResponseData =
            build_reject_wire(HttpStatus::Conflict, BODY_REPLAY);
        let prebuilt_too_large_wire: ResponseData =
            build_reject_wire(HttpStatus::PayloadTooLarge, BODY_TOO_LARGE);
        Self {
            endpoints: Arc::new(endpoints),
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
    #[inline]
    pub(crate) fn match_endpoint(&self, path: &str) -> Option<&CompiledEndpoint> {
        let Self { endpoints, .. } = self;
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
    /// - `&ResponseData` - Pre-serialized wire bytes.
    #[inline]
    pub fn reject_wire(&self, reason: WebhookRejectReason) -> &ResponseData {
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
        ctx.set_attribute(ATTR_WEBHOOK_EVENT, event.clone());
        Ok(Some(event))
    }

    /// Verifies a request context using [`webhook_now_secs`] and injects [`WebhookEvent`] on success.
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
        self.verify_context_at(ctx, webhook_now_secs())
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
        match verifier.verify_context(ctx) {
            Ok(_) => Status::Continue,
            Err(reason) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(verifier.reject_wire(reason)).await;
                Status::Reject
            }
        }
    }
}
