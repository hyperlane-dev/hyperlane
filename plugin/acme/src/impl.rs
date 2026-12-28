use super::*;

/// Formats human-readable error descriptions for [`AcmeError`].
impl Display for AcmeError {
    /// Writes a descriptive message for this ACME error.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::InvalidPrefix => ERR_INVALID_PREFIX,
            Self::InvalidToken => ERR_INVALID_TOKEN,
            Self::InvalidKeyAuthorization => ERR_INVALID_KEY_AUTHORIZATION,
            Self::InvalidThumbprint => ERR_INVALID_THUMBPRINT,
            Self::InvalidHost => ERR_INVALID_HOST,
            Self::InvalidCapacity => ERR_INVALID_CAPACITY,
            Self::AlreadyInitialized => ERR_ALREADY_INITIALIZED,
        };
        f.write_str(msg)
    }
}

/// Marks [`AcmeError`] as a standard error type.
impl Error for AcmeError {}

/// Inherent implementation of [`AcmeContentType`].
impl AcmeContentType {
    /// Returns the canonical `Content-Type` header string value.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Header value (`application/octet-stream` or `text/plain; charset=utf-8`).
    #[inline(always)]
    pub fn header_value(self) -> &'static str {
        match self {
            Self::OctetStream => CONTENT_TYPE_OCTET_STREAM,
            Self::TextPlain => CONTENT_TYPE_TEXT_PLAIN,
        }
    }
}

/// Inherent implementation of [`HostMatcher`].
impl HostMatcher {
    /// Checks whether `host_no_port` matches any allowed domain (ASCII case-insensitive).
    ///
    /// # Arguments
    ///
    /// - `&str` - Sanitized hostname without `:port`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when allowed.
    #[inline(always)]
    pub(crate) fn matches(&self, host_no_port: &str) -> bool {
        let Self { small, set } = self;
        if let Some(hash_set) = set {
            let bytes: &[u8] = host_no_port.as_bytes();
            if !has_ascii_uppercase(bytes) {
                return hash_set.contains(host_no_port);
            }
            let mut stack: [MaybeUninit<u8>; MAX_HOST_LEN] =
                [const { MaybeUninit::uninit() }; MAX_HOST_LEN];
            let lower: &str = ascii_lowercase_host_stack(bytes, &mut stack);
            return hash_set.contains(lower);
        }
        small
            .iter()
            .any(|entry: &String| entry.eq_ignore_ascii_case(host_no_port))
    }
}

/// Default RFC 8555 HTTP-01 ACME configuration (`/.well-known/acme-challenge/`, `Enforce` mode).
impl Default for AcmeConfig {
    /// Creates a standard RFC 8555 ACME HTTP-01 configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Default ACME configuration.
    fn default() -> Self {
        Self {
            mode: AcmeMode::Enforce,
            prefix: DEFAULT_ACME_CHALLENGE_PREFIX.to_owned(),
            content_type: AcmeContentType::OctetStream,
            allowed_hosts: Vec::new(),
            account_thumbprint: None,
            reject_unknown_tokens: true,
            reject_non_get_head: true,
            max_challenges: DEFAULT_MAX_CHALLENGES,
            static_challenges: Vec::new(),
        }
    }
}

/// Inherent builder implementation of [`AcmeConfig`].
impl AcmeConfig {
    /// Sets the operating mode ([`AcmeMode::Enforce`] or [`AcmeMode::Monitor`]).
    ///
    /// # Arguments
    ///
    /// - `AcmeMode` - Target operating mode.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mode(mut self, mode: AcmeMode) -> Self {
        self.set_mode(mode);
        self
    }

    /// Sets a custom HTTP-01 challenge path prefix (normalized to end with `/`).
    ///
    /// # Arguments
    ///
    /// - `String` - Path prefix starting with `/` (e.g. `"/.well-known/acme-challenge/"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_prefix(mut self, prefix: String) -> Self {
        self.set_prefix(prefix);
        self
    }

    /// Sets the `Content-Type` header emitted on served challenge responses.
    ///
    /// # Arguments
    ///
    /// - `AcmeContentType` - Target media type variant.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_content_type(mut self, content_type: AcmeContentType) -> Self {
        self.set_content_type(content_type);
        self
    }

    /// Appends a permitted hostname to the challenge domain allowlist.
    ///
    /// # Arguments
    ///
    /// - `String` - Allowed domain name (e.g. `"example.com"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_allowed_host(mut self, host: String) -> Self {
        self.get_mut_allowed_hosts().push(host);
        self
    }

    /// Configures an RFC 8555 account JWK thumbprint for stateless `<token>.<thumbprint>` responses.
    ///
    /// # Arguments
    ///
    /// - `String` - Base64URL-encoded SHA-256 JWK account thumbprint (`43..=128` chars).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_account_thumbprint(mut self, thumbprint: String) -> Self {
        self.set_account_thumbprint(Some(thumbprint));
        self
    }

    /// Controls whether unknown or expired tokens return `404 Not Found` (`true`) or pass through (`false`).
    ///
    /// # Arguments
    ///
    /// - `bool` - Rejection policy for unknown or expired tokens.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_unknown_tokens(mut self, reject: bool) -> Self {
        self.set_reject_unknown_tokens(reject);
        self
    }

    /// Controls whether non-`GET`/`HEAD` requests under the challenge prefix return `405 Method Not Allowed`.
    ///
    /// # Arguments
    ///
    /// - `bool` - Rejection policy for non-`GET`/`HEAD` methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_reject_non_get_head(mut self, reject: bool) -> Self {
        self.set_reject_non_get_head(reject);
        self
    }

    /// Sets the maximum number of concurrently stored challenges.
    ///
    /// # Arguments
    ///
    /// - `usize` - Non-zero upper bound on stored challenges.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_challenges(mut self, max_challenges: usize) -> Self {
        self.set_max_challenges(max_challenges);
        self
    }

    /// Appends a static `(token, key_authorization)` challenge pre-registered at compile time.
    ///
    /// # Arguments
    ///
    /// - `String` - Valid RFC 8555 Base64URL challenge token.
    /// - `String` - Valid key authorization payload (`<token>.<thumbprint>`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_static_challenge(mut self, token: String, key_authorization: String) -> Self {
        self.get_mut_static_challenges()
            .push((token, key_authorization));
        self
    }
}

/// Inherent implementation of [`AcmeChallengeStore`].
impl AcmeChallengeStore {
    /// Creates a new empty 16-shard challenge store.
    ///
    /// # Arguments
    ///
    /// - `usize` - Non-zero maximum challenge capacity.
    /// - `AcmeContentType` - Response media type used for pre-baking HTTP/1.1 wire frames.
    /// - `Option<Arc<str>>` - Optional initial RFC 8555 account thumbprint.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded challenge store.
    pub(crate) fn new(
        max_challenges: usize,
        content_type: AcmeContentType,
        thumbprint: Option<Arc<str>>,
    ) -> Self {
        let has_thumb: bool = thumbprint.is_some();
        let shards: Box<
            [RwLock<HashMapXxHash3_64<String, AcmeChallengeEntry>>; CHALLENGE_SHARD_COUNT],
        > = Box::new(from_fn(|_: usize| {
            RwLock::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64())
        }));
        Self {
            inner: Arc::new(AcmeChallengeStoreInner {
                shards,
                thumbprint: RwLock::new(thumbprint),
                has_thumbprint: AtomicBool::new(has_thumb),
                count: AtomicUsize::new(0),
                max_challenges,
                content_type,
            }),
        }
    }

    /// Registers or replaces an ACME HTTP-01 challenge with optional TTL and pre-baked HTTP/1.1 wire frames.
    ///
    /// # Arguments
    ///
    /// - `&str` - RFC 8555 Base64URL challenge token (`43..=128` chars).
    /// - `&str` - Key authorization payload (`<token>.<thumbprint>`).
    /// - `Option<Duration>` - Optional time-to-live (`None` for non-expiring).
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - `Ok(())` on registration, or validation/capacity error.
    pub fn register_challenge(
        &self,
        token: &str,
        key_authorization: &str,
        ttl: Option<Duration>,
    ) -> Result<(), AcmeError> {
        if !is_valid_acme_token(token) {
            return Err(AcmeError::InvalidToken);
        }
        if !is_valid_key_authorization(key_authorization) {
            return Err(AcmeError::InvalidKeyAuthorization);
        }
        let Self { inner } = self;
        let (wire_get, wire_head): (Arc<[u8]>, Arc<[u8]>) =
            bake_h1_challenge_wires(inner.content_type, key_authorization);
        let expires_at: Option<Instant> = ttl.map(|dur: Duration| Instant::now() + dur);
        let entry: AcmeChallengeEntry = AcmeChallengeEntry {
            key_authorization: Arc::from(key_authorization),
            wire_get,
            wire_head,
            expires_at,
        };
        let shard_idx: usize = challenge_shard_index(token);
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, AcmeChallengeEntry>> = inner
            .shards[shard_idx]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.contains_key(token) {
            let _: Option<AcmeChallengeEntry> = guard.insert(token.to_owned(), entry);
            return Ok(());
        }
        if inner.count.load(Ordering::Relaxed) >= inner.max_challenges {
            return Err(AcmeError::InvalidCapacity);
        }
        let _: Option<AcmeChallengeEntry> = guard.insert(token.to_owned(), entry);
        inner.count.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Configures or updates the dynamic RFC 8555 account thumbprint for stateless challenge responses.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base64URL-encoded SHA-256 JWK account thumbprint (`43..=128` chars).
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - `Ok(())` on valid thumbprint, or `InvalidThumbprint`.
    pub fn register_thumbprint(&self, account_thumbprint: &str) -> Result<(), AcmeError> {
        if !is_valid_acme_token(account_thumbprint) {
            return Err(AcmeError::InvalidThumbprint);
        }
        let Self { inner } = self;
        let mut guard: RwLockWriteGuard<'_, Option<Arc<str>>> = inner
            .thumbprint
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some(Arc::from(account_thumbprint));
        inner.has_thumbprint.store(true, Ordering::Release);
        Ok(())
    }

    /// Clears any configured stateless RFC 8555 account thumbprint.
    pub fn clear_thumbprint(&self) {
        let Self { inner } = self;
        let mut guard: RwLockWriteGuard<'_, Option<Arc<str>>> = inner
            .thumbprint
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = None;
        inner.has_thumbprint.store(false, Ordering::Release);
    }

    /// Removes a previously registered challenge token from the store.
    ///
    /// # Arguments
    ///
    /// - `&str` - Challenge token to remove.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an entry was removed.
    pub fn remove_challenge(&self, token: &str) -> bool {
        let Self { inner } = self;
        let shard_idx: usize = challenge_shard_index(token);
        let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, AcmeChallengeEntry>> = inner
            .shards[shard_idx]
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if guard.remove(token).is_some() {
            inner.count.fetch_sub(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Purges all expired challenges across all 16 shards and returns the number removed.
    ///
    /// # Returns
    ///
    /// - `usize` - Total expired challenges removed.
    pub fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        let now: Instant = Instant::now();
        let mut removed: usize = 0;
        for shard in inner.shards.iter() {
            let mut guard: RwLockWriteGuard<'_, HashMapXxHash3_64<String, AcmeChallengeEntry>> =
                shard.write().unwrap_or_else(PoisonError::into_inner);
            let before: usize = guard.len();
            guard.retain(|_: &String, entry: &mut AcmeChallengeEntry| {
                entry.expires_at.is_none_or(|exp: Instant| now < exp)
            });
            let delta: usize = before - guard.len();
            if delta > 0 {
                removed += delta;
                inner.count.fetch_sub(delta, Ordering::Relaxed);
            }
        }
        removed
    }

    /// Returns the current number of stored challenge entries across all shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Stored challenge count.
    #[inline(always)]
    pub fn len(&self) -> usize {
        let Self { inner } = self;
        inner.count.load(Ordering::Relaxed)
    }

    /// Reports whether the challenge store currently contains zero registered tokens.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up `token` in its shard, falling back to stateless account thumbprint mode if absent.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated challenge token.
    /// - `bool` - Whether the request method is `HEAD`.
    ///
    /// # Returns
    ///
    /// - `AcmeLookupHit` - `Some(Ok((key_auth, wire)))` on hit,
    ///   `Some(Err(()))` when present but expired, or `None` when unknown.
    #[inline(always)]
    pub(crate) fn lookup(&self, token: &str, is_head: bool) -> AcmeLookupHit {
        let Self { inner } = self;
        if inner.count.load(Ordering::Relaxed) > 0 {
            let shard_idx: usize = challenge_shard_index(token);
            let hit: AcmeLookupHit = {
                let guard: RwLockReadGuard<'_, HashMapXxHash3_64<String, AcmeChallengeEntry>> =
                    inner.shards[shard_idx]
                        .read()
                        .unwrap_or_else(PoisonError::into_inner);
                guard.get(token).map(|entry: &AcmeChallengeEntry| {
                    if let Some(exp) = entry.expires_at
                        && Instant::now() >= exp
                    {
                        return Err(());
                    }
                    let wire: Arc<[u8]> = if is_head {
                        Arc::clone(&entry.wire_head)
                    } else {
                        Arc::clone(&entry.wire_get)
                    };
                    Ok((Arc::clone(&entry.key_authorization), wire))
                })
            };
            if hit.is_some() {
                return hit;
            }
        }
        if !inner.has_thumbprint.load(Ordering::Acquire) {
            return None;
        }
        let thumb_opt: Option<Arc<str>> = inner
            .thumbprint
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        thumb_opt.map(|thumb: Arc<str>| {
            let t_bytes: &[u8] = token.as_bytes();
            let th_bytes: &[u8] = thumb.as_bytes();
            let total_len: usize = t_bytes.len() + 1 + th_bytes.len();
            let mut stack: [MaybeUninit<u8>; STATELESS_KEY_AUTH_STACK_CAP] =
                [const { MaybeUninit::uninit() }; STATELESS_KEY_AUTH_STACK_CAP];
            // SAFETY: Both `token` and `thumb` are validated `<= MAX_ACME_TOKEN_LEN` ASCII Base64URL strings.
            let key_auth_str: &str = unsafe {
                let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                copy_nonoverlapping(t_bytes.as_ptr(), dst, t_bytes.len());
                dst.add(t_bytes.len()).write(ASCII_DOT_BYTE);
                copy_nonoverlapping(
                    th_bytes.as_ptr(),
                    dst.add(t_bytes.len() + 1),
                    th_bytes.len(),
                );
                from_utf8_unchecked(from_raw_parts(dst.cast_const(), total_len))
            };
            let wire: Arc<[u8]> =
                bake_h1_challenge_wire_single(inner.content_type, key_auth_str, is_head);
            Ok((Arc::from(key_auth_str), wire))
        })
    }
}

/// Inherent implementation of [`AcmeEngineInner`].
impl AcmeEngineInner {
    /// Returns a reference to the calling thread's padded telemetry stripe.
    ///
    /// # Returns
    ///
    /// - `&AcmeTelemetryStripe` - Active worker thread telemetry stripe.
    #[inline(always)]
    pub(crate) fn stripe(&self) -> &AcmeTelemetryStripe {
        let Self { telemetry, .. } = self;
        &telemetry[current_telemetry_stripe()]
    }
}

/// Formats a concise debug summary of [`AcmeEngine`].
impl Debug for AcmeEngine {
    /// Formats key compiled fields of [`AcmeEngine`].
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct(DEBUG_ACME_ENGINE)
            .field(DEBUG_FIELD_MODE, &self.inner.mode)
            .field(DEBUG_FIELD_PREFIX, &self.inner.prefix)
            .field(DEBUG_FIELD_CONTENT_TYPE, &self.inner.content_type)
            .finish()
    }
}

/// Inherent implementation of [`AcmeEngine`].
impl AcmeEngine {
    /// Validates `config`, pre-bakes static challenges, and compiles a thread-safe [`AcmeEngine`].
    ///
    /// # Arguments
    ///
    /// - `AcmeConfig` - Declarative ACME HTTP-01 configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, AcmeError>` - Compiled engine, or validation error.
    pub fn compile(config: AcmeConfig) -> Result<Self, AcmeError> {
        let max_challenges: usize = config.get_max_challenges();
        if max_challenges == 0 {
            return Err(AcmeError::InvalidCapacity);
        }
        let prefix: String =
            normalize_acme_prefix(config.get_prefix()).ok_or(AcmeError::InvalidPrefix)?;
        let allowed_hosts: Option<HostMatcher> = compile_host_matcher(config.get_allowed_hosts())?;
        let thumbprint: Option<Arc<str>> = match config.try_get_account_thumbprint() {
            Some(raw) => {
                if !is_valid_acme_token(raw) {
                    return Err(AcmeError::InvalidThumbprint);
                }
                Some(Arc::from(raw.as_str()))
            }
            None => None,
        };
        let content_type: AcmeContentType = config.get_content_type();
        let store: AcmeChallengeStore =
            AcmeChallengeStore::new(max_challenges, content_type, thumbprint);
        for (token, key_auth) in config.get_static_challenges() {
            store.register_challenge(token, key_auth, None)?;
        }
        let prefix_b1: u8 = prefix.as_bytes()[1];
        let telemetry: Box<[AcmeTelemetryStripe; TELEMETRY_STRIPE_COUNT]> =
            Box::new(from_fn(|_: usize| AcmeTelemetryStripe::default()));
        Ok(Self {
            inner: Arc::new(AcmeEngineInner {
                mode: config.get_mode(),
                prefix,
                prefix_b1,
                content_type,
                allowed_hosts,
                reject_unknown_tokens: config.get_reject_unknown_tokens(),
                reject_non_get_head: config.get_reject_non_get_head(),
                store,
                telemetry,
            }),
        })
    }

    /// Returns a reference to the shared dynamic [`AcmeChallengeStore`].
    ///
    /// # Returns
    ///
    /// - `&AcmeChallengeStore` - Underlying sharded challenge store.
    #[inline(always)]
    pub fn store(&self) -> &AcmeChallengeStore {
        let Self { inner } = self;
        &inner.store
    }

    /// Returns the configured [`AcmeMode`].
    ///
    /// # Returns
    ///
    /// - `AcmeMode` - Active operating mode.
    #[inline(always)]
    pub fn mode(&self) -> AcmeMode {
        let Self { inner } = self;
        inner.mode
    }

    /// Returns the normalized ACME challenge path prefix (always ending with `/`).
    ///
    /// # Returns
    ///
    /// - `&str` - Normalized path prefix.
    #[inline(always)]
    pub fn prefix(&self) -> &str {
        let Self { inner } = self;
        inner.prefix.as_str()
    }

    /// Returns the configured response [`AcmeContentType`].
    ///
    /// # Returns
    ///
    /// - `AcmeContentType` - Configured media type.
    #[inline(always)]
    pub fn content_type(&self) -> AcmeContentType {
        let Self { inner } = self;
        inner.content_type
    }

    /// Registers or replaces an ACME HTTP-01 challenge in the engine's store.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid RFC 8555 Base64URL token.
    /// - `&str` - Valid key authorization payload.
    /// - `Option<Duration>` - Optional time-to-live.
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - Registration result.
    pub fn register_challenge(
        &self,
        token: &str,
        key_authorization: &str,
        ttl: Option<Duration>,
    ) -> Result<(), AcmeError> {
        let Self { inner } = self;
        inner
            .store
            .register_challenge(token, key_authorization, ttl)
    }

    /// Registers or replaces the stateless RFC 8555 account thumbprint.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid Base64URL account thumbprint.
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - Registration result.
    pub fn register_thumbprint(&self, account_thumbprint: &str) -> Result<(), AcmeError> {
        let Self { inner } = self;
        inner.store.register_thumbprint(account_thumbprint)
    }

    /// Clears the stateless RFC 8555 account thumbprint.
    pub fn clear_thumbprint(&self) {
        let Self { inner } = self;
        inner.store.clear_thumbprint();
    }

    /// Removes a challenge token from the engine's store.
    ///
    /// # Arguments
    ///
    /// - `&str` - Challenge token to remove.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an entry existed and was removed.
    pub fn remove_challenge(&self, token: &str) -> bool {
        let Self { inner } = self;
        inner.store.remove_challenge(token)
    }

    /// Purges all expired challenges across all shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired entries removed.
    pub fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        inner.store.purge_expired()
    }

    /// Evaluates an incoming HTTP request against the ACME HTTP-01 challenge policy.
    ///
    /// Non-ACME paths fast-reject in a single byte prefix comparison with zero allocations
    /// and zero locks. Matched requests stage their pre-baked wire response into `ctx` when
    /// running in [`AcmeMode::Enforce`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active request context.
    ///
    /// # Returns
    ///
    /// - `AcmeDecision` - Evaluation outcome.
    #[inline(always)]
    pub fn evaluate(&self, ctx: &mut Context) -> AcmeDecision {
        let Self { inner } = self;
        let stripe: &AcmeTelemetryStripe = inner.stripe();
        stripe.total_requests.fetch_add(1, Ordering::Relaxed);
        let path: &str = ctx.get_request().get_path().as_str();
        let prefix_bytes: &[u8] = inner.prefix.as_bytes();
        let path_bytes: &[u8] = path.as_bytes();
        if path_bytes.len() < prefix_bytes.len()
            || path_bytes[1] != inner.prefix_b1
            || &path_bytes[..prefix_bytes.len()] != prefix_bytes
        {
            return AcmeDecision::Passthrough;
        }
        stripe.challenge_requests.fetch_add(1, Ordering::Relaxed);
        let method: &Method = ctx.get_request().get_method();
        let is_get: bool = method.is_get();
        let is_head: bool = method.is_head();
        if !is_get && !is_head {
            if !inner.reject_non_get_head {
                return AcmeDecision::Passthrough;
            }
            stripe.method_rejected.fetch_add(1, Ordering::Relaxed);
            if inner.mode == AcmeMode::Monitor {
                return AcmeDecision::Monitored;
            }
            store_staged_acme_response(ctx, AcmeStagedResponse::MethodNotAllowed);
            return AcmeDecision::MethodNotAllowed;
        }
        if let Some(allowlist) = inner.allowed_hosts.as_ref() {
            let raw_host: &str = ctx.get_request().get_host().as_str();
            let host_allowed: bool = extract_safe_host(raw_host)
                .is_some_and(|host_no_port: &str| allowlist.matches(host_no_port));
            if !host_allowed {
                stripe.host_rejected.fetch_add(1, Ordering::Relaxed);
                if inner.mode == AcmeMode::Monitor {
                    return AcmeDecision::Monitored;
                }
                store_staged_acme_response(ctx, AcmeStagedResponse::HostRejected);
                return AcmeDecision::HostRejected;
            }
        }
        let token: &str = &path[prefix_bytes.len()..];
        if !is_valid_acme_token(token) {
            stripe.invalid_tokens.fetch_add(1, Ordering::Relaxed);
            if inner.mode == AcmeMode::Monitor {
                return AcmeDecision::Monitored;
            }
            store_staged_acme_response(ctx, AcmeStagedResponse::InvalidToken);
            return AcmeDecision::InvalidToken;
        }
        match inner.store.lookup(token, is_head) {
            Some(Ok((key_authorization, wire_h1))) => {
                stripe.challenges_served.fetch_add(1, Ordering::Relaxed);
                if inner.mode == AcmeMode::Monitor {
                    return AcmeDecision::Monitored;
                }
                store_staged_acme_response(
                    ctx,
                    AcmeStagedResponse::Challenge {
                        key_authorization,
                        wire_h1,
                        is_head,
                    },
                );
                AcmeDecision::Served
            }
            Some(Err(())) => {
                stripe.expired_tokens.fetch_add(1, Ordering::Relaxed);
                if !inner.reject_unknown_tokens {
                    return AcmeDecision::Passthrough;
                }
                if inner.mode == AcmeMode::Monitor {
                    return AcmeDecision::Monitored;
                }
                store_staged_acme_response(ctx, AcmeStagedResponse::NotFound);
                AcmeDecision::Expired
            }
            None => {
                stripe.unknown_tokens.fetch_add(1, Ordering::Relaxed);
                if !inner.reject_unknown_tokens {
                    return AcmeDecision::Passthrough;
                }
                if inner.mode == AcmeMode::Monitor {
                    return AcmeDecision::Monitored;
                }
                store_staged_acme_response(ctx, AcmeStagedResponse::NotFound);
                AcmeDecision::NotFound
            }
        }
    }

    /// Transmits any response staged by [`Self::evaluate`] onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client stream.
    /// - `&mut Context` - Active request context containing a staged ACME response.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a staged response was found and transmitted.
    pub async fn write_staged_response(&self, stream: &mut Stream, ctx: &mut Context) -> bool {
        let Some(staged) = take_staged_acme_response(ctx) else {
            return false;
        };
        let Self { inner } = self;
        send_staged_acme_response(inner.content_type, &staged, stream, ctx).await;
        true
    }

    /// Aggregates a point-in-time telemetry snapshot across all 32 atomic stripes.
    ///
    /// # Returns
    ///
    /// - `AcmeMetricsSnapshot` - Aggregated telemetry counters.
    pub fn metrics(&self) -> AcmeMetricsSnapshot {
        let Self { inner } = self;
        let mut snap: AcmeMetricsSnapshot = AcmeMetricsSnapshot::default();
        for stripe in inner.telemetry.iter() {
            snap.total_requests += stripe.total_requests.load(Ordering::Relaxed);
            snap.challenge_requests += stripe.challenge_requests.load(Ordering::Relaxed);
            snap.challenges_served += stripe.challenges_served.load(Ordering::Relaxed);
            snap.unknown_tokens += stripe.unknown_tokens.load(Ordering::Relaxed);
            snap.expired_tokens += stripe.expired_tokens.load(Ordering::Relaxed);
            snap.invalid_tokens += stripe.invalid_tokens.load(Ordering::Relaxed);
            snap.method_rejected += stripe.method_rejected.load(Ordering::Relaxed);
            snap.host_rejected += stripe.host_rejected.load(Ordering::Relaxed);
        }
        snap
    }
}

/// Process-wide lifecycle controller for [`AcmePlugin`].
impl AcmePlugin {
    /// Compiles `config` and installs the global [`AcmeEngine`] used by [`AcmeRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `AcmeConfig` - Declarative ACME HTTP-01 configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - `Ok(())` on first installation, or `AlreadyInitialized` / validation error.
    pub fn init(config: AcmeConfig) -> Result<(), AcmeError> {
        let engine: AcmeEngine = AcmeEngine::compile(config)?;
        GLOBAL_ACME_ENGINE
            .set(engine)
            .map_err(|_: AcmeEngine| AcmeError::AlreadyInitialized)
    }

    /// Returns a reference to the installed global [`AcmeEngine`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static AcmeEngine>` - Installed engine reference, or `None`.
    #[inline(always)]
    pub fn engine() -> Option<&'static AcmeEngine> {
        GLOBAL_ACME_ENGINE.get()
    }

    /// Reports whether [`AcmePlugin::init`] has installed a global engine.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when initialized.
    #[inline(always)]
    pub fn is_initialized() -> bool {
        GLOBAL_ACME_ENGINE.get().is_some()
    }

    /// Registers a runtime ACME HTTP-01 challenge on the global engine, if initialized.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid Base64URL challenge token.
    /// - `&str` - Valid key authorization payload.
    /// - `Option<Duration>` - Optional time-to-live.
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - Registration result (`Ok(())` no-op when uninitialized).
    pub fn register_challenge(
        token: &str,
        key_authorization: &str,
        ttl: Option<Duration>,
    ) -> Result<(), AcmeError> {
        let Some(engine) = GLOBAL_ACME_ENGINE.get() else {
            return Ok(());
        };
        engine.register_challenge(token, key_authorization, ttl)
    }

    /// Registers or updates the stateless RFC 8555 account thumbprint on the global engine.
    ///
    /// # Arguments
    ///
    /// - `&str` - Valid Base64URL account thumbprint.
    ///
    /// # Returns
    ///
    /// - `Result<(), AcmeError>` - Registration result (`Ok(())` no-op when uninitialized).
    pub fn register_thumbprint(account_thumbprint: &str) -> Result<(), AcmeError> {
        let Some(engine) = GLOBAL_ACME_ENGINE.get() else {
            return Ok(());
        };
        engine.register_thumbprint(account_thumbprint)
    }

    /// Removes a challenge token from the global engine, returning `false` when uninitialized.
    ///
    /// # Arguments
    ///
    /// - `&str` - Challenge token to remove.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when removed.
    pub fn remove_challenge(token: &str) -> bool {
        GLOBAL_ACME_ENGINE
            .get()
            .is_some_and(|engine: &AcmeEngine| engine.remove_challenge(token))
    }

    /// Purges expired challenges from the global engine, returning `0` when uninitialized.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired entries removed.
    pub fn purge_expired() -> usize {
        GLOBAL_ACME_ENGINE
            .get()
            .map_or(0, AcmeEngine::purge_expired)
    }

    /// Returns a point-in-time telemetry snapshot from the global [`AcmeEngine`], or zeros if uninitialized.
    ///
    /// # Returns
    ///
    /// - `AcmeMetricsSnapshot` - Aggregated counters.
    pub fn metrics() -> AcmeMetricsSnapshot {
        GLOBAL_ACME_ENGINE
            .get()
            .map_or_else(AcmeMetricsSnapshot::default, AcmeEngine::metrics)
    }
}

/// Implements [`ServerHook`] for [`AcmeRequestHook`].
impl ServerHook for AcmeRequestHook {
    /// Constructs the request hook instance.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Zero-future synchronous fast path skipping all non-ACME traffic in `<2ns` with zero allocations;
    /// only defers to [`Self::handle`] when transmitting a staged ACME challenge or rejection response.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` synchronously, or `None` to transmit the staged response.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(engine) = GLOBAL_ACME_ENGINE.get() else {
            return Some(Status::Continue);
        };
        match engine.evaluate(ctx) {
            AcmeDecision::Passthrough | AcmeDecision::Monitored => Some(Status::Continue),
            AcmeDecision::Served
            | AcmeDecision::NotFound
            | AcmeDecision::Expired
            | AcmeDecision::InvalidToken
            | AcmeDecision::MethodNotAllowed
            | AcmeDecision::HostRejected => None,
        }
    }

    /// Transmits the staged ACME HTTP-01 challenge or rejection response onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active stream.
    /// - `&mut Context` - Active context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` after sending the response, or `Status::Continue` when transparent.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(engine) = GLOBAL_ACME_ENGINE.get() else {
            return Status::Continue;
        };
        if engine.write_staged_response(stream, ctx).await {
            return Status::Reject;
        }
        Status::Continue
    }
}
