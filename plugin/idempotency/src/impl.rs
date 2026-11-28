use super::*;

/// Inherent constructors and replay helpers for [`StoredIdempotentResponse`].
impl StoredIdempotentResponse {
    /// Captures status, headers, and body and pre-serializes the zero-copy `Idempotent-Replayed: true` wire buffer.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP response status code.
    /// - `Vec<(String, String)>` - Response headers.
    /// - `Vec<u8>` - Response body bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Cached idempotent response ready for zero-copy replay.
    pub fn from_parts(status_code: usize, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        let mut replay_resp: Response = Response::default();
        replay_resp.set_status_code(status_code);
        for (name, val) in &headers {
            if !name.eq_ignore_ascii_case(HEADER_IDEMPOTENT_REPLAYED) {
                replay_resp.set_header(name, val);
            }
        }
        replay_resp
            .set_header(HEADER_IDEMPOTENT_REPLAYED, HEADER_VALUE_REPLAYED_TRUE)
            .set_body(body.clone());
        let replayed_wire: ResponseData = replay_resp.build();
        Self {
            status_code,
            headers,
            body,
            replayed_wire,
            stored_at_ms: idempotency_now_ms(),
        }
    }

    /// Captures a live Hyperlane [`Response`] into a [`StoredIdempotentResponse`].
    ///
    /// # Arguments
    ///
    /// - `&Response` - Completed response from the route handler.
    ///
    /// # Returns
    ///
    /// - `Self` - Cached response carrying prebuilt replay wire bytes.
    pub fn capture(response: &Response) -> Self {
        let mut headers: Vec<(String, String)> = Vec::with_capacity(response.get_headers().len());
        for (name, values) in response.get_headers() {
            if !name.eq_ignore_ascii_case(HEADER_IDEMPOTENT_REPLAYED)
                && let Some(last) = values.back()
            {
                headers.push((name.clone(), last.clone()));
            }
        }
        Self::from_parts(
            response.get_status_code(),
            headers,
            response.get_body().clone(),
        )
    }

    /// Applies this cached response onto a Hyperlane [`Response`] with `Idempotent-Replayed: true`.
    ///
    /// # Arguments
    ///
    /// - `&mut Response` - Target response object.
    pub fn apply_to_response(&self, response: &mut Response) {
        response.set_status_code(self.get_status_code());
        for (name, val) in self.get_headers() {
            response.set_header(name, val);
        }
        response
            .set_header(HEADER_IDEMPOTENT_REPLAYED, HEADER_VALUE_REPLAYED_TRUE)
            .set_body(self.get_body().clone());
    }
}

/// Default construction for [`IdempotencyConfig`].
impl Default for IdempotencyConfig {
    /// Constructs a default [`IdempotencyConfig`] covering `POST`/`PUT`/`PATCH`/`DELETE` with 24 h TTL.
    ///
    /// # Returns
    ///
    /// - `Self` - Default configuration.
    fn default() -> Self {
        Self {
            header_name: DEFAULT_IDEMPOTENCY_KEY_HEADER.to_owned(),
            ttl_ms: DEFAULT_IDEMPOTENCY_TTL_MS,
            in_flight_ttl_ms: DEFAULT_IN_FLIGHT_TTL_MS,
            max_entries: DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
            max_bytes: DEFAULT_IDEMPOTENCY_MAX_BYTES,
            max_body_bytes: DEFAULT_IDEMPOTENCY_MAX_BODY_BYTES,
            max_key_len: DEFAULT_MAX_KEY_LEN,
            methods: vec![Method::Post, Method::Put, Method::Patch, Method::Delete],
            require_key_prefixes: Vec::new(),
            cache_server_errors: false,
        }
    }
}

/// Fluent configuration builders for [`IdempotencyConfig`].
impl IdempotencyConfig {
    /// Sets the request header name carrying the client idempotency key (stored lowercased).
    ///
    /// # Arguments
    ///
    /// - `S` - Header name (for example `"idempotency-key"` or `"x-idempotency-key"`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_header_name<S>(mut self, name: S) -> Self
    where
        S: AsRef<str>,
    {
        self.set_header_name(name.as_ref().trim().to_ascii_lowercase());
        self
    }

    /// Sets the cached replay response TTL in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Replay TTL in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.set_ttl_ms(ttl_ms.max(1));
        self
    }

    /// Sets the maximum lifetime of an `InFlight` guard in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - In-flight lock TTL in milliseconds (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_in_flight_ttl_ms(mut self, in_flight_ttl_ms: u64) -> Self {
        self.set_in_flight_ttl_ms(in_flight_ttl_ms.max(1));
        self
    }

    /// Sets the maximum entry count and total byte cap across all 64 shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entry count (`>= 1`).
    /// - `usize` - Maximum byte budget (`>= 1`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_limits(mut self, max_entries: usize, max_bytes: usize) -> Self {
        self.set_max_entries(max_entries.max(1))
            .set_max_bytes(max_bytes.max(1));
        self
    }

    /// Sets path prefixes that require an explicit `Idempotency-Key` header on mutation methods.
    ///
    /// # Arguments
    ///
    /// - `I` - Iterator of path prefixes (for example `["/v1/payments"]`).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_require_key_prefixes<I, S>(mut self, prefixes: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.set_require_key_prefixes(prefixes.into_iter().map(Into::into).collect());
        self
    }

    /// Sets the HTTP methods guarded by idempotency enforcement.
    ///
    /// # Arguments
    ///
    /// - `Vec<Method>` - Guarded HTTP methods.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_methods(mut self, methods: Vec<Method>) -> Self {
        self.set_methods(methods);
        self
    }

    /// Configures whether `5xx` server errors are cached for replay.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` to cache `5xx` responses; `false` (default) to release the key on `5xx`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cache_server_errors(mut self, cache_server_errors: bool) -> Self {
        self.set_cache_server_errors(cache_server_errors);
        self
    }
}

/// Default construction for [`InMemoryIdempotencyStore`].
impl Default for InMemoryIdempotencyStore {
    /// Constructs a default 64-shard [`InMemoryIdempotencyStore`].
    ///
    /// # Returns
    ///
    /// - `Self` - Default sharded store.
    fn default() -> Self {
        Self::new(
            DEFAULT_IDEMPOTENCY_MAX_ENTRIES,
            DEFAULT_IDEMPOTENCY_MAX_BYTES,
        )
    }
}

/// Inherent 64-way sharded storage operations for [`InMemoryIdempotencyStore`].
impl InMemoryIdempotencyStore {
    /// Creates a 64-way sharded bounded [`InMemoryIdempotencyStore`].
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entry count across all shards.
    /// - `usize` - Maximum byte budget across all shards.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready sharded store.
    pub fn new(max_entries: usize, max_bytes: usize) -> Self {
        let shards: IdempotencyShardArray =
            Box::new(from_fn(|_: usize| RwLock::new(hash_map_xx_hash3_64())));
        Self {
            inner: Arc::new(InMemoryIdempotencyStoreInner {
                max_entries: max_entries.max(1),
                max_bytes: max_bytes.max(1),
                entry_count: AtomicUsize::new(0),
                total_bytes: AtomicUsize::new(0),
                shards,
            }),
        }
    }

    /// Returns the live tracked entry count across all 64 shards in `O(1)` time without locking.
    ///
    /// # Returns
    ///
    /// - `usize` - Current entry count.
    #[inline]
    pub fn len(&self) -> usize {
        let Self { inner } = self;
        inner.entry_count.load(Ordering::Relaxed)
    }

    /// Reports whether the store contains zero entries.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the estimated total memory usage across all shards in bytes.
    ///
    /// # Returns
    ///
    /// - `usize` - Approximate byte footprint.
    #[inline]
    pub fn total_bytes(&self) -> usize {
        let Self { inner } = self;
        inner.total_bytes.load(Ordering::Relaxed)
    }

    /// Synchronous atomic lookup or `InFlight` acquisition on a single shard.
    ///
    /// # Arguments
    ///
    /// - `&str` - Scoped storage key.
    /// - `u64` - Request fingerprint.
    /// - `u64` - In-flight lock TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `IdempotencyLookup` - Acquisition, conflict, mismatch, or zero-copy replay result.
    pub fn acquire_sync(
        &self,
        key: &str,
        fingerprint: u64,
        in_flight_ttl_ms: u64,
    ) -> IdempotencyLookup {
        let Self { inner } = self;
        let idx: usize = idempotency_shard_index(key);
        let now_ms: u64 = idempotency_now_ms();
        if let Ok(read_guard) = inner.shards[idx].read()
            && let Some(existing) = read_guard.get(key)
            && now_ms < existing.expires_at_ms
        {
            if existing.fingerprint != fingerprint {
                return IdempotencyLookup::FingerprintMismatch;
            }
            return match &existing.state {
                IdempotencySlotState::InFlight => IdempotencyLookup::InFlight,
                IdempotencySlotState::Completed(resp) => {
                    IdempotencyLookup::Replayed(Arc::clone(resp))
                }
            };
        }
        let Ok(mut map): Result<
            RwLockWriteGuard<'_, HashMapXxHash3_64<String, IdempotencySlot>>,
            _,
        > = inner.shards[idx].write() else {
            return IdempotencyLookup::Acquired;
        };
        if let Some(existing) = map.get(key) {
            if now_ms < existing.expires_at_ms {
                if existing.fingerprint != fingerprint {
                    return IdempotencyLookup::FingerprintMismatch;
                }
                return match &existing.state {
                    IdempotencySlotState::InFlight => IdempotencyLookup::InFlight,
                    IdempotencySlotState::Completed(resp) => {
                        IdempotencyLookup::Replayed(Arc::clone(resp))
                    }
                };
            }
            if let Some(expired) = map.remove(key) {
                inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                inner
                    .total_bytes
                    .fetch_sub(expired.footprint_bytes, Ordering::Relaxed);
            }
        }
        let footprint: usize = key.len() + ENTRY_OVERHEAD_BYTES;
        while (inner.entry_count.load(Ordering::Relaxed) >= inner.max_entries
            || inner.total_bytes.load(Ordering::Relaxed) + footprint > inner.max_bytes)
            && !map.is_empty()
        {
            let oldest: Option<String> = map
                .iter()
                .min_by_key(|(_, slot): &(&String, &IdempotencySlot)| slot.expires_at_ms)
                .map(|(k, _): (&String, &IdempotencySlot)| k.clone());
            if let Some(evict_key) = oldest
                && let Some(removed) = map.remove(&evict_key)
            {
                inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                inner
                    .total_bytes
                    .fetch_sub(removed.footprint_bytes, Ordering::Relaxed);
            } else {
                break;
            }
        }
        map.insert(
            key.to_owned(),
            IdempotencySlot {
                fingerprint,
                state: IdempotencySlotState::InFlight,
                expires_at_ms: now_ms.saturating_add(in_flight_ttl_ms),
                footprint_bytes: footprint,
            },
        );
        inner.entry_count.fetch_add(1, Ordering::Relaxed);
        inner.total_bytes.fetch_add(footprint, Ordering::Relaxed);
        IdempotencyLookup::Acquired
    }

    /// Synchronous commit storing a completed [`StoredIdempotentResponse`] under `key`.
    ///
    /// # Arguments
    ///
    /// - `String` - Scoped storage key.
    /// - `u64` - Request fingerprint.
    /// - `Arc<StoredIdempotentResponse>` - Cached response and prebuilt replay wire bytes.
    /// - `u64` - Replay cache TTL in milliseconds.
    pub fn complete_sync(
        &self,
        key: String,
        fingerprint: u64,
        response: Arc<StoredIdempotentResponse>,
        ttl_ms: u64,
    ) {
        let Self { inner } = self;
        let footprint: usize = estimate_response_bytes(&key, &response);
        if footprint > inner.max_bytes {
            self.release_sync(&key);
            return;
        }
        let idx: usize = idempotency_shard_index(&key);
        let now_ms: u64 = idempotency_now_ms();
        let Ok(mut map): Result<
            RwLockWriteGuard<'_, HashMapXxHash3_64<String, IdempotencySlot>>,
            _,
        > = inner.shards[idx].write() else {
            return;
        };
        if let Some(prev) = map.remove(&key) {
            inner.entry_count.fetch_sub(1, Ordering::Relaxed);
            inner
                .total_bytes
                .fetch_sub(prev.footprint_bytes, Ordering::Relaxed);
        }
        while (inner.entry_count.load(Ordering::Relaxed) >= inner.max_entries
            || inner.total_bytes.load(Ordering::Relaxed) + footprint > inner.max_bytes)
            && !map.is_empty()
        {
            let oldest: Option<String> = map
                .iter()
                .min_by_key(|(_, slot): &(&String, &IdempotencySlot)| slot.expires_at_ms)
                .map(|(k, _): (&String, &IdempotencySlot)| k.clone());
            if let Some(evict_key) = oldest
                && let Some(removed) = map.remove(&evict_key)
            {
                inner.entry_count.fetch_sub(1, Ordering::Relaxed);
                inner
                    .total_bytes
                    .fetch_sub(removed.footprint_bytes, Ordering::Relaxed);
            } else {
                break;
            }
        }
        map.insert(
            key,
            IdempotencySlot {
                fingerprint,
                state: IdempotencySlotState::Completed(response),
                expires_at_ms: now_ms.saturating_add(ttl_ms),
                footprint_bytes: footprint,
            },
        );
        inner.entry_count.fetch_add(1, Ordering::Relaxed);
        inner.total_bytes.fetch_add(footprint, Ordering::Relaxed);
    }

    /// Synchronously releases an `InFlight` slot (leaving any already-completed response intact).
    ///
    /// # Arguments
    ///
    /// - `&str` - Scoped storage key.
    pub fn release_sync(&self, key: &str) {
        let Self { inner } = self;
        let idx: usize = idempotency_shard_index(key);
        let Ok(mut map) = inner.shards[idx].write() else {
            return;
        };
        let is_inflight: bool = map
            .get(key)
            .is_some_and(|s: &IdempotencySlot| matches!(s.state, IdempotencySlotState::InFlight));
        if is_inflight && let Some(removed) = map.remove(key) {
            inner.entry_count.fetch_sub(1, Ordering::Relaxed);
            inner
                .total_bytes
                .fetch_sub(removed.footprint_bytes, Ordering::Relaxed);
        }
    }
}

/// Implements [`IdempotencyStore`] for [`InMemoryIdempotencyStore`].
impl IdempotencyStore for InMemoryIdempotencyStore {
    /// Atomically checks or acquires an `InFlight` slot asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Store reference.
    /// - `&'a str` - Scoped storage key.
    /// - `u64` - Request fingerprint.
    /// - `u64` - In-flight TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `IdempotencyFuture<'a, IdempotencyLookup>` - Lookup result.
    fn acquire<'a>(
        &'a self,
        key: &'a str,
        fingerprint: u64,
        in_flight_ttl_ms: u64,
    ) -> IdempotencyFuture<'a, IdempotencyLookup> {
        let outcome: IdempotencyLookup = self.acquire_sync(key, fingerprint, in_flight_ttl_ms);
        Box::pin(async move { outcome })
    }

    /// Stores a completed idempotent response asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Store reference.
    /// - `String` - Scoped storage key.
    /// - `u64` - Request fingerprint.
    /// - `Arc<StoredIdempotentResponse>` - Cached response.
    /// - `u64` - Replay TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `IdempotencyFuture<'a, ()>` - Completion future.
    fn complete<'a>(
        &'a self,
        key: String,
        fingerprint: u64,
        response: Arc<StoredIdempotentResponse>,
        ttl_ms: u64,
    ) -> IdempotencyFuture<'a, ()> {
        self.complete_sync(key, fingerprint, response, ttl_ms);
        Box::pin(async {})
    }

    /// Releases an `InFlight` lock asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Store reference.
    /// - `&'a str` - Scoped storage key.
    ///
    /// # Returns
    ///
    /// - `IdempotencyFuture<'a, ()>` - Completion future.
    fn release<'a>(&'a self, key: &'a str) -> IdempotencyFuture<'a, ()> {
        self.release_sync(key);
        Box::pin(async {})
    }

    /// Releases an abandoned `InFlight` lock synchronously during RAII `Drop`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Scoped storage key.
    fn release_on_drop(&self, key: &str) {
        self.release_sync(key);
    }

    /// Evicts expired entries across all 64 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired entries evicted.
    fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        let now_ms: u64 = idempotency_now_ms();
        let mut evicted: usize = 0;
        let mut freed: usize = 0;
        for shard in inner.shards.iter() {
            if let Ok(mut map) = shard.write() {
                map.retain(|_: &String, slot: &mut IdempotencySlot| {
                    if now_ms >= slot.expires_at_ms {
                        evicted += 1;
                        freed += slot.footprint_bytes;
                        false
                    } else {
                        true
                    }
                });
            }
        }
        if evicted > 0 {
            inner.entry_count.fetch_sub(evicted, Ordering::Relaxed);
            inner.total_bytes.fetch_sub(freed, Ordering::Relaxed);
        }
        evicted
    }
}

/// Ensures abandoned `InFlight` locks release automatically if a handler panics or rejects early.
impl Drop for IdempotencyInFlightGuardInner {
    /// Invokes [`IdempotencyStore::release_on_drop`] if the guard was not settled by [`IdempotencyResponseHook`].
    fn drop(&mut self) {
        let Self {
            settled,
            storage_key,
            store,
            ..
        } = self;
        if !settled.swap(true, Ordering::AcqRel) {
            store.release_on_drop(storage_key);
        }
    }
}

/// Inherent settlement helpers for [`IdempotencyInFlightGuard`].
impl IdempotencyInFlightGuard {
    /// Marks this guard settled so `Drop` will not release the slot.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if this call claimed settlement; `false` if already settled.
    pub(crate) fn claim_settlement(&self) -> bool {
        let Self { inner } = self;
        !inner.settled.swap(true, Ordering::AcqRel)
    }

    /// Returns the scoped storage key owned by this guard.
    ///
    /// # Returns
    ///
    /// - `&str` - Scoped storage key.
    pub(crate) fn storage_key(&self) -> &str {
        let Self { inner } = self;
        &inner.storage_key
    }

    /// Returns the request payload fingerprint owned by this guard.
    ///
    /// # Returns
    ///
    /// - `u64` - `XxHash3_64` fingerprint.
    pub(crate) fn fingerprint(&self) -> u64 {
        let Self { inner } = self;
        inner.fingerprint
    }
}

/// Process-wide singleton management and request evaluation helpers for [`IdempotencyPlugin`].
impl IdempotencyPlugin {
    /// Initializes the global [`IdempotencyPlugin`] once with `config` and the default 64-shard store.
    ///
    /// # Arguments
    ///
    /// - `IdempotencyConfig` - Idempotency policy and memory limits.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: IdempotencyConfig) -> &'static Self {
        let store: SharedIdempotencyStore = Arc::new(InMemoryIdempotencyStore::new(
            config.get_max_entries(),
            config.get_max_bytes(),
        ));
        Self::init_with_store(config, store)
    }

    /// Initializes the global [`IdempotencyPlugin`] once with `config` and a custom [`IdempotencyStore`].
    ///
    /// # Arguments
    ///
    /// - `IdempotencyConfig` - Idempotency policy.
    /// - `SharedIdempotencyStore` - Custom or distributed backing store.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_store(
        config: IdempotencyConfig,
        store: SharedIdempotencyStore,
    ) -> &'static Self {
        IDEMPOTENCY_PLUGIN.get_or_init(|| Self::new_instance(config, store))
    }

    /// Constructs a standalone [`IdempotencyPlugin`] instance (useful for isolated tests or custom hooks).
    ///
    /// # Arguments
    ///
    /// - `IdempotencyConfig` - Idempotency policy.
    /// - `SharedIdempotencyStore` - Backing store.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed plugin instance with prebuilt error wire buffers.
    pub fn new_instance(config: IdempotencyConfig, store: SharedIdempotencyStore) -> Self {
        let require_prefixes: Vec<String> = config
            .get_require_key_prefixes()
            .iter()
            .filter(|p: &&String| !p.trim().is_empty())
            .map(|p: &String| normalize_prefix(p))
            .collect();
        let prebuilt_bad_key_wire: ResponseData =
            build_static_error_wire(HttpStatus::BadRequest, BODY_BAD_KEY, None);
        let prebuilt_in_flight_wire: ResponseData = build_static_error_wire(
            HttpStatus::Conflict,
            BODY_IN_FLIGHT,
            Some(IN_FLIGHT_RETRY_AFTER),
        );
        let prebuilt_mismatch_wire: ResponseData = build_static_error_wire(
            HttpStatus::UnprocessableEntity,
            BODY_FINGERPRINT_MISMATCH,
            None,
        );
        Self {
            config,
            require_prefixes,
            store,
            prebuilt_bad_key_wire,
            prebuilt_in_flight_wire,
            prebuilt_mismatch_wire,
        }
    }

    /// Returns the initialized global [`IdempotencyPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline]
    pub fn get() -> Option<&'static Self> {
        IDEMPOTENCY_PLUGIN.get()
    }

    /// Returns the active [`IdempotencyConfig`].
    ///
    /// # Returns
    ///
    /// - `&IdempotencyConfig` - Active configuration.
    #[inline]
    pub fn get_config(&self) -> &IdempotencyConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the active [`SharedIdempotencyStore`].
    ///
    /// # Returns
    ///
    /// - `&SharedIdempotencyStore` - Active backing store.
    #[inline]
    pub fn get_store(&self) -> &SharedIdempotencyStore {
        let Self { store, .. } = self;
        store
    }

    /// Reports whether `method` is governed by this idempotency policy.
    ///
    /// # Arguments
    ///
    /// - `&Method` - Incoming HTTP method.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when guarded.
    #[inline]
    pub(crate) fn is_guarded_method(&self, method: &Method) -> bool {
        let Self { config, .. } = self;
        config.get_methods().iter().any(|m: &Method| m == method)
    }

    /// Reports whether `path` requires an explicit `Idempotency-Key` header.
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when key presence is mandatory.
    #[inline]
    pub(crate) fn requires_key(&self, path: &str) -> bool {
        let Self {
            require_prefixes, ..
        } = self;
        require_prefixes
            .iter()
            .any(|prefix: &String| path_matches_prefix(path, prefix))
    }
}

/// Implements [`ServerHook`] for [`IdempotencyRequestHook`].
impl ServerHook for IdempotencyRequestHook {
    /// Constructs a per-request [`IdempotencyRequestHook`].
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

    /// Validates `Idempotency-Key`, replays cached responses zero-copy, or guards concurrent duplicates.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on replay/conflict/mismatch/bad-key; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = IdempotencyPlugin::get() else {
            return Status::Continue;
        };
        let method: Method = ctx.get_request().get_method().clone();
        if !plugin.is_guarded_method(&method) {
            return Status::Continue;
        }
        let config: &IdempotencyConfig = plugin.get_config();
        let path: &str = ctx.get_request().get_path();
        let raw_key: Option<&str> =
            find_header_back_ref(ctx.get_request().get_headers(), config.get_header_name());
        let Some(key_slice) = raw_key else {
            if plugin.requires_key(path) {
                let _: Result<(), ResponseError> =
                    stream.try_send(&plugin.prebuilt_bad_key_wire).await;
                return Status::Reject;
            }
            return Status::Continue;
        };
        let trimmed: &str = key_slice.trim();
        if !is_valid_idempotency_key(trimmed, config.get_max_key_len()) {
            let _: Result<(), ResponseError> = stream.try_send(&plugin.prebuilt_bad_key_wire).await;
            return Status::Reject;
        }
        let fingerprint: u64 =
            compute_request_fingerprint(&method, path, ctx.get_request().get_body());
        let storage_key: String = build_storage_key(&method, path, trimmed);
        match plugin
            .get_store()
            .acquire(&storage_key, fingerprint, config.get_in_flight_ttl_ms())
            .await
        {
            IdempotencyLookup::Acquired => {
                let guard: IdempotencyInFlightGuard = IdempotencyInFlightGuard {
                    inner: Arc::new(IdempotencyInFlightGuardInner {
                        settled: AtomicBool::new(false),
                        storage_key,
                        fingerprint,
                        store: Arc::clone(plugin.get_store()),
                    }),
                };
                ctx.set_attribute(ATTR_IDEMPOTENCY_GUARD, guard);
                Status::Continue
            }
            IdempotencyLookup::InFlight => {
                let _: Result<(), ResponseError> =
                    stream.try_send(&plugin.prebuilt_in_flight_wire).await;
                Status::Reject
            }
            IdempotencyLookup::FingerprintMismatch => {
                let _: Result<(), ResponseError> =
                    stream.try_send(&plugin.prebuilt_mismatch_wire).await;
                Status::Reject
            }
            IdempotencyLookup::Replayed(cached) => {
                let _: Result<(), ResponseError> =
                    stream.try_send(cached.get_replayed_wire()).await;
                Status::Reject
            }
        }
    }
}

/// Implements [`ServerHook`] for [`IdempotencyResponseHook`].
impl ServerHook for IdempotencyResponseHook {
    /// Constructs a per-response [`IdempotencyResponseHook`].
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

    /// Captures and stores the completed response for zero-copy future replay, or releases uncacheable slots.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = IdempotencyPlugin::get() else {
            return Status::Continue;
        };
        let Some(guard) =
            ctx.try_get_attribute::<IdempotencyInFlightGuard, _>(ATTR_IDEMPOTENCY_GUARD)
        else {
            return Status::Continue;
        };
        ctx.remove_attribute(ATTR_IDEMPOTENCY_GUARD);
        if !guard.claim_settlement() {
            return Status::Continue;
        }
        let config: &IdempotencyConfig = plugin.get_config();
        let status_code: usize = ctx.get_response().get_status_code();
        let body_len: usize = ctx.get_response().get_body().len();
        let status_ok: bool =
            config.get_cache_server_errors() || status_code < NON_CACHEABLE_STATUS_MIN;
        if status_ok && body_len <= config.get_max_body_bytes() {
            let stored: Arc<StoredIdempotentResponse> =
                Arc::new(StoredIdempotentResponse::capture(ctx.get_response()));
            plugin
                .get_store()
                .complete(
                    guard.storage_key().to_owned(),
                    guard.fingerprint(),
                    stored,
                    config.get_ttl_ms(),
                )
                .await;
        } else {
            plugin.get_store().release(guard.storage_key()).await;
        }
        Status::Continue
    }
}
