use super::*;

/// Implements [`Hasher`] for [`SessionFxHasher`].
impl Hasher for SessionFxHasher {
    /// Returns the accumulated 64-bit hash digest.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized hash value.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { hash } = self;
        *hash
    }

    /// Absorbs `bytes` into the hash state using 8-byte word mixing.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { hash } = self;
        let word: u64 = fx_hash_bytes(bytes);
        *hash = (hash.rotate_left(5) ^ word).wrapping_mul(FX_HASH_K);
    }

    /// Absorbs a single `u8` byte directly without slice hashing overhead.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { hash } = self;
        *hash = (hash.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }

    /// Absorbs a single `usize` word directly.
    ///
    /// # Arguments
    ///
    /// - `usize` - Input integer.
    #[inline(always)]
    fn write_usize(&mut self, i: usize) {
        let Self { hash } = self;
        *hash = (hash.rotate_left(5) ^ (i as u64)).wrapping_mul(FX_HASH_K);
    }
}

/// Implements [`BuildHasher`] for [`SessionFxBuildHasher`].
impl BuildHasher for SessionFxBuildHasher {
    type Hasher = SessionFxHasher;

    /// Constructs a fresh [`SessionFxHasher`] with zero state.
    ///
    /// # Returns
    ///
    /// - `Self::Hasher` - Zero-initialized hasher.
    #[inline(always)]
    fn build_hasher(&self) -> Self::Hasher {
        SessionFxHasher { hash: 0 }
    }
}

/// Default construction for [`SessionConfig`].
impl Default for SessionConfig {
    /// Constructs a secure default [`SessionConfig`] (`HttpOnly`, `SameSite=Lax`, 1 hour TTL).
    fn default() -> Self {
        Self {
            cookie_name: DEFAULT_SESSION_COOKIE_NAME.to_owned(),
            cookie_path: DEFAULT_SESSION_COOKIE_PATH.to_owned(),
            cookie_domain: None,
            same_site: DEFAULT_SESSION_SAME_SITE.to_owned(),
            http_only: true,
            secure: true,
            ttl_secs: DEFAULT_SESSION_TTL_SECS,
            max_sessions: DEFAULT_MAX_SESSIONS,
            signing_secret: None,
        }
    }
}

/// Inherent fluent builders for [`SessionConfig`].
impl SessionConfig {
    /// Sets the session cookie name.
    ///
    /// # Arguments
    ///
    /// - `N` - Cookie name convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cookie_name<N>(mut self, name: N) -> Self
    where
        N: Into<String>,
    {
        self.set_cookie_name(name.into());
        self
    }

    /// Sets the HMAC-SHA256 signing secret used to tamper-proof session cookies.
    ///
    /// # Arguments
    ///
    /// - `S` - Secret bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_signing_secret<S>(mut self, secret: S) -> Self
    where
        S: Into<Vec<u8>>,
    {
        self.set_signing_secret(Some(secret.into()));
        self
    }

    /// Sets the session TTL in seconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Session TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_ttl_secs(mut self, ttl_secs: u64) -> Self {
        self.set_ttl_secs(ttl_secs);
        self
    }

    /// Sets whether the `Secure` attribute is emitted on session cookies.
    ///
    /// # Arguments
    ///
    /// - `bool` - `true` for HTTPS-only cookies.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_secure(mut self, secure: bool) -> Self {
        self.set_secure(secure);
        self
    }
}

/// Inherent implementation of [`SessionHandle`].
impl SessionHandle {
    /// Constructs a [`SessionHandle`] wrapping an existing or newly created session.
    ///
    /// # Arguments
    ///
    /// - `String` - Active session identifier.
    /// - `Arc<HashMap<String, String>>` - Shared loaded session values.
    /// - `bool` - Whether this session already existed in the store.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready session handle.
    pub(crate) fn new(id: String, values: Arc<HashMap<String, String>>, existed: bool) -> Self {
        Self {
            inner: Arc::new(SessionHandleInner {
                dirty: AtomicBool::new(false),
                state: Mutex::new(SessionState {
                    id,
                    previous_id: None,
                    values,
                    existed,
                    dirty: false,
                    destroyed: false,
                }),
            }),
        }
    }

    /// Returns the current session identifier, lazily minting one for anonymous sessions on first access.
    ///
    /// # Returns
    ///
    /// - `String` - Session ID.
    pub fn id(&self) -> String {
        let Self { inner } = self;
        inner
            .state
            .lock()
            .map(|mut guard: MutexGuard<'_, SessionState>| {
                if guard.id.is_empty() {
                    guard.id = SessionPlugin::generate_session_id();
                }
                guard.id.clone()
            })
            .unwrap_or_default()
    }

    /// Reads one attribute from the session without marking it dirty.
    ///
    /// # Arguments
    ///
    /// - `&str` - Attribute key.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Stored attribute value, if present.
    pub fn get(&self, key: &str) -> Option<String> {
        let Self { inner } = self;
        inner
            .state
            .lock()
            .ok()
            .and_then(|guard: MutexGuard<'_, SessionState>| guard.values.get(key).cloned())
    }

    /// Inserts or updates a session attribute and marks the session dirty for persistence.
    ///
    /// # Arguments
    ///
    /// - `K` - Attribute key convertible into `String`.
    /// - `V` - Attribute value convertible into `String`.
    pub fn insert<K, V>(&self, key: K, value: V)
    where
        K: Into<String>,
        V: Into<String>,
    {
        let Self { inner } = self;
        if let Ok(mut guard) = inner.state.lock() {
            if guard.id.is_empty() {
                guard.id = SessionPlugin::generate_session_id();
            }
            Arc::make_mut(&mut guard.values).insert(key.into(), value.into());
            guard.dirty = true;
            guard.destroyed = false;
            inner.dirty.store(true, Ordering::Release);
        }
    }

    /// Removes a session attribute and marks the session dirty when present.
    ///
    /// # Arguments
    ///
    /// - `&str` - Attribute key to remove.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Removed value, if any.
    pub fn remove(&self, key: &str) -> Option<String> {
        let Self { inner } = self;
        let mut guard: MutexGuard<'_, SessionState> = inner.state.lock().ok()?;
        if !guard.values.contains_key(key) {
            return None;
        }
        let removed: Option<String> = Arc::make_mut(&mut guard.values).remove(key);
        guard.dirty = true;
        inner.dirty.store(true, Ordering::Release);
        removed
    }

    /// Mints a fresh unpredictable session ID (session-fixation defense) and marks the session dirty.
    ///
    /// # Returns
    ///
    /// - `String` - Newly generated session identifier.
    pub fn regenerate_id(&self) -> String {
        let Self { inner } = self;
        let next_id: String = SessionPlugin::generate_session_id();
        if let Ok(mut guard) = inner.state.lock() {
            if guard.previous_id.is_none() && guard.existed {
                guard.previous_id = Some(guard.id.clone());
            }
            guard.id = next_id.clone();
            guard.dirty = true;
            guard.destroyed = false;
            inner.dirty.store(true, Ordering::Release);
        }
        next_id
    }

    /// Marks the session for deletion and clears its in-memory attributes.
    pub fn destroy(&self) {
        let Self { inner } = self;
        if let Ok(mut guard) = inner.state.lock() {
            guard.values = Arc::clone(empty_session_values());
            guard.destroyed = true;
            guard.dirty = true;
            inner.dirty.store(true, Ordering::Release);
        }
    }

    /// Reports whether this session has been modified during the current request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when dirty.
    #[inline]
    pub fn is_dirty(&self) -> bool {
        let Self { inner } = self;
        inner.dirty.load(Ordering::Acquire)
    }

    /// Captures a snapshot of the internal [`SessionState`] only when dirty.
    ///
    /// # Returns
    ///
    /// - `Option<SessionState>` - Cloned state snapshot when dirty, or `None` for clean reads.
    #[inline]
    pub(crate) fn snapshot_if_dirty(&self) -> Option<SessionState> {
        let Self { inner } = self;
        if !inner.dirty.load(Ordering::Acquire) {
            return None;
        }
        inner
            .state
            .lock()
            .ok()
            .and_then(|guard: MutexGuard<'_, SessionState>| {
                if guard.dirty {
                    Some(guard.clone())
                } else {
                    None
                }
            })
    }
}

/// Default construction for [`InMemorySessionStore`].
impl Default for InMemorySessionStore {
    /// Constructs a default 64-shard [`InMemorySessionStore`].
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SESSIONS)
    }
}

/// Inherent implementation of [`InMemorySessionStore`].
impl InMemorySessionStore {
    /// Creates a 64-way cache-aligned sharded bounded [`InMemorySessionStore`] capped at `max_sessions`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum concurrent tracked sessions.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready sharded session store.
    pub fn new(max_sessions: usize) -> Self {
        let shards: Box<[SessionShard; SESSION_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| SessionShard {
                map: RwLock::new(HashMap::with_hasher(SessionFxBuildHasher)),
            }));
        Self {
            inner: Arc::new(InMemorySessionStoreInner {
                max_sessions: max_sessions.max(1),
                count: AtomicUsize::new(0),
                purging: AtomicBool::new(false),
                shards,
            }),
        }
    }

    /// Returns the number of tracked sessions across all shards in `O(1)` time.
    ///
    /// # Returns
    ///
    /// - `usize` - Active tracked session count.
    #[inline]
    pub fn len(&self) -> usize {
        let Self { inner } = self;
        inner.count.load(Ordering::Relaxed)
    }

    /// Reports whether zero sessions are currently stored.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Evicts `session_id` from shard `idx` if it is still present and expired at `now`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Target shard index.
    /// - `&str` - Session identifier.
    /// - `u64` - Reference Unix timestamp in seconds.
    pub(crate) fn evict_expired_entry(&self, idx: usize, session_id: &str, now: u64) {
        let Self { inner } = self;
        if let Ok(mut map) = inner.shards[idx].map.write()
            && map
                .get(session_id)
                .is_some_and(|entry: &StoredSession| now >= entry.expires_at_secs)
        {
            let _: Option<StoredSession> = map.remove(session_id);
            inner.count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Loads an unexpired shared session snapshot synchronously without cloning the underlying map.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<HashMap<String, String>>>` - Shared session attributes if live.
    #[inline]
    pub(crate) fn load_sync_shared(
        &self,
        session_id: &str,
    ) -> Option<Arc<HashMap<String, String>>> {
        let Self { inner } = self;
        if inner.count.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let idx: usize = session_shard_index(session_id);
        let mut expired: bool = false;
        let mut expired_check_now: u64 = 0;
        if let Ok(map) = inner.shards[idx].map.read() {
            let entry: &StoredSession = map.get(session_id)?;
            let now: u64 = session_now_secs();
            if now < entry.expires_at_secs {
                return Some(Arc::clone(&entry.values));
            }
            expired = true;
            expired_check_now = now;
        }
        if expired {
            self.evict_expired_entry(idx, session_id, expired_check_now);
        }
        None
    }

    /// Triggers at most one concurrent expired-session sweep when capacity is reached.
    #[inline]
    fn try_purge_if_full(&self) {
        let Self { inner } = self;
        if inner.count.load(Ordering::Relaxed) >= inner.max_sessions
            && !inner.purging.swap(true, Ordering::Acquire)
        {
            let _: usize = self.purge_expired();
            inner.purging.store(false, Ordering::Release);
        }
    }

    /// Saves a shared session snapshot synchronously by borrowed ID, updating existing keys in place without cloning.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier.
    /// - `Arc<HashMap<String, String>>` - Shared session attributes.
    /// - `u64` - TTL in seconds.
    #[inline]
    pub(crate) fn save_sync_shared(
        &self,
        session_id: &str,
        values: Arc<HashMap<String, String>>,
        ttl_secs: u64,
    ) {
        let Self { inner } = self;
        let now: u64 = session_now_secs();
        self.try_purge_if_full();
        let idx: usize = session_shard_index(session_id);
        let expires_at_secs: u64 = now.saturating_add(ttl_secs.max(1));
        if let Ok(mut map) = inner.shards[idx].map.write() {
            if let Some(existing) = map.get_mut(session_id) {
                existing.values = values;
                existing.expires_at_secs = expires_at_secs;
            } else if inner.count.load(Ordering::Relaxed) < inner.max_sessions {
                map.insert(
                    session_id.to_owned(),
                    StoredSession {
                        values,
                        expires_at_secs,
                    },
                );
                inner.count.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Saves an owned session ID synchronously into its owning shard via a single entry lookup.
    ///
    /// # Arguments
    ///
    /// - `String` - Owned session identifier.
    /// - `Arc<HashMap<String, String>>` - Shared session attributes.
    /// - `u64` - TTL in seconds.
    #[inline]
    pub(crate) fn save_sync_owned(
        &self,
        session_id: String,
        values: Arc<HashMap<String, String>>,
        ttl_secs: u64,
    ) {
        let Self { inner } = self;
        let now: u64 = session_now_secs();
        self.try_purge_if_full();
        let idx: usize = session_shard_index(&session_id);
        let expires_at_secs: u64 = now.saturating_add(ttl_secs.max(1));
        if let Ok(mut map) = inner.shards[idx].map.write() {
            match map.entry(session_id) {
                Entry::Occupied(mut occupied) => {
                    occupied.insert(StoredSession {
                        values,
                        expires_at_secs,
                    });
                }
                Entry::Vacant(vacant) => {
                    if inner.count.load(Ordering::Relaxed) < inner.max_sessions {
                        vacant.insert(StoredSession {
                            values,
                            expires_at_secs,
                        });
                        inner.count.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    /// Deletes a session synchronously from its owning shard.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an entry existed and was deleted.
    #[inline]
    pub(crate) fn delete_sync(&self, session_id: &str) -> bool {
        let Self { inner } = self;
        let idx: usize = session_shard_index(session_id);
        let removed: bool = inner.shards[idx]
            .map
            .write()
            .ok()
            .and_then(
                |mut map: RwLockWriteGuard<'_, SessionFxHashMap<String, StoredSession>>| {
                    map.remove(session_id)
                },
            )
            .is_some();
        if removed {
            inner.count.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }
}

/// Implements [`SessionStore`] for [`InMemorySessionStore`].
impl SessionStore for InMemorySessionStore {
    /// Loads an unexpired session from its single owning shard.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a str` - Session identifier.
    ///
    /// # Returns
    ///
    /// - `SessionFuture<'a, Option<HashMap<String, String>>>` - Attributes when live.
    fn load<'a>(
        &'a self,
        session_id: &'a str,
    ) -> SessionFuture<'a, Option<HashMap<String, String>>> {
        let outcome: Option<HashMap<String, String>> = self
            .load_sync_shared(session_id)
            .map(|values: Arc<HashMap<String, String>>| (*values).clone());
        Box::pin(async move { outcome })
    }

    /// Saves a session into its owning shard while enforcing `max_sessions`.
    ///
    /// # Arguments
    ///
    /// - `String` - Session identifier.
    /// - `HashMap<String, String>` - Session attributes.
    /// - `u64` - TTL in seconds.
    ///
    /// # Returns
    ///
    /// - `SessionFuture<'_, ()>` - Completion future.
    fn save(
        &self,
        session_id: String,
        values: HashMap<String, String>,
        ttl_secs: u64,
    ) -> SessionFuture<'_, ()> {
        self.save_sync_owned(session_id, Arc::new(values), ttl_secs);
        Box::pin(async {})
    }

    /// Deletes a session from its owning shard.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a str` - Session identifier.
    ///
    /// # Returns
    ///
    /// - `SessionFuture<'a, bool>` - `true` if deleted.
    fn delete<'a>(&'a self, session_id: &'a str) -> SessionFuture<'a, bool> {
        let removed: bool = self.delete_sync(session_id);
        Box::pin(async move { removed })
    }

    /// Evicts expired sessions across all 64 shards.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired sessions purged.
    fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        let now: u64 = session_now_secs();
        let mut evicted: usize = 0;
        for shard in inner.shards.iter() {
            let non_empty: bool = shard
                .map
                .read()
                .map(
                    |map: RwLockReadGuard<'_, SessionFxHashMap<String, StoredSession>>| {
                        !map.is_empty()
                    },
                )
                .unwrap_or(false);
            if !non_empty {
                continue;
            }
            evicted += shard.map.write().map_or(
                0,
                |mut map: RwLockWriteGuard<'_, SessionFxHashMap<String, StoredSession>>| {
                    let before: usize = map.len();
                    map.retain(|_: &String, entry: &mut StoredSession| now < entry.expires_at_secs);
                    before.saturating_sub(map.len())
                },
            );
        }
        if evicted > 0 {
            inner.count.fetch_sub(evicted, Ordering::Relaxed);
        }
        evicted
    }
}

/// Inherent implementation of [`SessionCompiled`].
impl SessionCompiled {
    /// Precomputes HMAC key states and `Set-Cookie` templates once from `config`.
    ///
    /// # Arguments
    ///
    /// - `&SessionConfig` - Session configuration to compile.
    ///
    /// # Returns
    ///
    /// - `Self` - Precompiled cookie and signing templates.
    pub(crate) fn from_config(config: &SessionConfig) -> Self {
        let valid_cookie_name: bool = is_valid_cookie_name(config.get_cookie_name());
        let hmac_key: Option<HmacSha256Key> = config
            .get_signing_secret()
            .map(|secret: Vec<u8>| precompute_hmac_sha256_key(&secret));
        let mut live_builder: CookieBuilder =
            CookieBuilder::new(config.get_cookie_name(), COOKIE_TEMPLATE_VALUE);
        live_builder
            .set_path(config.get_cookie_path())
            .set_same_site(config.get_same_site());
        if let Some(domain) = config.get_cookie_domain() {
            live_builder.set_domain(domain);
        }
        if config.get_http_only() {
            live_builder.http_only();
        }
        if config.get_secure() {
            live_builder.secure();
        }
        live_builder.set_max_age(config.get_ttl_secs() as i64);
        let live_sample: String = live_builder.build();
        let mut clear_builder: CookieBuilder = CookieBuilder::new(config.get_cookie_name(), "");
        clear_builder
            .set_path(config.get_cookie_path())
            .set_same_site(config.get_same_site());
        if let Some(domain) = config.get_cookie_domain() {
            clear_builder.set_domain(domain);
        }
        if config.get_http_only() {
            clear_builder.http_only();
        }
        if config.get_secure() {
            clear_builder.secure();
        }
        clear_builder.set_max_age(0i64);
        let clear_cookie: String = clear_builder.build();
        let prefix_len: usize = config.get_cookie_name().len() + 1;
        let sentinel_end: usize = prefix_len + COOKIE_TEMPLATE_VALUE.len();
        if live_sample.len() >= sentinel_end {
            Self {
                hmac_key,
                cookie_prefix: live_sample[..prefix_len].to_owned(),
                cookie_suffix: live_sample[sentinel_end..].to_owned(),
                clear_cookie,
                valid_cookie_config: true,
                valid_cookie_name,
            }
        } else {
            Self {
                hmac_key,
                cookie_prefix: String::new(),
                cookie_suffix: String::new(),
                clear_cookie,
                valid_cookie_config: false,
                valid_cookie_name,
            }
        }
    }
}

/// Inherent implementation of [`SessionPlugin`].
impl SessionPlugin {
    /// Generates an unpredictable 128-bit lowercase hexadecimal session identifier.
    ///
    /// # Returns
    ///
    /// - `String` - 32-character hexadecimal session identifier.
    #[inline]
    pub fn generate_session_id() -> String {
        let buf: [u8; 32] = generate_session_id_bytes();
        // SAFETY: `generate_session_id_bytes` emits only lowercase ASCII hex bytes.
        unsafe { from_utf8_unchecked(&buf) }.to_owned()
    }

    /// Signs `session_id` with `secret` into `"<session_id>.<hex_hmac>"`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw session identifier.
    /// - `&[u8]` - HMAC-SHA256 signing secret.
    ///
    /// # Returns
    ///
    /// - `String` - Signed cookie value.
    pub fn sign_session_cookie(session_id: &str, secret: &[u8]) -> String {
        let mac: [u8; 32] = hmac_sha256(secret, session_id.as_bytes());
        let hex: [u8; 64] = encode_hex_32_stack(&mac);
        let mut out: String = String::with_capacity(session_id.len() + 1 + hex.len());
        out.push_str(session_id);
        out.push(COOKIE_SIG_DELIMITER);
        // SAFETY: `encode_hex_32_stack` emits only lowercase ASCII hex bytes.
        out.push_str(unsafe { from_utf8_unchecked(&hex) });
        out
    }

    /// Verifies a signed session cookie value in constant time and returns the underlying session ID.
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw cookie value (`"<id>.<hex_hmac>"`).
    /// - `&[u8]` - HMAC-SHA256 signing secret.
    ///
    /// # Returns
    ///
    /// - `Option<String>` - Verified session identifier, or `None` if tampered or malformed.
    #[inline]
    pub fn verify_session_cookie(cookie_value: &str, secret: &[u8]) -> Option<String> {
        let (id, provided_sig): (&str, &str) = cookie_value.split_once(COOKIE_SIG_DELIMITER)?;
        if id.is_empty() || provided_sig.len() != 64 {
            return None;
        }
        let expected_mac: [u8; 32] = hmac_sha256(secret, id.as_bytes());
        let expected_sig: [u8; 64] = encode_hex_32_stack(&expected_mac);
        if constant_time_eq(provided_sig.as_bytes(), &expected_sig) {
            Some(id.to_owned())
        } else {
            None
        }
    }

    /// Constructs a [`SessionPlugin`] with precompiled cookie templates and optional direct store fast path.
    ///
    /// # Arguments
    ///
    /// - `SessionConfig` - Session configuration.
    /// - `Arc<dyn SessionStore>` - Backing session store.
    /// - `Option<InMemorySessionStore>` - Optional built-in store handle for sync fast path.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed session plugin instance.
    pub(crate) fn from_parts(
        config: SessionConfig,
        store: Arc<dyn SessionStore>,
        fast_store: Option<InMemorySessionStore>,
    ) -> Self {
        let compiled: Arc<SessionCompiled> = Arc::new(SessionCompiled::from_config(&config));
        Self {
            config,
            store,
            compiled,
            fast_store,
        }
    }

    /// Initializes the global [`SessionPlugin`] once with `config` and the default [`InMemorySessionStore`].
    ///
    /// # Arguments
    ///
    /// - `SessionConfig` - Cookie and session policy.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: SessionConfig) -> &'static Self {
        let mem_store: InMemorySessionStore = InMemorySessionStore::new(config.get_max_sessions());
        let store: Arc<dyn SessionStore> = Arc::new(mem_store.clone());
        SESSION_PLUGIN.get_or_init(|| Self::from_parts(config, store, Some(mem_store)))
    }

    /// Initializes the global [`SessionPlugin`] once with `config` and a custom [`SessionStore`].
    ///
    /// # Arguments
    ///
    /// - `SessionConfig` - Cookie and session policy.
    /// - `Arc<dyn SessionStore>` - Pluggable session store backend.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_store(config: SessionConfig, store: Arc<dyn SessionStore>) -> &'static Self {
        SESSION_PLUGIN.get_or_init(|| Self::from_parts(config, store, None))
    }

    /// Returns the initialized global [`SessionPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        SESSION_PLUGIN.get()
    }

    /// Returns the active [`SessionConfig`].
    ///
    /// # Returns
    ///
    /// - `&SessionConfig` - Active session configuration.
    pub fn get_config(&self) -> &SessionConfig {
        &self.config
    }

    /// Returns the active [`Arc<dyn SessionStore>`].
    ///
    /// # Returns
    ///
    /// - `&Arc<dyn SessionStore>` - Active backing store.
    pub fn get_store(&self) -> &Arc<dyn SessionStore> {
        &self.store
    }

    /// Retrieves the active [`SessionHandle`] stored in `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<SessionHandle>` - Per-request session handle, if session middleware ran.
    #[inline]
    pub fn current(ctx: &Context) -> Option<SessionHandle> {
        find_session_handle_ref(ctx).cloned()
    }

    /// Formats a `Set-Cookie` header value into an uninitialized stack buffer when it fits, avoiding zero-init and heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier.
    /// - `&'a mut [MaybeUninit<u8>; SET_COOKIE_STACK_CAP]` - Uninitialized stack destination buffer.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed formatted cookie value when it fits on the stack.
    #[inline]
    fn format_live_set_cookie_stack<'a>(
        &self,
        session_id: &str,
        buf: &'a mut [MaybeUninit<u8>; SET_COOKIE_STACK_CAP],
    ) -> Option<&'a str> {
        let Self { compiled, .. } = self;
        if !compiled.valid_cookie_config || !is_valid_set_cookie_value(session_id) {
            return Some("");
        }
        let sig_extra: usize = if compiled.hmac_key.is_some() { 65 } else { 0 };
        let total: usize = compiled.cookie_prefix.len()
            + session_id.len()
            + sig_extra
            + compiled.cookie_suffix.len();
        if total > SET_COOKIE_STACK_CAP {
            return None;
        }
        let dst: *mut u8 = buf.as_mut_ptr().cast::<u8>();
        let mut pos: usize = 0;
        let prefix: &[u8] = compiled.cookie_prefix.as_bytes();
        let sid_bytes: &[u8] = session_id.as_bytes();
        let suffix: &[u8] = compiled.cookie_suffix.as_bytes();
        unsafe {
            copy_nonoverlapping(prefix.as_ptr(), dst.add(pos), prefix.len());
            pos += prefix.len();
            copy_nonoverlapping(sid_bytes.as_ptr(), dst.add(pos), sid_bytes.len());
            pos += sid_bytes.len();
            if let Some(key) = &compiled.hmac_key {
                dst.add(pos).write(BYTE_DOT);
                pos += 1;
                let mac: [u8; 32] = hmac_sha256_with_key(key, sid_bytes);
                let hex: [u8; 64] = encode_hex_32_stack(&mac);
                copy_nonoverlapping(hex.as_ptr(), dst.add(pos), hex.len());
                pos += hex.len();
            }
            copy_nonoverlapping(suffix.as_ptr(), dst.add(pos), suffix.len());
            pos += suffix.len();
            Some(from_utf8_unchecked(from_raw_parts(dst.cast_const(), pos)))
        }
    }

    /// Formats a `Set-Cookie` header value for `session_id` (or an expiration cookie when `clear` is `true`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Session identifier.
    /// - `bool` - When `true`, emits `Max-Age=0` with empty value to clear the client cookie.
    ///
    /// # Returns
    ///
    /// - `String` - Formatted `Set-Cookie` header value.
    #[inline]
    pub fn build_set_cookie(&self, session_id: &str, clear: bool) -> String {
        let Self { compiled, .. } = self;
        if !compiled.valid_cookie_config {
            return String::new();
        }
        if clear {
            return compiled.clear_cookie.clone();
        }
        if !is_valid_set_cookie_value(session_id) {
            return String::new();
        }
        let sig_extra: usize = if compiled.hmac_key.is_some() { 65 } else { 0 };
        let total: usize = compiled.cookie_prefix.len()
            + session_id.len()
            + sig_extra
            + compiled.cookie_suffix.len();
        let mut out: String = String::with_capacity(total);
        out.push_str(&compiled.cookie_prefix);
        out.push_str(session_id);
        if let Some(key) = &compiled.hmac_key {
            let mac: [u8; 32] = hmac_sha256_with_key(key, session_id.as_bytes());
            let hex: [u8; 64] = encode_hex_32_stack(&mac);
            out.push(COOKIE_SIG_DELIMITER);
            out.push_str(unsafe { from_utf8_unchecked(&hex) });
        }
        out.push_str(&compiled.cookie_suffix);
        out
    }

    /// Resets or installs the per-request [`SessionHandle`] in `ctx` in place, avoiding global empty-map atomic contention.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `&str` - Session identifier slice.
    /// - `Option<String>` - Optional already-owned session identifier for overflow fallback.
    /// - `Option<Arc<HashMap<String, String>>>` - Loaded session map, or `None` to bind the shared empty map.
    /// - `bool` - Whether the session already existed in the store.
    ///
    /// # Returns
    ///
    /// - `SessionHandle` - Active handle installed on `ctx`.
    #[inline]
    fn install_handle(
        ctx: &mut Context,
        sid: &str,
        owned_sid: Option<String>,
        values: Option<Arc<HashMap<String, String>>>,
        existed: bool,
    ) -> SessionHandle {
        if let Some(slot) =
            find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_SESSION_HANDLE_MAP_KEY)
        {
            if let Some(any_mut) = Arc::get_mut(slot)
                && let Some(existing) = any_mut.downcast_mut::<SessionHandle>()
            {
                if let Some(inner_mut) = Arc::get_mut(&mut existing.inner)
                    && let Ok(state) = inner_mut.state.get_mut()
                {
                    if let Some(id_owned) = owned_sid {
                        state.id = id_owned;
                    } else {
                        state.id.clear();
                        state.id.push_str(sid);
                    }
                    state.previous_id = None;
                    match values {
                        Some(loaded) => state.values = loaded,
                        None => {
                            let empty_ref: &Arc<HashMap<String, String>> = empty_session_values();
                            if !Arc::ptr_eq(&state.values, empty_ref) {
                                state.values = Arc::clone(empty_ref);
                            }
                        }
                    }
                    state.existed = existed;
                    state.dirty = false;
                    state.destroyed = false;
                    *inner_mut.dirty.get_mut() = false;
                    return existing.clone();
                }
                let id_string: String = owned_sid.unwrap_or_else(|| sid.to_owned());
                let map_arc: Arc<HashMap<String, String>> =
                    values.unwrap_or_else(|| Arc::clone(empty_session_values()));
                let handle: SessionHandle = SessionHandle::new(id_string, map_arc, existed);
                *existing = handle.clone();
                return handle;
            }
            let id_string: String = owned_sid.unwrap_or_else(|| sid.to_owned());
            let map_arc: Arc<HashMap<String, String>> =
                values.unwrap_or_else(|| Arc::clone(empty_session_values()));
            let handle: SessionHandle = SessionHandle::new(id_string, map_arc, existed);
            *slot = Arc::new(handle.clone());
            return handle;
        }
        let id_string: String = owned_sid.unwrap_or_else(|| sid.to_owned());
        let map_arc: Arc<HashMap<String, String>> =
            values.unwrap_or_else(|| Arc::clone(empty_session_values()));
        let handle: SessionHandle = SessionHandle::new(id_string, map_arc, existed);
        ctx.set_attribute(ATTR_SESSION_HANDLE, handle.clone());
        handle
    }

    /// Resets or installs an anonymous empty [`SessionHandle`] in `ctx` without cloning/dropping an extra `Arc` handle.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn install_anonymous_in_place(ctx: &mut Context) {
        if let Some(slot) =
            find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_SESSION_HANDLE_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SessionHandle>()
            && let Some(inner_mut) = Arc::get_mut(&mut existing.inner)
            && let Ok(state) = inner_mut.state.get_mut()
        {
            state.id.clear();
            state.previous_id = None;
            let empty_ref: &Arc<HashMap<String, String>> = empty_session_values();
            if !Arc::ptr_eq(&state.values, empty_ref) {
                state.values = Arc::clone(empty_ref);
            }
            state.existed = false;
            state.dirty = false;
            state.destroyed = false;
            *inner_mut.dirty.get_mut() = false;
            return;
        }
        let _: SessionHandle = Self::install_handle(ctx, "", None, None, false);
    }

    /// Extracts and verifies the incoming session cookie identifier from `ctx`, if present and valid.
    ///
    /// # Arguments
    ///
    /// - `&'a Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Borrowed verified session identifier when a valid cookie was supplied.
    #[inline]
    fn extract_verified_session_id<'a>(&self, ctx: &'a Context) -> Option<&'a str> {
        let Self {
            config, compiled, ..
        } = self;
        let raw_cookie: &'a str = find_cookie_header_back(ctx.get_request().get_headers())?;
        let raw_val: &'a str = find_cookie_value_trusted(
            raw_cookie,
            config.get_cookie_name(),
            compiled.valid_cookie_name,
        )?;
        match &compiled.hmac_key {
            Some(key) => verify_session_cookie_with_key(raw_val, key),
            None => {
                if raw_val.is_empty() {
                    None
                } else {
                    Some(raw_val)
                }
            }
        }
    }

    /// Synchronously loads or initializes the [`SessionHandle`] when backed by the built-in [`InMemorySessionStore`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `&InMemorySessionStore` - Built-in sharded in-memory store.
    ///
    /// # Returns
    ///
    /// - `SessionHandle` - Active session handle attached to `ctx`.
    #[inline]
    fn load_into_context_sync(
        &self,
        ctx: &mut Context,
        mem_store: &InMemorySessionStore,
    ) -> SessionHandle {
        let mut sid_stack: [MaybeUninit<u8>; SID_STACK_CAP] =
            [MaybeUninit::uninit(); SID_STACK_CAP];
        let mut sid_len: usize = 0;
        let mut owned_sid: Option<String> = None;
        let mut loaded_values: Option<Arc<HashMap<String, String>>> = None;
        if let Some(sid) = self.extract_verified_session_id(ctx)
            && let Some(values) = mem_store.load_sync_shared(sid)
        {
            let sid_bytes: &[u8] = sid.as_bytes();
            if sid_bytes.len() <= SID_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        sid_bytes.as_ptr(),
                        sid_stack.as_mut_ptr().cast::<u8>(),
                        sid_bytes.len(),
                    );
                }
                sid_len = sid_bytes.len();
            } else {
                owned_sid = Some(sid.to_owned());
            }
            loaded_values = Some(values);
        }
        if let Some(values) = loaded_values {
            let sid_ref: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(sid_stack.as_ptr().cast::<u8>(), sid_len))
            };
            return Self::install_handle(ctx, sid_ref, owned_sid, Some(values), true);
        }
        Self::install_handle(ctx, "", None, None, false)
    }

    /// Resets or installs a loaded [`SessionHandle`] in `ctx` in place without cloning/dropping an extra `Arc`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Request context.
    /// - `&str` - Session identifier slice.
    /// - `Option<String>` - Optional already-owned session identifier for overflow fallback.
    /// - `Arc<HashMap<String, String>>` - Loaded session map.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    fn install_loaded_in_place(
        ctx: &mut Context,
        sid: &str,
        owned_sid: Option<String>,
        values: Arc<HashMap<String, String>>,
    ) {
        if let Some(slot) =
            find_attr_slot_mut(ctx.get_mut_attributes(), ATTR_SESSION_HANDLE_MAP_KEY)
            && let Some(any_mut) = Arc::get_mut(slot)
            && let Some(existing) = any_mut.downcast_mut::<SessionHandle>()
            && let Some(inner_mut) = Arc::get_mut(&mut existing.inner)
            && let Ok(state) = inner_mut.state.get_mut()
        {
            if let Some(id_owned) = owned_sid {
                state.id = id_owned;
            } else if state.id.as_str() != sid {
                state.id.clear();
                state.id.push_str(sid);
            }
            state.previous_id = None;
            state.values = values;
            state.existed = true;
            state.dirty = false;
            state.destroyed = false;
            *inner_mut.dirty.get_mut() = false;
            return;
        }
        let _: SessionHandle = Self::install_handle(ctx, sid, owned_sid, Some(values), true);
    }

    /// Synchronously loads or resets the [`SessionHandle`] into `ctx` without cloning an extra return handle.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    /// - `&InMemorySessionStore` - Built-in sharded in-memory store.
    #[inline]
    fn load_into_context_sync_in_place(&self, ctx: &mut Context, mem_store: &InMemorySessionStore) {
        let mut sid_stack: [MaybeUninit<u8>; SID_STACK_CAP] =
            [MaybeUninit::uninit(); SID_STACK_CAP];
        let mut sid_len: usize = 0;
        let mut owned_sid: Option<String> = None;
        let mut loaded_values: Option<Arc<HashMap<String, String>>> = None;
        if let Some(sid) = self.extract_verified_session_id(ctx)
            && let Some(values) = mem_store.load_sync_shared(sid)
        {
            let sid_bytes: &[u8] = sid.as_bytes();
            if sid_bytes.len() <= SID_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        sid_bytes.as_ptr(),
                        sid_stack.as_mut_ptr().cast::<u8>(),
                        sid_bytes.len(),
                    );
                }
                sid_len = sid_bytes.len();
            } else {
                owned_sid = Some(sid.to_owned());
            }
            loaded_values = Some(values);
        }
        if let Some(values) = loaded_values {
            let sid_ref: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(sid_stack.as_ptr().cast::<u8>(), sid_len))
            };
            Self::install_loaded_in_place(ctx, sid_ref, owned_sid, values);
            return;
        }
        Self::install_anonymous_in_place(ctx);
    }

    /// Attempts to load the per-request session synchronously for built-in stores or anonymous custom-store requests.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when loaded synchronously; `false` when an async custom store lookup is required.
    #[cfg_attr(not(debug_assertions), inline(always))]
    #[cfg_attr(debug_assertions, inline)]
    pub(crate) fn try_load_sync(&self, ctx: &mut Context) -> bool {
        let Self { fast_store, .. } = self;
        if let Some(mem_store) = fast_store {
            self.load_into_context_sync_in_place(ctx, mem_store);
            return true;
        }
        let pending_sid: Option<String> = self.extract_verified_session_id(ctx).map(str::to_owned);
        let Some(sid) = pending_sid else {
            Self::install_anonymous_in_place(ctx);
            return true;
        };
        let attrs: &mut HashMap<String, ArcAnySendSync> = ctx.get_mut_attributes();
        if let Some(slot) = find_attr_slot_mut(attrs, ATTR_SESSION_PENDING_SID_MAP_KEY) {
            *slot = Arc::new(PendingSessionId { sid });
        } else {
            attrs.insert(
                ATTR_SESSION_PENDING_SID_MAP_KEY.to_owned(),
                Arc::new(PendingSessionId { sid }),
            );
        }
        false
    }

    /// Loads the per-request [`SessionHandle`] for [`SessionRequestHook`], reusing any verified cookie ID staged synchronously.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    pub(crate) async fn load_into_context_hook(&self, ctx: &mut Context) {
        let Self {
            store, fast_store, ..
        } = self;
        if let Some(mem_store) = fast_store {
            let _: SessionHandle = self.load_into_context_sync(ctx, mem_store);
            return;
        }
        let staged_sid: Option<String> = if ctx.get_attributes().is_empty() {
            None
        } else {
            ctx.get_mut_attributes()
                .remove(ATTR_SESSION_PENDING_SID_MAP_KEY)
                .and_then(|arc: ArcAnySendSync| {
                    arc.downcast_ref::<PendingSessionId>()
                        .map(|pending: &PendingSessionId| pending.sid.clone())
                })
        };
        if let Some(sid) = staged_sid {
            if let Some(values) = store.load(&sid).await.map(Arc::new) {
                let _: SessionHandle = Self::install_handle(ctx, "", Some(sid), Some(values), true);
            } else {
                Self::install_anonymous_in_place(ctx);
            }
            return;
        }
        let _: SessionHandle = self.load_into_context(ctx).await;
    }

    /// Loads or initializes the [`SessionHandle`] on `ctx` from the incoming `Cookie` header.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request context.
    ///
    /// # Returns
    ///
    /// - `SessionHandle` - Active session handle attached to `ctx`.
    pub async fn load_into_context(&self, ctx: &mut Context) -> SessionHandle {
        let Self {
            store, fast_store, ..
        } = self;
        if let Some(mem_store) = fast_store {
            return self.load_into_context_sync(ctx, mem_store);
        }
        let mut sid_stack: [MaybeUninit<u8>; SID_STACK_CAP] =
            [MaybeUninit::uninit(); SID_STACK_CAP];
        let mut sid_len: usize = 0;
        let mut owned_sid: Option<String> = None;
        let mut loaded_values: Option<Arc<HashMap<String, String>>> = None;
        if let Some(sid) = self.extract_verified_session_id(ctx)
            && let Some(values) = store.load(sid).await.map(Arc::new)
        {
            let sid_bytes: &[u8] = sid.as_bytes();
            if sid_bytes.len() <= SID_STACK_CAP {
                unsafe {
                    copy_nonoverlapping(
                        sid_bytes.as_ptr(),
                        sid_stack.as_mut_ptr().cast::<u8>(),
                        sid_bytes.len(),
                    );
                }
                sid_len = sid_bytes.len();
            } else {
                owned_sid = Some(sid.to_owned());
            }
            loaded_values = Some(values);
        }
        if let Some(values) = loaded_values {
            let sid_ref: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(sid_stack.as_ptr().cast::<u8>(), sid_len))
            };
            return Self::install_handle(ctx, sid_ref, owned_sid, Some(values), true);
        }
        Self::install_handle(ctx, "", None, None, false)
    }

    /// Synchronously persists dirty session state for the built-in [`InMemorySessionStore`].
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Outgoing request/response context.
    /// - `&InMemorySessionStore` - Built-in sharded in-memory store.
    #[inline]
    fn persist_from_context_sync(&self, ctx: &mut Context, mem_store: &InMemorySessionStore) {
        let Self {
            config, compiled, ..
        } = self;
        let Some(handle) = find_session_handle_ref(ctx) else {
            return;
        };
        if !handle.inner.dirty.load(Ordering::Acquire) {
            return;
        }
        let mut cookie_buf: [MaybeUninit<u8>; SET_COOKIE_STACK_CAP] =
            [MaybeUninit::uninit(); SET_COOKIE_STACK_CAP];
        let mut cookie_len: Option<usize> = None;
        let mut cookie_fallback: Option<String> = None;
        let mut emit_clear: bool = false;
        {
            let Ok(mut guard) = handle.inner.state.lock() else {
                return;
            };
            if !guard.dirty {
                return;
            }
            if let Some(old_id) = guard.previous_id.as_deref() {
                let _: bool = mem_store.delete_sync(old_id);
            }
            if guard.destroyed {
                if !guard.id.is_empty() {
                    let _: bool = mem_store.delete_sync(&guard.id);
                }
                emit_clear = compiled.valid_cookie_config;
            } else {
                if guard.id.is_empty() {
                    guard.id = SessionPlugin::generate_session_id();
                }
                mem_store.save_sync_shared(
                    &guard.id,
                    Arc::clone(&guard.values),
                    config.get_ttl_secs(),
                );
                if let Some(cookie_str) =
                    self.format_live_set_cookie_stack(&guard.id, &mut cookie_buf)
                {
                    cookie_len = Some(cookie_str.len());
                } else {
                    cookie_fallback = Some(self.build_set_cookie(&guard.id, false));
                }
            }
        }
        if emit_clear {
            ctx.get_mut_response()
                .add_header(SET_COOKIE, &compiled.clear_cookie);
        } else if let Some(len) = cookie_len {
            let cookie_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(cookie_buf.as_ptr().cast::<u8>(), len))
            };
            ctx.get_mut_response().add_header(SET_COOKIE, cookie_str);
        } else if let Some(set_cookie) = cookie_fallback {
            ctx.get_mut_response().add_header(SET_COOKIE, set_cookie);
        }
    }

    /// Attempts to persist or skip clean session state synchronously without spawning async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Outgoing request/response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when completed synchronously; `false` when a dirty custom async store must run.
    #[inline(always)]
    pub(crate) fn try_persist_sync(&self, ctx: &mut Context) -> bool {
        let Self { fast_store, .. } = self;
        if let Some(mem_store) = fast_store {
            self.persist_from_context_sync(ctx, mem_store);
            return true;
        }
        !find_session_handle_ref(ctx).is_some_and(SessionHandle::is_dirty)
    }

    /// Persists dirty, regenerated, or destroyed session state and emits `Set-Cookie` on `ctx`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Outgoing request/response context.
    pub async fn persist_from_context(&self, ctx: &mut Context) {
        let Self {
            config,
            store,
            compiled,
            fast_store,
        } = self;
        if let Some(mem_store) = fast_store {
            self.persist_from_context_sync(ctx, mem_store);
            return;
        }
        let Some(mut state) =
            find_session_handle_ref(ctx).and_then(SessionHandle::snapshot_if_dirty)
        else {
            return;
        };
        if let Some(old_id) = state.previous_id {
            let _: bool = store.delete(&old_id).await;
        }
        if state.destroyed {
            if !state.id.is_empty() {
                let _: bool = store.delete(&state.id).await;
            }
            if compiled.valid_cookie_config {
                ctx.get_mut_response()
                    .add_header(SET_COOKIE, &compiled.clear_cookie);
            }
            return;
        }
        if state.id.is_empty() {
            state.id = SessionPlugin::generate_session_id();
        }
        let mut cookie_buf: [MaybeUninit<u8>; SET_COOKIE_STACK_CAP] =
            [MaybeUninit::uninit(); SET_COOKIE_STACK_CAP];
        let stack_len: Option<usize> = self
            .format_live_set_cookie_stack(&state.id, &mut cookie_buf)
            .map(str::len);
        let fallback: Option<String> = if stack_len.is_none() {
            Some(self.build_set_cookie(&state.id, false))
        } else {
            None
        };
        let owned_values: HashMap<String, String> = Arc::try_unwrap(state.values)
            .unwrap_or_else(|shared: Arc<HashMap<String, String>>| (*shared).clone());
        store
            .save(state.id, owned_values, config.get_ttl_secs())
            .await;
        if let Some(set_cookie) = fallback {
            ctx.get_mut_response().add_header(SET_COOKIE, set_cookie);
        } else {
            let len: usize = stack_len.unwrap_or(0);
            let cookie_str: &str = unsafe {
                from_utf8_unchecked(from_raw_parts(cookie_buf.as_ptr().cast::<u8>(), len))
            };
            ctx.get_mut_response().add_header(SET_COOKIE, cookie_str);
        }
    }
}

/// Implements [`ServerHook`] for [`SessionRequestHook`].
impl ServerHook for SessionRequestHook {
    /// Constructs a per-request [`SessionRequestHook`].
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

    /// Synchronously loads or initializes the session when unconfigured or using the built-in in-memory store.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` for custom async stores.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SessionPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.try_load_sync(ctx) {
            return Some(Status::Continue);
        }
        None
    }

    /// Loads or initializes the per-request [`SessionHandle`] into `ctx`.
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
        let Some(plugin) = SessionPlugin::get() else {
            return Status::Continue;
        };
        plugin.load_into_context_hook(ctx).await;
        Status::Continue
    }
}

/// Implements [`ServerHook`] for [`SessionResponseHook`].
impl ServerHook for SessionResponseHook {
    /// Constructs a per-response [`SessionResponseHook`].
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

    /// Synchronously persists built-in sessions or skips unmodified sessions without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` for dirty custom async stores.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = SessionPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.try_persist_sync(ctx) {
            return Some(Status::Continue);
        }
        None
    }

    /// Persists modified session state and attaches `Set-Cookie` only when dirty.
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
        let Some(plugin) = SessionPlugin::get() else {
            return Status::Continue;
        };
        plugin.persist_from_context(ctx).await;
        Status::Continue
    }
}
