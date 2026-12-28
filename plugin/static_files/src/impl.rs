use super::*;

/// Implements [`Hasher`] for [`FxHasher`] with zero heap allocations and 8-byte word mixing.
impl Hasher for FxHasher {
    /// Finalizes the 64-bit hash state.
    ///
    /// # Returns
    ///
    /// - `u64` - Finalized 64-bit hash.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` into the hash state 8 bytes at a time without heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Input byte slice.
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
        let Self { state } = self;
        let mut h: u64 = *state;
        let (chunks, rem): (&[[u8; 8]], &[u8]) = bytes.as_chunks::<8>();
        for chunk in chunks {
            h = (h.rotate_left(5) ^ u64::from_ne_bytes(*chunk)).wrapping_mul(FX_HASH_K);
        }
        let mut tail: &[u8] = rem;
        if tail.len() >= 4 {
            let word: u32 = u32::from_ne_bytes([tail[0], tail[1], tail[2], tail[3]]);
            h = (h.rotate_left(5) ^ u64::from(word)).wrapping_mul(FX_HASH_K);
            tail = &tail[4..];
        }
        if tail.len() >= 2 {
            let half: u16 = u16::from_ne_bytes([tail[0], tail[1]]);
            h = (h.rotate_left(5) ^ u64::from(half)).wrapping_mul(FX_HASH_K);
            tail = &tail[2..];
        }
        if let Some(&b) = tail.first() {
            h = (h.rotate_left(5) ^ u64::from(b)).wrapping_mul(FX_HASH_K);
        }
        *state = h;
    }

    /// Mixes a single `u8` byte directly into the hash state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }
}

/// Removes a single-flight disk load entry and wakes any waiting tasks on completion or cancellation.
impl Drop for StaticInFlightGuard<'_> {
    /// Evicts this key from the shard's single-flight registry and notifies waiting callers.
    fn drop(&mut self) {
        let Self {
            in_flight,
            key,
            notify,
        } = self;
        if let Ok(mut map) = in_flight.lock()
            && map
                .get(key)
                .is_some_and(|cur: &Arc<Notify>| Arc::ptr_eq(cur, notify))
        {
            let _: Option<Arc<Notify>> = map.remove(key);
        }
        notify.notify_waiters();
    }
}

/// Prebuilt HTTP/1.1 wire buffer helpers for [`CachedFile`].
impl CachedFile {
    /// Builds a complete serialized HTTP/1.1 wire buffer for this cached file with `status` and `include_body`.
    ///
    /// # Arguments
    ///
    /// - `HttpStatus` - Response HTTP status (`Ok` or `NotModified`).
    /// - `&str` - Configured `Cache-Control` header value.
    /// - `bool` - Whether to include file body bytes.
    ///
    /// # Returns
    ///
    /// - `Arc<[u8]>` - Immutable serialized HTTP/1.1 wire bytes.
    fn build_wire(&self, status: HttpStatus, cache_control: &str, include_body: bool) -> Arc<[u8]> {
        let Self {
            bytes,
            etag,
            content_type,
            content_encoding,
            ..
        } = self;
        let mut resp: Response = Response::default();
        resp.set_status_code(status.code());
        let mut batch: [(&str, &str); 6] = [("", ""); 6];
        let mut batch_len: usize = 3;
        batch[0] = (CONTENT_TYPE, *content_type);
        batch[1] = (ETAG, etag.as_str());
        batch[2] = (ACCEPT_RANGES, ACCEPT_RANGES_BYTES);
        if !cache_control.is_empty() {
            batch[batch_len] = (CACHE_CONTROL, cache_control);
            batch_len += 1;
        }
        if let Some(enc) = *content_encoding {
            batch[batch_len] = (CONTENT_ENCODING, enc);
            batch_len += 1;
            batch[batch_len] = (VARY, VARY_ACCEPT_ENCODING);
            batch_len += 1;
        }
        resp.set_headers_batch(&batch[..batch_len]);
        if include_body {
            resp.set_body(bytes.as_ref());
        }
        let wire: Vec<u8> = resp.build();
        Arc::from(wire.into_boxed_slice())
    }

    /// Returns the lazily built zero-copy HTTP/1.1 `200 OK` wire response for `GET`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Configured `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Prebuilt HTTP/1.1 wire response bytes.
    #[inline]
    pub(crate) fn get_wire_ok(&self, cache_control: &str) -> &[u8] {
        let Self { wire_ok, .. } = self;
        wire_ok
            .get_or_init(|| self.build_wire(HttpStatus::Ok, cache_control, true))
            .as_ref()
    }

    /// Returns the lazily built zero-copy HTTP/1.1 `200 OK` wire response for `HEAD`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Configured `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Prebuilt HTTP/1.1 wire response bytes.
    #[inline]
    pub(crate) fn get_wire_head(&self, cache_control: &str) -> &[u8] {
        let Self { wire_head, .. } = self;
        wire_head
            .get_or_init(|| self.build_wire(HttpStatus::Ok, cache_control, false))
            .as_ref()
    }

    /// Returns the lazily built zero-copy HTTP/1.1 `304 Not Modified` wire response.
    ///
    /// # Arguments
    ///
    /// - `&str` - Configured `Cache-Control` header value.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Prebuilt HTTP/1.1 wire response bytes.
    #[inline]
    pub(crate) fn get_wire_304(&self, cache_control: &str) -> &[u8] {
        let Self { wire_304, .. } = self;
        wire_304
            .get_or_init(|| self.build_wire(HttpStatus::NotModified, cache_control, false))
            .as_ref()
    }
}

/// Inherent constructors and builders for [`StaticFilesConfig`].
impl StaticFilesConfig {
    /// Creates a [`StaticFilesConfig`] serving files from `root_dir` mounted at `"/"`.
    ///
    /// # Arguments
    ///
    /// - `P` - Root directory path convertible into `PathBuf`.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed static files configuration.
    pub fn new<P>(root_dir: P) -> Self
    where
        P: Into<PathBuf>,
    {
        Self {
            root_dir: root_dir.into(),
            mount_prefix: DEFAULT_STATIC_MOUNT_PREFIX.to_owned(),
            index_file: DEFAULT_STATIC_INDEX_FILE.to_owned(),
            spa_fallback: None,
            cache_control: DEFAULT_STATIC_CACHE_CONTROL.to_owned(),
            serve_precompressed: true,
            allow_dotfiles: false,
            max_cache_bytes: DEFAULT_STATIC_MAX_CACHE_BYTES,
            max_file_cache_bytes: DEFAULT_STATIC_MAX_FILE_CACHE_BYTES,
        }
    }

    /// Sets the URL mount prefix (for example `"/assets"`).
    ///
    /// # Arguments
    ///
    /// - `P` - Mount prefix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_mount_prefix<P>(mut self, prefix: P) -> Self
    where
        P: Into<String>,
    {
        self.set_mount_prefix(prefix.into());
        self
    }

    /// Sets an SPA fallback file relative to `root_dir` (for example `"index.html"`).
    ///
    /// # Arguments
    ///
    /// - `F` - Fallback filename convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_spa_fallback<F>(mut self, fallback: F) -> Self
    where
        F: Into<String>,
    {
        self.set_spa_fallback(Some(fallback.into()));
        self
    }

    /// Sets the `Cache-Control` response header value.
    ///
    /// # Arguments
    ///
    /// - `C` - Header value convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_cache_control<C>(mut self, cache_control: C) -> Self
    where
        C: Into<String>,
    {
        self.set_cache_control(cache_control.into());
        self
    }

    /// Enables or disables `.br`/`.gz` precompressed sidecar negotiation.
    ///
    /// # Arguments
    ///
    /// - `bool` - Whether precompressed sidecars are checked.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_serve_precompressed(mut self, enabled: bool) -> Self {
        self.set_serve_precompressed(enabled);
        self
    }
}

/// Inherent implementation of [`StaticFilesRuntime`].
impl StaticFilesRuntime {
    /// Compiles a [`StaticFilesRuntime`] by canonicalizing `config.root_dir`.
    ///
    /// # Arguments
    ///
    /// - `StaticFilesConfig` - Static file server configuration.
    ///
    /// # Returns
    ///
    /// - `Result<Self, String>` - Ready runtime or canonicalization error message.
    pub fn new(config: StaticFilesConfig) -> Result<Self, String> {
        let canonical_root: PathBuf =
            canonicalize(config.get_root_dir()).map_err(|err: io::Error| err.to_string())?;
        let trimmed: &str = config.get_mount_prefix().trim();
        let normalized_prefix: String = if trimmed.is_empty() || trimmed == "/" {
            "/".to_owned()
        } else if trimmed.starts_with('/') {
            trimmed.trim_end_matches('/').to_owned()
        } else {
            format!("/{}", trimmed.trim_end_matches('/'))
        };
        let cache_shards: Box<[StaticCacheShard; STATIC_CACHE_SHARDS]> =
            Box::new(from_fn(|_: usize| StaticCacheShard {
                map: RwLock::new(HashMap::default()),
                misses: RwLock::new(HashMap::default()),
                in_flight: Mutex::new(HashMap::default()),
            }));
        Ok(Self {
            inner: Arc::new(StaticFilesRuntimeInner {
                config,
                canonical_root,
                normalized_prefix,
                cached_bytes: AtomicUsize::new(0),
                miss_count: AtomicUsize::new(0),
                cache_shards,
            }),
        })
    }

    /// Returns the active [`StaticFilesConfig`].
    ///
    /// # Returns
    ///
    /// - `&StaticFilesConfig` - Active configuration.
    pub fn get_config(&self) -> &StaticFilesConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Returns current in-memory hot-file cache usage in bytes.
    ///
    /// # Returns
    ///
    /// - `usize` - Cached bytes across all 64 shards.
    pub fn cached_bytes(&self) -> usize {
        let Self { inner } = self;
        inner.cached_bytes.load(Ordering::Relaxed)
    }

    /// Strips the configured mount prefix on a path-segment boundary.
    ///
    /// # Arguments
    ///
    /// - `&'a str` - Incoming request path.
    ///
    /// # Returns
    ///
    /// - `Option<&'a str>` - Relative sub-path when matched, or `None`.
    pub(crate) fn strip_mount<'a>(&self, path: &'a str) -> Option<&'a str> {
        let Self { inner } = self;
        if inner.normalized_prefix == "/" {
            return Some(path);
        }
        let rest: &'a str = path.strip_prefix(inner.normalized_prefix.as_str())?;
        if rest.is_empty() || rest.starts_with('/') {
            Some(rest)
        } else {
            None
        }
    }

    /// Selects the best representation from a cached route entry for `enc_mask`.
    ///
    /// # Arguments
    ///
    /// - `&CachedRouteEntry` - Cached asset variants.
    /// - `u8` - Client `Accept-Encoding` sidecar bitmask.
    ///
    /// # Returns
    ///
    /// - `Arc<CachedFile>` - Selected representation (`br` > `gzip` > `raw`).
    #[inline]
    fn select_cached_variant(entry: &CachedRouteEntry, enc_mask: u8) -> Arc<CachedFile> {
        if (enc_mask & ENCODING_MASK_BR) != 0
            && let Some(br_file) = &entry.br
        {
            return Arc::clone(br_file);
        }
        if (enc_mask & ENCODING_MASK_GZIP) != 0
            && let Some(gz_file) = &entry.gz
        {
            return Arc::clone(gz_file);
        }
        Arc::clone(&entry.raw)
    }

    /// Looks up a positive hot-cache hit for `cache_key` in `shard_idx`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized relative URL path.
    /// - `usize` - Precomputed cache shard index.
    /// - `u8` - Client `Accept-Encoding` sidecar bitmask.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<CachedFile>>` - Cached representation if present.
    #[inline]
    fn lookup_positive_cache(
        &self,
        cache_key: &str,
        shard_idx: usize,
        enc_mask: u8,
    ) -> Option<Arc<CachedFile>> {
        let Self { inner } = self;
        inner.cache_shards[shard_idx].map.read().ok().and_then(
            |guard: RwLockReadGuard<'_, StaticCacheShardMap>| {
                guard.get(cache_key).map(|entry: &Arc<CachedRouteEntry>| {
                    Self::select_cached_variant(entry, enc_mask)
                })
            },
        )
    }

    /// Reports whether `cache_key` has an unexpired entry in the bounded negative-miss cache.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized relative URL path.
    /// - `usize` - Precomputed cache shard index.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when an unexpired negative miss is cached.
    #[inline]
    fn is_negative_cache_hit(&self, cache_key: &str, shard_idx: usize) -> bool {
        let Self { inner } = self;
        if inner.miss_count.load(Ordering::Relaxed) == 0 {
            return false;
        }
        inner.cache_shards[shard_idx]
            .misses
            .read()
            .ok()
            .is_some_and(|guard: RwLockReadGuard<'_, StaticMissShardMap>| {
                guard
                    .get(cache_key)
                    .is_some_and(|expires_at: &Instant| Instant::now() < *expires_at)
            })
    }

    /// Records a short-TTL negative path miss while enforcing [`STATIC_MAX_NEGATIVE_ENTRIES`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized relative URL path.
    /// - `usize` - Precomputed cache shard index.
    fn record_negative_miss(&self, cache_key: &str, shard_idx: usize) {
        let Self { inner } = self;
        let now: Instant = Instant::now();
        let expires_at: Instant = now + STATIC_NEGATIVE_CACHE_TTL;
        if let Ok(mut misses) = inner.cache_shards[shard_idx].misses.write() {
            if let Some(existing) = misses.get_mut(cache_key) {
                *existing = expires_at;
                return;
            }
            if inner.miss_count.load(Ordering::Relaxed) >= STATIC_MAX_NEGATIVE_ENTRIES {
                let before: usize = misses.len();
                misses.retain(|_: &String, exp: &mut Instant| now < *exp);
                let purged: usize = before.saturating_sub(misses.len());
                if purged > 0 {
                    inner.miss_count.fetch_sub(purged, Ordering::Relaxed);
                }
                if inner.miss_count.load(Ordering::Relaxed) >= STATIC_MAX_NEGATIVE_ENTRIES {
                    return;
                }
            }
            let _: Option<Instant> = misses.insert(cache_key.to_owned(), expires_at);
            inner.miss_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Removes `cache_key` from the negative-miss cache after a positive asset load succeeds.
    ///
    /// # Arguments
    ///
    /// - `&str` - Normalized relative URL path.
    /// - `usize` - Precomputed cache shard index.
    #[inline]
    fn clear_negative_miss(&self, cache_key: &str, shard_idx: usize) {
        let Self { inner } = self;
        if inner.miss_count.load(Ordering::Relaxed) == 0 {
            return;
        }
        if let Ok(mut misses) = inner.cache_shards[shard_idx].misses.write()
            && misses.remove(cache_key).is_some()
        {
            inner.miss_count.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Resolves and loads a static asset on cache miss with single-flight deduplication and single blocking I/O.
    ///
    /// # Arguments
    ///
    /// - `&str` - Validated normalized relative URL path.
    /// - `bool` - Whether `.` or `//` segments require component normalization.
    /// - `usize` - Precomputed shard index for `cache_key`.
    /// - `u8` - Client `Accept-Encoding` sidecar bitmask.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<CachedFile>>` - Resolved file representation, or `None` when not found/disallowed.
    async fn resolve_and_cache_miss(
        &self,
        cache_key: &str,
        has_special: bool,
        shard_idx: usize,
        enc_mask: u8,
    ) -> Option<Arc<CachedFile>> {
        let Self { inner } = self;
        let max_cache: usize = inner.config.get_max_cache_bytes();
        let max_file_cache: usize = inner.config.get_max_file_cache_bytes();
        let serve_precompressed: bool = inner.config.get_serve_precompressed();
        if max_cache == 0 {
            let candidate: PathBuf = join_validated_safe_path(
                &inner.canonical_root,
                cache_key,
                has_special,
                inner.config.get_allow_dotfiles(),
            )?;
            let inner_bg: Arc<StaticFilesRuntimeInner> = Arc::clone(inner);
            let loaded: Option<CachedRouteEntry> = spawn_blocking(move || {
                load_route_entry_sync(
                    &inner_bg.canonical_root,
                    &candidate,
                    inner_bg.config.get_index_file(),
                    inner_bg.config.get_spa_fallback().as_deref(),
                    serve_precompressed,
                    false,
                    enc_mask,
                )
            })
            .await
            .ok()
            .flatten();
            return loaded.map(|entry: CachedRouteEntry| entry.raw);
        }
        let shard: &StaticCacheShard = &inner.cache_shards[shard_idx];
        let _guard: StaticInFlightGuard<'_> = loop {
            let notified: Pin<Box<OwnedNotified>> = {
                let Ok(mut inflight) = shard.in_flight.lock() else {
                    return None;
                };
                if let Some(existing) = inflight.get(cache_key) {
                    let mut fut: Pin<Box<OwnedNotified>> =
                        Box::pin(Arc::clone(existing).notified_owned());
                    let _: bool = fut.as_mut().enable();
                    fut
                } else {
                    let owned_key: String = cache_key.to_owned();
                    let leader_notify: Arc<Notify> = Arc::new(Notify::new());
                    let _: Option<Arc<Notify>> =
                        inflight.insert(owned_key.clone(), Arc::clone(&leader_notify));
                    break StaticInFlightGuard {
                        in_flight: &shard.in_flight,
                        key: owned_key,
                        notify: leader_notify,
                    };
                }
            };
            notified.await;
        };
        if let Some(hit) = self.lookup_positive_cache(cache_key, shard_idx, enc_mask) {
            return Some(hit);
        }
        if self.is_negative_cache_hit(cache_key, shard_idx) {
            return None;
        }
        let candidate: PathBuf = join_validated_safe_path(
            &inner.canonical_root,
            cache_key,
            has_special,
            inner.config.get_allow_dotfiles(),
        )?;
        let inner_bg: Arc<StaticFilesRuntimeInner> = Arc::clone(inner);
        let loaded: Option<CachedRouteEntry> = spawn_blocking(move || {
            load_route_entry_sync(
                &inner_bg.canonical_root,
                &candidate,
                inner_bg.config.get_index_file(),
                inner_bg.config.get_spa_fallback().as_deref(),
                serve_precompressed,
                true,
                enc_mask,
            )
        })
        .await
        .ok()
        .flatten();
        let Some(entry_val) = loaded else {
            self.record_negative_miss(cache_key, shard_idx);
            return None;
        };
        let entry: Arc<CachedRouteEntry> = Arc::new(entry_val);
        let entry_bytes: usize = Self::cached_entry_bytes(&entry);
        if entry.raw.bytes.len() <= max_file_cache
            && inner.cached_bytes.load(Ordering::Relaxed) + entry_bytes <= max_cache
            && let Ok(mut guard) = shard.map.write()
        {
            let _: Option<Arc<CachedRouteEntry>> =
                guard.insert(cache_key.to_owned(), Arc::clone(&entry));
            inner.cached_bytes.fetch_add(entry_bytes, Ordering::Relaxed);
        }
        self.clear_negative_miss(cache_key, shard_idx);
        Some(Self::select_cached_variant(&entry, enc_mask))
    }

    /// Computes total cached payload bytes across raw, Brotli, and Gzip variants.
    ///
    /// # Arguments
    ///
    /// - `&CachedRouteEntry` - Cached route entry.
    ///
    /// # Returns
    ///
    /// - `usize` - Total stored bytes across all variants.
    #[inline(always)]
    fn cached_entry_bytes(entry: &CachedRouteEntry) -> usize {
        entry.raw.bytes.len()
            + entry
                .br
                .as_ref()
                .map_or(0, |f: &Arc<CachedFile>| f.bytes.len())
            + entry
                .gz
                .as_ref()
                .map_or(0, |f: &Arc<CachedFile>| f.bytes.len())
    }

    /// Synchronously resolves a hot-cached static asset, definite bypass, or deferred cold disk miss.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    /// - `Option<&str>` - Pre-extracted `Accept-Encoding` header slice.
    ///
    /// # Returns
    ///
    /// - `Result<Option<(Arc<CachedFile>, bool)>, StaticCacheMiss>` - `Ok(Some(_))` on cache hit, `Ok(None)` on bypass/negative hit, or `Err(miss)` for async disk load.
    #[inline(always)]
    fn try_resolve_cached_sync(
        &self,
        request: &Request,
        ae_hdr: Option<&str>,
    ) -> Result<Option<(Arc<CachedFile>, bool)>, StaticCacheMiss> {
        let Self { inner } = self;
        let is_get: bool = request.get_method().is_get();
        let is_head: bool = !is_get && request.get_method().is_head();
        if !is_get && !is_head {
            return Ok(None);
        }
        let Some(relative_url) = self.strip_mount(request.get_path()) else {
            return Ok(None);
        };
        let Some((safe_rel, has_special)) = validate_and_decode_relative_with_special(
            relative_url,
            inner.config.get_allow_dotfiles(),
        ) else {
            return Ok(None);
        };
        let cache_key: &str = safe_rel.as_ref();
        let enc_mask: u8 = if inner.config.get_serve_precompressed() {
            ae_hdr.map_or(0, accept_encoding_mask)
        } else {
            0
        };
        let shard_idx: usize = static_cache_shard_index(cache_key);
        if inner.config.get_max_cache_bytes() > 0 {
            if let Some(hit) = self.lookup_positive_cache(cache_key, shard_idx, enc_mask) {
                return Ok(Some((hit, is_head)));
            }
            if self.is_negative_cache_hit(cache_key, shard_idx) {
                return Ok(None);
            }
        }
        Err((
            safe_rel.into_owned(),
            has_special,
            shard_idx,
            enc_mask,
            is_head,
        ))
    }

    /// Populates `ctx`'s outgoing response with pre-evaluated conditional and byte-range decisions.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    /// - `&CachedFile` - Resolved static file representation.
    /// - `bool` - Whether the request method is `HEAD`.
    /// - `bool` - Whether `If-None-Match` matched `file.etag`.
    /// - `Option<Option<(usize, usize)>>` - Pre-parsed byte range outcome, if `Range` was present.
    #[inline]
    fn write_populated_response(
        &self,
        ctx: &mut Context,
        file: &CachedFile,
        is_head: bool,
        is_not_modified: bool,
        range_eval: Option<Option<(usize, usize)>>,
    ) {
        let Self { inner } = self;
        let total: usize = file.bytes.len();
        let cache_control: &str = inner.config.get_cache_control();
        let response: &mut Response = ctx.get_mut_response();
        let headers: &mut ResponseHeaders = response.get_mut_headers();
        set_response_header_in_place(headers, CONTENT_TYPE, file.content_type);
        set_response_header_in_place(headers, ETAG, file.etag.as_str());
        set_response_header_in_place(headers, ACCEPT_RANGES, ACCEPT_RANGES_BYTES);
        if !cache_control.is_empty() {
            set_response_header_in_place(headers, CACHE_CONTROL, cache_control);
        }
        if let Some(enc) = file.content_encoding {
            set_response_header_in_place(headers, CONTENT_ENCODING, enc);
            set_response_header_in_place(headers, VARY, VARY_ACCEPT_ENCODING);
        }
        if is_not_modified {
            response.set_status_code(HttpStatus::NotModified.code());
            response.get_mut_body().clear();
            return;
        }
        if let Some(parsed_range) = range_eval {
            let mut cr_buf: [u8; CONTENT_RANGE_STACK_CAP] = [0u8; CONTENT_RANGE_STACK_CAP];
            match parsed_range {
                Some((start, end)) => {
                    let cr_str: &str = format_content_range_stack(start, end, total, &mut cr_buf);
                    response
                        .set_status_code(HttpStatus::PartialContent.code())
                        .set_header(CONTENT_RANGE, cr_str);
                    let body_buf: &mut Vec<u8> = response.get_mut_body();
                    body_buf.clear();
                    if !is_head {
                        body_buf.extend_from_slice(&file.bytes[start..=end]);
                    }
                }
                None => {
                    let cr_str: &str = format_unsatisfiable_range_stack(total, &mut cr_buf);
                    response
                        .set_status_code(HttpStatus::RangeNotSatisfiable.code())
                        .set_header(CONTENT_RANGE, cr_str);
                    response.get_mut_body().clear();
                }
            }
            return;
        }
        response.set_status_code(HttpStatus::Ok.code());
        let body_buf: &mut Vec<u8> = response.get_mut_body();
        body_buf.clear();
        if !is_head {
            body_buf.extend_from_slice(file.bytes.as_ref());
        }
    }

    /// Populates `ctx`'s outgoing response with status, headers, and body for `file`.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request/response context.
    /// - `&CachedFile` - Resolved static file representation.
    /// - `bool` - Whether the request method is `HEAD`.
    #[inline]
    fn populate_response(&self, ctx: &mut Context, file: &CachedFile, is_head: bool) {
        let (_, inm_hdr, range_hdr): ScannedStaticHeaders<'_> =
            scan_static_request_headers(ctx.get_request(), false);
        let is_not_modified: bool = inm_hdr
            .is_some_and(|inm: &str| StaticFilesPlugin::if_none_match_matches(inm, &file.etag));
        let total: usize = file.bytes.len();
        let range_eval: Option<Option<(usize, usize)>> = if is_not_modified {
            None
        } else {
            range_hdr.map(|range_val: &str| StaticFilesPlugin::parse_byte_range(range_val, total))
        };
        self.write_populated_response(ctx, file, is_head, is_not_modified, range_eval);
    }

    /// Attempts to serve a static asset for `ctx`, populating status, headers, and body in a single header scan on cache hit.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Incoming request and outgoing response context.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when a static file (or `304`/`206`/`416`) was served; `false` otherwise.
    pub async fn serve_context(&self, ctx: &mut Context) -> bool {
        let Self { inner } = self;
        let need_ae: bool = inner.config.get_serve_precompressed();
        let sync_res: Result<SyncStaticHit, StaticCacheMiss> = {
            let request: &Request = ctx.get_request();
            let (ae_hdr, inm_hdr, range_hdr): ScannedStaticHeaders<'_> =
                scan_static_request_headers(request, need_ae);
            match self.try_resolve_cached_sync(request, ae_hdr) {
                Ok(Some((file, is_head))) => {
                    let is_not_modified: bool = inm_hdr.is_some_and(|inm: &str| {
                        StaticFilesPlugin::if_none_match_matches(inm, &file.etag)
                    });
                    let total: usize = file.bytes.len();
                    let range_eval: Option<Option<(usize, usize)>> = if is_not_modified {
                        None
                    } else {
                        range_hdr.map(|range_val: &str| {
                            StaticFilesPlugin::parse_byte_range(range_val, total)
                        })
                    };
                    Ok((file, is_head, is_not_modified, range_eval))
                }
                Ok(None) => return false,
                Err(miss) => Err(miss),
            }
        };
        match sync_res {
            Ok((file, is_head, is_not_modified, range_eval)) => {
                self.write_populated_response(ctx, &file, is_head, is_not_modified, range_eval);
                true
            }
            Err((cache_key, has_special, shard_idx, enc_mask, is_head)) => {
                let Some(file) = self
                    .resolve_and_cache_miss(&cache_key, has_special, shard_idx, enc_mask)
                    .await
                else {
                    return false;
                };
                self.populate_response(ctx, &file, is_head);
                true
            }
        }
    }

    /// Reports whether `request` bypasses static file serving by method, mount, invalid path, or negative-miss cache.
    ///
    /// # Arguments
    ///
    /// - `&Request` - Incoming HTTP request.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the request definitely bypasses static file serving.
    #[inline(always)]
    pub(crate) fn is_bypassed_sync(&self, request: &Request) -> bool {
        let Self { inner } = self;
        if !request.get_method().is_get() && !request.get_method().is_head() {
            return true;
        }
        let Some(relative_url) = self.strip_mount(request.get_path()) else {
            return true;
        };
        let Some(safe_rel) =
            validate_and_decode_relative(relative_url, inner.config.get_allow_dotfiles())
        else {
            return true;
        };
        if inner.config.get_max_cache_bytes() > 0 && inner.miss_count.load(Ordering::Relaxed) > 0 {
            let cache_key: &str = safe_rel.as_ref();
            let shard_idx: usize = static_cache_shard_index(cache_key);
            if self.is_negative_cache_hit(cache_key, shard_idx) {
                return true;
            }
        }
        false
    }

    /// Serves a matching static asset directly to `stream` using zero-copy prebuilt HTTP/1.1 wire buffers when eligible.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active client connection stream.
    /// - `&mut Context` - Incoming request and outgoing response context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` once a static asset was served; `Status::Continue` otherwise.
    #[inline]
    pub(crate) async fn serve_and_send_hook(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        let Self { inner } = self;
        let need_ae: bool = inner.config.get_serve_precompressed();
        let resolved: Result<Option<(Arc<CachedFile>, bool)>, StaticCacheMiss> = {
            let request: &Request = ctx.get_request();
            let (ae_hdr, _, _): ScannedStaticHeaders<'_> =
                scan_static_request_headers(request, need_ae);
            self.try_resolve_cached_sync(request, ae_hdr)
        };
        let (file, is_head): (Arc<CachedFile>, bool) = match resolved {
            Ok(Some(hit)) => hit,
            Ok(None) => return Status::Continue,
            Err((cache_key, has_special, shard_idx, enc_mask, is_head)) => {
                let Some(file) = self
                    .resolve_and_cache_miss(&cache_key, has_special, shard_idx, enc_mask)
                    .await
                else {
                    return Status::Continue;
                };
                (file, is_head)
            }
        };
        let (_, inm_hdr, range_hdr): ScannedStaticHeaders<'_> =
            scan_static_request_headers(ctx.get_request(), false);
        let resp: &Response = ctx.get_response();
        let can_http1_fast: bool = ctx.get_request().get_version().is_http1_1()
            && resp.get_version().is_http1_1()
            && (resp.get_reason_phrase().is_empty() || resp.get_reason_phrase().as_str() == OK);
        if can_http1_fast {
            let cache_control: &str = inner.config.get_cache_control();
            let extra_headers: &ResponseHeaders = resp.get_headers();
            let headers_empty: bool = extra_headers.is_empty();
            let is_not_modified: bool = inm_hdr
                .is_some_and(|inm: &str| StaticFilesPlugin::if_none_match_matches(inm, &file.etag));
            if is_not_modified {
                let wire: &[u8] = file.get_wire_304(cache_control);
                if headers_empty {
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                    return Status::Reject;
                }
                if let Some(spliced) =
                    splice_extra_headers_into_wire(wire, STATIC_WIRE_STATUS_304, extra_headers)
                {
                    let _: Result<(), ResponseError> = stream.try_send(&spliced).await;
                    return Status::Reject;
                }
            } else if range_hdr.is_none() {
                let wire: &[u8] = if is_head {
                    file.get_wire_head(cache_control)
                } else {
                    file.get_wire_ok(cache_control)
                };
                if headers_empty {
                    let _: Result<(), ResponseError> = stream.try_send(wire).await;
                    return Status::Reject;
                }
                if let Some(spliced) =
                    splice_extra_headers_into_wire(wire, STATIC_WIRE_STATUS_200, extra_headers)
                {
                    let _: Result<(), ResponseError> = stream.try_send(&spliced).await;
                    return Status::Reject;
                }
            }
        }
        self.populate_response(ctx, &file, is_head);
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Reject
    }
}

/// Inherent implementation of [`StaticFilesPlugin`].
impl StaticFilesPlugin {
    /// Safely joins an untrusted relative URL path onto a canonicalized `root_dir`, rejecting traversal and dotfiles.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Canonicalized root directory.
    /// - `&str` - Raw URL relative path (after stripping mount prefix).
    /// - `bool` - Whether hidden dotfiles/dotdirs (segments beginning with `.`) are permitted.
    ///
    /// # Returns
    ///
    /// - `Option<PathBuf>` - Validated filesystem path inside `root_dir`, or `None` on traversal/escape.
    #[inline]
    pub fn resolve_safe_path(
        root_dir: &Path,
        relative_url: &str,
        allow_dotfiles: bool,
    ) -> Option<PathBuf> {
        let (safe_rel, has_special): (Cow<'_, str>, bool) =
            validate_and_decode_relative_with_special(relative_url, allow_dotfiles)?;
        join_validated_safe_path(root_dir, safe_rel.as_ref(), has_special, allow_dotfiles)
    }

    /// Resolves the MIME `Content-Type` string for `path` with a zero-allocation fast table for common web assets.
    ///
    /// # Arguments
    ///
    /// - `&Path` - Target file path.
    ///
    /// # Returns
    ///
    /// - `&'static str` - Canonical MIME type (defaults to `application/octet-stream`).
    #[inline]
    pub fn mime_for_path(path: &Path) -> &'static str {
        let raw: &[u8] = path.as_os_str().as_encoded_bytes();
        let mut end: usize = raw.len();
        while end > 0 && raw[end - 1] == BYTE_SLASH {
            end -= 1;
        }
        let mut i: usize = end;
        let mut dot_pos: usize = end;
        while i > 0 {
            i -= 1;
            let b: u8 = raw[i];
            if b == BYTE_DOT {
                dot_pos = i;
                break;
            }
            if b == BYTE_SLASH {
                return APPLICATION_OCTET_STREAM;
            }
        }
        if dot_pos == end || dot_pos == 0 || raw[dot_pos - 1] == BYTE_SLASH {
            return APPLICATION_OCTET_STREAM;
        }
        let bytes: &[u8] = &raw[dot_pos + 1..end];
        if bytes.is_empty() {
            return APPLICATION_OCTET_STREAM;
        }
        if let Some(fast_mime) = fast_web_mime(bytes) {
            return fast_mime;
        }
        let Ok(ext_str) = from_utf8(bytes) else {
            return APPLICATION_OCTET_STREAM;
        };
        let parsed: FileExtension = if !bytes.iter().any(|b: &u8| b.is_ascii_uppercase()) {
            FileExtension::parse(ext_str)
        } else if bytes.len() <= MIME_EXT_STACK_CAP {
            let mut stack_buf: [u8; MIME_EXT_STACK_CAP] = [0u8; MIME_EXT_STACK_CAP];
            for (dst, &src) in stack_buf.iter_mut().zip(bytes.iter()) {
                *dst = src.to_ascii_lowercase();
            }
            FileExtension::parse(from_utf8(&stack_buf[..bytes.len()]).unwrap_or_default())
        } else {
            FileExtension::parse(ext_str.to_ascii_lowercase())
        };
        let mime: &'static str = parsed.get_content_type();
        if mime.is_empty() {
            APPLICATION_OCTET_STREAM
        } else {
            mime
        }
    }

    /// Checks whether an `If-None-Match` header matches `etag` (handling `*`, comma lists, and `W/` weak prefixes).
    ///
    /// # Arguments
    ///
    /// - `&str` - Incoming `If-None-Match` header value.
    /// - `&str` - Resource strong `ETag`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when the client validator matches (`304 Not Modified`).
    #[inline]
    pub fn if_none_match_matches(header: &str, etag: &str) -> bool {
        let bytes: &[u8] = header.as_bytes();
        let etag_bytes: &[u8] = etag.as_bytes();
        let mut start: usize = 0;
        let mut end: usize = bytes.len();
        while start < end && is_range_ows(bytes[start]) {
            start += 1;
        }
        while end > start && is_range_ows(bytes[end - 1]) {
            end -= 1;
        }
        let trimmed: &[u8] = &bytes[start..end];
        if trimmed == ETAG_WILDCARD.as_bytes()
            || trimmed == etag_bytes
            || (trimmed.len() == etag_bytes.len() + 2
                && trimmed[0] == BYTE_UPPER_W
                && trimmed[1] == BYTE_SLASH
                && &trimmed[2..] == etag_bytes)
        {
            return true;
        }
        let mut pos: usize = 0;
        let len: usize = trimmed.len();
        while pos < len {
            let seg_end: usize = match find_byte_simd(&trimmed[pos..], BYTE_COMMA) {
                Some(rel) => pos + rel,
                None => len,
            };
            let mut s: usize = pos;
            let mut e: usize = seg_end;
            while s < e && is_range_ows(trimmed[s]) {
                s += 1;
            }
            while e > s && is_range_ows(trimmed[e - 1]) {
                e -= 1;
            }
            let mut candidate: &[u8] = &trimmed[s..e];
            if candidate.len() == etag_bytes.len() + 2
                && candidate[0] == BYTE_UPPER_W
                && candidate[1] == BYTE_SLASH
            {
                candidate = &candidate[2..];
            }
            if candidate == etag_bytes {
                return true;
            }
            pos = seg_end + 1;
        }
        false
    }

    /// Parses a single RFC 9110 byte `Range` header (`bytes=start-end`, `bytes=start-`, `bytes=-suffix`).
    ///
    /// # Arguments
    ///
    /// - `&str` - Raw `Range` header value.
    /// - `usize` - Total resource length in bytes.
    ///
    /// # Returns
    ///
    /// - `Option<(usize, usize)>` - Inclusive `(start, end)` byte offsets, or `None` when unsatisfiable/invalid.
    #[inline]
    pub fn parse_byte_range(header: &str, total_len: usize) -> Option<(usize, usize)> {
        if total_len == 0 {
            return None;
        }
        let raw: &[u8] = header.as_bytes();
        let mut pos: usize = 0;
        let mut end_pos: usize = raw.len();
        while pos < end_pos && is_range_ows(raw[pos]) {
            pos += 1;
        }
        while end_pos > pos && is_range_ows(raw[end_pos - 1]) {
            end_pos -= 1;
        }
        let bytes: &[u8] = &raw[pos..end_pos];
        if bytes.len() <= RANGE_BYTES_PREFIX_BYTES.len()
            || bytes[..RANGE_BYTES_PREFIX_BYTES.len()] != *RANGE_BYTES_PREFIX_BYTES
        {
            return None;
        }
        let mut i: usize = RANGE_BYTES_PREFIX_BYTES.len();
        let len: usize = bytes.len();
        while is_range_ows(bytes[i]) {
            i += 1;
        }
        let start_begin: usize = i;
        let mut start: usize = 0;
        while i < len {
            let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
            if d < 10 {
                if i - start_begin < 18 {
                    start = start * 10 + usize::from(d);
                } else {
                    start = start.checked_mul(10)?.checked_add(usize::from(d))?;
                }
                i += 1;
            } else {
                break;
            }
        }
        let has_start: bool = i > start_begin;
        while i < len && is_range_ows(bytes[i]) {
            i += 1;
        }
        if i >= len || bytes[i] != BYTE_DASH {
            return None;
        }
        i += 1;
        while i < len && is_range_ows(bytes[i]) {
            i += 1;
        }
        let end_begin: usize = i;
        let mut end_val: usize = 0;
        while i < len {
            let d: u8 = bytes[i].wrapping_sub(BYTE_ZERO);
            if d < 10 {
                if i - end_begin < 18 {
                    end_val = end_val * 10 + usize::from(d);
                } else {
                    end_val = end_val.checked_mul(10)?.checked_add(usize::from(d))?;
                }
                i += 1;
            } else {
                return None;
            }
        }
        let has_end: bool = i > end_begin;
        if !has_start {
            if !has_end || end_val == 0 {
                return None;
            }
            let s: usize = total_len.saturating_sub(end_val);
            return Some((s, total_len - 1));
        }
        if start >= total_len {
            return None;
        }
        let end: usize = if has_end {
            end_val.min(total_len - 1)
        } else {
            total_len - 1
        };
        if start > end {
            return None;
        }
        Some((start, end))
    }

    /// Initializes the global [`StaticFilesPlugin`] once from `config`.
    ///
    /// # Arguments
    ///
    /// - `StaticFilesConfig` - Static file server configuration.
    ///
    /// # Returns
    ///
    /// - `Result<&'static Self, String>` - Global plugin reference or canonicalization error.
    pub fn init(config: StaticFilesConfig) -> Result<&'static Self, String> {
        let runtime: StaticFilesRuntime = StaticFilesRuntime::new(config)?;
        Ok(STATIC_FILES_PLUGIN.get_or_init(|| Self { runtime }))
    }

    /// Returns the initialized global [`StaticFilesPlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        STATIC_FILES_PLUGIN.get()
    }

    /// Returns the active [`StaticFilesRuntime`].
    ///
    /// # Returns
    ///
    /// - `&StaticFilesRuntime` - Active static file runtime.
    pub fn get_runtime(&self) -> &StaticFilesRuntime {
        let Self { runtime } = self;
        runtime
    }
}

/// Implements [`ServerHook`] for [`StaticFilesHook`].
impl ServerHook for StaticFilesHook {
    /// Constructs a per-request [`StaticFilesHook`].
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

    /// Synchronously passes through unconfigured, non-GET/HEAD, and non-mounted paths without async futures.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when bypassed, or `None` to resolve static assets asynchronously.
    #[inline(always)]
    fn try_handle_sync(_: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = StaticFilesPlugin::get() else {
            return Some(Status::Continue);
        };
        if plugin.get_runtime().is_bypassed_sync(ctx.get_request()) {
            return Some(Status::Continue);
        }
        None
    }

    /// Serves matching static files and short-circuits the pipeline once answered.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` once a static asset was served; `Status::Continue` otherwise.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = StaticFilesPlugin::get() else {
            return Status::Continue;
        };
        plugin.get_runtime().serve_and_send_hook(stream, ctx).await
    }
}
