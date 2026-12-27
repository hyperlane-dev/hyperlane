use super::*;

/// Inherent constructors for [`CachedValue`].
impl CachedValue {
    /// Creates a [`CachedValue`] with status code, headers, and body stamped with current epoch time.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    /// - `Vec<(String, String)>` - Response headers.
    /// - `Vec<u8>` - Payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed cached value.
    pub fn new(status_code: usize, headers: Vec<(String, String)>, body: Vec<u8>) -> Self {
        Self {
            status_code,
            headers,
            body,
            stored_at_ms: cache_now_ms(),
        }
    }

    /// Creates a raw byte payload cache value with status `200` and no headers.
    ///
    /// # Arguments
    ///
    /// - `Vec<u8>` - Raw bytes to cache.
    ///
    /// # Returns
    ///
    /// - `Self` - Cached byte payload.
    pub fn bytes(body: Vec<u8>) -> Self {
        Self::new(HttpStatus::Ok.code(), Vec::new(), body)
    }

    /// Constructs a [`CachedValue`] with a pre-captured millisecond timestamp, avoiding duplicate clock reads.
    ///
    /// # Arguments
    ///
    /// - `usize` - HTTP status code.
    /// - `Vec<(String, String)>` - Response headers.
    /// - `Vec<u8>` - Payload bytes.
    /// - `u64` - Pre-captured Unix epoch millisecond timestamp.
    ///
    /// # Returns
    ///
    /// - `Self` - Constructed cached value.
    #[inline(always)]
    pub(crate) fn new_with_timestamp(
        status_code: usize,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        stored_at_ms: u64,
    ) -> Self {
        Self {
            status_code,
            headers,
            body,
            stored_at_ms,
        }
    }

    /// Computes elapsed age in whole seconds since this entry was stored.
    ///
    /// # Returns
    ///
    /// - `u64` - Elapsed age in seconds.
    #[inline]
    pub fn age_secs(&self) -> u64 {
        cache_now_ms().saturating_sub(self.get_stored_at_ms()) / 1_000
    }
}

/// Default construction for [`CacheConfig`].
impl Default for CacheConfig {
    /// Constructs a default [`CacheConfig`] (60 s TTL, 16 384 entries, 64 MiB total cap).
    fn default() -> Self {
        Self {
            default_ttl_ms: DEFAULT_CACHE_TTL_MS,
            max_entries: DEFAULT_CACHE_MAX_ENTRIES,
            max_bytes: DEFAULT_CACHE_MAX_BYTES,
            max_entry_bytes: DEFAULT_CACHE_MAX_ENTRY_BYTES,
            bypass_authenticated: true,
            emit_diagnostic_headers: true,
        }
    }
}

/// Inherent fluent builders for [`CacheConfig`].
impl CacheConfig {
    /// Sets the default entry TTL in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Default TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_ttl_ms(mut self, ttl_ms: u64) -> Self {
        self.set_default_ttl_ms(ttl_ms);
        self
    }

    /// Sets the maximum tracked entry count across all shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum entry count.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.set_max_entries(max_entries.max(1));
        self
    }

    /// Sets the maximum total byte budget across all shards.
    ///
    /// # Arguments
    ///
    /// - `usize` - Byte budget cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.set_max_bytes(max_bytes.max(1));
        self
    }
}

/// Default construction for [`ShardedMemoryCache`].
impl Default for ShardedMemoryCache {
    /// Constructs a default 64-shard [`ShardedMemoryCache`].
    fn default() -> Self {
        Self::new(CacheConfig::default())
    }
}

/// Inherent implementation of [`ShardedMemoryCache`].
/// Inherent hybrid small-slice / hash-map operations for [`ShardTable`].
impl ShardTable {
    /// Creates an empty [`ShardTable`] without allocating a hash table.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty shard table.
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            small: Vec::new(),
            large: None,
        }
    }

    /// Reports whether this shard holds zero entries.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub(crate) fn is_empty(&self) -> bool {
        let Self { small, large } = self;
        match large {
            Some(map) => map.is_empty(),
            None => small.is_empty(),
        }
    }

    /// Looks up `key` in this shard using precomputed `key_hash`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key to locate.
    /// - `u64` - Precomputed 64-bit key hash.
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<CacheEntry>>` - Matching cache entry reference, if present.
    #[inline(always)]
    pub(crate) fn get(&self, key: &str, key_hash: u64) -> Option<&Arc<CacheEntry>> {
        let Self { small, large } = self;
        if let Some(map) = large {
            return map.get(key);
        }
        let kb: &[u8] = key.as_bytes();
        for (h, k, v) in small.iter() {
            if *h == key_hash && k.as_bytes() == kb {
                return Some(v);
            }
        }
        None
    }

    /// Looks up a mutable entry slot for `key` in this shard using precomputed `key_hash`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key to locate.
    /// - `u64` - Precomputed 64-bit key hash.
    ///
    /// # Returns
    ///
    /// - `Option<&mut Arc<CacheEntry>>` - Mutable cache entry reference, if present.
    #[inline(always)]
    pub(crate) fn get_mut(&mut self, key: &str, key_hash: u64) -> Option<&mut Arc<CacheEntry>> {
        let Self { small, large } = self;
        if let Some(map) = large {
            return map.get_mut(key);
        }
        let kb: &[u8] = key.as_bytes();
        for (h, k, v) in small.iter_mut() {
            if *h == key_hash && k.as_bytes() == kb {
                return Some(v);
            }
        }
        None
    }

    /// Inserts a new `(key_hash, key, entry)` tuple, promoting to `HashMapXxHash3_64` once exceeding [`SHARD_SMALL_VEC_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit key hash.
    /// - `String` - Cache key.
    /// - `Arc<CacheEntry>` - Cache entry to store.
    #[inline]
    pub(crate) fn insert_new(&mut self, key_hash: u64, key: String, entry: Arc<CacheEntry>) {
        let Self { small, large } = self;
        if let Some(map) = large {
            let _: Option<Arc<CacheEntry>> = map.insert(key, entry);
            return;
        }
        if small.len() < SHARD_SMALL_VEC_LIMIT {
            small.push((key_hash, key, entry));
            return;
        }
        let mut map: HashMapXxHash3_64<String, Arc<CacheEntry>> =
            HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
        map.reserve(small.len() + 1);
        for (_, k, v) in small.drain(..) {
            let _: Option<Arc<CacheEntry>> = map.insert(k, v);
        }
        let _: Option<Arc<CacheEntry>> = map.insert(key, entry);
        *large = Some(Box::new(map));
    }

    /// Removes `key` from this shard if present using precomputed `key_hash`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key to remove.
    /// - `u64` - Precomputed 64-bit key hash.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<CacheEntry>>` - Removed entry, if present.
    #[inline]
    pub(crate) fn remove(&mut self, key: &str, key_hash: u64) -> Option<Arc<CacheEntry>> {
        let Self { small, large } = self;
        if let Some(map) = large {
            return map.remove(key);
        }
        let kb: &[u8] = key.as_bytes();
        let mut idx: usize = 0;
        while idx < small.len() {
            if small[idx].0 == key_hash && small[idx].1.as_bytes() == kb {
                return Some(small.swap_remove(idx).2);
            }
            idx += 1;
        }
        None
    }

    /// Evicts one entry with the earliest `expires_at_ms` from this non-empty shard and returns its footprint.
    ///
    /// # Returns
    ///
    /// - `usize` - Footprint in bytes of the evicted entry.
    pub(crate) fn evict_oldest(&mut self) -> usize {
        let Self { small, large } = self;
        if let Some(map) = large {
            let mut min_exp: u64 = u64::MAX;
            for cur in map.values() {
                if cur.expires_at_ms < min_exp {
                    min_exp = cur.expires_at_ms;
                }
            }
            let mut evicted_bytes: usize = 0;
            let mut did_evict: bool = false;
            map.retain(|_: &String, cur: &mut Arc<CacheEntry>| {
                if !did_evict && cur.expires_at_ms == min_exp {
                    evicted_bytes = cur.footprint_bytes;
                    did_evict = true;
                    false
                } else {
                    true
                }
            });
            return evicted_bytes;
        }
        let mut min_idx: usize = 0;
        let mut min_exp: u64 = small[0].2.expires_at_ms;
        let mut i: usize = 1;
        while i < small.len() {
            let exp: u64 = small[i].2.expires_at_ms;
            if exp < min_exp {
                min_exp = exp;
                min_idx = i;
            }
            i += 1;
        }
        small.swap_remove(min_idx).2.footprint_bytes
    }

    /// Purges all entries expired at `now_ms`, returning `(evicted_count, freed_bytes, min_live_expiry)`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current Unix millisecond timestamp.
    ///
    /// # Returns
    ///
    /// - `(usize, usize, u64)` - `(evicted_count, freed_bytes, next_min_expires_at_ms)`.
    pub(crate) fn purge_expired(&mut self, now_ms: u64) -> (usize, usize, u64) {
        let Self { small, large } = self;
        let mut evicted: usize = 0;
        let mut freed_bytes: usize = 0;
        let mut next_min: u64 = u64::MAX;
        if let Some(map) = large {
            map.retain(|_: &String, entry: &mut Arc<CacheEntry>| {
                if now_ms >= entry.expires_at_ms {
                    evicted += 1;
                    freed_bytes += entry.footprint_bytes;
                    false
                } else {
                    if entry.expires_at_ms < next_min {
                        next_min = entry.expires_at_ms;
                    }
                    true
                }
            });
            return (evicted, freed_bytes, next_min);
        }
        let mut idx: usize = 0;
        while idx < small.len() {
            if now_ms >= small[idx].2.expires_at_ms {
                let removed: (u64, String, Arc<CacheEntry>) = small.swap_remove(idx);
                evicted += 1;
                freed_bytes += removed.2.footprint_bytes;
            } else {
                let exp: u64 = small[idx].2.expires_at_ms;
                if exp < next_min {
                    next_min = exp;
                }
                idx += 1;
            }
        }
        (evicted, freed_bytes, next_min)
    }
}

/// Inherent implementation of [`ShardedMemoryCache`].
impl ShardedMemoryCache {
    /// Creates a 64-way sharded bounded [`ShardedMemoryCache`] governed by `config`.
    ///
    /// # Arguments
    ///
    /// - `CacheConfig` - TTL and memory cap configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready sharded cache.
    pub fn new(config: CacheConfig) -> Self {
        let shards: Box<[CacheShard; CACHE_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| CacheShard {
                map: RwLock::new(ShardTable::new()),
            }));
        let inflight: InFlightShardArray = Box::new(from_fn(|_: usize| {
            Mutex::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64())
        }));
        Self {
            inner: Arc::new(ShardedMemoryCacheInner {
                config,
                shards,
                inflight,
                counters: CacheCounters {
                    entry_count: AtomicUsize::new(0),
                    total_bytes: AtomicUsize::new(0),
                    min_expires_at_ms: AtomicU64::new(u64::MAX),
                    non_empty_shards: AtomicU64::new(0),
                },
            }),
        }
    }

    /// Returns the number of cached entries across all shards in `O(1)` time without locking.
    ///
    /// # Returns
    ///
    /// - `usize` - Entry count.
    #[inline(always)]
    pub fn len(&self) -> usize {
        let Self { inner } = self;
        inner.counters.entry_count.load(Ordering::Relaxed)
    }

    /// Reports whether the cache contains zero entries.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the estimated total byte usage across all shards in `O(1)` time.
    ///
    /// # Returns
    ///
    /// - `usize` - Approximate cached byte footprint.
    #[inline(always)]
    pub fn total_bytes(&self) -> usize {
        let Self { inner } = self;
        inner.counters.total_bytes.load(Ordering::Relaxed)
    }

    /// Evicts `key` from `shard` if it is still expired at `now_ms`, updating lock-free counters.
    ///
    /// # Arguments
    ///
    /// - `&CacheShard` - Target shard.
    /// - `&CacheCounters` - Shared cache counters.
    /// - `usize` - Target shard index (`0..CACHE_SHARD_COUNT`).
    /// - `&str` - Expired cache key.
    /// - `u64` - Observed Unix millisecond timestamp.
    #[inline]
    pub(crate) fn evict_expired_in_shard(
        shard: &CacheShard,
        counters: &CacheCounters,
        shard_idx: usize,
        key: &str,
        now_ms: u64,
    ) {
        let key_hash: u64 = cache_shard_hash(key).1;
        if let Ok(mut guard) = shard.map.write()
            && let Some(footprint) = guard
                .get(key, key_hash)
                .filter(|cur: &&Arc<CacheEntry>| now_ms >= cur.expires_at_ms)
                .map(|cur: &Arc<CacheEntry>| cur.footprint_bytes)
        {
            let _: Option<Arc<CacheEntry>> = guard.remove(key, key_hash);
            if guard.is_empty() {
                counters
                    .non_empty_shards
                    .fetch_and(!(1u64 << shard_idx), Ordering::Relaxed);
            }
            counters.entry_count.fetch_sub(1, Ordering::Relaxed);
            counters.total_bytes.fetch_sub(footprint, Ordering::Relaxed);
        }
    }

    /// Looks up a shared unexpired [`CacheEntry`] without cloning the cached headers or payload.
    ///
    /// Defers the wall-clock read until after a shard hit so misses incur zero timestamp overhead.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key.
    ///
    /// # Returns
    ///
    /// - `Option<(Arc<CacheEntry>, u64)>` - Shared cache entry paired with the observed timestamp when hit.
    #[inline]
    pub(crate) fn get_entry_sync(&self, key: &str) -> Option<(Arc<CacheEntry>, u64)> {
        let Self { inner } = self;
        let (idx, key_hash): (usize, u64) = cache_shard_hash(key);
        if (inner.counters.non_empty_shards.load(Ordering::Acquire) & (1u64 << idx)) == 0 {
            return None;
        }
        let shard: &CacheShard = &inner.shards[idx];
        let entry: Arc<CacheEntry> = {
            let guard: RwLockReadGuard<'_, ShardTable> = shard.map.read().ok()?;
            Arc::clone(guard.get(key, key_hash)?)
        };
        let now_ms: u64 = cache_now_ms();
        if now_ms < entry.expires_at_ms {
            return Some((entry, now_ms));
        }
        Self::evict_expired_in_shard(shard, &inner.counters, idx, key, now_ms);
        None
    }

    /// Synchronous read-fast lookup returning an unexpired [`CachedValue`].
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key.
    ///
    /// # Returns
    ///
    /// - `Option<CachedValue>` - Cached value when present and unexpired.
    #[inline]
    pub fn get_sync(&self, key: &str) -> Option<CachedValue> {
        let Self { inner } = self;
        let (idx, key_hash): (usize, u64) = cache_shard_hash(key);
        if (inner.counters.non_empty_shards.load(Ordering::Acquire) & (1u64 << idx)) == 0 {
            return None;
        }
        let shard: &CacheShard = &inner.shards[idx];
        let expired_now_ms: u64 = {
            let guard: RwLockReadGuard<'_, ShardTable> = shard.map.read().ok()?;
            let entry: &Arc<CacheEntry> = guard.get(key, key_hash)?;
            let now_ms: u64 = cache_now_ms();
            if now_ms < entry.expires_at_ms {
                return Some(entry.value.clone());
            }
            now_ms
        };
        Self::evict_expired_in_shard(shard, &inner.counters, idx, key, expired_now_ms);
        None
    }

    /// Synchronous insert from a borrowed key using a pre-captured timestamp to avoid a second clock read.
    ///
    /// # Arguments
    ///
    /// - `&str` - Borrowed cache key.
    /// - `CachedValue` - Value to store.
    /// - `u64` - TTL in milliseconds.
    /// - `u64` - Pre-captured Unix epoch millisecond timestamp.
    pub(crate) fn put_sync_ref_with_now(
        &self,
        key: &str,
        value: CachedValue,
        ttl_ms: u64,
        now_ms: u64,
    ) {
        self.put_sync_cow(Cow::Borrowed(key), value, ttl_ms, now_ms);
    }

    /// Synchronous insert enforcing entry-count and byte-budget caps via expired & oldest eviction.
    ///
    /// # Arguments
    ///
    /// - `String` - Cache key.
    /// - `CachedValue` - Value to store.
    /// - `u64` - TTL in milliseconds.
    pub fn put_sync(&self, key: String, value: CachedValue, ttl_ms: u64) {
        let now_ms: u64 = cache_now_ms();
        self.put_sync_cow(Cow::Owned(key), value, ttl_ms, now_ms);
    }

    /// Internal shared synchronous insert accepting borrowed or owned keys.
    ///
    /// # Arguments
    ///
    /// - `Cow<'_, str>` - Cache key.
    /// - `CachedValue` - Value to store.
    /// - `u64` - TTL in milliseconds.
    /// - `u64` - Observed Unix epoch millisecond timestamp.
    fn put_sync_cow(&self, key: Cow<'_, str>, value: CachedValue, ttl_ms: u64, now_ms: u64) {
        if ttl_ms == 0 {
            return;
        }
        let Self { inner } = self;
        let max_bytes: usize = inner.config.get_max_bytes();
        let max_entries: usize = inner.config.get_max_entries();
        let key_str: &str = key.as_ref();
        let footprint: usize = estimate_entry_bytes(key_str, &value);
        if footprint > max_bytes {
            return;
        }
        let expires_at_ms: u64 = now_ms.saturating_add(ttl_ms);
        if (inner.counters.entry_count.load(Ordering::Relaxed) >= max_entries
            || inner.counters.total_bytes.load(Ordering::Relaxed) + footprint > max_bytes)
            && now_ms >= inner.counters.min_expires_at_ms.load(Ordering::Relaxed)
        {
            let _: usize = self.purge_expired();
        }
        let (idx, key_hash): (usize, u64) = cache_shard_hash(key_str);
        let shard: &CacheShard = &inner.shards[idx];
        let mut map: RwLockWriteGuard<'_, ShardTable> = match shard.map.write() {
            Ok(guard) => guard,
            Err(_) => return,
        };
        if let Some(existing) = map.get_mut(key_str, key_hash) {
            let prev_footprint: usize = existing.footprint_bytes;
            let total_now: usize = inner.counters.total_bytes.load(Ordering::Relaxed);
            let projected_bytes: usize = total_now
                .saturating_sub(prev_footprint)
                .saturating_add(footprint);
            if projected_bytes <= max_bytes {
                if let Some(entry_mut) = Arc::get_mut(existing) {
                    entry_mut.value = value;
                    entry_mut.expires_at_ms = expires_at_ms;
                    entry_mut.footprint_bytes = footprint;
                    entry_mut.wire_cache = OnceLock::new();
                } else {
                    *existing = Arc::new(CacheEntry {
                        value,
                        expires_at_ms,
                        footprint_bytes: footprint,
                        wire_cache: OnceLock::new(),
                    });
                }
                if footprint >= prev_footprint {
                    inner
                        .counters
                        .total_bytes
                        .fetch_add(footprint - prev_footprint, Ordering::Relaxed);
                } else {
                    inner
                        .counters
                        .total_bytes
                        .fetch_sub(prev_footprint - footprint, Ordering::Relaxed);
                }
                inner
                    .counters
                    .min_expires_at_ms
                    .fetch_min(expires_at_ms, Ordering::Relaxed);
                return;
            }
            let _: Option<Arc<CacheEntry>> = map.remove(key_str, key_hash);
            if map.is_empty() {
                inner
                    .counters
                    .non_empty_shards
                    .fetch_and(!(1u64 << idx), Ordering::Relaxed);
            }
            inner.counters.entry_count.fetch_sub(1, Ordering::Relaxed);
            inner
                .counters
                .total_bytes
                .fetch_sub(prev_footprint, Ordering::Relaxed);
        }
        while (inner.counters.entry_count.load(Ordering::Relaxed) >= max_entries
            || inner.counters.total_bytes.load(Ordering::Relaxed) + footprint > max_bytes)
            && !map.is_empty()
        {
            let evicted_bytes: usize = map.evict_oldest();
            if map.is_empty() {
                inner
                    .counters
                    .non_empty_shards
                    .fetch_and(!(1u64 << idx), Ordering::Relaxed);
            }
            inner.counters.entry_count.fetch_sub(1, Ordering::Relaxed);
            inner
                .counters
                .total_bytes
                .fetch_sub(evicted_bytes, Ordering::Relaxed);
        }
        if inner.counters.entry_count.load(Ordering::Relaxed) >= max_entries
            || inner.counters.total_bytes.load(Ordering::Relaxed) + footprint > max_bytes
        {
            return;
        }
        let entry: Arc<CacheEntry> = Arc::new(CacheEntry {
            value,
            expires_at_ms,
            footprint_bytes: footprint,
            wire_cache: OnceLock::new(),
        });
        let was_empty: bool = map.is_empty();
        map.insert_new(key_hash, key.into_owned(), entry);
        if was_empty {
            inner
                .counters
                .non_empty_shards
                .fetch_or(1u64 << idx, Ordering::Release);
        }
        inner.counters.entry_count.fetch_add(1, Ordering::Relaxed);
        inner
            .counters
            .total_bytes
            .fetch_add(footprint, Ordering::Relaxed);
        inner
            .counters
            .min_expires_at_ms
            .fetch_min(expires_at_ms, Ordering::Relaxed);
    }

    /// Single-flight cache loader coalescing concurrent cache misses on `key` into one origin call.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cache key.
    /// - `u64` - Entry TTL in milliseconds when loaded.
    /// - `F` - Async origin loader invoked at most once across concurrent misses.
    ///
    /// # Returns
    ///
    /// - `Option<CachedValue>` - Cached or freshly loaded value.
    pub async fn get_or_load<F, Fut>(
        &self,
        key: &str,
        ttl_ms: u64,
        loader: F,
    ) -> Option<CachedValue>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Option<CachedValue>>,
    {
        if let Some(hit) = self.get_sync(key) {
            return Some(hit);
        }
        let Self { inner } = self;
        let idx: usize = cache_shard_index(key);
        let (slot, is_leader): (Arc<InFlightSlot>, bool) = {
            let Ok(mut guard) = inner.inflight[idx].lock() else {
                return loader().await;
            };
            if let Some(existing) = guard.get(key) {
                (Arc::clone(existing), false)
            } else {
                let created: Arc<InFlightSlot> = Arc::new(InFlightSlot {
                    notify: Notify::new(),
                    result: Mutex::new(None),
                });
                guard.insert(key.to_owned(), Arc::clone(&created));
                (created, true)
            }
        };
        if is_leader {
            let mut guard: CacheInFlightGuard<'_> = CacheInFlightGuard {
                inflight: &inner.inflight[idx],
                slot: &slot,
                key,
                completed: false,
            };
            let loaded: Option<CachedValue> = loader().await;
            if let Some(ref val) = loaded {
                self.put_sync(key.to_owned(), val.clone(), ttl_ms);
            }
            if let Ok(mut res_guard) = slot.result.lock() {
                *res_guard = Some(loaded.clone());
            }
            if let Ok(mut map_guard) = inner.inflight[idx].lock() {
                map_guard.remove(key);
            }
            slot.notify.notify_waiters();
            guard.completed = true;
            loaded
        } else {
            loop {
                let notified: Notified<'_> = slot.notify.notified();
                let outcome_opt: Option<Option<CachedValue>> = match slot.result.lock() {
                    Ok(res_guard) => res_guard.clone(),
                    Err(_) => return None,
                };
                if let Some(outcome) = outcome_opt {
                    return outcome;
                }
                notified.await;
            }
        }
    }
}

/// Releases an in-flight cache slot and wakes waiting followers if the leader is cancelled or panics.
impl Drop for CacheInFlightGuard<'_> {
    /// Publishes a `None` outcome, removes the key, and notifies waiters when dropped before completion.
    fn drop(&mut self) {
        let Self {
            inflight,
            slot,
            key,
            completed,
        } = self;
        if *completed {
            return;
        }
        *slot.result.lock().unwrap_or_else(PoisonError::into_inner) = Some(None);
        let _: Option<Arc<InFlightSlot>> = inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(*key);
        slot.notify.notify_waiters();
    }
}

/// Implements [`CacheStore`] for [`ShardedMemoryCache`].
impl CacheStore for ShardedMemoryCache {
    /// Looks up an unexpired [`CachedValue`] asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a str` - Cache key.
    ///
    /// # Returns
    ///
    /// - `CacheFuture<'a, Option<CachedValue>>` - Cached value if present and unexpired.
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<CachedValue>> {
        Box::pin(async move { self.get_sync(key) })
    }

    /// Inserts or replaces a [`CachedValue`] asynchronously.
    ///
    /// # Arguments
    ///
    /// - `String` - Cache key.
    /// - `CachedValue` - Value to cache.
    /// - `u64` - Entry TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `CacheFuture<'_, ()>` - Completion future.
    fn put(&self, key: String, value: CachedValue, ttl_ms: u64) -> CacheFuture<'_, ()> {
        self.put_sync(key, value, ttl_ms);
        Box::pin(async {})
    }

    /// Removes a cached key asynchronously.
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to self.
    /// - `&'a str` - Cache key to remove.
    ///
    /// # Returns
    ///
    /// - `CacheFuture<'a, bool>` - `true` if removed.
    fn remove<'a>(&'a self, key: &'a str) -> CacheFuture<'a, bool> {
        let Self { inner } = self;
        let (idx, key_hash): (usize, u64) = cache_shard_hash(key);
        let removed: bool = inner.shards[idx]
            .map
            .write()
            .ok()
            .and_then(|mut map: RwLockWriteGuard<'_, ShardTable>| {
                let removed_entry: Option<Arc<CacheEntry>> = map.remove(key, key_hash);
                if removed_entry.is_some() && map.is_empty() {
                    inner
                        .counters
                        .non_empty_shards
                        .fetch_and(!(1u64 << idx), Ordering::Relaxed);
                }
                removed_entry
            })
            .map(|entry: Arc<CacheEntry>| {
                inner.counters.entry_count.fetch_sub(1, Ordering::Relaxed);
                inner
                    .counters
                    .total_bytes
                    .fetch_sub(entry.footprint_bytes, Ordering::Relaxed);
                true
            })
            .unwrap_or(false);
        Box::pin(async move { removed })
    }

    /// Evicts expired entries across all active shards using the 64-bit non-empty bitmap.
    ///
    /// # Returns
    ///
    /// - `usize` - Number of expired entries removed.
    fn purge_expired(&self) -> usize {
        let Self { inner } = self;
        let mut active_mask: u64 = inner.counters.non_empty_shards.load(Ordering::Relaxed);
        if active_mask == 0 {
            return 0;
        }
        let now_ms: u64 = cache_now_ms();
        let _: u64 = inner
            .counters
            .min_expires_at_ms
            .swap(u64::MAX, Ordering::Relaxed);
        let mut next_min: u64 = u64::MAX;
        let mut evicted: usize = 0;
        let mut freed_bytes: usize = 0;
        while active_mask != 0 {
            let shard_idx: usize = active_mask.trailing_zeros() as usize;
            active_mask &= active_mask - 1;
            if let Ok(mut map) = inner.shards[shard_idx].map.write() {
                let (shard_evicted, shard_freed, shard_min): (usize, usize, u64) =
                    map.purge_expired(now_ms);
                evicted += shard_evicted;
                freed_bytes += shard_freed;
                if shard_min < next_min {
                    next_min = shard_min;
                }
                if map.is_empty() {
                    inner
                        .counters
                        .non_empty_shards
                        .fetch_and(!(1u64 << shard_idx), Ordering::Relaxed);
                }
            }
        }
        inner
            .counters
            .min_expires_at_ms
            .fetch_min(next_min, Ordering::Relaxed);
        if evicted > 0 {
            inner
                .counters
                .entry_count
                .fetch_sub(evicted, Ordering::Relaxed);
            inner
                .counters
                .total_bytes
                .fetch_sub(freed_bytes, Ordering::Relaxed);
        }
        evicted
    }
}

/// Inherent implementation of [`CachePlugin`].
impl CachePlugin {
    /// Builds a standalone [`CachePlugin`] backed by [`ShardedMemoryCache`].
    ///
    /// # Arguments
    ///
    /// - `CacheConfig` - HTTP cache policy and memory limits.
    ///
    /// # Returns
    ///
    /// - `Self` - Local cache plugin instance.
    pub(crate) fn new_local(config: CacheConfig) -> Self {
        let local: ShardedMemoryCache = ShardedMemoryCache::new(config.clone());
        let store: Arc<dyn CacheStore> = Arc::new(local.clone());
        Self {
            config,
            store,
            local_store: Some(local),
        }
    }

    /// Builds a standalone [`CachePlugin`] backed by a custom [`CacheStore`].
    ///
    /// # Arguments
    ///
    /// - `CacheConfig` - HTTP cache policy.
    /// - `Arc<dyn CacheStore>` - Pluggable cache backend.
    ///
    /// # Returns
    ///
    /// - `Self` - Custom-store cache plugin instance.
    pub(crate) fn new_with_store(config: CacheConfig, store: Arc<dyn CacheStore>) -> Self {
        Self {
            config,
            store,
            local_store: None,
        }
    }

    /// Initializes `slot` once with `config` and the default [`ShardedMemoryCache`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `CacheConfig` - HTTP cache policy and memory limits.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_in(slot: &OnceLock<Self>, config: CacheConfig) -> &Self {
        slot.get_or_init(|| Self::new_local(config))
    }

    /// Initializes `slot` once with `config` and a custom [`CacheStore`].
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `CacheConfig` - HTTP cache policy.
    /// - `Arc<dyn CacheStore>` - Pluggable cache backend.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin.
    pub(crate) fn init_with_store_in(
        slot: &OnceLock<Self>,
        config: CacheConfig,
        store: Arc<dyn CacheStore>,
    ) -> &Self {
        slot.get_or_init(|| Self::new_with_store(config, store))
    }

    /// Initializes the global [`CachePlugin`] once with `config` and the default [`ShardedMemoryCache`].
    ///
    /// # Arguments
    ///
    /// - `CacheConfig` - HTTP cache policy and memory limits.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init(config: CacheConfig) -> &'static Self {
        Self::init_in(&CACHE_PLUGIN, config)
    }

    /// Initializes the global [`CachePlugin`] once with `config` and a custom [`CacheStore`].
    ///
    /// # Arguments
    ///
    /// - `CacheConfig` - HTTP cache policy.
    /// - `Arc<dyn CacheStore>` - Pluggable cache backend.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin.
    pub fn init_with_store(config: CacheConfig, store: Arc<dyn CacheStore>) -> &'static Self {
        Self::init_with_store_in(&CACHE_PLUGIN, config, store)
    }

    /// Returns the initialized global [`CachePlugin`], if initialized.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        CACHE_PLUGIN.get()
    }

    /// Returns the active [`CacheConfig`].
    ///
    /// # Returns
    ///
    /// - `&CacheConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &CacheConfig {
        &self.config
    }

    /// Returns the active [`Arc<dyn CacheStore>`].
    ///
    /// # Returns
    ///
    /// - `&Arc<dyn CacheStore>` - Active backing store.
    #[inline(always)]
    pub fn get_store(&self) -> &Arc<dyn CacheStore> {
        &self.store
    }

    /// Returns the direct built-in [`ShardedMemoryCache`] when configured via [`CachePlugin::init`].
    ///
    /// # Returns
    ///
    /// - `Option<&ShardedMemoryCache>` - Direct in-memory cache handle, if available.
    #[inline(always)]
    pub(crate) fn get_local_store(&self) -> Option<&ShardedMemoryCache> {
        self.local_store.as_ref()
    }

    /// Transmits a resolved local [`CacheEntry`] using prebuilt HTTP/1.1 wire bytes when eligible.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active connection stream.
    /// - `&mut Context` - Active request/response context.
    /// - `&CacheEntry` - Resolved unexpired cache entry.
    /// - `u64` - Timestamp observed during lookup.
    /// - `bool` - `true` when the incoming request method was `HEAD`.
    #[inline]
    pub(crate) async fn send_cached_entry(
        &self,
        stream: &mut Stream,
        ctx: &mut Context,
        entry: &CacheEntry,
        now_ms: u64,
        is_head: bool,
    ) {
        let Self { config, .. } = self;
        let hit: &CachedValue = &entry.value;
        let emit_diag: bool = config.get_emit_diagnostic_headers();
        let can_fast_wire: bool = ctx.get_request().get_version().is_http1_1()
            && ctx.get_response().get_headers().is_empty();
        if can_fast_wire
            && let Some(wire_parts) = entry
                .wire_cache
                .get_or_init(|| build_cached_http11_wire(hit))
        {
            let is_not_modified: bool = wire_parts
                .etag
                .as_deref()
                .zip(request_header_back(ctx.get_request(), IF_NONE_MATCH))
                .is_some_and(|(cached_etag, inm): (&str, &str)| {
                    etag_matches_if_none_match(inm, cached_etag)
                });
            if !emit_diag {
                let raw_wire: &[u8] = if is_not_modified {
                    &wire_parts.wire_304_without_diag
                } else if is_head {
                    &wire_parts.without_diag_head
                } else {
                    &wire_parts.without_diag
                };
                let _: Result<(), ResponseError> = stream.try_send(raw_wire).await;
                return;
            }
            let age_secs: u64 = now_ms.saturating_sub(hit.get_stored_at_ms()) / MILLIS_PER_SECOND;
            let mut age_buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
            let age_bytes: &[u8] = format_u64_stack(age_secs, &mut age_buf).as_bytes();
            let prefix_slice: &[u8] = if is_not_modified {
                &wire_parts.wire_304_with_diag_prefix
            } else if is_head {
                &wire_parts.with_diag_head_prefix
            } else {
                &wire_parts.with_diag_prefix
            };
            let suffix_slice: &[u8] = if is_not_modified || is_head {
                CACHE_WIRE_HEADER_END
            } else {
                &wire_parts.with_diag_suffix
            };
            let prefix_len: usize = prefix_slice.len();
            let suffix_len: usize = suffix_slice.len();
            let total_len: usize = prefix_len + age_bytes.len() + suffix_len;
            if total_len <= CACHE_WIRE_FAST_STACK_CAP {
                let mut stack: MaybeUninit<[u8; CACHE_WIRE_FAST_STACK_CAP]> = MaybeUninit::uninit();
                let wire_slice: &[u8] = unsafe {
                    let dst: *mut u8 = stack.as_mut_ptr().cast::<u8>();
                    dst.copy_from_nonoverlapping(prefix_slice.as_ptr(), prefix_len);
                    dst.add(prefix_len)
                        .copy_from_nonoverlapping(age_bytes.as_ptr(), age_bytes.len());
                    dst.add(prefix_len + age_bytes.len())
                        .copy_from_nonoverlapping(suffix_slice.as_ptr(), suffix_len);
                    from_raw_parts(dst.cast_const(), total_len)
                };
                let _: Result<(), ResponseError> = stream.try_send(wire_slice).await;
            } else {
                let mut wire: Vec<u8> = Vec::with_capacity(total_len);
                wire.extend_from_slice(prefix_slice);
                wire.extend_from_slice(age_bytes);
                wire.extend_from_slice(suffix_slice);
                let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            }
            return;
        }
        let resp: &mut Response = ctx.get_mut_response();
        resp.set_status_code(hit.get_status_code());
        for (name, val) in hit.get_headers() {
            resp.set_header(name, val);
        }
        if emit_diag {
            let age_secs: u64 = now_ms.saturating_sub(hit.get_stored_at_ms()) / MILLIS_PER_SECOND;
            let mut age_buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
            let age_str: &str = format_u64_stack(age_secs, &mut age_buf);
            resp.set_header(HEADER_X_CACHE, X_CACHE_HIT)
                .set_header(AGE, age_str);
        }
        if is_head {
            resp.set_body(&[] as &[u8]);
        } else {
            resp.set_body(hit.get_body().as_slice());
        }
        let wire: Vec<u8> = resp.build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
    }
}

/// Inherent request-hook execution helpers for [`CacheRequestHook`].
impl CacheRequestHook {
    /// Executes the async cache-lookup request hook against a specific [`CachePlugin`].
    ///
    /// # Arguments
    ///
    /// - `&CachePlugin` - Target cache plugin.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on cache hit; `Status::Continue` on miss or bypass.
    pub(crate) async fn handle_with(
        plugin: &CachePlugin,
        stream: &mut Stream,
        ctx: &mut Context,
    ) -> Status {
        if let Some(stashed) = take_stashed_cache_hit(ctx) {
            plugin
                .send_cached_entry(stream, ctx, &stashed.entry, stashed.now_ms, stashed.is_head)
                .await;
            return Status::Reject;
        }
        let req: &Request = ctx.get_request();
        let is_get: bool = req.get_method().is_get();
        let is_head: bool = !is_get && req.get_method().is_head();
        if !is_get && !is_head {
            return Status::Continue;
        }
        let config: &CacheConfig = plugin.get_config();
        let bypass: bool = should_bypass_request_cache(req, config.get_bypass_authenticated());
        if bypass {
            if config.get_emit_diagnostic_headers() {
                ctx.get_mut_response()
                    .set_header(HEADER_X_CACHE, X_CACHE_BYPASS);
            }
            return Status::Continue;
        }
        if let Some(local) = plugin.get_local_store() {
            let mut key_stack: MaybeUninit<[u8; CACHE_KEY_STACK_CAP]> = MaybeUninit::uninit();
            let mut key_stack_len: usize = 0;
            let mut key_owned: Option<String> = None;
            let hit_opt: Option<(Arc<CacheEntry>, u64)> = {
                let key_cow: Cow<'_, str> = build_http_cache_key_cow(ctx);
                if let Some(found) = local.get_entry_sync(&key_cow) {
                    Some(found)
                } else {
                    match key_cow {
                        Cow::Borrowed(borrowed) if borrowed.len() <= CACHE_KEY_STACK_CAP => {
                            let bytes: &[u8] = borrowed.as_bytes();
                            key_stack_len = bytes.len();
                            unsafe {
                                key_stack
                                    .as_mut_ptr()
                                    .cast::<u8>()
                                    .copy_from_nonoverlapping(bytes.as_ptr(), key_stack_len);
                            }
                        }
                        other => {
                            key_owned = Some(other.into_owned());
                        }
                    }
                    None
                }
            };
            if let Some((entry, now_ms)) = hit_opt {
                plugin
                    .send_cached_entry(stream, ctx, &entry, now_ms, is_head)
                    .await;
                return Status::Reject;
            }
            if let Some(owned) = key_owned {
                put_cache_key(ctx, Cow::Owned(owned));
            } else {
                let stack_str: &str = unsafe {
                    from_utf8_unchecked(from_raw_parts(
                        key_stack.as_ptr().cast::<u8>(),
                        key_stack_len,
                    ))
                };
                put_cache_key(ctx, Cow::Borrowed(stack_str));
            }
            return Status::Continue;
        }
        let mut key: String = build_http_cache_key_cow(ctx).into_owned();
        if let Some(hit) = plugin.get_store().get(&key).await {
            let resp: &mut Response = ctx.get_mut_response();
            resp.set_status_code(hit.get_status_code());
            for (name, val) in hit.get_headers() {
                resp.set_header(name, val);
            }
            if config.get_emit_diagnostic_headers() {
                let age_secs: u64 = hit.age_secs();
                let mut age_buf: MaybeUninit<[u8; AGE_STACK_BUF_LEN]> = MaybeUninit::uninit();
                let age_str: &str = format_u64_stack(age_secs, &mut age_buf);
                resp.set_header(HEADER_X_CACHE, X_CACHE_HIT)
                    .set_header(AGE, age_str);
            }
            if is_head {
                resp.set_body(&[] as &[u8]);
            } else {
                resp.set_body(hit.get_body().as_slice());
            }
            let wire: Vec<u8> = resp.build();
            let _: Result<(), ResponseError> = stream.try_send(&wire).await;
            return Status::Reject;
        }
        put_cache_key(ctx, Cow::Owned(take_string(&mut key)));
        Status::Continue
    }

    /// Executes the synchronous request-hook fast path against a specific [`CachePlugin`].
    ///
    /// # Arguments
    ///
    /// - `&CachePlugin` - Target cache plugin.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` on hit/async store.
    #[inline(always)]
    pub(crate) fn try_handle_sync_with(plugin: &CachePlugin, ctx: &mut Context) -> Option<Status> {
        let req: &Request = ctx.get_request();
        let is_get: bool = req.get_method().is_get();
        let is_head: bool = !is_get && req.get_method().is_head();
        if !is_get && !is_head {
            return Some(Status::Continue);
        }
        let config: &CacheConfig = plugin.get_config();
        let bypass: bool = should_bypass_request_cache(req, config.get_bypass_authenticated());
        if bypass {
            if config.get_emit_diagnostic_headers() {
                upsert_response_header_fast(ctx.get_mut_response(), HEADER_X_CACHE, X_CACHE_BYPASS);
            }
            return Some(Status::Continue);
        }
        if let Some(local) = plugin.get_local_store() {
            let mut key_stack: MaybeUninit<[u8; CACHE_KEY_STACK_CAP]> = MaybeUninit::uninit();
            let mut key_stack_len: usize = 0;
            let mut key_owned: Option<String> = None;
            let hit_opt: Option<(Arc<CacheEntry>, u64)> = {
                let key_cow: Cow<'_, str> = build_http_cache_key_cow(ctx);
                if let Some(found) = local.get_entry_sync(&key_cow) {
                    Some(found)
                } else {
                    match key_cow {
                        Cow::Borrowed(borrowed) if borrowed.len() <= CACHE_KEY_STACK_CAP => {
                            let bytes: &[u8] = borrowed.as_bytes();
                            key_stack_len = bytes.len();
                            unsafe {
                                key_stack
                                    .as_mut_ptr()
                                    .cast::<u8>()
                                    .copy_from_nonoverlapping(bytes.as_ptr(), key_stack_len);
                            }
                        }
                        other => {
                            key_owned = Some(other.into_owned());
                        }
                    }
                    None
                }
            };
            if let Some((entry, now_ms)) = hit_opt {
                stash_cache_hit(
                    ctx,
                    StashedCacheHit {
                        entry,
                        now_ms,
                        is_head,
                    },
                );
                return None;
            }
            if let Some(owned) = key_owned {
                put_cache_key(ctx, Cow::Owned(owned));
            } else {
                let stack_str: &str = unsafe {
                    from_utf8_unchecked(from_raw_parts(
                        key_stack.as_ptr().cast::<u8>(),
                        key_stack_len,
                    ))
                };
                put_cache_key(ctx, Cow::Borrowed(stack_str));
            }
            return Some(Status::Continue);
        }
        None
    }
}

/// Implements [`ServerHook`] for [`CacheRequestHook`].
impl ServerHook for CacheRequestHook {
    /// Constructs a per-request [`CacheRequestHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Serves cached `GET`/`HEAD` responses directly on cache hit, or records cache key for [`CacheResponseHook`].
    ///
    /// Consumes any [`StashedCacheHit`] resolved in [`CacheRequestHook::try_handle_sync`] to avoid
    /// repeating cache key derivation, shard locking, and expiry checks on the hit path.
    ///
    /// # Arguments
    ///
    /// - `Self` - Hook instance.
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Status` - `Status::Reject` on cache hit; `Status::Continue` on miss or bypass.
    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let Some(plugin) = CachePlugin::get() else {
            return Status::Continue;
        };
        Self::handle_with(plugin, stream, ctx).await
    }

    /// Synchronous fast path avoiding future construction on bypasses/misses and stashing local cache hits.
    ///
    /// On a local cache hit, stashes the resolved `Arc<CacheEntry>` in `ctx` before returning `None`
    /// so [`CacheRequestHook::handle`] writes the prebuilt wire directly with zero second lookup.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` on hit/async store.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CachePlugin::get() else {
            return Some(Status::Continue);
        };
        Self::try_handle_sync_with(plugin, ctx)
    }
}

/// Inherent response-hook execution helpers for [`CacheResponseHook`].
impl CacheResponseHook {
    /// Executes the async response-caching hook against a specific [`CachePlugin`].
    ///
    /// # Arguments
    ///
    /// - `&CachePlugin` - Target cache plugin.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Status` - Always `Status::Continue`.
    pub(crate) async fn handle_with(plugin: &CachePlugin, ctx: &mut Context) -> Status {
        let Some(key) = take_cache_key(ctx) else {
            return Status::Continue;
        };
        let config: &CacheConfig = plugin.get_config();
        let resp: &Response = ctx.get_response();
        let status: usize = resp.get_status_code();
        let body_len: usize = resp.get_body().len();
        let (cc_header, vary_star, has_x_cache): (Option<&str>, bool, bool) =
            scan_response_cache_headers(resp);
        if status == HttpStatus::Ok.code() && body_len <= config.get_max_entry_bytes() {
            let (cc_ok, ttl_override): (bool, Option<u64>) = parse_cache_control(cc_header);
            if cc_ok && !vary_star {
                let ttl_ms: u64 = ttl_override.unwrap_or(config.get_default_ttl_ms());
                if ttl_ms > 0 {
                    let mut headers: Vec<(String, String)> =
                        Vec::with_capacity(resp.get_headers().len());
                    for (name, values) in resp.get_headers() {
                        let is_x_cache: bool = name.len() == HEADER_X_CACHE.len()
                            && name.eq_ignore_ascii_case(HEADER_X_CACHE);
                        let is_age: bool =
                            name.len() == AGE.len() && name.eq_ignore_ascii_case(AGE);
                        if !is_x_cache
                            && !is_age
                            && let Some(last) = values.back()
                        {
                            headers.push((name.clone(), last.clone()));
                        }
                    }
                    let cached: CachedValue =
                        CachedValue::new(status, headers, resp.get_body().clone());
                    if let Some(local) = plugin.get_local_store() {
                        local.put_sync(key, cached, ttl_ms);
                    } else {
                        plugin.get_store().put(key, cached, ttl_ms).await;
                    }
                }
            }
        }
        if config.get_emit_diagnostic_headers() && !has_x_cache {
            ctx.get_mut_response()
                .set_header(HEADER_X_CACHE, X_CACHE_MISS);
        }
        Status::Continue
    }

    /// Executes the synchronous response-caching fast path against a specific [`CachePlugin`].
    ///
    /// # Arguments
    ///
    /// - `&CachePlugin` - Target cache plugin.
    /// - `&mut Context` - Request/response context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` for async stores.
    #[inline(always)]
    pub(crate) fn try_handle_sync_with(plugin: &CachePlugin, ctx: &mut Context) -> Option<Status> {
        if ctx.get_attributes().is_empty() {
            return Some(Status::Continue);
        }
        let local: &ShardedMemoryCache = plugin.get_local_store()?;
        let config: &CacheConfig = plugin.get_config();
        let has_x_cache: bool = {
            let Some(key_ref) = deactivate_and_borrow_cache_key(ctx) else {
                return Some(Status::Continue);
            };
            let key_ptr: *const u8 = key_ref.as_ptr();
            let key_len: usize = key_ref.len();
            let resp: &Response = ctx.get_response();
            let status: usize = resp.get_status_code();
            let body_len: usize = resp.get_body().len();
            let (cc_header, vary_star, has_x_cache): (Option<&str>, bool, bool) =
                scan_response_cache_headers(resp);
            if status == HttpStatus::Ok.code() && body_len <= config.get_max_entry_bytes() {
                let (cc_ok, ttl_override): (bool, Option<u64>) = parse_cache_control(cc_header);
                if cc_ok && !vary_star {
                    let ttl_ms: u64 = ttl_override.unwrap_or(config.get_default_ttl_ms());
                    if ttl_ms > 0 {
                        let mut headers: Vec<(String, String)> =
                            Vec::with_capacity(resp.get_headers().len());
                        for (name, values) in resp.get_headers() {
                            let is_x_cache: bool = name.len() == HEADER_X_CACHE.len()
                                && name.eq_ignore_ascii_case(HEADER_X_CACHE);
                            let is_age: bool =
                                name.len() == AGE.len() && name.eq_ignore_ascii_case(AGE);
                            if !is_x_cache
                                && !is_age
                                && let Some(last) = values.back()
                            {
                                headers.push((name.clone(), last.clone()));
                            }
                        }
                        let now_ms: u64 = cache_now_ms();
                        let cached: CachedValue = CachedValue::new_with_timestamp(
                            status,
                            headers,
                            resp.get_body().clone(),
                            now_ms,
                        );
                        // SAFETY: `ctx` attributes are not mutated while `resp` is borrowed; `key_ptr..key_len` points into the live `CacheKeySlot::key`.
                        let key_slice: &str =
                            unsafe { from_utf8_unchecked(from_raw_parts(key_ptr, key_len)) };
                        local.put_sync_ref_with_now(key_slice, cached, ttl_ms, now_ms);
                    }
                }
            }
            has_x_cache
        };
        if config.get_emit_diagnostic_headers() && !has_x_cache {
            upsert_response_header_fast(ctx.get_mut_response(), HEADER_X_CACHE, X_CACHE_MISS);
        }
        Some(Status::Continue)
    }
}

/// Implements [`ServerHook`] for [`CacheResponseHook`].
impl ServerHook for CacheResponseHook {
    /// Constructs a per-response [`CacheResponseHook`].
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Self` - Hook instance.
    #[inline(always)]
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    /// Stores eligible `200 OK` responses into [`CachePlugin`]'s backing store and emits `X-Cache: MISS`.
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
        let Some(plugin) = CachePlugin::get() else {
            return Status::Continue;
        };
        Self::handle_with(plugin, ctx).await
    }

    /// Synchronous fast path for unconfigured, unkeyed, or local-store cache fills.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Connection stream.
    /// - `&mut Context` - Request context.
    ///
    /// # Returns
    ///
    /// - `Option<Status>` - `Some(Status::Continue)` when handled synchronously, or `None` for async stores.
    #[inline(always)]
    fn try_handle_sync(_stream: &mut Stream, ctx: &mut Context) -> Option<Status> {
        let Some(plugin) = CachePlugin::get() else {
            return Some(Status::Continue);
        };
        Self::try_handle_sync_with(plugin, ctx)
    }
}
