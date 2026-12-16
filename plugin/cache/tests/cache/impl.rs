use super::*;

impl Default for MockCacheStore {
    fn default() -> Self {
        Self {
            entries: Mutex::new(HashMapXxHash3_64Factory::hash_map_xx_hash3_64()),
        }
    }
}

impl CacheStore for MockCacheStore {
    fn get<'a>(&'a self, key: &'a str) -> CacheFuture<'a, Option<CachedValue>> {
        let value: Option<CachedValue> = self.entries.lock().ok().and_then(
            |map: MutexGuard<'_, HashMapXxHash3_64<String, CachedValue>>| map.get(key).cloned(),
        );
        Box::pin(async move { value })
    }

    fn put(&self, key: String, value: CachedValue, _: u64) -> CacheFuture<'_, ()> {
        if let Ok(mut map) = self.entries.lock() {
            let _: Option<CachedValue> = map.insert(key, value);
        }
        Box::pin(async {})
    }

    fn remove<'a>(&'a self, key: &'a str) -> CacheFuture<'a, bool> {
        let removed: bool = self
            .entries
            .lock()
            .ok()
            .and_then(
                |mut map: MutexGuard<'_, HashMapXxHash3_64<String, CachedValue>>| map.remove(key),
            )
            .is_some();
        Box::pin(async move { removed })
    }
}
