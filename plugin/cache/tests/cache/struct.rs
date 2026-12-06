use super::*;

pub(super) struct MockCacheStore {
    pub(super) entries: Mutex<HashMapXxHash3_64<String, CachedValue>>,
}
