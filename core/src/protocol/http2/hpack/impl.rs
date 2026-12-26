use super::*;

/// Inherent implementation of [`HpackDynamicTable`].
impl HpackDynamicTable {
    /// Creates an empty HPACK dynamic table bounded by `max_size`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum dynamic table capacity in bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - The initialized dynamic table.
    pub(crate) fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            free_pool: Vec::new(),
            size: 0,
            max_size,
            protocol_max_size: max_size,
            name_scratch: Vec::new(),
            val_scratch: Vec::new(),
        }
    }

    /// Returns the number of entries currently stored in the dynamic table.
    ///
    /// # Returns
    ///
    /// - `usize` - Active dynamic entry count.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        let Self { entries, .. } = self;
        entries.len()
    }

    /// Returns the current RFC 7541 §4.1 accounting size in bytes.
    ///
    /// # Returns
    ///
    /// - `usize` - Dynamic table byte size.
    #[cfg(test)]
    pub(crate) fn byte_size(&self) -> usize {
        let Self { size, .. } = self;
        *size
    }

    /// Resolves a 1-based HPACK index into the static or dynamic table.
    ///
    /// # Arguments
    ///
    /// - `usize` - 1-based HPACK field index (`1..=61` static, `62..` dynamic).
    ///
    /// # Returns
    ///
    /// - `Option<(&str, &str)>` - The `(name, value)` pair, or `None` when out of bounds.
    #[inline(always)]
    pub(crate) fn get(&self, index: usize) -> Option<(&str, &str)> {
        if index == 0 {
            return None;
        }
        if index <= HPACK_STATIC_LEN {
            return Some(HPACK_STATIC_TABLE[index - 1]);
        }
        let Self { entries, .. } = self;
        let dyn_idx: usize = index - HPACK_STATIC_LEN - 1;
        entries
            .get(dyn_idx)
            .map(|entry: &(String, String)| (entry.0.as_str(), entry.1.as_str()))
    }

    /// Recycles an evicted `(String, String)` pair into the connection-local free pool.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<(String, String)>` - Connection-local free pool.
    /// - `(String, String)` - Evicted entry to retain when within capacity bounds.
    #[inline(always)]
    fn recycle_entry(free_pool: &mut Vec<(String, String)>, entry: (String, String)) {
        if free_pool.len() < HPACK_FREE_POOL_CAP
            && entry.0.capacity() <= MAX_POOLED_STRING_CAPACITY
            && entry.1.capacity() <= MAX_POOLED_STRING_CAPACITY
        {
            free_pool.push(entry);
        }
    }

    /// Evicts oldest dynamic entries until `size <= target_size`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum desired byte size after eviction.
    #[inline(always)]
    fn evict_to(&mut self, target_size: usize) {
        let Self {
            entries,
            free_pool,
            size,
            ..
        } = self;
        let mut keep: usize = entries.len();
        while *size > target_size {
            keep -= 1;
            let entry: &(String, String) = &entries[keep];
            let entry_bytes: usize = entry.0.len() + entry.1.len() + HPACK_ENTRY_OVERHEAD;
            *size = size.saturating_sub(entry_bytes);
        }
        for evicted in entries.drain(keep..) {
            Self::recycle_entry(free_pool, evicted);
        }
    }

    /// Applies an RFC 7541 §6.3 dynamic table size update instruction.
    ///
    /// # Arguments
    ///
    /// - `usize` - Requested new maximum dynamic table size.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when within `protocol_max_size`, or `false` on compression error.
    #[inline(always)]
    pub(crate) fn update_max_size(&mut self, new_max: usize) -> bool {
        let protocol_limit: usize = {
            let Self {
                protocol_max_size, ..
            } = self;
            *protocol_max_size
        };
        if new_max > protocol_limit {
            return false;
        }
        {
            let Self { max_size, .. } = self;
            *max_size = new_max;
        }
        self.evict_to(new_max);
        true
    }

    /// Inserts a validated `(name, value)` pair at the front of the dynamic table (RFC 7541 §4.4).
    ///
    /// # Arguments
    ///
    /// - `&str` - Lowercase header name.
    /// - `&str` - Validated header value.
    #[inline(always)]
    pub(crate) fn insert(&mut self, name: &str, value: &str) {
        let entry_size: usize = name
            .len()
            .saturating_add(value.len())
            .saturating_add(HPACK_ENTRY_OVERHEAD);
        let limit: usize = {
            let Self { max_size, .. } = self;
            *max_size
        };
        if entry_size > limit {
            self.evict_to(0);
            return;
        }
        let target: usize = limit - entry_size;
        self.evict_to(target);
        let Self {
            entries,
            free_pool,
            size,
            ..
        } = self;
        let (mut key_buf, mut val_buf): (String, String) = free_pool
            .pop()
            .unwrap_or_else(|| (String::new(), String::new()));
        key_buf.clear();
        key_buf.push_str(name);
        val_buf.clear();
        val_buf.push_str(value);
        entries.push_front((key_buf, val_buf));
        *size += entry_size;
    }
}
