use super::*;

/// Fast zero-allocation internal hash map keyed by path strings.
pub(crate) type FxHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FxHasher>>;
