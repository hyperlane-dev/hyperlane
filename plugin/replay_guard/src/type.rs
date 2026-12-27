use super::*;

/// Pair of frozen HTTP/1.1 full and `HEAD`-only rejection wire buffers.
pub(crate) type FrozenWirePair = (Vec<u8>, Vec<u8>);

/// Compiled exact-path exclusion storage (linear small slice + optional overflow hash set).
pub(crate) type CompiledExcludedPaths = (Box<[Box<str>]>, Option<HashSetXxHash3_64<String>>);

/// Replay table insertion outcome `(is_replay, evicted_live_entry)`.
pub(crate) type ShardInsertOutcome = (bool, bool);
