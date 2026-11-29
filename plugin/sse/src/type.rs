use super::*;

/// Zero-allocation hash map used inside each SSE topic shard.
pub(crate) type SseShardMap = HashMap<String, Arc<TopicState>, BuildHasherDefault<FxHasher>>;

/// Fixed-size 64-way cache-aligned sharded SSE topic registry array.
pub(crate) type SseShardArray = Box<[SseShard; SSE_SHARD_COUNT]>;

/// Bounded per-topic replay ring storing `(sequence_id, shared_event)` pairs.
pub(crate) type SseReplayQueue = VecDeque<(u64, Arc<SharedSseEvent>)>;
