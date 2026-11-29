use super::*;

/// Zero-allocation hash map used inside each SSE topic shard.
pub(crate) type SseShardMap = HashMap<String, Arc<TopicState>, BuildHasherDefault<FxHasher>>;

/// Replay buffer storing sequence-ordered shared SSE events.
pub(crate) type SseReplayQueue = VecDeque<(u64, Arc<SharedSseEvent>)>;
