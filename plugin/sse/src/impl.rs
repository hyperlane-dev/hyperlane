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

/// Formatting / debug-printing for [`SseError`].
impl Display for SseError {
    /// Formats the [`SseError`] via the supplied formatter.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - The formatter receiving the formatted output.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - A `fmt::Result` value.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::TopicLimitReached => f.write_str(ERR_TOPIC_LIMIT),
            Self::ChannelClosed => f.write_str(ERR_CHANNEL_CLOSED),
            Self::Lagged(skipped) => write!(f, "SSE subscriber lagged by {skipped} events"),
            Self::Transport(msg) => f.write_str(msg),
        }
    }
}

/// Implements [`Error`] for [`SseError`].
impl Error for SseError {}

/// Default construction for [`SseConfig`].
impl Default for SseConfig {
    /// Constructs a default [`SseConfig`] value.
    fn default() -> Self {
        Self {
            heartbeat_ms: DEFAULT_SSE_HEARTBEAT_MS,
            retry_ms: DEFAULT_SSE_RETRY_MS,
            replay_capacity: DEFAULT_SSE_REPLAY_CAPACITY,
            channel_capacity: DEFAULT_SSE_CHANNEL_CAPACITY,
            max_topics: DEFAULT_SSE_MAX_TOPICS,
        }
    }
}

/// Inherent implementation of [`SseConfig`].
impl SseConfig {
    /// Sets the heartbeat comment interval in milliseconds (`0` disables heartbeats).
    ///
    /// # Arguments
    ///
    /// - `u64` - Heartbeat interval in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_heartbeat_ms(mut self, heartbeat_ms: u64) -> Self {
        self.set_heartbeat_ms(heartbeat_ms);
        self
    }

    /// Sets the client reconnect retry hint in milliseconds (`0` omits `retry:`).
    ///
    /// # Arguments
    ///
    /// - `u64` - Reconnect hint in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_retry_ms(mut self, retry_ms: u64) -> Self {
        self.set_retry_ms(retry_ms);
        self
    }

    /// Sets the bounded per-topic replay buffer capacity for `Last-Event-ID`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of recent events retained per topic (`0` disables replay).
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_replay_capacity(mut self, replay_capacity: usize) -> Self {
        self.set_replay_capacity(replay_capacity);
        self
    }

    /// Sets the per-topic broadcast channel buffer capacity.
    ///
    /// # Arguments
    ///
    /// - `usize` - Broadcast ring size per topic.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_channel_capacity(mut self, channel_capacity: usize) -> Self {
        self.set_channel_capacity(channel_capacity);
        self
    }

    /// Sets the maximum number of concurrent distinct topics tracked by an [`SseHub`].
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum topic cap.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_topics(mut self, max_topics: usize) -> Self {
        self.set_max_topics(max_topics);
        self
    }
}

/// Inherent implementation of [`SseEvent`].
impl SseEvent {
    /// Creates a new SSE event carrying `data`.
    ///
    /// # Arguments
    ///
    /// - `D` - Payload text convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Event with empty metadata and the provided payload.
    pub fn new<D>(data: D) -> Self
    where
        D: Into<String>,
    {
        Self {
            id: None,
            event: None,
            data: data.into(),
            retry: None,
            comment: None,
        }
    }

    /// Creates a comment-only SSE keep-alive frame (`: <comment>\n\n`).
    ///
    /// # Arguments
    ///
    /// - `C` - Comment text convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Comment-only SSE event.
    pub fn comment_only<C>(comment: C) -> Self
    where
        C: Into<String>,
    {
        Self {
            id: None,
            event: None,
            data: String::new(),
            retry: None,
            comment: Some(comment.into()),
        }
    }

    /// Attaches an `id:` field to this event.
    ///
    /// # Arguments
    ///
    /// - `I` - Identifier text convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated event.
    pub fn with_id<I>(mut self, id: I) -> Self
    where
        I: Into<String>,
    {
        self.set_id(Some(id.into()));
        self
    }

    /// Attaches an `event:` type field to this event.
    ///
    /// # Arguments
    ///
    /// - `E` - Event type convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated event.
    pub fn with_event<E>(mut self, event: E) -> Self
    where
        E: Into<String>,
    {
        self.set_event(Some(event.into()));
        self
    }

    /// Attaches a `retry:` millisecond reconnection hint to this event.
    ///
    /// # Arguments
    ///
    /// - `u64` - Reconnect delay in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated event.
    pub fn with_retry(mut self, retry_ms: u64) -> Self {
        self.set_retry(Some(retry_ms));
        self
    }

    /// Encodes this event directly into `out` using SWAR line-break scanning with zero intermediate allocations.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Reusable wire buffer (cleared before writing).
    #[inline]
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let Self {
            id,
            event,
            data,
            retry,
            comment,
        } = self;
        out.clear();
        let est: usize = data.len()
            + id.as_ref().map_or(0, |s: &String| s.len() + 6)
            + event.as_ref().map_or(0, |s: &String| s.len() + 8)
            + comment.as_ref().map_or(0, |s: &String| s.len() + 4)
            + if retry.is_some() { 28 } else { 0 }
            + 16;
        out.reserve(est);
        if let Some(comment_text) = comment.as_deref() {
            out.extend_from_slice(SSE_COMMENT_PREFIX.as_bytes());
            write_sanitized_sse_bytes(comment_text, out);
            out.push(BYTE_LF);
        }
        if let Some(id_text) = id.as_deref() {
            out.extend_from_slice(SSE_FIELD_ID.as_bytes());
            write_sanitized_sse_bytes(id_text, out);
            out.push(BYTE_LF);
        }
        if let Some(event_text) = event.as_deref() {
            out.extend_from_slice(SSE_FIELD_EVENT.as_bytes());
            write_sanitized_sse_bytes(event_text, out);
            out.push(BYTE_LF);
        }
        if let Some(retry_ms) = *retry {
            out.extend_from_slice(SSE_FIELD_RETRY.as_bytes());
            write_u64_decimal(retry_ms, out);
            out.push(BYTE_LF);
        }
        let has_data: bool = !data.is_empty() || comment.is_none();
        if has_data {
            let mut rest: &[u8] = data.as_bytes();
            let data_prefix: &[u8] = SSE_FIELD_DATA.as_bytes();
            loop {
                match find_line_break(rest) {
                    None => {
                        out.extend_from_slice(data_prefix);
                        out.extend_from_slice(rest);
                        out.push(BYTE_LF);
                        break;
                    }
                    Some(pos) => {
                        out.extend_from_slice(data_prefix);
                        out.extend_from_slice(&rest[..pos]);
                        out.push(BYTE_LF);
                        let advance: usize = if rest[pos] == BYTE_CR
                            && pos + 1 < rest.len()
                            && rest[pos + 1] == BYTE_LF
                        {
                            pos + 2
                        } else {
                            pos + 1
                        };
                        rest = &rest[advance..];
                    }
                }
            }
        }
        out.push(BYTE_LF);
    }

    /// Encodes this event directly into fixed stack buffer `buf` with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8; SSE_EVENT_STACK_CAP]` - Stack wire output buffer.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Total wire bytes written when the frame fits in `buf`.
    #[inline]
    pub(crate) fn encode_into_stack(&self, buf: &mut [u8; SSE_EVENT_STACK_CAP]) -> Option<usize> {
        let Self {
            id,
            event,
            data,
            retry,
            comment,
        } = self;
        let mut pos: usize = 0;
        if let Some(comment_text) = comment.as_deref() {
            let pfx: &[u8] = SSE_COMMENT_PREFIX.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos..pos + pfx.len()].copy_from_slice(pfx);
            pos = write_sanitized_sse_slice(comment_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos] = BYTE_LF;
            pos += 1;
        }
        if let Some(id_text) = id.as_deref() {
            let pfx: &[u8] = SSE_FIELD_ID.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos..pos + pfx.len()].copy_from_slice(pfx);
            pos = write_sanitized_sse_slice(id_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos] = BYTE_LF;
            pos += 1;
        }
        if let Some(event_text) = event.as_deref() {
            let pfx: &[u8] = SSE_FIELD_EVENT.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos..pos + pfx.len()].copy_from_slice(pfx);
            pos = write_sanitized_sse_slice(event_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos] = BYTE_LF;
            pos += 1;
        }
        if let Some(retry_ms) = *retry {
            let pfx: &[u8] = SSE_FIELD_RETRY.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos..pos + pfx.len()].copy_from_slice(pfx);
            pos = write_u64_decimal_slice(retry_ms, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos] = BYTE_LF;
            pos += 1;
        }
        let has_data: bool = !data.is_empty() || comment.is_none();
        if has_data {
            let mut rest: &[u8] = data.as_bytes();
            let pfx: &[u8] = SSE_FIELD_DATA.as_bytes();
            loop {
                match find_line_break(rest) {
                    None => {
                        let next: usize = pos + pfx.len() + rest.len() + 1;
                        if next >= SSE_EVENT_STACK_CAP {
                            return None;
                        }
                        buf[pos..pos + pfx.len()].copy_from_slice(pfx);
                        let d_start: usize = pos + pfx.len();
                        buf[d_start..d_start + rest.len()].copy_from_slice(rest);
                        buf[next - 1] = BYTE_LF;
                        pos = next;
                        break;
                    }
                    Some(lb) => {
                        let next: usize = pos + pfx.len() + lb + 1;
                        if next >= SSE_EVENT_STACK_CAP {
                            return None;
                        }
                        buf[pos..pos + pfx.len()].copy_from_slice(pfx);
                        let d_start: usize = pos + pfx.len();
                        buf[d_start..d_start + lb].copy_from_slice(&rest[..lb]);
                        buf[next - 1] = BYTE_LF;
                        pos = next;
                        let advance: usize = if rest[lb] == BYTE_CR
                            && lb + 1 < rest.len()
                            && rest[lb + 1] == BYTE_LF
                        {
                            lb + 2
                        } else {
                            lb + 1
                        };
                        rest = &rest[advance..];
                    }
                }
            }
        }
        if pos >= SSE_EVENT_STACK_CAP {
            return None;
        }
        buf[pos] = BYTE_LF;
        Some(pos + 1)
    }

    /// Encodes this event into WHATWG EventSource wire bytes with CRLF injection sanitization.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Complete SSE frame terminated by `\n\n`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(self.get_data().len() + 64);
        self.encode_into(&mut out);
        out
    }
}

/// Inherent implementation of [`SharedSseEvent`].
impl SharedSseEvent {
    /// Wraps `event` for zero-copy fan-out across replay rings and broadcast subscribers.
    ///
    /// # Arguments
    ///
    /// - `SseEvent` - Owned event payload.
    ///
    /// # Returns
    ///
    /// - `Self` - Shared event wrapper.
    #[inline]
    pub(crate) fn new(event: SseEvent) -> Self {
        Self {
            event,
            encoded: OnceLock::new(),
        }
    }

    /// Returns lazily cached WHATWG wire bytes shared across all subscribers of this event.
    ///
    /// # Returns
    ///
    /// - `&[u8]` - Pre-encoded wire bytes.
    #[inline]
    pub(crate) fn encoded_bytes(&self) -> &[u8] {
        let Self { event, encoded } = self;
        encoded
            .get_or_init(|| event.encode().into_boxed_slice())
            .as_ref()
    }
}

/// Inherent implementation of [`SseHub`].
impl SseHub {
    /// Creates a new 64-shard [`SseHub`] governed by `config`.
    ///
    /// # Arguments
    ///
    /// - `SseConfig` - Hub capacity and replay configuration.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready multi-topic SSE hub.
    pub fn new(config: SseConfig) -> Self {
        let shards: Box<[SseShard; SSE_SHARD_COUNT]> = Box::new(from_fn(|_: usize| SseShard {
            map: RwLock::new(HashMap::default()),
        }));
        Self {
            inner: Arc::new(SseHubInner {
                config,
                next_seq: AtomicU64::new(1),
                active_topics: AtomicUsize::new(0),
                shards,
            }),
        }
    }

    /// Returns a reference to the hub configuration.
    ///
    /// # Returns
    ///
    /// - `&SseConfig` - Active hub configuration.
    pub fn get_config(&self) -> &SseConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Looks up or inserts the [`TopicState`] for `topic_name` using read-fast sharding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<TopicState>, SseError>` - Shared topic state or [`SseError::TopicLimitReached`].
    #[inline]
    fn get_or_create_topic(&self, topic_name: &str) -> Result<Arc<TopicState>, SseError> {
        let Self { inner } = self;
        let shard_idx: usize = sse_shard_index(topic_name);
        let shard: &RwLock<SseShardMap> = &inner.shards[shard_idx].map;
        if let Ok(read_map) = shard.read()
            && let Some(existing) = read_map.get(topic_name)
        {
            return Ok(Arc::clone(existing));
        }
        let Ok(mut write_map) = shard.write() else {
            return Err(SseError::ChannelClosed);
        };
        if let Some(existing) = write_map.get(topic_name) {
            return Ok(Arc::clone(existing));
        }
        let max_topics: usize = inner.config.get_max_topics();
        let mut current: usize = inner.active_topics.load(Ordering::Acquire);
        loop {
            if current >= max_topics {
                return Err(SseError::TopicLimitReached);
            }
            match inner.active_topics.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => current = actual,
            }
        }
        let chan_cap: usize = inner.config.get_channel_capacity().max(1);
        let replay_cap: usize = inner.config.get_replay_capacity();
        let (tx, _): (Sender<Arc<SharedSseEvent>>, Receiver<Arc<SharedSseEvent>>) =
            broadcast::channel(chan_cap);
        let state: Arc<TopicState> = Arc::new(TopicState {
            subscribers: AtomicUsize::new(0),
            sender: tx,
            replay: Mutex::new(VecDeque::with_capacity(replay_cap)),
        });
        write_map.insert(topic_name.to_owned(), Arc::clone(&state));
        Ok(state)
    }

    /// Publishes an event to `topic`, assigning a monotonic id if absent and appending to replay history.
    ///
    /// # Arguments
    ///
    /// - `T` - Topic name convertible into `String`.
    /// - `SseEvent` - Event to fan out to active subscribers.
    ///
    /// # Returns
    ///
    /// - `Result<u64, SseError>` - Assigned sequence identifier, or [`SseError::TopicLimitReached`].
    pub fn publish<T>(&self, topic: T, mut event: SseEvent) -> Result<u64, SseError>
    where
        T: Into<String>,
    {
        let Self { inner } = self;
        let topic_name: String = topic.into();
        let state: Arc<TopicState> = self.get_or_create_topic(&topic_name)?;
        let seq: u64 = inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let replay_cap: usize = inner.config.get_replay_capacity();
        let has_subs: bool = state.subscribers.load(Ordering::Relaxed) > 0;
        if replay_cap == 0 && !has_subs {
            return Ok(seq);
        }
        let SseEvent { id, .. } = &mut event;
        if id.is_none() {
            *id = Some(format_u64_string(seq));
        }
        let shared: Arc<SharedSseEvent> = Arc::new(SharedSseEvent::new(event));
        if replay_cap > 0 {
            if has_subs {
                if let Ok(mut replay) = state.replay.lock() {
                    if replay.len() >= replay_cap {
                        let _: Option<(u64, Arc<SharedSseEvent>)> = replay.pop_front();
                    }
                    replay.push_back((seq, Arc::clone(&shared)));
                }
                let _: Result<usize, broadcast::error::SendError<Arc<SharedSseEvent>>> =
                    state.sender.send(shared);
            } else if let Ok(mut replay) = state.replay.lock() {
                if replay.len() >= replay_cap {
                    let _: Option<(u64, Arc<SharedSseEvent>)> = replay.pop_front();
                }
                replay.push_back((seq, shared));
            }
        } else {
            let _: Result<usize, broadcast::error::SendError<Arc<SharedSseEvent>>> =
                state.sender.send(shared);
        }
        Ok(seq)
    }

    /// Publishes a batch of events to `topic` in order, returning the last assigned sequence id.
    ///
    /// # Arguments
    ///
    /// - `T` - Topic name convertible into `String`.
    /// - `I` - Iterator yielding [`SseEvent`] items.
    ///
    /// # Returns
    ///
    /// - `Result<Option<u64>, SseError>` - Last assigned sequence id, or `None` when empty.
    pub fn publish_many<T, I>(&self, topic: T, events: I) -> Result<Option<u64>, SseError>
    where
        T: Into<String>,
        I: IntoIterator<Item = SseEvent>,
    {
        let Self { inner } = self;
        let mut iter: I::IntoIter = events.into_iter();
        let (lower, upper): (usize, Option<usize>) = iter.size_hint();
        let Some(first_event) = iter.next() else {
            return Ok(None);
        };
        let topic_name: String = topic.into();
        let state: Arc<TopicState> = self.get_or_create_topic(&topic_name)?;
        let replay_cap: usize = inner.config.get_replay_capacity();
        let has_subs: bool = state.subscribers.load(Ordering::Relaxed) > 0;
        let exact_batch_base: Option<u64> = if upper == Some(lower) && lower > 0 {
            Some(inner.next_seq.fetch_add(lower as u64, Ordering::Relaxed))
        } else {
            None
        };
        let mut replay_guard: Option<MutexGuard<'_, SseReplayQueue>> = if replay_cap > 0 {
            state.replay.lock().ok()
        } else {
            None
        };
        let mut idx: u64 = 0;
        let mut last_seq: u64 = 0;
        let mut current: Option<SseEvent> = Some(first_event);
        while let Some(mut event) = current {
            let seq: u64 = match exact_batch_base {
                Some(base) => base + idx,
                None => inner.next_seq.fetch_add(1, Ordering::Relaxed),
            };
            idx += 1;
            last_seq = seq;
            if replay_cap > 0 || has_subs {
                let SseEvent { id, .. } = &mut event;
                if id.is_none() {
                    *id = Some(format_u64_string(seq));
                }
                let shared: Arc<SharedSseEvent> = Arc::new(SharedSseEvent::new(event));
                if has_subs {
                    if let Some(replay) = replay_guard.as_mut() {
                        if replay.len() >= replay_cap {
                            let _: Option<(u64, Arc<SharedSseEvent>)> = replay.pop_front();
                        }
                        replay.push_back((seq, Arc::clone(&shared)));
                    }
                    let _: Result<usize, broadcast::error::SendError<Arc<SharedSseEvent>>> =
                        state.sender.send(shared);
                } else if let Some(replay) = replay_guard.as_mut() {
                    if replay.len() >= replay_cap {
                        let _: Option<(u64, Arc<SharedSseEvent>)> = replay.pop_front();
                    }
                    replay.push_back((seq, shared));
                }
            }
            current = iter.next();
        }
        Ok(Some(last_seq))
    }

    /// Subscribes to `topic`, replaying retained events newer than `last_event_id` via binary search.
    ///
    /// # Arguments
    ///
    /// - `T` - Topic name convertible into `String`.
    /// - `Option<&str>` - Optional `Last-Event-ID` header value for catch-up replay.
    ///
    /// # Returns
    ///
    /// - `Result<SseSubscription, SseError>` - Active subscription or [`SseError::TopicLimitReached`].
    pub fn subscribe<T>(
        &self,
        topic: T,
        last_event_id: Option<&str>,
    ) -> Result<SseSubscription, SseError>
    where
        T: Into<String>,
    {
        let Self { inner } = self;
        let topic_name: String = topic.into();
        let after_seq: Option<u64> = parse_last_event_id(last_event_id);
        let state: Arc<TopicState> = self.get_or_create_topic(&topic_name)?;
        let receiver: Receiver<Arc<SharedSseEvent>> = state.sender.subscribe();
        state.subscribers.fetch_add(1, Ordering::Relaxed);
        let mut replayed: VecDeque<Arc<SharedSseEvent>> = VecDeque::new();
        if let Some(cursor) = after_seq
            && let Ok(replay) = state.replay.lock()
        {
            let start_idx: usize =
                replay.partition_point(|(seq, _): &(u64, Arc<SharedSseEvent>)| *seq <= cursor);
            let count: usize = replay.len().saturating_sub(start_idx);
            if count > 0 {
                replayed.reserve(count);
                for (_, ev) in replay.range(start_idx..) {
                    replayed.push_back(Arc::clone(ev));
                }
            }
        }
        Ok(SseSubscription {
            topic: topic_name,
            state,
            hub: Arc::clone(inner),
            replayed,
            receiver,
        })
    }

    /// Explicitly removes `topic` from the hub registry.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name to evict.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the topic existed and was removed.
    pub fn remove_topic(&self, topic: &str) -> bool {
        let Self { inner } = self;
        let shard_idx: usize = sse_shard_index(topic);
        if let Ok(mut write_map) = inner.shards[shard_idx].map.write()
            && write_map.remove(topic).is_some()
        {
            inner.active_topics.fetch_sub(1, Ordering::AcqRel);
            return true;
        }
        false
    }

    /// Returns all currently active topic names across all shards.
    ///
    /// # Returns
    ///
    /// - `Vec<String>` - Snapshot of active topic names.
    pub fn topic_names(&self) -> Vec<String> {
        let Self { inner } = self;
        let mut names: Vec<String> = Vec::with_capacity(self.topic_count());
        for shard in inner.shards.iter() {
            if let Ok(read_map) = shard.map.read() {
                names.extend(read_map.keys().cloned());
            }
        }
        names
    }

    /// Returns the number of active topics currently tracked by this hub in `O(1)`.
    ///
    /// # Returns
    ///
    /// - `usize` - Count of tracked topics.
    pub fn topic_count(&self) -> usize {
        let Self { inner } = self;
        inner.active_topics.load(Ordering::Acquire)
    }

    /// Returns the number of active subscribers currently listening to `topic`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name to inspect.
    ///
    /// # Returns
    ///
    /// - `usize` - Active subscriber count (`0` when topic does not exist).
    pub fn subscriber_count(&self, topic: &str) -> usize {
        let Self { inner } = self;
        let shard_idx: usize = sse_shard_index(topic);
        inner.shards[shard_idx]
            .map
            .read()
            .ok()
            .and_then(|map: RwLockReadGuard<'_, SseShardMap>| {
                map.get(topic)
                    .map(|state: &Arc<TopicState>| state.subscribers.load(Ordering::Acquire))
            })
            .unwrap_or(0)
    }
}

/// Default construction for [`SseHub`].
impl Default for SseHub {
    /// Constructs a default [`SseHub`] value.
    fn default() -> Self {
        Self::new(SseConfig::default())
    }
}

/// Inherent implementation of [`SseSubscription`].
impl SseSubscription {
    /// Returns the topic name associated with this subscription.
    ///
    /// # Returns
    ///
    /// - `&str` - Subscribed topic name.
    pub fn topic(&self) -> &str {
        let Self { topic, .. } = self;
        topic
    }

    /// Receives the next shared event handle without cloning the underlying `SseEvent`.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<SharedSseEvent>, SseError>` - Next shared SSE event or channel error.
    pub(crate) async fn recv_shared(&mut self) -> Result<Arc<SharedSseEvent>, SseError> {
        let Self {
            replayed, receiver, ..
        } = self;
        if let Some(shared) = replayed.pop_front() {
            return Ok(shared);
        }
        match receiver.recv().await {
            Ok(shared) => Ok(shared),
            Err(RecvError::Lagged(skipped)) => Err(SseError::Lagged(skipped)),
            Err(RecvError::Closed) => Err(SseError::ChannelClosed),
        }
    }

    /// Attempts to receive an already-queued shared event without awaiting for wire batch coalescing.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<SharedSseEvent>, SseError>>` - Ready event/error, or `None` if empty.
    #[inline]
    pub(crate) fn try_recv_shared(&mut self) -> Option<Result<Arc<SharedSseEvent>, SseError>> {
        let Self {
            replayed, receiver, ..
        } = self;
        if let Some(shared) = replayed.pop_front() {
            return Some(Ok(shared));
        }
        match receiver.try_recv() {
            Ok(shared) => Some(Ok(shared)),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Lagged(skipped)) => Some(Err(SseError::Lagged(skipped))),
            Err(TryRecvError::Closed) => Some(Err(SseError::ChannelClosed)),
        }
    }

    /// Receives the next event (draining `Last-Event-ID` replay entries before live broadcasts).
    ///
    /// # Returns
    ///
    /// - `Result<SseEvent, SseError>` - Next SSE event or channel error.
    pub async fn recv(&mut self) -> Result<SseEvent, SseError> {
        let shared: Arc<SharedSseEvent> = self.recv_shared().await?;
        Ok(shared.event.clone())
    }
}

/// Implements [`Drop`] for [`SseSubscription`].
impl Drop for SseSubscription {
    /// Evicts empty ephemeral topics when the last subscriber disconnects.
    fn drop(&mut self) {
        let Self {
            hub, topic, state, ..
        } = self;
        if state.subscribers.fetch_sub(1, Ordering::AcqRel) > 1 {
            return;
        }
        if state
            .replay
            .lock()
            .is_ok_and(|replay: MutexGuard<'_, SseReplayQueue>| !replay.is_empty())
        {
            return;
        }
        let shard_idx: usize = sse_shard_index(topic);
        if let Ok(mut write_map) = hub.shards[shard_idx].map.write()
            && let Some(current) = write_map.get(topic)
            && current.subscribers.load(Ordering::Acquire) == 0
            && current
                .replay
                .lock()
                .is_ok_and(|replay: MutexGuard<'_, SseReplayQueue>| replay.is_empty())
        {
            write_map.remove(topic);
            hub.active_topics.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Inherent implementation of [`SseStream`].
impl SseStream {
    /// Configures standard SSE response headers on `ctx` without closing the stream.
    ///
    /// # Arguments
    ///
    /// - `&mut Context` - Active Hyperlane request context.
    pub fn prepare(ctx: &mut Context) {
        ctx.get_mut_response()
            .set_header(CONTENT_TYPE, SSE_CONTENT_TYPE)
            .set_header(CACHE_CONTROL, SSE_CACHE_CONTROL)
            .set_header(SSE_ACCEL_BUFFERING_HEADER, SSE_ACCEL_BUFFERING_VALUE);
    }

    /// Writes one [`SseEvent`] frame directly onto `stream`, using a zero-allocation stack buffer for frames `<= 512` bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&SseEvent` - Event to encode and flush.
    ///
    /// # Returns
    ///
    /// - `Result<(), SseError>` - `Ok(())` on successful write, or [`SseError::Transport`].
    #[inline]
    pub async fn send_event(stream: &mut Stream, event: &SseEvent) -> Result<(), SseError> {
        let mut stack: [u8; SSE_EVENT_STACK_CAP] = [0u8; SSE_EVENT_STACK_CAP];
        if let Some(len) = event.encode_into_stack(&mut stack) {
            return stream
                .try_send(&stack[..len])
                .await
                .map_err(|err: ResponseError| SseError::Transport(err.to_string()));
        }
        let bytes: Vec<u8> = event.encode();
        stream
            .try_send(&bytes)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))
    }

    /// Encodes `event` into a reusable `scratch` buffer and writes it onto `stream`.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&SseEvent` - Event to encode and flush.
    /// - `&mut Vec<u8>` - Reusable frame encoding buffer.
    ///
    /// # Returns
    ///
    /// - `Result<(), SseError>` - `Ok(())` on successful write, or [`SseError::Transport`].
    pub async fn send_event_buffered(
        stream: &mut Stream,
        event: &SseEvent,
        scratch: &mut Vec<u8>,
    ) -> Result<(), SseError> {
        event.encode_into(scratch);
        stream
            .try_send(scratch)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))
    }

    /// Writes a single SSE comment / heartbeat line directly onto `stream` with zero heap allocations when `<= 252` bytes.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&str` - Comment text.
    ///
    /// # Returns
    ///
    /// - `Result<(), SseError>` - `Ok(())` on successful write, or [`SseError::Transport`].
    #[inline]
    pub async fn send_comment(stream: &mut Stream, comment: &str) -> Result<(), SseError> {
        let pfx: &[u8] = SSE_COMMENT_PREFIX.as_bytes();
        if pfx.len() + comment.len() + 2 <= SSE_COMMENT_STACK_CAP {
            let mut stack: [u8; SSE_COMMENT_STACK_CAP] = [0u8; SSE_COMMENT_STACK_CAP];
            stack[..pfx.len()].copy_from_slice(pfx);
            if let Some(pos) = write_sanitized_sse_slice(comment, &mut stack, pfx.len())
                && pos + 2 <= SSE_COMMENT_STACK_CAP
            {
                stack[pos] = BYTE_LF;
                stack[pos + 1] = BYTE_LF;
                return stream
                    .try_send(&stack[..pos + 2])
                    .await
                    .map_err(|err: ResponseError| SseError::Transport(err.to_string()));
            }
        }
        let mut buf: Vec<u8> = Vec::with_capacity(comment.len() + 4);
        buf.extend_from_slice(pfx);
        write_sanitized_sse_bytes(comment, &mut buf);
        buf.push(BYTE_LF);
        buf.push(BYTE_LF);
        stream
            .try_send(&buf)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))
    }

    /// Sends one already-received shared event plus any queued events coalesced into a single write.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut SseSubscription` - Active topic subscription.
    /// - `Arc<SharedSseEvent>` - First received event.
    /// - `&mut Vec<u8>` - Reusable batch coalescing buffer (only allocated when coalescing `>= 2` events).
    ///
    /// # Returns
    ///
    /// - `Result<bool, SseError>` - `Ok(true)` if the channel closed after draining, `Ok(false)` to keep streaming.
    #[inline]
    async fn send_coalesced_events(
        stream: &mut Stream,
        subscription: &mut SseSubscription,
        first: Arc<SharedSseEvent>,
        coalesce_buf: &mut Vec<u8>,
    ) -> Result<bool, SseError> {
        let first_bytes: &[u8] = first.encoded_bytes();
        let mut closed_after: bool = false;
        let mut next_ready: Option<Arc<SharedSseEvent>> = None;
        if first_bytes.len() < SSE_COALESCE_MAX_BYTES {
            loop {
                match subscription.try_recv_shared() {
                    Some(Ok(ev)) => {
                        next_ready = Some(ev);
                        break;
                    }
                    Some(Err(SseError::Lagged(_))) => continue,
                    Some(Err(SseError::ChannelClosed)) => {
                        closed_after = true;
                        break;
                    }
                    Some(Err(err)) => return Err(err),
                    None => break,
                }
            }
        }
        let Some(second) = next_ready else {
            stream
                .try_send(first_bytes)
                .await
                .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
            return Ok(closed_after);
        };
        coalesce_buf.clear();
        coalesce_buf.extend_from_slice(first_bytes);
        coalesce_buf.extend_from_slice(second.encoded_bytes());
        while coalesce_buf.len() < SSE_COALESCE_MAX_BYTES {
            match subscription.try_recv_shared() {
                Some(Ok(ev)) => coalesce_buf.extend_from_slice(ev.encoded_bytes()),
                Some(Err(SseError::Lagged(_))) => continue,
                Some(Err(SseError::ChannelClosed)) => {
                    closed_after = true;
                    break;
                }
                Some(Err(err)) => return Err(err),
                None => break,
            }
        }
        stream
            .try_send(coalesce_buf)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
        Ok(closed_after)
    }

    /// Prepares headers, sends the HTTP head, and pumps `subscription` with heartbeats until disconnect.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `SseSubscription` - Topic subscription to stream.
    /// - `&SseConfig` - Heartbeat and reconnect configuration.
    ///
    /// # Returns
    ///
    /// - `Result<(), SseError>` - Terminates cleanly when the channel closes or client disconnects.
    pub async fn serve_subscription(
        stream: &mut Stream,
        ctx: &mut Context,
        mut subscription: SseSubscription,
        config: &SseConfig,
    ) -> Result<(), SseError> {
        Self::prepare(ctx);
        let head: Vec<u8> = ctx.get_mut_response().build_head();
        stream
            .try_send(&head)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
        if config.get_retry_ms() > 0 {
            let mut stack: [u8; SSE_RETRY_HINT_STACK_CAP] = [0u8; SSE_RETRY_HINT_STACK_CAP];
            let c_pfx: &[u8] = SSE_COMMENT_PREFIX.as_bytes();
            let c_txt: &[u8] = SSE_HEARTBEAT_COMMENT.as_bytes();
            let r_pfx: &[u8] = SSE_FIELD_RETRY.as_bytes();
            let mut pos: usize = 0;
            stack[pos..pos + c_pfx.len()].copy_from_slice(c_pfx);
            pos += c_pfx.len();
            stack[pos..pos + c_txt.len()].copy_from_slice(c_txt);
            pos += c_txt.len();
            stack[pos] = BYTE_LF;
            pos += 1;
            stack[pos..pos + r_pfx.len()].copy_from_slice(r_pfx);
            pos += r_pfx.len();
            if let Some(end_digits) =
                write_u64_decimal_slice(config.get_retry_ms(), &mut stack, pos)
                && end_digits + 2 <= SSE_RETRY_HINT_STACK_CAP
            {
                stack[end_digits] = BYTE_LF;
                stack[end_digits + 1] = BYTE_LF;
                stream
                    .try_send(&stack[..end_digits + 2])
                    .await
                    .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
            }
        }
        let mut coalesce_buf: Vec<u8> = Vec::new();
        let heartbeat_ms: u64 = config.get_heartbeat_ms();
        if heartbeat_ms == 0 {
            loop {
                match subscription.recv_shared().await {
                    Ok(shared) => {
                        if Self::send_coalesced_events(
                            stream,
                            &mut subscription,
                            shared,
                            &mut coalesce_buf,
                        )
                        .await?
                        {
                            stream.set_closed(true);
                            return Ok(());
                        }
                    }
                    Err(SseError::Lagged(_)) => continue,
                    Err(SseError::ChannelClosed) => {
                        stream.set_closed(true);
                        return Ok(());
                    }
                    Err(err) => return Err(err),
                }
            }
        }
        let mut ticker: Interval = interval(Duration::from_millis(heartbeat_ms));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let _: Instant = ticker.tick().await;
        loop {
            select! {
                _ = ticker.tick() => {
                    stream
                        .try_send(SSE_HEARTBEAT_FRAME)
                        .await
                        .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
                }
                next = subscription.recv_shared() => {
                    match next {
                        Ok(shared) => {
                            if Self::send_coalesced_events(
                                stream,
                                &mut subscription,
                                shared,
                                &mut coalesce_buf,
                            )
                            .await?
                            {
                                stream.set_closed(true);
                                return Ok(());
                            }
                        }
                        Err(SseError::Lagged(_)) => continue,
                        Err(SseError::ChannelClosed) => {
                            stream.set_closed(true);
                            return Ok(());
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
        }
    }
}

/// Inherent implementation of [`SsePlugin`].
impl SsePlugin {
    /// Initializes the global [`SsePlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `SseConfig` - SSE plugin configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin instance.
    pub fn init(config: SseConfig) -> &'static Self {
        SSE_PLUGIN.get_or_init(|| Self {
            hub: SseHub::new(config.clone()),
            config,
        })
    }

    /// Returns the initialized global [`SsePlugin`], if [`SsePlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    pub fn get() -> Option<&'static Self> {
        SSE_PLUGIN.get()
    }

    /// Returns the plugin's [`SseConfig`].
    ///
    /// # Returns
    ///
    /// - `&SseConfig` - Active configuration.
    pub fn get_config(&self) -> &SseConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the plugin's shared [`SseHub`].
    ///
    /// # Returns
    ///
    /// - `&SseHub` - Process-wide SSE topic hub.
    pub fn get_hub(&self) -> &SseHub {
        let Self { hub, .. } = self;
        hub
    }
}
