use super::*;

/// Implements [`Hasher`] for [`FnvHasher`] using 8-byte word multiplicative mixing.
impl Hasher for FnvHasher {
    /// Returns the finalized 64-bit hash value.
    ///
    /// # Returns
    ///
    /// - `u64` - Computed 64-bit hash.
    #[inline(always)]
    fn finish(&self) -> u64 {
        let Self { state } = *self;
        state
    }

    /// Mixes `bytes` 8 bytes at a time into the hash state without heap allocation.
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

    /// Mixes a single `u8` byte into the hash state.
    ///
    /// # Arguments
    ///
    /// - `u8` - Input byte.
    #[inline(always)]
    fn write_u8(&mut self, i: u8) {
        let Self { state } = self;
        *state = (state.rotate_left(5) ^ u64::from(i)).wrapping_mul(FX_HASH_K);
    }

    /// Fast Fibonacci mixing for `u64` receipt keys.
    ///
    /// # Arguments
    ///
    /// - `u64` - Integer key.
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
        let Self { state } = self;
        *state = i.wrapping_mul(FIB_HASH_K);
    }
}

/// Formatting / debug-printing for [`MqError`].
impl Display for MqError {
    /// Formats the [`MqError`] via the supplied formatter.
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
            Self::QueueFull => f.write_str(ERR_MQ_QUEUE_FULL),
            Self::UnknownDelivery => f.write_str(ERR_MQ_UNKNOWN_DELIVERY),
            Self::BrokerClosed => f.write_str(ERR_MQ_BROKER_CLOSED),
            Self::MessageExpired => f.write_str(ERR_MQ_EXPIRED),
            Self::Backend(msg) => f.write_str(msg),
        }
    }
}

/// Implements [`Error`] for [`MqError`].
impl Error for MqError {}

/// Default construction for [`MqConfig`].
impl Default for MqConfig {
    /// Constructs a default [`MqConfig`] value.
    fn default() -> Self {
        Self {
            max_queue_len: DEFAULT_MQ_MAX_QUEUE_LEN,
            visibility_timeout_ms: DEFAULT_MQ_VISIBILITY_TIMEOUT_MS,
            default_max_retries: DEFAULT_MQ_MAX_RETRIES,
            dlq_suffix: DEFAULT_MQ_DLQ_SUFFIX.to_owned(),
        }
    }
}

/// Inherent implementation of [`MqConfig`].
impl MqConfig {
    /// Sets the maximum pending queue length per `(topic, group)`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum pending messages.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_max_queue_len(mut self, max_queue_len: usize) -> Self {
        self.set_max_queue_len(max_queue_len);
        self
    }

    /// Sets the visibility timeout in milliseconds.
    ///
    /// # Arguments
    ///
    /// - `u64` - Visibility timeout in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_visibility_timeout_ms(mut self, visibility_timeout_ms: u64) -> Self {
        self.set_visibility_timeout_ms(visibility_timeout_ms);
        self
    }

    /// Sets the default retry count before routing to the dead-letter queue.
    ///
    /// # Arguments
    ///
    /// - `u32` - Default maximum attempts.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_default_max_retries(mut self, default_max_retries: u32) -> Self {
        self.set_default_max_retries(default_max_retries);
        self
    }

    /// Sets the dead-letter queue topic suffix.
    ///
    /// # Arguments
    ///
    /// - `S` - Suffix convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated configuration.
    pub fn with_dlq_suffix<S>(mut self, dlq_suffix: S) -> Self
    where
        S: Into<String>,
    {
        self.set_dlq_suffix(dlq_suffix.into());
        self
    }
}

/// Inherent implementation of [`MqMessage`].
impl MqMessage {
    /// Creates a new message targeting `topic` with raw `payload` bytes.
    ///
    /// # Arguments
    ///
    /// - `T` - Topic name convertible into `String`.
    /// - `P` - Payload bytes convertible into `Vec<u8>`.
    ///
    /// # Returns
    ///
    /// - `Self` - Newly constructed message stamped with the current epoch millisecond.
    #[inline]
    pub fn new<T, P>(topic: T, payload: P) -> Self
    where
        T: Into<String>,
        P: Into<Vec<u8>>,
    {
        Self {
            id: 0,
            topic: topic.into(),
            key: None,
            payload: payload.into(),
            headers: HashMap::new(),
            attempts: 0,
            max_retries: 0,
            created_at_ms: now_epoch_ms(),
            expires_at_ms: None,
        }
    }

    /// Sets an optional routing or partitioning key.
    ///
    /// # Arguments
    ///
    /// - `K` - Routing key convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated message.
    pub fn with_key<K>(mut self, key: K) -> Self
    where
        K: Into<String>,
    {
        self.set_key(Some(key.into()));
        self
    }

    /// Inserts a metadata header key-value pair on this message.
    ///
    /// # Arguments
    ///
    /// - `K` - Header key convertible into `String`.
    /// - `V` - Header value convertible into `String`.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated message.
    pub fn with_header<K, V>(mut self, key: K, value: V) -> Self
    where
        K: Into<String>,
        V: Into<String>,
    {
        self.get_mut_headers().insert(key.into(), value.into());
        self
    }

    /// Configures a relative time-to-live in milliseconds from creation time.
    ///
    /// # Arguments
    ///
    /// - `u64` - TTL in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated message with `expires_at_ms` set.
    pub fn with_ttl_ms(mut self, ttl_ms: u64) -> Self {
        let base: u64 = self.get_created_at_ms();
        self.set_expires_at_ms(Some(base.saturating_add(ttl_ms)));
        self
    }

    /// Overrides the maximum delivery attempts before dead-lettering.
    ///
    /// # Arguments
    ///
    /// - `u32` - Maximum attempts allowed for this message.
    ///
    /// # Returns
    ///
    /// - `Self` - Updated message.
    pub fn with_max_retries(mut self, max_retries: u32) -> Self {
        self.set_max_retries(max_retries);
        self
    }
}

/// Inherent helpers for [`QueuedMessage`].
impl QueuedMessage {
    /// Borrows the underlying [`MqMessage`] regardless of ownership mode.
    ///
    /// # Returns
    ///
    /// - `&MqMessage` - Borrowed message reference.
    #[inline(always)]
    pub(crate) fn as_msg(&self) -> &MqMessage {
        match self {
            Self::Owned(msg) => msg,
            Self::Shared(arc) => arc.as_ref(),
        }
    }

    /// Consumes this handle into an owned [`MqMessage`] stamped with `attempts`.
    ///
    /// # Arguments
    ///
    /// - `u32` - Delivery attempt count to stamp on the returned message.
    ///
    /// # Returns
    ///
    /// - `MqMessage` - Owned message with updated attempt counter.
    #[inline]
    pub(crate) fn into_owned_with_attempts(self, attempts: u32) -> MqMessage {
        let mut msg: MqMessage = match self {
            Self::Owned(owned) => owned,
            Self::Shared(arc) => {
                Arc::try_unwrap(arc).unwrap_or_else(|shared: Arc<MqMessage>| (*shared).clone())
            }
        };
        msg.set_attempts(attempts);
        msg
    }
}

/// Inherent helpers for [`TopicBrokerState`].
impl TopicBrokerState {
    /// Returns the dense slot index for `group`, creating a new [`GroupState`] if absent.
    ///
    /// # Arguments
    ///
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `usize` - Dense slot index in `self.groups`.
    #[inline]
    pub(crate) fn ensure_group_slot(&mut self, group: &str) -> usize {
        let Self {
            group_index,
            groups,
            ..
        } = self;
        if let Some(&idx) = group_index.get(group) {
            return idx;
        }
        let idx: usize = groups.len();
        groups.push(GroupState {
            name: group.to_owned(),
            queue: VecDeque::new(),
            in_flight_count: 0,
            acked_total: 0,
        });
        group_index.insert(group.to_owned(), idx);
        idx
    }

    /// Reports whether zero deliveries are currently in flight for this topic.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when both the inline slot and overflow map are empty.
    #[inline(always)]
    pub(crate) fn is_in_flight_empty(&self) -> bool {
        let Self {
            fast_in_flight,
            in_flight,
            ..
        } = self;
        fast_in_flight.is_none() && in_flight.is_empty()
    }

    /// Returns the total number of active in-flight deliveries for this topic.
    ///
    /// # Returns
    ///
    /// - `usize` - Active in-flight delivery count.
    #[inline(always)]
    pub(crate) fn total_in_flight(&self) -> usize {
        let Self {
            fast_in_flight,
            in_flight,
            ..
        } = self;
        in_flight.len() + usize::from(fast_in_flight.is_some())
    }

    /// Inserts an active in-flight delivery, using the inline slot when no other leases exist.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unique receipt identifier.
    /// - `InFlightEntry` - Leased message state.
    #[inline(always)]
    pub(crate) fn insert_in_flight(&mut self, receipt_id: u64, entry: InFlightEntry) {
        let Self {
            fast_in_flight,
            in_flight,
            ..
        } = self;
        if fast_in_flight.is_none() && in_flight.is_empty() {
            *fast_in_flight = Some((receipt_id, entry));
        } else {
            in_flight.insert(receipt_id, entry);
        }
    }

    /// Removes and returns the in-flight delivery matching `receipt_id`, checking the inline slot first.
    ///
    /// # Arguments
    ///
    /// - `u64` - Receipt identifier to remove.
    ///
    /// # Returns
    ///
    /// - `Option<InFlightEntry>` - Removed entry if present.
    #[inline(always)]
    pub(crate) fn remove_in_flight(&mut self, receipt_id: u64) -> Option<InFlightEntry> {
        let Self {
            fast_in_flight,
            in_flight,
            ..
        } = self;
        if let Some((rid, _)) = fast_in_flight
            && *rid == receipt_id
        {
            return fast_in_flight.take().map(|(_, e): (u64, InFlightEntry)| e);
        }
        in_flight.remove(&receipt_id)
    }
}

/// Inherent implementation of [`InMemoryBroker`].
impl InMemoryBroker {
    /// Creates a new 64-shard [`InMemoryBroker`] governed by `config`.
    ///
    /// # Arguments
    ///
    /// - `MqConfig` - Queue capacity, retry, and visibility timeout settings.
    ///
    /// # Returns
    ///
    /// - `Self` - Ready in-memory message broker.
    pub fn new(config: MqConfig) -> Self {
        let topic_shards: Box<[TopicShard; MQ_SHARD_COUNT]> =
            Box::new(from_fn(|_: usize| TopicShard {
                map: RwLock::new(FnvHashMap::with_hasher(BuildHasherDefault::default())),
            }));
        let fast_topics: Box<[OnceLock<Arc<TopicBroker>>; MQ_FAST_TOPIC_SLOTS]> =
            Box::new(from_fn(|_: usize| OnceLock::new()));
        Self {
            inner: Arc::new(InMemoryBrokerInner {
                config,
                start_instant: Instant::now(),
                next_msg_id: AtomicU64::new(1),
                next_receipt_seq: AtomicU64::new(1),
                next_topic_id: AtomicU32::new(0),
                topic_shards,
                fast_topics,
                overflow_topics: RwLock::new(Vec::new()),
            }),
        }
    }

    /// Returns a reference to this broker's [`MqConfig`].
    ///
    /// # Returns
    ///
    /// - `&MqConfig` - Active broker configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &MqConfig {
        let Self { inner } = self;
        &inner.config
    }

    /// Returns monotonic elapsed milliseconds since broker creation for visibility timeouts.
    ///
    /// # Returns
    ///
    /// - `u64` - Monotonic elapsed milliseconds.
    #[inline(always)]
    fn monotonic_now_ms(&self) -> u64 {
        let Self { inner } = self;
        inner.start_instant.elapsed().as_millis() as u64
    }

    /// Looks up an existing [`TopicBroker`] for `topic` via read-fast sharding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<TopicBroker>>` - Shared topic broker, if present.
    #[inline]
    fn get_topic(&self, topic: &str) -> Option<Arc<TopicBroker>> {
        let Self { inner } = self;
        let idx: usize = mq_topic_shard_index(topic);
        inner.topic_shards[idx].map.read().ok().and_then(
            |map: RwLockReadGuard<'_, FnvHashMap<String, Arc<TopicBroker>>>| {
                map.get(topic).cloned()
            },
        )
    }

    /// Borrows the owning [`TopicBroker`] from `fast_topics` without cloning `Arc`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Packed delivery receipt identifier.
    ///
    /// # Returns
    ///
    /// - `Option<&TopicBroker>` - Borrowed owning topic broker when in the fast table.
    #[inline(always)]
    fn get_fast_topic_ref(&self, receipt_id: u64) -> Option<&TopicBroker> {
        let Self { inner } = self;
        let topic_id: usize = decode_receipt_topic_id(receipt_id);
        if topic_id < MQ_FAST_TOPIC_SLOTS {
            return inner.fast_topics[topic_id].get().map(Arc::as_ref);
        }
        None
    }

    /// Looks up an overflow [`TopicBroker`] for `receipt_id` when `topic_id >= MQ_FAST_TOPIC_SLOTS`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Packed delivery receipt identifier.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<TopicBroker>>` - Owning overflow topic broker, if present.
    #[cold]
    fn get_overflow_topic_by_receipt(&self, receipt_id: u64) -> Option<Arc<TopicBroker>> {
        let Self { inner } = self;
        let topic_id: usize = decode_receipt_topic_id(receipt_id);
        if topic_id < MQ_FAST_TOPIC_SLOTS {
            return None;
        }
        let overflow_idx: usize = topic_id - MQ_FAST_TOPIC_SLOTS;
        inner.overflow_topics.read().ok().and_then(
            |vec: RwLockReadGuard<'_, Vec<Arc<TopicBroker>>>| vec.get(overflow_idx).cloned(),
        )
    }

    /// Looks up or inserts the [`TopicBroker`] for `topic` via read-fast sharding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<TopicBroker>, MqError>` - Shared topic broker or [`MqError::BrokerClosed`].
    fn get_or_create_topic(&self, topic: &str) -> Result<Arc<TopicBroker>, MqError> {
        if let Some(existing) = self.get_topic(topic) {
            return Ok(existing);
        }
        let Self { inner } = self;
        let idx: usize = mq_topic_shard_index(topic);
        let Ok(mut write_map) = inner.topic_shards[idx].map.write() else {
            return Err(MqError::BrokerClosed);
        };
        if let Some(existing) = write_map.get(topic) {
            return Ok(Arc::clone(existing));
        }
        let topic_id: u32 = inner.next_topic_id.fetch_add(1, Ordering::Relaxed);
        let created: Arc<TopicBroker> = Arc::new(TopicBroker {
            topic: topic.to_owned(),
            topic_id,
            published_total: AtomicU64::new(0),
            state: Mutex::new(TopicBrokerState {
                group_index: FnvHashMap::with_hasher(BuildHasherDefault::default()),
                groups: Vec::new(),
                explicit_groups: Vec::new(),
                default_group_idx: MQ_GROUP_UNSET,
                fast_in_flight: None,
                in_flight: FnvHashMap::with_hasher(BuildHasherDefault::default()),
                deadlines: VecDeque::new(),
                dlq: VecDeque::new(),
            }),
        });
        let slot: usize = topic_id as usize;
        if slot < MQ_FAST_TOPIC_SLOTS {
            let _: Result<(), Arc<TopicBroker>> = inner.fast_topics[slot].set(Arc::clone(&created));
        } else if let Ok(mut overflow) = inner.overflow_topics.write() {
            let overflow_idx: usize = slot - MQ_FAST_TOPIC_SLOTS;
            if overflow.len() <= overflow_idx {
                overflow.resize(overflow_idx + 1, Arc::clone(&created));
            } else {
                overflow[overflow_idx] = Arc::clone(&created);
            }
        }
        write_map.insert(topic.to_owned(), Arc::clone(&created));
        Ok(created)
    }

    /// Prunes settled entries from the front of the monotonic deadline queue with zero map probes on FIFO acks.
    ///
    /// # Arguments
    ///
    /// - `&mut TopicBrokerState` - Locked per-topic broker state.
    /// - `u64` - Receipt identifier that was just acknowledged or nacked.
    #[inline(always)]
    fn prune_settled_deadlines(state: &mut TopicBrokerState, settled_receipt_id: u64) {
        if state.is_in_flight_empty() {
            if !state.deadlines.is_empty() {
                state.deadlines.clear();
            }
            return;
        }
        if let Some(&(_, front_rid)) = state.deadlines.front()
            && front_rid == settled_receipt_id
        {
            let _: Option<(u64, u64)> = state.deadlines.pop_front();
        }
        let max_slack: usize = state.total_in_flight().saturating_mul(2).saturating_add(64);
        if state.deadlines.len() > max_slack {
            let TopicBrokerState {
                fast_in_flight,
                in_flight,
                deadlines,
                ..
            } = state;
            let fast_rid: Option<u64> = fast_in_flight
                .as_ref()
                .map(|&(rid, _): &(u64, InFlightEntry)| rid);
            deadlines.retain(|&(_, rid): &(u64, u64)| {
                fast_rid == Some(rid) || in_flight.contains_key(&rid)
            });
        }
    }

    /// Reclaims expired in-flight leases for one topic in `O(k)` via its monotonic FIFO deadline queue.
    ///
    /// # Arguments
    ///
    /// - `&mut TopicBrokerState` - Locked per-topic broker state.
    /// - `&MqConfig` - Broker configuration.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    #[inline]
    fn reclaim_expired_topic_leases(
        state: &mut TopicBrokerState,
        config: &MqConfig,
        now_mono_ms: u64,
    ) {
        if state.is_in_flight_empty() {
            if !state.deadlines.is_empty() {
                state.deadlines.clear();
            }
            return;
        }
        let mut epoch_cache: Option<u64> = None;
        while let Some(&(deadline, receipt_id)) = state.deadlines.front() {
            if deadline > now_mono_ms {
                break;
            }
            let _: Option<(u64, u64)> = state.deadlines.pop_front();
            let Some(entry) = state.remove_in_flight(receipt_id) else {
                continue;
            };
            let group_state: &mut GroupState = &mut state.groups[entry.group_idx];
            group_state.in_flight_count = group_state.in_flight_count.saturating_sub(1);
            let msg_ref: &MqMessage = entry.message.as_msg();
            if msg_ref.get_expires_at_ms().is_some() {
                let now_epoch: u64 = *epoch_cache.get_or_insert_with(now_epoch_ms);
                if is_message_expired(msg_ref, now_epoch) {
                    continue;
                }
            }
            let max_attempts: u32 = if msg_ref.get_max_retries() > 0 {
                msg_ref.get_max_retries()
            } else {
                config.get_default_max_retries().max(1)
            };
            let owned_msg: MqMessage = entry.message.into_owned_with_attempts(entry.attempts);
            if entry.attempts >= max_attempts {
                state.dlq.push_back(owned_msg);
            } else {
                group_state
                    .queue
                    .push_front(QueuedMessage::Owned(owned_msg));
            }
        }
    }

    /// Resolves `group`'s dense slot index with zero-hash fast paths for [`DEFAULT_MQ_GROUP`] and small group sets.
    ///
    /// # Arguments
    ///
    /// - `&TopicBrokerState` - Locked topic state.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Option<usize>` - Dense group slot index if registered.
    #[inline(always)]
    fn lookup_group_slot(state: &TopicBrokerState, group: &str) -> Option<usize> {
        if group == DEFAULT_MQ_GROUP && state.default_group_idx != MQ_GROUP_UNSET {
            return Some(state.default_group_idx);
        }
        if state.groups.len() <= 8 {
            return state
                .groups
                .iter()
                .position(|gs: &GroupState| gs.name == group);
        }
        state.group_index.get(group).copied()
    }

    /// Executes synchronous subscribe-group registration.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - Registration result.
    #[inline]
    fn subscribe_group_sync(&self, topic: &str, group: &str) -> Result<(), MqError> {
        let topic_broker: Arc<TopicBroker> = self.get_or_create_topic(topic)?;
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        let slot: usize = state.ensure_group_slot(group);
        if !state.explicit_groups.contains(&slot) {
            state.explicit_groups.push(slot);
        }
        Ok(())
    }

    /// Enqueues `message` into an already-resolved [`TopicBroker`] under its per-topic lock.
    ///
    /// # Arguments
    ///
    /// - `&TopicBroker` - Target topic broker.
    /// - `MqMessage` - Message stamped with id and retry budget.
    /// - `usize` - Maximum queue length per consumer group.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - `Ok(())` or backpressure/lock error.
    #[inline]
    fn enqueue_on_topic(
        topic_broker: &TopicBroker,
        message: MqMessage,
        max_len: usize,
    ) -> Result<(), MqError> {
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        if state.explicit_groups.is_empty() {
            let slot: usize = if state.default_group_idx != MQ_GROUP_UNSET {
                state.default_group_idx
            } else {
                let created: usize = state.ensure_group_slot(DEFAULT_MQ_GROUP);
                state.default_group_idx = created;
                created
            };
            let queue: &mut VecDeque<QueuedMessage> = &mut state.groups[slot].queue;
            if queue.len() >= max_len {
                return Err(MqError::QueueFull);
            }
            queue.push_back(QueuedMessage::Owned(message));
        } else {
            let group_count: usize = state.explicit_groups.len();
            for &slot in &state.explicit_groups {
                if state.groups[slot].queue.len() >= max_len {
                    return Err(MqError::QueueFull);
                }
            }
            if group_count == 1 {
                let slot: usize = state.explicit_groups[0];
                state.groups[slot]
                    .queue
                    .push_back(QueuedMessage::Owned(message));
            } else {
                let shared: Arc<MqMessage> = Arc::new(message);
                let last_idx: usize = group_count - 1;
                for i in 0..last_idx {
                    let slot: usize = state.explicit_groups[i];
                    state.groups[slot]
                        .queue
                        .push_back(QueuedMessage::Shared(Arc::clone(&shared)));
                }
                let last_slot: usize = state.explicit_groups[last_idx];
                state.groups[last_slot]
                    .queue
                    .push_back(QueuedMessage::Shared(shared));
            }
        }
        topic_broker.published_total.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Executes synchronous message publish with zero-`Arc`-clone fast path on existing topics.
    ///
    /// # Arguments
    ///
    /// - `MqMessage` - Message to publish.
    ///
    /// # Returns
    ///
    /// - `Result<u64, MqError>` - Assigned message identifier or error.
    #[inline]
    fn publish_sync(&self, mut message: MqMessage) -> Result<u64, MqError> {
        let Self { inner } = self;
        if let Some(deadline) = message.get_expires_at_ms()
            && now_epoch_ms() >= deadline
        {
            return Err(MqError::MessageExpired);
        }
        let id: u64 = inner.next_msg_id.fetch_add(1, Ordering::Relaxed);
        message.set_id(id);
        if message.get_max_retries() == 0 {
            message.set_max_retries(inner.config.get_default_max_retries().max(1));
        }
        let max_len: usize = inner.config.get_max_queue_len();
        if let Some(primary) = inner.fast_topics[0].get()
            && primary.topic == *message.get_topic()
        {
            Self::enqueue_on_topic(primary, message, max_len)?;
            return Ok(id);
        }
        let shard_idx: usize = mq_topic_shard_index(message.get_topic());
        if let Ok(read_map) = inner.topic_shards[shard_idx].map.read()
            && let Some(topic_broker) = read_map.get(message.get_topic())
        {
            Self::enqueue_on_topic(topic_broker, message, max_len)?;
            return Ok(id);
        }
        let topic_broker: Arc<TopicBroker> = self.get_or_create_topic(message.get_topic())?;
        Self::enqueue_on_topic(&topic_broker, message, max_len)?;
        Ok(id)
    }

    /// Leases the next ready message from an already-resolved [`TopicBroker`].
    ///
    /// # Arguments
    ///
    /// - `&TopicBroker` - Owning topic broker.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<MqDelivery>, MqError>` - Leased delivery or `None` when empty.
    #[inline]
    fn consume_from_topic(
        &self,
        topic_broker: &TopicBroker,
        group: &str,
    ) -> Result<Option<MqDelivery>, MqError> {
        let Self { inner } = self;
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        let mut mono_cache: Option<u64> = None;
        if !state.deadlines.is_empty() {
            let now_mono: u64 = *mono_cache.get_or_insert_with(|| self.monotonic_now_ms());
            Self::reclaim_expired_topic_leases(&mut state, &inner.config, now_mono);
        }
        let Some(group_idx) = Self::lookup_group_slot(&state, group) else {
            return Ok(None);
        };
        let mut epoch_cache: Option<u64> = None;
        let mut next_msg: Option<QueuedMessage> = None;
        let queue: &mut VecDeque<QueuedMessage> = &mut state.groups[group_idx].queue;
        while let Some(candidate) = queue.pop_front() {
            if let Some(deadline) = candidate.as_msg().get_expires_at_ms() {
                let now_epoch: u64 = *epoch_cache.get_or_insert_with(now_epoch_ms);
                if now_epoch >= deadline {
                    continue;
                }
            }
            next_msg = Some(candidate);
            break;
        }
        let Some(queued) = next_msg else {
            return Ok(None);
        };
        let next_attempts: u32 = queued.as_msg().get_attempts().saturating_add(1);
        let (delivery_msg, stored_msg): (MqMessage, QueuedMessage) = match queued {
            QueuedMessage::Owned(mut owned) => {
                owned.set_attempts(next_attempts);
                let delivery_copy: MqMessage = owned.clone();
                (delivery_copy, QueuedMessage::Owned(owned))
            }
            QueuedMessage::Shared(arc) => {
                let mut delivery_copy: MqMessage = (*arc).clone();
                delivery_copy.set_attempts(next_attempts);
                (delivery_copy, QueuedMessage::Shared(arc))
            }
        };
        let now_mono: u64 = *mono_cache.get_or_insert_with(|| self.monotonic_now_ms());
        let seq: u64 = inner.next_receipt_seq.fetch_add(1, Ordering::Relaxed);
        let receipt_id: u64 = encode_receipt_id(topic_broker.topic_id, seq);
        let visible_after_ms: u64 =
            now_mono.saturating_add(inner.config.get_visibility_timeout_ms());
        state.groups[group_idx].in_flight_count += 1;
        state.insert_in_flight(
            receipt_id,
            InFlightEntry {
                group_idx,
                attempts: next_attempts,
                message: stored_msg,
            },
        );
        state.deadlines.push_back((visible_after_ms, receipt_id));
        Ok(Some(MqDelivery {
            message: delivery_msg,
            receipt_id,
            group: group.to_owned(),
        }))
    }

    /// Executes synchronous message lease without `Arc::clone` or secondary receipt shard locking.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<MqDelivery>, MqError>` - Leased delivery or `None` when empty.
    #[inline]
    fn consume_sync(&self, topic: &str, group: &str) -> Result<Option<MqDelivery>, MqError> {
        let Self { inner } = self;
        if let Some(primary) = inner.fast_topics[0].get()
            && primary.topic == topic
        {
            return self.consume_from_topic(primary, group);
        }
        let shard_idx: usize = mq_topic_shard_index(topic);
        let Ok(read_map) = inner.topic_shards[shard_idx].map.read() else {
            return Err(MqError::BrokerClosed);
        };
        let Some(topic_broker) = read_map.get(topic) else {
            return Ok(None);
        };
        self.consume_from_topic(topic_broker, group)
    }

    /// Executes synchronous delivery acknowledgement with zero-`Arc`-clone lock-free topic routing.
    ///
    /// # Arguments
    ///
    /// - `u64` - Delivery receipt identifier.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - `Ok(())` or [`MqError::UnknownDelivery`].
    #[inline]
    fn ack_sync(&self, receipt_id: u64) -> Result<(), MqError> {
        let overflow_holder: Option<Arc<TopicBroker>>;
        let topic_broker: &TopicBroker = if let Some(fast) = self.get_fast_topic_ref(receipt_id) {
            fast
        } else {
            overflow_holder = self.get_overflow_topic_by_receipt(receipt_id);
            let Some(ref owned) = overflow_holder else {
                return Err(MqError::UnknownDelivery);
            };
            owned.as_ref()
        };
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        let Some(entry) = state.remove_in_flight(receipt_id) else {
            return Err(MqError::UnknownDelivery);
        };
        let group_state: &mut GroupState = &mut state.groups[entry.group_idx];
        group_state.in_flight_count = group_state.in_flight_count.saturating_sub(1);
        group_state.acked_total = group_state.acked_total.saturating_add(1);
        Self::prune_settled_deadlines(&mut state, receipt_id);
        Ok(())
    }

    /// Executes synchronous negative acknowledgement with zero-`Arc`-clone O(1) requeue or DLQ routing.
    ///
    /// # Arguments
    ///
    /// - `u64` - Delivery receipt identifier.
    /// - `bool` - `true` to requeue when retries remain, `false` to dead-letter immediately.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - `Ok(())` or [`MqError::UnknownDelivery`].
    #[inline]
    fn nack_sync(&self, receipt_id: u64, requeue: bool) -> Result<(), MqError> {
        let Self { inner } = self;
        let overflow_holder: Option<Arc<TopicBroker>>;
        let topic_broker: &TopicBroker = if let Some(fast) = self.get_fast_topic_ref(receipt_id) {
            fast
        } else {
            overflow_holder = self.get_overflow_topic_by_receipt(receipt_id);
            let Some(ref owned) = overflow_holder else {
                return Err(MqError::UnknownDelivery);
            };
            owned.as_ref()
        };
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        let Some(entry) = state.remove_in_flight(receipt_id) else {
            return Err(MqError::UnknownDelivery);
        };
        state.groups[entry.group_idx].in_flight_count = state.groups[entry.group_idx]
            .in_flight_count
            .saturating_sub(1);
        Self::prune_settled_deadlines(&mut state, receipt_id);
        let msg_ref: &MqMessage = entry.message.as_msg();
        if let Some(deadline) = msg_ref.get_expires_at_ms()
            && now_epoch_ms() >= deadline
        {
            return Ok(());
        }
        let max_attempts: u32 = if msg_ref.get_max_retries() > 0 {
            msg_ref.get_max_retries()
        } else {
            inner.config.get_default_max_retries().max(1)
        };
        let owned_msg: MqMessage = entry.message.into_owned_with_attempts(entry.attempts);
        if requeue && entry.attempts < max_attempts {
            state.groups[entry.group_idx]
                .queue
                .push_back(QueuedMessage::Owned(owned_msg));
        } else {
            state.dlq.push_back(owned_msg);
        }
        Ok(())
    }

    /// Executes synchronous point-in-time queue statistics collection in `O(1)`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<MqStats, MqError>` - Current queue counters.
    #[inline]
    fn stats_sync(&self, topic: &str, group: &str) -> Result<MqStats, MqError> {
        let Self { inner } = self;
        let Some(topic_broker) = self.get_topic(topic) else {
            return Ok(MqStats::default());
        };
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        if !state.deadlines.is_empty() {
            let now_mono: u64 = self.monotonic_now_ms();
            Self::reclaim_expired_topic_leases(&mut state, &inner.config, now_mono);
        }
        let (queued, in_flight, acked_total): (usize, usize, u64) =
            match Self::lookup_group_slot(&state, group) {
                Some(slot) => {
                    let gs: &GroupState = &state.groups[slot];
                    (gs.queue.len(), gs.in_flight_count, gs.acked_total)
                }
                None => (0, 0, 0),
            };
        let dead_lettered: usize = state.dlq.len();
        let published_total: u64 = topic_broker.published_total.load(Ordering::Relaxed);
        Ok(MqStats {
            queued,
            in_flight,
            dead_lettered,
            published_total,
            acked_total,
        })
    }

    /// Drains and returns all dead-lettered messages currently buffered for `topic`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base topic name.
    ///
    /// # Returns
    ///
    /// - `Vec<MqMessage>` - All dead-lettered messages in FIFO order.
    pub fn drain_dlq(&self, topic: &str) -> Vec<MqMessage> {
        let Some(topic_broker) = self.get_topic(topic) else {
            return Vec::new();
        };
        let Ok(mut state) = topic_broker.state.lock() else {
            return Vec::new();
        };
        state.dlq.drain(..).collect()
    }

    /// Returns the number of dead-lettered messages currently buffered for `topic`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base topic name.
    ///
    /// # Returns
    ///
    /// - `usize` - Count of messages waiting in the dead-letter queue.
    pub fn dlq_len(&self, topic: &str) -> usize {
        let Some(topic_broker) = self.get_topic(topic) else {
            return 0;
        };
        topic_broker
            .state
            .lock()
            .map(|state: MutexGuard<'_, TopicBrokerState>| state.dlq.len())
            .unwrap_or(0)
    }

    /// Returns the canonical dead-letter topic name for `topic` using this broker's config.
    ///
    /// # Arguments
    ///
    /// - `&str` - Base topic name.
    ///
    /// # Returns
    ///
    /// - `String` - Configured dead-letter topic name.
    pub fn dlq_name(&self, topic: &str) -> String {
        dlq_topic_name(topic, self.get_config())
    }
}

/// Default construction for [`InMemoryBroker`].
impl Default for InMemoryBroker {
    /// Constructs a default [`InMemoryBroker`] value.
    fn default() -> Self {
        Self::new(MqConfig::default())
    }
}

/// Implements [`MessageBroker`] for [`InMemoryBroker`].
impl MessageBroker for InMemoryBroker {
    /// Implements the `subscribe_group` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to a `'a self`.
    /// - `&'a str` - Shared reference to a `'a str`.
    /// - `&'a str` - Shared reference to a `'a str`.
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'a, ()>` - A `BrokerFuture<'a, ()>` value.
    fn subscribe_group<'a>(&'a self, topic: &'a str, group: &'a str) -> BrokerFuture<'a, ()> {
        Box::pin(ready(self.subscribe_group_sync(topic, group)))
    }

    /// Implements the `publish` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `MqMessage` - A `MqMessage` parameter.
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'_, u64>` - A `BrokerFuture<'_, u64>` value.
    fn publish(&self, message: MqMessage) -> BrokerFuture<'_, u64> {
        Box::pin(ready(self.publish_sync(message)))
    }

    /// Implements the `consume` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to a `'a self`.
    /// - `&'a str` - Shared reference to a `'a str`.
    /// - `&'a str` - Shared reference to a `'a str`.
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'a, Option<MqDelivery>>` - A `BrokerFuture<'a, Option<MqDelivery>>` value.
    fn consume<'a>(
        &'a self,
        topic: &'a str,
        group: &'a str,
    ) -> BrokerFuture<'a, Option<MqDelivery>> {
        Box::pin(async move { self.consume_sync(topic, group) })
    }

    /// Implements the `ack` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `u64` - A `u64` parameter.
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'_, ()>` - A `BrokerFuture<'_, ()>` value.
    fn ack(&self, receipt_id: u64) -> BrokerFuture<'_, ()> {
        Box::pin(ready(self.ack_sync(receipt_id)))
    }

    /// Implements the `nack` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `u64` - A `u64` parameter.
    /// - `bool` - A boolean (`bool`).
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'_, ()>` - A `BrokerFuture<'_, ()>` value.
    fn nack(&self, receipt_id: u64, requeue: bool) -> BrokerFuture<'_, ()> {
        Box::pin(ready(self.nack_sync(receipt_id, requeue)))
    }

    /// Implements the `stats` operation on [`InMemoryBroker`].
    ///
    /// # Arguments
    ///
    /// - `&'a self` - Shared reference to a `'a self`.
    /// - `&'a str` - Shared reference to a `'a str`.
    /// - `&'a str` - Shared reference to a `'a str`.
    ///
    /// # Returns
    ///
    /// - `BrokerFuture<'a, MqStats>` - A `BrokerFuture<'a, MqStats>` value.
    fn stats<'a>(&'a self, topic: &'a str, group: &'a str) -> BrokerFuture<'a, MqStats> {
        Box::pin(async move { self.stats_sync(topic, group) })
    }
}

/// Inherent implementation of [`MqPlugin`].
impl MqPlugin {
    /// Initializes the global [`MqPlugin`] once with `config`.
    ///
    /// # Arguments
    ///
    /// - `MqConfig` - Message queue broker configuration.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin instance.
    pub fn init(config: MqConfig) -> &'static Self {
        MQ_PLUGIN.get_or_init(|| Self {
            broker: InMemoryBroker::new(config.clone()),
            config,
            custom_broker: None,
        })
    }

    /// Initializes the global [`MqPlugin`] once with a custom pluggable [`MessageBroker`] backend.
    ///
    /// # Arguments
    ///
    /// - `MqConfig` - Message queue broker configuration.
    /// - `Arc<dyn MessageBroker>` - Custom message broker implementation.
    ///
    /// # Returns
    ///
    /// - `&'static Self` - Reference to the initialized global plugin instance.
    pub fn init_with_broker(config: MqConfig, broker: Arc<dyn MessageBroker>) -> &'static Self {
        MQ_PLUGIN.get_or_init(|| Self {
            broker: InMemoryBroker::new(config.clone()),
            config,
            custom_broker: Some(broker),
        })
    }

    /// Returns the initialized global [`MqPlugin`], if [`MqPlugin::init`] was called.
    ///
    /// # Returns
    ///
    /// - `Option<&'static Self>` - Reference to the global plugin, or `None`.
    #[inline(always)]
    pub fn get() -> Option<&'static Self> {
        MQ_PLUGIN.get()
    }

    /// Returns the plugin's [`MqConfig`].
    ///
    /// # Returns
    ///
    /// - `&MqConfig` - Active configuration.
    #[inline(always)]
    pub fn get_config(&self) -> &MqConfig {
        let Self { config, .. } = self;
        config
    }

    /// Returns the plugin's shared [`InMemoryBroker`].
    ///
    /// # Returns
    ///
    /// - `&InMemoryBroker` - Process-wide in-memory broker.
    #[inline(always)]
    pub fn get_broker(&self) -> &InMemoryBroker {
        let Self { broker, .. } = self;
        broker
    }

    /// Returns the custom pluggable [`Arc<dyn MessageBroker>`] backend when installed via [`MqPlugin::init_with_broker`].
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<dyn MessageBroker>>` - Active custom broker backend, or `None`.
    #[inline(always)]
    pub fn get_custom_broker(&self) -> Option<&Arc<dyn MessageBroker>> {
        let Self { custom_broker, .. } = self;
        custom_broker.as_ref()
    }
}
