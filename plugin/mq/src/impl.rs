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
}

/// Inherent helpers for [`BackupPayload`].
impl BackupPayload {
    /// Copies `slice` inline when `<= MQ_INLINE_PAYLOAD_CAP`, otherwise onto the heap.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Source payload bytes.
    ///
    /// # Returns
    ///
    /// - `Self` - Inline or heap-backed payload copy.
    #[inline(always)]
    pub(crate) fn from_slice(slice: &[u8]) -> Self {
        let len: usize = slice.len();
        if len <= MQ_INLINE_PAYLOAD_CAP {
            let mut bytes: [MaybeUninit<u8>; MQ_INLINE_PAYLOAD_CAP] =
                [const { MaybeUninit::uninit() }; MQ_INLINE_PAYLOAD_CAP];
            // SAFETY: `len <= MQ_INLINE_PAYLOAD_CAP` and `MaybeUninit<u8>` has identical layout to `u8`.
            unsafe {
                ptr::copy_nonoverlapping(slice.as_ptr(), bytes.as_mut_ptr().cast::<u8>(), len);
            }
            return Self::Inline {
                len: len as u8,
                bytes,
            };
        }
        Self::Heap(slice.to_vec())
    }

    /// Converts this backup payload into an owned byte vector for requeue or DLQ delivery.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Owned payload bytes.
    #[inline]
    pub(crate) fn into_vec(self) -> Vec<u8> {
        match self {
            Self::Inline { len, bytes } => {
                // SAFETY: `0..len` bytes were initialized by `BackupPayload::from_slice`.
                let initialized: &[u8] =
                    unsafe { slice::from_raw_parts(bytes.as_ptr().cast::<u8>(), usize::from(len)) };
                initialized.to_vec()
            }
            Self::Heap(vec) => vec,
        }
    }
}

/// Inherent helpers for [`InFlightMessage`].
impl InFlightMessage {
    /// Returns the optional expiration timestamp in Unix epoch milliseconds.
    ///
    /// # Returns
    ///
    /// - `Option<u64>` - Expiration deadline if configured.
    #[inline(always)]
    pub(crate) fn expires_at_ms(&self) -> Option<u64> {
        match self {
            Self::Compact(backup) => backup.expires_at_ms,
            Self::Shared(arc) => arc.get_expires_at_ms(),
        }
    }

    /// Returns the configured per-message retry budget (`0` inherits broker default).
    ///
    /// # Returns
    ///
    /// - `u32` - Configured maximum attempts.
    #[inline(always)]
    pub(crate) fn max_retries(&self) -> u32 {
        match self {
            Self::Compact(backup) => backup.max_retries,
            Self::Shared(arc) => arc.get_max_retries(),
        }
    }

    /// Reconstructs an owned [`MqMessage`] stamped with `attempts` for requeue or DLQ routing.
    ///
    /// # Arguments
    ///
    /// - `&str` - Owning topic name.
    /// - `u32` - Delivery attempt count recorded for the lease.
    ///
    /// # Returns
    ///
    /// - `MqMessage` - Reconstructed owned message.
    #[inline]
    pub(crate) fn into_owned_message(self, topic: &str, attempts: u32) -> MqMessage {
        match self {
            Self::Compact(backup) => MqMessage {
                id: backup.id,
                topic: topic.to_owned(),
                key: backup.key,
                payload: backup.payload.into_vec(),
                headers: if backup.headers.is_empty() {
                    HashMap::new()
                } else {
                    backup.headers.into_iter().collect()
                },
                attempts,
                max_retries: backup.max_retries,
                created_at_ms: backup.created_at_ms,
                expires_at_ms: backup.expires_at_ms,
            },
            Self::Shared(arc) => {
                let mut msg: MqMessage =
                    Arc::try_unwrap(arc).unwrap_or_else(|shared: Arc<MqMessage>| (*shared).clone());
                msg.set_attempts(attempts);
                msg
            }
        }
    }
}

/// Releases any occupied `MaybeUninit` inline in-flight slots when [`TopicBrokerState`] is dropped.
impl Drop for TopicBrokerState {
    /// Drops initialized inline in-flight entries indicated by `fast_in_flight_mask`.
    fn drop(&mut self) {
        let Self {
            fast_entries,
            fast_in_flight_mask,
            ..
        } = self;
        let mut bits: u8 = *fast_in_flight_mask;
        *fast_in_flight_mask = 0;
        while bits != 0 {
            let idx: usize = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            unsafe {
                fast_entries[idx].assume_init_drop();
            }
        }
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

    /// Returns the total number of active in-flight deliveries for this topic.
    ///
    /// # Returns
    ///
    /// - `usize` - Active in-flight delivery count.
    #[inline(always)]
    pub(crate) fn total_in_flight(&self) -> usize {
        let Self {
            fast_in_flight_mask,
            in_flight,
            ..
        } = self;
        in_flight.len() + (fast_in_flight_mask.count_ones() as usize)
    }

    /// Reports whether any in-flight lease or queued deadline requires expiry inspection.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when any inline slot is occupied or `deadlines` is non-empty.
    #[inline(always)]
    pub(crate) fn has_pending_deadlines(&self) -> bool {
        let Self {
            fast_in_flight_mask,
            deadlines,
            ..
        } = self;
        *fast_in_flight_mask != 0 || !deadlines.is_empty()
    }

    /// Reports whether any inline or queued in-flight lease has expired at `now_mono_ms`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Current monotonic timestamp in milliseconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one lease requires expiry reclamation.
    #[inline(always)]
    pub(crate) fn has_expired_deadlines(&self, now_mono_ms: u64) -> bool {
        let Self {
            fast_in_flight_mask,
            fast_min_deadline,
            deadlines,
            ..
        } = self;
        (*fast_in_flight_mask != 0 && *fast_min_deadline <= now_mono_ms)
            || deadlines
                .front()
                .is_some_and(|&(deadline, _): &(u64, u64)| deadline <= now_mono_ms)
    }

    /// Inserts an active in-flight delivery, using an inline SoA slot without touching `in_flight` or `deadlines` when available.
    ///
    /// # Arguments
    ///
    /// - `u64` - Unique receipt identifier.
    /// - `u64` - Monotonic visibility expiry timestamp in milliseconds.
    /// - `InFlightEntry` - Leased message state.
    #[inline(always)]
    pub(crate) fn insert_in_flight(
        &mut self,
        receipt_id: u64,
        visible_after_ms: u64,
        entry: InFlightEntry,
    ) {
        let Self {
            fast_receipt_ids,
            fast_deadlines,
            fast_min_deadline,
            fast_entries,
            fast_in_flight_mask,
            in_flight,
            deadlines,
            ..
        } = self;
        let full_mask: u8 = (1u8 << MQ_INLINE_IN_FLIGHT_SLOTS) - 1;
        if *fast_in_flight_mask != full_mask {
            let idx: usize = (!*fast_in_flight_mask).trailing_zeros() as usize;
            fast_receipt_ids[idx] = receipt_id;
            fast_deadlines[idx] = visible_after_ms;
            if visible_after_ms < *fast_min_deadline {
                *fast_min_deadline = visible_after_ms;
            }
            fast_entries[idx].write(entry);
            *fast_in_flight_mask |= 1u8 << idx;
            return;
        }
        in_flight.insert(receipt_id, entry);
        deadlines.push_back((visible_after_ms, receipt_id));
    }

    /// Removes and returns the in-flight delivery matching `receipt_id`, scanning compact inline SoA ids first.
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
            fast_receipt_ids,
            fast_min_deadline,
            fast_entries,
            fast_in_flight_mask,
            in_flight,
            ..
        } = self;
        let mut bits: u8 = *fast_in_flight_mask;
        while bits != 0 {
            let idx: usize = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if fast_receipt_ids[idx] == receipt_id {
                *fast_in_flight_mask &= !(1u8 << idx);
                if *fast_in_flight_mask == 0 {
                    *fast_min_deadline = u64::MAX;
                }
                return Some(unsafe { fast_entries[idx].assume_init_read() });
            }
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
                next_topic_id: AtomicU32::new(0),
                hot_topics: from_fn(|_: usize| OnceLock::new()),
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
        let elapsed: Duration = inner.start_instant.elapsed();
        elapsed
            .as_secs()
            .saturating_mul(1_000)
            .saturating_add(u64::from(elapsed.subsec_millis()))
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

    /// Looks up a topic in the lock-free inline hot topic cache without touching shard locks.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Option<&TopicBroker>` - Borrowed topic broker if cached in a hot slot.
    #[inline(always)]
    fn find_hot_topic(&self, topic: &str) -> Option<&TopicBroker> {
        let Self { inner } = self;
        let tlen: usize = topic.len();
        for slot in &inner.hot_topics {
            let Some(tb) = slot.get() else {
                break;
            };
            if tb.topic.len() == tlen && tb.topic.as_str() == topic {
                return Some(tb.as_ref());
            }
        }
        None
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
        if topic_id < MQ_HOT_TOPIC_CACHE_SLOTS {
            return inner.hot_topics[topic_id].get().map(Arc::as_ref);
        }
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
            |vec: RwLockReadGuard<'_, Vec<Option<Arc<TopicBroker>>>>| {
                vec.get(overflow_idx).and_then(Clone::clone)
            },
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
        let created: Arc<TopicBroker> =
            Arc::clone(write_map.entry(topic.to_owned()).or_insert_with(|| {
                let topic_id: u32 = inner.next_topic_id.fetch_add(1, Ordering::Relaxed);
                let broker: Arc<TopicBroker> = Arc::new(TopicBroker {
                    topic: topic.to_owned(),
                    topic_id,
                    state: Mutex::new(TopicBrokerState {
                        group_index: FnvHashMap::with_hasher(BuildHasherDefault::default()),
                        groups: Vec::new(),
                        explicit_groups: Vec::new(),
                        default_group_idx: MQ_GROUP_UNSET,
                        fast_receipt_ids: [0; MQ_INLINE_IN_FLIGHT_SLOTS],
                        fast_deadlines: [u64::MAX; MQ_INLINE_IN_FLIGHT_SLOTS],
                        fast_min_deadline: u64::MAX,
                        fast_entries: [const { MaybeUninit::uninit() }; MQ_INLINE_IN_FLIGHT_SLOTS],
                        fast_in_flight_mask: 0,
                        in_flight: FnvHashMap::with_hasher(BuildHasherDefault::default()),
                        deadlines: VecDeque::new(),
                        dlq: VecDeque::new(),
                        published_total: 0,
                        next_receipt_seq: 1,
                    }),
                });
                let slot: usize = topic_id as usize;
                if slot < MQ_HOT_TOPIC_CACHE_SLOTS {
                    let _: Result<(), Arc<TopicBroker>> =
                        inner.hot_topics[slot].set(Arc::clone(&broker));
                }
                if slot < MQ_FAST_TOPIC_SLOTS {
                    let _: Result<(), Arc<TopicBroker>> =
                        inner.fast_topics[slot].set(Arc::clone(&broker));
                } else if let Ok(mut overflow) = inner.overflow_topics.write() {
                    let overflow_idx: usize = slot - MQ_FAST_TOPIC_SLOTS;
                    if overflow.len() <= overflow_idx {
                        overflow.resize(overflow_idx + 1, None);
                    }
                    overflow[overflow_idx] = Some(Arc::clone(&broker));
                }
                broker
            }));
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
        if state.deadlines.is_empty() {
            return;
        }
        if state.in_flight.is_empty() {
            state.deadlines.clear();
            return;
        }
        if state
            .deadlines
            .front()
            .is_some_and(|&(_, front_rid): &(u64, u64)| front_rid == settled_receipt_id)
        {
            let _: Option<(u64, u64)> = state.deadlines.pop_front();
        }
        let max_slack: usize = state.total_in_flight().saturating_mul(2).saturating_add(64);
        if state.deadlines.len() > max_slack {
            let TopicBrokerState {
                in_flight,
                deadlines,
                ..
            } = state;
            deadlines.retain(|&(_, rid): &(u64, u64)| in_flight.contains_key(&rid));
        }
    }

    /// Appends `message` to `state.dlq`, evicting the oldest dead-lettered entry once `max_dlq_len` is reached.
    ///
    /// # Arguments
    ///
    /// - `&mut TopicBrokerState` - Locked per-topic broker state.
    /// - `MqMessage` - Dead-lettered message.
    /// - `usize` - Maximum buffered DLQ capacity.
    #[inline]
    fn push_dlq_bounded(state: &mut TopicBrokerState, message: MqMessage, max_dlq_len: usize) {
        if state.dlq.len() >= max_dlq_len {
            let _: Option<MqMessage> = state.dlq.pop_front();
        }
        state.dlq.push_back(message);
    }

    /// Requeues or dead-letters one expired in-flight delivery entry.
    ///
    /// # Arguments
    ///
    /// - `&mut TopicBrokerState` - Locked per-topic broker state.
    /// - `&str` - Owning topic name.
    /// - `InFlightEntry` - Expired in-flight lease entry.
    /// - `usize` - Maximum buffered DLQ capacity.
    /// - `&mut Option<u64>` - Lazily cached current Unix epoch milliseconds.
    #[inline]
    fn reclaim_one_entry(
        state: &mut TopicBrokerState,
        topic: &str,
        entry: InFlightEntry,
        max_dlq_len: usize,
        epoch_cache: &mut Option<u64>,
    ) {
        let group_state: &mut GroupState = &mut state.groups[entry.group_idx];
        group_state.in_flight_count = group_state.in_flight_count.saturating_sub(1);
        if let Some(msg_deadline) = entry.message.expires_at_ms() {
            let now_epoch: u64 = *epoch_cache.get_or_insert_with(now_epoch_ms);
            if now_epoch >= msg_deadline {
                return;
            }
        }
        let max_attempts: u32 = entry.message.max_retries().max(1);
        let owned_msg: MqMessage = entry.message.into_owned_message(topic, entry.attempts);
        if entry.attempts >= max_attempts {
            Self::push_dlq_bounded(state, owned_msg, max_dlq_len);
        } else {
            group_state
                .queue
                .push_front(QueuedMessage::Owned(owned_msg));
        }
    }

    /// Reclaims expired in-flight leases for one topic in `O(k)` via its inline SoA slots and FIFO deadline queue.
    ///
    /// # Arguments
    ///
    /// - `&mut TopicBrokerState` - Locked per-topic broker state.
    /// - `&str` - Owning topic name.
    /// - `u64` - Current monotonic timestamp in milliseconds.
    /// - `usize` - Maximum buffered DLQ capacity.
    #[cold]
    #[inline(never)]
    fn reclaim_expired_topic_leases(
        state: &mut TopicBrokerState,
        topic: &str,
        now_mono_ms: u64,
        max_dlq_len: usize,
    ) {
        let mut epoch_cache: Option<u64> = None;
        let mut bits: u8 = state.fast_in_flight_mask;
        let mut next_min_deadline: u64 = u64::MAX;
        while bits != 0 {
            let idx: usize = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let fast_deadline: u64 = state.fast_deadlines[idx];
            if fast_deadline <= now_mono_ms {
                state.fast_in_flight_mask &= !(1u8 << idx);
                let entry: InFlightEntry = unsafe { state.fast_entries[idx].assume_init_read() };
                Self::reclaim_one_entry(state, topic, entry, max_dlq_len, &mut epoch_cache);
            } else if fast_deadline < next_min_deadline {
                next_min_deadline = fast_deadline;
            }
        }
        state.fast_min_deadline = next_min_deadline;
        if state.in_flight.is_empty() {
            state.deadlines.clear();
            return;
        }
        while let Some(&(deadline, receipt_id)) = state.deadlines.front() {
            if deadline > now_mono_ms {
                break;
            }
            let _: Option<(u64, u64)> = state.deadlines.pop_front();
            let Some(entry) = state.in_flight.remove(&receipt_id) else {
                continue;
            };
            Self::reclaim_one_entry(state, topic, entry, max_dlq_len, &mut epoch_cache);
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
        if state.default_group_idx != MQ_GROUP_UNSET && group == DEFAULT_MQ_GROUP {
            return Some(state.default_group_idx);
        }
        if state.groups.len() <= 8 {
            let gb: &[u8] = group.as_bytes();
            let glen: usize = gb.len();
            return state
                .groups
                .iter()
                .position(|gs: &GroupState| gs.name.len() == glen && gs.name.as_bytes() == gb);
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
    #[inline(always)]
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
        state.published_total = state.published_total.wrapping_add(1);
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
        if let Some(hot) = self.find_hot_topic(message.get_topic()) {
            Self::enqueue_on_topic(hot, message, max_len)?;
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
    #[inline(always)]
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
        if state.has_pending_deadlines() {
            let now_mono: u64 = *mono_cache.get_or_insert_with(|| self.monotonic_now_ms());
            if state.has_expired_deadlines(now_mono) {
                let max_dlq_len: usize = inner.config.get_max_queue_len();
                Self::reclaim_expired_topic_leases(
                    &mut state,
                    &topic_broker.topic,
                    now_mono,
                    max_dlq_len,
                );
            }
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
        let (delivery_msg_src, stored_msg): (Result<MqMessage, Arc<MqMessage>>, InFlightMessage) =
            match queued {
                QueuedMessage::Owned(mut owned) => {
                    owned.set_attempts(next_attempts);
                    let backup: InFlightBackup = InFlightBackup {
                        id: owned.get_id(),
                        key: owned.get_key(),
                        payload: BackupPayload::from_slice(owned.get_payload()),
                        headers: if owned.get_headers().is_empty() {
                            Vec::new()
                        } else {
                            owned
                                .get_headers()
                                .iter()
                                .map(|(k, v): (&String, &String)| (k.clone(), v.clone()))
                                .collect()
                        },
                        max_retries: owned.get_max_retries(),
                        created_at_ms: owned.get_created_at_ms(),
                        expires_at_ms: owned.get_expires_at_ms(),
                    };
                    (Ok(owned), InFlightMessage::Compact(backup))
                }
                QueuedMessage::Shared(arc) => {
                    let stored: InFlightMessage = InFlightMessage::Shared(Arc::clone(&arc));
                    (Err(arc), stored)
                }
            };
        let now_mono: u64 = *mono_cache.get_or_insert_with(|| self.monotonic_now_ms());
        let seq: u64 = state.next_receipt_seq;
        state.next_receipt_seq = seq.wrapping_add(1);
        let receipt_id: u64 = encode_receipt_id(topic_broker.topic_id, seq);
        let visible_after_ms: u64 =
            now_mono.saturating_add(inner.config.get_visibility_timeout_ms());
        state.groups[group_idx].in_flight_count += 1;
        state.insert_in_flight(
            receipt_id,
            visible_after_ms,
            InFlightEntry {
                group_idx,
                attempts: next_attempts,
                message: stored_msg,
            },
        );
        drop(state);
        let delivery_msg: MqMessage = match delivery_msg_src {
            Ok(msg) => msg,
            Err(arc) => {
                let mut cloned: MqMessage = (*arc).clone();
                cloned.set_attempts(next_attempts);
                cloned
            }
        };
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
        if let Some(hot) = self.find_hot_topic(topic) {
            return self.consume_from_topic(hot, group);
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
    #[inline(always)]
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
        let mut bits: u8 = state.fast_in_flight_mask;
        while bits != 0 {
            let idx: usize = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            if state.fast_receipt_ids[idx] == receipt_id {
                state.fast_in_flight_mask &= !(1u8 << idx);
                if state.fast_in_flight_mask == 0 {
                    state.fast_min_deadline = u64::MAX;
                }
                let (group_idx, inline_pod): (usize, bool) = {
                    let entry_ref: &InFlightEntry =
                        unsafe { state.fast_entries[idx].assume_init_ref() };
                    let pod: bool = matches!(
                        &entry_ref.message,
                        InFlightMessage::Compact(backup)
                            if backup.key.is_none()
                                && backup.headers.is_empty()
                                && matches!(backup.payload, BackupPayload::Inline { .. })
                    );
                    (entry_ref.group_idx, pod)
                };
                let group_state: &mut GroupState = &mut state.groups[group_idx];
                group_state.in_flight_count = group_state.in_flight_count.saturating_sub(1);
                group_state.acked_total = group_state.acked_total.saturating_add(1);
                if inline_pod {
                    return Ok(());
                }
                let entry: InFlightEntry = unsafe { state.fast_entries[idx].assume_init_read() };
                drop(state);
                drop(entry);
                return Ok(());
            }
        }
        let Some(entry) = state.in_flight.remove(&receipt_id) else {
            return Err(MqError::UnknownDelivery);
        };
        let group_state: &mut GroupState = &mut state.groups[entry.group_idx];
        group_state.in_flight_count = group_state.in_flight_count.saturating_sub(1);
        group_state.acked_total = group_state.acked_total.saturating_add(1);
        Self::prune_settled_deadlines(&mut state, receipt_id);
        drop(state);
        drop(entry);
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
        if let Some(deadline) = entry.message.expires_at_ms()
            && now_epoch_ms() >= deadline
        {
            drop(state);
            drop(entry);
            return Ok(());
        }
        let max_attempts: u32 = entry.message.max_retries().max(1);
        let owned_msg: MqMessage = entry
            .message
            .into_owned_message(&topic_broker.topic, entry.attempts);
        if requeue && entry.attempts < max_attempts {
            state.groups[entry.group_idx]
                .queue
                .push_back(QueuedMessage::Owned(owned_msg));
        } else {
            let max_dlq_len: usize = self.get_config().get_max_queue_len();
            Self::push_dlq_bounded(&mut state, owned_msg, max_dlq_len);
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
        let owned_topic: Option<Arc<TopicBroker>>;
        let topic_broker: &TopicBroker = if let Some(hot) = self.find_hot_topic(topic) {
            hot
        } else {
            owned_topic = self.get_topic(topic);
            let Some(ref resolved) = owned_topic else {
                return Ok(MqStats::default());
            };
            resolved.as_ref()
        };
        let Ok(mut state) = topic_broker.state.lock() else {
            return Err(MqError::BrokerClosed);
        };
        if state.has_pending_deadlines() {
            let now_mono: u64 = self.monotonic_now_ms();
            if state.has_expired_deadlines(now_mono) {
                let max_dlq_len: usize = inner.config.get_max_queue_len();
                Self::reclaim_expired_topic_leases(
                    &mut state,
                    &topic_broker.topic,
                    now_mono,
                    max_dlq_len,
                );
            }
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
        let published_total: u64 = state.published_total;
        drop(state);
        Ok(MqStats {
            queued,
            in_flight,
            dead_lettered,
            published_total,
            acked_total,
        })
    }

    /// Registers a consumer group on `topic` without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - Registration result.
    #[inline(always)]
    pub async fn subscribe_group(&self, topic: &str, group: &str) -> Result<(), MqError> {
        self.subscribe_group_sync(topic, group)
    }

    /// Publishes one message to its target topic without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `MqMessage` - Message to publish.
    ///
    /// # Returns
    ///
    /// - `Result<u64, MqError>` - Assigned message identifier or [`MqError`].
    #[inline(always)]
    pub async fn publish(&self, message: MqMessage) -> Result<u64, MqError> {
        self.publish_sync(message)
    }

    /// Leases the next available message for `(topic, group)` without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<Option<MqDelivery>, MqError>` - Next leased delivery or `None` when empty.
    #[inline(always)]
    pub async fn consume(&self, topic: &str, group: &str) -> Result<Option<MqDelivery>, MqError> {
        self.consume_sync(topic, group)
    }

    /// Acknowledges successful processing of an active delivery receipt without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Delivery receipt identifier.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - `Ok(())` or [`MqError::UnknownDelivery`].
    #[inline(always)]
    pub async fn ack(&self, receipt_id: u64) -> Result<(), MqError> {
        self.ack_sync(receipt_id)
    }

    /// Negatively acknowledges a delivery without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `u64` - Delivery receipt identifier.
    /// - `bool` - `true` to requeue when retries remain, `false` to move immediately to DLQ.
    ///
    /// # Returns
    ///
    /// - `Result<(), MqError>` - `Ok(())` or [`MqError::UnknownDelivery`].
    #[inline(always)]
    pub async fn nack(&self, receipt_id: u64, requeue: bool) -> Result<(), MqError> {
        self.nack_sync(receipt_id, requeue)
    }

    /// Returns queue depth and throughput statistics for `(topic, group)` without `Box::pin` heap allocation.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    /// - `&str` - Consumer group name.
    ///
    /// # Returns
    ///
    /// - `Result<MqStats, MqError>` - Current queue and DLQ statistics.
    #[inline(always)]
    pub async fn stats(&self, topic: &str, group: &str) -> Result<MqStats, MqError> {
        self.stats_sync(topic, group)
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
        let owned_topic: Option<Arc<TopicBroker>>;
        let topic_broker: &TopicBroker = if let Some(hot) = self.find_hot_topic(topic) {
            hot
        } else {
            owned_topic = self.get_topic(topic);
            let Some(ref resolved) = owned_topic else {
                return Vec::new();
            };
            resolved.as_ref()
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
        let owned_topic: Option<Arc<TopicBroker>>;
        let topic_broker: &TopicBroker = if let Some(hot) = self.find_hot_topic(topic) {
            hot
        } else {
            owned_topic = self.get_topic(topic);
            let Some(ref resolved) = owned_topic else {
                return 0;
            };
            resolved.as_ref()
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
        Box::pin(ready(self.consume_sync(topic, group)))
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
        Box::pin(ready(self.stats_sync(topic, group)))
    }
}

/// Inherent implementation of [`MqPlugin`].
impl MqPlugin {
    /// Initializes `slot` once with the default in-memory broker.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `MqConfig` - Message queue broker configuration.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin instance.
    pub(crate) fn init_in(slot: &OnceLock<Self>, config: MqConfig) -> &Self {
        slot.get_or_init(|| Self {
            broker: InMemoryBroker::new(config.clone()),
            config,
            custom_broker: None,
        })
    }

    /// Initializes `slot` once with a custom pluggable [`MessageBroker`] backend.
    ///
    /// # Arguments
    ///
    /// - `&OnceLock<Self>` - Target initialization cell.
    /// - `MqConfig` - Message queue broker configuration.
    /// - `Arc<dyn MessageBroker>` - Custom message broker implementation.
    ///
    /// # Returns
    ///
    /// - `&Self` - Reference to the initialized plugin instance.
    pub(crate) fn init_with_broker_in(
        slot: &OnceLock<Self>,
        config: MqConfig,
        broker: Arc<dyn MessageBroker>,
    ) -> &Self {
        slot.get_or_init(|| Self {
            broker: InMemoryBroker::new(config.clone()),
            config,
            custom_broker: Some(broker),
        })
    }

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
        Self::init_in(&MQ_PLUGIN, config)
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
        Self::init_with_broker_in(&MQ_PLUGIN, config, broker)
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
