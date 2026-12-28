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

    /// Estimates the encoded wire length of this SSE frame to avoid intermediate buffer growth.
    ///
    /// # Returns
    ///
    /// - `usize` - Upper-bound byte capacity for single-line payloads.
    #[inline(always)]
    fn estimated_encoded_len(&self) -> usize {
        let Self {
            id,
            event,
            data,
            retry,
            comment,
        } = self;
        data.len()
            + id.as_ref().map_or(0, |s: &String| s.len() + 6)
            + event.as_ref().map_or(0, |s: &String| s.len() + 8)
            + comment.as_ref().map_or(0, |s: &String| s.len() + 4)
            + if retry.is_some() { 28 } else { 0 }
            + 8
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
        let extra: usize = id.as_ref().map_or(0, |s: &String| s.len() + 6)
            + event.as_ref().map_or(0, |s: &String| s.len() + 8)
            + comment.as_ref().map_or(0, |s: &String| s.len() + 4)
            + if retry.is_some() { 28 } else { 0 };
        let need: usize = data.len() + extra + 8;
        if out.capacity() < need {
            out.reserve(need);
        }
        let base: *mut u8 = out.as_mut_ptr();
        let mut dst: *mut u8 = base;
        unsafe {
            if extra != 0 {
                if let Some(comment_text) = comment.as_deref() {
                    dst = write_sse_field_raw(dst, SSE_COMMENT_PREFIX.as_bytes(), comment_text);
                }
                if let Some(id_text) = id.as_deref() {
                    dst = write_sse_field_raw(dst, SSE_FIELD_ID.as_bytes(), id_text);
                }
                if let Some(event_text) = event.as_deref() {
                    dst = write_sse_field_raw(dst, SSE_FIELD_EVENT.as_bytes(), event_text);
                }
                if let Some(retry_ms) = *retry {
                    let pfx: &[u8] = SSE_FIELD_RETRY.as_bytes();
                    ptr::copy_nonoverlapping(pfx.as_ptr(), dst, pfx.len());
                    dst = dst.add(pfx.len());
                    let mut digits: [MaybeUninit<u8>; U64_DECIMAL_BUF_LEN] =
                        [MaybeUninit::uninit(); U64_DECIMAL_BUF_LEN];
                    let dslice: &[u8] = format_u64_digits(retry_ms, &mut digits);
                    ptr::copy_nonoverlapping(dslice.as_ptr(), dst, dslice.len());
                    dst = dst.add(dslice.len());
                    *dst = BYTE_LF;
                    dst = dst.add(1);
                }
            }
            let has_data: bool = !data.is_empty() || comment.is_none();
            if has_data {
                let data_bytes: &[u8] = data.as_bytes();
                let data_prefix: &[u8] = SSE_FIELD_DATA.as_bytes();
                if let Some(first_lb) = find_line_break(data_bytes) {
                    out.set_len(dst.offset_from_unsigned(base));
                    encode_multiline_sse_data(out, data_bytes, first_lb);
                    return;
                }
                ptr::copy_nonoverlapping(data_prefix.as_ptr(), dst, data_prefix.len());
                dst = dst.add(data_prefix.len());
                ptr::copy_nonoverlapping(data_bytes.as_ptr(), dst, data_bytes.len());
                dst = dst.add(data_bytes.len());
                ptr::copy_nonoverlapping(SSE_DOUBLE_LF.as_ptr(), dst, SSE_DOUBLE_LF.len());
                dst = dst.add(SSE_DOUBLE_LF.len());
                out.set_len(dst.offset_from_unsigned(base));
                return;
            }
            *dst = BYTE_LF;
            dst = dst.add(1);
            out.set_len(dst.offset_from_unsigned(base));
        }
    }

    /// Encodes this event directly into uninitialized fixed stack buffer `buf` with zero heap allocations.
    ///
    /// # Arguments
    ///
    /// - `&'a mut [MaybeUninit<u8>; SSE_EVENT_STACK_CAP]` - Uninitialized stack wire output buffer.
    ///
    /// # Returns
    ///
    /// - `Option<&'a [u8]>` - Initialized wire bytes inside `buf` when the frame fits.
    #[inline]
    pub(crate) fn encode_into_stack<'a>(
        &self,
        buf: &'a mut [MaybeUninit<u8>; SSE_EVENT_STACK_CAP],
    ) -> Option<&'a [u8]> {
        let Self {
            id,
            event,
            data,
            retry,
            comment,
        } = self;
        let mut pos: usize = 0;
        let base: *mut u8 = buf.as_mut_ptr().cast::<u8>();
        if let Some(comment_text) = comment.as_deref() {
            let pfx: &[u8] = SSE_COMMENT_PREFIX.as_bytes();
            unsafe {
                ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
            }
            pos = write_sanitized_sse_slice(comment_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos].write(BYTE_LF);
            pos += 1;
        }
        if let Some(id_text) = id.as_deref() {
            let pfx: &[u8] = SSE_FIELD_ID.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            unsafe {
                ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
            }
            pos = write_sanitized_sse_slice(id_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos].write(BYTE_LF);
            pos += 1;
        }
        if let Some(event_text) = event.as_deref() {
            let pfx: &[u8] = SSE_FIELD_EVENT.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            unsafe {
                ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
            }
            pos = write_sanitized_sse_slice(event_text, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos].write(BYTE_LF);
            pos += 1;
        }
        if let Some(retry_ms) = *retry {
            let pfx: &[u8] = SSE_FIELD_RETRY.as_bytes();
            if pos + pfx.len() >= SSE_EVENT_STACK_CAP {
                return None;
            }
            unsafe {
                ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
            }
            pos = write_u64_decimal_slice(retry_ms, buf, pos + pfx.len())?;
            if pos >= SSE_EVENT_STACK_CAP {
                return None;
            }
            buf[pos].write(BYTE_LF);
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
                        unsafe {
                            ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
                            ptr::copy_nonoverlapping(
                                rest.as_ptr(),
                                base.add(pos + pfx.len()),
                                rest.len(),
                            );
                        }
                        buf[next - 1].write(BYTE_LF);
                        pos = next;
                        break;
                    }
                    Some(lb) => {
                        let next: usize = pos + pfx.len() + lb + 1;
                        if next >= SSE_EVENT_STACK_CAP {
                            return None;
                        }
                        unsafe {
                            ptr::copy_nonoverlapping(pfx.as_ptr(), base.add(pos), pfx.len());
                            ptr::copy_nonoverlapping(rest.as_ptr(), base.add(pos + pfx.len()), lb);
                        }
                        buf[next - 1].write(BYTE_LF);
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
        buf[pos].write(BYTE_LF);
        Some(unsafe { from_raw_parts(base.cast_const(), pos + 1) })
    }

    /// Encodes this event into WHATWG EventSource wire bytes with CRLF injection sanitization.
    ///
    /// # Returns
    ///
    /// - `Vec<u8>` - Complete SSE frame terminated by `\n\n`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(self.estimated_encoded_len());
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
            .get_or_init(|| {
                let mut stack: [MaybeUninit<u8>; SSE_EVENT_STACK_CAP] =
                    [MaybeUninit::uninit(); SSE_EVENT_STACK_CAP];
                if let Some(slice) = event.encode_into_stack(&mut stack) {
                    return Box::from(slice);
                }
                let mut scratch: SseScratchBuf = take_sse_coalesce_buf();
                event.encode_into(&mut scratch.buf);
                Box::from(scratch.buf.as_slice())
            })
            .as_ref()
    }
}

/// Recycles the borrowed coalesce buffer back to the worker pool on drop.
impl Drop for SseScratchBuf {
    /// Returns the owned scratch buffer to the thread-local pool.
    fn drop(&mut self) {
        let Self { buf } = self;
        return_sse_coalesce_buf(take(buf));
    }
}

/// Inherent implementation of [`SseTopicRing`].
impl SseTopicRing {
    /// Creates an empty, zero-allocation live broadcast ring capped at `capacity`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Maximum unread entries retained before evicting oldest messages.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty topic ring holding zero heap bytes while idle.
    #[inline]
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            replay: VecDeque::new(),
            head_seq: 0,
            next_seq: 0,
            subscribers: 0,
            capacity: capacity.max(1),
            closed: false,
            has_waiters: false,
        }
    }

    /// Appends `(seq, shared)` to the bounded replay history while respecting `replay_cap`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Assigned event sequence number.
    /// - `Arc<SharedSseEvent>` - Event handle to retain for `Last-Event-ID` resume.
    /// - `usize` - Maximum replay entries retained.
    #[inline(always)]
    pub(crate) fn push_replay(&mut self, seq: u64, event: Arc<SharedSseEvent>, replay_cap: usize) {
        let Self { replay, .. } = self;
        if replay.len() >= replay_cap {
            let _: Option<(u64, Arc<SharedSseEvent>)> = replay.pop_front();
        }
        replay.push_back((seq, event));
    }

    /// Reclaims any front entries already read by all subscribers while retaining bounded buffer capacity.
    #[inline]
    fn reclaim_consumed_front(&mut self) {
        let Self {
            entries,
            head_seq,
            next_seq,
            ..
        } = self;
        while entries
            .front()
            .is_some_and(|entry: &SseRingEntry| entry.unread == 0)
        {
            let _: Option<SseRingEntry> = entries.pop_front();
        }
        *head_seq = entries
            .front()
            .map_or(*next_seq, |entry: &SseRingEntry| entry.seq);
        if entries.is_empty() && entries.capacity() > SSE_RING_MAX_RETAIN_CAP {
            entries.shrink_to(SSE_RING_MAX_RETAIN_CAP);
        }
    }

    /// Registers a new live subscriber positioned at the current ring tail.
    ///
    /// # Returns
    ///
    /// - `u64` - Initial delivery cursor for future published events.
    #[inline]
    pub(crate) fn subscribe(&mut self) -> u64 {
        let Self {
            subscribers,
            next_seq,
            ..
        } = self;
        *subscribers += 1;
        *next_seq
    }

    /// Appends one shared event when active subscribers exist and the topic is open.
    ///
    /// # Arguments
    ///
    /// - `Arc<SharedSseEvent>` - Event to fan out zero-copy to active subscribers.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when enqueued and waiting subscribers should be notified.
    #[inline]
    pub(crate) fn push(&mut self, event: Arc<SharedSseEvent>) -> bool {
        let Self {
            entries,
            head_seq,
            next_seq,
            subscribers,
            capacity,
            closed,
            ..
        } = self;
        if *subscribers == 0 || *closed {
            return false;
        }
        if entries.len() >= *capacity {
            let _: Option<SseRingEntry> = entries.pop_front();
            *head_seq = entries
                .front()
                .map_or(*next_seq, |entry: &SseRingEntry| entry.seq);
        }
        let seq: u64 = *next_seq;
        if entries.is_empty() {
            *head_seq = seq;
        }
        entries.push_back(SseRingEntry {
            seq,
            event,
            unread: *subscribers,
        });
        *next_seq = seq + 1;
        true
    }

    /// Pops the next event for `cursor`, reporting lag or topic closure when applicable.
    ///
    /// # Arguments
    ///
    /// - `&mut u64` - Subscriber delivery cursor advanced on read or lag recovery.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<SharedSseEvent>, SseError>>` - Ready event/error, or `None` when caught up.
    #[inline]
    pub(crate) fn try_pop(
        &mut self,
        cursor: &mut u64,
    ) -> Option<Result<Arc<SharedSseEvent>, SseError>> {
        let Self {
            entries,
            head_seq,
            next_seq,
            closed,
            ..
        } = self;
        if *cursor < *head_seq {
            let skipped: u64 = *head_seq - *cursor;
            *cursor = *head_seq;
            return Some(Err(SseError::Lagged(skipped)));
        }
        if *cursor == *head_seq {
            if let Some(front_mut) = entries.front_mut()
                && front_mut.unread > 1
            {
                front_mut.unread -= 1;
                *cursor += 1;
                return Some(Ok(Arc::clone(&front_mut.event)));
            }
            let Some(front) = entries.pop_front() else {
                if *closed {
                    return Some(Err(SseError::ChannelClosed));
                }
                return None;
            };
            *cursor += 1;
            if entries.is_empty() {
                *head_seq = *next_seq;
                if entries.capacity() > SSE_RING_MAX_RETAIN_CAP {
                    entries.shrink_to(SSE_RING_MAX_RETAIN_CAP);
                }
                return Some(Ok(front.event));
            }
            self.reclaim_consumed_front();
            return Some(Ok(front.event));
        }
        if *cursor >= *next_seq {
            if *closed {
                return Some(Err(SseError::ChannelClosed));
            }
            return None;
        }
        let offset: usize = (*cursor - *head_seq) as usize;
        let event: Arc<SharedSseEvent> = Arc::clone(&entries[offset].event);
        entries[offset].unread = entries[offset].unread.saturating_sub(1);
        *cursor += 1;
        Some(Ok(event))
    }

    /// Unregisters a disconnecting subscriber and releases unread references and empty backing storage.
    ///
    /// # Arguments
    ///
    /// - `u64` - Subscriber's last unconsumed delivery cursor.
    #[inline]
    pub(crate) fn unsubscribe(&mut self, cursor: u64) {
        let Self {
            entries,
            head_seq,
            next_seq,
            subscribers,
            ..
        } = self;
        *subscribers = subscribers.saturating_sub(1);
        let start_seq: u64 = cursor.max(*head_seq);
        if start_seq < *next_seq {
            let start_idx: usize = (start_seq - *head_seq) as usize;
            for entry in entries.iter_mut().skip(start_idx) {
                entry.unread = entry.unread.saturating_sub(1);
            }
            self.reclaim_consumed_front();
        }
        let Self { entries, .. } = self;
        if entries.is_empty() && entries.capacity() > 0 {
            *entries = VecDeque::new();
        }
    }

    /// Marks the ring closed so idle subscribers wake and observe [`SseError::ChannelClosed`].
    #[inline]
    pub(crate) fn close(&mut self) {
        let Self {
            entries, closed, ..
        } = self;
        *closed = true;
        if entries.is_empty() && entries.capacity() > 0 {
            *entries = VecDeque::new();
        }
    }
}

/// Inherent implementation of [`SseHeartbeatWheel`].
impl SseHeartbeatWheel {
    /// Creates a new staggered heartbeat wheel with `bucket_count` independent watch channels.
    ///
    /// # Arguments
    ///
    /// - `usize` - Number of phase buckets (`1` or [`SSE_HEARTBEAT_BUCKETS`]).
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized active heartbeat wheel.
    pub(crate) fn new(bucket_count: usize) -> Self {
        let mut buckets: Vec<Sender<u64>> = Vec::with_capacity(bucket_count);
        for _ in 0..bucket_count {
            let (tx, _): (Sender<u64>, Receiver<u64>) = watch::channel(0u64);
            buckets.push(tx);
        }
        Self {
            buckets: buckets.into_boxed_slice(),
            phase: AtomicUsize::new(0),
            alive: AtomicBool::new(true),
        }
    }

    /// Subscribes to the bucket farthest from the next tick so the first heartbeat waits ~1 full period.
    ///
    /// # Returns
    ///
    /// - `Receiver<u64>` - Watch receiver positioned on the most recently ticked phase bucket.
    #[inline]
    pub(crate) fn subscribe_staggered(&self) -> Receiver<u64> {
        let Self { buckets, phase, .. } = self;
        let len: usize = buckets.len();
        let cur: usize = phase.load(Ordering::Acquire);
        let bucket_idx: usize = (cur.wrapping_add(len - 1)) % len;
        let mut rx: Receiver<u64> = buckets[bucket_idx].subscribe();
        let _: u64 = *rx.borrow_and_update();
        rx
    }

    /// Counts active heartbeat receivers across all buckets.
    ///
    /// # Returns
    ///
    /// - `usize` - Sum of live receivers across all wheel buckets.
    #[inline]
    pub(crate) fn total_receivers(&self) -> usize {
        let Self { buckets, .. } = self;
        let mut total: usize = 0;
        for bucket in buckets.iter() {
            total += bucket.receiver_count();
        }
        total
    }
}

/// Inherent implementation of [`SseHubInner`].
impl SseHubInner {
    /// Subscribes to a runtime-scoped shared staggered heartbeat bucket for `heartbeat_ms`.
    ///
    /// # Arguments
    ///
    /// - `&Arc<Self>` - Shared hub interior state.
    /// - `u64` - Desired heartbeat interval in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Receiver<u64>` - Watch receiver firing once every `heartbeat_ms` without per-connection timers.
    pub(crate) fn subscribe_heartbeat(self: &Arc<Self>, heartbeat_ms: u64) -> Receiver<u64> {
        let Self { heartbeats, .. } = self.as_ref();
        let key: (Id, u64) = (Handle::current().id(), heartbeat_ms);
        let Ok(mut map) = heartbeats.lock() else {
            let (tx, rx): (Sender<u64>, Receiver<u64>) = watch::channel(0u64);
            drop(tx);
            return rx;
        };
        if let Some(existing) = map.get(&key)
            && existing.alive.load(Ordering::Acquire)
        {
            return existing.subscribe_staggered();
        }
        let bucket_count: usize = if heartbeat_ms >= SSE_HEARTBEAT_MULTI_BUCKET_MIN_MS {
            SSE_HEARTBEAT_BUCKETS
        } else {
            1
        };
        let wheel: Arc<SseHeartbeatWheel> = Arc::new(SseHeartbeatWheel::new(bucket_count));
        let rx: Receiver<u64> = wheel.subscribe_staggered();
        let _: Option<Arc<SseHeartbeatWheel>> = map.insert(key, Arc::clone(&wheel));
        let step_micros: u64 = heartbeat_ms
            .saturating_mul(SSE_MICROS_PER_MS)
            .checked_div(bucket_count as u64)
            .unwrap_or(SSE_HEARTBEAT_MIN_STEP_MICROS)
            .max(SSE_HEARTBEAT_MIN_STEP_MICROS);
        let step: Duration = Duration::from_micros(step_micros);
        let hub_weak: Weak<SseHubInner> = Arc::downgrade(self);
        let _: JoinHandle<()> = spawn(drive_sse_heartbeat_wheel(hub_weak, key, wheel, step));
        rx
    }
}

/// Inherent lookup and mutation helpers for [`SseShardBucket`].
impl SseShardBucket {
    /// Looks up a topic state by precomputed `hash` and `topic` name.
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit topic hash.
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Option<&Arc<TopicState>>` - Matching topic state, if registered.
    #[inline(always)]
    pub(crate) fn get(&self, hash: u64, topic: &str) -> Option<&Arc<TopicState>> {
        let Self { small, overflow } = self;
        if let Some(map) = overflow {
            return map.get(topic);
        }
        for (h, k, v) in small.iter() {
            if *h == hash && k.as_ref() == topic {
                return Some(v);
            }
        }
        None
    }

    /// Looks up both the shared key and state for `topic` by precomputed `hash`.
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit topic hash.
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Option<(&Arc<str>, &Arc<TopicState>)>` - Matching key and state pair, if present.
    #[inline(always)]
    pub(crate) fn get_key_value(
        &self,
        hash: u64,
        topic: &str,
    ) -> Option<(&Arc<str>, &Arc<TopicState>)> {
        let Self { small, overflow } = self;
        if let Some(map) = overflow {
            return map.get_key_value(topic);
        }
        for (h, k, v) in small.iter() {
            if *h == hash && k.as_ref() == topic {
                return Some((k, v));
            }
        }
        None
    }

    /// Inserts a new `(hash, key, state)` entry, promoting to `SseShardMap` beyond [`SSE_SMALL_SHARD_LIMIT`].
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit topic hash.
    /// - `Arc<str>` - Shared topic key.
    /// - `Arc<TopicState>` - New topic state handle.
    #[inline]
    pub(crate) fn insert(&mut self, hash: u64, key: Arc<str>, state: Arc<TopicState>) {
        let Self { small, overflow } = self;
        if let Some(map) = overflow {
            let _: Option<Arc<TopicState>> = map.insert(key, state);
            return;
        }
        if small.len() < SSE_SMALL_SHARD_LIMIT {
            small.push((hash, key, state));
            return;
        }
        let mut map: SseShardMap = HashMap::with_capacity_and_hasher(
            SSE_SMALL_SHARD_LIMIT * 2,
            BuildHasherDefault::default(),
        );
        for (_, old_k, old_v) in small.drain(..) {
            let _: Option<Arc<TopicState>> = map.insert(old_k, old_v);
        }
        let _: Option<Arc<TopicState>> = map.insert(key, state);
        *overflow = Some(map);
    }

    /// Removes `topic` by precomputed `hash` and returns its [`TopicState`] if present.
    ///
    /// # Arguments
    ///
    /// - `u64` - Precomputed 64-bit topic hash.
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<TopicState>>` - Removed topic state, if found.
    #[inline]
    pub(crate) fn remove(&mut self, hash: u64, topic: &str) -> Option<Arc<TopicState>> {
        let Self { small, overflow } = self;
        if let Some(map) = overflow {
            return map.remove(topic);
        }
        let pos: usize =
            small
                .iter()
                .position(|(h, k, _): &(u64, Arc<str>, Arc<TopicState>)| {
                    *h == hash && k.as_ref() == topic
                })?;
        Some(small.swap_remove(pos).2)
    }

    /// Extends `out` with owned copies of every active topic key in this shard.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<String>` - Destination topic name list.
    #[inline]
    pub(crate) fn collect_keys(&self, out: &mut Vec<String>) {
        let Self { small, overflow } = self;
        if let Some(map) = overflow {
            out.extend(map.keys().map(|key: &Arc<str>| key.as_ref().to_owned()));
            return;
        }
        out.extend(
            small
                .iter()
                .map(|(_, key, _): &(u64, Arc<str>, Arc<TopicState>)| key.as_ref().to_owned()),
        );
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
            map: RwLock::new(SseShardBucket::default()),
        }));
        Self {
            inner: Arc::new(SseHubInner {
                config,
                next_seq: AtomicU64::new(1),
                active_topics: AtomicUsize::new(0),
                shards,
                heartbeats: Mutex::new(HashMap::new()),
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

    /// Looks up or inserts the [`TopicState`] without cloning its `Arc<str>` key for publish paths.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<TopicState>, SseError>` - Shared topic state, or [`SseError::TopicLimitReached`].
    #[inline]
    fn get_or_create_topic_state(&self, topic_name: &str) -> Result<Arc<TopicState>, SseError> {
        let Self { inner } = self;
        let hash: u64 = sse_topic_hash(topic_name);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        let shard: &RwLock<SseShardBucket> = &inner.shards[shard_idx].map;
        if let Ok(read_map) = shard.read()
            && let Some(existing_state) = read_map.get(hash, topic_name)
        {
            return Ok(Arc::clone(existing_state));
        }
        self.get_or_create_topic(topic_name)
            .map(|(_, state): (Arc<str>, Arc<TopicState>)| state)
    }

    /// Inserts or retrieves the shared topic key and [`TopicState`] under the shard write lock.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Result<(Arc<str>, Arc<TopicState>), SseError>` - Shared topic key and state, or error.
    pub(crate) fn get_or_create_topic_write(
        &self,
        topic_name: &str,
    ) -> Result<(Arc<str>, Arc<TopicState>), SseError> {
        let Self { inner } = self;
        let hash: u64 = sse_topic_hash(topic_name);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        let shard: &RwLock<SseShardBucket> = &inner.shards[shard_idx].map;
        let Ok(mut write_map) = shard.write() else {
            return Err(SseError::ChannelClosed);
        };
        if let Some((existing_key, existing_state)) = write_map.get_key_value(hash, topic_name) {
            return Ok((Arc::clone(existing_key), Arc::clone(existing_state)));
        }
        let max_topics: usize = inner.config.get_max_topics();
        if inner
            .active_topics
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur: usize| {
                if cur < max_topics {
                    Some(cur + 1)
                } else {
                    None
                }
            })
            .is_err()
        {
            return Err(SseError::TopicLimitReached);
        }
        let chan_cap: usize = inner.config.get_channel_capacity().max(1);
        let state: Arc<TopicState> = Arc::new(TopicState {
            subscribers: AtomicUsize::new(0),
            next_seq: AtomicU64::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
            ring: Mutex::new(SseTopicRing::new(chan_cap)),
        });
        let topic_key: Arc<str> = Arc::from(topic_name);
        write_map.insert(hash, Arc::clone(&topic_key), Arc::clone(&state));
        Ok((topic_key, state))
    }

    /// Looks up or inserts the shared topic key and [`TopicState`] using read-fast sharding.
    ///
    /// # Arguments
    ///
    /// - `&str` - Topic name.
    ///
    /// # Returns
    ///
    /// - `Result<(Arc<str>, Arc<TopicState>), SseError>` - Shared topic key and state, or [`SseError::TopicLimitReached`].
    #[inline]
    fn get_or_create_topic(
        &self,
        topic_name: &str,
    ) -> Result<(Arc<str>, Arc<TopicState>), SseError> {
        let Self { inner } = self;
        let hash: u64 = sse_topic_hash(topic_name);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        let shard: &RwLock<SseShardBucket> = &inner.shards[shard_idx].map;
        if let Ok(read_map) = shard.read()
            && let Some((existing_key, existing_state)) = read_map.get_key_value(hash, topic_name)
        {
            return Ok((Arc::clone(existing_key), Arc::clone(existing_state)));
        }
        self.get_or_create_topic_write(topic_name)
    }

    /// Publishes one event into an already-resolved [`TopicState`] under a single ring lock.
    ///
    /// # Arguments
    ///
    /// - `&SseHubInner` - Owning hub interior.
    /// - `&TopicState` - Resolved target topic state.
    /// - `SseEvent` - Event to stamp and enqueue.
    ///
    /// # Returns
    ///
    /// - `u64` - Assigned monotonic sequence identifier.
    #[inline]
    fn publish_to_state(inner: &SseHubInner, state: &TopicState, mut event: SseEvent) -> u64 {
        let seq: u64 = inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let replay_cap: usize = inner.config.get_replay_capacity();
        let has_subs: bool = state.subscribers.load(Ordering::Acquire) > 0;
        if replay_cap == 0 && !has_subs {
            return seq;
        }
        let SseEvent { id, .. } = &mut event;
        if id.is_none() {
            *id = Some(format_u64_string(seq));
        }
        let shared: Arc<SharedSseEvent> = Arc::new(SharedSseEvent::new(event));
        let should_notify: bool =
            state
                .ring
                .lock()
                .is_ok_and(|mut ring: MutexGuard<'_, SseTopicRing>| {
                    if replay_cap > 0 {
                        if has_subs {
                            ring.push_replay(seq, Arc::clone(&shared), replay_cap);
                            let ok: bool = ring.push(shared);
                            if ok {
                                state.next_seq.store(ring.next_seq, Ordering::Release);
                                let wake: bool = ring.has_waiters;
                                ring.has_waiters = false;
                                return wake;
                            }
                            return false;
                        }
                        ring.push_replay(seq, shared, replay_cap);
                        return false;
                    }
                    let ok: bool = ring.push(shared);
                    if ok {
                        state.next_seq.store(ring.next_seq, Ordering::Release);
                        let wake: bool = ring.has_waiters;
                        ring.has_waiters = false;
                        return wake;
                    }
                    false
                });
        if should_notify {
            state.notify.notify_waiters();
        }
        seq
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
    pub fn publish<T>(&self, topic: T, event: SseEvent) -> Result<u64, SseError>
    where
        T: Into<String>,
    {
        let Self { inner } = self;
        let topic_name: String = topic.into();
        let hash: u64 = sse_topic_hash(&topic_name);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        if let Ok(read_map) = inner.shards[shard_idx].map.read()
            && let Some(existing_state) = read_map.get(hash, topic_name.as_str())
        {
            return Ok(Self::publish_to_state(inner, existing_state, event));
        }
        let (_, state): (Arc<str>, Arc<TopicState>) =
            self.get_or_create_topic_write(&topic_name)?;
        Ok(Self::publish_to_state(inner, &state, event))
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
        let state: Arc<TopicState> = self.get_or_create_topic_state(&topic_name)?;
        let replay_cap: usize = inner.config.get_replay_capacity();
        let has_subs: bool = state.subscribers.load(Ordering::Acquire) > 0;
        let exact_batch_base: Option<u64> = if upper == Some(lower) && lower > 0 {
            Some(inner.next_seq.fetch_add(lower as u64, Ordering::Relaxed))
        } else {
            None
        };
        let mut ring_guard: Option<MutexGuard<'_, SseTopicRing>> = if replay_cap > 0 || has_subs {
            state.ring.lock().ok()
        } else {
            None
        };
        let mut latest_ring_seq: Option<u64> = None;
        let mut should_notify: bool = false;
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
            if let Some(ring) = ring_guard.as_mut() {
                let SseEvent { id, .. } = &mut event;
                if id.is_none() {
                    *id = Some(format_u64_string(seq));
                }
                let shared: Arc<SharedSseEvent> = Arc::new(SharedSseEvent::new(event));
                if replay_cap > 0 {
                    if has_subs {
                        ring.push_replay(seq, Arc::clone(&shared), replay_cap);
                    } else {
                        ring.push_replay(seq, shared, replay_cap);
                        current = iter.next();
                        continue;
                    }
                }
                if ring.push(shared) {
                    latest_ring_seq = Some(ring.next_seq);
                    if ring.has_waiters {
                        ring.has_waiters = false;
                        should_notify = true;
                    }
                }
            }
            current = iter.next();
        }
        if let Some(next_seq) = latest_ring_seq {
            state.next_seq.store(next_seq, Ordering::Release);
        }
        drop(ring_guard);
        if should_notify {
            state.notify.notify_waiters();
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
        let (topic_key, state): (Arc<str>, Arc<TopicState>) =
            self.get_or_create_topic(&topic_name)?;
        let (cursor, replayed): (u64, Option<Box<SseReplayBatch>>) = match state.ring.lock() {
            Ok(mut ring) => {
                let next_cursor: u64 = ring.subscribe();
                let mut batch: Option<Box<SseReplayBatch>> = None;
                if let Some(last_id) = after_seq {
                    let start_idx: usize = ring
                        .replay
                        .partition_point(|(seq, _): &(u64, Arc<SharedSseEvent>)| *seq <= last_id);
                    let count: usize = ring.replay.len().saturating_sub(start_idx);
                    if count > 0 {
                        let mut items: Vec<Arc<SharedSseEvent>> = Vec::with_capacity(count);
                        for (_, ev) in ring.replay.range(start_idx..) {
                            items.push(Arc::clone(ev));
                        }
                        batch = Some(Box::new(SseReplayBatch {
                            items: items.into_boxed_slice(),
                            next: 0,
                        }));
                    }
                }
                (next_cursor, batch)
            }
            Err(_) => return Err(SseError::ChannelClosed),
        };
        state.subscribers.fetch_add(1, Ordering::Release);
        Ok(SseSubscription {
            topic: topic_key,
            state,
            hub: Arc::clone(inner),
            replayed,
            cursor,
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
        let hash: u64 = sse_topic_hash(topic);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        let removed: Option<Arc<TopicState>> = inner.shards[shard_idx].map.write().ok().and_then(
            |mut write_map: RwLockWriteGuard<'_, SseShardBucket>| write_map.remove(hash, topic),
        );
        if let Some(state) = removed {
            inner.active_topics.fetch_sub(1, Ordering::AcqRel);
            if let Ok(mut ring) = state.ring.lock() {
                ring.close();
                state.closed.store(true, Ordering::Release);
            }
            state.notify.notify_waiters();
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
                read_map.collect_keys(&mut names);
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
        let hash: u64 = sse_topic_hash(topic);
        let shard_idx: usize = sse_shard_index_from_hash(hash);
        inner.shards[shard_idx]
            .map
            .read()
            .ok()
            .and_then(|map: RwLockReadGuard<'_, SseShardBucket>| {
                map.get(hash, topic)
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

    /// Pops one buffered `Last-Event-ID` replay event and frees the replay batch once drained.
    ///
    /// # Returns
    ///
    /// - `Option<Arc<SharedSseEvent>>` - Next buffered replay event, or `None`.
    #[inline]
    fn pop_replayed(&mut self) -> Option<Arc<SharedSseEvent>> {
        let Self { replayed, .. } = self;
        let batch: &mut SseReplayBatch = replayed.as_deref_mut()?;
        let item: Arc<SharedSseEvent> = Arc::clone(&batch.items[batch.next]);
        batch.next += 1;
        if batch.next >= batch.items.len() {
            *replayed = None;
        }
        Some(item)
    }

    /// Attempts to receive one live event from `state` without registering a waiter.
    ///
    /// # Arguments
    ///
    /// - `&TopicState` - Topic delivery state.
    /// - `&mut u64` - Subscriber delivery cursor.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<SharedSseEvent>, SseError>>` - Ready event/error, or `None` if idle.
    #[inline]
    fn try_recv_live_state(
        state: &TopicState,
        cursor: &mut u64,
    ) -> Option<Result<Arc<SharedSseEvent>, SseError>> {
        if *cursor >= state.next_seq.load(Ordering::Acquire)
            && !state.closed.load(Ordering::Acquire)
        {
            return None;
        }
        match state.ring.lock() {
            Ok(mut ring) => ring.try_pop(cursor),
            Err(_) => Some(Err(SseError::ChannelClosed)),
        }
    }

    /// Awaits the next live event on `TopicState::notify` when the fast sync probe found no queued data.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<SharedSseEvent>, SseError>` - Next shared SSE event or channel error.
    #[cold]
    async fn recv_shared_wait(&mut self) -> Result<Arc<SharedSseEvent>, SseError> {
        let Self { state, cursor, .. } = self;
        loop {
            let notified: Notified<'_> = state.notify.notified();
            let mut pinned: Pin<&mut Notified<'_>> = pin!(notified);
            pinned.as_mut().enable();
            if let Some(res) = match state.ring.lock() {
                Ok(mut ring) => {
                    let popped: Option<Result<Arc<SharedSseEvent>, SseError>> =
                        ring.try_pop(cursor);
                    if popped.is_none() {
                        ring.has_waiters = true;
                    }
                    popped
                }
                Err(_) => Some(Err(SseError::ChannelClosed)),
            } {
                return res;
            }
            pinned.await;
        }
    }

    /// Receives the next shared event handle without cloning the underlying `SseEvent`.
    ///
    /// # Returns
    ///
    /// - `Result<Arc<SharedSseEvent>, SseError>` - Next shared SSE event or channel error.
    #[inline]
    pub(crate) async fn recv_shared(&mut self) -> Result<Arc<SharedSseEvent>, SseError> {
        if let Some(shared) = self.pop_replayed() {
            return Ok(shared);
        }
        let Self { state, cursor, .. } = self;
        if let Some(res) = Self::try_recv_live_state(state, cursor) {
            return res;
        }
        self.recv_shared_wait().await
    }

    /// Attempts to receive one live event from the topic ring without awaiting.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<SharedSseEvent>, SseError>>` - Ready event/error, or `None` if idle.
    #[inline]
    fn try_recv_live(&mut self) -> Option<Result<Arc<SharedSseEvent>, SseError>> {
        let Self { state, cursor, .. } = self;
        Self::try_recv_live_state(state, cursor)
    }

    /// Attempts to receive an already-queued shared event without awaiting for wire batch coalescing.
    ///
    /// # Returns
    ///
    /// - `Option<Result<Arc<SharedSseEvent>, SseError>>` - Ready event/error, or `None` if empty.
    #[inline]
    pub(crate) fn try_recv_shared(&mut self) -> Option<Result<Arc<SharedSseEvent>, SseError>> {
        if let Some(shared) = self.pop_replayed() {
            return Some(Ok(shared));
        }
        self.try_recv_live()
    }

    /// Drains additional already-queued events into `out` under a single ring lock up to `max_bytes`.
    ///
    /// # Arguments
    ///
    /// - `&mut Vec<u8>` - Destination wire coalesce buffer.
    /// - `usize` - Maximum total bytes to accumulate in `out`.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` if the topic closed after draining, `false` otherwise.
    #[inline]
    pub(crate) fn drain_queued_into(&mut self, out: &mut Vec<u8>, max_bytes: usize) -> bool {
        while out.len() < max_bytes {
            let Some(ev) = self.pop_replayed() else {
                break;
            };
            out.extend_from_slice(ev.encoded_bytes());
        }
        if out.len() >= max_bytes {
            return false;
        }
        let Self { state, cursor, .. } = self;
        let Ok(mut ring) = state.ring.lock() else {
            return true;
        };
        while out.len() < max_bytes {
            match ring.try_pop(cursor) {
                Some(Ok(ev)) => out.extend_from_slice(ev.encoded_bytes()),
                Some(Err(SseError::Lagged(_))) => continue,
                Some(Err(_)) => return true,
                None => break,
            }
        }
        false
    }

    /// Receives the next event (draining `Last-Event-ID` replay entries before live broadcasts).
    ///
    /// # Returns
    ///
    /// - `Result<SseEvent, SseError>` - Next SSE event or channel error.
    pub async fn recv(&mut self) -> Result<SseEvent, SseError> {
        let shared: Arc<SharedSseEvent> = self.recv_shared().await?;
        let Self { hub, .. } = self;
        if hub.config.get_replay_capacity() == 0 {
            match Arc::try_unwrap(shared) {
                Ok(owned) => return Ok(owned.event),
                Err(shared_arc) => return Ok(shared_arc.event.clone()),
            }
        }
        Ok(shared.event.clone())
    }
}

/// Implements [`Drop`] for [`SseSubscription`].
impl Drop for SseSubscription {
    /// Releases unread ring slots and evicts empty ephemeral topics when the last subscriber disconnects.
    fn drop(&mut self) {
        let Self {
            hub,
            topic,
            state,
            cursor,
            ..
        } = self;
        let mut has_replay: bool = false;
        if let Ok(mut ring) = state.ring.lock() {
            ring.unsubscribe(*cursor);
            has_replay = !ring.replay.is_empty();
        }
        if state.subscribers.fetch_sub(1, Ordering::AcqRel) > 1 || has_replay {
            return;
        }
        evict_topic_if_idle(hub, topic, state);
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
        ctx.get_mut_response().set_headers_batch(&[
            (CONTENT_TYPE, SSE_CONTENT_TYPE),
            (CACHE_CONTROL, SSE_CACHE_CONTROL),
            (SSE_ACCEL_BUFFERING_HEADER, SSE_ACCEL_BUFFERING_VALUE),
        ]);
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
        let mut stack: [MaybeUninit<u8>; SSE_EVENT_STACK_CAP] =
            [MaybeUninit::uninit(); SSE_EVENT_STACK_CAP];
        if let Some(slice) = event.encode_into_stack(&mut stack) {
            return stream
                .try_send(slice)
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
            let mut stack: [MaybeUninit<u8>; SSE_COMMENT_STACK_CAP] =
                [MaybeUninit::uninit(); SSE_COMMENT_STACK_CAP];
            let base: *mut u8 = stack.as_mut_ptr().cast::<u8>();
            unsafe {
                ptr::copy_nonoverlapping(pfx.as_ptr(), base, pfx.len());
            }
            let pos: usize =
                write_sanitized_sse_slice(comment, &mut stack, pfx.len()).unwrap_or(pfx.len());
            stack[pos].write(BYTE_LF);
            stack[pos + 1].write(BYTE_LF);
            let wire: &[u8] = unsafe { from_raw_parts(base.cast_const(), pos + 2) };
            return stream
                .try_send(wire)
                .await
                .map_err(|err: ResponseError| SseError::Transport(err.to_string()));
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

    /// Coalesces two or more ready events into a pooled scratch buffer and writes them in one send.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut SseSubscription` - Active topic subscription.
    /// - `Arc<SharedSseEvent>` - First received event.
    /// - `Arc<SharedSseEvent>` - Second already-ready event.
    ///
    /// # Returns
    ///
    /// - `Result<bool, SseError>` - `Ok(true)` if the channel closed after draining, `Ok(false)` otherwise.
    #[cold]
    async fn send_coalesced_burst(
        stream: &mut Stream,
        subscription: &mut SseSubscription,
        first: Arc<SharedSseEvent>,
        second: Arc<SharedSseEvent>,
    ) -> Result<bool, SseError> {
        let mut scratch: SseScratchBuf = take_sse_coalesce_buf();
        scratch.buf.extend_from_slice(first.encoded_bytes());
        drop(first);
        scratch.buf.extend_from_slice(second.encoded_bytes());
        drop(second);
        let closed_after: bool =
            subscription.drain_queued_into(&mut scratch.buf, SSE_COALESCE_MAX_BYTES);
        stream
            .try_send(&scratch.buf)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
        Ok(closed_after)
    }

    /// Sends one already-received shared event plus any queued events coalesced through a pooled buffer.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut SseSubscription` - Active topic subscription.
    /// - `Arc<SharedSseEvent>` - First received event.
    ///
    /// # Returns
    ///
    /// - `Result<bool, SseError>` - `Ok(true)` if the channel closed after draining, `Ok(false)` to keep streaming.
    async fn send_coalesced_events(
        stream: &mut Stream,
        subscription: &mut SseSubscription,
        first: Arc<SharedSseEvent>,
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
                    Some(Err(_)) => {
                        closed_after = true;
                        break;
                    }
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
        Box::pin(Self::send_coalesced_burst(
            stream,
            subscription,
            first,
            second,
        ))
        .await
    }

    /// Sends the prepared SSE HTTP response head and optional reconnect hint in one write.
    ///
    /// # Arguments
    ///
    /// - `&mut Stream` - Active Hyperlane client stream.
    /// - `&mut Context` - Active Hyperlane request context.
    /// - `u64` - Optional reconnect retry hint in milliseconds.
    ///
    /// # Returns
    ///
    /// - `Result<(), SseError>` - `Ok(())` when sent, or [`SseError::Transport`].
    async fn send_initial_head(
        stream: &mut Stream,
        ctx: &mut Context,
        retry_ms: u64,
    ) -> Result<(), SseError> {
        let head: Vec<u8> = build_initial_sse_head(ctx, retry_ms);
        stream
            .try_send(&head)
            .await
            .map_err(|err: ResponseError| SseError::Transport(err.to_string()))
    }

    /// Prepares headers, sends the HTTP head, and pumps `subscription` with shared heartbeats until disconnect.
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
        let retry_ms: u64 = config.get_retry_ms();
        let heartbeat_ms: u64 = config.get_heartbeat_ms();
        Self::send_initial_head(stream, ctx, retry_ms).await?;
        let mut heartbeat: Option<Receiver<u64>> = if heartbeat_ms > 0 {
            Some(subscription.hub.subscribe_heartbeat(heartbeat_ms))
        } else {
            None
        };
        loop {
            match next_sse_action(&mut subscription, &mut heartbeat).await {
                SseLoopAction::Event(shared) => {
                    if Self::send_coalesced_events(stream, &mut subscription, shared).await? {
                        stream.set_closed(true);
                        return Ok(());
                    }
                }
                SseLoopAction::Heartbeat => {
                    stream
                        .try_send(SSE_HEARTBEAT_FRAME)
                        .await
                        .map_err(|err: ResponseError| SseError::Transport(err.to_string()))?;
                }
                SseLoopAction::Closed => {
                    stream.set_closed(true);
                    return Ok(());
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
