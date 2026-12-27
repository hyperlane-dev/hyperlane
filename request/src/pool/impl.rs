use super::*;

/// Implements [`AsyncRead`] for [`AsyncClientTransport`] with static dispatch on TCP/TLS.
impl AsyncRead for AsyncClientTransport {
    /// Polls to read bytes from the underlying concrete transport.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport handle.
    /// - `&mut Context<'_>` - Async task context.
    /// - `&mut ReadBuf<'_>` - Destination read buffer.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Poll status of the read operation.
    #[inline(always)]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
            Self::Proxy(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

/// Implements [`AsyncWrite`] for [`AsyncClientTransport`] with static dispatch on TCP/TLS.
impl AsyncWrite for AsyncClientTransport {
    /// Polls to write bytes into the underlying concrete transport.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport handle.
    /// - `&mut Context<'_>` - Async task context.
    /// - `&[u8]` - Source byte slice to transmit.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<usize>>` - Number of bytes written or pending state.
    #[inline(always)]
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
            Self::Proxy(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    /// Polls to flush buffered outbound bytes on the underlying transport.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport handle.
    /// - `&mut Context<'_>` - Async task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once flushed.
    #[inline(always)]
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_flush(cx),
            Self::Proxy(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    /// Polls to gracefully shut down the write half of the underlying transport.
    ///
    /// # Arguments
    ///
    /// - `Pin<&mut Self>` - Pinned transport handle.
    /// - `&mut Context<'_>` - Async task context.
    ///
    /// # Returns
    ///
    /// - `Poll<io::Result<()>>` - Ready once shut down.
    #[inline(always)]
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
            Self::Proxy(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Implements [`Read`] for [`SyncClientTransport`] with static dispatch on TCP/TLS.
impl Read for SyncClientTransport {
    /// Reads bytes synchronously from the underlying concrete transport.
    ///
    /// # Arguments
    ///
    /// - `&mut [u8]` - Destination buffer.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of bytes read.
    #[inline(always)]
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
            Self::Proxy(stream) => stream.read(buf),
        }
    }
}

/// Implements [`Write`] for [`SyncClientTransport`] with static dispatch on TCP/TLS.
impl Write for SyncClientTransport {
    /// Writes bytes synchronously to the underlying concrete transport.
    ///
    /// # Arguments
    ///
    /// - `&[u8]` - Source bytes to transmit.
    ///
    /// # Returns
    ///
    /// - `io::Result<usize>` - Number of bytes written.
    #[inline(always)]
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
            Self::Proxy(stream) => stream.write(buf),
        }
    }

    /// Flushes any buffered writes on the underlying concrete transport.
    ///
    /// # Returns
    ///
    /// - `io::Result<()>` - Flush completion result.
    #[inline(always)]
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            Self::Proxy(stream) => stream.flush(),
        }
    }
}

/// Inherent implementation of [`SyncClientTransport`].
impl SyncClientTransport {
    /// Updates the read timeout on direct TCP/TLS transports when enforcing an overall deadline.
    ///
    /// # Arguments
    ///
    /// - `Option<Duration>` - New read timeout duration to apply.
    #[inline(always)]
    pub(crate) fn set_read_timeout(&self, timeout: Option<Duration>) {
        match self {
            Self::Tcp(stream) => {
                let _: Result<(), io::Error> = stream.set_read_timeout(timeout);
            }
            Self::Tls(stream) => {
                let _: Result<(), io::Error> = stream.get_ref().set_read_timeout(timeout);
            }
            Self::Proxy(_) => {}
        }
    }
}

/// Inherent implementation of [`H1PoolStripe`].
impl<T> H1PoolStripe<T> {
    /// Creates an empty pool stripe.
    ///
    /// # Returns
    ///
    /// - `Self` - Empty stripe with zero idle connections.
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self {
            entries: Vec::new(),
            total: 0,
            recycled: None,
        }
    }

    /// Evicts expired connections and removes empty origin buckets in place.
    ///
    /// # Arguments
    ///
    /// - `Instant` - Current timestamp.
    /// - `Duration` - Idle expiration TTL.
    pub(crate) fn evict_expired(&mut self, now: Instant, ttl: Duration) {
        let Self {
            entries,
            total,
            recycled,
        } = self;
        *recycled = None;
        let mut remaining: usize = 0;
        entries.retain_mut(|(_, queue): &mut (PoolKey, VecDeque<PooledConn<T>>)| {
            queue.retain(|item: &PooledConn<T>| {
                now.saturating_duration_since(item.idle_since) < ttl
            });
            remaining += queue.len();
            !queue.is_empty()
        });
        *total = remaining;
    }
}

/// Inherent implementation of [`StripedH1Pool`].
impl<T> StripedH1Pool<T> {
    /// Creates a new multi-stripe HTTP/1.1 connection pool.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized pool with `H1_POOL_STRIPES` empty lock stripes.
    pub(crate) fn new() -> Self {
        Self {
            stripes: array::from_fn(|_: usize| CachePaddedStripe {
                lock: Mutex::new(H1PoolStripe::new()),
            }),
            non_empty_mask: AtomicU64::new(0),
        }
    }

    /// Pops one non-expired matching connection from an already-locked stripe.
    ///
    /// # Arguments
    ///
    /// - `usize` - Stripe index (`0..H1_POOL_STRIPES`).
    /// - `&mut H1PoolStripe<T>` - Locked stripe state.
    /// - `PoolLookup<'_>` - Borrowed origin, proxy, TLS, and timeout matching parameters.
    ///
    /// # Returns
    ///
    /// - `Option<T>` - A fresh pooled connection if found in this stripe.
    #[inline(always)]
    fn take_from_locked_stripe(
        &self,
        stripe_idx: usize,
        stripe: &mut H1PoolStripe<T>,
        lookup: PoolLookup<'_>,
    ) -> Option<T> {
        let Self { non_empty_mask, .. } = self;
        if stripe.total == 0 {
            non_empty_mask.fetch_and(!(1u64 << stripe_idx), Ordering::Release);
            return None;
        }
        let pos: usize = stripe
            .entries
            .iter()
            .position(|(k, _): &H1StripeEntry<T>| {
                pool_key_matches(
                    k,
                    lookup.is_https,
                    lookup.host,
                    lookup.port,
                    lookup.proxy,
                    lookup.root_fp,
                    lookup.sync_timeout_ms,
                )
            })?;
        let ttl: Duration = Duration::from_secs(POOL_IDLE_TTL_SECS);
        let now: Instant = Instant::now();
        let mut found: Option<T> = None;
        while let Some(conn) = stripe.entries[pos].1.pop_back() {
            stripe.total = stripe.total.saturating_sub(1);
            if now.saturating_duration_since(conn.idle_since) < ttl {
                found = Some(conn.stream);
                break;
            }
        }
        if stripe.entries[pos].1.is_empty() {
            stripe.recycled = Some(stripe.entries.swap_remove(pos));
        }
        if stripe.total == 0 {
            non_empty_mask.fetch_and(!(1u64 << stripe_idx), Ordering::Release);
        }
        found
    }

    /// Attempts to pop one non-expired matching connection from stripe `stripe_idx`.
    ///
    /// # Arguments
    ///
    /// - `usize` - Stripe index (`0..H1_POOL_STRIPES`).
    /// - `PoolLookup<'_>` - Borrowed origin, proxy, TLS, and timeout matching parameters.
    ///
    /// # Returns
    ///
    /// - `Option<T>` - A fresh pooled connection if found in this stripe.
    #[inline(always)]
    fn take_from_stripe(&self, stripe_idx: usize, lookup: PoolLookup<'_>) -> Option<T> {
        let Self { stripes, .. } = self;
        let mut stripe: MutexGuard<'_, H1PoolStripe<T>> = stripes[stripe_idx]
            .lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        self.take_from_locked_stripe(stripe_idx, &mut stripe, lookup)
    }

    /// Takes one non-expired matching connection, probing uncontended stripes first before blocking.
    ///
    /// # Arguments
    ///
    /// - `PoolLookup<'_>` - Borrowed origin, proxy, TLS, and timeout matching parameters.
    ///
    /// # Returns
    ///
    /// - `Option<T>` - A reusable keep-alive connection, or `None`.
    #[inline(always)]
    pub(crate) fn take(&self, lookup: PoolLookup<'_>) -> Option<T> {
        let Self {
            stripes,
            non_empty_mask,
        } = self;
        let mask: u64 = non_empty_mask.load(Ordering::Acquire);
        if mask == 0 {
            return None;
        }
        let pref: usize = WORKER_H1_STRIPE.with(|idx: &usize| *idx);
        let pref_bit: u64 = 1u64 << pref;
        let mut contended_mask: u64 = 0;
        if (mask & pref_bit) != 0 {
            match stripes[pref].lock.try_lock() {
                Ok(mut guard) => {
                    if let Some(conn) = self.take_from_locked_stripe(pref, &mut guard, lookup) {
                        return Some(conn);
                    }
                }
                Err(_) => {
                    contended_mask |= pref_bit;
                }
            }
        }
        let mut remaining: u64 = mask & !pref_bit;
        while remaining != 0 {
            let idx: usize = remaining.trailing_zeros() as usize;
            let bit: u64 = 1u64 << idx;
            remaining &= !bit;
            match stripes[idx].lock.try_lock() {
                Ok(mut guard) => {
                    if let Some(conn) = self.take_from_locked_stripe(idx, &mut guard, lookup) {
                        return Some(conn);
                    }
                }
                Err(_) => {
                    contended_mask |= bit;
                }
            }
        }
        while contended_mask != 0 {
            let idx: usize = contended_mask.trailing_zeros() as usize;
            contended_mask &= contended_mask - 1;
            if let Some(conn) = self.take_from_stripe(idx, lookup) {
                return Some(conn);
            }
        }
        None
    }

    /// Returns a clean idle connection to the pool using uncontended stripe probing.
    ///
    /// # Arguments
    ///
    /// - `PoolLookup<'_>` - Borrowed origin, proxy, TLS, and timeout matching parameters.
    /// - `T` - Idle keep-alive transport ready for reuse.
    #[inline(always)]
    pub(crate) fn put(&self, lookup: PoolLookup<'_>, stream: T) {
        let Self {
            stripes,
            non_empty_mask,
        } = self;
        let pref: usize = WORKER_H1_STRIPE.with(|idx: &usize| *idx);
        let mut chosen_idx: usize = pref;
        let mut locked: Option<MutexGuard<'_, H1PoolStripe<T>>> = None;
        for probe in 0..H1_POOL_PROBE_ATTEMPTS {
            let idx: usize = (pref + probe) & (H1_POOL_STRIPES - 1);
            if let Ok(guard) = stripes[idx].lock.try_lock() {
                chosen_idx = idx;
                locked = Some(guard);
                break;
            }
        }
        let mut stripe: MutexGuard<'_, H1PoolStripe<T>> = match locked {
            Some(guard) => guard,
            None => stripes[pref]
                .lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        };
        let ttl: Duration = Duration::from_secs(POOL_IDLE_TTL_SECS);
        let now: Instant = Instant::now();
        if stripe.total >= POOL_MAX_IDLE_PER_STRIPE {
            stripe.evict_expired(now, ttl);
            if stripe.total >= POOL_MAX_IDLE_PER_STRIPE {
                return;
            }
        }
        let H1PoolStripe {
            entries,
            total,
            recycled,
        } = &mut *stripe;
        let queue_idx: usize = if let Some(pos) =
            entries.iter().position(|(k, _): &H1StripeEntry<T>| {
                pool_key_matches(
                    k,
                    lookup.is_https,
                    lookup.host,
                    lookup.port,
                    lookup.proxy,
                    lookup.root_fp,
                    lookup.sync_timeout_ms,
                )
            }) {
            pos
        } else if let Some(mut bucket) = recycled.take()
            && pool_key_matches(
                &bucket.0,
                lookup.is_https,
                lookup.host,
                lookup.port,
                lookup.proxy,
                lookup.root_fp,
                lookup.sync_timeout_ms,
            )
        {
            bucket.1.clear();
            entries.push(bucket);
            entries.len() - 1
        } else {
            let key: PoolKey = make_pool_key(
                lookup.is_https,
                lookup.host,
                lookup.port,
                lookup.proxy,
                lookup.root_fp,
                lookup.sync_timeout_ms,
            );
            entries.push((key, VecDeque::with_capacity(4)));
            entries.len() - 1
        };
        let queue: &mut VecDeque<PooledConn<T>> = &mut entries[queue_idx].1;
        if queue.len() >= POOL_MAX_IDLE_PER_STRIPE_HOST {
            let before: usize = queue.len();
            queue.retain(|item: &PooledConn<T>| {
                now.saturating_duration_since(item.idle_since) < ttl
            });
            let evicted: usize = before - queue.len();
            *total = total.saturating_sub(evicted);
            if queue.len() >= POOL_MAX_IDLE_PER_STRIPE_HOST {
                return;
            }
        }
        queue.push_back(PooledConn {
            stream,
            idle_since: now,
        });
        *total += 1;
        let bit: u64 = 1u64 << chosen_idx;
        if (non_empty_mask.load(Ordering::Relaxed) & bit) == 0 {
            non_empty_mask.fetch_or(bit, Ordering::Release);
        }
    }

    /// Reports whether any stripe currently retains a bucket for `port`.
    ///
    /// # Arguments
    ///
    /// - `u16` - Target TCP port to inspect.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when at least one stripe holds a bucket for `port`.
    #[cfg(test)]
    pub(crate) fn contains_port(&self, port: u16) -> bool {
        let Self { stripes, .. } = self;
        for stripe_lock in stripes {
            let stripe: MutexGuard<'_, H1PoolStripe<T>> = stripe_lock
                .lock
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if stripe
                .entries
                .iter()
                .any(|(k, _): &(PoolKey, VecDeque<PooledConn<T>>)| k.port == port)
            {
                return true;
            }
        }
        false
    }

    /// Inserts a pre-aged entry directly into stripe `0` for expiration tests.
    ///
    /// # Arguments
    ///
    /// - `PoolKey` - Pool key to insert under.
    /// - `PooledConn<T>` - Connection entry with custom `idle_since`.
    #[cfg(test)]
    pub(crate) fn insert_for_test(&self, key: PoolKey, conn: PooledConn<T>) {
        let Self {
            stripes,
            non_empty_mask,
        } = self;
        let mut stripe: MutexGuard<'_, H1PoolStripe<T>> = stripes[0]
            .lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut queue: VecDeque<PooledConn<T>> = VecDeque::new();
        queue.push_back(conn);
        stripe.entries.push((key, queue));
        stripe.total += 1;
        non_empty_mask.fetch_or(1u64, Ordering::Release);
    }
}

/// Inherent implementation of [`ShardedH2Pool`].
impl ShardedH2Pool {
    /// Creates an empty 16-shard cache-line-aligned HTTP/2 connection pool.
    ///
    /// # Returns
    ///
    /// - `Self` - Initialized sharded HTTP/2 pool.
    pub(crate) fn new() -> Self {
        Self {
            shards: array::from_fn(|_: usize| H2PoolShard {
                lock: RwLock::new(Vec::new()),
                generation: AtomicU64::new(0),
            }),
        }
    }
}
