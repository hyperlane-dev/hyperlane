use super::*;

/// Cache key identifying a reusable upstream transport channel.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PoolKey {
    /// Whether the target connection uses TLS.
    pub(crate) is_https: bool,
    /// Lowercased target host or IP literal.
    pub(crate) host: String,
    /// Target TCP port.
    pub(crate) port: u16,
    /// Optional proxy identity (`None` for direct connections).
    pub(crate) proxy: Option<ProxyKey>,
    /// Deterministic fingerprint of configured TLS root certificates (`0` for default WebPKI roots).
    pub(crate) root_cert_fingerprint: u64,
    /// Configured synchronous socket timeout in milliseconds (`0` for asynchronous pools).
    pub(crate) sync_timeout_ms: u64,
}

/// Hashable proxy identity component for [`PoolKey`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ProxyKey {
    /// Proxy protocol family tag (`0 = Http`, `1 = Https`, `2 = Socks5`).
    pub(crate) proxy_type_tag: u8,
    /// Proxy hostname or IP.
    pub(crate) host: String,
    /// Proxy port.
    pub(crate) port: u16,
    /// Optional username.
    pub(crate) username: Option<String>,
    /// Optional password.
    pub(crate) password: Option<String>,
}

/// Borrowed pool lookup parameters avoiding heap allocation and wide argument lists.
#[derive(Clone, Copy)]
pub(crate) struct PoolLookup<'a> {
    /// Whether the target connection uses TLS.
    pub(crate) is_https: bool,
    /// Target host or IP literal.
    pub(crate) host: &'a str,
    /// Effective target TCP port.
    pub(crate) port: u16,
    /// Optional proxy identity.
    pub(crate) proxy: Option<&'a Proxy>,
    /// Precomputed TLS trust store fingerprint.
    pub(crate) root_fp: u64,
    /// Synchronous socket timeout in milliseconds (`0` for async pools).
    pub(crate) sync_timeout_ms: u64,
}

/// One idle HTTP/1.1 connection paired with the timestamp when it entered the pool.
pub(crate) struct PooledConn<T> {
    /// The keep-alive transport.
    pub(crate) stream: T,
    /// Timestamp when this connection became idle.
    pub(crate) idle_since: Instant,
}

/// Pooled synchronous HTTP/1.1 connection paired with its persistent initialized read buffer.
pub(crate) struct SyncH1Conn {
    /// Reusable synchronous TCP/TLS/proxy transport.
    pub(crate) stream: SyncClientTransport,
    /// Persistent read buffer kept initialized across keep-alive requests.
    pub(crate) read_buf: Vec<u8>,
}

/// Pooled asynchronous HTTP/1.1 connection paired with its persistent spare-capacity read buffer.
pub(crate) struct AsyncH1Conn {
    /// Reusable asynchronous TCP/TLS/proxy transport.
    pub(crate) stream: AsyncClientTransport,
    /// Persistent cleared read buffer retaining capacity across keep-alive requests.
    pub(crate) read_buf: Vec<u8>,
}

/// One lock stripe inside [`StripedH1Pool`] storing idle connections with O(1) entry counting.
pub(crate) struct H1PoolStripe<T> {
    /// Origin buckets held inside this stripe.
    pub(crate) entries: Vec<H1StripeEntry<T>>,
    /// Exact count of idle connections currently stored across all buckets in this stripe.
    pub(crate) total: usize,
    /// Single recycled empty origin bucket reused on sequential keep-alive round trips without reallocating.
    pub(crate) recycled: Option<H1StripeEntry<T>>,
}

/// Cache-line padded wrapper preventing false sharing between adjacent HTTP/1.1 pool stripes.
#[repr(align(128))]
pub(crate) struct CachePaddedStripe<T> {
    /// Independent mutex guarding one HTTP/1.1 pool stripe.
    pub(crate) lock: Mutex<H1PoolStripe<T>>,
}

/// Bitmask-indexed multi-stripe HTTP/1.1 connection pool minimizing cross-thread mutex contention.
pub(crate) struct StripedH1Pool<T> {
    /// Independent cache-line-isolated per-stripe mutexes.
    pub(crate) stripes: [CachePaddedStripe<T>; H1_POOL_STRIPES],
    /// Bit `i` is set while stripe `i` contains at least one idle connection.
    pub(crate) non_empty_mask: AtomicU64,
}

/// Cache-line-aligned HTTP/2 connection pool shard preventing cross-origin lock contention and false sharing.
#[repr(align(128))]
pub(crate) struct H2PoolShard {
    /// Read-mostly lock guarding multiplexed HTTP/2 senders hashed to this shard.
    pub(crate) lock: RwLock<H2PoolList>,
    /// Per-shard generation bumped only when this shard mutates, preserving unrelated L1 cache shards.
    pub(crate) generation: AtomicU64,
}

/// 16-shard cache-line-isolated HTTP/2 connection pool partitioned by `(is_https, host, port)`.
pub(crate) struct ShardedH2Pool {
    /// Independent cache-line-padded HTTP/2 connection shards.
    pub(crate) shards: [H2PoolShard; H2_POOL_SHARDS],
}
