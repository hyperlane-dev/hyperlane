/// Default SSE `Content-Type` header value with UTF-8 charset.
pub const SSE_CONTENT_TYPE: &str = "text/event-stream; charset=utf-8";

/// Default `Cache-Control` directive for SSE streams.
pub const SSE_CACHE_CONTROL: &str = "no-cache";

/// Reverse-proxy buffering disable header name for SSE streams.
pub const SSE_ACCEL_BUFFERING_HEADER: &str = "x-accel-buffering";

/// Reverse-proxy buffering disable header value for SSE streams.
pub const SSE_ACCEL_BUFFERING_VALUE: &str = "no";

/// Default heartbeat interval in milliseconds.
pub const DEFAULT_SSE_HEARTBEAT_MS: u64 = 15_000;

/// Default client reconnect retry hint in milliseconds.
pub const DEFAULT_SSE_RETRY_MS: u64 = 3_000;

/// Default bounded replay history retained per topic for `Last-Event-ID` resume.
pub const DEFAULT_SSE_REPLAY_CAPACITY: usize = 64;

/// Default broadcast channel capacity per topic.
pub const DEFAULT_SSE_CHANNEL_CAPACITY: usize = 256;

/// Default maximum number of active topics allowed in one [`SseHub`](crate::SseHub).
pub const DEFAULT_SSE_MAX_TOPICS: usize = 1024;

/// Number of lock-striped topic shards inside [`crate::SseHub`].
pub(crate) const SSE_SHARD_COUNT: usize = 64;

/// SSE `id` field prefix.
pub(crate) const SSE_FIELD_ID: &str = "id: ";

/// SSE `event` field prefix.
pub(crate) const SSE_FIELD_EVENT: &str = "event: ";

/// SSE `retry` field prefix.
pub(crate) const SSE_FIELD_RETRY: &str = "retry: ";

/// SSE `data` field prefix.
pub(crate) const SSE_FIELD_DATA: &str = "data: ";

/// SSE comment line prefix.
pub(crate) const SSE_COMMENT_PREFIX: &str = ": ";

/// Default heartbeat comment payload.
pub(crate) const SSE_HEARTBEAT_COMMENT: &str = "keep-alive";

/// Pre-encoded static SSE keep-alive heartbeat wire frame.
pub(crate) const SSE_HEARTBEAT_FRAME: &[u8] = b": keep-alive\n\n";

/// Maximum decimal digit length of an unsigned 64-bit integer.
pub(crate) const U64_DECIMAL_BUF_LEN: usize = 20;

/// Error display text when an [`SseHub`](crate::SseHub) reaches its topic limit.
pub(crate) const ERR_TOPIC_LIMIT: &str = "SSE topic limit reached";

/// Error display text when a topic broadcast channel has closed.
pub(crate) const ERR_CHANNEL_CLOSED: &str = "SSE topic channel closed";

/// Multiplicative 64-bit mixing constant for zero-allocation [`FxHasher`].
pub(crate) const FX_HASH_K: u64 = 0x517c_c1b7_2722_0a95;

/// ASCII line-feed byte (`\n`).
pub(crate) const BYTE_LF: u8 = b'\n';

/// ASCII carriage-return byte (`\r`).
pub(crate) const BYTE_CR: u8 = b'\r';

/// ASCII zero digit byte (`'0'`).
pub(crate) const BYTE_ZERO: u8 = b'0';

/// Stack buffer capacity in bytes for zero-allocation [`SseStream::send_event`].
pub(crate) const SSE_EVENT_STACK_CAP: usize = 512;

/// Stack buffer capacity in bytes for zero-allocation [`SseStream::send_comment`].
pub(crate) const SSE_COMMENT_STACK_CAP: usize = 256;

/// Stack buffer capacity in bytes for the initial SSE reconnect retry hint frame.
pub(crate) const SSE_RETRY_HINT_STACK_CAP: usize = 64;

/// Maximum bytes coalesced per single wire send in [`SseStream::serve_subscription`].
pub(crate) const SSE_COALESCE_MAX_BYTES: usize = 32 * 1024;

/// Maximum heap capacity retained when returning a scratch coalesce buffer to the worker pool.
pub(crate) const SSE_COALESCE_MAX_RETAIN: usize = 64 * 1024;

/// Maximum number of reusable coalesce buffers cached per worker thread.
pub(crate) const SSE_MAX_POOLED_COALESCE_BUFS: usize = 16;

/// Number of staggered phase buckets in a shared [`SseHeartbeatWheel`] preventing thundering herds.
pub(crate) const SSE_HEARTBEAT_BUCKETS: usize = 16;

/// Minimum heartbeat interval in milliseconds that enables multi-bucket phase staggering.
pub(crate) const SSE_HEARTBEAT_MULTI_BUCKET_MIN_MS: u64 = 256;

/// Microseconds per millisecond for exact multi-bucket heartbeat step calculation.
pub(crate) const SSE_MICROS_PER_MS: u64 = 1_000;

/// Minimum step duration in microseconds for a shared heartbeat timer.
pub(crate) const SSE_HEARTBEAT_MIN_STEP_MICROS: u64 = 1_000;

/// Two-digit ASCII decimal lookup pairs for `00..=99`.
pub(crate) const DEC_DIGITS_LUT: &[u8; 200] = b"00010203040506070809\
10111213141516171819\
20212223242526272829\
30313233343536373839\
40414243444546474849\
50515253545556575859\
60616263646566676869\
70717273747576777879\
80818283848586878889\
90919293949596979899";

/// Static zero string for decimal formatting fast path.
pub(crate) const ZERO_STR: &str = "0";

/// Double line-feed terminator appended at the end of a single-line SSE frame.
pub(crate) const SSE_DOUBLE_LF: &[u8] = b"\n\n";

/// SWAR broadcast constant with the lowest bit set in every byte lane.
pub(crate) const SWAR_LO_ONES: u64 = 0x0101_0101_0101_0101;

/// SWAR broadcast constant with the highest bit set in every byte lane.
pub(crate) const SWAR_HI_BITS: u64 = 0x8080_8080_8080_8080;

/// SWAR broadcast of `b'\n'` (`0x0A`) for 8-byte parallel line-feed detection.
pub(crate) const SWAR_LF: u64 = 0x0A0A_0A0A_0A0A_0A0A;

/// SWAR broadcast of `b'\r'` (`0x0D`) for 8-byte parallel carriage-return detection.
pub(crate) const SWAR_CR: u64 = 0x0D0D_0D0D_0D0D_0D0D;

/// Reciprocal multiplier for branchless `u32` division by `100` (`ceil(2^37 / 100)`).
pub(crate) const SSE_RECIP_DIV100_MUL: u64 = 0x51EB_851F;

/// Right-shift applied after [`SSE_RECIP_DIV100_MUL`] multiplication.
pub(crate) const SSE_RECIP_DIV100_SHIFT: u32 = 37;

/// Upper bound below which 32-bit reciprocal division by `100` is exact.
pub(crate) const SSE_FAST_DIV100_MAX: u64 = u32::MAX as u64;

/// Maximum drained `VecDeque` slot capacity retained inside an active [`SseTopicRing`] to avoid per-message reallocations.
pub(crate) const SSE_RING_MAX_RETAIN_CAP: usize = 64;

/// Maximum topic entries per shard using inline hash-prechecked linear scan before promoting to `HashMap`.
pub(crate) const SSE_SMALL_SHARD_LIMIT: usize = 8;
