use super::*;

/// Initializes the cached monotonic Unix epoch anchor once on cold startup.
///
/// # Returns
///
/// - `(u64, Instant)` - Paired Unix epoch milliseconds and monotonic instant.
#[cold]
#[inline(never)]
fn init_mq_time_anchor() -> (u64, Instant) {
    let epoch_ms: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|dur: Duration| {
            dur.as_secs()
                .saturating_mul(1_000)
                .saturating_add(u64::from(dur.subsec_millis()))
        })
        .unwrap_or(0);
    (epoch_ms, Instant::now())
}

/// Returns the current Unix timestamp in milliseconds using a cached monotonic anchor.
///
/// # Returns
///
/// - `u64` - Milliseconds since Unix epoch (`0` if the system clock precedes the epoch).
#[inline(always)]
pub(crate) fn now_epoch_ms() -> u64 {
    let &(base_ms, base_instant): &(u64, Instant) = MQ_TIME_ANCHOR.get_or_init(init_mq_time_anchor);
    let elapsed: Duration = base_instant.elapsed();
    base_ms.saturating_add(
        elapsed
            .as_secs()
            .saturating_mul(1_000)
            .saturating_add(u64::from(elapsed.subsec_millis())),
    )
}

/// Computes a deterministic shard slot for `topic` using 8-byte word multiplicative hashing.
///
/// # Arguments
///
/// - `&str` - Topic name to hash.
///
/// # Returns
///
/// - `usize` - Shard index in `0..MQ_SHARD_COUNT`.
#[inline(always)]
pub(crate) fn mq_topic_shard_index(topic: &str) -> usize {
    let mut hasher: FnvHasher = FnvHasher::default();
    hasher.write(topic.as_bytes());
    let h: u64 = hasher.finish();
    (((h >> 32) ^ h) as usize) & (MQ_SHARD_COUNT - 1)
}

/// Encodes `topic_id` and monotonic `seq` into one globally unique `receipt_id`.
///
/// # Arguments
///
/// - `u32` - Dense owning topic identifier.
/// - `u64` - Monotonic delivery sequence number.
///
/// # Returns
///
/// - `u64` - Packed receipt identifier carrying `topic_id` in its upper 24 bits.
#[inline(always)]
pub(crate) fn encode_receipt_id(topic_id: u32, seq: u64) -> u64 {
    ((topic_id as u64) << MQ_RECEIPT_SEQ_BITS) | (seq & MQ_RECEIPT_SEQ_MASK)
}

/// Decodes the owning `topic_id` embedded in `receipt_id`.
///
/// # Arguments
///
/// - `u64` - Packed delivery receipt identifier.
///
/// # Returns
///
/// - `usize` - Dense topic table index.
#[inline(always)]
pub(crate) fn decode_receipt_topic_id(receipt_id: u64) -> usize {
    (receipt_id >> MQ_RECEIPT_SEQ_BITS) as usize
}

/// Formats the dead-letter queue key for `topic` using `config`.
///
/// # Arguments
///
/// - `&str` - Base topic name.
/// - `&MqConfig` - Broker configuration holding `dlq_suffix`.
///
/// # Returns
///
/// - `String` - Dead-letter queue key.
#[inline]
pub(crate) fn dlq_topic_name(topic: &str, config: &MqConfig) -> String {
    let suffix: &str = config.get_dlq_suffix();
    let mut out: String = String::with_capacity(topic.len() + suffix.len());
    out.push_str(topic);
    out.push_str(suffix);
    out
}
