use super::*;

/// Errors returned by [`crate::MessageBroker`] operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MqError {
    /// Target topic queue reached `MqConfig::max_queue_len`.
    QueueFull,
    /// Receipt identifier does not correspond to any active in-flight delivery.
    UnknownDelivery,
    /// Broker backend is closed or lock-poisoned.
    BrokerClosed,
    /// Message TTL expired before delivery.
    MessageExpired,
    /// Backend-specific transport or storage error.
    Backend(String),
}

/// Internal message storage avoiding redundant clones across multi-group fan-out.
pub(crate) enum QueuedMessage {
    /// Uniquely owned message used on the single-group fast path and requeues.
    Owned(MqMessage),
    /// Reference-counted message shared across fan-out consumer groups and in-flight leases.
    Shared(Arc<MqMessage>),
}

/// Inline-or-heap payload backup avoiding per-delivery allocations for small messages.
pub(crate) enum BackupPayload {
    /// Inline byte buffer avoiding heap allocation and unused-byte zeroing for payloads up to [`MQ_INLINE_PAYLOAD_CAP`] bytes.
    Inline {
        /// Number of initialized payload bytes stored in `bytes`.
        len: u8,
        /// Uninitialized-tail inline payload buffer.
        bytes: [MaybeUninit<u8>; MQ_INLINE_PAYLOAD_CAP],
    },
    /// Heap-allocated payload buffer for larger messages.
    Heap(Vec<u8>),
}

/// Message storage inside an active in-flight lease avoiding redundant topic/header clones.
pub(crate) enum InFlightMessage {
    /// Compact single-group backup omitting the owning topic string and empty header map.
    Compact(InFlightBackup),
    /// Reference-counted message shared across multi-group fan-out.
    Shared(Arc<MqMessage>),
}
