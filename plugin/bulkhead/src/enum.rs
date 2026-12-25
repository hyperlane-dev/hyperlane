/// Reason why a request failed to acquire a bulkhead permit.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum BulkheadRejectReason {
    /// Partition active permits and bounded wait queue are both at capacity.
    QueueFull,
    /// Request waited in the bounded FIFO queue until `max_wait_ms` elapsed.
    WaitTimeout,
}
