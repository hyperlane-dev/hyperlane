/// Reason why a concurrency acquisition was shed (`503 Service Unavailable`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShedReason {
    /// Global in-flight limit (or adaptive effective limit) was saturated.
    GlobalLimitExceeded,
    /// Matched route-prefix in-flight limit was saturated.
    PrefixLimitExceeded,
    /// Bounded wait timeout expired before a concurrency slot became available.
    WaitTimedOut,
}
