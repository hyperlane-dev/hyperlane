use super::*;

/// Singleflight disposition assigned to an HTTP request by [`DedupEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DedupStatus {
    /// Request elected as the single leader executing the downstream handler.
    Leader,
    /// Follower request served directly from the leader's captured response.
    Coalesced,
    /// Request bypassed singleflight coalescing and executed independently.
    Bypass,
}

/// Terminal outcome published by a leader flight to all waiting followers.
#[derive(Clone, Debug)]
pub enum DedupOutcome {
    /// Leader produced a coalescable HTTP response shared with all followers.
    Completed(Arc<CoalescedPayload>),
    /// Leader aborted, panicked, exceeded body limits, or returned a non-coalescable status.
    Aborted,
}
