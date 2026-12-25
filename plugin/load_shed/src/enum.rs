/// Request priority class governing progressive load shedding under overload.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum LoadPriority {
    /// Lowest-priority batch or speculative traffic shed first under pressure.
    Background = 0,
    /// Non-critical traffic shed early when latency or concurrency rises.
    Low = 1,
    /// Standard interactive API traffic (default priority class).
    #[default]
    Normal = 2,
    /// High-priority interactive traffic retained until severe congestion.
    High = 3,
    /// Mission-critical endpoints (health, auth, payments) protected under overload.
    Critical = 4,
}

/// Reason a request was rejected by [`crate::LoadShedEngine`].
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum LoadShedReason {
    /// Rejected by the Nichols-Jacobson CoDel sojourn-time drop schedule.
    CoDel,
    /// Rejected probabilistically by the deterministic RED smooth drop curve.
    Red,
    /// Rejected immediately because active in-flight concurrency reached `hard_inflight`.
    Overload,
}

/// Decision produced by evaluating one request against [`crate::LoadShedEngine`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoadShedDecision {
    /// Request admitted at `priority` (with `protected_critical` set when saved by critical protection).
    Admit {
        /// Classified priority of the request.
        priority: LoadPriority,
        /// `true` when this `Critical` request bypassed active shedding.
        protected_critical: bool,
    },
    /// Request shed at `priority` due to `reason`.
    Shed {
        /// Classified priority of the request.
        priority: LoadPriority,
        /// Overload control mechanism that shed the request.
        reason: LoadShedReason,
    },
}
