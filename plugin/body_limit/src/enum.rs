/// Evaluation result returned by [`BodyLimitPlugin::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BodyLimitDecision {
    /// Request body size is within the resolved limit (or limit is unlimited).
    Allow {
        /// Effective limit in bytes (`0` means unlimited).
        limit_bytes: usize,
    },
    /// Request body or `Content-Length` exceeded the effective limit.
    Reject {
        /// Effective limit in bytes.
        limit_bytes: usize,
        /// Observed body or `Content-Length` byte count.
        observed_bytes: usize,
    },
}
