/// Runtime operating mode enforced by [`MaintenancePlugin`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum MaintenanceMode {
    /// Normal traffic admission.
    #[default]
    Active,
    /// Safe read methods (`GET`, `HEAD`, `OPTIONS`) pass; mutating methods receive `503`.
    ReadOnly,
    /// All non-exempt traffic receives `503 Service Unavailable`.
    Maintenance,
}

/// Evaluation outcome returned by [`MaintenancePlugin::evaluate`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceDecision {
    /// Request is allowed to continue down the pipeline.
    Allow,
    /// Request was admitted via path or token bypass while restricted.
    Bypassed,
    /// Request was rejected due to read-only mode.
    RejectReadOnly,
    /// Request was rejected due to full maintenance mode.
    RejectMaintenance,
}
