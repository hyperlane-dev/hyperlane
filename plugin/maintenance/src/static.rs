use super::*;

/// Global process-wide [`MaintenancePlugin`] singleton.
pub(crate) static MAINTENANCE_PLUGIN: OnceLock<MaintenancePlugin> = OnceLock::new();
