use super::*;

/// Process-wide monotonic wall-clock anchor avoiding per-tick `SystemTime::now()` syscalls.
pub(crate) static SCHEDULER_CLOCK_ANCHOR: OnceLock<SchedulerClockAnchor> = OnceLock::new();
