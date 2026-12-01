use super::*;

/// Schedule kind controlling when a registered job executes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JobSchedule {
    /// Runs repeatedly with a fixed delay between scheduled ticks.
    Interval(Duration),
    /// Runs on matching UTC minutes defined by a parsed 5-field [`CronMask`].
    Cron(CronMask),
}

/// Configuration or expression parsing error for [`Scheduler`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchedulerError {
    /// Cron expression failed validation.
    InvalidCron,
    /// Interval duration was zero.
    ZeroInterval,
}
