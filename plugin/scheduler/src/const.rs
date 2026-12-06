/// Cron alias expanding to hourly (`0 * * * *`).
pub const CRON_ALIAS_HOURLY: &str = "@hourly";

/// Cron alias expanding to daily (`0 0 * * *`).
pub const CRON_ALIAS_DAILY: &str = "@daily";

/// Cron alias expanding to weekly (`0 0 * * 0`).
pub const CRON_ALIAS_WEEKLY: &str = "@weekly";

/// Cron alias expanding to monthly (`0 0 1 * *`).
pub const CRON_ALIAS_MONTHLY: &str = "@monthly";

/// Expanded 5-field expression for `@hourly`.
pub(crate) const EXPR_HOURLY: &str = "0 * * * *";

/// Expanded 5-field expression for `@daily`.
pub(crate) const EXPR_DAILY: &str = "0 0 * * *";

/// Expanded 5-field expression for `@weekly`.
pub(crate) const EXPR_WEEKLY: &str = "0 0 * * 0";

/// Expanded 5-field expression for `@monthly`.
pub(crate) const EXPR_MONTHLY: &str = "0 0 1 * *";

/// Error message for malformed cron expression field count or syntax.
pub(crate) const ERR_INVALID_CRON: &str = "invalid 5-field cron expression";

/// Error message for zero interval duration.
pub(crate) const ERR_ZERO_INTERVAL: &str = "interval duration must be non-zero";

/// Maximum job count for linear name lookup before switching to binary search.
pub(crate) const LINEAR_METRICS_SEARCH_LIMIT: usize = 8;

/// Threshold of tracked execution handles before pruning finished tasks.
pub(crate) const ACTIVE_HANDLE_PRUNE_THRESHOLD: usize = 16;
