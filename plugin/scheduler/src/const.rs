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

/// Non-leap days per calendar month indexed by `1..=12`.
pub(crate) const DAYS_IN_MONTH_LUT: [u8; 13] = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

/// Cumulative days before the start of month `1..=12` in a non-leap year.
pub(crate) const CUMULATIVE_DAYS_BEFORE_MONTH: [u16; 13] =
    [0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];

/// Bitmask covering all 31 day-of-month bits (`1..=31`).
pub(crate) const ALL_DAYS_MASK: u32 = 0xFFFF_FFFE;

/// Bitmask covering all 12 month bits (`1..=12`).
pub(crate) const ALL_MONTHS_MASK: u16 = 0x1FFE;

/// ASCII digit zero byte (`'0'`).
pub(crate) const ASCII_ZERO: u8 = b'0';
