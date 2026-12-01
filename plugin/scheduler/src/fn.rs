use super::*;

/// Parses a single cron field (`*`, `*/step`, `a-b`, `a-b/step`, `v1,v2`) into a bitmask.
///
/// # Arguments
///
/// - `&str` - Field text.
/// - `u8` - Inclusive minimum allowed value.
/// - `u8` - Inclusive maximum allowed value.
/// - `bool` - Whether `7` is normalized to `0` (for day-of-week Sunday).
///
/// # Returns
///
/// - `Result<u64, SchedulerError>` - Bitmask of allowed values.
pub(crate) fn parse_cron_field(
    raw: &str,
    min_val: u8,
    max_val: u8,
    wrap_seven: bool,
) -> Result<u64, SchedulerError> {
    if raw.is_empty() {
        return Err(SchedulerError::InvalidCron);
    }
    let mut mask: u64 = 0;
    for part in raw.split(',') {
        let (base, step): (&str, u8) = match part.split_once('/') {
            Some((b, s)) => {
                let st: u8 = s.parse::<u8>().map_err(|_| SchedulerError::InvalidCron)?;
                if st == 0 {
                    return Err(SchedulerError::InvalidCron);
                }
                (b, st)
            }
            None => (part, 1),
        };
        let (start, end): (u8, u8) = if base == "*" {
            (min_val, max_val)
        } else if let Some((lo_s, hi_s)) = base.split_once('-') {
            let lo: u8 = lo_s
                .parse::<u8>()
                .map_err(|_| SchedulerError::InvalidCron)?;
            let hi: u8 = hi_s
                .parse::<u8>()
                .map_err(|_| SchedulerError::InvalidCron)?;
            (lo, hi)
        } else {
            let single: u8 = base
                .parse::<u8>()
                .map_err(|_| SchedulerError::InvalidCron)?;
            let hi: u8 = if part.contains('/') { max_val } else { single };
            (single, hi)
        };
        let limit_hi: u8 = if wrap_seven { 7 } else { max_val };
        if (start < min_val || end > limit_hi) || start > end {
            return Err(SchedulerError::InvalidCron);
        }
        let mut cur: u8 = start;
        while cur <= end {
            let bit: u8 = if wrap_seven && cur == 7 { 0 } else { cur };
            mask |= 1u64 << u32::from(bit);
            match cur.checked_add(step) {
                Some(next) => cur = next,
                None => break,
            }
        }
    }
    if mask == 0 {
        Err(SchedulerError::InvalidCron)
    } else {
        Ok(mask)
    }
}

/// Converts Unix epoch days into `(year, month, day)` UTC using Howard Hinnant's civil algorithm.
///
/// # Arguments
///
/// - `i64` - Days since `1970-01-01`.
///
/// # Returns
///
/// - `(i32, u8, u8)` - `(year, month 1..=12, day 1..=31)`.
#[inline]
pub(crate) fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let shifted: i64 = z + 719_468;
    let era: i64 = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let doe: u64 = (shifted - era * 146_097) as u64;
    let yoe: u64 = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y: i64 = (yoe as i64) + era * 400;
    let doy: u64 = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp: u64 = (5 * doy + 2) / 153;
    let d: u8 = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m: u8 = if mp < 10 {
        (mp + 3) as u8
    } else {
        (mp - 9) as u8
    };
    let year: i32 = (y + i64::from(m <= 2)) as i32;
    (year, m, d)
}

/// Returns current Unix epoch seconds.
///
/// # Returns
///
/// - `i64` - Signed seconds since Unix epoch.
#[inline]
pub(crate) fn current_unix_secs() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(_) => 0,
    }
}

/// Spawns one isolated execution of `job` with lock-free overlap protection and panic accounting.
///
/// # Arguments
///
/// - `Arc<RegisteredJob>` - Job definition and atomic runtime metrics.
pub(crate) async fn execute_job_once(job: Arc<RegisteredJob>) {
    if job.skip_if_running
        && job
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        let _: u64 = job.metrics.skipped.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let _: u64 = job.metrics.runs.fetch_add(1, Ordering::Relaxed);
    let handler: Arc<dyn JobHandler> = Arc::clone(&job.handler);
    let handle: JoinHandle<Result<(), String>> = spawn(async move { handler.run().await });
    match handle.await {
        Ok(Ok(())) => {
            let _: u64 = job.metrics.successes.fetch_add(1, Ordering::Relaxed);
        }
        Ok(Err(_)) => {
            let _: u64 = job.metrics.failures.fetch_add(1, Ordering::Relaxed);
        }
        Err(_) => {
            let _: u64 = job.metrics.panics.fetch_add(1, Ordering::Relaxed);
        }
    }
    if job.skip_if_running {
        job.in_flight.store(false, Ordering::Release);
    }
}
