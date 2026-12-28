use super::*;

/// Parses a 1-to-3 digit ASCII unsigned integer (`0..=255`) for cron fields without generic radix parsing.
///
/// # Arguments
///
/// - `&str` - Raw cron number token.
///
/// # Returns
///
/// - `Result<u8, SchedulerError>` - Parsed value or [`SchedulerError::InvalidCron`].
#[inline(always)]
pub(crate) fn parse_cron_u8(raw: &str) -> Result<u8, SchedulerError> {
    let bytes: &[u8] = raw.as_bytes();
    match bytes.len() {
        1 => {
            let d0: u8 = bytes[0].wrapping_sub(ASCII_ZERO);
            if d0 <= 9 {
                Ok(d0)
            } else {
                Err(SchedulerError::InvalidCron)
            }
        }
        2 => {
            let d0: u8 = bytes[0].wrapping_sub(ASCII_ZERO);
            let d1: u8 = bytes[1].wrapping_sub(ASCII_ZERO);
            if d0 <= 9 && d1 <= 9 {
                Ok(d0 * 10 + d1)
            } else {
                Err(SchedulerError::InvalidCron)
            }
        }
        3 => {
            let d0: u8 = bytes[0].wrapping_sub(ASCII_ZERO);
            let d1: u8 = bytes[1].wrapping_sub(ASCII_ZERO);
            let d2: u8 = bytes[2].wrapping_sub(ASCII_ZERO);
            if d0 <= 9 && d1 <= 9 && d2 <= 9 {
                let val: u16 = u16::from(d0) * 100 + u16::from(d1) * 10 + u16::from(d2);
                u8::try_from(val).map_err(|_| SchedulerError::InvalidCron)
            } else {
                Err(SchedulerError::InvalidCron)
            }
        }
        _ => Err(SchedulerError::InvalidCron),
    }
}

/// Parses a single comma-delimited cron sub-expression (`*`, `*/step`, `a-b`, `a-b/step`, `v`) into bits ORed into `mask`.
///
/// # Arguments
///
/// - `&str` - Single field atom without commas.
/// - `u8` - Inclusive minimum allowed value.
/// - `u8` - Inclusive maximum allowed value.
/// - `bool` - Whether `7` is normalized to `0` (for day-of-week Sunday).
///
/// # Returns
///
/// - `Result<u64, SchedulerError>` - Bitmask for this atom.
#[inline(always)]
fn parse_cron_atom(
    part: &str,
    min_val: u8,
    max_val: u8,
    wrap_seven: bool,
) -> Result<u64, SchedulerError> {
    let bytes: &[u8] = part.as_bytes();
    if bytes.len() == 1 && bytes[0] == b'*' {
        let count: u32 = u32::from(max_val - min_val) + 1;
        return Ok(((1u64 << count) - 1) << u32::from(min_val));
    }
    let (base, step, has_step): (&str, u8, bool) = match part.split_once('/') {
        Some((b, s)) => {
            let st: u8 = parse_cron_u8(s)?;
            if st == 0 {
                return Err(SchedulerError::InvalidCron);
            }
            (b, st, true)
        }
        None => (part, 1, false),
    };
    let (start, end): (u8, u8) = if base == "*" {
        (min_val, max_val)
    } else if let Some((lo_s, hi_s)) = base.split_once('-') {
        let lo: u8 = parse_cron_u8(lo_s)?;
        let hi: u8 = parse_cron_u8(hi_s)?;
        (lo, hi)
    } else {
        let single: u8 = parse_cron_u8(base)?;
        let hi: u8 = if has_step { max_val } else { single };
        (single, hi)
    };
    let limit_hi: u8 = if wrap_seven { 7 } else { max_val };
    if (start < min_val || end > limit_hi) || start > end {
        return Err(SchedulerError::InvalidCron);
    }
    let mut mask: u64 = 0;
    let mut cur: u8 = start;
    while cur <= end {
        let bit: u8 = if wrap_seven && cur == 7 { 0 } else { cur };
        mask |= 1u64 << u32::from(bit);
        match cur.checked_add(step) {
            Some(next) => cur = next,
            None => break,
        }
    }
    Ok(mask)
}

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
#[inline]
pub(crate) fn parse_cron_field(
    raw: &str,
    min_val: u8,
    max_val: u8,
    wrap_seven: bool,
) -> Result<u64, SchedulerError> {
    if raw.is_empty() {
        return Err(SchedulerError::InvalidCron);
    }
    if !raw.as_bytes().contains(&b',') {
        return parse_cron_atom(raw, min_val, max_val, wrap_seven);
    }
    let mut mask: u64 = 0;
    for part in raw.split(',') {
        mask |= parse_cron_atom(part, min_val, max_val, wrap_seven)?;
    }
    Ok(mask)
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

/// Reports whether `year` is a Gregorian leap year.
///
/// # Arguments
///
/// - `i32` - Gregorian calendar year.
///
/// # Returns
///
/// - `bool` - `true` when `year` has 366 days.
#[inline(always)]
pub(crate) fn is_leap_year(year: i32) -> bool {
    (year & 3) == 0 && (year % 100 != 0 || year % 400 == 0)
}

/// Returns the number of calendar days in `(year, month)` under the proleptic Gregorian calendar.
///
/// # Arguments
///
/// - `i32` - Gregorian calendar year.
/// - `u8` - Month in `1..=12`.
///
/// # Returns
///
/// - `u8` - Days in the specified month (`28..=31`).
#[inline(always)]
pub(crate) fn days_in_month(year: i32, month: u8) -> u8 {
    if month == 2 && is_leap_year(year) {
        return 29;
    }
    DAYS_IN_MONTH_LUT[usize::from(month)]
}

/// Returns the 0-based day-of-year offset for the first day of `month` (`1..=12`) in `year`.
///
/// # Arguments
///
/// - `i32` - Gregorian calendar year.
/// - `u8` - Month in `1..=12`.
///
/// # Returns
///
/// - `i64` - Days elapsed since Jan 1 of `year`.
#[inline(always)]
pub(crate) fn day_of_year_month_start(year: i32, month: u8) -> i64 {
    let base: i64 = i64::from(CUMULATIVE_DAYS_BEFORE_MONTH[usize::from(month)]);
    if month > 2 && is_leap_year(year) {
        base + 1
    } else {
        base
    }
}

/// Returns current Unix epoch seconds using a process-wide monotonic anchor.
///
/// # Returns
///
/// - `i64` - Signed seconds since Unix epoch.
#[inline]
pub(crate) fn current_unix_secs() -> i64 {
    let anchor: &SchedulerClockAnchor = SCHEDULER_CLOCK_ANCHOR.get_or_init(|| {
        let unix_secs: i64 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d: Duration| d.as_secs() as i64)
            .unwrap_or(0);
        SchedulerClockAnchor {
            instant: Instant::now(),
            unix_secs,
        }
    });
    anchor
        .unix_secs
        .saturating_add(anchor.instant.elapsed().as_secs() as i64)
}

/// Spawns one panic-isolated execution of `job` with lock-free overlap skipping before task allocation.
///
/// # Arguments
///
/// - `&Arc<RegisteredJob>` - Job definition and atomic runtime metrics.
///
/// # Returns
///
/// - `Option<JoinHandle<()>>` - Spawned execution handle, or `None` when skipped due to overlap.
#[inline]
pub(crate) fn spawn_job_execution(job: &Arc<RegisteredJob>) -> Option<JoinHandle<()>> {
    if job.skip_if_running
        && job
            .in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
    {
        let _: u64 = job.metrics.skipped.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let job_owned: Arc<RegisteredJob> = Arc::clone(job);
    Some(spawn(async move {
        let mut guard: JobRunGuard = JobRunGuard {
            job: job_owned,
            completed: false,
        };
        let _: u64 = guard.job.metrics.runs.fetch_add(1, Ordering::Relaxed);
        let outcome: Result<(), String> = guard.job.handler.run().await;
        match outcome {
            Ok(()) => {
                let _: u64 = guard.job.metrics.successes.fetch_add(1, Ordering::Relaxed);
            }
            Err(_) => {
                let _: u64 = guard.job.metrics.failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        guard.completed = true;
    }))
}

/// Computes the next monotonic deadline for `job`, caching wall-clock seconds across a firing batch.
///
/// # Arguments
///
/// - `&RegisteredJob` - Job schedule definition.
/// - `Instant` - Monotonic timestamp of the current tick.
/// - `&mut Option<i64>` - Lazily cached `current_unix_secs()` for this batch.
/// - `&mut i64` - Last scheduled cron timestamp for this job to prevent duplicate minute firings.
///
/// # Returns
///
/// - `Option<Instant>` - Next scheduled instant, or `None` if a cron mask has no match within 1 year.
#[inline]
pub(crate) fn compute_next_deadline(
    job: &RegisteredJob,
    now: Instant,
    now_secs_cache: &mut Option<i64>,
    last_cron_secs: &mut i64,
) -> Option<Instant> {
    match job.schedule {
        JobSchedule::Interval(period) => Some(now + period),
        JobSchedule::Cron(mask) => {
            let now_secs: i64 = *now_secs_cache.get_or_insert_with(current_unix_secs);
            let ref_secs: i64 = now_secs.max(*last_cron_secs);
            let target_secs: i64 = mask.next_unix_secs_after(ref_secs)?;
            *last_cron_secs = target_secs;
            let wait_secs: u64 = (target_secs - now_secs).max(1) as u64;
            Some(now + Duration::from_secs(wait_secs))
        }
    }
}

/// Computes and pushes the next scheduled deadline for `job` into `heap` when present.
///
/// # Arguments
///
/// - `&mut BinaryHeap<Reverse<(Instant, usize)>>` - Min-heap timer wheel.
/// - `&RegisteredJob` - Job schedule definition.
/// - `usize` - Job slot index.
/// - `Instant` - Monotonic timestamp of the current tick.
/// - `&mut Option<i64>` - Lazily cached `current_unix_secs()` for this batch.
/// - `&mut i64` - Last scheduled cron timestamp for this job.
#[inline(always)]
fn enqueue_next_deadline(
    heap: &mut BinaryHeap<Reverse<(Instant, usize)>>,
    job: &RegisteredJob,
    idx: usize,
    now: Instant,
    now_secs_cache: &mut Option<i64>,
    last_cron_secs: &mut i64,
) {
    if let Some(deadline) = compute_next_deadline(job, now, now_secs_cache, last_cron_secs) {
        heap.push(Reverse((deadline, idx)));
    }
}

/// Pops the next due job index whose scheduled deadline is at or before `now`.
///
/// # Arguments
///
/// - `&mut BinaryHeap<Reverse<(Instant, usize)>>` - Min-heap of `(deadline, job_idx)` entries.
/// - `Instant` - Current monotonic timestamp.
///
/// # Returns
///
/// - `Option<usize>` - Next due job index, or `None` when empty or earliest entry is in the future.
#[inline(always)]
pub(crate) fn pop_next_due(
    heap: &mut BinaryHeap<Reverse<(Instant, usize)>>,
    now: Instant,
) -> Option<usize> {
    if heap.peek()?.0.0 > now {
        return None;
    }
    heap.pop()
        .map(|Reverse((_, idx)): Reverse<(Instant, usize)>| idx)
}

/// Drives all registered jobs from a single min-heap timer wheel reusing one pinned Tokio `Sleep`.
///
/// # Arguments
///
/// - `Vec<Arc<RegisteredJob>>` - All registered jobs.
/// - `Receiver<bool>` - Graceful shutdown signal receiver.
pub(crate) async fn run_scheduler_wheel(
    jobs: Vec<Arc<RegisteredJob>>,
    mut stop_rx: Receiver<bool>,
) {
    let mut heap: BinaryHeap<Reverse<(Instant, usize)>> = BinaryHeap::with_capacity(jobs.len());
    let mut last_cron_secs: Vec<i64> = vec![i64::MIN; jobs.len()];
    let mut active_handles: Vec<JoinHandle<()>> = Vec::new();
    let start_now: Instant = Instant::now();
    let mut start_secs_cache: Option<i64> = None;
    for (idx, job) in jobs.iter().enumerate() {
        if job.run_immediately
            && let Some(handle) = spawn_job_execution(job)
        {
            active_handles.push(handle);
        }
        enqueue_next_deadline(
            &mut heap,
            job,
            idx,
            start_now,
            &mut start_secs_cache,
            &mut last_cron_secs[idx],
        );
    }
    let mut timer: Pin<&mut Sleep> = pin!(sleep_until(start_now));
    loop {
        if *stop_rx.borrow() {
            break;
        }
        let Some(&Reverse((next_deadline, _))) = heap.peek() else {
            if stop_rx.changed().await.is_err() || *stop_rx.borrow() {
                break;
            }
            continue;
        };
        timer.as_mut().reset(next_deadline);
        select! {
            biased;
            changed = stop_rx.changed() => {
                if changed.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = timer.as_mut() => {}
        }
        let now: Instant = Instant::now();
        let mut now_secs_cache: Option<i64> = None;
        while let Some(idx) = pop_next_due(&mut heap, now) {
            if let Some(handle) = spawn_job_execution(&jobs[idx]) {
                active_handles.push(handle);
            }
            enqueue_next_deadline(
                &mut heap,
                &jobs[idx],
                idx,
                now,
                &mut now_secs_cache,
                &mut last_cron_secs[idx],
            );
        }
        if active_handles.len() >= ACTIVE_HANDLE_PRUNE_THRESHOLD {
            active_handles.retain(|h: &JoinHandle<()>| !h.is_finished());
        }
    }
    for handle in active_handles {
        let _: Result<(), JoinError> = handle.await;
    }
}
