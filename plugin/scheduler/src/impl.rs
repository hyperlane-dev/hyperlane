use super::*;

/// Formats [`SchedulerError`] for diagnostics.
impl Display for SchedulerError {
    /// Writes a human-readable scheduler error message.
    ///
    /// # Arguments
    ///
    /// - `&mut Formatter<'_>` - Output formatter.
    ///
    /// # Returns
    ///
    /// - `fmt::Result` - Formatting outcome.
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let msg: &str = match self {
            Self::InvalidCron => ERR_INVALID_CRON,
            Self::ZeroInterval => ERR_ZERO_INTERVAL,
        };
        f.write_str(msg)
    }
}

/// Marks [`SchedulerError`] as a standard error type.
impl Error for SchedulerError {}

/// Releases overlap guard and records panics if a spawned job unwinds before completing.
impl Drop for JobRunGuard {
    /// Updates panic counter on unwind and clears the in-flight flag.
    fn drop(&mut self) {
        let Self { job, completed } = self;
        if !*completed {
            let _: u64 = job.metrics.panics.fetch_add(1, Ordering::Relaxed);
        }
        if job.skip_if_running {
            job.in_flight.store(false, Ordering::Release);
        }
    }
}

/// Parsing and O(1) matching methods for [`CronMask`].
impl CronMask {
    /// Parses a 5-field cron expression (`min hour dom month dow`) or `@hourly`/`@daily`/`@weekly`/`@monthly`.
    ///
    /// # Arguments
    ///
    /// - `&str` - Cron expression string.
    ///
    /// # Returns
    ///
    /// - `Result<Self, SchedulerError>` - Compiled bitmask schedule or error.
    pub fn parse(expr: &str) -> Result<Self, SchedulerError> {
        let trimmed: &str = expr.trim();
        let expanded: &str = match trimmed {
            CRON_ALIAS_HOURLY => EXPR_HOURLY,
            CRON_ALIAS_DAILY => EXPR_DAILY,
            CRON_ALIAS_WEEKLY => EXPR_WEEKLY,
            CRON_ALIAS_MONTHLY => EXPR_MONTHLY,
            other => other,
        };
        let mut iter: SplitAsciiWhitespace<'_> = expanded.split_ascii_whitespace();
        let (Some(f0), Some(f1), Some(f2), Some(f3), Some(f4), None) = (
            iter.next(),
            iter.next(),
            iter.next(),
            iter.next(),
            iter.next(),
            iter.next(),
        ) else {
            return Err(SchedulerError::InvalidCron);
        };
        let minutes: u64 = parse_cron_field(f0, 0, 59, false)?;
        let hours: u32 = parse_cron_field(f1, 0, 23, false)? as u32;
        let days: u32 = parse_cron_field(f2, 1, 31, false)? as u32;
        let months: u16 = parse_cron_field(f3, 1, 12, false)? as u16;
        let weekdays: u8 = parse_cron_field(f4, 0, 6, true)? as u8;
        Ok(Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
        })
    }

    /// Tests in O(1) whether a UTC Unix timestamp `unix_secs` matches this cron schedule.
    ///
    /// # Arguments
    ///
    /// - `i64` - Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `bool` - `true` when minute, hour, day-of-month, month, and weekday all match.
    #[inline]
    pub fn matches_unix_secs(&self, unix_secs: i64) -> bool {
        let Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
        } = self;
        let (epoch_days, sod): (i64, u32) = if unix_secs >= 0 {
            let u: u64 = unix_secs as u64;
            let d: u64 = u / 86_400;
            (d as i64, (u - d * 86_400) as u32)
        } else {
            (
                unix_secs.div_euclid(86_400),
                unix_secs.rem_euclid(86_400) as u32,
            )
        };
        let total_mins: u32 = sod / 60;
        let hour: u32 = total_mins / 60;
        let minute: u32 = total_mins - hour * 60;
        if (*minutes & (1u64 << minute)) == 0 {
            return false;
        }
        if (*hours & (1u32 << hour)) == 0 {
            return false;
        }
        let dow: u8 = if epoch_days >= -4 {
            ((epoch_days + 4) as u64 % 7) as u8
        } else {
            (epoch_days + 4).rem_euclid(7) as u8
        };
        if (*weekdays & (1u8 << u32::from(dow))) == 0 {
            return false;
        }
        if *months == ALL_MONTHS_MASK && *days == ALL_DAYS_MASK {
            return true;
        }
        let (_, month, day): (i32, u8, u8) = civil_from_days(epoch_days);
        ((*months & (1u16 << u32::from(month))) != 0) && ((*days & (1u32 << u32::from(day))) != 0)
    }

    /// Finds the next matching UTC minute strictly after `unix_secs` (scanning up to 1 year).
    ///
    /// # Arguments
    ///
    /// - `i64` - Reference Unix timestamp in seconds.
    ///
    /// # Returns
    ///
    /// - `Option<i64>` - Next matching UTC Unix timestamp aligned to `:00` seconds.
    pub fn next_unix_secs_after(&self, unix_secs: i64) -> Option<i64> {
        let Self {
            minutes,
            hours,
            days,
            months,
            weekdays,
        } = self;
        if *minutes == 0 || *hours == 0 || *days == 0 || *months == 0 || *weekdays == 0 {
            return None;
        }
        let start: i64 = if unix_secs >= 0 {
            ((unix_secs as u64 / 60) + 1) as i64 * 60
        } else {
            (unix_secs.div_euclid(60) + 1) * 60
        };
        let (mut epoch_days, mut sod): (i64, u32) = if start >= 0 {
            let u: u64 = start as u64;
            let d: u64 = u / 86_400;
            (d as i64, (u - d * 86_400) as u32)
        } else {
            (start.div_euclid(86_400), start.rem_euclid(86_400) as u32)
        };
        let first_hour: u32 = hours.trailing_zeros();
        let first_min: u32 = minutes.trailing_zeros();
        let w2: u16 = u16::from(*weekdays) | (u16::from(*weekdays) << 7);
        let mut dow: u8 = if epoch_days >= -4 {
            ((epoch_days + 4) as u64 % 7) as u8
        } else {
            (epoch_days + 4).rem_euclid(7) as u8
        };
        if *months == ALL_MONTHS_MASK && *days == ALL_DAYS_MASK {
            if (*weekdays & (1u8 << u32::from(dow))) != 0 {
                let total_mins: u32 = sod / 60;
                let hour: u32 = total_mins / 60;
                let minute: u32 = total_mins - hour * 60;
                let rem_hours: u32 = *hours >> hour;
                if rem_hours != 0 {
                    let h_delta: u32 = rem_hours.trailing_zeros();
                    let eff_hour: u32 = hour + h_delta;
                    let eff_min: u32 = if h_delta > 0 { 0 } else { minute };
                    let rem_mins: u64 = *minutes >> eff_min;
                    if rem_mins != 0 {
                        let m_delta: u32 = rem_mins.trailing_zeros();
                        return Some(
                            epoch_days * 86_400
                                + i64::from(eff_hour) * 3600
                                + i64::from(eff_min + m_delta) * 60,
                        );
                    }
                    if eff_hour + 1 < 24 {
                        let next_hours: u32 = *hours >> (eff_hour + 1);
                        if next_hours != 0 {
                            let nh: u32 = eff_hour + 1 + next_hours.trailing_zeros();
                            return Some(
                                epoch_days * 86_400
                                    + i64::from(nh) * 3600
                                    + i64::from(first_min) * 60,
                            );
                        }
                    }
                }
            }
            let dow_delta: u32 = (w2 >> (u32::from(dow) + 1)).trailing_zeros() + 1;
            let target_days: i64 = epoch_days + i64::from(dow_delta);
            return Some(
                target_days * 86_400 + i64::from(first_hour) * 3600 + i64::from(first_min) * 60,
            );
        }
        let limit: i64 = start + 527_040 * 60;
        let limit_days: i64 = (limit - 1).div_euclid(86_400);
        let (mut year, mut month, mut day): (i32, u8, u8) = civil_from_days(epoch_days);
        let first_month: u8 = months.trailing_zeros() as u8;
        while epoch_days <= limit_days {
            let remaining_months: u16 = *months >> u32::from(month);
            if (remaining_months & 1) == 0 {
                let old_doy: i64 = day_of_year_month_start(year, month) + i64::from(day - 1);
                let delta_days: i64 = if remaining_months == 0 {
                    let year_days: i64 = if is_leap_year(year) { 366 } else { 365 };
                    year += 1;
                    month = first_month;
                    (year_days - old_doy) + day_of_year_month_start(year, month)
                } else {
                    month += remaining_months.trailing_zeros() as u8;
                    day_of_year_month_start(year, month) - old_doy
                };
                day = 1;
                sod = 0;
                epoch_days += delta_days;
                dow = ((u64::from(dow) + delta_days as u64) % 7) as u8;
                continue;
            }
            let dim: u8 = days_in_month(year, month);
            let valid_month_days: u32 = *days & (u32::MAX >> (31 - u32::from(dim)));
            let remaining_days: u32 = valid_month_days >> u32::from(day);
            if remaining_days == 0 {
                let adv: i64 = i64::from(dim - day + 1);
                if month == 12 {
                    year += 1;
                    month = 1;
                } else {
                    month += 1;
                }
                day = 1;
                sod = 0;
                epoch_days += adv;
                dow = ((u64::from(dow) + adv as u64) % 7) as u8;
                continue;
            }
            let day_delta: u32 = remaining_days.trailing_zeros();
            if day_delta > 0 {
                day += day_delta as u8;
                epoch_days += i64::from(day_delta);
                dow = ((u32::from(dow) + day_delta) % 7) as u8;
                sod = 0;
            }
            if (*weekdays & (1u8 << u32::from(dow))) == 0 {
                let dow_delta: u32 = (w2 >> (u32::from(dow) + 1)).trailing_zeros() + 1;
                if u32::from(day) + dow_delta <= u32::from(dim) {
                    day += dow_delta as u8;
                    epoch_days += i64::from(dow_delta);
                    let next_dow: u8 = dow + dow_delta as u8;
                    dow = if next_dow >= 7 {
                        next_dow - 7
                    } else {
                        next_dow
                    };
                } else {
                    let adv: i64 = i64::from(dim - day + 1);
                    if month == 12 {
                        year += 1;
                        month = 1;
                    } else {
                        month += 1;
                    }
                    day = 1;
                    epoch_days += adv;
                    dow = ((u64::from(dow) + adv as u64) % 7) as u8;
                }
                sod = 0;
                continue;
            }
            let total_mins: u32 = sod / 60;
            let hour: u32 = total_mins / 60;
            let minute: u32 = total_mins - hour * 60;
            let remaining_hours: u32 = *hours >> hour;
            if remaining_hours == 0 {
                if day < dim {
                    day += 1;
                } else {
                    if month == 12 {
                        year += 1;
                        month = 1;
                    } else {
                        month += 1;
                    }
                    day = 1;
                }
                epoch_days += 1;
                dow = if dow == 6 { 0 } else { dow + 1 };
                sod = 0;
                continue;
            }
            let hour_delta: u32 = remaining_hours.trailing_zeros();
            let eff_hour: u32 = hour + hour_delta;
            let eff_min: u32 = if hour_delta > 0 { 0 } else { minute };
            let remaining_mins: u64 = *minutes >> eff_min;
            if remaining_mins == 0 {
                if eff_hour + 1 >= 24 {
                    if day < dim {
                        day += 1;
                    } else {
                        if month == 12 {
                            year += 1;
                            month = 1;
                        } else {
                            month += 1;
                        }
                        day = 1;
                    }
                    epoch_days += 1;
                    dow = if dow == 6 { 0 } else { dow + 1 };
                    sod = 0;
                } else {
                    sod = (eff_hour + 1) * 3600;
                }
                continue;
            }
            let min_delta: u32 = remaining_mins.trailing_zeros();
            let final_ts: i64 = epoch_days * 86_400
                + i64::from(eff_hour) * 3600
                + i64::from(eff_min + min_delta) * 60;
            if final_ts < limit {
                return Some(final_ts);
            }
            return None;
        }
        None
    }
}

/// Snapshot queries for [`JobMetrics`].
impl JobMetrics {
    /// Captures a point-in-time [`JobMetricsSnapshot`].
    ///
    /// # Returns
    ///
    /// - `JobMetricsSnapshot` - Atomic counter snapshot.
    pub fn snapshot(&self) -> JobMetricsSnapshot {
        let Self {
            runs,
            successes,
            failures,
            panics,
            skipped,
        } = self;
        JobMetricsSnapshot {
            runs: runs.load(Ordering::Relaxed),
            successes: successes.load(Ordering::Relaxed),
            failures: failures.load(Ordering::Relaxed),
            panics: panics.load(Ordering::Relaxed),
            skipped: skipped.load(Ordering::Relaxed),
        }
    }
}

/// Implements [`JobHandler`] for [`FnJobHandler`].
impl<F, Fut> JobHandler for FnJobHandler<F, Fut>
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), String>> + Send + 'static,
{
    /// Calls the wrapped async closure and boxes its future.
    ///
    /// # Returns
    ///
    /// - `Pin<Box<dyn Future<Output = Result<(), String>> + Send>>` - Execution future.
    fn run(&self) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send>> {
        let Self { func, .. } = self;
        Box::pin(func())
    }
}

/// Job registration and startup methods for [`Scheduler`].
impl Scheduler {
    /// Inserts a fixed-interval job after validating a non-zero duration.
    ///
    /// # Arguments
    ///
    /// - `String` - Job name.
    /// - `Duration` - Positive tick interval.
    /// - `bool` - Skip overlapping ticks when still running.
    /// - `bool` - Execute once immediately on startup.
    /// - `Arc<dyn JobHandler>` - Boxed job handler.
    ///
    /// # Returns
    ///
    /// - `Result<(), SchedulerError>` - `Ok(())` or [`SchedulerError::ZeroInterval`].
    fn add_interval_job_inner(
        &mut self,
        name: String,
        interval: Duration,
        skip_if_running: bool,
        run_immediately: bool,
        handler: Arc<dyn JobHandler>,
    ) -> Result<(), SchedulerError> {
        if interval.is_zero() {
            return Err(SchedulerError::ZeroInterval);
        }
        let Self { jobs } = self;
        jobs.push(Arc::new(RegisteredJob {
            name,
            schedule: JobSchedule::Interval(interval),
            skip_if_running,
            run_immediately,
            in_flight: AtomicBool::new(false),
            metrics: Arc::new(JobMetrics::default()),
            handler,
        }));
        Ok(())
    }

    /// Registers a fixed-interval async closure job.
    ///
    /// # Arguments
    ///
    /// - `N` - Job name.
    /// - `Duration` - Positive tick interval.
    /// - `bool` - Skip overlapping ticks when still running.
    /// - `bool` - Execute once immediately on startup.
    /// - `F` - Async job closure.
    ///
    /// # Returns
    ///
    /// - `Result<&mut Self, SchedulerError>` - Mutable scheduler reference or [`SchedulerError::ZeroInterval`].
    pub fn add_interval_job<N, F, Fut>(
        &mut self,
        name: N,
        interval: Duration,
        skip_if_running: bool,
        run_immediately: bool,
        func: F,
    ) -> Result<&mut Self, SchedulerError>
    where
        N: Into<String>,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let handler: Arc<dyn JobHandler> = Arc::new(FnJobHandler {
            func,
            _marker: PhantomData,
        });
        self.add_interval_job_inner(
            name.into(),
            interval,
            skip_if_running,
            run_immediately,
            handler,
        )?;
        Ok(self)
    }

    /// Registers a 5-field UTC cron async closure job.
    ///
    /// # Arguments
    ///
    /// - `N` - Job name.
    /// - `&str` - 5-field cron expression or `@hourly`/`@daily`/`@weekly`/`@monthly`.
    /// - `bool` - Skip overlapping ticks when still running.
    /// - `F` - Async job closure.
    ///
    /// # Returns
    ///
    /// - `Result<&mut Self, SchedulerError>` - Mutable scheduler reference or [`SchedulerError::InvalidCron`].
    pub fn add_cron_job<N, F, Fut>(
        &mut self,
        name: N,
        cron_expr: &str,
        skip_if_running: bool,
        func: F,
    ) -> Result<&mut Self, SchedulerError>
    where
        N: Into<String>,
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<(), String>> + Send + 'static,
    {
        let mask: CronMask = CronMask::parse(cron_expr)?;
        let Self { jobs } = self;
        jobs.push(Arc::new(RegisteredJob {
            name: name.into(),
            schedule: JobSchedule::Cron(mask),
            skip_if_running,
            run_immediately: false,
            in_flight: AtomicBool::new(false),
            metrics: Arc::new(JobMetrics::default()),
            handler: Arc::new(FnJobHandler {
                func,
                _marker: PhantomData,
            }),
        }));
        Ok(self)
    }

    /// Spawns a single coalesced timer-wheel task for all registered jobs and returns a [`SchedulerHandle`].
    ///
    /// # Returns
    ///
    /// - `SchedulerHandle` - Running scheduler handle with metrics and graceful shutdown.
    pub fn start(self) -> SchedulerHandle {
        let Self { jobs } = self;
        let (stop_tx, stop_rx): (Sender<bool>, Receiver<bool>) = watch::channel(false);
        let mut metrics: Vec<(String, Arc<JobMetrics>)> = Vec::new();
        let mut metrics_map: Option<HashMapXxHash3_64<String, Arc<JobMetrics>>> = None;
        if jobs.len() > LINEAR_METRICS_SEARCH_LIMIT {
            let mut map: HashMapXxHash3_64<String, Arc<JobMetrics>> =
                HashMapXxHash3_64Factory::hash_map_xx_hash3_64();
            for job in &jobs {
                let _: Option<Arc<JobMetrics>> =
                    map.insert(job.name.clone(), Arc::clone(&job.metrics));
            }
            metrics_map = Some(map);
        } else {
            metrics.reserve(jobs.len());
            for job in &jobs {
                metrics.push((job.name.clone(), Arc::clone(&job.metrics)));
            }
        }
        let mut tasks: Vec<JoinHandle<()>> = Vec::new();
        if !jobs.is_empty() {
            tasks.push(spawn(run_scheduler_wheel(jobs, stop_rx)));
        }
        SchedulerHandle {
            stop_tx,
            tasks,
            metrics,
            metrics_map,
        }
    }
}

/// Metrics inspection and graceful shutdown for [`SchedulerHandle`].
impl SchedulerHandle {
    /// Returns a snapshot of metrics for the job matching `name`, if registered.
    ///
    /// # Arguments
    ///
    /// - `&str` - Registered job name.
    ///
    /// # Returns
    ///
    /// - `Option<JobMetricsSnapshot>` - Atomic counter snapshot.
    pub fn job_metrics(&self, name: &str) -> Option<JobMetricsSnapshot> {
        let Self {
            metrics,
            metrics_map,
            ..
        } = self;
        if let Some(map) = metrics_map {
            return map.get(name).map(|m: &Arc<JobMetrics>| m.snapshot());
        }
        let nlen: usize = name.len();
        metrics
            .iter()
            .find(|(n, _): &&(String, Arc<JobMetrics>)| n.len() == nlen && n.as_str() == name)
            .map(|(_, m): &(String, Arc<JobMetrics>)| m.snapshot())
    }

    /// Signals all scheduled loops to exit and awaits completion of in-flight executions.
    pub async fn shutdown(self) {
        let Self { stop_tx, tasks, .. } = self;
        let _: Result<(), watch::error::SendError<bool>> = stop_tx.send(true);
        for task in tasks {
            let _: Result<(), JoinError> = task.await;
        }
    }
}
