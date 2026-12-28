use super::*;

fn days_from_civil(year: i32, month: u8, day: u8) -> i64 {
    let y: i64 = i64::from(year) - i64::from(month <= 2);
    let era: i64 = if y >= 0 { y } else { y - 399 } / 400;
    let yoe: u64 = (y - era * 400) as u64;
    let m: u64 = u64::from(month);
    let mp: u64 = if m > 2 { m - 3 } else { m + 9 };
    let doy: u64 = (153 * mp + 2) / 5 + u64::from(day) - 1;
    let doe: u64 = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

#[test]
fn test_cron_mask_parsing_matching_calendar_and_next_tick() {
    assert!(!SchedulerError::InvalidCron.to_string().is_empty());
    assert!(!SchedulerError::ZeroInterval.to_string().is_empty());
    assert_eq!(
        parse_cron_field("", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("*/0", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("*/x", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("x-5", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("1-x", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("x", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("0", 1, 31, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("60", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("10-5", 0, 59, false),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("8", 0, 6, true),
        Err(SchedulerError::InvalidCron)
    );
    assert_eq!(
        parse_cron_field("5/25", 0, 59, false).unwrap(),
        (1u64 << 5) | (1u64 << 30) | (1u64 << 55)
    );
    assert_eq!(parse_cron_field("7", 0, 6, true).unwrap(), 1u64 << 0);
    assert_eq!(
        parse_cron_field("1-31/255", 1, 31, false).unwrap(),
        1u64 << 1
    );
    assert_eq!(civil_from_days(-800_000), (-221, 9, 4));
    assert_eq!(days_from_civil(-221, 9, 4), -800_000);
    assert_eq!(civil_from_days(0), (1970, 1, 1));
    assert_eq!(days_from_civil(-100, 1, 15), -756_038);
    assert_eq!(civil_from_days(-756_038), (-100, 1, 15));
    assert_eq!(days_from_civil(2024, 6, 15), 19_889);
    assert_eq!(days_in_month(2024, 4), 30);
    assert_eq!(days_in_month(2024, 2), 29);
    assert_eq!(days_in_month(2000, 2), 29);
    assert_eq!(days_in_month(1900, 2), 28);
    assert_eq!(days_in_month(2023, 2), 28);
    assert_eq!(days_in_month(2023, 1), 31);
    assert!(CronMask::parse(CRON_ALIAS_HOURLY).is_ok());
    assert!(CronMask::parse(CRON_ALIAS_DAILY).is_ok());
    assert!(CronMask::parse(CRON_ALIAS_WEEKLY).is_ok());
    assert!(CronMask::parse(CRON_ALIAS_MONTHLY).is_ok());
    assert_eq!(
        CronMask::parse("bad cron"),
        Err(SchedulerError::InvalidCron)
    );
    let mask: CronMask = CronMask::parse("*/15 9-17 * * 1-5").unwrap();
    assert!(mask.matches_unix_secs(1_704_100_500));
    assert!(!mask.matches_unix_secs(1_704_100_560));
    assert!(!mask.matches_unix_secs(1_704_067_200));
    assert!(!mask.matches_unix_secs(1_704_531_600));
    let exact_mask: CronMask = CronMask::parse("0 9 15 6 *").unwrap();
    let jun15_2024_0900: i64 = days_from_civil(2024, 6, 15) * 86_400 + 9 * 3600;
    let may15_2024_0900: i64 = days_from_civil(2024, 5, 15) * 86_400 + 9 * 3600;
    let jun14_2024_0900: i64 = days_from_civil(2024, 6, 14) * 86_400 + 9 * 3600;
    assert!(exact_mask.matches_unix_secs(jun15_2024_0900));
    assert!(!exact_mask.matches_unix_secs(may15_2024_0900));
    assert!(!exact_mask.matches_unix_secs(jun14_2024_0900));
    let next: i64 = mask.next_unix_secs_after(1_704_100_500).unwrap();
    assert_eq!(next, 1_704_101_400);
    let zero_masks: [CronMask; 5] = [
        CronMask {
            minutes: 0,
            hours: 1,
            days: 2,
            months: 2,
            weekdays: 1,
        },
        CronMask {
            minutes: 1,
            hours: 0,
            days: 2,
            months: 2,
            weekdays: 1,
        },
        CronMask {
            minutes: 1,
            hours: 1,
            days: 0,
            months: 2,
            weekdays: 1,
        },
        CronMask {
            minutes: 1,
            hours: 1,
            days: 2,
            months: 0,
            weekdays: 1,
        },
        CronMask {
            minutes: 1,
            hours: 1,
            days: 2,
            months: 2,
            weekdays: 0,
        },
    ];
    for zm in zero_masks {
        assert_eq!(zm.next_unix_secs_after(jun15_2024_0900), None);
    }
    let jan_only: CronMask = CronMask::parse("0 0 1 1 *").unwrap();
    assert!(jan_only.next_unix_secs_after(jun15_2024_0900).is_some());
    let oct_only: CronMask = CronMask::parse("0 0 1 10 *").unwrap();
    assert!(oct_only.next_unix_secs_after(jun15_2024_0900).is_some());
    let day1_any: CronMask = CronMask::parse("0 0 1 * *").unwrap();
    let dec15_2024: i64 = days_from_civil(2024, 12, 15) * 86_400;
    assert!(day1_any.next_unix_secs_after(dec15_2024).is_some());
    assert!(day1_any.next_unix_secs_after(jun15_2024_0900).is_some());
    let day20_any: CronMask = CronMask::parse("0 0 20 * *").unwrap();
    assert!(day20_any.next_unix_secs_after(jun15_2024_0900).is_some());
    let monday_only: CronMask = CronMask::parse("0 0 * * 1").unwrap();
    assert!(monday_only.next_unix_secs_after(jun15_2024_0900).is_some());
    let jun30_2024: i64 = days_from_civil(2024, 6, 30) * 86_400;
    let dec31_2024: i64 = days_from_civil(2024, 12, 31) * 86_400;
    let tue_only: CronMask = CronMask::parse("0 0 * * 2").unwrap();
    assert!(tue_only.next_unix_secs_after(jun30_2024).is_some());
    let thu_only: CronMask = CronMask::parse("0 0 * * 4").unwrap();
    assert!(thu_only.next_unix_secs_after(dec31_2024).is_some());
    let hour5: CronMask = CronMask::parse("0 5 * * *").unwrap();
    let jun15_2300: i64 = days_from_civil(2024, 6, 15) * 86_400 + 23 * 3600;
    let jun30_2300: i64 = days_from_civil(2024, 6, 30) * 86_400 + 23 * 3600;
    let dec31_2300: i64 = days_from_civil(2024, 12, 31) * 86_400 + 23 * 3600;
    assert!(hour5.next_unix_secs_after(jun15_2300).is_some());
    assert!(hour5.next_unix_secs_after(jun30_2300).is_some());
    assert!(hour5.next_unix_secs_after(dec31_2300).is_some());
    let min0: CronMask = CronMask::parse("0 * * * *").unwrap();
    let jun15_1050: i64 = days_from_civil(2024, 6, 15) * 86_400 + 10 * 3600 + 50 * 60;
    let jun15_2350: i64 = days_from_civil(2024, 6, 15) * 86_400 + 23 * 3600 + 50 * 60;
    let jun30_2350: i64 = days_from_civil(2024, 6, 30) * 86_400 + 23 * 3600 + 50 * 60;
    let dec31_2350: i64 = days_from_civil(2024, 12, 31) * 86_400 + 23 * 3600 + 50 * 60;
    assert!(min0.next_unix_secs_after(jun15_1050).is_some());
    assert!(min0.next_unix_secs_after(jun15_2350).is_some());
    assert!(min0.next_unix_secs_after(jun30_2350).is_some());
    assert!(min0.next_unix_secs_after(dec31_2350).is_some());
    let mar2_mon_1530: CronMask = CronMask::parse("30 15 2 3 1").unwrap();
    let mar1_2025_1200: i64 = days_from_civil(2025, 3, 1) * 86_400 + 12 * 3600;
    assert_eq!(mar2_mon_1530.next_unix_secs_after(mar1_2025_1200), None);
    let feb30: CronMask = CronMask::parse("0 0 30 2 *").unwrap();
    assert_eq!(feb30.next_unix_secs_after(mar1_2025_1200), None);
}

#[tokio::test]
async fn test_scheduler_interval_cron_overlap_errors_panics_and_wheel() {
    let mut empty_heap: BinaryHeap<Reverse<(Instant, usize)>> = BinaryHeap::new();
    assert_eq!(pop_next_due(&mut empty_heap, Instant::now()), None);
    let empty_handle: SchedulerHandle = Scheduler::default().start();
    assert!(empty_handle.job_metrics("none").is_none());
    empty_handle.shutdown().await;
    let mut scheduler: Scheduler = Scheduler::default();
    assert_eq!(
        scheduler
            .add_interval_job("zero", Duration::ZERO, false, false, || async { Ok(()) })
            .err(),
        Some(SchedulerError::ZeroInterval)
    );
    assert_eq!(
        scheduler
            .add_cron_job("bad", "bad", false, || async { Ok(()) })
            .err(),
        Some(SchedulerError::InvalidCron)
    );
    let _: &mut Scheduler = scheduler
        .add_interval_job(
            "fast_prune",
            Duration::from_millis(2),
            false,
            true,
            || async { Ok(()) },
        )
        .unwrap();
    let _: &mut Scheduler = scheduler
        .add_interval_job("err_job", Duration::from_millis(10), true, true, || async {
            Err("boom".to_owned())
        })
        .unwrap();
    let _: &mut Scheduler = scheduler
        .add_interval_job(
            "panic_job",
            Duration::from_millis(15),
            false,
            true,
            || async { panic!("isolated panic") },
        )
        .unwrap();
    let _: &mut Scheduler = scheduler
        .add_interval_job(
            "slow_skip",
            Duration::from_millis(5),
            true,
            true,
            || async {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok(())
            },
        )
        .unwrap();
    let _: &mut Scheduler = scheduler
        .add_cron_job("valid_cron", "* * * * *", true, || async { Ok(()) })
        .unwrap();
    let _: &mut Scheduler = scheduler
        .add_cron_job("impossible_cron", "0 0 30 2 *", true, || async { Ok(()) })
        .unwrap();
    for idx in 0..4usize {
        let name: String = format!("extra_{idx}");
        let _: &mut Scheduler = scheduler
            .add_interval_job(name, Duration::from_secs(60), false, false, || async {
                Ok(())
            })
            .unwrap();
    }
    let handle: SchedulerHandle = scheduler.start();
    tokio::time::sleep(Duration::from_millis(90)).await;
    let fast_snap: JobMetricsSnapshot = handle.job_metrics("fast_prune").unwrap();
    assert!(fast_snap.get_runs() >= 16);
    assert_eq!(fast_snap.get_successes(), fast_snap.get_runs());
    let err_snap: JobMetricsSnapshot = handle.job_metrics("err_job").unwrap();
    assert!(err_snap.get_failures() >= 1);
    let panic_snap: JobMetricsSnapshot = handle.job_metrics("panic_job").unwrap();
    assert!(panic_snap.get_panics() >= 1);
    let skip_snap: JobMetricsSnapshot = handle.job_metrics("slow_skip").unwrap();
    assert!(skip_snap.get_skipped() >= 1);
    assert!(handle.job_metrics("valid_cron").is_some());
    assert!(handle.job_metrics("missing_job").is_none());
    handle.shutdown().await;
    let mut small_sched: Scheduler = Scheduler::default();
    let _: &mut Scheduler = small_sched
        .add_interval_job("small", Duration::from_secs(60), false, false, || async {
            Ok(())
        })
        .unwrap();
    let small_handle: SchedulerHandle = small_sched.start();
    assert!(small_handle.job_metrics("small").is_some());
    assert!(small_handle.job_metrics("absent").is_none());
    small_handle.shutdown().await;
    let (_pre_tx, pre_rx): (Sender<bool>, Receiver<bool>) = watch::channel(true);
    run_scheduler_wheel(Vec::new(), pre_rx).await;
    let impossible_job: Arc<RegisteredJob> = Arc::new(RegisteredJob {
        name: "imp".to_owned(),
        schedule: JobSchedule::Cron(CronMask::parse("0 0 30 2 *").unwrap()),
        skip_if_running: true,
        run_immediately: true,
        in_flight: AtomicBool::new(true),
        metrics: Arc::new(JobMetrics::default()),
        handler: Arc::new(FnJobHandler {
            func: || async { Ok(()) },
            _marker: PhantomData,
        }),
    });
    let (empty_tx, empty_rx): (Sender<bool>, Receiver<bool>) = watch::channel(false);
    let wheel_empty: JoinHandle<()> = spawn(run_scheduler_wheel(
        vec![Arc::clone(&impossible_job)],
        empty_rx,
    ));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let _: Result<(), watch::error::SendError<bool>> = empty_tx.send(false);
    tokio::time::sleep(Duration::from_millis(10)).await;
    let _: Result<(), watch::error::SendError<bool>> = empty_tx.send(true);
    wheel_empty.await.unwrap();
    let (drop_tx, drop_rx): (Sender<bool>, Receiver<bool>) = watch::channel(false);
    let wheel_drop_empty: JoinHandle<()> = spawn(run_scheduler_wheel(Vec::new(), drop_rx));
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(drop_tx);
    wheel_drop_empty.await.unwrap();
    let long_job: Arc<RegisteredJob> = Arc::new(RegisteredJob {
        name: "long".to_owned(),
        schedule: JobSchedule::Interval(Duration::from_secs(60)),
        skip_if_running: false,
        run_immediately: false,
        in_flight: AtomicBool::new(false),
        metrics: Arc::new(JobMetrics::default()),
        handler: Arc::new(FnJobHandler {
            func: || async { Ok(()) },
            _marker: PhantomData,
        }),
    });
    let (sel_tx, sel_rx): (Sender<bool>, Receiver<bool>) = watch::channel(false);
    let wheel_sel: JoinHandle<()> = spawn(run_scheduler_wheel(vec![Arc::clone(&long_job)], sel_rx));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let _: Result<(), watch::error::SendError<bool>> = sel_tx.send(false);
    tokio::time::sleep(Duration::from_millis(10)).await;
    drop(sel_tx);
    wheel_sel.await.unwrap();

    assert!(parse_cron_u8("a1").is_err());
    assert!(parse_cron_u8("1a").is_err());
    assert!(parse_cron_u8("a12").is_err());
    assert!(parse_cron_u8("1a2").is_err());
    assert!(parse_cron_u8("12a").is_err());
    assert!(parse_cron_u8("256").is_err());
    assert!(parse_cron_u8("1234").is_err());

    let every_min: CronMask = CronMask::parse("* * * * *").unwrap();
    assert!(every_min.matches_unix_secs(-86_400 * 10));
    assert!(every_min.next_unix_secs_after(-86_400 * 10).is_some());
    let midnight: CronMask = CronMask::parse("0 0 * * *").unwrap();
    assert!(midnight.matches_unix_secs(0));
    let first_of_month: CronMask = CronMask::parse("0 0 1 * *").unwrap();
    assert!(first_of_month.matches_unix_secs(0));
    let noon: CronMask = CronMask::parse("0 12 * * *").unwrap();
    assert_eq!(noon.next_unix_secs_after(3600), Some(12 * 3600));
    assert_eq!(
        noon.next_unix_secs_after(12 * 3600 + 60),
        Some(86_400 + 12 * 3600)
    );
    let late_night: CronMask = CronMask::parse("0 23 * * *").unwrap();
    assert_eq!(
        late_night.next_unix_secs_after(23 * 3600 + 60),
        Some(86_400 + 23 * 3600)
    );
    let nye_late: CronMask = CronMask::parse("0 23 31 12 *").unwrap();
    let nye_ts: i64 = days_from_civil(2024, 12, 31) * 86_400 + 23 * 3600 + 60;
    let next_nye: i64 = nye_late.next_unix_secs_after(nye_ts).unwrap();
    assert_eq!(next_nye, days_from_civil(2025, 12, 31) * 86_400 + 23 * 3600);

    assert_eq!(
        parse_cron_field("1,5,10", 0, 59, false).unwrap(),
        (1u64 << 1) | (1u64 << 5) | (1u64 << 10)
    );
    assert!(parse_cron_field("1,99", 0, 59, false).is_err());

    let sunday_midnight: CronMask = CronMask::parse("0 0 * * 0").unwrap();
    let dec31_2024_tue: i64 = days_from_civil(2024, 12, 31) * 86_400 + 3600;
    assert_eq!(
        sunday_midnight.next_unix_secs_after(dec31_2024_tue),
        Some(days_from_civil(2025, 1, 5) * 86_400)
    );
    let nov30_2024_sat: i64 = days_from_civil(2024, 11, 30) * 86_400 + 3600;
    assert_eq!(
        sunday_midnight.next_unix_secs_after(nov30_2024_sat),
        Some(days_from_civil(2024, 12, 1) * 86_400)
    );
    let nov29_2024_fri: i64 = days_from_civil(2024, 11, 29) * 86_400 + 3600;
    let sat_midnight: CronMask = CronMask::parse("0 0 * * 6").unwrap();
    assert_eq!(
        sat_midnight.next_unix_secs_after(nov29_2024_fri),
        Some(days_from_civil(2024, 11, 30) * 86_400)
    );

    let early_morning: CronMask = CronMask::parse("0 1 * * *").unwrap();
    let nov30_sat_late: i64 = days_from_civil(2024, 11, 30) * 86_400 + 2 * 3600;
    assert_eq!(
        early_morning.next_unix_secs_after(nov30_sat_late),
        Some(days_from_civil(2024, 12, 1) * 86_400 + 3600)
    );
    let dec31_tue_late: i64 = days_from_civil(2024, 12, 31) * 86_400 + 2 * 3600;
    assert_eq!(
        early_morning.next_unix_secs_after(dec31_tue_late),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 3600)
    );

    let hour23_min0: CronMask = CronMask::parse("0 23 * * *").unwrap();
    let nov30_sat_2301: i64 = days_from_civil(2024, 11, 30) * 86_400 + 23 * 3600 + 60;
    assert_eq!(
        hour23_min0.next_unix_secs_after(nov30_sat_2301),
        Some(days_from_civil(2024, 12, 1) * 86_400 + 23 * 3600)
    );
    let dec31_tue_2301: i64 = days_from_civil(2024, 12, 31) * 86_400 + 23 * 3600 + 60;
    assert_eq!(
        hour23_min0.next_unix_secs_after(dec31_tue_2301),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 23 * 3600)
    );
    let hour10_min0: CronMask = CronMask::parse("0 10,12 * * *").unwrap();
    let jan1_1001: i64 = days_from_civil(2025, 1, 1) * 86_400 + 10 * 3600 + 60;
    assert_eq!(
        hour10_min0.next_unix_secs_after(jan1_1001),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 12 * 3600)
    );
    let nov29_fri_1001: i64 = days_from_civil(2024, 11, 29) * 86_400 + 23 * 3600 + 60;
    assert_eq!(
        hour23_min0.next_unix_secs_after(nov29_fri_1001),
        Some(days_from_civil(2024, 11, 30) * 86_400 + 23 * 3600)
    );

    let gen_sun_m: CronMask = CronMask::parse("0 0 1-31 1,11,12 0").unwrap();
    assert_eq!(
        gen_sun_m.next_unix_secs_after(dec31_2024_tue),
        Some(days_from_civil(2025, 1, 5) * 86_400)
    );
    assert_eq!(
        gen_sun_m.next_unix_secs_after(nov30_2024_sat),
        Some(days_from_civil(2024, 12, 1) * 86_400)
    );
    let gen_sat_m: CronMask = CronMask::parse("0 0 1-31 11 6").unwrap();
    assert_eq!(
        gen_sat_m.next_unix_secs_after(nov29_2024_fri),
        Some(days_from_civil(2024, 11, 30) * 86_400)
    );
    let gen_early_m: CronMask = CronMask::parse("0 1 1-31 1,11,12 *").unwrap();
    assert_eq!(
        gen_early_m.next_unix_secs_after(nov29_2024_fri),
        Some(days_from_civil(2024, 11, 30) * 86_400 + 3600)
    );
    assert_eq!(
        gen_early_m.next_unix_secs_after(nov30_sat_late),
        Some(days_from_civil(2024, 12, 1) * 86_400 + 3600)
    );
    assert_eq!(
        gen_early_m.next_unix_secs_after(dec31_tue_late),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 3600)
    );
    let gen_h23_m: CronMask = CronMask::parse("0 23 1-31 1,11,12 *").unwrap();
    assert_eq!(
        gen_h23_m.next_unix_secs_after(nov29_fri_1001),
        Some(days_from_civil(2024, 11, 30) * 86_400 + 23 * 3600)
    );
    assert_eq!(
        gen_h23_m.next_unix_secs_after(nov30_sat_2301),
        Some(days_from_civil(2024, 12, 1) * 86_400 + 23 * 3600)
    );
    assert_eq!(
        gen_h23_m.next_unix_secs_after(dec31_tue_2301),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 23 * 3600)
    );
    let gen_h10_m: CronMask = CronMask::parse("0 10,12 1-31 1 *").unwrap();
    assert_eq!(
        gen_h10_m.next_unix_secs_after(jan1_1001),
        Some(days_from_civil(2025, 1, 1) * 86_400 + 12 * 3600)
    );
}
