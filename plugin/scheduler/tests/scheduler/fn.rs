use super::*;

#[test]
fn test_cron_mask_parsing_and_next_tick() {
    let mask: CronMask = CronMask::parse("*/15 9-17 * * 1-5").unwrap();
    assert!(mask.matches_unix_secs(1_704_100_500));
    let next: i64 = mask.next_unix_secs_after(1_704_100_500).unwrap();
    assert_eq!(next, 1_704_101_400);
    assert_eq!(
        CronMask::parse("bad cron"),
        Err(SchedulerError::InvalidCron)
    );
}

#[tokio::test]
async fn test_scheduler_interval_metrics_and_graceful_shutdown() {
    let counter: Arc<AtomicU64> = Arc::new(AtomicU64::new(0));
    let counter_job: Arc<AtomicU64> = Arc::clone(&counter);
    let mut scheduler: Scheduler = Scheduler::default();
    let _: &mut Scheduler = scheduler
        .add_interval_job(
            "heartbeat",
            Duration::from_millis(15),
            true,
            true,
            move || {
                let c: Arc<AtomicU64> = Arc::clone(&counter_job);
                async move {
                    let _: u64 = c.fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
            },
        )
        .unwrap();
    let handle: SchedulerHandle = scheduler.start();
    tokio::time::sleep(Duration::from_millis(65)).await;
    let snap: JobMetricsSnapshot = handle.job_metrics("heartbeat").unwrap();
    assert!(snap.get_runs() >= 2);
    assert_eq!(snap.get_successes(), snap.get_runs());
    assert_eq!(snap.get_panics(), 0);
    handle.shutdown().await;
}
