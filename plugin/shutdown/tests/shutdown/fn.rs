use super::*;

struct OrderCallback {
    name: &'static str,
    log: Arc<Mutex<Vec<String>>>,
}

impl ShutdownCallback for OrderCallback {
    fn name(&self) -> &str {
        self.name
    }

    fn on_shutdown(&self) -> ShutdownFuture<'_> {
        let name: String = self.name.to_owned();
        let log: Arc<Mutex<Vec<String>>> = Arc::clone(&self.log);
        Box::pin(async move {
            if let Ok(mut guard) = log.lock() {
                guard.push(name);
            }
        })
    }
}

#[tokio::test]
async fn test_shutdown_drains_in_flight_guards_and_runs_lifo_callbacks() {
    let order: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let coordinator: ShutdownCoordinator = ShutdownCoordinator::new(
        ShutdownConfig::default()
            .with_drain_timeout_ms(500)
            .with_callback_timeout_ms(500),
    )
    .with_callback(OrderCallback {
        name: "first-registered",
        log: Arc::clone(&order),
    })
    .with_callback(OrderCallback {
        name: "second-registered",
        log: Arc::clone(&order),
    });
    let guard: ShutdownGuard = coordinator.enter().unwrap();
    assert_eq!(coordinator.in_flight(), 1usize);
    let stopper: ShutdownCoordinator = coordinator.clone();
    let release: JoinHandle<()> = spawn(async move {
        sleep(Duration::from_millis(20)).await;
        drop(guard);
    });
    let report: ShutdownReport = stopper.execute_shutdown(None).await;
    release.await.unwrap();
    assert!(report.get_drained_cleanly());
    assert_eq!(report.get_remaining_in_flight(), 0usize);
    assert!(coordinator.enter().is_none());
    assert_eq!(
        report.get_completed_callbacks(),
        &vec![
            "second-registered".to_owned(),
            "first-registered".to_owned()
        ]
    );
    assert_eq!(
        *order.lock().unwrap(),
        vec![
            "second-registered".to_owned(),
            "first-registered".to_owned()
        ]
    );
}

struct SlowCallback {
    name: &'static str,
    delay_ms: u64,
}

impl ShutdownCallback for SlowCallback {
    fn name(&self) -> &str {
        self.name
    }

    fn on_shutdown(&self) -> ShutdownFuture<'_> {
        let delay_ms: u64 = self.delay_ms;
        Box::pin(async move {
            sleep(Duration::from_millis(delay_ms)).await;
        })
    }
}

#[tokio::test]
async fn test_shutdown_edge_cases_timeouts_signals_and_plugin() {
    let default_coord: ShutdownCoordinator = ShutdownCoordinator::default();
    assert!(!default_coord.is_shutting_down());
    assert_eq!(
        default_coord.get_config().get_drain_timeout_ms(),
        DEFAULT_SHUTDOWN_DRAIN_TIMEOUT_MS
    );
    let early_guard: ShutdownGuard = default_coord.enter().unwrap();
    drop(early_guard);
    assert_eq!(default_coord.in_flight(), 0usize);
    let held_guard: ShutdownGuard = default_coord.enter().unwrap();
    default_coord.trigger();
    default_coord.trigger();
    assert!(default_coord.is_shutting_down());
    assert!(default_coord.enter().is_none());
    drop(held_guard);
    assert!(default_coord.enter().is_none());
    let triggered_with_cb: ShutdownCoordinator = default_coord.with_callback(SlowCallback {
        name: "after-trigger",
        delay_ms: 0,
    });
    assert!(triggered_with_cb.is_shutting_down());
    triggered_with_cb.wait_triggered().await;
    let clean_report: ShutdownReport = triggered_with_cb
        .execute_shutdown(Some(ServerControlHook::default()))
        .await;
    assert!(clean_report.get_drained_cleanly());
    assert_eq!(clean_report.get_remaining_in_flight(), 0usize);
    assert_eq!(
        clean_report.get_completed_callbacks(),
        &vec!["after-trigger".to_owned()]
    );
    let timeout_coord: ShutdownCoordinator = ShutdownCoordinator::new(
        ShutdownConfig::default()
            .with_drain_timeout_ms(15)
            .with_callback_timeout_ms(15),
    )
    .with_callback(SlowCallback {
        name: "slow-cb",
        delay_ms: 200,
    });
    let stuck_guard: ShutdownGuard = timeout_coord.enter().unwrap();
    let timeout_report: ShutdownReport = timeout_coord.execute_shutdown(None).await;
    assert!(!timeout_report.get_drained_cleanly());
    assert_eq!(timeout_report.get_remaining_in_flight(), 1usize);
    assert_eq!(
        timeout_report.get_timed_out_callbacks(),
        &vec!["slow-cb".to_owned()]
    );
    drop(stuck_guard);
    let wait_coord: ShutdownCoordinator = ShutdownCoordinator::default();
    let waiter_coord: ShutdownCoordinator = wait_coord.clone();
    let waiter: JoinHandle<()> = spawn(async move {
        waiter_coord.wait_triggered().await;
    });
    sleep(Duration::from_millis(10)).await;
    wait_coord.trigger();
    waiter.await.unwrap();
    let arm_enabled: ShutdownCoordinator = ShutdownCoordinator::default();
    let arm_handle_enabled: JoinHandle<ShutdownReport> =
        arm_enabled.arm_signals(ServerControlHook::default());
    sleep(Duration::from_millis(10)).await;
    arm_enabled.trigger();
    let arm_report_enabled: ShutdownReport = arm_handle_enabled.await.unwrap();
    assert!(arm_report_enabled.get_drained_cleanly());
    let mut disabled_cfg: ShutdownConfig = ShutdownConfig::default();
    disabled_cfg.set_handle_sigint(false);
    disabled_cfg.set_handle_sigterm(false);
    let arm_disabled: ShutdownCoordinator = ShutdownCoordinator::new(disabled_cfg);
    let arm_handle_disabled: JoinHandle<ShutdownReport> =
        arm_disabled.arm_signals(ServerControlHook::default());
    sleep(Duration::from_millis(10)).await;
    arm_disabled.trigger();
    let arm_report_disabled: ShutdownReport = arm_handle_disabled.await.unwrap();
    assert!(arm_report_disabled.get_drained_cleanly());
    assert!(ShutdownPlugin::get().is_none());
    let plugin: &ShutdownPlugin = ShutdownPlugin::init(ShutdownCoordinator::default());
    assert!(ShutdownPlugin::get().is_some());
    assert!(!plugin.get_coordinator().is_shutting_down());
    let shard_thread: thread::JoinHandle<(usize, usize)> = thread::spawn(|| {
        let first: usize = shutdown_shard_index();
        let second: usize = shutdown_shard_index();
        (first, second)
    });
    let (s1, s2): (usize, usize) = shard_thread.join().unwrap();
    assert_eq!(s1, s2);
    let multi_coord: ShutdownCoordinator = ShutdownCoordinator::default();
    let g1: ShutdownGuard = multi_coord.enter().unwrap();
    let g2: ShutdownGuard = multi_coord.enter().unwrap();
    multi_coord.trigger();
    drop(g1);
    drop(g2);
    let orphan_coord: ShutdownCoordinator = ShutdownCoordinator::default();
    let orphan_guard: ShutdownGuard = orphan_coord.enter().unwrap();
    drop(orphan_coord);
    drop(orphan_guard);
    let contend_coord: ShutdownCoordinator = ShutdownCoordinator::default();
    let mut batch_a: Vec<ShutdownGuard> = Vec::with_capacity(8192);
    let mut batch_b: Vec<ShutdownGuard> = Vec::with_capacity(8192);
    for _ in 0..8192usize {
        batch_a.push(contend_coord.enter().unwrap());
        batch_b.push(contend_coord.enter().unwrap());
    }
    let go: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let go_worker: Arc<AtomicBool> = Arc::clone(&go);
    let dropper: thread::JoinHandle<()> = thread::spawn(move || {
        while !go_worker.load(Ordering::Acquire) {
            thread::yield_now();
        }
        for g in batch_a {
            drop(g);
        }
    });
    go.store(true, Ordering::Release);
    for g in batch_b {
        drop(g);
    }
    dropper.join().unwrap();
    assert_eq!(contend_coord.in_flight(), 0);
    #[cfg(unix)]
    {
        let err_res: Result<(), Elapsed> = timeout(
            Duration::from_millis(5),
            wait_unix_signal(Err(io::Error::other("sig"))),
        )
        .await;
        assert!(err_res.is_err());
        let _sig_guard: Signal = signal(SignalKind::terminate()).unwrap();
        let sig_task: JoinHandle<()> = spawn(wait_sigterm(true));
        sleep(Duration::from_millis(10)).await;
        let pid: String = id().to_string();
        let status: ExitStatus = Command::new("kill")
            .arg("-TERM")
            .arg(&pid)
            .status()
            .unwrap();
        assert!(status.success());
        timeout(Duration::from_secs(2), sig_task)
            .await
            .unwrap()
            .unwrap();
    }
    let multi_shard_coord: ShutdownCoordinator =
        ShutdownCoordinator::new(ShutdownConfig::default());
    let g_main: ShutdownGuard = multi_shard_coord.enter().unwrap();
    let other_coord: ShutdownCoordinator = multi_shard_coord.clone();
    let g_other: ShutdownGuard = thread::spawn(move || other_coord.enter().unwrap())
        .join()
        .unwrap();
    drop(multi_shard_coord);
    drop(g_main);
    drop(g_other);
}
