use super::*;

struct StaticCheck {
    name: &'static str,
    outcome: CheckOutcome,
    delay_ms: u64,
    calls: Arc<AtomicUsize>,
}

impl HealthCheck for StaticCheck {
    fn name(&self) -> &str {
        self.name
    }

    fn check(&self) -> HealthFuture<'_> {
        let outcome: CheckOutcome = self.outcome.clone();
        let delay_ms: u64 = self.delay_ms;
        let calls: Arc<AtomicUsize> = Arc::clone(&self.calls);
        Box::pin(async move {
            calls.fetch_add(1, Ordering::Relaxed);
            if delay_ms > 0 {
                sleep(Duration::from_millis(delay_ms)).await;
            }
            outcome
        })
    }
}

#[tokio::test]
async fn test_health_concurrent_probes_cache_timeout_and_draining() {
    let db_calls: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let registry: HealthRegistry = HealthRegistry::new()
        .with_check(StaticCheck {
            name: "postgres",
            outcome: CheckOutcome::up(),
            delay_ms: 5,
            calls: Arc::clone(&db_calls),
        })
        .with_check(StaticCheck {
            name: "cache",
            outcome: CheckOutcome::degraded("high latency"),
            delay_ms: 5,
            calls: Arc::new(AtomicUsize::new(0)),
        });
    let report1: HealthReport = registry.evaluate(500, 1_000).await;
    assert_eq!(report1.get_status(), HealthStatus::Degraded);
    assert!(!report1.get_draining());
    assert_eq!(report1.get_checks().len(), 2usize);
    assert_eq!(db_calls.load(Ordering::Relaxed), 1usize);
    let report2: HealthReport = registry.evaluate(500, 1_000).await;
    assert_eq!(report2.get_status(), HealthStatus::Degraded);
    assert_eq!(db_calls.load(Ordering::Relaxed), 1usize);
    registry.mark_draining();
    assert_eq!(registry.liveness_report().get_status(), HealthStatus::Up);
    assert!(registry.liveness_report().get_draining());
    let draining_report: HealthReport = registry.evaluate(500, 1_000).await;
    assert_eq!(draining_report.get_status(), HealthStatus::Down);
    assert!(draining_report.get_draining());
    registry.clear_draining();
    let slow_registry: HealthRegistry = HealthRegistry::new().with_check(StaticCheck {
        name: "slow_dep",
        outcome: CheckOutcome::up(),
        delay_ms: 200,
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let timed_out: HealthReport = slow_registry.evaluate(20, 0).await;
    assert_eq!(timed_out.get_status(), HealthStatus::Down);
    assert_eq!(
        timed_out.get_checks()[0].get_detail().as_deref(),
        Some("probe timed out")
    );
}

struct PanickingCheck;

impl HealthCheck for PanickingCheck {
    fn name(&self) -> &str {
        "panicky"
    }

    fn check(&self) -> HealthFuture<'_> {
        Box::pin(async {
            panic!("boom");
        })
    }
}

#[tokio::test]
async fn test_health_panicking_probe_is_isolated() {
    let registry: HealthRegistry =
        HealthRegistry::new()
            .with_check(PanickingCheck)
            .with_check(StaticCheck {
                name: "ok_dep",
                outcome: CheckOutcome::up(),
                delay_ms: 0,
                calls: Arc::new(AtomicUsize::new(0)),
            });
    let report: HealthReport = registry.evaluate(500, 0).await;
    assert_eq!(report.get_status(), HealthStatus::Down);
    assert_eq!(report.get_checks().len(), 2usize);
    assert_eq!(report.get_checks()[0].get_name(), "panicky");
    assert_eq!(report.get_checks()[0].get_status(), HealthStatus::Down);
    assert_eq!(
        report.get_checks()[0].get_detail().as_deref(),
        Some("probe task panicked")
    );
    assert_eq!(report.get_checks()[1].get_name(), "ok_dep");
    assert_eq!(report.get_checks()[1].get_status(), HealthStatus::Up);
}

#[tokio::test]
async fn test_health_single_flight_coalesces_concurrent_cache_refreshes() {
    let calls: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let registry: HealthRegistry = HealthRegistry::new().with_check(StaticCheck {
        name: "db",
        outcome: CheckOutcome::up(),
        delay_ms: 30,
        calls: Arc::clone(&calls),
    });
    let mut handles: Vec<JoinHandle<HealthReport>> = Vec::with_capacity(8);
    for _ in 0..8usize {
        let reg: HealthRegistry = registry.clone();
        handles.push(tokio::spawn(async move { reg.evaluate(500, 1_000).await }));
    }
    for handle in handles {
        let report: HealthReport = handle.await.unwrap();
        assert_eq!(report.get_status(), HealthStatus::Up);
        assert_eq!(report.get_checks().len(), 1usize);
    }
    assert_eq!(calls.load(Ordering::Acquire), 1usize);
}

struct SyncPanickingCheck;

impl HealthCheck for SyncPanickingCheck {
    fn name(&self) -> &str {
        "sync_panic"
    }

    fn check(&self) -> HealthFuture<'_> {
        panic!("sync boom");
    }
}

struct DrainDuringCheck {
    registry: HealthRegistry,
}

impl HealthCheck for DrainDuringCheck {
    fn name(&self) -> &str {
        "drain_trigger"
    }

    fn check(&self) -> HealthFuture<'_> {
        let reg: HealthRegistry = self.registry.clone();
        Box::pin(async move {
            reg.mark_draining();
            CheckOutcome::up()
        })
    }
}

struct ToggleCheck {
    down: Arc<AtomicBool>,
}

impl HealthCheck for ToggleCheck {
    fn name(&self) -> &str {
        "toggle"
    }

    fn check(&self) -> HealthFuture<'_> {
        let is_down: bool = self.down.load(Ordering::Acquire);
        Box::pin(async move {
            if is_down {
                CheckOutcome::down("toggled down")
            } else {
                CheckOutcome::up()
            }
        })
    }
}

async fn make_test_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    (
        Stream::new(server_tcp, RequestConfig::default(), false),
        client,
    )
}

#[tokio::test]
async fn test_health_config_builders_empty_sync_panic_timeout_and_cache_edges() {
    let cfg: HealthConfig = HealthConfig::default()
        .with_health_path("/h")
        .with_live_path("/l")
        .with_ready_path("/r")
        .with_check_timeout_ms(123)
        .with_cache_ttl_ms(456);
    assert_eq!(cfg.get_health_path(), "/h");
    assert_eq!(cfg.get_live_path(), "/l");
    assert_eq!(cfg.get_ready_path(), "/r");
    assert_eq!(cfg.get_check_timeout_ms(), 123u64);
    assert_eq!(cfg.get_cache_ttl_ms(), 456u64);
    let empty_reg: HealthRegistry = HealthRegistry::default();
    let empty_eval: HealthReport = empty_reg.evaluate(100, 0).await;
    assert_eq!(empty_eval.get_status(), HealthStatus::Up);
    let empty_snap: Arc<CachedHealthSnapshot> = empty_reg.evaluate_snapshot(100, 0).await;
    assert_eq!(empty_snap.status_code, HttpStatus::Ok.code());
    let mixed_timeout_reg: HealthRegistry = HealthRegistry::new()
        .with_check(StaticCheck {
            name: "fast",
            outcome: CheckOutcome::up(),
            delay_ms: 0,
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .with_check(StaticCheck {
            name: "slow",
            outcome: CheckOutcome::up(),
            delay_ms: 150,
            calls: Arc::new(AtomicUsize::new(0)),
        });
    let timeout_report: HealthReport = mixed_timeout_reg.evaluate(15, 0).await;
    assert_eq!(timeout_report.get_status(), HealthStatus::Down);
    assert_eq!(
        timeout_report.get_checks()[0].get_status(),
        HealthStatus::Up
    );
    assert_eq!(
        timeout_report.get_checks()[1].get_status(),
        HealthStatus::Down
    );
    let sync_panic_and_down_reg: HealthRegistry = HealthRegistry::new()
        .with_check(SyncPanickingCheck)
        .with_check(StaticCheck {
            name: "down_dep",
            outcome: CheckOutcome::down("offline"),
            delay_ms: 0,
            calls: Arc::new(AtomicUsize::new(0)),
        })
        .with_check(StaticCheck {
            name: "degraded_dep",
            outcome: CheckOutcome::degraded("slow"),
            delay_ms: 0,
            calls: Arc::new(AtomicUsize::new(0)),
        });
    let down_snap: Arc<CachedHealthSnapshot> =
        sync_panic_and_down_reg.evaluate_snapshot(500, 1_000).await;
    assert_eq!(down_snap.status_code, HttpStatus::ServiceUnavailable.code());
    assert_eq!(down_snap.report.get_status(), HealthStatus::Down);
    let down_snap_hit: Arc<CachedHealthSnapshot> =
        sync_panic_and_down_reg.evaluate_snapshot(500, 1_000).await;
    assert_eq!(
        down_snap_hit.status_code,
        HttpStatus::ServiceUnavailable.code()
    );
    sleep(Duration::from_millis(20)).await;
    let tighter_ttl_eval: HealthReport = sync_panic_and_down_reg.evaluate(500, 5).await;
    assert_eq!(tighter_ttl_eval.get_status(), HealthStatus::Down);
    let expiring_reg: HealthRegistry = HealthRegistry::new().with_check(StaticCheck {
        name: "ok",
        outcome: CheckOutcome::up(),
        delay_ms: 0,
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let _: HealthReport = expiring_reg.evaluate(500, 10).await;
    sleep(Duration::from_millis(25)).await;
    let refreshed: HealthReport = expiring_reg.evaluate(500, 10).await;
    assert_eq!(refreshed.get_status(), HealthStatus::Up);
    let base_drain_reg: HealthRegistry = HealthRegistry::new();
    let drain_reg: HealthRegistry = base_drain_reg.clone().with_check(DrainDuringCheck {
        registry: base_drain_reg,
    });
    let drained_snap: Arc<CachedHealthSnapshot> = drain_reg.evaluate_snapshot(500, 1_000).await;
    assert!(drained_snap.report.get_draining());
    let poisoned_reg: HealthRegistry = HealthRegistry::new().with_check(StaticCheck {
        name: "ok",
        outcome: CheckOutcome::up(),
        delay_ms: 0,
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let cache_clone: Arc<RwLock<Option<Arc<CachedHealthSnapshot>>>> =
        Arc::clone(&poisoned_reg.cache);
    let join_res: thread::Result<()> = thread::spawn(move || {
        let _guard: RwLockWriteGuard<'_, Option<Arc<CachedHealthSnapshot>>> =
            cache_clone.write().unwrap();
        panic!("poison cache lock");
    })
    .join();
    assert!(join_res.is_err());
    let _: Arc<CachedHealthSnapshot> = poisoned_reg.evaluate_snapshot(500, 1_000).await;
    poisoned_reg.mark_draining();
    poisoned_reg.clear_draining();
}

#[tokio::test]
async fn test_health_global_singleton_and_hook() {
    if env::var("HL_HEALTH_SUBTEST").is_ok() {
        return;
    }
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/healthz".to_owned());
    assert!(HealthPlugin::get().is_none());
    assert_eq!(
        HealthHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_hook: HealthHook = HealthHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let plugin: &HealthPlugin = HealthPlugin::init(HealthConfig::default(), HealthRegistry::new());
    assert!(HealthPlugin::get().is_some());
    assert_eq!(plugin.get_config().get_health_path(), DEFAULT_HEALTH_PATH);
    let mut other_ctx: Context = Context::default();
    other_ctx.get_mut_request().set_path("/api/data".to_owned());
    assert_eq!(
        HealthHook::try_handle_sync(&mut stream, &mut other_ctx),
        Some(Status::Continue)
    );
    let other_hook: HealthHook = HealthHook::new(&mut stream, &mut other_ctx).await;
    assert_eq!(
        other_hook.handle(&mut stream, &mut other_ctx).await,
        Status::Continue
    );
    for path in [DEFAULT_LIVE_PATH, DEFAULT_READY_PATH, DEFAULT_HEALTH_PATH] {
        let mut probe_ctx: Context = Context::default();
        probe_ctx.get_mut_request().set_path(path.to_owned());
        assert_eq!(
            HealthHook::try_handle_sync(&mut stream, &mut probe_ctx),
            None
        );
    }
    for draining in [false, true] {
        if draining {
            plugin.get_registry().mark_draining();
        } else {
            plugin.get_registry().clear_draining();
        }
        for method in [Method::Get, Method::Head] {
            let mut prebuilt_live: Context = Context::default();
            prebuilt_live
                .get_mut_request()
                .set_method(method.clone())
                .set_path(DEFAULT_LIVE_PATH.to_owned());
            let h1: HealthHook = HealthHook::new(&mut stream, &mut prebuilt_live).await;
            assert_eq!(
                h1.handle(&mut stream, &mut prebuilt_live).await,
                Status::Reject
            );
            let mut fallback_live: Context = Context::default();
            fallback_live
                .get_mut_request()
                .set_method(method.clone())
                .set_path(DEFAULT_LIVE_PATH.to_owned());
            fallback_live.get_mut_response().set_header("x-custom", "1");
            let h2: HealthHook = HealthHook::new(&mut stream, &mut fallback_live).await;
            assert_eq!(
                h2.handle(&mut stream, &mut fallback_live).await,
                Status::Reject
            );
            let mut h2_version_live: Context = Context::default();
            h2_version_live
                .get_mut_request()
                .set_method(method.clone())
                .set_path(DEFAULT_LIVE_PATH.to_owned());
            h2_version_live
                .get_mut_response()
                .set_version(HttpVersion::Http2);
            let h3: HealthHook = HealthHook::new(&mut stream, &mut h2_version_live).await;
            assert_eq!(
                h3.handle(&mut stream, &mut h2_version_live).await,
                Status::Reject
            );
            let mut prebuilt_ready: Context = Context::default();
            prebuilt_ready
                .get_mut_request()
                .set_method(method.clone())
                .set_path(DEFAULT_READY_PATH.to_owned());
            let h4: HealthHook = HealthHook::new(&mut stream, &mut prebuilt_ready).await;
            assert_eq!(
                h4.handle(&mut stream, &mut prebuilt_ready).await,
                Status::Reject
            );
            let mut fallback_health: Context = Context::default();
            fallback_health
                .get_mut_request()
                .set_method(method)
                .set_path(DEFAULT_HEALTH_PATH.to_owned());
            fallback_health
                .get_mut_response()
                .set_header("x-custom", "1");
            let h5: HealthHook = HealthHook::new(&mut stream, &mut fallback_health).await;
            assert_eq!(
                h5.handle(&mut stream, &mut fallback_health).await,
                Status::Reject
            );
        }
    }
    let mut digits: [MaybeUninit<u8>; 20] = [const { MaybeUninit::uninit() }; 20];
    assert_eq!(format_u64_uninit(0, &mut digits), b"0");
    assert_eq!(format_u64_uninit(9, &mut digits), b"9");
    assert_eq!(format_u64_uninit(10, &mut digits), b"10");
    assert_eq!(format_u64_uninit(42, &mut digits), b"42");
    assert_eq!(format_u64_uninit(12345, &mut digits), b"12345");
    let mut escaped: Vec<u8> = Vec::new();
    write_json_str("a\"b\\c\x08d\x0ce\nf\rg\th\x01", &mut escaped);
    assert_eq!(escaped.as_slice(), br#""a\"b\\c\bd\fe\nf\rg\th\u0001""#);
    let mut escaped_tail: Vec<u8> = Vec::new();
    write_json_str("\"tail", &mut escaped_tail);
    assert_eq!(escaped_tail.as_slice(), br#""\"tail""#);
    for status in [HealthStatus::Up, HealthStatus::Degraded, HealthStatus::Down] {
        for draining in [false, true] {
            let report: HealthReport = HealthReport {
                status,
                draining,
                checks: vec![
                    CheckReport {
                        name: "db".to_owned(),
                        status: HealthStatus::Up,
                        detail: None,
                        latency_ms: 0,
                    },
                    CheckReport {
                        name: "cache".to_owned(),
                        status: HealthStatus::Degraded,
                        detail: Some("slow".to_owned()),
                        latency_ms: 42,
                    },
                    CheckReport {
                        name: "mq".to_owned(),
                        status: HealthStatus::Down,
                        detail: Some("err".to_owned()),
                        latency_ms: 1234,
                    },
                ],
            };
            let json_bytes: Vec<u8> = serialize_health_report_json(&report);
            let parsed: HealthReport = from_slice(&json_bytes).unwrap();
            assert_eq!(parsed, report);
        }
    }
    let exe: PathBuf = env::current_exe().unwrap();
    for (mode, filter) in [
        ("uncached", "test_health_hook_subprocess_child_uncached"),
        ("cached", "test_health_hook_subprocess_child_cached"),
    ] {
        let status: ExitStatus = Command::new(&exe)
            .arg(filter)
            .arg("--nocapture")
            .env("HL_HEALTH_SUBTEST", mode)
            .status()
            .unwrap();
        assert!(status.success());
    }
}

#[tokio::test]
async fn test_health_hook_subprocess_child_uncached() {
    if env::var("HL_HEALTH_SUBTEST").as_deref() != Ok("uncached") {
        return;
    }
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let down_flag: Arc<AtomicBool> = Arc::new(AtomicBool::new(false));
    let reg: HealthRegistry = HealthRegistry::new().with_check(ToggleCheck {
        down: Arc::clone(&down_flag),
    });
    let _: &HealthPlugin = HealthPlugin::init(HealthConfig::default().with_cache_ttl_ms(0), reg);
    for is_down in [false, true] {
        down_flag.store(is_down, Ordering::Release);
        for method in [Method::Get, Method::Head] {
            let mut ctx: Context = Context::default();
            ctx.get_mut_request()
                .set_method(method.clone())
                .set_path(DEFAULT_HEALTH_PATH.to_owned());
            let hook: HealthHook = HealthHook::new(&mut stream, &mut ctx).await;
            assert_eq!(hook.handle(&mut stream, &mut ctx).await, Status::Reject);

            let mut h2_ctx: Context = Context::default();
            h2_ctx
                .get_mut_request()
                .set_method(method)
                .set_version(HttpVersion::Http2)
                .set_path(DEFAULT_HEALTH_PATH.to_owned());
            h2_ctx.get_mut_response().set_header("x-custom", "1");
            let h2_hook: HealthHook = HealthHook::new(&mut stream, &mut h2_ctx).await;
            assert_eq!(
                h2_hook.handle(&mut stream, &mut h2_ctx).await,
                Status::Reject
            );
        }
    }
    let mut near_miss_ctx: Context = Context::default();
    near_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/hxxxx".to_owned());
    assert_eq!(
        HealthHook::try_handle_sync(&mut stream, &mut near_miss_ctx),
        Some(Status::Continue)
    );
}

#[tokio::test]
async fn test_health_hook_subprocess_child_cached() {
    if env::var("HL_HEALTH_SUBTEST").as_deref() != Ok("cached") {
        return;
    }
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let reg: HealthRegistry = HealthRegistry::new().with_check(StaticCheck {
        name: "ok",
        outcome: CheckOutcome::up(),
        delay_ms: 0,
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let _: &HealthPlugin =
        HealthPlugin::init(HealthConfig::default().with_cache_ttl_ms(1_000), reg);
    let mut collide_ctx: Context = Context::default();
    collide_ctx.get_mut_request().set_path("/lxxxz".to_owned());
    assert_eq!(
        HealthHook::try_handle_sync(&mut stream, &mut collide_ctx),
        Some(Status::Continue)
    );
    for method in [Method::Get, Method::Head] {
        let mut prebuilt_ctx: Context = Context::default();
        prebuilt_ctx
            .get_mut_request()
            .set_method(method.clone())
            .set_path(DEFAULT_READY_PATH.to_owned());
        let h1: HealthHook = HealthHook::new(&mut stream, &mut prebuilt_ctx).await;
        assert_eq!(
            h1.handle(&mut stream, &mut prebuilt_ctx).await,
            Status::Reject
        );
        let mut fallback_ctx: Context = Context::default();
        fallback_ctx
            .get_mut_request()
            .set_method(method)
            .set_path(DEFAULT_HEALTH_PATH.to_owned());
        fallback_ctx.get_mut_response().set_header("x-custom", "1");
        let h2: HealthHook = HealthHook::new(&mut stream, &mut fallback_ctx).await;
        assert_eq!(
            h2.handle(&mut stream, &mut fallback_ctx).await,
            Status::Reject
        );
    }

    assert_eq!(find_json_escape_simd(b"0123456789abcdef"), None);
    assert_eq!(find_json_escape_simd(b"0123456789abcdef0123"), None);
    assert_eq!(find_json_escape_simd(b"0123456789abcdef012\""), Some(19));
    assert_eq!(
        find_json_escape_simd(b"0123456789abcdef0123456789abcdef"),
        None
    );

    let long_probe: String = format!("/{}", "p".repeat(64));
    let long_cfg: HealthConfig = HealthConfig::default()
        .with_live_path("/")
        .with_ready_path(long_probe.clone());
    let (lm, hl, bm, hs): (u64, bool, [u64; 4], bool) = build_probe_route_masks(&long_cfg);
    assert!(lm != 0 && hl && hs);
    let long_plugin: HealthPlugin = HealthPlugin {
        config: long_cfg,
        registry: HealthRegistry::new(),
        probe_len_mask: lm,
        probe_has_long: hl,
        probe_byte1_mask: bm,
        probe_has_short: hs,
        wire_up: Arc::from(&[][..]),
        wire_up_head: Arc::from(&[][..]),
        wire_live_draining: Arc::from(&[][..]),
        wire_live_draining_head: Arc::from(&[][..]),
        wire_ready_draining: Arc::from(&[][..]),
        wire_ready_draining_head: Arc::from(&[][..]),
    };
    assert!(long_plugin.may_match_probe_path("/"));
    assert!(long_plugin.may_match_probe_path(&long_probe));
    assert!(!long_plugin.may_match_probe_path(&format!("/{}", "q".repeat(64))));
    let def_cfg: HealthConfig = HealthConfig::default();
    let (dlm, dhl, dbm, dhs): (u64, bool, [u64; 4], bool) = build_probe_route_masks(&def_cfg);
    let short_only: HealthPlugin = HealthPlugin {
        config: def_cfg,
        registry: HealthRegistry::new(),
        probe_len_mask: dlm,
        probe_has_long: dhl,
        probe_byte1_mask: dbm,
        probe_has_short: dhs,
        wire_up: Arc::from(&[][..]),
        wire_up_head: Arc::from(&[][..]),
        wire_live_draining: Arc::from(&[][..]),
        wire_live_draining_head: Arc::from(&[][..]),
        wire_ready_draining: Arc::from(&[][..]),
        wire_ready_draining_head: Arc::from(&[][..]),
    };
    assert!(!short_only.may_match_probe_path("/"));
    assert!(!short_only.may_match_probe_path(&long_probe));
}
