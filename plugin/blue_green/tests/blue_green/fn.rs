use super::*;

fn set_req_hdr(req: &mut Request, name: &str, val: &str) {
    let lower: String = name.to_ascii_lowercase();
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(val.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(lower, dq);
}

fn make_ctx(path: &str, headers: &[(&str, &str)]) -> Context {
    let mut req: Request = Request::default();
    let _: &mut Request = req.set_path(path.to_owned());
    for &(name, val) in headers {
        set_req_hdr(&mut req, name, val);
    }
    let mut ctx: Context = Context::default();
    let _: &mut Context = ctx.set_request(req);
    ctx
}

fn header_val(ctx: &Context, lower_name: &str) -> Option<String> {
    ctx.get_request()
        .get_headers()
        .get(lower_name)
        .and_then(|v: &VecDeque<String>| v.back().cloned())
}

fn resp_header_val(ctx: &Context, lower_name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(lower_name)
        .and_then(|v: &VecDeque<String>| v.back().cloned())
}

#[test]
fn test_enum_display_parse_and_errors() {
    assert_eq!(DeploymentSlot::Blue.opposite(), DeploymentSlot::Green);
    assert_eq!(DeploymentSlot::Green.opposite(), DeploymentSlot::Blue);
    assert_eq!(DeploymentSlot::Blue.to_string(), "blue");
    assert_eq!(DeploymentSlot::Green.to_string(), "green");
    assert_eq!(DeploymentSlot::parse("BLUE"), Some(DeploymentSlot::Blue));
    assert_eq!(
        DeploymentSlot::parse("  GrEeN\t"),
        Some(DeploymentSlot::Green)
    );
    assert_eq!(DeploymentSlot::parse("blu"), None);
    assert_eq!(DeploymentSlot::parse("bluee"), None);
    assert_eq!(DeploymentSlot::parse("red!"), None);
    assert_eq!(DeploymentSlot::parse("greex"), None);
    assert_eq!(BlueGreenDecision::Active.to_string(), "active");
    assert_eq!(BlueGreenDecision::GradualRamp.to_string(), "ramp");
    assert_eq!(
        BlueGreenDecision::OverrideHeader.to_string(),
        "override-header"
    );
    assert_eq!(
        BlueGreenDecision::OverrideCookie.to_string(),
        "override-cookie"
    );
    assert_eq!(BlueGreenDecision::RoutePin.to_string(), "route-pin");
    assert_eq!(BlueGreenDecision::Bypassed.to_string(), "bypass");
    assert_eq!(BlueGreenDecision::Monitored.to_string(), "monitor");
    let errs: [BlueGreenError; 8] = [
        BlueGreenError::AlreadyInitialized,
        BlueGreenError::InvalidHeaderName("bad hdr".to_owned()),
        BlueGreenError::InvalidConfigValue("bad;val".to_owned()),
        BlueGreenError::InvalidRampBps(10_001),
        BlueGreenError::InvalidAutoRollbackConfig("zero".to_owned()),
        BlueGreenError::InvalidCidr("not-a-cidr".to_owned()),
        BlueGreenError::InvalidRoutePath("no-slash".to_owned()),
        BlueGreenError::CooldownActive { remaining_ms: 42 },
    ];
    for err in &errs {
        assert!(!err.to_string().is_empty());
    }
}

#[test]
fn test_config_validation_errors() {
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_initial_ramp_bps(10_001)),
        Err(BlueGreenError::InvalidRampBps(10_001))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_auto_rollback_enabled(true)
                .with_error_window_ms(0)
        ),
        Err(BlueGreenError::InvalidAutoRollbackConfig(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_auto_rollback_enabled(true)
                .with_auto_rollback_min_samples(0)
        ),
        Err(BlueGreenError::InvalidAutoRollbackConfig(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_auto_rollback_enabled(true)
                .with_auto_rollback_error_bps(0)
        ),
        Err(BlueGreenError::InvalidAutoRollbackConfig(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_auto_rollback_enabled(true)
                .with_auto_rollback_error_bps(10_001)
        ),
        Err(BlueGreenError::InvalidAutoRollbackConfig(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_override_header("")),
        Err(BlueGreenError::InvalidHeaderName(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_override_header("bad header")),
        Err(BlueGreenError::InvalidHeaderName(_))
    ));
    let long_str: String = "a".repeat(MAX_CONFIG_STR_LEN + 1);
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_override_header(long_str.clone())),
        Err(BlueGreenError::InvalidHeaderName(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_pools("pool;bad", "green")),
        Err(BlueGreenError::InvalidConfigValue(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_pools("", "green")),
        Err(BlueGreenError::InvalidConfigValue(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_pools(long_str, "green")),
        Err(BlueGreenError::InvalidConfigValue(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_cohort_cookie("bad;cookie")),
        Err(BlueGreenError::InvalidConfigValue(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(BlueGreenConfig::default().with_preview_token("bad token")),
        Err(BlueGreenError::InvalidConfigValue(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default().with_trusted_preview_cidrs(vec!["invalid".to_owned()])
        ),
        Err(BlueGreenError::InvalidCidr(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default().with_trusted_preview_cidrs(vec!["10.0.0.1/abc".to_owned()])
        ),
        Err(BlueGreenError::InvalidCidr(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default().with_trusted_preview_cidrs(vec!["10.0.0.1/33".to_owned()])
        ),
        Err(BlueGreenError::InvalidCidr(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_trusted_preview_cidrs(vec!["2001:db8::/xyz".to_owned()])
        ),
        Err(BlueGreenError::InvalidCidr(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_trusted_preview_cidrs(vec!["2001:db8::/129".to_owned()])
        ),
        Err(BlueGreenError::InvalidCidr(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_route_rule(BlueGreenRouteRule::exact("bad", RouteSlotPin::Blue))
        ),
        Err(BlueGreenError::InvalidRoutePath(_))
    ));
    assert!(matches!(
        BlueGreenEngine::compile(
            BlueGreenConfig::default()
                .with_route_rule(BlueGreenRouteRule::exact("/bad path", RouteSlotPin::Blue))
        ),
        Err(BlueGreenError::InvalidRoutePath(_))
    ));
}

#[test]
fn test_simd_swar_scalar_find_byte_and_cookie_scan() {
    assert_eq!(find_byte_simd(b"", b';'), None);
    assert_eq!(find_byte_simd(b"abc", b';'), None);
    assert_eq!(find_byte_simd(b"ab;cd", b';'), Some(2));
    assert_eq!(find_byte_simd(b"0123456789", b';'), None);
    assert_eq!(find_byte_simd(b"0123;56789", b';'), Some(4));
    assert_eq!(find_byte_simd(b"0123456789;ab", b';'), Some(10));
    assert_eq!(find_byte_simd(b"0123456789abcdef", b';'), None);
    assert_eq!(find_byte_simd(b"0123456789abcde;", b';'), Some(15));
    let long_hit_head: &[u8] = b"01234;6789abcdef0123456789abcdef";
    let long_hit_mid: &[u8] = b"0123456789abcdef01;3456789abcdef";
    let long_hit_tail: &[u8] = b"0123456789abcdef0123456789abcde;";
    let long_miss: &[u8] = b"0123456789abcdef0123456789abcdef01234";
    assert_eq!(find_byte_simd(long_hit_head, b';'), Some(5));
    assert_eq!(find_byte_simd(long_hit_mid, b';'), Some(18));
    assert_eq!(find_byte_simd(long_hit_tail, b';'), Some(31));
    assert_eq!(find_byte_simd(long_miss, b';'), None);
    assert_eq!(
        find_cookie_value_bytes("a=1; hl_slot = green ; b=2", "hl_slot"),
        Some(b"green".as_slice())
    );
    assert_eq!(
        find_cookie_value_bytes("malformed; hl_slot=", "hl_slot"),
        None
    );
    assert_eq!(
        find_cookie_value_bytes(
            "session=aaaaaaaaaaaaaaaaaaaaaaaa; hl_slot=blue; other=bbbbbbbbbbbb",
            "hl_slot"
        ),
        Some(b"blue".as_slice())
    );
}

#[test]
fn test_constant_time_eq_and_ip_formatting_and_cidr_tables() {
    assert!(constant_time_eq(b"short", b"short"));
    assert!(!constant_time_eq(b"short", b"shor!"));
    assert!(!constant_time_eq(b"short", b"shorter"));
    assert!(constant_time_eq(b"0123456789abcdef", b"0123456789abcdef"));
    assert!(!constant_time_eq(b"0123456789abcdef", b"0123456789abcde0"));
    let mut ip_buf: IpStackBuf = [const { MaybeUninit::uninit() }; IP_STACK_CAP];
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(5, 42, 199, 250)), &mut ip_buf),
        b"5.42.199.250"
    );
    let mut ip_buf6: IpStackBuf = [const { MaybeUninit::uninit() }; IP_STACK_CAP];
    assert_eq!(
        format_ip_stack(
            IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)),
            &mut ip_buf6
        ),
        b"2001:0db8:0000:0000:0000:0000:0000:0001"
    );
    assert_eq!(
        canonicalize_ip(IpAddr::V6(Ipv4Addr::new(10, 1, 2, 3).to_ipv6_mapped())),
        IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))
    );
    assert_eq!(
        canonicalize_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    );
    assert_eq!(ipv4_cidr_range(Ipv4Addr::UNSPECIFIED, 0), (0, u32::MAX));
    assert_eq!(ipv6_cidr_range(Ipv6Addr::UNSPECIFIED, 0), (0, u128::MAX));
    let mut cidrs: Vec<String> = vec![
        "10.0.0.0/16".to_owned(),
        "10.0.0.0/24".to_owned(),
        "10.0.5.0/24".to_owned(),
        "192.168.1.10".to_owned(),
        "192.168.1.11".to_owned(),
        "192.168.1.50/31".to_owned(),
        "192.168.1.50/32".to_owned(),
        "2001:db8::1".to_owned(),
        "2001:db8::2".to_owned(),
        "2001:db8:1::/48".to_owned(),
        "2001:db8:1::/64".to_owned(),
    ];
    for idx in 0..12u8 {
        cidrs.push(format!("172.20.{idx}.0/30"));
        cidrs.push(format!("fd00:{idx:x}::/64"));
    }
    let engine: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_trusted_preview_cidrs(cidrs)
            .with_allow_loopback_overrides(false),
    )
    .expect("compile cidrs");
    let mut ctx_v4_direct: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s1: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_direct,
        Some(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 1))),
    );
    assert_eq!(s1.get_selected_slot(), DeploymentSlot::Green);
    assert_eq!(s1.get_decision(), BlueGreenDecision::OverrideHeader);
    let mut ctx_v4_bucket: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s2: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_bucket,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 11))),
    );
    assert_eq!(s2.get_selected_slot(), DeploymentSlot::Green);
    let mut ctx_v4_bucket_miss_lo: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s3: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_bucket_miss_lo,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
    );
    assert_eq!(s3.get_selected_slot(), DeploymentSlot::Blue);
    assert!(s3.get_override_denied());
    let mut ctx_v4_bucket_miss_hi: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s4: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_bucket_miss_hi,
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 200))),
    );
    assert!(s4.get_override_denied());
    let mut ctx_v4_bsearch: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s5: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_bsearch,
        Some(IpAddr::V4(Ipv4Addr::new(172, 20, 9, 2))),
    );
    assert_eq!(s5.get_selected_slot(), DeploymentSlot::Green);
    let mut ctx_v4_bsearch_miss: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s6: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_bsearch_miss,
        Some(IpAddr::V4(Ipv4Addr::new(172, 20, 9, 100))),
    );
    assert!(s6.get_override_denied());
    let mut ctx_v4_dir_miss: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s7: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v4_dir_miss,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))),
    );
    assert!(s7.get_override_denied());
    let mut ctx_v6_bsearch: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s8: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v6_bsearch,
        Some(IpAddr::V6(Ipv6Addr::new(0xfd00, 7, 0, 0, 0, 0, 0, 1))),
    );
    assert_eq!(s8.get_selected_slot(), DeploymentSlot::Green);
    let mut ctx_v6_miss: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    let s9: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_v6_miss,
        Some(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1))),
    );
    assert!(s9.get_override_denied());
    let small_v6_engine: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_trusted_preview_cidrs(vec!["2001:db8:2::/48".to_owned()])
            .with_allow_loopback_overrides(false),
    )
    .expect("small v6");
    let mut c_v6_lin_lo: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        small_v6_engine
            .evaluate_request(
                &mut c_v6_lin_lo,
                Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1, 0, 0, 0, 0, 1)))
            )
            .get_override_denied()
    );
    let mut c_v6_lin_hit: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert_eq!(
        small_v6_engine
            .evaluate_request(
                &mut c_v6_lin_hit,
                Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 2, 0, 0, 0, 0, 1)))
            )
            .get_selected_slot(),
        DeploymentSlot::Green
    );
    let mut c_v6_lin_hi: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        small_v6_engine
            .evaluate_request(
                &mut c_v6_lin_hi,
                Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 9, 0, 0, 0, 0, 1)))
            )
            .get_override_denied()
    );
    let empty_cidr_engine: BlueGreenEngine =
        BlueGreenEngine::compile(BlueGreenConfig::default().with_allow_loopback_overrides(false))
            .expect("empty cidr");
    let mut c_no_v4: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        empty_cidr_engine
            .evaluate_request(&mut c_no_v4, Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))))
            .get_override_denied()
    );
    let mut c_no_v6: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        empty_cidr_engine
            .evaluate_request(&mut c_no_v6, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)))
            .get_override_denied()
    );
    let mut c_no_ip: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        empty_cidr_engine
            .evaluate_request(&mut c_no_ip, None)
            .get_override_denied()
    );
    let v4_sub_only: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_trusted_preview_cidrs(vec![
                "198.51.100.0/24".to_owned(),
                "198.51.100.0/16".to_owned(),
            ])
            .with_allow_loopback_overrides(false),
    )
    .expect("sub + super");
    let mut c_super: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert_eq!(
        v4_sub_only
            .evaluate_request(
                &mut c_super,
                Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)))
            )
            .get_selected_slot(),
        DeploymentSlot::Green
    );
}

#[test]
fn test_cutover_rollback_cooldown_and_switch_to() {
    let engine: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_initial_active_slot(DeploymentSlot::Blue)
            .with_initial_ramp_bps(2_500)
            .with_min_cooldown_ms(60_000),
    )
    .expect("compile");
    assert_eq!(engine.active_slot(), DeploymentSlot::Blue);
    assert_eq!(engine.standby_slot(), DeploymentSlot::Green);
    assert_eq!(engine.epoch(), 0);
    assert_eq!(engine.ramp_bps(), 2_500);
    assert!(matches!(
        engine.set_ramp_bps(10_001),
        Err(BlueGreenError::InvalidRampBps(10_001))
    ));
    let ep1: u64 = engine.set_ramp_bps(5_000).expect("set ramp");
    assert_eq!(ep1, 1);
    assert_eq!(engine.ramp_bps(), 5_000);
    let noop: BlueGreenTransition = engine.switch_to(DeploymentSlot::Blue).expect("noop switch");
    assert!(!noop.get_changed());
    assert_eq!(noop.get_active_slot(), DeploymentSlot::Blue);
    let tr1: BlueGreenTransition = engine.cutover().expect("first cutover");
    assert!(tr1.get_changed());
    assert_eq!(tr1.get_previous_slot(), DeploymentSlot::Blue);
    assert_eq!(tr1.get_active_slot(), DeploymentSlot::Green);
    assert_eq!(tr1.get_epoch(), 2);
    assert!(!tr1.get_automatic());
    assert_eq!(engine.ramp_bps(), 0);
    assert!(matches!(
        engine.rollback(),
        Err(BlueGreenError::CooldownActive { .. })
    ));
    let tr2: BlueGreenTransition = engine.rollback_force();
    assert!(tr2.get_changed());
    assert_eq!(tr2.get_active_slot(), DeploymentSlot::Blue);
    let tr3: BlueGreenTransition = engine.cutover_force();
    assert!(tr3.get_changed());
    assert_eq!(tr3.get_active_slot(), DeploymentSlot::Green);
    let fast_engine: BlueGreenEngine =
        BlueGreenEngine::compile(BlueGreenConfig::default().with_min_cooldown_ms(5))
            .expect("fast cooldown");
    let _: BlueGreenTransition = fast_engine.cutover().expect("c1");
    sleep(Duration::from_millis(12));
    let switched: BlueGreenTransition = fast_engine
        .switch_to(DeploymentSlot::Blue)
        .expect("switch after cooldown");
    assert!(switched.get_changed());
    assert_eq!(switched.get_active_slot(), DeploymentSlot::Blue);
    let no_cd_engine: BlueGreenEngine =
        BlueGreenEngine::compile(BlueGreenConfig::default().with_min_cooldown_ms(0))
            .expect("zero cooldown");
    let _: BlueGreenTransition = no_cd_engine.cutover().expect("c1");
    let rb: BlueGreenTransition = no_cd_engine.rollback().expect("rb1");
    assert_eq!(rb.get_active_slot(), DeploymentSlot::Blue);
    let st: BlueGreenStats = no_cd_engine.stats();
    assert_eq!(st.get_manual_cutovers(), 1);
    assert_eq!(st.get_manual_rollbacks(), 1);
}

#[test]
fn test_routing_overrides_ramp_pins_keep_alive_and_large_maps() {
    let cfg: BlueGreenConfig = BlueGreenConfig::default()
        .with_initial_ramp_bps(5_000)
        .with_preview_token("secret-preview-123")
        .with_cohort_cookie("cohort_sid")
        .with_hash_seed("seed-v2")
        .with_emit_sticky_cookie(true)
        .with_sticky_cookie_options(true, 600)
        .with_emit_vary_header(true)
        .with_route_rule(BlueGreenRouteRule::exact("/healthz", RouteSlotPin::Bypass))
        .with_route_rule(BlueGreenRouteRule::exact("/", RouteSlotPin::ActiveOnly))
        .with_route_rule(BlueGreenRouteRule::exact("/blue-pin", RouteSlotPin::Blue))
        .with_route_rule(BlueGreenRouteRule::prefix("/api/v2", RouteSlotPin::Green))
        .with_route_rule(BlueGreenRouteRule::prefix(
            "/stable",
            RouteSlotPin::ActiveOnly,
        ));
    let engine: BlueGreenEngine = BlueGreenEngine::compile(cfg).expect("compile");
    let mut ctx_root: Context = make_ctx("/", &[]);
    let sr: BlueGreenSummary = engine.evaluate_request(&mut ctx_root, None);
    assert_eq!(sr.get_decision(), BlueGreenDecision::RoutePin);
    assert_eq!(sr.get_selected_slot(), DeploymentSlot::Blue);
    let mut ctx_bypass: Context = make_ctx("/healthz///", &[]);
    let sb: BlueGreenSummary = engine.evaluate_request(&mut ctx_bypass, None);
    assert_eq!(sb.get_decision(), BlueGreenDecision::Bypassed);
    assert!(!engine.apply_response(&mut ctx_bypass));
    let mut ctx_blue_pin: Context = make_ctx("/blue-pin", &[]);
    let sbp: BlueGreenSummary = engine.evaluate_request(&mut ctx_blue_pin, None);
    assert_eq!(sbp.get_decision(), BlueGreenDecision::RoutePin);
    assert_eq!(sbp.get_selected_slot(), DeploymentSlot::Blue);
    let mut ctx_prefix_pin: Context = make_ctx("/api/v2/items", &[]);
    let spp: BlueGreenSummary = engine.evaluate_request(&mut ctx_prefix_pin, None);
    assert_eq!(spp.get_decision(), BlueGreenDecision::RoutePin);
    assert_eq!(spp.get_selected_slot(), DeploymentSlot::Green);
    assert_eq!(
        header_val(&ctx_prefix_pin, DEFAULT_TARGET_POOL_HEADER).as_deref(),
        Some(DEFAULT_GREEN_POOL)
    );
    assert_eq!(
        header_val(&ctx_prefix_pin, DEFAULT_DEPLOYMENT_COLOR_HEADER).as_deref(),
        Some("green")
    );
    let mut ctx_prefix_miss: Context = make_ctx("/api/v20/items", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut ctx_prefix_miss, None);
    let mut ctx_root_trailing: Context = make_ctx("///", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut ctx_root_trailing, None);
    let mut ctx_tok: Context = make_ctx(
        "/app",
        &[
            ("x-deployment-slot", "green"),
            ("x-preview-token", "secret-preview-123"),
        ],
    );
    let st: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_tok,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
    );
    assert_eq!(st.get_decision(), BlueGreenDecision::OverrideHeader);
    assert_eq!(st.get_selected_slot(), DeploymentSlot::Green);
    let mut ctx_cookie_ov: Context = make_ctx(
        "/app",
        &[
            (COOKIE, "hl_slot=green"),
            ("x-preview-token", "secret-preview-123"),
        ],
    );
    let sc: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_cookie_ov,
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))),
    );
    assert_eq!(sc.get_decision(), BlueGreenDecision::OverrideCookie);
    assert!(sc.get_had_matching_cookie());
    assert!(engine.apply_response(&mut ctx_cookie_ov));
    assert_eq!(
        resp_header_val(&ctx_cookie_ov, DEFAULT_SERVED_BY_HEADER).as_deref(),
        Some("green")
    );
    assert!(resp_header_val(&ctx_cookie_ov, SET_COOKIE).is_none());
    let mut ctx_loopback: Context = make_ctx("/app", &[("x-deployment-slot", "green")]);
    let slb: BlueGreenSummary =
        engine.evaluate_request(&mut ctx_loopback, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(slb.get_decision(), BlueGreenDecision::OverrideHeader);
    let mut ctx_cohort_hdr: Context = make_ctx("/app", &[("x-tenant-id", "tenant-alpha")]);
    let sh1: BlueGreenSummary = engine.evaluate_request(&mut ctx_cohort_hdr, None);
    assert_eq!(sh1.get_bucket(), engine.bucket_for_key("tenant-alpha"));
    let mut ctx_cohort_blank_ip: Context = make_ctx("/app", &[("x-tenant-id", "   ")]);
    let _: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_cohort_blank_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))),
    );
    let mut ctx_cohort_blank_fb: Context = make_ctx("/app", &[("x-tenant-id", "   ")]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut ctx_cohort_blank_fb, None);
    let mut ctx_cohort_cookie: Context = make_ctx("/app", &[(COOKIE, "cohort_sid=user-99")]);
    let scc: BlueGreenSummary = engine.evaluate_request(&mut ctx_cohort_cookie, None);
    assert_eq!(scc.get_bucket(), engine.bucket_for_key("user-99"));
    let mut ctx_cohort_ip: Context = make_ctx("/app", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(
        &mut ctx_cohort_ip,
        Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 8))),
    );
    let mut ctx_cohort_fb: Context = make_ctx("/app", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut ctx_cohort_fb, None);
    let long_key: String = "k".repeat(160);
    let mut ctx_long_key: Context = make_ctx("/app", &[("x-tenant-id", long_key.as_str())]);
    let slk: BlueGreenSummary = engine.evaluate_request(&mut ctx_long_key, None);
    assert_eq!(slk.get_bucket(), engine.bucket_for_key(long_key.as_str()));
    let mut saw_ramp: bool = false;
    let mut saw_active: bool = false;
    for i in 0..40usize {
        let tenant: String = format!("tenant-{i}");
        let mut c: Context = make_ctx("/app", &[("x-tenant-id", tenant.as_str())]);
        let res: BlueGreenSummary = engine.evaluate_request(&mut c, None);
        if res.get_decision() == BlueGreenDecision::GradualRamp {
            saw_ramp = true;
        } else if res.get_decision() == BlueGreenDecision::Active {
            saw_active = true;
        }
    }
    assert!(saw_ramp && saw_active);
    let _: u64 = engine.set_ramp_bps(MAX_RAMP_BPS).expect("100pct ramp");
    let mut ctx_full_ramp: Context = make_ctx("/app", &[]);
    let sfr: BlueGreenSummary = engine.evaluate_request(&mut ctx_full_ramp, None);
    assert_eq!(sfr.get_decision(), BlueGreenDecision::GradualRamp);
    assert_eq!(sfr.get_selected_slot(), DeploymentSlot::Green);
    let mut keep_alive: Context = make_ctx("/app", &[("x-unrelated", "1")]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut keep_alive, None);
    let _: BlueGreenSummary = engine.evaluate_request(&mut keep_alive, None);
    let shared_arc: ArcAnySendSync = keep_alive
        .get_attributes()
        .get(ATTR_SUMMARY_MAP_KEY)
        .expect("slot present")
        .clone();
    let _: BlueGreenSummary = engine.evaluate_request(&mut keep_alive, None);
    drop(shared_arc);
    let _: bool = engine.apply_response(&mut keep_alive);
    assert!(resp_header_val(&keep_alive, SET_COOKIE).is_some());
    let _: bool = engine.apply_response(&mut keep_alive);
    assert_eq!(
        keep_alive
            .get_response()
            .get_headers()
            .get(SET_COOKIE)
            .map(VecDeque::len),
        Some(2)
    );
    let mut large_ctx: Context = make_ctx("/app", &[]);
    for i in 0..14usize {
        let k: String = format!("x-extra-hdr-{i}");
        set_req_hdr(large_ctx.get_mut_request(), k.as_str(), "v");
        let _: &mut Response = large_ctx.get_mut_response().set_header(k.as_str(), "v");
        let attr_k: String = format!("extra_attr_{i}");
        let _: Option<ArcAnySendSync> = large_ctx.get_mut_attributes().insert(attr_k, Arc::new(i));
    }
    set_req_hdr(large_ctx.get_mut_request(), "x-deployment-slot", "green");
    set_req_hdr(
        large_ctx.get_mut_request(),
        "x-preview-token",
        "secret-preview-123",
    );
    set_req_hdr(large_ctx.get_mut_request(), COOKIE, "hl_slot=blue");
    set_req_hdr(large_ctx.get_mut_request(), "x-tenant-id", "t1");
    let slarge: BlueGreenSummary = engine.evaluate_request(&mut large_ctx, None);
    assert_eq!(slarge.get_decision(), BlueGreenDecision::OverrideHeader);
    let _: BlueGreenSummary = engine.evaluate_request(&mut large_ctx, None);
    let _ = BlueGreenPlugin::summary(&large_ctx).expect("large summary");
    let _: bool = engine.apply_response(&mut large_ctx);
    let _: bool = engine.apply_response(&mut large_ctx);
    BlueGreenPlugin::bypass_request(&mut large_ctx);
    let sb_large: BlueGreenSummary = engine.evaluate_request(&mut large_ctx, None);
    assert_eq!(sb_large.get_decision(), BlueGreenDecision::Bypassed);
    let mut small_bypass: Context = make_ctx("/app", &[]);
    let _: Option<ArcAnySendSync> = small_bypass
        .get_mut_attributes()
        .insert("other_key".to_owned(), Arc::new(1u8));
    assert!(!is_request_bypassed(&small_bypass));
    assert!(read_summary_fast(&small_bypass).is_none());
    BlueGreenPlugin::bypass_request(&mut small_bypass);
    BlueGreenPlugin::bypass_request(&mut small_bypass);
    assert!(is_request_bypassed(&small_bypass));
}

#[test]
fn test_vary_merging_and_edge_headers() {
    let engine: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_allow_public_overrides(true)
            .with_emit_vary_header(true)
            .with_emit_sticky_cookie(true)
            .with_sticky_cookie_options(false, 0)
            .with_accept_override_header(false)
            .with_accept_preview_cookie(false)
            .with_cohort_header("x-tenant-id"),
    )
    .expect("compile");
    let mut c1: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c1, None);
    let _: &mut Response = c1.get_mut_response().set_header(VARY, "*");
    let _: bool = engine.apply_response(&mut c1);
    assert_eq!(resp_header_val(&c1, VARY).as_deref(), Some("*"));
    let mut c2: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c2, None);
    let _: &mut Response = c2.get_mut_response().set_header(VARY, "   ");
    let _: bool = engine.apply_response(&mut c2);
    assert_eq!(resp_header_val(&c2, VARY).as_deref(), Some("x-tenant-id"));
    let mut c3: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c3, None);
    let _: &mut Response = c3
        .get_mut_response()
        .set_header(VARY, "Accept-Encoding, X-Tenant-Id");
    let _: bool = engine.apply_response(&mut c3);
    assert_eq!(
        resp_header_val(&c3, VARY).as_deref(),
        Some("Accept-Encoding, X-Tenant-Id")
    );
    let mut c4: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c4, None);
    let _: &mut Response = c4.get_mut_response().set_header(VARY, "Accept-Encoding");
    let _: bool = engine.apply_response(&mut c4);
    assert_eq!(
        resp_header_val(&c4, VARY).as_deref(),
        Some("Accept-Encoding, x-tenant-id")
    );
    let mut c5: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c5, None);
    let huge_vary: String = (0..30usize)
        .map(|i: usize| format!("X-Custom-Vary-Header-{i:02}"))
        .collect::<Vec<String>>()
        .join(", ");
    let _: &mut Response = c5.get_mut_response().set_header(VARY, huge_vary.as_str());
    let _: bool = engine.apply_response(&mut c5);
    let merged: String = resp_header_val(&c5, VARY).expect("merged vary");
    assert!(merged.contains("x-tenant-id"));
    let mut empty_vary_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = empty_vary_hdrs.insert(VARY.to_owned(), VecDeque::new());
    merge_vary_header(
        &mut empty_vary_hdrs,
        &[Box::from("x-tenant-id")],
        "x-tenant-id",
    );
    assert_eq!(
        empty_vary_hdrs
            .get(VARY)
            .and_then(VecDeque::front)
            .map(String::as_str),
        Some("x-tenant-id")
    );
    merge_vary_header(&mut empty_vary_hdrs, &[], "");
    let mut empty_val_req: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> =
        empty_val_req.insert(DEFAULT_TARGET_POOL_HEADER.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        empty_val_req.insert(DEFAULT_DEPLOYMENT_COLOR_HEADER.to_owned(), VecDeque::new());
    inject_downstream_pool_headers(
        &mut empty_val_req,
        DEFAULT_TARGET_POOL_HEADER,
        DEFAULT_BLUE_POOL,
        DEFAULT_DEPLOYMENT_COLOR_HEADER,
        SLOT_LABEL_BLUE,
    );
    inject_downstream_pool_headers(
        &mut empty_val_req,
        DEFAULT_TARGET_POOL_HEADER,
        DEFAULT_GREEN_POOL,
        DEFAULT_DEPLOYMENT_COLOR_HEADER,
        SLOT_LABEL_GREEN,
    );
    let mut large_empty_req: RequestHeaders = RequestHeaders::default();
    for i in 0..12usize {
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = large_empty_req.insert(format!("x-pad-{i}"), dq);
    }
    let _: Option<VecDeque<String>> =
        large_empty_req.insert(DEFAULT_TARGET_POOL_HEADER.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> =
        large_empty_req.insert(DEFAULT_DEPLOYMENT_COLOR_HEADER.to_owned(), VecDeque::new());
    inject_downstream_pool_headers(
        &mut large_empty_req,
        DEFAULT_TARGET_POOL_HEADER,
        DEFAULT_BLUE_POOL,
        DEFAULT_DEPLOYMENT_COLOR_HEADER,
        SLOT_LABEL_BLUE,
    );
    inject_downstream_pool_headers(
        &mut large_empty_req,
        DEFAULT_TARGET_POOL_HEADER,
        DEFAULT_GREEN_POOL,
        DEFAULT_DEPLOYMENT_COLOR_HEADER,
        SLOT_LABEL_GREEN,
    );
    let mut empty_resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        empty_resp_hdrs.insert(DEFAULT_SERVED_BY_HEADER.to_owned(), VecDeque::new());
    upsert_response_header_in_place(
        &mut empty_resp_hdrs,
        DEFAULT_SERVED_BY_HEADER,
        SLOT_LABEL_BLUE,
    );
    upsert_response_header_in_place(
        &mut empty_resp_hdrs,
        DEFAULT_SERVED_BY_HEADER,
        SLOT_LABEL_GREEN,
    );
    let mut req_empty_dq: Context = make_ctx("/p", &[]);
    let _: Option<VecDeque<String>> = req_empty_dq
        .get_mut_request()
        .get_mut_headers()
        .insert("x-tenant-id".to_owned(), VecDeque::new());
    let _: BlueGreenSummary = engine.evaluate_request(&mut req_empty_dq, None);
    let mut vary_dup_buf: String = "x-tenant-id".to_owned();
    merge_vary_heap_fallback(
        &mut vary_dup_buf,
        &[Box::from("x-tenant-id"), Box::from("cookie")],
    );
    assert_eq!(vary_dup_buf, "x-tenant-id, cookie");
    let mut c_large_vary: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c_large_vary, None);
    for i in 0..12usize {
        let _: &mut Response = c_large_vary
            .get_mut_response()
            .set_header(format!("x-vpad-{i}").as_str(), "v");
    }
    let _: &mut Response = c_large_vary.get_mut_response().set_header(VARY, "Accept");
    let _: bool = engine.apply_response(&mut c_large_vary);
    assert_eq!(
        resp_header_val(&c_large_vary, VARY).as_deref(),
        Some("Accept, x-tenant-id")
    );
    let mut c_large_vary_miss: Context = make_ctx("/p", &[]);
    let _: BlueGreenSummary = engine.evaluate_request(&mut c_large_vary_miss, None);
    for i in 0..12usize {
        let _: &mut Response = c_large_vary_miss
            .get_mut_response()
            .set_header(format!("x-vpad-{i}").as_str(), "v");
    }
    let _: bool = engine.apply_response(&mut c_large_vary_miss);
    assert_eq!(
        resp_header_val(&c_large_vary_miss, VARY).as_deref(),
        Some("x-tenant-id")
    );
}

#[test]
fn test_auto_rollback_and_presets_and_monitor_and_disabled() {
    for preset in [
        BlueGreenPreset::InstantCutover,
        BlueGreenPreset::GradualRamp10Pct,
        BlueGreenPreset::StickyCookiePreview,
        BlueGreenPreset::AutoRollbackStrict,
        BlueGreenPreset::MonitorAudit,
    ] {
        let eng: BlueGreenEngine = BlueGreenEngine::from_preset(preset).expect("preset");
        let mut ctx: Context = make_ctx("/preset", &[]);
        let _: BlueGreenSummary = eng.evaluate_request(&mut ctx, None);
        let _: bool = eng.apply_response(&mut ctx);
    }
    let disabled: BlueGreenEngine =
        BlueGreenEngine::compile(BlueGreenConfig::default().with_enabled(false)).expect("disabled");
    let mut cd: Context = make_ctx("/x", &[]);
    let sd: BlueGreenSummary = disabled.evaluate_request(&mut cd, None);
    assert_eq!(sd.get_decision(), BlueGreenDecision::Bypassed);
    assert!(!disabled.apply_response(&mut cd));
    let monitor: BlueGreenEngine =
        BlueGreenEngine::from_preset(BlueGreenPreset::MonitorAudit).expect("monitor");
    let mut cm: Context = make_ctx("/m", &[]);
    let sm: BlueGreenSummary = monitor.evaluate_request(&mut cm, None);
    assert_eq!(sm.get_decision(), BlueGreenDecision::Monitored);
    assert!(header_val(&cm, DEFAULT_TARGET_POOL_HEADER).is_none());
    assert!(monitor.apply_response(&mut cm));
    assert!(resp_header_val(&cm, DEFAULT_SERVED_BY_HEADER).is_none());
    let no_inject: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_inject_downstream_headers(false)
            .with_emit_response_header(false),
    )
    .expect("no inject");
    let mut cni: Context = make_ctx("/ni", &[]);
    let _: BlueGreenSummary = no_inject.evaluate_request(&mut cni, None);
    assert!(header_val(&cni, DEFAULT_TARGET_POOL_HEADER).is_none());
    assert!(no_inject.apply_response(&mut cni));
    assert!(resp_header_val(&cni, DEFAULT_SERVED_BY_HEADER).is_none());
    let mut c_unseen: Context = make_ctx("/unseen", &[]);
    assert!(!no_inject.apply_response(&mut c_unseen));
    let rb_eng: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_initial_active_slot(DeploymentSlot::Green)
            .with_min_cooldown_ms(10)
            .with_auto_rollback_enabled(true)
            .with_error_window_ms(15)
            .with_auto_rollback_min_samples(4)
            .with_auto_rollback_error_bps(5_000),
    )
    .expect("auto rollback");
    for status in [200usize, 200, 200, 500] {
        let mut c: Context = make_ctx("/rb", &[]);
        let _: BlueGreenSummary = rb_eng.evaluate_request(&mut c, None);
        let _: &mut Response = c.get_mut_response().set_status_code(status);
        let _: bool = rb_eng.apply_response(&mut c);
    }
    assert_eq!(rb_eng.active_slot(), DeploymentSlot::Green);
    sleep(Duration::from_millis(20));
    for status in [500usize, 502, 503, 504] {
        let mut c: Context = make_ctx("/rb", &[]);
        let _: BlueGreenSummary = rb_eng.evaluate_request(&mut c, None);
        let _: &mut Response = c.get_mut_response().set_status_code(status);
        let _: bool = rb_eng.apply_response(&mut c);
    }
    assert_eq!(rb_eng.active_slot(), DeploymentSlot::Blue);
    assert_eq!(rb_eng.stats().get_auto_rollbacks(), 1);
    for _ in 0..4usize {
        let mut c: Context = make_ctx("/rb", &[]);
        let _: BlueGreenSummary = rb_eng.evaluate_request(&mut c, None);
        let _: &mut Response = c.get_mut_response().set_status_code(500);
        let _: bool = rb_eng.apply_response(&mut c);
    }
    assert_eq!(rb_eng.active_slot(), DeploymentSlot::Blue);
}

#[test]
fn test_root_prefix_pin_and_override_disabled_and_vary_dedup() {
    let eng: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_route_rule(BlueGreenRouteRule::prefix("/", RouteSlotPin::Green))
            .with_cohort_header(DEFAULT_OVERRIDE_HEADER)
            .with_emit_vary_header(true),
    )
    .expect("root prefix");
    let mut c_root: Context = make_ctx("/", &[]);
    assert_eq!(
        eng.evaluate_request(&mut c_root, None).get_selected_slot(),
        DeploymentSlot::Green
    );
    let mut c_sub: Context = make_ctx("/anything", &[]);
    assert_eq!(
        eng.evaluate_request(&mut c_sub, None).get_selected_slot(),
        DeploymentSlot::Green
    );
    let eng_no_root: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_route_rule(BlueGreenRouteRule::exact("/only", RouteSlotPin::Blue))
            .with_allow_public_overrides(true),
    )
    .expect("no root");
    let mut c_slash: Context = make_ctx("/", &[]);
    assert_eq!(
        eng_no_root
            .evaluate_request(&mut c_slash, None)
            .get_decision(),
        BlueGreenDecision::Active
    );
    let eng_multi_exact: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_route_rule(BlueGreenRouteRule::exact("/aaa", RouteSlotPin::Blue))
            .with_route_rule(BlueGreenRouteRule::exact("/abb", RouteSlotPin::Green)),
    )
    .expect("multi exact");
    let mut c_miss: Context = make_ctx("/acc", &[]);
    assert_eq!(
        eng_multi_exact
            .evaluate_request(&mut c_miss, None)
            .get_decision(),
        BlueGreenDecision::Active
    );
}

#[test]
fn test_branch_edge_cases_for_100pct_coverage() {
    assert_eq!(trim_ows(b"\t blue \t"), b"blue");
    assert_eq!(DeploymentSlot::parse("grxxn"), None);
    assert!(!is_valid_config_token("bad\x7ftok"));
    assert!(!is_valid_config_token("bad,tok"));
    assert!(normalize_config_path("").is_err());
    let overlong_path: String = format!("/{}", "a".repeat(MAX_CONFIG_STR_LEN));
    assert!(normalize_config_path(overlong_path.as_str()).is_err());
    assert!(matches_segment_prefix("/api/v2", "/api/v2"));
    assert!(matches_segment_prefix("/api/v2/x", "/api/v2"));
    assert!(matches_segment_prefix("/anything", "/"));
    let mut v6_overlap: Vec<V6Interval> = vec![
        ipv6_cidr_range(Ipv6Addr::new(0x2001, 0x0db8, 4, 0, 0, 0, 0, 0), 48),
        ipv6_cidr_range(Ipv6Addr::new(0x2001, 0x0db8, 4, 1, 0, 0, 0, 0), 64),
        ipv6_cidr_range(Ipv6Addr::new(0x2001, 0x0db8, 6, 0, 0, 0, 0, 0), 64),
        ipv6_cidr_range(Ipv6Addr::new(0x2001, 0x0db8, 6, 1, 0, 0, 0, 0), 64),
    ];
    merge_v6_intervals(&mut v6_overlap);
    assert_eq!(v6_overlap.len(), 2);
    let mut v4_high_buckets: Vec<String> = Vec::new();
    for i in 10..22u8 {
        v4_high_buckets.push(format!("172.21.{i}.0/30"));
    }
    let mut v6_high_buckets: Vec<String> = Vec::new();
    for i in 10..22u16 {
        v6_high_buckets.push(format!("fd10:{i:x}::/64"));
    }
    let mut combined_cidrs: Vec<String> = v4_high_buckets;
    combined_cidrs.extend(v6_high_buckets);
    let eng_bs: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_preview_cookie("custom_slot")
            .with_preview_token_header("x-custom-tok")
            .with_preview_token("good-tok")
            .with_trusted_preview_cidrs(combined_cidrs)
            .with_allow_loopback_overrides(true),
    )
    .expect("bs compile");
    let mut c_v4_idx0: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        eng_bs
            .evaluate_request(
                &mut c_v4_idx0,
                Some(IpAddr::V4(Ipv4Addr::new(172, 21, 0, 1)))
            )
            .get_override_denied()
    );
    let mut c_v6_idx0: Context = make_ctx("/", &[("x-deployment-slot", "green")]);
    assert!(
        eng_bs
            .evaluate_request(
                &mut c_v6_idx0,
                Some(IpAddr::V6(Ipv6Addr::new(0xfd01, 0, 0, 0, 0, 0, 0, 1)))
            )
            .get_override_denied()
    );
    let mut c_bad_tok: Context = make_ctx(
        "/",
        &[
            ("x-deployment-slot", "green"),
            ("x-custom-tok", "wrong-tok"),
        ],
    );
    assert!(
        eng_bs
            .evaluate_request(
                &mut c_bad_tok,
                Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
            )
            .get_override_denied()
    );
    let eng_pub: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_allow_public_overrides(true)
            .with_initial_ramp_bps(5_000)
            .with_cohort_cookie("cid")
            .with_accept_override_header(false)
            .with_accept_preview_cookie(false)
            .with_emit_vary_header(true),
    )
    .expect("pub");
    let mut c_no_cohort_cookie: Context = make_ctx("/a", &[(COOKIE, "other=1")]);
    let _: BlueGreenSummary = eng_pub.evaluate_request(&mut c_no_cohort_cookie, None);
    let eng_min: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_accept_override_header(false)
            .with_accept_preview_cookie(false)
            .with_emit_sticky_cookie(false)
            .with_auto_rollback_enabled(true)
            .with_monitor_only(true),
    )
    .expect("min");
    let mut c_min_small: Context = make_ctx(
        "/x",
        &[
            ("x-123456789", "v"),
            ("x-other-123", "v"),
            ("123456", "v"),
            ("x-123456789012345", "v"),
        ],
    );
    let _: BlueGreenSummary = eng_min.evaluate_request(&mut c_min_small, None);
    let _: &mut Response = c_min_small.get_mut_response().set_status_code(503);
    assert!(eng_min.apply_response(&mut c_min_small));
    let mut c_min_large: Context = make_ctx("/x", &[]);
    for i in 0..12usize {
        set_req_hdr(
            c_min_large.get_mut_request(),
            format!("x-pad-hdr-{i}").as_str(),
            "v",
        );
    }
    let _: BlueGreenSummary = eng_min.evaluate_request(&mut c_min_large, None);
    let eng_same_len: BlueGreenEngine = BlueGreenEngine::compile(
        BlueGreenConfig::default()
            .with_preview_token("tok123")
            .with_emit_sticky_cookie(true)
            .with_emit_vary_header(true)
            .with_route_rule(BlueGreenRouteRule::exact("/aaa", RouteSlotPin::Blue))
            .with_route_rule(BlueGreenRouteRule::exact("/", RouteSlotPin::Blue))
            .with_route_rule(BlueGreenRouteRule::exact("/", RouteSlotPin::Green))
            .with_route_rule(BlueGreenRouteRule::prefix("/", RouteSlotPin::Blue))
            .with_route_rule(BlueGreenRouteRule::prefix("/", RouteSlotPin::Green)),
    )
    .expect("same len");
    let mut c_len_mismatch_names: Context = make_ctx(
        "/zzz",
        &[
            ("x-123456789012345", "v"),
            ("x-1234567890123", "v"),
            ("123456", "v"),
            ("x-123456789", "v"),
        ],
    );
    let _: Option<ArcAnySendSync> = c_len_mismatch_names
        .get_mut_attributes()
        .insert(ATTR_SUMMARY_MAP_KEY.to_owned(), Arc::new(99u32));
    let _: BlueGreenSummary = eng_same_len.evaluate_request(&mut c_len_mismatch_names, None);
    let near_cap_vary: String = "a".repeat(VARY_STACK_CAP - 4);
    let _: &mut Response = c_len_mismatch_names
        .get_mut_response()
        .set_header(VARY, near_cap_vary.as_str());
    let _: bool = eng_same_len.apply_response(&mut c_len_mismatch_names);
    assert!(
        resp_header_val(&c_len_mismatch_names, VARY)
            .expect("overflow vary")
            .contains(COOKIE)
    );
    assert!(!vary_contains_token("x-123456789", "x-tenant-id"));
    let eng_pub_ov: BlueGreenEngine =
        BlueGreenEngine::compile(BlueGreenConfig::default().with_allow_public_overrides(true))
            .expect("pub ov");
    let mut c_pub_ov: Context = make_ctx("/p", &[("x-deployment-slot", "green")]);
    assert_eq!(
        eng_pub_ov
            .evaluate_request(&mut c_pub_ov, None)
            .get_selected_slot(),
        DeploymentSlot::Green
    );
}

#[test]
fn test_init_in_slot_and_global_hooks_and_controller() {
    let local_slot: OnceLock<BlueGreenEngine> = OnceLock::new();
    let _: &BlueGreenEngine =
        BlueGreenPlugin::init_in_slot(&local_slot, BlueGreenConfig::default()).expect("first init");
    assert!(matches!(
        BlueGreenPlugin::init_in_slot(&local_slot, BlueGreenConfig::default()),
        Err(BlueGreenError::AlreadyInitialized)
    ));
    let rt: Runtime = Runtime::new().expect("tokio rt");
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr: SocketAddr = listener.local_addr().expect("addr");
        let client: TcpStream = TcpStream::connect(addr).await.expect("connect");
        let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.expect("accept");
        let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
        let _keep_client: TcpStream = client;
        let mut ctx_uninit: Context = make_ctx("/uninit", &[]);
        assert_eq!(
            BlueGreenRequestHook::try_handle_sync(&mut stream, &mut ctx_uninit),
            Some(Status::Continue)
        );
        assert_eq!(
            BlueGreenResponseHook::try_handle_sync(&mut stream, &mut ctx_uninit),
            Some(Status::Continue)
        );
        assert!(BlueGreenPlugin::stats().is_none());
        assert!(BlueGreenController::active_slot().is_none());
        let _: &BlueGreenEngine =
            BlueGreenPlugin::init_preset(BlueGreenPreset::InstantCutover).expect("global init");
        assert!(matches!(
            BlueGreenPlugin::init(BlueGreenConfig::default()),
            Err(BlueGreenError::AlreadyInitialized)
        ));
        assert_eq!(
            BlueGreenController::active_slot(),
            Some(DeploymentSlot::Blue)
        );
        assert_eq!(
            BlueGreenController::standby_slot(),
            Some(DeploymentSlot::Green)
        );
        assert_eq!(BlueGreenController::epoch(), Some(0));
        assert_eq!(BlueGreenController::ramp_bps(), Some(0));
        assert!(
            BlueGreenController::set_ramp_bps(1_000)
                .expect("init")
                .is_ok()
        );
        assert!(BlueGreenController::cutover().expect("init").is_ok());
        assert!(BlueGreenController::rollback().expect("init").is_err());
        let _: BlueGreenTransition = BlueGreenController::rollback_force().expect("rb force");
        let _: BlueGreenTransition = BlueGreenController::cutover_force().expect("co force");
        assert!(
            BlueGreenController::switch_to(DeploymentSlot::Green)
                .expect("init")
                .is_ok()
        );
        let mut ctx: Context = make_ctx("/live", &[]);
        let req_hook: BlueGreenRequestHook = BlueGreenRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_hook: BlueGreenResponseHook =
            BlueGreenResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let summary: BlueGreenSummary = BlueGreenPlugin::summary(&ctx).expect("global summary");
        assert_eq!(summary.get_selected_slot(), DeploymentSlot::Green);
        assert!(
            BlueGreenPlugin::stats()
                .expect("stats")
                .get_total_requests()
                >= 1
        );
    });
}
