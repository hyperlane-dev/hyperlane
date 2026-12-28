use super::*;

async fn make_connected_streams() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_raw, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let server_stream: Stream = Stream::new(server_raw, RequestConfig::default(), false);
    (server_stream, client)
}

fn req_with(
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
    querys: &[(&str, &str)],
) -> Request {
    let mut req: Request = Request::default();
    req.set_method(method);
    req.set_path(path.to_owned());
    req.set_version(HttpVersion::Http1_1);
    for &(k, v) in headers {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(v.to_owned());
        req.get_mut_headers().insert(k.to_owned(), vals);
    }
    for &(k, v) in querys {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(v.to_owned());
        req.get_mut_querys().insert(k.to_owned(), vals);
    }
    req
}

#[test]
fn reason_labels_and_display() {
    let cases: [(FlagReason, &str); 7] = [
        (FlagReason::KillSwitch, "kill_switch"),
        (FlagReason::Blocklist, "blocklist"),
        (FlagReason::Allowlist, "allowlist"),
        (FlagReason::Rule, "rule"),
        (FlagReason::Rollout, "rollout"),
        (FlagReason::Default, "default"),
        (FlagReason::NotFound, "not_found"),
    ];
    for (reason, expected) in cases {
        assert_eq!(reason.as_str(), expected);
        assert_eq!(format!("{reason}"), expected);
    }
}

#[test]
fn rollout_bucketing_is_deterministic_uniform_and_independent() {
    let b1: u16 = compute_rollout_bucket("checkout_v2", "user-42");
    let b2: u16 = compute_rollout_bucket("checkout_v2", "user-42");
    assert_eq!(b1, b2);
    assert!(u32::from(b1) < ROLLOUT_BASIS_POINTS);
    let mut hits: usize = 0;
    let total: usize = 2_000;
    for idx in 0..total {
        let subject: String = format!("subject-{idx}");
        let bucket: u16 = compute_rollout_bucket("search_ranker", &subject);
        assert!(u32::from(bucket) < ROLLOUT_BASIS_POINTS);
        if bucket < 2_500 {
            hits += 1;
        }
    }
    assert!(hits > 400 && hits < 600);
}

#[test]
fn evaluation_precedence_and_targeting_rules() {
    let flag: FlagDefinition = FlagDefinition::new("new_ui")
        .with_enabled(true)
        .with_rollout_bps(0)
        .with_allowlist(["vip-1", "blocked-vip"])
        .with_blocklist(["blocked-vip"])
        .with_rules([
            TargetingRule::new(
                TargetingCondition::HeaderEquals {
                    name: "X-Staff".to_owned(),
                    value: "yes".to_owned(),
                },
                true,
                "staff_variant",
            ),
            TargetingRule::new(
                TargetingCondition::QueryEquals {
                    name: "preview".to_owned(),
                    value: "1".to_owned(),
                },
                true,
                "preview_variant",
            ),
            TargetingRule::new(
                TargetingCondition::PathPrefix("/beta/".to_owned()),
                true,
                "beta_variant",
            ),
        ])
        .with_variants([
            FlagVariant::new("control", 5_000),
            FlagVariant::new("treatment", 5_000),
        ])
        .with_default_variant("fallback_on")
        .with_off_variant("disabled_off");
    let disabled_flag: FlagDefinition = FlagDefinition::new("legacy_mode")
        .with_enabled(false)
        .with_off_variant("legacy_off");
    let zero_weight_flag: FlagDefinition = FlagDefinition::new("zero_weights")
        .with_enabled(true)
        .with_rollout_bps(20_000)
        .with_variants([FlagVariant::new("ignored", 0)])
        .with_default_variant("plain_on");
    let cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_flag(flag)
        .with_flag(disabled_flag)
        .with_flag(zero_weight_flag)
        .with_subject_header("X-User-Id")
        .with_subject_cookie(Some("ff_sub".to_owned()))
        .with_fallback_subject("anon")
        .with_emit_response_header(true)
        .with_response_header_name("x-ff-state");
    let plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(cfg);
    assert_eq!(plugin.generation(), 1);
    let r_block: Request = req_with(Method::Get, "/", &[("x-user-id", "blocked-vip")], &[]);
    let ev_block: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_block);
    assert!(!ev_block.get_enabled());
    assert_eq!(ev_block.get_reason(), FlagReason::Blocklist);
    assert_eq!(ev_block.get_variant(), "disabled_off");
    let r_allow: Request = req_with(Method::Get, "/", &[("x-user-id", "vip-1")], &[]);
    let ev_allow: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_allow);
    assert!(ev_allow.get_enabled());
    assert_eq!(ev_allow.get_reason(), FlagReason::Allowlist);
    assert!(ev_allow.get_variant() == "control" || ev_allow.get_variant() == "treatment");
    let r_hdr: Request = req_with(
        Method::Get,
        "/",
        &[
            ("cookie", "other=1; ff_sub=cookie-user"),
            ("x-staff", "yes"),
        ],
        &[],
    );
    let ev_hdr: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_hdr);
    assert!(ev_hdr.get_enabled());
    assert_eq!(ev_hdr.get_reason(), FlagReason::Rule);
    assert_eq!(ev_hdr.get_variant(), "staff_variant");
    let r_query: Request = req_with(Method::Get, "/", &[], &[("preview", "1")]);
    let ev_query: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_query);
    assert!(ev_query.get_enabled());
    assert_eq!(ev_query.get_reason(), FlagReason::Rule);
    assert_eq!(ev_query.get_variant(), "preview_variant");
    let r_prefix_hit: Request = req_with(Method::Get, "/beta/dashboard", &[], &[]);
    let ev_prefix_hit: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_prefix_hit);
    assert!(ev_prefix_hit.get_enabled());
    assert_eq!(ev_prefix_hit.get_variant(), "beta_variant");
    let r_prefix_exact: Request = req_with(Method::Get, "/beta", &[], &[]);
    let ev_prefix_exact: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_prefix_exact);
    assert!(ev_prefix_exact.get_enabled());
    let r_prefix_miss: Request = req_with(Method::Get, "/betamax", &[], &[]);
    let ev_prefix_miss: FlagEvaluation = plugin.evaluate_flag("new_ui", &r_prefix_miss);
    assert!(!ev_prefix_miss.get_enabled());
    assert_eq!(ev_prefix_miss.get_reason(), FlagReason::Rollout);
    let ev_disabled: FlagEvaluation = plugin.evaluate_flag("legacy_mode", &r_prefix_miss);
    assert!(!ev_disabled.get_enabled());
    assert_eq!(ev_disabled.get_reason(), FlagReason::Default);
    assert_eq!(ev_disabled.get_variant(), "legacy_off");
    let ev_zero: FlagEvaluation = plugin.evaluate_flag("zero_weights", &r_prefix_miss);
    assert!(ev_zero.get_enabled());
    assert_eq!(ev_zero.get_variant(), "plain_on");
    let ev_missing: FlagEvaluation = plugin.evaluate_flag("does_not_exist", &r_prefix_miss);
    assert!(!ev_missing.get_enabled());
    assert_eq!(ev_missing.get_reason(), FlagReason::NotFound);
    let all: FeatureFlagEvaluations = plugin.evaluate_all(&r_hdr);
    assert_eq!(all.get_subject(), "cookie-user");
    assert_eq!(all.get_generation(), 1);
    assert!(all.is_enabled("new_ui"));
    assert_eq!(all.variant("new_ui"), Some("staff_variant"));
    assert!(all.get("new_ui").is_some());
    assert!(!all.is_enabled("legacy_mode"));
    assert_eq!(all.variant("unknown"), None);
    let snap: FeatureFlagsMetricsSnapshot = plugin.metrics();
    assert!(snap.get_evaluations() >= 10);
    assert!(snap.get_enabled_hits() >= 5);
    assert!(snap.get_disabled_hits() >= 4);
}

#[test]
fn hot_reload_kill_switch_and_poison_recovery() {
    let cfg: FeatureFlagsConfig = FeatureFlagsConfig::default().with_flag(
        FlagDefinition::new("payments_v3")
            .with_enabled(true)
            .with_rollout_bps(10_000),
    );
    let plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(cfg);
    let req: Request = req_with(Method::Get, "/pay", &[("x-user-id", "u1")], &[]);
    assert!(plugin.evaluate_flag("payments_v3", &req).get_enabled());
    assert!(!plugin.set_kill_switch("missing_flag", true));
    assert!(plugin.set_kill_switch("payments_v3", true));
    assert_eq!(plugin.generation(), 2);
    let killed: FlagEvaluation = plugin.evaluate_flag("payments_v3", &req);
    assert!(!killed.get_enabled());
    assert_eq!(killed.get_reason(), FlagReason::KillSwitch);
    assert!(plugin.set_kill_switch("payments_v3", false));
    assert_eq!(plugin.generation(), 3);
    assert!(plugin.evaluate_flag("payments_v3", &req).get_enabled());
    let next_cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_subject_cookie(None)
        .with_flag(
            FlagDefinition::new("payments_v3")
                .with_enabled(true)
                .with_kill_switch(true),
        );
    let next_gen: u64 = plugin.reload(next_cfg);
    assert_eq!(next_gen, 4);
    let req_no_hdr: Request = req_with(Method::Get, "/pay", &[], &[]);
    assert_eq!(
        plugin.evaluate_all(&req_no_hdr).get_subject(),
        DEFAULT_FALLBACK_SUBJECT
    );
    assert_eq!(
        plugin.evaluate_flag("payments_v3", &req).get_reason(),
        FlagReason::KillSwitch
    );
    let poisoned_plugin: FeatureFlagsPlugin = plugin.clone();
    let _: thread::Result<()> = thread::spawn(move || {
        let _guard: RwLockWriteGuard<'_, Arc<FlagSnapshot>> =
            poisoned_plugin.snapshot.write().unwrap();
        panic!("poison snapshot lock");
    })
    .join();
    assert_eq!(plugin.generation(), 4);
    assert!(plugin.set_kill_switch("payments_v3", false));
    assert_eq!(plugin.generation(), 5);
}

#[tokio::test]
async fn hooks_context_response_header_and_route_gating_e2e() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_connected_streams().await;
    let mut ctx_uninit: Context = Context::default();
    assert_eq!(
        FeatureFlagsRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        FeatureFlagsRequestHook::new(&mut stream_uninit, &mut ctx_uninit)
            .await
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert_eq!(
        FeatureFlagsResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        FeatureFlagsResponseHook::new(&mut stream_uninit, &mut ctx_uninit)
            .await
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    assert!(FeatureFlagsPlugin::evaluations_from_context(&ctx_uninit).is_none());
    assert!(!FeatureFlagsPlugin::is_enabled_in_context(
        &ctx_uninit,
        "beta_api"
    ));
    let cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(true)
        .with_flag(
            FlagDefinition::new("beta_api")
                .with_enabled(true)
                .with_rollout_bps(0)
                .with_allowlist(["allowed-user"])
                .with_default_variant("v2"),
        )
        .with_gate(
            RouteFlagGate::new("/beta", "beta_api")
                .with_status(503)
                .with_content_type("application/json")
                .with_body(b"{\"error\":\"beta_off\"}".to_vec()),
        )
        .with_gate(RouteFlagGate::new(
            "/missing-flag-route",
            "nonexistent_flag",
        ));
    let plugin: &'static FeatureFlagsPlugin = FeatureFlagsPlugin::init(cfg);
    assert!(FeatureFlagsPlugin::get().is_some());
    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_connected_streams().await;
    let mut ctx_ok: Context = Context::default();
    *ctx_ok.get_mut_request() = req_with(
        Method::Get,
        "/beta/items",
        &[("x-user-id", "allowed-user")],
        &[],
    );
    assert_eq!(
        FeatureFlagsRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert!(FeatureFlagsPlugin::is_enabled_in_context(
        &ctx_ok, "beta_api"
    ));
    assert_eq!(
        FeatureFlagsResponseHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_back(DEFAULT_FEATURE_FLAGS_HEADER)
            .as_deref(),
        Some("beta_api=v2")
    );
    let mut ctx_async_ok: Context = Context::default();
    *ctx_async_ok.get_mut_request() = req_with(
        Method::Get,
        "/beta/items",
        &[("x-user-id", "allowed-user")],
        &[],
    );
    assert_eq!(
        FeatureFlagsRequestHook::new(&mut stream_ok, &mut ctx_async_ok)
            .await
            .handle(&mut stream_ok, &mut ctx_async_ok)
            .await,
        Status::Continue
    );
    assert_eq!(
        FeatureFlagsResponseHook::new(&mut stream_ok, &mut ctx_async_ok)
            .await
            .handle(&mut stream_ok, &mut ctx_async_ok)
            .await,
        Status::Continue
    );
    let (mut stream_h1_rej, mut client_h1_rej): (Stream, TcpStream) =
        make_connected_streams().await;
    let mut ctx_h1_rej: Context = Context::default();
    *ctx_h1_rej.get_mut_request() = req_with(
        Method::Get,
        "/beta/items",
        &[("x-user-id", "denied-user")],
        &[],
    );
    assert_eq!(
        FeatureFlagsRequestHook::try_handle_sync(&mut stream_h1_rej, &mut ctx_h1_rej),
        None
    );
    assert_eq!(
        FeatureFlagsRequestHook::new(&mut stream_h1_rej, &mut ctx_h1_rej)
            .await
            .handle(&mut stream_h1_rej, &mut ctx_h1_rej)
            .await,
        Status::Reject
    );
    drop(stream_h1_rej);
    let mut wire_h1: Vec<u8> = Vec::new();
    let _: io::Result<usize> = client_h1_rej.read_to_end(&mut wire_h1).await;
    let wire_str: String = String::from_utf8_lossy(&wire_h1).into_owned();
    assert!(wire_str.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
    assert!(wire_str.contains("{\"error\":\"beta_off\"}"));
    let (mut stream_head_rej, mut client_head_rej): (Stream, TcpStream) =
        make_connected_streams().await;
    let mut ctx_head_rej: Context = Context::default();
    *ctx_head_rej.get_mut_request() = req_with(
        Method::Head,
        "/missing-flag-route/test",
        &[("x-user-id", "denied-user")],
        &[],
    );
    assert_eq!(
        FeatureFlagsRequestHook::new(&mut stream_head_rej, &mut ctx_head_rej)
            .await
            .handle(&mut stream_head_rej, &mut ctx_head_rej)
            .await,
        Status::Reject
    );
    drop(stream_head_rej);
    let mut wire_head: Vec<u8> = Vec::new();
    let _: io::Result<usize> = client_head_rej.read_to_end(&mut wire_head).await;
    let head_str: String = String::from_utf8_lossy(&wire_head).into_owned();
    assert!(head_str.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(!head_str.ends_with("Feature disabled"));
    assert!(plugin.metrics().get_gated_rejections() >= 2);
}

#[tokio::test]
async fn edge_cases_full_line_and_branch_coverage() {
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("alpha/"), "/alpha");
    assert_eq!(normalize_prefix("/alpha/"), "/alpha");
    assert!(matches_path_prefix("/anything", "/"));
    assert!(!matches_path_prefix("/other", "/alpha"));
    assert_eq!(
        find_cookie_value("flagonly; ff_sub= ; other=1", "ff_sub"),
        None
    );
    let empty_evals: FeatureFlagEvaluations = FeatureFlagEvaluations::default();
    assert_eq!(format_response_header(&empty_evals), "");
    let multi_evals: FeatureFlagEvaluations = FeatureFlagEvaluations {
        subject: "u".to_owned(),
        generation: 1,
        entries: vec![
            FlagEvaluation {
                name: "a".to_owned(),
                enabled: true,
                variant: "on".to_owned(),
                reason: FlagReason::Rollout,
                bucket: 1,
            },
            FlagEvaluation {
                name: "b".to_owned(),
                enabled: false,
                variant: "off".to_owned(),
                reason: FlagReason::Default,
                bucket: 2,
            },
        ],
    };
    assert_eq!(format_response_header(&multi_evals), "a=on,b=off");
    let cfg_no_hdr: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(false)
        .with_flag(
            FlagDefinition::new("multi_arm")
                .with_enabled(true)
                .with_rollout_bps(10_000)
                .with_variants([FlagVariant::new("a", 5_000), FlagVariant::new("b", 5_000)]),
        )
        .with_gate(RouteFlagGate::new("/h2gate", "missing_flag").with_status(404));
    let plugin_no_hdr: FeatureFlagsPlugin = FeatureFlagsPlugin::new(cfg_no_hdr);
    let mut ctx_no_hdr: Context = Context::default();
    *ctx_no_hdr.get_mut_request() = req_with(
        Method::Get,
        "/",
        &[("X-User-Id", "   "), ("Cookie", "ff_subject=  ; other=1")],
        &[],
    );
    assert_eq!(
        plugin_no_hdr.handle_request_sync(&mut ctx_no_hdr),
        Some(Status::Continue)
    );
    plugin_no_hdr.maybe_emit_response_header(&mut ctx_no_hdr);
    assert!(
        ctx_no_hdr
            .get_response()
            .try_get_header_back(DEFAULT_FEATURE_FLAGS_HEADER)
            .is_none()
    );
    let mut ctx_mixed_hdr: Context = Context::default();
    *ctx_mixed_hdr.get_mut_request() =
        req_with(Method::Get, "/", &[("X-User-Id", "mixed-case-user")], &[]);
    let all_mixed: FeatureFlagEvaluations = plugin_no_hdr.evaluate_all(ctx_mixed_hdr.get_request());
    assert_eq!(all_mixed.get_subject(), "mixed-case-user");
    let mut saw_a: bool = false;
    let mut saw_b: bool = false;
    for i in 0..200 {
        let user: String = format!("arm-user-{i}");
        let req_arm: Request = req_with(Method::Get, "/", &[("x-user-id", &user)], &[]);
        let ev: FlagEvaluation = plugin_no_hdr.evaluate_flag("multi_arm", &req_arm);
        if ev.get_variant() == "a" {
            saw_a = true;
        } else if ev.get_variant() == "b" {
            saw_b = true;
        }
    }
    assert!(saw_a && saw_b);
    let cfg_emit_empty: FeatureFlagsConfig =
        FeatureFlagsConfig::default().with_emit_response_header(true);
    let plugin_emit_empty: FeatureFlagsPlugin = FeatureFlagsPlugin::new(cfg_emit_empty);
    let mut ctx_empty_eval: Context = Context::default();
    let empty_evals: FeatureFlagEvaluations =
        plugin_emit_empty.evaluate_all(ctx_empty_eval.get_request());
    assert!(empty_evals.get_entries().is_empty());
    plugin_emit_empty.maybe_emit_response_header(&mut ctx_empty_eval);
    assert!(
        ctx_empty_eval
            .get_response()
            .try_get_header_back(DEFAULT_FEATURE_FLAGS_HEADER)
            .is_none()
    );
    let (mut stream_h2, mut client_h2): (Stream, TcpStream) = make_connected_streams().await;
    let mut ctx_h2: Context = Context::default();
    let mut req_h2: Request = req_with(Method::Get, "/h2gate/resource", &[], &[]);
    req_h2.set_version(HttpVersion::Http2);
    *ctx_h2.get_mut_request() = req_h2;
    assert_eq!(
        plugin_no_hdr
            .handle_request_async(&mut stream_h2, &mut ctx_h2)
            .await,
        Status::Reject
    );
    drop(stream_h2);
    let mut wire_h2: Vec<u8> = Vec::new();
    let _: io::Result<usize> = client_h2.read_to_end(&mut wire_h2).await;
    assert!(!wire_h2.is_empty());
    let long_subj: String = "u".repeat(160);
    let _: u16 = compute_rollout_bucket_prefixed(b"rollout:flag:", &long_subj);
    let _: u32 = compute_variant_point_prefixed(b"variant:flag:", &long_subj, 10_000);
    let req_single_diff_len: Request = req_with(Method::Get, "/", &[("x-a", "1")], &[]);
    assert!(get_request_header_back_ref(&req_single_diff_len, "x-user-id").is_none());
    let req_single_same_len: Request = req_with(Method::Get, "/", &[("x-user-xx", "1")], &[]);
    assert!(get_request_header_back_ref(&req_single_same_len, "x-user-id").is_none());
    let req_multi_same_len_miss: Request = req_with(
        Method::Get,
        "/",
        &[("x-user-xx", "1"), ("x-user-yy", "2")],
        &[],
    );
    assert!(get_request_header_back_ref(&req_multi_same_len_miss, "x-user-id").is_none());
    let req_multi_same_len: Request = req_with(
        Method::Get,
        "/",
        &[("x-user-xx", "1"), ("X-User-Id", "bob")],
        &[],
    );
    assert_eq!(
        get_request_header_back_ref(&req_multi_same_len, "x-user-id"),
        Some("bob")
    );
    let mut big_cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(true)
        .with_subject_header("x-user-id");
    for idx in 0..40usize {
        big_cfg = big_cfg.with_flag(
            FlagDefinition::new(format!("very_long_feature_flag_name_{idx:02}"))
                .with_enabled(idx % 2 == 0)
                .with_rollout_bps(10_000)
                .with_default_variant(format!("treatment_variant_{idx:02}")),
        );
    }
    let big_plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(big_cfg);
    let mut ctx_ka: Context = Context::default();
    *ctx_ka.get_mut_request() = req_with(Method::Get, "/items", &[("x-user-id", "u1")], &[]);
    assert_eq!(
        big_plugin.handle_request_sync(&mut ctx_ka),
        Some(Status::Continue)
    );
    big_plugin.maybe_emit_response_header(&mut ctx_ka);
    big_plugin.maybe_emit_response_header(&mut ctx_ka);
    assert_eq!(
        big_plugin.handle_request_sync(&mut ctx_ka),
        Some(Status::Continue)
    );
    *ctx_ka.get_mut_request() = req_with(Method::Get, "/items", &[("x-user-id", "u2")], &[]);
    assert_eq!(
        big_plugin.handle_request_sync(&mut ctx_ka),
        Some(Status::Continue)
    );
    let small_cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(true)
        .with_subject_header("x-user-id")
        .with_flag(
            FlagDefinition::new("f1")
                .with_enabled(true)
                .with_rollout_bps(10_000)
                .with_default_variant("v1"),
        )
        .with_flag(
            FlagDefinition::new("f2")
                .with_enabled(false)
                .with_rollout_bps(0),
        );
    big_plugin.reload(small_cfg);
    assert_eq!(
        big_plugin.handle_request_sync(&mut ctx_ka),
        Some(Status::Continue)
    );
    big_plugin.maybe_emit_response_header(&mut ctx_ka);
    let updated_same_len_cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(true)
        .with_subject_header("x-user-id")
        .with_flag(
            FlagDefinition::new("f1")
                .with_enabled(true)
                .with_rollout_bps(10_000)
                .with_default_variant("v2"),
        )
        .with_flag(
            FlagDefinition::new("f2")
                .with_enabled(false)
                .with_rollout_bps(0),
        );
    let variant_change_plugin: FeatureFlagsPlugin =
        FeatureFlagsPlugin::new(updated_same_len_cfg.clone());
    assert_eq!(
        variant_change_plugin.handle_request_sync(&mut ctx_ka),
        Some(Status::Continue)
    );
    let mut ctx_flip: Context = Context::default();
    let flip_cfg: FeatureFlagsConfig = FeatureFlagsConfig::default()
        .with_emit_response_header(true)
        .with_subject_header("x-user-id")
        .with_flag(
            FlagDefinition::new("f1")
                .with_enabled(true)
                .with_rollout_bps(10_000)
                .with_variants([FlagVariant::new("a", 5_000), FlagVariant::new("b", 5_000)]),
        )
        .with_flag(
            FlagDefinition::new("f2")
                .with_enabled(false)
                .with_rollout_bps(0),
        );
    let flip_plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(flip_cfg);
    *ctx_flip.get_mut_request() = req_with(Method::Get, "/", &[("x-user-id", "arm-user-0")], &[]);
    assert_eq!(
        flip_plugin.handle_request_sync(&mut ctx_flip),
        Some(Status::Continue)
    );
    flip_plugin.maybe_emit_response_header(&mut ctx_flip);
    for idx in 1..20usize {
        let u: String = format!("arm-user-{idx}");
        *ctx_flip.get_mut_request() = req_with(Method::Get, "/", &[("x-user-id", &u)], &[]);
        assert_eq!(
            flip_plugin.handle_request_sync(&mut ctx_flip),
            Some(Status::Continue)
        );
        flip_plugin.maybe_emit_response_header(&mut ctx_flip);
    }
    ctx_flip
        .get_mut_response()
        .get_mut_headers()
        .get_mut(DEFAULT_FEATURE_FLAGS_HEADER)
        .unwrap()
        .push_back("extra".to_owned());
    flip_plugin.maybe_emit_response_header(&mut ctx_flip);
    let shared_ff: ArcAnySendSync = Arc::clone(
        ctx_flip
            .get_attributes()
            .get(ATTR_FEATURE_FLAGS_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        flip_plugin.handle_request_sync(&mut ctx_flip),
        Some(Status::Continue)
    );
    drop(shared_ff);
    let _: Option<ArcAnySendSync> = ctx_flip
        .get_mut_attributes()
        .insert(ATTR_FEATURE_FLAGS_MAP_KEY.to_owned(), Arc::new(1u8));
    flip_plugin.maybe_emit_response_header(&mut ctx_flip);
    assert_eq!(
        flip_plugin.handle_request_sync(&mut ctx_flip),
        Some(Status::Continue)
    );
    let mut ctx_empty_stored: Context = Context::default();
    let _: Option<ArcAnySendSync> = ctx_empty_stored.get_mut_attributes().insert(
        ATTR_FEATURE_FLAGS_MAP_KEY.to_owned(),
        Arc::new(FeatureFlagEvaluations {
            subject: "s".to_owned(),
            generation: 1,
            entries: Vec::new(),
        }),
    );
    flip_plugin.maybe_emit_response_header(&mut ctx_empty_stored);
    let mut ctx_gate_slot: Context = Context::default();
    store_gate_rejection_index(&mut ctx_gate_slot, 0);
    store_gate_rejection_index(&mut ctx_gate_slot, 99);
    let (mut stream_oob, _client_oob): (Stream, TcpStream) = make_connected_streams().await;
    assert_eq!(
        flip_plugin
            .handle_request_async(&mut stream_oob, &mut ctx_gate_slot)
            .await,
        Status::Continue
    );
}

#[test]
fn test_feature_flags_wave20_full_coverage() {
    let mut allow_many: Vec<String> = Vec::new();
    let mut block_many: Vec<String> = Vec::new();
    for idx in 0usize..10usize {
        allow_many.push(format!("allow-{idx}"));
        block_many.push(format!("block-{idx}"));
    }
    let flag_def: FlagDefinition = FlagDefinition::new("big-list")
        .with_enabled(true)
        .with_allowlist(allow_many)
        .with_blocklist(block_many);
    let plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(
        FeatureFlagsConfig::default()
            .with_flag(flag_def)
            .with_gate(RouteFlagGate::new("/gated", "big-list")),
    );
    let mut req_allow: Request = Request::default();
    req_allow.set_path("/gated/v1".to_owned());
    let _: Option<VecDeque<String>> = req_allow.get_mut_headers().insert(
        "x-user-id".to_owned(),
        VecDeque::from(["allow-5".to_owned()]),
    );
    assert!(plugin.evaluate_flag("big-list", &req_allow).get_enabled());
    let mut req_block: Request = Request::default();
    req_block.set_path("/zzzzzz".to_owned());
    let _: Option<VecDeque<String>> = req_block.get_mut_headers().insert(
        "x-user-id".to_owned(),
        VecDeque::from(["block-3".to_owned()]),
    );
    assert!(!plugin.evaluate_flag("big-list", &req_block).get_enabled());
    let mut ctx_zzz: Context = Context::default();
    ctx_zzz.set_request(req_block);
    assert_eq!(
        plugin.handle_request_sync(&mut ctx_zzz),
        Some(Status::Continue)
    );
    assert!(FeatureFlagsPlugin::evaluations_from_context(&ctx_zzz).is_some());
    let root_gate_plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(
        FeatureFlagsConfig::default()
            .with_flag(FlagDefinition::new("root-flag").with_enabled(true))
            .with_gate(RouteFlagGate::new("/", "root-flag")),
    );
    let mut ctx_root_gate: Context = Context::default();
    ctx_root_gate.get_mut_request().set_path("/any".to_owned());
    assert_eq!(
        root_gate_plugin.handle_request_sync(&mut ctx_root_gate),
        Some(Status::Continue)
    );
    let mut large_attrs: HashMap<String, ArcAnySendSync> = HashMap::with_capacity(32);
    let _: Option<ArcAnySendSync> = large_attrs.insert("k".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(&large_attrs, "k").is_some());
    assert!(find_attr_ref(&large_attrs, "miss").is_none());
    assert!(find_attr_slot_mut(&mut large_attrs, "k").is_some());
    assert!(find_attr_slot_mut(&mut large_attrs, "miss").is_none());
    let mut empty_attrs: HashMap<String, ArcAnySendSync> = HashMap::new();
    assert!(find_attr_ref(&empty_attrs, "k").is_none());
    assert!(find_attr_slot_mut(&mut empty_attrs, "k").is_none());
    let custom_weight_plugin: FeatureFlagsPlugin = FeatureFlagsPlugin::new(
        FeatureFlagsConfig::default()
            .with_emit_response_header(true)
            .with_subject_cookie(Some("target".to_owned()))
            .with_flag(
                FlagDefinition::new("single-var")
                    .with_enabled(true)
                    .with_rollout_bps(10_000)
                    .with_variants(vec![FlagVariant::new("only", 10_000)]),
            )
            .with_flag(
                FlagDefinition::new("custom-w")
                    .with_enabled(true)
                    .with_rollout_bps(10_000)
                    .with_variants(vec![FlagVariant::new("a", 40), FlagVariant::new("b", 60)]),
            ),
    );
    let mut tail_req: Request = Request::default();
    let _: Option<VecDeque<String>> = tail_req.get_mut_headers().insert(
        "cookie".to_owned(),
        VecDeque::from(["aaaaaaaaaaaaaaaa=bbb; target=u1".to_owned()]),
    );
    assert_eq!(
        custom_weight_plugin
            .evaluate_flag("single-var", &tail_req)
            .get_variant(),
        "only"
    );
    let cw_eval: FlagEvaluation = custom_weight_plugin.evaluate_flag("custom-w", &tail_req);
    assert!(cw_eval.get_variant() == "a" || cw_eval.get_variant() == "b");
    let mut big_hdr_req: Request = Request::default();
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> = big_hdr_req
            .get_mut_headers()
            .insert(format!("x-pad-{idx}"), VecDeque::from(["v".to_owned()]));
    }
    let _: Option<VecDeque<String>> = big_hdr_req
        .get_mut_headers()
        .insert("x-len9key".to_owned(), VecDeque::from(["z".to_owned()]));
    assert!(get_request_header_back_ref(&big_hdr_req, "x-user-id").is_none());
    let _: Option<VecDeque<String>> = big_hdr_req.get_mut_headers().insert(
        "X-User-Id".to_owned(),
        VecDeque::from(["ci-user".to_owned()]),
    );
    assert_eq!(
        get_request_header_back_ref(&big_hdr_req, "x-user-id"),
        Some("ci-user")
    );
    let _: Option<VecDeque<String>> = big_hdr_req.get_mut_headers().insert(
        "x-user-id".to_owned(),
        VecDeque::from(["exact-user".to_owned()]),
    );
    assert_eq!(
        get_request_header_back_ref(&big_hdr_req, "x-user-id"),
        Some("exact-user")
    );
    let mut ctx_small_resp: Context = Context::default();
    ctx_small_resp.set_request(tail_req.clone());
    let _: Option<VecDeque<String>> = ctx_small_resp
        .get_mut_response()
        .get_mut_headers()
        .insert("x-unrelated".to_owned(), VecDeque::from(["1".to_owned()]));
    let _: Option<VecDeque<String>> = ctx_small_resp.get_mut_response().get_mut_headers().insert(
        "x-same-len-hdr!".to_owned(),
        VecDeque::from(["2".to_owned()]),
    );
    assert_eq!(
        custom_weight_plugin.handle_request_sync(&mut ctx_small_resp),
        Some(Status::Continue)
    );
    custom_weight_plugin.maybe_emit_response_header(&mut ctx_small_resp);
    custom_weight_plugin.maybe_emit_response_header(&mut ctx_small_resp);
    let mut ctx_big_resp: Context = Context::default();
    ctx_big_resp.set_request(tail_req);
    for idx in 0..20usize {
        let _: Option<VecDeque<String>> = ctx_big_resp.get_mut_response().get_mut_headers().insert(
            format!("x-resp-pad-{idx}"),
            VecDeque::from(["v".to_owned()]),
        );
    }
    assert_eq!(
        custom_weight_plugin.handle_request_sync(&mut ctx_big_resp),
        Some(Status::Continue)
    );
    custom_weight_plugin.maybe_emit_response_header(&mut ctx_big_resp);
    custom_weight_plugin.maybe_emit_response_header(&mut ctx_big_resp);
}
