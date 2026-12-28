use super::*;

async fn make_test_stream() -> Stream {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    drop(client);
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    stream
}

fn make_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx
}

fn response_header_value(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.front())
        .cloned()
}

#[test]
fn test_enum_wire_strings_and_error_display() {
    assert_eq!(CoopPolicy::UnsafeNone.as_str(), "unsafe-none");
    assert_eq!(
        CoopPolicy::SameOriginAllowPopups.as_str(),
        "same-origin-allow-popups"
    );
    assert_eq!(CoopPolicy::SameOrigin.as_str(), "same-origin");
    assert_eq!(
        CoopPolicy::NoopenerAllowPopups.as_str(),
        "noopener-allow-popups"
    );
    assert_eq!(CoepPolicy::UnsafeNone.as_str(), "unsafe-none");
    assert_eq!(CoepPolicy::RequireCorp.as_str(), "require-corp");
    assert_eq!(CoepPolicy::Credentialless.as_str(), "credentialless");
    assert_eq!(CorpPolicy::SameSite.as_str(), "same-site");
    assert_eq!(CorpPolicy::SameOrigin.as_str(), "same-origin");
    assert_eq!(CorpPolicy::CrossOrigin.as_str(), "cross-origin");
    let err_path: CrossOriginIsolationError =
        CrossOriginIsolationError::InvalidPath("bad".to_owned());
    assert!(err_path.to_string().contains("bad"));
    let err_ep: CrossOriginIsolationError =
        CrossOriginIsolationError::InvalidReportToEndpoint("bad ep".to_owned());
    assert!(err_ep.to_string().contains("bad ep"));
    let err_dup: CrossOriginIsolationError =
        CrossOriginIsolationError::DuplicateRule("/dup".to_owned());
    assert!(err_dup.to_string().contains("/dup"));
    let err_init: CrossOriginIsolationError = CrossOriginIsolationError::AlreadyInitialized;
    assert!(err_init.to_string().contains("already initialized"));
}

#[test]
fn test_report_to_simd_and_scalar_validation() {
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(""));
    let too_long: String = "a".repeat(MAX_REPORT_TO_ENDPOINT_LEN + 1);
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        &too_long
    ));
    let exact_max: String = "a".repeat(MAX_REPORT_TO_ENDPOINT_LEN);
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        &exact_max
    ));
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        "default-group_01.v2"
    ));
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        "short"
    ));
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789ABCDEF"
    ));
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcde!0123456789abcdef"
    ));
    assert!(CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcdef!#$%&'*+-.^_`|~"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "bad endpoint"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcdef bad"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcde\"tail"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcdef\r\ninjected"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "valid_short;bad"
    ));
    assert!(!CrossOriginIsolationEngine::validate_report_to_endpoint(
        "0123456789abcdef\x7f"
    ));
}

#[test]
fn test_presets_and_policy_builders() {
    let strict: CrossOriginIsolationPolicy =
        CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation);
    assert_eq!(strict.get_coop(), Some(CoopPolicy::SameOrigin));
    assert_eq!(strict.get_coep(), Some(CoepPolicy::RequireCorp));
    assert_eq!(strict.get_corp(), Some(CorpPolicy::SameOrigin));
    assert!(strict.get_origin_agent_cluster());
    let cred: CrossOriginIsolationPolicy = CrossOriginIsolationPolicy::from_preset(
        CrossOriginIsolationPreset::CredentiallessIsolation,
    );
    assert_eq!(cred.get_coop(), Some(CoopPolicy::SameOrigin));
    assert_eq!(cred.get_coep(), Some(CoepPolicy::Credentialless));
    assert_eq!(cred.get_corp(), Some(CorpPolicy::SameOrigin));
    assert!(cred.get_origin_agent_cluster());
    let audit: CrossOriginIsolationPolicy =
        CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::ReportOnlyAudit)
            .with_report_to("coi-audit-endpoint");
    assert_eq!(audit.get_coop(), None);
    assert_eq!(audit.get_coop_report_only(), Some(CoopPolicy::SameOrigin));
    assert_eq!(audit.get_coep_report_only(), Some(CoepPolicy::RequireCorp));
    let disabled: CrossOriginIsolationPolicy =
        CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled);
    assert_eq!(disabled.get_coop(), None);
    assert_eq!(disabled.get_coep(), None);
    assert_eq!(disabled.get_corp(), None);
    assert!(!disabled.get_origin_agent_cluster());
    let custom: CrossOriginIsolationPolicy = strict
        .with_coop(CoopPolicy::NoopenerAllowPopups)
        .without_coop()
        .with_coep(CoepPolicy::UnsafeNone)
        .without_coep()
        .with_corp(CorpPolicy::CrossOrigin)
        .without_corp()
        .with_origin_agent_cluster(false)
        .with_coop_report_only(CoopPolicy::SameOriginAllowPopups)
        .with_coep_report_only(CoepPolicy::Credentialless)
        .with_only_on_html(true);
    assert_eq!(custom.get_coop(), None);
    assert_eq!(custom.get_coep(), None);
    assert_eq!(custom.get_corp(), None);
    assert!(!custom.get_origin_agent_cluster());
    assert!(custom.get_only_on_html());
}

#[test]
fn test_config_validation_errors() {
    let invalid_report_to: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_default_policy(
            CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
                .with_report_to("bad\"endpoint"),
        );
    assert!(matches!(
        CrossOriginIsolationEngine::compile(invalid_report_to),
        Err(CrossOriginIsolationError::InvalidReportToEndpoint(_))
    ));
    for bad_path in ["", "no-slash", "/bad path", "/bad\x7f", "/bad\r\n"] {
        let cfg: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
            .with_exact_rule(bad_path, CrossOriginIsolationPolicy::default());
        assert!(matches!(
            CrossOriginIsolationEngine::compile(cfg),
            Err(CrossOriginIsolationError::InvalidPath(_))
        ));
    }
    let bad_rule_ep: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_prefix_rule(
            "/app",
            CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
                .with_report_to("bad space"),
        );
    assert!(matches!(
        CrossOriginIsolationEngine::compile(bad_rule_ep),
        Err(CrossOriginIsolationError::InvalidReportToEndpoint(_))
    ));
    let dup_exact: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_exact_rule("/exact", CrossOriginIsolationPolicy::default())
        .with_exact_rule("/exact/", CrossOriginIsolationPolicy::default());
    assert!(matches!(
        CrossOriginIsolationEngine::compile(dup_exact),
        Err(CrossOriginIsolationError::DuplicateRule(_))
    ));
    let dup_prefix: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_prefix_rule("/api", CrossOriginIsolationPolicy::default())
        .with_prefix_rule("/api/", CrossOriginIsolationPolicy::default());
    assert!(matches!(
        CrossOriginIsolationEngine::compile(dup_prefix),
        Err(CrossOriginIsolationError::DuplicateRule(_))
    ));
}

#[test]
fn test_path_matching_exact_prefix_root_and_trailing_slashes() {
    let cfg: CrossOriginIsolationConfig =
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::Disabled)
            .with_prefix_rule(
                "/",
                CrossOriginIsolationPolicy::default().with_corp(CorpPolicy::SameSite),
            )
            .with_prefix_rule(
                "/app",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                ),
            )
            .with_prefix_rule(
                "/app/embed",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::CredentiallessIsolation,
                ),
            )
            .with_exact_rule(
                "/app/embed/popup",
                CrossOriginIsolationPolicy::default()
                    .with_coop(CoopPolicy::SameOriginAllowPopups)
                    .with_corp(CorpPolicy::CrossOrigin),
            );
    let engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(cfg).unwrap();
    let d_exact: CrossOriginIsolationDecision = engine.resolve_path("/app/embed/popup/");
    assert!(d_exact.get_matched_override());
    assert!(!d_exact.get_is_cross_origin_isolated());
    assert_eq!(
        d_exact.try_get_coop_header().as_deref(),
        Some("same-origin-allow-popups")
    );
    assert_eq!(
        d_exact.try_get_corp_header().as_deref(),
        Some("cross-origin")
    );
    let d_long_prefix: CrossOriginIsolationDecision = engine.resolve_path("/app/embed/canvas");
    assert!(d_long_prefix.get_is_cross_origin_isolated());
    assert_eq!(
        d_long_prefix.try_get_coep_header().as_deref(),
        Some("credentialless")
    );
    let d_app_exact: CrossOriginIsolationDecision = engine.resolve_path("/app");
    assert!(d_app_exact.get_is_cross_origin_isolated());
    assert_eq!(
        d_app_exact.try_get_coep_header().as_deref(),
        Some("require-corp")
    );
    let d_sibling: CrossOriginIsolationDecision = engine.resolve_path("/apple");
    assert!(!d_sibling.get_is_cross_origin_isolated());
    assert_eq!(
        d_sibling.try_get_corp_header().as_deref(),
        Some("same-site")
    );
    let d_short: CrossOriginIsolationDecision = engine.resolve_path("/a");
    assert_eq!(d_short.try_get_corp_header().as_deref(), Some("same-site"));
    let d_other_long: CrossOriginIsolationDecision = engine.resolve_path("/other/long/path");
    assert_eq!(
        d_other_long.try_get_corp_header().as_deref(),
        Some("same-site")
    );
    let d_root: CrossOriginIsolationDecision = engine.resolve_path("/");
    assert_eq!(d_root.try_get_corp_header().as_deref(), Some("same-site"));
    let d_slashes: CrossOriginIsolationDecision = engine.resolve_path("///");
    assert_eq!(
        d_slashes.try_get_corp_header().as_deref(),
        Some("same-site")
    );
    let no_rules_engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::StrictSabIsolation),
    )
    .unwrap();
    let d_default: CrossOriginIsolationDecision = no_rules_engine.resolve_path("/anything");
    assert!(!d_default.get_matched_override());
    assert!(d_default.get_is_cross_origin_isolated());
    let prefix_only_engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::Disabled)
            .with_prefix_rule(
                "/isolated",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                ),
            ),
    )
    .unwrap();
    assert!(
        !prefix_only_engine
            .resolve_path("/other")
            .get_matched_override()
    );
    let exact_only_engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::Disabled)
            .with_exact_rule(
                "/only-here",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                ),
            ),
    )
    .unwrap();
    assert!(
        !exact_only_engine
            .resolve_path("/other")
            .get_matched_override()
    );
    assert!(
        exact_only_engine
            .resolve_path("/only-here")
            .get_matched_override()
    );
}

#[test]
fn test_header_injection_report_only_only_on_html_skip_if_present_and_slot_reuse() {
    let cfg: CrossOriginIsolationConfig =
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::Disabled)
            .with_skip_if_present(true)
            .with_exact_rule(
                "/full",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                )
                .with_coop_report_only(CoopPolicy::SameOrigin)
                .with_coep_report_only(CoepPolicy::Credentialless)
                .with_report_to("coi-main"),
            )
            .with_exact_rule(
                "/html-only",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                )
                .with_only_on_html(true),
            )
            .with_exact_rule(
                "/corp-only",
                CrossOriginIsolationPolicy::default().with_corp(CorpPolicy::CrossOrigin),
            );
    let engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(cfg).unwrap();
    let mut ctx_disabled: Context = make_ctx("/unmatched");
    assert!(!engine.evaluate_request(&mut ctx_disabled));
    assert_eq!(engine.apply_response(&mut ctx_disabled), 0);
    let mut ctx_full: Context = make_ctx("/full");
    assert!(engine.evaluate_request(&mut ctx_full));
    assert!(engine.evaluate_request(&mut ctx_full));
    let decision: CrossOriginIsolationDecision =
        CrossOriginIsolationPlugin::get_decision_with_engine(&ctx_full, &engine).unwrap();
    assert!(decision.get_is_cross_origin_isolated());
    assert!(decision.get_origin_agent_cluster());
    assert_eq!(
        decision.try_get_coop_header().as_deref(),
        Some("same-origin; report-to=\"coi-main\"")
    );
    assert_eq!(
        decision.try_get_coep_header().as_deref(),
        Some("require-corp; report-to=\"coi-main\"")
    );
    assert_eq!(
        decision.try_get_coop_report_only_header().as_deref(),
        Some("same-origin; report-to=\"coi-main\"")
    );
    assert_eq!(
        decision.try_get_coep_report_only_header().as_deref(),
        Some("credentialless; report-to=\"coi-main\"")
    );
    ctx_full
        .get_mut_response()
        .set_header(HEADER_COOP, "unsafe-none");
    let written: usize = engine.apply_response(&mut ctx_full);
    assert_eq!(written, 5);
    assert_eq!(
        response_header_value(&ctx_full, HEADER_COOP).as_deref(),
        Some("unsafe-none")
    );
    assert_eq!(
        response_header_value(&ctx_full, HEADER_COEP).as_deref(),
        Some("require-corp; report-to=\"coi-main\"")
    );
    assert_eq!(
        response_header_value(&ctx_full, HEADER_CORP).as_deref(),
        Some("same-origin")
    );
    assert_eq!(
        response_header_value(&ctx_full, HEADER_ORIGIN_AGENT_CLUSTER).as_deref(),
        Some("?1")
    );
    assert_eq!(
        response_header_value(&ctx_full, HEADER_COOP_REPORT_ONLY).as_deref(),
        Some("same-origin; report-to=\"coi-main\"")
    );
    assert_eq!(
        response_header_value(&ctx_full, HEADER_COEP_REPORT_ONLY).as_deref(),
        Some("credentialless; report-to=\"coi-main\"")
    );
    let mut ctx_non_html: Context = make_ctx("/html-only");
    ctx_non_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json");
    assert_eq!(engine.apply_response(&mut ctx_non_html), 1);
    assert_eq!(
        response_header_value(&ctx_non_html, HEADER_CORP).as_deref(),
        Some("same-origin")
    );
    assert_eq!(response_header_value(&ctx_non_html, HEADER_COOP), None);
    let mut ctx_no_ct: Context = make_ctx("/html-only");
    assert_eq!(engine.apply_response(&mut ctx_no_ct), 1);
    let mut ctx_empty_ct: Context = make_ctx("/html-only");
    ctx_empty_ct
        .get_mut_response()
        .get_mut_headers()
        .insert(CONTENT_TYPE.to_owned(), VecDeque::new());
    assert_eq!(engine.apply_response(&mut ctx_empty_ct), 1);
    let mut ctx_html: Context = make_ctx("/html-only");
    ctx_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, " \tTEXT/HTML; charset=utf-8");
    assert_eq!(engine.apply_response(&mut ctx_html), 4);
    let mut ctx_xhtml: Context = make_ctx("/html-only");
    ctx_xhtml
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/xhtml+xml; charset=utf-8");
    assert_eq!(engine.apply_response(&mut ctx_xhtml), 4);
    let mut ctx_xhtml_bad: Context = make_ctx("/html-only");
    ctx_xhtml_bad
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/xhtml+xml-custom");
    assert_eq!(engine.apply_response(&mut ctx_xhtml_bad), 1);
    let mut ctx_blank_ct: Context = make_ctx("/html-only");
    ctx_blank_ct
        .get_mut_response()
        .set_header(CONTENT_TYPE, "   ");
    assert_eq!(engine.apply_response(&mut ctx_blank_ct), 1);
    let mut ctx_long_non_html: Context = make_ctx("/html-only");
    ctx_long_non_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/octet-stream");
    assert_eq!(engine.apply_response(&mut ctx_long_non_html), 1);
    let mut ctx_html_prefix_trap: Context = make_ctx("/html-only");
    ctx_html_prefix_trap
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html-custom");
    assert_eq!(engine.apply_response(&mut ctx_html_prefix_trap), 1);
    let mut ctx_corp_only: Context = make_ctx("/corp-only");
    assert_eq!(engine.apply_response(&mut ctx_corp_only), 1);
    let snap: CrossOriginIsolationMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_requests_evaluated(), 3);
    assert!(snap.get_responses_processed() >= 8);
    assert!(snap.get_coop_injected() >= 2);
    assert!(snap.get_coep_injected() >= 3);
    assert!(snap.get_corp_injected() >= 8);
    assert!(snap.get_oac_injected() >= 3);
    assert_eq!(snap.get_report_only_injected(), 2);
    assert!(snap.get_skipped_non_html() >= 4);
    assert_eq!(snap.get_skipped_present(), 1);
    engine.reset_metrics();
    let zero_snap: CrossOriginIsolationMetricsSnapshot = engine.metrics();
    assert_eq!(zero_snap.get_requests_evaluated(), 0);
    assert_eq!(zero_snap.get_responses_processed(), 0);
}

#[test]
fn test_overwrite_existing_and_empty_header_slot_reuse() {
    let cfg: CrossOriginIsolationConfig =
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
            .with_skip_if_present(false);
    let engine: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(cfg).unwrap();
    let mut ctx: Context = make_ctx("/overwrite");
    ctx.get_mut_response()
        .set_header(HEADER_COOP, "unsafe-none");
    ctx.get_mut_response()
        .get_mut_headers()
        .insert(HEADER_COEP.to_owned(), VecDeque::new());
    let written: usize = engine.apply_response(&mut ctx);
    assert_eq!(written, 4);
    assert_eq!(
        response_header_value(&ctx, HEADER_COOP).as_deref(),
        Some("same-origin")
    );
    assert_eq!(
        response_header_value(&ctx, HEADER_COEP).as_deref(),
        Some("require-corp")
    );
    let cfg_skip: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_skip_if_present(true)
        .with_default_policy(
            CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
                .with_coop_report_only(CoopPolicy::SameOrigin)
                .with_coep_report_only(CoepPolicy::RequireCorp),
        );
    let engine_skip: CrossOriginIsolationEngine =
        CrossOriginIsolationEngine::compile(cfg_skip).unwrap();
    let mut ctx_all_present: Context = make_ctx("/present");
    ctx_all_present
        .get_mut_response()
        .set_header(HEADER_COOP, "x")
        .set_header(HEADER_COEP, "x")
        .set_header(HEADER_CORP, "x")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?0")
        .set_header(HEADER_COOP_REPORT_ONLY, "x")
        .set_header(HEADER_COEP_REPORT_ONLY, "x");
    assert_eq!(engine_skip.apply_response(&mut ctx_all_present), 0);
    assert_eq!(engine_skip.metrics().get_skipped_present(), 6);
    assert!(
        CrossOriginIsolationPlugin::get_decision_with_engine(&ctx_all_present, &engine_skip)
            .is_none()
    );
    let mut ctx_empty_skip: Context = make_ctx("/empty-skip");
    ctx_empty_skip
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_COOP.to_owned(), VecDeque::new());
    assert_eq!(engine_skip.apply_response(&mut ctx_empty_skip), 6);
    let single_fields_cfg: CrossOriginIsolationConfig =
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::Disabled)
            .with_exact_rule(
                "/coep-only",
                CrossOriginIsolationPolicy::default().with_coep(CoepPolicy::Credentialless),
            )
            .with_exact_rule(
                "/coop-ro-only",
                CrossOriginIsolationPolicy::default().with_coop_report_only(CoopPolicy::SameOrigin),
            )
            .with_exact_rule(
                "/coep-ro-only",
                CrossOriginIsolationPolicy::default()
                    .with_coep_report_only(CoepPolicy::RequireCorp),
            )
            .with_exact_rule(
                "/oac-only",
                CrossOriginIsolationPolicy::default().with_origin_agent_cluster(true),
            )
            .with_exact_rule(
                "/coop-only",
                CrossOriginIsolationPolicy::default().with_coop(CoopPolicy::SameOrigin),
            );
    let single_engine: CrossOriginIsolationEngine =
        CrossOriginIsolationEngine::compile(single_fields_cfg).unwrap();
    for path in [
        "/coep-only",
        "/coop-ro-only",
        "/coep-ro-only",
        "/oac-only",
        "/coop-only",
    ] {
        let mut c: Context = make_ctx(path);
        assert_eq!(single_engine.apply_response(&mut c), 1);
    }
}

#[tokio::test]
async fn test_global_plugin_lifecycle_and_hooks() {
    let mut stream: Stream = make_test_stream().await;
    let mut ctx_before: Context = make_ctx("/before-init");
    assert!(!CrossOriginIsolationPlugin::is_initialized());
    assert!(CrossOriginIsolationPlugin::engine().is_none());
    assert!(CrossOriginIsolationPlugin::metrics().is_none());
    assert!(CrossOriginIsolationPlugin::get_decision(&ctx_before).is_none());
    assert_eq!(
        CrossOriginIsolationRequestHook::try_handle_sync(&mut stream, &mut ctx_before),
        Some(Status::Continue)
    );
    assert_eq!(
        CrossOriginIsolationResponseHook::try_handle_sync(&mut stream, &mut ctx_before),
        Some(Status::Continue)
    );
    let cfg: CrossOriginIsolationConfig =
        CrossOriginIsolationConfig::from_preset(CrossOriginIsolationPreset::StrictSabIsolation);
    let engine: CrossOriginIsolationEngine = CrossOriginIsolationPlugin::init(cfg.clone()).unwrap();
    assert!(CrossOriginIsolationPlugin::is_initialized());
    assert!(CrossOriginIsolationPlugin::engine().is_some());
    assert!(matches!(
        CrossOriginIsolationPlugin::init(cfg),
        Err(CrossOriginIsolationError::AlreadyInitialized)
    ));
    let mut ctx: Context = make_ctx("/sab-app");
    let req_hook: CrossOriginIsolationRequestHook =
        CrossOriginIsolationRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: CrossOriginIsolationResponseHook =
        CrossOriginIsolationResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let decision: CrossOriginIsolationDecision =
        CrossOriginIsolationPlugin::get_decision(&ctx).unwrap();
    assert!(decision.get_is_cross_origin_isolated());
    assert_eq!(
        response_header_value(&ctx, HEADER_COOP).as_deref(),
        Some("same-origin")
    );
    assert_eq!(
        response_header_value(&ctx, HEADER_COEP).as_deref(),
        Some("require-corp")
    );
    assert_eq!(
        response_header_value(&ctx, HEADER_CORP).as_deref(),
        Some("same-origin")
    );
    assert_eq!(
        response_header_value(&ctx, HEADER_ORIGIN_AGENT_CLUSTER).as_deref(),
        Some("?1")
    );
    let snap: CrossOriginIsolationMetricsSnapshot = CrossOriginIsolationPlugin::metrics().unwrap();
    assert_eq!(snap.get_requests_evaluated(), 1);
    assert_eq!(snap.get_responses_processed(), 1);
    assert_eq!(engine.metrics().get_coop_injected(), 1);

    let long_cfg: CrossOriginIsolationConfig = CrossOriginIsolationConfig::default()
        .with_prefix_rule(
            "/long-valid-prefix/subpath",
            CrossOriginIsolationPolicy::default().with_report_to("coop-endpoint+v1.0"),
        );
    assert!(CrossOriginIsolationEngine::compile(long_cfg).is_ok());
    assert!(
        CrossOriginIsolationEngine::compile(CrossOriginIsolationConfig::default().with_exact_rule(
            "/bad space/0123456789abcdef",
            CrossOriginIsolationPolicy::default(),
        ))
        .is_err()
    );
    assert!(
        CrossOriginIsolationEngine::compile(CrossOriginIsolationConfig::default().with_exact_rule(
            "/0123456789abcdef/bad space",
            CrossOriginIsolationPolicy::default(),
        ))
        .is_err()
    );
    assert!(is_html_content_type("text/html"));
    assert!(is_html_content_type("text/html ; charset=utf-8"));
    assert!(is_html_content_type("text/html\t; charset=utf-8"));
    assert!(!is_html_content_type("text/htmlx"));
    assert!(is_html_content_type("application/xhtml+xml"));
    assert!(is_html_content_type(
        "application/xhtml+xml ; charset=utf-8"
    ));
    assert!(is_html_content_type(
        "application/xhtml+xml\t; charset=utf-8"
    ));
    assert!(!is_html_content_type("application/xhtml+xmlx"));

    let mut lg_html: ResponseHeaders = ResponseHeaders::default();
    lg_html.reserve(32);
    assert!(!response_is_html(&lg_html));
    let mut dq_h: VecDeque<String> = VecDeque::new();
    dq_h.push_back("text/html".to_owned());
    let _: Option<VecDeque<String>> = lg_html.insert(CONTENT_TYPE.to_owned(), dq_h.clone());
    assert!(response_is_html(&lg_html));
    let mut sm_non_ct: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> = sm_non_ct.insert("x-len12-xxxx".to_owned(), dq_h);
    assert!(!response_is_html(&sm_non_ct));

    let mut skipped: u64 = 0;
    let mut dq_same: VecDeque<String> = VecDeque::new();
    dq_same.push_back("same-origin".to_owned());
    assert!(update_isolation_deque(
        &mut dq_same,
        "same-origin",
        false,
        &mut skipped
    ));
    assert!(update_isolation_deque(
        &mut dq_same,
        "cross-origin",
        false,
        &mut skipped
    ));

    let mut lg_iso: ResponseHeaders = ResponseHeaders::default();
    lg_iso.reserve(32);
    assert!(write_isolation_header(
        &mut lg_iso,
        HEADER_COOP,
        "same-origin",
        false,
        &mut skipped
    ));
    assert!(!write_isolation_header(
        &mut lg_iso,
        HEADER_COOP,
        "same-origin",
        true,
        &mut skipped
    ));

    let mut sm_a: Context = Context::default();
    sm_a.set_attribute("other", 1u8);
    assert!(find_policy_slot(&sm_a).is_none());
    let v1: ArcAnySendSync = Arc::new(1u32);
    let v2: ArcAnySendSync = Arc::new(2u32);
    set_context_attr_reusing_slot(&mut sm_a, ATTR_MAP_KEY_DECISION, &v1);
    set_context_attr_reusing_slot(&mut sm_a, ATTR_MAP_KEY_DECISION, &v1);
    set_context_attr_reusing_slot(&mut sm_a, ATTR_MAP_KEY_DECISION, &v2);

    let mut lg_a: Context = Context::default();
    lg_a.get_mut_attributes().reserve(32);
    lg_a.set_attribute("other", 1u8);
    assert!(find_policy_slot(&lg_a).is_none());
    set_context_attr_reusing_slot(&mut lg_a, ATTR_MAP_KEY_DECISION, &v1);
    assert!(find_policy_slot(&lg_a).is_none());
    set_context_attr_reusing_slot(&mut lg_a, ATTR_MAP_KEY_DECISION, &v2);

    let long_p: String = format!("/{}", "r".repeat(70));
    let full_pol: CrossOriginIsolationPolicy =
        CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
            .with_coop_report_only(CoopPolicy::SameOrigin)
            .with_coep_report_only(CoepPolicy::RequireCorp);
    let route_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(full_pol.clone())
            .with_exact_rule("/", full_pol.clone())
            .with_exact_rule(long_p.clone(), full_pol.clone())
            .with_exact_rule("/ex1", full_pol.clone())
            .with_prefix_rule("/p1", full_pol.clone())
            .with_prefix_rule("/p2", full_pol.clone()),
    )
    .unwrap();
    let mut c_root: Context = make_ctx("/");
    assert!(route_eng.evaluate_request(&mut c_root));
    let mut c_long: Context = make_ctx(&long_p);
    assert!(route_eng.evaluate_request(&mut c_long));
    let mut c_miss: Context = make_ctx("/ex2");
    assert!(route_eng.evaluate_request(&mut c_miss));
    let mut c_short: Context = make_ctx("/a");
    assert!(route_eng.evaluate_request(&mut c_short));

    let mut sm_full_ctx: Context = make_ctx("/x");
    sm_full_ctx
        .get_mut_response()
        .set_header("x-len20-xxxxxxxxxxxx", "v")
        .set_header("x-len26-xxxxxxxxxxxxxxxxxx", "v")
        .set_header("x-len28-xxxxxxxxxxxxxxxxxxxx", "v")
        .set_header("x-len38-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "v")
        .set_header("x-len40-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "v")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?0")
        .set_header(HEADER_COOP, "unsafe-none")
        .set_header(HEADER_CORP, "cross-origin")
        .set_header(HEADER_COEP, "unsafe-none")
        .set_header(HEADER_COOP_REPORT_ONLY, "unsafe-none")
        .set_header(HEADER_COEP_REPORT_ONLY, "unsafe-none");
    assert_eq!(route_eng.apply_response(&mut sm_full_ctx), 6);

    let mut lg_full_ctx: Context = make_ctx("/x");
    lg_full_ctx.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(route_eng.apply_response(&mut lg_full_ctx), 6);

    let skip_full_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(true)
            .with_default_policy(full_pol.clone().with_only_on_html(true)),
    )
    .unwrap();
    let mut sm_non_html: Context = make_ctx("/x");
    sm_non_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?1")
        .set_header(HEADER_COOP, "same-origin")
        .set_header(HEADER_CORP, "same-origin")
        .set_header(HEADER_COEP, "require-corp")
        .set_header(HEADER_COOP_REPORT_ONLY, "same-origin")
        .set_header(HEADER_COEP_REPORT_ONLY, "require-corp");
    assert_eq!(skip_full_eng.apply_response(&mut sm_non_html), 0);

    let mut lg_non_html: Context = make_ctx("/x");
    lg_non_html
        .get_mut_response()
        .set_header(CONTENT_TYPE, "application/json")
        .get_mut_headers()
        .reserve(32);
    assert_eq!(skip_full_eng.apply_response(&mut lg_non_html), 1);

    let mut lg_html_skip: Context = make_ctx("/x");
    lg_html_skip
        .get_mut_response()
        .set_header(CONTENT_TYPE, "text/html")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?1")
        .set_header(HEADER_COOP, "same-origin")
        .set_header(HEADER_CORP, "same-origin")
        .set_header(HEADER_COEP, "require-corp")
        .set_header(HEADER_COOP_REPORT_ONLY, "same-origin")
        .set_header(HEADER_COEP_REPORT_ONLY, "require-corp")
        .get_mut_headers()
        .reserve(32);
    assert_eq!(skip_full_eng.apply_response(&mut lg_html_skip), 0);

    let empty_pol_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_coop_report_only(CoopPolicy::SameOrigin),
            ),
    )
    .unwrap();
    let mut sm_empty_pol: Context = make_ctx("/x");
    sm_empty_pol
        .get_mut_response()
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?1")
        .set_header(HEADER_COOP, "same-origin")
        .set_header(HEADER_CORP, "same-origin")
        .set_header(HEADER_COEP, "require-corp")
        .set_header(HEADER_COOP_REPORT_ONLY, "same-origin")
        .set_header(HEADER_COEP_REPORT_ONLY, "require-corp");
    assert_eq!(empty_pol_eng.apply_response(&mut sm_empty_pol), 1);

    let oac_small_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_origin_agent_cluster(true),
            ),
    )
    .unwrap();
    let mut sm_oac_only: Context = make_ctx("/x");
    sm_oac_only
        .get_mut_response()
        .set_header(HEADER_COOP_REPORT_ONLY, "same-origin");
    assert_eq!(oac_small_eng.apply_response(&mut sm_oac_only), 1);

    let mut lg_no_oac: Context = make_ctx("/x");
    lg_no_oac.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(empty_pol_eng.apply_response(&mut lg_no_oac), 1);

    let corp_only_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_corp(CorpPolicy::SameOrigin),
            ),
    )
    .unwrap();
    let mut lg_corp_only: Context = make_ctx("/x");
    lg_corp_only
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(corp_only_eng.apply_response(&mut lg_corp_only), 1);

    let oac_only_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_origin_agent_cluster(true),
            ),
    )
    .unwrap();
    let mut lg_oac_only: Context = make_ctx("/x");
    lg_oac_only.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(oac_only_eng.apply_response(&mut lg_oac_only), 1);

    assert!(
        CrossOriginIsolationPlugin::init(
            CrossOriginIsolationConfig::default()
                .with_exact_rule("bad", CrossOriginIsolationPolicy::default())
        )
        .is_err()
    );

    let full_all_pol: CrossOriginIsolationPolicy =
        CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::StrictSabIsolation)
            .with_coop_report_only(CoopPolicy::SameOrigin)
            .with_coep_report_only(CoepPolicy::RequireCorp);
    let override_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(full_all_pol.clone())
            .with_exact_rule("/ov-all", full_all_pol.clone())
            .with_exact_rule(
                "/ov-corp",
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_corp(CorpPolicy::SameOrigin),
            )
            .with_exact_rule(
                "/ov-html-no-corp",
                CrossOriginIsolationPolicy::from_preset(CrossOriginIsolationPreset::Disabled)
                    .with_coop(CoopPolicy::SameOrigin)
                    .with_only_on_html(true),
            )
            .with_exact_rule(
                "/ov-html-corp",
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                )
                .with_only_on_html(true),
            ),
    )
    .unwrap();
    let mut c_def_empty: Context = make_ctx("/def");
    assert_eq!(override_eng.apply_response(&mut c_def_empty), 6);
    c_def_empty.get_mut_response().get_mut_headers().clear();
    assert_eq!(override_eng.apply_response(&mut c_def_empty), 6);
    c_def_empty.get_mut_response().get_mut_headers().clear();
    c_def_empty.get_mut_response().set_header("x-seed", "1");
    assert_eq!(override_eng.apply_response(&mut c_def_empty), 6);
    assert!(override_eng.metrics().get_report_only_injected() >= 2);
    let mut c_ov_all: Context = make_ctx("/ov-all");
    assert_eq!(override_eng.apply_response(&mut c_ov_all), 6);
    let mut c_ov_corp: Context = make_ctx("/ov-corp");
    assert_eq!(override_eng.apply_response(&mut c_ov_corp), 1);
    let mut c_ov_html_nc: Context = make_ctx("/ov-html-no-corp");
    assert_eq!(override_eng.apply_response(&mut c_ov_html_nc), 0);
    let mut c_ov_html_c: Context = make_ctx("/ov-html-corp");
    assert_eq!(override_eng.apply_response(&mut c_ov_html_c), 1);

    let mut c_ov_ne_seed: Context = make_ctx("/ov-all");
    c_ov_ne_seed.get_mut_response().set_header("x-seed", "1");
    assert_eq!(override_eng.apply_response(&mut c_ov_ne_seed), 6);
    let mut c_ov_ne_partial: Context = make_ctx("/ov-all");
    c_ov_ne_partial
        .get_mut_response()
        .set_header(HEADER_COOP, "same-origin");
    assert_eq!(override_eng.apply_response(&mut c_ov_ne_partial), 6);
    let mut c_ov_html_ne: Context = make_ctx("/ov-html-corp");
    c_ov_html_ne.get_mut_response().set_header("x-seed", "1");
    assert_eq!(override_eng.apply_response(&mut c_ov_html_ne), 1);
    let mut c_ov_html_ne_corp: Context = make_ctx("/ov-html-corp");
    c_ov_html_ne_corp
        .get_mut_response()
        .set_header(HEADER_CORP, "same-origin");
    assert_eq!(override_eng.apply_response(&mut c_ov_html_ne_corp), 1);

    let mut c_def_ne_partial: Context = make_ctx("/def");
    c_def_ne_partial
        .get_mut_response()
        .set_header(HEADER_COOP, "same-origin");
    assert_eq!(override_eng.apply_response(&mut c_def_ne_partial), 6);
    let def_html_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(false)
            .with_default_policy(
                CrossOriginIsolationPolicy::from_preset(
                    CrossOriginIsolationPreset::StrictSabIsolation,
                )
                .with_only_on_html(true),
            ),
    )
    .unwrap();
    let mut c_def_html_corp: Context = make_ctx("/def");
    c_def_html_corp
        .get_mut_response()
        .set_header(HEADER_CORP, "same-origin");
    assert_eq!(def_html_eng.apply_response(&mut c_def_html_corp), 1);

    let mut lg_full_ne: Context = make_ctx("/def");
    lg_full_ne.get_mut_response().set_header("x-seed", "1");
    lg_full_ne.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(override_eng.apply_response(&mut lg_full_ne), 6);
    let mut lg_html_skip: Context = make_ctx("/ov-html-corp");
    lg_html_skip.get_mut_response().set_header("x-seed", "1");
    lg_html_skip
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(override_eng.apply_response(&mut lg_html_skip), 1);
    let mut lg_no_docs: Context = make_ctx("/ov-corp");
    lg_no_docs.get_mut_response().set_header("x-seed", "1");
    lg_no_docs.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(override_eng.apply_response(&mut lg_no_docs), 1);
    let mut lg_empty_pol_ne: Context = make_ctx("/x");
    lg_empty_pol_ne.get_mut_response().set_header("x-seed", "1");
    lg_empty_pol_ne
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(empty_pol_eng.apply_response(&mut lg_empty_pol_ne), 1);
    let mut lg_oac_only_ne: Context = make_ctx("/x");
    lg_oac_only_ne.get_mut_response().set_header("x-seed", "1");
    lg_oac_only_ne
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(oac_only_eng.apply_response(&mut lg_oac_only_ne), 1);
    assert!(empty_pol_eng.metrics().get_report_only_injected() >= 1);
    assert!(corp_only_eng.metrics().get_corp_injected() >= 1);
    assert!(oac_only_eng.metrics().get_oac_injected() >= 1);

    let mut c_corp_only_seed: Context = make_ctx("/x");
    c_corp_only_seed
        .get_mut_response()
        .set_header("x-seed", "1");
    assert_eq!(corp_only_eng.apply_response(&mut c_corp_only_seed), 1);
    let mut c_corp_only_existing: Context = make_ctx("/x");
    c_corp_only_existing
        .get_mut_response()
        .set_header(HEADER_CORP, "same-origin");
    assert_eq!(corp_only_eng.apply_response(&mut c_corp_only_existing), 1);
    let mut c_def_with_coep: Context = make_ctx("/def");
    c_def_with_coep
        .get_mut_response()
        .set_header(HEADER_COEP, "require-corp");
    assert_eq!(override_eng.apply_response(&mut c_def_with_coep), 6);
    let mut c_no_oac_partial: Context = make_ctx("/x");
    c_no_oac_partial
        .get_mut_response()
        .set_header(HEADER_COOP, "same-origin");
    assert_eq!(empty_pol_eng.apply_response(&mut c_no_oac_partial), 1);

    let skip_all_eng: CrossOriginIsolationEngine = CrossOriginIsolationEngine::compile(
        CrossOriginIsolationConfig::default()
            .with_skip_if_present(true)
            .with_default_policy(full_all_pol),
    )
    .unwrap();
    let mut lg_skip_all: Context = make_ctx("/def");
    lg_skip_all
        .get_mut_response()
        .set_header(HEADER_CORP, "same-origin")
        .set_header(HEADER_COOP, "same-origin")
        .set_header(HEADER_COEP, "require-corp")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?1")
        .set_header(HEADER_COOP_REPORT_ONLY, "same-origin")
        .set_header(HEADER_COEP_REPORT_ONLY, "require-corp");
    lg_skip_all.get_mut_response().get_mut_headers().reserve(32);
    assert_eq!(skip_all_eng.apply_response(&mut lg_skip_all), 0);

    let mut sm_skip_partial: Context = make_ctx("/def");
    sm_skip_partial
        .get_mut_response()
        .set_header(HEADER_CORP, "same-origin");
    assert_eq!(skip_all_eng.apply_response(&mut sm_skip_partial), 5);
    assert!(skip_all_eng.metrics().get_skipped_present() >= 1);
    skip_all_eng.reset_metrics();
    assert_eq!(skip_all_eng.metrics().get_responses_processed(), 0);
}
