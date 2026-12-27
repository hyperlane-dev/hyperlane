use super::*;

#[derive(Debug)]
struct DummyTransport;

impl AsyncRead for DummyTransport {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DummyTransport {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut task::Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut task::Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl Transport for DummyTransport {
    fn peer_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44321))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080))
    }
}

fn make_stream() -> Stream {
    Stream::from_transport(DummyTransport, RequestConfig::default(), false)
}

fn make_ctx(path: &str) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx
}

fn header_val(ctx: &Context, name: &str) -> Option<String> {
    ctx.get_response()
        .get_headers()
        .get(name)
        .and_then(|vals: &VecDeque<String>| vals.back().cloned())
}

#[test]
fn presets_and_enum_values_cover_all_variants() {
    assert_eq!(DnsPrefetchMode::Off.as_str(), VALUE_DNS_PREFETCH_OFF);
    assert_eq!(DnsPrefetchMode::On.as_str(), VALUE_DNS_PREFETCH_ON);
    assert_eq!(CrossDomainPolicy::None.as_str(), VALUE_CROSS_DOMAIN_NONE);
    assert_eq!(
        CrossDomainPolicy::MasterOnly.as_str(),
        VALUE_CROSS_DOMAIN_MASTER_ONLY
    );
    assert_eq!(
        CrossDomainPolicy::ByContentType.as_str(),
        VALUE_CROSS_DOMAIN_BY_CONTENT_TYPE
    );
    assert_eq!(
        CrossDomainPolicy::ByFtpFilename.as_str(),
        VALUE_CROSS_DOMAIN_BY_FTP_FILENAME
    );
    assert_eq!(CrossDomainPolicy::All.as_str(), VALUE_CROSS_DOMAIN_ALL);
    assert_eq!(
        CrossDomainPolicy::ByContentOnly.as_str(),
        VALUE_CROSS_DOMAIN_BY_CONTENT_ONLY
    );
    let strict: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::StrictPrivacy);
    assert_eq!(strict, DnsPrefetchControlConfig::default());
    assert!(strict.get_enabled());
    assert_eq!(strict.get_default_profile_name(), PROFILE_STRICT_PRIVACY);
    assert_eq!(
        strict.get_default_policy().get_dns_prefetch(),
        Some(DnsPrefetchMode::Off)
    );
    assert_eq!(
        strict.get_default_policy().get_cross_domain_policy(),
        Some(CrossDomainPolicy::None)
    );
    assert!(strict.get_default_policy().get_enable_download_options());
    assert!(!strict.get_default_policy().get_enable_nosniff());
    assert!(
        !strict
            .get_default_policy()
            .get_enable_origin_agent_cluster()
    );
    assert!(!strict.get_default_policy().get_html_only());
    assert!(!strict.get_default_policy().get_overwrite_existing());
    let perf: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::PerformancePrefetch);
    assert_eq!(
        perf.get_default_policy().get_dns_prefetch(),
        Some(DnsPrefetchMode::On)
    );
    assert_eq!(
        perf.get_default_profile_name(),
        PROFILE_PERFORMANCE_PREFETCH
    );
    let full: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle);
    assert!(full.get_default_policy().get_enable_nosniff());
    assert!(full.get_default_policy().get_enable_origin_agent_cluster());
    assert!(full.get_default_policy().get_overwrite_existing());
    assert_eq!(
        full.get_default_profile_name(),
        PROFILE_ENTERPRISE_FULL_BUNDLE
    );
    let min_off: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff);
    assert_eq!(
        min_off.get_default_policy().get_dns_prefetch(),
        Some(DnsPrefetchMode::Off)
    );
    assert_eq!(min_off.get_default_policy().get_cross_domain_policy(), None);
    assert!(!min_off.get_default_policy().get_enable_download_options());
    assert_eq!(min_off.get_default_profile_name(), PROFILE_MINIMAL_OFF);
    let disabled: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::Disabled);
    assert!(!disabled.get_enabled());
    assert!(disabled.get_default_policy().get_bypass());
    assert!(!disabled.get_default_policy().has_any_header());
    assert_eq!(disabled.get_default_profile_name(), PROFILE_DISABLED);
    let mut empty_policy: DnsPrefetchControlPolicy =
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff);
    empty_policy.set_dns_prefetch(None);
    assert!(!empty_policy.has_any_header());
    empty_policy.set_cross_domain_policy(Some(CrossDomainPolicy::All));
    assert!(empty_policy.has_any_header());
    empty_policy.set_cross_domain_policy(None);
    empty_policy.set_enable_download_options(true);
    assert!(empty_policy.has_any_header());
    empty_policy.set_enable_download_options(false);
    empty_policy.set_enable_nosniff(true);
    assert!(empty_policy.has_any_header());
    empty_policy.set_enable_nosniff(false);
    empty_policy.set_enable_origin_agent_cluster(true);
    assert!(empty_policy.has_any_header());
    let summary_def: DnsPrefetchControlSummary = DnsPrefetchControlSummary::default();
    assert_eq!(
        summary_def.get_policy(),
        DnsPrefetchControlPolicy::default()
    );
    assert!(!summary_def.get_bypassed());
    assert!(!summary_def.get_matched_rule());
    assert!(!summary_def.get_skipped_non_html());
    assert_eq!(summary_def.get_headers_stamped(), 0);
}

#[test]
fn config_validation_and_error_display() {
    let bad_empty: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_path("")
            .build();
    assert_eq!(
        bad_empty.unwrap_err(),
        DnsPrefetchControlError::InvalidPathRule(String::new())
    );
    let bad_no_slash: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_prefix("assets")
            .build();
    let err_path: DnsPrefetchControlError = bad_no_slash.unwrap_err();
    assert!(err_path.to_string().contains("assets"));
    let bad_space: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_path("/bad path")
            .build();
    assert!(bad_space.is_err());
    let bad_del: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_path("/bad\x7f")
            .build();
    assert!(bad_del.is_err());
    let bad_query: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_path("/bad?q=1")
            .build();
    assert!(bad_query.is_err());
    let bad_hash: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_excluded_path("/bad#frag")
            .build();
    assert!(bad_hash.is_err());
    let bad_rule_path: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_path_rule(DnsPrefetchControlPathRule::exact(
                "no-leading",
                DnsPrefetchControlPolicy::default(),
            ))
            .build();
    assert!(bad_rule_path.is_err());
    let bad_prof_empty: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .with_default_profile_name("")
            .build();
    let err_prof: DnsPrefetchControlError = bad_prof_empty.unwrap_err();
    assert!(err_prof.to_string().contains(ERR_INVALID_PROFILE_LABEL));
    let bad_prof_char: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .with_default_profile_name("bad label")
            .build();
    assert!(bad_prof_char.is_err());
    let bad_rule_prof: Result<DnsPrefetchControlEngine, DnsPrefetchControlError> =
        DnsPrefetchControlConfig::default()
            .add_path_rule(
                DnsPrefetchControlPathRule::prefix("/auth", DnsPrefetchControlPolicy::default())
                    .with_profile_name("bad\r\n"),
            )
            .build();
    assert!(bad_rule_prof.is_err());
    assert_eq!(
        DnsPrefetchControlError::AlreadyInitialized.to_string(),
        ERR_ALREADY_INITIALIZED
    );
}

#[test]
fn builders_full_bundle_stamping_and_overwrite_semantics() {
    let cfg: DnsPrefetchControlConfig =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff)
            .with_dns_prefetch(Some(DnsPrefetchMode::On))
            .with_cross_domain_policy(Some(CrossDomainPolicy::MasterOnly))
            .with_download_options(true)
            .with_nosniff(true)
            .with_origin_agent_cluster(true)
            .with_html_only(false)
            .with_overwrite_existing(false)
            .with_emit_profile_header(true)
            .with_default_profile_name("custom-bundle");
    let engine: DnsPrefetchControlEngine = cfg.build().unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains(ENGINE_DEBUG_NAME));
    assert!(dbg.contains("custom-bundle"));
    let mut ctx: Context = make_ctx("/dashboard");
    assert_eq!(engine.evaluate_request(&mut ctx), Status::Continue);
    let stamped: u8 = engine.apply_response(&mut ctx);
    assert_eq!(stamped, 6);
    assert_eq!(
        header_val(&ctx, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("on")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES).as_deref(),
        Some("master-only")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_DOWNLOAD_OPTIONS).as_deref(),
        Some("noopen")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some("nosniff")
    );
    assert_eq!(
        header_val(&ctx, HEADER_ORIGIN_AGENT_CLUSTER).as_deref(),
        Some("?1")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some("custom-bundle")
    );
    let summary: DnsPrefetchControlSummary = DnsPrefetchControlPlugin::get_summary(&ctx).unwrap();
    assert_eq!(summary.get_headers_stamped(), 6);
    assert!(!summary.get_skipped_non_html());
    let mut ctx_preserve: Context = make_ctx("/dashboard");
    ctx_preserve
        .get_mut_response()
        .set_header(HEADER_X_DNS_PREFETCH_CONTROL, "off")
        .set_header(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES, "all")
        .set_header(HEADER_X_DOWNLOAD_OPTIONS, "custom")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "custom")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?0")
        .set_header(HEADER_X_HARDENING_PROFILE, "manual");
    let mut empty_vals: VecDeque<String> = VecDeque::new();
    empty_vals.clear();
    let _: Option<VecDeque<String>> = ctx_preserve
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty-ignored".to_owned(), empty_vals);
    ctx_preserve
        .get_mut_response()
        .set_header("x-unrelated-header", "1");
    let preserved_stamped: u8 = engine.apply_response(&mut ctx_preserve);
    assert_eq!(preserved_stamped, 0);
    assert_eq!(
        header_val(&ctx_preserve, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("off")
    );
    let snap: DnsPrefetchControlMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_responses_checked(), 2);
    assert_eq!(snap.get_responses_stamped(), 1);
    assert_eq!(snap.get_dns_prefetch_written(), 1);
    assert_eq!(snap.get_cross_domain_written(), 1);
    assert_eq!(snap.get_download_options_written(), 1);
    assert_eq!(snap.get_nosniff_written(), 1);
    assert_eq!(snap.get_origin_agent_cluster_written(), 1);
    assert_eq!(snap.get_profile_header_written(), 1);
    assert_eq!(snap.get_existing_headers_preserved(), 6);
    engine.reset_metrics();
    assert_eq!(
        engine.metrics(),
        DnsPrefetchControlMetricsSnapshot::default()
    );
}

#[test]
fn overwrite_existing_and_large_header_map_paths() {
    let overwrite_engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_emit_profile_header(true)
            .build()
            .unwrap();
    let mut ctx: Context = make_ctx("/overwrite");
    ctx.get_mut_response()
        .set_header(HEADER_X_DNS_PREFETCH_CONTROL, "on")
        .set_header(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES, "all")
        .set_header(HEADER_X_DOWNLOAD_OPTIONS, "noopen");
    let count: u8 = overwrite_engine.apply_response(&mut ctx);
    assert_eq!(count, 6);
    assert_eq!(
        header_val(&ctx, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("off")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES).as_deref(),
        Some("none")
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_DOWNLOAD_OPTIONS).as_deref(),
        Some("noopen")
    );
    let preserve_engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_overwrite_existing(false)
            .with_html_only(true)
            .with_emit_profile_header(true)
            .build()
            .unwrap();
    let mut large_ctx: Context = make_ctx("/large");
    large_ctx
        .get_mut_response()
        .set_header("content-type", "text/html; charset=utf-8")
        .set_header(HEADER_X_DNS_PREFETCH_CONTROL, "on")
        .set_header(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES, "all")
        .set_header(HEADER_X_DOWNLOAD_OPTIONS, "keep")
        .set_header(HEADER_X_CONTENT_TYPE_OPTIONS, "keep")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?0")
        .set_header(HEADER_X_HARDENING_PROFILE, "keep");
    for idx in 0..14usize {
        large_ctx
            .get_mut_response()
            .set_header(format!("x-extra-{idx}"), "v");
    }
    assert_eq!(preserve_engine.apply_response(&mut large_ctx), 0);
    assert_eq!(
        preserve_engine.metrics().get_existing_headers_preserved(),
        6
    );
    let mut large_fresh: Context = make_ctx("/large2");
    large_fresh
        .get_mut_response()
        .set_header("content-type", "application/xhtml+xml; charset=utf-8");
    for idx in 0..18usize {
        large_fresh
            .get_mut_response()
            .set_header(format!("x-extra-{idx}"), "v");
    }
    assert_eq!(preserve_engine.apply_response(&mut large_fresh), 6);
    let mut large_no_ct: Context = make_ctx("/large3");
    for idx in 0..18usize {
        large_no_ct
            .get_mut_response()
            .set_header(format!("x-extra-{idx}"), "v");
    }
    assert_eq!(preserve_engine.apply_response(&mut large_no_ct), 0);
    assert_eq!(
        preserve_engine.metrics().get_responses_skipped_non_html(),
        1
    );
    let mut large_empty_ct: Context = make_ctx("/large4");
    let _: Option<VecDeque<String>> = large_empty_ct
        .get_mut_response()
        .get_mut_headers()
        .insert("content-type".to_owned(), VecDeque::new());
    for idx in 0..18usize {
        large_empty_ct
            .get_mut_response()
            .set_header(format!("x-extra-{idx}"), "v");
    }
    assert_eq!(preserve_engine.apply_response(&mut large_empty_ct), 0);
}

#[test]
fn html_only_packed_u64_and_xhtml_matching() {
    assert!(is_html_content_type(b"text/html"));
    assert!(is_html_content_type(b"TEXT/HTML"));
    assert!(is_html_content_type(b"  Text/Html; charset=utf-8"));
    assert!(is_html_content_type(b"text/html "));
    assert!(is_html_content_type(b"text/html\t; charset=utf-8"));
    assert!(!is_html_content_type(b"text/htmlx"));
    assert!(!is_html_content_type(b"text/htmx"));
    assert!(!is_html_content_type(b"text/plain"));
    assert!(!is_html_content_type(b"short"));
    assert!(is_html_content_type(b"application/xhtml+xml"));
    assert!(is_html_content_type(
        b"Application/XHTML+XML; charset=utf-8"
    ));
    assert!(is_html_content_type(b"application/xhtml+xml "));
    assert!(is_html_content_type(b"application/xhtml+xml\t"));
    assert!(!is_html_content_type(b"application/xhtml+xml2"));
    assert!(!is_html_content_type(b"application/octet-stream"));
    assert!(!is_html_content_type(b"application/json"));
    let engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::StrictPrivacy)
            .with_html_only(true)
            .build()
            .unwrap();
    let mut json_ctx: Context = make_ctx("/api/data");
    json_ctx
        .get_mut_response()
        .set_header("content-type", "application/json");
    let _: Status = engine.evaluate_request(&mut json_ctx);
    assert_eq!(engine.apply_response(&mut json_ctx), 0);
    assert!(
        DnsPrefetchControlPlugin::get_summary(&json_ctx)
            .unwrap()
            .get_skipped_non_html()
    );
    let mut html_ctx: Context = make_ctx("/page");
    html_ctx
        .get_mut_response()
        .set_header("Content-Type", "Text/Html; charset=utf-8");
    let _: Status = engine.evaluate_request(&mut html_ctx);
    assert_eq!(engine.apply_response(&mut html_ctx), 3);
    assert!(
        !DnsPrefetchControlPlugin::get_summary(&html_ctx)
            .unwrap()
            .get_skipped_non_html()
    );
    let mut overwrite_html_ctx: Context = make_ctx("/page2");
    overwrite_html_ctx
        .get_mut_response()
        .set_header("content-type", "text/html");
    let overwrite_html_engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_html_only(true)
            .build()
            .unwrap();
    assert_eq!(
        overwrite_html_engine.apply_response(&mut overwrite_html_ctx),
        5
    );
}

#[test]
fn exclusions_path_rules_and_256bit_prefilter_masks() {
    let assets_policy: DnsPrefetchControlPolicy =
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::PerformancePrefetch);
    let auth_policy: DnsPrefetchControlPolicy =
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle);
    let engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::StrictPrivacy)
            .with_emit_profile_header(true)
            .add_excluded_path("/healthz")
            .add_excluded_path("/")
            .add_excluded_prefix("/internal/")
            .add_excluded_prefix("/internal/deep")
            .add_path_rule(
                DnsPrefetchControlPathRule::prefix("/assets", assets_policy)
                    .with_profile_name("cdn-assets"),
            )
            .add_path_rule(
                DnsPrefetchControlPathRule::prefix("/auth", auth_policy)
                    .with_profile_name("auth-strict"),
            )
            .add_path_rule(DnsPrefetchControlPathRule::prefix(
                "/auth/login",
                DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
            ))
            .add_path_rule(DnsPrefetchControlPathRule::exact(
                "/special",
                DnsPrefetchControlPolicy::bypassed(),
            ))
            .add_path_rule(
                DnsPrefetchControlPathRule::exact(
                    "/exact-labeled",
                    DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
                )
                .with_profile_name("exact-prof"),
            )
            .build()
            .unwrap();
    let mut root_ctx: Context = make_ctx("/");
    let _: Status = engine.evaluate_request(&mut root_ctx);
    assert!(
        DnsPrefetchControlPlugin::get_summary(&root_ctx)
            .unwrap()
            .get_bypassed()
    );
    assert_eq!(engine.apply_response(&mut root_ctx), 0);
    let mut health_ctx: Context = make_ctx("/healthz/");
    let _: Status = engine.evaluate_request(&mut health_ctx);
    assert_eq!(engine.apply_response(&mut health_ctx), 0);
    let mut internal_ctx: Context = make_ctx("/internal/metrics");
    let _: Status = engine.evaluate_request(&mut internal_ctx);
    assert_eq!(engine.apply_response(&mut internal_ctx), 0);
    let mut internal_lookalike: Context = make_ctx("/internalized");
    let _: Status = engine.evaluate_request(&mut internal_lookalike);
    assert_eq!(engine.apply_response(&mut internal_lookalike), 4);
    assert_eq!(
        header_val(&internal_lookalike, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some(PROFILE_STRICT_PRIVACY)
    );
    let mut assets_ctx: Context = make_ctx("/assets/app.js");
    let _: Status = engine.evaluate_request(&mut assets_ctx);
    assert_eq!(engine.apply_response(&mut assets_ctx), 4);
    assert_eq!(
        header_val(&assets_ctx, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("on")
    );
    assert_eq!(
        header_val(&assets_ctx, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some("cdn-assets")
    );
    let mut auth_ctx: Context = make_ctx("/auth/session");
    let _: Status = engine.evaluate_request(&mut auth_ctx);
    assert_eq!(engine.apply_response(&mut auth_ctx), 6);
    assert_eq!(
        header_val(&auth_ctx, HEADER_ORIGIN_AGENT_CLUSTER).as_deref(),
        Some("?1")
    );
    assert_eq!(
        header_val(&auth_ctx, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some("auth-strict")
    );
    let mut auth_login_ctx: Context = make_ctx("/auth/login");
    let _: Status = engine.evaluate_request(&mut auth_login_ctx);
    assert_eq!(engine.apply_response(&mut auth_login_ctx), 2);
    assert_eq!(
        header_val(&auth_login_ctx, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some(PROFILE_STRICT_PRIVACY)
    );
    let mut special_ctx: Context = make_ctx("/special");
    let _: Status = engine.evaluate_request(&mut special_ctx);
    assert_eq!(engine.apply_response(&mut special_ctx), 0);
    let mut exact_labeled: Context = make_ctx("/exact-labeled");
    let _: Status = engine.evaluate_request(&mut exact_labeled);
    assert_eq!(engine.apply_response(&mut exact_labeled), 2);
    assert_eq!(
        header_val(&exact_labeled, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some("exact-prof")
    );
    let mut default_miss: Context = make_ctx("/zebra");
    let _: Status = engine.evaluate_request(&mut default_miss);
    assert_eq!(engine.apply_response(&mut default_miss), 4);
    assert!(
        !DnsPrefetchControlPlugin::get_summary(&default_miss)
            .unwrap()
            .get_matched_rule()
    );
    let mut keep_alive_reuse: Context = make_ctx("/zebra");
    let _: Status = engine.evaluate_request(&mut keep_alive_reuse);
    keep_alive_reuse
        .get_mut_request()
        .set_path("/assets/a.css".to_owned());
    let _: Status = engine.evaluate_request(&mut keep_alive_reuse);
    assert_eq!(
        DnsPrefetchControlPlugin::get_summary(&keep_alive_reuse)
            .unwrap()
            .get_policy()
            .get_dns_prefetch(),
        Some(DnsPrefetchMode::On)
    );
    let snap: DnsPrefetchControlMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_path_rule_matches(), 6);
    assert_eq!(snap.get_requests_bypassed(), 4);
}

#[test]
fn root_rules_root_exclusion_and_disabled_mode() {
    let root_excl: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_excluded_prefix("/")
        .build()
        .unwrap();
    let mut ctx1: Context = make_ctx("/anything");
    assert_eq!(root_excl.apply_response(&mut ctx1), 0);
    let root_rules: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_path_rule(DnsPrefetchControlPathRule::exact(
            "/",
            DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
        ))
        .add_path_rule(DnsPrefetchControlPathRule::prefix(
            "/",
            DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::PerformancePrefetch),
        ))
        .build()
        .unwrap();
    let mut root_hit: Context = make_ctx("/");
    assert_eq!(root_rules.apply_response(&mut root_hit), 1);
    let mut fallback_hit: Context = make_ctx("/sub/page");
    assert_eq!(root_rules.apply_response(&mut fallback_hit), 3);
    assert_eq!(
        header_val(&fallback_hit, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("on")
    );
    let disabled: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::Disabled)
            .build()
            .unwrap();
    let mut dis_ctx: Context = make_ctx("/index");
    assert_eq!(disabled.evaluate_request(&mut dis_ctx), Status::Continue);
    assert_eq!(disabled.apply_response(&mut dis_ctx), 0);
    assert_eq!(disabled.metrics().get_requests_bypassed(), 1);
    assert_eq!(disabled.metrics().get_responses_bypassed(), 1);
    let empty_policy: DnsPrefetchControlPolicy =
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff);
    let mut no_headers_policy: DnsPrefetchControlPolicy = empty_policy;
    no_headers_policy.set_dns_prefetch(None);
    let empty_engine: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .with_dns_prefetch(None)
        .with_cross_domain_policy(None)
        .with_download_options(false)
        .build()
        .unwrap();
    let mut empty_ctx: Context = make_ctx("/empty");
    assert_eq!(empty_engine.apply_response(&mut empty_ctx), 0);
    assert_eq!(empty_engine.metrics().get_responses_bypassed(), 1);
    let mut dyn_ctx: Context = make_ctx("/dyn");
    DnsPrefetchControlPlugin::bypass_for_request(&mut dyn_ctx);
    assert_eq!(root_rules.apply_response(&mut dyn_ctx), 0);
    DnsPrefetchControlPlugin::override_policy_for_request(
        &mut dyn_ctx,
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle),
    );
    assert_eq!(root_rules.apply_response(&mut dyn_ctx), 5);
}

#[tokio::test]
async fn plugin_global_lifecycle_and_middleware_hooks() {
    let mut stream: Stream = make_stream();
    let mut uninit_ctx: Context = make_ctx("/before-init");
    assert!(DnsPrefetchControlPlugin::engine().is_none());
    assert_eq!(
        DnsPrefetchControlRequestHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        DnsPrefetchControlResponseHook::try_handle_sync(&mut stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    assert!(header_val(&uninit_ctx, HEADER_X_DNS_PREFETCH_CONTROL).is_none());
    let engine: DnsPrefetchControlEngine = DnsPrefetchControlPlugin::init(
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle),
    )
    .unwrap();
    assert!(DnsPrefetchControlPlugin::engine().is_some());
    assert_eq!(
        DnsPrefetchControlPlugin::init(DnsPrefetchControlConfig::default()).unwrap_err(),
        DnsPrefetchControlError::AlreadyInitialized
    );
    let mut ctx: Context = make_ctx("/app");
    assert_eq!(
        DnsPrefetchControlRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        DnsPrefetchControlResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        header_val(&ctx, HEADER_X_DNS_PREFETCH_CONTROL).as_deref(),
        Some("off")
    );
    assert_eq!(
        header_val(&ctx, HEADER_ORIGIN_AGENT_CLUSTER).as_deref(),
        Some("?1")
    );
    let mut async_ctx: Context = make_ctx("/async");
    let req_hook: DnsPrefetchControlRequestHook =
        DnsPrefetchControlRequestHook::new(&mut stream, &mut async_ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut async_ctx).await,
        Status::Continue
    );
    let resp_hook: DnsPrefetchControlResponseHook =
        DnsPrefetchControlResponseHook::new(&mut stream, &mut async_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut async_ctx).await,
        Status::Continue
    );
    assert_eq!(
        header_val(&async_ctx, HEADER_X_CONTENT_TYPE_OPTIONS).as_deref(),
        Some("nosniff")
    );
    assert_eq!(engine.metrics().get_total_requests(), 2);
    assert_eq!(engine.metrics().get_responses_stamped(), 2);
}

#[test]
fn full_branch_coverage_header_scans_path_flags_and_profile_only() {
    let mut small_headers: ResponseHeaders = ResponseHeaders::default();
    let mut empty_ct: VecDeque<String> = VecDeque::new();
    empty_ct.clear();
    let _: Option<VecDeque<String>> = small_headers.insert("content-type".to_owned(), empty_ct);
    let mut non_ct_12: VecDeque<String> = VecDeque::new();
    non_ct_12.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = small_headers.insert("x-length-12x".to_owned(), non_ct_12);
    let mut non_18: VecDeque<String> = VecDeque::new();
    non_18.push_back("v".to_owned());
    let _: Option<VecDeque<String>> = small_headers.insert("x-nonmatching-len8".to_owned(), non_18);
    let mut non_19: VecDeque<String> = VecDeque::new();
    non_19.push_back("v".to_owned());
    let _: Option<VecDeque<String>> =
        small_headers.insert("x-nonmatching-len19".to_owned(), non_19);
    let mut non_20: VecDeque<String> = VecDeque::new();
    non_20.push_back("v".to_owned());
    let _: Option<VecDeque<String>> =
        small_headers.insert("x-nonmatching-len-20".to_owned(), non_20);
    let mut non_22: VecDeque<String> = VecDeque::new();
    non_22.push_back("v".to_owned());
    let _: Option<VecDeque<String>> =
        small_headers.insert("x-nonmatching-len-22xx".to_owned(), non_22);
    let mut non_33: VecDeque<String> = VecDeque::new();
    non_33.push_back("v".to_owned());
    let _: Option<VecDeque<String>> =
        small_headers.insert("x-nonmatching-header-of-length-33".to_owned(), non_33);
    assert_eq!(
        inspect_response_headers(&small_headers, true, true),
        (0, false)
    );
    assert_eq!(
        inspect_response_headers(&small_headers, true, false),
        (0, false)
    );
    let mut large_headers: ResponseHeaders = ResponseHeaders::default();
    for idx in 0..18usize {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back("v".to_owned());
        let _: Option<VecDeque<String>> = large_headers.insert(format!("x-large-{idx}"), vals);
    }
    let mut ct_html: VecDeque<String> = VecDeque::new();
    ct_html.push_back("text/html".to_owned());
    let _: Option<VecDeque<String>> = large_headers.insert("content-type".to_owned(), ct_html);
    assert_eq!(
        inspect_response_headers(&large_headers, false, true),
        (0, false)
    );
    assert_eq!(
        inspect_response_headers(&large_headers, true, false),
        (0, true)
    );
    let mut multi_vals: VecDeque<String> = VecDeque::new();
    multi_vals.push_back("off".to_owned());
    multi_vals.push_back("on".to_owned());
    let _: Option<VecDeque<String>> =
        small_headers.insert(HEADER_X_DNS_PREFETCH_CONTROL.to_owned(), multi_vals);
    set_response_header_in_place(&mut small_headers, HEADER_X_DNS_PREFETCH_CONTROL, "off");
    assert_eq!(
        small_headers
            .get(HEADER_X_DNS_PREFETCH_CONTROL)
            .map(VecDeque::len),
        Some(1)
    );
    let only_excl_path: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_excluded_path("/skip")
        .build()
        .unwrap();
    let mut ctx_ep: Context = make_ctx("/skip");
    assert_eq!(only_excl_path.apply_response(&mut ctx_ep), 0);
    let mut ctx_ep_miss: Context = make_ctx("/stay");
    assert_eq!(only_excl_path.apply_response(&mut ctx_ep_miss), 3);
    let only_excl_pref: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_excluded_prefix("/skip-pref")
        .build()
        .unwrap();
    let mut ctx_epf: Context = make_ctx("/skip-pref/sub");
    assert_eq!(only_excl_pref.apply_response(&mut ctx_epf), 0);
    let only_root_pref: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_path_rule(DnsPrefetchControlPathRule::prefix(
            "/",
            DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
        ))
        .build()
        .unwrap();
    let mut ctx_rp: Context = make_ctx("/any");
    assert_eq!(only_root_pref.apply_response(&mut ctx_rp), 1);
    let only_exact_rule: DnsPrefetchControlEngine = DnsPrefetchControlConfig::default()
        .add_path_rule(DnsPrefetchControlPathRule::exact(
            "/exact",
            DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
        ))
        .build()
        .unwrap();
    let mut ctx_er: Context = make_ctx("/exact");
    assert_eq!(only_exact_rule.apply_response(&mut ctx_er), 1);
    let profile_only_engine: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff)
            .with_dns_prefetch(None)
            .with_emit_profile_header(true)
            .with_default_profile_name("profile-only")
            .build()
            .unwrap();
    let mut ctx_prof: Context = make_ctx("/profile-only");
    assert_eq!(profile_only_engine.apply_response(&mut ctx_prof), 1);
    assert_eq!(
        header_val(&ctx_prof, HEADER_X_HARDENING_PROFILE).as_deref(),
        Some("profile-only")
    );
    assert!(header_val(&ctx_prof, HEADER_X_DNS_PREFETCH_CONTROL).is_none());

    let mut all_present: ResponseHeaders = ResponseHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("v".to_owned());
    let _: Option<VecDeque<String>> =
        all_present.insert(HEADER_X_DNS_PREFETCH_CONTROL.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = all_present.insert(
        HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES.to_owned(),
        dq.clone(),
    );
    let _: Option<VecDeque<String>> =
        all_present.insert(HEADER_X_DOWNLOAD_OPTIONS.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> =
        all_present.insert(HEADER_X_CONTENT_TYPE_OPTIONS.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> =
        all_present.insert(HEADER_ORIGIN_AGENT_CLUSTER.to_owned(), dq.clone());
    let _: Option<VecDeque<String>> =
        all_present.insert(HEADER_X_HARDENING_PROFILE.to_owned(), dq.clone());
    assert_eq!(
        inspect_response_headers(&all_present, false, false),
        (0, true)
    );
    assert_eq!(
        inspect_response_headers(&all_present, false, true),
        (0x3F, false)
    );
    assert_eq!(
        inspect_response_headers(&all_present, true, false),
        (0, false)
    );

    let full_preserve: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_overwrite_existing(false)
            .with_emit_profile_header(true)
            .add_excluded_prefix("/aaa")
            .add_excluded_prefix("/bbb")
            .build()
            .unwrap();
    let mut empty_val_ctx: Context = make_ctx("/empty-val");
    let _: Option<VecDeque<String>> = empty_val_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert(HEADER_X_DOWNLOAD_OPTIONS.to_owned(), VecDeque::new());
    let _: Option<VecDeque<String>> = empty_val_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-other-len-19-xxxx".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = empty_val_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-other-len-20-xxxxx".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = empty_val_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-other-len-22-xxxxxxx".to_owned(), dq.clone());
    let _: Option<VecDeque<String>> = empty_val_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-other-len-33-xxxxxxxxxxxxxxxxxx".to_owned(), dq.clone());
    assert_eq!(full_preserve.apply_response(&mut empty_val_ctx), 6);

    let min_no_dl: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff)
            .with_dns_prefetch(None)
            .with_emit_profile_header(false)
            .with_nosniff(true)
            .build()
            .unwrap();
    let mut min_ctx: Context = make_ctx("/min");
    min_ctx
        .get_mut_response()
        .set_header(HEADER_X_DOWNLOAD_OPTIONS, "noopen")
        .set_header(HEADER_X_HARDENING_PROFILE, "p")
        .set_header(HEADER_ORIGIN_AGENT_CLUSTER, "?1")
        .set_header(HEADER_X_DNS_PREFETCH_CONTROL, "off")
        .set_header(HEADER_X_PERMITTED_CROSS_DOMAIN_POLICIES, "none");
    assert_eq!(min_no_dl.apply_response(&mut min_ctx), 1);

    let html_full: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_html_only(true)
            .with_overwrite_existing(false)
            .with_emit_profile_header(true)
            .build()
            .unwrap();
    let mut html_ctx: Context = make_ctx("/page");
    html_ctx
        .get_mut_response()
        .set_header("content-type", "text/html")
        .set_header(HEADER_X_HARDENING_PROFILE, "existing");
    assert_eq!(html_full.apply_response(&mut html_ctx), 5);
    let html_none: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff)
            .with_dns_prefetch(None)
            .with_html_only(true)
            .with_emit_profile_header(true)
            .build()
            .unwrap();
    let mut html_none_ctx: Context = make_ctx("/p2");
    html_none_ctx
        .get_mut_response()
        .set_header("content-type", "text/html");
    assert_eq!(html_none.apply_response(&mut html_none_ctx), 1);

    let mut large_attr_ctx: Context = make_ctx("/large-attrs");
    large_attr_ctx.get_mut_attributes().reserve(32);
    large_attr_ctx.set_attribute("unrelated", 1u8);
    assert!(DnsPrefetchControlPlugin::get_summary(&large_attr_ctx).is_none());
    let _: Status = full_preserve.evaluate_request(&mut large_attr_ctx);
    assert!(DnsPrefetchControlPlugin::get_summary(&large_attr_ctx).is_some());
    let shared_arc: ArcAnySendSync = Arc::clone(
        large_attr_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    let _: Status = full_preserve.evaluate_request(&mut large_attr_ctx);
    let shared_arc2: ArcAnySendSync = Arc::clone(
        large_attr_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    assert_eq!(full_preserve.apply_response(&mut large_attr_ctx), 6);
    DnsPrefetchControlPlugin::bypass_for_request(&mut large_attr_ctx);
    let _keep_shared: (ArcAnySendSync, ArcAnySendSync) = (shared_arc, shared_arc2);

    let mut ovr_ctx: Context = make_ctx("/ovr");
    DnsPrefetchControlPlugin::override_policy_for_request(
        &mut ovr_ctx,
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
    );
    DnsPrefetchControlPlugin::override_policy_for_request(
        &mut ovr_ctx,
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::StrictPrivacy),
    );
    let shared_ovr: ArcAnySendSync =
        Arc::clone(ovr_ctx.get_attributes().get(ATTR_MAP_KEY_SUMMARY).unwrap());
    DnsPrefetchControlPlugin::override_policy_for_request(
        &mut ovr_ctx,
        DnsPrefetchControlPolicy::from_preset(DnsPrefetchControlPreset::MinimalOff),
    );
    let _keep_ovr: ArcAnySendSync = shared_ovr;

    let mut large_resp_ctx: Context = make_ctx("/large-resp");
    large_resp_ctx
        .get_mut_response()
        .get_mut_headers()
        .reserve(32);
    assert_eq!(full_preserve.apply_response(&mut large_resp_ctx), 6);

    let min_no_nosniff: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::MinimalOff)
            .build()
            .unwrap();
    let mut mn_ctx: Context = make_ctx("/mn");
    mn_ctx
        .get_mut_response()
        .set_header("x-other-len-22-xxxxxxx", "v");
    assert_eq!(min_no_nosniff.apply_response(&mut mn_ctx), 1);

    let html_ovr_prof: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_html_only(true)
            .with_overwrite_existing(true)
            .with_emit_profile_header(true)
            .build()
            .unwrap();
    let mut hop_ctx: Context = make_ctx("/hop");
    hop_ctx
        .get_mut_response()
        .set_header("content-type", "text/html")
        .set_header(HEADER_X_HARDENING_PROFILE, "old");
    assert_eq!(html_ovr_prof.apply_response(&mut hop_ctx), 6);

    assert!(
        DnsPrefetchControlPlugin::init(
            DnsPrefetchControlConfig::default().add_excluded_path("bad")
        )
        .is_err()
    );

    let mut small_attr_ctx: Context = make_ctx("/small-attrs");
    small_attr_ctx.set_attribute("other", 2u8);
    assert!(DnsPrefetchControlPlugin::get_summary(&small_attr_ctx).is_none());
    let _: Status = full_preserve.evaluate_request(&mut small_attr_ctx);
    let _: Status = full_preserve.evaluate_request(&mut small_attr_ctx);
    let other_prof: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_emit_profile_header(true)
            .with_default_profile_name("custom-prof")
            .build()
            .unwrap();
    let _: Status = other_prof.evaluate_request(&mut small_attr_ctx);
    let no_prof: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_emit_profile_header(false)
            .build()
            .unwrap();
    let _: Status = no_prof.evaluate_request(&mut small_attr_ctx);
    let _: Status = other_prof.evaluate_request(&mut small_attr_ctx);
    let shared_small: ArcAnySendSync = Arc::clone(
        small_attr_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_SUMMARY)
            .unwrap(),
    );
    DnsPrefetchControlPlugin::bypass_for_request(&mut small_attr_ctx);
    assert_eq!(full_preserve.apply_response(&mut small_attr_ctx), 0);
    let _keep_small: ArcAnySendSync = shared_small;

    let mut wrong_type_ctx: Context = make_ctx("/wrong-attr");
    let _: Option<ArcAnySendSync> = wrong_type_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(99u32));
    update_summary_outcome_in_place(&mut wrong_type_ctx, false, 1);
    DnsPrefetchControlPlugin::bypass_for_request(&mut wrong_type_ctx);
    assert!(
        DnsPrefetchControlPlugin::get_summary(&wrong_type_ctx)
            .unwrap()
            .get_bypassed()
    );
    let mut fresh_byp_ctx: Context = make_ctx("/fresh-byp");
    fresh_byp_ctx.set_attribute("k", 1u8);
    DnsPrefetchControlPlugin::bypass_for_request(&mut fresh_byp_ctx);
    assert!(
        DnsPrefetchControlPlugin::get_summary(&fresh_byp_ctx)
            .unwrap()
            .get_bypassed()
    );

    let bypass_with_prof: DnsPrefetchControlEngine =
        DnsPrefetchControlConfig::from_preset(DnsPrefetchControlPreset::EnterpriseFullBundle)
            .with_emit_profile_header(true)
            .add_excluded_path("/byp-prof")
            .build()
            .unwrap();
    let mut bp_ctx: Context = make_ctx("/byp-prof");
    assert_eq!(bypass_with_prof.apply_response(&mut bp_ctx), 0);
}
