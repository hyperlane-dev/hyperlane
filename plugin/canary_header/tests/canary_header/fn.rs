use super::*;

fn set_req_header(req: &mut Request, key: &str, value: &str) {
    let mut queue: VecDeque<String> = VecDeque::with_capacity(1);
    queue.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), queue);
}

fn add_many_req_headers(req: &mut Request, count: usize) {
    for i in 0..count {
        set_req_header(req, &format!("x-extra-req-{i}"), "v");
    }
}

fn add_many_resp_headers(resp: &mut Response, count: usize) {
    for i in 0..count {
        resp.set_header(format!("x-extra-resp-{i}"), "v");
    }
}

fn add_many_attrs(ctx: &mut Context, count: usize) {
    for i in 0..count {
        ctx.set_attribute(format!("extra_attr_{i}"), i);
    }
}

fn header_last(req: &Request, key: &str) -> Option<String> {
    req.get_headers()
        .get(key)
        .and_then(|q: &VecDeque<String>| q.back())
        .cloned()
}

fn resp_header_last(resp: &Response, key: &str) -> Option<String> {
    resp.get_headers()
        .get(key)
        .and_then(|q: &VecDeque<String>| q.back())
        .cloned()
}

#[test]
fn test_presets_and_config_builders() {
    let p1: CanaryHeaderConfig = CanaryHeaderConfig::default();
    assert_eq!(p1.get_cohorts().len(), 2);
    assert_eq!(p1.get_cohorts()[0].get_weight_bps(), 1_000);
    assert_eq!(p1.get_cohorts()[1].get_weight_bps(), 9_000);
    let p2: CanaryHeaderConfig = CanaryHeaderConfig::header_override_only();
    assert_eq!(p2.get_cohorts()[0].get_weight_bps(), 0);
    assert!(p2.get_allow_override_header());
    assert!(!p2.get_honor_cohort_cookie());
    let p3: CanaryHeaderConfig = CanaryHeaderConfig::sticky_cookie_canary(2_000);
    assert!(p3.get_honor_cohort_cookie());
    assert!(p3.get_sticky_cookie().get_enabled());
    let p4: CanaryHeaderConfig = CanaryHeaderConfig::internal_dogfood();
    assert!(p4.get_emit_bucket_header());
    assert!(p4.get_emit_trace_header());
    let p5: CanaryHeaderConfig = CanaryHeaderConfig::monitor_audit(1_500);
    assert!(p5.get_monitor_only());
    assert!(p5.get_emit_trace_header());
    assert!(!p5.get_merge_vary_headers());
    let clamped: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(20_000);
    assert_eq!(clamped.get_cohorts()[0].get_weight_bps(), 10_000);
    let custom_cookie: CanaryStickyCookieConfig = CanaryStickyCookieConfig::default()
        .with_enabled(true)
        .with_cookie_name("c_tag")
        .with_max_age_secs(3_600)
        .with_path("/app")
        .with_http_only(false)
        .with_secure(false)
        .with_same_site(CanaryCookieSameSite::Strict);
    let custom_cfg: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(500)
        .with_cohorts([CanaryCohort::new("alpha", 500)])
        .with_cohort(CanaryCohort::new("beta", 500))
        .with_fallback_cohort("baseline")
        .with_hash_salt("custom-salt-2026")
        .with_hash_key_source(CanaryHashKeySource::Cookie)
        .with_key_header("x-tenant")
        .with_key_cookie("sid")
        .with_cohort_header("x-route-track")
        .with_bucket_header("x-route-bucket")
        .with_emit_bucket_header(true)
        .with_override_header("x-force-track")
        .with_allow_override_header(true)
        .with_cohort_cookie_name("c_tag")
        .with_honor_cohort_cookie(true)
        .with_sticky_cookie(custom_cookie)
        .with_emit_trace_header(true)
        .with_trace_header("x-route-trace")
        .with_merge_vary_headers(true)
        .with_include_paths(["/api/*"])
        .with_exclude_paths(["/api/health"]);
    let plugin: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(custom_cfg).unwrap();
    let _snap: CanaryHeaderStatsSnapshot = plugin.stats();
    assert_eq!(CanarySource::OverrideHeader.to_string(), "override");
    assert_eq!(CanarySource::Cookie.to_string(), "cookie");
    assert_eq!(CanarySource::ConsistentHash.to_string(), "hash");
    assert_eq!(CanarySource::DefaultFallback.to_string(), "fallback");
    assert_eq!(CanarySource::MonitorOnly.to_string(), "monitor");
    assert_eq!(CanarySource::Bypassed.to_string(), "bypassed");
    assert_eq!(CanaryCookieSameSite::Lax.as_str(), "Lax");
    assert_eq!(CanaryCookieSameSite::Strict.as_str(), "Strict");
    assert_eq!(CanaryCookieSameSite::None.as_str(), "None");
}

#[test]
fn test_compile_validation_errors() {
    let e_empty: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_cohorts([])).unwrap_err();
    assert_eq!(e_empty, CanaryHeaderError::NoCohortsConfigured);
    assert!(!e_empty.to_string().is_empty());
    let e_salt: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_hash_salt("   "))
            .unwrap_err();
    assert_eq!(e_salt, CanaryHeaderError::EmptySalt);
    assert!(!e_salt.to_string().is_empty());
    let e_hdr: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_cohort_header("bad hdr"))
            .unwrap_err();
    assert!(matches!(e_hdr, CanaryHeaderError::InvalidHeaderName(_)));
    assert!(!e_hdr.to_string().is_empty());
    let e_hdr_empty: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_key_header("")).unwrap_err();
    assert!(matches!(
        e_hdr_empty,
        CanaryHeaderError::InvalidHeaderName(_)
    ));
    let e_cookie: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_cohort_cookie_name("a;b"))
            .unwrap_err();
    assert!(matches!(e_cookie, CanaryHeaderError::InvalidCookieName(_)));
    assert!(!e_cookie.to_string().is_empty());
    let e_path1: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::sticky_cookie_canary(1_000).with_sticky_cookie(
            CanaryStickyCookieConfig::default()
                .with_enabled(true)
                .with_path("no-slash"),
        ),
    )
    .unwrap_err();
    assert!(matches!(e_path1, CanaryHeaderError::InvalidCookiePath(_)));
    assert!(!e_path1.to_string().is_empty());
    let e_path2: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::sticky_cookie_canary(1_000).with_sticky_cookie(
            CanaryStickyCookieConfig::default()
                .with_enabled(true)
                .with_path("/bad;path"),
        ),
    )
    .unwrap_err();
    assert!(matches!(e_path2, CanaryHeaderError::InvalidCookiePath(_)));
    let e_path3: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::sticky_cookie_canary(1_000).with_sticky_cookie(
            CanaryStickyCookieConfig::default()
                .with_enabled(true)
                .with_path("/bad\x7fpath"),
        ),
    )
    .unwrap_err();
    assert!(matches!(e_path3, CanaryHeaderError::InvalidCookiePath(_)));
    let e_path4: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::sticky_cookie_canary(1_000).with_sticky_cookie(
            CanaryStickyCookieConfig::default()
                .with_enabled(true)
                .with_path("/bad\npath"),
        ),
    )
    .unwrap_err();
    assert!(matches!(e_path4, CanaryHeaderError::InvalidCookiePath(_)));
    let e_fb_empty: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_fallback_cohort(" "))
            .unwrap_err();
    assert_eq!(e_fb_empty, CanaryHeaderError::EmptyCohortName);
    assert!(!e_fb_empty.to_string().is_empty());
    let e_fb_bad: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_fallback_cohort("bad/name"))
            .unwrap_err();
    assert!(matches!(e_fb_bad, CanaryHeaderError::InvalidCohortToken(_)));
    assert!(!e_fb_bad.to_string().is_empty());
    let e_c_empty: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default().with_cohorts([CanaryCohort::new(" ", 100)]),
    )
    .unwrap_err();
    assert_eq!(e_c_empty, CanaryHeaderError::EmptyCohortName);
    let e_c_bad: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default().with_cohorts([CanaryCohort::new("canary!bad", 100)]),
    )
    .unwrap_err();
    assert!(matches!(e_c_bad, CanaryHeaderError::InvalidCohortToken(_)));
    let long_valid: String = "a".repeat(64);
    let too_long: String = "a".repeat(65);
    assert!(
        CanaryHeaderPlugin::compile(
            CanaryHeaderConfig::default()
                .with_cohorts([CanaryCohort::new(long_valid, 100)])
                .with_fallback_cohort("stable")
        )
        .is_ok()
    );
    let e_long: CanaryHeaderError = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default().with_cohorts([CanaryCohort::new(too_long, 100)]),
    )
    .unwrap_err();
    assert!(matches!(e_long, CanaryHeaderError::InvalidCohortToken(_)));
    let e_dup: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_cohorts([
            CanaryCohort::new("canary", 500),
            CanaryCohort::new("canary", 500),
        ]))
        .unwrap_err();
    assert_eq!(
        e_dup,
        CanaryHeaderError::DuplicateCohort("canary".to_owned())
    );
    assert!(!e_dup.to_string().is_empty());
    let e_over: CanaryHeaderError =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::default().with_cohorts([
            CanaryCohort::new("canary", 6_000),
            CanaryCohort::new("stable", 5_000),
        ]))
        .unwrap_err();
    assert_eq!(e_over, CanaryHeaderError::WeightSumOverflow(11_000));
    assert!(!e_over.to_string().is_empty());
}

#[test]
fn test_simd_validators_and_formatters() {
    assert!(!is_valid_cohort_token_bytes(b""));
    assert!(is_valid_cohort_token_bytes(b"stable"));
    assert!(is_valid_cohort_token_bytes(b"canary-v2.0_AZ09"));
    assert!(is_valid_cohort_token_bytes(
        b"canary-cohort-alpha-0123456789._-XYZ"
    ));
    assert!(!is_valid_cohort_token_bytes(
        b"canary-cohort-alpha!0123456789._-XYZ"
    ));
    assert!(!is_valid_cohort_token_bytes(
        b"canary-cohort-alpha-0123456789._-XY!"
    ));
    assert!(!is_valid_cohort_token_bytes(b"short!"));
    let mut bbuf: BucketStackBuf = [MaybeUninit::uninit(); BUCKET_STACK_BUF_LEN];
    assert_eq!(format_bucket_bps_stack(0, &mut bbuf), "0");
    assert_eq!(format_bucket_bps_stack(99, &mut bbuf), "99");
    assert_eq!(format_bucket_bps_stack(100, &mut bbuf), "100");
    assert_eq!(format_bucket_bps_stack(999, &mut bbuf), "999");
    assert_eq!(format_bucket_bps_stack(1_000, &mut bbuf), "1000");
    assert_eq!(format_bucket_bps_stack(9_999, &mut bbuf), "9999");
    assert_eq!(format_bucket_bps_stack(10_000, &mut bbuf), "10000");
    let mut ipbuf: IpStackBuf = [MaybeUninit::uninit(); IP_STACK_BUF_LEN];
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), &mut ipbuf),
        b"192.168.1.100"
    );
    assert_eq!(
        format_ip_stack(IpAddr::V4(Ipv4Addr::new(10, 0, 99, 255)), &mut ipbuf),
        b"10.0.99.255"
    );
    let v6_bytes: &[u8] = format_ip_stack(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0x00ab, 0x0001)),
        &mut ipbuf,
    );
    assert_eq!(v6_bytes, b"2001:db8:0:0:0:0:ab:1");
    assert_eq!(find_byte_simd(b"a,b", b','), Some(1));
    assert_eq!(find_byte_simd(b"abc", b','), None);
    assert_eq!(find_byte_simd(b"0123456789abcdef,", b','), Some(16));
    assert_eq!(find_byte_simd(b"0123456789,abcdef012345", b','), Some(10));
    assert_eq!(find_byte_simd(b"0123456789abcdef012345", b','), None);
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef,", b','),
        Some(32)
    );
    assert_eq!(trim_ows(b" \t hello \t "), b"hello");
    assert_eq!(trim_ows(b"   "), b"");
    assert!(parse_path_rule("   ").is_none());
    assert_eq!(parse_path_rule("/"), Some(("/".to_owned(), false)));
    assert_eq!(parse_path_rule("/*"), Some(("/".to_owned(), true)));
    assert_eq!(
        parse_path_rule("api/v1/"),
        Some(("/api/v1".to_owned(), false))
    );
    assert_eq!(
        parse_path_rule("api/v1/*"),
        Some(("/api/v1".to_owned(), true))
    );
    assert!(!path_matches_non_root_prefix(b"/a", b"/api"));
    assert!(!path_matches_non_root_prefix(b"/apix", b"/api"));
    assert!(!path_matches_non_root_prefix(b"/apz/1", b"/api"));
    assert!(path_matches_non_root_prefix(b"/api", b"/api"));
    assert!(path_matches_non_root_prefix(b"/api/1", b"/api"));
}

#[test]
fn test_consistent_hash_distribution_and_key_sources() {
    let cfg: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(5_000)
        .with_cohorts([
            CanaryCohort::new("canary", 3_000),
            CanaryCohort::new("shadow-v2", 2_000),
        ])
        .with_fallback_cohort("stable")
        .with_emit_bucket_header(true)
        .with_emit_trace_header(true);
    let plugin: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg).unwrap();
    let mut canary_n: usize = 0;
    let mut shadow_n: usize = 0;
    let mut fallback_n: usize = 0;
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_method(Method::Get);
    ctx.get_mut_request().set_path("/api/orders".to_owned());
    for i in 0..400 {
        set_req_header(ctx.get_mut_request(), "x-user-id", &format!("user-{i}"));
        plugin.evaluate_request(&mut ctx, None);
        let summary: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx).unwrap();
        assert!(summary.get_applied());
        assert!(!summary.get_overridden());
        assert_eq!(
            header_last(ctx.get_request(), DEFAULT_COHORT_HEADER).as_deref(),
            Some(summary.get_cohort().as_str())
        );
        assert!(header_last(ctx.get_request(), DEFAULT_BUCKET_HEADER).is_some());
        match summary.get_cohort().as_str() {
            "canary" => canary_n += 1,
            "shadow-v2" => shadow_n += 1,
            "stable" => fallback_n += 1,
            other => panic!("unexpected cohort: {other}"),
        }
        plugin.apply_response(&mut ctx);
    }
    assert!(canary_n > 50);
    assert!(shadow_n > 30);
    assert!(fallback_n > 100);
    let mut ctx_fallback: Context = Context::default();
    ctx_fallback
        .get_mut_request()
        .set_path("/api/orders".to_owned());
    plugin.evaluate_request(&mut ctx_fallback, None);
    let fb_sum: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx_fallback).unwrap();
    assert_eq!(fb_sum.get_cohort(), "stable");
    assert_eq!(fb_sum.get_source(), CanarySource::DefaultFallback);
    plugin.evaluate_request(
        &mut ctx_fallback,
        Some(IpAddr::V4(Ipv4Addr::new(10, 20, 30, 40))),
    );
    let ip_sum: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx_fallback).unwrap();
    assert!(
        ip_sum.get_source() == CanarySource::ConsistentHash
            || ip_sum.get_source() == CanarySource::DefaultFallback
    );

    let hdr_only: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(10_000)
            .with_hash_key_source(CanaryHashKeySource::Header),
    )
    .unwrap();
    let mut ctx_h: Context = Context::default();
    ctx_h.get_mut_request().set_path("/api".to_owned());
    hdr_only.evaluate_request(&mut ctx_h, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_h).unwrap().get_source(),
        CanarySource::DefaultFallback
    );
    set_req_header(ctx_h.get_mut_request(), DEFAULT_KEY_HEADER, "u-1");
    hdr_only.evaluate_request(&mut ctx_h, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_h).unwrap().get_cohort(),
        "canary"
    );

    let cookie_key: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(10_000)
            .with_hash_key_source(CanaryHashKeySource::Cookie)
            .with_key_cookie("session_id"),
    )
    .unwrap();
    let mut ctx_c: Context = Context::default();
    ctx_c.get_mut_request().set_path("/api".to_owned());
    set_req_header(
        ctx_c.get_mut_request(),
        "cookie",
        "foo=bar; noequals; session_id= ; session_id=abc123; z=1",
    );
    cookie_key.evaluate_request(&mut ctx_c, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_c).unwrap().get_cohort(),
        "canary"
    );

    let ip_key: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(10_000)
            .with_hash_key_source(CanaryHashKeySource::RemoteIp),
    )
    .unwrap();
    let mut ctx_ip: Context = Context::default();
    ctx_ip.get_mut_request().set_path("/api".to_owned());
    ip_key.evaluate_request(&mut ctx_ip, Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_ip).unwrap().get_cohort(),
        "canary"
    );

    let path_key: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(10_000)
            .with_hash_key_source(CanaryHashKeySource::Path),
    )
    .unwrap();
    let mut ctx_p: Context = Context::default();
    ctx_p.get_mut_request().set_path("/checkout".to_owned());
    path_key.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_cohort(),
        "canary"
    );
    ctx_p.get_mut_request().set_path(String::new());
    path_key.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_source(),
        CanarySource::DefaultFallback
    );
}

#[test]
fn test_overrides_cookies_monitor_and_vary_merging() {
    let cfg: CanaryHeaderConfig = CanaryHeaderConfig::sticky_cookie_canary(0)
        .with_cohorts([
            CanaryCohort::new("canary", 0),
            CanaryCohort::new("stable", 10_000),
        ])
        .with_allow_override_header(true)
        .with_emit_trace_header(true)
        .with_sticky_cookie(
            CanaryStickyCookieConfig::default()
                .with_enabled(true)
                .with_same_site(CanaryCookieSameSite::None),
        );
    let plugin: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg).unwrap();
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/items".to_owned());
    set_req_header(ctx.get_mut_request(), DEFAULT_OVERRIDE_HEADER, "canary");
    plugin.evaluate_request(&mut ctx, None);
    let s1: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx).unwrap();
    assert_eq!(s1.get_cohort(), "canary");
    assert_eq!(s1.get_source(), CanarySource::OverrideHeader);
    assert!(s1.get_overridden());
    plugin.apply_response(&mut ctx);
    let set_cookie: String = resp_header_last(ctx.get_response(), "set-cookie").unwrap();
    assert!(set_cookie.contains("canary_cohort=canary"));
    assert!(set_cookie.contains("SameSite=None"));
    let trace: String = resp_header_last(ctx.get_response(), DEFAULT_TRACE_HEADER).unwrap();
    assert!(trace.contains("cohort=canary"));
    assert!(trace.contains("source=override"));
    let vary1: String = resp_header_last(ctx.get_response(), "vary").unwrap();
    assert!(vary1.contains("x-canary-force"));
    assert!(vary1.contains("cookie"));
    plugin.apply_response(&mut ctx);

    let mut ctx2: Context = Context::default();
    ctx2.get_mut_request().set_path("/items".to_owned());
    set_req_header(
        ctx2.get_mut_request(),
        DEFAULT_OVERRIDE_HEADER,
        "unknown-bad",
    );
    set_req_header(
        ctx2.get_mut_request(),
        "cookie",
        "other=1; canary_cohort=canary",
    );
    ctx2.get_mut_response()
        .set_header("vary", "Accept-Encoding");
    ctx2.get_mut_response()
        .add_header("set-cookie", "existing=1");
    plugin.evaluate_request(&mut ctx2, None);
    let s2: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx2).unwrap();
    assert_eq!(s2.get_cohort(), "canary");
    assert_eq!(s2.get_source(), CanarySource::Cookie);
    plugin.apply_response(&mut ctx2);
    let vary2: String = resp_header_last(ctx2.get_response(), "vary").unwrap();
    assert!(vary2.starts_with("Accept-Encoding, "));
    assert_eq!(
        ctx2.get_response()
            .get_headers()
            .get("set-cookie")
            .unwrap()
            .len(),
        1
    );

    let mut ctx_star: Context = Context::default();
    ctx_star.get_mut_request().set_path("/items".to_owned());
    ctx_star.get_mut_response().set_header("vary", "*");
    plugin.evaluate_request(&mut ctx_star, None);
    plugin.apply_response(&mut ctx_star);
    assert_eq!(
        resp_header_last(ctx_star.get_response(), "vary").as_deref(),
        Some("*")
    );

    let mut ctx_empty_vary: Context = Context::default();
    ctx_empty_vary
        .get_mut_request()
        .set_path("/items".to_owned());
    ctx_empty_vary
        .get_mut_response()
        .get_mut_headers()
        .insert("vary".to_owned(), VecDeque::new());
    plugin.evaluate_request(&mut ctx_empty_vary, None);
    plugin.apply_response(&mut ctx_empty_vary);
    assert!(resp_header_last(ctx_empty_vary.get_response(), "vary").is_some());

    let mut ctx_empty_str_vary: Context = Context::default();
    ctx_empty_str_vary
        .get_mut_request()
        .set_path("/items".to_owned());
    ctx_empty_str_vary.get_mut_response().set_header("vary", "");
    plugin.evaluate_request(&mut ctx_empty_str_vary, None);
    plugin.apply_response(&mut ctx_empty_str_vary);
    assert!(
        resp_header_last(ctx_empty_str_vary.get_response(), "vary")
            .unwrap()
            .contains("x-canary-force")
    );

    let mut ctx_dup_vary: Context = Context::default();
    ctx_dup_vary.get_mut_request().set_path("/items".to_owned());
    ctx_dup_vary
        .get_mut_response()
        .set_header("vary", "X-Canary-Force, Cookie, X-User-Id");
    plugin.evaluate_request(&mut ctx_dup_vary, None);
    plugin.apply_response(&mut ctx_dup_vary);
    assert_eq!(
        resp_header_last(ctx_dup_vary.get_response(), "vary").as_deref(),
        Some("X-Canary-Force, Cookie, X-User-Id")
    );

    let mut ctx_star_list: Context = Context::default();
    ctx_star_list
        .get_mut_request()
        .set_path("/items".to_owned());
    ctx_star_list
        .get_mut_response()
        .set_header("vary", "Accept, *");
    plugin.evaluate_request(&mut ctx_star_list, None);
    plugin.apply_response(&mut ctx_star_list);
    assert_eq!(
        resp_header_last(ctx_star_list.get_response(), "vary").as_deref(),
        Some("Accept, *")
    );

    let monitor_plugin: CanaryHeaderPlugin =
        CanaryHeaderPlugin::compile(CanaryHeaderConfig::monitor_audit(10_000)).unwrap();
    let mut ctx_m: Context = Context::default();
    ctx_m.get_mut_request().set_path("/items".to_owned());
    set_req_header(ctx_m.get_mut_request(), DEFAULT_KEY_HEADER, "mon-user");
    monitor_plugin.evaluate_request(&mut ctx_m, None);
    let sm: CanaryHeaderSummary = CanaryHeaderPlugin::summary(&ctx_m).unwrap();
    assert_eq!(sm.get_source(), CanarySource::MonitorOnly);
    assert!(!sm.get_applied());
    assert!(header_last(ctx_m.get_request(), DEFAULT_COHORT_HEADER).is_none());
    monitor_plugin.apply_response(&mut ctx_m);
    assert!(resp_header_last(ctx_m.get_response(), DEFAULT_TRACE_HEADER).is_some());
    let stats_m: CanaryHeaderStatsSnapshot = monitor_plugin.stats();
    assert_eq!(stats_m.get_monitor_only_hits(), 1);
    let stats_p: CanaryHeaderStatsSnapshot = plugin.stats();
    assert!(stats_p.get_total_requests() >= 6);
    assert_eq!(stats_p.get_override_hits(), 1);
    assert_eq!(stats_p.get_cookie_hits(), 1);
    assert_eq!(stats_p.get_invalid_overrides(), 1);
    assert!(stats_p.get_sticky_cookies_set() >= 1);
    assert!(stats_p.get_vary_headers_merged() >= 2);
}

#[test]
fn test_path_scoping_and_large_maps_and_slot_reuse() {
    let mut many_exact: Vec<String> = vec!["/".to_owned(), "/a".to_owned()];
    for i in 0..10 {
        many_exact.push(format!("/exact/path/{i}"));
    }
    let cfg_large_exact: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(10_000)
        .with_include_paths(many_exact)
        .with_exclude_paths(["/exact/path/9"]);
    let p_large: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg_large_exact).unwrap();
    let mut ctx: Context = Context::default();
    set_req_header(ctx.get_mut_request(), DEFAULT_KEY_HEADER, "u1");
    ctx.get_mut_request().set_path("/".to_owned());
    p_large.evaluate_request(&mut ctx, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx).unwrap().get_cohort(),
        "canary"
    );
    ctx.get_mut_request().set_path("/a".to_owned());
    p_large.evaluate_request(&mut ctx, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx).unwrap().get_cohort(),
        "canary"
    );
    ctx.get_mut_request().set_path("/exact/path/3".to_owned());
    p_large.evaluate_request(&mut ctx, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx).unwrap().get_cohort(),
        "canary"
    );
    ctx.get_mut_request().set_path("/exact/path/9".to_owned());
    p_large.evaluate_request(&mut ctx, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx).unwrap().get_source(),
        CanarySource::Bypassed
    );
    ctx.get_mut_request().set_path("/unmatched".to_owned());
    p_large.evaluate_request(&mut ctx, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx).unwrap().get_source(),
        CanarySource::Bypassed
    );
    assert_eq!(p_large.stats().get_bypassed(), 2);

    let cfg_prefix: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(10_000)
        .with_include_paths(["/api/*", "/v2/special"])
        .with_exclude_paths(["/api/internal/*", "/api/health"]);
    let p_prefix: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg_prefix).unwrap();
    let mut ctx_p: Context = Context::default();
    set_req_header(ctx_p.get_mut_request(), DEFAULT_KEY_HEADER, "u1");
    ctx_p.get_mut_request().set_path("/api/orders".to_owned());
    p_prefix.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_cohort(),
        "canary"
    );
    ctx_p.get_mut_request().set_path("/v2/special".to_owned());
    p_prefix.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_cohort(),
        "canary"
    );
    ctx_p
        .get_mut_request()
        .set_path("/api/internal/metrics".to_owned());
    p_prefix.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_source(),
        CanarySource::Bypassed
    );
    ctx_p.get_mut_request().set_path("/api/health".to_owned());
    p_prefix.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_source(),
        CanarySource::Bypassed
    );
    ctx_p.get_mut_request().set_path("/other".to_owned());
    p_prefix.evaluate_request(&mut ctx_p, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_p).unwrap().get_source(),
        CanarySource::Bypassed
    );

    let cfg_root_pfx: CanaryHeaderConfig =
        CanaryHeaderConfig::progressive_rollout(10_000).with_exclude_paths(["/*"]);
    let p_root: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg_root_pfx).unwrap();
    let mut ctx_r: Context = Context::default();
    ctx_r.get_mut_request().set_path("/anything".to_owned());
    p_root.evaluate_request(&mut ctx_r, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_r).unwrap().get_source(),
        CanarySource::Bypassed
    );

    let cfg_no_vary: CanaryHeaderConfig = CanaryHeaderConfig::progressive_rollout(10_000)
        .with_allow_override_header(false)
        .with_honor_cohort_cookie(false)
        .with_hash_key_source(CanaryHashKeySource::Path)
        .with_merge_vary_headers(true)
        .with_sticky_cookie(CanaryStickyCookieConfig::default().with_enabled(true))
        .with_emit_trace_header(true);
    let p_no_vary: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(cfg_no_vary).unwrap();
    let mut ctx_nv: Context = Context::default();
    ctx_nv.get_mut_request().set_path("/items".to_owned());
    p_no_vary.evaluate_request(&mut ctx_nv, None);
    p_no_vary.apply_response(&mut ctx_nv);
    assert!(resp_header_last(ctx_nv.get_response(), "vary").is_none());

    let p_large_maps: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::sticky_cookie_canary(10_000).with_emit_trace_header(true),
    )
    .unwrap();
    let mut ctx_big: Context = Context::default();
    ctx_big.get_mut_request().set_path("/api/big".to_owned());
    add_many_req_headers(ctx_big.get_mut_request(), 24);
    add_many_resp_headers(ctx_big.get_mut_response(), 24);
    add_many_attrs(&mut ctx_big, 24);
    set_req_header(ctx_big.get_mut_request(), DEFAULT_KEY_HEADER, "big-user");
    set_req_header(ctx_big.get_mut_request(), "cookie", "x=1");
    ctx_big.get_mut_response().set_header("vary", "Origin");
    ctx_big.get_mut_response().add_header("set-cookie", "a=1");
    p_large_maps.evaluate_request(&mut ctx_big, None);
    p_large_maps.apply_response(&mut ctx_big);
    assert!(CanaryHeaderPlugin::summary(&ctx_big).is_some());
    assert!(resp_header_last(ctx_big.get_response(), DEFAULT_TRACE_HEADER).is_some());
    assert!(
        resp_header_last(ctx_big.get_response(), "vary")
            .unwrap()
            .contains("x-canary-force")
    );
    assert_eq!(
        ctx_big
            .get_response()
            .get_headers()
            .get("set-cookie")
            .unwrap()
            .len(),
        2
    );

    let mut ctx_empty_q: Context = Context::default();
    ctx_empty_q.get_mut_request().set_path("/api/q".to_owned());
    ctx_empty_q
        .get_mut_request()
        .get_mut_headers()
        .insert(DEFAULT_COHORT_HEADER.to_owned(), VecDeque::new());
    ctx_empty_q
        .get_mut_response()
        .get_mut_headers()
        .insert(DEFAULT_TRACE_HEADER.to_owned(), VecDeque::new());
    ctx_empty_q
        .get_mut_attributes()
        .insert(ATTR_CANARY_SUMMARY_MAP_KEY.to_owned(), Arc::new(123usize));
    ctx_empty_q
        .get_mut_attributes()
        .insert(ATTR_CANARY_STATE_MAP_KEY.to_owned(), Arc::new(456usize));
    p_large_maps.evaluate_request(&mut ctx_empty_q, None);
    p_large_maps.apply_response(&mut ctx_empty_q);
    assert!(CanaryHeaderPlugin::summary(&ctx_empty_q).is_some());
    assert!(resp_header_last(ctx_empty_q.get_response(), DEFAULT_TRACE_HEADER).is_some());

    let mut ctx_shared: Context = Context::default();
    ctx_shared
        .get_mut_request()
        .set_path("/api/shared".to_owned());
    p_large_maps.evaluate_request(&mut ctx_shared, None);
    let _clone_summary: ArcAnySendSync = Arc::clone(
        ctx_shared
            .get_attributes()
            .get(ATTR_CANARY_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    let _clone_state: ArcAnySendSync = Arc::clone(
        ctx_shared
            .get_attributes()
            .get(ATTR_CANARY_STATE_MAP_KEY)
            .unwrap(),
    );
    p_large_maps.evaluate_request(&mut ctx_shared, None);
    p_large_maps.apply_response(&mut ctx_shared);
    assert!(CanaryHeaderPlugin::summary(&ctx_shared).is_some());
}

#[tokio::test]
async fn test_global_hooks_sync_and_async() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client_task: JoinHandle<TcpStream> =
        spawn(async move { TcpStream::connect(addr).await.unwrap() });
    let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let _client_sock: TcpStream = client_task.await.unwrap();
    let mut stream: Stream = Stream::new(server_sock, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/api/hook".to_owned());

    let pre_req_sync: Option<Status> =
        CanaryHeaderRequestHook::try_handle_sync(&mut stream, &mut ctx);
    assert_eq!(pre_req_sync, Some(Status::Continue));
    let pre_resp_sync: Option<Status> =
        CanaryHeaderResponseHook::try_handle_sync(&mut stream, &mut ctx);
    assert_eq!(pre_resp_sync, Some(Status::Continue));
    assert!(CanaryHeaderPlugin::summary(&ctx).is_none());

    let _global: &'static CanaryHeaderPlugin =
        CanaryHeaderPlugin::init(CanaryHeaderConfig::internal_dogfood()).unwrap();
    assert!(CanaryHeaderPlugin::get().is_some());

    let req_sync: Option<Status> = CanaryHeaderRequestHook::try_handle_sync(&mut stream, &mut ctx);
    assert_eq!(req_sync, Some(Status::Continue));
    let resp_sync: Option<Status> =
        CanaryHeaderResponseHook::try_handle_sync(&mut stream, &mut ctx);
    assert_eq!(resp_sync, Some(Status::Continue));
    assert!(CanaryHeaderPlugin::summary(&ctx).is_some());
    assert!(resp_header_last(ctx.get_response(), DEFAULT_TRACE_HEADER).is_some());

    let req_hook: CanaryHeaderRequestHook =
        CanaryHeaderRequestHook::new(&mut stream, &mut ctx).await;
    let req_status: Status = req_hook.handle(&mut stream, &mut ctx).await;
    assert_eq!(req_status, Status::Continue);
    let resp_hook: CanaryHeaderResponseHook =
        CanaryHeaderResponseHook::new(&mut stream, &mut ctx).await;
    let resp_status: Status = resp_hook.handle(&mut stream, &mut ctx).await;
    assert_eq!(resp_status, Status::Continue);
}

#[test]
fn test_canary_header_wave19_edge_branches() {
    assert!(!is_valid_cookie_path(""));
    assert!(!is_valid_cookie_path("relative"));

    let mut resp_sc_small: Response = Response::default();
    resp_sc_small.add_header(SET_COOKIE, "a=1");
    append_set_cookie_fast(&mut resp_sc_small, "b=2");
    assert_eq!(
        resp_sc_small.get_headers().get(SET_COOKIE).unwrap().len(),
        2
    );

    let mut resp_sc_large: Response = Response::default();
    for i in 0..24usize {
        resp_sc_large.set_header(format!("x-c-{i}"), "1");
    }
    append_set_cookie_fast(&mut resp_sc_large, "first=1");
    append_set_cookie_fast(&mut resp_sc_large, "second=2");
    assert_eq!(
        resp_sc_large.get_headers().get(SET_COOKIE).unwrap().len(),
        2
    );

    let mut resp_vary_empty: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_vary_empty
        .get_mut_headers()
        .insert(VARY.to_owned(), VecDeque::new());
    let vary_toks: Vec<Box<str>> = vec![Box::from("x-canary-force")];
    assert!(merge_vary_header_fast(
        &mut resp_vary_empty,
        &vary_toks,
        "x-canary-force"
    ));

    let mut ctx_state: Context = Context::default();
    ctx_state.set_attribute("unrelated", 1u8);
    assert!(CanaryHeaderPlugin::summary(&ctx_state).is_none());
    let _: Option<ArcAnySendSync> = ctx_state
        .get_mut_attributes()
        .insert(ATTR_CANARY_STATE_MAP_KEY.to_owned(), Arc::new(42u32));
    assert!(take_response_state_in_place(&mut ctx_state).is_none());
    store_context_canary_slots(
        &mut ctx_state,
        "canary",
        10,
        CanarySource::ConsistentHash,
        false,
        true,
        CanaryResponseState {
            active: true,
            cohort_idx: 0,
            bucket_bps: 10,
            source: CanarySource::ConsistentHash,
            emit_sticky_cookie: false,
        },
    );
    let shared_state: ArcAnySendSync = ctx_state
        .get_attributes()
        .get(ATTR_CANARY_STATE_MAP_KEY)
        .unwrap()
        .clone();
    assert!(take_response_state_in_place(&mut ctx_state).is_none());
    drop(shared_state);
    assert!(take_response_state_in_place(&mut ctx_state).is_some());
    assert!(take_response_state_in_place(&mut ctx_state).is_none());

    let scope_root_pfx: CompiledPathScope =
        CompiledPathScope::compile(&["  ".to_owned(), "/*".to_owned()]);
    assert!(scope_root_pfx.matches("/anything"));

    let mut many_exact: Vec<String> =
        vec!["/".to_owned(), "/api/v1/*".to_owned(), "/api/*".to_owned()];
    for i in 0..10usize {
        many_exact.push(format!("/exact/{i}"));
    }
    let scope_many: CompiledPathScope = CompiledPathScope::compile(&many_exact);
    assert!(scope_many.matches("/"));
    assert!(!scope_many.matches("x"));
    assert!(scope_many.matches("/exact/3"));
    assert!(!scope_many.matches("/exact/x"));
    assert!(!scope_many.matches("/exact/99"));
    assert!(scope_many.matches("/api/v1/items"));
    assert!(!scope_many.matches("/apx/items"));
    assert!(!scope_many.matches("/other/path"));

    let scope_small_exact: CompiledPathScope =
        CompiledPathScope::compile(&["/exact/0".to_owned(), "/ex/longer".to_owned()]);
    assert!(scope_small_exact.matches("/exact/0"));
    assert!(!scope_small_exact.matches("/exact/x"));

    assert!(
        CanaryHeaderPlugin::init(CanaryHeaderConfig::default().with_cohorts(Vec::new())).is_err()
    );

    let p_zero_first: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default()
            .with_cohorts(vec![
                CanaryCohort::new("dormant", 0),
                CanaryCohort::new("active", 10_000),
            ])
            .with_hash_key_source(CanaryHashKeySource::Path)
            .with_honor_cohort_cookie(true)
            .with_emit_bucket_header(false)
            .with_include_paths(vec!["/api/*".to_owned()])
            .with_exclude_paths(vec!["/api/skip".to_owned()]),
    )
    .unwrap();
    let mut ctx_zf: Context = Context::default();
    ctx_zf.get_mut_request().set_path("/api/live".to_owned());
    ctx_zf.get_mut_request().get_mut_headers().insert(
        DEFAULT_OVERRIDE_HEADER.to_owned(),
        VecDeque::from(["bad token!".to_owned()]),
    );
    ctx_zf.get_mut_request().get_mut_headers().insert(
        COOKIE.to_owned(),
        VecDeque::from(["canary_cohort=unknown-cohort".to_owned()]),
    );
    p_zero_first.evaluate_request(&mut ctx_zf, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_zf).unwrap().get_cohort(),
        "active"
    );
    let mut ctx_zf_skip: Context = Context::default();
    ctx_zf_skip
        .get_mut_request()
        .set_path("/api/skip".to_owned());
    p_zero_first.evaluate_request(&mut ctx_zf_skip, None);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_zf_skip)
            .unwrap()
            .get_source(),
        CanarySource::Bypassed
    );

    let p_same_hdr: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default()
            .with_cohorts(vec![CanaryCohort::new("canary", 500)])
            .with_fallback_cohort("stable")
            .with_key_header("x-canary-force")
            .with_override_header("x-canary-force")
            .with_hash_key_source(CanaryHashKeySource::Header)
            .with_merge_vary_headers(false),
    )
    .unwrap();
    let mut found_fallback: bool = false;
    for i in 0..64usize {
        let mut ctx_fb: Context = Context::default();
        ctx_fb.get_mut_request().set_path("/work".to_owned());
        ctx_fb.get_mut_request().get_mut_headers().insert(
            "x-canary-force".to_owned(),
            VecDeque::from([format!("user-{i}")]),
        );
        p_same_hdr.evaluate_request(&mut ctx_fb, None);
        p_same_hdr.apply_response(&mut ctx_fb);
        if CanaryHeaderPlugin::summary(&ctx_fb).unwrap().get_cohort() == "stable" {
            found_fallback = true;
            break;
        }
    }
    assert!(found_fallback);

    let p_path_src: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::default()
            .with_cohorts(vec![CanaryCohort::new("canary", 5_000)])
            .with_hash_key_source(CanaryHashKeySource::Path)
            .with_allow_override_header(false)
            .with_honor_cohort_cookie(false),
    )
    .unwrap();
    let mut ctx_empty_path: Context = Context::default();
    ctx_empty_path.get_mut_request().set_path(String::new());
    p_path_src.evaluate_request(&mut ctx_empty_path, None);
    p_path_src.apply_response(&mut ctx_empty_path);
    assert_eq!(
        CanaryHeaderPlugin::summary(&ctx_empty_path)
            .unwrap()
            .get_source(),
        CanarySource::DefaultFallback
    );
}

#[test]
fn test_canary_header_wave27_xxh3_and_large_map_coverage() {
    for len in [1usize, 3, 4, 8, 9, 16, 17, 32, 33, 64, 65, 96, 97, 128] {
        let data: Vec<u8> = (0..len)
            .map(|i: usize| (i as u8).wrapping_mul(17))
            .collect();
        let _: u64 = xxh3_64_short_oneshot(&data);
    }
    let long_key: Vec<u8> = vec![b'k'; 140];
    let _: u16 = compute_bucket_bps_prefixed(b"salt\0", &long_key);
    assert!(find_attr_mut(&mut HashMap::new(), ATTR_CANARY_STATE_MAP_KEY).is_none());
    let mut small_attrs_miss: HashMap<String, ArcAnySendSync> = HashMap::new();
    let _: Option<ArcAnySendSync> = small_attrs_miss.insert("other".to_owned(), Arc::new(1u8));
    assert!(find_attr_mut(&mut small_attrs_miss, ATTR_CANARY_STATE_MAP_KEY).is_none());
    let mut large_req: Request = Request::default();
    for i in 0..20usize {
        large_req
            .get_mut_headers()
            .insert(format!("x-hdr-{i}"), VecDeque::from(["v".to_owned()]));
    }
    large_req
        .get_mut_headers()
        .insert("x-ov".to_owned(), VecDeque::from(["canary".to_owned()]));
    large_req
        .get_mut_headers()
        .insert("x-kh".to_owned(), VecDeque::from(["u1".to_owned()]));
    assert_eq!(
        scan_canary_request_headers(large_req.get_headers(), None, false, None),
        (None, None, None)
    );
    assert_eq!(
        scan_canary_request_headers(large_req.get_headers(), Some("x-ov"), true, Some("x-kh")),
        (Some("canary"), None, Some("u1"))
    );
    upsert_two_request_headers_fast(&mut large_req, "x-c", "a", "x-b", "1");
    upsert_two_request_headers_fast(&mut large_req, "x-c", "b", "x-b", "2");
    upsert_request_header_fast(&mut large_req, "x-single", "1");
    upsert_request_header_fast(&mut large_req, "x-single", "2");
    let mut small_req: Request = Request::default();
    upsert_two_request_headers_fast(&mut small_req, "x-c", "a", "x-b", "1");
    upsert_two_request_headers_fast(&mut small_req, "x-c", "a", "x-b", "2");
    upsert_request_header_fast(&mut small_req, "x-single", "1");
    let mut blank_resp_hdr: Response = Response::default();
    upsert_response_header_fast(&mut blank_resp_hdr, "x-tr", "v0");
    let mut blank_resp_ck: Response = Response::default();
    append_set_cookie_fast(&mut blank_resp_ck, "c=0");
    let mut empty_resp: Response = Response::default();
    empty_resp.set_header("x-other", "1");
    upsert_response_header_fast(&mut empty_resp, "x-tr", "v1");
    upsert_response_header_fast(&mut empty_resp, "x-tr", "v2");
    let mut empty_cookie_resp: Response = Response::default();
    empty_cookie_resp.set_header("x-other", "1");
    append_set_cookie_fast(&mut empty_cookie_resp, "c=1");
    let mut large_resp: Response = Response::default();
    for i in 0..20usize {
        large_resp.set_header(format!("x-rh-{i}"), "1");
    }
    upsert_response_header_fast(&mut large_resp, "x-tr", "v1");
    upsert_response_header_fast(&mut large_resp, "x-tr", "v2");
    let vary_toks: Vec<Box<str>> = vec![Box::from("x-user-id")];
    assert!(!merge_vary_header_fast(&mut empty_resp, &[], ""));
    assert!(merge_vary_header_fast(
        &mut empty_resp,
        &vary_toks,
        "x-user-id"
    ));
    let mut fresh_vary_resp: Response = Response::default();
    assert!(merge_vary_header_fast(
        &mut fresh_vary_resp,
        &vary_toks,
        "x-user-id"
    ));
    assert!(!merge_vary_header_fast(
        &mut fresh_vary_resp,
        &vary_toks,
        "x-user-id"
    ));
    assert!(merge_vary_header_fast(
        &mut large_resp,
        &vary_toks,
        "x-user-id"
    ));
    assert!(!merge_vary_header_fast(
        &mut large_resp,
        &vary_toks,
        "x-user-id"
    ));
    let mut small_resp: Response = Response::default();
    small_resp.set_header("content-type", "application/json");
    small_resp.add_header(SET_COOKIE, "existing=1");
    assert!(!apply_response_headers_small(
        &mut small_resp,
        false,
        &[],
        "",
        Some("sticky=1"),
        None,
    ));
    assert!(apply_response_headers_small(
        &mut small_resp,
        true,
        &vary_toks,
        "x-user-id",
        None,
        Some(("x-trace", "t1")),
    ));
    assert!(!apply_response_headers_small(
        &mut small_resp,
        true,
        &vary_toks,
        "x-user-id",
        None,
        Some(("x-trace", "t2")),
    ));
    let mut large_attr_ctx: Context = Context::default();
    for i in 0..20usize {
        large_attr_ctx.set_attribute(format!("k{i}"), i);
    }
    let st: CanaryResponseState = CanaryResponseState {
        active: true,
        cohort_idx: 0,
        bucket_bps: 100,
        source: CanarySource::ConsistentHash,
        emit_sticky_cookie: false,
    };
    store_context_canary_slots(
        &mut large_attr_ctx,
        "stable",
        100,
        CanarySource::ConsistentHash,
        false,
        true,
        st,
    );
    store_context_canary_slots(
        &mut large_attr_ctx,
        "stable",
        100,
        CanarySource::ConsistentHash,
        false,
        true,
        st,
    );
    store_context_canary_slots(
        &mut large_attr_ctx,
        "canary",
        200,
        CanarySource::ConsistentHash,
        false,
        true,
        st,
    );
    let shared_sum: ArcAnySendSync = Arc::clone(
        large_attr_ctx
            .get_attributes()
            .get(ATTR_CANARY_SUMMARY_MAP_KEY)
            .unwrap(),
    );
    let shared_st: ArcAnySendSync = Arc::clone(
        large_attr_ctx
            .get_attributes()
            .get(ATTR_CANARY_STATE_MAP_KEY)
            .unwrap(),
    );
    store_context_canary_slots(
        &mut large_attr_ctx,
        "canary",
        300,
        CanarySource::ConsistentHash,
        false,
        true,
        st,
    );
    drop(shared_sum);
    drop(shared_st);
    assert!(
        find_attr_mut(
            large_attr_ctx.get_mut_attributes(),
            ATTR_CANARY_STATE_MAP_KEY
        )
        .is_some()
    );
    let _: Option<ArcAnySendSync> = large_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_CANARY_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    let _: Option<ArcAnySendSync> = large_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_CANARY_STATE_MAP_KEY.to_owned(), Arc::new(2u8));
    store_context_canary_slots(
        &mut large_attr_ctx,
        "canary",
        400,
        CanarySource::ConsistentHash,
        false,
        true,
        st,
    );
    let plugin_no_opts: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(5_000)
            .with_merge_vary_headers(false)
            .with_emit_trace_header(false),
    )
    .unwrap();
    let mut ctx_small_off: Context = Context::default();
    ctx_small_off.get_mut_request().set_path("/api".to_owned());
    ctx_small_off.get_mut_response().set_header("x-a", "1");
    plugin_no_opts.evaluate_request(&mut ctx_small_off, None);
    plugin_no_opts.apply_response(&mut ctx_small_off);
    let mut ctx_large_off: Context = Context::default();
    ctx_large_off.get_mut_request().set_path("/api".to_owned());
    for i in 0..20usize {
        ctx_large_off
            .get_mut_response()
            .set_header(format!("x-lr-{i}"), "1");
    }
    plugin_no_opts.evaluate_request(&mut ctx_large_off, None);
    plugin_no_opts.apply_response(&mut ctx_large_off);
    let plugin_vary_only: CanaryHeaderPlugin = CanaryHeaderPlugin::compile(
        CanaryHeaderConfig::progressive_rollout(5_000)
            .with_merge_vary_headers(true)
            .with_emit_trace_header(false),
    )
    .unwrap();
    let mut ctx_large_vary: Context = Context::default();
    ctx_large_vary.get_mut_request().set_path("/api".to_owned());
    for i in 0..20usize {
        ctx_large_vary
            .get_mut_response()
            .set_header(format!("x-lr-{i}"), "1");
    }
    plugin_vary_only.evaluate_request(&mut ctx_large_vary, None);
    plugin_vary_only.apply_response(&mut ctx_large_vary);
    plugin_vary_only.evaluate_request(&mut ctx_large_vary, None);
    plugin_vary_only.apply_response(&mut ctx_large_vary);
}
