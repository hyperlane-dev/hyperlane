use super::*;

fn set_req_header(req: &mut Request, k: &str, v: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(v.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(k.to_owned(), dq);
}

fn make_ctx(path: &str, host: Option<&str>, status: usize) -> Context {
    let mut req: Request = Request::default();
    req.set_path(path.to_owned());
    if let Some(h) = host {
        set_req_header(&mut req, "host", h);
    }
    let mut resp: Response = Response::default();
    resp.set_status_code(status);
    let mut ctx: Context = Context::default();
    ctx.set_request(req).set_response(resp);
    ctx
}

#[test]
fn test_simd_validators_formatters_and_helpers() {
    assert!(!has_unsafe_ascii_simd(b""));
    assert!(!has_unsafe_ascii_simd(b"/short/path"));
    assert!(!has_unsafe_ascii_simd(b"/exactly16bytes!"));
    assert!(!has_unsafe_ascii_simd(
        b"/longer-than-thirty-two-bytes-path-for-simd-loop-check"
    ));
    assert!(has_unsafe_ascii_simd(b"/bad space"));
    assert!(has_unsafe_ascii_simd(b"/bad\x7fdel"));
    assert!(has_unsafe_ascii_simd(
        b"/sixteen-bytes-with-control-\r\n-inside"
    ));
    assert!(has_unsafe_ascii_simd(
        b"/sixteen-bytes-with-del-byte-\x7f-end"
    ));
    assert!(has_unsafe_ascii_simd(b"/0123456789abcdef\t"));

    assert!(!has_invalid_date_byte_simd(b""));
    assert!(!has_invalid_date_byte_simd(b"25 Jun 2026 15:00:00 PST"));
    assert!(!has_invalid_date_byte_simd(
        b"Thu 25 Jun 2026 15:00:00 GMT extra-safe-padding"
    ));
    assert!(has_invalid_date_byte_simd(b"short\n"));
    assert!(has_invalid_date_byte_simd(b"short;bad"));
    assert!(has_invalid_date_byte_simd(b"short\x7f"));
    assert!(has_invalid_date_byte_simd(
        b"25 Jun 2026 15:00:00; extra-semi-inside-simd-chunk"
    ));
    assert!(has_invalid_date_byte_simd(
        b"25 Jun 2026 15:00:00\r\n-crlf-inside-simd-chunk"
    ));
    assert!(has_invalid_date_byte_simd(
        b"25 Jun 2026 15:00:00\x7f-del-inside-simd-chunk"
    ));

    let mut buf: [MaybeUninit<u8>; INT_STACK_BUF_LEN] = [MaybeUninit::uninit(); INT_STACK_BUF_LEN];
    assert_eq!(format_i32_stack(-1, &mut buf), "-1");
    assert_eq!(format_i32_stack(0, &mut buf), "0");
    assert_eq!(format_i32_stack(9, &mut buf), "9");
    assert_eq!(format_i32_stack(42, &mut buf), "42");
    assert_eq!(format_i32_stack(160, &mut buf), "160");
    assert_eq!(format_i32_stack(123_456, &mut buf), "123456");

    assert_eq!(normalize_config_path("/").unwrap(), "/");
    assert_eq!(normalize_config_path("///").unwrap(), "/");
    assert_eq!(normalize_config_path("/admin/").unwrap(), "/admin");
    assert!(normalize_config_path("").is_err());
    assert!(normalize_config_path("admin").is_err());
    assert!(normalize_config_path("/bad path").is_err());
    let oversized_path: String = format!("/{}", "a".repeat(2_050));
    assert!(normalize_config_path(&oversized_path).is_err());

    assert_eq!(normalize_extension(".PDF").unwrap().as_ref(), ".pdf");
    assert_eq!(normalize_extension("docx").unwrap().as_ref(), ".docx");
    assert_eq!(normalize_extension("tar+gz").unwrap().as_ref(), ".tar+gz");
    assert!(normalize_extension("").is_err());
    assert!(normalize_extension(".").is_err());
    assert!(normalize_extension("bad ext").is_err());
    assert!(normalize_extension("bad/ext").is_err());
    assert!(normalize_extension(&"a".repeat(65)).is_err());

    assert_eq!(normalize_bot_name("GoogleBot").unwrap(), "googlebot");
    assert!(normalize_bot_name("").is_err());
    assert!(normalize_bot_name("bad bot").is_err());
    assert!(normalize_bot_name("bad:bot").is_err());
    assert!(normalize_bot_name(&"b".repeat(129)).is_err());

    assert_eq!(
        validate_rule_name("", "fallback").unwrap().as_ref(),
        "fallback"
    );
    assert_eq!(
        validate_rule_name("  admin-1  ", "fallback")
            .unwrap()
            .as_ref(),
        "admin-1"
    );
    assert!(validate_rule_name("bad name", "fallback").is_err());
    assert!(validate_rule_name("bad:name", "fallback").is_err());
    assert!(validate_rule_name(&"r".repeat(129), "fallback").is_err());

    assert!(matches_segment_prefix("/anything", "/"));
    assert!(matches_segment_prefix("/admin", "/admin"));
    assert!(matches_segment_prefix("/admin/users", "/admin"));
    assert!(!matches_segment_prefix("/ad", "/admin"));
    assert!(!matches_segment_prefix("/administrator", "/admin"));

    assert!(matches_extension_suffix("/files/report.PDF", ".pdf"));
    assert!(!matches_extension_suffix("/.pdf", ".pdf"));
    assert!(!matches_extension_suffix("/a", ".pdf"));
    assert!(!matches_extension_suffix("/files/report.txt", ".pdf"));

    assert_eq!(extract_host_without_port(""), "");
    assert_eq!(
        extract_host_without_port("staging.example.com:8443"),
        "staging.example.com"
    );
    assert_eq!(
        extract_host_without_port("staging.example.com"),
        "staging.example.com"
    );
    assert_eq!(extract_host_without_port("[::1]:8080"), "[::1]");
    assert_eq!(extract_host_without_port("[::1"), "[::1");

    let pat_exact: CompiledHostPattern = compile_host_pattern("Staging.Example.COM").unwrap();
    let pat_suffix: CompiledHostPattern = compile_host_pattern("*.staging.example.com").unwrap();
    let pat_prefix: CompiledHostPattern = compile_host_pattern("staging.*").unwrap();
    let pat_contains: CompiledHostPattern = compile_host_pattern("*.staging.*").unwrap();
    assert!(matches_host_pattern("staging.example.com", &pat_exact));
    assert!(!matches_host_pattern("prod.example.com", &pat_exact));
    assert!(matches_host_pattern("app.staging.example.com", &pat_suffix));
    assert!(!matches_host_pattern("staging.example.com", &pat_suffix));
    assert!(matches_host_pattern("staging.example.com", &pat_prefix));
    assert!(!matches_host_pattern("a", &pat_prefix));
    assert!(!matches_host_pattern("prod.example.com", &pat_prefix));
    assert!(matches_host_pattern(
        "app.staging.example.com",
        &pat_contains
    ));
    assert!(matches_host_pattern(
        "a.b.staging.example.com",
        &pat_contains
    ));
    assert!(!matches_host_pattern("staging.example.com", &pat_contains));
    assert!(!matches_host_pattern("a.b", &pat_contains));
    assert!(!matches_host_pattern("app.prod.example.com", &pat_contains));

    assert!(compile_host_pattern("a").is_ok());
    assert!(compile_host_pattern("").is_err());
    assert!(compile_host_pattern("bad host").is_err());
    assert!(compile_host_pattern("bad:host").is_err());
    assert!(compile_host_pattern(&"h".repeat(256)).is_err());
    assert!(compile_host_pattern("*.a*.*").is_err());
    assert!(compile_host_pattern("*.*").is_err());
    assert!(compile_host_pattern("*..*").is_err());
    assert!(compile_host_pattern("*.a..b.*").is_err());
    assert!(compile_host_pattern("*.").is_err());
    assert!(compile_host_pattern("*..example.com").is_err());
    assert!(compile_host_pattern("*.example.").is_err());
    assert!(compile_host_pattern("*.a*.example.com").is_err());
    assert!(compile_host_pattern(".*").is_err());
    assert!(compile_host_pattern(".staging.*").is_err());
    assert!(compile_host_pattern("staging..*").is_err());
    assert!(compile_host_pattern("st*aging.*").is_err());
    assert!(compile_host_pattern("a*b.example.com").is_err());
    assert!(compile_host_pattern(".example.com").is_err());
    assert!(compile_host_pattern("example.com.").is_err());

    assert!(status_matches_filter(500, XRobotsStatusFilter::All));
    assert!(status_matches_filter(
        200,
        XRobotsStatusFilter::SuccessAndRedirect
    ));
    assert!(status_matches_filter(
        302,
        XRobotsStatusFilter::SuccessAndRedirect
    ));
    assert!(!status_matches_filter(
        404,
        XRobotsStatusFilter::SuccessAndRedirect
    ));
    assert!(status_matches_filter(204, XRobotsStatusFilter::SuccessOnly));
    assert!(!status_matches_filter(
        301,
        XRobotsStatusFilter::SuccessOnly
    ));
    assert!(status_matches_filter(103, XRobotsStatusFilter::NonError));
    assert!(!status_matches_filter(400, XRobotsStatusFilter::NonError));

    let mut empty_resp: Response = Response::default();
    stamp_frozen_robots_headers(&mut empty_resp, &[]);
    assert!(!has_response_robots_header(empty_resp.get_headers()));
    let _: &mut Response = empty_resp.set_header("x-other", "1");
    let _: &mut Response = empty_resp.set_header("x-robots-foo", "1");
    let _: Option<VecDeque<String>> = empty_resp
        .get_mut_headers()
        .insert(HEADER_X_ROBOTS_TAG.to_owned(), VecDeque::new());
    assert!(!has_response_robots_header(empty_resp.get_headers()));

    let mut req_no_host: Request = Request::default();
    set_req_header(&mut req_no_host, "x-ab", "1");
    set_req_header(&mut req_no_host, "x-other", "2");
    assert!(find_request_host(req_no_host.get_headers()).is_none());
}

#[test]
fn test_directives_presets_errors_and_debug() {
    let full_policy: XRobotsTagPolicy = XRobotsTagPolicy::new(vec![
        XRobotsDirective::NoIndex,
        XRobotsDirective::NoFollow,
        XRobotsDirective::NoArchive,
        XRobotsDirective::NoSnippet,
        XRobotsDirective::NoImageIndex,
        XRobotsDirective::NoTranslate,
        XRobotsDirective::None,
        XRobotsDirective::All,
        XRobotsDirective::MaxSnippet(-1),
        XRobotsDirective::MaxSnippet(160),
        XRobotsDirective::MaxImagePreview(MaxImagePreview::None),
        XRobotsDirective::MaxImagePreview(MaxImagePreview::Standard),
        XRobotsDirective::MaxImagePreview(MaxImagePreview::Large),
        XRobotsDirective::MaxVideoPreview(0),
        XRobotsDirective::MaxVideoPreview(30),
        XRobotsDirective::UnavailableAfter("25 Jun 2026 15:00:00 PST".to_owned()),
    ])
    .with_directive(XRobotsDirective::NoIndex)
    .with_bot_rule(
        XRobotsBotRule::new("GoogleBot", vec![XRobotsDirective::NoSnippet])
            .with_directive(XRobotsDirective::NoArchive),
    );
    let engine: XRobotsTagEngine = XRobotsTagEngine::compile(
        XRobotsTagConfig::default()
            .with_policy(full_policy.clone())
            .with_emit_diagnostic_header(true),
    )
    .unwrap();
    let dbg: String = format!("{engine:?}");
    assert!(dbg.contains("XRobotsTagEngine"));

    let mut ctx: Context = make_ctx("/doc", None, 200);
    let req_sum: XRobotsTagSummary = engine.process_request_sync(&mut ctx);
    assert_eq!(req_sum.get_outcome(), XRobotsOutcome::Pending);
    assert_eq!(req_sum.get_source(), XRobotsRuleSource::Default);
    let resp_sum: XRobotsTagSummary = engine.process_response_sync(&mut ctx);
    assert_eq!(resp_sum.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(resp_sum.get_headers_written(), 2);
    let headers: VecDeque<String> = ctx.get_response().get_header(HEADER_X_ROBOTS_TAG);
    assert_eq!(headers.len(), 2);
    assert!(headers[0].contains(DIRECTIVE_NOINDEX));
    assert!(headers[0].contains(DIRECTIVE_NOFOLLOW));
    assert!(headers[0].contains(DIRECTIVE_NOARCHIVE));
    assert!(headers[0].contains(DIRECTIVE_NOSNIPPET));
    assert!(headers[0].contains(DIRECTIVE_NOIMAGEINDEX));
    assert!(headers[0].contains(DIRECTIVE_NOTRANSLATE));
    assert!(headers[0].contains(DIRECTIVE_NONE));
    assert!(headers[0].contains(DIRECTIVE_ALL));
    assert!(headers[0].contains("max-snippet:-1"));
    assert!(headers[0].contains("max-snippet:160"));
    assert!(headers[0].contains("max-image-preview:none"));
    assert!(headers[0].contains("max-image-preview:standard"));
    assert!(headers[0].contains("max-image-preview:large"));
    assert!(headers[0].contains("max-video-preview:0"));
    assert!(headers[0].contains("max-video-preview:30"));
    assert!(headers[0].contains("unavailable_after: 25 Jun 2026 15:00:00 PST"));
    assert_eq!(headers[1], "googlebot: nosnippet, noarchive");
    assert_eq!(
        ctx.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "default"
    );

    let joined_engine: XRobotsTagEngine = XRobotsTagEngine::compile(
        XRobotsTagConfig::default()
            .with_policy(full_policy.with_header_format(XRobotsHeaderFormat::CommaJoined)),
    )
    .unwrap();
    let mut joined_ctx: Context = make_ctx("/joined", None, 200);
    let joined_sum: XRobotsTagSummary = joined_engine.process_response_sync(&mut joined_ctx);
    assert_eq!(joined_sum.get_headers_written(), 1);
    let joined_hdrs: VecDeque<String> = joined_ctx.get_response().get_header(HEADER_X_ROBOTS_TAG);
    assert_eq!(joined_hdrs.len(), 1);
    assert!(joined_hdrs[0].contains("googlebot: nosnippet, noarchive"));

    let ai_engine: XRobotsTagEngine = XRobotsTagEngine::compile(XRobotsTagConfig::from_preset(
        XRobotsTagPreset::BlockAiCrawlers,
    ))
    .unwrap();
    let mut ai_ctx: Context = make_ctx("/article", None, 200);
    let _: XRobotsTagSummary = ai_engine.process_request_sync(&mut ai_ctx);
    let ai_sum: XRobotsTagSummary = ai_engine.process_response_sync(&mut ai_ctx);
    assert_eq!(ai_sum.get_headers_written(), 5);
    let ai_vals: VecDeque<String> = ai_ctx.get_response().get_header(HEADER_X_ROBOTS_TAG);
    assert!(
        ai_vals
            .iter()
            .any(|v: &String| v == &format!("{BOT_GPTBOT}: noindex"))
    );
    assert!(
        ai_vals
            .iter()
            .any(|v: &String| v == &format!("{BOT_CCBOT}: noindex"))
    );
    assert!(
        ai_vals
            .iter()
            .any(|v: &String| v == &format!("{BOT_GOOGLE_EXTENDED}: noindex"))
    );
    assert!(
        ai_vals
            .iter()
            .any(|v: &String| v == &format!("{BOT_ANTHROPIC_AI}: noindex"))
    );
    assert!(
        ai_vals
            .iter()
            .any(|v: &String| v == &format!("{BOT_BYTESPIDER}: noindex"))
    );

    let staging_engine: XRobotsTagEngine = XRobotsTagEngine::compile(
        XRobotsTagConfig::from_preset(XRobotsTagPreset::StagingLockdown),
    )
    .unwrap();
    let mut st_ctx: Context = make_ctx("/any", None, 404);
    let _: &mut Response = st_ctx
        .get_mut_response()
        .set_header(HEADER_X_ROBOTS_TAG, "all");
    let st_sum: XRobotsTagSummary = staging_engine.process_response_sync(&mut st_ctx);
    assert_eq!(st_sum.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(
        st_ctx.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
        "none"
    );

    let api_engine: XRobotsTagEngine = XRobotsTagEngine::compile(XRobotsTagConfig::from_preset(
        XRobotsTagPreset::StrictPrivateApi,
    ))
    .unwrap();
    let mut api_ctx: Context = make_ctx("/v1/users", None, 500);
    let api_sum: XRobotsTagSummary = api_engine.process_response_sync(&mut api_ctx);
    assert_eq!(api_sum.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(
        api_ctx.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
        "noindex, nofollow, noarchive, nosnippet"
    );

    let disabled_engine: XRobotsTagEngine =
        XRobotsTagEngine::compile(XRobotsTagConfig::from_preset(XRobotsTagPreset::Disabled))
            .unwrap();
    let mut dis_ctx: Context = make_ctx("/home", None, 200);
    let dis_req: XRobotsTagSummary = disabled_engine.process_request_sync(&mut dis_ctx);
    assert_eq!(dis_req.get_outcome(), XRobotsOutcome::Bypassed);
    let dis_resp: XRobotsTagSummary = disabled_engine.process_response_sync(&mut dis_ctx);
    assert_eq!(dis_resp.get_outcome(), XRobotsOutcome::Bypassed);
    assert!(
        dis_ctx
            .get_response()
            .try_get_header(HEADER_X_ROBOTS_TAG)
            .is_none()
    );

    let errs: Vec<XRobotsTagError> = vec![
        XRobotsTagError::InvalidPath("bad".to_owned()),
        XRobotsTagError::InvalidExtension(".".to_owned()),
        XRobotsTagError::InvalidBotName("bad bot".to_owned()),
        XRobotsTagError::InvalidDirectiveValue("-2".to_owned()),
        XRobotsTagError::InvalidHostPattern("bad".to_owned()),
        XRobotsTagError::InvalidRuleName("bad".to_owned()),
        XRobotsTagError::EmptyPolicy,
        XRobotsTagError::EmptyBotDirectives(BOT_CLAUDEBOT.to_owned()),
        XRobotsTagError::AlreadyInitialized,
    ];
    for err in errs {
        let msg: String = format!("{err}");
        assert!(!msg.is_empty());
    }

    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_policy(
            XRobotsTagPolicy::from_bot_rules(vec![XRobotsBotRule::new("gptbot", vec![])])
        ))
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::MaxSnippet(-2)
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::MaxVideoPreview(-5)
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::UnavailableAfter("".to_owned())
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::UnavailableAfter("25 Jun 2026; bad".to_owned())
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::UnavailableAfter("25 Jun 2026, bad".to_owned())
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_policy(XRobotsTagPolicy::new(vec![
                XRobotsDirective::UnavailableAfter("a".repeat(129))
            ]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_policy(
            XRobotsTagPolicy::from_bot_rules(vec![XRobotsBotRule::new(
                "bad bot",
                vec![XRobotsDirective::NoIndex]
            )])
        ))
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_policy(
            XRobotsTagPolicy::from_bot_rules(vec![XRobotsBotRule::new(
                "gptbot",
                vec![XRobotsDirective::MaxSnippet(-2)]
            )])
        ))
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_staging_host_pattern("bad host")
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_staging_host_pattern("*.staging.*")
                .with_staging_policy(XRobotsTagPolicy::new(vec![]))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default().with_path_rule(XRobotsTagPathRule::new("no-slash"))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_path_rule(XRobotsTagPathRule::new("/ok").with_name("bad name"))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_path_rule(
            XRobotsTagPathRule::new("/ok").with_policy(XRobotsTagPolicy::new(vec![]))
        ))
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_extension_rule(XRobotsTagExtensionRule::new("bad/ext"))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_extension_rule(XRobotsTagExtensionRule::new(".pdf").with_name("bad name"))
        )
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_extension_rule(
            XRobotsTagExtensionRule::new(".pdf").with_policy(XRobotsTagPolicy::new(vec![]))
        ))
        .is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_excluded_path("bad")).is_err()
    );
    assert!(
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_excluded_prefix("bad")).is_err()
    );
}

#[test]
fn test_rules_staging_exclusions_overwrite_and_large_maps() {
    let mut cfg: XRobotsTagConfig = XRobotsTagConfig::default()
        .with_enabled(true)
        .with_status_filter(XRobotsStatusFilter::SuccessAndRedirect)
        .with_overwrite_existing(false)
        .with_emit_diagnostic_header(true)
        .with_staging_host_pattern("*.staging.*")
        .with_staging_host_pattern("*.preview.example.com")
        .with_staging_policy(XRobotsTagPolicy::new(vec![XRobotsDirective::None]))
        .with_path_rule(
            XRobotsTagPathRule::new("/admin")
                .with_name("admin-rule")
                .with_policy(XRobotsTagPolicy::new(vec![
                    XRobotsDirective::NoIndex,
                    XRobotsDirective::NoFollow,
                ]))
                .with_overwrite_existing(true)
                .with_status_filter(XRobotsStatusFilter::All),
        )
        .with_path_rule(
            XRobotsTagPathRule::new("/admin/public")
                .with_name("admin-public-bypass")
                .with_enabled(false),
        )
        .with_extension_rule(
            XRobotsTagExtensionRule::new(".pdf")
                .with_name("pdf-rule")
                .with_policy(XRobotsTagPolicy::new(vec![XRobotsDirective::NoArchive]))
                .with_overwrite_existing(false)
                .with_status_filter(XRobotsStatusFilter::SuccessOnly),
        )
        .with_extension_rule(
            XRobotsTagExtensionRule::new("png")
                .with_name("png-bypass")
                .with_enabled(false),
        )
        .with_excluded_path("/robots.txt")
        .with_excluded_prefix("/health");

    let engine: XRobotsTagEngine = XRobotsTagEngine::compile(cfg.clone()).unwrap();

    let mut ctx_excl: Context = make_ctx("/robots.txt", Some("app.staging.example.com"), 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_excl);
    let sum_excl: XRobotsTagSummary = engine.process_response_sync(&mut ctx_excl);
    assert_eq!(sum_excl.get_outcome(), XRobotsOutcome::Bypassed);
    assert_eq!(
        ctx_excl.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "bypassed"
    );

    let mut ctx_excl_pfx: Context = make_ctx("/health/live", None, 200);
    let sum_excl_pfx: XRobotsTagSummary = engine.process_response_sync(&mut ctx_excl_pfx);
    assert_eq!(sum_excl_pfx.get_outcome(), XRobotsOutcome::Bypassed);

    let mut ctx_staging: Context = make_ctx("/docs", Some("web.staging.example.com:8443"), 200);
    let s_req: XRobotsTagSummary = engine.process_request_sync(&mut ctx_staging);
    assert_eq!(s_req.get_source(), XRobotsRuleSource::StagingHost);
    let s_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_staging);
    assert_eq!(s_resp.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(
        ctx_staging.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
        "none"
    );
    assert_eq!(
        ctx_staging.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "staging-host"
    );

    let mut ctx_no_host: Context = make_ctx("/help", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_no_host);
    let nh_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_no_host);
    assert_eq!(nh_resp.get_source(), XRobotsRuleSource::Default);

    let mut ctx_root_path: Context = make_ctx("/", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_root_path);
    let rp_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_root_path);
    assert_eq!(rp_resp.get_source(), XRobotsRuleSource::Default);

    let mut ctx_empty_host: Context = make_ctx("/a", Some("   "), 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_empty_host);
    let eh_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_empty_host);
    assert_eq!(eh_resp.get_source(), XRobotsRuleSource::Default);

    let mut ctx_admin: Context = make_ctx("/admin/dashboard", Some("prod.example.com"), 404);
    let _: &mut Response = ctx_admin
        .get_mut_response()
        .set_header(HEADER_X_ROBOTS_TAG, "all");
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_admin);
    let a_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_admin);
    assert_eq!(a_resp.get_source(), XRobotsRuleSource::PathRule);
    assert_eq!(a_resp.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(
        ctx_admin.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
        "noindex, nofollow"
    );
    assert_eq!(
        ctx_admin.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "admin-rule"
    );

    let mut ctx_admin_pub: Context = make_ctx("/admin/public/info", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_admin_pub);
    let ap_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_admin_pub);
    assert_eq!(ap_resp.get_outcome(), XRobotsOutcome::Bypassed);

    let mut ctx_admin_miss: Context = make_ctx("/about", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_admin_miss);
    let am_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_admin_miss);
    assert_eq!(am_resp.get_source(), XRobotsRuleSource::Default);

    let mut ctx_pdf: Context = make_ctx("/files/whitepaper.PDF", Some("prod.example.com"), 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_pdf);
    let p_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_pdf);
    assert_eq!(p_resp.get_source(), XRobotsRuleSource::ExtensionRule);
    assert_eq!(p_resp.get_outcome(), XRobotsOutcome::Applied);
    assert_eq!(
        ctx_pdf.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
        "noarchive"
    );
    assert_eq!(
        ctx_pdf.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "pdf-rule"
    );

    let mut ctx_pdf_302: Context = make_ctx("/files/a.pdf", None, 302);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_pdf_302);
    let p302_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_pdf_302);
    assert_eq!(p302_resp.get_outcome(), XRobotsOutcome::StatusFiltered);
    assert_eq!(
        ctx_pdf_302.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "status-filtered"
    );

    let mut ctx_png: Context = make_ctx("/img/logo.png", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_png);
    let png_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_png);
    assert_eq!(png_resp.get_outcome(), XRobotsOutcome::Bypassed);

    let mut ctx_ext_miss: Context = make_ctx("/files/data.gif", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_ext_miss);
    let em_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_ext_miss);
    assert_eq!(em_resp.get_source(), XRobotsRuleSource::Default);

    let mut ctx_preserve: Context = make_ctx("/page", None, 200);
    let _: &mut Response = ctx_preserve
        .get_mut_response()
        .set_header("X-Robots-Tag", "noimageindex");
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_preserve);
    let pr_resp: XRobotsTagSummary = engine.process_response_sync(&mut ctx_preserve);
    assert_eq!(pr_resp.get_outcome(), XRobotsOutcome::PreservedExisting);
    assert_eq!(
        ctx_preserve.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
        "preserved"
    );

    let mut ctx_keepalive: Context = make_ctx("/page", None, 200);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_keepalive);
    let _: XRobotsTagSummary = engine.process_response_sync(&mut ctx_keepalive);
    let _: XRobotsTagSummary = engine.process_request_sync(&mut ctx_keepalive);
    let _: XRobotsTagSummary = engine.process_response_sync(&mut ctx_keepalive);
    let shared_arc: Arc<dyn Any + Send + Sync> = ctx_keepalive
        .get_attributes()
        .values()
        .next()
        .unwrap()
        .clone();
    store_summary(&mut ctx_keepalive, XRobotsTagSummary::default());
    drop(shared_arc);
    let _: Option<Arc<dyn Any + Send + Sync>> = ctx_keepalive
        .get_mut_attributes()
        .insert(ATTR_X_ROBOTS_SUMMARY_MAP_KEY.to_owned(), Arc::new(1u8));
    store_summary(&mut ctx_keepalive, XRobotsTagSummary::default());

    for i in 0..20usize {
        cfg = cfg.with_excluded_path(format!("/excl-{i}"));
    }
    let large_engine: XRobotsTagEngine = XRobotsTagEngine::compile(
        cfg.with_path_rule(XRobotsTagPathRule::new("/").with_name("root-catch")),
    )
    .unwrap();
    let mut ctx_large_miss: Context = make_ctx("/env", None, 200);
    let lm_sum: XRobotsTagSummary = large_engine.process_response_sync(&mut ctx_large_miss);
    assert_eq!(lm_sum.get_source(), XRobotsRuleSource::PathRule);

    let mut ctx_large: Context = make_ctx("/excl-12", None, 200);
    for i in 0..20usize {
        set_req_header(ctx_large.get_mut_request(), &format!("x-req-{i}"), "v");
        let _: &mut Response = ctx_large
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
        ctx_large.set_attribute(format!("attr-{i}"), i);
    }
    set_req_header(ctx_large.get_mut_request(), "host", "prod.example.com");
    let _: &mut Response = ctx_large
        .get_mut_response()
        .set_header(HEADER_X_ROBOTS_TAG, "all");
    let _: XRobotsTagSummary = large_engine.process_request_sync(&mut ctx_large);
    let l_resp: XRobotsTagSummary = large_engine.process_response_sync(&mut ctx_large);
    assert_eq!(l_resp.get_outcome(), XRobotsOutcome::Bypassed);

    let mut ctx_large_hit: Context = make_ctx("/unmatched", None, 200);
    for i in 0..20usize {
        set_req_header(ctx_large_hit.get_mut_request(), &format!("x-req-{i}"), "v");
        let _: &mut Response = ctx_large_hit
            .get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
        ctx_large_hit.set_attribute(format!("attr-{i}"), i);
    }
    set_req_header(ctx_large_hit.get_mut_request(), "host", "prod.example.com");
    let _: &mut Response = ctx_large_hit
        .get_mut_response()
        .set_header(HEADER_X_ROBOTS_TAG, "all");
    let _: XRobotsTagSummary = large_engine.process_request_sync(&mut ctx_large_hit);
    let _: XRobotsTagSummary = large_engine.process_request_sync(&mut ctx_large_hit);
    let lh_resp: XRobotsTagSummary = large_engine.process_response_sync(&mut ctx_large_hit);
    assert_eq!(lh_resp.get_outcome(), XRobotsOutcome::PreservedExisting);
    assert!(XRobotsTagPlugin::summary(&ctx_large_hit).is_some());

    let mut ctx_large_no_attr: Context = make_ctx("/other", None, 200);
    for i in 0..20usize {
        ctx_large_no_attr.set_attribute(format!("other-{i}"), i);
    }
    assert!(XRobotsTagPlugin::summary(&ctx_large_no_attr).is_none());
    let mut ctx_small_no_attr: Context = make_ctx("/other", None, 200);
    ctx_small_no_attr.set_attribute("k1", 1usize);
    assert!(XRobotsTagPlugin::summary(&ctx_small_no_attr).is_none());
    store_summary(&mut ctx_small_no_attr, XRobotsTagSummary::default());
    assert!(XRobotsTagPlugin::summary(&make_ctx("/empty", None, 200)).is_none());

    let mut ctx_root_excl: Context = make_ctx("/anything", None, 200);
    let root_excl_engine: XRobotsTagEngine =
        XRobotsTagEngine::compile(XRobotsTagConfig::default().with_excluded_path("/")).unwrap();
    let re_sum: XRobotsTagSummary = root_excl_engine.process_response_sync(&mut ctx_root_excl);
    assert_eq!(re_sum.get_source(), XRobotsRuleSource::Default);

    let snap: XRobotsTagMetricsSnapshot = engine.metrics();
    assert!(snap.get_requests_checked() > 0);
    assert!(snap.get_responses_checked() > 0);
    assert!(snap.get_headers_applied() > 0);
    assert!(snap.get_staging_host_matches() > 0);
    assert!(snap.get_path_rule_matches() > 0);
    assert!(snap.get_extension_rule_matches() > 0);
    assert!(snap.get_preserved_existing() > 0);
    assert!(snap.get_bypassed() > 0);
    assert_eq!(ATTR_X_ROBOTS_TAG_SUMMARY, "hyperlane_x_robots_tag_summary");
}

async fn make_tcp_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
}

#[test]
fn test_plugin_lifecycle_and_hooks() {
    let rt: Runtime = Runtime::new().unwrap();
    rt.block_on(async {
        let (mut stream, _client): (Stream, TcpStream) = make_tcp_pair().await;
        let mut ctx: Context = make_ctx("/before-init", None, 200);

        assert!(XRobotsTagPlugin::engine().is_none());
        assert!(XRobotsTagPlugin::metrics().is_none());
        assert_eq!(
            XRobotsTagRequestHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        assert_eq!(
            XRobotsTagResponseHook::try_handle_sync(&mut stream, &mut ctx),
            Some(Status::Continue)
        );
        let req_hook: XRobotsTagRequestHook =
            XRobotsTagRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_hook: XRobotsTagResponseHook =
            XRobotsTagResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );

        let installed: XRobotsTagEngine =
            XRobotsTagPlugin::init(XRobotsTagConfig::from_preset(XRobotsTagPreset::NoIndexAll))
                .unwrap();
        assert!(
            XRobotsTagPlugin::init(XRobotsTagConfig::from_preset(XRobotsTagPreset::NoIndexAll))
                .is_err()
        );
        assert!(XRobotsTagPlugin::engine().is_some());

        let mut ctx_sync: Context = make_ctx("/sync-route", None, 200);
        assert_eq!(
            XRobotsTagRequestHook::try_handle_sync(&mut stream, &mut ctx_sync),
            Some(Status::Continue)
        );
        assert_eq!(
            XRobotsTagResponseHook::try_handle_sync(&mut stream, &mut ctx_sync),
            Some(Status::Continue)
        );
        assert_eq!(
            ctx_sync.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
            "noindex, nofollow"
        );
        assert_eq!(
            XRobotsTagPlugin::summary(&ctx_sync).unwrap().get_outcome(),
            XRobotsOutcome::Applied
        );

        let mut ctx_async: Context = make_ctx("/async-route", None, 200);
        let req_hook2: XRobotsTagRequestHook =
            XRobotsTagRequestHook::new(&mut stream, &mut ctx_async).await;
        assert_eq!(
            req_hook2.handle(&mut stream, &mut ctx_async).await,
            Status::Continue
        );
        let resp_hook2: XRobotsTagResponseHook =
            XRobotsTagResponseHook::new(&mut stream, &mut ctx_async).await;
        assert_eq!(
            resp_hook2.handle(&mut stream, &mut ctx_async).await,
            Status::Continue
        );
        assert_eq!(
            ctx_async.get_response().get_header(HEADER_X_ROBOTS_TAG)[0],
            "noindex, nofollow"
        );

        let metrics: XRobotsTagMetricsSnapshot = XRobotsTagPlugin::metrics().unwrap();
        assert_eq!(metrics.get_requests_checked(), 2);
        assert_eq!(metrics.get_responses_checked(), 2);
        assert_eq!(metrics.get_headers_applied(), 2);
        assert_eq!(installed.metrics().get_headers_applied(), 2);

        let mut req_mixed_host: Request = Request::default();
        let _: Option<VecDeque<String>> = req_mixed_host.get_mut_headers().insert(
            "Host".to_owned(),
            VecDeque::from(["example.com".to_owned()]),
        );
        assert_eq!(
            find_request_host(req_mixed_host.get_headers()),
            Some("example.com")
        );

        let mut resp_ops: Response = Response::default();
        stamp_frozen_robots_headers(&mut resp_ops, &[]);
        let vals_two: [Box<str>; 2] = [Box::from("noindex"), Box::from("googlebot: nofollow")];
        let vals_one: [Box<str>; 1] = [Box::from("noindex")];
        let same_len_robots_hdr: String = "x".repeat(HEADER_X_ROBOTS_TAG.len());
        let _: Option<VecDeque<String>> = resp_ops
            .get_mut_headers()
            .insert(same_len_robots_hdr, VecDeque::from(["1".to_owned()]));
        let _: Option<VecDeque<String>> = resp_ops
            .get_mut_headers()
            .insert("x-other".to_owned(), VecDeque::from(["1".to_owned()]));
        stamp_frozen_robots_headers(&mut resp_ops, &vals_one);
        stamp_frozen_robots_headers(&mut resp_ops, &vals_one);
        stamp_frozen_robots_headers(&mut resp_ops, &vals_two);
        stamp_frozen_robots_headers(&mut resp_ops, &vals_one);
        resp_ops.get_mut_headers().reserve(32);
        stamp_frozen_robots_headers(&mut resp_ops, &vals_two);
        write_response_header_reuse(resp_ops.get_mut_headers(), HEADER_X_ROBOTS_RULE, "r1");
        write_response_header_reuse(resp_ops.get_mut_headers(), HEADER_X_ROBOTS_RULE, "r1");
        write_response_header_reuse(resp_ops.get_mut_headers(), HEADER_X_ROBOTS_RULE, "r2");
        resp_ops
            .get_mut_headers()
            .get_mut(HEADER_X_ROBOTS_RULE)
            .unwrap()
            .clear();
        write_response_header_reuse(resp_ops.get_mut_headers(), HEADER_X_ROBOTS_RULE, "r3");
        let mut h_small_wr: ResponseHeaders = ResponseHeaders::default();
        let same_len_rule_hdr: String = "x".repeat(HEADER_X_ROBOTS_RULE.len());
        let _: Option<VecDeque<String>> =
            h_small_wr.insert(same_len_rule_hdr, VecDeque::from(["1".to_owned()]));
        let _: Option<VecDeque<String>> =
            h_small_wr.insert("x-a".to_owned(), VecDeque::from(["1".to_owned()]));
        write_response_header_reuse(&mut h_small_wr, HEADER_X_ROBOTS_RULE, "r1");
        write_response_header_reuse(&mut h_small_wr, HEADER_X_ROBOTS_RULE, "r1");

        let diag_eng: XRobotsTagEngine = XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_emit_diagnostic_header(true)
                .with_policy(XRobotsTagPolicy::new(vec![XRobotsDirective::NoIndex]))
                .with_status_filter(XRobotsStatusFilter::SuccessOnly)
                .with_overwrite_existing(false),
        )
        .unwrap();
        let nodiag_eng: XRobotsTagEngine = XRobotsTagEngine::compile(
            XRobotsTagConfig::default()
                .with_emit_diagnostic_header(false)
                .with_policy(XRobotsTagPolicy::new(vec![XRobotsDirective::NoIndex]))
                .with_status_filter(XRobotsStatusFilter::SuccessOnly)
                .with_overwrite_existing(false),
        )
        .unwrap();

        let mut ctx_sum: Context = make_ctx("/sum", None, 200);
        let same_len_attr_key: String = "x".repeat(ATTR_X_ROBOTS_SUMMARY_MAP_KEY.len());
        let _: Option<ArcAnySendSync> = ctx_sum
            .get_mut_attributes()
            .insert(same_len_attr_key, Arc::new(1u8));
        let _: Option<ArcAnySendSync> = ctx_sum
            .get_mut_attributes()
            .insert("unrelated".to_owned(), Arc::new(1u8));
        assert!(load_summary(&ctx_sum).is_none());
        let _: XRobotsTagSummary = diag_eng.process_response_sync(&mut ctx_sum);
        let held_arc: ArcAnySendSync = Arc::clone(
            ctx_sum
                .get_attributes()
                .get(ATTR_X_ROBOTS_SUMMARY_MAP_KEY)
                .unwrap(),
        );
        let _: XRobotsTagSummary = diag_eng.process_response_sync(&mut ctx_sum);
        drop(held_arc);
        let _: Option<ArcAnySendSync> = ctx_sum
            .get_mut_attributes()
            .insert(ATTR_X_ROBOTS_SUMMARY_MAP_KEY.to_owned(), Arc::new(9u8));
        let _: XRobotsTagSummary = diag_eng.process_response_sync(&mut ctx_sum);
        ctx_sum.get_mut_attributes().reserve(32);
        let _: XRobotsTagSummary = diag_eng.process_response_sync(&mut ctx_sum);

        let mut ctx_sf: Context = make_ctx("/sf", None, 500);
        assert_eq!(
            diag_eng.process_response_sync(&mut ctx_sf).get_outcome(),
            XRobotsOutcome::StatusFiltered
        );
        assert_eq!(
            ctx_sf.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
            RULE_LABEL_STATUS_FILTERED
        );
        let mut ctx_sf_nd: Context = make_ctx("/sf", None, 500);
        assert_eq!(
            nodiag_eng
                .process_response_sync(&mut ctx_sf_nd)
                .get_outcome(),
            XRobotsOutcome::StatusFiltered
        );
        let mut ctx_pres: Context = make_ctx("/pres", None, 200);
        ctx_pres
            .get_mut_response()
            .set_header(HEADER_X_ROBOTS_TAG, "all");
        assert_eq!(
            diag_eng.process_response_sync(&mut ctx_pres).get_outcome(),
            XRobotsOutcome::PreservedExisting
        );
        assert_eq!(
            ctx_pres.get_response().get_header(HEADER_X_ROBOTS_RULE)[0],
            RULE_LABEL_PRESERVED
        );
        let mut ctx_pres_nd: Context = make_ctx("/pres", None, 200);
        ctx_pres_nd
            .get_mut_response()
            .set_header(HEADER_X_ROBOTS_TAG, "all");
        assert_eq!(
            nodiag_eng
                .process_response_sync(&mut ctx_pres_nd)
                .get_outcome(),
            XRobotsOutcome::PreservedExisting
        );
    });
}
