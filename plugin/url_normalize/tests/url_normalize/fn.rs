use super::*;

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server, RequestConfig::default(), false);
    (stream, client)
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    let _: &mut Request = ctx
        .get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

fn set_query_vals(ctx: &mut Context, key: &str, vals: &[&str]) {
    let mut q: VecDeque<String> = VecDeque::new();
    for &v in vals {
        q.push_back(v.to_owned());
    }
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_querys()
        .insert(key.to_owned(), q);
}

#[test]
fn test_presets_builders_validation_errors_and_debug() {
    let default_cfg: UrlNormalizeConfig = UrlNormalizeConfig::default();
    assert_eq!(
        default_cfg,
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::CanonicalRedirect)
    );
    let silent: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::SilentRewrite);
    let strict: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::StrictRfc3986);
    let audit: UrlNormalizeEngine = UrlNormalizeEngine::from_preset(UrlNormalizePreset::AuditOnly);
    let disabled: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::Disabled);
    assert!(format!("{silent:?}").contains("UrlNormalizeEngine"));
    assert!(format!("{strict:?}").contains("Redirect"));
    assert!(format!("{audit:?}").contains("AuditOnly"));
    assert!(format!("{disabled:?}").contains("false"));

    let built: UrlNormalizeConfig = UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
        .with_enabled(true)
        .with_action(UrlNormalizeAction::Rewrite)
        .with_redirect_status(UrlNormalizeRedirectStatus::Found)
        .with_redirect_methods(METHOD_MASK_ALL)
        .with_collapse_slashes(true)
        .with_remove_dot_segments(true)
        .with_uppercase_percent_encoding(true)
        .with_decode_unreserved(true)
        .with_reject_malformed_percent(true)
        .with_lowercase_path(true)
        .with_trailing_slash(UrlTrailingSlashPolicy::Add)
        .with_sort_query_params(true)
        .with_strip_empty_query_params(true)
        .with_emit_diagnostic_header(true)
        .with_redirect_cache_control("public, max-age=60")
        .with_excluded_path("/")
        .with_excluded_path("/healthz/")
        .with_excluded_path("/metrics")
        .with_excluded_prefix("/")
        .with_excluded_prefix("/api/v1/");
    let compiled: UrlNormalizeEngine = UrlNormalizeEngine::compile(built).unwrap();
    assert_eq!(compiled.normalize_url("/any/path").unwrap(), None);

    assert_eq!(
        UrlNormalizeRedirectStatus::MovedPermanently.status_code(),
        301
    );
    assert_eq!(UrlNormalizeRedirectStatus::Found.status_code(), 302);
    assert_eq!(
        UrlNormalizeRedirectStatus::TemporaryRedirect.status_code(),
        307
    );
    assert_eq!(
        UrlNormalizeRedirectStatus::PermanentRedirect.status_code(),
        308
    );
    assert_eq!(
        UrlNormalizeRedirectStatus::MovedPermanently.status_line(),
        STATUS_LINE_301
    );
    assert_eq!(
        UrlNormalizeRedirectStatus::Found.status_line(),
        STATUS_LINE_302
    );
    assert_eq!(
        UrlNormalizeRedirectStatus::TemporaryRedirect.status_line(),
        STATUS_LINE_307
    );
    assert_eq!(
        UrlNormalizeRedirectStatus::PermanentRedirect.status_line(),
        STATUS_LINE_308
    );

    assert_eq!(
        UrlNormalizeOutcome::AlreadyCanonical.diagnostic_label(),
        DIAG_CANONICAL
    );
    assert_eq!(
        UrlNormalizeOutcome::Rewritten.diagnostic_label(),
        DIAG_REWRITTEN
    );
    assert_eq!(
        UrlNormalizeOutcome::Redirected.diagnostic_label(),
        DIAG_REDIRECTED
    );
    assert_eq!(UrlNormalizeOutcome::Audited.diagnostic_label(), DIAG_AUDIT);
    assert_eq!(
        UrlNormalizeOutcome::Bypassed.diagnostic_label(),
        DIAG_BYPASSED
    );
    assert_eq!(
        UrlNormalizeOutcome::RejectedUnsafe.diagnostic_label(),
        DIAG_BYPASSED
    );

    let err_path: UrlNormalizeError = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default().with_excluded_path("no-leading-slash"),
    )
    .unwrap_err();
    assert!(err_path.to_string().contains("no-leading-slash"));
    let err_prefix_empty: UrlNormalizeError =
        UrlNormalizeEngine::compile(UrlNormalizeConfig::default().with_excluded_prefix(""))
            .unwrap_err();
    assert!(err_prefix_empty.to_string().contains(ERR_INVALID_PATH));
    let err_path_space: UrlNormalizeError =
        UrlNormalizeEngine::compile(UrlNormalizeConfig::default().with_excluded_path("/bad path"))
            .unwrap_err();
    assert!(matches!(err_path_space, UrlNormalizeError::InvalidPath(_)));
    let err_path_ctl: UrlNormalizeError =
        UrlNormalizeEngine::compile(UrlNormalizeConfig::default().with_excluded_path("/bad\npath"))
            .unwrap_err();
    assert!(matches!(err_path_ctl, UrlNormalizeError::InvalidPath(_)));

    let err_cc_empty: UrlNormalizeError = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default().with_redirect_cache_control("   "),
    )
    .unwrap_err();
    assert!(err_cc_empty.to_string().contains(ERR_INVALID_CACHE_CONTROL));
    let err_cc_ctl: UrlNormalizeError = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default().with_redirect_cache_control("no-cache\r\nX: 1"),
    )
    .unwrap_err();
    assert!(matches!(
        err_cc_ctl,
        UrlNormalizeError::InvalidCacheControl(_)
    ));
    let err_cc_del: UrlNormalizeError = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default().with_redirect_cache_control("ok\x7f"),
    )
    .unwrap_err();
    assert!(matches!(
        err_cc_del,
        UrlNormalizeError::InvalidCacheControl(_)
    ));
    let long_cc: String = "a".repeat(MAX_CACHE_CONTROL_LEN + 1);
    let err_cc_long: UrlNormalizeError = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default().with_redirect_cache_control(long_cc),
    )
    .unwrap_err();
    assert!(matches!(
        err_cc_long,
        UrlNormalizeError::InvalidCacheControl(_)
    ));
    assert!(
        UrlNormalizeEngine::compile(
            UrlNormalizeConfig::default().with_redirect_cache_control("public,\tmax-age=60"),
        )
        .is_ok()
    );
    assert_eq!(
        UrlNormalizeError::AlreadyInitialized.to_string(),
        ERR_ALREADY_INITIALIZED
    );
}

#[test]
fn test_simd_fast_scanner_and_rfc3986_normalization() {
    let strict: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::StrictRfc3986);

    assert_eq!(strict.normalize_url("/").unwrap(), None);
    assert_eq!(strict.normalize_url("/api/v1/users").unwrap(), None);
    assert_eq!(
        strict
            .normalize_url("/api/v1/organizations/acme/projects/42/deployments/latest")
            .unwrap(),
        None
    );

    let dup_short: String = concat!("/", "/api", "/", "/v1").to_owned();
    assert_eq!(
        strict.normalize_url(&dup_short).unwrap(),
        Some("/api/v1".to_owned())
    );
    let dup_long_head: String = concat!("/", "/0123456789abcdef/segment/extra/path").to_owned();
    assert_eq!(
        strict.normalize_url(&dup_long_head).unwrap(),
        Some("/0123456789abcdef/segment/extra/path".to_owned())
    );
    let dup_long_tail: String = concat!("/0123456789abcdef/segment/extra", "/", "/tail").to_owned();
    assert_eq!(
        strict.normalize_url(&dup_long_tail).unwrap(),
        Some("/0123456789abcdef/segment/extra/tail".to_owned())
    );

    assert_eq!(
        strict.normalize_url("/a/b/c/./../../g").unwrap(),
        Some("/a/g".to_owned())
    );
    assert_eq!(
        strict.normalize_url("/../../root/clamp").unwrap(),
        Some("/root/clamp".to_owned())
    );
    assert_eq!(
        strict.normalize_url("/a/b/.").unwrap(),
        Some("/a/b".to_owned())
    );
    assert_eq!(
        strict.normalize_url("/a/b/..").unwrap(),
        Some("/a".to_owned())
    );
    assert_eq!(strict.normalize_url("/..").unwrap(), Some("/".to_owned()));
    assert_eq!(
        strict
            .normalize_url("/0123456789abcdef/segment/./extra/path")
            .unwrap(),
        Some("/0123456789abcdef/segment/extra/path".to_owned())
    );
    assert_eq!(
        strict
            .normalize_url("/0123456789abcdef/segment/extra/./tail")
            .unwrap(),
        Some("/0123456789abcdef/segment/extra/tail".to_owned())
    );

    assert_eq!(
        strict.normalize_url("/%7euser/%2fitem/%41%42").unwrap(),
        Some("/~user/%2Fitem/ab".to_owned())
    );
    assert_eq!(
        strict
            .normalize_url("/0123456789abcdef/segment/extra/%2f")
            .unwrap(),
        Some("/0123456789abcdef/segment/extra/%2F".to_owned())
    );
    assert_eq!(
        strict
            .normalize_url("/0123456789abcdef/segment/extra/Upper")
            .unwrap(),
        Some("/0123456789abcdef/segment/extra/upper".to_owned())
    );
    assert_eq!(
        strict
            .normalize_url("/Upper/0123456789abcdef/segment/extra")
            .unwrap(),
        Some("/upper/0123456789abcdef/segment/extra".to_owned())
    );
    assert_eq!(
        strict.normalize_url("/items/?b=2&a=1&empty=&flag").unwrap(),
        Some("/items?a=1&b=2".to_owned())
    );
    assert_eq!(
        strict.normalize_url("/items?&&empty=").unwrap(),
        Some("/items".to_owned())
    );
    assert_eq!(strict.normalize_url("/items?a=1&b=2").unwrap(), None);

    assert!(strict.normalize_url("").is_err());
    assert!(strict.normalize_url("relative/path").is_err());
    assert!(strict.normalize_url("/bad\x01short").is_err());
    assert!(strict.normalize_url("/bad\\short").is_err());
    assert!(strict.normalize_url("/bad\x7fshort").is_err());
    assert!(
        strict
            .normalize_url("/bad\x01/0123456789abcdef/long/path")
            .is_err()
    );
    assert!(
        strict
            .normalize_url("/0123456789abcdef/long/path/\x7f")
            .is_err()
    );
    assert!(
        strict
            .normalize_url("/0123456789abcdef/long/path\\bad")
            .is_err()
    );
    assert!(strict.normalize_url("/bad%2").is_err());
    assert!(strict.normalize_url("/bad%ZZ").is_err());
    assert!(strict.normalize_url("/ok?bad=\x01val").is_err());
    assert!(
        strict
            .normalize_url("/ok?0123456789abcdef=1234567890\\bad")
            .is_err()
    );
    assert!(
        strict
            .normalize_url("/ok?0123456789abcdef\x00=1234567890123456")
            .is_err()
    );
    assert!(
        strict
            .normalize_url("/ok?0123456789abcdef=123456789012345\x7f")
            .is_err()
    );
    assert_eq!(
        strict
            .normalize_url("/ok?0123456789abcdef=1234567890123456")
            .unwrap(),
        None
    );

    let add_slash: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_trailing_slash(UrlTrailingSlashPolicy::Add)
            .with_decode_unreserved(false)
            .with_uppercase_percent_encoding(false)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(false)
            .with_sort_query_params(false)
            .with_strip_empty_query_params(false),
    )
    .unwrap();
    assert_eq!(add_slash.normalize_url("/").unwrap(), None);
    assert_eq!(add_slash.normalize_url("/docs/").unwrap(), None);
    assert_eq!(
        add_slash.normalize_url("/docs").unwrap(),
        Some("/docs/".to_owned())
    );
    assert_eq!(
        add_slash.normalize_url("/docs?k=1&flag&").unwrap(),
        Some("/docs/?k=1&flag".to_owned())
    );

    let lenient_pct: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_reject_malformed_percent(false)
            .with_remove_dot_segments(false)
            .with_collapse_slashes(true),
    )
    .unwrap();
    assert_eq!(lenient_pct.normalize_url("/a%ZZ").unwrap(), None);
    assert_eq!(
        lenient_pct
            .normalize_url(concat!("/a", "/", "/b%7e"))
            .unwrap(),
        Some("/a/b~".to_owned())
    );
    let preserve_dot: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(true)
            .with_decode_unreserved(false)
            .with_uppercase_percent_encoding(false),
    )
    .unwrap();
    let dbl: String = concat!("/a", "/", "/b/./c/").to_owned();
    assert_eq!(
        preserve_dot.normalize_url(&dbl).unwrap(),
        Some(concat!("/a", "/", "/b/c/").to_owned())
    );
    assert_eq!(
        preserve_dot.normalize_url("/%2f/a/..").unwrap(),
        Some("/%2f/".to_owned())
    );
    assert_eq!(
        preserve_dot.normalize_url("/a/b/.").unwrap(),
        Some("/a/b/".to_owned())
    );

    let keep_pct_no_upper: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_uppercase_percent_encoding(false)
            .with_decode_unreserved(true),
    )
    .unwrap();
    assert_eq!(keep_pct_no_upper.normalize_url("/%2f").unwrap(), None);
    assert_eq!(
        keep_pct_no_upper.normalize_url("/%41").unwrap(),
        Some("/A".to_owned())
    );

    let disabled: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::Disabled);
    assert_eq!(disabled.normalize_url("/a/..").unwrap(), None);
}

#[test]
fn test_engine_request_response_modes_exclusions_and_telemetry() {
    let disabled: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::Disabled);
    let mut ctx_dis: Context = make_ctx(Method::Get, "/a/..", HttpVersion::Http1_1);
    assert_eq!(
        disabled.evaluate_request(&mut ctx_dis),
        UrlNormalizeOutcome::Bypassed
    );
    disabled.apply_response(&mut ctx_dis);
    assert!(ctx_dis.get_response().get_headers().is_empty());

    let rewrite_engine: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_strip_empty_query_params(true)
            .with_sort_query_params(true)
            .with_emit_diagnostic_header(true)
            .with_excluded_path("/")
            .with_excluded_path("/healthz")
            .with_excluded_prefix("/internal"),
    )
    .unwrap();

    let mut ctx_ex_root: Context = make_ctx(Method::Get, "/", HttpVersion::Http1_1);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_ex_root),
        UrlNormalizeOutcome::Bypassed
    );
    let mut ctx_ex_exact: Context = make_ctx(Method::Get, "/healthz", HttpVersion::Http1_1);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_ex_exact),
        UrlNormalizeOutcome::Bypassed
    );
    let mut ctx_ex_pref: Context = make_ctx(Method::Get, "/internal/status", HttpVersion::Http1_1);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_ex_pref),
        UrlNormalizeOutcome::Bypassed
    );
    let mut ctx_no_ex: Context = make_ctx(Method::Get, "/internal2/status", HttpVersion::Http1_1);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_no_ex),
        UrlNormalizeOutcome::AlreadyCanonical
    );

    let mut ctx_rw: Context = make_ctx(Method::Post, "/users/./42/../99", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_rw, "tag", &["z", "a"]);
    set_query_vals(&mut ctx_rw, "empty", &[""]);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_rw),
        UrlNormalizeOutcome::Rewritten
    );
    assert_eq!(ctx_rw.get_request().get_path(), "/users/99");
    assert!(!ctx_rw.get_request().get_querys().contains_key("empty"));
    assert_eq!(
        ctx_rw
            .get_request()
            .get_querys()
            .get("tag")
            .unwrap()
            .front()
            .unwrap(),
        "a"
    );
    let summary: UrlNormalizeSummary = UrlNormalizePlugin::get_summary(&ctx_rw).unwrap();
    assert_eq!(summary.get_outcome(), UrlNormalizeOutcome::Rewritten);
    assert!(summary.get_path_changed());
    assert!(summary.get_query_changed());
    rewrite_engine.apply_response(&mut ctx_rw);
    assert_eq!(
        ctx_rw
            .get_response()
            .get_headers()
            .get(HEADER_X_URL_NORMALIZED)
            .unwrap()
            .front()
            .unwrap(),
        DIAG_REWRITTEN
    );
    rewrite_engine.apply_response(&mut ctx_rw);
    let mut ctx_no_sum: Context = make_ctx(Method::Get, "/plain", HttpVersion::Http1_1);
    rewrite_engine.apply_response(&mut ctx_no_sum);
    assert!(ctx_no_sum.get_response().get_headers().is_empty());

    let mut ctx_q_only: Context = make_ctx(Method::Get, "/plain", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_q_only, "empty", &[""]);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_q_only),
        UrlNormalizeOutcome::Rewritten
    );
    assert_eq!(ctx_q_only.get_request().get_path(), "/plain");

    let mut ctx_no_change_pct: Context = make_ctx(Method::Get, "/a%2F", HttpVersion::Http1_1);
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_no_change_pct),
        UrlNormalizeOutcome::AlreadyCanonical
    );

    let audit_engine: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::AuditOnly);
    let mut ctx_aud: Context = make_ctx(Method::Get, "/shop/items/", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_aud, "b", &["2"]);
    set_query_vals(&mut ctx_aud, "a", &["1"]);
    assert_eq!(
        audit_engine.evaluate_request(&mut ctx_aud),
        UrlNormalizeOutcome::Audited
    );
    let aud_sum: UrlNormalizeSummary = UrlNormalizePlugin::get_summary(&ctx_aud).unwrap();
    assert_eq!(
        aud_sum.try_get_redirect_location().as_deref(),
        Some("/shop/items?a=1&b=2")
    );
    audit_engine.apply_response(&mut ctx_aud);

    let redir_engine: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::StrictRfc3986)
            .with_redirect_cache_control("public, max-age=3600")
            .with_emit_diagnostic_header(true),
    )
    .unwrap();

    let mut ctx_post_bypass: Context = make_ctx(Method::Post, "/Shop/", HttpVersion::Http1_1);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_post_bypass),
        UrlNormalizeOutcome::Bypassed
    );

    let mut ctx_redir_h2: Context = make_ctx(Method::Get, "/Shop/Items/", HttpVersion::Http2);
    for i in 0..18usize {
        set_query_vals(&mut ctx_redir_h2, &format!("k{i:02}"), &[&format!("v{i}")]);
    }
    set_query_vals(&mut ctx_redir_h2, "empty_drop", &[""]);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_redir_h2),
        UrlNormalizeOutcome::Redirected
    );
    assert_eq!(ctx_redir_h2.get_response().get_status_code(), 301);
    assert!(
        ctx_redir_h2
            .get_response()
            .get_headers()
            .contains_key(CACHE_CONTROL)
    );
    assert!(
        ctx_redir_h2
            .get_response()
            .get_headers()
            .contains_key(HEADER_X_URL_NORMALIZED)
    );

    let mut ctx_redir_empty_q: Context = make_ctx(Method::Get, "/Shop/", HttpVersion::Http2);
    set_query_vals(&mut ctx_redir_empty_q, "empty_only", &[""]);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_redir_empty_q),
        UrlNormalizeOutcome::Redirected
    );
    assert_eq!(
        UrlNormalizePlugin::get_summary(&ctx_redir_empty_q)
            .unwrap()
            .try_get_redirect_location()
            .as_deref(),
        Some("/shop")
    );

    let mut ctx_bad_q_key: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_bad_q_key, "bad\x01key", &["1"]);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_bad_q_key),
        UrlNormalizeOutcome::RejectedUnsafe
    );
    let mut ctx_bad_q_val: Context = make_ctx(Method::Head, "/ok", HttpVersion::Http2);
    set_query_vals(&mut ctx_bad_q_val, "k", &["bad\x01val"]);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_bad_q_val),
        UrlNormalizeOutcome::RejectedUnsafe
    );
    assert!(ctx_bad_q_val.get_response().get_body().is_empty());

    let mut ctx_bad_pct: Context = make_ctx(Method::Get, "/bad%ZZ", HttpVersion::Http2);
    assert_eq!(
        redir_engine.evaluate_request(&mut ctx_bad_pct),
        UrlNormalizeOutcome::RejectedUnsafe
    );
    assert_eq!(ctx_bad_pct.get_response().get_status_code(), 400);

    let long_path: String = format!("/{}/", "a".repeat(REDIRECT_WIRE_STACK_CAP + 64));
    let mut ctx_long_h1: Context = make_ctx(Method::Get, &long_path, HttpVersion::Http1_1);
    let (long_out, long_wire): EvalRequestOutput =
        redir_engine.evaluate_request_internal(&mut ctx_long_h1, true);
    assert_eq!(long_out, UrlNormalizeOutcome::Redirected);
    assert!(long_wire.unwrap().len() > REDIRECT_WIRE_STACK_CAP);

    let mut ctx_bad_h1_head: Context = make_ctx(Method::Head, "/bad%ZZ", HttpVersion::Http1_1);
    let (head_out, head_wire): EvalRequestOutput =
        redir_engine.evaluate_request_internal(&mut ctx_bad_h1_head, true);
    assert_eq!(head_out, UrlNormalizeOutcome::RejectedUnsafe);
    assert_eq!(head_wire.unwrap().as_ref(), WIRE_400_HEAD);

    let mut ctx_bad_h1_get: Context = make_ctx(Method::Get, "/bad%ZZ", HttpVersion::Http1_1);
    let (get_out, get_wire): EvalRequestOutput =
        redir_engine.evaluate_request_internal(&mut ctx_bad_h1_get, true);
    assert_eq!(get_out, UrlNormalizeOutcome::RejectedUnsafe);
    assert!(get_wire.unwrap().ends_with(REJECT_400_BODY));

    let mut ctx_unsafe_h1_head: Context = make_ctx(Method::Head, "/bad\x01", HttpVersion::Http1_1);
    let (uh_out, uh_wire): EvalRequestOutput =
        redir_engine.evaluate_request_internal(&mut ctx_unsafe_h1_head, true);
    assert_eq!(uh_out, UrlNormalizeOutcome::RejectedUnsafe);
    assert_eq!(uh_wire.unwrap().as_ref(), WIRE_400_HEAD);

    let mut ctx_unsafe_h1_get: Context = make_ctx(Method::Get, "/bad\x01", HttpVersion::Http1_1);
    let (ug_out, ug_wire): EvalRequestOutput =
        redir_engine.evaluate_request_internal(&mut ctx_unsafe_h1_get, true);
    assert_eq!(ug_out, UrlNormalizeOutcome::RejectedUnsafe);
    assert!(ug_wire.unwrap().ends_with(REJECT_400_BODY));

    let mut ctx_large: Context = make_ctx(Method::Get, "/plain", HttpVersion::Http1_1);
    for i in 0..20usize {
        let _: Option<ArcAnySendSync> = ctx_large
            .get_mut_attributes()
            .insert(format!("k_{i}"), Arc::new(i));
        let mut dq: VecDeque<String> = VecDeque::new();
        dq.push_back(format!("v_{i}"));
        let _: Option<VecDeque<String>> = ctx_large
            .get_mut_response()
            .get_mut_headers()
            .insert(format!("x-pad-{i}"), dq);
    }
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_large),
        UrlNormalizeOutcome::AlreadyCanonical
    );
    assert_eq!(
        rewrite_engine.evaluate_request(&mut ctx_large),
        UrlNormalizeOutcome::AlreadyCanonical
    );
    assert!(UrlNormalizePlugin::get_summary(&ctx_large).is_some());
    rewrite_engine.apply_response(&mut ctx_large);
    rewrite_engine.apply_response(&mut ctx_large);

    let mut empty_dq_headers: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        empty_dq_headers.insert(HEADER_X_URL_NORMALIZED.to_owned(), VecDeque::new());
    write_response_header_reuse(
        &mut empty_dq_headers,
        HEADER_X_URL_NORMALIZED,
        DIAG_CANONICAL,
    );
    assert_eq!(
        empty_dq_headers
            .get(HEADER_X_URL_NORMALIZED)
            .unwrap()
            .front()
            .unwrap(),
        DIAG_CANONICAL
    );

    assert_eq!(method_to_bit(&Method::Get), METHOD_BIT_GET);
    assert_eq!(method_to_bit(&Method::Head), METHOD_BIT_HEAD);
    assert_eq!(method_to_bit(&Method::Post), METHOD_BIT_POST);
    assert_eq!(method_to_bit(&Method::Put), METHOD_BIT_PUT);
    assert_eq!(method_to_bit(&Method::Patch), METHOD_BIT_PATCH);
    assert_eq!(method_to_bit(&Method::Delete), METHOD_BIT_DELETE);
    assert_eq!(method_to_bit(&Method::Options), METHOD_BIT_OPTIONS);
    assert_eq!(method_to_bit(&Method::Trace), METHOD_BIT_OTHER);

    let snap: UrlNormalizeMetricsSnapshot = redir_engine.metrics();
    assert!(snap.get_requests_evaluated() >= 8);
    assert!(snap.get_redirected() >= 3);
    assert!(snap.get_rejected_unsafe() >= 5);
    assert!(snap.get_bypassed() >= 1);
    assert!(snap.get_diagnostic_headers_written() >= 3);

    let rw_snap: UrlNormalizeMetricsSnapshot = rewrite_engine.metrics();
    assert!(rw_snap.get_rewritten() >= 2);
    assert!(rw_snap.get_already_canonical() >= 3);
    assert!(audit_engine.metrics().get_audited() >= 1);
}

#[tokio::test]
async fn test_global_lifecycle_and_hooks_end_to_end() {
    assert!(!UrlNormalizePlugin::is_initialized());
    assert!(UrlNormalizePlugin::engine().is_none());
    assert!(UrlNormalizePlugin::metrics().is_none());

    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx(Method::Get, "/Shop/", HttpVersion::Http1_1);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut stream_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        UrlNormalizeResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook_u: UrlNormalizeResponseHook =
        UrlNormalizeResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );

    let cfg: UrlNormalizeConfig =
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::CanonicalRedirect)
            .with_redirect_cache_control("public, max-age=120")
            .with_emit_diagnostic_header(true);
    let _engine: UrlNormalizeEngine = UrlNormalizePlugin::init(cfg).unwrap();
    assert!(UrlNormalizePlugin::is_initialized());
    assert!(UrlNormalizePlugin::engine().is_some());
    assert!(UrlNormalizePlugin::metrics().is_some());
    assert_eq!(
        UrlNormalizePlugin::init_preset(UrlNormalizePreset::SilentRewrite).unwrap_err(),
        UrlNormalizeError::AlreadyInitialized
    );

    let (mut stream_ok, _client_ok): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_ok: Context = make_ctx(Method::Get, "/canonical/path", HttpVersion::Http1_1);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_ok, &mut ctx_ok),
        Some(Status::Continue)
    );
    let resp_hook_ok: UrlNormalizeResponseHook =
        UrlNormalizeResponseHook::new(&mut stream_ok, &mut ctx_ok).await;
    assert_eq!(
        resp_hook_ok.handle(&mut stream_ok, &mut ctx_ok).await,
        Status::Continue
    );
    assert_eq!(
        ctx_ok
            .get_response()
            .get_headers()
            .get(HEADER_X_URL_NORMALIZED)
            .unwrap()
            .front()
            .unwrap(),
        DIAG_CANONICAL
    );

    let (mut stream_redir, mut client_redir): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_redir: Context = make_ctx(Method::Get, "/items/", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_redir, "b", &["2"]);
    set_query_vals(&mut ctx_redir, "a", &["1"]);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_redir, &mut ctx_redir),
        None
    );
    let hook_r: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_redir, &mut ctx_redir).await;
    assert_eq!(
        hook_r.handle(&mut stream_redir, &mut ctx_redir).await,
        Status::Reject
    );
    drop(stream_redir);
    let mut wire_buf: Vec<u8> = Vec::new();
    let _: usize = client_redir.read_to_end(&mut wire_buf).await.unwrap();
    let wire_str: String = String::from_utf8(wire_buf).unwrap();
    assert!(wire_str.starts_with("HTTP/1.1 308 Permanent Redirect\r\n"));
    assert!(wire_str.contains("location: /items?a=1&b=2\r\n"));
    assert!(wire_str.contains("cache-control: public, max-age=120\r\n"));
    assert!(wire_str.contains("x-url-normalized: redirected\r\n"));

    let (mut stream_h2, mut client_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2: Context = make_ctx(Method::Get, "/items/", HttpVersion::Http2);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_h2, &mut ctx_h2),
        None
    );
    let hook_h2: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_h2, &mut ctx_h2).await;
    assert_eq!(
        hook_h2.handle(&mut stream_h2, &mut ctx_h2).await,
        Status::Reject
    );
    drop(stream_h2);
    let mut h2_buf: Vec<u8> = Vec::new();
    let _: usize = client_h2.read_to_end(&mut h2_buf).await.unwrap();
    assert!(!h2_buf.is_empty());

    let (mut stream_direct, _client_direct): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct_ok: Context = make_ctx(Method::Get, "/direct/ok", HttpVersion::Http1_1);
    let hook_d1: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_direct, &mut ctx_direct_ok).await;
    assert_eq!(
        hook_d1.handle(&mut stream_direct, &mut ctx_direct_ok).await,
        Status::Continue
    );

    let (mut stream_d2, mut client_d2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct_redir: Context = make_ctx(Method::Get, "/direct/", HttpVersion::Http1_1);
    let hook_d2: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_d2, &mut ctx_direct_redir).await;
    assert_eq!(
        hook_d2.handle(&mut stream_d2, &mut ctx_direct_redir).await,
        Status::Reject
    );
    drop(stream_d2);
    let mut d2_buf: Vec<u8> = Vec::new();
    let _: usize = client_d2.read_to_end(&mut d2_buf).await.unwrap();
    assert!(
        String::from_utf8(d2_buf)
            .unwrap()
            .contains("location: /direct\r\n")
    );

    let (mut stream_d3, mut client_d3): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct_h2: Context = make_ctx(Method::Get, "/direct/", HttpVersion::Http2);
    let hook_d3: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_d3, &mut ctx_direct_h2).await;
    assert_eq!(
        hook_d3.handle(&mut stream_d3, &mut ctx_direct_h2).await,
        Status::Reject
    );
    drop(stream_d3);
    let mut d3_buf: Vec<u8> = Vec::new();
    let _: usize = client_d3.read_to_end(&mut d3_buf).await.unwrap();
    assert!(!d3_buf.is_empty());

    assert!(take_pending_wire(&mut ctx_direct_ok).is_none());

    assert!(has_unsafe_url_byte_simd(b"a\x7fb"));
    assert!(has_unsafe_url_byte_simd(b"a\\b"));
    assert!(!has_unsafe_url_byte_simd(b"abc"));

    let minimal_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
            .with_enabled(true)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(false)
            .with_uppercase_percent_encoding(false)
            .with_decode_unreserved(false)
            .with_reject_malformed_percent(false)
            .with_lowercase_path(false)
            .with_sort_query_params(false)
            .with_strip_empty_query_params(false)
            .with_trailing_slash(UrlTrailingSlashPolicy::Preserve),
    )
    .unwrap();
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdef/ghijklmnop", &minimal_eng.inner),
        PathScanStatus::Canonical
    );
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdef\x01/ghijklmnop", &minimal_eng.inner),
        PathScanStatus::Unsafe
    );
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdef/ghijklmnop\x7f", &minimal_eng.inner),
        PathScanStatus::Unsafe
    );
    assert!(normalize_path_full("", &minimal_eng.inner).is_none());
    assert!(normalize_path_full("no-slash", &minimal_eng.inner).is_none());
    assert!(normalize_path_full("/bad\x01path", &minimal_eng.inner).is_none());

    let upper_only: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
            .with_enabled(true)
            .with_lowercase_path(true)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(false)
            .with_uppercase_percent_encoding(false)
            .with_decode_unreserved(false)
            .with_reject_malformed_percent(false),
    )
    .unwrap();
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdef/ghijklmnoP", &upper_only.inner),
        PathScanStatus::NeedsNormalize
    );
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdeF/ghijklmnop", &upper_only.inner),
        PathScanStatus::NeedsNormalize
    );

    let pct_only: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
            .with_enabled(true)
            .with_uppercase_percent_encoding(true)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(false),
    )
    .unwrap();
    assert_eq!(
        scan_path_canonical_fast(b"/0123456789abcdef/ghijkl%2f", &pct_only.inner),
        PathScanStatus::NeedsNormalize
    );

    let dot_no_collapse: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
            .with_enabled(true)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(true),
    )
    .unwrap();
    assert_eq!(
        normalize_path_full(concat!("/a", "/", "/b/./c"), &dot_no_collapse.inner).as_deref(),
        Some(concat!("/a", "/", "/b/c"))
    );
    assert_eq!(
        normalize_path_full("/a/b/c", &minimal_eng.inner).as_deref(),
        Some("/a/b/c")
    );

    let mut q_unsafe_k: Request = Request::default();
    let _: Option<VecDeque<String>> = q_unsafe_k
        .get_mut_querys()
        .insert("k\r".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(
        inspect_request_querys(q_unsafe_k.get_querys(), &minimal_eng.inner),
        (true, false)
    );

    let mut q_unsafe_v: Request = Request::default();
    let _: Option<VecDeque<String>> = q_unsafe_v
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v\n".to_owned()]));
    assert_eq!(
        inspect_request_querys(q_unsafe_v.get_querys(), &minimal_eng.inner),
        (true, false)
    );

    let mut q_sorted_multi: Request = Request::default();
    let _: Option<VecDeque<String>> = q_sorted_multi.get_mut_querys().insert(
        "k".to_owned(),
        VecDeque::from(["a".to_owned(), "b".to_owned()]),
    );
    assert_eq!(
        inspect_request_querys(q_sorted_multi.get_querys(), &minimal_eng.inner),
        (false, false)
    );
    normalize_request_querys_in_place(q_sorted_multi.get_mut_querys(), &minimal_eng.inner);

    let sort_eng: UrlNormalizeEngine =
        UrlNormalizeEngine::from_preset(UrlNormalizePreset::StrictRfc3986);
    assert_eq!(
        inspect_request_querys(q_sorted_multi.get_querys(), &sort_eng.inner),
        (false, false)
    );
    let mut q_single: Request = Request::default();
    let _: Option<VecDeque<String>> = q_single
        .get_mut_querys()
        .insert("only".to_owned(), VecDeque::from(["1".to_owned()]));
    normalize_request_querys_in_place(q_single.get_mut_querys(), &sort_eng.inner);

    let mut q_many: Request = Request::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = q_many.get_mut_querys().insert(
            format!("k{i:02}"),
            VecDeque::from([if i == 0 {
                String::new()
            } else {
                format!("v{i}")
            }]),
        );
    }
    let loc_many_sorted: String =
        build_canonical_location("/p", q_many.get_querys(), &sort_eng.inner);
    assert!(loc_many_sorted.starts_with("/p?k01=v1"));
    let loc_many_unsorted: String =
        build_canonical_location("/p", q_many.get_querys(), &minimal_eng.inner);
    assert!(loc_many_unsorted.contains("k00"));

    assert!(normalize_raw_query("a=1&b=2\r", &sort_eng.inner).is_none());
    assert_eq!(
        normalize_raw_query("a=1&&b=2", &minimal_eng.inner),
        Some(("a=1&b=2".to_owned(), true))
    );
    assert_eq!(
        normalize_raw_query("a=1&&b=2", &sort_eng.inner),
        Some(("a=1&b=2".to_owned(), true))
    );

    assert!(matches_segment_prefix("/api/v1", "/api"));
    assert!(matches_segment_prefix("/api", "/api"));
    assert!(!matches_segment_prefix("/apiv1", "/api"));
    assert!(!matches_segment_prefix("/a", "/api"));
    assert!(!matches_segment_prefix("/xyz", "/api"));

    let long_loc: String = format!("/{}", "x".repeat(REDIRECT_WIRE_STACK_CAP + 64));
    let mut no_cc_cfg: UrlNormalizeConfig =
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::CanonicalRedirect)
            .with_emit_diagnostic_header(false);
    let _: &mut UrlNormalizeConfig = no_cc_cfg.set_redirect_cache_control(None);
    let no_cc_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(no_cc_cfg).unwrap();
    let diag_cc_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::CanonicalRedirect)
            .with_emit_diagnostic_header(true)
            .with_redirect_cache_control("public, max-age=60"),
    )
    .unwrap();
    let wire_long_plain: Arc<[u8]> = build_redirect_wire_h1(&no_cc_eng.inner, &long_loc);
    assert!(String::from_utf8_lossy(&wire_long_plain).contains(&long_loc));
    let wire_long_full: Arc<[u8]> = build_redirect_wire_h1(&diag_cc_eng.inner, &long_loc);
    assert!(String::from_utf8_lossy(&wire_long_full).contains("cache-control: public, max-age=60"));
    assert!(String::from_utf8_lossy(&wire_long_full).contains("x-url-normalized: redirected"));

    let mut large_ctx: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
    for i in 0..20usize {
        large_ctx.set_attribute(format!("k-{i}"), i);
        let _: &mut Response = large_ctx
            .get_mut_response()
            .set_header(format!("x-h-{i}"), "1");
    }
    assert!(find_attr_ref(large_ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY).is_none());
    set_context_attr_reuse(
        &mut large_ctx,
        ATTR_MAP_KEY_SUMMARY,
        Arc::clone(&diag_cc_eng.inner.canonical_slot_attr),
    );
    set_context_attr_reuse(
        &mut large_ctx,
        ATTR_MAP_KEY_SUMMARY,
        Arc::clone(&diag_cc_eng.inner.bypassed_slot_attr),
    );
    assert!(find_attr_ref(large_ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY).is_some());

    write_response_header_reuse(large_ctx.get_mut_response().get_mut_headers(), "x-h-3", "2");
    write_response_header_reuse(
        large_ctx.get_mut_response().get_mut_headers(),
        "x-new-h",
        "1",
    );
    let _: Option<VecDeque<String>> = large_ctx
        .get_mut_response()
        .get_mut_headers()
        .insert("x-empty-rh".to_owned(), VecDeque::new());
    write_response_header_reuse(
        large_ctx.get_mut_response().get_mut_headers(),
        "x-empty-rh",
        "val",
    );

    let excl_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default()
            .with_excluded_path("/")
            .with_excluded_path("/exact")
            .with_excluded_prefix("/pref"),
    )
    .unwrap();
    assert!(excl_eng.inner.is_excluded("/"));
    assert!(!excl_eng.inner.is_excluded("x"));
    assert!(excl_eng.inner.is_excluded("/exact"));
    assert!(!excl_eng.inner.is_excluded("/exacz"));
    assert!(!excl_eng.inner.is_excluded("/zzzzz"));
    assert!(excl_eng.inner.is_excluded("/pref/a"));
    assert!(!excl_eng.inner.is_excluded("/prefix/a"));
    let root_pref_eng: UrlNormalizeEngine =
        UrlNormalizeEngine::compile(UrlNormalizeConfig::default().with_excluded_prefix("/"))
            .unwrap();
    assert!(root_pref_eng.inner.is_excluded("/anything"));
    assert!(!root_pref_eng.inner.is_excluded(""));
    assert!(!root_pref_eng.inner.is_excluded("noslash"));

    let mut ctx_h2_no_cc: Context = make_ctx(Method::Get, "/h2/", HttpVersion::Http2);
    assert_eq!(
        no_cc_eng.evaluate_request(&mut ctx_h2_no_cc),
        UrlNormalizeOutcome::Redirected
    );
    let mut ctx_h2_diag: Context = make_ctx(Method::Get, "/h2/", HttpVersion::Http2);
    assert_eq!(
        diag_cc_eng.evaluate_request(&mut ctx_h2_diag),
        UrlNormalizeOutcome::Redirected
    );
    let mut ctx_head_400: Context = make_ctx(Method::Head, "/bad\x01", HttpVersion::Http2);
    assert_eq!(
        diag_cc_eng.evaluate_request(&mut ctx_head_400),
        UrlNormalizeOutcome::RejectedUnsafe
    );
    let mut ctx_head_mal: Context = make_ctx(Method::Head, "/bad%ZZ", HttpVersion::Http2);
    assert_eq!(
        sort_eng.evaluate_request(&mut ctx_head_mal),
        UrlNormalizeOutcome::RejectedUnsafe
    );
    let mut ctx_h1_mal: Context = make_ctx(Method::Get, "/bad%ZZ", HttpVersion::Http1_1);
    let (_, w_mal): EvalRequestOutput = sort_eng.evaluate_request_internal(&mut ctx_h1_mal, true);
    assert!(w_mal.is_some());
    let mut ctx_h1_head_mal: Context = make_ctx(Method::Head, "/bad%ZZ", HttpVersion::Http1_1);
    let (_, w_head_mal): EvalRequestOutput =
        sort_eng.evaluate_request_internal(&mut ctx_h1_head_mal, true);
    assert!(w_head_mal.is_some());

    let mut ctx_q_only: Context = make_ctx(Method::Get, "/clean", HttpVersion::Http1_1);
    set_query_vals(&mut ctx_q_only, "k", &["z", "a"]);
    let rw_action: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::SilentRewrite)
            .with_sort_query_params(true)
            .with_strip_empty_query_params(true),
    )
    .unwrap();
    assert_eq!(
        rw_action.evaluate_request(&mut ctx_q_only),
        UrlNormalizeOutcome::Rewritten
    );

    let (mut stream_pre, mut client_pre): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_pre_rej: Context = make_ctx(Method::Get, "/pre/", HttpVersion::Http2);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_pre, &mut ctx_pre_rej),
        None
    );
    let hook_pre: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_pre, &mut ctx_pre_rej).await;
    assert_eq!(
        hook_pre.handle(&mut stream_pre, &mut ctx_pre_rej).await,
        Status::Reject
    );
    drop(stream_pre);
    let mut pre_buf: Vec<u8> = Vec::new();
    let _: usize = client_pre.read_to_end(&mut pre_buf).await.unwrap();
    assert!(!pre_buf.is_empty());

    let (mut stream_pre2, mut client_pre2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_pre_400: Context = make_ctx(Method::Get, "/pre\x01", HttpVersion::Http2);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_pre2, &mut ctx_pre_400),
        None
    );
    let hook_pre2: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_pre2, &mut ctx_pre_400).await;
    assert_eq!(
        hook_pre2.handle(&mut stream_pre2, &mut ctx_pre_400).await,
        Status::Reject
    );
    drop(stream_pre2);
    let mut pre2_buf: Vec<u8> = Vec::new();
    let _: usize = client_pre2.read_to_end(&mut pre2_buf).await.unwrap();
    assert!(!pre2_buf.is_empty());

    let decode_lower_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::StrictRfc3986)
            .with_lowercase_path(true)
            .with_trailing_slash(UrlTrailingSlashPolicy::Add),
    )
    .unwrap();
    assert_eq!(
        normalize_path_full("/%41/b/", &decode_lower_eng.inner).as_deref(),
        Some("/a/b/")
    );
    assert_eq!(
        normalize_path_full("/", &decode_lower_eng.inner).as_deref(),
        Some("/")
    );
    assert_eq!(
        normalize_raw_query("", &decode_lower_eng.inner),
        Some((String::new(), false))
    );
    let mut q_empty_only: Request = Request::default();
    let _: Option<VecDeque<String>> = q_empty_only
        .get_mut_querys()
        .insert("empty".to_owned(), VecDeque::from([String::new()]));
    assert_eq!(
        build_canonical_location("/p", q_empty_only.get_querys(), &sort_eng.inner),
        "/p"
    );

    let wire_short_plain: Arc<[u8]> = build_redirect_wire_h1(&no_cc_eng.inner, "/short");
    assert!(String::from_utf8_lossy(&wire_short_plain).contains("location: /short\r\n"));

    let mut small_ctx: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
    let same_len_attr: String = "x".repeat(ATTR_MAP_KEY_SUMMARY.len());
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert(same_len_attr, Arc::new(1u8));
    let _: Option<ArcAnySendSync> = small_ctx
        .get_mut_attributes()
        .insert("short".to_owned(), Arc::new(1u8));
    assert!(find_attr_ref(small_ctx.get_attributes(), ATTR_MAP_KEY_SUMMARY).is_none());
    set_context_attr_reuse(
        &mut small_ctx,
        ATTR_MAP_KEY_SUMMARY,
        Arc::clone(&diag_cc_eng.inner.canonical_slot_attr),
    );
    let _: &mut Response = small_ctx
        .get_mut_response()
        .set_header("x-same-len-hdr16", "1")
        .set_header("x-s", "2");
    write_response_header_reuse(
        small_ctx.get_mut_response().get_mut_headers(),
        HEADER_X_URL_NORMALIZED,
        DIAG_CANONICAL,
    );
    let mut bad_attr_ctx: Context = make_ctx(Method::Get, "/a", HttpVersion::Http1_1);
    let _: Option<ArcAnySendSync> = bad_attr_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_SUMMARY.to_owned(), Arc::new(1u8));
    diag_cc_eng.apply_response(&mut bad_attr_ctx);

    let multi_pref_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::default()
            .with_excluded_prefix("/longer-prefix")
            .with_excluded_prefix("/sh")
            .with_excluded_prefix("/medium"),
    )
    .unwrap();
    assert!(multi_pref_eng.inner.is_excluded("/sh/1"));
    assert!(multi_pref_eng.inner.is_excluded("/longer-prefix/1"));
    assert!(multi_pref_eng.inner.is_excluded("/medium/1"));

    assert!(normalize_path_full("/a%1Zb", &sort_eng.inner).is_none());
    let strip_only_eng: UrlNormalizeEngine = UrlNormalizeEngine::compile(
        UrlNormalizeConfig::from_preset(UrlNormalizePreset::Disabled)
            .with_enabled(true)
            .with_collapse_slashes(false)
            .with_remove_dot_segments(false)
            .with_trailing_slash(UrlTrailingSlashPolicy::Strip),
    )
    .unwrap();
    assert_eq!(
        normalize_path_full(concat!("/", "/", "/"), &strip_only_eng.inner).as_deref(),
        Some("/")
    );

    let mut ctx_h2_mal_stage: Context = make_ctx(Method::Get, "/bad%ZZ", HttpVersion::Http2);
    let (out_h2_mal, w_h2_mal): EvalRequestOutput =
        sort_eng.evaluate_request_internal(&mut ctx_h2_mal_stage, true);
    assert_eq!(out_h2_mal, UrlNormalizeOutcome::RejectedUnsafe);
    assert!(w_h2_mal.is_none());

    let mut ctx_rw_path_only: Context =
        make_ctx(Method::Get, concat!("/a", "/", "/b"), HttpVersion::Http1_1);
    assert_eq!(
        rw_action.evaluate_request(&mut ctx_rw_path_only),
        UrlNormalizeOutcome::Rewritten
    );

    let mut ctx_h1_no_diag_redir: Context = make_ctx(Method::Get, "/d/", HttpVersion::Http1_1);
    let (_, w_ndr): EvalRequestOutput =
        no_cc_eng.evaluate_request_internal(&mut ctx_h1_no_diag_redir, true);
    assert!(w_ndr.is_some());
    no_cc_eng.apply_response(&mut ctx_h1_no_diag_redir);

    let mut ctx_h1_head_unsafe: Context = make_ctx(Method::Head, "/bad\x01", HttpVersion::Http1_1);
    let (_, w_hu): EvalRequestOutput =
        diag_cc_eng.evaluate_request_internal(&mut ctx_h1_head_unsafe, true);
    assert!(w_hu.is_some());

    let mut ctx_already_upper_pct: Context = make_ctx(Method::Get, "/a%2Fb", HttpVersion::Http1_1);
    assert_eq!(
        diag_cc_eng.evaluate_request(&mut ctx_already_upper_pct),
        UrlNormalizeOutcome::AlreadyCanonical
    );

    let mut ctx_h1_diag_redir: Context = make_ctx(Method::Get, "/d/", HttpVersion::Http1_1);
    let (_, w_dr): EvalRequestOutput =
        diag_cc_eng.evaluate_request_internal(&mut ctx_h1_diag_redir, true);
    assert!(w_dr.is_some());

    let (mut stream_canon, _client_canon): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_canon_handle: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
    assert_eq!(
        UrlNormalizeRequestHook::try_handle_sync(&mut stream_canon, &mut ctx_canon_handle),
        Some(Status::Continue)
    );
    let hook_canon: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_canon, &mut ctx_canon_handle).await;
    assert_eq!(
        hook_canon
            .handle(&mut stream_canon, &mut ctx_canon_handle)
            .await,
        Status::Continue
    );

    let (mut stream_h1_400, mut client_h1_400): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h1_400_direct: Context = make_ctx(Method::Get, "/bad\x01", HttpVersion::Http1_1);
    let hook_400: UrlNormalizeRequestHook =
        UrlNormalizeRequestHook::new(&mut stream_h1_400, &mut ctx_h1_400_direct).await;
    assert_eq!(
        hook_400
            .handle(&mut stream_h1_400, &mut ctx_h1_400_direct)
            .await,
        Status::Reject
    );
    drop(stream_h1_400);
    let mut b400: Vec<u8> = Vec::new();
    let _: usize = client_h1_400.read_to_end(&mut b400).await.unwrap();
    assert!(String::from_utf8_lossy(&b400).starts_with("HTTP/1.1 400 Bad Request"));
    let empty_q: RequestQuerys = RequestQuerys::default();
    assert_eq!(
        inspect_request_querys(&empty_q, &sort_eng.inner),
        (false, false)
    );
    let mut ctx_attr_sm: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
    let sm_val: ArcAnySendSync = Arc::new(UrlNormalizeOutcome::AlreadyCanonical);
    set_context_attr_reuse(&mut ctx_attr_sm, "sm_key", Arc::clone(&sm_val));
    set_context_attr_reuse(&mut ctx_attr_sm, "sm_key", Arc::clone(&sm_val));
    set_context_attr_reuse(
        &mut ctx_attr_sm,
        "sm_key",
        Arc::new(UrlNormalizeOutcome::Bypassed),
    );
    let mut ctx_attr_lg: Context = make_ctx(Method::Get, "/ok", HttpVersion::Http1_1);
    ctx_attr_lg.get_mut_attributes().reserve(32);
    let shared_val: ArcAnySendSync = Arc::new(UrlNormalizeOutcome::AlreadyCanonical);
    set_context_attr_reuse(&mut ctx_attr_lg, "custom_key", Arc::clone(&shared_val));
    set_context_attr_reuse(&mut ctx_attr_lg, "custom_key", Arc::clone(&shared_val));
    set_context_attr_reuse(
        &mut ctx_attr_lg,
        "custom_key",
        Arc::new(UrlNormalizeOutcome::Bypassed),
    );
}
