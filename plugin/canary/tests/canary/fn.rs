use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_canary_deterministic_bucketing_distribution_and_override() {
    let rule: ExperimentRule = ExperimentRule::new("checkout-v2", "/checkout", "control")
        .with_variant("canary", 2_000)
        .with_variant("control", 8_000);
    let config: CanaryConfig = CanaryConfig::default()
        .with_experiment(rule)
        .with_sticky_cookie("uid");
    let plugin: CanaryPlugin = CanaryPlugin::new(config);
    let mut canary_hits: usize = 0;
    for i in 0..2000usize {
        let mut req: Request = Request::default();
        req.set_path("/checkout/pay".to_owned());
        put_req_header(&mut req, "x-user-id", &format!("user-{i}"));
        let d1: CanaryDecision = plugin.evaluate(&req).unwrap();
        let d2: CanaryDecision = plugin.evaluate(&req).unwrap();
        assert_eq!(d1, d2);
        if d1.is_variant("canary") {
            canary_hits += 1;
        }
    }
    assert!(canary_hits > 300 && canary_hits < 520);
    let mut ov_req: Request = Request::default();
    ov_req.set_path("/checkout/pay".to_owned());
    put_req_header(&mut ov_req, "x-canary-override", "canary");
    let ov: CanaryDecision = plugin.evaluate(&ov_req).unwrap();
    assert!(ov.get_overridden());
    assert!(ov.is_variant("canary"));
    let mut ctx: Context = Context::default();
    ctx.set_attribute(ATTR_CANARY_DECISION, ov);
    plugin.apply_response_headers(&mut ctx);
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get("x-variant")
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("canary")
    );
}

#[test]
fn test_canary_helpers_rules_context_reuse_and_response_headers() {
    let b1: u16 = CanaryPlugin::bucket_basis_points("exp-a", "user-1");
    let b2: u16 = CanaryPlugin::bucket_basis_points("exp-a", "user-1");
    assert_eq!(b1, b2);
    assert!(b1 < BASIS_POINTS_MAX);
    assert_eq!(
        find_cookie_slice("flagonly; other=1; uid = u42 ", "uid"),
        Some("u42")
    );
    assert_eq!(find_cookie_slice("other=1; flagonly", "uid"), None);
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("shop/"), "/shop");
    assert_eq!(normalize_prefix("/shop/"), "/shop");
    assert!(path_matches_prefix("/any", "/"));
    assert!(path_matches_prefix("a", "a"));
    assert!(!path_matches_prefix("b", "a"));
    assert!(!path_matches_prefix("/sh", "/shop"));
    assert!(!path_matches_prefix("/shop2", "/shop"));
    assert!(path_matches_prefix("/shop/x", "/shop"));
    assert!(!path_matches_prefix("/shoX", "/shop"));
    assert!(!path_matches_prefix("/xxxp", "/shop"));
    assert!(path_matches_prefix("/shop", "/shop"));
    let mut resp: Response = Response::default();
    merge_vary_header(&mut resp, "");
    assert!(!resp.get_headers().contains_key(VARY));
    merge_vary_header(&mut resp, "x-user-id");
    merge_vary_header(&mut resp, "X-User-Id");
    merge_vary_header(&mut resp, "accept-encoding");
    assert_eq!(resp.get_headers().get(VARY).unwrap().len(), 2);
    let mut star_resp: Response = Response::default();
    star_resp.set_header(VARY, "*");
    merge_vary_header(&mut star_resp, "x-user-id");
    assert_eq!(star_resp.get_headers().get(VARY).unwrap().len(), 1);
    let empty_plugin: CanaryPlugin = CanaryPlugin::new(CanaryConfig::default());
    let mut empty_ctx: Context = Context::default();
    empty_ctx.get_mut_request().set_path("/none".to_owned());
    assert!(empty_plugin.evaluate(empty_ctx.get_request()).is_none());
    empty_plugin.evaluate_into_context(&mut empty_ctx);
    assert!(CanaryDecision::from_context(&empty_ctx).is_none());
    let catch_all_plugin: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default()
            .with_experiment(ExperimentRule::new("global", "/", "fallback").with_variant("zero", 0))
            .with_sticky_header(""),
    );
    let mut req_no_hdr: Request = Request::default();
    req_no_hdr.set_path("/anything".to_owned());
    let d_no_hdr: CanaryDecision = catch_all_plugin.evaluate(&req_no_hdr).unwrap();
    assert_eq!(d_no_hdr.get_variant(), "fallback");
    let mut multi_cfg: CanaryConfig = CanaryConfig::default()
        .with_experiment(
            ExperimentRule::new("api-exp", "/api", "api-default")
                .with_variant("zero", 0)
                .with_variant("tiny", 1)
                .with_variant("v1", 9_999),
        )
        .with_experiment(ExperimentRule::new("root-exp", "/", "root-default"))
        .with_sticky_header("x-uid")
        .with_sticky_cookie("sid");
    multi_cfg.set_override_header(Some("x-ov".to_owned()));
    let multi_plugin: CanaryPlugin = CanaryPlugin::new(multi_cfg);
    let mut cookie_req: Request = Request::default();
    cookie_req.set_path("/api/orders".to_owned());
    put_req_header(&mut cookie_req, "x-ov", "   ");
    put_req_header(&mut cookie_req, COOKIE, "sid=sess-1");
    let d_cookie: CanaryDecision = multi_plugin.evaluate(&cookie_req).unwrap();
    assert_eq!(d_cookie.get_variant(), "v1");
    let mut fallback_req: Request = Request::default();
    fallback_req.set_path("/other".to_owned());
    put_req_header(&mut fallback_req, COOKIE, "other=9");
    let d_fallback: CanaryDecision = multi_plugin.evaluate(&fallback_req).unwrap();
    assert_eq!(d_fallback.get_variant(), "root-default");
    let mut no_cookie_req: Request = Request::default();
    no_cookie_req.set_path("/other".to_owned());
    put_req_header(&mut no_cookie_req, "x-misc", "1");
    assert_eq!(
        multi_plugin.evaluate(&no_cookie_req).unwrap().get_variant(),
        "root-default"
    );
    let mut no_ov_cfg: CanaryConfig = CanaryConfig::default()
        .with_experiment(
            ExperimentRule::new("strict", "/strict", "strict-default").with_variant("v1", 10_000),
        )
        .with_sticky_header("");
    no_ov_cfg.set_override_header(None);
    no_ov_cfg.set_emit_vary(false);
    let no_ov_plugin: CanaryPlugin = CanaryPlugin::new(no_ov_cfg);
    let mut ctx_unmatched: Context = Context::default();
    ctx_unmatched.get_mut_request().set_path("/miss".to_owned());
    assert!(no_ov_plugin.evaluate(ctx_unmatched.get_request()).is_none());
    no_ov_plugin.evaluate_into_context(&mut ctx_unmatched);
    assert!(CanaryDecision::from_context(&ctx_unmatched).is_none());
    let mut ctx_no_ov: Context = Context::default();
    ctx_no_ov.get_mut_request().set_path("/strict/a".to_owned());
    put_req_header(ctx_no_ov.get_mut_request(), "x-any", "1");
    assert_eq!(
        no_ov_plugin
            .evaluate(ctx_no_ov.get_request())
            .unwrap()
            .get_variant(),
        "v1"
    );
    no_ov_plugin.evaluate_into_context(&mut ctx_no_ov);
    assert_eq!(
        CanaryDecision::from_context(&ctx_no_ov)
            .unwrap()
            .get_variant(),
        "v1"
    );
    no_ov_plugin.apply_response_headers(&mut ctx_no_ov);
    assert!(!ctx_no_ov.get_response().get_headers().contains_key(VARY));
    let mut ctx_reuse: Context = Context::default();
    ctx_reuse.get_mut_request().set_path("/other".to_owned());
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    assert_eq!(
        CanaryDecision::from_context(&ctx_reuse)
            .unwrap()
            .get_variant(),
        "root-default"
    );
    put_req_header(ctx_reuse.get_mut_request(), "x-ov", "   ");
    put_req_header(ctx_reuse.get_mut_request(), "x-uid", "u-1");
    ctx_reuse.get_mut_request().set_path("/api/1".to_owned());
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    assert_eq!(
        CanaryDecision::from_context(&ctx_reuse)
            .unwrap()
            .get_variant(),
        "v1"
    );
    let long_variant: String = "v".repeat(80);
    put_req_header(ctx_reuse.get_mut_request(), "x-ov", &long_variant);
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    assert_eq!(
        CanaryDecision::from_context(&ctx_reuse)
            .unwrap()
            .get_variant(),
        &long_variant
    );
    ctx_reuse
        .get_mut_response()
        .set_header(VARY, "accept-encoding");
    multi_plugin.apply_response_headers(&mut ctx_reuse);
    assert_eq!(
        ctx_reuse
            .get_response()
            .get_headers()
            .get("x-variant")
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some(long_variant.as_str())
    );
    let shared_arc: ArcAnySendSync = Arc::clone(
        ctx_reuse
            .get_attributes()
            .get(ATTR_CANARY_DECISION_MAP_KEY)
            .unwrap(),
    );
    let _: Option<VecDeque<String>> = ctx_reuse.get_mut_request().get_mut_headers().remove("x-ov");
    let _: Option<VecDeque<String>> = ctx_reuse
        .get_mut_request()
        .get_mut_headers()
        .remove("x-uid");
    put_req_header(ctx_reuse.get_mut_request(), COOKIE, "sid=abc");
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    drop(shared_arc);
    let _: Option<ArcAnySendSync> = ctx_reuse.get_mut_attributes().insert(
        ATTR_CANARY_DECISION_MAP_KEY.to_owned(),
        Arc::new("wrong-type".to_owned()),
    );
    let _: Option<VecDeque<String>> = ctx_reuse.get_mut_request().get_mut_headers().remove(COOKIE);
    put_req_header(ctx_reuse.get_mut_request(), "x-other", "1");
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    put_req_header(ctx_reuse.get_mut_request(), COOKIE, "nope=1");
    multi_plugin.evaluate_into_context(&mut ctx_reuse);
    let mut ctx_no_attr: Context = Context::default();
    multi_plugin.apply_response_headers(&mut ctx_no_attr);
    ctx_no_attr.set_attribute("other", "1".to_owned());
    multi_plugin.apply_response_headers(&mut ctx_no_attr);
    let mut no_var_hdr_cfg: CanaryConfig = CanaryConfig::default();
    no_var_hdr_cfg.set_variant_response_header(String::new());
    let no_var_hdr_plugin: CanaryPlugin = CanaryPlugin::new(no_var_hdr_cfg);
    no_var_hdr_plugin.apply_response_headers(&mut ctx_reuse);
}

#[tokio::test]
async fn test_canary_hooks_uninitialized_and_initialized() {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let mut stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/shop/item".to_owned());
    assert!(CanaryPlugin::get().is_none());
    let req_uninit: CanaryRequestHook = CanaryRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_uninit: CanaryResponseHook = CanaryResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let _: &CanaryPlugin = CanaryPlugin::init(
        CanaryConfig::default()
            .with_experiment(ExperimentRule::new("shop", "/shop", "v1").with_variant("v2", 10_000)),
    );
    let req_hook: CanaryRequestHook = CanaryRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let resp_hook: CanaryResponseHook = CanaryResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        ctx.get_response()
            .get_headers()
            .get("x-variant")
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("v2")
    );
    drop(stream);
    drop(client);
    drop(listener);
}

#[test]
fn test_canary_single_and_multi_header_subject_resolution() {
    let mut req_empty_vals: Request = Request::default();
    req_empty_vals.set_path("/p".to_owned());
    req_empty_vals
        .get_mut_headers()
        .insert("x-canary-key".to_owned(), VecDeque::new());
    assert_eq!(
        resolve_canary_subject(
            &req_empty_vals,
            "/p",
            Some("x-ov"),
            "x-canary-key",
            Some("cid")
        ),
        ("/p", false)
    );
    let mut req_blank_ov: Request = Request::default();
    req_blank_ov.set_path("/p".to_owned());
    req_blank_ov
        .get_mut_headers()
        .insert("x-ov".to_owned(), VecDeque::from(["   ".to_owned()]));
    assert_eq!(
        resolve_canary_subject(&req_blank_ov, "/p", Some("x-ov"), "", None),
        ("/p", false)
    );
    let mut req_multi_ov: Request = Request::default();
    req_multi_ov.set_path("/p".to_owned());
    req_multi_ov
        .get_mut_headers()
        .insert("x-ov".to_owned(), VecDeque::from(["beta".to_owned()]));
    req_multi_ov
        .get_mut_headers()
        .insert("x-extra".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        resolve_canary_subject(
            &req_multi_ov,
            "/p",
            Some("x-ov"),
            "x-canary-key",
            Some("cid")
        ),
        ("beta", true)
    );
    let mut req_multi_blank_ov: Request = Request::default();
    req_multi_blank_ov.set_path("/p".to_owned());
    req_multi_blank_ov
        .get_mut_headers()
        .insert("x-ov".to_owned(), VecDeque::from(["  ".to_owned()]));
    req_multi_blank_ov
        .get_mut_headers()
        .insert("x-canary-key".to_owned(), VecDeque::from(["u1".to_owned()]));
    assert_eq!(
        resolve_canary_subject(
            &req_multi_blank_ov,
            "/p",
            Some("x-ov"),
            "x-canary-key",
            Some("cid")
        ),
        ("u1", false)
    );
    let mut req_multi_cookie: Request = Request::default();
    req_multi_cookie.set_path("/p".to_owned());
    req_multi_cookie
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["cid=c42".to_owned()]));
    req_multi_cookie
        .get_mut_headers()
        .insert("x-extra".to_owned(), VecDeque::from(["1".to_owned()]));
    assert_eq!(
        resolve_canary_subject(&req_multi_cookie, "/p", None, "", Some("cid")),
        ("c42", false)
    );
    let mut req_multi_none: Request = Request::default();
    req_multi_none.set_path("/p".to_owned());
    req_multi_none
        .get_mut_headers()
        .insert("x-a".to_owned(), VecDeque::from(["1".to_owned()]));
    req_multi_none
        .get_mut_headers()
        .insert("x-b".to_owned(), VecDeque::from(["2".to_owned()]));
    assert_eq!(
        resolve_canary_subject(
            &req_multi_none,
            "/p",
            Some("x-ov"),
            "x-canary-key",
            Some("cid")
        ),
        ("/p", false)
    );
    assert_eq!(
        resolve_canary_subject(&req_multi_none, "/p", None, "", None),
        ("/p", false)
    );
    let long_subject: String = "s".repeat(160);
    let _: u16 = bucket_basis_points_prefixed(b"exp:", &long_subject);
    let mut ctx_resp_reuse: Context = Context::default();
    let reuse_plugin: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default()
            .with_sticky_header("x-uid")
            .with_experiment(ExperimentRule::new("e1", "/", "v1").with_variant("v2", 10_000)),
    );
    ctx_resp_reuse
        .get_mut_request()
        .set_path("/home".to_owned());
    reuse_plugin.evaluate_into_context(&mut ctx_resp_reuse);
    reuse_plugin.apply_response_headers(&mut ctx_resp_reuse);
    reuse_plugin.apply_response_headers(&mut ctx_resp_reuse);
    set_response_header_reused(ctx_resp_reuse.get_mut_response(), "x-variant", "v3");
    ctx_resp_reuse
        .get_mut_response()
        .get_mut_headers()
        .get_mut("x-variant")
        .unwrap()
        .push_back("extra".to_owned());
    set_response_header_reused(ctx_resp_reuse.get_mut_response(), "x-variant", "v2");
    ctx_resp_reuse.get_mut_response().set_header("x-other", "1");
    ctx_resp_reuse
        .get_mut_response()
        .get_mut_headers()
        .remove(VARY);
    reuse_plugin.apply_response_headers(&mut ctx_resp_reuse);
    ctx_resp_reuse
        .get_mut_response()
        .get_mut_headers()
        .get_mut(VARY)
        .unwrap()
        .push_back("accept-encoding".to_owned());
    merge_vary_header(ctx_resp_reuse.get_mut_response(), "x-uid");

    let long_exp: String = "e".repeat(90);
    let long_subj: String = "s".repeat(90);
    let _: u16 = CanaryPlugin::bucket_basis_points(&long_exp, &long_subj);

    let scoped_canary: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default()
            .with_experiment(
                ExperimentRule::new("exp1", "/checkout", "ctrl").with_variant("v2", 5000),
            )
            .with_sticky_cookie("sid"),
    );
    let mut req_short: Request = Request::default();
    req_short.set_path("/a".to_owned());
    assert!(scoped_canary.evaluate(&req_short).is_none());
    let mut req_miss: Request = Request::default();
    req_miss.set_path("/zzzzzzzzzz".to_owned());
    assert!(scoped_canary.evaluate(&req_miss).is_none());
    let mut req_hit_miss: Request = Request::default();
    req_hit_miss.set_path("/catalog1234".to_owned());
    assert!(scoped_canary.evaluate(&req_hit_miss).is_none());

    let multi_catch_all: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default()
            .with_experiment(ExperimentRule::new("e1", "/api", "ctrl"))
            .with_experiment(ExperimentRule::new("e1b", "/app", "ctrl"))
            .with_experiment(ExperimentRule::new("e2", "/", "fallback")),
    );
    let mut req_ca: Request = Request::default();
    req_ca.set_path("/other-route".to_owned());
    assert_eq!(
        multi_catch_all.evaluate(&req_ca).unwrap().get_experiment(),
        "e2"
    );

    let mut req_same_len_small: Request = Request::default();
    req_same_len_small.set_path("/checkout".to_owned());
    req_same_len_small.get_mut_headers().insert(
        "x-canary-overrid1".to_owned(),
        VecDeque::from(["v".to_owned()]),
    );
    req_same_len_small
        .get_mut_headers()
        .insert("x-user-i1".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(scoped_canary.evaluate(&req_same_len_small).is_some());

    let mut req_cookie_empty: Request = Request::default();
    req_cookie_empty.set_path("/checkout".to_owned());
    req_cookie_empty
        .get_mut_headers()
        .insert("cooki1".to_owned(), VecDeque::from(["v".to_owned()]));
    req_cookie_empty
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::new());
    assert!(scoped_canary.evaluate(&req_cookie_empty).is_some());

    let mut req_three_no_opts: Request = Request::default();
    req_three_no_opts.set_path("/checkout".to_owned());
    req_three_no_opts
        .get_mut_headers()
        .insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    req_three_no_opts
        .get_mut_headers()
        .insert("h2".to_owned(), VecDeque::from(["2".to_owned()]));
    req_three_no_opts
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::from(["other=1".to_owned()]));
    assert_eq!(
        resolve_canary_subject(&req_three_no_opts, "/p", None, "", None),
        ("/p", false)
    );
    assert_eq!(
        resolve_canary_subject(&req_three_no_opts, "/p", None, "", Some("sid")),
        ("/p", false)
    );
    let mut ctx_small_unrelated: Context = Context::default();
    ctx_small_unrelated
        .get_mut_request()
        .set_path("/checkout".to_owned());
    ctx_small_unrelated.set_attribute("unrelated", 1usize);
    scoped_canary.evaluate_into_context(&mut ctx_small_unrelated);

    let mut req_two: Request = Request::default();
    req_two.set_path("/checkout".to_owned());
    req_two
        .get_mut_headers()
        .insert("x-user-id".to_owned(), VecDeque::from(["u1".to_owned()]));
    req_two
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::from(["sid=c1".to_owned()]));
    assert!(scoped_canary.evaluate(&req_two).is_some());

    let mut req_two_cookie: Request = Request::default();
    req_two_cookie.set_path("/checkout".to_owned());
    req_two_cookie.get_mut_headers().insert(
        "x-canary-override".to_owned(),
        VecDeque::from(["  ".to_owned()]),
    );
    req_two_cookie
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::from(["sid=c2".to_owned()]));
    assert!(scoped_canary.evaluate(&req_two_cookie).is_some());

    let mut req_two_empty: Request = Request::default();
    req_two_empty.set_path("/checkout".to_owned());
    req_two_empty
        .get_mut_headers()
        .insert("x-canary-override".to_owned(), VecDeque::new());
    req_two_empty
        .get_mut_headers()
        .insert("x-user-id".to_owned(), VecDeque::new());
    assert!(scoped_canary.evaluate(&req_two_empty).is_some());

    let mut req_two_nocookie: Request = Request::default();
    req_two_nocookie.set_path("/checkout".to_owned());
    req_two_nocookie
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::from(["other=1".to_owned()]));
    assert!(scoped_canary.evaluate(&req_two_nocookie).is_some());

    let mut req_three_ov: Request = Request::default();
    req_three_ov.set_path("/checkout".to_owned());
    req_three_ov
        .get_mut_headers()
        .insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    req_three_ov
        .get_mut_headers()
        .insert("h2".to_owned(), VecDeque::from(["2".to_owned()]));
    req_three_ov.get_mut_headers().insert(
        "x-canary-override".to_owned(),
        VecDeque::from(["forced".to_owned()]),
    );
    assert_eq!(
        scoped_canary.evaluate(&req_three_ov).unwrap().get_variant(),
        "forced"
    );

    let mut req_three_blank: Request = Request::default();
    req_three_blank.set_path("/checkout".to_owned());
    req_three_blank
        .get_mut_headers()
        .insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    req_three_blank.get_mut_headers().insert(
        "x-canary-override".to_owned(),
        VecDeque::from([" ".to_owned()]),
    );
    req_three_blank
        .get_mut_headers()
        .insert("x-user-id".to_owned(), VecDeque::from(["u3".to_owned()]));
    assert!(scoped_canary.evaluate(&req_three_blank).is_some());

    let mut req_three_cookie: Request = Request::default();
    req_three_cookie.set_path("/checkout".to_owned());
    req_three_cookie
        .get_mut_headers()
        .insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    req_three_cookie
        .get_mut_headers()
        .insert("h2".to_owned(), VecDeque::from(["2".to_owned()]));
    req_three_cookie
        .get_mut_headers()
        .insert("cookie".to_owned(), VecDeque::from(["sid=c3".to_owned()]));
    assert!(scoped_canary.evaluate(&req_three_cookie).is_some());

    let mut req_three_fallback: Request = Request::default();
    req_three_fallback.set_path("/checkout".to_owned());
    req_three_fallback
        .get_mut_headers()
        .insert("h1".to_owned(), VecDeque::from(["1".to_owned()]));
    req_three_fallback
        .get_mut_headers()
        .insert("h2".to_owned(), VecDeque::from(["2".to_owned()]));
    req_three_fallback
        .get_mut_headers()
        .insert("h3".to_owned(), VecDeque::from(["3".to_owned()]));
    assert!(scoped_canary.evaluate(&req_three_fallback).is_some());

    let mut ctx_large: Context = Context::default();
    ctx_large.get_mut_request().set_path("/checkout".to_owned());
    for i in 0..20usize {
        ctx_large.set_attribute(format!("a_{i}"), i);
        let _: &mut Response = ctx_large
            .get_mut_response()
            .set_header(format!("x-r-{i}"), "v");
    }
    scoped_canary.apply_response_headers(&mut ctx_large);
    scoped_canary.evaluate_into_context(&mut ctx_large);
    scoped_canary.evaluate_into_context(&mut ctx_large);
    scoped_canary.apply_response_headers(&mut ctx_large);
    scoped_canary.apply_response_headers(&mut ctx_large);

    let mut ctx_small_miss: Context = Context::default();
    ctx_small_miss.set_attribute("unrelated", 1usize);
    scoped_canary.apply_response_headers(&mut ctx_small_miss);
    for subj_len in [1usize, 30usize, 60usize, 80usize, 100usize] {
        let subj: String = "u".repeat(subj_len);
        let _: u16 = CanaryPlugin::bucket_basis_points("e", &subj);
    }
    assert_eq!(
        find_cookie_slice("aaaaaaaaaaaaaaaaaaaa=1; xid=1; cid=hit", "cid"),
        Some("hit")
    );
    let mut ctx_same_len: Context = Context::default();
    ctx_same_len
        .get_mut_request()
        .set_path("/checkout".to_owned());
    let same_len_attr: String = "z".repeat(ATTR_CANARY_DECISION_MAP_KEY.len());
    ctx_same_len
        .get_mut_attributes()
        .insert(same_len_attr, Arc::new(1u8));
    scoped_canary.apply_response_headers(&mut ctx_same_len);
    scoped_canary.evaluate_into_context(&mut ctx_same_len);
    let same_len_var_hdr: String = "z".repeat(DEFAULT_VARIANT_HEADER.len());
    ctx_same_len
        .get_mut_response()
        .set_header(same_len_var_hdr, "1")
        .set_header("zary", "1");
    scoped_canary.apply_response_headers(&mut ctx_same_len);
    let mut full_cfg: CanaryConfig = CanaryConfig::default()
        .with_experiment(
            ExperimentRule::new("exp", "/checkout", "control")
                .with_variant("a", 5_000)
                .with_variant("b", 5_000),
        )
        .with_sticky_header("x-sticky")
        .with_sticky_cookie("cid");
    full_cfg.set_override_header(Some("x-override".to_owned()));
    let full_canary: CanaryPlugin = CanaryPlugin::new(full_cfg);
    let mut req_large_ov: Request = Request::default();
    req_large_ov.set_path("/checkout".to_owned());
    for i in 0..20usize {
        req_large_ov
            .get_mut_headers()
            .insert(format!("x-h-{i}"), VecDeque::from(["v".to_owned()]));
    }
    req_large_ov
        .get_mut_headers()
        .insert("x-override".to_owned(), VecDeque::from(["a".to_owned()]));
    assert!(full_canary.evaluate(&req_large_ov).is_some());
    req_large_ov
        .get_mut_headers()
        .insert("x-override".to_owned(), VecDeque::from(["   ".to_owned()]));
    req_large_ov
        .get_mut_headers()
        .insert("x-sticky".to_owned(), VecDeque::from(["user-1".to_owned()]));
    assert!(full_canary.evaluate(&req_large_ov).is_some());
    req_large_ov.get_mut_headers().remove("x-override");
    req_large_ov.get_mut_headers().remove("x-sticky");
    req_large_ov
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["cid=user-2".to_owned()]));
    assert!(full_canary.evaluate(&req_large_ov).is_some());
    req_large_ov
        .get_mut_headers()
        .insert(COOKIE.to_owned(), VecDeque::from(["other=1".to_owned()]));
    assert!(full_canary.evaluate(&req_large_ov).is_some());
    req_large_ov.get_mut_headers().remove(COOKIE);
    assert!(full_canary.evaluate(&req_large_ov).is_some());
    let mut no_sticky_cfg: CanaryConfig = CanaryConfig::default()
        .with_experiment(
            ExperimentRule::new("exp", "/checkout", "control")
                .with_variant("a", 5_000)
                .with_variant("b", 5_000),
        )
        .with_sticky_header("");
    no_sticky_cfg.set_override_header(None);
    let no_sticky_canary: CanaryPlugin = CanaryPlugin::new(no_sticky_cfg);
    assert!(no_sticky_canary.evaluate(&req_large_ov).is_some());
}

#[test]
fn test_canary_wave27_short_prefix_and_single_pass_edges() {
    assert_eq!(prefix_mix_byte(b"/a", 2), b'a');
    assert_eq!(
        prefix_mix_byte(b"/api", 3),
        b'a'.wrapping_mul(31).wrapping_add(b'p')
    );
    let short_rule_plugin: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default()
            .with_experiment(ExperimentRule::new("short", "/a", "ctrl"))
            .with_experiment(ExperimentRule::new("api", "/api/v1", "ctrl")),
    );
    let mut req_short_hit: Request = Request::default();
    req_short_hit.set_path("/a/sub".to_owned());
    assert!(short_rule_plugin.evaluate(&req_short_hit).is_some());
    let mut req_mask_collision: Request = Request::default();
    req_mask_collision.set_path("/apx/other".to_owned());
    assert!(short_rule_plugin.evaluate(&req_mask_collision).is_none());
    let api_only: CanaryPlugin = CanaryPlugin::new(
        CanaryConfig::default().with_experiment(ExperimentRule::new("api", "/api/v1", "ctrl")),
    );
    let mut req_api_miss: Request = Request::default();
    req_api_miss.set_path("/api-other".to_owned());
    assert!(api_only.evaluate(&req_api_miss).is_none());
    let mut req_sticky_hit: Request = Request::default();
    req_sticky_hit
        .get_mut_headers()
        .insert("x-user-id".to_owned(), VecDeque::from([" u42 ".to_owned()]));
    assert_eq!(
        resolve_canary_subject(&req_sticky_hit, "/p", None, "x-user-id", None),
        ("u42", false)
    );
    let mut req_sticky_empty: Request = Request::default();
    req_sticky_empty
        .get_mut_headers()
        .insert("x-user-id".to_owned(), VecDeque::new());
    assert_eq!(
        resolve_canary_subject(&req_sticky_empty, "/p", None, "x-user-id", None),
        ("/p", false)
    );
    let mut req_sticky_miss: Request = Request::default();
    req_sticky_miss.get_mut_headers().insert(
        "host".to_owned(),
        VecDeque::from(["example.com".to_owned()]),
    );
    assert_eq!(
        resolve_canary_subject(&req_sticky_miss, "/p", None, "x-user-id", None),
        ("/p", false)
    );
    let mut resp_reuse: Response = Response::default();
    resp_reuse.set_header("x-other", "1");
    set_response_header_reused(&mut resp_reuse, "x-variant", "v1");
    assert_eq!(
        resp_reuse.try_get_header_back("x-variant").as_deref(),
        Some("v1")
    );
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    assert_eq!(
        resp_reuse.try_get_header_back("x-variant").as_deref(),
        Some("v2")
    );
    resp_reuse
        .get_mut_headers()
        .get_mut("x-variant")
        .unwrap()
        .push_back("dup".to_owned());
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    assert_eq!(resp_reuse.get_headers().get("x-variant").unwrap().len(), 1);
    resp_reuse.set_header(VARY, "X-UID");
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    resp_reuse.set_header(VARY, "*");
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    resp_reuse.set_header(VARY, "accept-encoding, x-uid");
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    resp_reuse.set_header(VARY, "accept-encoding");
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    assert_eq!(resp_reuse.get_headers().get(VARY).unwrap().len(), 2);
    apply_variant_and_vary_reused(&mut resp_reuse, "x-variant", "v2", "x-uid");
    assert_eq!(resp_reuse.get_headers().get(VARY).unwrap().len(), 2);
}
