use super::*;

struct FixedValidator {
    tag: String,
}

impl EtagValidator for FixedValidator {
    fn current_etag(&self, _: &Request) -> Option<String> {
        let Self { tag } = self;
        Some(tag.clone())
    }
}

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_etag_generation_304_and_if_match_412() {
    let body: &[u8] = b"{\"version\":1,\"items\":[1,2,3]}";
    let expected: String = EtagPlugin::compute_etag(body, EtagStrength::Strong);
    let validator: Arc<dyn EtagValidator> = Arc::new(FixedValidator {
        tag: expected.clone(),
    });
    let plugin: EtagPlugin = EtagPlugin::new(EtagConfig::default(), Some(validator));
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(ctx.get_mut_request(), IF_NONE_MATCH, &expected);
    ctx.get_mut_response().set_status_code(200).set_body(body);
    assert!(plugin.apply_response(&mut ctx));
    assert_eq!(ctx.get_response().get_status_code(), 304);
    assert!(ctx.get_response().get_body().is_empty());
    let mut put_ok: Request = Request::default();
    put_ok.set_method(Method::Put).set_path("/items".to_owned());
    put_req_header(&mut put_ok, IF_MATCH, &expected);
    assert!(plugin.check_if_match(&put_ok));
    let mut put_stale: Request = Request::default();
    put_stale
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(&mut put_stale, IF_MATCH, "\"0000000000000000\"");
    assert!(!plugin.check_if_match(&put_stale));
}

struct MissingValidator;

impl EtagValidator for MissingValidator {
    fn current_etag(&self, _: &Request) -> Option<String> {
        None
    }
}

#[test]
fn test_etag_helpers_weak_if_match_and_prefixes() {
    let weak: String = EtagPlugin::compute_etag(b"hello", EtagStrength::Weak);
    assert!(weak.starts_with("W/\""));
    assert_eq!(weak.len(), 20usize);
    assert!(EtagPlugin::matches_if_match_strong("*", Some("\"abc\"")));
    assert!(!EtagPlugin::matches_if_match_strong("*", None));
    assert!(!EtagPlugin::matches_if_match_strong("\"abc\"", None));
    assert!(!EtagPlugin::matches_if_match_strong(
        "W/\"abc\"",
        Some("W/\"abc\"")
    ));
    assert!(EtagPlugin::matches_if_match_strong(
        "W/\"abc\", \"def\"",
        Some("\"def\"")
    ));
    assert!(!EtagPlugin::matches_if_match_strong(
        "\"abc\", \"ghi\"",
        Some("\"def\"")
    ));
    assert!(status_has_no_body(100));
    assert!(status_has_no_body(204));
    assert!(status_has_no_body(304));
    assert!(!status_has_no_body(200));
    assert_eq!(normalize_prefix("/"), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/api/"), "/api");
    assert_eq!(normalize_prefix("api/"), "/api");
    assert!(path_matches_prefix("/anything", "/"));
    assert!(path_matches_prefix("/api", "/api"));
    assert!(path_matches_prefix("/api/items", "/api"));
    assert!(!path_matches_prefix("/apiv2", "/api"));
    assert!(!path_matches_prefix("/other", "/api"));
}

#[test]
fn test_etag_check_if_match_all_branches() {
    let tag: String = EtagPlugin::compute_etag(b"payload", EtagStrength::Strong);
    let validator: Arc<dyn EtagValidator> = Arc::new(FixedValidator { tag: tag.clone() });
    let mut disabled_cfg: EtagConfig = EtagConfig::default();
    disabled_cfg.set_enforce_if_match(false);
    let disabled_plugin: EtagPlugin = EtagPlugin::new(disabled_cfg, Some(Arc::clone(&validator)));
    let mut put_req: Request = Request::default();
    put_req
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(&mut put_req, IF_MATCH, "\"wrong\"");
    assert!(disabled_plugin.check_if_match(&put_req));
    let no_val_plugin: EtagPlugin = EtagPlugin::new(EtagConfig::default(), None);
    assert!(no_val_plugin.check_if_match(&put_req));
    let exempt_cfg: EtagConfig =
        EtagConfig::default().with_exempt_prefixes(["", "  ", "/exempt/", "internal"]);
    let plugin: EtagPlugin = EtagPlugin::new(exempt_cfg, Some(Arc::clone(&validator)));
    for method in [Method::Get, Method::Head, Method::Options] {
        let mut safe_req: Request = Request::default();
        safe_req.set_method(method).set_path("/items".to_owned());
        put_req_header(&mut safe_req, IF_MATCH, "\"wrong\"");
        assert!(plugin.check_if_match(&safe_req));
    }
    let mut no_hdr_put: Request = Request::default();
    no_hdr_put
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    assert!(plugin.check_if_match(&no_hdr_put));
    let mut other_hdr_put: Request = Request::default();
    other_hdr_put
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(&mut other_hdr_put, "x-other", "1");
    assert!(plugin.check_if_match(&other_hdr_put));
    let mut empty_dq_put: Request = Request::default();
    empty_dq_put
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    let _: Option<VecDeque<String>> = empty_dq_put
        .get_mut_headers()
        .insert(IF_MATCH.to_owned(), VecDeque::new());
    assert!(plugin.check_if_match(&empty_dq_put));
    let mut exempt_put: Request = Request::default();
    exempt_put
        .set_method(Method::Put)
        .set_path("/exempt/item".to_owned());
    put_req_header(&mut exempt_put, IF_MATCH, "\"wrong\"");
    assert!(plugin.check_if_match(&exempt_put));
    let mut internal_put: Request = Request::default();
    internal_put
        .set_method(Method::Put)
        .set_path("/internal/item".to_owned());
    put_req_header(&mut internal_put, IF_MATCH, "\"wrong\"");
    assert!(plugin.check_if_match(&internal_put));
    assert!(!plugin.check_if_match(&put_req));
    let missing_plugin: EtagPlugin =
        EtagPlugin::new(EtagConfig::default(), Some(Arc::new(MissingValidator)));
    assert!(!missing_plugin.check_if_match(&put_req));
}

#[test]
fn test_etag_apply_response_all_branches() {
    let strong_cfg: EtagConfig = EtagConfig::default()
        .with_strength(EtagStrength::Strong)
        .with_min_body_bytes(0)
        .with_exempt_prefixes(["/skip"]);
    let plugin: EtagPlugin = EtagPlugin::new(strong_cfg, None);
    let mut post_ctx: Context = Context::default();
    post_ctx
        .get_mut_request()
        .set_method(Method::Post)
        .set_path("/items".to_owned());
    post_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"abc");
    assert!(!plugin.apply_response(&mut post_ctx));
    let mut skip_ctx: Context = Context::default();
    skip_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/skip/1".to_owned());
    skip_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"abc");
    assert!(!plugin.apply_response(&mut skip_ctx));
    let mut not_found_ctx: Context = Context::default();
    not_found_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    not_found_ctx
        .get_mut_response()
        .set_status_code(404)
        .set_body(b"abc");
    assert!(!plugin.apply_response(&mut not_found_ctx));
    let mut no_content_ctx: Context = Context::default();
    no_content_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    no_content_ctx.get_mut_response().set_status_code(204);
    assert!(!plugin.apply_response(&mut no_content_ctx));
    let mut existing_no_hdr_ctx: Context = Context::default();
    existing_no_hdr_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    existing_no_hdr_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(ETAG, "\"precomputed\"");
    assert!(!plugin.apply_response(&mut existing_no_hdr_ctx));
    let mut existing_miss_ctx: Context = Context::default();
    existing_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(
        existing_miss_ctx.get_mut_request(),
        IF_NONE_MATCH,
        "\"other\"",
    );
    existing_miss_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(ETAG, "\"precomputed\"");
    assert!(!plugin.apply_response(&mut existing_miss_ctx));
    let mut existing_hit_ctx: Context = Context::default();
    existing_hit_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(
        existing_hit_ctx.get_mut_request(),
        IF_NONE_MATCH,
        "\"precomputed\"",
    );
    existing_hit_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(ETAG, "\"precomputed\"")
        .set_body(b"data");
    assert!(plugin.apply_response(&mut existing_hit_ctx));
    assert_eq!(existing_hit_ctx.get_response().get_status_code(), 304);
    let mut other_resp_hdr_ctx: Context = Context::default();
    other_resp_hdr_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    other_resp_hdr_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_header(CONTENT_TYPE, "text/plain")
        .set_body(b"hello");
    assert!(!plugin.apply_response(&mut other_resp_hdr_ctx));
    assert!(
        other_resp_hdr_ctx
            .get_response()
            .try_get_header_back(ETAG)
            .is_some()
    );
    let empty_tag: String = EtagPlugin::compute_etag(&[], EtagStrength::Strong);
    let mut empty_no_hdr_ctx: Context = Context::default();
    empty_no_hdr_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    empty_no_hdr_ctx.get_mut_response().set_status_code(200);
    assert!(!plugin.apply_response(&mut empty_no_hdr_ctx));
    assert_eq!(
        empty_no_hdr_ctx
            .get_response()
            .try_get_header_back(ETAG)
            .as_deref(),
        Some(empty_tag.as_str())
    );
    let mut empty_hit_ctx: Context = Context::default();
    empty_hit_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(empty_hit_ctx.get_mut_request(), IF_NONE_MATCH, &empty_tag);
    empty_hit_ctx.get_mut_response().set_status_code(200);
    assert!(plugin.apply_response(&mut empty_hit_ctx));
    assert_eq!(empty_hit_ctx.get_response().get_status_code(), 304);
    let mut empty_miss_ctx: Context = Context::default();
    empty_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(empty_miss_ctx.get_mut_request(), IF_NONE_MATCH, "\"other\"");
    empty_miss_ctx.get_mut_response().set_status_code(200);
    assert!(!plugin.apply_response(&mut empty_miss_ctx));
    let mut strong_miss_ctx: Context = Context::default();
    strong_miss_ctx
        .get_mut_request()
        .set_method(Method::Head)
        .set_path("/items".to_owned());
    put_req_header(
        strong_miss_ctx.get_mut_request(),
        IF_NONE_MATCH,
        "\"other\"",
    );
    strong_miss_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"strong-body");
    assert!(!plugin.apply_response(&mut strong_miss_ctx));
    let weak_cfg: EtagConfig = EtagConfig::default()
        .with_strength(EtagStrength::Weak)
        .with_min_body_bytes(4);
    let weak_plugin: EtagPlugin = EtagPlugin::new(weak_cfg, None);
    let mut small_ctx: Context = Context::default();
    small_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    small_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"ab");
    assert!(!weak_plugin.apply_response(&mut small_ctx));
    let weak_body: &[u8] = b"weak-body-data";
    let weak_tag: String = EtagPlugin::compute_etag(weak_body, EtagStrength::Weak);
    let mut weak_no_hdr_ctx: Context = Context::default();
    weak_no_hdr_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    weak_no_hdr_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(weak_body);
    assert!(!weak_plugin.apply_response(&mut weak_no_hdr_ctx));
    assert_eq!(
        weak_no_hdr_ctx
            .get_response()
            .try_get_header_back(ETAG)
            .as_deref(),
        Some(weak_tag.as_str())
    );
    let mut weak_miss_ctx: Context = Context::default();
    weak_miss_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(weak_miss_ctx.get_mut_request(), IF_NONE_MATCH, "\"other\"");
    weak_miss_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(weak_body);
    assert!(!weak_plugin.apply_response(&mut weak_miss_ctx));
    let mut weak_hit_ctx: Context = Context::default();
    weak_hit_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    put_req_header(weak_hit_ctx.get_mut_request(), IF_NONE_MATCH, &weak_tag);
    weak_hit_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(weak_body);
    assert!(weak_plugin.apply_response(&mut weak_hit_ctx));
    assert_eq!(weak_hit_ctx.get_response().get_status_code(), 304);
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
async fn test_etag_global_singleton_and_hooks() {
    let (mut stream, _client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(EtagPlugin::get().is_none());
    assert_eq!(
        EtagRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let req_hook_uninit: EtagRequestHook = EtagRequestHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        req_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    assert_eq!(
        EtagResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let resp_hook_uninit: EtagResponseHook = EtagResponseHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        resp_hook_uninit.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let expected: String = EtagPlugin::compute_etag(b"entity", EtagStrength::Strong);
    let validator: Arc<dyn EtagValidator> = Arc::new(FixedValidator {
        tag: expected.clone(),
    });
    let _: &EtagPlugin = EtagPlugin::init_with_validator(EtagConfig::default(), validator);
    let _: &EtagPlugin = EtagPlugin::init(EtagConfig::default());
    assert!(EtagPlugin::get().is_some());
    let mut ok_ctx: Context = Context::default();
    ok_ctx
        .get_mut_request()
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(ok_ctx.get_mut_request(), IF_MATCH, &expected);
    assert_eq!(
        EtagRequestHook::try_handle_sync(&mut stream, &mut ok_ctx),
        Some(Status::Continue)
    );
    let ok_hook: EtagRequestHook = EtagRequestHook::new(&mut stream, &mut ok_ctx).await;
    assert_eq!(
        ok_hook.handle(&mut stream, &mut ok_ctx).await,
        Status::Continue
    );
    let mut stashed_ctx: Context = Context::default();
    stashed_ctx
        .get_mut_request()
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(stashed_ctx.get_mut_request(), IF_MATCH, "\"stale\"");
    assert_eq!(
        EtagRequestHook::try_handle_sync(&mut stream, &mut stashed_ctx),
        None
    );
    let stashed_hook: EtagRequestHook = EtagRequestHook::new(&mut stream, &mut stashed_ctx).await;
    assert_eq!(
        stashed_hook.handle(&mut stream, &mut stashed_ctx).await,
        Status::Reject
    );
    let mut direct_reject_ctx: Context = Context::default();
    direct_reject_ctx
        .get_mut_request()
        .set_method(Method::Put)
        .set_path("/items".to_owned());
    put_req_header(direct_reject_ctx.get_mut_request(), IF_MATCH, "\"stale\"");
    let direct_hook: EtagRequestHook =
        EtagRequestHook::new(&mut stream, &mut direct_reject_ctx).await;
    assert_eq!(
        direct_hook
            .handle(&mut stream, &mut direct_reject_ctx)
            .await,
        Status::Reject
    );
    let mut resp_ctx: Context = Context::default();
    resp_ctx
        .get_mut_request()
        .set_method(Method::Get)
        .set_path("/items".to_owned());
    resp_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"entity");
    let resp_hook: EtagResponseHook = EtagResponseHook::new(&mut stream, &mut resp_ctx).await;
    assert_eq!(
        resp_hook.handle(&mut stream, &mut resp_ctx).await,
        Status::Continue
    );
    assert_eq!(
        resp_ctx.get_response().try_get_header_back(ETAG).as_deref(),
        Some(expected.as_str())
    );
    let _: &'static EtagPlugin = EtagPlugin::init(EtagConfig::default());
}

#[test]
fn test_etag_simd_matching_edge_cases() {
    assert_eq!(find_byte_simd(b"0123456789abcdef,tail", b','), Some(16));
    assert_eq!(
        find_byte_simd(b"0123456789abcdef0123456789abcdef", b','),
        None
    );
    assert_eq!(find_byte_simd(b"abc,def", b','), Some(3));
    assert_eq!(trim_ows(b""), b"");
    assert_eq!(trim_ows(b" \t "), b"");
    assert_eq!(trim_ows(b" \t\"tag\"\t "), b"\"tag\"");
    assert_eq!(trim_ows(b"\"tag\" "), b"\"tag\"");
    assert_eq!(parse_entity_tag_opaque(b""), None);
    assert_eq!(parse_entity_tag_opaque(b"W\"abc\""), None);
    assert_eq!(parse_entity_tag_opaque(b"noquote"), None);
    assert_eq!(parse_entity_tag_opaque(b"\"unclosed"), None);
    assert_eq!(parse_entity_tag_opaque(b"\"bad\x01tag\""), None);
    assert_eq!(parse_entity_tag_opaque(b"\"0123456789abcdef\x7f\""), None);
    assert_eq!(
        parse_entity_tag_opaque(b"\"short\"1234567890abcdef"),
        Some((&b"\"short\""[..], &b"1234567890abcdef"[..]))
    );
    assert_eq!(
        parse_entity_tag_opaque(b"\"0123456789abcdef0123456789abcdef\"rest"),
        Some((&b"\"0123456789abcdef0123456789abcdef\""[..], &b"rest"[..]))
    );
    assert_eq!(
        parse_entity_tag_opaque(b"\"0123456789abcdef\x1f0123456789abcdef\""),
        None
    );
    assert_eq!(
        parse_entity_tag_opaque(b"W/\"0123456789abcdef\",next"),
        Some((&b"\"0123456789abcdef\""[..], &b",next"[..]))
    );
    let mut req: Request = Request::default();
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "*");
    assert!(!matches_if_none_match_fast(&req, "invalid-etag"));
    assert!(matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "  \"abc\"  ");
    assert!(matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, " , \t, W/\"abc\"\t , \"def\",");
    assert!(matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, " , , ");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    let mut multi_inm: VecDeque<String> = VecDeque::new();
    multi_inm.push_back("\"xyz\"".to_owned());
    multi_inm.push_back("\"abc\"".to_owned());
    let _: Option<VecDeque<String>> = req
        .get_mut_headers()
        .insert(IF_NONE_MATCH.to_owned(), multi_inm);
    assert!(matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "\"abc\" bogus");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "bad-token");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    assert!(EtagPlugin::matches_if_match_strong(
        "\"0123456789abcdef\", \"fedcba9876543210\", \"deadbeefcafebabe\"",
        Some("\"deadbeefcafebabe\"")
    ));
    put_req_header(&mut req, IF_NONE_MATCH, "X/\"abc\"");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "W\\\"abc\"");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));
    put_req_header(&mut req, IF_NONE_MATCH, "W/\"xyz\"");
    assert!(!matches_if_none_match_fast(&req, "\"abc\""));

    let weak_empty_plugin: EtagPlugin = EtagPlugin::new(
        EtagConfig::default()
            .with_strength(EtagStrength::Weak)
            .with_min_body_bytes(0),
        None,
    );
    let mut weak_empty_ctx: Context = Context::default();
    weak_empty_ctx.get_mut_request().set_method(Method::Get);
    weak_empty_ctx.get_mut_response().set_status_code(200);
    assert!(!weak_empty_plugin.apply_response(&mut weak_empty_ctx));
    assert!(
        weak_empty_ctx
            .get_response()
            .try_get_header_back(ETAG)
            .unwrap()
            .starts_with("W/\"")
    );

    let mut stash_ctx: Context = Context::default();
    stash_if_match_reject(&mut stash_ctx);
    stash_if_match_reject(&mut stash_ctx);
    assert!(
        stash_ctx
            .get_attributes()
            .contains_key(ATTR_MAP_KEY_IF_MATCH_REJECT)
    );
}

#[test]
fn test_etag_wave15_large_maps_upsert_and_mask_edges() {
    let mut big_req: Request = Request::default();
    for i in 0..24usize {
        put_req_header(&mut big_req, &format!("x-h-{i}"), &format!("v-{i}"));
    }
    assert!(find_req_header_vals(big_req.get_headers(), "x-h-3").is_some());
    assert!(find_req_header_vals(big_req.get_headers(), "x-missing").is_none());

    let mut big_resp: Response = Response::default();
    for i in 0..24usize {
        big_resp.set_header(format!("x-r-{i}"), format!("v-{i}"));
    }
    assert_eq!(
        find_resp_header_back(big_resp.get_headers(), "x-r-2"),
        Some("v-2")
    );
    assert_eq!(
        find_resp_header_back(big_resp.get_headers(), "x-missing"),
        None
    );
    big_resp.set_header(ETAG, "\"big\"");
    assert_eq!(
        find_resp_header_back(big_resp.get_headers(), ETAG),
        Some("\"big\"")
    );

    let mut small_resp: Response = Response::default();
    let _: Option<VecDeque<String>> = small_resp
        .get_mut_headers()
        .insert(ETAG.to_owned(), VecDeque::new());
    small_resp.set_header(ETAG, "\"first\"");
    small_resp.set_header(ETAG, "\"second\"");
    assert_eq!(
        find_resp_header_back(small_resp.get_headers(), ETAG),
        Some("\"second\"")
    );

    let (root_mask, root_min_len, has_root): ([u64; 4], usize, bool) =
        build_exempt_mask(&["/".to_owned()]);
    assert!(has_root);
    assert!(exempt_mask_may_match(
        "/any",
        &root_mask,
        root_min_len,
        has_root
    ));
    let (mask, min_len, no_root): ([u64; 4], usize, bool) =
        build_exempt_mask(&["/healthz".to_owned()]);
    assert!(!no_root);
    assert!(!exempt_mask_may_match("/", &mask, min_len, no_root));

    let plugin: EtagPlugin = EtagPlugin::new(
        EtagConfig::default().with_exempt_prefixes(["/healthz"]),
        Some(Arc::new(FixedValidator {
            tag: "\"abc\"".to_owned(),
        })),
    );
    let mut put_req: Request = Request::default();
    put_req.set_method(Method::Put);
    put_req.set_path("/api/item".to_owned());
    put_req_header(&mut put_req, IF_MATCH, "\"abc\"");
    assert!(plugin.check_if_match(&put_req));

    let mut get_ctx: Context = Context::default();
    get_ctx.get_mut_request().set_method(Method::Get);
    get_ctx.get_mut_request().set_path("/api/item".to_owned());
    get_ctx
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"hello");
    assert!(!plugin.apply_response(&mut get_ctx));
    get_ctx.get_mut_request().set_path("/h_other".to_owned());
    assert!(!plugin.apply_response(&mut get_ctx));

    let mut small_other_ctx: Context = Context::default();
    small_other_ctx.set_attribute("other", 1u8);
    stash_if_match_reject(&mut small_other_ctx);
    assert!(
        small_other_ctx
            .get_attributes()
            .contains_key(ATTR_MAP_KEY_IF_MATCH_REJECT)
    );

    let mut big_ctx: Context = Context::default();
    for i in 0..24usize {
        big_ctx.set_attribute(format!("k{i}"), i);
    }
    stash_if_match_reject(&mut big_ctx);
    stash_if_match_reject(&mut big_ctx);
    assert!(
        big_ctx
            .get_attributes()
            .contains_key(ATTR_MAP_KEY_IF_MATCH_REJECT)
    );
}

#[test]
fn test_etag_wave19_fast_paths_and_slots() {
    assert_eq!(
        parse_entity_tag_opaque(b"\"0123456789abcdef\" rest"),
        Some((b"\"0123456789abcdef\"".as_slice(), b" rest".as_slice()))
    );
    assert_eq!(
        parse_entity_tag_opaque(b"\"0123456789abcde\"x"),
        Some((b"\"0123456789abcde\"".as_slice(), b"x".as_slice()))
    );
    assert_eq!(parse_entity_tag_opaque(b"\"01234567\x019abcdef\""), None);

    let mut req_ws: Request = Request::default();
    put_req_header(
        &mut req_ws,
        IF_NONE_MATCH,
        "\"0123456789abcdef\", \"fedcba9876543210\"   ",
    );
    assert!(matches_if_none_match_opaque(
        &req_ws,
        b"\"fedcba9876543210\""
    ));
    let mut req_bad: Request = Request::default();
    put_req_header(&mut req_bad, IF_NONE_MATCH, "\"aaa\" \"bbb\"");
    assert!(!matches_if_none_match_opaque(&req_bad, b"\"aaa\""));
    let mut req_nospace: Request = Request::default();
    put_req_header(&mut req_nospace, IF_NONE_MATCH, "\"aaa\",\"bbb\"");
    assert!(matches_if_none_match_opaque(&req_nospace, b"\"bbb\""));

    let (m_short, min_short, has_root_short): ([u64; 4], usize, bool) =
        build_exempt_mask(&["/a".to_owned()]);
    assert!(!has_root_short);
    assert_eq!(min_short, 2);
    assert!(exempt_mask_may_match(
        "/a/1",
        &m_short,
        min_short,
        has_root_short
    ));

    let mut resp_s: Response = Response::default();
    let _: Option<VecDeque<String>> = resp_s
        .get_mut_headers()
        .insert(ETAG.to_owned(), VecDeque::new());
    upsert_etag_header_fast(&mut resp_s, "\"t1\"");
    upsert_etag_header_fast(&mut resp_s, "\"t1\"");
    upsert_etag_header_fast(&mut resp_s, "\"t2\"");
    assert_eq!(resp_s.try_get_header_front(ETAG), Some("\"t2\"".to_owned()));

    let mut resp_l: Response = Response::default();
    for i in 0..24usize {
        resp_l.set_header(format!("x-e-{i}"), "1");
    }
    upsert_etag_header_fast(&mut resp_l, "\"l1\"");
    upsert_etag_header_fast(&mut resp_l, "\"l1\"");
    upsert_etag_header_fast(&mut resp_l, "\"l2\"");
    let _: Option<VecDeque<String>> = resp_l
        .get_mut_headers()
        .insert(ETAG.to_owned(), VecDeque::new());
    upsert_etag_header_fast(&mut resp_l, "\"l3\"");
    assert_eq!(resp_l.try_get_header_front(ETAG), Some("\"l3\"".to_owned()));

    let mut ctx_r: Context = Context::default();
    assert!(!take_if_match_reject(&mut ctx_r));
    ctx_r.set_attribute("other", 1u8);
    assert!(!take_if_match_reject(&mut ctx_r));
    stash_if_match_reject(&mut ctx_r);
    let cloned_r: ArcAnySendSync = ctx_r
        .get_attributes()
        .get(ATTR_MAP_KEY_IF_MATCH_REJECT)
        .unwrap()
        .clone();
    assert!(!take_if_match_reject(&mut ctx_r));
    stash_if_match_reject(&mut ctx_r);
    drop(cloned_r);
    assert!(take_if_match_reject(&mut ctx_r));
    assert!(!take_if_match_reject(&mut ctx_r));
    let _: Option<ArcAnySendSync> = ctx_r
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_IF_MATCH_REJECT.to_owned(), Arc::new(7u32));
    assert!(!take_if_match_reject(&mut ctx_r));
    stash_if_match_reject(&mut ctx_r);
    assert!(take_if_match_reject(&mut ctx_r));

    let mut ctx_big: Context = Context::default();
    for i in 0..24usize {
        ctx_big.set_attribute(format!("k{i}"), i);
    }
    assert!(!take_if_match_reject(&mut ctx_big));
    stash_if_match_reject(&mut ctx_big);
    assert!(take_if_match_reject(&mut ctx_big));

    let plugin_non_match: EtagPlugin = EtagPlugin::new(
        EtagConfig::default().with_exempt_prefixes(["/healthz"]),
        Some(Arc::new(FixedValidator {
            tag: "\"abc\"".to_owned(),
        })),
    );
    let mut put_h: Request = Request::default();
    put_h.set_method(Method::Put);
    put_h.set_path("/healthz/live".to_owned());
    put_req_header(&mut put_h, IF_MATCH, "\"other\"");
    assert!(plugin_non_match.check_if_match(&put_h));
    let mut put_miss: Request = Request::default();
    put_miss.set_method(Method::Put);
    put_miss.set_path("/he_miss".to_owned());
    put_req_header(&mut put_miss, IF_MATCH, "\"abc\"");
    assert!(plugin_non_match.check_if_match(&put_miss));

    let mut get_exempt: Context = Context::default();
    get_exempt.get_mut_request().set_method(Method::Get);
    get_exempt
        .get_mut_request()
        .set_path("/healthz/live".to_owned());
    get_exempt
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"hello");
    assert!(!plugin_non_match.apply_response(&mut get_exempt));
    let mut get_he_miss: Context = Context::default();
    get_he_miss.get_mut_request().set_method(Method::Get);
    get_he_miss
        .get_mut_request()
        .set_path("/he_miss".to_owned());
    get_he_miss
        .get_mut_response()
        .set_status_code(200)
        .set_body(b"hello");
    assert!(!plugin_non_match.apply_response(&mut get_he_miss));

    assert_eq!(find_byte_simd(b"01234567", b','), None);
    assert_eq!(find_byte_simd(b"0123456789,z", b','), Some(10));
    assert!(!path_matches_prefix("/a", "/api"));

    let mut req_bad_inm: Request = Request::default();
    put_req_header(&mut req_bad_inm, IF_NONE_MATCH, "\"0123456789abcdef\", bad");
    assert!(!matches_if_none_match_opaque(
        &req_bad_inm,
        b"\"0123456789abcdef\""
    ));
    let mut req_no_comma: Request = Request::default();
    put_req_header(
        &mut req_no_comma,
        IF_NONE_MATCH,
        "\"0123456789abcdef\" \"bbbbbbbbbbbbbbbb\", \"c\"",
    );
    assert!(!matches_if_none_match_opaque(
        &req_no_comma,
        b"\"0123456789abcdef\""
    ));

    let mut empty_resp: Response = Response::default();
    upsert_etag_header_fast(&mut empty_resp, "\"1111111111111111\"");
    assert_eq!(
        find_resp_header_back(empty_resp.get_headers(), ETAG),
        Some("\"1111111111111111\"")
    );
    let mut other_resp: Response = Response::default();
    other_resp.set_header("x-other", "1");
    upsert_etag_header_fast(&mut other_resp, "\"2222222222222222\"");
    assert_eq!(
        find_resp_header_back(other_resp.get_headers(), ETAG),
        Some("\"2222222222222222\"")
    );
}
