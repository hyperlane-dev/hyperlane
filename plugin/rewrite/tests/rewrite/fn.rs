use super::*;

async fn make_loopback_stream() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let (client_res, accept_res): (io::Result<TcpStream>, io::Result<(TcpStream, SocketAddr)>) =
        tokio::join!(TcpStream::connect(addr), listener.accept());
    let client: TcpStream = client_res.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = accept_res.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(|e: io::Error| format!("bind failed: {e}"))?;
    let port: u16 = listener
        .local_addr()
        .map_err(|e: io::Error| format!("local_addr failed: {e}"))?
        .port();
    let mut cfg: ServerConfig = ServerConfig::default();
    cfg.set_address(format!("127.0.0.1:{port}"))
        .set_protocol(ServerProtocol::Http1);
    server.server_config(cfg);
    drop(listener);
    let control: ServerControlHook = server
        .run()
        .await
        .map_err(|e: Box<ServerError>| format!("run failed: {e}"))?;
    Ok((control, port))
}

async fn send_raw(port: u16, req: &str) -> Result<String, String> {
    let res: Result<io::Result<Vec<u8>>, Elapsed> = timeout(Duration::from_secs(5), async {
        let mut conn: TcpStream = TcpStream::connect(("127.0.0.1", port)).await?;
        conn.write_all(req.as_bytes()).await?;
        let mut out: Vec<u8> = Vec::new();
        conn.read_to_end(&mut out).await?;
        Ok(out)
    })
    .await;
    let bytes: Vec<u8> = res
        .map_err(|_: Elapsed| "timeout".to_owned())?
        .map_err(|e: io::Error| format!("io error: {e}"))?;
    from_utf8(&bytes)
        .map(|s: &str| s.to_owned())
        .map_err(|e: Utf8Error| format!("utf8 error: {e}"))
}

#[test]
fn test_rewrite_canonical_host_https_slash_exact_prefix_and_regex() {
    let cfg: RewriteConfig = RewriteConfig::default()
        .with_force_https(true)
        .with_canonical_host("example.com")
        .with_canonical_redirect_status(RedirectStatus::MovedPermanently301)
        .with_collapse_duplicate_slashes(true)
        .with_trailing_slash(TrailingSlashMode::Strip, RewriteAction::InternalRewrite)
        .with_exact_redirect("/old-home", "/home", RedirectStatus::Permanent308)
        .with_exact_rewrite("/alias", "/v2/target")
        .with_strip_prefix("/api/v1")
        .with_regex_rule(
            r"^/users/([0-9]+)/profile$",
            "/v2/accounts/$1",
            RewriteAction::InternalRewrite,
        );
    let compiled: CompiledRewrite = CompiledRewrite::compile(cfg).unwrap();
    assert!(compiled.get_config().get_force_https());
    let mut http_ctx: Context = Context::default();
    http_ctx
        .get_mut_request()
        .set_path("/pricing".to_owned())
        .get_mut_headers()
        .insert(
            HOST.to_owned(),
            VecDeque::from(["www.example.com".to_owned()]),
        );
    http_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("plan".to_owned(), VecDeque::from(["pro".to_owned()]));
    assert_eq!(
        compiled.apply(&mut http_ctx),
        RewriteOutcome::Redirected {
            status_code: 301usize,
            location: "https://example.com/pricing?plan=pro".to_owned(),
        }
    );
    let mut exact_ctx: Context = Context::default();
    exact_ctx
        .get_mut_request()
        .set_path("//old-home/".to_owned())
        .get_mut_headers()
        .insert(
            HOST.to_owned(),
            VecDeque::from(["example.com:443".to_owned()]),
        );
    exact_ctx.get_mut_request().get_mut_headers().insert(
        X_FORWARDED_PROTO.to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    assert_eq!(
        compiled.apply(&mut exact_ctx),
        RewriteOutcome::Redirected {
            status_code: 308usize,
            location: "/home".to_owned(),
        }
    );
    let mut prefix_ctx: Context = Context::default();
    prefix_ctx
        .get_mut_request()
        .set_path("/api/v1/orders".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["example.com".to_owned()]));
    prefix_ctx.get_mut_request().get_mut_headers().insert(
        X_FORWARDED_PROTO.to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    assert_eq!(
        compiled.apply(&mut prefix_ctx),
        RewriteOutcome::Rewritten("/orders".to_owned())
    );
    assert_eq!(prefix_ctx.get_request().get_path(), "/orders");
    assert_eq!(
        prefix_ctx
            .try_get_attribute::<String, _>(ATTR_ORIGINAL_PATH)
            .as_deref(),
        Some("/api/v1/orders")
    );
    let mut regex_ctx: Context = Context::default();
    regex_ctx
        .get_mut_request()
        .set_path("/users/42/profile/".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["example.com".to_owned()]));
    regex_ctx.get_mut_request().get_mut_headers().insert(
        X_FORWARDED_PROTO.to_owned(),
        VecDeque::from(["https".to_owned()]),
    );
    assert_eq!(
        compiled.apply(&mut regex_ctx),
        RewriteOutcome::Rewritten("/v2/accounts/42".to_owned())
    );
    let bad_cfg: RewriteConfig =
        RewriteConfig::default().with_regex_rule("[unclosed", "/x", RewriteAction::InternalRewrite);
    let bad_err: RewriteError = CompiledRewrite::compile(bad_cfg).unwrap_err();
    assert!(bad_err.to_string().contains(ERR_INVALID_REGEX));
    let unsafe_cfg: RewriteConfig = RewriteConfig::default().with_exact_redirect(
        "/a",
        "/b\r\nX-Injected: 1",
        RedirectStatus::Found302,
    );
    let unsafe_err: RewriteError = CompiledRewrite::compile(unsafe_cfg).unwrap_err();
    assert!(unsafe_err.to_string().contains(ERR_UNSAFE_LOCATION));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=1\r\nX-Evil: 1"));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=\x0b"));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=\x0c"));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=\x1f"));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=\x7f"));
    assert!(!is_valid_wire_header_value_bytes(b"/safe?x=\0"));
    assert!(!is_valid_wire_header_value_bytes(b"short\x0b"));
    assert!(is_valid_wire_header_value_bytes(b"/safe?x=1\ty=2"));
    assert!(is_valid_wire_header_value_bytes(b"/safe/\xc3\xa9/utf8"));
}

#[test]
fn test_rewrite_helper_functions_and_edge_branches() {
    let mut hasher: FxHasher = FxHasher::default();
    for len in 0..=15usize {
        let data: Vec<u8> = (0..len).map(|i: usize| (i as u8).wrapping_add(1)).collect();
        hasher.write(&data);
    }
    hasher.write_u8(b'/');
    assert_ne!(hasher.finish(), 0u64);
    assert_eq!(RedirectStatus::MovedPermanently301.code(), 301usize);
    assert_eq!(RedirectStatus::Found302.code(), 302usize);
    assert_eq!(RedirectStatus::Temporary307.code(), 307usize);
    assert_eq!(RedirectStatus::Permanent308.code(), 308usize);
    assert_eq!(
        redirect_wire_prefix(RedirectStatus::MovedPermanently301),
        WIRE_301_PREFIX
    );
    assert_eq!(
        redirect_wire_prefix(RedirectStatus::Found302),
        WIRE_302_PREFIX
    );
    assert_eq!(
        redirect_wire_prefix(RedirectStatus::Temporary307),
        WIRE_307_PREFIX
    );
    assert_eq!(
        redirect_wire_prefix(RedirectStatus::Permanent308),
        WIRE_308_PREFIX
    );
    assert!(has_unsafe_header_chars("12345678\r"));
    assert!(has_unsafe_header_chars("1234567\r9"));
    assert!(has_unsafe_header_chars("1234567\n9"));
    assert!(has_unsafe_header_chars("1234567\09"));
    assert!(has_unsafe_header_chars("a\r"));
    assert!(has_unsafe_header_chars("a\n"));
    assert!(has_unsafe_header_chars("a\0"));
    assert!(!has_unsafe_header_chars("1234567890abcdef"));
    assert!(try_compile_fast_regex("/no-anchors", "/x").is_none());
    assert!(try_compile_fast_regex("^/no-end", "/x").is_none());
    assert!(try_compile_fast_regex("^/plain$", "/x/$1").is_none());
    let lit: CompiledRegexMatcher = try_compile_fast_regex("^/plain$", "/dest").unwrap();
    assert_eq!(
        match_compiled_regex(&lit, "/plain"),
        Some("/dest".to_owned())
    );
    assert_eq!(match_compiled_regex(&lit, "/other"), None);
    assert!(try_compile_fast_regex("^/a(b$", "/x/$1").is_none());
    assert!(try_compile_fast_regex("^/a+([0-9]+)$", "/x/$1").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)b+$", "/x/$1").is_none());
    assert!(try_compile_fast_regex("^/a(foo)$", "/x/$1").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)$", "/x/$1abc").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)$", "/x/$1_").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)$", "/x/static").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)$", "/$$/$1").is_none());
    assert!(try_compile_fast_regex("^/a([0-9]+)$", "/x/$1/$$").is_none());
    let cap_braced: CompiledRegexMatcher =
        try_compile_fast_regex("^/u/([^/]+)/end$", "/v/${1}_x").unwrap();
    assert_eq!(match_compiled_regex(&cap_braced, "/u"), None);
    assert_eq!(match_compiled_regex(&cap_braced, "/x/abc/end"), None);
    assert_eq!(match_compiled_regex(&cap_braced, "/u/abc/bad"), None);
    assert_eq!(match_compiled_regex(&cap_braced, "/u//end"), None);
    assert_eq!(match_compiled_regex(&cap_braced, "/u/a/b/end"), None);
    assert_eq!(
        match_compiled_regex(&cap_braced, "/u/bob/end"),
        Some("/v/bob_x".to_owned())
    );
    let cap_non_empty: CompiledRegexMatcher = try_compile_fast_regex("^/p/(.+)$", "/q/$1").unwrap();
    assert_eq!(match_compiled_regex(&cap_non_empty, "/p/"), None);
    assert_eq!(match_compiled_regex(&cap_non_empty, "/p/a\nb"), None);
    assert_eq!(
        match_compiled_regex(&cap_non_empty, "/p/ok"),
        Some("/q/ok".to_owned())
    );
    let cap_any: CompiledRegexMatcher = try_compile_fast_regex("^/r/(.*)$", "/s/$1").unwrap();
    assert_eq!(
        match_compiled_regex(&cap_any, "/r/"),
        Some("/s/".to_owned())
    );
    assert_eq!(match_compiled_regex(&cap_any, "/r/a\nb"), None);
    let cap_digits: CompiledRegexMatcher =
        try_compile_fast_regex("^/d/([0-9]+)$", "/n/$1").unwrap();
    assert_eq!(match_compiled_regex(&cap_digits, "/d/"), None);
    assert_eq!(match_compiled_regex(&cap_digits, "/d/12a"), None);
    assert_eq!(
        match_compiled_regex(&cap_digits, "/d/123"),
        Some("/n/123".to_owned())
    );
    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    assert_eq!(find_header_back_ref(&empty_hdrs, HOST), None);
    assert!(!is_request_https(&empty_hdrs, false));
    assert!(!is_request_https(&empty_hdrs, true));
    let mut fwd_hdrs: RequestHeaders = RequestHeaders::default();
    fwd_hdrs.insert(
        FORWARDED.to_owned(),
        VecDeque::from(["for=1.2.3.4; proto=\"https\"".to_owned()]),
    );
    assert!(is_request_https(&fwd_hdrs, true));
    fwd_hdrs.insert(
        FORWARDED.to_owned(),
        VecDeque::from(["for=1.2.3.4; proto=http".to_owned()]),
    );
    assert!(!is_request_https(&fwd_hdrs, true));
    fwd_hdrs.insert(
        FORWARDED.to_owned(),
        VecDeque::from(["for=1.2.3.4; proto=; host=example.com".to_owned()]),
    );
    assert!(!is_request_https(&fwd_hdrs, true));
    assert!(host_matches_canonical("EXAMPLE.COM:80", "example.com"));
    assert!(host_matches_canonical("example.com:443", "example.com"));
    assert!(!host_matches_canonical("other.com", "example.com"));
    assert_eq!(collapse_slashes("/"), Cow::Borrowed("/"));
    assert_eq!(
        collapse_slashes("/abcdefgh/ij"),
        Cow::Borrowed("/abcdefgh/ij")
    );
    assert_eq!(
        collapse_slashes("/abcdef/abcdefgh"),
        Cow::Borrowed("/abcdef/abcdefgh")
    );
    assert_eq!(
        collapse_slashes("/abcdef//ghijklm"),
        Cow::<str>::Owned("/abcdef/ghijklm".to_owned())
    );
    assert_eq!(
        collapse_slashes("/abcdef//g"),
        Cow::<str>::Owned("/abcdef/g".to_owned())
    );
    assert_eq!(
        collapse_slashes("/a//bcdefg"),
        Cow::<str>::Owned("/a/bcdefg".to_owned())
    );
    assert_eq!(
        collapse_slashes("/abcdef//"),
        Cow::<str>::Owned("/abcdef/".to_owned())
    );
    assert_eq!(
        collapse_slashes("/a//b/c"),
        Cow::<str>::Owned("/a/b/c".to_owned())
    );
    assert_eq!(
        collapse_slashes("/a///"),
        Cow::<str>::Owned("/a/".to_owned())
    );
    assert_eq!(
        collapse_slashes("/0123456789abcd//0123456789abcdef"),
        Cow::<str>::Owned("/0123456789abcd/0123456789abcdef".to_owned())
    );
    assert_eq!(
        collapse_slashes("/0123456789abcd/0123456789abcdef"),
        Cow::Borrowed("/0123456789abcd/0123456789abcdef")
    );
    assert_eq!(
        collapse_slashes("/0123456789abcd//tail"),
        Cow::<str>::Owned("/0123456789abcd/tail".to_owned())
    );
    assert_eq!(
        collapse_slashes("/0123456789abcd/tail"),
        Cow::Borrowed("/0123456789abcd/tail")
    );
    assert_eq!(
        collapse_slashes("/0123456789abcdef/a//b"),
        Cow::<str>::Owned("/0123456789abcdef/a/b".to_owned())
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/"), TrailingSlashMode::Strip),
        (Cow::Borrowed("/"), false)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/docs"), TrailingSlashMode::Keep),
        (Cow::Borrowed("/docs"), false)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/docs"), TrailingSlashMode::Strip),
        (Cow::Borrowed("/docs"), false)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/docs/"), TrailingSlashMode::Strip),
        (Cow::Borrowed("/docs"), true)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(
            Cow::Owned("/docs/".to_owned()),
            TrailingSlashMode::Strip
        ),
        (Cow::Owned("/docs".to_owned()), true)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/docs/"), TrailingSlashMode::Enforce),
        (Cow::Borrowed("/docs/"), false)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(Cow::Borrowed("/docs"), TrailingSlashMode::Enforce),
        (Cow::Owned("/docs/".to_owned()), true)
    );
    assert_eq!(
        normalize_trailing_slash_borrowed(
            Cow::Owned("/docs".to_owned()),
            TrailingSlashMode::Enforce
        ),
        (Cow::Owned("/docs/".to_owned()), true)
    );
    assert_eq!(normalize_rule_prefix("/"), "/");
    assert_eq!(normalize_rule_prefix("/v1/"), "/v1");
    assert_eq!(strip_prefix_segment("/any", "/"), Some("/any"));
    assert_eq!(strip_prefix_segment("/a", "/api"), None);
    assert_eq!(strip_prefix_segment("/other", "/api"), None);
    assert_eq!(strip_prefix_segment("/api", "/api"), Some(""));
    assert_eq!(strip_prefix_segment("/api/v1", "/api"), Some("/v1"));
    assert_eq!(strip_prefix_segment("/api2", "/api"), None);
    assert_eq!(join_prefix_replacement("", ""), "/");
    assert_eq!(join_prefix_replacement("", "/items"), "/items");
    assert_eq!(join_prefix_replacement("/v2", "/items"), "/v2/items");
    assert_eq!(first_path_segment("noslash"), None);
    assert_eq!(first_path_segment("/"), None);
    assert_eq!(first_path_segment("//dup"), None);
    assert_eq!(first_path_segment("/solo"), Some("solo"));
    assert_eq!(first_path_segment("/seg/rest"), Some("seg"));
    assert!(build_exact_redirect_wire(RedirectStatus::Found302, "/ok").is_some());
    assert!(build_exact_redirect_wire(RedirectStatus::Found302, "/bad\x0b").is_none());
    let mut q_ctx: Context = Context::default();
    assert_eq!(query_suffix_len_from_ctx(&q_ctx, false, false), 0usize);
    assert_eq!(query_suffix_len_from_ctx(&q_ctx, true, true), 0usize);
    assert_eq!(query_suffix_len_from_ctx(&q_ctx, true, false), 0usize);
    assert!(!has_query_to_append(&q_ctx, false, false));
    assert!(!has_query_to_append(&q_ctx, true, true));
    assert!(!has_query_to_append(&q_ctx, true, false));
    let mut s_noq: String = "/a".to_owned();
    append_query_from_ctx(&mut s_noq, &q_ctx, false, false);
    append_query_from_ctx(&mut s_noq, &q_ctx, true, true);
    append_query_from_ctx(&mut s_noq, &q_ctx, true, false);
    assert_eq!(s_noq, "/a");
    let mut qbuf: [u8; 32] = [0u8; 32];
    assert_eq!(
        write_query_bytes_from_ctx(&mut qbuf, 0, &q_ctx, false, false),
        Some(0)
    );
    assert_eq!(
        write_query_bytes_from_ctx(&mut qbuf, 0, &q_ctx, true, true),
        Some(0)
    );
    assert_eq!(
        write_query_bytes_from_ctx(&mut qbuf, 0, &q_ctx, true, false),
        Some(0)
    );
    q_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("flag".to_owned(), VecDeque::from([String::new()]));
    q_ctx
        .get_mut_request()
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["v".to_owned()]));
    assert!(query_suffix_len_from_ctx(&q_ctx, true, false) > 0);
    assert!(has_query_to_append(&q_ctx, true, false));
    let cloned_q: String = clone_with_query_from_ctx("/b", &q_ctx, true, false);
    assert!(cloned_q.contains("flag") && cloned_q.contains("k=v"));
    let written_q: Option<usize> = write_query_bytes_from_ctx(&mut qbuf, 0, &q_ctx, true, false);
    assert!(written_q.is_some());
    let mut tiny_qbuf: [u8; 2] = [0u8; 2];
    assert_eq!(
        write_query_bytes_from_ctx(&mut tiny_qbuf, 0, &q_ctx, true, false),
        None
    );
    let mut attr_ctx: Context = Context::default();
    assert_eq!(
        store_original_path_attr(&mut attr_ctx, "/first".to_owned()),
        None
    );
    assert_eq!(
        store_original_path_attr(&mut attr_ctx, "/second".to_owned()),
        Some("/first".to_owned())
    );
    let shared_attr: ArcAnySendSync = Arc::clone(
        attr_ctx
            .get_attributes()
            .get(ATTR_ORIGINAL_PATH_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        store_original_path_attr(&mut attr_ctx, "/third".to_owned()),
        None
    );
    drop(shared_attr);
    attr_ctx
        .get_mut_attributes()
        .insert(ATTR_ORIGINAL_PATH_MAP_KEY.to_owned(), Arc::new(99usize));
    assert_eq!(
        store_original_path_attr(&mut attr_ctx, "/fourth".to_owned()),
        None
    );
    attr_ctx.get_mut_request().set_path("/orig".to_owned());
    apply_internal_rewrite_copy(&mut attr_ctx, "/rewritten");
    assert_eq!(attr_ctx.get_request().get_path(), "/rewritten");
    let mut cap_attr_ctx: Context = Context::default();
    cap_attr_ctx.get_mut_attributes().reserve(32);
    cap_attr_ctx.set_attribute("k1", 1u32);
    assert_eq!(
        store_original_path_attr(&mut cap_attr_ctx, "/cap1".to_owned()),
        None
    );
    assert_eq!(
        store_original_path_attr(&mut cap_attr_ctx, "/cap2".to_owned()),
        Some("/cap1".to_owned())
    );
    let mut big_attr_ctx: Context = Context::default();
    big_attr_ctx.set_attribute("a", 1u32);
    big_attr_ctx.set_attribute("b", 2u32);
    big_attr_ctx.set_attribute("c", 3u32);
    assert_eq!(
        store_original_path_attr(&mut big_attr_ctx, "/big1".to_owned()),
        None
    );
    assert_eq!(
        store_original_path_attr(&mut big_attr_ctx, "/big2".to_owned()),
        Some("/big1".to_owned())
    );
    let mut pend_ctx: Context = Context::default();
    assert!(take_pending_redirect(&mut pend_ctx).is_none());
    pend_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(take_pending_redirect(&mut pend_ctx).is_none());
    pend_ctx
        .get_mut_attributes()
        .insert(ATTR_REWRITE_REDIRECT_MAP_KEY.to_owned(), Arc::new(42usize));
    assert!(take_pending_redirect(&mut pend_ctx).is_none());
    stash_pending_redirect(&mut pend_ctx, PendingRedirect::PrebuiltExact(0));
    assert!(matches!(
        take_pending_redirect(&mut pend_ctx),
        Some(PendingRedirect::PrebuiltExact(0))
    ));
    stash_pending_redirect(&mut pend_ctx, PendingRedirect::Wire(b"wire".to_vec()));
    let shared_pend: ArcAnySendSync = Arc::clone(
        pend_ctx
            .get_attributes()
            .get(ATTR_REWRITE_REDIRECT_MAP_KEY)
            .unwrap(),
    );
    assert!(matches!(
        take_pending_redirect(&mut pend_ctx),
        Some(PendingRedirect::Wire(_))
    ));
    drop(shared_pend);
}

#[test]
fn test_rewrite_compile_apply_and_evaluate_hook_sync_matrix() {
    assert!(
        CompiledRewrite::compile(RewriteConfig::default().with_canonical_host("bad\r\nhost"))
            .is_err()
    );
    assert!(
        CompiledRewrite::compile(RewriteConfig::default().with_prefix_rule(
            "/a",
            "/bad\r\n",
            RewriteAction::InternalRewrite
        ))
        .is_err()
    );
    assert!(
        CompiledRewrite::compile(RewriteConfig::default().with_regex_rule(
            "^/a$",
            "/bad\r\n",
            RewriteAction::InternalRewrite
        ))
        .is_err()
    );
    let empty_host_compiled: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_canonical_host("   ")
            .with_trust_forwarded_proto(false)
            .with_prefix_rule("   ", "/ignored", RewriteAction::InternalRewrite)
            .with_prefix_rule("/", "/root", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut root_ctx: Context = Context::default();
    root_ctx.get_mut_request().set_path("/".to_owned());
    assert_eq!(
        empty_host_compiled.apply(&mut root_ctx),
        RewriteOutcome::Rewritten("/root/".to_owned())
    );
    let linear_pfx: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_prefix_rule("/alpha", "/a2", RewriteAction::InternalRewrite)
            .with_prefix_rule(
                "/beta",
                "/b2",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_prefix_rule(
                "/pq",
                "/dest?fixed=1",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_prefix_rule("rel-pfx", "/rel", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut slash_only: Context = Context::default();
    slash_only.get_mut_request().set_path("/".to_owned());
    assert_eq!(linear_pfx.apply(&mut slash_only), RewriteOutcome::Unchanged);
    let mut rel_path: Context = Context::default();
    rel_path
        .get_mut_request()
        .set_path("rel-pfx/sub".to_owned());
    assert_eq!(
        linear_pfx.apply(&mut rel_path),
        RewriteOutcome::Rewritten("/rel/sub".to_owned())
    );
    let mut pq_ctx: Context = Context::default();
    pq_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/pq/item".to_owned());
    pq_ctx
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_reason_phrase("");
    assert!(linear_pfx.evaluate_hook_sync(&mut pq_ctx).is_some());
    assert_eq!(
        linear_pfx.apply(&mut pq_ctx),
        RewriteOutcome::Redirected {
            status_code: 302usize,
            location: "/dest?fixed=1/item".to_owned(),
        }
    );
    let mut miss_pfx: Context = Context::default();
    miss_pfx.get_mut_request().set_path("/alpha2/x".to_owned());
    assert_eq!(linear_pfx.apply(&mut miss_pfx), RewriteOutcome::Unchanged);
    let mut beta_ctx: Context = Context::default();
    beta_ctx.get_mut_request().set_path("/beta/item".to_owned());
    assert_eq!(
        linear_pfx.apply(&mut beta_ctx),
        RewriteOutcome::Redirected {
            status_code: 302usize,
            location: "/b2/item".to_owned(),
        }
    );
    let mut beta_unsafe: Context = Context::default();
    beta_unsafe
        .get_mut_request()
        .set_path("/beta/\r\nbad".to_owned());
    assert_eq!(
        linear_pfx.apply(&mut beta_unsafe),
        RewriteOutcome::Unchanged
    );
    assert!(linear_pfx.evaluate_hook_sync(&mut beta_unsafe).is_none());
    let indexed_pfx: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_prefix_rule("/p1/sub", "/s1", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p1", "/r1", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p2", "/r2", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p3", "/r3", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p4", "/r4", RewriteAction::InternalRewrite)
            .with_prefix_rule("/", "/fb", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut p1_ctx: Context = Context::default();
    p1_ctx.get_mut_request().set_path("/p1/other".to_owned());
    assert_eq!(
        indexed_pfx.apply(&mut p1_ctx),
        RewriteOutcome::Rewritten("/r1/other".to_owned())
    );
    let mut fb_ctx: Context = Context::default();
    fb_ctx.get_mut_request().set_path("/unknown".to_owned());
    assert_eq!(
        indexed_pfx.apply(&mut fb_ctx),
        RewriteOutcome::Rewritten("/fb/unknown".to_owned())
    );
    let indexed_no_fb: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_prefix_rule("/p1/sub", "/s1", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p2", "/r2", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p3", "/r3", RewriteAction::InternalRewrite)
            .with_prefix_rule("/p4", "/r4", RewriteAction::InternalRewrite)
            .with_prefix_rule("rel-fb", "/r5", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut p1_miss: Context = Context::default();
    p1_miss.get_mut_request().set_path("/p1/other".to_owned());
    assert_eq!(indexed_no_fb.apply(&mut p1_miss), RewriteOutcome::Unchanged);
    let mut noslash_miss: Context = Context::default();
    noslash_miss
        .get_mut_request()
        .set_path("//double".to_owned());
    assert_eq!(
        indexed_no_fb.apply(&mut noslash_miss),
        RewriteOutcome::Unchanged
    );
    let multi_re: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_regex_rule(
                r"^/g1/(\d{2})$",
                "/out1/$1",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_regex_rule(
                r"^/g2/(?:foo|bar)$",
                "/out2/static",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                r"^/g3/(.*)$",
                "/out3/$1",
                RewriteAction::Redirect(RedirectStatus::Found302),
            ),
    )
    .unwrap();
    let mut re_miss: Context = Context::default();
    re_miss.get_mut_request().set_path("/nomatch".to_owned());
    assert_eq!(multi_re.apply(&mut re_miss), RewriteOutcome::Unchanged);
    let mut re_hit2: Context = Context::default();
    re_hit2.get_mut_request().set_path("/g2/bar".to_owned());
    assert_eq!(
        multi_re.apply(&mut re_hit2),
        RewriteOutcome::Rewritten("/out2/static".to_owned())
    );
    let mut re_hit1: Context = Context::default();
    re_hit1.get_mut_request().set_path("/g1/42".to_owned());
    assert_eq!(
        multi_re.apply(&mut re_hit1),
        RewriteOutcome::Redirected {
            status_code: 302usize,
            location: "/out1/42".to_owned(),
        }
    );
    let mut re_unsafe: Context = Context::default();
    re_unsafe.get_mut_request().set_path("/g3/bad\r".to_owned());
    assert_eq!(multi_re.apply(&mut re_unsafe), RewriteOutcome::Unchanged);
    assert!(multi_re.evaluate_hook_sync(&mut re_unsafe).is_none());
    let single_re: CompiledRewrite =
        CompiledRewrite::compile(RewriteConfig::default().with_regex_rule(
            r"^/s/(?:a|b)$",
            "/single",
            RewriteAction::InternalRewrite,
        ))
        .unwrap();
    let mut sr_ctx: Context = Context::default();
    sr_ctx.get_mut_request().set_path("/s/b".to_owned());
    assert!(single_re.evaluate_hook_sync(&mut sr_ctx).is_none());
    assert_eq!(sr_ctx.get_request().get_path(), "/single");
    let mut sr_miss: Context = Context::default();
    sr_miss.get_mut_request().set_path("/nomatch".to_owned());
    assert!(single_re.evaluate_hook_sync(&mut sr_miss).is_none());
    let force_only: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_force_https(true)
            .with_canonical_redirect_status(RedirectStatus::Found302),
    )
    .unwrap();
    let mut fo_ok: Context = Context::default();
    fo_ok
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["myhost.io".to_owned()]));
    fo_ok.get_mut_response().set_version(HttpVersion::Http1_1);
    assert_eq!(
        force_only.apply(&mut fo_ok),
        RewriteOutcome::Redirected {
            status_code: 302usize,
            location: "https://myhost.io/hi".to_owned(),
        }
    );
    let mut fo_sync: Context = Context::default();
    fo_sync
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["myhost.io".to_owned()]));
    fo_sync
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_reason_phrase(OK);
    assert!(force_only.evaluate_hook_sync(&mut fo_sync).is_some());
    let mut fo_long: Context = Context::default();
    fo_long
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path(format!("/{}", "a".repeat(520)))
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["myhost.io".to_owned()]));
    fo_long.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(force_only.evaluate_hook_sync(&mut fo_long).is_some());
    let mut fo_no_host: Context = Context::default();
    fo_no_host
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned());
    fo_no_host
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(force_only.apply(&mut fo_no_host), RewriteOutcome::Unchanged);
    assert!(force_only.evaluate_hook_sync(&mut fo_no_host).is_none());
    let mut fo_empty_host: Context = Context::default();
    fo_empty_host
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from([String::new()]));
    fo_empty_host
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        force_only.apply(&mut fo_empty_host),
        RewriteOutcome::Unchanged
    );
    assert!(force_only.evaluate_hook_sync(&mut fo_empty_host).is_none());
    let mut fo_unsafe_host: Context = Context::default();
    fo_unsafe_host
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned())
        .get_mut_headers()
        .insert(HOST.to_owned(), VecDeque::from(["bad\r\nhost".to_owned()]));
    fo_unsafe_host
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(
        force_only.apply(&mut fo_unsafe_host),
        RewriteOutcome::Unchanged
    );
    assert!(force_only.evaluate_hook_sync(&mut fo_unsafe_host).is_none());
    let mut fo_https: Context = Context::default();
    fo_https
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/hi".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_PROTO.to_owned(),
            VecDeque::from(["https".to_owned()]),
        );
    assert_eq!(force_only.apply(&mut fo_https), RewriteOutcome::Unchanged);
    assert!(force_only.evaluate_hook_sync(&mut fo_https).is_none());
    let host_only: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_canonical_host("canon.example")
            .with_canonical_redirect_status(RedirectStatus::MovedPermanently301),
    )
    .unwrap();
    let mut ho_http: Context = Context::default();
    ho_http
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned())
        .get_mut_headers()
        .insert(
            HOST.to_owned(),
            VecDeque::from(["other.example".to_owned()]),
        );
    ho_http.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(host_only.evaluate_hook_sync(&mut ho_http).is_some());
    assert_eq!(
        host_only.apply(&mut ho_http),
        RewriteOutcome::Redirected {
            status_code: 301usize,
            location: "http://canon.example/p".to_owned(),
        }
    );
    let mut ho_https: Context = Context::default();
    ho_https
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned())
        .get_mut_headers()
        .insert(
            X_FORWARDED_PROTO.to_owned(),
            VecDeque::from(["https".to_owned()]),
        );
    ho_https
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(host_only.evaluate_hook_sync(&mut ho_https).is_some());
    assert_eq!(
        host_only.apply(&mut ho_https),
        RewriteOutcome::Redirected {
            status_code: 301usize,
            location: "https://canon.example/p".to_owned(),
        }
    );
    let mut ho_long: Context = Context::default();
    ho_long
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path(format!("/{}", "b".repeat(520)));
    ho_long.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(host_only.evaluate_hook_sync(&mut ho_long).is_some());
    let mut ho_q_ovf: Context = Context::default();
    ho_q_ovf
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned())
        .get_mut_querys()
        .insert("k".to_owned(), VecDeque::from(["z".repeat(520)]));
    ho_q_ovf
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(host_only.evaluate_hook_sync(&mut ho_q_ovf).is_some());
    let mut ho_http10: Context = Context::default();
    ho_http10
        .get_mut_request()
        .set_version(HttpVersion::Http1_0)
        .set_path("/p".to_owned());
    ho_http10
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(host_only.evaluate_hook_sync(&mut ho_http10).is_some());
    let mut ho_resp10: Context = Context::default();
    ho_resp10
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned());
    ho_resp10
        .get_mut_response()
        .set_version(HttpVersion::Http1_0);
    assert!(host_only.evaluate_hook_sync(&mut ho_resp10).is_some());
    let mut ho_resp_hdr: Context = Context::default();
    ho_resp_hdr
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned());
    ho_resp_hdr
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_header("x-pre", "1");
    assert!(host_only.evaluate_hook_sync(&mut ho_resp_hdr).is_some());
    let mut ho_reason: Context = Context::default();
    ho_reason
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/p".to_owned());
    ho_reason
        .get_mut_response()
        .set_version(HttpVersion::Http1_1)
        .set_reason_phrase("Custom");
    assert!(host_only.evaluate_hook_sync(&mut ho_reason).is_some());
    let norm_redir: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_collapse_duplicate_slashes(true)
            .with_trailing_slash(
                TrailingSlashMode::Strip,
                RewriteAction::Redirect(RedirectStatus::Permanent308),
            ),
    )
    .unwrap();
    let mut nr_ok: Context = Context::default();
    nr_ok
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("//docs/".to_owned());
    nr_ok.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(norm_redir.evaluate_hook_sync(&mut nr_ok).is_some());
    assert_eq!(
        norm_redir.apply(&mut nr_ok),
        RewriteOutcome::Redirected {
            status_code: 308usize,
            location: "/docs".to_owned(),
        }
    );
    let mut nr_long: Context = Context::default();
    nr_long
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path(format!("//{}", "c".repeat(520)));
    nr_long.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(norm_redir.evaluate_hook_sync(&mut nr_long).is_some());
    let mut nr_unsafe: Context = Context::default();
    nr_unsafe
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("//bad\r\n/".to_owned());
    nr_unsafe
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert_eq!(norm_redir.apply(&mut nr_unsafe), RewriteOutcome::Unchanged);
    assert!(norm_redir.evaluate_hook_sync(&mut nr_unsafe).is_none());
    let norm_int: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_collapse_duplicate_slashes(true)
            .with_exact_rewrite("/ex", "/ex2")
            .with_exact_redirect("/badwire", "/dest\x0b", RedirectStatus::Found302)
            .with_exact_redirect(
                "/longwire",
                format!("/{}", "d".repeat(520)),
                RedirectStatus::Found302,
            )
            .with_exact_redirect("/okwire", "/okdest", RedirectStatus::Found302)
            .with_prefix_rule(
                "/pr",
                "/pr2",
                RewriteAction::Redirect(RedirectStatus::Found302),
            ),
    )
    .unwrap();
    let mut ni_ctx: Context = Context::default();
    ni_ctx.get_mut_request().set_path("//clean".to_owned());
    assert_eq!(
        norm_int.apply(&mut ni_ctx),
        RewriteOutcome::Rewritten("/clean".to_owned())
    );
    let mut ni_sync: Context = Context::default();
    ni_sync.get_mut_request().set_path("//clean".to_owned());
    assert!(norm_int.evaluate_hook_sync(&mut ni_sync).is_none());
    assert_eq!(ni_sync.get_request().get_path(), "/clean");
    let mut ex_int: Context = Context::default();
    ex_int.get_mut_request().set_path("/ex".to_owned());
    assert_eq!(
        norm_int.apply(&mut ex_int),
        RewriteOutcome::Rewritten("/ex2".to_owned())
    );
    let mut ex_sync: Context = Context::default();
    ex_sync.get_mut_request().set_path("/ex".to_owned());
    assert!(norm_int.evaluate_hook_sync(&mut ex_sync).is_none());
    assert_eq!(ex_sync.get_request().get_path(), "/ex2");
    let mut ex_badwire: Context = Context::default();
    ex_badwire
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/badwire".to_owned());
    ex_badwire
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(norm_int.evaluate_hook_sync(&mut ex_badwire).is_some());
    let mut ex_longwire: Context = Context::default();
    ex_longwire
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/longwire".to_owned())
        .get_mut_querys()
        .insert("q".to_owned(), VecDeque::from(["1".to_owned()]));
    ex_longwire
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(norm_int.evaluate_hook_sync(&mut ex_longwire).is_some());
    let mut ex_slow: Context = Context::default();
    ex_slow
        .get_mut_request()
        .set_version(HttpVersion::Http1_0)
        .set_path("/okwire".to_owned());
    ex_slow.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(norm_int.evaluate_hook_sync(&mut ex_slow).is_some());
    let mut ex_miss: Context = Context::default();
    ex_miss.get_mut_request().set_path("/zzzz".to_owned());
    assert_eq!(norm_int.apply(&mut ex_miss), RewriteOutcome::Unchanged);
    assert!(norm_int.evaluate_hook_sync(&mut ex_miss).is_none());
    let mut ex_short: Context = Context::default();
    ex_short.get_mut_request().set_path("/".to_owned());
    assert_eq!(norm_int.apply(&mut ex_short), RewriteOutcome::Unchanged);
    assert!(norm_int.evaluate_hook_sync(&mut ex_short).is_none());
    let mut ex_long: Context = Context::default();
    ex_long
        .get_mut_request()
        .set_path("/very-long-unmatched-exact-path".to_owned());
    assert_eq!(norm_int.apply(&mut ex_long), RewriteOutcome::Unchanged);
    assert!(norm_int.evaluate_hook_sync(&mut ex_long).is_none());
    let mut pr_sync: Context = Context::default();
    pr_sync
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/pr/item".to_owned());
    pr_sync.get_mut_response().set_version(HttpVersion::Http1_1);
    assert!(norm_int.evaluate_hook_sync(&mut pr_sync).is_some());
}

#[tokio::test]
async fn test_rewrite_hook_wire_falls_back_on_rfc9110_control_bytes() {
    let compiled: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_canonical_host("example.com")
            .with_exact_redirect("/legacy", "/v2/items", RedirectStatus::Temporary307),
    )
    .unwrap();
    let cases: [(&str, &str, &str); 2] = [
        ("/legacy", "\x0b1", "example.com"),
        ("/dir/\x7fbad", "", "other.example"),
    ];
    for (path, bad_query_val, host) in cases {
        let (mut stream, mut client): (Stream, TcpStream) = make_loopback_stream().await;
        let mut ctx: Context = Context::default();
        ctx.get_mut_request()
            .set_version(HttpVersion::Http1_1)
            .set_path(path.to_owned());
        ctx.get_mut_response().set_version(HttpVersion::Http1_1);
        ctx.get_mut_request()
            .get_mut_headers()
            .insert(HOST.to_owned(), VecDeque::from([host.to_owned()]));
        if !bad_query_val.is_empty() {
            ctx.get_mut_request()
                .get_mut_querys()
                .insert("a".to_owned(), VecDeque::from([bad_query_val.to_owned()]));
        }
        let status: Status = compiled.apply_and_send_hook(&mut stream, &mut ctx).await;
        assert!(status.is_reject());
        drop(stream);
        let mut buf: Vec<u8> = Vec::new();
        let _: usize = client.read_to_end(&mut buf).await.unwrap();
        let wire_text: &str = from_utf8(&buf).unwrap();
        assert!(
            !wire_text.contains('\x0b'),
            "leaked 0x0b on wire: {wire_text:?}"
        );
        assert!(
            !wire_text.contains('\x7f'),
            "leaked 0x7f on wire: {wire_text:?}"
        );
        assert!(
            !wire_text.to_ascii_lowercase().contains("location:"),
            "invalid location header should be rejected by Response::set_header: {wire_text:?}"
        );
    }
}

#[tokio::test]
async fn test_rewrite_end_to_end_hyperlane_server() -> Result<(), String> {
    assert!(RewritePlugin::get().is_none());
    let (mut uninit_stream, _uninit_client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut uninit_ctx: Context = Context::default();
    assert_eq!(
        RewriteHook::try_handle_sync(&mut uninit_stream, &mut uninit_ctx),
        Some(Status::Continue)
    );
    let uninit_hook: RewriteHook = RewriteHook::new(&mut uninit_stream, &mut uninit_ctx).await;
    assert_eq!(
        uninit_hook
            .handle(&mut uninit_stream, &mut uninit_ctx)
            .await,
        Status::Continue
    );
    let invalid_init: Result<&'static RewritePlugin, RewriteError> = RewritePlugin::init(
        RewriteConfig::default().with_regex_rule("[bad", "/x", RewriteAction::InternalRewrite),
    );
    assert!(invalid_init.is_err());
    let mut unconfigured: Server = Server::default();
    unconfigured
        .request_middleware::<RewriteHook>()
        .route::<PathEchoRoute>("/v2/items");
    let (ctrl0, port0): (ServerControlHook, u16) = start_server(&mut unconfigured).await?;
    let resp0: String = send_raw(
        port0,
        "GET /v2/items HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl0.shutdown().await;
    ctrl0.wait().await;
    assert!(resp0.starts_with("HTTP/1.1 200 OK"), "got: {resp0}");
    assert!(resp0.ends_with("path=/v2/items|orig=none"), "got: {resp0}");
    let cfg: RewriteConfig = RewriteConfig::default()
        .with_collapse_duplicate_slashes(true)
        .with_trailing_slash(TrailingSlashMode::Strip, RewriteAction::InternalRewrite)
        .with_exact_redirect("/legacy", "/v2/items", RedirectStatus::Temporary307)
        .with_prefix_rule("/v1", "/v2", RewriteAction::InternalRewrite);
    let _: &RewritePlugin = RewritePlugin::init(cfg).map_err(|e: RewriteError| e.to_string())?;
    let mut server: Server = Server::default();
    server
        .request_middleware::<RewriteHook>()
        .route::<PathEchoRoute>("/v2/items")
        .route::<QueryProbeRoute>("/probe");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let redir: String = send_raw(
        port,
        "GET /legacy?a=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let redir_prebuilt: String = send_raw(
        port,
        "GET /legacy HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let rewritten: String = send_raw(
        port,
        "GET //v1/items/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let probe_q: String = send_raw(
        port,
        "GET /probe?a=1&b=2 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let probe_empty_q: String = send_raw(
        port,
        "GET /probe? HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let probe_no_q: String = send_raw(
        port,
        "GET /probe HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    ctrl.shutdown().await;
    ctrl.wait().await;
    assert!(
        redir.starts_with("HTTP/1.1 307 Temporary Redirect"),
        "got: {redir}"
    );
    assert!(
        redir.contains("location:/v2/items?a=1") || redir.contains("location: /v2/items?a=1"),
        "got: {redir}"
    );
    assert!(
        redir_prebuilt.starts_with("HTTP/1.1 307 Temporary Redirect"),
        "got: {redir_prebuilt}"
    );
    assert!(rewritten.starts_with("HTTP/1.1 200 OK"), "got: {rewritten}");
    assert!(
        rewritten.ends_with("path=/v2/items|orig=//v1/items/"),
        "got: {rewritten}"
    );
    assert!(
        probe_q.contains("cloned=/dest?a=1&b=2|appended=/dest?a=1&b=2|has=true|ok=true|ovf=true")
    );
    assert!(probe_empty_q.contains("cloned=/dest|appended=/dest|has=false|ok=true|ovf=false"));
    assert!(probe_no_q.contains("cloned=/dest|appended=/dest|has=false|ok=true|ovf=false"));
    let (mut dir_stream, mut dir_client): (Stream, TcpStream) = make_loopback_stream().await;
    let mut dir_ctx: Context = Context::default();
    dir_ctx
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/v2/items".to_owned());
    dir_ctx.get_mut_response().set_version(HttpVersion::Http1_1);
    let dir_hook_ok: RewriteHook = RewriteHook::new(&mut dir_stream, &mut dir_ctx).await;
    assert_eq!(
        dir_hook_ok.handle(&mut dir_stream, &mut dir_ctx).await,
        Status::Continue
    );
    dir_ctx.get_mut_request().set_path("/legacy".to_owned());
    let dir_hook_redir: RewriteHook = RewriteHook::new(&mut dir_stream, &mut dir_ctx).await;
    assert_eq!(
        dir_hook_redir.handle(&mut dir_stream, &mut dir_ctx).await,
        Status::Reject
    );
    drop(dir_stream);
    let mut dir_buf: Vec<u8> = Vec::new();
    let _: usize = dir_client.read_to_end(&mut dir_buf).await.unwrap();
    assert!(from_utf8(&dir_buf).unwrap().contains("307"));
    Ok(())
}

#[test]
fn bench_rewrite_fast_path_unchanged_and_exact_lookup() {
    let mut cfg: RewriteConfig = RewriteConfig::default()
        .with_collapse_duplicate_slashes(true)
        .with_trailing_slash(TrailingSlashMode::Strip, RewriteAction::InternalRewrite)
        .with_strip_prefix("/legacy-api");
    for i in 0..256usize {
        cfg = cfg.with_exact_redirect(
            format!("/old/route/{i}"),
            format!("/new/route/{i}"),
            RedirectStatus::Permanent308,
        );
    }
    let compiled: CompiledRewrite = CompiledRewrite::compile(cfg).unwrap();
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path("/api/v2/health".to_owned());
    let iters: usize = 300_000;
    let start: Instant = Instant::now();
    for _ in 0..iters {
        let outcome: RewriteOutcome = compiled.apply(black_box(&mut ctx));
        let _: RewriteOutcome = black_box(outcome);
    }
    let elapsed_ns: u128 = start.elapsed().as_nanos();
    let ns_per_op: f64 = elapsed_ns as f64 / iters as f64;
    let ops_per_sec: f64 = 1e9 / ns_per_op;
    println!(
        "[bench] rewrite fast-path miss (256 exact + prefix + slash norm): {:.2} ns/op ({:.2}M ops/sec)",
        ns_per_op,
        ops_per_sec / 1e6
    );
}

#[test]
fn test_rewrite_wave19_prefilters_and_slots() {
    assert_eq!(path_mix_bit(b"/a", 2), usize::from(b'a'));
    let empty_mask: [u64; 4] = [0; 4];
    assert!(path_mix_may_match(b"/", &empty_mask, 3, true));
    assert!(!path_mix_may_match(b"/a", &empty_mask, 3, false));

    let mut hdrs_small: RequestHeaders = RequestHeaders::default();
    hdrs_small.insert("x-aa".to_owned(), VecDeque::from(["v".to_owned()]));
    assert_eq!(find_header_back_ref(&hdrs_small, "x-bb"), None);

    let mut hdrs_big: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        hdrs_big.insert(format!("x-rw-{i}"), VecDeque::from(["v".to_owned()]));
    }
    assert_eq!(find_header_back_ref(&hdrs_big, "x-rw-4"), Some("v"));
    assert_eq!(find_header_back_ref(&hdrs_big, "x-missing"), None);

    assert_eq!(
        find_first_dup_slash_simd(b"/a//bbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
        2
    );
    let cross_no_dup: &[u8] = b"aaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbbbb";
    assert_eq!(find_first_dup_slash_simd(cross_no_dup), cross_no_dup.len());
    assert_eq!(
        find_first_dup_slash_simd(b"/aaaaaaaaaaaaaaaa//bbbbbbbbbbbbbbbb"),
        17
    );
    let no_dup: &[u8] = b"/aaaaaaaaaaaaaaaa/bbbbbbbbbbbbbbbb/";
    assert_eq!(find_first_dup_slash_simd(no_dup), no_dup.len());

    let compiled_short_ex: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_exact_rewrite("/", "/home")
            .with_exact_rewrite("/a", "/b")
            .with_prefix_rule("/", "/root", RewriteAction::InternalRewrite)
            .with_regex_rule("^/$", "/r", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut ctx_r1: Context = Context::default();
    ctx_r1.get_mut_request().set_path("/z/miss".to_owned());
    let _: RewriteOutcome = compiled_short_ex.apply(&mut ctx_r1);

    let compiled_no_slash_re: CompiledRewrite =
        CompiledRewrite::compile(RewriteConfig::default().with_regex_rule(
            "^noslash$",
            "/ok",
            RewriteAction::InternalRewrite,
        ))
        .unwrap();
    let mut ctx_ns: Context = Context::default();
    ctx_ns.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        compiled_no_slash_re.apply(&mut ctx_ns),
        RewriteOutcome::Unchanged
    );

    let compiled_ex_miss: CompiledRewrite =
        CompiledRewrite::compile(RewriteConfig::default().with_exact_redirect(
            "/exact/0",
            "/target",
            RedirectStatus::MovedPermanently301,
        ))
        .unwrap();
    let mut ctx_em1: Context = Context::default();
    ctx_em1.get_mut_request().set_path("/exact/9".to_owned());
    assert_eq!(
        compiled_ex_miss.apply(&mut ctx_em1),
        RewriteOutcome::Unchanged
    );
    assert!(compiled_ex_miss.evaluate_hook_sync(&mut ctx_em1).is_none());
    let mut ctx_q_overflow: Context = Context::default();
    ctx_q_overflow
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/exact/0".to_owned())
        .get_mut_querys()
        .insert("big".to_owned(), VecDeque::from(["a".repeat(600)]));
    ctx_q_overflow
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(
        compiled_ex_miss
            .evaluate_hook_sync(&mut ctx_q_overflow)
            .is_some()
    );

    let compiled_regex_prefixed: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_regex_rule("^/legacy$", "/modern", RewriteAction::InternalRewrite)
            .with_regex_rule("^/old/(.*)$", "/new/$1", RewriteAction::InternalRewrite),
    )
    .unwrap();
    let mut ctx_rmiss: Context = Context::default();
    ctx_rmiss
        .get_mut_request()
        .set_path("/unrelated".to_owned());
    assert_eq!(
        compiled_regex_prefixed.apply(&mut ctx_rmiss),
        RewriteOutcome::Unchanged
    );
    let mut ctx_rhit: Context = Context::default();
    ctx_rhit.get_mut_request().set_path("/legacy".to_owned());
    assert_eq!(
        compiled_regex_prefixed.apply(&mut ctx_rhit),
        RewriteOutcome::Rewritten("/modern".to_owned())
    );

    let mut ctx_slot: Context = Context::default();
    assert!(take_pending_redirect(&mut ctx_slot).is_none());
    stash_pending_redirect(&mut ctx_slot, PendingRedirect::PrebuiltExact(0));
    let cloned_slot: ArcAnySendSync = ctx_slot
        .get_attributes()
        .get(ATTR_REWRITE_REDIRECT_MAP_KEY)
        .unwrap()
        .clone();
    assert!(take_pending_redirect(&mut ctx_slot).is_some());
    stash_pending_redirect(&mut ctx_slot, PendingRedirect::PrebuiltExact(1));
    drop(cloned_slot);
    assert!(take_pending_redirect(&mut ctx_slot).is_some());

    let mut ctx_big_slot: Context = Context::default();
    for i in 0..24usize {
        ctx_big_slot.set_attribute(format!("k{i}"), i);
    }
    assert!(take_pending_redirect(&mut ctx_big_slot).is_none());
    stash_pending_redirect(&mut ctx_big_slot, PendingRedirect::PrebuiltExact(0));
    assert!(take_pending_redirect(&mut ctx_big_slot).is_some());

    assert!(is_valid_wire_header_value_bytes(b"abcd\tfghij"));
    assert!(!is_valid_wire_header_value_bytes(b"abcd\x0bfghij"));
    assert_eq!(find_first_dup_slash_simd(b"/abcdef//x"), 7);
    assert_eq!(find_first_dup_slash_simd(b"/abcdefg//"), 8);
    assert_eq!(find_first_dup_slash_simd(b"/ab//cdefg"), 3);
    assert_eq!(find_first_dup_slash_simd(b"/abcdefghi"), 10);
    let mut stack_buf: [MaybeUninit<u8>; STACK_PATH_CAP] =
        [const { MaybeUninit::uninit() }; STACK_PATH_CAP];
    assert_eq!(
        collapse_slashes_from_dup("///a//b", 0, &mut stack_buf).as_ref(),
        "/a/b"
    );
    let long_dup: String = format!("///{}//x", "a".repeat(260));
    assert_eq!(
        collapse_slashes_from_dup(&long_dup, 0, &mut stack_buf).as_ref(),
        format!("/{}/x", "a".repeat(260))
    );

    let mut rw_with_ctx: Context = Context::default();
    rw_with_ctx.get_mut_request().set_path("/old1".to_owned());
    apply_internal_rewrite_with(&mut rw_with_ctx, |old: &str, dst: &mut String| {
        dst.push_str(old);
        dst.push_str("/x");
    });
    assert_eq!(rw_with_ctx.get_request().get_path(), "/old1/x");
    apply_internal_rewrite_with(&mut rw_with_ctx, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });
    let pinned_orig: ArcAnySendSync = Arc::clone(
        rw_with_ctx
            .get_attributes()
            .get(ATTR_ORIGINAL_PATH_MAP_KEY)
            .unwrap(),
    );
    apply_internal_rewrite_with(&mut rw_with_ctx, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });
    drop(pinned_orig);
    rw_with_ctx
        .get_mut_attributes()
        .insert(ATTR_ORIGINAL_PATH_MAP_KEY.to_owned(), Arc::new(99u32));
    apply_internal_rewrite_with(&mut rw_with_ctx, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });
    let mut rw_with_small_miss: Context = Context::default();
    rw_with_small_miss.set_attribute("other", 1u8);
    rw_with_small_miss
        .get_mut_request()
        .set_path("/sm".to_owned());
    apply_internal_rewrite_with(&mut rw_with_small_miss, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });
    let mut rw_with_big: Context = Context::default();
    for i in 0..24usize {
        rw_with_big.set_attribute(format!("rb-{i}"), i);
    }
    rw_with_big.get_mut_request().set_path("/bg".to_owned());
    apply_internal_rewrite_with(&mut rw_with_big, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });
    apply_internal_rewrite_with(&mut rw_with_big, |old: &str, dst: &mut String| {
        dst.push_str(old);
    });

    let long_exact_66: String = format!("/{}", "e".repeat(65));
    let long_exact_eng: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default().with_exact_rewrite(long_exact_66.clone(), "/ok"),
    )
    .unwrap();
    let mut le_short: Context = Context::default();
    le_short
        .get_mut_request()
        .set_path(format!("/{}", "e".repeat(63)));
    assert_eq!(
        long_exact_eng.apply(&mut le_short),
        RewriteOutcome::Unchanged
    );
    let mut le_long: Context = Context::default();
    le_long
        .get_mut_request()
        .set_path(format!("/{}", "e".repeat(70)));
    assert_eq!(
        long_exact_eng.apply(&mut le_long),
        RewriteOutcome::Unchanged
    );
    let mut le_small_miss: Context = Context::default();
    le_small_miss
        .get_mut_request()
        .set_path(format!("/e{}x", "e".repeat(63)));
    assert_eq!(
        long_exact_eng.apply(&mut le_small_miss),
        RewriteOutcome::Unchanged
    );

    let mut many_exact_cfg: RewriteConfig = RewriteConfig::default();
    for i in 0..12usize {
        many_exact_cfg = many_exact_cfg.with_exact_rewrite(format!("/exact-{i:02}"), "/hit");
    }
    let many_exact_eng: CompiledRewrite = CompiledRewrite::compile(many_exact_cfg).unwrap();
    let mut me_hit: Context = Context::default();
    me_hit.get_mut_request().set_path("/exact-05".to_owned());
    assert_eq!(
        many_exact_eng.apply(&mut me_hit),
        RewriteOutcome::Rewritten("/hit".to_owned())
    );
    let mut me_miss: Context = Context::default();
    me_miss.get_mut_request().set_path("/exact-99".to_owned());
    assert_eq!(
        many_exact_eng.apply(&mut me_miss),
        RewriteOutcome::Unchanged
    );

    let hook_eng: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_collapse_duplicate_slashes(true)
            .with_trailing_slash(TrailingSlashMode::Enforce, RewriteAction::InternalRewrite)
            .with_prefix_rule("/strip-me", "", RewriteAction::InternalRewrite)
            .with_prefix_rule("/v1", "/v2", RewriteAction::InternalRewrite)
            .with_regex_rule(
                "^/exact-re-int$",
                "/exact-int-dest",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/exact-re-redir$",
                "/exact-redir-dest?a=1",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_regex_rule(
                "^/users/([0-9]+)/profile$",
                "/u/$1/p",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/go/([a-z]+)$",
                "/dest/$1?from=go",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_regex_rule(
                "^/gen/([a-z]+)/([0-9]+)$",
                "/g/$2/$1",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/genbad/(.+)/([0-9]+)$",
                "/bad/$1/$2",
                RewriteAction::Redirect(RedirectStatus::Found302),
            ),
    )
    .unwrap();
    let mut h_p_empty: Context = Context::default();
    h_p_empty.get_mut_request().set_path("/strip-me".to_owned());
    assert!(hook_eng.evaluate_hook_sync(&mut h_p_empty).is_none());
    let mut h_p_nonempty: Context = Context::default();
    h_p_nonempty
        .get_mut_request()
        .set_path("/v1/items/".to_owned());
    assert!(hook_eng.evaluate_hook_sync(&mut h_p_nonempty).is_none());
    let mut h_re_ex_int: Context = Context::default();
    h_re_ex_int
        .get_mut_request()
        .set_path("/exact-re-int".to_owned());
    let h_re_ex_int_eng: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_prefix_rule("/strip-me", "", RewriteAction::InternalRewrite)
            .with_prefix_rule("/v1", "/v2", RewriteAction::InternalRewrite)
            .with_regex_rule(
                "^/exact-re-int$",
                "/exact-int-dest",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/exact-re-redir$",
                "/exact-redir-dest?a=1",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_regex_rule(
                "^/users/([0-9]+)/profile$",
                "/u/$1/p",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/go/([a-z]+)$",
                "/dest/$1?from=go",
                RewriteAction::Redirect(RedirectStatus::Found302),
            )
            .with_regex_rule(
                "^/gen/([a-z]+)/([0-9]+)$",
                "/g/$2/$1",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/genbad/(.+)/([0-9]+)$",
                "/bad/$1/$2",
                RewriteAction::Redirect(RedirectStatus::Found302),
            ),
    )
    .unwrap();
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_p_empty).is_none());
    assert_eq!(h_p_empty.get_request().get_path(), "/");
    let mut h_p2: Context = Context::default();
    h_p2.get_mut_request().set_path("/v1/items".to_owned());
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_p2).is_none());
    assert_eq!(h_p2.get_request().get_path(), "/v2/items");
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_re_ex_int)
            .is_none()
    );
    assert_eq!(h_re_ex_int.get_request().get_path(), "/exact-int-dest");
    let mut h_re_ex_red: Context = Context::default();
    h_re_ex_red
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/exact-re-redir".to_owned());
    h_re_ex_red
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_re_ex_red)
            .is_some()
    );
    let mut h_cap_int: Context = Context::default();
    h_cap_int
        .get_mut_request()
        .set_path("/users/42/profile".to_owned());
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_cap_int).is_none());
    assert_eq!(h_cap_int.get_request().get_path(), "/u/42/p");
    let mut h_cap_red: Context = Context::default();
    h_cap_red
        .get_mut_request()
        .set_version(HttpVersion::Http1_1)
        .set_path("/go/home".to_owned());
    h_cap_red
        .get_mut_response()
        .set_version(HttpVersion::Http1_1);
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_cap_red).is_some());
    let mut h_gen_int: Context = Context::default();
    h_gen_int
        .get_mut_request()
        .set_path("/gen/abc/7".to_owned());
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_gen_int).is_none());
    assert_eq!(h_gen_int.get_request().get_path(), "/g/7/abc");
    let mut h_gen_bad: Context = Context::default();
    h_gen_bad
        .get_mut_request()
        .set_path("/genbad/a\r\nb/7".to_owned());
    assert!(h_re_ex_int_eng.evaluate_hook_sync(&mut h_gen_bad).is_none());
    let mut h_gen_miss: Context = Context::default();
    h_gen_miss
        .get_mut_request()
        .set_path("/gen/123/abc".to_owned());
    assert_eq!(
        h_re_ex_int_eng.apply(&mut h_gen_miss),
        RewriteOutcome::Unchanged
    );
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_gen_miss)
            .is_none()
    );

    let mut h_cap_norm: Context = Context::default();
    h_cap_norm
        .get_mut_request()
        .set_path("//users/42/profile/".to_owned());
    let norm_cap_eng: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_collapse_duplicate_slashes(true)
            .with_trailing_slash(TrailingSlashMode::Strip, RewriteAction::InternalRewrite)
            .with_regex_rule(
                "^/users/([0-9]+)/profile$",
                "/u/$1/p",
                RewriteAction::InternalRewrite,
            ),
    )
    .unwrap();
    assert!(norm_cap_eng.evaluate_hook_sync(&mut h_cap_norm).is_none());
    assert_eq!(h_cap_norm.get_request().get_path(), "/u/42/p");

    let mut h_strip_only: Context = Context::default();
    h_strip_only.get_mut_request().set_path("/docs/".to_owned());
    assert!(norm_cap_eng.evaluate_hook_sync(&mut h_strip_only).is_none());
    assert_eq!(h_strip_only.get_request().get_path(), "/docs");

    let mut h_append_only: Context = Context::default();
    h_append_only.get_mut_request().set_path("/docs".to_owned());
    assert!(hook_eng.evaluate_hook_sync(&mut h_append_only).is_none());
    assert_eq!(h_append_only.get_request().get_path(), "/docs/");

    let mut h_p_empty_fresh: Context = Context::default();
    h_p_empty_fresh
        .get_mut_request()
        .set_path("/strip-me".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_p_empty_fresh)
            .is_none()
    );
    assert_eq!(h_p_empty_fresh.get_request().get_path(), "/");
    let mut h_p_strip_rest: Context = Context::default();
    h_p_strip_rest
        .get_mut_request()
        .set_path("/strip-me/more".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_p_strip_rest)
            .is_none()
    );
    assert_eq!(h_p_strip_rest.get_request().get_path(), "/more");
    let mut h_cap_short: Context = Context::default();
    h_cap_short.get_mut_request().set_path("/u".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_cap_short)
            .is_none()
    );
    let mut h_cap_bad_pfx: Context = Context::default();
    h_cap_bad_pfx
        .get_mut_request()
        .set_path("/other/12345/profile".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_cap_bad_pfx)
            .is_none()
    );
    let mut h_cap_bad_sfx: Context = Context::default();
    h_cap_bad_sfx
        .get_mut_request()
        .set_path("/users/42/settings".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_cap_bad_sfx)
            .is_none()
    );
    let mut h_cap_bad_kind: Context = Context::default();
    h_cap_bad_kind
        .get_mut_request()
        .set_path("/users/abc/profile".to_owned());
    assert!(
        h_re_ex_int_eng
            .evaluate_hook_sync(&mut h_cap_bad_kind)
            .is_none()
    );
    let mut h_gen_miss2: Context = Context::default();
    h_gen_miss2
        .get_mut_request()
        .set_path("/no-match-general-123".to_owned());
    assert_eq!(
        h_re_ex_int_eng.apply(&mut h_gen_miss2),
        RewriteOutcome::Unchanged
    );
    let one_gen_eng: CompiledRewrite =
        CompiledRewrite::compile(RewriteConfig::default().with_regex_rule(
            "^/single/([a-z]+)/([0-9]+)$",
            "/s/$1/$2",
            RewriteAction::InternalRewrite,
        ))
        .unwrap();
    let mut one_gen_miss: Context = Context::default();
    one_gen_miss
        .get_mut_request()
        .set_path("/single/999/abc".to_owned());
    assert_eq!(
        one_gen_eng.apply(&mut one_gen_miss),
        RewriteOutcome::Unchanged
    );
    let two_gen_eng: CompiledRewrite = CompiledRewrite::compile(
        RewriteConfig::default()
            .with_regex_rule(
                "^/g1/([a-z]+)/([0-9]+)$",
                "/r1/$1/$2",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/g2/([a-z]+)/([0-9]+)$",
                "/r2/$1/$2",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/g3/([a-z]+)/([0-9]+)$",
                "/r3/$1/$2",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/g4/([a-z]+)/([0-9]+)$",
                "/r4/$1/$2",
                RewriteAction::InternalRewrite,
            )
            .with_regex_rule(
                "^/g5/([a-z]+)/([0-9]+)$",
                "/r5/$1/$2",
                RewriteAction::InternalRewrite,
            ),
    )
    .unwrap();
    let mut two_gen_miss: Context = Context::default();
    two_gen_miss
        .get_mut_request()
        .set_path("/g1/999/abc".to_owned());
    assert_eq!(
        two_gen_eng.apply(&mut two_gen_miss),
        RewriteOutcome::Unchanged
    );
    assert!(two_gen_eng.evaluate_hook_sync(&mut two_gen_miss).is_none());

    let mut h_long_dup: Context = Context::default();
    h_long_dup
        .get_mut_request()
        .set_path(format!("///{}/", "q".repeat(270)));
    assert!(norm_cap_eng.evaluate_hook_sync(&mut h_long_dup).is_none());
}
