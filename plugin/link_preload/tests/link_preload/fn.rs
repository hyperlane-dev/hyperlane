use super::*;

fn make_ctx(path: &str, status: usize, content_type: Option<&str>) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request().set_path(path.to_owned());
    ctx.get_mut_response().set_status_code(status);
    if let Some(ct) = content_type {
        ctx.get_mut_response().set_header(CONTENT_TYPE, ct);
    }
    ctx
}

fn make_loopback_stream(rt: &Runtime) -> Stream {
    rt.block_on(async {
        let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr: SocketAddr = listener.local_addr().unwrap();
        let client_task: JoinHandle<TcpStream> =
            spawn(async move { TcpStream::connect(addr).await.unwrap() });
        let (server_sock, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
        let _client_sock: TcpStream = client_task.await.unwrap();
        Stream::new(server_sock, RequestConfig::default(), false)
    })
}

#[test]
fn test_enum_tokens_and_error_display() {
    assert_eq!(LinkRelation::Preload.as_str(), "preload");
    assert_eq!(LinkRelation::Preconnect.as_str(), "preconnect");
    assert_eq!(LinkRelation::DnsPrefetch.as_str(), "dns-prefetch");
    assert_eq!(LinkRelation::ModulePreload.as_str(), "modulepreload");
    assert_eq!(LinkRelation::Prefetch.as_str(), "prefetch");
    assert_eq!(LinkRelation::Canonical.as_str(), "canonical");
    assert_eq!(LinkRelation::Alternate.as_str(), "alternate");
    assert_eq!(LinkRelation::First.as_str(), "first");
    assert_eq!(LinkRelation::Prev.as_str(), "prev");
    assert_eq!(LinkRelation::Next.as_str(), "next");
    assert_eq!(LinkRelation::Last.as_str(), "last");
    let custom_rel: LinkRelation = LinkRelation::Custom(Arc::from("https://example.com/rel/item"));
    assert_eq!(custom_rel.as_str(), "https://example.com/rel/item");

    assert_eq!(LinkAs::Script.as_str(), "script");
    assert_eq!(LinkAs::Style.as_str(), "style");
    assert_eq!(LinkAs::Font.as_str(), "font");
    assert_eq!(LinkAs::Image.as_str(), "image");
    assert_eq!(LinkAs::Fetch.as_str(), "fetch");
    assert_eq!(LinkAs::Document.as_str(), "document");
    assert_eq!(LinkAs::Worker.as_str(), "worker");
    assert_eq!(LinkAs::Audio.as_str(), "audio");
    assert_eq!(LinkAs::Video.as_str(), "video");
    assert_eq!(LinkAs::Track.as_str(), "track");

    assert_eq!(CrossOriginPolicy::Anonymous.as_str(), "anonymous");
    assert_eq!(
        CrossOriginPolicy::UseCredentials.as_str(),
        "use-credentials"
    );

    assert_eq!(FetchPriority::High.as_str(), "high");
    assert_eq!(FetchPriority::Low.as_str(), "low");
    assert_eq!(FetchPriority::Auto.as_str(), "auto");

    assert!(
        LinkPreloadError::InvalidUri("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        LinkPreloadError::InvalidRelation("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        LinkPreloadError::InvalidParameter("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        LinkPreloadError::InvalidPathRule("bad".to_owned())
            .to_string()
            .contains("bad")
    );
    assert!(
        LinkPreloadError::InvalidMaxLinks(0)
            .to_string()
            .contains('0')
    );
    assert!(
        LinkPreloadError::AlreadyInitialized
            .to_string()
            .contains("already initialized")
    );
}

#[test]
fn test_simd_sanitizers_and_entry_formatting() {
    let long_clean_uri: &str = "https://cdn.example.com/assets/fonts/inter-var-latin-v12.woff2";
    assert!(!has_unsafe_uri_bytes(long_clean_uri.as_bytes()));
    assert!(has_unsafe_uri_bytes(
        b"https://cdn.example.com/a>b/longpath123456"
    ));
    assert!(has_unsafe_uri_bytes(
        b"https://cdn.example.com/a<b/longpath123456"
    ));
    assert!(has_unsafe_uri_bytes(
        b"https://cdn.example.com/a\r\nb/longpath1234"
    ));
    assert!(has_unsafe_uri_bytes(
        b"https://cdn.example.com/a b/longpath123456"
    ));
    assert!(has_unsafe_uri_bytes(
        b"https://cdn.example.com/\x7f/longpath123456"
    ));
    assert!(has_unsafe_uri_bytes(b"short>bad"));
    assert!(has_unsafe_uri_bytes(b"short<bad"));
    assert!(has_unsafe_uri_bytes(b"short\nbad"));
    assert!(has_unsafe_uri_bytes(b"short\x7fbad"));
    assert!(!has_unsafe_uri_bytes(b"/short.css"));

    let long_clean_param: &str = "screen and (min-width: 768px) and (prefers-color-scheme: dark)";
    assert!(!has_unsafe_param_bytes(long_clean_param.as_bytes()));
    assert!(has_unsafe_param_bytes(b"bad\"in-first-16-bytes-padding"));
    assert!(has_unsafe_param_bytes(b"bad\\in-first-16-bytes-padding"));
    assert!(has_unsafe_param_bytes(b"bad\r\nin-first-16-bytes-padding"));
    assert!(has_unsafe_param_bytes(b"bad\x7fin-first-16-bytes-padding"));
    assert!(has_unsafe_param_bytes(b"screen and (min-width: \"768px\")"));
    assert!(has_unsafe_param_bytes(b"bad\"quote"));
    assert!(has_unsafe_param_bytes(b"bad\\slash"));
    assert!(has_unsafe_param_bytes(b"bad\tctl"));
    assert!(has_unsafe_param_bytes(b"bad\x7fdel"));
    assert!(!has_unsafe_param_bytes(b"font/woff2"));

    let full: LinkEntry = LinkEntry::preload("/assets/inter.woff2", LinkAs::Font)
        .with_crossorigin(CrossOriginPolicy::Anonymous)
        .with_fetch_priority(FetchPriority::High)
        .with_media_type("font/woff2")
        .with_media("(min-width: 600px)")
        .with_hreflang("en-US")
        .with_integrity("sha384-abc123")
        .with_nopush(true);
    let formatted: String = full.format_rfc8288().unwrap();
    assert_eq!(
        formatted,
        "</assets/inter.woff2>; rel=preload; as=font; crossorigin; fetchpriority=high; type=\"font/woff2\"; media=\"(min-width: 600px)\"; hreflang=en-US; integrity=\"sha384-abc123\"; nopush"
    );

    let creds: LinkEntry = LinkEntry::preconnect("https://api.example.com")
        .with_crossorigin(CrossOriginPolicy::UseCredentials)
        .with_fetch_priority(FetchPriority::Low);
    assert_eq!(
        creds.format_rfc8288().unwrap(),
        "<https://api.example.com>; rel=preconnect; crossorigin=use-credentials; fetchpriority=low"
    );

    assert_eq!(
        LinkEntry::dns_prefetch("https://cdn.example.com")
            .format_rfc8288()
            .unwrap(),
        "<https://cdn.example.com>; rel=dns-prefetch"
    );
    assert_eq!(
        LinkEntry::module_preload("/app.mjs")
            .format_rfc8288()
            .unwrap(),
        "</app.mjs>; rel=modulepreload"
    );
    assert_eq!(
        LinkEntry::canonical("https://example.com/docs")
            .format_rfc8288()
            .unwrap(),
        "<https://example.com/docs>; rel=canonical"
    );

    let custom_tok: LinkEntry = LinkEntry::new("/x", LinkRelation::Custom(Arc::from("x-custom.1")));
    assert_eq!(custom_tok.format_rfc8288().unwrap(), "</x>; rel=x-custom.1");

    let custom_ext: LinkEntry = LinkEntry::new(
        "/x",
        LinkRelation::Custom(Arc::from("https://example.com/R_1")),
    );
    assert_eq!(
        custom_ext.format_rfc8288().unwrap(),
        "</x>; rel=\"https://example.com/R_1\""
    );

    assert!(matches!(
        LinkEntry::canonical("").format_rfc8288(),
        Err(LinkPreloadError::InvalidUri(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/a\r\nb").format_rfc8288(),
        Err(LinkPreloadError::InvalidUri(_))
    ));
    assert!(matches!(
        LinkEntry::new("/x", LinkRelation::Custom(Arc::from(""))).format_rfc8288(),
        Err(LinkPreloadError::InvalidRelation(_))
    ));
    assert!(matches!(
        LinkEntry::new("/x", LinkRelation::Custom(Arc::from("bad;rel"))).format_rfc8288(),
        Err(LinkPreloadError::InvalidRelation(_))
    ));
    assert!(matches!(
        LinkEntry::new("/x", LinkRelation::Custom(Arc::from("bad rel"))).format_rfc8288(),
        Err(LinkPreloadError::InvalidRelation(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/x")
            .with_media_type("")
            .format_rfc8288(),
        Err(LinkPreloadError::InvalidParameter(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/x")
            .with_media("a\"b")
            .format_rfc8288(),
        Err(LinkPreloadError::InvalidParameter(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/x")
            .with_hreflang("")
            .format_rfc8288(),
        Err(LinkPreloadError::InvalidParameter(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/x")
            .with_hreflang("en_US")
            .format_rfc8288(),
        Err(LinkPreloadError::InvalidParameter(_))
    ));
    assert!(matches!(
        LinkEntry::canonical("/x")
            .with_integrity("sha\r\n")
            .format_rfc8288(),
        Err(LinkPreloadError::InvalidParameter(_))
    ));
}

#[test]
fn test_compile_validation_and_rule_matching() {
    assert!(matches!(
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_max_links_per_response(0)),
        Err(LinkPreloadError::InvalidMaxLinks(0))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(
            LinkPreloadConfig::default().with_global_link(LinkEntry::canonical(""))
        ),
        Err(LinkPreloadError::InvalidUri(_))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(
            LinkPreloadConfig::default().with_path_rule(LinkPathRule::exact("no-slash", vec![]))
        ),
        Err(LinkPreloadError::InvalidPathRule(_))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(
            LinkPreloadConfig::default().with_path_rule(LinkPathRule::prefix("", vec![]))
        ),
        Err(LinkPreloadError::InvalidPathRule(_))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_path_rule(
            LinkPathRule::exact("/bad", vec![LinkEntry::canonical("a>b")])
        )),
        Err(LinkPreloadError::InvalidUri(_))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_exclude_path("bad")),
        Err(LinkPreloadError::InvalidPathRule(_))
    ));
    assert!(matches!(
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_exclude_prefix("/bad\r\n")),
        Err(LinkPreloadError::InvalidPathRule(_))
    ));

    let cfg: LinkPreloadConfig = LinkPreloadConfig::default()
        .with_global_link(LinkEntry::preconnect("https://cdn.example.com"))
        .with_global_link(LinkEntry::preconnect("https://cdn.example.com"))
        .with_path_rule(LinkPathRule::exact(
            "/",
            vec![LinkEntry::preload("/hero.css", LinkAs::Style)],
        ))
        .with_path_rule(LinkPathRule::prefix(
            "/app",
            vec![LinkEntry::preload("/app.js", LinkAs::Script)],
        ))
        .with_path_rule(
            LinkPathRule::prefix(
                "/app/admin",
                vec![LinkEntry::preload("/admin.js", LinkAs::Script)],
            )
            .with_replace_global(true),
        )
        .with_path_rule(
            LinkPathRule::prefix(
                "/api",
                vec![LinkEntry::preconnect("https://db.example.com")],
            )
            .with_only_on_html(false)
            .with_replace_global(true),
        )
        .with_path_rule(LinkPathRule::exact("/empty-replace", vec![]).with_replace_global(true))
        .with_path_rule(LinkPathRule::prefix(
            "/",
            vec![LinkEntry::dns_prefetch("https://root.example.com")],
        ))
        .with_exclude_path("/healthz")
        .with_exclude_prefix("/internal");

    let engine: LinkPreloadEngine = LinkPreloadEngine::compile(cfg).unwrap();

    let mut ctx_root: Context = make_ctx("/", 200, Some("text/html; charset=utf-8"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_root),
        Status::Continue
    );
    assert_eq!(
        ctx_root
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("<https://cdn.example.com>; rel=preconnect, </hero.css>; rel=preload; as=style")
    );

    let mut ctx_app: Context = make_ctx("/app/dashboard", 200, Some("application/xhtml+xml"));
    assert_eq!(engine.process_response_sync(&mut ctx_app), Status::Continue);
    assert_eq!(
        ctx_app
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("<https://cdn.example.com>; rel=preconnect, </app.js>; rel=preload; as=script")
    );

    let mut ctx_app_exact: Context = make_ctx("/app", 200, Some("text/html"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_app_exact),
        Status::Continue
    );
    assert_eq!(
        ctx_app_exact
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("<https://cdn.example.com>; rel=preconnect, </app.js>; rel=preload; as=script")
    );

    let mut ctx_admin: Context = make_ctx("/app/admin/users", 200, Some("text/html"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_admin),
        Status::Continue
    );
    assert_eq!(
        ctx_admin
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</admin.js>; rel=preload; as=script")
    );

    let mut ctx_apple: Context = make_ctx("/apple", 200, Some("text/html"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_apple),
        Status::Continue
    );
    assert_eq!(
        ctx_apple
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some(
            "<https://cdn.example.com>; rel=preconnect, <https://root.example.com>; rel=dns-prefetch"
        )
    );

    let mut ctx_api: Context = make_ctx("/api/v1/items", 200, Some("application/json"));
    assert_eq!(engine.process_response_sync(&mut ctx_api), Status::Continue);
    assert_eq!(
        ctx_api
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("<https://db.example.com>; rel=preconnect")
    );

    let mut ctx_json_skip: Context = make_ctx("/app/data", 200, Some("application/json"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_json_skip),
        Status::Continue
    );
    assert!(
        ctx_json_skip
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let mut ctx_404: Context = make_ctx("/app/missing", 404, Some("text/html"));
    assert_eq!(engine.process_response_sync(&mut ctx_404), Status::Continue);
    assert!(
        ctx_404
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let mut ctx_excl_exact: Context = make_ctx("/healthz/", 200, Some("text/html"));
    assert_eq!(
        engine.process_request_sync(&mut ctx_excl_exact),
        Status::Continue
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_excl_exact),
        Status::Continue
    );
    assert!(
        ctx_excl_exact
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let mut ctx_excl_pref: Context = make_ctx("/internal/metrics", 200, Some("text/html"));
    assert_eq!(
        engine.process_response_sync(&mut ctx_excl_pref),
        Status::Continue
    );
    assert!(
        ctx_excl_pref
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let snap: LinkPreloadMetricsSnapshot = engine.metrics_snapshot();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_responses_enriched(), 6);
    assert_eq!(snap.get_skipped_status(), 1);
    assert_eq!(snap.get_skipped_content_type(), 1);
    assert_eq!(snap.get_static_links_emitted(), 10);
}

#[test]
fn test_merging_caps_skip_if_present_and_dynamic_pagination() {
    let cfg: LinkPreloadConfig = LinkPreloadConfig::default()
        .with_global_link(LinkEntry::preload("/a.css", LinkAs::Style))
        .with_global_link(LinkEntry::preload("/b.js", LinkAs::Script))
        .with_only_on_html(false)
        .with_only_on_success(false)
        .with_max_links_per_response(4);
    let engine: LinkPreloadEngine = LinkPreloadEngine::compile(cfg).unwrap();

    let mut ctx_merge: Context = make_ctx("/items", 200, Some("application/json"));
    ctx_merge.get_mut_response().set_header(
        HEADER_LINK,
        "</a.css>; rel=preload; as=style, </existing>; rel=\"next, alt\", </existing>; rel=\"next, alt\"",
    );
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_merge,
            LinkEntry::canonical("https://example.com/items")
        )
        .unwrap()
    );
    assert!(
        !LinkPreloadPlugin::add_link(
            &mut ctx_merge,
            LinkEntry::canonical("https://example.com/items")
        )
        .unwrap()
    );
    assert_eq!(
        LinkPreloadPlugin::set_pagination_links(
            &mut ctx_merge,
            Some("/items?page=1"),
            Some("/items?page=2"),
            Some("/items?page=4"),
            Some("/items?page=9"),
        )
        .unwrap(),
        4
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_merge),
        Status::Continue
    );
    assert_eq!(
        ctx_merge
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some(
            "</a.css>; rel=preload; as=style, </existing>; rel=\"next, alt\", </b.js>; rel=preload; as=script, <https://example.com/items>; rel=canonical"
        )
    );
    let snap: LinkPreloadMetricsSnapshot = engine.metrics_snapshot();
    assert_eq!(snap.get_merged_existing(), 1);
    assert_eq!(snap.get_static_links_emitted(), 1);
    assert_eq!(snap.get_dynamic_links_emitted(), 1);

    let mut ctx_cap_existing: Context = make_ctx("/full", 200, None);
    ctx_cap_existing.get_mut_response().set_header(
        HEADER_LINK_LOWER,
        "</1>; rel=next, </2>; rel=next, </3>; rel=next, </4>; rel=next, </5>; rel=next",
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_cap_existing),
        Status::Continue
    );

    let mut ctx_dup_only: Context = make_ctx("/dup", 200, None);
    ctx_dup_only.get_mut_response().set_header(
        HEADER_LINK,
        "</a.css>; rel=preload; as=style, </b.js>; rel=preload; as=script",
    );
    assert_eq!(
        engine.process_response_sync(&mut ctx_dup_only),
        Status::Continue
    );

    let skip_engine: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_global_link(LinkEntry::preload("/x.css", LinkAs::Style))
            .with_only_on_html(false)
            .with_skip_if_present(true),
    )
    .unwrap();
    let mut ctx_skip: Context = make_ctx("/has", 200, None);
    ctx_skip
        .get_mut_response()
        .set_header(HEADER_LINK, "</keep>; rel=canonical");
    assert_eq!(
        skip_engine.process_response_sync(&mut ctx_skip),
        Status::Continue
    );
    assert_eq!(
        ctx_skip
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</keep>; rel=canonical")
    );
    let mut ctx_no_skip: Context = make_ctx("/absent", 200, None);
    assert_eq!(
        skip_engine.process_response_sync(&mut ctx_no_skip),
        Status::Continue
    );
    assert_eq!(
        ctx_no_skip
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</x.css>; rel=preload; as=style")
    );

    let mut ctx_dyn_only: Context = make_ctx("/dyn", 200, None);
    assert_eq!(
        LinkPreloadPlugin::set_pagination_links(
            &mut ctx_dyn_only,
            None,
            Some("/dyn?p=1"),
            Some("/dyn?p=2"),
            None,
        )
        .unwrap(),
        2
    );
    assert_eq!(
        LinkPreloadPlugin::set_pagination_links(
            &mut ctx_dyn_only,
            None,
            Some("/dyn?p=1"),
            None,
            None
        )
        .unwrap(),
        0
    );
    assert!(
        LinkPreloadPlugin::set_pagination_links(
            &mut ctx_dyn_only,
            Some("bad>uri"),
            None,
            None,
            None
        )
        .is_err()
    );
    let dyn_only_engine: LinkPreloadEngine =
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_only_on_html(false)).unwrap();
    assert_eq!(
        dyn_only_engine.process_response_sync(&mut ctx_dyn_only),
        Status::Continue
    );
    assert_eq!(
        ctx_dyn_only
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</dyn?p=1>; rel=prev, </dyn?p=2>; rel=next")
    );

    let mut ctx_static_merge_only: Context = make_ctx("/smerge", 200, None);
    ctx_static_merge_only
        .get_mut_response()
        .set_header(HEADER_LINK, "</orig>; rel=canonical");
    assert_eq!(
        engine.process_response_sync(&mut ctx_static_merge_only),
        Status::Continue
    );
    assert_eq!(
        ctx_static_merge_only
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some(
            "</orig>; rel=canonical, </a.css>; rel=preload; as=style, </b.js>; rel=preload; as=script"
        )
    );

    let mut ctx_dyn_dup_with_existing: Context = make_ctx("/ddup", 200, None);
    ctx_dyn_dup_with_existing
        .get_mut_response()
        .set_header(HEADER_LINK, "</c>; rel=canonical");
    assert!(
        LinkPreloadPlugin::add_link(&mut ctx_dyn_dup_with_existing, LinkEntry::canonical("/c"))
            .unwrap()
    );
    assert_eq!(
        dyn_only_engine.process_response_sync(&mut ctx_dyn_dup_with_existing),
        Status::Continue
    );

    let replace_engine: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_global_link(LinkEntry::preload("/new.css", LinkAs::Style))
            .with_only_on_html(false)
            .with_append_to_existing(false)
            .with_max_links_per_response(1),
    )
    .unwrap();
    let mut ctx_rep: Context = make_ctx("/rep", 200, None);
    ctx_rep
        .get_mut_response()
        .set_header(HEADER_LINK, "</old>; rel=canonical");
    assert_eq!(
        replace_engine.process_response_sync(&mut ctx_rep),
        Status::Continue
    );
    assert_eq!(
        ctx_rep
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</new.css>; rel=preload; as=style")
    );

    let empty_engine: LinkPreloadEngine =
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_only_on_html(false)).unwrap();
    let mut ctx_empty: Context = make_ctx("/none", 200, None);
    assert_eq!(
        empty_engine.process_response_sync(&mut ctx_empty),
        Status::Continue
    );
    assert!(
        ctx_empty
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let mut ctx_big_merge: Context = make_ctx("/big", 200, None);
    let mut big_cfg: LinkPreloadConfig = LinkPreloadConfig::default()
        .with_only_on_html(false)
        .with_max_links_per_response(16);
    for idx in 0..10usize {
        let uri: String = format!(
            "https://cdn.example.com/assets/bundles/chunk-{idx}-0123456789abcdef0123456789abcdef.js"
        );
        big_cfg = big_cfg.with_global_link(LinkEntry::preload(uri, LinkAs::Script));
    }
    let big_engine: LinkPreloadEngine = LinkPreloadEngine::compile(big_cfg).unwrap();
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_big_merge,
            LinkEntry::canonical("https://example.com/big")
        )
        .unwrap()
    );
    assert_eq!(
        big_engine.process_response_sync(&mut ctx_big_merge),
        Status::Continue
    );
    let big_hdr: String = ctx_big_merge
        .get_response()
        .try_get_header_front(HEADER_LINK)
        .unwrap();
    assert!(big_hdr.len() > MERGE_STACK_BUF_CAP);
    assert!(big_hdr.contains("<https://example.com/big>; rel=canonical"));
}

#[test]
fn test_incoming_link_parsing_and_title_case_content_type() {
    let engine: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_global_link(LinkEntry::preload("/style.css", LinkAs::Style))
            .with_only_on_html(true)
            .with_parse_incoming_links(true),
    )
    .unwrap();

    let mut ctx_in: Context = make_ctx("/docs", 200, None);
    ctx_in.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from([
            " , </p1>; rel=\"prev\", </p3>; rel=next; title=\"a, b\", bad-token, <>; rel=empty, </bad uri>; rel=next, </ctl>; x=\x07, </empty-rel>; rel=\"\", </no-rel>; foo=bar, </unclosed"
                .to_owned(),
        ]),
    );
    assert_eq!(engine.process_request_sync(&mut ctx_in), Status::Continue);
    let incoming: Vec<ParsedIncomingLink> = LinkPreloadPlugin::incoming_links(&ctx_in).unwrap();
    assert_eq!(incoming.len(), 4);
    assert_eq!(incoming[0].get_uri(), "/p1");
    assert_eq!(incoming[0].try_get_rel().as_deref(), Some("prev"));
    assert_eq!(incoming[1].get_uri(), "/p3");
    assert_eq!(incoming[1].try_get_rel().as_deref(), Some("next"));
    assert!(incoming[1].get_raw_params().contains("title=\"a, b\""));
    assert_eq!(incoming[2].get_uri(), "/empty-rel");
    assert!(incoming[2].try_get_rel().is_none());
    assert_eq!(incoming[3].get_uri(), "/no-rel");
    assert!(incoming[3].try_get_rel().is_none());
    assert_eq!(engine.metrics_snapshot().get_sanitized_rejected(), 5);

    let mut ctx_eof: Context = make_ctx("/eof", 200, None);
    ctx_eof.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from(["</end>; rel=next".to_owned()]),
    );
    assert_eq!(engine.process_request_sync(&mut ctx_eof), Status::Continue);
    assert_eq!(
        LinkPreloadPlugin::incoming_links(&ctx_eof).unwrap().len(),
        1
    );

    let mut ctx_bad_tail: Context = make_ctx("/badtail", 200, None);
    ctx_bad_tail.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from(["malformed-without-comma".to_owned()]),
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_bad_tail),
        Status::Continue
    );

    let mut many_links: String = String::new();
    for idx in 0..35usize {
        if idx > 0 {
            many_links.push_str(", ");
        }
        many_links.push_str(&format!("</item/{idx}>; rel=item"));
    }
    let mut ctx_many: Context = make_ctx("/many", 200, None);
    ctx_many
        .get_mut_request()
        .get_mut_headers()
        .insert(HEADER_LINK_LOWER.to_owned(), VecDeque::from([many_links]));
    assert_eq!(engine.process_request_sync(&mut ctx_many), Status::Continue);
    assert_eq!(
        LinkPreloadPlugin::incoming_links(&ctx_many).unwrap().len(),
        MAX_INCOMING_LINKS
    );

    ctx_in
        .get_mut_response()
        .set_header("Content-Type", "TEXT/HTML");
    assert_eq!(engine.process_response_sync(&mut ctx_in), Status::Continue);
    assert_eq!(
        ctx_in
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</style.css>; rel=preload; as=style")
    );

    let mut ctx_no_hdr: Context = make_ctx("/docs", 200, None);
    assert_eq!(
        engine.process_request_sync(&mut ctx_no_hdr),
        Status::Continue
    );
    assert!(LinkPreloadPlugin::incoming_links(&ctx_no_hdr).is_none());

    let mut ctx_only_spaces: Context = make_ctx("/docs", 200, None);
    ctx_only_spaces.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from([" , , ".to_owned()]),
    );
    assert_eq!(
        engine.process_request_sync(&mut ctx_only_spaces),
        Status::Continue
    );
    assert!(LinkPreloadPlugin::incoming_links(&ctx_only_spaces).is_none());

    let no_parse_engine: LinkPreloadEngine =
        LinkPreloadEngine::compile(LinkPreloadConfig::default().with_parse_incoming_links(false))
            .unwrap();
    let mut ctx_np: Context = make_ctx("/docs", 200, None);
    assert_eq!(
        no_parse_engine.process_request_sync(&mut ctx_np),
        Status::Continue
    );

    let empty_split: Vec<&str> =
        split_link_header_entries(" , </a,b>; rel=\"x<y,z>w\" , </q\"r>; rel=next , ");
    assert_eq!(
        empty_split,
        vec!["</a,b>; rel=\"x<y,z>w\"", "</q\"r>; rel=next"]
    );

    let mut ctx_root_excl: Context = make_ctx("/", 200, None);
    let root_excl_engine: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_global_link(LinkEntry::preload("/x.css", LinkAs::Style))
            .with_exclude_path("/"),
    )
    .unwrap();
    assert_eq!(
        root_excl_engine.process_response_sync(&mut ctx_root_excl),
        Status::Continue
    );
    assert!(
        ctx_root_excl
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );

    let max_one_engine: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_global_link(LinkEntry::preload("/one.css", LinkAs::Style))
            .with_global_link(LinkEntry::preload("/two.css", LinkAs::Style))
            .with_only_on_html(false)
            .with_max_links_per_response(1),
    )
    .unwrap();
    let mut ctx_m1: Context = make_ctx("/m1", 200, None);
    assert_eq!(
        max_one_engine.process_response_sync(&mut ctx_m1),
        Status::Continue
    );
    assert_eq!(
        ctx_m1
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</one.css>; rel=preload; as=style")
    );
}

#[test]
fn test_global_plugin_hooks_lifecycle() {
    let rt: Runtime = Builder::new_current_thread().enable_all().build().unwrap();
    let mut stream: Stream = make_loopback_stream(&rt);
    let mut ctx: Context = make_ctx("/home", HttpStatus::Ok.code(), Some("text/html"));

    assert_eq!(
        LinkPreloadPlugin::metrics_snapshot(),
        LinkPreloadMetricsSnapshot::default()
    );
    assert!(LinkPreloadPlugin::add_link(&mut ctx, LinkEntry::canonical("bad\r\n")).is_err());
    let alt_es419: LinkEntry =
        LinkEntry::new("/es-419", LinkRelation::Alternate).with_hreflang("es-419");
    assert_eq!(
        alt_es419.format_rfc8288().unwrap(),
        "</es-419>; rel=alternate; hreflang=es-419"
    );
    assert_eq!(
        LinkPreloadRequestHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        LinkPreloadResponseHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );

    assert!(
        LinkPreloadPlugin::init(LinkPreloadConfig::default().with_max_links_per_response(0))
            .is_err()
    );
    let cfg: LinkPreloadConfig = LinkPreloadConfig::default()
        .with_global_link(LinkEntry::preload("/main.css", LinkAs::Style))
        .with_only_on_html(true);
    let engine: LinkPreloadEngine = LinkPreloadPlugin::init(cfg.clone()).unwrap();
    assert!(matches!(
        LinkPreloadPlugin::init(cfg),
        Err(LinkPreloadError::AlreadyInitialized)
    ));
    assert!(LinkPreloadPlugin::engine().is_some());

    assert!(LinkPreloadPlugin::add_link(&mut ctx, LinkEntry::canonical("bad>uri")).is_err());
    assert_eq!(engine.metrics_snapshot().get_sanitized_rejected(), 1);

    rt.block_on(async {
        let req_hook: LinkPreloadRequestHook =
            LinkPreloadRequestHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            req_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
        let resp_hook: LinkPreloadResponseHook =
            LinkPreloadResponseHook::new(&mut stream, &mut ctx).await;
        assert_eq!(
            resp_hook.handle(&mut stream, &mut ctx).await,
            Status::Continue
        );
    });

    assert_eq!(
        ctx.get_response()
            .try_get_header_front(HEADER_LINK)
            .as_deref(),
        Some("</main.css>; rel=preload; as=style")
    );
    let snap: LinkPreloadMetricsSnapshot = LinkPreloadPlugin::metrics_snapshot();
    assert_eq!(snap.get_total_requests(), 1);
    assert_eq!(snap.get_responses_enriched(), 1);
    assert_eq!(snap.get_static_links_emitted(), 1);
}

#[test]
fn test_link_preload_large_maps_exact_rules_and_slot_edges() {
    let mut req_hdrs: RequestHeaders = RequestHeaders::default();
    assert!(find_request_header_front(&req_hdrs, HEADER_LINK_LOWER).is_none());
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("</a.css>; rel=preload".to_owned());
    let _: Option<VecDeque<String>> = req_hdrs.insert("x-a".to_owned(), dq.clone());
    assert!(find_request_header_front(&req_hdrs, HEADER_LINK_LOWER).is_none());
    for i in 0..6usize {
        let _: Option<VecDeque<String>> = req_hdrs.insert(format!("x-{i}"), dq.clone());
    }
    assert!(find_request_header_front(&req_hdrs, HEADER_LINK_LOWER).is_none());
    let _: Option<VecDeque<String>> = req_hdrs.insert(HEADER_LINK_LOWER.to_owned(), dq.clone());
    assert!(find_request_header_front(&req_hdrs, HEADER_LINK_LOWER).is_some());

    let mut resp_hdrs: ResponseHeaders = ResponseHeaders::default();
    assert_eq!(inspect_response_link_and_ct(&resp_hdrs), (None, None));
    let mut dq_ct: VecDeque<String> = VecDeque::new();
    dq_ct.push_back("text/html".to_owned());
    let _: Option<VecDeque<String>> = resp_hdrs.insert("x-a".to_owned(), dq_ct.clone());
    assert_eq!(inspect_response_link_and_ct(&resp_hdrs), (None, None));
    let _: Option<VecDeque<String>> =
        resp_hdrs.insert(HEADER_CONTENT_TYPE_TITLE.to_owned(), dq_ct.clone());
    let _: Option<VecDeque<String>> = resp_hdrs.insert("x-b".to_owned(), dq_ct.clone());
    let _: Option<VecDeque<String>> = resp_hdrs.insert("x-c".to_owned(), dq_ct.clone());
    assert_eq!(
        inspect_response_link_and_ct(&resp_hdrs),
        (None, Some("text/html"))
    );
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = resp_hdrs.insert(format!("x-r-{i}"), dq_ct.clone());
    }
    assert_eq!(
        inspect_response_link_and_ct(&resp_hdrs),
        (None, Some("text/html"))
    );
    let _: Option<VecDeque<String>> = resp_hdrs.insert(CONTENT_TYPE.to_owned(), dq_ct.clone());
    assert_eq!(
        inspect_response_link_and_ct(&resp_hdrs),
        (None, Some("text/html"))
    );
    let mut resp_big_miss: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = resp_big_miss.insert(format!("x-m-{i}"), dq_ct.clone());
    }
    assert_eq!(inspect_response_link_and_ct(&resp_big_miss), (None, None));

    let mut ctx: Context = Context::default();
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_none());
    ctx.set_attribute("p0", 1u8);
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_none());
    put_incoming_links_slot(&mut ctx, Vec::new());
    put_incoming_links_slot(&mut ctx, Vec::new());
    let shared: ArcAnySendSync = Arc::clone(
        ctx.get_attributes()
            .get(ATTR_INCOMING_LINKS_MAP_KEY)
            .unwrap(),
    );
    put_incoming_links_slot(&mut ctx, Vec::new());
    drop(shared);
    let _: Option<ArcAnySendSync> = ctx
        .get_mut_attributes()
        .insert(ATTR_INCOMING_LINKS_MAP_KEY.to_owned(), Arc::new(9u8));
    put_incoming_links_slot(&mut ctx, Vec::new());
    for i in 1..7usize {
        ctx.set_attribute(format!("pad_{i}"), i);
    }
    assert!(find_attr_ref(ctx.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_some());
    put_incoming_links_slot(&mut ctx, Vec::new());
    let mut big_miss: Context = Context::default();
    for i in 0..7usize {
        big_miss.set_attribute(format!("bm_{i}"), i);
    }
    assert!(find_attr_ref(big_miss.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_none());
    put_incoming_links_slot(&mut big_miss, Vec::new());

    let mut cfg: LinkPreloadConfig = LinkPreloadConfig::default();
    for i in 0..10usize {
        cfg = cfg.with_path_rule(LinkPathRule::exact(
            format!("/page-{i}"),
            vec![LinkEntry::preload(format!("/s-{i}.css"), LinkAs::Style)],
        ));
    }
    let big_eng: LinkPreloadEngine = LinkPreloadEngine::compile(cfg).unwrap();
    let mut ctx_hit: Context = make_ctx("/page-4", 200, Some("text/html"));
    assert_eq!(
        big_eng.process_response_sync(&mut ctx_hit),
        Status::Continue
    );
    assert!(
        ctx_hit
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_some()
    );
    let mut ctx_miss: Context = make_ctx("/missing", 200, Some("text/html"));
    assert_eq!(
        big_eng.process_response_sync(&mut ctx_miss),
        Status::Continue
    );
    assert!(
        ctx_miss
            .get_response()
            .try_get_header_front(HEADER_LINK)
            .is_none()
    );
}

#[test]
fn link_preload_w15_simd_prefilter_and_large_map_edges() {
    assert!(validate_hreflang("en-US-x-01234567").is_ok());
    assert!(validate_hreflang("en-US-x-0123456789ab").is_ok());
    assert!(validate_hreflang("en-US-x-0123456789abcdefghijklmnopqr").is_ok());
    assert!(validate_hreflang("en-US-x-0123456789!b").is_err());

    let mut big_req_hdrs: RequestHeaders = RequestHeaders::default();
    let mut dq: VecDeque<String> = VecDeque::new();
    dq.push_back("</a.css>; rel=preload".to_owned());
    for i in 0..20usize {
        let _: Option<VecDeque<String>> = big_req_hdrs.insert(format!("x-lp-{i}"), dq.clone());
    }
    assert!(find_request_header_front(&big_req_hdrs, HEADER_LINK_LOWER).is_none());
    let _: Option<VecDeque<String>> = big_req_hdrs.insert(HEADER_LINK_LOWER.to_owned(), dq);
    assert!(find_request_header_front(&big_req_hdrs, HEADER_LINK_LOWER).is_some());

    let mut big_resp: Response = Response::default();
    for i in 0..20usize {
        let _: &mut Response = big_resp.set_header(format!("x-r-{i}"), "v");
    }
    let _: &mut Response = big_resp.set_header(HEADER_LINK_LOWER, "</l.css>; rel=preload");
    let _: &mut Response = big_resp.set_header(HEADER_CONTENT_TYPE_TITLE, "text/html");
    let (l_big, ct_big): ResponseLinkCtPair<'_> =
        inspect_response_link_and_ct(big_resp.get_headers());
    assert!(l_big.is_some());
    assert!(ct_big.is_some());
    set_link_header_in_place(&mut big_resp, "</a.css>; rel=preload");
    set_link_header_in_place(&mut big_resp, "</a.css>; rel=preload");
    set_link_header_in_place(&mut big_resp, "</b.css>; rel=preload");
    big_resp
        .get_mut_headers()
        .get_mut(HEADER_LINK)
        .unwrap()
        .clear();
    set_link_header_in_place(&mut big_resp, "</c.css>; rel=preload");

    let mut big_ctx: Context = make_ctx("/x", 200, Some("text/html"));
    for i in 0..20usize {
        big_ctx.set_attribute(format!("lp-{i}"), i);
    }
    assert!(find_attr_ref(big_ctx.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_none());
    put_incoming_links_slot(&mut big_ctx, Vec::new());
    assert!(find_attr_ref(big_ctx.get_attributes(), ATTR_INCOMING_LINKS_MAP_KEY).is_some());
    put_incoming_links_slot(&mut big_ctx, Vec::new());

    let pref_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_exclude_prefix("/admin")
            .with_append_to_existing(true)
            .with_path_rule(LinkPathRule::prefix(
                "/app",
                vec![LinkEntry::preload("/app.css", LinkAs::Style)],
            )),
    )
    .unwrap();
    let mut ctx_miss: Context = make_ctx("/zzz/page", 200, Some("text/html"));
    assert_eq!(
        pref_eng.process_response_sync(&mut ctx_miss),
        Status::Continue
    );
    let mut ctx_adminx: Context = make_ctx("/adminx/page", 200, Some("text/html"));
    assert_eq!(
        pref_eng.process_response_sync(&mut ctx_adminx),
        Status::Continue
    );
    let mut ctx_dup: Context = make_ctx("/app/home", 200, Some("text/html"));
    let _: &mut Response = ctx_dup
        .get_mut_response()
        .set_header(HEADER_LINK, "</app.css>; rel=preload; as=style");
    assert_eq!(
        pref_eng.process_response_sync(&mut ctx_dup),
        Status::Continue
    );
    let exact_excl_only_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_exclude_path("/skip-me")
            .with_path_rule(LinkPathRule::prefix(
                "/app",
                vec![LinkEntry::preload("/app.css", LinkAs::Style)],
            )),
    )
    .unwrap();
    let mut ctx_not_excl: Context = make_ctx("/app/page", 200, Some("text/html"));
    assert_eq!(
        exact_excl_only_eng.process_response_sync(&mut ctx_not_excl),
        Status::Continue
    );
    assert!(is_html_content_type("text/html "));
    assert!(is_html_content_type("text/html\t"));
    assert!(is_html_content_type(" text/html"));
    assert!(is_html_content_type("application/xhtml+xml"));
    assert!(!is_html_content_type("text/htmX"));
    assert!(!is_html_content_type("text/htmlx"));
    assert!(!is_html_content_type("text/htmlx; charset=utf-8"));
    assert!(!is_html_content_type("text/plain"));
    assert!(!is_html_content_type("txt"));
    assert_eq!(split_link_header_entries("</a.css>; rel=preload").len(), 1);
    assert_eq!(
        split_link_header_entries("</a.css>; rel=preload, ").len(),
        1
    );
    let empty_req_lp: RequestHeaders = RequestHeaders::default();
    assert!(find_request_header_front(&empty_req_lp, HEADER_LINK_LOWER).is_none());
    let mut same_len_req_lp: RequestHeaders = RequestHeaders::default();
    let _: Option<VecDeque<String>> = same_len_req_lp.insert(
        "host".to_owned(),
        VecDeque::from(["example.com".to_owned()]),
    );
    assert!(find_request_header_front(&same_len_req_lp, HEADER_LINK_LOWER).is_none());
    let mut small_resp_lp: Response = Response::default();
    small_resp_lp.set_header("x-ab", "v");
    small_resp_lp.set_header("x-twelve-len", "v");
    small_resp_lp.set_header(HEADER_LINK_LOWER, "</lo.css>; rel=preload");
    small_resp_lp.set_header(HEADER_CONTENT_TYPE_TITLE, "text/html");
    let (l_sm, ct_sm): ResponseLinkCtPair<'_> =
        inspect_response_link_and_ct(small_resp_lp.get_headers());
    assert_eq!(l_sm, Some("</lo.css>; rel=preload"));
    assert_eq!(ct_sm, Some("text/html"));
    let mut ctx_lp_empty_attrs: Context = Context::default();
    assert!(
        find_attr_ref(
            ctx_lp_empty_attrs.get_attributes(),
            ATTR_DYNAMIC_LINKS_MAP_KEY
        )
        .is_none()
    );
    ctx_lp_empty_attrs.set_attribute("unrelated", 1u8);
    assert!(
        find_attr_ref(
            ctx_lp_empty_attrs.get_attributes(),
            ATTR_DYNAMIC_LINKS_MAP_KEY
        )
        .is_none()
    );
    assert!(append_dynamic_link_in_place(
        &mut ctx_lp_empty_attrs,
        "</d1.css>; rel=preload".to_owned()
    ));
    assert!(!append_dynamic_link_in_place(
        &mut ctx_lp_empty_attrs,
        "</d1.css>; rel=preload".to_owned()
    ));
    let shared_dyn: ArcAnySendSync = Arc::clone(
        ctx_lp_empty_attrs
            .get_attributes()
            .get(ATTR_DYNAMIC_LINKS_MAP_KEY)
            .unwrap(),
    );
    assert!(!append_dynamic_link_in_place(
        &mut ctx_lp_empty_attrs,
        "</d1.css>; rel=preload".to_owned()
    ));
    drop(shared_dyn);
    let shared_dyn2: ArcAnySendSync = Arc::clone(
        ctx_lp_empty_attrs
            .get_attributes()
            .get(ATTR_DYNAMIC_LINKS_MAP_KEY)
            .unwrap(),
    );
    assert!(append_dynamic_link_in_place(
        &mut ctx_lp_empty_attrs,
        "</d2.css>; rel=preload".to_owned()
    ));
    drop(shared_dyn2);
    ctx_lp_empty_attrs
        .get_mut_attributes()
        .insert(ATTR_DYNAMIC_LINKS_MAP_KEY.to_owned(), Arc::new(9u8));
    assert!(append_dynamic_link_in_place(
        &mut ctx_lp_empty_attrs,
        "</d3.css>; rel=preload".to_owned()
    ));
    let mut ctx_lp_big: Context = make_ctx("/home", 200, Some("text/html"));
    for i in 0..20usize {
        ctx_lp_big.set_attribute(format!("k-{i}"), i);
    }
    assert!(append_dynamic_link_in_place(
        &mut ctx_lp_big,
        "</big.css>; rel=preload".to_owned()
    ));
    assert!(append_dynamic_link_in_place(
        &mut ctx_lp_big,
        "</big2.css>; rel=preload".to_owned()
    ));
    let mut ctx_lp_root: Context = make_ctx("///", 200, Some("text/html"));
    let root_lp_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_exclude_prefix("/")
            .with_exclude_prefix("/aa")
            .with_exclude_prefix("/longer-ex")
            .with_path_rule(LinkPathRule::prefix(
                "/",
                vec![LinkEntry::preload("/r.css", LinkAs::Style)],
            ))
            .with_path_rule(LinkPathRule::prefix(
                "/bb",
                vec![LinkEntry::preload("/b.css", LinkAs::Style)],
            ))
            .with_path_rule(LinkPathRule::prefix(
                "/longer-pr",
                vec![LinkEntry::preload("/l.css", LinkAs::Style)],
            ))
            .with_parse_incoming_links(true),
    )
    .unwrap();
    let _: Option<VecDeque<String>> = ctx_lp_root.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from(["</in.css>; rel=preload".to_owned()]),
    );
    assert_eq!(
        root_lp_eng.process_request_sync(&mut ctx_lp_root),
        Status::Continue
    );
    let no_ex_lp_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_path_rule(LinkPathRule::exact(
                "/exact",
                vec![LinkEntry::preload("/e.css", LinkAs::Style)],
            ))
            .with_parse_incoming_links(true),
    )
    .unwrap();
    let mut ctx_no_ex_lp: Context = make_ctx("/other", 200, Some("text/html"));
    assert_eq!(
        no_ex_lp_eng.process_response_sync(&mut ctx_no_ex_lp),
        Status::Continue
    );
    let mut ctx_ex_samelen: Context = make_ctx("/skip-xx", 200, Some("text/html"));
    assert_eq!(
        exact_excl_only_eng.process_response_sync(&mut ctx_ex_samelen),
        Status::Continue
    );
    let mut ctx_in_nonex: Context = make_ctx("/app/ok", 200, Some("text/html"));
    let _: Option<VecDeque<String>> = ctx_in_nonex.get_mut_request().get_mut_headers().insert(
        HEADER_LINK_LOWER.to_owned(),
        VecDeque::from(["</ok.css>; rel=preload".to_owned()]),
    );
    let ex_parse_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_exclude_path("/skip")
            .with_parse_incoming_links(true),
    )
    .unwrap();
    assert_eq!(
        ex_parse_eng.process_request_sync(&mut ctx_in_nonex),
        Status::Continue
    );
    let mut ctx_no_link_cold: Context = make_ctx("/cold", 200, Some("text/html"));
    parse_and_store_incoming_link_cold(
        &mut ctx_no_link_cold,
        &LinkPreloadTelemetryStripe::default(),
    );
    let mut heap_merge_cfg: LinkPreloadConfig = LinkPreloadConfig::default()
        .with_max_links_per_response(21)
        .with_append_to_existing(true);
    for i in 0..18usize {
        heap_merge_cfg = heap_merge_cfg.with_global_link(LinkEntry::preload(
            format!("/very-long-static-asset-path-number-{i:02}.css"),
            LinkAs::Style,
        ));
    }
    let heap_merge_eng: LinkPreloadEngine = LinkPreloadEngine::compile(heap_merge_cfg).unwrap();
    let mut ctx_heap_m: Context = make_ctx("/page", 200, Some("text/html"));
    ctx_heap_m.get_mut_response().set_header(
        HEADER_LINK,
        "</ex,a\"1>; title=\"a<b,c>d\"; rel=preload, , </exist2>; rel=preload, ",
    );
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_heap_m,
            LinkEntry::preload("/very-long-static-asset-path-number-00.css", LinkAs::Style)
        )
        .is_ok()
    );
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_heap_m,
            LinkEntry::preload("/dyn-1.css", LinkAs::Style)
        )
        .is_ok()
    );
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_heap_m,
            LinkEntry::preload("/dyn-2.css", LinkAs::Style)
        )
        .is_ok()
    );
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_heap_m,
            LinkEntry::preload("/dyn-3.css", LinkAs::Style)
        )
        .is_ok()
    );
    assert_eq!(
        heap_merge_eng.process_response_sync(&mut ctx_heap_m),
        Status::Continue
    );
    let dyn_only_eng: LinkPreloadEngine =
        LinkPreloadEngine::compile(LinkPreloadConfig::default()).unwrap();
    let mut ctx_dyn_only: Context = make_ctx("/page", 200, Some("text/html"));
    assert!(
        LinkPreloadPlugin::add_link(
            &mut ctx_dyn_only,
            LinkEntry::preload("/only-dyn.css", LinkAs::Style)
        )
        .is_ok()
    );
    assert_eq!(
        dyn_only_eng.process_response_sync(&mut ctx_dyn_only),
        Status::Continue
    );
    let mut ctx_small_cap_dup: Context = make_ctx("/page", 200, Some("text/html"));
    ctx_small_cap_dup
        .get_mut_response()
        .set_header(HEADER_LINK, "</a.css>; rel=preload; as=style");
    let small_cap_eng: LinkPreloadEngine = LinkPreloadEngine::compile(
        LinkPreloadConfig::default()
            .with_max_links_per_response(1)
            .with_append_to_existing(true)
            .with_global_link(LinkEntry::preload("/a.css", LinkAs::Style))
            .with_global_link(LinkEntry::preload("/b.css", LinkAs::Style)),
    )
    .unwrap();
    assert_eq!(
        small_cap_eng.process_response_sync(&mut ctx_small_cap_dup),
        Status::Continue
    );
}
