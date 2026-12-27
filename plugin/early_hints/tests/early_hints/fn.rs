use super::*;

fn make_request_ctx(
    method: Method,
    version: HttpVersion,
    path: &str,
    headers: &[(&str, &str)],
) -> Context {
    let mut ctx: Context = Context::default();
    let req: &mut Request = ctx.get_mut_request();
    req.set_method(method);
    req.set_version(version);
    req.set_path(path.to_owned());
    for &(name, value) in headers {
        let mut vals: VecDeque<String> = VecDeque::new();
        vals.push_back(value.to_owned());
        req.get_mut_headers().insert(name.to_owned(), vals);
    }
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server_tcp, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    let stream: Stream = Stream::new(server_tcp, RequestConfig::default(), false);
    (stream, client)
}

#[test]
fn enum_tokens_and_error_display() {
    assert_eq!(EarlyHintsRel::Preload.as_str(), "preload");
    assert_eq!(EarlyHintsRel::Preconnect.as_str(), "preconnect");
    assert_eq!(EarlyHintsRel::ModulePreload.as_str(), "modulepreload");
    assert_eq!(EarlyHintsRel::DnsPrefetch.as_str(), "dns-prefetch");
    assert_eq!(EarlyHintsAs::Style.as_str(), "style");
    assert_eq!(EarlyHintsAs::Script.as_str(), "script");
    assert_eq!(EarlyHintsAs::Font.as_str(), "font");
    assert_eq!(EarlyHintsAs::Image.as_str(), "image");
    assert_eq!(EarlyHintsAs::Fetch.as_str(), "fetch");
    assert_eq!(EarlyHintsAs::Document.as_str(), "document");
    assert_eq!(EarlyHintsAs::Audio.as_str(), "audio");
    assert_eq!(EarlyHintsAs::Video.as_str(), "video");
    assert_eq!(EarlyHintsAs::Track.as_str(), "track");
    assert_eq!(EarlyHintsAs::Worker.as_str(), "worker");
    assert_eq!(EarlyHintsCrossOrigin::Anonymous.as_attr(), "; crossorigin");
    assert_eq!(
        EarlyHintsCrossOrigin::UseCredentials.as_attr(),
        "; crossorigin=use-credentials"
    );
    assert_eq!(
        EarlyHintsFetchPriority::High.as_attr(),
        "; fetchpriority=high"
    );
    assert_eq!(
        EarlyHintsFetchPriority::Low.as_attr(),
        "; fetchpriority=low"
    );
    assert_eq!(
        EarlyHintsFetchPriority::Auto.as_attr(),
        "; fetchpriority=auto"
    );
    let errors: [EarlyHintsError; 8] = [
        EarlyHintsError::InvalidPath,
        EarlyHintsError::EmptyLinks,
        EarlyHintsError::TooManyLinks,
        EarlyHintsError::InvalidUri,
        EarlyHintsError::InvalidParameter,
        EarlyHintsError::DuplicateRoute,
        EarlyHintsError::ZeroMaxLinks,
        EarlyHintsError::AlreadyInitialized,
    ];
    for err in errors {
        let text: String = format!("{err}");
        assert!(!text.is_empty());
    }
}

#[test]
fn simd_ctl_and_validation_edges() {
    assert!(!contains_ctl_simd(b""));
    assert!(!contains_ctl_simd(b"/short/app.css"));
    assert!(!contains_ctl_simd(b"/0123456789abcdef/exact16-and-tail"));
    assert!(!contains_ctl_simd(b"/0123456789abcdef0123456789abcdef"));
    assert!(contains_ctl_simd(b"\r"));
    assert!(contains_ctl_simd(b"/short\n"));
    assert!(contains_ctl_simd(b"/short\x7f"));
    assert!(contains_ctl_simd(b"/0123456789abcde\r/after"));
    assert!(contains_ctl_simd(b"/0123456789abcde\x7f/after"));
    assert!(contains_ctl_simd(b"/0123456789abcdef\n"));
    assert!(contains_ctl_simd(b"/0123456789abcdef\x7f"));
    assert!(contains_ctl_simd(b"/0123456789abcdef0123456789abcde\x00"));
    assert!(!is_valid_link_uri(""));
    assert!(!is_valid_link_uri("/bad\r\nheader"));
    assert!(!is_valid_link_uri("/bad space"));
    assert!(!is_valid_link_uri("/bad<tag"));
    assert!(!is_valid_link_uri("/bad>tag"));
    assert!(is_valid_link_uri("/static/app.v1.css?k=v"));
    assert!(!is_valid_quoted_param(""));
    assert!(!is_valid_quoted_param("text/css\r\n"));
    assert!(!is_valid_quoted_param("text/\"css\""));
    assert!(!is_valid_quoted_param("text\\css"));
    assert!(is_valid_quoted_param("font/woff2"));
    assert_eq!(normalize_route_path(""), Err(EarlyHintsError::InvalidPath));
    assert_eq!(
        normalize_route_path("no-slash"),
        Err(EarlyHintsError::InvalidPath)
    );
    assert_eq!(
        normalize_route_path("/bad\npath"),
        Err(EarlyHintsError::InvalidPath)
    );
    assert_eq!(normalize_route_path("/").unwrap(), "/");
    assert_eq!(normalize_route_path("///").unwrap(), "/");
    assert_eq!(normalize_route_path("/docs/").unwrap(), "/docs");
    assert!(!contains_ascii_ignore_case(b"abc", b""));
    assert!(!contains_ascii_ignore_case(b"ab", b"abc"));
    assert!(contains_ascii_ignore_case(b"TEXT/HTML;q=0.9", b"text/html"));
    assert!(!contains_ascii_ignore_case(b"text/plain", b"text/html"));
    assert!(!contains_ascii_ignore_case(b"txxx/html", b"text/html"));
}

#[test]
fn link_serialization_and_config_validation() {
    let full_link: EarlyHintLink = EarlyHintLink::preload("/img/hero.avif", EarlyHintsAs::Image)
        .with_crossorigin(EarlyHintsCrossOrigin::UseCredentials)
        .with_fetchpriority(EarlyHintsFetchPriority::High)
        .with_nopush(true)
        .with_media_type("image/avif")
        .with_imagesrcset("/img/hero-1x.avif 1x, /img/hero-2x.avif 2x")
        .with_imagesizes("100vw");
    let serialized: String = serialize_link_header(&full_link).unwrap();
    assert_eq!(
        serialized,
        "</img/hero.avif>; rel=preload; as=image; crossorigin=use-credentials; fetchpriority=high; nopush; type=\"image/avif\"; imagesrcset=\"/img/hero-1x.avif 1x, /img/hero-2x.avif 2x\"; imagesizes=\"100vw\""
    );
    let preconnect: EarlyHintLink = EarlyHintLink::preconnect("https://cdn.example.com")
        .with_crossorigin(EarlyHintsCrossOrigin::Anonymous);
    assert_eq!(
        serialize_link_header(&preconnect).unwrap(),
        "<https://cdn.example.com>; rel=preconnect; crossorigin"
    );
    let module: EarlyHintLink =
        EarlyHintLink::modulepreload("/app.mjs").with_fetchpriority(EarlyHintsFetchPriority::Low);
    assert_eq!(
        serialize_link_header(&module).unwrap(),
        "</app.mjs>; rel=modulepreload; fetchpriority=low"
    );
    let dns: EarlyHintLink = EarlyHintLink::dns_prefetch("https://fonts.example.com")
        .with_fetchpriority(EarlyHintsFetchPriority::Auto);
    assert_eq!(
        serialize_link_header(&dns).unwrap(),
        "<https://fonts.example.com>; rel=dns-prefetch; fetchpriority=auto"
    );
    assert_eq!(
        serialize_link_header(&EarlyHintLink::preconnect("/bad\nuri")),
        Err(EarlyHintsError::InvalidUri)
    );
    assert_eq!(
        serialize_link_header(&EarlyHintLink::preconnect("/ok").with_media_type("bad\"type")),
        Err(EarlyHintsError::InvalidParameter)
    );
    assert_eq!(
        serialize_link_header(&EarlyHintLink::preconnect("/ok").with_imagesrcset("bad\\src")),
        Err(EarlyHintsError::InvalidParameter)
    );
    assert_eq!(
        serialize_link_header(&EarlyHintLink::preconnect("/ok").with_imagesizes("bad\r\nsize")),
        Err(EarlyHintsError::InvalidParameter)
    );
    assert!(
        EarlyHintsPlugin::compile(EarlyHintsConfig::default().with_max_links_per_rule(0)).is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default().with_exact_rule(EarlyHintsRule::for_path("invalid"))
        )
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default().with_exact_rule(EarlyHintsRule::for_path("/empty"))
        )
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default()
                .with_max_links_per_rule(1)
                .with_exact_rule(
                    EarlyHintsRule::for_path("/too-many")
                        .with_link(EarlyHintLink::preconnect("https://a.example"))
                        .with_link(EarlyHintLink::preconnect("https://b.example")),
                )
        )
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default()
                .with_exact_rule(
                    EarlyHintsRule::for_path("/dup")
                        .with_link(EarlyHintLink::preconnect("https://a.example")),
                )
                .with_exact_rule(
                    EarlyHintsRule::for_path("/dup/")
                        .with_link(EarlyHintLink::preconnect("https://b.example")),
                )
        )
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default().with_prefix_rule(EarlyHintsRule::for_path("bad"))
        )
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(EarlyHintsConfig::default().with_prefix_rule(
            EarlyHintsRule::for_path("/p").with_link(EarlyHintLink::preconnect(""))
        ))
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(
            EarlyHintsConfig::default()
                .with_prefix_rule(
                    EarlyHintsRule::for_path("/p")
                        .with_link(EarlyHintLink::preconnect("https://a.example")),
                )
                .with_prefix_rule(
                    EarlyHintsRule::for_path("/p/")
                        .with_link(EarlyHintLink::preconnect("https://b.example")),
                )
        )
        .is_err()
    );
}

#[test]
fn route_matching_prefix_trie_and_gating_matrix() {
    let config: EarlyHintsConfig = EarlyHintsConfig::default()
        .with_exact_rule(
            EarlyHintsRule::for_path("/")
                .with_link(EarlyHintLink::preload("/root.css", EarlyHintsAs::Style)),
        )
        .with_prefix_rule(
            EarlyHintsRule::for_path("/docs")
                .with_link(EarlyHintLink::preload("/docs.css", EarlyHintsAs::Style)),
        )
        .with_prefix_rule(
            EarlyHintsRule::for_path("/docs/api")
                .with_link(EarlyHintLink::modulepreload("/api.mjs")),
        )
        .with_prefix_rule(
            EarlyHintsRule::for_path("/deep/nested/route")
                .with_link(EarlyHintLink::preload("/deep.css", EarlyHintsAs::Style)),
        )
        .with_prefix_rule(
            EarlyHintsRule::for_path("/")
                .with_link(EarlyHintLink::dns_prefetch("https://fallback.example")),
        )
        .with_allow_head(false)
        .with_allow_wildcard_accept(true)
        .with_bot_token("CustomBot")
        .with_inject_response_link(true);
    let engine: EarlyHintsEngine = EarlyHintsPlugin::compile(config).unwrap();
    assert_eq!(
        engine.wire_103_for_path("/").unwrap(),
        b"HTTP/1.1 103 Early Hints\r\nLink: </root.css>; rel=preload; as=style\r\n\r\n"
    );
    assert_eq!(
        engine.wire_103_for_path("///").unwrap(),
        b"HTTP/1.1 103 Early Hints\r\nLink: </root.css>; rel=preload; as=style\r\n\r\n"
    );
    assert_eq!(
        engine.link_headers_for_path("/docs/guide").unwrap(),
        &["</docs.css>; rel=preload; as=style".to_owned()]
    );
    assert_eq!(
        engine.link_headers_for_path("/docs/api/v1").unwrap(),
        &["</api.mjs>; rel=modulepreload".to_owned()]
    );
    assert_eq!(
        engine
            .link_headers_for_path("/deep/nested/route/item")
            .unwrap(),
        &["</deep.css>; rel=preload; as=style".to_owned()]
    );
    assert_eq!(
        engine.link_headers_for_path("/docs//nested").unwrap(),
        &["</docs.css>; rel=preload; as=style".to_owned()]
    );
    assert_eq!(
        engine.link_headers_for_path("/docs-other").unwrap(),
        &["<https://fallback.example>; rel=dns-prefetch".to_owned()]
    );
    assert!(engine.wire_103_for_path("relative").is_none());
    assert!(engine.link_headers_for_path("relative").is_none());
    let no_prefix_engine: EarlyHintsEngine = EarlyHintsPlugin::compile(
        EarlyHintsConfig::default()
            .with_exact_rule(
                EarlyHintsRule::for_path("/only")
                    .with_link(EarlyHintLink::preconnect("https://only.example")),
            )
            .with_require_html_accept(false)
            .with_require_document_dest(false)
            .with_skip_xhr(false)
            .with_skip_bots(false),
    )
    .unwrap();
    assert!(no_prefix_engine.wire_103_for_path("/miss").is_none());
    let mut ctx_miss: Context = make_request_ctx(Method::Get, HttpVersion::Http1_1, "/miss", &[]);
    assert_eq!(
        no_prefix_engine.evaluate(&mut ctx_miss),
        EarlyHintsOutcome::SkippedRoute
    );
    let mut ctx_head_ok: Context =
        make_request_ctx(Method::Head, HttpVersion::Http1_1, "/only", &[]);
    assert_eq!(
        no_prefix_engine.evaluate(&mut ctx_head_ok),
        EarlyHintsOutcome::Emitted
    );
    let mut ctx_post: Context = make_request_ctx(Method::Post, HttpVersion::Http1_1, "/", &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_post),
        EarlyHintsOutcome::SkippedMethod
    );
    let mut ctx_head_no: Context = make_request_ctx(Method::Head, HttpVersion::Http1_1, "/", &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_head_no),
        EarlyHintsOutcome::SkippedMethod
    );
    let mut ctx_h10: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_0,
        "/",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_h10),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_no_accept: Context = make_request_ctx(Method::Get, HttpVersion::Http1_1, "/", &[]);
    assert_eq!(
        engine.evaluate(&mut ctx_no_accept),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_json: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(ACCEPT, "application/json")],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_json),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_fetch_dest: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(ACCEPT, "*/*"), (SEC_FETCH_DEST_HEADER, "empty")],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_fetch_dest),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_xhr: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[
            (ACCEPT, "text/html"),
            (SEC_FETCH_DEST_HEADER, "document"),
            (X_REQUESTED_WITH_HEADER, "XMLHttpRequest"),
        ],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_xhr),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_bot: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[
            (ACCEPT, "text/html"),
            (X_REQUESTED_WITH_HEADER, "Fetch"),
            (USER_AGENT, "MyCustomBot/2.0"),
        ],
    );
    assert_eq!(
        engine.evaluate(&mut ctx_bot),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut ctx_ok: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[
            (ACCEPT, "*/*"),
            (SEC_FETCH_DEST_HEADER, "document"),
            (USER_AGENT, "Mozilla/5.0"),
        ],
    );
    assert_eq!(engine.evaluate(&mut ctx_ok), EarlyHintsOutcome::Emitted);
    assert_eq!(
        engine.evaluate(&mut ctx_ok),
        EarlyHintsOutcome::SkippedFilter
    );
    ctx_ok.get_mut_response().set_status_code(200);
    assert!(engine.handle_response(&mut ctx_ok));
    assert_eq!(
        ctx_ok
            .get_response()
            .try_get_header_front(LINK_HEADER)
            .as_deref(),
        Some("</root.css>; rel=preload; as=style")
    );
    let mut ctx_404: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/docs/guide",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(engine.evaluate(&mut ctx_404), EarlyHintsOutcome::Emitted);
    ctx_404.get_mut_response().set_status_code(404);
    assert!(!engine.handle_response(&mut ctx_404));
    let mut ctx_unmatched_resp: Context = Context::default();
    ctx_unmatched_resp.get_mut_response().set_status_code(200);
    assert!(!engine.handle_response(&mut ctx_unmatched_resp));
    assert!(!no_prefix_engine.handle_response(&mut ctx_ok));
    let snap: EarlyHintsMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_emitted(), 2);
    assert_eq!(snap.get_skipped_method(), 2);
    assert_eq!(snap.get_skipped_route(), 0);
    assert_eq!(snap.get_skipped_filter(), 7);
    assert_eq!(snap.get_links_total(), 2);
    assert_eq!(snap.get_response_links_injected(), 1);
    let prefix_only_root: EarlyHintsEngine =
        EarlyHintsPlugin::compile(EarlyHintsConfig::default().with_prefix_rule(
            EarlyHintsRule::for_path("/").with_link(EarlyHintLink::preconnect("https://r.example")),
        ))
        .unwrap();
    assert!(prefix_only_root.wire_103_for_path("/").is_some());
    assert!(engine.wire_103_for_path("").is_none());
    assert!(engine.wire_103_for_path("/docs/").is_some());
    assert!(engine.wire_103_for_path("/docs//nested").is_some());
    assert!(
        EarlyHintsPlugin::compile(EarlyHintsConfig::default().with_exact_rule(
            EarlyHintsRule::for_path("/long").with_link(EarlyHintLink::preload(
                "/assets/long-simd-check\r\n/app.css",
                EarlyHintsAs::Style,
            )),
        ))
        .is_err()
    );
    assert!(
        EarlyHintsPlugin::compile(EarlyHintsConfig::default().with_exact_rule(
            EarlyHintsRule::for_path("/long-del").with_link(EarlyHintLink::preload(
                "/assets/long-simd-del\x7f/app.css",
                EarlyHintsAs::Style,
            )),
        ))
        .is_err()
    );
    let strict_accept: EarlyHintsEngine = EarlyHintsPlugin::compile(
        EarlyHintsConfig::default()
            .with_allow_wildcard_accept(false)
            .with_exact_rule(
                EarlyHintsRule::for_path("/strict")
                    .with_link(EarlyHintLink::preload("/s.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut ctx_wildcard_denied: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/strict",
        &[(ACCEPT, "*/*")],
    );
    assert_eq!(
        strict_accept.evaluate(&mut ctx_wildcard_denied),
        EarlyHintsOutcome::SkippedFilter
    );
}

#[tokio::test]
async fn wire_103_emission_monitor_and_hooks_lifecycle() {
    let (mut stream_uninit, _client_uninit): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_uninit: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/",
        &[(ACCEPT, "text/html")],
    );
    assert!(EarlyHintsPlugin::engine().is_none());
    assert_eq!(EarlyHintsPlugin::metrics().get_emitted(), 0);
    assert_eq!(
        EarlyHintsRequestHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    assert_eq!(
        EarlyHintsResponseHook::try_handle_sync(&mut stream_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: EarlyHintsRequestHook =
        EarlyHintsRequestHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut stream_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    let resp_hook_u: EarlyHintsResponseHook =
        EarlyHintsResponseHook::new(&mut stream_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u
            .handle(&mut stream_uninit, &mut ctx_uninit)
            .await,
        Status::Continue
    );
    let monitor_engine: EarlyHintsEngine = EarlyHintsPlugin::compile(
        EarlyHintsConfig::default()
            .with_mode(EarlyHintsMode::Monitor)
            .with_inject_response_link(true)
            .with_exact_rule(
                EarlyHintsRule::for_path("/mon")
                    .with_link(EarlyHintLink::preload("/mon.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let (mut mon_stream, _mon_client): (Stream, TcpStream) = make_stream_pair().await;
    let mut mon_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/mon",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        monitor_engine
            .handle_request(&mut mon_stream, &mut mon_ctx)
            .await,
        EarlyHintsOutcome::Emitted
    );
    mon_ctx.get_mut_response().set_status_code(200);
    assert!(!monitor_engine.handle_response(&mut mon_ctx));
    let global_cfg: EarlyHintsConfig = EarlyHintsConfig::default()
        .with_inject_response_link(true)
        .with_exact_rule(
            EarlyHintsRule::for_path("/home")
                .with_link(EarlyHintLink::preload("/app.css", EarlyHintsAs::Style))
                .with_link(EarlyHintLink::preconnect("https://cdn.example.com")),
        );
    let invalid_global_cfg: EarlyHintsConfig = EarlyHintsConfig::default().with_exact_rule(
        EarlyHintsRule::for_path("invalid-no-slash")
            .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
    );
    assert!(EarlyHintsPlugin::init(invalid_global_cfg).is_err());
    let installed: EarlyHintsEngine = EarlyHintsPlugin::init(global_cfg.clone()).unwrap();
    assert_eq!(
        EarlyHintsPlugin::init(global_cfg).err(),
        Some(EarlyHintsError::AlreadyInitialized)
    );
    assert!(EarlyHintsPlugin::engine().is_some());
    let (mut stream_h1, mut client_h1): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h1: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/home",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        EarlyHintsRequestHook::try_handle_sync(&mut stream_h1, &mut ctx_h1),
        None
    );
    let req_hook: EarlyHintsRequestHook =
        EarlyHintsRequestHook::new(&mut stream_h1, &mut ctx_h1).await;
    assert_eq!(
        req_hook.handle(&mut stream_h1, &mut ctx_h1).await,
        Status::Continue
    );
    let expected_wire: &[u8] =
        b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload; as=style\r\nLink: <https://cdn.example.com>; rel=preconnect\r\n\r\n";
    let mut buf: Vec<u8> = vec![0u8; expected_wire.len()];
    let read_res: io::Result<usize> = client_h1.read_exact(&mut buf).await;
    assert!(read_res.is_ok());
    assert_eq!(buf.as_slice(), expected_wire);
    ctx_h1.get_mut_response().set_status_code(200);
    assert_eq!(
        EarlyHintsResponseHook::try_handle_sync(&mut stream_h1, &mut ctx_h1),
        Some(Status::Continue)
    );
    let resp_hook: EarlyHintsResponseHook =
        EarlyHintsResponseHook::new(&mut stream_h1, &mut ctx_h1).await;
    assert_eq!(
        resp_hook.handle(&mut stream_h1, &mut ctx_h1).await,
        Status::Continue
    );
    let (mut stream_h2, _client_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/home",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        EarlyHintsRequestHook::try_handle_sync(&mut stream_h2, &mut ctx_h2),
        Some(Status::Continue)
    );
    let mut miss_g: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/no-match",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        EarlyHintsRequestHook::try_handle_sync(&mut stream_h1, &mut miss_g),
        Some(Status::Continue)
    );
    let mut direct_g: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/home",
        &[(ACCEPT, "text/html")],
    );
    let hook_g: EarlyHintsRequestHook =
        EarlyHintsRequestHook::new(&mut stream_h1, &mut direct_g).await;
    assert_eq!(
        hook_g.handle(&mut stream_h1, &mut direct_g).await,
        Status::Continue
    );
    let mut g_buf: Vec<u8> = vec![0u8; expected_wire.len()];
    assert!(client_h1.read_exact(&mut g_buf).await.is_ok());
    assert_eq!(g_buf.as_slice(), expected_wire);
    let mut ctx_h3: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http3,
        "/home",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        installed.handle_request(&mut stream_h2, &mut ctx_h3).await,
        EarlyHintsOutcome::Emitted
    );
    let mut ctx_unmatched: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/unmatched",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        installed
            .handle_request(&mut stream_h2, &mut ctx_unmatched)
            .await,
        EarlyHintsOutcome::SkippedRoute
    );
    assert!(!monitor_engine.needs_async_wire_send(&ctx_h1));
    assert!(installed.needs_async_wire_send(&ctx_h1));
    assert!(!installed.needs_async_wire_send(&ctx_h2));
    let snap: EarlyHintsMetricsSnapshot = EarlyHintsPlugin::metrics();
    assert_eq!(snap.get_emitted(), 4);
    assert_eq!(snap.get_skipped_route(), 2);
    assert_eq!(snap.get_links_total(), 8);
    assert_eq!(snap.get_response_links_injected(), 2);
}

#[test]
fn concurrent_striped_telemetry_is_exact() {
    let engine: EarlyHintsEngine = EarlyHintsPlugin::compile(
        EarlyHintsConfig::default().with_exact_rule(
            EarlyHintsRule::for_path("/c")
                .with_link(EarlyHintLink::preload("/c.css", EarlyHintsAs::Style)),
        ),
    )
    .unwrap();
    scope(|s: &Scope<'_, '_>| {
        let mut handles: Vec<ScopedJoinHandle<'_, ()>> = Vec::new();
        for _ in 0..4 {
            let eng: EarlyHintsEngine = engine.clone();
            handles.push(s.spawn(move || {
                for _ in 0..64 {
                    let mut ctx: Context = make_request_ctx(
                        Method::Get,
                        HttpVersion::Http1_1,
                        "/c",
                        &[(ACCEPT, "text/html")],
                    );
                    assert_eq!(eng.evaluate(&mut ctx), EarlyHintsOutcome::Emitted);
                }
            }));
        }
        for handle in handles {
            handle.join().unwrap();
        }
    });
    let snap: EarlyHintsMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_emitted(), 256);
    assert_eq!(snap.get_links_total(), 256);
}

#[tokio::test]
async fn wave9_simd_long_headers_and_hook_paths() {
    let engine: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_allow_wildcard_accept(true)
            .with_inject_response_link(true)
            .with_exact_rule(
                EarlyHintsRule::for_path("/a")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            )
            .with_exact_rule(
                EarlyHintsRule::for_path("/b")
                    .with_link(EarlyHintLink::preload("/b.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();

    let mut reuse_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[
            (ACCEPT, "text/html"),
            (
                USER_AGENT,
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36",
            ),
        ],
    );
    assert_eq!(engine.evaluate(&mut reuse_ctx), EarlyHintsOutcome::Emitted);
    reuse_ctx.get_mut_request().set_path("/b".to_owned());
    assert_eq!(engine.evaluate(&mut reuse_ctx), EarlyHintsOutcome::Emitted);

    let mut short_ua_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[(ACCEPT, "text/html"), (USER_AGENT, "x")],
    );
    assert_eq!(
        engine.evaluate(&mut short_ua_ctx),
        EarlyHintsOutcome::Emitted
    );

    let mut tail_bot_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[
            (ACCEPT, "text/html"),
            (
                USER_AGENT,
                "0123456789abcdef0123456789abcdef0123456789abcBOT",
            ),
        ],
    );
    assert_eq!(
        engine.evaluate(&mut tail_bot_ctx),
        EarlyHintsOutcome::SkippedFilter
    );

    let mut chunk_bot_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[
            (ACCEPT, "text/html"),
            (USER_AGENT, "012345BOT0123456789abcdef0123456789abcdef"),
        ],
    );
    assert_eq!(
        engine.evaluate(&mut chunk_bot_ctx),
        EarlyHintsOutcome::SkippedFilter
    );

    let pad: String = "x".repeat(540);
    let long_accept_html: String = format!("{pad}, text/html");
    let long_accept_wild: String = format!("{pad}, */*");
    let long_accept_miss: String = format!("{pad}, application/json");
    let long_ua_bot: String = format!("{pad}GoogleBot");
    let long_ua_clean: String = format!("{pad}Safari/537.36");

    let mut long_html_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[
            (ACCEPT, long_accept_html.as_str()),
            (USER_AGENT, long_ua_clean.as_str()),
        ],
    );
    assert_eq!(
        engine.evaluate(&mut long_html_ctx),
        EarlyHintsOutcome::Emitted
    );

    let mut long_wild_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[(ACCEPT, long_accept_wild.as_str())],
    );
    assert_eq!(
        engine.evaluate(&mut long_wild_ctx),
        EarlyHintsOutcome::Emitted
    );

    let strict_engine: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_allow_wildcard_accept(false)
            .with_exact_rule(
                EarlyHintsRule::for_path("/a")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut long_wild_strict_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[(ACCEPT, long_accept_wild.as_str())],
    );
    assert_eq!(
        strict_engine.evaluate(&mut long_wild_strict_ctx),
        EarlyHintsOutcome::SkippedFilter
    );

    let mut long_miss_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[(ACCEPT, long_accept_miss.as_str())],
    );
    assert_eq!(
        engine.evaluate(&mut long_miss_ctx),
        EarlyHintsOutcome::SkippedFilter
    );

    let mut long_bot_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/a",
        &[(ACCEPT, "text/html"), (USER_AGENT, long_ua_bot.as_str())],
    );
    assert_eq!(
        engine.evaluate(&mut long_bot_ctx),
        EarlyHintsOutcome::SkippedFilter
    );

    let (mut stream_a, mut client_a): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_direct: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http1_1,
        "/a",
        &[(ACCEPT, "text/html")],
    );
    assert_eq!(
        engine.handle_request(&mut stream_a, &mut ctx_direct).await,
        EarlyHintsOutcome::Emitted
    );
    let mut wire_buf: [u8; 256] = [0u8; 256];
    let n_wire: usize = client_a.read(&mut wire_buf).await.unwrap();
    assert!(wire_buf[..n_wire].starts_with(b"HTTP/1.1 103 Early Hints\r\n"));

    let mut wide_eh_cfg: EarlyHintsConfig = EarlyHintsConfig::default();
    for i in 0..10usize {
        wide_eh_cfg = wide_eh_cfg.with_prefix_rule(
            EarlyHintsRule::for_path(format!("/seg{i}"))
                .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
        );
    }
    let wide_eh_engine: EarlyHintsEngine = EarlyHintsEngine::compile(wide_eh_cfg).unwrap();
    let mut wide_eh_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/seg9/page",
        &[(ACCEPT, "application/xhtml+xml, text/html;q=0.9")],
    );
    assert_eq!(
        wide_eh_engine.evaluate(&mut wide_eh_ctx),
        EarlyHintsOutcome::Emitted
    );
    let mut med_tail_hit_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/seg9/page",
        &[(ACCEPT, "image/png, audio/mp3, video/mp4, text/html")],
    );
    assert_eq!(
        wide_eh_engine.evaluate(&mut med_tail_hit_ctx),
        EarlyHintsOutcome::Emitted
    );
    let mut med_miss_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/seg9/page",
        &[(ACCEPT, "application/octet-stream, image/png")],
    );
    assert_eq!(
        wide_eh_engine.evaluate(&mut med_miss_ctx),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut teddy_fp_ctx: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/seg9/page",
        &[
            (ACCEPT, "text/html"),
            (USER_AGENT, "Mozilla/5.0 (Macintosh) bold-crane-spin sp"),
        ],
    );
    assert_eq!(
        wide_eh_engine.evaluate(&mut teddy_fp_ctx),
        EarlyHintsOutcome::Emitted
    );

    #[cfg(target_arch = "aarch64")]
    assert!(compile_bot_teddy(&[]).is_none());

    let short_tok_engine: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_bot_token("z")
            .with_exact_rule(
                EarlyHintsRule::for_path("/b")
                    .with_link(EarlyHintLink::preload("/b.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut st_hit: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/b",
        &[(ACCEPT, "text/html"), (USER_AGENT, "MyZBot/1.0")],
    );
    assert_eq!(
        short_tok_engine.evaluate(&mut st_hit),
        EarlyHintsOutcome::SkippedFilter
    );
    let mut st_miss: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/b",
        &[(ACCEPT, "text/html"), (USER_AGENT, "CleanBrowser/1.0")],
    );
    assert_eq!(
        short_tok_engine.evaluate(&mut st_miss),
        EarlyHintsOutcome::Emitted
    );
}

#[test]
fn early_hints_wave14_large_maps_and_gating_flags_coverage() {
    let mut ctx: Context = make_request_ctx(Method::Get, HttpVersion::Http2, "/open", &[]);
    for i in 0..24usize {
        ctx.get_mut_attributes()
            .insert(format!("pad-{i}"), Arc::new(i));
    }
    assert!(find_attr_ref(&ctx, ATTR_MAP_KEY_EMITTED).is_none());
    set_attr_reusing_slot(&mut ctx, ATTR_MAP_KEY_EMITTED, Arc::new(1u64));
    assert!(find_attr_ref(&ctx, ATTR_MAP_KEY_EMITTED).is_some());
    set_attr_reusing_slot(&mut ctx, ATTR_MAP_KEY_EMITTED, Arc::new(2u64));
    assert_eq!(
        find_attr_ref(&ctx, ATTR_MAP_KEY_EMITTED)
            .and_then(|a: &ArcAnySendSync| a.downcast_ref::<u64>())
            .copied(),
        Some(2u64)
    );

    let empty_hdrs: RequestHeaders = RequestHeaders::default();
    let empty_gating: GatingHeaders<'_> = extract_gating_headers(&empty_hdrs);
    assert!(empty_gating.accept.is_none());
    assert!(empty_gating.dest.is_none());
    assert!(empty_gating.xhr.is_none());
    assert!(empty_gating.ua.is_none());

    let mut big_hdrs: RequestHeaders = RequestHeaders::default();
    for i in 0..24usize {
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(format!("v{i}"));
        big_hdrs.insert(format!("x-pad-{i}"), q);
    }
    let mut acc_q: VecDeque<String> = VecDeque::new();
    acc_q.push_back("text/html".to_owned());
    big_hdrs.insert(ACCEPT.to_owned(), acc_q);
    let mut dest_q: VecDeque<String> = VecDeque::new();
    dest_q.push_back("document".to_owned());
    big_hdrs.insert(SEC_FETCH_DEST_HEADER.to_owned(), dest_q);
    let mut xhr_q: VecDeque<String> = VecDeque::new();
    xhr_q.push_back("XMLHttpRequest".to_owned());
    big_hdrs.insert(X_REQUESTED_WITH_HEADER.to_owned(), xhr_q);
    let mut ua_q: VecDeque<String> = VecDeque::new();
    ua_q.push_back("Mozilla/5.0".to_owned());
    big_hdrs.insert(USER_AGENT.to_owned(), ua_q);
    let big_gating: GatingHeaders<'_> = extract_gating_headers(&big_hdrs);
    assert!(big_gating.accept.is_some());
    assert!(big_gating.dest.is_some());
    assert!(big_gating.xhr.is_some());
    assert!(big_gating.ua.is_some());

    let no_gate_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_require_html_accept(false)
            .with_require_document_dest(false)
            .with_skip_xhr(false)
            .with_skip_bots(false)
            .with_exact_rule(
                EarlyHintsRule::for_path("/open")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut ctx_open: Context = make_request_ctx(Method::Get, HttpVersion::Http2, "/open", &[]);
    assert_eq!(
        no_gate_eng.evaluate(&mut ctx_open),
        EarlyHintsOutcome::Emitted
    );

    let dest_only_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_require_html_accept(false)
            .with_require_document_dest(true)
            .with_skip_xhr(false)
            .with_skip_bots(false)
            .with_exact_rule(
                EarlyHintsRule::for_path("/open")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut ctx_dest: Context = make_request_ctx(
        Method::Get,
        HttpVersion::Http2,
        "/open",
        &[(SEC_FETCH_DEST_HEADER, "document")],
    );
    assert_eq!(
        dest_only_eng.evaluate(&mut ctx_dest),
        EarlyHintsOutcome::Emitted
    );

    let xhr_only_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_require_html_accept(false)
            .with_require_document_dest(false)
            .with_skip_xhr(true)
            .with_skip_bots(false)
            .with_exact_rule(
                EarlyHintsRule::for_path("/open")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut ctx_xhr: Context = make_request_ctx(Method::Get, HttpVersion::Http2, "/open", &[]);
    assert_eq!(
        xhr_only_eng.evaluate(&mut ctx_xhr),
        EarlyHintsOutcome::Emitted
    );

    let bot_only_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_require_html_accept(false)
            .with_require_document_dest(false)
            .with_skip_xhr(false)
            .with_skip_bots(true)
            .with_exact_rule(
                EarlyHintsRule::for_path("/open")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    let mut ctx_bot: Context = make_request_ctx(Method::Get, HttpVersion::Http2, "/open", &[]);
    assert_eq!(
        bot_only_eng.evaluate(&mut ctx_bot),
        EarlyHintsOutcome::Emitted
    );

    let mut small_attr_ctx: Context =
        make_request_ctx(Method::Get, HttpVersion::Http2, "/open", &[]);
    small_attr_ctx
        .get_mut_attributes()
        .insert("other".to_owned(), Arc::new(1usize));
    assert!(find_attr_ref(&small_attr_ctx, ATTR_MAP_KEY_EMITTED).is_none());

    let mut small_hdrs: RequestHeaders = RequestHeaders::default();
    let mut other_q: VecDeque<String> = VecDeque::new();
    other_q.push_back("val".to_owned());
    small_hdrs.insert("x-unrelated".to_owned(), other_q.clone());
    small_hdrs.insert("cookie".to_owned(), other_q.clone());
    small_hdrs.insert("connection".to_owned(), other_q.clone());
    small_hdrs.insert("sec-fetch-site".to_owned(), other_q.clone());
    small_hdrs.insert("x-other-header-x".to_owned(), other_q);
    let sg: GatingHeaders<'_> = extract_gating_headers(&small_hdrs);
    assert!(sg.ua.is_none());

    let mut bad_dest_q: VecDeque<String> = VecDeque::new();
    bad_dest_q.push_back("manifest".to_owned());
    assert!(!is_document_fetch_dest_values(Some(&bad_dest_q)));
    let mut bad_xhr_q1: VecDeque<String> = VecDeque::new();
    bad_xhr_q1.push_back("xxxxxxxxxxxxxx".to_owned());
    assert!(!is_xhr_values(Some(&bad_xhr_q1)));
    let mut bad_xhr_q2: VecDeque<String> = VecDeque::new();
    bad_xhr_q2.push_back("xmlhttprxxxxxx".to_owned());
    assert!(!is_xhr_values(Some(&bad_xhr_q2)));

    let mut pw_ctx: Context = Context::default();
    assert!(take_pending_wire_rule(&mut pw_ctx).is_none());
    stash_pending_wire_rule(&mut pw_ctx, 3);
    assert_eq!(take_pending_wire_rule(&mut pw_ctx), Some(3));
    assert!(take_pending_wire_rule(&mut pw_ctx).is_none());
    stash_pending_wire_rule(&mut pw_ctx, 5);
    assert_eq!(take_pending_wire_rule(&mut pw_ctx), Some(5));
    let pw_shared: ArcAnySendSync = Arc::clone(
        pw_ctx
            .get_attributes()
            .get(ATTR_MAP_KEY_PENDING_WIRE)
            .unwrap(),
    );
    assert!(take_pending_wire_rule(&mut pw_ctx).is_none());
    stash_pending_wire_rule(&mut pw_ctx, 7);
    assert_eq!(take_pending_wire_rule(&mut pw_ctx), Some(7));
    drop(pw_shared);
    let _: Option<ArcAnySendSync> = pw_ctx
        .get_mut_attributes()
        .insert(ATTR_MAP_KEY_PENDING_WIRE.to_owned(), Arc::new(99u8));
    assert!(take_pending_wire_rule(&mut pw_ctx).is_none());
    stash_pending_wire_rule(&mut pw_ctx, 8);
    assert_eq!(take_pending_wire_rule(&mut pw_ctx), Some(8));
    let mut pw_other_ctx: Context = Context::default();
    pw_other_ctx.set_attribute("other_k", 1u8);
    assert!(take_pending_wire_rule(&mut pw_other_ctx).is_none());
    stash_pending_wire_rule(&mut pw_other_ctx, 1);
    assert_eq!(take_pending_wire_rule(&mut pw_other_ctx), Some(1));
    let mut pw_large: Context = Context::default();
    for i in 0..20usize {
        pw_large.set_attribute(format!("lk_{i}"), i);
    }
    assert!(take_pending_wire_rule(&mut pw_large).is_none());
    stash_pending_wire_rule(&mut pw_large, 2);
    assert_eq!(take_pending_wire_rule(&mut pw_large), Some(2));

    let link_vals: Vec<String> = vec!["</a.css>; rel=preload; as=style".to_owned()];
    let mut resp_small_hdrs: ResponseHeaders = ResponseHeaders::default();
    resp_small_hdrs.insert("x-a".to_owned(), VecDeque::from(["1".to_owned()]));
    append_response_links_batch(&mut resp_small_hdrs, &link_vals);
    append_response_links_batch(&mut resp_small_hdrs, &link_vals);
    assert_eq!(resp_small_hdrs.get(LINK_HEADER).unwrap().len(), 2);
    let mut resp_large_hdrs: ResponseHeaders = ResponseHeaders::default();
    for i in 0..20usize {
        resp_large_hdrs.insert(format!("x-h-{i}"), VecDeque::from(["1".to_owned()]));
    }
    append_response_links_batch(&mut resp_large_hdrs, &link_vals);
    append_response_links_batch(&mut resp_large_hdrs, &link_vals);
    assert_eq!(resp_large_hdrs.get(LINK_HEADER).unwrap().len(), 2);

    let dup_root_res: Result<EarlyHintsEngine, EarlyHintsError> = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_exact_rule(
                EarlyHintsRule::for_path("/")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            )
            .with_exact_rule(
                EarlyHintsRule::for_path("/")
                    .with_link(EarlyHintLink::preload("/b.css", EarlyHintsAs::Style)),
            ),
    );
    assert!(matches!(dup_root_res, Err(EarlyHintsError::DuplicateRoute)));

    let mut big_exact_cfg: EarlyHintsConfig = EarlyHintsConfig::default();
    for i in 0..10usize {
        big_exact_cfg = big_exact_cfg.with_exact_rule(
            EarlyHintsRule::for_path(format!("/r{i:02}"))
                .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
        );
    }
    let big_exact_eng: EarlyHintsEngine = EarlyHintsEngine::compile(big_exact_cfg).unwrap();
    assert!(big_exact_eng.match_route("/r00").is_some());
    assert!(big_exact_eng.match_route("/r99").is_none());

    let small_miss_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default()
            .with_exact_rule(
                EarlyHintsRule::for_path("/abcd")
                    .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
            )
            .with_prefix_rule(
                EarlyHintsRule::for_path("/blog")
                    .with_link(EarlyHintLink::preload("/b.css", EarlyHintsAs::Style)),
            ),
    )
    .unwrap();
    assert!(small_miss_eng.match_route("/abce").is_none());
    assert!(small_miss_eng.match_route("/").is_none());
    assert!(small_miss_eng.match_route("/zzz").is_none());
    assert!(small_miss_eng.match_route("/blog/post").is_some());

    let root_pref_eng: EarlyHintsEngine = EarlyHintsEngine::compile(
        EarlyHintsConfig::default().with_prefix_rule(
            EarlyHintsRule::for_path("/")
                .with_link(EarlyHintLink::preload("/a.css", EarlyHintsAs::Style)),
        ),
    )
    .unwrap();
    assert!(root_pref_eng.match_route("/anything").is_some());
    assert!(root_pref_eng.match_route("x").is_none());
}
