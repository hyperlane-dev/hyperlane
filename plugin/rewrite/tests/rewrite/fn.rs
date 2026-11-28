use super::*;

#[derive(Clone, Copy, Default)]
struct PathEchoRoute;

impl ServerHook for PathEchoRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let orig: String = ctx
            .try_get_attribute::<String, _>(ATTR_ORIGINAL_PATH)
            .unwrap_or_else(|| "none".to_owned());
        let body: String = format!("path={}|orig={orig}", ctx.get_request().get_path());
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_body(body.into_bytes());
        let wire: ResponseData = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

async fn start_server(server: &mut Server) -> Result<(ServerControlHook, u16), String> {
    let listener: TcpListener =
        TcpListener::bind(("127.0.0.1", 0)).map_err(|e: io::Error| format!("bind failed: {e}"))?;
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
    assert!(CompiledRewrite::compile(bad_cfg).is_err());
    let unsafe_cfg: RewriteConfig = RewriteConfig::default().with_exact_redirect(
        "/a",
        "/b\r\nX-Injected: 1",
        RedirectStatus::Found302,
    );
    assert!(CompiledRewrite::compile(unsafe_cfg).is_err());
}

#[tokio::test]
async fn test_rewrite_end_to_end_hyperlane_server() -> Result<(), String> {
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
        .route::<PathEchoRoute>("/v2/items");
    let (ctrl, port): (ServerControlHook, u16) = start_server(&mut server).await?;
    let redir: String = send_raw(
        port,
        "GET /legacy?a=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .await?;
    let rewritten: String = send_raw(
        port,
        "GET //v1/items/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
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
    assert!(rewritten.starts_with("HTTP/1.1 200 OK"), "got: {rewritten}");
    assert!(
        rewritten.ends_with("path=/v2/items|orig=//v1/items/"),
        "got: {rewritten}"
    );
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
