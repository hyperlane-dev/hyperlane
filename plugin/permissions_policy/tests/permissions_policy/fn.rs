use super::*;

#[derive(Clone, Copy, Default)]
struct EchoRoute;

impl ServerHook for EchoRoute {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, _: &mut Stream, ctx: &mut Context) -> Status {
        ctx.get_mut_response()
            .set_status_code(HttpStatus::Ok.code())
            .set_header(CONTENT_TYPE, "text/plain; charset=utf-8")
            .set_body(b"ok");
        Status::Continue
    }
}

#[derive(Clone, Copy, Default)]
struct SendResponseHook;

impl ServerHook for SendResponseHook {
    async fn new(_: &mut Stream, _: &mut Context) -> Self {
        Self
    }

    async fn handle(self, stream: &mut Stream, ctx: &mut Context) -> Status {
        let wire: Vec<u8> = ctx.get_mut_response().build();
        let _: Result<(), ResponseError> = stream.try_send(&wire).await;
        Status::Continue
    }
}

fn set_req_header(ctx: &mut Context, key: &str, value: &str) {
    let mut vals: VecDeque<String> = VecDeque::with_capacity(1);
    vals.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = ctx
        .get_mut_request()
        .get_mut_headers()
        .insert(key.to_owned(), vals);
}

fn make_ctx(method: Method, path: &str, version: HttpVersion) -> Context {
    let mut ctx: Context = Context::default();
    ctx.get_mut_request()
        .set_method(method)
        .set_path(path.to_owned())
        .set_version(version);
    ctx
}

async fn make_stream_pair() -> (Stream, TcpStream) {
    let listener: TcpListener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    let client: TcpStream = TcpStream::connect(addr).await.unwrap();
    let (server, _): (TcpStream, SocketAddr) = listener.accept().await.unwrap();
    (Stream::new(server, RequestConfig::default(), false), client)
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

fn run_subprocess_test(exact_name: &str) {
    let exe: PathBuf = env::current_exe().unwrap();
    let output: Output = Command::new(exe)
        .env("PERMISSIONS_POLICY_SUBPROCESS", "1")
        .arg("--exact")
        .arg(exact_name)
        .arg("--nocapture")
        .output()
        .unwrap();
    let stdout: &str = from_utf8(&output.stdout).unwrap_or("");
    let stderr: &str = from_utf8(&output.stderr).unwrap_or("");
    assert!(
        output.status.success(),
        "subprocess {exact_name} failed: stdout={stdout} stderr={stderr}"
    );
    assert!(
        stdout.contains("1 passed"),
        "subprocess {exact_name} did not run 1 test: stdout={stdout}"
    );
}

#[test]
fn test_directives_presets_allowlists_and_validation() {
    assert_eq!(CoopPolicy::UnsafeNone.as_str(), "unsafe-none");
    assert_eq!(
        CoopPolicy::SameOriginAllowPopups.as_str(),
        "same-origin-allow-popups"
    );
    assert_eq!(CoopPolicy::SameOrigin.as_str(), "same-origin");
    assert_eq!(CoepPolicy::UnsafeNone.as_str(), "unsafe-none");
    assert_eq!(CoepPolicy::RequireCorp.as_str(), "require-corp");
    assert_eq!(CoepPolicy::Credentialless.as_str(), "credentialless");
    assert_eq!(CorpPolicy::SameSite.as_str(), "same-site");
    assert_eq!(CorpPolicy::SameOrigin.as_str(), "same-origin");
    assert_eq!(CorpPolicy::CrossOrigin.as_str(), "cross-origin");
    assert_eq!(
        PermissionsPolicyPlugin::format_permissions_policy(&[]).unwrap(),
        ""
    );
    let formatted: String = PermissionsPolicyPlugin::format_permissions_policy(&[
        (PermissionsFeature::Camera, PermissionsAllowlist::None),
        (
            PermissionsFeature::Microphone,
            PermissionsAllowlist::SelfOnly,
        ),
        (PermissionsFeature::Fullscreen, PermissionsAllowlist::Any),
        (
            PermissionsFeature::Payment,
            PermissionsAllowlist::Origins(Vec::new()),
        ),
        (
            PermissionsFeature::Geolocation,
            PermissionsAllowlist::Origins(vec![
                "https://maps.example.com/".to_owned(),
                "http://localhost:8080".to_owned(),
            ]),
        ),
        (
            PermissionsFeature::Usb,
            PermissionsAllowlist::SelfAndOrigins(Vec::new()),
        ),
        (
            PermissionsFeature::Autoplay,
            PermissionsAllowlist::SelfAndOrigins(vec![
                "https://cdn.example.com".to_owned(),
                "https://media.example.com".to_owned(),
            ]),
        ),
        (
            PermissionsFeature::ClipboardRead,
            PermissionsAllowlist::None,
        ),
        (
            PermissionsFeature::ClipboardWrite,
            PermissionsAllowlist::SelfOnly,
        ),
        (
            PermissionsFeature::DisplayCapture,
            PermissionsAllowlist::None,
        ),
        (
            PermissionsFeature::Accelerometer,
            PermissionsAllowlist::None,
        ),
        (PermissionsFeature::Gyroscope, PermissionsAllowlist::None),
        (PermissionsFeature::Magnetometer, PermissionsAllowlist::None),
        (
            PermissionsFeature::BrowsingTopics,
            PermissionsAllowlist::None,
        ),
        (
            PermissionsFeature::InterestCohort,
            PermissionsAllowlist::None,
        ),
        (
            PermissionsFeature::Custom("picture-in-picture2".to_owned()),
            PermissionsAllowlist::SelfOnly,
        ),
        (
            PermissionsFeature::Custom("picture-in-picture2".to_owned()),
            PermissionsAllowlist::Any,
        ),
    ])
    .unwrap();
    assert!(formatted.contains("camera=()"));
    assert!(formatted.contains("microphone=(self)"));
    assert!(formatted.contains("fullscreen=*"));
    assert!(formatted.contains("payment=()"));
    assert!(
        formatted.contains("geolocation=(\"https://maps.example.com\" \"http://localhost:8080\")")
    );
    assert!(formatted.contains("usb=(self)"));
    assert!(
        formatted
            .contains("autoplay=(self \"https://cdn.example.com\" \"https://media.example.com\")")
    );
    assert!(formatted.contains("picture-in-picture2=*"));
    let strict: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::from_preset(PermissionsPolicyPreset::Strict),
    )
    .unwrap();
    assert!(
        strict
            .default_permissions_policy_header()
            .unwrap()
            .contains("fullscreen=()")
    );
    let coi: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::from_preset(PermissionsPolicyPreset::CrossOriginIsolated),
    )
    .unwrap();
    assert!(coi.default_permissions_policy_header().is_some());
    let custom_bundle: PermissionsPolicyBundle = PermissionsPolicyBundle::empty()
        .with_directives([(PermissionsFeature::Camera, PermissionsAllowlist::None)])
        .with_coop(Some(CoopPolicy::UnsafeNone))
        .with_coep(Some(CoepPolicy::Credentialless))
        .with_corp(Some(CorpPolicy::CrossOrigin))
        .with_origin_agent_cluster(true)
        .with_document_policy(Some("force-load-at-top, oversized-images=2.0"));
    let custom_engine: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default().with_default_policy(custom_bundle),
    )
    .unwrap();
    let mut ctx: Context = make_ctx(Method::Get, "/page", HttpVersion::Http1_1);
    custom_engine.handle_response_sync(&mut ctx);
    let resp_headers: &ResponseHeaders = ctx.get_response().get_headers();
    assert_eq!(
        resp_headers
            .get(HEADER_DOCUMENT_POLICY)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("force-load-at-top, oversized-images=2.0")
    );
    assert_eq!(
        resp_headers
            .get(HEADER_ORIGIN_AGENT_CLUSTER)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("?1")
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Custom("".to_owned()),
            PermissionsAllowlist::None
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Custom("Bad_Name".to_owned()),
            PermissionsAllowlist::None
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::Origins(vec!["ftp://bad.example.com".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::Origins(vec!["https://".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::Origins(vec!["https://example.com/path".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::SelfAndOrigins(vec!["https://bad\"quote.example.com".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::Origins(vec!["https://bad\\slash.example.com".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyPlugin::format_permissions_policy(&[(
            PermissionsFeature::Camera,
            PermissionsAllowlist::Origins(vec!["https://a.ex\x01".to_owned()])
        )])
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default().with_default_policy(
            PermissionsPolicyBundle::empty().with_document_policy(Some("   "))
        ))
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(
            PermissionsPolicyConfig::default().with_default_policy(
                PermissionsPolicyBundle::empty()
                    .with_document_policy(Some("bad-document-policy-value-with-newline\r\n"))
            )
        )
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default().with_default_policy(
            PermissionsPolicyBundle::empty().with_document_policy(Some("short\x7f"))
        ))
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(
            PermissionsPolicyConfig::default().with_excluded_paths(["no-leading-slash"])
        )
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(
            PermissionsPolicyConfig::default()
                .with_excluded_prefixes(["/0123456789abcdef\ncontrol-in-simd-block"])
        )
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(
            PermissionsPolicyConfig::default()
                .with_path_override("bad-override", PermissionsPolicyBundle::skip())
        )
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default().with_path_override(
            "/embed",
            PermissionsPolicyBundle::empty().with_document_policy(Some("\x00")),
        ))
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default().with_fetch_metadata(
            FetchMetadataConfig::default().with_trusted_origins(["not-a-url"])
        ))
        .is_err()
    );
    assert!(
        PermissionsPolicyEngine::try_new(
            PermissionsPolicyConfig::default()
                .with_fetch_metadata(FetchMetadataConfig::default().with_excluded_paths(["bad"]))
        )
        .is_err()
    );
    let err_display_cases: [PermissionsPolicyError; 5] = [
        PermissionsPolicyError::InvalidDirective("x".to_owned()),
        PermissionsPolicyError::InvalidOrigin("y".to_owned()),
        PermissionsPolicyError::InvalidDocumentPolicy,
        PermissionsPolicyError::InvalidPath("z".to_owned()),
        PermissionsPolicyError::AlreadyInitialized,
    ];
    for err in err_display_cases {
        assert!(!err.to_string().is_empty());
    }
    assert!(is_printable_ascii_simd(
        b"0123456789abcdef_clean_ascii_header"
    ));
    assert!(!is_printable_ascii_simd(b"0123456789abcdef_tail_bad\x01"));
    assert!(!is_printable_ascii_simd(
        b"01234567\x7f89abcdef_del_in_simd"
    ));
    assert!(is_safe_origin_bytes_simd(
        b"https://trusted.example.com:8443"
    ));
    assert!(!is_safe_origin_bytes_simd(
        b"https://trusted.example.com:8443\x7f"
    ));
    assert!(!is_safe_origin_bytes_simd(b"https://short\x1f"));
    assert!(!is_safe_origin_bytes_simd(b"https://short\""));
    assert!(!is_safe_origin_bytes_simd(b"https://short\\"));
    assert_eq!(normalize_path("/").unwrap(), "/");
    assert_eq!(normalize_path("/api///").unwrap(), "/api");
    assert!(prefix_matches_segment("/anything", "/"));
    assert!(prefix_matches_segment("/api", "/api"));
    assert!(prefix_matches_segment("/api/v1", "/api"));
    assert!(!prefix_matches_segment("/apiv2", "/api"));
    let all_methods: [Method; 10] = [
        Method::Get,
        Method::Post,
        Method::Put,
        Method::Delete,
        Method::Patch,
        Method::Head,
        Method::Options,
        Method::Connect,
        Method::Trace,
        Method::Unknown("PURGE".to_owned()),
    ];
    for (idx, method) in all_methods.iter().enumerate() {
        if idx < 9 {
            assert_eq!(method_to_bit(method), 1u16 << idx);
        } else {
            assert_eq!(method_to_bit(method), 0u16);
        }
    }
}

#[test]
fn test_path_overrides_exclusions_skip_if_set_and_telemetry() {
    let many_paths: Vec<String> = (0..10usize).map(|i: usize| format!("/skip-{i}")).collect();
    let cfg: PermissionsPolicyConfig =
        PermissionsPolicyConfig::from_preset(PermissionsPolicyPreset::CrossOriginIsolated)
            .with_path_override(
                "/embed",
                PermissionsPolicyBundle::empty()
                    .with_directive(PermissionsFeature::Fullscreen, PermissionsAllowlist::Any)
                    .with_corp(Some(CorpPolicy::CrossOrigin)),
            )
            .with_path_override(
                "/embed/strict",
                PermissionsPolicyBundle::from_preset(PermissionsPolicyPreset::Strict),
            )
            .with_path_override("/api", PermissionsPolicyBundle::skip())
            .with_path_override("/empty", PermissionsPolicyBundle::empty())
            .with_skip_if_already_set(true)
            .with_excluded_paths(many_paths)
            .with_excluded_prefixes(["/health"])
            .with_excluded_methods([Method::Options]);
    let engine: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(cfg).unwrap();
    assert_eq!(
        engine.permissions_policy_for_path("/embed/video"),
        Some("fullscreen=*")
    );
    assert!(
        engine
            .permissions_policy_for_path("/embed/strict/view")
            .unwrap()
            .contains("fullscreen=()")
    );
    assert_eq!(engine.permissions_policy_for_path("/api/users"), None);
    let mut ctx_default: Context = make_ctx(Method::Get, "/home", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_default);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_default),
        Some(PermissionsPolicyDecision::Applied)
    );
    assert_eq!(
        ctx_default
            .get_response()
            .get_headers()
            .get(HEADER_COEP)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("require-corp")
    );
    let mut ctx_override: Context = make_ctx(Method::Get, "/embed/video", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_override);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_override),
        Some(PermissionsPolicyDecision::Overridden)
    );
    assert_eq!(
        ctx_override
            .get_response()
            .get_headers()
            .get(HEADER_PERMISSIONS_POLICY)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("fullscreen=*")
    );
    let mut ctx_already: Context = make_ctx(Method::Get, "/embed/video", HttpVersion::Http1_1);
    ctx_already
        .get_mut_response()
        .set_header(HEADER_PERMISSIONS_POLICY, "camera=(self)")
        .set_header(HEADER_CORP, "same-origin");
    engine.handle_response_sync(&mut ctx_already);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_already),
        Some(PermissionsPolicyDecision::Skipped)
    );
    assert_eq!(
        ctx_already
            .get_response()
            .get_headers()
            .get(HEADER_PERMISSIONS_POLICY)
            .and_then(|v: &VecDeque<String>| v.back())
            .map(String::as_str),
        Some("camera=(self)")
    );
    let mut ctx_partial: Context = make_ctx(Method::Get, "/embed/video", HttpVersion::Http1_1);
    ctx_partial
        .get_mut_response()
        .set_header(HEADER_PERMISSIONS_POLICY, "camera=(self)");
    engine.handle_response_sync(&mut ctx_partial);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_partial),
        Some(PermissionsPolicyDecision::Overridden)
    );
    let mut ctx_api_skip: Context = make_ctx(Method::Get, "/api/items", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_api_skip);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_api_skip),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let mut ctx_empty_bundle: Context = make_ctx(Method::Get, "/empty/x", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_empty_bundle);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_empty_bundle),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let mut ctx_excl_path: Context = make_ctx(Method::Get, "/skip-3", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_excl_path);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_excl_path),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let mut ctx_excl_prefix: Context = make_ctx(Method::Get, "/health/live", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_excl_prefix);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_excl_prefix),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let mut ctx_excl_method: Context = make_ctx(Method::Options, "/home", HttpVersion::Http1_1);
    engine.handle_response_sync(&mut ctx_excl_method);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_excl_method),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let snap: PermissionsPolicyMetricsSnapshot = engine.metrics();
    assert_eq!(snap.get_applied(), 1);
    assert_eq!(snap.get_overridden(), 2);
    assert_eq!(snap.get_skipped(), 6);
    engine.reset_metrics();
    assert_eq!(
        engine.metrics(),
        PermissionsPolicyMetricsSnapshot::default()
    );
    let small_excl: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default().with_excluded_paths(["/small-skip"]),
    )
    .unwrap();
    let mut ctx_small_hit: Context = make_ctx(Method::Get, "/small-skip", HttpVersion::Http1_1);
    small_excl.handle_response_sync(&mut ctx_small_hit);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_small_hit),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let paths_only_hash: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default()
            .with_excluded_paths((0..10usize).map(|i: usize| format!("/hash-only-{i}"))),
    )
    .unwrap();
    let mut ctx_hash_path: Context = make_ctx(Method::Get, "/hash-only-5", HttpVersion::Http1_1);
    paths_only_hash.handle_response_sync(&mut ctx_hash_path);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_hash_path),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let prefix_only_excl: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default().with_excluded_prefixes(["/only-prefix"]),
    )
    .unwrap();
    let mut ctx_pfx: Context = make_ctx(Method::Get, "/only-prefix/a", HttpVersion::Http1_1);
    prefix_only_excl.handle_response_sync(&mut ctx_pfx);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_pfx),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let no_nav_get: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default().with_fetch_metadata(
            FetchMetadataConfig::default()
                .with_enabled(true)
                .with_allow_top_level_navigation_get(false),
        ),
    )
    .unwrap();
    let mut ctx_no_nav: Context = make_ctx(Method::Get, "/doc", HttpVersion::Http1_1);
    set_req_header(&mut ctx_no_nav, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_no_nav, HEADER_SEC_FETCH_MODE, "navigate");
    set_req_header(&mut ctx_no_nav, HEADER_SEC_FETCH_DEST, "document");
    assert_eq!(no_nav_get.handle_request_sync(&mut ctx_no_nav), None);
    let mut ctx_small_miss: Context = make_ctx(Method::Get, "/not-skipped", HttpVersion::Http1_1);
    small_excl.handle_response_sync(&mut ctx_small_miss);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_small_miss),
        Some(PermissionsPolicyDecision::Applied)
    );
}

#[tokio::test]
async fn test_fetch_metadata_enforce_monitor_trusted_origins_and_wires() {
    let disabled_engine: PermissionsPolicyEngine =
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default()).unwrap();
    let mut ctx_disabled: Context = make_ctx(Method::Post, "/submit", HttpVersion::Http1_1);
    set_req_header(&mut ctx_disabled, HEADER_SEC_FETCH_SITE, "cross-site");
    assert!(disabled_engine.is_fetch_metadata_allowed(ctx_disabled.get_request()));
    assert_eq!(
        disabled_engine.handle_request_sync(&mut ctx_disabled),
        Some(Status::Continue)
    );
    let fm_cfg: FetchMetadataConfig = FetchMetadataConfig::default()
        .with_enabled(true)
        .with_allow_same_origin(true)
        .with_allow_same_site(false)
        .with_allow_none(true)
        .with_allow_top_level_navigation_get(true)
        .with_allow_missing_header(false)
        .with_trusted_origins(["https://partner.example.com"])
        .with_excluded_paths(["/webhook"])
        .with_excluded_prefixes(["/public"])
        .with_excluded_methods([Method::Options])
        .with_rejected_body("custom-403-body");
    let enforce_engine: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default()
            .with_mode(PermissionsPolicyMode::Enforce)
            .with_fetch_metadata(fm_cfg.clone()),
    )
    .unwrap();
    let mut ctx_same_origin: Context = make_ctx(Method::Post, "/api/a", HttpVersion::Http1_1);
    set_req_header(&mut ctx_same_origin, HEADER_SEC_FETCH_SITE, "same-origin");
    assert!(enforce_engine.is_fetch_metadata_allowed(ctx_same_origin.get_request()));
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_same_origin),
        Some(Status::Continue)
    );
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_same_origin),
        Some(PermissionsPolicyDecision::FetchMetadataAllowed)
    );
    let mut ctx_none: Context = make_ctx(Method::Get, "/page", HttpVersion::Http1_1);
    set_req_header(&mut ctx_none, HEADER_SEC_FETCH_SITE, "none");
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_none),
        Some(Status::Continue)
    );
    let mut ctx_same_site: Context = make_ctx(Method::Post, "/api/a", HttpVersion::Http1_1);
    set_req_header(&mut ctx_same_site, HEADER_SEC_FETCH_SITE, "same-site");
    assert!(!enforce_engine.is_fetch_metadata_allowed(ctx_same_site.get_request()));
    assert_eq!(enforce_engine.handle_request_sync(&mut ctx_same_site), None);
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_same_site),
        Some(PermissionsPolicyDecision::FetchMetadataBlocked)
    );
    let mut ctx_missing: Context = make_ctx(Method::Get, "/api/a", HttpVersion::Http1_1);
    assert_eq!(enforce_engine.handle_request_sync(&mut ctx_missing), None);
    let mut ctx_nav_ok: Context = make_ctx(Method::Get, "/docs", HttpVersion::Http1_1);
    set_req_header(&mut ctx_nav_ok, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_nav_ok, HEADER_SEC_FETCH_MODE, "navigate");
    set_req_header(&mut ctx_nav_ok, HEADER_SEC_FETCH_DEST, "document");
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_nav_ok),
        Some(Status::Continue)
    );
    let mut ctx_nav_object: Context = make_ctx(Method::Get, "/docs", HttpVersion::Http1_1);
    set_req_header(&mut ctx_nav_object, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_nav_object, HEADER_SEC_FETCH_MODE, "navigate");
    set_req_header(&mut ctx_nav_object, HEADER_SEC_FETCH_DEST, "object");
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_nav_object),
        None
    );
    let mut ctx_nav_embed: Context = make_ctx(Method::Get, "/docs", HttpVersion::Http1_1);
    set_req_header(&mut ctx_nav_embed, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_nav_embed, HEADER_SEC_FETCH_MODE, "navigate");
    set_req_header(&mut ctx_nav_embed, HEADER_SEC_FETCH_DEST, "embed");
    assert_eq!(enforce_engine.handle_request_sync(&mut ctx_nav_embed), None);
    let mut ctx_nav_cors: Context = make_ctx(Method::Get, "/docs", HttpVersion::Http1_1);
    set_req_header(&mut ctx_nav_cors, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_nav_cors, HEADER_SEC_FETCH_MODE, "cors");
    assert_eq!(enforce_engine.handle_request_sync(&mut ctx_nav_cors), None);
    let mut ctx_trusted: Context = make_ctx(Method::Post, "/api/a", HttpVersion::Http1_1);
    set_req_header(&mut ctx_trusted, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_trusted, ORIGIN, "https://partner.example.com");
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_trusted),
        Some(Status::Continue)
    );
    let mut ctx_untrusted: Context = make_ctx(Method::Post, "/api/a", HttpVersion::Http1_1);
    set_req_header(&mut ctx_untrusted, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_untrusted, ORIGIN, "https://evil.example.com");
    assert_eq!(enforce_engine.handle_request_sync(&mut ctx_untrusted), None);
    let mut ctx_excl: Context = make_ctx(Method::Post, "/webhook", HttpVersion::Http1_1);
    set_req_header(&mut ctx_excl, HEADER_SEC_FETCH_SITE, "cross-site");
    assert!(enforce_engine.is_fetch_metadata_allowed(ctx_excl.get_request()));
    assert_eq!(
        enforce_engine.handle_request_sync(&mut ctx_excl),
        Some(Status::Continue)
    );
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_excl),
        Some(PermissionsPolicyDecision::Skipped)
    );
    let many_origins: Vec<String> = (0..10usize)
        .map(|i: usize| format!("https://trusted-{i}.example.com"))
        .collect();
    let hash_origin_engine: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default()
            .with_mode(PermissionsPolicyMode::Monitor)
            .with_fetch_metadata(
                FetchMetadataConfig::default()
                    .with_enabled(true)
                    .with_trusted_origins(many_origins),
            ),
    )
    .unwrap();
    let mut ctx_hash_ok: Context = make_ctx(Method::Post, "/x", HttpVersion::Http1_1);
    set_req_header(&mut ctx_hash_ok, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx_hash_ok, ORIGIN, "https://trusted-7.example.com");
    assert_eq!(
        hash_origin_engine.handle_request_sync(&mut ctx_hash_ok),
        Some(Status::Continue)
    );
    let mut ctx_monitored: Context = make_ctx(Method::Post, "/x", HttpVersion::Http1_1);
    set_req_header(&mut ctx_monitored, HEADER_SEC_FETCH_SITE, "cross-site");
    assert_eq!(
        hash_origin_engine.handle_request_sync(&mut ctx_monitored),
        Some(Status::Continue)
    );
    assert_eq!(
        PermissionsPolicyPlugin::decision(&ctx_monitored),
        Some(PermissionsPolicyDecision::FetchMetadataMonitored)
    );
    assert_eq!(
        hash_origin_engine.metrics().get_fetch_metadata_monitored(),
        1
    );
    let (mut s_get, mut c_get): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h1_get: Context = make_ctx(Method::Get, "/blocked", HttpVersion::Http1_1);
    enforce_engine
        .send_reject_403(&mut s_get, &mut ctx_h1_get)
        .await;
    drop(s_get);
    let mut buf_get: Vec<u8> = Vec::new();
    let _: usize = c_get.read_to_end(&mut buf_get).await.unwrap();
    let str_get: &str = from_utf8(&buf_get).unwrap();
    assert!(str_get.contains("403 Forbidden"));
    assert!(str_get.contains("custom-403-body"));
    let (mut s_head, mut c_head): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h1_head: Context = make_ctx(Method::Head, "/blocked", HttpVersion::Http1_1);
    enforce_engine
        .send_reject_403(&mut s_head, &mut ctx_h1_head)
        .await;
    drop(s_head);
    let mut buf_head: Vec<u8> = Vec::new();
    let _: usize = c_head.read_to_end(&mut buf_head).await.unwrap();
    let str_head: &str = from_utf8(&buf_head).unwrap();
    assert!(str_head.contains("403 Forbidden"));
    assert!(!str_head.contains("custom-403-body"));
    let (mut s_h2, mut c_h2): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_h2: Context = make_ctx(Method::Post, "/blocked", HttpVersion::Http2);
    enforce_engine.send_reject_403(&mut s_h2, &mut ctx_h2).await;
    drop(s_h2);
    let mut buf_h2: Vec<u8> = Vec::new();
    let _: usize = c_h2.read_to_end(&mut buf_h2).await.unwrap();
    assert_eq!(
        ctx_h2.get_response().get_status_code(),
        HttpStatus::Forbidden.code()
    );
}

#[tokio::test]
async fn test_uninitialized_hooks_and_end_to_end_server() {
    if env::var("PERMISSIONS_POLICY_SUBPROCESS").is_err() {
        run_subprocess_test(
            "tests::permissions_policy::r#fn::test_uninitialized_hooks_and_end_to_end_server",
        );
        return;
    }
    assert!(PermissionsPolicyPlugin::get().is_none());
    assert!(PermissionsPolicyPlugin::metrics().is_none());
    let (mut s_uninit, _c_uninit): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_uninit: Context = make_ctx(Method::Get, "/pre-init", HttpVersion::Http1_1);
    assert_eq!(
        PermissionsPolicyRequestHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let req_hook_u: PermissionsPolicyRequestHook =
        PermissionsPolicyRequestHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        req_hook_u.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    assert_eq!(
        PermissionsPolicyResponseHook::try_handle_sync(&mut s_uninit, &mut ctx_uninit),
        Some(Status::Continue)
    );
    let resp_hook_u: PermissionsPolicyResponseHook =
        PermissionsPolicyResponseHook::new(&mut s_uninit, &mut ctx_uninit).await;
    assert_eq!(
        resp_hook_u.handle(&mut s_uninit, &mut ctx_uninit).await,
        Status::Continue
    );
    let cfg: PermissionsPolicyConfig =
        PermissionsPolicyConfig::from_preset(PermissionsPolicyPreset::CrossOriginIsolated)
            .with_path_override(
                "/embed",
                PermissionsPolicyBundle::empty().with_directive(
                    PermissionsFeature::Fullscreen,
                    PermissionsAllowlist::SelfOnly,
                ),
            )
            .with_fetch_metadata(FetchMetadataConfig::default().with_enabled(true));
    let _: &'static PermissionsPolicyEngine = PermissionsPolicyPlugin::init(cfg.clone()).unwrap();
    assert_eq!(
        PermissionsPolicyPlugin::init(cfg).err(),
        Some(PermissionsPolicyError::AlreadyInitialized)
    );
    let (mut s_direct, mut c_direct): (Stream, TcpStream) = make_stream_pair().await;
    let mut ctx_allow: Context = make_ctx(Method::Get, "/direct", HttpVersion::Http1_1);
    let req_hook_a: PermissionsPolicyRequestHook =
        PermissionsPolicyRequestHook::new(&mut s_direct, &mut ctx_allow).await;
    assert_eq!(
        req_hook_a.handle(&mut s_direct, &mut ctx_allow).await,
        Status::Continue
    );
    let resp_hook_a: PermissionsPolicyResponseHook =
        PermissionsPolicyResponseHook::new(&mut s_direct, &mut ctx_allow).await;
    assert_eq!(
        resp_hook_a.handle(&mut s_direct, &mut ctx_allow).await,
        Status::Continue
    );
    let mut ctx_deny_direct: Context = make_ctx(Method::Post, "/direct", HttpVersion::Http1_1);
    set_req_header(&mut ctx_deny_direct, HEADER_SEC_FETCH_SITE, "cross-site");
    let req_hook_d: PermissionsPolicyRequestHook =
        PermissionsPolicyRequestHook::new(&mut s_direct, &mut ctx_deny_direct).await;
    assert_eq!(
        req_hook_d.handle(&mut s_direct, &mut ctx_deny_direct).await,
        Status::Reject
    );
    drop(s_direct);
    let mut direct_wire: Vec<u8> = Vec::new();
    let _: usize = c_direct.read_to_end(&mut direct_wire).await.unwrap();
    assert!(from_utf8(&direct_wire).unwrap().contains("403 Forbidden"));
    let mut server: Server = Server::default();
    server.request_middleware::<PermissionsPolicyRequestHook>();
    server.route::<EchoRoute>("/home");
    server.route::<EchoRoute>("/embed/player");
    server.response_middleware::<PermissionsPolicyResponseHook>();
    server.response_middleware::<SendResponseHook>();
    let (control, port): (ServerControlHook, u16) = start_server(&mut server).await.unwrap();
    let ok_resp: String = send_raw(
        port,
        "GET /home HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(ok_resp.contains("200 OK"));
    assert!(ok_resp.contains("permissions-policy:"));
    assert!(
        ok_resp.contains("cross-origin-opener-policy:same-origin")
            || ok_resp.contains("cross-origin-opener-policy: same-origin")
    );
    assert!(
        ok_resp.contains("cross-origin-embedder-policy:require-corp")
            || ok_resp.contains("cross-origin-embedder-policy: require-corp")
    );
    assert!(
        ok_resp.contains("origin-agent-cluster:?1") || ok_resp.contains("origin-agent-cluster: ?1")
    );
    let embed_resp: String = send_raw(
        port,
        "GET /embed/player HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: same-origin\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(embed_resp.contains("200 OK"));
    assert!(embed_resp.contains("fullscreen=(self)"));
    let blocked_resp: String = send_raw(
        port,
        "POST /home HTTP/1.1\r\nHost: localhost\r\nSec-Fetch-Site: cross-site\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    assert!(blocked_resp.contains("403 Forbidden"));
    assert!(blocked_resp.contains(DEFAULT_FETCH_METADATA_REJECTED_BODY));
    let metrics: PermissionsPolicyMetricsSnapshot = PermissionsPolicyPlugin::metrics().unwrap();
    assert!(metrics.get_applied() >= 1);
    assert!(metrics.get_overridden() >= 1);
    assert!(metrics.get_fetch_metadata_allowed() >= 2);
    assert!(metrics.get_fetch_metadata_blocked() >= 2);
    control.shutdown().await;
}

#[test]
fn test_permissions_policy_large_maps_coverage() {
    let mut ctx: Context = make_ctx(Method::Get, "/app", HttpVersion::Http1_1);
    for i in 0..20usize {
        set_req_header(&mut ctx, &format!("x-extra-{i}"), "v");
        ctx.set_attribute(format!("attr-{i}"), i);
        ctx.get_mut_response()
            .set_header(format!("x-resp-{i}"), "v");
    }
    assert_eq!(
        request_header_back(ctx.get_request().get_headers(), HEADER_SEC_FETCH_SITE),
        None
    );
    assert_eq!(
        extract_cross_site_nav_headers(ctx.get_request().get_headers()),
        (None, None)
    );
    set_req_header(&mut ctx, HEADER_SEC_FETCH_SITE, "cross-site");
    set_req_header(&mut ctx, HEADER_SEC_FETCH_MODE, "navigate");
    set_req_header(&mut ctx, HEADER_SEC_FETCH_DEST, "document");
    set_req_header(&mut ctx, ORIGIN, "https://app.example.com");
    assert_eq!(
        request_header_back(ctx.get_request().get_headers(), HEADER_SEC_FETCH_SITE),
        Some("cross-site")
    );
    assert_eq!(
        extract_cross_site_nav_headers(ctx.get_request().get_headers()),
        (Some("navigate"), Some("document"))
    );
    assert!(upsert_response_header_in_place(
        ctx.get_mut_response().get_mut_headers(),
        HEADER_PERMISSIONS_POLICY,
        "camera=()",
        true
    ));
    assert!(!upsert_response_header_in_place(
        ctx.get_mut_response().get_mut_headers(),
        HEADER_PERMISSIONS_POLICY,
        "camera=(self)",
        true
    ));
    assert!(upsert_response_header_in_place(
        ctx.get_mut_response().get_mut_headers(),
        HEADER_PERMISSIONS_POLICY,
        "camera=(self)",
        false
    ));
    assert!(upsert_response_header_in_place(
        ctx.get_mut_response().get_mut_headers(),
        HEADER_PERMISSIONS_POLICY,
        "camera=(self)",
        false
    ));
    assert!(read_decision(&ctx).is_none());
    store_decision(&mut ctx, PermissionsPolicyDecision::Applied);
    store_decision(&mut ctx, PermissionsPolicyDecision::Overridden);
    assert_eq!(
        read_decision(&ctx),
        Some(PermissionsPolicyDecision::Overridden)
    );
    stash_pending_reject(&mut ctx);
    stash_pending_reject(&mut ctx);
    assert!(take_pending_reject(&mut ctx));

    let mut small_other: Context = make_ctx(Method::Get, "/app", HttpVersion::Http1_1);
    small_other.set_attribute("other", 1u8);
    assert!(read_decision(&small_other).is_none());
    store_decision(&mut small_other, PermissionsPolicyDecision::Applied);
    store_decision(&mut small_other, PermissionsPolicyDecision::Applied);
    set_req_header(&mut small_other, "host", "app.example.com");
    set_req_header(&mut small_other, "x-fourteen-hdr", "v");
    set_req_header(&mut small_other, HEADER_SEC_FETCH_MODE, "navigate");
    assert_eq!(
        extract_cross_site_nav_headers(small_other.get_request().get_headers()),
        (Some("navigate"), None)
    );
    let mut resp_empty_dq: ResponseHeaders = ResponseHeaders::default();
    let _: Option<VecDeque<String>> =
        resp_empty_dq.insert(HEADER_PERMISSIONS_POLICY.to_owned(), VecDeque::new());
    assert!(upsert_response_header_in_place(
        &mut resp_empty_dq,
        HEADER_PERMISSIONS_POLICY,
        "camera=()",
        true
    ));
    let root_eng: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default()
            .with_excluded_paths([
                "/alpha", "/bravo", "/charlie", "/delta", "/echo", "/foxtrot", "/golf", "/hotel",
                "/india",
            ])
            .with_excluded_prefixes(["/", "/short", "/longer-prefix"])
            .with_path_override("/", PermissionsPolicyBundle::default())
            .with_path_override("/zz", PermissionsPolicyBundle::default())
            .with_path_override("/longer-override", PermissionsPolicyBundle::default()),
    )
    .unwrap();
    let mut ctx_len_miss: Context = make_ctx(Method::Get, "/omega", HttpVersion::Http1_1);
    root_eng.handle_response_sync(&mut ctx_len_miss);
    assert!(root_eng.permissions_policy_for_path("/omega").is_some());
    let small_ex_eng: PermissionsPolicyEngine = PermissionsPolicyEngine::try_new(
        PermissionsPolicyConfig::default().with_excluded_paths(["/alpha"]),
    )
    .unwrap();
    let mut ctx_small_miss: Context = make_ctx(Method::Get, "/omega", HttpVersion::Http1_1);
    small_ex_eng.handle_response_sync(&mut ctx_small_miss);
    let large_ex_only: PermissionsPolicyEngine =
        PermissionsPolicyEngine::try_new(PermissionsPolicyConfig::default().with_excluded_paths([
            "/alpha", "/bravo", "/charlie", "/delta", "/echo", "/foxtrot", "/golf", "/hotel",
            "/india",
        ]))
        .unwrap();
    let mut ctx_large_miss: Context = make_ctx(Method::Get, "/omega", HttpVersion::Http1_1);
    large_ex_only.handle_response_sync(&mut ctx_large_miss);
}
