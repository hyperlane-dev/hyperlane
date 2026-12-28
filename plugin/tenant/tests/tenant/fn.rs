use super::*;

fn put_req_header(req: &mut Request, key: &str, value: &str) {
    let mut dq: VecDeque<String> = VecDeque::with_capacity(1);
    dq.push_back(value.to_owned());
    let _: Option<VecDeque<String>> = req.get_mut_headers().insert(key.to_owned(), dq);
}

#[test]
fn test_tenant_extraction_registry_and_isolation() {
    let config: TenantConfig = TenantConfig::default()
        .with_base_domain("saas.example.com")
        .with_path_prefix("/t")
        .with_require_known(true)
        .with_exempt_prefixes(["/healthz"])
        .with_tenant(TenantRecord::active("acme", "enterprise"))
        .with_tenant(TenantRecord::suspended("banned"));
    let plugin: TenantPlugin = TenantPlugin::new(config, None);
    let mut header_req: Request = Request::default();
    header_req.set_path("/api/data".to_owned());
    put_req_header(&mut header_req, "x-tenant-id", "acme");
    assert_eq!(
        plugin.resolve(&header_req),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "acme".to_owned(),
            plan: "enterprise".to_owned(),
            source: TenantSource::Header,
        })
    );
    let mut sub_req: Request = Request::default();
    sub_req.set_path("/api/data".to_owned());
    put_req_header(&mut sub_req, HOST, "acme.saas.example.com:8443");
    assert_eq!(
        plugin.resolve(&sub_req),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "acme".to_owned(),
            plan: "enterprise".to_owned(),
            source: TenantSource::Subdomain,
        })
    );
    let mut path_req: Request = Request::default();
    path_req.set_path("/t/banned/profile".to_owned());
    assert_eq!(plugin.resolve(&path_req), TenantResolution::Suspended);
    let mut unknown_req: Request = Request::default();
    unknown_req.set_path("/api/data".to_owned());
    put_req_header(&mut unknown_req, "x-tenant-id", "ghost");
    assert_eq!(plugin.resolve(&unknown_req), TenantResolution::Unknown);
    let mut health_req: Request = Request::default();
    health_req.set_path("/healthz".to_owned());
    assert_eq!(plugin.resolve(&health_req), TenantResolution::Exempt);
}

struct MapResolver;

impl TenantResolver for MapResolver {
    fn resolve(&self, tenant_id: &str) -> Option<TenantRecord> {
        match tenant_id {
            "dyn-ok" => Some(TenantRecord::active("dyn-ok", "pro")),
            "dyn-ban" => Some(TenantRecord::suspended("dyn-ban")),
            _ => None,
        }
    }
}

#[test]
fn test_tenant_helpers_and_context_lookup() {
    assert!(!TenantPlugin::is_valid_tenant_id(""));
    assert!(!TenantPlugin::is_valid_tenant_id(
        &"a".repeat(MAX_TENANT_ID_LEN + 1)
    ));
    assert!(!TenantPlugin::is_valid_tenant_id("bad id!"));
    assert!(TenantPlugin::is_valid_tenant_id("acme_1-2"));
    assert_eq!(normalize_prefix(""), "/");
    assert_eq!(normalize_prefix("///"), "/");
    assert_eq!(normalize_prefix("/t/"), "/t");
    assert_eq!(normalize_prefix("t/"), "/t");
    assert!(path_matches_prefix("/any", "/"));
    assert!(path_matches_prefix("/healthz", "/healthz"));
    assert!(path_matches_prefix("/healthz/live", "/healthz"));
    assert!(!path_matches_prefix("/healthz2", "/healthz"));
    assert!(!path_matches_prefix("/other", "/healthz"));
    assert_eq!(
        extract_subdomain("acme.example.com", ".example.com"),
        Some("acme")
    );
    assert_eq!(
        extract_subdomain("acme.example.com:8443", ".example.com"),
        Some("acme")
    );
    assert_eq!(extract_subdomain("example.com", ".example.com"), None);
    assert_eq!(extract_subdomain("acme.other.com", ".example.com"), None);
    assert_eq!(extract_subdomain("bad!.example.com", ".example.com"), None);
    assert_eq!(extract_path_tenant("/other/acme", "/t"), None);
    assert_eq!(extract_path_tenant("/t", "/t"), None);
    assert_eq!(extract_path_tenant("/t/acme", "/t"), Some("acme"));
    assert_eq!(extract_path_tenant("/t/acme/orders", "/t"), Some("acme"));
    assert_eq!(extract_path_tenant("/t/bad!id/orders", "/t"), None);
    let mut cap_hdr_req: Request = Request::default();
    cap_hdr_req.get_mut_headers().reserve(32);
    put_req_header(&mut cap_hdr_req, "x-tenant-id", "acme");
    assert_eq!(
        find_request_header_back(cap_hdr_req.get_headers(), "x-tenant-id"),
        Some("acme")
    );
    let mut empty_reg_plugin: TenantPlugin = TenantPlugin::new(TenantConfig::default(), None);
    let mut open_req: Request = Request::default();
    put_req_header(&mut open_req, "x-tenant-id", "open-tenant");
    assert_eq!(
        empty_reg_plugin.resolve(&open_req),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "open-tenant".to_owned(),
            plan: String::new(),
            source: TenantSource::Header,
        })
    );
    let mut dyn_reuse_ctx: Context = Context::default();
    put_req_header(dyn_reuse_ctx.get_mut_request(), "x-tenant-id", "t1");
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut dyn_reuse_ctx),
        Some(Status::Continue)
    );
    put_req_header(dyn_reuse_ctx.get_mut_request(), "x-tenant-id", "t2");
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut dyn_reuse_ctx),
        Some(Status::Continue)
    );
    let pinned_dyn: ArcAnySendSync = Arc::clone(
        dyn_reuse_ctx
            .get_attributes()
            .get(ATTR_TENANT_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut dyn_reuse_ctx),
        Some(Status::Continue)
    );
    drop(pinned_dyn);
    let _: Option<ArcAnySendSync> = dyn_reuse_ctx
        .get_mut_attributes()
        .insert(ATTR_TENANT_CONTEXT_MAP_KEY.to_owned(), Arc::new(7u32));
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut dyn_reuse_ctx),
        Some(Status::Continue)
    );
    dyn_reuse_ctx.set_attribute("a", 1u32);
    dyn_reuse_ctx.set_attribute("b", 2u32);
    dyn_reuse_ctx.set_attribute("c", 3u32);
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut dyn_reuse_ctx),
        Some(Status::Continue)
    );
    let mut cap_dyn_ctx: Context = Context::default();
    cap_dyn_ctx.get_mut_attributes().reserve(32);
    cap_dyn_ctx.set_attribute("k", 1u32);
    put_req_header(cap_dyn_ctx.get_mut_request(), "x-tenant-id", "t3");
    assert_eq!(
        empty_reg_plugin.try_resolve_into_context_sync(&mut cap_dyn_ctx),
        Some(Status::Continue)
    );
    let _: &TenantPlugin = &mut empty_reg_plugin;
    let mut empty_ctx: Context = Context::default();
    assert!(TenantContext::from_context(&empty_ctx).is_none());
    assert!(take_tenant_reject(&mut empty_ctx).is_none());
    let mut small_ctx: Context = Context::default();
    small_ctx.set_attribute("other", 1u32);
    assert!(find_tenant_context_ref(&small_ctx).is_none());
    let sample: TenantContext = TenantContext {
        tenant_id: "acme".to_owned(),
        plan: "pro".to_owned(),
        source: TenantSource::Header,
    };
    small_ctx.set_attribute(ATTR_TENANT_CONTEXT, sample.clone());
    assert_eq!(
        TenantContext::from_context(&small_ctx),
        Some(sample.clone())
    );
    let mut cap_ctx: Context = Context::default();
    cap_ctx.get_mut_attributes().reserve(32);
    cap_ctx.set_attribute("k1", 1u32);
    assert!(find_tenant_context_ref(&cap_ctx).is_none());
    cap_ctx.set_attribute(ATTR_TENANT_CONTEXT, sample.clone());
    assert_eq!(find_tenant_context_ref(&cap_ctx), Some(&sample));
    let mut big_ctx: Context = Context::default();
    big_ctx.set_attribute("a", 1u32);
    big_ctx.set_attribute("b", 2u32);
    big_ctx.set_attribute("c", 3u32);
    assert!(find_tenant_context_ref(&big_ctx).is_none());
    big_ctx.set_attribute(ATTR_TENANT_CONTEXT, sample.clone());
    assert_eq!(find_tenant_context_ref(&big_ctx), Some(&sample));
    let mut rej_ctx: Context = Context::default();
    store_tenant_reject(&mut rej_ctx, TenantRejectKind::Missing);
    store_tenant_reject(&mut rej_ctx, TenantRejectKind::Unknown);
    assert_eq!(
        take_tenant_reject(&mut rej_ctx),
        Some(TenantRejectKind::Unknown)
    );
    rej_ctx.set_attribute("extra", 1u32);
    assert!(take_tenant_reject(&mut rej_ctx).is_none());
    store_tenant_reject(&mut rej_ctx, TenantRejectKind::Suspended);
    assert_eq!(
        take_tenant_reject(&mut rej_ctx),
        Some(TenantRejectKind::Suspended)
    );
}

#[test]
fn test_tenant_resolve_and_sync_all_branches() {
    let mut open_cfg: TenantConfig = TenantConfig::default()
        .with_base_domain("...")
        .with_exempt_prefixes(["   "])
        .with_tenant(TenantRecord::active("flapped", "starter"))
        .with_tenant(TenantRecord::suspended("flapped"));
    open_cfg.set_header_name("   ".to_owned());
    open_cfg.set_default_tenant(Some("fallback".to_owned()));
    let open_plugin: TenantPlugin = TenantPlugin::new(open_cfg, None);
    let mut req_no_hdr: Request = Request::default();
    req_no_hdr.set_path("/items".to_owned());
    assert_eq!(
        open_plugin.resolve(&req_no_hdr),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "fallback".to_owned(),
            plan: String::new(),
            source: TenantSource::Default,
        })
    );
    let mut req_with_hdr: Request = Request::default();
    put_req_header(&mut req_with_hdr, "x-tenant-id", "ignored");
    assert_eq!(
        open_plugin.resolve(&req_with_hdr),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "fallback".to_owned(),
            plan: String::new(),
            source: TenantSource::Default,
        })
    );
    let mut sync_open_ctx: Context = Context::default();
    assert_eq!(
        open_plugin.try_resolve_into_context_sync(&mut sync_open_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        TenantContext::from_context(&sync_open_ctx),
        Some(TenantContext {
            tenant_id: "fallback".to_owned(),
            plan: String::new(),
            source: TenantSource::Default,
        })
    );
    let mut cfg: TenantConfig = TenantConfig::default()
        .with_base_domain("app.example.com")
        .with_path_prefix("/t")
        .with_require_known(true)
        .with_exempt_prefixes(["/healthz"])
        .with_tenant(TenantRecord::active("acme", "ent"))
        .with_tenant(TenantRecord::suspended("banned"));
    cfg.set_default_tenant(Some("acme".to_owned()));
    let resolver: Arc<dyn TenantResolver> = Arc::new(MapResolver);
    let plugin_default: TenantPlugin = TenantPlugin::new(cfg.clone(), Some(Arc::clone(&resolver)));
    let mut ctx_sources: Context = Context::default();
    put_req_header(ctx_sources.get_mut_request(), "x-tenant-id", "bad id!");
    put_req_header(ctx_sources.get_mut_request(), HOST, "bad!.app.example.com");
    ctx_sources.get_mut_request().set_path("/other".to_owned());
    assert_eq!(
        plugin_default.try_resolve_into_context_sync(&mut ctx_sources),
        Some(Status::Continue)
    );
    assert_eq!(
        TenantContext::from_context(&ctx_sources)
            .unwrap()
            .get_source(),
        TenantSource::Default
    );
    put_req_header(ctx_sources.get_mut_request(), "x-tenant-id", "acme");
    assert_eq!(
        plugin_default.try_resolve_into_context_sync(&mut ctx_sources),
        Some(Status::Continue)
    );
    assert_eq!(
        TenantContext::from_context(&ctx_sources)
            .unwrap()
            .get_source(),
        TenantSource::Header
    );
    let mut ctx_sub: Context = Context::default();
    ctx_sub.set_attribute("unrelated", 1u32);
    put_req_header(ctx_sub.get_mut_request(), HOST, "acme.app.example.com");
    assert_eq!(
        plugin_default.try_resolve_into_context_sync(&mut ctx_sub),
        Some(Status::Continue)
    );
    assert_eq!(
        TenantContext::from_context(&ctx_sub).unwrap().get_source(),
        TenantSource::Subdomain
    );
    let mut ctx_path: Context = Context::default();
    ctx_path
        .get_mut_request()
        .set_path("/t/acme/orders".to_owned());
    assert_eq!(
        plugin_default.try_resolve_into_context_sync(&mut ctx_path),
        Some(Status::Continue)
    );
    assert_eq!(
        TenantContext::from_context(&ctx_path).unwrap().get_source(),
        TenantSource::PathPrefix
    );
    let mut strict_cfg: TenantConfig = cfg;
    strict_cfg.set_default_tenant(None);
    let plugin_strict: TenantPlugin = TenantPlugin::new(strict_cfg, Some(resolver));
    let mut req_missing: Request = Request::default();
    req_missing.set_path("/no-tenant".to_owned());
    assert_eq!(
        plugin_strict.resolve(&req_missing),
        TenantResolution::Missing
    );
    let mut req_dyn_ok: Request = Request::default();
    put_req_header(&mut req_dyn_ok, "x-tenant-id", "dyn-ok");
    assert_eq!(
        plugin_strict.resolve(&req_dyn_ok),
        TenantResolution::Resolved(TenantContext {
            tenant_id: "dyn-ok".to_owned(),
            plan: "pro".to_owned(),
            source: TenantSource::Header,
        })
    );
    let mut req_dyn_ban: Request = Request::default();
    put_req_header(&mut req_dyn_ban, "x-tenant-id", "dyn-ban");
    assert_eq!(
        plugin_strict.resolve(&req_dyn_ban),
        TenantResolution::Suspended
    );
    let mut req_dyn_miss: Request = Request::default();
    put_req_header(&mut req_dyn_miss, "x-tenant-id", "dyn-unknown");
    assert_eq!(
        plugin_strict.resolve(&req_dyn_miss),
        TenantResolution::Unknown
    );
    let mut ctx_exempt: Context = Context::default();
    ctx_exempt.get_mut_request().set_path("/healthz".to_owned());
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_exempt),
        Some(Status::Continue)
    );
    let mut ctx_dyn_ok: Context = Context::default();
    put_req_header(ctx_dyn_ok.get_mut_request(), "x-tenant-id", "dyn-ok");
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_dyn_ok),
        Some(Status::Continue)
    );
    let mut ctx_dyn_ban: Context = Context::default();
    put_req_header(ctx_dyn_ban.get_mut_request(), "x-tenant-id", "dyn-ban");
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_dyn_ban),
        None
    );
    assert_eq!(
        take_tenant_reject(&mut ctx_dyn_ban),
        Some(TenantRejectKind::Suspended)
    );
    let mut ctx_static_ban: Context = Context::default();
    put_req_header(ctx_static_ban.get_mut_request(), "x-tenant-id", "banned");
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_static_ban),
        None
    );
    assert_eq!(
        take_tenant_reject(&mut ctx_static_ban),
        Some(TenantRejectKind::Suspended)
    );
    let mut ctx_unknown: Context = Context::default();
    put_req_header(ctx_unknown.get_mut_request(), "x-tenant-id", "ghost");
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_unknown),
        None
    );
    assert_eq!(
        take_tenant_reject(&mut ctx_unknown),
        Some(TenantRejectKind::Unknown)
    );
    let mut ctx_missing: Context = Context::default();
    ctx_missing.get_mut_request().set_path("/none".to_owned());
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_missing),
        None
    );
    assert_eq!(
        take_tenant_reject(&mut ctx_missing),
        Some(TenantRejectKind::Missing)
    );
    let mut ctx_other_hdr: Context = Context::default();
    put_req_header(ctx_other_hdr.get_mut_request(), "x-other", "val");
    assert_eq!(
        plugin_strict.try_resolve_into_context_sync(&mut ctx_other_hdr),
        None
    );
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
async fn test_tenant_hook_uninitialized_and_initialized() {
    let (mut stream, client): (Stream, TcpStream) = make_test_stream().await;
    let mut ctx: Context = Context::default();
    assert!(TenantPlugin::get().is_none());
    assert_eq!(
        TenantHook::try_handle_sync(&mut stream, &mut ctx),
        Some(Status::Continue)
    );
    let uninit_hook: TenantHook = TenantHook::new(&mut stream, &mut ctx).await;
    assert_eq!(
        uninit_hook.handle(&mut stream, &mut ctx).await,
        Status::Continue
    );
    let cfg: TenantConfig = TenantConfig::default()
        .with_require_known(true)
        .with_exempt_prefixes(["/healthz"])
        .with_tenant(TenantRecord::active("acme", "ent"))
        .with_tenant(TenantRecord::suspended("banned"));
    let _: &TenantPlugin = TenantPlugin::init_with_resolver(cfg.clone(), Arc::new(MapResolver));
    let _: &TenantPlugin = TenantPlugin::init(cfg);
    assert!(TenantPlugin::get().is_some());
    let mut sync_ok_ctx: Context = Context::default();
    put_req_header(sync_ok_ctx.get_mut_request(), "x-tenant-id", "acme");
    assert_eq!(
        TenantHook::try_handle_sync(&mut stream, &mut sync_ok_ctx),
        Some(Status::Continue)
    );
    let mut stashed_missing: Context = Context::default();
    assert_eq!(
        TenantHook::try_handle_sync(&mut stream, &mut stashed_missing),
        None
    );
    let h_miss: TenantHook = TenantHook::new(&mut stream, &mut stashed_missing).await;
    assert_eq!(
        h_miss.handle(&mut stream, &mut stashed_missing).await,
        Status::Reject
    );
    let mut stashed_unknown: Context = Context::default();
    put_req_header(stashed_unknown.get_mut_request(), "x-tenant-id", "ghost");
    assert_eq!(
        TenantHook::try_handle_sync(&mut stream, &mut stashed_unknown),
        None
    );
    let h_unk: TenantHook = TenantHook::new(&mut stream, &mut stashed_unknown).await;
    assert_eq!(
        h_unk.handle(&mut stream, &mut stashed_unknown).await,
        Status::Reject
    );
    let mut stashed_suspended: Context = Context::default();
    put_req_header(stashed_suspended.get_mut_request(), "x-tenant-id", "banned");
    assert_eq!(
        TenantHook::try_handle_sync(&mut stream, &mut stashed_suspended),
        None
    );
    let h_sus: TenantHook = TenantHook::new(&mut stream, &mut stashed_suspended).await;
    assert_eq!(
        h_sus.handle(&mut stream, &mut stashed_suspended).await,
        Status::Reject
    );
    let mut direct_exempt: Context = Context::default();
    direct_exempt
        .get_mut_request()
        .set_path("/healthz".to_owned());
    let h1: TenantHook = TenantHook::new(&mut stream, &mut direct_exempt).await;
    assert_eq!(
        h1.handle(&mut stream, &mut direct_exempt).await,
        Status::Continue
    );
    let mut direct_resolved: Context = Context::default();
    put_req_header(direct_resolved.get_mut_request(), "x-tenant-id", "acme");
    let h2: TenantHook = TenantHook::new(&mut stream, &mut direct_resolved).await;
    assert_eq!(
        h2.handle(&mut stream, &mut direct_resolved).await,
        Status::Continue
    );
    assert_eq!(
        TenantContext::from_context(&direct_resolved)
            .unwrap()
            .get_tenant_id(),
        "acme"
    );
    let mut direct_missing: Context = Context::default();
    let h3: TenantHook = TenantHook::new(&mut stream, &mut direct_missing).await;
    assert_eq!(
        h3.handle(&mut stream, &mut direct_missing).await,
        Status::Reject
    );
    let mut direct_unknown: Context = Context::default();
    put_req_header(direct_unknown.get_mut_request(), "x-tenant-id", "ghost");
    let h4: TenantHook = TenantHook::new(&mut stream, &mut direct_unknown).await;
    assert_eq!(
        h4.handle(&mut stream, &mut direct_unknown).await,
        Status::Reject
    );
    let mut direct_suspended: Context = Context::default();
    put_req_header(direct_suspended.get_mut_request(), "x-tenant-id", "banned");
    let h5: TenantHook = TenantHook::new(&mut stream, &mut direct_suspended).await;
    assert_eq!(
        h5.handle(&mut stream, &mut direct_suspended).await,
        Status::Reject
    );
    drop(stream);
    drop(client);
}

#[test]
fn test_tenant_wave10_simd_validation_and_prefix_mismatch() {
    assert!(TenantPlugin::is_valid_tenant_id("0123456789abcdef"));
    assert!(TenantPlugin::is_valid_tenant_id(
        "tenant-enterprise-prod-us-east-1"
    ));
    assert!(TenantPlugin::is_valid_tenant_id("tenant-enterprise-24ch"));
    assert!(!TenantPlugin::is_valid_tenant_id("0123456789abcde!"));
    assert!(!TenantPlugin::is_valid_tenant_id("tenant-enterprise-24c!"));
    assert!(!path_matches_prefix("/ax", "/ab"));
}

#[test]
fn test_tenant_wave20_full_coverage() {
    assert!(!TenantPlugin::is_valid_tenant_id(
        "01!3456789abcdef0123456789abcdef0"
    ));
    assert!(!TenantPlugin::is_valid_tenant_id(
        "0123456789abcdef!rest1234"
    ));
    assert!(!TenantPlugin::is_valid_tenant_id("ab!d"));
    assert!(!TenantPlugin::is_valid_tenant_id("a!"));
    assert!(extract_subdomain("  acme.example.com  ", ".example.com") == Some("acme"));
    assert!(extract_subdomain("acme.example.com ", ".example.com") == Some("acme"));
    assert!(extract_subdomain("acme.EXAMPLE.COM", ".example.com") == Some("acme"));
    assert!(extract_subdomain("", ".example.com").is_none());
    let mut large_cfg: TenantConfig = TenantConfig::default()
        .with_require_known(true)
        .with_exempt_prefixes(["/"]);
    for idx in 0usize..10usize {
        large_cfg = large_cfg.with_tenant(TenantRecord::active(format!("t-{idx}"), "pro"));
    }
    large_cfg = large_cfg.with_tenant(TenantRecord::suspended("t-banned"));
    let root_ex_plugin: TenantPlugin = TenantPlugin::new(large_cfg, None);
    let mut req_any: Request = Request::default();
    req_any.set_path("/anything".to_owned());
    assert_eq!(root_ex_plugin.resolve(&req_any), TenantResolution::Exempt);
    let mut many_cfg: TenantConfig = TenantConfig::default()
        .with_require_known(true)
        .with_exempt_prefixes(["/health"]);
    for idx in 0usize..10usize {
        many_cfg = many_cfg.with_tenant(TenantRecord::active(format!("t-{idx}"), "pro"));
    }
    many_cfg = many_cfg.with_tenant(TenantRecord::suspended("t-banned"));
    let many_plugin: TenantPlugin = TenantPlugin::new(many_cfg, None);
    let mut req_z: Request = Request::default();
    req_z.set_path("/z".to_owned());
    assert_eq!(many_plugin.resolve(&req_z), TenantResolution::Missing);
    let mut req_other: Request = Request::default();
    req_other.set_path("/other".to_owned());
    assert_eq!(many_plugin.resolve(&req_other), TenantResolution::Missing);
    let mut req_ok: Request = Request::default();
    req_ok.set_path("/orders".to_owned());
    put_req_header(&mut req_ok, "x-tenant-id", "t-5");
    assert!(matches!(
        many_plugin.resolve(&req_ok),
        TenantResolution::Resolved(_)
    ));
    let mut ctx_ok: Context = Context::default();
    ctx_ok.set_request(req_ok);
    assert_eq!(
        many_plugin.try_resolve_into_context_sync(&mut ctx_ok),
        Some(Status::Continue)
    );
    let mut req_sus: Request = Request::default();
    req_sus.set_path("/orders".to_owned());
    put_req_header(&mut req_sus, "x-tenant-id", "t-banned");
    assert_eq!(many_plugin.resolve(&req_sus), TenantResolution::Suspended);
    let mut ctx_sus: Context = Context::default();
    ctx_sus.set_request(req_sus);
    assert_eq!(
        many_plugin.try_resolve_into_context_sync(&mut ctx_sus),
        None
    );
    let mut req_unk: Request = Request::default();
    req_unk.set_path("/orders".to_owned());
    put_req_header(&mut req_unk, "x-tenant-id", "t-unknown");
    assert_eq!(many_plugin.resolve(&req_unk), TenantResolution::Unknown);
    let mut ctx_unk: Context = Context::default();
    ctx_unk.set_request(req_unk);
    assert_eq!(
        many_plugin.try_resolve_into_context_sync(&mut ctx_unk),
        None
    );
    let mut dyn_cfg: TenantConfig = TenantConfig::default().with_require_known(false);
    for idx in 0usize..10usize {
        dyn_cfg = dyn_cfg.with_tenant(TenantRecord::active(format!("t-{idx}"), "pro"));
    }
    let dyn_plugin: TenantPlugin = TenantPlugin::new(dyn_cfg, Some(Arc::new(MapResolver)));
    let mut ctx_dyn_ok: Context = Context::default();
    put_req_header(ctx_dyn_ok.get_mut_request(), "x-tenant-id", "dyn-ok");
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_ok),
        Some(Status::Continue)
    );
    let mut ctx_dyn_sus: Context = Context::default();
    put_req_header(ctx_dyn_sus.get_mut_request(), "x-tenant-id", "dyn-ban");
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_sus),
        None
    );
    let mut ctx_dyn_free: Context = Context::default();
    put_req_header(ctx_dyn_free.get_mut_request(), "x-tenant-id", "dyn-free");
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_free),
        Some(Status::Continue)
    );
    let mut large_ctx: Context = Context::default();
    for idx in 0usize..24usize {
        large_ctx.set_attribute(format!("k{idx}"), idx);
    }
    assert!(take_tenant_reject(&mut large_ctx).is_none());
    store_tenant_reject(&mut large_ctx, TenantRejectKind::Missing);
    store_tenant_reject(&mut large_ctx, TenantRejectKind::Suspended);
    assert_eq!(
        take_tenant_reject(&mut large_ctx),
        Some(TenantRejectKind::Suspended)
    );
    assert!(take_tenant_reject(&mut large_ctx).is_none());
    let mut wrong_ctx: Context = Context::default();
    let _: Option<ArcAnySendSync> = wrong_ctx
        .get_mut_attributes()
        .insert(ATTR_TENANT_REJECT_MAP_KEY.to_owned(), Arc::new(1u8));
    store_tenant_reject(&mut wrong_ctx, TenantRejectKind::Unknown);
    assert_eq!(
        take_tenant_reject(&mut wrong_ctx),
        Some(TenantRejectKind::Unknown)
    );

    let ka_plugin: TenantPlugin = TenantPlugin::new(
        TenantConfig::default()
            .with_require_known(false)
            .with_tenant(TenantRecord::active("acme-co", "pro"))
            .with_tenant(TenantRecord::active("beta-co", "pro")),
        None,
    );
    let mut ka_ctx: Context = Context::default();
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "acme-co");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "  beta-co  ");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "unreg-1");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "unreg-1");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "unreg-2");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "acxxxxx");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    let shared_tc: ArcAnySendSync = Arc::clone(
        ka_ctx
            .get_attributes()
            .get(ATTR_TENANT_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "unreg-3");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    drop(shared_tc);
    let _: Option<ArcAnySendSync> = ka_ctx
        .get_mut_attributes()
        .insert(ATTR_TENANT_CONTEXT_MAP_KEY.to_owned(), Arc::new(1u8));
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "unreg-4");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_ok),
        Some(Status::Continue)
    );
    let shared_dyn: ArcAnySendSync = Arc::clone(
        ctx_dyn_ok
            .get_attributes()
            .get(ATTR_TENANT_CONTEXT_MAP_KEY)
            .unwrap(),
    );
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_ok),
        Some(Status::Continue)
    );
    drop(shared_dyn);
    let _: Option<ArcAnySendSync> = ctx_dyn_ok
        .get_mut_attributes()
        .insert(ATTR_TENANT_CONTEXT_MAP_KEY.to_owned(), Arc::new(1u8));
    assert_eq!(
        dyn_plugin.try_resolve_into_context_sync(&mut ctx_dyn_ok),
        Some(Status::Continue)
    );
    assert!(TenantPlugin::is_valid_tenant_id("0123456789"));
    assert!(!TenantPlugin::is_valid_tenant_id("01234567!9"));
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "");
    assert_eq!(ka_plugin.try_resolve_into_context_sync(&mut ka_ctx), None);
    put_req_header(ka_ctx.get_mut_request(), "x-tenant-id", "beta-co  ");
    assert_eq!(
        ka_plugin.try_resolve_into_context_sync(&mut ka_ctx),
        Some(Status::Continue)
    );
}
